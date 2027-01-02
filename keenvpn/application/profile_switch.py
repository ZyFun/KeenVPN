"""Явный выбор UUID для отдельного черновика и проверка результата через контроллер."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from enum import StrEnum
from itertools import islice
from typing import Protocol, runtime_checkable
from uuid import UUID, uuid4

from keenvpn.application.contract import ErrorCategory, ErrorDetail
from keenvpn.application.draft_diff import MAX_DIFF_ENTRIES, DraftDiffView
from keenvpn.application.draft_diff_changes import snapshot_changes
from keenvpn.application.draft_journal import DraftApplyJournalStorage
from keenvpn.application.draft_journal_steps import DraftJournalFileSource, ProfileGuard, check_local_sources
from keenvpn.application.draft_session import DRAFT_CHANGED, new_draft_id, read_stored_draft, store_error_detail, utc_now
from keenvpn.application.draft_watchdog import (
    AccessPrompt, ChangeProfile, DraftWatchdogPort, ProfileTransition, valid_timeout,
)
from keenvpn.application.ports import DraftApplyLock, DraftSessionStore
from keenvpn.application.profile_library import LibrarySnapshot, ProfileLibrary, checked_library_snapshot
from keenvpn.application.source_baseline import capture_baseline, compare_baseline
from keenvpn.domain.draft_candidate_state import build_draft_candidate
from keenvpn.domain.draft_session import DraftSession, StoredDraftSession, draft_revision, encode_draft_session
from keenvpn.domain.draft_snapshot import DraftDiffSnapshot, prepare_snapshot
from keenvpn.domain.manager_metadata import UnknownFields
from keenvpn.domain.routing import GeoDatabase
from keenvpn.domain.source_baseline import BaselineSource, SourceFingerprint
from keenvpn.domain.xray_config import XrayConfigSet


SWITCH_KEY = "profile_switch_v1"


class SwitchIssue(StrEnum):
    PERMISSIONS = "Доступен только просмотр. Для частей с параметрами VPN нужны владелец процесса и права 0600."
    UNKNOWN = "Укажите UUID существующего профиля из 3 → 1."
    SAME = "Этот профиль уже назначен в конфигурации."
    OCCUPIED = "Уже есть черновик. Сначала проверьте его в разделе 7."
    BINDINGS = "Не подтверждены привязки всех выходов или изменилась их ревизия. Нужна сверка."
    UNSUPPORTED = "Нельзя однозначно заменить ссылки одиночного профиля и сохранить остальные настройки."
    CONTROL = "Не подтверждены управление контроллером, проверка пути и возможность возврата."
    STALE = "Исходные данные изменились. Повторите выбор профиля."
    WRITE = "Не удалось подтвердить создание черновика. Сверьте раздел 7."


SWITCH_LIBRARY = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "profile_switch_library",
    "Не подтверждена ревизия библиотеки на DATA. Сверьте профили в 3 → 1.",
)
SWITCH_BINDINGS = ErrorDetail(ErrorCategory.SOURCE_FAILED, "profile_switch_bindings", SwitchIssue.BINDINGS.value)
SWITCH_CONTROL = ErrorDetail(ErrorCategory.SOURCE_FAILED, "profile_switch_control", SwitchIssue.CONTROL.value)


@dataclass(frozen=True, slots=True, repr=False)
class ProfileRoute:
    profile_id: UUID
    revision: SourceFingerprint
    paths: tuple[str, ...]


@dataclass(frozen=True, slots=True, repr=False)
class SwitchPlan:
    original: ProfileRoute
    target: ProfileRoute
    candidate: XrayConfigSet
    library_revision: str
    control_revision: str
    original_bindings: tuple[tuple[UUID, tuple[str, ...]], ...]
    target_bindings: tuple[tuple[UUID, tuple[str, ...]], ...]
    private_parts: tuple[str, ...]
    original_config: XrayConfigSet
    probe_order: tuple[str, ...]
    direct_paths: tuple[str, ...]
    original_direct_paths: tuple[str, ...]


@dataclass(frozen=True, slots=True, repr=False)
class ControllerState:
    """Назначение в конфигурации и наблюдение контроллера независимы."""

    configured: ProfileRoute
    selected: UUID
    path: str
    control_revision: str
    protected: bool
    confirmed: bool
    previous: tuple[ProfileRoute, str] | None = None


@dataclass(frozen=True, slots=True, repr=False)
class ChannelProof:
    """Ответ доверенного измерителя на одну свежую полную VPN-пробу."""

    challenge: UUID
    profile_id: UUID
    revision: SourceFingerprint
    path: str
    completed: bool
    direct: bool


@dataclass(frozen=True, slots=True, repr=False)
class ProfileAssignment:
    configured: UUID
    bound: tuple[UUID, ...]
    selected: UUID | None


@runtime_checkable
class SnapshotAssignment(Protocol):
    """Сверка привязок по готовому снимку без повторного захвата блокировки библиотеки."""

    def confirmed_assignment(self, config: XrayConfigSet, snapshot: LibrarySnapshot
                             ) -> tuple[ProfileRoute, dict[UUID, tuple[str, ...]], str]: ...


class ProfileEngine(Protocol):
    def assignment(self, config: XrayConfigSet, library: ProfileLibrary) -> tuple[ProfileRoute, dict[UUID, tuple[str, ...]], str]:
        """Найти назначение по ревизии. Исходные привязки доступны до завершения попытки и после обрыва."""
        ...

    def plan(self, config: XrayConfigSet, library: ProfileLibrary, target: UUID) -> SwitchPlan | SwitchIssue:
        """Восстановить однозначный план по подтверждённым привязкам исходной ревизии."""
        ...


@runtime_checkable
class ProfileSwitchStore(DraftSessionStore, DraftApplyLock, Protocol):
    """Сессия, её защита от изменения и применение используют общую историю."""

    def session_guard(self) -> Callable[[], bool]: ...
    def protects_switch(self, journal: DraftApplyJournalStorage) -> bool: ...


class SwitchLibrary(ProfileLibrary, Protocol):
    """Версии файлов библиотеки охватывают полный проход по всем профилям."""

    def library_guard(self, count: int) -> Callable[[], bool]: ...


class ProfileController(Protocol):
    """Доверенный адаптер с ограниченным временем операций, доступный также сторожу."""

    def state(self) -> ControllerState: ...
    def supports(self, plan: SwitchPlan) -> bool:
        """Подтвердить защиту, управление и сохранение исходных привязок и пути до проверенного итога."""
        ...

    def select(self, plan: SwitchPlan, *, restore: bool, path: str, expected: ControllerState) -> bool:
        """Сверить исходную ревизию, загрузить опубликованные части и выбрать профиль.

        В обоих направлениях атомарно с выбором сравнить состояние с expected.
        При расхождении ничего не менять. Разрешён только указанный путь.
        В одной операции с выбором сохранить прежний маршрут и фактический
        путь в previous, а также привязки обеих ревизий для повторного входа.
        Библиотеку не изменять.
        Повтор возврата к уже восстановленному пути идемпотентен.
        """
        ...

    def probe(self, route: ProfileRoute, challenge: UUID, *, isolated: bool, path: str) -> ChannelProof:
        """Проверить полный запрос через указанный профиль без прямого резерва."""
        ...


@dataclass(frozen=True, slots=True, repr=False)
class SwitchRuntime:
    """Порты явной сборки. Наличие файлов Xray само по себе их не предоставляет."""

    library: SwitchLibrary
    engine: ProfileEngine
    controller: ProfileController
    watchdog: DraftWatchdogPort
    confirm_access: AccessPrompt
    timeout_seconds: int
    read_sources: Callable[[], tuple[DraftDiffSnapshot, tuple[GeoDatabase, ...]]]

    def observed(self, route: ProfileRoute, control_revision: str) -> ControllerState | None:
        state = self.controller.state()
        if (type(state) is ControllerState and state.confirmed is True and state.protected is True
                and type(state.configured) is ProfileRoute and state.configured == route
                and type(state.control_revision) is str and state.control_revision == control_revision
                and type(state.selected) is UUID and state.selected == route.profile_id
                and type(state.path) is str and state.path in route.paths):
            return state
        return None

    def _return_path(self, plan: SwitchPlan) -> str | None:
        state = self.observed(plan.target, plan.control_revision)
        if state is not None and type(state.previous) is tuple and len(state.previous) == 2:
            route, path = state.previous
            if route == plan.original and type(path) is str and path in plan.original.paths:
                return path
        return None

    def ready(self, plan: SwitchPlan, *, recovering: bool = False) -> bool:
        try:
            return (valid_timeout(self.timeout_seconds) and callable(self.confirm_access)
                    and callable(self.watchdog.run)
                    and checked_library_snapshot(self.library.snapshot()).revision == plan.library_revision
                    and self._matches_assignment(plan, plan.original_config, restored=True)
                    and self.controller.supports(plan) is True
                    and (self.observed(plan.original, plan.control_revision) is not None
                         or recovering and self._return_path(plan) is not None))
        except Exception:
            return False

    def tested_path(self, plan: SwitchPlan) -> str | None:
        selected = None
        for path in plan.probe_order:
            required = path in plan.direct_paths
            if selected is not None and not required:
                continue
            if self.verify(plan, isolated=True, path=path):
                selected = selected or path
            elif required:
                return None
        return selected

    def _matches_assignment(self, plan: SwitchPlan, config: XrayConfigSet, restored: bool) -> bool:
        route, bindings, control = self.engine.assignment(config, self.library)
        expected = plan.original_bindings if restored else plan.target_bindings
        return (route == (plan.original if restored else plan.target)
                and control == plan.control_revision and bindings == dict(expected))

    def verify(self, plan: SwitchPlan, *, restored: bool = False,
               isolated: bool = False, path: str | None = None,
               after_probe: Callable[[], bool] | None = None, published: bool = False,
               active_original: bool = False) -> bool:
        route = plan.original if restored else plan.target
        current = route
        if isolated and not published:
            current = plan.target if restored else plan.original
        try:
            before = self.observed(current, plan.control_revision)
            if before is None:
                return False
            nonce = uuid4()
            expected = path if path is not None else before.path
            if expected not in route.paths or (not isolated and before.path != expected):
                return False
            proof = self.controller.probe(route, nonce, isolated=isolated, path=expected)
            return (type(proof) is ChannelProof and type(proof.challenge) is UUID and proof.challenge == nonce
                    and proof.completed is True and proof.direct is False
                    and type(proof.profile_id) is UUID and proof.profile_id == route.profile_id
                    and type(proof.revision) is SourceFingerprint and proof.revision == route.revision
                    and type(proof.path) is str and proof.path == expected
                    and self.controller.supports(plan) is True
                    and (after_probe is None or after_probe() is True)
                    and self._matches_assignment(
                        plan, plan.original_config if active_original else self.read_sources()[0].xray_configs,
                        restored or (isolated and not published),
                    )
                    and (current != plan.target or (
                        self._return_path(plan) is not None
                        and self._matches_assignment(plan, plan.original_config, restored=True)))
                    and checked_library_snapshot(self.library.snapshot()).revision == plan.library_revision
                    and self.observed(current, plan.control_revision) == before)
        except Exception:
            return False

    def still_selected(self, plan: SwitchPlan, verified: ControllerState | None) -> bool:
        """Сравнить с подтверждённым наблюдением после долгого чтения остальных источников."""
        return (verified is not None
                and self._matches_assignment(plan, plan.original_config, restored=True)
                and self._matches_assignment(plan, plan.candidate, restored=False)
                and checked_library_snapshot(self.library.snapshot()).revision == plan.library_revision
                and self.controller.supports(plan) is True
                and self.observed(plan.target, plan.control_revision) == verified)

    def transition(self, plan: SwitchPlan, path: Callable[[], str | None], returning: "ProfileReturn",
                   check_restore: Callable[[], bool], check_applied: Callable[[], bool],
                   guard: ProfileGuard) -> ProfileTransition:
        def activate(recheck: Callable[[], bool]) -> bool:
            selected = path()
            if (selected not in plan.target.paths or not self.ready(plan) or not recheck()
                    or returning.expected is None):
                return False
            try:
                return (self.controller.select(plan, restore=False, path=selected, expected=returning.expected) is True
                        and self._return_path(plan) == returning.expected_path)
            except Exception:
                # Возврат возможен только при повторном подтверждении управления обоими состояниями.
                return False

        return ProfileTransition(activate, returning.restore, lambda: self.ready(plan),
                                 check_restore, check_applied, plan.private_parts, guard)

    def match(self, stored: StoredDraftSession, *, recovering: bool = False) -> SwitchPlan | None:
        result = self.resolve(stored, recovering=recovering)
        return result if type(result) is SwitchPlan else None

    def resolve(self, stored: StoredDraftSession, *, recovering: bool = False) -> SwitchPlan | ErrorDetail:
        """Заново построить весь кандидат. Маркер с UUID сам по себе ничего не разрешает."""
        try:
            session = stored.session
            state = session.candidate
            marker = session.extra.export()[SWITCH_KEY]
            target = UUID(marker["target"])
        except Exception:
            return DRAFT_CHANGED
        try:
            if checked_library_snapshot(self.library.snapshot()).revision != marker.get("library"):
                return SWITCH_LIBRARY
        except Exception:
            return SWITCH_LIBRARY
        try:
            plan = self.engine.plan(state.original.xray_configs, self.library, target)
            if type(plan) is not SwitchPlan or plan.target.profile_id != target or marker != _marker(plan):
                return SWITCH_BINDINGS
            if not self.ready(plan, recovering=recovering):
                return SWITCH_CONTROL
            if state.has_unknown_source_changes():
                return DRAFT_CHANGED
            expected = replace(state.original, xray_configs=plan.candidate)
            candidate = prepare_snapshot(expected, require_sorted_parts=True)
            if candidate is not None and candidate == prepare_snapshot(state.snapshot, require_sorted_parts=True):
                return plan
        except Exception:
            return SWITCH_BINDINGS
        return DRAFT_CHANGED


@dataclass(slots=True, repr=False)
class ProfileReturn:
    """После успешной обратной пробы допустим только проверенный исходный путь."""

    runtime: SwitchRuntime
    plan: SwitchPlan
    _verified: ControllerState | None = None
    expected: ControllerState | None = None

    @property
    def expected_path(self) -> str | None:
        return self.expected.path if self.expected is not None else None

    def _direct_paths_ready(self, selected: str, *, active: bool) -> bool:
        """Проба выбранного пути не покрывает остальные прямые правила исходной ревизии."""
        return all(self.runtime.verify(self.plan, restored=True, isolated=True, path=path,
                                       published=active, active_original=active)
                   for path in self.plan.original_direct_paths if path != selected)

    def check_original(self) -> bool:
        """До переключения проверять фактический путь даже при смене семьи под блокировкой."""
        state = self.runtime.observed(self.plan.original, self.plan.control_revision)
        if state is None:
            return False
        if state.path != self.expected_path:
            # До активации контроллер использует исходные параметры даже при
            # уже опубликованной части кандидата. Файлы сверяет журнал.
            if (not self._direct_paths_ready(state.path, active=True)
                    or not self.runtime.verify(self.plan, restored=True, path=state.path, active_original=True)):
                return False
        self.expected = state
        return True

    def ready(self) -> bool:
        if not self.runtime.ready(self.plan, recovering=self._verified is None):
            return False
        state = self.runtime.observed(self.plan.original, self.plan.control_revision)
        if self._verified is not None:
            return state == self._verified
        if state is not None:
            return True
        path = self.runtime._return_path(self.plan)
        return path is not None and (self.expected_path is None or path == self.expected_path)

    def restore(self, recheck: Callable[[], bool]) -> bool:
        if not self.ready():
            return False
        state = self.runtime.observed(self.plan.original, self.plan.control_revision)
        if state is not None:
            # Контроллер ещё не менял выбор или уже выполнил возврат.
            path = state.path
        else:
            path = self.runtime._return_path(self.plan)
            if (path is None or not self._direct_paths_ready(path, active=False)
                    or not self.runtime.verify(self.plan, restored=True, isolated=True, path=path)):
                return False
        expected = state or self.runtime.observed(self.plan.target, self.plan.control_revision)
        if (expected is None or (state is None and expected.previous != (self.plan.original, path))
                or not recheck()):
            return False
        if self.runtime.controller.select(self.plan, restore=True, path=path, expected=expected) is not True:
            return False
        restored = self.runtime.observed(self.plan.original, self.plan.control_revision)
        if restored is None or restored.path != path:
            return False
        self._verified = restored
        return True

    def verify(self) -> bool:
        prior = self._verified or self.runtime.observed(self.plan.original, self.plan.control_revision)
        if (prior is None or not self._direct_paths_ready(prior.path, active=True)
                or not self.runtime.verify(self.plan, restored=True, path=prior.path)):
            return False
        self._verified = prior
        return True


def _marker(plan: SwitchPlan) -> dict[str, str]:
    return {"target": str(plan.target.profile_id), "original": str(plan.original.profile_id),
            "library": plan.library_revision, "control": plan.control_revision}


@dataclass(frozen=True, slots=True, repr=False)
class SwitchPreview:
    original: UUID
    target: UUID
    diff: DraftDiffView
    _session: DraftSession


class ProfileSwitchHandler:
    """Создать общий черновик только после отдельного просмотра. Чужую сессию не заменять."""

    name = "select_single_profile"

    def __init__(self, runtime: SwitchRuntime, store: DraftSessionStore, files: DraftJournalFileSource,
                 ready: Callable[[], bool]) -> None:
        self.runtime, self._store, self._files, self._ready = runtime, store, files, ready
        self._offered = None
        self._expected = None

    def assignment(self) -> ProfileAssignment | None:
        try:
            original, _ = self.runtime.read_sources()
            snapshot = prepare_snapshot(original, require_sorted_parts=True)
            route, bound, control = self.runtime.engine.assignment(original.xray_configs, self.runtime.library)
            if snapshot.current_fingerprint(BaselineSource.XRAY_CONFIGS) != self._files.current_fingerprint(
                BaselineSource.XRAY_CONFIGS
            ):
                return None
        except Exception:
            return None
        selected = None
        try:
            observed = self.runtime.controller.state()
            if (type(observed) is ControllerState and observed.confirmed is True
                    and observed.configured == route and observed.control_revision == control
                    and type(observed.selected) is UUID and type(observed.path) is str
                    and observed.path in bound.get(observed.selected, ())):
                selected = observed.selected
        except Exception:
            pass
        return ProfileAssignment(route.profile_id, tuple(key for key, tags in bound.items() if tags), selected)

    def prepare(self, value: str) -> SwitchPreview | SwitchIssue | ErrorDetail:
        self._offered = None
        try:
            target = UUID(value)
            if str(target) != value or not target.int:
                return SwitchIssue.UNKNOWN
        except (TypeError, AttributeError, ValueError):
            return SwitchIssue.UNKNOWN
        try:
            if self._ready() is not True:
                return SwitchIssue.CONTROL
            stored = read_stored_draft(self._store)
            if stored is not None:
                return stored if isinstance(stored, ErrorDetail) else SwitchIssue.OCCUPIED
            baseline = capture_baseline(self._files)
            if isinstance(baseline, ErrorDetail):
                return baseline
            original, revisions = self.runtime.read_sources()
            before = prepare_snapshot(original, require_sorted_parts=True)
            if before is None or compare_baseline(before, baseline) is not None:
                return SwitchIssue.STALE
            plan = self.runtime.engine.plan(original.xray_configs, self.runtime.library, target)
            if type(plan) is SwitchIssue:
                return plan
            if plan.target.profile_id != target or not self.runtime.ready(plan):
                return SwitchIssue.CONTROL
            if self._files.profile_files_private(plan.private_parts) is not True:
                return SwitchIssue.PERMISSIONS
            candidate = replace(original, xray_configs=plan.candidate)
            state = build_draft_candidate(original, candidate, revisions)
            session = DraftSession(new_draft_id(), utc_now().replace(microsecond=0),
                                   UnknownFields({SWITCH_KEY: _marker(plan)}), baseline, state)
            self._expected = draft_revision(encode_draft_session(session))
            entries = tuple(islice(snapshot_changes(before, prepare_snapshot(candidate)), MAX_DIFF_ENTRIES + 1))
            if not entries or len(entries) > MAX_DIFF_ENTRIES:
                return SwitchIssue.UNSUPPORTED
            if compare_baseline(self._files, baseline) is not None:
                return SwitchIssue.STALE
            self._offered = SwitchPreview(plan.original.profile_id, target, DraftDiffView(entries), session)
            return self._offered
        except Exception:
            return SwitchIssue.BINDINGS

    def save(self, preview: SwitchPreview) -> SwitchIssue | ErrorDetail | None:
        if type(preview) is not SwitchPreview or preview is not self._offered:
            return SwitchIssue.STALE
        self._offered = None
        try:
            session = preview._session
            expected = draft_revision(encode_draft_session(session))
            plan = self.runtime.match(StoredDraftSession(session, expected))
            if (plan is None or expected != self._expected or self._ready() is not True
                    or self._files.profile_files_private(plan.private_parts) is not True
                    or compare_baseline(self._files, session.baseline) is not None):
                return SwitchIssue.STALE

            def current() -> bool:
                if compare_baseline(self._files, session.baseline) is not None or self._ready() is not True:
                    return False
                original, revisions = self.runtime.read_sources()
                snapshot = prepare_snapshot(original, require_sorted_parts=True)
                sources = {key: session.baseline.fingerprint(key) for key in BaselineSource}
                return (snapshot is not None and compare_baseline(snapshot, session.baseline) is None
                        and revisions == session.candidate.geo_revisions
                        and self.runtime.match(StoredDraftSession(session, expected)) == plan
                        and self._files.profile_files_private(plan.private_parts) is True
                        and check_local_sources(self._files, sources) is None)

            revision = self._store.create_draft(session, before_publish=current)
            saved = read_stored_draft(self._store)
            if (type(revision) is not str or revision != expected
                    or type(saved) is not StoredDraftSession or saved.revision != expected):
                return SwitchIssue.WRITE
        except Exception as error:
            return store_error_detail(error)
        return None
