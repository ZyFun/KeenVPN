"""Подготовка и подтверждение применения одной сохранённой ревизии."""

from collections.abc import Callable
from dataclasses import dataclass, field, replace
import hashlib
from typing import Protocol, runtime_checkable

from keenvpn.application.contract import CheckStatus, ErrorCategory, ErrorDetail, invalid_command
from keenvpn.application.draft_apply import run_draft_apply
from keenvpn.application.draft_apply_scope import check_file_apply_scope
from keenvpn.application.draft_backup import DraftBackupStorage
from keenvpn.application.draft_diff import DraftDiffView
from keenvpn.application.draft_diff_changes import DiffEntry, DiffOperation
from keenvpn.application.draft_file_apply import DraftFileApplyRejection, FileStepFailure
from keenvpn.application.draft_journal import DraftApplyJournalStorage, DraftJournalStatus, JOURNAL_PENDING
from keenvpn.application.draft_journal_apply import (
    DraftJournalApplyResult, DraftJournalFileSource, _run_draft_journal_apply, run_guarded_draft_apply,
)
from keenvpn.application.draft_recovery import DraftRecoveryHandler
from keenvpn.application.draft_watchdog import ConfirmedDraftApply
from keenvpn.application.profile_switch import (
    SWITCH_BINDINGS, SWITCH_KEY, ProfileReturn, ProfileSwitchHandler, ProfileSwitchStore, SwitchIssue, SwitchPlan, SwitchRuntime,
)
from keenvpn.application.draft_session import DRAFT_CHANGED, draft_revision_token, read_expected_draft
from keenvpn.application.ports import DraftApplyLock, DraftSessionReader, GeoDatabaseSource
from keenvpn.application.saved_draft import (
    CandidateAssetSource, CheckSavedDraft, CheckSavedDraftHandler, CompareSavedDraft,
    CompareSavedDraftHandler, GeoCategorySource, SavedDraftCheckView,
)
from keenvpn.application.xray_candidate import (
    MAX_ASSET_BYTES, MAX_TOTAL_ASSET_BYTES, InstalledXrayPort, candidate_geo_references,
)
from keenvpn.domain.draft_session import StoredDraftSession
from keenvpn.domain.routing import GeoDatabase
from keenvpn.domain.source_baseline import BaselineSource

_CHECK_REQUIRED = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_apply_check_required",
    "Для применения нужны успешная статическая проверка и проверка установленным Xray.",
)
_APPLY_UNAVAILABLE = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "draft_apply_unavailable",
    "Не удалось подтвердить доступность исполнителя записи.",
)
_ASSETS_CHANGED = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "draft_apply_assets_changed",
    "Не удалось подтвердить ревизии геобаз проверенного кандидата.",
)
_NO_CANDIDATE = ErrorDetail(ErrorCategory.UNSUPPORTED, "draft_candidate_missing", "В черновике нет полного кандидата.")


@runtime_checkable
class _SwitchAssets(CandidateAssetSource, Protocol):
    def asset_guard(self, names: tuple[str, ...]) -> Callable[[], bool]: ...


def _required_assets(configs, revisions: tuple[GeoDatabase, ...]) -> tuple[GeoDatabase, ...] | None:
    dependencies = candidate_geo_references(configs)
    if not isinstance(dependencies, tuple):
        return None
    expected = {(item.kind, item.reference): item for item in revisions}
    try:
        return tuple(expected[key] for key in dict.fromkeys((kind, name) for kind, name, _ in dependencies))
    except KeyError:
        return None


def _checks_passed(report: SavedDraftCheckView) -> bool:
    return (
        report.static_error is None and report.binary_error is None
        and report.static is not None and report.static.outcome == "passed"
        and report.binary is not None and report.binary.status is CheckStatus.PASSED
    )


@dataclass(frozen=True, slots=True)
class DraftApplyPreview:
    """Маскированный diff и результаты проверки. Полная ревизия остаётся в приложении."""

    checks: SavedDraftCheckView
    diff: DraftDiffView
    rejection: ErrorDetail | None
    _draft_id: str = field(repr=False)
    _revision: str = field(repr=False)
    _sequence: int = field(repr=False)
    switch: SwitchPlan | None = field(default=None, repr=False)


class ApplySavedDraftHandler:
    """Единственная точка записи сохранённого кандидата с подготовкой и подтверждением."""

    name = "apply_saved_draft"

    def __init__(
        self, store: DraftSessionReader, lock: DraftApplyLock, files: DraftJournalFileSource,
        backup: DraftBackupStorage, journal: DraftApplyJournalStorage, *,
        tester: InstalledXrayPort, readiness: Callable[[], ErrorDetail | None],
        geodata: GeoDatabaseSource | None = None, assets: CandidateAssetSource | None = None,
        catalogs: GeoCategorySource | None = None, switches: SwitchRuntime | None = None,
    ) -> None:
        self._lock, self._files, self._backup, self._journal = lock, files, backup, journal
        self._check = CheckSavedDraftHandler(store, files, geodata, assets, catalogs, tester)
        self._compare = CompareSavedDraftHandler(store, files)
        self._switches = switches
        self._store = store
        self._switch_preview = None
        self.profile_selection = None
        if switches is not None:
            self.profile_selection = ProfileSwitchHandler(
                switches, store, files, lambda: self._check_before_baseline() is None,
            )
            self._switch_check = CheckSavedDraftHandler(
                store, files, geodata, assets, catalogs, tester, protected_profile=True,
            )
        self._assets = assets
        self._readiness = readiness
        self.recovery = DraftRecoveryHandler(
            lambda: lock.lock_for_apply(), journal, files, backup, lambda: self._ready() is None, self._check_original,
            switches=switches, profile_guard=self._profile_guard,
        )

    def _profile_guard(self, plan: SwitchPlan) -> Callable[[], bool]:
        """Сверить файловые версии по обе стороны длительных проверок."""
        names = {}
        for config in (plan.original_config, plan.candidate):
            references = candidate_geo_references(config)
            if type(references) is not tuple:
                raise ValueError("Не подтверждён состав зависимостей переключения.")
            for _, name, _ in references:
                names[name] = None
        session = self._store.session_guard()
        sources = self._files.profile_source_guard()
        assets = self._assets.asset_guard(tuple(names))
        library = self._switches.library.library_guard(len(plan.original_bindings))
        controller = self._switches.controller
        before = controller.state()

        def unchanged() -> bool:
            return (all(check() is True for check in (library, session, sources, assets))
                    and controller.supports(plan) is True and controller.state() == before)

        return unchanged

    def _ready(self) -> ErrorDetail | None:
        try:
            if self._switches is not None and (
                self._store is not self._lock or not isinstance(self._store, ProfileSwitchStore)
                or self._store.protects_switch(self._journal) is not True
                or not callable(self._store.session_guard)
                or not isinstance(self._assets, _SwitchAssets) or not callable(self._assets.asset_guard)
                or not callable(self._switches.library.library_guard)
                or not callable(self._files.profile_source_guard)
            ):
                return _APPLY_UNAVAILABLE
            result = self._readiness()
        except Exception:
            return _APPLY_UNAVAILABLE
        return result if result is None or type(result) is ErrorDetail else _APPLY_UNAVAILABLE

    def checker(self, draft_id: str, token: str) -> CheckSavedDraftHandler:
        """Использовать проверку защищённого маршрута только для восстановленного плана."""
        if self._switches is not None:
            stored = read_expected_draft(self._store, draft_id, token)
            if (isinstance(stored, StoredDraftSession) and SWITCH_KEY in stored.session.extra.names
                    and self._switches.match(stored) is not None):
                return self._switch_check
        return self._check

    def _checks(self, stored: StoredDraftSession) -> SavedDraftCheckView | ErrorDetail:
        checker = self.checker(stored.session.draft_id, draft_revision_token(stored.revision))
        result = checker.execute(CheckSavedDraft(
            draft_id=stored.session.draft_id, expected_revision=draft_revision_token(stored.revision),
        ))
        return result.data if result.succeeded else result.error

    def check_journal(self) -> ErrorDetail | None:
        """Проверить завершение всех операций записи в приватном журнале."""
        try:
            return None if self._journal.is_clear() is True else JOURNAL_PENDING
        except Exception:
            return JOURNAL_PENDING

    def _check_before_baseline(self) -> ErrorDetail | None:
        """Проверить размещение и предыдущие операции под общей блокировкой."""
        return self._ready() or self.check_journal()

    def last_applied_diff(self) -> DraftDiffView | ErrorDetail | None:
        """Прочитать маскированный отчёт завершённой операции из журнала."""
        try:
            change = self._journal.last_applied_change()
        except Exception:
            return JOURNAL_PENDING
        if change is None:
            return None
        area = "part" if change.profile_switch else "representation"
        return DraftDiffView(tuple(
            DiffEntry(BaselineSource.XRAY_CONFIGS, area, DiffOperation.CHANGED, part)
            for part in change.positions
        ))

    def prepare(
        self, draft_id: str, expected_revision: str,
    ) -> DraftApplyPreview | DraftFileApplyRejection | ErrorDetail:
        """Сверить и показать кандидата под блокировкой, освободив её перед ответом пользователя."""
        self._switch_preview = None

        def preview(stored: StoredDraftSession) -> DraftApplyPreview | ErrorDetail:
            state = stored.session.candidate
            if state is None:
                return _NO_CANDIDATE
            checks = self._checks(stored)
            if isinstance(checks, ErrorDetail):
                return checks
            diff = self._compare.execute(CompareSavedDraft(draft_id=draft_id, expected_revision=expected_revision))
            if not diff.succeeded:
                return diff.error
            rejection = check_file_apply_scope(state)
            if rejection is None and SWITCH_KEY in stored.session.extra.names:
                return DRAFT_CHANGED
            plan = None
            if self._switches is not None and SWITCH_KEY in stored.session.extra.names:
                plan = self._switches.resolve(stored)
                if isinstance(plan, ErrorDetail):
                    return plan
                if self._files.profile_files_private(plan.private_parts) is not True:
                    return replace(_APPLY_UNAVAILABLE, message=SwitchIssue.PERMISSIONS.value)
                original_check = self._check_original(stored)
                rejection = None if original_check is not None and original_check() else _CHECK_REQUIRED
            if rejection is None and not _checks_passed(checks):
                rejection = _CHECK_REQUIRED
            try:
                sequence = self._journal.next_sequence()
            except Exception:
                return JOURNAL_PENDING
            result = DraftApplyPreview(checks, diff.data, rejection, draft_id, stored.revision, sequence, plan)
            if plan is not None and rejection is None:
                self._switch_preview = result
            return result

        def lock_release_failed(result: DraftApplyPreview | ErrorDetail) -> DraftFileApplyRejection:
            error = result if isinstance(result, ErrorDetail) else result.rejection or _APPLY_UNAVAILABLE
            return DraftFileApplyRejection(error)

        return run_draft_apply(
            self._lock, self._files, draft_id, expected_revision, preview,
            check_before_baseline=self._check_before_baseline,
            on_lock_release_error=lock_release_failed,
        )

    def _check_original(self, stored: StoredDraftSession) -> Callable[[], bool] | None:
        switching = (self._switches is not None and SWITCH_KEY in stored.session.extra.names
                     and check_file_apply_scope(stored.session.candidate) is not None)
        checker = self._switch_check if switching else self._check
        report = checker.check_original(CheckSavedDraft(
            draft_id=stored.session.draft_id, expected_revision=draft_revision_token(stored.revision),
        ))
        if isinstance(report, ErrorDetail) or not _checks_passed(report):
            return None
        state = stored.session.candidate
        assets = _required_assets(state.original.xray_configs, state.geo_revisions)
        return None if assets is None else lambda: self._verify_assets(assets)

    def _verify_assets(self, expected: tuple[GeoDatabase, ...]) -> bool:
        """Перечитать именно зависимости проверенного кандидата перед публикацией."""
        total = 0
        try:
            for item in expected:
                limit = min(MAX_ASSET_BYTES, MAX_TOTAL_ASSET_BYTES - total)
                data = self._assets.read_asset(item.reference, limit)
                if type(data) is not bytes or len(data) > limit or hashlib.sha256(data).hexdigest() != item.sha256:
                    return False
                total += len(data)
                del data
        except Exception:
            return False
        return True

    def apply(
        self, preview: DraftApplyPreview,
    ) -> DraftJournalApplyResult | DraftFileApplyRejection | ErrorDetail | DraftJournalStatus:
        """Подтвердить показанную полную ревизию и повторить обязательные проверки до копии."""
        if type(preview) is not DraftApplyPreview or not _checks_passed(preview.checks):
            return invalid_command()
        if preview.rejection is not None:
            return preview.rejection

        plan = preview.switch
        runtime = self._switches
        if plan is not None and (preview is not self._switch_preview or runtime is None):
            return DRAFT_CHANGED
        self._switch_preview = None
        assets = ()
        original_assets = None
        selected_path = None

        def check_candidate(stored: StoredDraftSession) -> ErrorDetail | None:
            nonlocal assets, original_assets, selected_path
            # После чужого применения и подтверждённого возврата исходные
            # байты и ревизия сессии могут снова совпасть с показанными.
            try:
                sequence = self._journal.next_sequence()
            except Exception:
                return JOURNAL_PENDING
            if stored.revision != preview._revision or sequence != preview._sequence:
                return DRAFT_CHANGED
            state = stored.session.candidate
            if state is None:
                return _NO_CANDIDATE
            if plan is None:
                if SWITCH_KEY in stored.session.extra.names:
                    return DRAFT_CHANGED
                error = check_file_apply_scope(state)
                if error is not None:
                    return error
            else:
                reason = self._check_before_baseline()
                if reason is not None:
                    return reason
                resolved = runtime.resolve(stored)
                if resolved != plan:
                    return resolved if isinstance(resolved, ErrorDetail) else SWITCH_BINDINGS
            checks = self._checks(stored)
            if isinstance(checks, ErrorDetail):
                return checks
            if not _checks_passed(checks):
                return _CHECK_REQUIRED
            if plan is not None:
                original_assets = self._check_original(stored)
                if (original_assets is None or not original_assets()
                        or self._files.profile_files_private(plan.private_parts) is not True
                        or not returning.check_original()
                        or (selected_path := runtime.tested_path(plan)) is None):
                    reason = runtime.resolve(stored)
                    return reason if isinstance(reason, ErrorDetail) else _CHECK_REQUIRED
                resolved = runtime.resolve(stored)
                if resolved != plan:
                    return resolved if isinstance(resolved, ErrorDetail) else SWITCH_BINDINGS
            assets = _required_assets(state.snapshot.xray_configs, state.geo_revisions)
            if assets is None:
                return _ASSETS_CHANGED
            return None if self._verify_assets(assets) else _ASSETS_CHANGED

        def check_publication() -> FileStepFailure | None:
            if self._ready() is not None:
                return FileStepFailure.READ_FAILED
            if plan is None:
                return None if self._verify_assets(assets) else FileStepFailure.CONFLICT
            if (not runtime.ready(plan) or not returning.check_original()
                    or self._files.profile_files_private(plan.private_parts) is not True
                    or not original_assets() or not self._verify_assets(assets)
                    or not runtime.ready(plan)
                    or runtime.observed(plan.original, plan.control_revision) != returning.expected):
                return FileStepFailure.CONFLICT
            return None

        if plan is not None:
            returning = ProfileReturn(runtime, plan)
            verified = None

            def check_restore() -> bool:
                return (self._ready() is None and self._files.profile_files_private(plan.private_parts) is True
                        and original_assets() and returning.ready())

            def target_dependencies() -> bool:
                return (self._ready() is None and self._files.profile_files_private(plan.private_parts) is True
                        and self._verify_assets(assets))

            def check_applied() -> bool:
                return (target_dependencies() and runtime.still_selected(plan, verified)
                        and verified.previous == (plan.original, returning.expected_path))

            def verify_target() -> bool:
                nonlocal verified
                # Полная проба может занять время. Перед итогом нужны свежие
                # зависимости и тот же фактический выбор контроллера.
                if not target_dependencies():
                    return False
                for path in plan.direct_paths:
                    if path != selected_path and not runtime.verify(plan, isolated=True, path=path, published=True):
                        return False
                state = runtime.observed(plan.target, plan.control_revision)
                if state is None or not runtime.verify(plan, path=selected_path, after_probe=target_dependencies):
                    return False
                verified = state
                return check_applied()

            return run_guarded_draft_apply(
                runtime.watchdog, ConfirmedDraftApply(preview._draft_id, preview._revision, runtime.timeout_seconds,
                                                       sequence=preview._sequence),
                self._lock, self._files, self._backup, self._journal,
                check_candidate=check_candidate, check_before_publication=check_publication,
                transition=runtime.transition(
                    plan, lambda: selected_path, returning, check_restore, check_applied, lambda: self._profile_guard(plan),
                ),
                confirm_access=runtime.confirm_access,
                verify=verify_target,
                verify_restored=lambda: check_restore() and returning.verify() and check_restore(),
            )

        return _run_draft_journal_apply(
            self._lock, self._files, preview._draft_id, draft_revision_token(preview._revision),
            self._backup, self._journal, check_candidate=check_candidate,
            check_before_baseline=self._check_before_baseline,
            check_before_publication=check_publication, verify=lambda: check_publication() is None,
            next_session_sequence=self._journal.next_sequence, expected_sequence=preview._sequence,
        )
