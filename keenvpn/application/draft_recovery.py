"""Сверка прерванной попытки и подтверждённый возврат из новой сессии меню."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field, replace
from enum import StrEnum

from keenvpn.application.draft_backup import DraftBackupStorage
from keenvpn.application.draft_diff import DraftDiffView
from keenvpn.application.draft_diff_changes import DiffEntry, DiffOperation
from keenvpn.application.draft_file_apply import FileStepFailure, fingerprint_after_file
from keenvpn.application.draft_journal import (
    DRAFT_JOURNAL_SCHEMA_VERSION, DraftApplyJournalStorage, DraftJournal, DraftJournalBusy, DraftJournalReader,
    DraftJournalStatus, DraftStage, PendingJournal, StageDirection,
)
from keenvpn.application.draft_journal_steps import DraftJournalFileSource, ProfileCheck, _check_pinned_state, _check_sources
from keenvpn.application.draft_rollback import _Plan, _compensate_draft, _resume
from keenvpn.application.draft_session import read_stored_draft, store_error_detail
from keenvpn.application.ports import DraftSessionReader, DraftStoreFailure
from keenvpn.application.source_baseline import compare_baseline
from keenvpn.application.profile_switch import ProfileReturn, SwitchPlan, SwitchRuntime
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.draft_session import StoredDraftSession, valid_draft_id
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.source_baseline import BaselineSource


class RecoveryState(StrEnum):
    CLEAR = "clear"
    BUSY = "busy"
    JOURNAL = "journal"
    LEGACY = "legacy"
    UNTRUSTED = "untrusted"
    UNNUMBERED = "unnumbered"
    TERMINAL = "terminal"
    CLOSING = "closing"
    UNCERTAIN = "uncertain"
    SESSION = "session"
    PENDING = "pending"
    READ_ONLY = "read_only"
    PROFILE_CONTROL = "profile_control"
    EVIDENCE = "evidence"
    CONFLICT = "conflict"
    CHECK_FAILED = "check_failed"
    STALE = "stale"
    READY = "ready"
    RESTORED = "restored"
    UNCONFIRMED = "unconfirmed"


@dataclass(frozen=True, slots=True)
class RecoveryView:
    """Числа относятся к подтверждённым результатам журнала, не к текущим файлам."""

    state: RecoveryState
    applied: int = 0
    returned: int = 0
    last_stage: DraftStage | None = None
    returning: bool = False
    profile_switch: bool = False


@dataclass(frozen=True, slots=True)
class RecoveryPreview:
    view: RecoveryView
    diff: DraftDiffView
    _operation: str = field(repr=False)
    _revision: str = field(repr=False)
    _journal: str = field(repr=False)
    profile_switch: bool = False


type _Lock = Callable[[], AbstractContextManager[DraftSessionReader | None]]
type _Verify = Callable[[], bool]
type CheckOriginal = Callable[[StoredDraftSession], _Verify | None]


def _describe(record: PendingJournal) -> RecoveryView:
    doc = parse_strict_json_object(record.content.decode("ascii"), comments=False)
    if doc.get("schema_version") != DRAFT_JOURNAL_SCHEMA_VERSION:
        return RecoveryView(RecoveryState.LEGACY)
    if (not valid_draft_id(record.operation_id) or doc.get("operation_id") != record.operation_id
            or doc.get("format") != "keenvpn-draft-journal"):
        return RecoveryView(RecoveryState.JOURNAL)
    if (doc.get("receipt_required") is not True or not valid_metadata_revision(record.draft_revision)
            or not valid_metadata_revision(record.journal_revision)
            or doc.get("draft_revision") != record.draft_revision
            or metadata_revision(record.content) != record.journal_revision):
        return RecoveryView(RecoveryState.UNTRUSTED)
    events = doc["events"]
    last = events[-1] if events else None
    changes = [e for e in events if e["phase"] == "finished" and e["failure"] is None
               and e["stage"] in (DraftStage.FILE, DraftStage.NATIVE, DraftStage.PROCESS)]
    applied = sum(e["direction"] == StageDirection.APPLY for e in changes)
    returning = bool(last and last["direction"] == StageDirection.COMPENSATE)
    stage = DraftStage(last["stage"]) if last else None
    if (doc["status"] == DraftJournalStatus.COMPENSATED and doc.get("pending_check") is True
            and doc["sequence"] is not None and returning and applied and len(changes) == 2 * applied):
        state = RecoveryState.PENDING
    elif doc["status"] in (DraftJournalStatus.APPLIED, DraftJournalStatus.COMPENSATED, DraftJournalStatus.REJECTED):
        # Нумерованная корректная история уже исключена хранилищем.
        state = RecoveryState.TERMINAL if doc["sequence"] is None else RecoveryState.JOURNAL
    elif stage is DraftStage.CLOSE_DRAFT:
        state = RecoveryState.CLOSING
    elif (doc["status"] != "in_progress" or not applied or (not returning and last["phase"] != "finished")
          or any(e["failure"] == FileStepFailure.UNCONFIRMED or e["cleanup_failed"] for e in events)):
        state = RecoveryState.UNCERTAIN
    elif doc["sequence"] is None:
        state = RecoveryState.UNNUMBERED
    else:
        state = RecoveryState.PENDING
    if "profile_switch" in doc and doc["profile_switch"] is not True:
        return RecoveryView(RecoveryState.JOURNAL)
    return RecoveryView(state, applied, len(changes) - applied, stage, returning, "profile_switch" in doc)


def _session(reader: DraftSessionReader | None, record: PendingJournal) -> StoredDraftSession | None:
    stored = read_stored_draft(reader) if reader is not None else None
    if isinstance(stored, StoredDraftSession) and stored.revision == record.draft_revision:
        return stored
    return None


class InspectDraftRecoveryHandler:
    """Вход без записи, временных файлов, запуска Xray или ожидания сторожа."""

    name = "inspect_draft_recovery"

    def __init__(self, lock: _Lock, journals: DraftJournalReader) -> None:
        self._lock = lock
        self._journals = journals

    def _locked(self, action, *, confirming: bool = False):
        try:
            with self._lock() as reader:
                record = self._journals.inspect_pending()
                if record is None:
                    return RecoveryView(RecoveryState.CLEAR)
                view = _describe(record)
                if view.state is not RecoveryState.PENDING:
                    return view
                stored = _session(reader, record)
                if stored is None:
                    return replace(view, state=RecoveryState.SESSION)
                return action(reader, record, stored, view)
        except DraftJournalBusy:
            return RecoveryView(RecoveryState.BUSY)
        except Exception as error:
            if store_error_detail(error).code == DraftStoreFailure.BUSY.value:
                return RecoveryView(RecoveryState.BUSY)
            return RecoveryView(RecoveryState.UNCONFIRMED if confirming else RecoveryState.JOURNAL)

    def inspect(self) -> RecoveryView:
        return self._locked(lambda _reader, _record, _stored, view: view)

    def prepare(self) -> RecoveryView | RecoveryPreview:
        def unavailable(_reader, _record, stored, view):
            state = RecoveryState.PROFILE_CONTROL if view.profile_switch else RecoveryState.READ_ONLY
            return replace(view, state=state)

        return self._locked(unavailable)

    def confirm(self, preview: RecoveryPreview) -> RecoveryView:
        return RecoveryView(RecoveryState.READ_ONLY)


def _check_current_files(
    files: DraftJournalFileSource, journal: DraftJournal, plan: _Plan,
    storage: DraftBackupStorage, revision: Callable[[], FileStepFailure | None],
    profile: ProfileCheck | None = None,
) -> bool:
    """Проверить промежуточный снимок и последние публикации до любого изменения журнала."""
    expected = {source: plan.original.current_fingerprint(source) for source in BaselineSource}
    publications = {}
    for event in journal.events[1::2]:
        if event.stage is not DraftStage.FILE or event.failure is not None:
            continue
        change = plan.changes[event.part_index]
        if event.direction is StageDirection.COMPENSATE:
            change = replace(change, content=plan.files[event.part_index].before)
        source = change.target.source
        expected[source] = fingerprint_after_file(expected[source], change)
        publications[change.target] = event.publication
    return _check_pinned_state(
        storage, plan.backup, journal,
        lambda: _check_sources(files, expected, publications, plan.backup),
        lambda: None, revision, profile=profile,
    ) is None


class DraftRecoveryHandler(InspectDraftRecoveryHandler):
    """Точечная компенсация файлов и отдельно подтверждённого переключения профиля."""

    def __init__(
        self, lock: _Lock, journals: DraftApplyJournalStorage, files: DraftJournalFileSource,
        storage: DraftBackupStorage, ready: _Verify, check_original: CheckOriginal, *,
        switches: SwitchRuntime | None = None, profile_guard: Callable[[SwitchPlan], _Verify] | None = None,
    ) -> None:
        super().__init__(lock, journals)
        self._journals: DraftApplyJournalStorage = journals
        self._files, self._storage = files, storage
        self._ready, self._check_original = ready, check_original
        self._switches, self._profile_guard = switches, profile_guard
        self._offered: RecoveryPreview | None = None

    def prepare(self) -> RecoveryView | RecoveryPreview:
        """Освободить блокировку до показа вопроса. Новый просмотр отменяет старый выбор."""
        self._offered = None
        result = self._locked(self._recover)
        if isinstance(result, RecoveryPreview):
            self._offered = result
        return result

    def confirm(self, preview: RecoveryPreview) -> RecoveryView:
        if type(preview) is not RecoveryPreview or self._offered is not preview:
            return RecoveryView(RecoveryState.STALE)
        self._offered = None
        result = self._locked(lambda *args: self._recover(*args, confirmed=preview), confirming=True)
        return RecoveryView(RecoveryState.STALE) if result.state is RecoveryState.CLEAR else result

    def _unconfirmed(self, record: PendingJournal) -> RecoveryView:
        """Не переносить в итог устаревшие счётчики с экрана подтверждения."""
        try:
            current = self._journals.inspect_pending()
            if (current is not None and current.operation_id == record.operation_id
                    and current.draft_revision == record.draft_revision):
                return replace(_describe(current), state=RecoveryState.UNCONFIRMED)
        except Exception:
            pass
        return RecoveryView(RecoveryState.UNCONFIRMED)

    def _recover(
        self, reader: DraftSessionReader, record: PendingJournal, stored: StoredDraftSession, view: RecoveryView,
        *, confirmed: RecoveryPreview | None = None,
    ) -> RecoveryView | RecoveryPreview:
        if confirmed is not None and (
            record.operation_id != confirmed._operation or record.draft_revision != confirmed._revision
            or record.journal_revision != confirmed._journal
        ):
            return replace(view, state=RecoveryState.STALE)
        if view.profile_switch and (self._switches is None or self._profile_guard is None):
            return replace(view, state=RecoveryState.PROFILE_CONTROL)
        if self._ready() is not True:
            return replace(view, state=RecoveryState.READ_ONLY)
        try:
            switch = returning = None
            if view.profile_switch:
                switch = self._switches.match(stored, recovering=True)
                if switch is None:
                    return replace(view, state=RecoveryState.CONFLICT)
                returning = ProfileReturn(self._switches, switch)
            journal, plan = _resume(
                stored, self._storage, self._journals, record.operation_id,
                record.journal_revision, recover_files=True, profile_switch=switch is not None,
            )
        except DraftJournalBusy:
            return replace(view, state=RecoveryState.BUSY)
        except Exception:
            return replace(view, state=RecoveryState.EVIDENCE)

        def revision() -> FileStepFailure | None:
            if _session(reader, record) is None:
                return FileStepFailure.CONFLICT
            return None

        def guard() -> _Verify:
            return self._profile_guard(switch)

        def current(*, final: bool = False) -> bool:
            profile = (guard, dependencies if final else returning.ready) if returning else None
            return (self._ready() is True
                    and (switch is None or self._files.profile_files_private(switch.private_parts, plan.backup) is True)
                    and (returning is None or returning.ready())
                    and _check_current_files(self._files, journal, plan, self._storage, revision, profile))

        if not current():
            return replace(view, state=RecoveryState.CONFLICT)
        assets = self._check_original(stored)
        if assets is None or assets() is not True:
            return replace(view, state=RecoveryState.CHECK_FAILED)
        if not current():
            return replace(view, state=RecoveryState.CONFLICT)
        parts = sorted(plan.original.sources[BaselineSource.XRAY_CONFIGS])
        positions = {name: index for index, name in enumerate(parts)}
        diff = DraftDiffView(tuple(
            DiffEntry(BaselineSource.XRAY_CONFIGS, "part" if switch else "representation",
                      DiffOperation.CHANGED, positions[item.target.part])
            for item in reversed(plan.files[:view.applied - view.returned])
        ))
        preview = RecoveryPreview(replace(view, state=RecoveryState.READY), diff, record.operation_id,
                                  record.draft_revision, record.journal_revision, switch is not None)
        if confirmed is None:
            return preview
        if preview != confirmed:
            return replace(view, state=RecoveryState.STALE)

        def dependencies() -> bool:
            return (self._ready() is True
                    and (switch is None or self._files.profile_files_private(switch.private_parts, plan.backup) is True)
                    and assets() is True and (returning is None or returning.ready()))

        def restored() -> bool:
            return (dependencies() and compare_baseline(self._files, stored.session.baseline) is None
                    and revision() is None and (returning is None or (returning.verify() and dependencies())))

        verify_return = _compensate_draft(
            stored, plan.backup, journal, self._files, self._storage, revision, None, None, None,
            verify_restored=restored, saved_plan=plan, check_dependencies=dependencies,
            restore_profile=returning.restore if returning else None, profile_guard=guard if returning else None,
        )
        if verify_return is None:
            journal.persist(DraftJournalStatus.RECOVERY_REQUIRED)
            return self._unconfirmed(record)
        # Предварительный итог не разрешает новое применение. При отказе
        # после его записи следующий вход допускает только повторную сверку.
        status = DraftJournalStatus.COMPENSATED
        if not journal.pending_check and not journal.persist(status, pending_check=True):
            return self._unconfirmed(record)
        if not restored() or not current(final=True):
            return self._unconfirmed(record)
        # За время закрепления итога в обход блокировки могли заменить
        # возвращённый файл или удалить копию. Не трогать чужую версию
        # журнала даже при попытке зафиксировать поздний отказ.
        def confirmed_return() -> bool:
            return self._journals.is_clear() is True and restored() and current(final=True)

        if journal.finish(status, confirmed_return) is not DraftJournalStatus.COMPENSATED:
            return self._unconfirmed(record)
        return RecoveryView(RecoveryState.RESTORED, view.applied, view.applied, DraftStage.VERIFY, True)
