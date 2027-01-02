"""Журналируемое применение файлов, native-настроек и состояния процесса."""

from collections.abc import Callable
from dataclasses import replace

from keenvpn.application.contract import Conflict, ConflictSubject, ErrorCategory, ErrorDetail, invalid_command
from keenvpn.application.draft_apply import DraftApplyRecheck, run_draft_apply_with_backup_recheck
from keenvpn.application.draft_backup import (
    DRAFT_BACKUP_ERRORS, DraftBackupStorage, DraftProcessBackup, VerifiedDraftBackup,
)
from keenvpn.application.draft_file_apply import (
    DRAFT_FILE_ERRORS, DraftFileApplyRejection, FileStepFailure, PlannedFileChange, bind_draft_files,
    check_file_creations, plan_draft_files,
)
from keenvpn.application.draft_journal import (
    JOURNAL_PENDING, DraftFilePlanStep, DraftJournal, DraftJournalStatus, DraftJournalStorage, DraftStage, StageDirection,
)
from keenvpn.application.draft_journal_steps import (
    DraftJournalApplyResult, DraftJournalFileSource, DraftNativePort, DraftProcessPort, NativeChange,
    ProcessChange, ProcessSnapshot, ProcessState, _NATIVE_SOURCES, _Outcome, _Step, _check_directory,
    _check_pinned_state, _check_sources,
    _file_step, _native_step, _process_overlaps_xkeen_autostart, _process_record, _process_step, _run_step,
    _valid_process_change,
)
from keenvpn.application.draft_rollback import _compensate_draft
from keenvpn.application.draft_session import (
    DRAFT_CHANGED, DRAFT_GONE, DRAFT_MISMATCH, DRAFT_STORE_FAILED, INVALID_STORE_RESULT,
    draft_revision_token, store_error_detail,
)
from keenvpn.application.draft_watchdog import (
    WATCHDOG_UNAVAILABLE, AccessPrompt, ConfirmedDraftApply, DraftAccessWindow, DraftWatchdogPort,
    ProfileTransition, valid_timeout,
)
from keenvpn.application.ports import DraftApplyLock, DraftSessionStoreError, DraftStoreFailure
from keenvpn.application.profile_switch import SWITCH_BINDINGS, SWITCH_CONTROL, SWITCH_LIBRARY
from keenvpn.application.source_baseline import BASELINE_CHANGED, BASELINE_CHECK, BASELINE_UNAVAILABLE
from keenvpn.domain.draft_session import StoredDraftSession, valid_draft_id
from keenvpn.domain.draft_snapshot import PreparedSnapshot
from keenvpn.domain.manager_metadata import valid_metadata_revision
from keenvpn.domain.source_baseline import BaselineSource, SourceFingerprint


_NATIVE_UNAVAILABLE = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_native_apply_unavailable",
    "Для изменения native-настроек требуется проверенный адаптер записи и компенсации.",
)
_PROCESS_UNAVAILABLE = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_process_apply_unavailable",
    "Для изменения состояния службы и автозапуска требуется проверенный адаптер.",
)
_XKEEN_AUTOSTART_IN_INIT = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_process_autostart_in_init",
    "Автозапуск XKeen в init меняется через отдельный файловый шаг черновика.",
)
_PROCESS_CHANGED = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "draft_process_changed",
    "Не удалось подтвердить исходное состояние службы и автозапуска.",
)
_FILE_RESTORE_UNAVAILABLE = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "draft_file_restore_unavailable",
    "Не удалось подтвердить возможность восстановить владельца и права удаляемого файла.",
)
_SEQUENCE_REQUIRED = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_journal_sequence_required",
    "В журнале есть завершённые операции. Продолжить эту историю можно только с номером попытки.",
)
_PREFLIGHT_FAILED = ErrorDetail(
    ErrorCategory.SOURCE_FAILED, "draft_journal_preflight_failed",
    "Не удалось проверить возможность журналируемого применения.",
)


# Родитель и отдельный исполнитель используют один закрытый набор отказов.
# Допустимы номер ошибки и коды объектов и состояний конфликтов без строк портов.
GUARDED_APPLY_ERRORS = (
    JOURNAL_PENDING, WATCHDOG_UNAVAILABLE, DRAFT_CHANGED, DRAFT_GONE, DRAFT_MISMATCH, INVALID_STORE_RESULT,
    DRAFT_STORE_FAILED, ErrorDetail(ErrorCategory.INVALID_SOURCE_DATA, BASELINE_CHECK.code, BASELINE_CHECK.data_message),
    BASELINE_CHANGED, BASELINE_UNAVAILABLE, _NATIVE_UNAVAILABLE, _PROCESS_UNAVAILABLE, _XKEEN_AUTOSTART_IN_INIT,
    _PROCESS_CHANGED, _FILE_RESTORE_UNAVAILABLE, _SEQUENCE_REQUIRED, _PREFLIGHT_FAILED,
    *DRAFT_BACKUP_ERRORS, *DRAFT_FILE_ERRORS,
    *(store_error_detail(DraftSessionStoreError(failure)) for failure in DraftStoreFailure),
    SWITCH_BINDINGS, SWITCH_CONTROL, SWITCH_LIBRARY,
)


def _guarded_error(error: ErrorDetail, fallback: ErrorDetail) -> ErrorDetail:
    for known in GUARDED_APPLY_ERRORS:
        if error is known:
            return known
    # Конфликт чтения без подтверждённых подробностей не означает исчезновения
    # или изменения сессии. Берём общий текст хранилища для этого кода.
    for known in reversed(GUARDED_APPLY_ERRORS):
        if error.category is known.category and error.code == known.code:
            if not error.conflicts:
                return known
            # По одной записи на объект, включая неизвестный источник.
            # Заново проверить каждое поле и уникальность объектов.
            if (type(error.conflicts) is not tuple or len(error.conflicts) > len(ConflictSubject) + len(BaselineSource)
                    or any(type(item) is not Conflict for item in error.conflicts)):
                return fallback
            try:
                return replace(known, conflicts=tuple(replace(item) for item in error.conflicts))
            except TypeError:
                return fallback
    return fallback


def _execute(
    journal: DraftJournal, steps: list[_Step], check_backup: Callable[[], FileStepFailure | None],
    check_process: Callable[[], FileStepFailure | None], check_draft: Callable[[], FileStepFailure | None],
    window: DraftAccessWindow | None,
) -> DraftJournalStatus | None:
    """Выполнить прямые шаги. None означает, что требуется компенсация."""
    if not journal.persist():
        return DraftJournalStatus.REJECTED
    completed = False
    cleanup_failed = False

    def check_window() -> FileStepFailure | None:
        return FileStepFailure.CONFLICT if window is not None and not window.pending() else None

    def check_first_write() -> FileStepFailure | None:
        return check_window() or check_backup() or check_process() or check_draft()

    def check_next_step() -> FileStepFailure | None:
        return check_window() or check_process() or check_window()

    for index, step in enumerate(steps):
        # Отдельно проверить границу до записи намерения и после неё.
        # У возврата и повторной сверки уже принятого ответа срока нет.
        if index and check_window() is not None:
            break
        check = check_first_write if index == 0 else check_next_step
        outcome = _run_step(journal, step, StageDirection.APPLY, check=check)
        if outcome is None:
            return DraftJournalStatus.RECOVERY_REQUIRED if completed else DraftJournalStatus.REJECTED
        if outcome.failure is None and step.stage in (DraftStage.FILE, DraftStage.NATIVE, DraftStage.PROCESS):
            completed = True
        if outcome.failure is FileStepFailure.UNCONFIRMED:
            return DraftJournalStatus.RECOVERY_REQUIRED
        cleanup_failed = outcome.cleanup_failed
        if journal.failed:
            return DraftJournalStatus.RECOVERY_REQUIRED if completed or cleanup_failed else DraftJournalStatus.REJECTED
        if outcome.failure is not None or cleanup_failed:
            break
    else:
        return DraftJournalStatus.APPLIED

    if not completed:
        return DraftJournalStatus.RECOVERY_REQUIRED if cleanup_failed else DraftJournalStatus.REJECTED
    return None


def run_guarded_draft_apply(
    watchdog: DraftWatchdogPort, command: ConfirmedDraftApply, lock: DraftApplyLock, files: DraftJournalFileSource,
    storage: DraftBackupStorage, journal_storage: DraftJournalStorage, *,
    check_candidate: Callable[[StoredDraftSession], ErrorDetail | None],
    verify: Callable[[], bool], verify_restored: Callable[[], bool], confirm_access: AccessPrompt,
    native: DraftNativePort | None = None, process: DraftProcessPort | None = None,
    check_before_publication: Callable[[], FileStepFailure | None] | None = None,
    transition: ProfileTransition | None = None,
) -> DraftJournalStatus | ErrorDetail:
    """Применить согласованный diff в отдельном процессе с ограниченным сроком ответа.

    Внутренний контракт для доверенной сборки. Проверки кандидата (включая
    установленный Xray), нового и исходного режима обязательны. Порты не
    зависят от дескрипторов интерфейса и ограничивают время своих операций.
    """
    if (type(command) is not ConfirmedDraftApply or not valid_draft_id(command.draft_id)
            or not valid_metadata_revision(command.revision)
            or not valid_timeout(command.timeout_seconds)
            or (command.sequence is not None and (type(command.sequence) is not int or command.sequence < 1))
            or (command.sequence is None) != (transition is None)
            or (transition is not None and (type(transition) is not ProfileTransition
                or command.process_change is not None or check_before_publication is None))
            or not all(map(callable, (check_candidate, verify, verify_restored, confirm_access)))
            or (command.process_change is not None and not _valid_process_change(command.process_change))):
        return invalid_command()

    def checked(stored: StoredDraftSession) -> ErrorDetail | None:
        if stored.revision != command.revision:
            return DRAFT_CHANGED
        if stored.session.candidate is None or stored.session.candidate.has_unknown_source_changes():
            return _PREFLIGHT_FAILED
        try:
            error = check_candidate(stored)
        except Exception:
            return _PREFLIGHT_FAILED
        return error if error is None or type(error) is ErrorDetail else _PREFLIGHT_FAILED

    def apply(window: DraftAccessWindow) -> DraftJournalStatus | ErrorDetail:
        result = _run_draft_journal_apply(
            lock, files, command.draft_id, draft_revision_token(command.revision), storage, journal_storage,
            check_candidate=checked, verify=verify, verify_restored=verify_restored,
            check_before_publication=check_before_publication, native=native, process=process,
            process_change=command.process_change, requires_network_verification=True,
            window=window, timeout_seconds=command.timeout_seconds, transition=transition,
            next_session_sequence=journal_storage.next_sequence if transition is not None else None,
            expected_sequence=command.sequence,
        )
        if isinstance(result, ErrorDetail):
            return _guarded_error(result, _PREFLIGHT_FAILED)
        if result.lock_release_failed or result.journal_failed:
            return JOURNAL_PENDING
        return result.status

    try:
        if not callable(getattr(watchdog, "run", None)):
            return WATCHDOG_UNAVAILABLE
        result = watchdog.run(apply, confirm_access)
        # Порт мог потерять ответ уже после записи. Неизвестный итог требует
        # сверки, а текст ошибки самого порта также остаётся за границей приложения.
        if type(result) is ErrorDetail:
            return _guarded_error(result, JOURNAL_PENDING)
        return result if type(result) is DraftJournalStatus else JOURNAL_PENDING
    except Exception:
        return JOURNAL_PENDING


def _run_draft_journal_apply(
    lock: DraftApplyLock, files: DraftJournalFileSource, draft_id: object, expected_revision: object,
    storage: DraftBackupStorage, journal_storage: DraftJournalStorage, *, verify: Callable[[], bool],
    check_candidate: Callable[[StoredDraftSession], ErrorDetail | None],
    check_before_baseline: Callable[[], ErrorDetail | None] | None = None,
    check_before_publication: Callable[[], FileStepFailure | None] | None = None,
    next_session_sequence: Callable[[], int] | None = None, expected_sequence: int | None = None,
    native: DraftNativePort | None = None, process: DraftProcessPort | None = None,
    process_change: ProcessChange | None = None,
    requires_network_verification: bool = False, verify_restored: Callable[[], bool] | None = None,
    window: DraftAccessWindow | None = None, timeout_seconds: int | None = None,
    transition: ProfileTransition | None = None,
) -> DraftJournalApplyResult | DraftFileApplyRejection | ErrorDetail:
    """Внутренний исполнитель Prepare/ApplySavedDraft под общей блокировкой.

    verify выполняет только чтение и возвращает True после всех обязательных
    проверок живого поведения. Если операция требует сетевой проверки, вызывающий
    указывает requires_network_verification и передаёт отдельную verify_restored
    для проверки исходного режима после обратных изменений. Такая операция
    выполняется только со сторожем, до закрытия сессии и под тем же замком.
    Адаптеры изменяют только собственный ресурс.
    При подключённом next_session_sequence сессия точечной правки существующих
    частей Xray получает подтверждённый в меню номер expected_sequence
    и завершается после проверки записи и копии. Номер сверяется при
    подготовке плана под той же блокировкой до создания копии.
    При неопределённом исходе требуется отдельная сверка перед восстановлением.
    """
    if (
        not callable(verify) or not callable(check_candidate)
        or (next_session_sequence is None) != (expected_sequence is None)
        or (expected_sequence is not None and (type(expected_sequence) is not int or expected_sequence < 1))
        or (process_change is not None and not _valid_process_change(process_change))
        or type(requires_network_verification) is not bool
        or (verify_restored is not None and not callable(verify_restored))
        or (requires_network_verification and verify_restored is None)
    ):
        return invalid_command()

    if requires_network_verification:
        if (type(window) is not DraftAccessWindow or not valid_timeout(timeout_seconds)
                or (next_session_sequence is None) != (transition is None)
                or (transition is not None and type(transition) is not ProfileTransition)):
            return WATCHDOG_UNAVAILABLE
    elif window is not None or timeout_seconds is not None or transition is not None:
        return invalid_command()
    close_session = next_session_sequence is not None or window is not None

    plan: tuple[PlannedFileChange, ...] = ()
    diff_parts: tuple[int, ...] | None = None
    sequence: int | None = None
    native_plan: list[tuple[NativeChange, SourceFingerprint, SourceFingerprint]] = []
    process_before = None
    if process_change is not None:
        before = process_change.before
        process_before = DraftProcessBackup(before.state.running, before.state.autostart, before.revision)

    def check_unnumbered_history() -> ErrorDetail | None:
        if next_session_sequence is not None:
            return None
        try:
            number = journal_storage.next_sequence()
        except Exception:
            return JOURNAL_PENDING
        if type(number) is not int or number < 1:
            return JOURNAL_PENDING
        return None if number == 1 else _SEQUENCE_REQUIRED

    def before_baseline() -> ErrorDetail | None:
        # После прерывания опубликованные файлы уже отличаются от исходных.
        # Сначала исключить незавершённый возврат, пока его сессия ещё цела.
        if window is not None and (error := check_unnumbered_history()) is not None:
            return error
        return check_before_baseline() if check_before_baseline is not None else None

    def prepare(original: PreparedSnapshot, candidate: PreparedSnapshot) -> ErrorDetail | None:
        nonlocal plan, diff_parts, sequence
        error = check_unnumbered_history()
        if error is not None:
            return error
        try:
            prepared = plan_draft_files(original, candidate, files)
            if isinstance(prepared, ErrorDetail):
                return prepared
            plan = prepared
            if next_session_sequence is not None:
                xray = BaselineSource.XRAY_CONFIGS
                originals = original.sources[xray]
                if (not plan or originals is None or process_change is not None
                        or any(change.target.source is not xray or change.before is None or change.content is None
                               for change in plan)
                        or any(original.sources[source] != candidate.sources[source]
                               for source in BaselineSource if source is not xray)):
                    return _PREFLIGHT_FAILED
                positions = {part: index for index, part in enumerate(sorted(originals))}
                diff_parts = tuple(positions[change.target.part] for change in plan)
                sequence = next_session_sequence()
                if type(sequence) is not int or sequence < 1:
                    return _PREFLIGHT_FAILED
                if sequence != expected_sequence:
                    return DRAFT_CHANGED
            for source in _NATIVE_SOURCES:
                before, after = original.sources[source], candidate.sources[source]
                if before != after:
                    change = NativeChange(source, before, after)
                    if native is None or native.supports(change) is not True:
                        return _NATIVE_UNAVAILABLE
                    native_plan.append((change, original.current_fingerprint(source),
                                        candidate.current_fingerprint(source)))
            if process_change is not None:
                if _process_overlaps_xkeen_autostart(original, candidate, process_change):
                    return _XKEEN_AUTOSTART_IN_INIT
                sources = frozenset(source for source in BaselineSource
                                    if original.sources[source] != candidate.sources[source])
                if process is None or process.supports(process_change, sources) is not True:
                    return _PROCESS_UNAVAILABLE
                if process.read() != process_change.before:
                    return _PROCESS_CHANGED
        except Exception:
            return _PREFLIGHT_FAILED
        return None

    def apply(
        stored: StoredDraftSession, backup: VerifiedDraftBackup, recheck: DraftApplyRecheck,
    ) -> DraftJournalApplyResult | ErrorDetail:
        changes = bind_draft_files(plan, stored.revision, backup)
        if isinstance(changes, ErrorDetail):
            return changes
        try:
            if transition is not None and files.profile_files_private(transition.private_parts, backup) is not True:
                return _PREFLIGHT_FAILED
            if _check_directory(files, backup) is not None:
                return _PREFLIGHT_FAILED
            error = check_file_creations(changes, files, include_restores=True)
            if error is not None:
                return error
            for change in changes:
                if change.content is None and (
                    change.original_metadata is None
                    or not files.supports_file_restore_metadata(change.target, change.original_metadata)
                ):
                    return _FILE_RESTORE_UNAVAILABLE
            if process_change is not None and process.read() != process_change.before:
                return _PROCESS_CHANGED
        except Exception:
            return _PREFLIGHT_FAILED

        expected = {source: stored.session.baseline.fingerprint(source) for source in BaselineSource}
        publications = {}
        observed = [] if process_change is None else [process_change.before]

        def check_backup() -> FileStepFailure | None:
            try:
                confirmed = storage.confirm(backup.backup_id, backup.sha256)
            except Exception:
                return FileStepFailure.READ_FAILED
            return None if confirmed is None else FileStepFailure.READ_FAILED

        def check_process() -> FileStepFailure | None:
            if not observed:
                return None
            try:
                current = process.read()
            except Exception:
                return FileStepFailure.READ_FAILED
            return None if current == observed[-1] else FileStepFailure.CONFLICT

        def draft_failure(error: ErrorDetail | None) -> FileStepFailure | None:
            if error is None:
                return None
            return FileStepFailure.CONFLICT if error.conflicts else FileStepFailure.READ_FAILED

        def check_draft() -> FileStepFailure | None:
            return draft_failure(recheck.sources())

        def check_revision() -> FileStepFailure | None:
            return draft_failure(recheck.revision())

        def check_close() -> FileStepFailure | None:
            return draft_failure(recheck.check_close()) if close_session else None

        def check_evidence() -> FileStepFailure | None:
            return check_backup() or journal.check_current()

        def check_before_write() -> FileStepFailure | None:
            def dependencies() -> bool:
                return check_before_publication() is None

            failure = check_revision() or _check_pinned_state(
                storage, backup, journal, check_sources, check_process, check_revision,
                profile=(transition.guard, dependencies) if transition is not None else None,
            )
            if failure is None and window is not None and not window.pending():
                return FileStepFailure.CONFLICT
            return failure

        def check_initial_state() -> FileStepFailure | None:
            return (check_evidence() or check_draft()
                    or _check_directory(files, backup) or check_close())

        def check_later_write() -> FileStepFailure | None:
            return check_evidence() or check_close() or check_sources()

        # Номер ссылается на отсортированные ключи parts в проверенной копии.
        xray_parts = sorted(part for source, part, _ in backup.files
                            if source is BaselineSource.XRAY_CONFIGS and part is not None)
        part_indices = {part: index for index, part in enumerate(xray_parts)}
        steps = [
            _file_step(
                files, change, item.before, expected, publications, check_process,
                part_index=None if change.target.part is None else part_indices[change.target.part],
                check_before_publication=check_before_publication,
                check_apply_state=check_initial_state if index == 0 else check_later_write,
                check_revision=check_before_write,
            )
            for index, (item, change) in enumerate(zip(plan, changes, strict=True))
        ]
        for change, before, after in native_plan:
            steps.append(_native_step(
                native, change, before, after, files, expected, check_process,
                check_initial_state=check_initial_state if not steps else check_later_write,
                check_initial_revision=check_before_write,
            ))

        def check_sources() -> FileStepFailure | None:
            return _check_sources(files, expected, publications, backup)

        if process_change is not None:
            def check_prepared() -> FileStepFailure | None:
                return check_evidence() or check_sources() or check_process() or check_revision() or check_close()

            steps.append(_process_step(process, process_change, observed, check_prepared, check_before_write))

        if transition is not None:
            def activate() -> _Outcome:
                # Последним перед командой проверяем срок и связь, в том числе
                # после повторного чтения привязок и состояния контроллера.
                def recheck() -> bool:
                    return check_before_publication() is None and check_before_write() is None

                return _Outcome(None if transition.activate(recheck) is True else FileStepFailure.CONFLICT)

            steps.append(_Step(DraftStage.PROFILE, activate))

        def verify_applied() -> _Outcome:
            if verify() is not True or (window is not None and not window.pending()):
                return _Outcome(FileStepFailure.CONFLICT)
            failure = check_sources()
            if failure is not None:
                return _Outcome(failure)
            return _Outcome(check_process())

        steps.append(_Step(DraftStage.VERIFY, verify_applied))

        closed = False

        def check_applied_and_backup() -> FileStepFailure | None:
            return _check_pinned_state(
                storage, backup, journal, check_sources, check_process,
                check_revision if not closed and (sequence is None or window is not None) else None,
                profile=(transition.guard, transition.check_applied) if transition else None,
            )

        steps.append(_Step(DraftStage.VERIFY_BACKUP, lambda: _Outcome(check_applied_and_backup())))
        if window is not None:
            def confirm_access() -> _Outcome:
                if check_applied_and_backup() is not None or not window.confirm():
                    return _Outcome(FileStepFailure.CONFLICT)
                if verify() is not True:
                    return _Outcome(FileStepFailure.CONFLICT)
                return _Outcome(check_close() or check_applied_and_backup())

            steps.append(_Step(DraftStage.CONFIRM_ACCESS, confirm_access))
        file_plan = tuple(
            DraftFilePlanStep(step.source, step.part_index, step.before_sha256, step.after_sha256)
            for step in steps if step.stage is DraftStage.FILE
        )
        journal = DraftJournal(
            journal_storage, stored.session.draft_id, backup,
            _process_record(process_change, process_before), file_plan=file_plan, diff_parts=diff_parts,
            sequence=sequence, profile_switch=transition is not None,
        )

        error = check_unnumbered_history()
        if error is not None:
            return error
        if transition is not None and transition.ready() is not True:
            return _PREFLIGHT_FAILED
        if window is not None and not window.arm(backup.backup_id, timeout_seconds):
            return WATCHDOG_UNAVAILABLE
        status = _execute(journal, steps, check_backup, check_process, check_draft, window)
        if status is DraftJournalStatus.APPLIED and close_session:
            def close_draft() -> _Outcome:
                nonlocal closed
                recheck.close_applied_draft()
                closed = True
                return _Outcome(check_applied_and_backup())

            outcome = _run_step(
                journal, _Step(DraftStage.CLOSE_DRAFT, close_draft), StageDirection.APPLY,
                check=check_applied_and_backup,
            )
            if outcome is None or outcome.failure is not None or journal.failed:
                status = DraftJournalStatus.RECOVERY_REQUIRED
        if status is DraftJournalStatus.APPLIED and check_applied_and_backup() is not None:
            status = DraftJournalStatus.RECOVERY_REQUIRED
        if status is None:
            verify_return = _compensate_draft(
                stored, backup, journal, files, storage, check_revision, native, process, process_change,
                verify_restored=verify_restored,
                restore_profile=transition.restore if transition is not None else None,
                check_dependencies=transition.check_restore if transition is not None else None,
                profile_guard=transition.guard if transition is not None else None,
            )
            status = journal.finish(DraftJournalStatus.COMPENSATED, verify_return)
        else:
            status = journal.finish(status, lambda: (
                (transition is None or verify() is True) and check_applied_and_backup() is None
            ))
        return DraftJournalApplyResult(backup, status, tuple(journal.events), journal.confirmed_events, journal.failed)

    def lock_release_failed(result: DraftJournalApplyResult | ErrorDetail) -> DraftJournalApplyResult | DraftFileApplyRejection:
        if isinstance(result, ErrorDetail):
            return DraftFileApplyRejection(result)
        return replace(result, lock_release_failed=True)

    return run_draft_apply_with_backup_recheck(
        lock, files, draft_id, expected_revision, files, storage, apply,
        check_before_baseline=before_baseline,
        check_current=check_candidate, check_prepared=prepare, process_before=process_before,
        check_draft_close=close_session,
        on_lock_release_error=lock_release_failed,
    )
