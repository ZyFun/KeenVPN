"""Адресный возврат подтверждённых шагов одной попытки под блокировкой применения."""

from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass, replace

from keenvpn.application.contract import ConflictState, ErrorDetail, invalid_command
from keenvpn.application.draft_apply_scope import check_file_apply_scope
from keenvpn.application.draft_backup import (
    DraftBackupStorage, DraftProcessBackup, VerifiedDraftBackup, read_rollback_backup,
)
from keenvpn.application.draft_file_apply import (
    DraftFileApplyRejection, DraftFileChange, FileStepFailure, PlannedFileChange,
    bind_draft_files, check_file_creations, check_file_target, draft_file_changes, fingerprint_after_file,
)
from keenvpn.application.draft_journal import (
    JOURNAL_PENDING, DraftFilePlanStep, DraftJournal, DraftJournalStatus, DraftJournalStorage,
    DraftStage, DraftStageEvent, PublicationHistory, StageDirection,
)
from keenvpn.application.draft_journal_steps import (
    DraftJournalApplyResult, DraftJournalFileSource, DraftNativePort, DraftProcessPort, NativeChange,
    ProcessChange, ProcessSnapshot, ProcessState, ProfileGuard, _NATIVE_SOURCES, _Outcome, _Step, _check_pinned_state, _check_sources,
    _file_step, _native_step, _process_overlaps_xkeen_autostart, _process_record, _process_step, _run_step,
    _valid_process_change, _valid_snapshot,
)
from keenvpn.application.draft_session import read_stored_draft, store_error_detail
from keenvpn.application.draft_watchdog import ChangeProfile
from keenvpn.application.ports import DraftApplyLock
from keenvpn.application.source_baseline import compare_baseline
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.draft_session import StoredDraftSession, valid_draft_id
from keenvpn.domain.draft_snapshot import PreparedSnapshot, prepare_snapshot
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.source_baseline import BaselineSource


@dataclass(frozen=True, slots=True, repr=False)
class _Plan:
    original: PreparedSnapshot
    candidate: PreparedSnapshot
    files: tuple[PlannedFileChange, ...]
    changes: tuple[DraftFileChange, ...]
    process: ProcessChange | None
    backup: VerifiedDraftBackup


def _plan(
    stored: StoredDraftSession, storage: DraftBackupStorage,
    operation_id: str, digest: str, change: ProcessChange | None,
) -> _Plan:
    state = stored.session.candidate
    original = prepare_snapshot(state.original, require_sorted_parts=True)
    candidate = prepare_snapshot(state.snapshot, require_sorted_parts=True)
    if original is None or candidate is None or compare_baseline(original, stored.session.baseline) is not None:
        raise ValueError("Нет полного исходного снимка.")
    before = None
    if change is not None:
        if not _valid_process_change(change) or _process_overlaps_xkeen_autostart(original, candidate, change):
            raise ValueError("Не подтверждён способ возврата автозапуска.")
        initial = change.before
        before = DraftProcessBackup(initial.state.running, initial.state.autostart, initial.revision)
    planned = draft_file_changes(original, candidate)
    if isinstance(planned, ErrorDetail):
        raise ValueError("Файловый план не поддерживается.")
    backup = read_rollback_backup(stored, original, candidate, storage, operation_id, digest, before)
    changes = bind_draft_files(planned, stored.revision, backup)
    if isinstance(changes, ErrorDetail):
        raise ValueError("План и копия расходятся.")
    return _Plan(original, candidate, planned, changes, change, backup)


def _read_process(record: dict | None) -> ProcessChange | None:
    if record is None:
        return None
    before = DraftProcessBackup(**record["before"])
    snapshot = ProcessSnapshot(ProcessState(before.running, before.autostart), before.revision)
    return ProcessChange(snapshot, ProcessState(**record["after"]), record["reload"])


def _validate_publications(journal: DraftJournal, plan: _Plan) -> None:
    """Сначала сверить подтверждения с планом и копией, не меняя журнал."""
    history = PublicationHistory()
    forward_index = 0
    for event in journal.events[1::2]:
        if event.stage is not DraftStage.FILE or event.failure is not None:
            continue
        if event.direction is StageDirection.COMPENSATE:
            # Дозапись допускается только для нумерованной правки существующих частей.
            change = replace(plan.changes[event.part_index], content=plan.files[event.part_index].before)
        else:
            change = plan.changes[forward_index]
            forward_index += 1
        published = event.publication
        if not history.accept(event.source, event.part_index, published.parent_identity, published.version):
            raise ValueError("Версии опубликованных файлов противоречат друг другу.")
        if change.content is None:
            continue
        if published.version[4] != len(change.content):
            raise ValueError("Размер публикации расходится с кандидатом.")
        if change.original_metadata is not None:
            if published.metadata != change.original_metadata:
                raise ValueError("Метаданные публикации расходятся с копией.")
        elif published.metadata.mode != 0o600:
            raise ValueError("Неверный режим нового файла.")


def _resume(
    stored: StoredDraftSession, storage: DraftBackupStorage,
    journals: DraftJournalStorage, operation_id: str, revision: str, *, recover_files: bool = False,
    profile_switch: bool = False,
) -> tuple[DraftJournal, _Plan]:
    content = journals.read_pending(operation_id, revision)
    if type(content) is not bytes or metadata_revision(content) != revision:
        raise ValueError("Журнал изменился.")
    document = parse_strict_json_object(content.decode("ascii"), comments=False)
    change = _read_process(document["process"])
    plan = _plan(stored, storage, operation_id, document["backup_sha256"], change)
    # Индексы журнала относятся к изменённым частям. Для diff нужны позиции во всём каталоге.
    names = sorted(item.target.part for item in plan.files if item.target.part is not None)
    positions = {name: index for index, name in enumerate(names)}
    intents = []
    file_plan = []
    for item in plan.files:
        source = item.target.source
        part = positions.get(item.target.part)
        before = None if item.before is None else metadata_revision(item.before)
        after = None if item.content is None else metadata_revision(item.content)
        file_plan.append(DraftFilePlanStep(source, part, before, after))
        intents.append(DraftStageEvent(DraftStage.FILE, StageDirection.APPLY, source, part, "started",
                                       before_sha256=before, after_sha256=after))
    for source in _NATIVE_SOURCES:
        if plan.original.sources[source] != plan.candidate.sources[source]:
            intents.append(DraftStageEvent(
                DraftStage.NATIVE, StageDirection.APPLY, source, None, "started",
                before_sha256=plan.original.current_fingerprint(source).sha256,
                after_sha256=plan.candidate.current_fingerprint(source).sha256,
            ))
    process_record = None
    if change is not None:
        before = change.before
        process_record = _process_record(change, DraftProcessBackup(
            before.state.running, before.state.autostart, before.revision,
        ))
        intents.append(DraftStageEvent(DraftStage.PROCESS, StageDirection.APPLY, None, None, "started"))
    if not intents:
        raise ValueError("Нет изменяемых ресурсов.")
    if ("profile_switch" in document) != profile_switch or (profile_switch and (
            not recover_files or document["profile_switch"] is not True)):
        raise ValueError("Возврат профиля требует проверенного контроллера.")
    sequence = document["sequence"]
    diff_parts = None
    if sequence is not None:
        xray = BaselineSource.XRAY_CONFIGS
        if (type(sequence) is not int or sequence < 1 or len(names) != len(intents)
                or (not profile_switch and check_file_apply_scope(stored.session.candidate) is not None)
                or (profile_switch and any(item.before is None or item.content is None for item in plan.files))):
            raise ValueError("Попытка не соответствует файловому режиму.")
        indices = {name: index for index, name in enumerate(sorted(plan.original.sources[xray]))}
        diff_parts = tuple(indices[name] for name in names)
    # Прямые шаги контроллера проверяются даже при возврате из нового входа.
    if profile_switch:
        intents.append(DraftStageEvent(DraftStage.PROFILE, StageDirection.APPLY, None, None, "started"))
    checks = (DraftStage.VERIFY, DraftStage.VERIFY_BACKUP)
    if sequence is None or profile_switch:
        checks += (DraftStage.CONFIRM_ACCESS,)
    for stage in checks:
        intents.append(DraftStageEvent(stage, StageDirection.APPLY, None, None, "started"))
    journal = DraftJournal(
        journals, stored.session.draft_id, plan.backup, process_record,
        file_plan=tuple(file_plan), diff_parts=diff_parts, sequence=sequence,
        receipt_required="receipt_required" in document, profile_switch=profile_switch,
    )
    journal.resume_forward(
        content, document["events"], intents, recover_files=recover_files,
        pending_check=recover_files and document.get("pending_check") is True,
    )
    _validate_publications(journal, plan)
    return journal, plan


def _compensate_draft(
    stored: StoredDraftSession, backup: VerifiedDraftBackup, journal: DraftJournal, files: DraftJournalFileSource,
    storage: DraftBackupStorage, check_revision: Callable[[], FileStepFailure | None],
    native: DraftNativePort | None, process: DraftProcessPort | None, process_change: ProcessChange | None,
    *, verify_restored: Callable[[], bool] | None, saved_plan: _Plan | None = None,
    restore_profile: ChangeProfile | None = None,
    check_dependencies: Callable[[], bool] | None = None, profile_guard: ProfileGuard | None = None,
) -> Callable[[], bool] | None:
    """Вернуть подтверждённые шаги и предоставить сверку результата под той же блокировкой.

    При незавершённом возврате вернуть None. После успеха сверять именно
    публикации и ревизию процесса, полученные при этом возврате.
    """
    forward = [event for event in journal.events[1::2] if event.direction is StageDirection.APPLY]
    completed = [event for event in forward if event.failure is None]
    returning = [event for event in journal.events if event.direction is StageDirection.COMPENSATE]
    returned = returning[1::2]
    restored = {event.part_index: event.publication for event in returned if event.stage is DraftStage.FILE}
    expected = {source: stored.session.baseline.fingerprint(source) for source in BaselineSource}
    publications = {}
    observed = [] if process_change is None else [process_change.before]
    reverse = []

    def check_evidence() -> FileStepFailure | None:
        try:
            if storage.confirm(backup.backup_id, backup.sha256) is not None:
                return FileStepFailure.READ_FAILED
        except Exception:
            return FileStepFailure.READ_FAILED
        return journal.check_current()

    def check_process() -> FileStepFailure | None:
        if not observed:
            return None
        current = process.read()
        if not _valid_snapshot(current) or current != observed[-1]:
            return FileStepFailure.CONFLICT
        return None

    def check_sources() -> FileStepFailure | None:
        return _check_sources(files, expected, publications, backup)

    def check_live_sources() -> FileStepFailure | None:
        # Длительное чтение геобаз должно предшествовать проверке соседних
        # частей, пока версии журнала и копии закреплены.
        if check_dependencies is not None and check_dependencies() is not True:
            return FileStepFailure.CONFLICT
        return check_sources()

    def check_before_write() -> FileStepFailure | None:
        if restore_profile is not None and (profile_guard is None or check_dependencies is None):
            return FileStepFailure.CONFLICT
        profile = (profile_guard, check_dependencies) if restore_profile is not None else None
        return _check_pinned_state(storage, backup, journal, check_live_sources, check_process, check_revision,
                                   profile=profile)

    def check_prepared() -> FileStepFailure | None:
        return check_evidence() or check_sources() or check_process() or check_revision()

    def check_state() -> FileStepFailure | None:
        return check_evidence() or check_sources() or check_before_write()

    def prepare() -> _Outcome:
        plan = saved_plan or _plan(stored, storage, backup.backup_id, backup.sha256, process_change)
        if plan.backup != backup:
            return _Outcome(FileStepFailure.CONFLICT)
        process_step = None
        restored_files = []
        for index, event in enumerate(completed):
            if event.stage is DraftStage.FILE:
                item, change = plan.files[index], plan.changes[index]
                target = item.target
                published = event.publication
                if event.part_index in restored:
                    publications[target] = restored[event.part_index]
                    continue
                if check_file_target(files, target, item.before) is not None:
                    return _Outcome(FileStepFailure.READ_FAILED)
                if (item.before is not None and item.content is not None
                        and published.metadata != change.original_metadata):
                    return _Outcome(FileStepFailure.CONFLICT)
                expected[target.source] = fingerprint_after_file(expected[target.source], change)
                publications[target] = published
                undo = DraftFileChange(
                    target, item.before, published.metadata, restore_metadata=change.original_metadata,
                    expected_version=published.version, expected_parent=published.parent_identity,
                    expected_directory_metadata=change.expected_directory_metadata,
                )
                restored_files.append(undo)
                reverse.append(_file_step(
                    files, undo, item.content, expected, publications, check_process, part_index=event.part_index,
                    check_apply_state=check_state, check_revision=check_before_write,
                ))
            elif event.stage is DraftStage.NATIVE:
                source = event.source
                undo = NativeChange(source, plan.candidate.sources[source], plan.original.sources[source])
                if native is None or native.supports(undo) is not True:
                    return _Outcome(FileStepFailure.READ_FAILED)
                expected[source] = plan.candidate.current_fingerprint(source)
                reverse.append(_native_step(
                    native, undo, expected[source], plan.original.current_fingerprint(source), files, expected,
                    check_process, check_initial_state=check_state, check_initial_revision=check_before_write,
                ))
            elif event.stage is DraftStage.PROCESS:
                current = ProcessSnapshot(process_change.after, event.process_revision)
                observed.append(current)
                undo = ProcessChange(current, process_change.before.state, process_change.reload)
                sources = frozenset(source for source in BaselineSource
                                    if plan.original.sources[source] != plan.candidate.sources[source])
                if process is None or process.supports(undo, sources) is not True:
                    return _Outcome(FileStepFailure.READ_FAILED)
                process_step = _process_step(process, undo, observed, check_prepared, check_before_write)
        # Пробы переименования и владельца сами создают временные файлы.
        failure = check_state()
        if failure is not None:
            return _Outcome(failure)
        if check_file_creations(tuple(restored_files), files) is not None:
            return _Outcome(FileStepFailure.READ_FAILED)
        for item in restored_files:
            if item.original_metadata is None and not files.supports_file_restore_metadata(
                item.target, item.restore_metadata,
            ):
                return _Outcome(FileStepFailure.READ_FAILED)
        reverse.reverse()
        if process_step is not None:
            # Запущенную этой попыткой службу остановить до возврата данных.
            # Работавшая служба загружает старые данные только после их возврата.
            reverse.insert(len(reverse) if process_change.before.state.running else 0, process_step)
        return _Outcome(check_state())

    if returned:
        try:
            checked = prepare()
        except Exception:
            return None
    else:
        checked = _run_step(journal, _Step(DraftStage.VERIFY, prepare), StageDirection.COMPENSATE)
    if checked is None or journal.failed or checked.failure is not None or not (reverse or restored):
        return None
    # Не повторять уже подтверждённые шаги проверки. После перезапуска
    # дополнительно проверить фактический результат перед терминальной записью.
    final_started = any(event.stage is DraftStage.VERIFY for event in returning[2:])
    route_checked = any(event.stage is DraftStage.VERIFY_RESTORED_ROUTE for event in returned)
    if restore_profile is not None and not any(event.stage is DraftStage.PROFILE for event in returned):
        def restore() -> _Outcome:
            ok = restore_profile(lambda: check_before_write() is None)
            return _Outcome(None if ok is True else FileStepFailure.CONFLICT)

        reverse.append(_Step(DraftStage.PROFILE, restore))
    if verify_restored is not None and not (route_checked or final_started):
        def verify_route() -> _Outcome:
            return _Outcome(None if verify_restored() is True else FileStepFailure.CONFLICT)

        reverse.append(_Step(DraftStage.VERIFY_RESTORED_ROUTE, verify_route))
    if not any(event.stage is DraftStage.VERIFY for event in returned[1:]):
        reverse.append(_Step(DraftStage.VERIFY, lambda: _Outcome(check_state())))
    for step in reverse:
        check = None if step.stage is DraftStage.VERIFY else check_state
        outcome = _run_step(journal, step, StageDirection.COMPENSATE, check=check)
        if outcome is None or journal.failed or outcome.failure is not None or outcome.cleanup_failed:
            return None
    # Во время закрепления результата последней проверки состояние могло измениться.
    try:
        if (route_checked or final_started) and verify_restored is not None and verify_restored() is not True:
            return None
        if any(event.cleanup_failed for event in forward) or check_state() is not None:
            return None
    except Exception:
        return None
    return lambda: (restore_profile is None or verify_restored() is True) and check_before_write() is None


def rollback_draft(
    lock: DraftApplyLock, files: DraftJournalFileSource, storage: DraftBackupStorage, journals: DraftJournalStorage,
    *, operation_id: str, expected_revision: str, expected_journal_revision: str, verify_restored: Callable[[], bool],
    native: DraftNativePort | None = None, process: DraftProcessPort | None = None,
) -> DraftJournalApplyResult | DraftFileApplyRejection | ErrorDetail:
    """Вернуть известную попытку по отдельно подтверждённым полным ревизиям.

    Доверенный вызывающий выбирает попытку и проверку исходного режима.
    Обнаружение операций и определение результата незавершённых шагов сюда не входят.
    """
    if (not valid_draft_id(operation_id) or not valid_metadata_revision(expected_revision)
            or not valid_metadata_revision(expected_journal_revision) or not callable(verify_restored)):
        return invalid_command()
    with ExitStack() as stack:
        try:
            reader = stack.enter_context(lock.lock_for_apply())
        except Exception as error:
            return store_error_detail(error, ConflictState.PRESENT)

        def rollback_locked() -> DraftJournalApplyResult | ErrorDetail:
            stored = read_stored_draft(reader) if reader is not None else None
            if not isinstance(stored, StoredDraftSession) or stored.revision != expected_revision:
                return JOURNAL_PENDING

            def check_revision() -> FileStepFailure | None:
                current = read_stored_draft(reader)
                if not isinstance(current, StoredDraftSession) or current.revision != expected_revision:
                    return FileStepFailure.CONFLICT
                return None

            try:
                journal, plan = _resume(stored, storage, journals, operation_id, expected_journal_revision)
            except Exception:
                return JOURNAL_PENDING
            verify_return = _compensate_draft(
                stored, plan.backup, journal, files, storage, check_revision, native, process, plan.process,
                verify_restored=verify_restored, saved_plan=plan,
            )
            status = journal.finish(DraftJournalStatus.COMPENSATED, verify_return)
            return DraftJournalApplyResult(
                plan.backup, status, tuple(journal.events), journal.confirmed_events, journal.failed,
            )

        result = rollback_locked()
        try:
            stack.close()
        except Exception:
            if isinstance(result, ErrorDetail):
                return DraftFileApplyRejection(result)
            return replace(result, lock_release_failed=True)
        return result
