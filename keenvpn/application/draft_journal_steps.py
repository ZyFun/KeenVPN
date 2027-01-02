"""Исполнение и подтверждение одного шага применения или возврата."""

from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Protocol

from keenvpn.application.draft_backup import DraftBackupStorage, DraftProcessBackup, FileMetadata, VerifiedDraftBackup
from keenvpn.application.draft_file_apply import (
    DraftConfigFileSource, DraftFileChange, DraftFileTarget, FilePublication, FileStepFailure, FileStepResult,
    check_file_source, fingerprint_after_file,
)
from keenvpn.application.draft_journal import DraftJournal, DraftJournalStatus, DraftStage, DraftStageEvent, StageDirection
from keenvpn.domain.draft_snapshot import PreparedSnapshot
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.source_baseline import BaselineSource, SourceFingerprint
from keenvpn.domain.xkeen_config import XKeenFlagStatus, parse_xkeen_init


@dataclass(frozen=True, slots=True, repr=False)
class NativeChange:
    """Полные канонические снимки одного ресурса для сверки границ правки."""

    source: BaselineSource
    before: bytes | None
    after: bytes | None


class DraftNativePort(Protocol):
    def supports(self, change: NativeChange) -> bool:
        """Проверить возможность точечной записи и компенсации без изменения ресурса."""
        ...

    def change(
        self, change: NativeChange, check_current: Callable[[], FileStepFailure | None],
    ) -> FileStepFailure | None:
        """Сверить before перед изменением и подтвердить after повторным чтением.

        После подготовки вызвать check_current непосредственно перед записью.
        При отказе проверки вернуть его без записи и сохранения.
        Менять и сохранять только разницу согласованного ресурса. None
        подтверждает запись, UNCONFIRMED означает возможное частичное
        выполнение. Остальные отказы гарантируют отсутствие изменений.
        """
        ...


type ProfileGuard = Callable[[], Callable[[], bool]]
type ProfileCheck = tuple[ProfileGuard, Callable[[], bool]]


class DraftJournalFileSource(DraftConfigFileSource, Protocol):
    def profile_source_guard(self) -> Callable[[], bool]:
        """Вернуть сверку версий всех локальных источников без повторного чтения содержимого."""
        ...

    def profile_files_private(self, parts: tuple[str, ...], backup: VerifiedDraftBackup | None = None) -> bool:
        """Сверить владельца и приватные права частей с параметрами VPN."""
        ...

    def check_xray_directory_metadata(self, expected: FileMetadata) -> FileStepFailure | None:
        """Сверить UID, GID и права каталога с проверенной копией."""
        ...

    def supports_file_restore_metadata(self, target: DraftFileTarget, metadata: FileMetadata) -> bool:
        """Проверить на целевой файловой системе без изменения активного файла."""
        ...

    def check_draft_file_publication(
        self, target: DraftFileTarget, expected: FilePublication,
    ) -> FileStepFailure | None:
        """Сверить подтверждённую версию или отсутствие файла без записи."""
        ...


@dataclass(frozen=True, slots=True)
class ProcessState:
    running: bool
    autostart: bool


@dataclass(frozen=True, slots=True, repr=False)
class ProcessSnapshot:
    state: ProcessState
    revision: str
    """SHA-256 ревизии управляемого состояния, различающей и перезапуски."""


@dataclass(frozen=True, slots=True, repr=False)
class ProcessChange:
    before: ProcessSnapshot
    after: ProcessState
    reload: bool = False


class DraftProcessPort(Protocol):
    def supports(self, change: ProcessChange, changed_sources: frozenset[BaselineSource]) -> bool:
        """Проверить оба перехода и гарантировать, что они не пишут управляемые источники.

        changed_sources сообщает, какие источники уже изменит файловый или
        native-шаг. Процессный порт должен учитывать эти изменения при чтении
        состояния и выполнении перехода.
        """
        ...

    def read(self) -> ProcessSnapshot:
        """Прочитать состояние службы и автозапуска либо сообщить об отказе."""
        ...

    def change(
        self, change: ProcessChange, check_current: Callable[[], FileStepFailure | None],
    ) -> ProcessSnapshot | FileStepFailure:
        """Сверить before у точки записи и повторно проверить итоговый снимок.

        После подготовки вызвать check_current непосредственно перед
        переходом. При отказе вернуть его без изменения состояния.
        При reload перечитать уже опубликованную конфигурацию. Остальные
        переходы меняют только заданное состояние вне управляемых файлов
        и native-ресурсов. Частичный результат
        или потеря ответа означают UNCONFIRMED. Прочие отказы гарантируют
        отсутствие изменений состояния и исполнения процесса.
        """
        ...


@dataclass(frozen=True, slots=True, repr=False)
class DraftJournalApplyResult:
    backup: VerifiedDraftBackup
    status: DraftJournalStatus
    events: tuple[DraftStageEvent, ...]
    confirmed_events: int
    journal_failed: bool
    lock_release_failed: bool = False


@dataclass(frozen=True, slots=True)
class _Outcome:
    failure: FileStepFailure | None = None
    cleanup_failed: bool = False
    process_revision: str | None = None
    publication: FilePublication | None = None


@dataclass(frozen=True, slots=True, repr=False)
class _Step:
    stage: DraftStage
    execute: Callable[[], _Outcome]
    source: BaselineSource | None = None
    part_index: int | None = None
    before_sha256: str | None = None
    after_sha256: str | None = None


_NATIVE_SOURCES = (BaselineSource.KEENETIC_POLICIES, BaselineSource.KEENETIC_HOTSPOT_SETTINGS)


def _valid_state(value: object) -> bool:
    return type(value) is ProcessState and type(value.running) is bool and type(value.autostart) is bool


def _valid_snapshot(value: object) -> bool:
    return (type(value) is ProcessSnapshot and _valid_state(value.state)
            and valid_metadata_revision(value.revision))


def _valid_process_change(value: object) -> bool:
    return (type(value) is ProcessChange and _valid_snapshot(value.before) and _valid_state(value.after)
            and type(value.reload) is bool and (not value.reload or (value.before.state.running and value.after.running))
            and (value.reload or value.before.state != value.after))


def _process_overlaps_xkeen_autostart(
    original: PreparedSnapshot, candidate: PreparedSnapshot, change: ProcessChange,
) -> bool:
    before_init = original.sources[BaselineSource.XKEEN_INIT]
    after_init = candidate.sources[BaselineSource.XKEEN_INIT]
    toggles_autostart = change.before.state.autostart != change.after.autostart
    if before_init == after_init and not toggles_autostart:
        return False

    before = parse_xkeen_init(before_init or b"").switch("start_auto")
    after = parse_xkeen_init(after_init or b"").switch("start_auto")
    if before.status is XKeenFlagStatus.MISSING and after.status is XKeenFlagStatus.MISSING:
        return False
    # При правке неоднозначного присваивания нельзя подтвердить, что
    # автозапуск останется прежним для запланированного процессного шага.
    return toggles_autostart or before != after or before.status is not XKeenFlagStatus.PRESENT


def _file_step(
    files: DraftJournalFileSource, change: DraftFileChange, original: bytes | None,
    expected: dict[BaselineSource, SourceFingerprint],
    publications: dict[DraftFileTarget, FilePublication],
    check_process: Callable[[], FileStepFailure | None], *, part_index: int | None,
    check_apply_state: Callable[[], FileStepFailure | None],
    check_before_publication: Callable[[], FileStepFailure | None] | None = None,
    check_revision: Callable[[], FileStepFailure | None] | None = None,
) -> _Step:
    target = change.target

    def write() -> _Outcome:
        before = expected[target.source]

        def check_current() -> FileStepFailure | None:
            failure = check_before_publication() if check_before_publication is not None else None
            failure = failure or check_apply_state() or check_file_source(files, before) or check_process()
            return failure if failure is not None or check_revision is None else check_revision()

        result = files.write_draft_file(change, check_current)
        if (type(result) is not FileStepResult or type(result.cleanup_failed) is not bool
                or (result.code is not None and type(result.code) is not FileStepFailure)):
            return _Outcome(FileStepFailure.UNCONFIRMED)
        if result.code is not None:
            return _Outcome(result.code, result.cleanup_failed)
        published = result.published
        metadata = change.restore_metadata or change.original_metadata
        if (type(published) is not FilePublication
                or (published.metadata is None) != (change.content is None)
                or (published.version is None) != (change.content is None)
                or (change.content is not None and metadata is not None and metadata != published.metadata)
                or (change.expected_parent is not None and change.expected_parent != published.parent_identity)):
            return _Outcome(FileStepFailure.UNCONFIRMED, result.cleanup_failed)
        expected[target.source] = fingerprint_after_file(before, change)
        publications[target] = published
        return _Outcome(cleanup_failed=result.cleanup_failed, publication=published)

    return _Step(DraftStage.FILE, write, target.source, part_index,
                 None if original is None else metadata_revision(original),
                 None if change.content is None else metadata_revision(change.content))


def _native_step(
    port: DraftNativePort, change: NativeChange, current: SourceFingerprint,
    candidate: SourceFingerprint, files: DraftConfigFileSource,
    expected: dict[BaselineSource, SourceFingerprint],
    check_process: Callable[[], FileStepFailure | None], *,
    check_initial_state: Callable[[], FileStepFailure | None] | None = None,
    check_initial_revision: Callable[[], FileStepFailure | None] | None = None,
) -> _Step:
    def write() -> _Outcome:
        def check_current() -> FileStepFailure | None:
            failure = None if check_initial_state is None else check_initial_state()
            failure = failure or check_file_source(files, current) or check_process()
            return failure if failure is not None or check_initial_revision is None else check_initial_revision()

        failure = check_current()
        if failure is not None:
            return _Outcome(failure)
        failure = port.change(change, check_current)
        if failure is None:
            if check_file_source(files, candidate) is not None:
                return _Outcome(FileStepFailure.UNCONFIRMED)
            expected[change.source] = candidate
        elif type(failure) is not FileStepFailure:
            return _Outcome(FileStepFailure.UNCONFIRMED)
        return _Outcome(failure)

    return _Step(DraftStage.NATIVE, write, change.source,
                 before_sha256=current.sha256, after_sha256=candidate.sha256)


def _process_step(
    port: DraftProcessPort, change: ProcessChange, observed: list[ProcessSnapshot],
    check_prepared: Callable[[], FileStepFailure | None],
    check_before_write: Callable[[], FileStepFailure | None],
) -> _Step:
    def switch() -> _Outcome:
        def check_current() -> FileStepFailure | None:
            return check_prepared() or check_before_write()

        failure = check_prepared()
        if failure is not None:
            return _Outcome(failure)
        result = port.change(change, check_current)
        if type(result) is FileStepFailure:
            return _Outcome(result)
        if (not _valid_snapshot(result) or result.state != change.after
                or result.revision == change.before.revision or port.read() != result):
            return _Outcome(FileStepFailure.UNCONFIRMED)
        observed.append(result)
        return _Outcome(process_revision=result.revision)

    return _Step(DraftStage.PROCESS, switch)


def _process_record(change: ProcessChange | None, before: DraftProcessBackup | None) -> dict[str, object] | None:
    if change is None or before is None:
        return None
    return {
        "before": before.export(),
        "after": {"running": change.after.running, "autostart": change.after.autostart},
        "reload": change.reload,
    }


def _run_step(
    journal: DraftJournal, step: _Step, direction: StageDirection,
    *, check: Callable[[], FileStepFailure | None] | None = None,
) -> _Outcome | None:
    event = DraftStageEvent(step.stage, direction, step.source, step.part_index, "started",
                            before_sha256=step.before_sha256, after_sha256=step.after_sha256)
    # При продолжении оборванного обратного шага повторно проверяем
    # фактическую версию у записи, но не дублируем сохранённое намерение.
    if direction is StageDirection.COMPENSATE and len(journal.events) % 2:
        if journal.events[-1] != event or journal.check_current() is not None:
            return None
    elif not journal.record(event):
        return None
    try:
        failure = None if check is None else check()
    except Exception:
        failure = FileStepFailure.READ_FAILED
    if failure is None:
        try:
            outcome = step.execute()
        except Exception:
            read_only = step.stage in (DraftStage.VERIFY, DraftStage.VERIFY_BACKUP, DraftStage.VERIFY_RESTORED_ROUTE,
                                      DraftStage.CONFIRM_ACCESS)
            failure = FileStepFailure.READ_FAILED if read_only else FileStepFailure.UNCONFIRMED
            outcome = _Outcome(failure)
    else:
        outcome = _Outcome(failure)
    journal.record(replace(event, phase="finished", failure=outcome.failure, cleanup_failed=outcome.cleanup_failed,
                           process_revision=outcome.process_revision, publication=outcome.publication))
    return outcome


def _check_pinned_state(
    storage: DraftBackupStorage, backup: VerifiedDraftBackup, journal: DraftJournal,
    check_sources: Callable[[], FileStepFailure | None],
    check_process: Callable[[], FileStepFailure | None],
    check_revision: Callable[[], FileStepFailure | None] | None = None,
    *, profile: ProfileCheck | None = None,
) -> FileStepFailure | None:
    """Подтвердить копию и журнал, затем сверить систему, удерживая обе версии."""
    def check() -> FileStepFailure | None:
        if storage.confirm(backup.backup_id, backup.sha256) is not None:
            return FileStepFailure.READ_FAILED
        if profile is not None:
            guard, check_dependencies = profile
            unchanged = guard()
        failure = journal.check_current() or check_sources() or check_process()
        if failure is not None:
            return failure
        # Сначала все долгие чтения, включая повторную сверку частей после RCI.
        # Затем зависимости и контроллер. Версии файлов охватывают оба интервала.
        if check_revision is not None and (failure := check_revision()) is not None:
            return failure
        if profile is not None and (check_dependencies() is not True or unchanged() is not True):
            return FileStepFailure.CONFLICT
        return None

    try:
        with storage.pin_backup(backup.backup_id):
            return journal.while_pinned(check)
    except Exception:
        return FileStepFailure.READ_FAILED


def _check_directory(files: DraftJournalFileSource, backup: VerifiedDraftBackup) -> FileStepFailure | None:
    if backup.xray_directory is None:
        return None
    return files.check_xray_directory_metadata(backup.xray_directory)


def check_local_sources(
    files: DraftJournalFileSource, expected: dict[BaselineSource, SourceFingerprint],
) -> FileStepFailure | None:
    """После запросов RCI ещё раз сверить локальные источники, части Xray последними."""
    for source in reversed(expected):
        if source not in _NATIVE_SOURCES:
            failure = check_file_source(files, expected[source])
            if failure is not None:
                return failure
    return None


def _check_sources(
    files: DraftJournalFileSource, expected: dict[BaselineSource, SourceFingerprint],
    publications: dict[DraftFileTarget, FilePublication], backup: VerifiedDraftBackup,
) -> FileStepFailure | None:
    for fingerprint in expected.values():
        failure = check_file_source(files, fingerprint)
        if failure is not None:
            return failure
    # За время запросов RCI могли измениться и не затронутые попыткой
    # файлы. Перед переходом службы важен весь набор, включая все части Xray.
    failure = check_local_sources(files, expected)
    if failure is not None:
        return failure
    for target, publication in publications.items():
        failure = files.check_draft_file_publication(target, publication)
        if failure is not None:
            return failure
    return _check_directory(files, backup)
