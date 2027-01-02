"""Порядок и приватный формат журнала одной попытки применения."""

from collections.abc import Callable
from contextlib import AbstractContextManager
from dataclasses import dataclass, replace
from enum import StrEnum
import json
from typing import Protocol

from keenvpn.application.contract import ErrorCategory, ErrorDetail
from keenvpn.application.draft_backup import FileMetadata, VerifiedDraftBackup
from keenvpn.application.draft_file_apply import FilePublication, FileStepFailure
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.source_baseline import BaselineSource


DRAFT_JOURNAL_SCHEMA_VERSION = 3
JOURNAL_PENDING = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_apply_recovery_required",
    "Не удалось подтвердить завершение предыдущих операций. Перед записью проверьте журнал применения.",
)


@dataclass(frozen=True, slots=True, repr=False)
class PendingJournal:
    """Одна попытка после непрерывной истории. Ревизии получены от писателя."""

    operation_id: str
    content: bytes
    draft_revision: str | None
    journal_revision: str | None


class DraftJournalBusy(Exception):
    """Каталог журнала занят другой операцией, чтение можно повторить позднее."""


class DraftJournalReader(Protocol):
    def inspect_pending(self) -> PendingJournal | None:
        """Прочитать единственную незавершённую попытку без записи и синхронизации.

        При занятой блокировке вызвать DraftJournalBusy, при непроверяемой
        истории другое исключение. Отсутствие свидетельства
        писателя не разрешает использовать ревизии из самого журнала.
        """
        ...


class DraftJournalStorage(Protocol):
    """Приватное хранилище журнала с проверкой предыдущей версии."""

    def save(self, operation_id: str, content: bytes, expected_revision: str | None) -> str:
        """Подтвердить запись повторным чтением и вернуть SHA-256.

        None как ожидаемая ревизия разрешает только создание. При отказе,
        конфликте или неопределённом исходе записи вызвать исключение.
        """
        ...

    def pin_journal(self, operation_id: str) -> AbstractContextManager[None]:
        """Удерживать версию журнала. При изменении файла или истории вызвать исключение на выходе."""
        ...

    def read_pending(self, operation_id: str, expected_revision: str) -> bytes:
        """Проверить ревизию, устойчивость и историю до выбранной попытки."""
        ...

    def next_sequence(self) -> int:
        """Сверить историю под общей блокировкой. Только пустой истории соответствует 1."""
        ...


@dataclass(frozen=True, slots=True)
class AppliedParts:
    positions: tuple[int, ...]
    profile_switch: bool


class DraftApplyJournalStorage(DraftJournalStorage, DraftJournalReader, Protocol):
    """Журнал, по которому можно отказать новой попытке при незавершённой предыдущей."""

    def is_clear(self) -> bool: ...

    def last_applied_change(self) -> AppliedParts | None: ...

    def last_applied_parts(self) -> tuple[int, ...] | None:
        """Вернуть номера частей для последнего подтверждённого diff или None.

        При незавершённом или непроверяемом журнале вызвать исключение.
        """
        ...


class DraftJournalStatus(StrEnum):
    APPLIED = "applied"
    REJECTED = "rejected"
    COMPENSATED = "compensated"
    RECOVERY_REQUIRED = "recovery_required"


class DraftStage(StrEnum):
    FILE = "file"
    NATIVE = "native"
    PROCESS = "process"
    VERIFY = "verify"
    VERIFY_BACKUP = "verify_backup"
    PROFILE = "profile"
    CONFIRM_ACCESS = "confirm_access"
    VERIFY_RESTORED_ROUTE = "verify_restored_route"
    CLOSE_DRAFT = "close_draft"


class StageDirection(StrEnum):
    APPLY = "apply"
    COMPENSATE = "compensate"


@dataclass(frozen=True, slots=True, repr=False)
class DraftFilePlanStep:
    """Файловый шаг до записи, без имени части и содержимого."""

    source: BaselineSource
    part_index: int | None
    before_sha256: str | None
    after_sha256: str | None

    def _export(self) -> dict[str, object]:
        return {
            "source": self.source,
            "part_index": self.part_index,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
        }


@dataclass(frozen=True, slots=True, repr=False)
class DraftStageEvent:
    stage: DraftStage
    direction: StageDirection
    source: BaselineSource | None
    part_index: int | None
    phase: str
    failure: FileStepFailure | None = None
    cleanup_failed: bool = False
    process_revision: str | None = None
    before_sha256: str | None = None
    after_sha256: str | None = None
    publication: FilePublication | None = None

    def _export(self) -> dict[str, object]:
        publication = self.publication
        return {
            "stage": self.stage.value,
            "direction": self.direction.value,
            "source": self.source,
            "part_index": self.part_index,
            "phase": self.phase,
            "failure": self.failure,
            "cleanup_failed": self.cleanup_failed,
            "process_revision": self.process_revision,
            "before_sha256": self.before_sha256,
            "after_sha256": self.after_sha256,
            "publication": None if publication is None else {
                "parent_identity": publication.parent_identity,
                "version": publication.version,
                "metadata": None if publication.metadata is None else publication.metadata.export(),
            },
        }


def _publication(value: dict, after: str | None) -> FilePublication:
    parent = tuple(value["parent_identity"])
    if len(parent) != 2 or any(type(item) is not int or item < 0 for item in parent):
        raise ValueError("Некорректная идентичность каталога.")
    if after is None:
        return FilePublication(parent, None, None)
    version = tuple(value["version"])
    if (len(version) != 5 or any(type(item) is not int or item < 0 for item in version)
            or version[0] != parent[0]):
        raise ValueError("Некорректная версия публикации.")
    return FilePublication(parent, FileMetadata(**value["metadata"]), version)


class PublicationHistory:
    """Проверка последовательности публикаций без чтения работающей системы."""

    def __init__(self) -> None:
        self._xray_directory = None
        self._directories = set()
        self._active = {}

    def accept(
        self, source: BaselineSource, part: int | None, parent: tuple[int, int], version: tuple[int, ...] | None,
    ) -> bool:
        if source is BaselineSource.XRAY_CONFIGS:
            if self._xray_directory is None:
                self._xray_directory = parent
            if parent != self._xray_directory:
                return False
        if parent in self._active.values():
            return False
        self._directories.add(parent)
        if version is None:
            self._active.pop((source, part), None)
            return True
        identity = version[:2]
        if identity in self._directories or identity in self._active.values():
            return False
        # Новый файл уже существует при замене. Старый inode освобождается
        # только после неё, затем его вправе занять следующая публикация.
        self._active[source, part] = identity
        return True


class DraftJournal:
    """Один писатель под общей блокировкой. После отказа запись прекращается."""

    def __init__(
        self, storage: DraftJournalStorage, draft_id: str, backup: VerifiedDraftBackup,
        process: dict[str, object] | None, *, file_plan: tuple[DraftFilePlanStep, ...],
        diff_parts: tuple[int, ...] | None, sequence: int | None, receipt_required: bool = True,
        profile_switch: bool = False,
    ) -> None:
        self._storage = storage
        # ID проверенной копии однозначно определяет одну попытку применения.
        self._header = {
            "format": "keenvpn-draft-journal",
            "schema_version": DRAFT_JOURNAL_SCHEMA_VERSION,
            "operation_id": backup.backup_id,
            "draft_id": draft_id,
            "draft_revision": backup.draft_revision,
            "backup_id": backup.backup_id,
            "backup_sha256": backup.sha256,
            "process": process,
            "file_plan": [step._export() for step in file_plan],
            "diff_parts": diff_parts,
            "sequence": sequence,
        }
        if profile_switch:
            self._header["profile_switch"] = True
        if receipt_required:
            self._header["receipt_required"] = True
        self._operation_id = backup.backup_id
        self._revision = None
        self.events: list[DraftStageEvent] = []
        self.confirmed_events = 0
        self.failed = False
        self.pending_check = False

    def _encode(self, status: DraftJournalStatus | None = None, *, pending_check: bool = False) -> bytes:
        return json.dumps({
            **self._header,
            **({"pending_check": True} if pending_check else {}),
            "status": status or "in_progress",
            "events": [event._export() for event in self.events],
        }, ensure_ascii=True, separators=(",", ":")).encode("ascii")

    def resume_forward(
        self, content: bytes, events: list[dict], intents: list[DraftStageEvent], *,
        recover_files: bool = False, pending_check: bool = False,
    ) -> None:
        """Принять подтверждённые пары с начала плана до первого отказа.

        Восстанавливаем намерения из ревизии, а из журнала берём только
        подтверждения. Сверка всего файла проверяет также схему, точные типы,
        порядок и отсутствие лишних полей. Только отдельная сверка меню
        может продолжить строго проверенную файловую компенсацию.
        """
        reverse = []
        if recover_files:
            if self._header["sequence"] is None or "receipt_required" not in self._header:
                raise ValueError("Нет подтверждения нумерованной файловой попытки.")
            start = next((i for i, e in enumerate(events) if e["direction"] == StageDirection.COMPENSATE), len(events))
            events, reverse = events[:start], events[start:]
        if self.events or self._revision is not None or not events or len(events) % 2:
            raise ValueError("Нет завершённого префикса применения.")
        for index, result in enumerate(events[1::2]):
            intent = intents[index]
            failure = None if result["failure"] is None else FileStepFailure(result["failure"])
            cleanup = result["cleanup_failed"]
            if (failure is FileStepFailure.UNCONFIRMED or type(cleanup) is not bool
                    or (cleanup and intent.stage is not DraftStage.FILE)
                    or ((failure or cleanup) and index + 1 != len(events) // 2)):
                raise ValueError("Неопределённый итог применения.")
            publication = revision = None
            if not failure and intent.stage is DraftStage.FILE:
                publication = _publication(result["publication"], intent.after_sha256)
            if not failure and intent.stage is DraftStage.PROCESS:
                revision = result["process_revision"]
                if not valid_metadata_revision(revision) or revision == self._header["process"]["before"]["revision"]:
                    raise ValueError("Нет подтверждения перехода службы.")
            self.events.extend((intent, replace(
                intent, phase="finished", failure=failure, cleanup_failed=cleanup,
                publication=publication, process_revision=revision,
            )))
        if pending_check and not reverse:
            raise ValueError("Нет обратных шагов для итоговой проверки.")
        if reverse:
            self._resume_return(reverse, pending_check=pending_check)
        status = DraftJournalStatus.COMPENSATED if pending_check else None
        if self._encode(status, pending_check=pending_check) != content or self.events[1].failure is not None:
            raise ValueError("Журнал не подтверждает изменения этой попытки.")
        self._revision = metadata_revision(content)
        self.pending_check = pending_check
        self.confirmed_events = len(self.events)

    def _resume_return(self, events: list[dict], *, pending_check: bool) -> None:
        """Сверить обратный префикс без повторной публикации возвращённых частей."""
        direction = StageDirection.COMPENSATE
        verify = DraftStageEvent(DraftStage.VERIFY, direction, None, None, "started")
        steps = [verify]
        for event in reversed(self.events[1::2]):
            if event.stage is DraftStage.FILE and event.failure is None:
                steps.append(DraftStageEvent(
                    DraftStage.FILE, direction, event.source, event.part_index, "started",
                    before_sha256=event.after_sha256, after_sha256=event.before_sha256,
                ))
        if self._header.get("profile_switch"):
            steps.append(replace(verify, stage=DraftStage.PROFILE))
        # Синхронная компенсация после отказа может не содержать проверки маршрута.
        tail = events[2 * len(steps):]
        if (self._header.get("profile_switch") or not tail or tail[0]["stage"] != DraftStage.VERIFY
                or self.events[-1].failure is None):
            steps.append(replace(verify, stage=DraftStage.VERIFY_RESTORED_ROUTE))
        steps.append(verify)
        if len(events) > 2 * len(steps) or (pending_check and len(events) != 2 * len(steps)):
            raise ValueError("Неверное число событий возврата.")
        for index, record in enumerate(events):
            intent = steps[index // 2]
            if index % 2 == 0:
                self.events.append(intent)
            else:
                publication = None
                if intent.stage is DraftStage.FILE:
                    publication = _publication(record["publication"], intent.after_sha256)
                self.events.append(replace(intent, phase="finished", publication=publication))

    def while_pinned(self, check: Callable[[], FileStepFailure | None]) -> FileStepFailure | None:
        """Запретить запись журнала, если его версия изменилась во время сверки."""
        try:
            with self._storage.pin_journal(self._operation_id):
                try:
                    return check()
                except Exception:
                    return FileStepFailure.READ_FAILED
        except Exception:
            self.failed = True
            return FileStepFailure.READ_FAILED

    def check_current(self) -> FileStepFailure | None:
        """Не продолжать запись после подмены журнала или потери истории."""
        return self._check_revision(self._revision)

    def _check_revision(self, revision: str) -> FileStepFailure | None:
        try:
            content = self._storage.read_pending(self._operation_id, revision)
            if type(content) is bytes and metadata_revision(content) == revision:
                return None
        except Exception:
            pass
        self.failed = True
        return FileStepFailure.READ_FAILED

    def finish(self, status: DraftJournalStatus, verify: Callable[[], bool] | None) -> DraftJournalStatus:
        """Записать итог и перед сообщением об успехе повторно сверить состояние.

        Без проверки, в том числе при незавершённой компенсации, успех записывать нельзя.
        """
        if status in (DraftJournalStatus.REJECTED, DraftJournalStatus.RECOVERY_REQUIRED):
            self.persist(status)
            return status
        if verify is None:
            self.persist(DraftJournalStatus.RECOVERY_REQUIRED)
            return DraftJournalStatus.RECOVERY_REQUIRED
        if not self.persist(status):
            return DraftJournalStatus.RECOVERY_REQUIRED

        # Сохранить ревизию именно нашего итога до обращений к внешним портам.
        revision = self._revision
        try:
            if verify() is True:
                return status
        except Exception:
            pass
        self._record_failure_after(revision)
        return DraftJournalStatus.RECOVERY_REQUIRED

    def _record_failure_after(self, revision: str) -> bool:
        if self.while_pinned(lambda: self._check_revision(revision)) is not None:
            return False
        self._revision = revision
        return self._save(DraftJournalStatus.RECOVERY_REQUIRED, pending_check=False)

    def persist(self, status: DraftJournalStatus | None = None, *, pending_check: bool = False) -> bool:
        if self.failed:
            return False
        return self._save(status, pending_check=pending_check)

    def _save(self, status: DraftJournalStatus | None, *, pending_check: bool) -> bool:
        expected = None
        try:
            content = self._encode(status, pending_check=pending_check)
            expected = metadata_revision(content)
            actual = self._storage.save(self._operation_id, content, self._revision)
        except Exception:
            actual = None
        if type(actual) is not str or actual != expected:
            self.failed = True
            # После последней замены мог отказать fsync каталога. Видимый
            # итог уже открыл бы следующую номерную попытку. Закрепить отказ
            # можно только поверх точного итога, подготовленного этим писателем.
            if (expected is not None and self._header["sequence"] is not None and not pending_check
                    and status in (DraftJournalStatus.APPLIED, DraftJournalStatus.COMPENSATED)):
                self._record_failure_after(expected)
            return False
        self._revision = expected
        self.pending_check = pending_check
        self.confirmed_events = len(self.events)
        return True

    def record(self, event: DraftStageEvent) -> bool:
        self.events.append(event)
        return self.persist()
