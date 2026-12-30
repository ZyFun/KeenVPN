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


class DraftApplyJournalStorage(DraftJournalStorage, Protocol):
    """Журнал, по которому можно отказать новой попытке при незавершённой предыдущей."""

    def is_clear(self) -> bool: ...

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
        diff_parts: tuple[int, ...] | None, sequence: int | None,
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
        self._operation_id = backup.backup_id
        self._revision = None
        self.events: list[DraftStageEvent] = []
        self.confirmed_events = 0
        self.failed = False

    def _encode(self, status: DraftJournalStatus | None = None) -> bytes:
        return json.dumps({
            **self._header,
            "status": status or "in_progress",
            "events": [event._export() for event in self.events],
        }, ensure_ascii=True, separators=(",", ":")).encode("ascii")

    def resume_forward(
        self, content: bytes, events: list[dict], intents: list[DraftStageEvent],
    ) -> None:
        """Принять только подтверждённые пары с начала плана до первого отказа.

        Восстанавливаем намерения из ревизии, а из журнала берём только
        подтверждения. Сверка всего файла проверяет также схему, точные типы,
        порядок, отсутствие лишних полей, незаконченных и обратных действий.
        """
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
        if self._encode() != content or self.events[1].failure is not None:
            raise ValueError("Журнал не подтверждает изменения этой попытки.")
        self._revision = metadata_revision(content)
        self.confirmed_events = len(self.events)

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
        try:
            content = self._storage.read_pending(self._operation_id, self._revision)
            if type(content) is bytes and metadata_revision(content) == self._revision:
                return None
        except Exception:
            pass
        self.failed = True
        return FileStepFailure.READ_FAILED

    def persist(self, status: DraftJournalStatus | None = None) -> bool:
        if self.failed:
            return False
        try:
            content = self._encode(status)
            expected = metadata_revision(content)
            actual = self._storage.save(self._operation_id, content, self._revision)
        except Exception:
            self.failed = True
            return False
        if type(actual) is not str or actual != expected:
            self.failed = True
            return False
        self._revision = expected
        self.confirmed_events = len(self.events)
        return True

    def record(self, event: DraftStageEvent) -> bool:
        self.events.append(event)
        return self.persist()
