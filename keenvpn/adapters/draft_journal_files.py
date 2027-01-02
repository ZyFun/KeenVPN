"""Устойчивый журнал применения в выделенном приватном каталоге."""

from contextlib import AbstractContextManager
from dataclasses import dataclass
import os
from typing import NoReturn

from keenvpn.adapters.draft_operation_files import ApplyPrivateFile
from keenvpn.adapters.private_files import StoreFailure
from keenvpn.adapters.router_sources import XRAY_PART_LIMIT
from keenvpn.application.draft_file_apply import FileStepFailure
from keenvpn.application.draft_journal import (
    DRAFT_JOURNAL_SCHEMA_VERSION, AppliedParts, DraftJournalBusy, DraftJournalStatus, DraftStage, PendingJournal,
    PublicationHistory, StageDirection,
)
from keenvpn.application.ports import StoreReason
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.draft_session import valid_draft_id
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.source_baseline import MAX_BASELINE_PARTS, BaselineSource


class _JournalStorageError(Exception):
    def __init__(self, *, reason: str | None = None) -> None:
        self.reason = reason
        super().__init__("Не удалось сохранить и подтвердить журнал применения.")


class _JournalFile(ApplyPrivateFile):
    error_type = _JournalStorageError

    def _raise(self, failure: StoreFailure, reason: StoreReason | str | None = None) -> NoReturn:
        if failure is StoreFailure.BUSY:
            raise DraftJournalBusy() from None
        super()._raise(failure, reason)


_FILE_PLAN_FIELDS = ("source", "part_index", "before_sha256", "after_sha256")
_PAIR_FIELDS = ("stage", "direction", *_FILE_PLAN_FIELDS)
_EVENT_FIELDS = frozenset((*_PAIR_FIELDS, "phase", "failure", "cleanup_failed", "process_revision", "publication"))
_VERIFICATIONS = (DraftStage.VERIFY, DraftStage.VERIFY_BACKUP)


def _integer_tuple(values: object, length: int) -> bool:
    return (type(values) is list and len(values) == length
            and all(type(value) is int and value >= 0 for value in values))


def _valid_publication(publication: object) -> bool:
    if type(publication) is not dict or publication.keys() != {"parent_identity", "version", "metadata"}:
        return False
    metadata = publication["metadata"]
    return (
        _integer_tuple(publication["parent_identity"], 2) and _integer_tuple(publication["version"], 5)
        and publication["parent_identity"][0] == publication["version"][0]
        and len(b"{}") <= publication["version"][4] <= XRAY_PART_LIMIT
        and type(metadata) is dict and metadata.keys() == {"mode", "uid", "gid"}
        and all(type(value) is int and value >= 0 for value in metadata.values()) and metadata["mode"] <= 0o7777
    )


def _valid_xray_replacement(step: dict) -> bool:
    return (
        step["source"] == BaselineSource.XRAY_CONFIGS
        and type(step["part_index"]) is int and 0 <= step["part_index"] < MAX_BASELINE_PARTS
        and all(valid_metadata_revision(step[key]) for key in ("before_sha256", "after_sha256"))
        and step["before_sha256"] != step["after_sha256"]
    )


def _valid_event(event: object) -> bool:
    if (type(event) is not dict or event.keys() != _EVENT_FIELDS
            or event["direction"] not in tuple(StageDirection)
            or event["failure"] not in (None, FileStepFailure.CONFLICT, FileStepFailure.READ_FAILED,
                                        FileStepFailure.WRITE_FAILED)
            or event["cleanup_failed"] is not False or event["process_revision"] is not None):
        return False
    if event["stage"] in (*_VERIFICATIONS, DraftStage.PROFILE, DraftStage.CONFIRM_ACCESS,
                          DraftStage.CLOSE_DRAFT, DraftStage.VERIFY_RESTORED_ROUTE):
        return all(event[key] is None for key in ("source", "part_index", "before_sha256", "after_sha256", "publication"))
    if event["stage"] != DraftStage.FILE or not _valid_xray_replacement(event):
        return False
    if event["phase"] == "finished" and event["failure"] is None:
        return _valid_publication(event["publication"])
    return event["publication"] is None


def _stages(events: list[dict]) -> tuple:
    return tuple(event["stage"] for event in events)


def _consistent_publications(finished: list[dict]) -> bool:
    """Сверить версии и размеры частей в пределах одной попытки меню."""
    history = PublicationHistory()
    sizes = {}
    digests = {}
    for event in finished:
        publication = event["publication"]
        if publication is None:
            continue
        version = tuple(publication["version"])
        digest = event["after_sha256"]
        if sizes.setdefault(digest, version[4]) != version[4] or digests.setdefault(version, digest) != digest:
            return False
        if not history.accept(BaselineSource.XRAY_CONFIGS, event["part_index"],
                              tuple(publication["parent_identity"]), version):
            return False
    return True


def _finished_events(events: object, status: str, file_plan: object, diff_parts: object,
                     profile_switch: bool = False) -> bool:
    """Подтвердить завершение замены существующих частей Xray из доступного режима меню."""
    if type(file_plan) is not list or not 0 < len(file_plan) <= MAX_BASELINE_PARTS:
        return False
    if (type(diff_parts) is not list or len(diff_parts) != len(file_plan)
            or any(type(part) is not int or not 0 <= part < MAX_BASELINE_PARTS for part in diff_parts)
            or diff_parts != sorted(set(diff_parts))):
        return False
    for index, step in enumerate(file_plan):
        if (type(step) is not dict or step.keys() != set(_FILE_PLAN_FIELDS)
                or not _valid_xray_replacement(step) or step["part_index"] != index):
            return False
    if type(events) is not list or not events or len(events) % 2 or not all(map(_valid_event, events)):
        return False
    for started, finished in zip(events[::2], events[1::2], strict=True):
        if (started["phase"] != "started" or finished["phase"] != "finished"
                or started["failure"] is not None or any(started[key] != finished[key] for key in _PAIR_FIELDS)):
            return False
    finished = events[1::2]
    forward = [event for event in finished if event["direction"] == StageDirection.APPLY]
    reverse = [event for event in finished if event["direction"] == StageDirection.COMPENSATE]
    if forward + reverse != finished or not forward or not _consistent_publications(finished):
        return False
    file_count = sum(event["stage"] == DraftStage.FILE for event in forward)
    changes = forward[:file_count]
    if not 0 < file_count <= len(file_plan) or _stages(changes) != (DraftStage.FILE,) * file_count:
        return False
    if [{key: event[key] for key in _FILE_PLAN_FIELDS} for event in changes] != file_plan[:file_count]:
        return False
    verificators = _stages(forward[file_count:])
    if verificators and file_count != len(file_plan):
        return False
    checks_forward = ((DraftStage.PROFILE, *_VERIFICATIONS, DraftStage.CONFIRM_ACCESS)
                      if profile_switch else _VERIFICATIONS)
    failures = [event["failure"] for event in forward]
    if status == DraftJournalStatus.APPLIED:
        return (not reverse and verificators == (*checks_forward, DraftStage.CLOSE_DRAFT)
                and all(failure is None for failure in failures))
    if any(failure is not None for failure in failures[:-1]):
        return False
    if status == DraftJournalStatus.REJECTED:
        return failures[-1] is not None and not reverse and len(forward) == 1 and not verificators
    if status != DraftJournalStatus.COMPENSATED or verificators != checks_forward[:len(verificators)]:
        return False
    if changes[-1]["failure"] is not None:
        changes = changes[:-1]
    if not changes or any(event["failure"] is not None for event in reverse):
        return False
    # Явный возврат сохранённого префикса всегда включает проверку исходного режима.
    checks = (DraftStage.VERIFY_RESTORED_ROUTE, DraftStage.VERIFY)
    if profile_switch:
        checks = (DraftStage.PROFILE, *checks)
    tail = _stages(reverse[1 + len(changes):])
    if tail != checks and (profile_switch or failures[-1] is None or tail != (DraftStage.VERIFY,)):
        return False
    if reverse[0]["stage"] != DraftStage.VERIFY:
        return False
    for change, undo in zip(reversed(changes), reverse[1:1 + len(changes)], strict=True):
        if (undo["stage"] != DraftStage.FILE or undo["part_index"] != change["part_index"]
                or undo["publication"]["metadata"] != change["publication"]["metadata"]
                or undo["after_sha256"] != change["before_sha256"] or undo["before_sha256"] != change["after_sha256"]):
            return False
    return True


@dataclass(frozen=True, slots=True, repr=False)
class _StoredJournalStatus:
    revision: str
    draft_revision: str | None
    receipt_required: bool
    sequence: int | None
    applied_parts: AppliedParts | None


class _JournalStatusFile(_JournalFile):
    def _decode(self, content: bytes) -> _StoredJournalStatus:
        stored = super()._decode(content)
        document = parse_strict_json_object(content.decode("ascii"), comments=False)
        operation_id = self.file_name.removeprefix("journal-").removesuffix(".json")
        status, diff_parts, sequence = document.get("status"), document.get("diff_parts"), document.get("sequence")
        finished = (
            document.get("format") == "keenvpn-draft-journal"
            and type(document.get("schema_version")) is int and document["schema_version"] == DRAFT_JOURNAL_SCHEMA_VERSION
            and document.get("operation_id") == operation_id and document.get("backup_id") == operation_id
            and valid_draft_id(document.get("draft_id"))
            and all(valid_metadata_revision(document.get(key)) for key in ("draft_revision", "backup_sha256"))
            and type(sequence) is int and sequence > 0 and "pending_check" not in document
            and "process" in document and document["process"] is None
            and ("profile_switch" not in document or (
                document["profile_switch"] is True and document.get("receipt_required") is True))
            and _finished_events(document.get("events"), status, document.get("file_plan"), diff_parts,
                                 profile_switch="profile_switch" in document)
        )
        return _StoredJournalStatus(
            stored.revision, document.get("draft_revision"), _requires_receipt(document), sequence if finished else None,
            AppliedParts(tuple(diff_parts), "profile_switch" in document)
            if finished and status == DraftJournalStatus.APPLIED else None,
        )


def _requires_receipt(document: dict) -> bool:
    # Старый формат схемы 3 не содержал этого поля. Отсутствие файла
    # подтверждения само по себе не переводит новую попытку в старый формат.
    if "receipt_required" not in document:
        return False
    if document["receipt_required"] is not True:
        raise _JournalStorageError()
    return True


def _receipt(draft: str, journal: str) -> bytes:
    return f"{draft} {journal}".encode("ascii")


class DraftJournalFiles:
    """Хранить один JSON на попытку, заменяя только подтверждённую версию.

    Родитель каталога выбран вызывающим и идентифицирован устройством и inode.
    Запись подтверждается после fsync файла и каталога.
    """

    def __init__(self, directory: str, *, parent_identity: tuple[int, int]) -> None:
        if (type(parent_identity) is not tuple or len(parent_identity) != 2
                or any(type(value) is not int or value < 0 for value in parent_identity)):
            raise _JournalStorageError()
        self._directory = directory
        self._parent_identity = parent_identity

    def directory_writable(self) -> bool:
        """Проверить доступ к каталогу журнала без записи."""
        return _JournalFile(self._directory, "probe", self._parent_identity).directory_writable()

    def save(self, operation_id: str, content: bytes, expected_revision: str | None) -> str:
        if (not valid_draft_id(operation_id) or type(content) is not bytes
                or (expected_revision is not None and not valid_metadata_revision(expected_revision))):
            raise _JournalStorageError()
        journal = _JournalFile(self._directory, f"journal-{operation_id}.json", self._parent_identity)
        journal._decode(content)
        # Доверенный писатель передаёт новые байты из памяти. Независимую
        # запись нельзя достраивать из обнаруженного после сбоя файла.
        document = parse_strict_json_object(content.decode("ascii"), comments=False)
        if not _requires_receipt(document):
            # Не придавать старому журналу доверие новой попытки при дозаписи.
            return journal._write_file(content, expected_revision)
        draft = document.get("draft_revision")
        if not valid_metadata_revision(draft):
            raise _JournalStorageError()
        receipt = self._receipt_file(operation_id)
        previous = None if expected_revision is None else metadata_revision(_receipt(draft, expected_revision))
        expected = metadata_revision(content)
        proof = _receipt(draft, expected)
        with journal._locked_directory(create=expected_revision is None, sync_parent=True) as directory:
            if directory is None:
                raise _JournalStorageError()
            journal._check_revision(directory, expected_revision)
            receipt._check_revision(directory, previous)
            journal._remove_stale(directory)
            receipt._remove_stale(directory)
            journal._replace(directory, content, expected_revision)
            receipt._replace(directory, proof, previous)
            journal._check_revision(directory, expected)
        return expected

    def _receipt_file(self, operation_id: str) -> _JournalFile:
        return _JournalFile(self._directory, f"receipt-{operation_id}", self._parent_identity)

    def _receipt_revisions(self, directory: int, operation_id: str, revision: str) -> tuple[str, str] | None:
        saved = self._receipt_file(operation_id)._read(directory)
        if saved is None:
            return None
        draft, expected = saved.content.decode("ascii").split(" ")
        if not valid_metadata_revision(draft) or revision != expected:
            raise _JournalStorageError()
        return draft, expected

    def inspect_pending(self) -> PendingJournal | None:
        """Не подтверждать запись через fsync при простом входе в меню."""
        pending = []
        prior = self._scan(pending=pending)
        if prior is None or len(pending) > 1:
            raise _JournalStorageError()
        if not pending:
            return None
        record = pending[0]
        document = parse_strict_json_object(record.content.decode("ascii"), comments=False)
        sequence = document.get("sequence")
        if (sequence is None and prior) or (
            sequence is not None and (type(sequence) is not int or sequence != len(prior) + 1)
        ):
            raise _JournalStorageError()
        return record

    def is_clear(self) -> bool:
        """Сверить результаты прежних операций записи существующих частей Xray."""
        return self._scan() is not None

    def pin_journal(self, operation_id: str) -> AbstractContextManager[None]:
        if not valid_draft_id(operation_id):
            raise _JournalStorageError()
        journal = _JournalFile(self._directory, f"journal-{operation_id}.json", self._parent_identity)
        return journal.pin_version(history=True)

    def read_pending(self, operation_id: str, expected_revision: str) -> bytes:
        """Подтвердить выбранную попытку и отсутствие конкурирующей истории."""
        if not valid_draft_id(operation_id):
            raise _JournalStorageError()
        name = f"journal-{operation_id}.json"
        journal = _JournalFile(self._directory, name, self._parent_identity)
        prior = self._scan(except_name=name)
        content = journal.read_confirmed(expected_revision)
        proof = self._receipt_file(operation_id)._read_file()
        document = parse_strict_json_object(content.decode("ascii"), comments=False)
        if _requires_receipt(document) != (proof is not None):
            raise _JournalStorageError()
        if proof is not None and proof.content != _receipt(document["draft_revision"], expected_revision):
            raise _JournalStorageError()
        sequence = document["sequence"]
        if prior is None or (sequence is None and prior) or (
            sequence is not None and (type(sequence) is not int or sequence != len(prior) + 1)
        ):
            raise _JournalStorageError()
        return content

    def next_sequence(self) -> int:
        """Получить номер новой попытки под общей блокировкой сессии."""
        confirmed = self._scan()
        if confirmed is None:
            raise _JournalStorageError()
        return max(confirmed, default=0) + 1

    def last_applied_parts(self) -> tuple[int, ...] | None:
        change = self.last_applied_change()
        return change.positions if change else None

    def last_applied_change(self) -> AppliedParts | None:
        """Выбрать последний подтверждённый diff в порядке применения."""
        confirmed = self._scan()
        if confirmed is None:
            raise _JournalStorageError()
        last = max((sequence for sequence, parts in confirmed.items() if parts is not None), default=0)
        return confirmed.get(last)

    def _scan(
        self, *, except_name: str | None = None, pending: list[PendingJournal] | None = None,
    ) -> dict[int, AppliedParts | None] | None:
        directory_guard = _JournalFile(self._directory, "scan", self._parent_identity)
        confirmed = {}
        with directory_guard._locked_directory(sync_parent=pending is None) as directory:
            if directory is None:
                return confirmed
            names = set(os.listdir(directory))
            for name in names:
                if name.startswith("receipt-") and f"journal-{name[8:]}.json" not in names:
                    return None
                if name == except_name or not name.startswith("journal-"):
                    continue
                if not name.endswith(".json") or not valid_draft_id(name[8:-5]):
                    return None
                journal = _JournalStatusFile(self._directory, name, self._parent_identity)
                stored = journal._read(directory)
                if stored is None or stored.sequence in confirmed:
                    return None
                operation_id = name[8:-5]
                try:
                    revisions = self._receipt_revisions(directory, operation_id, stored.revision)
                except (ValueError, _JournalStorageError):
                    return None
                if revisions is not None and (not stored.receipt_required or revisions[0] != stored.draft_revision):
                    return None
                if stored.sequence is not None and stored.receipt_required and revisions is None:
                    return None
                if stored.sequence is None:
                    if pending is None:
                        return None
                    current = _JournalFile(self._directory, name, self._parent_identity)
                    content = current._check_revision(directory, stored.revision).content
                    pending.append(PendingJournal(operation_id, content, *(revisions or (None, None))))
                else:
                    if pending is None:
                        journal._confirm(directory, stored.revision)
                    confirmed[stored.sequence] = stored.applied_parts
            if names != set(os.listdir(directory)):
                return None
            directory_guard._check_identity(directory)
            return confirmed if max(confirmed, default=0) == len(confirmed) else None
