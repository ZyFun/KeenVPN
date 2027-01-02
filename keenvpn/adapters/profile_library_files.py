"""Приватная библиотека на подтверждённой DATA. Одна запись на UUID, с контролем ревизии."""

from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from dataclasses import dataclass
import errno
import hashlib
import json
import os
import re
import stat
from uuid import UUID

from keenvpn.adapters.file_writes import exclusive_rename_available, rename_new_file
from keenvpn.adapters.entware_files import directory_versions
from keenvpn.adapters.private_files import PrivateFileStore, StoreFailure
from keenvpn.adapters.trojan_uri import valid_trojan_server
from keenvpn.application.ports import DraftSessionStoreError, DraftStoreFailure, StoreReason
from keenvpn.application.profile_library import LibraryError, LibraryFailure, LibrarySnapshot
from keenvpn.application.profile_reconciliation import Catalog, Checkpoint, InterruptedEdit, LibraryRecord
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision
from keenvpn.domain.profile import PROFILE_FORMAT_VERSION, ConnectionProfile, ProfileIdentity


PROFILE_DIRECTORY = "keenvpn-profiles"
_MAX_BYTES = 128 * 1024
_RENAME_REFUSED = frozenset((
    errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOSPC, getattr(errno, "EDQUOT", -1),
    errno.ENOENT, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV, errno.EINVAL,
))
_PROFILE_TEMPORARY = re.compile(
    r"(?:\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json"
    r"|\.\.edit-(?:previous|pending))\.tmp-[0-9a-f]{16}"
)
_RECORD_KEYS = {"format_version", "profile_id", "name", "protocol", "parameters"}
_PARAMETERS = {"server", "port", "password", "path", "sni", "host", "fingerprint", "name", "security", "transport"}


def _encode(profile: ConnectionProfile, point: Checkpoint | None = None) -> bytes:
    identity, params = profile.identity, profile.parameters
    if type(params) is not TrojanConnection or identity.protocol != "trojan":
        raise LibraryError(LibraryFailure.INVALID)
    record = {
        "format_version": identity.format_version, "profile_id": str(identity.profile_id),
        "name": identity.name, "protocol": identity.protocol,
        "parameters": {
            "server": params.server, "port": params.port, "password": params.password.reveal(),
            "path": params.path, "sni": params.sni, "host": params.host, "fingerprint": params.fingerprint,
            "name": params.name, "security": params.security, "transport": params.transport,
        },
    }
    if point is not None:
        record["binding_version"] = 1
        record["checkpoint"] = {"tags": point.tags, "fields": dict(point.fields),
                                "rules": point.rules, "group": point.group}
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _checkpoint(value: dict) -> Checkpoint:
    if type(value) is not dict or value.keys() != {"tags", "fields", "rules", "group"}:
        raise ValueError
    tags, fields = value["tags"], value["fields"]
    if (type(tags) is not list or not 1 <= len(tags) <= 2
            or any(type(tag) is not str or not tag or len(tag) > 256 or not tag.isprintable() for tag in tags)
            or len(set(tags)) != len(tags) or type(fields) is not dict
            or fields.keys() != _PARAMETERS - {"name", "security", "transport"}
            or not all(map(valid_metadata_revision, (*fields.values(), value["rules"], value["group"])))):
        raise ValueError
    return Checkpoint(tuple(tags), tuple(fields.items()), value["rules"], value["group"])


def _decode_record(content: bytes, filename: str) -> LibraryRecord:
    record = parse_strict_json_object(content.decode("utf-8"), comments=False)
    point = None
    if "binding_version" in record:
        if type(record["binding_version"]) is not int or record.pop("binding_version") != 1:
            raise ValueError
        point = _checkpoint(record.pop("checkpoint", None))
    if (record.keys() != _RECORD_KEYS or record["format_version"] != PROFILE_FORMAT_VERSION
            or record["protocol"] != "trojan"):
        raise ValueError
    identity = ProfileIdentity(UUID(record["profile_id"]), record["name"], record["protocol"], record["format_version"])
    if record["profile_id"] != str(identity.profile_id) or filename != f"{identity.profile_id}.json":
        raise ValueError
    params = record["parameters"]
    if (type(params) is not dict or params.keys() != _PARAMETERS or params["security"] != "tls"
            or params["transport"] != "ws" or type(params["port"]) is not int or not 1 <= params["port"] <= 65535):
        raise ValueError
    for key in _PARAMETERS - {"port"}:
        value = params[key]
        if value is None and key in {"host", "sni", "fingerprint", "name"}:
            continue
        if type(value) is not str or any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
            raise ValueError
        # JSON-экранирование может скрыть одиночный суррогат даже в корректных байтах UTF-8.
        value.encode("utf-8", errors="strict")
    if not params["password"] or not valid_trojan_server(params["server"]):
        raise ValueError
    profile = ConnectionProfile(identity, TrojanConnection(
        server=params["server"], port=params["port"], password=SecretValue(params["password"]),
        path=params["path"], sni=params["sni"], host=params["host"], fingerprint=params["fingerprint"],
        name=params["name"],
    ))
    return LibraryRecord(profile, point)


@dataclass(frozen=True, slots=True, repr=False)
class _StoredProfile:
    revision: str
    record: LibraryRecord
    content: bytes


def _identity(fd: int) -> tuple[int, int]:
    info = os.fstat(fd)
    return info.st_dev, info.st_ino


def _version(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size


class _ProfileFile(PrivateFileStore[_StoredProfile]):
    # create=True означает, что просмотрен снимок без каталога библиотеки.
    require_new_directory = True
    temporary_access = os.O_RDWR
    max_size = _MAX_BYTES
    error_type = LibraryError
    failures = {failure: LibraryFailure[failure.name] for failure in StoreFailure}
    revision_of = staticmethod(metadata_revision)

    def __init__(self, directory: str, data: tuple[int, int], filename: str = "") -> None:
        self.file_name = filename
        self.data = data
        self.before_publish: Callable[[int], Callable[[], None] | None] | None = None
        self.published = False
        self.replace_revision: str | None = None
        self.uncertain = False
        super().__init__(directory)

    def _open_directory(self, parent, name, *, create, sync_parent=False):
        if _identity(parent) != self.data:
            self._raise(StoreFailure.UNAVAILABLE, StoreReason.REPLACED)
        directory = super()._open_directory(parent, name, create=create, sync_parent=sync_parent)
        if directory is not None:
            try:
                if os.fstat(directory).st_dev != self.data[0]:
                    self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)
            except BaseException:
                os.close(directory)
                raise
        return directory

    def _decode(self, content: bytes) -> _StoredProfile:
        try:
            if len(content) <= self.max_size:
                return _StoredProfile(self.revision_of(content), _decode_record(content, self.file_name), content)
        except (ValueError, TypeError, AttributeError):
            pass
        self._raise(StoreFailure.INVALID)

    def _check_record(self, info: os.stat_result) -> None:
        super()._check_record(info)
        if info.st_nlink != 1 or info.st_dev != self.data[0]:
            self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)

    def _remove_stale(self, directory: int) -> None:
        """Под блокировкой убрать приватные остатки записей, прерванных до переименования."""
        removed = False
        for name in os.listdir(directory):
            if not _PROFILE_TEMPORARY.fullmatch(name):
                continue
            try:
                info = os.stat(name, dir_fd=directory, follow_symlinks=False)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1
                        or info.st_dev != self.data[0] or info.st_size > self.max_size):
                    continue
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                try:
                    self._check_identity(directory)
                    if (_version(os.fstat(fd)) != _version(info)
                            or _version(os.stat(name, dir_fd=directory, follow_symlinks=False)) != _version(info)):
                        continue
                    os.unlink(name, dir_fd=directory)
                    removed = True
                finally:
                    os.close(fd)
            except FileNotFoundError:
                continue
            except OSError:
                self._raise(StoreFailure.WRITE_FAILED, StoreReason.IO_ERROR)
        if removed:
            os.fsync(directory)

    def _publish(self, directory: int, temporary: str, descriptor: int, content: bytes) -> None:
        if self.before_publish is None:
            self._raise(StoreFailure.UNAVAILABLE, StoreReason.READ_ONLY)
        check_versions = self.before_publish(directory)
        info = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        self._check_record(info)
        before = os.fstat(descriptor)
        if not os.path.samestat(info, before):
            self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)
        # Перед публикацией заново читаем именно синхронизированный файл, включая секретные поля.
        if before.st_size != len(content) or os.pread(descriptor, len(content) + 1, 0) != content:
            self._raise(StoreFailure.WRITE_FAILED, StoreReason.IO_ERROR)
        with self._verified_target(directory, check_versions):
            current = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
            self._check_record(current)
            if _version(current) != _version(before) or _version(os.fstat(descriptor)) != _version(before):
                self._raise(StoreFailure.WRITE_FAILED, StoreReason.REPLACED)
            self._check_identity(directory)
            try:
                publish = os.replace if self.replace_revision is not None else rename_new_file
                publish(temporary, self.file_name, src_dir_fd=directory, dst_dir_fd=directory)
            except FileExistsError:
                self._raise(StoreFailure.CONFLICT)
            except OSError as error:
                # В частности, EIO не гарантирует, что имя не успело измениться.
                if error.errno in _RENAME_REFUSED:
                    raise
                self.uncertain = True
                self._raise(StoreFailure.WRITE_UNCONFIRMED, StoreReason.IO_ERROR)
            self.published = True

    @contextmanager
    def _verified_target(self, directory: int, check_versions: Callable[[], None] | None) -> Iterator[None]:
        """Удерживать исходный inode до замены и исключить подмену во время чтения ревизии."""
        if self.replace_revision is None:
            if check_versions:
                check_versions()
            self._check_revision(directory, None)
            yield
            return
        descriptor = self._open_current(directory)
        try:
            before = os.fstat(descriptor)
            self._check_record(before)
            self._check_revision(directory, self.replace_revision)
            if check_versions:
                check_versions()
            self._check_file_identity(directory, descriptor)
            if _version(os.fstat(descriptor)) != _version(before):
                self._raise(StoreFailure.CONFLICT)
            yield
        finally:
            os.close(descriptor)


@dataclass(frozen=True, slots=True, repr=False)
class _Blob:
    revision: str
    content: bytes


class _AuxiliaryFile(_ProfileFile):
    """Та же защищённая запись для приватной копии и журнала без параметров."""

    def _decode(self, content):
        if not content or len(content) > self.max_size:
            self._raise(StoreFailure.INVALID)
        return _Blob(metadata_revision(content), content)


def _revision(stored):
    return stored.revision if stored is not None else None


def _intent(key, previous, content, copy_id, copy_content):
    return json.dumps({
        "version": 1, "id": str(key), "before": _revision(previous), "after": metadata_revision(content),
        "copy": str(copy_id) if copy_id else None,
        "copy_revision": metadata_revision(copy_content) if copy_id else None,
    }, sort_keys=True).encode("ascii")


def _parse_intent(blob):
    try:
        data = parse_strict_json_object(blob.content.decode("ascii"), comments=False)
        key = UUID(data["id"])
        copy_id = UUID(data["copy"]) if data["copy"] is not None else None
        if (data.keys() != {"version", "id", "before", "after", "copy", "copy_revision"}
                or type(data["version"]) is not int or data["version"] != 1
                or not key.int or str(key) != data["id"] or copy_id == key
                or not valid_metadata_revision(data["after"])
                or data["before"] is not None and not valid_metadata_revision(data["before"])
                or copy_id is None and data["copy_revision"] is not None
                or copy_id is not None and (not copy_id.int or str(copy_id) != data["copy"]
                                           or not valid_metadata_revision(data["copy_revision"])
                                           or data["before"] is None)):
            raise ValueError
        return key, copy_id, data
    except (ValueError, KeyError, TypeError, AttributeError):
        pass
    raise LibraryError(LibraryFailure.INVALID)


class ProfileLibraryFiles:
    """Привязка живёт один запуск. Потеря размещения не выбирает другой носитель."""

    def __init__(self, path: str, data: tuple[int, int], guard: Callable[[], StoreReason | None],
                 lock: Callable[[], AbstractContextManager] | None = None) -> None:
        self._path, self._data, self._guard, self._lock = path, data, guard, lock
        self._directory = _ProfileFile(path, data)

    def _check_data(self) -> None:
        if (reason := self._guard()) is not None:
            self._directory._raise(StoreFailure.UNAVAILABLE, reason)

    def write_error(self) -> LibraryError | None:
        """Проверить возможность добавления без пробной записи и сохранить причину отказа."""
        if self._lock is None:
            return LibraryError(LibraryFailure.UNAVAILABLE, reason=StoreReason.READ_ONLY.value)
        store = self._directory
        try:
            self._check_data()
            if not exclusive_rename_available(rename_new_file):
                return LibraryError(LibraryFailure.ATOMIC_UNAVAILABLE)
            path, name = store._location()
            with store._walk(path) as parent:
                directory = store._open_directory(parent, name, create=False)
                try:
                    target = parent if directory is None else directory
                    if not os.access(".", os.W_OK | os.X_OK, dir_fd=target, effective_ids=True):
                        return LibraryError(LibraryFailure.UNAVAILABLE, reason=StoreReason.PERMISSION_DENIED.value)
                finally:
                    if directory is not None:
                        os.close(directory)
        except LibraryError as error:
            return error
        except (OSError, NotImplementedError):
            return LibraryError(LibraryFailure.UNAVAILABLE, reason=StoreReason.IO_ERROR.value)
        return None

    def _scan(self, directory: int | None, *, records=None, pending=False) -> LibrarySnapshot:
        identities = []
        digest = hashlib.sha256(repr(self._data).encode())
        if directory is not None:
            self._directory._check_identity(directory)
            digest.update(repr(_identity(directory)).encode())
            if not pending:
                self._ensure_clear(directory)
            for name in sorted(os.listdir(directory)):
                if not name.endswith(".json"):
                    continue
                try:
                    if name != f"{UUID(name[:-5])}.json":
                        raise ValueError
                except ValueError:
                    self._directory._raise(StoreFailure.INVALID)
                file = _ProfileFile(self._path, self._data, name)
                stored = file._read(directory)
                if stored is None:
                    file._raise(StoreFailure.CONFLICT)
                digest.update(name.encode() + stored.revision.encode())
                identities.append(stored.record.profile.identity)
                if records is not None:
                    records[name] = stored
            self._directory._check_identity(directory)
        return LibrarySnapshot(digest.hexdigest(), tuple(identities))

    def library_guard(self, count: int) -> Callable[[], bool]:
        """Контроль состава и версий файлов на время сверки зависимостей переключения."""
        before = directory_versions(self._path, ".json", count)
        return lambda: directory_versions(self._path, ".json", count) == before

    def catalog(self) -> Catalog:
        self._check_data()
        records = {}
        with self._directory._locked_directory() as directory:
            snapshot = self._scan(directory, records=records)
            self._check_data()
        return Catalog(snapshot, tuple(stored.record for stored in records.values()))

    def snapshot(self) -> LibrarySnapshot:
        self._check_data()
        with self._directory._locked_directory() as directory:
            snapshot = self._scan(directory)
            self._check_data()
        return snapshot

    def get_profile(self, profile_id: UUID) -> ConnectionProfile | None:
        if type(profile_id) is not UUID:
            raise LibraryError(LibraryFailure.INVALID)
        self._check_data()
        with self._directory._locked_directory() as directory:
            result = self._get_profile_locked(directory, profile_id)
            self._check_data()
            return result

    def _get_profile_locked(self, directory: int | None, profile_id: UUID) -> ConnectionProfile | None:
        """Не отдавать версию, пока публикация ещё может завершиться компенсацией."""
        if directory is None:
            return None
        self._ensure_clear(directory)
        stored = self._profile(profile_id)._read(directory)
        self._ensure_clear(directory)
        return None if stored is None else stored.record.profile

    @contextmanager
    def _change_lock(self) -> Iterator[None]:
        """Порядок блокировок — DATA, существующий каталог сессии, затем библиотека."""
        if self._lock is None:
            raise LibraryError(LibraryFailure.UNAVAILABLE, reason=StoreReason.READ_ONLY.value)
        self._check_data()
        parent_path, _ = self._directory._location()
        with self._directory._walk(parent_path) as parent:
            if _identity(parent) != self._data:
                self._directory._raise(StoreFailure.UNAVAILABLE, StoreReason.REPLACED)
            with self._directory._hold_lock(parent), self._lock():
                yield

    def create_profile(self, profile: ConnectionProfile, revision: str) -> ConnectionProfile:
        file = _ProfileFile(self._path, self._data, f"{profile.identity.profile_id}.json")
        content = _encode(profile)
        file._decode(content)
        try:
            with self._change_lock():
                if (problem := self.write_error()) is not None:
                    raise problem
                # Пустая библиотека до первого mkdir имеет свою отдельную ревизию.
                first = revision == self._scan(None).revision
                if first and self.snapshot().revision != revision:
                    raise LibraryError(LibraryFailure.CONFLICT)
                with file._locked_directory(create=first, sync_parent=True) as directory:
                    if directory is None:
                        raise LibraryError(LibraryFailure.CONFLICT)
                    current = self._scan(directory)
                    if (first and current.identities) or (not first and current.revision != revision):
                        raise LibraryError(LibraryFailure.CONFLICT)
                    if any(item.profile_id == profile.identity.profile_id for item in current.identities):
                        raise LibraryError(LibraryFailure.CONFLICT)
                    file._remove_stale(directory)
                    space = os.fstatvfs(directory)
                    if space.f_bavail * space.f_frsize < len(content) + space.f_frsize:
                        raise LibraryError(LibraryFailure.WRITE_FAILED, reason=StoreReason.NO_SPACE.value)

                    def verify(fd: int) -> None:
                        self._check_data()
                        if self._scan(fd).revision != current.revision:
                            raise LibraryError(LibraryFailure.CONFLICT)

                    file.before_publish = verify
                    file._replace(directory, content, None)
                    saved = self._get_profile_locked(directory, profile.identity.profile_id)
                    self._check_data()
                    if saved is None or _encode(saved) != content:
                        raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED)
                    file._check_revision(directory, file.revision_of(content))
                    file._check_identity(directory)
                    return saved
        except (LibraryError, DraftSessionStoreError, OSError) as error:
            if file.published:
                failure = LibraryFailure.WRITE_UNCONFIRMED
            elif isinstance(error, LibraryError):
                raise
            elif isinstance(error, DraftSessionStoreError) and error.failure is DraftStoreFailure.BUSY:
                failure = LibraryFailure.BUSY
            else:
                failure = LibraryFailure.UNAVAILABLE
        raise LibraryError(failure)

    def _journal(self):
        return _AuxiliaryFile(self._path, self._data, ".edit-pending")

    def _backup(self):
        return _AuxiliaryFile(self._path, self._data, ".edit-previous")

    def _ensure_clear(self, directory: int) -> None:
        if self._journal()._read(directory) is not None:
            raise LibraryError(LibraryFailure.EDIT_PENDING)

    def _profile(self, key):
        return _ProfileFile(self._path, self._data, f"{key}.json")

    def _pending(self, directory):
        if directory is None or (blob := self._journal()._read(directory)) is None:
            return None
        key, copy, data = _parse_intent(blob)
        actual = _revision(self._profile(key)._read(directory))
        other = _revision(self._profile(copy)._read(directory)) if copy else None
        if actual not in (data["before"], data["after"]) or other not in (None, data["copy_revision"]):
            raise LibraryError(LibraryFailure.CONFLICT)
        if data["before"]:
            backup = self._backup()._check_revision(directory, data["before"])
            self._profile(key)._decode(backup.content)
        stamp = (self._data, _identity(directory), blob.revision, actual, other)
        return InterruptedEdit(metadata_revision(repr(stamp).encode()), key, data["before"] is None, copy)

    def pending_edit(self) -> InterruptedEdit | None:
        self._check_data()
        with self._directory._locked_directory() as directory:
            result = self._pending(directory)
            self._check_data()
            return result

    def rollback_edit(self, pending: InterruptedEdit) -> None:
        """Повторяемый адресный возврат. Не удалять файл с неизвестной ревизией."""
        with self._change_lock(), self._directory._locked_directory() as directory:
            if type(pending) is not InterruptedEdit:
                raise LibraryError(LibraryFailure.CONFLICT)
            self._rollback(directory, pending=pending)

    def _rollback(self, directory, *, pending=None, published=None, intent=None):
        journal = self._journal()
        blob = journal._read(directory)
        if blob is None or intent is not None and blob.content != intent:
            raise LibraryError(LibraryFailure.CONFLICT)
        if pending is not None and self._pending(directory) != pending:
            raise LibraryError(LibraryFailure.CONFLICT)
        key, copy, data = _parse_intent(blob)
        target = self._profile(key)

        def guard(fd):
            self._check_data()
            journal._check_identity(fd)
            journal._check_revision(fd, blob.revision)

        guard(directory)
        restore = published is None or key in published
        if restore and _revision(target._read(directory)) != data["before"]:
            target._check_revision(directory, data["after"])
            if data["before"] is None:
                target._unlink(directory, data["after"])
            else:
                backup = self._backup()._check_revision(directory, data["before"])
                target._decode(backup.content)
                target.before_publish, target.replace_revision = guard, data["after"]
                target._replace(directory, backup.content, data["after"])
        guard(directory)
        if restore:
            target._check_revision(directory, data["before"])
        if copy and (published is None or copy in published):
            other = self._profile(copy)
            if other._read(directory) is not None:
                other._unlink(directory, data["copy_revision"])
        guard(directory)
        journal._unlink(directory, blob.revision)

    def commit_edit(self, record: LibraryRecord, revision: str, *, create: bool,
                    copy: ConnectionProfile | None, current: Callable[[], bool]) -> LibraryRecord:
        """Единая точка фиксации — снятие намерения после проверки всех опубликованных байтов."""
        try:
            with self._change_lock():
                if (problem := self.write_error()) is not None:
                    raise problem
                first = revision == self._scan(None).revision
                if current() is not True or first and self.snapshot().revision != revision:
                    raise LibraryError(LibraryFailure.CONFLICT)
                with self._directory._locked_directory(create=first, sync_parent=True) as directory:
                    if directory is None:
                        raise LibraryError(LibraryFailure.CONFLICT)
                    records = {}
                    snapshot = self._scan(directory, records=records)
                    if (first and records) or (not first and snapshot.revision != revision):
                        raise LibraryError(LibraryFailure.CONFLICT)
                    self._directory._remove_stale(directory)
                    return self._commit(directory, records, record, create, copy, current)
        except DraftSessionStoreError as error:
            failure = LibraryFailure.BUSY if error.failure is DraftStoreFailure.BUSY else LibraryFailure.UNAVAILABLE
        except OSError:
            failure = LibraryFailure.WRITE_UNCONFIRMED
        raise LibraryError(failure)

    def _commit(self, directory, records, record, create, copy, current):
        key = record.profile.identity.profile_id
        target = self._profile(key)
        previous = records.get(target.file_name)
        copy_id = copy.identity.profile_id if copy else None
        if (create is not (previous is None) or copy_id == key
                or copy and (create or f"{copy_id}.json" in records)):
            raise LibraryError(LibraryFailure.CONFLICT)
        content = _encode(record.profile, record.point)
        target._decode(content)
        extra = _encode(copy) if copy else None
        intent = _intent(key, previous, content, copy_id, extra)
        journal, backup = self._journal(), self._backup()
        space = os.fstatvfs(directory)
        required = len(content) + len(intent) + len(extra or b"") + (len(previous.content) if previous else 0)
        if space.f_bavail * space.f_frsize < required + 4 * space.f_frsize:
            raise LibraryError(LibraryFailure.WRITE_FAILED, reason=StoreReason.NO_SPACE.value)
        expected = {name: stored.revision for name, stored in records.items()}
        started = False

        def versions(fd):
            # Сверка байтов не замечает изменения уже прочитанной записи во время обхода.
            names = list(expected)
            if started:
                names.append(journal.file_name)
            if backup.published:
                names.append(backup.file_name)
            try:
                stamps = {name: _version(os.stat(name, dir_fd=fd, follow_symlinks=False)) for name in names}
            except FileNotFoundError:
                raise LibraryError(LibraryFailure.CONFLICT) from None
            return _version(os.fstat(fd)), stamps

        def verify(fd):
            self._check_data()
            # Сначала проверяем источник до обхода, затем ещё раз внутри контроля
            # версий, чтобы обе стороны оставались согласованными на всём интервале.
            if current() is not True:
                raise LibraryError(LibraryFailure.CONFLICT)
            self._check_data()
            before = versions(fd)
            journal._check_revision(fd, metadata_revision(intent) if started else None)
            actual = {}
            self._scan(fd, records=actual, pending=True)
            if {name: stored.revision for name, stored in actual.items()} != expected:
                raise LibraryError(LibraryFailure.CONFLICT)
            if previous and backup.published:
                backup._check_revision(fd, previous.revision)
            if current() is not True:
                raise LibraryError(LibraryFailure.CONFLICT)
            self._check_data()

            def check_versions():
                if versions(fd) != before:
                    raise LibraryError(LibraryFailure.CONFLICT)

            # Сохраняем ту же точку отсчёта до конца чтения временного файла и цели.
            check_versions()
            return check_versions

        def publish(file, value, before=None):
            file.before_publish = verify
            file.replace_revision = before
            file._replace(directory, value, before)
            return file._check_revision(directory, metadata_revision(value))

        verify(directory)
        if previous:
            publish(backup, previous.content, _revision(backup._read(directory)))
        publish(journal, intent)
        started = True
        other = self._profile(copy_id) if copy else None
        try:
            if copy:
                other._decode(extra)
                expected[other.file_name] = publish(other, extra).revision
            saved = publish(target, content, _revision(previous))
            expected[target.file_name] = saved.revision
            verify(directory)
        except Exception:
            # Компенсируем только известные состояния. Обрыв оставляет намерение для явного возврата.
            try:
                if target.uncertain or other and other.uncertain:
                    raise LibraryError(LibraryFailure.EDIT_PENDING)
                published = {uid for uid, file in ((key, target), (copy_id, other)) if file and file.published}
                self._rollback(directory, published=published, intent=intent)
            except Exception:
                raise LibraryError(LibraryFailure.EDIT_PENDING) from None
            raise
        journal._unlink(directory, metadata_revision(intent))
        try:
            self._check_data()
        except LibraryError:
            # Журнал уже снят. Отказ размещения не означает, что профиль не был сохранён.
            raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED) from None
        return saved.record
