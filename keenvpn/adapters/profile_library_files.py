"""Приватная библиотека на подтверждённой DATA. Одна запись на UUID, без замены."""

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
from keenvpn.domain.config_document import parse_strict_json_object
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.manager_metadata import metadata_revision
from keenvpn.domain.profile import PROFILE_FORMAT_VERSION, ConnectionProfile, ProfileIdentity


PROFILE_DIRECTORY = "keenvpn-profiles"
_MAX_BYTES = 128 * 1024
_RENAME_REFUSED = frozenset((
    errno.EACCES, errno.EPERM, errno.EROFS, errno.ENOSPC, getattr(errno, "EDQUOT", -1),
    errno.ENOENT, errno.ENOTSUP, errno.ENOSYS, errno.EXDEV, errno.EINVAL,
))
_PROFILE_TEMPORARY = re.compile(
    r"\.[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\.json\.tmp-[0-9a-f]{16}"
)
_RECORD_KEYS = {"format_version", "profile_id", "name", "protocol", "parameters"}
_PARAMETERS = {"server", "port", "password", "path", "sni", "host", "fingerprint", "name", "security", "transport"}


def _encode(profile: ConnectionProfile) -> bytes:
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
    return json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _decode_record(content: bytes, filename: str) -> ConnectionProfile:
    record = parse_strict_json_object(content.decode("utf-8"), comments=False)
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
    return ConnectionProfile(identity, TrojanConnection(
        server=params["server"], port=params["port"], password=SecretValue(params["password"]),
        path=params["path"], sni=params["sni"], host=params["host"], fingerprint=params["fingerprint"],
        name=params["name"],
    ))


@dataclass(frozen=True, slots=True, repr=False)
class _StoredProfile:
    revision: str
    profile: ConnectionProfile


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
        self.before_publish: Callable[[int], None] | None = None
        self.published = False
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
                return _StoredProfile(self.revision_of(content), _decode_record(content, self.file_name))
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
        self.before_publish(directory)
        info = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        self._check_record(info)
        before = os.fstat(descriptor)
        if not os.path.samestat(info, before):
            self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)
        # Перед публикацией заново читаем именно синхронизированный файл, включая секретные поля.
        if before.st_size != len(content) or os.pread(descriptor, len(content) + 1, 0) != content:
            self._raise(StoreFailure.WRITE_FAILED, StoreReason.IO_ERROR)
        current = os.stat(temporary, dir_fd=directory, follow_symlinks=False)
        self._check_record(current)
        if _version(current) != _version(before) or _version(os.fstat(descriptor)) != _version(before):
            self._raise(StoreFailure.WRITE_FAILED, StoreReason.REPLACED)
        try:
            rename_new_file(temporary, self.file_name, src_dir_fd=directory, dst_dir_fd=directory)
        except FileExistsError:
            self._raise(StoreFailure.CONFLICT)
        except OSError as error:
            # В частности, EIO не гарантирует, что имя не успело измениться.
            if error.errno in _RENAME_REFUSED:
                raise
            self._raise(StoreFailure.WRITE_UNCONFIRMED, StoreReason.IO_ERROR)
        self.published = True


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

    def _scan(self, directory: int | None) -> LibrarySnapshot:
        identities = []
        digest = hashlib.sha256(repr(self._data).encode())
        if directory is not None:
            self._directory._check_identity(directory)
            digest.update(repr(_identity(directory)).encode())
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
                identities.append(stored.profile.identity)
            self._directory._check_identity(directory)
        return LibrarySnapshot(digest.hexdigest(), tuple(identities))

    def library_guard(self, count: int) -> Callable[[], bool]:
        """Контроль состава и версий файлов на время сверки зависимостей переключения."""
        before = directory_versions(self._path, ".json", count)
        return lambda: directory_versions(self._path, ".json", count) == before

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
        file = _ProfileFile(self._path, self._data, f"{profile_id}.json")
        stored = file._read_file()
        self._check_data()
        return None if stored is None else stored.profile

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
                    saved = self.get_profile(profile.identity.profile_id)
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
