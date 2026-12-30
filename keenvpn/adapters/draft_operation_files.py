"""Общее приватное хранилище файлов одной операции применения."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import os
import posixpath
from typing import NoReturn

from keenvpn.adapters.private_files import PrivateFileStore, StoreFailure
from keenvpn.application.ports import StoreReason
from keenvpn.domain.draft_session import MAX_DRAFT_SIZE
from keenvpn.domain.manager_metadata import metadata_revision, valid_metadata_revision


@dataclass(frozen=True, slots=True, repr=False)
class _StoredApplyFile:
    revision: str
    content: bytes


def _version(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_ctime_ns, info.st_mtime_ns, info.st_size,
            info.st_mode, info.st_uid, info.st_gid, info.st_nlink)


class ApplyPrivateFile(PrivateFileStore[_StoredApplyFile]):
    """Приватный файл с проверкой идентичности выбранного родителя."""

    max_size = 2 * MAX_DRAFT_SIZE
    revision_of = staticmethod(metadata_revision)

    def __init__(self, directory: str, file_name: str, parent_identity: tuple[int, int]) -> None:
        self.file_name = file_name
        super().__init__(directory)
        self._parent_identity = parent_identity

    def _raise(self, failure: StoreFailure, reason: StoreReason | str | None = None) -> NoReturn:
        # Наследуемые проверки каталога опираются на reason. Вид отказа
        # хранилища черновиков здесь не является кодом прикладного сценария.
        value = reason.value if isinstance(reason, StoreReason) else reason
        try:
            raise self.error_type(reason=value) from None
        except self.error_type as error:
            error.__context__ = None
            raise

    @contextmanager
    def _walk(self, path: str) -> Iterator[int]:
        with super()._walk(path) as directory:
            # Во время записи базовое хранилище повторно открывает итоговый
            # каталог. Проверяем и выбранного родителя, и устройство файла.
            parent_path = posixpath.dirname(self._directory)
            try:
                info = os.fstat(directory)
                if path == parent_path:
                    identity = info.st_dev, info.st_ino
                else:
                    with super()._walk(parent_path) as parent:
                        parent_info = os.fstat(parent)
                        identity = parent_info.st_dev, parent_info.st_ino
            except OSError:
                self._raise(StoreFailure.UNAVAILABLE, StoreReason.IO_ERROR)
            if identity != self._parent_identity or info.st_dev != self._parent_identity[0]:
                self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)
            yield directory

    def _open_directory(self, parent: int, name: str, *, create: bool, sync_parent: bool = False) -> int | None:
        directory = super()._open_directory(parent, name, create=create, sync_parent=sync_parent)
        if directory is None:
            return None
        try:
            if os.fstat(directory).st_dev != self._parent_identity[0]:
                self._raise(StoreFailure.UNSAFE, StoreReason.REPLACED)
        except BaseException:
            os.close(directory)
            raise
        return directory

    def directory_writable(self) -> bool:
        """Проверить доступ каталога операции без создания или синхронизации."""
        try:
            parent_path, name = self._location()
            with self._walk(parent_path) as parent:
                directory = self._open_directory(parent, name, create=False)
                if directory is None:
                    return os.access(".", os.W_OK | os.X_OK, dir_fd=parent, effective_ids=True)
                try:
                    self._check_identity(directory)
                    return os.access(".", os.W_OK | os.X_OK, dir_fd=directory, effective_ids=True)
                finally:
                    os.close(directory)
        except (self.error_type, OSError, NotImplementedError):
            return False

    def _decode(self, content: bytes) -> _StoredApplyFile:
        if not content or len(content) > self.max_size:
            self._raise(StoreFailure.INVALID)
        return _StoredApplyFile(self.revision_of(content), content)

    @contextmanager
    def pin_version(self, *, history: bool = False) -> Iterator[None]:
        """Удерживать файл и каталог до быстрой сверки после чтений и fsync.

        Блокировку применения держит вызывающий. Отдельный flock здесь
        помешал бы полной проверке копии и истории внутри этого контекста.
        """
        with self._walk(self._directory) as directory:
            def versions() -> dict[str, tuple[int, ...]]:
                if not history:
                    return {}
                return {
                    name: _version(os.stat(name, dir_fd=directory, follow_symlinks=False))
                    for name in os.listdir(directory) if name.startswith(("journal-", "receipt-")) and name != self.file_name
                }

            self._check_identity(directory)
            descriptor = self._open_current(directory)
            try:
                self._check_file_identity(directory, descriptor)
                parent = _version(os.fstat(directory))
                current = _version(os.fstat(descriptor))
                previous = versions()
                yield
                if versions() != previous:
                    self._raise(StoreFailure.CONFLICT)
                self._check_identity(directory)
                self._check_file_identity(directory, descriptor)
                if parent != _version(os.fstat(directory)) or current != _version(os.fstat(descriptor)):
                    self._raise(StoreFailure.CONFLICT)
            finally:
                os.close(descriptor)

    def read_confirmed(self, revision: str) -> bytes:
        """Вернуть байты только после проверки пути, прав и устойчивости ожидаемой версии."""
        if not valid_metadata_revision(revision):
            self._raise(StoreFailure.INVALID)
        with self._locked_directory(sync_parent=True) as directory:
            if directory is None:
                self._raise(StoreFailure.CONFLICT)
            stored = self._check_revision(directory, revision)
            self._confirm(directory, revision)
            return stored.content
