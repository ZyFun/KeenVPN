"""Чтение библиотеки и отдельное подтверждение добавления без применения в Xray."""

from dataclasses import dataclass, fields
from enum import StrEnum
from typing import Protocol

from keenvpn.application.contract import (
    ConflictState, ConflictSubject, ErrorCategory, ErrorDetail, OperationIdFactory, Result,
    failed, invalid_command, new_operation_id, revision_conflict, succeeded,
)
from keenvpn.application.ports import ConnectionProfileSource, StoreReason
from keenvpn.application.profile_preparation import ConnectionProfileFactory, ProfilePreparationError
from keenvpn.application.profiles import ConnectionProfileView
from keenvpn.domain.connection import SecretValue
from keenvpn.domain.profile import (
    PROFILE_FORMAT_VERSION, ConnectionProfile, ProfileIdentity, ProfileParameters, ProfileValidationError,
    validate_profile, validate_profile_identity,
)


@dataclass(frozen=True, slots=True, repr=False)
class LibrarySnapshot:
    """Приватная ревизия включает размещение и все записи, в том числе скрытые поля."""

    revision: str
    identities: tuple[ProfileIdentity, ...]


class LibraryFailure(StrEnum):
    UNAVAILABLE = "profile_library_unavailable"
    ATOMIC_UNAVAILABLE = "profile_atomic_unavailable"
    UNSAFE = "profile_library_unsafe"
    INVALID = "invalid_profile_library"
    BUSY = "profile_library_busy"
    EDIT_PENDING = "profile_edit_pending"
    RECOVERY_PENDING = "profile_recovery_pending"
    CONFLICT = "profile_revision_conflict"
    WRITE_FAILED = "profile_write_failed"
    WRITE_UNCONFIRMED = "profile_write_unconfirmed"


_MESSAGES = {
    LibraryFailure.UNAVAILABLE: "Библиотека на DATA недоступна. Проверьте размещение и доступ.",
    LibraryFailure.ATOMIC_UNAVAILABLE: "Недоступно атомарное переименование без замены файла.",
    LibraryFailure.UNSAFE: "Проверьте тип, владельца и права каталога и записей библиотеки.",
    LibraryFailure.INVALID: "Формат записи повреждён или не поддерживается. Проверьте библиотеку на DATA.",
    LibraryFailure.EDIT_PENDING: "Правка библиотеки прервана. Проверьте возврат в 3 → 3 с --edit-profile.",
    LibraryFailure.RECOVERY_PENDING: "Запись заблокирована. Сверьте журнал и возврат профиля в 2 → 5.",
    LibraryFailure.BUSY: "Другая операция удерживает блокировку.",
    LibraryFailure.CONFLICT: "Библиотека изменена. Откройте список и заново проверьте изменения.",
    LibraryFailure.WRITE_FAILED: "Не удалось сохранить профиль. Проверьте права и свободное место на DATA.",
    LibraryFailure.WRITE_UNCONFIRMED: "Сохранение не подтверждено. Сверьте UUID в 3 → 1 перед повтором.",
}


class LibraryError(Exception):
    """Наружу выходят только известные причины, без пути и содержимого файла."""

    def __init__(self, failure: LibraryFailure, *, reason: str | None = None) -> None:
        self.failure = failure
        self.reason = reason
        super().__init__(_MESSAGES[failure])


def library_error_detail(error: Exception, *, confirming: bool = False) -> ErrorDetail:
    """Переносить из порта только разрешённые коды, без текста и методов исключения."""
    failure = LibraryFailure.WRITE_UNCONFIRMED if confirming else LibraryFailure.UNAVAILABLE
    reason = None
    if type(error) is LibraryError and type(getattr(error, "failure", None)) is LibraryFailure:
        failure = error.failure
        value = getattr(error, "reason", None)
        if type(value) is str and value in StoreReason:
            reason = value
    conflicts = ()
    if confirming and failure is LibraryFailure.CONFLICT:
        conflicts = (revision_conflict(ConflictSubject.PROFILE_LIBRARY, ConflictState.PRESENT),)
    message = _MESSAGES[failure]
    if reason == StoreReason.NO_SPACE and failure is LibraryFailure.WRITE_FAILED:
        message = "Недостаточно места на DATA для сохранения профиля."
    category = ErrorCategory.INVALID_SOURCE_DATA if failure is LibraryFailure.INVALID else ErrorCategory.SOURCE_FAILED
    if failure is LibraryFailure.ATOMIC_UNAVAILABLE:
        category = ErrorCategory.UNSUPPORTED
    return ErrorDetail(category, failure.value, message, reason, conflicts)


def checked_library_snapshot(snapshot: LibrarySnapshot) -> LibrarySnapshot:
    """Проверить ответ порта до интерпретации полей версии 1."""
    if (type(snapshot) is not LibrarySnapshot or type(snapshot.revision) is not str or not snapshot.revision
            or type(snapshot.identities) is not tuple):
        raise LibraryError(LibraryFailure.INVALID)
    seen = set()
    for item in snapshot.identities:
        if (type(item) is not ProfileIdentity or type(item.format_version) is not int
                or item.format_version != PROFILE_FORMAT_VERSION):
            raise LibraryError(LibraryFailure.INVALID)
        try:
            validate_profile_identity(item)
        except ProfileValidationError:
            raise LibraryError(LibraryFailure.INVALID) from None
        if item.profile_id in seen:
            raise LibraryError(LibraryFailure.INVALID)
        seen.add(item.profile_id)
    return snapshot


def _same_parameters(expected: ProfileParameters, actual: ProfileParameters) -> bool:
    """Сравнить все поля модели из доверенного парсера без сериализации и вывода."""
    if type(actual) is not type(expected):
        return False
    for field in fields(expected):
        left, right = getattr(expected, field.name), getattr(actual, field.name)
        if type(left) is not type(right):
            return False
        if type(left) is SecretValue:
            left, right = left.reveal(), right.reveal()
            if type(left) is not str or type(right) is not str:
                return False
        if type(left) not in (str, int, type(None)) or left != right:
            return False
    return True


class ProfileLibrary(ConnectionProfileSource, Protocol):
    """Хранилище не получает доступа к управлению движком."""

    def snapshot(self) -> LibrarySnapshot: ...

    def create_profile(self, profile: ConnectionProfile, revision: str) -> ConnectionProfile:
        """Сверить ревизию под блокировкой, добавить и вернуть проверенную повторным чтением запись."""
        ...


@dataclass(frozen=True, slots=True)
class LibraryView:
    profiles: tuple[ConnectionProfileView, ...]

    def to_dict(self) -> dict[str, object]:
        return {"profiles": [item.to_dict() for item in self.profiles]}


@dataclass(frozen=True, slots=True)
class ProfileAddition:
    """Безопасный diff одного добавления. ID не служит разрешением на запись."""

    profile: ConnectionProfileView
    before: int

    def to_dict(self) -> dict[str, object]:
        return {"action": "add_to_library", "profile": self.profile.to_dict(),
                "before": self.before, "after": self.before + 1, "activate": False}


class ProfileLibraryHandler:
    """Один приватный черновик на запрос. В интерфейс выходит только представление.

    Подтверждение относится к конкретному предпросмотру этого экземпляра.
    Новый ввод, отказ и любая попытка записи лишают его силы.
    """

    name = "add_profile_link"

    def __init__(self, library: ProfileLibrary, factory: ConnectionProfileFactory | None = None,
                 *, operation_ids: OperationIdFactory = new_operation_id, max_profiles: int | None = None) -> None:
        self._library = library
        self._factory = factory
        self._operation_ids = operation_ids
        self._max_profiles = max_profiles
        self._pending: tuple[ProfileAddition, ConnectionProfile, str] | None = None

    def inspect(self) -> Result[LibraryView]:
        operation = self._operation_ids()
        try:
            snapshot = checked_library_snapshot(self._library.snapshot())
            view = LibraryView(tuple(
                ConnectionProfileView(str(item.profile_id), item.protocol, item.format_version, item.name is not None)
                for item in snapshot.identities
            ))
        except Exception as error:
            return failed(operation, "list_profiles", library_error_detail(error))
        return succeeded(operation, "list_profiles", view)

    def prepare(self, link: str) -> Result[ProfileAddition]:
        self._pending = None
        operation = self._operation_ids()
        if type(link) is not str or self._factory is None:
            return failed(operation, self.name, invalid_command())
        try:
            profile = self._factory.new_from_link(SecretValue(link))
        except ProfilePreparationError as error:
            return failed(operation, self.name, error.detail)
        except Exception:
            return failed(operation, self.name, ErrorDetail(
                ErrorCategory.SOURCE_FAILED, "profile_preparation_failed", "Не удалось подготовить профиль подключения.",
            ))
        try:
            snapshot = checked_library_snapshot(self._library.snapshot())
            if self._max_profiles is not None and len(snapshot.identities) >= self._max_profiles:
                return failed(operation, self.name, ErrorDetail(
                    ErrorCategory.UNSUPPORTED, "profile_list_limit",
                    "Достигнут предел профилей в списке. Добавление недоступно.",
                ))
            if any(item.profile_id == profile.identity.profile_id for item in snapshot.identities):
                raise LibraryError(LibraryFailure.CONFLICT)
            view = ProfileAddition(ConnectionProfileView(**profile.to_diagnostic()), len(snapshot.identities))
        except Exception as error:
            return failed(operation, self.name, library_error_detail(error))
        self._pending = view, profile, snapshot.revision
        return succeeded(operation, self.name, view)

    def confirm(self, preview: ProfileAddition, *, confirmed: bool) -> Result[ConnectionProfileView]:
        pending, self._pending = self._pending, None
        operation = self._operation_ids()
        if confirmed is not True or pending is None or pending[0] is not preview:
            return failed(operation, self.name, invalid_command())
        _, profile, revision = pending
        try:
            saved = self._library.create_profile(profile, revision)
            if type(saved) is not ConnectionProfile:
                raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED)
            validate_profile(saved)
            if (saved.identity.format_version != PROFILE_FORMAT_VERSION or saved.identity != profile.identity
                    or not _same_parameters(profile.parameters, saved.parameters)):
                raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED)
            view = ConnectionProfileView(**saved.to_diagnostic())
            if view != preview.profile:
                raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED)
        except Exception as error:
            return failed(operation, self.name, library_error_detail(error, confirming=True))
        return succeeded(operation, self.name, view)
