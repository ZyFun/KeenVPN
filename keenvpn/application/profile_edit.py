"""Одноразовый черновик библиотеки. Изменение конфигурации движка сюда не входит."""

from dataclasses import dataclass, replace
from enum import StrEnum
from uuid import UUID, uuid4

from keenvpn.application.contract import Conflict, ConflictState, ConflictSubject, ErrorCategory, ErrorDetail
from keenvpn.application.profile_library import (
    LibraryError, LibraryFailure, _same_parameters, checked_library_snapshot, library_error_detail,
)
from keenvpn.application.profile_reconciliation import (
    Catalog, Checkpoint, Difference, EditableLibrary, InterruptedEdit, Inventory, LibraryRecord, ProfileReader,
    ProfileStatus, changed, compare,
)
from keenvpn.domain.profile import ConnectionProfile, ProfileIdentity, validate_profile
from keenvpn.domain.source_baseline import BaselineSource


class Direction(StrEnum):
    EDIT = "Правка библиотеки"
    IMPORT = "Первый импорт из Xray в библиотеку"
    ACCEPT = "Обновление библиотеки из Xray"
    KEEP_BOTH = "Обновление из Xray с отдельной копией библиотечной версии"
    ROLLBACK = "Возврат прерванной правки библиотеки"


class EditIssue(StrEnum):
    STALE = "Источники изменились. Заново откройте список и проверьте изменения."
    INVALID = "Недопустимое значение поля. Проверьте формат и повторите ввод."
    SAME = "Изменений нет. Запись не требуется."
    LIMIT = "Достигнут предел записей в библиотеке."
    DENIED = "Операция недоступна для выбранной записи. Проверьте сведения в 3 → 1."


@dataclass(frozen=True, slots=True)
class EditPreview:
    direction: Direction
    target: UUID
    fields: tuple[str, ...]
    numbers: tuple[int, ...] = ()
    copy: UUID | None = None
    status: ProfileStatus | None = None
    remove: bool = False


@dataclass(frozen=True, slots=True)
class Reconciliation:
    items: tuple[ProfileStatus, ...]
    connected: bool

    @property
    def differences(self) -> int:
        return sum(item.state not in (Difference.UNBOUND, Difference.SAME)
                   or item.rules_changed or item.group_changed for item in self.items)


@dataclass(frozen=True, slots=True, repr=False)
class _Inspection:
    library: Catalog
    inventory: Inventory | None
    report: Reconciliation


@dataclass(frozen=True, slots=True, repr=False)
class _Draft:
    preview: EditPreview
    inspection: _Inspection
    record: LibraryRecord
    copy: ConnectionProfile | None = None


def _source_error(observed: Inventory, actual: Inventory | None) -> ErrorDetail | None:
    """Управление не входит в список файлов черновика. Не приписывать ему чужую ревизию."""
    conflicts = ()
    if actual is None or actual.revision != observed.revision:
        if actual is None:
            message, reason, found = "Источник Xray недоступен.", "xray_unavailable", ConflictState.UNKNOWN
        else:
            message, reason, found = "Изменена конфигурация Xray.", "xray_changed", ConflictState.CHANGED
        conflicts = (Conflict(ConflictSubject.SOURCE, ConflictState.PRESENT, found, BaselineSource.XRAY_CONFIGS),)
    elif actual.assignments != observed.assignments or actual.control != observed.control:
        if actual.control is None:
            message, reason = "Сведения об управлении профилями недоступны.", "profile_control_unavailable"
        else:
            message, reason = "Изменились привязки или управление профилями.", "profile_control_changed"
    else:
        return None
    return ErrorDetail(ErrorCategory.SOURCE_FAILED, LibraryFailure.CONFLICT.value,
                       message + " Откройте список и заново проверьте изменения.", reason, conflicts)


class ProfileEditHandler:
    """Номер нового выхода принимает смысл только в пределах конкретного прочитанного снимка."""

    name = "edit_profile"

    def __init__(self, library: EditableLibrary, reader: ProfileReader, *, limit: int = 999) -> None:
        self._library, self._reader, self._limit = library, reader, limit
        self._inspection: _Inspection | None = None
        self._draft: _Draft | None = None
        self._recovery: tuple[EditPreview, InterruptedEdit] | None = None

    def _read(self) -> _Inspection:
        catalog = self._library.catalog()
        snapshot = checked_library_snapshot(catalog.snapshot)
        if tuple(r.profile.identity for r in catalog.records) != snapshot.identities:
            raise LibraryError(LibraryFailure.INVALID)
        for record in catalog.records:
            validate_profile(record.profile)
        try:
            inventory = self._reader.read(snapshot)
        except Exception:
            inventory = None
        items = compare(catalog, inventory, self._reader)
        return _Inspection(catalog, inventory, Reconciliation(items, inventory is not None))

    def inspect(self) -> Reconciliation | ErrorDetail:
        self._inspection = None
        self.cancel()
        try:
            self._inspection = self._read()
            return self._inspection.report
        except Exception as error:
            return library_error_detail(error)

    def matches(self, parts) -> bool:
        """Не связывать номера списка Xray со сверкой по другому снимку."""
        state = self._inspection
        return bool(state and state.inventory and state.inventory.revision.parts == parts)

    def cancel(self) -> None:
        self._draft = self._recovery = None

    def _fresh(self, status: ProfileStatus) -> _Inspection | None:
        previous = self._inspection
        if previous is None or not any(item is status for item in previous.report.items):
            return None
        now = self._read()
        if (now.library.snapshot != previous.library.snapshot or now.report != previous.report
                or now.inventory and (now.inventory.revision != previous.inventory.revision
                                      or now.inventory.assignments != previous.inventory.assignments
                                      or now.inventory.control != previous.inventory.control)):
            return None
        return now

    def prepare_edit(self, status: ProfileStatus, field: str, value: str) -> EditPreview | EditIssue | ErrorDetail:
        self.cancel()
        try:
            now = self._fresh(status)
            if now is None:
                return EditIssue.STALE
            if not status.editable:
                return EditIssue.DENIED
            previous = next(r for r in now.library.records if r.profile.identity.profile_id == status.profile_id)
            try:
                edited = self._reader.change(previous.profile, field, value)
                validate_profile(edited)
            except Exception:
                return EditIssue.INVALID
            if (edited.identity.profile_id != status.profile_id
                    or edited.identity.protocol != previous.profile.identity.protocol):
                return EditIssue.INVALID
            if edited.identity == previous.profile.identity and _same_parameters(
                    edited.parameters, previous.profile.parameters):
                return EditIssue.SAME
            preview = EditPreview(Direction.EDIT, status.profile_id, (field,), status.numbers, status=status)
            self._draft = _Draft(preview, now, replace(previous, profile=edited))
            return preview
        except Exception as error:
            return library_error_detail(error)

    def prepare_transfer(self, status: ProfileStatus, *, keep_both: bool = False,
                         partner: int | None = None) -> EditPreview | EditIssue | ErrorDetail:
        self.cancel()
        try:
            now = self._fresh(status)
            if now is None:
                return EditIssue.STALE
            if (not status.transferable or not now.inventory or type(keep_both) is not bool
                    or keep_both and status.profile_id is None
                    or partner is not None and (type(partner) is not int or partner not in status.partners)):
                return EditIssue.DENIED
            if (keep_both or status.profile_id is None) and len(now.library.records) >= self._limit:
                return EditIssue.LIMIT
            numbers = status.numbers + ((partner,) if partner is not None else ())
            rows = tuple(p for p in now.inventory.endpoints if p.number in numbers)
            first = rows[0]
            point = Checkpoint(tuple(p.tag for p in rows), first.fields, now.inventory.rules, now.inventory.group)
            copy = None
            if status.profile_id is None:
                direction = Direction.IMPORT
                key = uuid4()
                profile = ConnectionProfile(ProfileIdentity(key, f"Профиль {key.hex[:8]}", first.parameters.protocol),
                                            first.parameters)
                fields = changed((), first.fields)
            else:
                direction = Direction.KEEP_BOTH if keep_both else Direction.ACCEPT
                key = status.profile_id
                old = next(r.profile for r in now.library.records if r.profile.identity.profile_id == key)
                fields = changed(self._reader.fields(old.parameters), first.fields)
                profile = ConnectionProfile(old.identity, replace(first.parameters, name=old.parameters.name))
                if keep_both:
                    copy = replace(old, identity=replace(old.identity, profile_id=uuid4()))
            preview = EditPreview(direction, key, fields, numbers, copy.identity.profile_id if copy else None, status)
            self._draft = _Draft(preview, now, LibraryRecord(profile, point), copy)
            return preview
        except Exception as error:
            return library_error_detail(error)

    def prepare_recovery(self) -> EditPreview | ErrorDetail | None:
        self.cancel()
        try:
            pending = self._library.pending_edit()
            if pending is None:
                return None
            preview = EditPreview(Direction.ROLLBACK, pending.target, (), copy=pending.copy, remove=pending.created)
            self._recovery = preview, pending
            return preview
        except Exception as error:
            return library_error_detail(error)

    def confirm(self, preview: EditPreview, *, confirmed: bool) -> EditIssue | ErrorDetail | None:
        draft, recovery = self._draft, self._recovery
        self.cancel()
        self._inspection = None
        if confirmed is not True:
            return EditIssue.DENIED
        source_error = None
        try:
            if recovery and recovery[0] is preview:
                self._library.rollback_edit(recovery[1])
                if self._library.pending_edit() is not None:
                    raise LibraryError(LibraryFailure.EDIT_PENDING)
                return None
            if draft is None or draft.preview is not preview:
                return EditIssue.STALE
            observed = draft.inspection.inventory

            def current() -> bool:
                nonlocal source_error
                if observed is None:
                    return preview.status.state is Difference.UNBOUND
                try:
                    actual = self._reader.read(draft.inspection.library.snapshot)
                except Exception:
                    actual = None
                source_error = _source_error(observed, actual)
                return source_error is None

            saved = self._library.commit_edit(
                draft.record, draft.inspection.library.snapshot.revision,
                create=preview.direction is Direction.IMPORT, copy=draft.copy, current=current,
            )
            if (type(saved) is not LibraryRecord or saved.point != draft.record.point
                    or saved.profile.identity != draft.record.profile.identity
                    or not _same_parameters(draft.record.profile.parameters, saved.profile.parameters)):
                raise LibraryError(LibraryFailure.WRITE_UNCONFIRMED)
            return None
        except Exception as error:
            # Сбой компенсации важнее исходной причины отказа.
            if source_error and type(error) is LibraryError and error.failure is LibraryFailure.CONFLICT:
                return source_error
            return library_error_detail(error, confirming=True)
