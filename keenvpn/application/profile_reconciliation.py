"""Трёхсторонняя сверка. Приватные поля и технические ключи не входят в отчёт."""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable
from uuid import UUID

from keenvpn.application.profile_library import LibrarySnapshot, ProfileLibrary
from keenvpn.domain.profile import ConnectionProfile, ProfileParameters
from keenvpn.domain.source_baseline import SourceFingerprint


@dataclass(frozen=True, slots=True, repr=False)
class Checkpoint:
    """Подтверждённые пути и отпечатки полей внутри приватной записи профиля."""

    tags: tuple[str, ...]
    fields: tuple[tuple[str, str], ...]
    rules: str
    group: str


@dataclass(frozen=True, slots=True, repr=False)
class LibraryRecord:
    profile: ConnectionProfile
    point: Checkpoint | None = None


@dataclass(frozen=True, slots=True, repr=False)
class Catalog:
    snapshot: LibrarySnapshot
    records: tuple[LibraryRecord, ...]


@dataclass(frozen=True, slots=True, repr=False)
class InterruptedEdit:
    revision: str
    target: UUID
    created: bool
    copy: UUID | None


@runtime_checkable
class EditableLibrary(ProfileLibrary, Protocol):
    def catalog(self) -> Catalog: ...
    def pending_edit(self) -> InterruptedEdit | None: ...
    def rollback_edit(self, pending: InterruptedEdit) -> None: ...
    def commit_edit(self, record: LibraryRecord, revision: str, *, create: bool,
                    copy: ConnectionProfile | None, current: Callable[[], bool]) -> LibraryRecord: ...


@dataclass(frozen=True, slots=True, repr=False)
class Endpoint:
    tag: str | None
    number: int
    family: str
    parameters: ProfileParameters | None
    fields: tuple[tuple[str, str], ...]
    in_group: bool
    in_rules: bool
    ambiguous: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class Inventory:
    revision: SourceFingerprint
    endpoints: tuple[Endpoint, ...]
    rules: str
    group: str
    ambiguous: bool = False
    assignments: tuple[tuple[UUID, tuple[str, ...]], ...] | None = None
    control: str | None = None


class ProfileReader(Protocol):
    requires_assignment: bool

    def read(self, snapshot: LibrarySnapshot) -> Inventory: ...
    def fields(self, parameters: ProfileParameters) -> tuple[tuple[str, str], ...]: ...
    def change(self, profile: ConnectionProfile, field: str, value: str) -> ConnectionProfile: ...


class Difference(StrEnum):
    UNBOUND = "Привязки к Xray нет."
    NO_TAG = "У выхода нет пригодного тега. Доступен только просмотр."
    NEW = "Новый выход Xray. Импорт не подтверждён."
    SAME = "Параметры согласованы."
    LOCAL = "Изменена библиотека."
    REMOTE = "Изменены параметры Xray."
    BOTH = "Изменения с обеих сторон. Выберите версию."
    LOST = "Выход исчез или сменил тег. Сопоставление потеряно."
    AMBIGUOUS = "Привязка неоднозначна. Доступен только просмотр."
    UNSUPPORTED = "Формат выхода не поддержан. Доступен только просмотр."
    UNAVAILABLE = "Сверка недоступна. Проверьте источник Xray."
    UNVERIFIED = "Нет подтверждённой точки сверки для этих выходов."


@dataclass(frozen=True, slots=True)
class ProfileStatus:
    """Номера относятся только к показанному снимку. Владелец записи определяется UUID."""

    profile_id: UUID | None
    numbers: tuple[int, ...]
    state: Difference
    local: tuple[str, ...] = ()
    remote: tuple[str, ...] = ()
    rules_changed: bool = False
    group_changed: bool = False
    in_group: bool = False
    in_rules: bool = False
    partners: tuple[int, ...] = ()
    paths: tuple[tuple[int, tuple[str, ...]], ...] = ()

    @property
    def editable(self) -> bool:
        return self.state in (Difference.UNBOUND, Difference.SAME, Difference.LOCAL,
                              Difference.REMOTE, Difference.BOTH)

    @property
    def transferable(self) -> bool:
        return self.state in (Difference.NEW, Difference.REMOTE, Difference.BOTH, Difference.UNVERIFIED)


def changed(before, after) -> tuple[str, ...]:
    previous = dict(before)
    return tuple(name for name, value in after if previous.get(name) != value)


def _compatible(left: Endpoint, right: Endpoint) -> bool:
    return (left.parameters is not None and right.parameters is not None
            and {left.family, right.family} == {"ipv4", "ipv6"} and left.fields == right.fields)


def compare(catalog: Catalog, inventory: Inventory | None, reader: ProfileReader) -> tuple[ProfileStatus, ...]:
    """Использовать только подтверждённые ключи. Не переназначать исчезнувший путь новому выходу."""
    endpoints = {item.tag: item for item in inventory.endpoints if item.tag} if inventory else {}
    trusted = dict(inventory.assignments) if inventory and inventory.assignments is not None else None
    owners = {}
    assignments = {}
    conflicts = set()
    missing = False
    for record in catalog.records:
        uid = record.profile.identity.profile_id
        tags = record.point.tags if record.point else ()
        if trusted is not None:
            if uid not in trusted or record.point and set(tags) != set(trusted[uid]):
                conflicts.add(uid)
                tags = tuple(set(tags) | set(trusted.get(uid, ())))
            else:
                tags = trusted[uid]
        assignments[uid] = tags
        for tag in tags:
            if tag in owners:
                conflicts.update((uid, owners[tag]))
            owners[tag] = uid
            missing |= tag not in endpoints

    results = []
    for record in catalog.records:
        uid, point = record.profile.identity.profile_id, record.point
        tags = assignments[uid]
        paths = tuple(endpoints[tag] for tag in tags if tag in endpoints)
        numbers = tuple(p.number for p in paths)
        uncertain = uid in conflicts or any(path.ambiguous for path in paths)
        if uncertain:
            state = Difference.AMBIGUOUS
        elif inventory is None and reader.requires_assignment:
            state = Difference.UNAVAILABLE
        elif not tags:
            state = Difference.UNBOUND
        elif inventory is None:
            state = Difference.UNAVAILABLE
        elif inventory.ambiguous:
            state = Difference.AMBIGUOUS
        elif len(paths) != len(tags):
            state = Difference.LOST
        elif any(p.parameters is None for p in paths):
            state = Difference.UNSUPPORTED
        elif len(paths) > 1 and (len(paths) != 2 or not _compatible(*paths)):
            state = Difference.AMBIGUOUS
        elif point is None:
            results.append(ProfileStatus(uid, numbers, Difference.UNVERIFIED,
                                         remote=changed(reader.fields(record.profile.parameters), paths[0].fields),
                                         in_group=any(p.in_group for p in paths), in_rules=any(p.in_rules for p in paths)))
            continue
        else:
            local = changed(point.fields, reader.fields(record.profile.parameters))
            remote = changed(point.fields, paths[0].fields)
            state = (Difference.BOTH if local and remote else Difference.REMOTE if remote
                     else Difference.LOCAL if local else Difference.SAME)
            results.append(ProfileStatus(uid, numbers, state, local, remote,
                                         point.rules != inventory.rules, point.group != inventory.group,
                                         any(p.in_group for p in paths), any(p.in_rules for p in paths)))
            continue
        if point and inventory and not inventory.ambiguous and not uncertain:
            # Разрешение на запись и возможность сравнить сохранившийся путь независимы.
            local = changed(point.fields, reader.fields(record.profile.parameters))
            by_path = tuple((path.number, keys) for path in paths
                            if path.parameters is not None and (keys := changed(point.fields, path.fields)))
            remote = tuple(dict.fromkeys(key for _, keys in by_path for key in keys))
            results.append(ProfileStatus(uid, numbers, state, local, remote,
                                         point.rules != inventory.rules, point.group != inventory.group,
                                         any(p.in_group for p in paths), any(p.in_rules for p in paths),
                                         paths=by_path))
        else:
            results.append(ProfileStatus(uid, numbers, state))

    if inventory:
        fresh = tuple(item for item in inventory.endpoints if item.tag not in owners)
        # У всех выходов одной группы одинаковый набор возможных партнёров.
        # Общие кортежи сохраняют исходный порядок, даже если в группе тысячи путей.
        opposite = {"ipv4": "ipv6", "ipv6": "ipv4"}
        groups = {}
        for item in fresh:
            if item.parameters is not None and not item.ambiguous and item.family in opposite:
                groups.setdefault((item.fields, item.family), []).append(item.number)
        candidates = {key: tuple(numbers) for key, numbers in groups.items()}
        for item in fresh:
            if item.tag is None:
                state = Difference.NO_TAG
            elif missing or conflicts or inventory.ambiguous or item.ambiguous:
                state = Difference.AMBIGUOUS
            elif item.parameters is None:
                state = Difference.UNSUPPORTED
            else:
                state = Difference.NEW
            partners = ()
            if state is Difference.NEW and item.family in opposite:
                partners = candidates.get((item.fields, opposite[item.family]), ())
            results.append(ProfileStatus(None, (item.number,), state, in_group=item.in_group,
                                         in_rules=item.in_rules, partners=partners))
    return tuple(results)
