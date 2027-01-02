"""Порты: что прикладным сценариям нужно от внешних источников.

Реализации находятся в адаптерах или тестах и передаются сценарию при сборке.
Сценарии не импортируют конкретные адаптеры.
"""

from collections.abc import Callable
from contextlib import AbstractContextManager
from enum import StrEnum
from typing import Protocol
from uuid import UUID

from keenvpn.domain.connection import TrojanConnection
from keenvpn.domain.draft_session import DraftSession, StoredDraftSession
from keenvpn.domain.geodata import GeoDatabaseInventory
from keenvpn.domain.keenetic_native import KeeneticHotspotRuntime, KeeneticHotspotSettings, KeeneticRegistrations
from keenvpn.domain.keenetic_policy import KeeneticPolicySet
from keenvpn.domain.manager_metadata import ManagerMetadata, StoragePlacement, StoredManagerMetadata
from keenvpn.domain.profile import ConnectionProfile
from keenvpn.domain.routing import GeoIPCondition, GeoSiteCondition
from keenvpn.domain.routing_explanation import GeoMatch
from keenvpn.domain.routing_policy import RoutingPolicy
from keenvpn.domain.source_baseline import BaselineSource, SourceFingerprint
from keenvpn.domain.xkeen_config import XKeenInitParameters, XKeenList, XKeenListName, XKeenSettings
from keenvpn.domain.xray_config import XrayConfigSet
from keenvpn.domain.xray_process import XrayProcessObservation


class LinkRejection(StrEnum):
    """Почему парсер отклонил ссылку подключения."""

    INVALID = "invalid"
    UNSUPPORTED = "unsupported"


class ConnectionLinkRejected(ValueError):
    """Отказ парсера ссылки с безопасными кодами и заранее заданным текстом.

    Ни ссылка, ни её части не должны попадать в поля и сообщение.
    """

    def __init__(self, rejection: LinkRejection, code: str, message: str, *, reason: str | None = None) -> None:
        self.rejection = rejection
        self.code = code
        self.reason = reason
        super().__init__(message)


class ConnectionLinkParser(Protocol):
    """Разбор ссылки подключения в модель без сети, файлов и процессов."""

    def parse(self, link: str) -> TrojanConnection:
        """Вернуть модель или вызвать ConnectionLinkRejected."""
        ...


class ConnectionProfileSource(Protocol):
    """Чтение профиля по стабильному ID без изменения профиля и конфигурации."""

    def get_profile(self, profile_id: UUID) -> ConnectionProfile | None:
        """Вернуть профиль или None при отсутствии; при сбое — вызвать исключение."""
        ...


class RoutingPolicySource(Protocol):
    """Чтение действующих правил маршрутизации без их изменения."""

    def current_routing_policy(self) -> RoutingPolicy:
        """Вернуть правила; при невозможности чтения — вызвать исключение."""
        ...


class KeeneticPolicySource(Protocol):
    """Чтение действующего списка политик Keenetic без его изменения."""

    def current_policies(self) -> KeeneticPolicySet:
        """Вернуть политики; при невозможности чтения — вызвать исключение."""
        ...


class KeeneticHotspotSettingsSource(Protocol):
    """Чтение сохранённых настроек `ip/hotspot` отдельно от регистрации и runtime."""

    def current_hotspot_settings(self) -> KeeneticHotspotSettings:
        """Вернуть записи устройств и назначения сегментов; при сбое — вызвать исключение."""
        ...


class KeeneticRegistrationSource(Protocol):
    """Чтение реестра регистраций `known/host` без его изменения."""

    def current_registrations(self) -> KeeneticRegistrations:
        """Вернуть регистрации; при сбое — вызвать исключение."""
        ...


class KeeneticHotspotRuntimeSource(Protocol):
    """Чтение наблюдаемого состояния клиентов `show/ip/hotspot` на момент вызова."""

    def current_hotspot_runtime(self) -> KeeneticHotspotRuntime:
        """Вернуть наблюдения; при сбое — вызвать исключение."""
        ...


class XrayConfigSource(Protocol):
    """Чтение частей конфигурации Xray без их изменения и без запуска Xray."""

    def current_xray_config(self) -> XrayConfigSet:
        """Вернуть части в порядке загрузки; при сбое — вызвать исключение."""
        ...


class XKeenSettingsSource(Protocol):
    """Чтение `xkeen.json` целиком без вызова команд XKeen."""

    def current_xkeen_settings(self) -> XKeenSettings:
        """Вернуть настройки; при сбое — вызвать исключение."""
        ...


class XKeenInitSource(Protocol):
    """Чтение параметров init XKeen как данных, без исполнения и `source`."""

    def current_xkeen_init(self) -> XKeenInitParameters:
        """Вернуть присваивания; при сбое — вызвать исключение."""
        ...


class XKeenListSource(Protocol):
    """Чтение одного из трёх списков XKeen по имени с сохранением текста."""

    def current_xkeen_list(self, name: XKeenListName) -> XKeenList:
        """Вернуть список с этим именем; при сбое — вызвать исключение."""
        ...


class GeoDatabaseSource(Protocol):
    """Чтение инвентаря файлов геобаз: имена, наличие, размер, SHA-256 и известные метаданные."""

    def current_geo_databases(self) -> GeoDatabaseInventory:
        """Вернуть инвентарь со стандартными именами; при сбое — вызвать исключение."""
        ...


class XrayProcessSource(Protocol):
    """Наблюдение процесса Xray и ready-маркера чтением, без команд XKeen и init."""

    def current_xray_process(self) -> XrayProcessObservation:
        """Вернуть наблюдение на момент вызова; при сбое — вызвать исключение."""
        ...


class SourceFingerprintSource(Protocol):
    """Чтение исходного отпечатка управляемого источника без разбора содержимого и без изменения.

    Файлы и каталоги читаются без перехода по ссылкам и с проверкой
    неизменности во время чтения, native-настройки — тем же транспортом,
    что и при разборе. Отпечаток считается по прочитанным байтам или объекту.
    """

    def current_fingerprint(self, source: BaselineSource) -> SourceFingerprint:
        """Вернуть `present` с отпечатком или `absent` этого источника; при недоступности — RouterReadError."""
        ...


class RouterReadFailure(StrEnum):
    """Почему источник чтения роутера не получил данные.

    Ответ, который не удалось разобрать как документ своего формата (не UTF-8,
    не строгий JSON-объект, вложенная ошибка RCI), — этот отказ: данных нет.
    Корректный документ с нарушенной структурой записей — ошибка домена при
    разборе, не этот отказ.
    """

    MISSING = "missing"
    """Файл, каталог или команда чтения отсутствуют."""
    PERMISSION_DENIED = "permission_denied"
    """Нет прав на чтение файла, каталога или запуск команды."""
    UNSAFE = "unsafe"
    """Символическая ссылка в пути или объект неожиданного типа вместо файла или каталога."""
    TOO_LARGE = "too_large"
    """Данные превышают предел размера или числа файлов."""
    CHANGED = "changed"
    """Файл или каталог изменились во время чтения."""
    IO_ERROR = "io_error"
    """Ошибка ввода-вывода, запуска команды или сокета во время обмена."""
    TIMEOUT = "timeout"
    """Команда или запрос чтения не завершились за отведённое время."""
    EXIT_STATUS = "exit_status"
    """Команда чтения завершилась с неожиданным кодом возврата."""
    CONNECTION_FAILED = "connection_failed"
    """Локальный интерфейс управления роутера не принял соединение."""
    HTTP_STATUS = "http_status"
    """Локальный интерфейс управления ответил кодом, отличным от успеха, в том числе перенаправлением."""
    INVALID_RESPONSE = "invalid_response"
    """Ответ нарушает протокол, оборван или не является строгим JSON-объектом в UTF-8."""
    RCI_ERROR = "rci_error"
    """Ответ RCI содержит вложенный статус ошибки."""


_ROUTER_READ_MESSAGES = {
    RouterReadFailure.MISSING: "Данные источника отсутствуют на роутере.",
    RouterReadFailure.PERMISSION_DENIED: "Нет прав на чтение источника на роутере.",
    RouterReadFailure.UNSAFE: "Путь источника содержит символическую ссылку или объект неожиданного типа.",
    RouterReadFailure.TOO_LARGE: "Данные источника превышают допустимый размер.",
    RouterReadFailure.CHANGED: "Источник изменился во время чтения.",
    RouterReadFailure.IO_ERROR: "Ошибка ввода-вывода при чтении источника.",
    RouterReadFailure.TIMEOUT: "Чтение источника не завершилось вовремя.",
    RouterReadFailure.EXIT_STATUS: "Команда чтения источника завершилась с неожиданным кодом.",
    RouterReadFailure.CONNECTION_FAILED: "Локальный интерфейс управления роутера не принял соединение.",
    RouterReadFailure.HTTP_STATUS: "Локальный интерфейс управления роутера ответил неожиданным кодом.",
    RouterReadFailure.INVALID_RESPONSE: "Ответ локального интерфейса управления роутера повреждён.",
    RouterReadFailure.RCI_ERROR: "Локальный интерфейс управления роутера сообщил об ошибке в ответе.",
}


class RouterReadError(Exception):
    """Отказ источника чтения роутера с безопасным кодом и заранее заданным текстом.

    Пути, имена файлов, вывод команд, тело ответа и текст системной ошибки
    в поля и сообщение не попадают. Сценарий передаёт код в `reason` своего отказа.
    """

    def __init__(self, failure: RouterReadFailure) -> None:
        if type(failure) is not RouterReadFailure:
            raise TypeError("Отказ чтения роутера задаётся RouterReadFailure.")
        self.failure = failure
        super().__init__(_ROUTER_READ_MESSAGES[failure])


class GeoDataSource(Protocol):
    """Доверенный источник членства значений в наборах GeoIP и GeoSite."""

    def match(self, condition: GeoIPCondition | GeoSiteCondition, values: tuple[str, ...]) -> GeoMatch:
        """Вернуть результат и метаданные фактически использованной базы."""
        ...


class StoragePlacementSource(Protocol):
    """Чтение обнаруженного размещения собственных данных, истории и копий и лимитов истории.

    Источник только читает: не создаёт каталоги, не выбирает значения
    по умолчанию и не выводит лимиты из размера или свободного места раздела.
    Значение, которое не удалось определить, — `unknown`, которого нет — `absent`.
    """

    def current_storage_placement(self) -> StoragePlacement:
        """Вернуть размещение без неизвестных полей; при сбое — вызвать исключение."""
        ...


class MetadataStoreFailure(StrEnum):
    """Почему хранилище метаданных менеджера отказало."""

    UNAVAILABLE = "metadata_store_unavailable"
    """Каталог или его родитель отсутствует либо не читается."""
    UNSAFE = "metadata_store_unsafe"
    """Ссылка, неверные права, владелец или тип, защищённый или подменённый каталог."""
    BUSY = "metadata_store_busy"
    """Запись уже выполняет другая операция."""
    CONFLICT = "metadata_revision_conflict"
    """Текущая ревизия не совпала с ожидаемой."""
    INVALID = "invalid_stored_metadata"
    """Файл нарушает формат или имеет другую версию схемы; код домена — в `reason`."""
    WRITE_FAILED = "metadata_write_failed"
    """Запись не выполнена, прежний файл не заменён."""
    WRITE_UNCONFIRMED = "metadata_write_unconfirmed"
    """Новый файл виден, но сохранность переименования на диске не подтверждена."""


class StoreReason(StrEnum):
    """Уточнение отказа хранилищ приватных файлов менеджера — метаданных и черновика.

    Не используется для отказа формата файла: там `reason` — код домена.
    """

    INVALID_DIRECTORY = "invalid_directory"
    PROTECTED_DIRECTORY = "protected_directory"
    MISSING = "missing"
    SYMLINK = "symlink"
    NOT_DIRECTORY = "not_directory"
    NOT_REGULAR_FILE = "not_regular_file"
    OWNER = "owner"
    PERMISSIONS = "permissions"
    REPLACED = "replaced"
    NO_SPACE = "no_space"
    READ_ONLY = "read_only"
    PERMISSION_DENIED = "permission_denied"
    IO_ERROR = "io_error"


_METADATA_STORE_MESSAGES = {
    MetadataStoreFailure.UNAVAILABLE: "Каталог метаданных менеджера недоступен.",
    MetadataStoreFailure.UNSAFE: (
        "Каталог или файл метаданных менеджера небезопасен: ссылка, неверные права, владелец или тип."
    ),
    MetadataStoreFailure.BUSY: "Метаданные менеджера уже записывает другая операция.",
    MetadataStoreFailure.CONFLICT: "Метаданные менеджера изменились после чтения: запись отклонена.",
    MetadataStoreFailure.INVALID: "Файл метаданных менеджера повреждён или имеет неподдерживаемую версию схемы.",
    MetadataStoreFailure.WRITE_FAILED: "Не удалось записать метаданные менеджера: прежний файл сохранён.",
    MetadataStoreFailure.WRITE_UNCONFIRMED: (
        "Метаданные менеджера записаны, но сохранность на диске не подтверждена: перечитайте их."
    ),
}


class ManagerMetadataStoreError(Exception):
    """Отказ хранилища метаданных с безопасными кодами и заранее заданным текстом.

    Пути, имена файлов, содержимое и текст системной ошибки в поля
    и сообщение не попадают.
    """

    def __init__(self, failure: MetadataStoreFailure, *, reason: str | None = None) -> None:
        self.failure = failure
        self.reason = reason
        super().__init__(_METADATA_STORE_MESSAGES[failure])


class ManagerMetadataStore(Protocol):
    """Собственные метаданные менеджера отдельно от active configs.

    Ревизия — SHA-256 байтов файла. Запись сравнивает её с ожидаемой
    и при расхождении отказывает, не перезаписывая файл.
    """

    def read_metadata(self) -> StoredManagerMetadata | None:
        """Вернуть метаданные с ревизией или None, если их ещё нет; при отказе — ManagerMetadataStoreError."""
        ...

    def write_metadata(self, metadata: ManagerMetadata, expected_revision: str | None) -> str:
        """Записать при совпадении ревизии и вернуть новую.

        `expected_revision=None` означает, что метаданных быть не должно.
        Совпадающее содержимое не перезаписывается. При отказе — ManagerMetadataStoreError.
        """
        ...


class DraftStoreFailure(StrEnum):
    """Почему хранилище сессии черновика отказало."""

    UNAVAILABLE = "draft_store_unavailable"
    """Каталог или его родитель отсутствует либо не читается."""
    UNSAFE = "draft_store_unsafe"
    """Ссылка, неверные права, владелец или тип, защищённый или подменённый каталог."""
    BUSY = "draft_store_busy"
    """Черновик уже изменяет другая операция."""
    CONFLICT = "draft_revision_conflict"
    """Текущая ревизия не совпала с ожидаемой: черновик появился, исчез или изменился после чтения."""
    INVALID = "invalid_stored_draft"
    """Файл нарушает формат или имеет другую версию схемы; код домена — в `reason`."""
    WRITE_FAILED = "draft_write_failed"
    """Создание, замена или удаление не выполнено, прежнее состояние файла сохранено."""
    WRITE_UNCONFIRMED = "draft_write_unconfirmed"
    """Создание, замена или удаление видно, но сохранность на диске не подтверждена."""


_DRAFT_STORE_MESSAGES = {
    DraftStoreFailure.UNAVAILABLE: "Каталог черновика недоступен.",
    DraftStoreFailure.UNSAFE: "Каталог или файл черновика небезопасен: ссылка, неверные права, владелец или тип.",
    DraftStoreFailure.BUSY: "Черновик уже изменяет другая операция.",
    DraftStoreFailure.CONFLICT: "Черновик изменился после чтения: операция отклонена.",
    DraftStoreFailure.INVALID: "Файл черновика повреждён или имеет неподдерживаемую версию схемы.",
    DraftStoreFailure.WRITE_FAILED: "Не удалось изменить черновик: прежнее состояние файла сохранено.",
    DraftStoreFailure.WRITE_UNCONFIRMED: "Черновик изменён, но сохранность на диске не подтверждена: перечитайте его.",
}


class DraftSessionStoreError(Exception):
    """Отказ хранилища черновика с безопасными кодами и заранее заданным текстом.

    Пути, имена файлов, содержимое и текст системной ошибки в поля
    и сообщение не попадают.
    """

    def __init__(self, failure: DraftStoreFailure, *, reason: str | None = None) -> None:
        self.failure = failure
        self.reason = reason
        super().__init__(_DRAFT_STORE_MESSAGES[failure])


class DraftSessionReader(Protocol):
    """Чтение одной сессии черновика вместе с ревизией её байтов."""

    def read_draft(self) -> StoredDraftSession | None:
        """Вернуть сессию с ревизией или None, если черновика нет; при отказе — DraftSessionStoreError."""
        ...


class LockedDraftSession(DraftSessionReader, Protocol):
    """Сессия под блокировкой применения."""

    def check_close_applied_draft(self, expected_revision: str, operation_id: str | None = None) -> None:
        """Проверить известные препятствия закрытию без записи."""
        ...

    def close_applied_draft(self, expected_revision: str, operation_id: str) -> None:
        """Сохранить закрываемую сессию отдельно и подтвердить её полную ревизию."""
        ...


class DraftApplyLock(Protocol):
    """Эксклюзивная координация применения и операций записи черновика."""

    def lock_for_apply(self) -> AbstractContextManager[LockedDraftSession | None]:
        """Удерживать общую блокировку чтения и завершения применённой сессии.

        При занятой блокировке — DraftSessionStoreError с видом BUSY без
        ожидания. None означает, что самого хранилища ещё нет. Операции через
        возвращённый объект допустимы только внутри контекста.
        """
        ...


class DraftSessionStore(DraftSessionReader, Protocol):
    """Одна сессия черновика менеджера отдельно от active configs.

    Ревизия — SHA-256 байтов файла. Создание не перезаписывает существующий
    черновик, замена и удаление сверяют ревизию; при расхождении — отказ без изменения
    файла. Отсутствие черновика закрепляется на диске отдельным вызовом.
    При замене или удалении сессии переключения под общей блокировкой
    обязательно проверить завершённость попыток в журнале применения.
    Хранилище ничего не применяет к конфигурации.
    """

    def create_draft(self, session: DraftSession, *, before_publish: Callable[[], bool] | None = None) -> str:
        """Создать отсутствующую сессию. Выполнить проверку под общей с библиотекой блокировкой."""
        ...

    def replace_draft(self, session: DraftSession, expected_revision: str) -> str:
        """Заменить существующую сессию и вернуть SHA-256 записанных байтов после fsync.

        Ожидается полная ревизия файла, не токен интерфейса. Другой или
        отсутствующий файл — `draft_revision_conflict` без записи; повреждённый
        не перезаписывается. Блокировка и защита подмены общие с созданием
        и удалением. Неподтверждённый fsync не считается успехом.
        """
        ...

    def remove_draft(self, expected_revision: str) -> None:
        """Удалить черновик с этой ревизией; другой или отсутствующий — `draft_revision_conflict`."""
        ...

    def confirm_draft_absent(self) -> None:
        """Закрепить на диске отсутствие черновика; появившийся — `draft_revision_conflict` без удаления."""
        ...
