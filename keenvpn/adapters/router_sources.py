"""Источники чтения роутера: файлы Entware, процесс Xray и состояние Keenetic через локальный RCI.

Каждый класс реализует один порт чтения и передаёт прочитанные байты, вывод
команды или ответ RCI существующим преобразователям адаптеров; источник
исходных отпечатков черновика вместо разбора считает их хеши. Пути —
константы проверенной платформы (KN-1811, Entware в `/opt`); корень
подменяется только в тестах. Файлы читаются без перехода по ссылкам и с
пределами размера (`entware_files`), команда — массивом аргументов без shell,
с таймаутом, пустым окружением и проверкой кода возврата, ресурсы RCI —
одним запросом `GET` на адрес обратной петли (`keenetic_rci_http`). Ничего не
записывается и не запускается, кроме `pidof`; команды XKeen и init не
вызываются, init читается как текст. Успешное чтение не подтверждает работу VPN.
"""

from collections.abc import Callable
import os
import posixpath
import selectors
import stat
import subprocess
import time

from keenvpn.adapters.entware_files import (
    digest_file, digest_files, fail_read, file_version, read_file, read_file_with_metadata, read_files, read_files_with_metadata,
    regular_file_exists,
)
from keenvpn.adapters.geodata_files import XRAY_ASSET_DIRECTORY, geo_inventory_from_digests
from keenvpn.adapters.keenetic_rci import (
    hotspot_runtime_from_rci, hotspot_settings_from_rci, policies_from_rci, registrations_from_rci,
)
from keenvpn.adapters.keenetic_rci_http import RciResource, read_rci
from keenvpn.adapters.xkeen_files import (
    XKEEN_INIT_PATH, XKEEN_LIST_DIRECTORY, XKEEN_SETTINGS_PATH, xkeen_init_from_bytes, xkeen_list_from_bytes,
    xkeen_settings_from_bytes,
)
from keenvpn.adapters.xkeen_runtime import XKEEN_READY_MARKER_PATH, XRAY_PROCESS_NAME, xray_process_from_pidof
from keenvpn.adapters.xray_configs import XRAY_CONFIG_DIRECTORY, xray_config_from_files
from keenvpn.application.draft_backup import BackupFile, BackupSourceContent, BackupXrayDirectory, FileMetadata
from keenvpn.application.ports import RouterReadError, RouterReadFailure
from keenvpn.domain.config_document import valid_document_name
from keenvpn.domain.geodata import GeoDatabaseInventory
from keenvpn.domain.keenetic_native import KeeneticHotspotRuntime, KeeneticHotspotSettings, KeeneticRegistrations
from keenvpn.domain.keenetic_policy import KeeneticPolicySet
from keenvpn.domain.manager_metadata import valid_storage_path
from keenvpn.domain.source_baseline import (
    BaselineSource, FingerprintState, SourceFingerprint, canonical_native_bytes, native_fingerprint,
)
from keenvpn.domain.xkeen_config import XKeenInitParameters, XKeenList, XKeenListName, XKeenSettings
from keenvpn.domain.xray_config import XrayConfigSet
from keenvpn.domain.xray_process import XrayProcessObservation


KIB = 1024
MIB = 1024 * KIB
XRAY_PART_LIMIT = 1 * MIB
"""Предел одной части конфигурации Xray."""
XRAY_PART_COUNT_LIMIT = 64
"""Предел числа частей `*.json` в каталоге конфигураций."""
XRAY_PARTS_TOTAL_LIMIT = 8 * MIB
"""Предел суммарного размера частей."""
XKEEN_SETTINGS_LIMIT = 256 * KIB
XKEEN_INIT_LIMIT = 1 * MIB
XKEEN_LIST_LIMIT = 256 * KIB
GEO_DATABASE_LIMIT = 256 * MIB
"""Предел одного файла геобазы; файл не загружается в память, SHA-256 считается потоком."""
GEO_DATABASE_COUNT_LIMIT = 32
PIDOF_PATH = "/opt/bin/pidof"
"""`pidof` BusyBox Entware: во встроенной системе Keenetic его нет."""
PIDOF_TIMEOUT = 3.0
"""Секунды на `pidof`; после таймаута процесс завершается."""
PIDOF_OUTPUT_LIMIT = 64 * KIB
_OUTPUT_CHUNK = 64 * KIB

CommandRunner = Callable[[tuple[str, ...], float, int], tuple[int, bytes]]
"""Запуск команды чтения: аргументы, таймаут, предел вывода → код возврата и stdout; отказ — RouterReadError."""
RciReader = Callable[[RciResource], dict[str, object]]
"""Чтение одного ресурса RCI → разобранный JSON-объект; отказ — RouterReadError."""


def _file_metadata(info: os.stat_result) -> FileMetadata:
    return FileMetadata(stat.S_IMODE(info.st_mode), info.st_uid, info.st_gid)


def _collect_output(process: subprocess.Popen, deadline: float, limit: int, chunks: list[bytes]) -> RouterReadFailure | None:
    """Читать stdout до конца порциями, не больше `limit` байт и до крайнего срока; вернуть отказ или None."""
    descriptor = process.stdout.fileno()
    size = 0
    with selectors.DefaultSelector() as selector:
        selector.register(descriptor, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not selector.select(remaining):
                return RouterReadFailure.TIMEOUT
            # Не больше предела плюс один байт: этого достаточно, чтобы отклонить лишний вывод.
            chunk = os.read(descriptor, min(_OUTPUT_CHUNK, limit + 1 - size))
            if not chunk:
                return None
            size += len(chunk)
            if size > limit:
                return RouterReadFailure.TOO_LARGE
            chunks.append(chunk)


def run_read_command(arguments: tuple[str, ...], timeout: float, limit: int) -> tuple[int, bytes]:
    """Запустить команду массивом аргументов без shell и вернуть код возврата и stdout.

    stdin закрыт, окружение пустое, stderr отбрасывается и в сообщения не
    попадает. stdout читается порциями, всего не больше `limit` плюс один байт,
    в пределах общего срока `timeout`: лишний вывод и истёкший срок завершают
    процесс, не дожидаясь его окончания. Отказ запуска, таймаут и вывод
    больше `limit` — `RouterReadError`.
    """
    deadline = time.monotonic() + timeout
    try:
        process = subprocess.Popen(
            list(arguments), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={}, close_fds=True,
        )
    except FileNotFoundError:
        fail_read(RouterReadFailure.MISSING)
    except PermissionError:
        fail_read(RouterReadFailure.PERMISSION_DENIED)
    except (OSError, subprocess.SubprocessError):
        fail_read(RouterReadFailure.IO_ERROR)
    chunks: list[bytes] = []
    status = None
    try:
        failure = _collect_output(process, deadline, limit, chunks)
        if failure is None:
            try:
                status = process.wait(max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure = RouterReadFailure.TIMEOUT
    except OSError:
        failure = RouterReadFailure.IO_ERROR
    finally:
        # Процесс, не завершившийся сам, завершается при любом исходе, включая прерывание.
        if process.poll() is None:
            process.kill()
            process.wait()
        process.stdout.close()
    if failure is not None:
        fail_read(failure)
    return status, b"".join(chunks)


def _under(root: str, path: str) -> str:
    """Путь платформы внутри корня; корень, отличный от `/`, задают только тесты."""
    if root == "/":
        return path
    if not valid_storage_path(root):
        raise ValueError("Корень источников чтения роутера задаётся абсолютным нормализованным путём.")
    return root + path


class XrayConfigFiles:
    """`XrayConfigSource`: части `*.json` каталога конфигураций Xray, по порядку имён.

    Подкаталоги пропускаются, как при загрузке каталога Xray; ссылка или
    объект другого типа с окончанием `.json` — отказ всего чтения.
    """

    def __init__(self, *, root: str = "/") -> None:
        self._directory = _under(root, XRAY_CONFIG_DIRECTORY)

    def current_xray_config(self) -> XrayConfigSet:
        files = read_files(
            self._directory, ".json", file_limit=XRAY_PART_LIMIT, total_limit=XRAY_PARTS_TOTAL_LIMIT,
            count_limit=XRAY_PART_COUNT_LIMIT,
        )
        return xray_config_from_files(files)


class XKeenSettingsFile:
    """`XKeenSettingsSource`: `xkeen.json` целиком."""

    def __init__(self, *, root: str = "/") -> None:
        self._path = _under(root, XKEEN_SETTINGS_PATH)

    def current_xkeen_settings(self) -> XKeenSettings:
        return xkeen_settings_from_bytes(read_file(self._path, XKEEN_SETTINGS_LIMIT))


class XKeenInitFile:
    """`XKeenInitSource`: текст стартового сценария XKeen как данные; сценарий не исполняется."""

    def __init__(self, *, root: str = "/") -> None:
        self._path = _under(root, XKEEN_INIT_PATH)

    def current_xkeen_init(self) -> XKeenInitParameters:
        return xkeen_init_from_bytes(read_file(self._path, XKEEN_INIT_LIMIT))


class XKeenListFiles:
    """`XKeenListSource`: один из трёх списков каталога XKeen по имени."""

    def __init__(self, *, root: str = "/") -> None:
        self._directory = _under(root, XKEEN_LIST_DIRECTORY)

    def current_xkeen_list(self, name: XKeenListName) -> XKeenList:
        if type(name) is not XKeenListName:
            raise TypeError("Список XKeen задаётся XKeenListName.")
        return xkeen_list_from_bytes(name, read_file(posixpath.join(self._directory, name.value), XKEEN_LIST_LIMIT))


class GeoDatabaseFiles:
    """`GeoDatabaseSource`: размер и SHA-256 файлов `*.dat` каталога геобаз.

    Отсутствующие стандартные базы описываются как отсутствующие; отсутствие
    самого каталога — отказ. Источник и версия базы не выводятся из имени файла.
    """

    def __init__(self, *, root: str = "/") -> None:
        self._directory = _under(root, XRAY_ASSET_DIRECTORY)

    def current_geo_databases(self) -> GeoDatabaseInventory:
        files = digest_files(
            self._directory, ".dat", file_limit=GEO_DATABASE_LIMIT, count_limit=GEO_DATABASE_COUNT_LIMIT,
        )
        return geo_inventory_from_digests(files)


class GeoCandidateFiles:
    """Полные кандидатные байты по проверенному имени из того же каталога геобаз.

    Ожидание SHA берётся из сессии, а не пересчитывается для принятия нового
    файла. Этот источник не выдаёт свидетельств категорий.
    """

    def __init__(self, *, root: str = "/") -> None:
        self._directory = _under(root, XRAY_ASSET_DIRECTORY)

    def asset_guard(self, names: tuple[str, ...]) -> Callable[[], bool]:
        """Версии всех обязательных геобаз должны совпасть по обе стороны полного чтения."""
        if not names or not all(valid_document_name(name) for name in names):
            fail_read(RouterReadFailure.UNSAFE)
        paths = tuple(posixpath.join(self._directory, name) for name in names)
        versions = tuple(file_version(path) for path in paths)
        if None in versions:
            fail_read(RouterReadFailure.MISSING)
        return lambda: tuple(file_version(path) for path in paths) == versions

    def read_asset(self, name: str, limit: int) -> bytes:
        """Читать весь файл без ссылок и с контролем подмены; частичный ответ запрещён."""
        if not valid_document_name(name) or type(limit) is not int or not 0 < limit <= GEO_DATABASE_LIMIT:
            fail_read(RouterReadFailure.UNSAFE)
        return read_file(posixpath.join(self._directory, name), limit)


class XrayProcessObserver:
    """`XrayProcessSource`: вывод `pidof xray` и наличие маркера готовности XKeen.

    `pidof` с кодом 0 и PID либо с кодом 1 и пустым выводом — наблюдение;
    другое сочетание — отказ `exit_status`. Затем проверяется маркер без
    перехода по ссылке: отсутствие файла или каталога — маркера нет.
    Между двумя наблюдениями состояние может измениться.
    """

    def __init__(self, *, root: str = "/", run: CommandRunner = run_read_command) -> None:
        if not callable(run):
            raise TypeError("Запуск команды задаётся вызываемым объектом.")
        self._marker = _under(root, XKEEN_READY_MARKER_PATH)
        self._run = run

    def current_xray_process(self) -> XrayProcessObservation:
        status, output = self._run((PIDOF_PATH, XRAY_PROCESS_NAME), PIDOF_TIMEOUT, PIDOF_OUTPUT_LIMIT)
        if type(status) is not int or type(output) is not bytes:
            raise TypeError("Запуск команды вернул результат неверного типа.")
        if not ((status == 0 and output.strip()) or (status == 1 and not output)):
            fail_read(RouterReadFailure.EXIT_STATUS)
        return xray_process_from_pidof(output, regular_file_exists(self._marker))


class _RciSource:
    """Общая часть источников состояния Keenetic: один запрос RCI на вызов порта."""

    def __init__(self, *, read: RciReader = read_rci) -> None:
        if not callable(read):
            raise TypeError("Чтение RCI задаётся вызываемым объектом.")
        self._read = read

    def _payload(self, resource: RciResource) -> dict[str, object]:
        payload = self._read(resource)
        if type(payload) is not dict:
            raise TypeError("Чтение RCI вернуло результат неверного типа.")
        return payload


class KeeneticPoliciesRci(_RciSource):
    """`KeeneticPolicySource`: настроенные политики из `ip/policy`."""

    def current_policies(self) -> KeeneticPolicySet:
        return policies_from_rci(self._payload(RciResource.POLICIES))


class KeeneticHotspotSettingsRci(_RciSource):
    """`KeeneticHotspotSettingsSource`: сохранённые настройки hotspot из `ip/hotspot`."""

    def current_hotspot_settings(self) -> KeeneticHotspotSettings:
        return hotspot_settings_from_rci(self._payload(RciResource.HOTSPOT_SETTINGS))


class KeeneticRegistrationsRci(_RciSource):
    """`KeeneticRegistrationSource`: реестр регистраций из `known/host`."""

    def current_registrations(self) -> KeeneticRegistrations:
        return registrations_from_rci(self._payload(RciResource.REGISTRATIONS))


class KeeneticHotspotRuntimeRci(_RciSource):
    """`KeeneticHotspotRuntimeSource`: наблюдаемое состояние клиентов из `show/ip/hotspot` на момент запроса."""

    def current_hotspot_runtime(self) -> KeeneticHotspotRuntime:
        return hotspot_runtime_from_rci(self._payload(RciResource.HOTSPOT_RUNTIME))


class SourceFingerprints(_RciSource):
    """`SourceFingerprintSource`: исходные отпечатки файлов Xray и XKeen и native-настроек Keenetic.

    Файлы читаются потоком теми же путями и с теми же пределами, что источники
    разбора, без перехода по ссылкам и с проверкой неизменности; содержимое не
    разбирается. Отпечаток файла — SHA-256 байтов, каталога частей Xray —
    SHA-256 каждого `*.json` по порядку имён; подкаталоги пропускаются, ссылка
    с окончанием `.json` — отказ. Отсутствие файла, каталога или его родителя
    — `absent`; пустой файл и пустой каталог — `present`. Ресурс RCI читается
    одним запросом, отпечаток — SHA-256 канонического JSON всего объекта.
    Прочие отказы чтения проходят наружу.
    """

    def __init__(self, *, root: str = "/", read: RciReader = read_rci) -> None:
        super().__init__(read=read)
        lists = _under(root, XKEEN_LIST_DIRECTORY)
        self._xray = _under(root, XRAY_CONFIG_DIRECTORY)
        self._files = {
            BaselineSource.XKEEN_SETTINGS: (_under(root, XKEEN_SETTINGS_PATH), XKEEN_SETTINGS_LIMIT),
            BaselineSource.XKEEN_INIT: (_under(root, XKEEN_INIT_PATH), XKEEN_INIT_LIMIT),
            BaselineSource.XKEEN_PORT_EXCLUDE: (
                posixpath.join(lists, XKeenListName.PORT_EXCLUDE.value), XKEEN_LIST_LIMIT,
            ),
            BaselineSource.XKEEN_PORT_PROXYING: (
                posixpath.join(lists, XKeenListName.PORT_PROXYING.value), XKEEN_LIST_LIMIT,
            ),
            BaselineSource.XKEEN_IP_EXCLUDE: (posixpath.join(lists, XKeenListName.IP_EXCLUDE.value), XKEEN_LIST_LIMIT),
        }
        self._resources = {
            BaselineSource.KEENETIC_POLICIES: RciResource.POLICIES,
            BaselineSource.KEENETIC_HOTSPOT_SETTINGS: RciResource.HOTSPOT_SETTINGS,
        }

    def current_fingerprint(self, source: BaselineSource) -> SourceFingerprint:
        if type(source) is not BaselineSource:
            raise TypeError("Источник отпечатка задаётся BaselineSource.")
        present = FingerprintState.PRESENT
        if source in self._resources:
            return SourceFingerprint(source, present, sha256=native_fingerprint(self._payload(self._resources[source])))
        try:
            if source is BaselineSource.XRAY_CONFIGS:
                digests = digest_files(
                    self._xray, ".json", file_limit=XRAY_PART_LIMIT, count_limit=XRAY_PART_COUNT_LIMIT,
                )
                parts = tuple((name, digest) for name, (_size, digest) in digests.items())
                return SourceFingerprint(source, present, parts=parts)
            path, limit = self._files[source]
            return SourceFingerprint(source, present, sha256=digest_file(path, limit)[1])
        except RouterReadError as error:
            if error.failure is not RouterReadFailure.MISSING:
                raise
        return SourceFingerprint(source, FingerprintState.ABSENT)

    def read_backup_source(self, source: BaselineSource) -> BackupSourceContent:
        """Прочитать свежие байты и метаданные для копии по штатным путям."""
        if type(source) is not BaselineSource:
            raise TypeError("Источник копии задаётся BaselineSource.")
        if source in self._resources:
            return canonical_native_bytes(self._payload(self._resources[source]))
        try:
            if source is BaselineSource.XRAY_CONFIGS:
                directory, files = read_files_with_metadata(
                    self._xray, ".json", file_limit=XRAY_PART_LIMIT, total_limit=XRAY_PARTS_TOTAL_LIMIT,
                    count_limit=XRAY_PART_COUNT_LIMIT,
                )
                return BackupXrayDirectory({
                    name: BackupFile(content, _file_metadata(info)) for name, (content, info) in files.items()
                }, _file_metadata(directory))
            path, limit = self._files[source]
            content, info = read_file_with_metadata(path, limit)
            return BackupFile(content, _file_metadata(info))
        except RouterReadError as error:
            if error.failure is not RouterReadFailure.MISSING:
                raise
        return None
