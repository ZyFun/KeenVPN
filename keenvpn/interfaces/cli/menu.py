"""Чистая модель меню и навигации без ввода-вывода.

Пункты имеют стабильные номера из утверждённого дерева; `0` зарезервирован
за возвратом на уровень выше и выходом. Модель не читает терминал, не печатает
и не выполняет действий: на выбор номера она отвечает типизированным исходом,
а цикл терминала решает, что показать и какое доступное действие вызвать.

Действие пункта может вернуть список элементов. Список, результаты поиска
по нему и карточка элемента — такие же уровни навигации, как подменю: номер
открывает карточку, `0` возвращает на один уровень, а поиск заменяет набор
показанных элементов, не трогая сам список. Действие может также вернуть
запрос значения: его уровень принимает одну строку, которую меню передаёт
действию без разбора, а `0` возвращает в подменю, ничего не выполняя.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
import re
from types import MappingProxyType

from keenvpn.interfaces.cli.search import SearchQuery, matches, normalize


MAX_ITEM_NUMBER = 999
"""Наибольший номер пункта; `0` зарезервирован за возвратом и выходом."""
MAX_TITLE_LENGTH = 120
"""Предел длины заголовка пункта и меню в символах."""
MAX_LIST_LINE_LENGTH = 2000
"""Предел длины строки списка, его заголовка и карточки в символах."""
BACK_NUMBER = 0
"""Номер, который возвращает на уровень выше или завершает работу в корне."""

_ACTION_ID = re.compile(r"\A[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*\Z")


class MenuError(ValueError):
    """Ошибка согласованности дерева меню: это ошибка кода, а не данных источника."""


class UnavailableReason(StrEnum):
    """Почему пункт показан, но не выполняется."""

    NOT_IMPLEMENTED = "not_implemented"
    """Сценария для пункта в этой версии нет."""
    SOURCE_NOT_CONNECTED = "source_not_connected"
    """Сценарий есть, но источник чтения при сборке не подключён."""
    STORAGE_NOT_CONFIRMED = "storage_not_confirmed"
    """Размещение DATA или собственные каталоги не прошли проверку подключения."""
    DRAFT_STORE_NOT_CONNECTED = "draft_store_not_connected"
    """Хранилище сессии черновика не подключено."""
    DRAFT_DISCARD_NOT_CONNECTED = "draft_discard_not_connected"
    """У меню есть источник чтения черновика, но отмена ему не разрешена."""
    DRAFT_APPLY_NOT_CONNECTED = "draft_apply_not_connected"
    DRAFT_APPLY_XRAY_UNAVAILABLE = "draft_apply_xray_unavailable"
    DRAFT_APPLY_PERMISSIONS = "draft_apply_permissions"
    PROFILE_EDIT_UNAVAILABLE = "profile_edit_unavailable"
    PROFILE_EDIT_DISABLED = "profile_edit_disabled"
    PROFILE_CONTROL = "profile_control"
    PROFILE_READ_ONLY = "profile_read_only"
    PROFILE_PERMISSIONS = "profile_permissions"
    PROFILE_ATOMIC_UNAVAILABLE = "profile_atomic_unavailable"
    PROFILE_DIRECTORY_UNSAFE = "profile_directory_unsafe"
    SECRET_INPUT_REQUIRED = "secret_input_required"
    INPUT_REQUIRED = "input_required"
    """Сценарий есть, но пункту нужен ввод значений, которого это меню не принимает."""
    NO_AVAILABLE_ACTIONS = "no_available_actions"
    """У потомков раздела несколько разных причин недоступности."""


REASON_MESSAGES: Mapping[UnavailableReason, str] = MappingProxyType({
    UnavailableReason.NO_AVAILABLE_ACTIONS: "В этом режиме в разделе нет доступных действий. Настройки не меняются.",
    UnavailableReason.NOT_IMPLEMENTED: (
        "Пункт не реализован в этой версии меню: действие не выполняется, настройки не меняются."
    ),
    UnavailableReason.SOURCE_NOT_CONNECTED: (
        "Источник чтения роутера не подключён: показать данные нельзя, настройки не меняются."
    ),
    UnavailableReason.STORAGE_NOT_CONFIRMED: (
        "Хранилища не подключены: размещение роли data или выбранные каталоги не прошли проверку; "
        "настройки не меняются."
    ),
    UnavailableReason.DRAFT_STORE_NOT_CONNECTED: (
        "Хранилище черновика не подключено. Отмена не выполняется."
    ),
    UnavailableReason.DRAFT_DISCARD_NOT_CONNECTED: (
        "Хранилище черновика подключено только для чтения. Отмена не выполняется."
    ),
    UnavailableReason.DRAFT_APPLY_NOT_CONNECTED: "В этом режиме применение не выполняется.",
    UnavailableReason.PROFILE_EDIT_UNAVAILABLE: "Правка не выполняется. Адаптер не поддерживает сверку профилей.",
    UnavailableReason.PROFILE_EDIT_DISABLED: "Правка не выполняется. Нужен интерактивный режим --edit-profile.",
    UnavailableReason.PROFILE_CONTROL: (
        "Переключение не выполняется. Нужны подтверждённые привязки, контроллер, проверка пути и возврат."
    ),
    UnavailableReason.PROFILE_READ_ONLY: "Добавление не выполняется. Библиотека только для чтения, нужен --add-profile.",
    UnavailableReason.PROFILE_PERMISSIONS: "Запись в библиотеку не выполняется. Проверьте права на DATA.",
    UnavailableReason.PROFILE_ATOMIC_UNAVAILABLE: (
        "Запись не выполняется. Недоступно атомарное переименование без замены файла."
    ),
    UnavailableReason.PROFILE_DIRECTORY_UNSAFE: (
        "Запись не выполняется. Проверьте каталог библиотеки на DATA и отсутствие символических ссылок."
    ),
    UnavailableReason.SECRET_INPUT_REQUIRED: "Запись не выполняется. Для закрытого ввода нужен интерактивный терминал.",
    UnavailableReason.DRAFT_APPLY_XRAY_UNAVAILABLE: (
        "Применение не выполняется: изолированный исполнитель проверки Xray недоступен на этой платформе или с текущими правами."
    ),
    UnavailableReason.DRAFT_APPLY_PERMISSIONS: (
        "Применение не выполняется: не подтверждён доступ на запись в DATA, каталог Xray, "
        "каталог копий или журнал применения."
    ),
    UnavailableReason.INPUT_REQUIRED: (
        "Пункт требует ввода значений, который это меню не принимает: действие не выполняется."
    ),
})
"""Заранее заданные тексты причин; введённые значения и строки источников сюда не попадают. Таблица только для чтения."""


def valid_action_id(value: object) -> bool:
    """Проверить стабильный идентификатор действия: латиница, цифры, `_` и точки между частями."""
    return type(value) is str and len(value) <= 64 and _ACTION_ID.fullmatch(value) is not None


def valid_title(value: object) -> bool:
    """Проверить заголовок: непустой печатный текст без управляющих символов и пробелов по краям."""
    return (
        type(value) is str
        and 0 < len(value) <= MAX_TITLE_LENGTH
        and value.isprintable()
        and value == value.strip()
    )


def valid_line(value: object) -> bool:
    """Проверить строку вывода списка: печатный текст без управляющих символов, не длиннее предела."""
    return type(value) is str and len(value) <= MAX_LIST_LINE_LENGTH and value.isprintable()


def _valid_lines(value: object) -> bool:
    return type(value) is tuple and all(valid_line(line) for line in value)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise MenuError(message)


@dataclass(frozen=True, slots=True)
class MenuAction:
    """Действие пункта: стабильный идентификатор и причина недоступности, если он не выполняется."""

    action_id: str
    reason: UnavailableReason | None = None

    def __post_init__(self) -> None:
        _require(valid_action_id(self.action_id), "Некорректный идентификатор действия меню.")
        _require(
            self.reason is None or type(self.reason) is UnavailableReason,
            "Причина недоступности задаётся UnavailableReason или None.",
        )

    @property
    def available(self) -> bool:
        """Показать, выполняется ли действие при выборе пункта."""
        return self.reason is None


@dataclass(frozen=True, slots=True)
class MenuItem:
    """Пункт меню: номер, заголовок и ровно одно из подменю или действия."""

    number: int
    title: str
    submenu: "Menu | None" = None
    action: MenuAction | None = None

    def __post_init__(self) -> None:
        _require(
            type(self.number) is int and 1 <= self.number <= MAX_ITEM_NUMBER,
            "Номер пункта — целое число от 1 до 999; 0 зарезервирован за возвратом.",
        )
        _require(valid_title(self.title), "Некорректный заголовок пункта меню.")
        _require(
            (self.submenu is None) != (self.action is None),
            "Пункт содержит ровно одно из подменю или действия.",
        )
        _require(self.submenu is None or type(self.submenu) is Menu, "Подменю задаётся объектом Menu.")
        _require(self.action is None or type(self.action) is MenuAction, "Действие задаётся объектом MenuAction.")

    @property
    def available(self) -> bool:
        """Открыть раздел можно, когда в нём доступно хотя бы одно конечное действие."""
        return self.reason is None

    @property
    def reason(self) -> UnavailableReason | None:
        """Причина закрытия раздела учитывает реально подключённые сценарии."""
        if self.action is not None:
            return self.action.reason
        reasons = {item.reason for item in self.submenu.items}
        if None in reasons:
            return None
        reasons.discard(UnavailableReason.NOT_IMPLEMENTED)
        if not reasons:
            return UnavailableReason.NOT_IMPLEMENTED
        if len(reasons) == 1:
            return reasons.pop()
        return UnavailableReason.NO_AVAILABLE_ACTIONS


@dataclass(frozen=True, slots=True)
class Menu:
    """Один уровень меню с уникальными номерами пунктов."""

    title: str
    items: tuple[MenuItem, ...]
    on_enter: Callable[[], None] | None = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        _require(valid_title(self.title), "Некорректный заголовок меню.")
        _require(
            type(self.items) is tuple and all(type(item) is MenuItem for item in self.items),
            "Пункты меню задаются tuple объектов MenuItem.",
        )
        numbers = [item.number for item in self.items]
        _require(len(set(numbers)) == len(numbers), "Номера пунктов одного меню не повторяются.")

    def item(self, number: int) -> MenuItem | None:
        """Вернуть пункт с этим номером или None."""
        if type(number) is not int:
            return None
        for item in self.items:
            if item.number == number:
                return item
        return None


@dataclass(frozen=True, slots=True)
class ListEntry:
    """Элемент списка: стабильный номер, показанная строка и строки карточки.

    Строка и карточка уже прошли фильтры представления. Текст для поиска —
    нормализованная показанная строка без номера; других полей поиск не видит.
    """

    number: int
    label: str
    card: tuple[str, ...]
    brief: str | None = None
    preview: tuple[str, ...] = ()
    action: Callable[[], "ValueRequest | ConfirmationRequest | list[str]"] | None = field(
        default=None, compare=False, repr=False,
    )
    search_text: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        _require(
            type(self.number) is int and 1 <= self.number <= MAX_ITEM_NUMBER,
            "Номер элемента списка — целое число от 1 до 999; 0 зарезервирован за возвратом.",
        )
        _require(self.label != "" and valid_line(self.label), "Некорректная строка элемента списка.")
        _require(_valid_lines(self.card), "Карточка элемента задаётся tuple печатных строк.")
        _require(self.brief is None or (valid_line(self.brief) and self.brief != ""), "Некорректная краткая строка.")
        _require(_valid_lines(self.preview), "Предпросмотр задаётся печатными строками.")
        object.__setattr__(self, "search_text", normalize(self.label))


@dataclass(frozen=True, slots=True)
class ListLayout:
    """Подписи списка и ссылки на соседние действия для краткой карточки."""

    title: str = ""
    preview_title: str = ""
    empty_search: str = "Совпадений нет."
    related_actions: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MenuList:
    """Список, который вернуло действие: заголовок уровня, имя элемента, вводные строки и элементы.

    Номера элементов возрастают и не повторяются; они не меняются при поиске.
    """

    title: str
    item_name: str
    header: tuple[str, ...]
    entries: tuple[ListEntry, ...]
    summary: tuple[str, ...] = ()
    split_preview: bool = True
    choose_action: bool = False

    def __post_init__(self) -> None:
        _require(valid_title(self.title), "Некорректный заголовок списка.")
        _require(valid_title(self.item_name), "Некорректное имя элемента списка.")
        _require(_valid_lines(self.header), "Вводные строки списка задаются tuple печатных строк.")
        _require(_valid_lines(self.summary), "Сводка списка задаётся печатными строками.")
        _require(type(self.split_preview) is bool, "Признак показа карточки рядом со списком должен быть логическим.")
        _require(
            type(self.entries) is tuple and all(type(entry) is ListEntry for entry in self.entries),
            "Элементы списка задаются tuple объектов ListEntry.",
        )
        numbers = [entry.number for entry in self.entries]
        _require(
            all(left < right for left, right in zip(numbers, numbers[1:])),
            "Номера элементов списка возрастают и не повторяются.",
        )


ValueSubmit = Callable[[str], "list[str] | ConfirmationRequest | ValueRequest"]
"""Приём введённой строки: выполняет сценарий и возвращает строки для вывода, ничего не печатает сам."""


@dataclass(frozen=True, slots=True)
class ValueRequest:
    """Запрос одного значения, который вернуло действие: подсказка уровня и приём строки.

    Меню показывает подсказку, читает строку и передаёт её `submit` как есть,
    без разбора и без повтора в выводе; проверку значения выполняет сценарий.
    """

    prompt: tuple[str, ...]
    submit: ValueSubmit
    secret: bool = False
    allow_joiners: bool = False

    def __post_init__(self) -> None:
        _require(
            _valid_lines(self.prompt) and len(self.prompt) > 0,
            "Подсказка запроса значения задаётся непустым tuple печатных строк.",
        )
        _require(callable(self.submit), "Приём значения задаётся вызываемым объектом.")


@dataclass(frozen=True, slots=True)
class ConfirmationRequest:
    """Вопрос перед действием: `2` подтверждает, `0`, `1` и пустой ответ отменяют."""

    lines: tuple[str, ...]
    accept: Callable[[], list[str]]
    require_review: bool = False
    cancel: Callable[[], None] | None = None

    def __post_init__(self) -> None:
        _require(_valid_lines(self.lines) and bool(self.lines), "Вопрос задаётся непустым tuple печатных строк.")
        _require(callable(self.accept), "Подтверждаемое действие задаётся вызываемым объектом.")


@dataclass(frozen=True, slots=True)
class ExitNotice:
    """Что показать при выходе из корня: строки сценария и нужен ли вопрос «остаться или выйти».

    Строки и признак вопроса готовит представление результата сценария;
    цикл терминала только показывает их и читает ответ.
    """

    lines: tuple[str, ...]
    confirm: bool

    def __post_init__(self) -> None:
        _require(_valid_lines(self.lines), "Строки выхода задаются tuple печатных строк.")
        _require(type(self.confirm) is bool, "Признак вопроса при выходе задаётся bool.")


@dataclass(frozen=True, slots=True)
class InputLevel:
    """Открытый запрос значения: заголовок уровня — заголовок пункта, который его открыл."""

    title: str
    request: ValueRequest

    def __post_init__(self) -> None:
        _require(valid_title(self.title), "Некорректный заголовок уровня запроса значения.")
        _require(type(self.request) is ValueRequest, "Запрос значения задаётся объектом ValueRequest.")


SEARCH_TITLE = "Результаты поиска"
"""Заголовок уровня с результатами поиска."""


@dataclass(frozen=True, slots=True)
class ListLevel:
    """Открытый список: весь список или результаты поиска по нему."""

    source: MenuList
    found: tuple[ListEntry, ...] | None = None
    """Найденные элементы; None — показан весь список."""

    def __post_init__(self) -> None:
        _require(type(self.source) is MenuList, "Список задаётся объектом MenuList.")
        if self.found is None:
            return
        listed = {id(entry) for entry in self.source.entries}
        _require(
            type(self.found) is tuple and all(id(entry) in listed for entry in self.found),
            "Результаты поиска содержат только элементы своего списка.",
        )
        numbers = [entry.number for entry in self.found]
        _require(
            all(left < right for left, right in zip(numbers, numbers[1:])),
            "Результаты поиска сохраняют порядок списка без повторов.",
        )

    @property
    def filtered(self) -> bool:
        """Показаны ли результаты поиска, а не весь список."""
        return self.found is not None

    @property
    def entries(self) -> tuple[ListEntry, ...]:
        """Показанный набор: результаты поиска или весь список."""
        return self.source.entries if self.found is None else self.found

    @property
    def title(self) -> str:
        """Заголовок уровня в пути."""
        return SEARCH_TITLE if self.filtered else self.source.title

    def entry(self, number: int) -> ListEntry | None:
        """Элемент показанного набора с этим номером или None."""
        if type(number) is not int:
            return None
        for entry in self.entries:
            if entry.number == number:
                return entry
        return None


@dataclass(frozen=True, slots=True)
class CardLevel:
    """Открытая карточка элемента списка."""

    source: MenuList
    entry: ListEntry

    def __post_init__(self) -> None:
        _require(
            type(self.source) is MenuList and any(entry is self.entry for entry in self.source.entries),
            "Карточка открывается для элемента своего списка.",
        )

    @property
    def title(self) -> str:
        """Заголовок уровня в пути: имя элемента и его номер."""
        return f"{self.source.item_name} {self.entry.number}"


Level = Menu | ListLevel | CardLevel | InputLevel
"""Уровень навигации: подменю, список, карточка или запрос значения."""


class SelectionKind(StrEnum):
    """Исход выбора номера или поиска."""

    ENTERED = "entered"
    """Открыто подменю."""
    ACTION = "action"
    """Выбрано доступное действие; выполняет его вызывающий код."""
    UNAVAILABLE = "unavailable"
    """Пункт показан, но не выполняется."""
    UNKNOWN = "unknown"
    """Пункта с таким номером нет."""
    BACK = "back"
    """Возврат на уровень выше."""
    EXIT = "exit"
    """Выход из корневого меню."""
    OPENED = "opened"
    """Открыта карточка элемента списка."""
    FOUND = "found"
    """Показаны результаты поиска."""
    NO_MATCHES = "no_matches"
    """Совпадений нет; положение и показанный набор не изменились."""


@dataclass(frozen=True, slots=True)
class Selection:
    """Исход выбора и затронутый пункт меню или элемент списка, если он есть."""

    kind: SelectionKind
    item: MenuItem | None = None
    entry: ListEntry | None = None

    @property
    def action_id(self) -> str | None:
        """Идентификатор действия выбранного пункта или None."""
        return None if self.item is None or self.item.action is None else self.item.action.action_id

    @property
    def reason(self) -> UnavailableReason | None:
        """Причина недоступности выбранного пункта или None."""
        return None if self.item is None else self.item.reason


class MenuNavigator:
    """Текущее положение в дереве меню: стек открытых уровней от корня."""

    def __init__(self, root: Menu) -> None:
        _require(type(root) is Menu, "Корень навигации задаётся объектом Menu.")
        self._path: list[Level] = [root]

    @property
    def current(self) -> Level:
        """Открытый сейчас уровень."""
        return self._path[-1]

    @property
    def depth(self) -> int:
        """Глубина: 0 в корне."""
        return len(self._path) - 1

    @property
    def titles(self) -> tuple[str, ...]:
        """Заголовки уровней от корня до текущего."""
        return tuple(level.title for level in self._path)

    @property
    def section_numbers(self) -> tuple[int, ...]:
        """Номера открытых подменю, включая переходы в общий вложенный раздел."""
        return tuple(item.number for parent, child in zip(self._path, self._path[1:])
                     if isinstance(parent, Menu) and isinstance(child, Menu)
                     for item in parent.items if item.submenu is child)

    def open_list(self, source: MenuList) -> None:
        """Открыть список, который вернуло действие текущего подменю."""
        _require(type(source) is MenuList, "Список задаётся объектом MenuList.")
        _require(type(self.current) is Menu, "Список открывается только из подменю.")
        self._path.append(ListLevel(source))

    def open_input(self, title: str, request: ValueRequest) -> None:
        """Открыть запрос значения, который вернуло действие текущего подменю."""
        _require(type(self.current) in (Menu, CardLevel), "Запрос открывается из подменю или карточки.")
        self._path.append(InputLevel(title, request))

    def select(self, number: int) -> Selection:
        """Обработать выбранный номер; `0` равнозначен возврату."""
        if type(number) is int and number == BACK_NUMBER:
            return self.back()
        level = self.current
        if type(level) is ListLevel:
            entry = level.entry(number)
            if entry is None:
                return Selection(SelectionKind.UNKNOWN)
            self._path.append(CardLevel(level.source, entry))
            return Selection(SelectionKind.OPENED, entry=entry)
        if type(level) in (CardLevel, InputLevel):
            return Selection(SelectionKind.UNKNOWN)
        item = level.item(number)
        if item is None:
            return Selection(SelectionKind.UNKNOWN)
        if not item.available:
            return Selection(SelectionKind.UNAVAILABLE, item)
        if item.submenu is not None:
            if item.submenu.on_enter is not None:
                item.submenu.on_enter()
            self._path.append(item.submenu)
            return Selection(SelectionKind.ENTERED, item)
        return Selection(SelectionKind.ACTION, item)

    def search(self, query: SearchQuery, *, show_empty: bool = False, brief: bool = False) -> Selection:
        """Найти элементы всего открытого списка; новый поиск заменяет прежние результаты.

        При отсутствии совпадений построчный ввод сохраняет прежний список.
        Интерактивный экран может показать пустую выборку с возвратом к полному списку.
        """
        _require(type(query) is SearchQuery, "Запрос задаётся объектом SearchQuery.")
        level = self.current
        _require(type(level) is ListLevel, "Поиск выполняется только в открытом списке.")
        found = tuple(entry for entry in level.source.entries
                      if matches(query, normalize(entry.brief) if brief and entry.brief else entry.search_text))
        if not found and not show_empty:
            return Selection(SelectionKind.NO_MATCHES)
        results = ListLevel(level.source, found)
        if level.filtered:
            self._path[-1] = results
        else:
            self._path.append(results)
        return Selection(SelectionKind.FOUND if found else SelectionKind.NO_MATCHES)

    def back(self) -> Selection:
        """Подняться на уровень выше; в корне — выход."""
        if self.depth == 0:
            return Selection(SelectionKind.EXIT)
        self._path.pop()
        return Selection(SelectionKind.BACK)
