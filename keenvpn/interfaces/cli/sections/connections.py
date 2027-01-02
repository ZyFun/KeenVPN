"""Список VPN-подключений и их карточки."""

from dataclasses import replace

from keenvpn.application.contract import ErrorDetail, OperationIdFactory
from keenvpn.application.profile_switch import ProfileAssignment, ProfileSwitchHandler, SwitchIssue
from keenvpn.application.profile_library import ProfileLibraryHandler
from keenvpn.application.profiles import ConnectionProfileView
from keenvpn.application.proxy_config import InspectProxyConfigHandler
from keenvpn.application.proxy_connections import (
    BalancerConnectionView, ConnectionsView, InspectConnections, InspectConnectionsHandler,
    OutboundConnectionView,
)
from keenvpn.interfaces.cli.bindings import MenuSources, SectionActions
from keenvpn.interfaces.cli.menu import (
    ConfirmationRequest, ListEntry, MAX_ITEM_NUMBER, MenuList, UnavailableReason, ValueRequest,
)
from keenvpn.interfaces.cli.presentation import (
    INDENT, xray_position, count, HIDDEN, identifier, known_value, present_error, present_result,
)

from keenvpn.interfaces.cli.sections.draft import present_draft_diff


ACTION_CAPTIONS = {
    "connections.select_group": "Выбор одного UUID для черновика. Группа не меняется.",
    "connections.list": "Библиотека DATA и конфигурация Xray. Доступны поиск и карточки.",
    "connections.add_link": "Закрытый ввод и проверка ссылки. Сохранение в библиотеку без включения.",
}


CONNECTIONS_LIST_TITLE = "Подключения"

CONNECTIONS_ITEM_NAME = "Подключение"

SELECTORS_PER_LINE = 10
"""Сколько селекторов балансировщика в строке карточки; селектор после фильтра не длиннее 64 символов."""

CONNECTIONS_NOTE = (
    "Адреса серверов, порты, идентификаторы, пароли, SNI, пути и ссылки не читаются и не показываются; "
    "разбор ссылок не выполняется."
)

CONNECTIONS_HEALTH_NOTE = "Список не подтверждает доступность подключений: это снимок конфигурации на момент чтения."


def _selector(value: object) -> str:
    return "пустой" if value == "" else identifier(value)


def _connection_label(item: object) -> str:
    if type(item) is OutboundConnectionView:
        return (
            f"outbound: тег {known_value(item.tag_known, item.tag, identifier, 'без тега')}, "
            f"протокол {known_value(item.protocol_known, item.protocol, identifier, 'не задан')}, {xray_position(item.position)}"
        )
    if type(item) is BalancerConnectionView:
        return (
            f"балансировщик: тег {known_value(item.tag_known, item.tag, identifier, 'без тега')}, "
            f"селекторов {count(len(item.selector))}, совпадений {count(item.selector_match_count)}, "
            f"fallback {known_value(item.fallback_known, item.fallback_tag, identifier, 'не задан')}, "
            f"стратегия {known_value(item.strategy_known, item.strategy, identifier, 'не задана')}, {xray_position(item.position)}"
        )
    return HIDDEN


def _fallback_position(item: BalancerConnectionView) -> str:
    if item.fallback_known is not True:
        return "не задан"
    if item.fallback_resolved is not True:
        return "не найден"
    return "не определена однозначно" if item.fallback_position is None else xray_position(item.fallback_position)


def _connection_card(item: object) -> tuple[str, ...]:
    if type(item) is OutboundConnectionView:
        return (
            "Вид: outbound",
            f"Позиция: {xray_position(item.position)}",
            f"Тег: {known_value(item.tag_known, item.tag, identifier, 'без тега')}",
            f"Протокол: {known_value(item.protocol_known, item.protocol, identifier, 'не задан')}",
            CONNECTIONS_NOTE,
        )
    if type(item) is BalancerConnectionView:
        selectors = [f"Селекторов: {count(len(item.selector))}; совпадений outbound: {count(item.selector_match_count)}"]
        for start in range(0, len(item.selector), SELECTORS_PER_LINE):
            selectors.append(INDENT + ", ".join(_selector(value) for value in item.selector[start:start + SELECTORS_PER_LINE]))
        return (
            "Вид: балансировщик",
            f"Позиция: {xray_position(item.position)}",
            f"Тег: {known_value(item.tag_known, item.tag, identifier, 'без тега')}",
            *selectors,
            f"Fallback: {known_value(item.fallback_known, item.fallback_tag, identifier, 'не задан')}; "
            f"позиция цели: {_fallback_position(item)}",
            f"Стратегия: {known_value(item.strategy_known, item.strategy, identifier, 'не задана')}",
            CONNECTIONS_NOTE,
        )
    return (HIDDEN,)


def _connection_entry(number: int, item: OutboundConnectionView | BalancerConnectionView) -> ListEntry:
    tag = known_value(item.tag_known, item.tag, identifier, "без тега")
    if type(item) is OutboundConnectionView:
        protocol = known_value(item.protocol_known, item.protocol, identifier, "не задан")
        brief = f"{tag} · {protocol}"
        preview = ("Выход Xray", f"Тег: {tag}", f"Протокол: {protocol}")
    else:
        brief = f"{tag} · балансировщик"
        fallback = known_value(item.fallback_known, item.fallback_tag, identifier, "не задан")
        strategy = known_value(item.strategy_known, item.strategy, identifier, "не задана")
        preview = ("Балансировщик Xray", f"Тег: {tag}", f"Выходов по селекторам: {count(item.selector_match_count)}",
                   f"Запасной выход: {fallback}", f"Стратегия: {strategy}")
    return ListEntry(number, _connection_label(item), _connection_card(item), brief=brief, preview=preview)


def present_connections(view: ConnectionsView, *, reserved_profiles: int = 0) -> MenuList:
    """Показать outbound и балансировщики списком: номер — позиция в списке сценария, начиная с 1.

    Строка списка и карточка собраны из одних отфильтрованных значений;
    адреса, порты, пароли и ссылки в представление не входят.
    """
    if type(view) is not ConnectionsView:
        raise TypeError("Ожидается ConnectionsView.")
    header = [
        "Подключения по конфигурации Xray",
        f"Частей: {count(view.part_count)}; outbound: {count(view.outbound_count)}; "
        f"балансировщиков: {count(view.balancer_count)}",
        f"Повторов тегов outbound: {count(view.duplicate_outbound_tag_count)}; "
        f"повторов тегов балансировщиков: {count(view.duplicate_balancer_tag_count)}; "
        f"скрытых тегов: {count(view.hidden_tag_count)}",
        CONNECTIONS_NOTE,
        CONNECTIONS_HEALTH_NOTE,
    ]
    summary = [f"Выходов: {count(view.outbound_count)} · Балансировщиков: {count(view.balancer_count)}",
               "Доступность по сети не проверялась."]
    items = view.connections[:max(0, MAX_ITEM_NUMBER - reserved_profiles)]
    if not reserved_profiles and len(view.connections) > MAX_ITEM_NUMBER:
        header.append(f"Подключений больше {MAX_ITEM_NUMBER}: в списке первые {MAX_ITEM_NUMBER}, остальные не показываются.")
        summary.append(header[-1])
    entries = tuple(_connection_entry(number, item) for number, item in enumerate(items, start=1))
    return MenuList(CONNECTIONS_LIST_TITLE, CONNECTIONS_ITEM_NAME, tuple(header), entries,
                    summary=tuple(summary), split_preview=False)


def _profile_entry(number: int, profile: ConnectionProfileView, assignment: ProfileAssignment | None) -> ListEntry:
    uid, protocol = identifier(profile.profile_id), identifier(profile.protocol)
    brief = f"Библиотека · {protocol} · {uid}"
    configured = "Привязки к Xray нет в данных библиотеки. Назначение неизвестно."
    selected = "Фактический выбор контроллера неизвестен."
    if assignment is not None:
        configured = "Привязки к Xray нет."
        if uid == str(assignment.configured):
            configured = "Назначен в конфигурации Xray."
        elif any(uid == str(key) for key in assignment.bound):
            configured = "Есть выходы Xray без назначения основным."
        if assignment.selected is not None:
            selected = "Контроллер выбрал этот профиль." if uid == str(assignment.selected) else "Контроллер выбрал другой профиль."
    card = (
        "Библиотека DATA · сохранённый профиль", f"UUID: {uid}",
        f"Протокол: {protocol} · версия: {count(profile.format_version)}",
        f"Имя и параметры: {HIDDEN}", configured, selected,
    )
    preview = (card[0], card[1], f"Протокол: {protocol}", *card[-2:])
    return ListEntry(number, brief + " · " + configured, card, brief=brief, preview=preview)


def _list(connections: InspectConnectionsHandler | None, profiles: ProfileLibraryHandler | None,
          *, missing_data: bool, selection: ProfileSwitchHandler | None) -> MenuList | list[str]:
    xray = connections.execute(InspectConnections()) if connections else None
    if profiles is None:
        result = present_result(xray, present_connections)
        if missing_data and isinstance(result, MenuList):
            notice = "Библиотека недоступна. Проверьте размещение DATA."
            return replace(result, header=(*result.header, notice), summary=(*result.summary, notice))
        return result
    library = profiles.inspect()
    items = library.data.profiles if library.succeeded else ()
    total_xray = None
    if xray is not None and xray.succeeded:
        total_xray = len(xray.data.connections)
        listing = present_connections(xray.data, reserved_profiles=len(items))
    else:
        notice = ("Источники Xray не подключены.",) if xray is None else tuple(present_error(xray.error))
        listing = MenuList(CONNECTIONS_LIST_TITLE, CONNECTIONS_ITEM_NAME, notice, (),
                           summary=("Конфигурация Xray недоступна.",), split_preview=False)
    if not library.succeeded:
        return replace(listing, header=(*listing.header, *present_error(library.error)),
                       summary=(*listing.summary, "Библиотека недоступна. Подробности — i."))
    assignment = selection.assignment() if selection is not None else None
    selected = ("Выбор контроллера неизвестен." if assignment is None or assignment.selected is None
                else f"Контроллер выбрал {assignment.selected}.")
    summary = (f"Профилей в библиотеке: {len(items)} · {selected}",)
    entries = listing.entries
    saved = tuple(_profile_entry(n, item, assignment) for n, item in enumerate(items[:MAX_ITEM_NUMBER], len(entries) + 1))
    if items and (len(saved) < len(items) or (total_xray is not None and len(entries) < total_xray)):
        shown = f"Показано из Xray: {len(entries)} из {total_xray}. " if total_xray is not None else ""
        summary += (f"{shown}Из библиотеки: {len(saved)} из {len(items)}.",)
    return replace(listing, entries=entries + saved, header=(*listing.header, *summary),
                   summary=(*listing.summary, *summary))


def _add_link(sources: MenuSources, operation_ids: OperationIdFactory) -> ValueRequest:
    handler = ProfileLibraryHandler(sources.profiles, sources.profile_factory, operation_ids=operation_ids,
                                    max_profiles=MAX_ITEM_NUMBER)

    def submit(value: str) -> list[str] | ConfirmationRequest:
        result = handler.prepare(value)
        if not result.succeeded:
            return present_error(result.error)
        preview = result.data
        uid = identifier(preview.profile.profile_id)

        def accept() -> list[str]:
            saved = handler.confirm(preview, confirmed=True)
            if not saved.succeeded:
                return [f"UUID: {uid}", *present_error(saved.error)]
            return ["Профиль сохранён без включения.", f"UUID: {uid}", "Откройте 3 → 1 для просмотра."]

        return ConfirmationRequest((
            "Ссылка проверена · Trojan TLS/WebSocket",
            f"UUID: {uid}", f"Имя, адрес, пароль и параметры: {HIDDEN}",
            f"+ Библиотека DATA: {preview.before} → {preview.before + 1} профилей",
            "Xray, группа, выбранный выход и службы не изменятся.",
            "Сетевая проверка не выполнялась.",
            "Сохранить без включения в проверенной ревизии?",
            "1, 0 или пустой ответ — отмена · 2 — сохранить",
        ), accept)

    return ValueRequest(("Введите ссылку Trojan TLS/WebSocket. Ввод скрыт.",
                         "0 или пустая строка — отмена."), submit, secret=True)


def _select(handler: ProfileSwitchHandler) -> ValueRequest:
    def submit(value: str):
        preview = handler.prepare(value)
        if isinstance(preview, ErrorDetail):
            return present_error(preview)
        if type(preview) is SwitchIssue:
            return [preview.value]

        def save():
            result = handler.save(preview)
            if isinstance(result, ErrorDetail):
                return present_error(result)
            if result is not None:
                return [result.value]
            return ["Черновик сохранён. Профиль не переключён.", "Для отдельного подтверждения откройте 7 → 3."]

        return ConfirmationRequest((
            f"Назначен {preview.original}", f"Выбран {preview.target}",
            *present_draft_diff(preview.diff),
            "Сохранить черновик без переключения?", "1. Отмена", "2. Сохранить черновик",
        ), save, require_review=True)

    return ValueRequest(("Введите UUID одного профиля из 3 → 1. Группа не меняется.",
                         "0 — отмена."), submit)


def bind_actions(bindings: SectionActions, proxy: InspectProxyConfigHandler | None,
                 sources: MenuSources, operation_ids: OperationIdFactory) -> None:
    """Чтение библиотеки и Xray независимо. Только явный режим разрешает добавление."""
    connections = InspectConnectionsHandler(proxy, operation_ids=operation_ids) if proxy else None
    profiles = ProfileLibraryHandler(sources.profiles, operation_ids=operation_ids) if sources.profiles else None
    missing_data = sources.storage_error is not None or sources.profile_unavailable is UnavailableReason.STORAGE_NOT_CONFIRMED
    selection = sources.draft_apply.profile_selection if sources.draft_apply else None
    if profiles is not None:
        if (selection is not None and not missing_data and selection.runtime.library is sources.profiles
                and sources.draft_store is not None):
            bindings["connections.select_group"] = lambda: _select(selection)
        else:
            selection = None
            bindings["connections.select_group"] = UnavailableReason.PROFILE_CONTROL
    if missing_data:
        bindings["connections.select_group"] = UnavailableReason.STORAGE_NOT_CONFIRMED
    if connections or profiles:
        bindings["connections.list"] = lambda: _list(connections, profiles, missing_data=missing_data, selection=selection)
    if missing_data:
        bindings["connections.add_link"] = UnavailableReason.STORAGE_NOT_CONFIRMED
    elif profiles is not None:
        if sources.profile_factory is None:
            bindings["connections.add_link"] = sources.profile_unavailable
        else:
            bindings["connections.add_link"] = lambda: _add_link(sources, operation_ids)
