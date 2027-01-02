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
from keenvpn.application.profile_reconciliation import Difference
from keenvpn.interfaces.cli.bindings import MenuSources, SectionActions
from keenvpn.interfaces.cli.menu import (
    REASON_MESSAGES, ConfirmationRequest, ListEntry, MAX_ITEM_NUMBER, MenuList, UnavailableReason, ValueRequest,
)
from keenvpn.interfaces.cli.presentation import (
    INDENT, xray_position, count, HIDDEN, identifier, known_value, present_error, present_result,
)

from keenvpn.interfaces.cli.sections.profile_edit import confirmation, with_edit
from keenvpn.interfaces.cli.sections.draft import present_draft_diff


ACTION_CAPTIONS = {
    "connections.edit": "Правка профиля или перенос из Xray в библиотеку с подтверждением.",
    "connections.select_group": "Выбор одного UUID для черновика. Группа не меняется.",
    "connections.list": "Библиотека DATA и конфигурация Xray. Доступны поиск и карточки.",
    "connections.add_link": "Закрытый ввод и проверка ссылки. Сохранение в библиотеку без включения.",
}


CONNECTIONS_LIST_TITLE = "Подключения"

CONNECTIONS_ITEM_NAME = "Подключение"

SELECTORS_PER_LINE = 10
"""Сколько селекторов балансировщика в строке карточки; селектор после фильтра не длиннее 64 символов."""

CONNECTIONS_NOTE = (
    "Адреса серверов, порты, идентификаторы, пароли, SNI, пути и ссылки не показываются; "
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


def _profile_entry(number: int, profile: ConnectionProfileView, assignment: ProfileAssignment | None,
                   state: Difference | None) -> ListEntry:
    uid, protocol = identifier(profile.profile_id), identifier(profile.protocol)
    brief = f"Библиотека · {protocol} · {uid}"
    configured = "Назначение в Xray неизвестно."
    selected = "Фактический выбор контроллера неизвестен."
    if assignment is not None:
        configured = "Профиль не назначен основным."
        if uid == str(assignment.configured):
            configured = "Назначен в конфигурации Xray."
        elif any(uid == str(key) for key in assignment.bound):
            configured = "Есть выходы Xray без назначения основным."
        if assignment.selected is not None:
            selected = "Контроллер выбрал этот профиль." if uid == str(assignment.selected) else "Контроллер выбрал другой профиль."
    if state is Difference.UNBOUND:
        configured = state.value
    card = (
        "Библиотека DATA · сохранённый профиль", f"UUID: {uid}",
        f"Протокол: {protocol} · версия: {count(profile.format_version)}",
        f"Имя и параметры: {HIDDEN}", configured, selected,
    )
    preview = (card[0], card[1], f"Протокол: {protocol}", *card[-2:])
    return ListEntry(number, brief + " · " + configured, card, brief=brief, preview=preview)


def _list(connections: InspectConnectionsHandler | None, profiles: ProfileLibraryHandler | None,
          *, missing_data: bool, selection: ProfileSwitchHandler | None, editor, reason, editing=False) -> MenuList | list[str]:
    if editing:
        recovery = editor.prepare_recovery()
        if recovery is not None:
            return confirmation(editor, recovery)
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
        notice = ("Не все источники Xray и XKeen подключены.",) if xray is None else tuple(present_error(xray.error))
        listing = MenuList(CONNECTIONS_LIST_TITLE, CONNECTIONS_ITEM_NAME, notice, (),
                           summary=("Общая сводка Xray и XKeen недоступна. Подробности — i.",), split_preview=False)

    def unavailable(error: ErrorDetail):
        if editing:
            return present_error(error)
        # При отказе второго чтения не резервируем место для недоступных записей DATA.
        available = present_connections(xray.data) if xray is not None and xray.succeeded else listing
        return replace(available, header=(*available.header, *present_error(error)),
                       summary=(*available.summary, "Библиотека недоступна. Подробности — i."))

    if not library.succeeded:
        return unavailable(library.error)
    assignment = selection.assignment() if selection is not None else None
    selected = ("Выбор контроллера неизвестен." if assignment is None or assignment.selected is None
                else f"Контроллер выбрал {assignment.selected}.")
    summary = (f"Профилей в библиотеке: {len(items)} · {selected}",)
    entries = listing.entries
    report = editor.inspect() if editor else None
    if isinstance(report, ErrorDetail):
        return unavailable(report)
    if report is None:
        summary += (REASON_MESSAGES[UnavailableReason.PROFILE_EDIT_UNAVAILABLE],)
        saved = tuple(_profile_entry(n, item, assignment, None)
                      for n, item in enumerate(items[:MAX_ITEM_NUMBER], len(entries) + 1))
    else:
        by_id = {str(item.profile_id): item for item in report.items if item.profile_id}
        if set(by_id) != {p.profile_id for p in items}:
            return ["Библиотека изменилась. Откройте список заново."]
        if report.connected:
            paths = {number: item for item in report.items for number in item.numbers}
            if xray is not None and xray.succeeded:
                if not editor.matches(connections.observed_parts):
                    return ["Конфигурация изменилась. Откройте список заново."]
            else:
                # Отказ XKeen лишает нас общей сводки, но не отдельной сверки с Xray.
                entries = tuple(ListEntry(n, f"Выход Xray № {n}", ("Выход Xray", f"Номер выхода: {n}"))
                                for n in sorted(paths) if n <= MAX_ITEM_NUMBER - len(items))
                summary += ("Сверка по отдельному снимку Xray.",)
            visible_numbers = frozenset(entry.number for entry in entries)
            entries = tuple(with_edit(entry, paths[entry.number], editor, reason, visible_numbers)
                            if entry.number in paths and (not editing or paths[entry.number].profile_id is None)
                            else entry for entry in entries)
        else:
            summary += ("Сверка с Xray недоступна. Проверьте источники.",)
        if report.differences:
            summary += (f"Расхождений или ограничений: {report.differences}. Подробности в карточках.",)
        start = entries[-1].number + 1 if entries else 1
        saved = tuple(with_edit(_profile_entry(n, item, assignment, by_id[item.profile_id].state),
                                by_id[item.profile_id], editor, reason)
                      for n, item in enumerate(items[:MAX_ITEM_NUMBER], start))
    if items and (len(saved) < len(items) or (total_xray is not None and len(entries) < total_xray)):
        shown = f"Показано из Xray: {len(entries)} из {total_xray}. " if total_xray is not None else ""
        summary += (f"{shown}Из библиотеки: {len(saved)} из {len(items)}.",)
    rows = entries + saved
    if editing:
        rows = tuple(row for row in rows if row.action)
        if not rows:
            return ["Нет профилей и доступных выходов для импорта.", *summary]
    return replace(listing, entries=rows, header=(*listing.header, *summary),
                   summary=(*listing.summary, *summary), choose_action=editing)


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
    """Читать источники независимо. Проверять разрешение для каждого вида записи."""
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
    disabled = None
    if missing_data:
        disabled = UnavailableReason.STORAGE_NOT_CONFIRMED
    elif not profiles:
        disabled = UnavailableReason.SOURCE_NOT_CONNECTED
    elif sources.editor is None:
        disabled = UnavailableReason.PROFILE_EDIT_UNAVAILABLE
    elif not sources.edit_profile:
        disabled = sources.profile_unavailable
        if disabled is UnavailableReason.PROFILE_READ_ONLY:
            disabled = UnavailableReason.PROFILE_EDIT_DISABLED

    def listing(editing=False):
        return _list(connections, profiles, missing_data=missing_data, selection=selection,
                     editor=sources.editor, reason=REASON_MESSAGES.get(disabled), editing=editing)

    if connections or profiles:
        bindings["connections.list"] = listing
    bindings["connections.edit"] = disabled or (lambda: listing(True))
    if missing_data:
        bindings["connections.add_link"] = UnavailableReason.STORAGE_NOT_CONFIRMED
    elif profiles is not None:
        if sources.profile_factory is None:
            bindings["connections.add_link"] = sources.profile_unavailable
        else:
            bindings["connections.add_link"] = lambda: _add_link(sources, operation_ids)
