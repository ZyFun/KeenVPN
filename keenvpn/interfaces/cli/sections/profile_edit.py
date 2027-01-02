"""Представление расхождений и закрытый ввод полей. Содержимое записей остаётся в приложении."""

from dataclasses import replace

from keenvpn.application.contract import ErrorDetail
from keenvpn.application.profile_edit import Direction, EditIssue, EditPreview, ProfileEditHandler
from keenvpn.application.profile_reconciliation import Difference, ProfileStatus
from keenvpn.interfaces.cli.menu import ConfirmationRequest, ListEntry, ValueRequest
from keenvpn.interfaces.cli.presentation import present_error


_FIELDS = {
    "name": "Имя", "server": "Адрес", "port": "Порт", "password": "Пароль", "path": "Путь WebSocket",
    "sni": "SNI", "host": "Host", "fingerprint": "Fingerprint",
}


def _labels(fields):
    return ", ".join(_FIELDS[field] for field in fields)


def _details(status: ProfileStatus) -> tuple[str, ...]:
    lines = [status.state.value]
    if status.local:
        lines.append("В библиотеке изменены поля · " + _labels(status.local))
    if status.paths:
        lines.extend(f"Выход № {number} · изменены поля " + _labels(fields) for number, fields in status.paths)
    elif status.remote:
        lines.append("В Xray изменены поля · " + _labels(status.remote))
    if status.rules_changed:
        lines.append("Отдельно изменены правила Xray.")
    if status.group_changed:
        lines.append("Отдельно изменена конфигурация группы.")
    if status.numbers and status.state not in (Difference.AMBIGUOUS, Difference.LOST, Difference.UNSUPPORTED, Difference.NO_TAG):
        lines.append("Выходы Xray · " + ", ".join(map(str, status.numbers)))
        lines.append(("В балансировщике" if status.in_group else "Вне балансировщика")
                     + (" · есть ссылки правил" if status.in_rules else " · ссылок правил нет"))
    return tuple(lines)


def _error(result):
    return present_error(result) if isinstance(result, ErrorDetail) else [result.value]


def confirmation(editor: ProfileEditHandler, result):
    if not isinstance(result, EditPreview):
        return _error(result)
    lines = [result.direction.value, f"UUID: {result.target}"]
    if result.status:
        lines.extend(_details(result.status))
    if result.direction is Direction.ROLLBACK:
        lines.append("Убрать незавершённое добавление." if result.remove else "Вернуть предыдущую запись из копии.")
        if result.copy:
            lines.append(f"Убрать копию {result.copy}")
    else:
        if result.direction is Direction.IMPORT:
            lines.append("Создать профиль для выходов № " + ", ".join(map(str, result.numbers)))
        if result.copy:
            lines.append(f"Сохранить прежнюю версию без привязки · {result.copy}")
        if result.fields:
            lines.append(("Добавить" if result.direction is Direction.IMPORT else "Изменить")
                         + " в библиотеке · " + _labels(result.fields))
        else:
            lines.append("Параметры совпадают. Обновить только точку сверки.")
        if result.direction is not Direction.EDIT:
            lines.append("Зафиксировать сверку с Xray.")
    lines.extend(("Значения скрыты. Xray, службы и трафик не меняются.",
                  "1, 0 или пустой ответ — отмена", "2 — подтвердить эти изменения"))

    def accept():
        error = editor.confirm(result, confirmed=True)
        if error:
            return [f"UUID: {result.target}", *_error(error)]
        return ["Библиотека восстановлена." if result.direction is Direction.ROLLBACK
                else "Сохранено в библиотеке без включения.", f"UUID: {result.target}",
                "Для проверки откройте 3 → 1."]

    return ConfirmationRequest(tuple(lines), accept, require_review=True, cancel=editor.cancel)


def _open(editor, status, visible_numbers):
    if status.state is Difference.NEW:
        # Не выдавать номер, который нельзя проверить в списке этого снимка.
        partners = tuple(number for number in status.partners if number in visible_numbers)
        if not partners:
            return confirmation(editor, editor.prepare_transfer(status))

        def choose(value):
            if value == "1":
                return confirmation(editor, editor.prepare_transfer(status))
            if value.isascii() and value.isdecimal() and len(value) <= 3 and int(value) - 2 in range(len(partners)):
                return confirmation(editor, editor.prepare_transfer(status, partner=partners[int(value) - 2]))
            return ["Укажите номер варианта из списка."]

        options = tuple(f"{n}. Вместе с выходом № {number}" for n, number in enumerate(partners, 2))
        return ValueRequest((f"Выход № {status.numbers[0]}. Подтвердите состав профиля.",
                             "1. Только выбранный выход", *options, "0. Отмена"), choose)
    if not status.editable and not status.transferable:
        return [status.state.value]

    def choose(value):
        if status.transferable and value in ("9", "10"):
            return confirmation(editor, editor.prepare_transfer(status, keep_both=value == "10"))
        if status.editable and value in tuple(map(str, range(1, len(_FIELDS) + 1))):
            field = tuple(_FIELDS)[int(value) - 1]
            lines = [f"UUID: {status.profile_id}", f"Введите новое значение поля «{_FIELDS[field]}». Ввод скрыт."]
            if field in ("host", "sni", "fingerprint"):
                lines.append("Для сброса необязательного поля введите дефис.")
            return ValueRequest((*lines, "0 или пустая строка — отмена."),
                                lambda text: confirmation(editor, editor.prepare_edit(status, field, text)),
                                secret=True, allow_joiners=field == "name")
        return ["Укажите номер доступного действия."]

    prompt = [f"UUID: {status.profile_id}", *_details(status)]
    if status.editable:
        prompt.extend(f"{n}. {name}" for n, name in enumerate(_FIELDS.values(), 1))
    if status.transferable:
        prompt.extend(("9. Принять Xray в библиотеку", "10. Принять Xray и сохранить прежнюю версию отдельно",
                       "Обратное применение требует отдельного черновика и проверки управления."))
    return ValueRequest((*prompt, "0. Оставить без изменений"), choose)


def with_edit(entry: ListEntry, status: ProfileStatus, editor, reason: str | None,
              visible_numbers: frozenset[int] = frozenset()) -> ListEntry:
    details = _details(status)
    if status.profile_id and status.state is Difference.UNBOUND:
        details = details[1:]
    elif status.profile_id and f"UUID: {status.profile_id}" not in entry.card:
        details = (f"UUID: {status.profile_id}", *details)
    if status.editable or status.transferable:
        if reason:
            details += (reason,)
        else:
            details += ("3 + Enter · изменить или сверить",)
    suffix = "" if status.state in (Difference.UNBOUND, Difference.SAME) else " · " + status.state.value
    if status.rules_changed or status.group_changed:
        suffix += " · изменены правила или группа"
    return replace(entry, card=entry.card + details, preview=entry.preview + details,
                   brief=(entry.brief or entry.label) + suffix, label=entry.label + suffix,
                   action=(lambda: [reason]) if reason else lambda: _open(editor, status, visible_numbers))
