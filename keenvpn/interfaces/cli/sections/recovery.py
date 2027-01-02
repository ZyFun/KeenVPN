"""Уведомление и отдельный выбор по незавершённой операции."""

from keenvpn.application.draft_journal import DraftStage
from keenvpn.application.draft_recovery import (
    InspectDraftRecoveryHandler, RecoveryPreview, RecoveryState, RecoveryView,
)
from keenvpn.interfaces.cli.menu import ConfirmationRequest
from keenvpn.interfaces.cli.sections.draft import present_draft_diff
from keenvpn.interfaces.cli.terminal import Header, HeaderWithNotice


_MESSAGES = {
    RecoveryState.CLEAR: "Незавершённых операций в журнале нет.",
    RecoveryState.BUSY: "Блокировка занята. Дождитесь окончания операции или работы сторожа.",
    RecoveryState.JOURNAL: "Журнал не подтверждён. Проверьте DATA, права, порядок и целостность записей.",
    RecoveryState.LEGACY: "Схема журнала не поддерживается. Сохраните файлы для ручной сверки.",
    RecoveryState.UNTRUSTED: "Нет независимого подтверждения ревизий. Сверьте данные с сохранёнными оригиналами.",
    RecoveryState.UNNUMBERED: "Попытка без номера. Для возврата нужны отдельная проверка режима и доверенный исполнитель.",
    RecoveryState.TERMINAL: "Попытка без номера завершена. Повтор исключён. Сверьте историю отдельно.",
    RecoveryState.CLOSING: "Началось закрытие. Сверьте активную и перемещённую сессии с копией и файлами.",
    RecoveryState.UNCERTAIN: "Итог шага не подтверждён. Сверьте действующие данные и копию вручную.",
    RecoveryState.SESSION: "Нет исходной ревизии активной сессии. Сохраните журнал и проверьте черновик.",
    RecoveryState.PENDING: "Откройте 2 → 5 для сверки.",
    RecoveryState.PROFILE_CONTROL: "Нужен контроллер с проверкой VPN-пути и возвратом. Доступен только просмотр.",
    RecoveryState.READ_ONLY: "Только просмотр. Проверьте права и Xray, откройте vpn-menu --apply-draft.",
    RecoveryState.EVIDENCE: "Копия или план не подтверждены. Сверьте их с черновиком и журналом.",
    RecoveryState.CONFLICT: "Текущее состояние расходится с журналом. Сохраните чужие правки и проверьте источники.",
    RecoveryState.CHECK_FAILED: "Проверка исходной конфигурации не пройдена. Проверьте Xray и геобазы.",
    RecoveryState.STALE: "Выбор устарел. Откройте 2 → 5 заново.",
    RecoveryState.READY: "Сессия, копия и файлы сверены. Проверка исходного JSON установленным Xray прошла.",
    RecoveryState.RESTORED: "Исходные файлы проверены. Возврат завершён. Черновик сохранён.",
    RecoveryState.UNCONFIRMED: "Итог возврата не подтверждён. Сверьте журнал и действующие файлы заново.",
}
_STAGES = {
    DraftStage.PROFILE: "выбор контроллера",
    DraftStage.FILE: "файл", DraftStage.NATIVE: "настройки Keenetic", DraftStage.PROCESS: "служба",
    DraftStage.VERIFY: "проверка", DraftStage.VERIFY_BACKUP: "копия",
    DraftStage.CONFIRM_ACCESS: "подтверждение доступа", DraftStage.CLOSE_DRAFT: "закрытие сессии",
    DraftStage.VERIFY_RESTORED_ROUTE: "проверка исходного режима",
}


def _lines(view: RecoveryView) -> list[str]:
    lines = []
    if view.last_stage is not None:
        direction = "возврат" if view.returning else "применение"
        lines.append(f"По журналу изменено {view.applied}, возвращено {view.returned}. "
                     f"Последний этап — {direction}, {_STAGES[view.last_stage]}.")
    return [*lines, _MESSAGES[view.state]]


def with_notice(header: Header, handler: InspectDraftRecoveryHandler) -> Header:
    def summary() -> list[str]:
        lines = list(header())
        view = handler.inspect()
        if view.state is RecoveryState.CLEAR:
            return lines
        compact = {
            RecoveryState.BUSY: "Блокировка занята",
            RecoveryState.JOURNAL: "Журнал не подтверждён",
            RecoveryState.TERMINAL: "Проверьте историю",
        }.get(view.state)
        if compact is None:
            compact = "Незавершённая операция"
            lines.append("Незавершённая операция. Новое применение заблокировано.")
        return HeaderWithNotice([*lines, *_lines(view)], f"2 → 5 · {compact}")
    return summary


def show(handler: InspectDraftRecoveryHandler) -> list[str] | ConfirmationRequest:
    result = handler.prepare()
    if not isinstance(result, RecoveryPreview):
        return _lines(result)
    lines = _lines(result.view)
    if result.diff.entries:
        lines.extend(present_draft_diff(result.diff))
        lines.append("Вернуть показанные части Xray к исходным байтам?")
    else:
        lines.append("Файлы уже возвращены. Проверить итог и завершить журнал?")
    notice = ("Контроллер вернёт исходный профиль с проверкой VPN-пути." if result.profile_switch
              else "Служба и автозапуск не меняются. VPN не проверяется.")
    lines.extend((notice, "1. Отмена", "2. Подтвердить возврат"))

    def confirm() -> list[str]:
        return _lines(handler.confirm(result))

    return ConfirmationRequest(tuple(lines), confirm)
