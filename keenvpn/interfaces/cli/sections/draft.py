"""Просмотр, проверка и отмена черновика, выход из меню."""

import re

from keenvpn.application.contract import ErrorDetail, OperationIdFactory, Result
from keenvpn.application.draft_diff import DraftDiffView
from keenvpn.application.draft_file_apply import DraftFileApplyRejection, FileStepFailure
from keenvpn.application.draft_journal import DraftJournalStatus, StageDirection
from keenvpn.application.draft_journal_apply import DraftJournalApplyResult
from keenvpn.application.draft_session import (
    DiscardDraft, DiscardDraftHandler, DraftDiscardOutcome, DraftDiscardView, DraftView, InspectDraft,
    InspectDraftHandler,
)
from keenvpn.application.menu_exit import (
    InspectMenuExit, InspectMenuExitHandler, MenuExitDecision, MenuExitReason, MenuExitView,
)
from keenvpn.application.saved_draft import (
    CheckSavedDraft, CheckSavedDraftHandler, CompareSavedDraft, CompareSavedDraftHandler, SavedDraftCheckView,
)
from keenvpn.interfaces.cli.bindings import MenuSources, SectionActions
from keenvpn.interfaces.cli.menu import ConfirmationRequest, ExitNotice, UnavailableReason
from keenvpn.interfaces.cli.presentation import (
    check_line, count, HIDDEN, identifier, present_error, present_result, safe_text,
)
from keenvpn.interfaces.cli.terminal import ExitCheck

ACTION_CAPTIONS = {
    "wizard.resume": "Сверить журнал и проверить возможность адресного возврата.",
    "draft.diff": "Сравнение сохранённого черновика с исходной ревизией. Значения замаскированы.",
    "draft.check": "Проверка сохранённого черновика. Запуск Xray зависит от кандидата и условий проверки.",
    "draft.apply": "Проверка ревизии и Xray, просмотр изменений и подтверждение записи.",
    "draft.save_and_exit": "Выход с проверкой сохранённого черновика.",
}


_CREATED_AT = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2}:[0-9]{2})Z")
"""Момент создания сессии в UTC."""

DRAFT_NOT_CONNECTED = "Черновик не проверялся: хранилище черновика не подключено."

DRAFT_NOT_CHECKED = "Не удалось проверить, есть ли неприменённый черновик."

DRAFT_KEPT = "При выходе он сохранится без изменений; настройки роутера не меняются."

DRAFT_KEPT_IF_PRESENT = "Если он есть, при выходе он сохранится без изменений; настройки роутера не меняются."


def created_at(value: object) -> str:
    """Время создания черновика `YYYY-MM-DDTHH:MM:SSZ` в виде `YYYY-MM-DD HH:MM:SS UTC`; иное — пометка."""
    match = _CREATED_AT.fullmatch(value) if type(value) is str else None
    return HIDDEN if match is None else f"{match[1]} {match[2]} UTC"


def present_menu_exit(result: Result) -> ExitNotice:
    """Строки и признак вопроса при выходе по решению сценария выхода.

    Вопрос задаётся, если его требует решение сценария; причина выбирает
    заранее заданные строки. Отказ сценария показывается как отказ чтения:
    вопрос задаётся, а не выход, будто черновика нет. Идентификатор
    и токен черновика сценарий не возвращает, путей в строках нет.
    """
    if type(result) is not Result:
        raise TypeError("Ожидается Result сценария.")
    if not result.succeeded:
        return ExitNotice((DRAFT_NOT_CHECKED, *present_error(result.error), DRAFT_KEPT_IF_PRESENT), True)
    view = result.data
    if type(view) is not MenuExitView:
        raise TypeError("Ожидается MenuExitView.")
    confirm = view.decision is MenuExitDecision.CONFIRM
    if view.reason is MenuExitReason.DRAFT_PRESENT:
        lines = (f"Черновик изменений создан {created_at(view.draft_created_at)} и не применён.", DRAFT_KEPT)
    elif view.reason is MenuExitReason.DRAFT_NOT_CHECKED:
        lines = (DRAFT_NOT_CHECKED, *present_error(view.store_error), DRAFT_KEPT_IF_PRESENT)
    elif view.reason is MenuExitReason.DRAFT_STORE_NOT_CONNECTED:
        lines = (DRAFT_NOT_CONNECTED,)
    else:
        lines = ()
    return ExitNotice(lines, confirm)

_OPERATIONS = {"added": "добавлено", "removed": "удалено", "changed": "изменено", "reordered": "переставлено"}

_OUTCOMES = {"passed": "успешно", "failed": "ошибка", "incomplete": "неполная"}

NO_SAVED_DRAFT = "Сохранённого черновика нет."


def present_draft_discard_question(view: DraftView) -> tuple[str, ...]:
    """Показать время создания выбранной сессии и запросить явное подтверждение."""
    return (
        f"Удалить черновик, созданный {created_at(view.created_at)}?",
        "  1. Оставить черновик",
        "  2. Удалить черновик",
        "0 или пустая строка — оставить черновик.",
    )


def present_draft_discard(view: DraftDiscardView) -> list[str]:
    """Показать результат отмены без идентификатора сессии."""
    if type(view) is not DraftDiscardView:
        raise TypeError("Ожидается DraftDiscardView.")
    if DraftDiscardOutcome(view.outcome) is DraftDiscardOutcome.DISCARDED:
        return ["Черновик отменён. Настройки не изменились."]
    return [NO_SAVED_DRAFT]


def present_draft_diff(view: DraftDiffView) -> list[str]:
    """Показывать только вид операции, область и порядковые позиции без значений."""
    if type(view) is not DraftDiffView:
        raise TypeError("Ожидается DraftDiffView.")
    if not view.entries and not view.unknown_sources_changed:
        return ["Изменений нет: полные снимки совпадают."]
    lines = ["Изменения без секретов:"]
    for item in view.entries:
        position = ""
        if item.part is not None:
            position += f"; часть {count(item.part + 1)}"
        if item.position is not None:
            position += f"; позиция {count(item.position + 1)}"
        lines.append(f"{identifier(item.source.value)} / {identifier(item.area)}: "
                     f"{_OPERATIONS[item.operation.value]}{position}")
    if view.unknown_sources_changed:
        lines.append("Изменились неизвестные источники.")
    return lines


def present_saved_draft_check(view: SavedDraftCheckView) -> list[str]:
    """Статическая и бинарная проверки имеют отдельные итоги и причины отказа."""
    if type(view) is not SavedDraftCheckView:
        raise TypeError("Ожидается SavedDraftCheckView.")
    lines = ["Статическая проверка:"]
    if view.static_error is not None:
        lines += present_error(view.static_error)
    else:
        lines.append("Итог: " + _OUTCOMES[view.static.outcome])
        lines.extend(check_line(item) for item in view.static.checks.items)
        if view.static.warnings:
            lines.append("Возможные пересечения правил: " + count(len(view.static.warnings)))
        if view.static.next_step is not None:
            lines.append("Следующий шаг: " + safe_text(view.static.next_step.message))
    lines.append("Бинарная проверка установленным Xray:")
    if view.binary_error is not None:
        lines += present_error(view.binary_error)
    else:
        lines.append(check_line(view.binary))
    return lines


_APPLY_JOURNAL_STEP = "Сверьте журнал применения и фактическое состояние перед новой записью."
_APPLY_FAILURE_STEPS = {
    FileStepFailure.CONFLICT: "Сверьте текущие файлы, геобазы и черновик перед повторной попыткой.",
    FileStepFailure.READ_FAILED: "Проверьте доступность источников и резервной копии.",
    FileStepFailure.WRITE_FAILED: "Проверьте права записи и свободное место в хранилище.",
    FileStepFailure.UNCONFIRMED: _APPLY_JOURNAL_STEP,
}


def _present_apply_result(
    result: DraftJournalApplyResult | DraftFileApplyRejection | ErrorDetail | DraftJournalStatus,
) -> list[str]:
    if type(result) is DraftJournalStatus:
        return [{
            DraftJournalStatus.APPLIED: "Профиль переключён. Выбранный VPN-путь и доступ подтверждены.",
            DraftJournalStatus.REJECTED: "Переключение отклонено до изменения файлов.",
            DraftJournalStatus.COMPENSATED: "Переключение отменено. Исходный профиль и VPN-путь проверены.",
            DraftJournalStatus.RECOVERY_REQUIRED: "Итог не подтверждён. Откройте 2 → 5 для ручной сверки.",
        }[result]]
    lock_warning = "Не удалось подтвердить освобождение блокировки."
    if isinstance(result, ErrorDetail):
        return present_error(result)
    if isinstance(result, DraftFileApplyRejection):
        return [*present_error(result.error), lock_warning]
    lines = [{
        DraftJournalStatus.APPLIED: "Изменения записаны. Команды управления службой не выполнялись.",
        DraftJournalStatus.REJECTED: "Применение отклонено до записи действующих файлов.",
        DraftJournalStatus.COMPENSATED: "Применение прервано. Предыдущее состояние восстановлено.",
        DraftJournalStatus.RECOVERY_REQUIRED: "Итог записи не подтверждён. Требуется явное восстановление.",
    }[result.status]]
    first_failure = None
    for event in result.events:
        if event.phase != "finished":
            continue
        action = "применения" if event.direction is StageDirection.APPLY else "компенсации"
        if event.failure is not None:
            lines.append(f"Отказ {action} на этапе {event.stage.value} / {event.failure.value}.")
            first_failure = first_failure or event.failure
        if event.cleanup_failed:
            lines.append(f"Сбой очистки на этапе {action} {event.stage.value} / cleanup_failed.")
    if result.journal_failed:
        lines.append("Не удалось подтвердить запись журнала.")
    if result.lock_release_failed:
        lines.append(lock_warning)
    if result.status is DraftJournalStatus.RECOVERY_REQUIRED or result.journal_failed:
        lines.append("Следующий шаг: " + _APPLY_JOURNAL_STEP)
    elif first_failure is not None:
        lines.append("Следующий шаг: " + _APPLY_FAILURE_STEPS[first_failure])
    return lines


def bind_actions(
    bindings: SectionActions, sources: MenuSources, operation_ids: OperationIdFactory, storage_notice: list[str],
) -> ExitCheck:
    """Подключить доступные операции с черновиком и общую проверку выхода."""
    drafts = sources.draft_store
    bindings["draft.apply"] = sources.draft_apply_unavailable
    bindings["draft.discard"] = (UnavailableReason.DRAFT_STORE_NOT_CONNECTED if drafts is None
                                 else UnavailableReason.DRAFT_DISCARD_NOT_CONNECTED)
    if sources.storage_error is not None:
        bindings["draft.apply"] = UnavailableReason.STORAGE_NOT_CONFIRMED
        bindings["draft.diff"] = UnavailableReason.STORAGE_NOT_CONFIRMED
        bindings["draft.check"] = UnavailableReason.STORAGE_NOT_CONFIRMED
        if drafts is None:
            bindings["draft.discard"] = UnavailableReason.STORAGE_NOT_CONFIRMED

    menu_exit = InspectMenuExitHandler(drafts, operation_ids=operation_ids)

    def exit_check() -> ExitNotice:
        notice = present_menu_exit(menu_exit.execute(InspectMenuExit()))
        return ExitNotice((*notice.lines, *storage_notice), notice.confirm)

    bindings["draft.save_and_exit"] = exit_check
    if sources.draft_discard is not None:
        inspect_for_discard = InspectDraftHandler(sources.draft_discard, operation_ids=operation_ids)
        discard = DiscardDraftHandler(sources.draft_discard, operation_ids=operation_ids)

        def discard_action() -> list[str] | ConfirmationRequest:
            inspected = inspect_for_discard.execute(InspectDraft())
            if not inspected.succeeded:
                return present_error(inspected.error)
            view = inspected.data.draft
            if view is None:
                return [NO_SAVED_DRAFT]
            # Команда относится к выбранной сессии, показанной до подтверждения.
            command = DiscardDraft(draft_id=view.draft_id, expected_revision=view.revision)
            return ConfirmationRequest(
                present_draft_discard_question(view),
                lambda: present_result(discard.execute(command), present_draft_discard),
            )

        bindings["draft.discard"] = discard_action

    if drafts is not None and sources.fingerprints is not None:
        inspect_draft = InspectDraftHandler(drafts, operation_ids=operation_ids)
        compare = CompareSavedDraftHandler(drafts, sources.fingerprints, operation_ids=operation_ids)
        check = CheckSavedDraftHandler(drafts, sources.fingerprints, sources.geodata,
            sources.candidate_assets, sources.geo_catalogs, sources.installed_xray, operation_ids=operation_ids)

        def last_applied_diff() -> list[str]:
            if sources.draft_apply is None:
                return [NO_SAVED_DRAFT]
            diff = sources.draft_apply.last_applied_diff()
            if isinstance(diff, ErrorDetail):
                return present_error(diff)
            if diff is None:
                return [NO_SAVED_DRAFT]
            return ["Последняя подтверждённая операция.", *present_draft_diff(diff)]

        def saved_action(handler, command_type, presenter, *, on_empty=None):
            def action():
                inspected = inspect_draft.execute(InspectDraft())
                if not inspected.succeeded:
                    return present_result(inspected, presenter)
                view = inspected.data.draft
                if view is None:
                    return [NO_SAVED_DRAFT] if on_empty is None else on_empty()
                # ID и токен остаются в состоянии вызова и не выводятся.
                checker = (sources.draft_apply.checker(view.draft_id, view.revision)
                           if command_type is CheckSavedDraft and sources.draft_apply is not None else handler)
                return present_result(checker.execute(command_type(draft_id=view.draft_id,
                    expected_revision=view.revision)), presenter)
            return action


        bindings["draft.diff"] = saved_action(compare, CompareSavedDraft, present_draft_diff, on_empty=last_applied_diff)
        bindings["draft.check"] = saved_action(check, CheckSavedDraft, present_saved_draft_check)
    if sources.draft_apply is not None and drafts is not None:
        inspect_for_apply = InspectDraftHandler(drafts, operation_ids=operation_ids)
        apply = sources.draft_apply

        def apply_action() -> list[str] | ConfirmationRequest:
            inspected = inspect_for_apply.execute(InspectDraft())
            if not inspected.succeeded:
                return present_error(inspected.error)
            view = inspected.data.draft
            if view is None:
                error = apply.check_journal()
                return [NO_SAVED_DRAFT] if error is None else present_error(error)
            preview = apply.prepare(view.draft_id, view.revision)
            if isinstance(preview, (DraftFileApplyRejection, ErrorDetail)):
                return _present_apply_result(preview)
            lines = ["Исходная ревизия подтверждена.", *present_saved_draft_check(preview.checks),
                     *present_draft_diff(preview.diff)]
            if preview.rejection is not None:
                return [*lines, *present_error(preview.rejection)]
            if preview.switch is not None:
                lines[:0] = [
                    f"Исходный UUID {preview.switch.original.profile_id}",
                    f"Выбранный UUID {preview.switch.target.profile_id}",
                    "Возможен обрыв соединений. Подтвердите доступ отдельно после проверки пути.",
                ]
                lines.extend(("Переключить одиночный профиль?", "1. Отмена", "2. Переключить"))
            else:
                lines.extend(("Применить показанные изменения?", "1. Отмена", "2. Применить"))
            return ConfirmationRequest(tuple(lines), lambda: _present_apply_result(apply.apply(preview)),
                                       require_review=preview.switch is not None)

        bindings["draft.apply"] = apply_action
    return exit_check
