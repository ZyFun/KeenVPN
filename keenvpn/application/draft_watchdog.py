"""Одна попытка применения и отдельное подтверждение сохранённого доступа."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from keenvpn.application.contract import ErrorCategory, ErrorDetail
from keenvpn.application.draft_journal import DraftJournalStatus
from keenvpn.application.draft_journal_steps import ProcessChange, ProfileGuard
from keenvpn.domain.draft_session import valid_draft_id


WATCHDOG_UNAVAILABLE = ErrorDetail(
    ErrorCategory.UNSUPPORTED, "draft_watchdog_unavailable",
    "Сторож отката не готов. Проверьте запуск отдельного процесса и канал подтверждения.",
)


def valid_timeout(value: object) -> bool:
    """Явный срок в целых секундах, не более суток."""
    return type(value) is int and 1 <= value <= 86_400


@dataclass(frozen=True, slots=True, repr=False)
class ConfirmedDraftApply:
    """Согласованные доверенным вызывающим ревизия из diff, переход службы и срок."""

    draft_id: str
    revision: str
    timeout_seconds: int
    process_change: ProcessChange | None = None
    sequence: int | None = None


# В каждом направлении повторить проверку под блокировкой перед передачей выбора контроллеру.
type ChangeProfile = Callable[[Callable[[], bool]], bool]


@dataclass(frozen=True, slots=True, repr=False)
class ProfileTransition:
    """Управление одиночным профилем через контроллер под общей блокировкой."""

    activate: ChangeProfile
    restore: ChangeProfile
    ready: Callable[[], bool]
    check_restore: Callable[[], bool]
    check_applied: Callable[[], bool]
    private_parts: tuple[str, ...]
    guard: ProfileGuard


@dataclass(frozen=True, slots=True, repr=False)
class AccessRequest:
    """Срок задан по монотонным часам исполнителя и интерфейса на одной машине."""

    operation_id: str
    deadline_ns: int


@dataclass(frozen=True, slots=True, repr=False)
class ConfirmAccess:
    """Отдельная команда интерфейса после явного подтверждения доступности."""

    operation_id: str


type AccessPrompt = Callable[[AccessRequest], ConfirmAccess | None]


class DraftAccessWindow:
    """Одноразовое ожидание внутри независимого владельца блокировки."""

    def __init__(
        self, clock_ns: Callable[[], int], connected: Callable[[], bool], receive: AccessPrompt,
    ) -> None:
        self._clock_ns = clock_ns
        self._connected = connected
        self._receive = receive
        self._request: AccessRequest | None = None
        self._finished = False

    def arm(self, operation_id: str, timeout_seconds: int) -> bool:
        """Задать единый срок до первой записи. Повторное открытие запрещено."""
        if (self._request is not None or self._finished or not valid_draft_id(operation_id)
                or not valid_timeout(timeout_seconds)):
            return False
        try:
            self._request = AccessRequest(operation_id, self._clock_ns() + timeout_seconds * 1_000_000_000)
            if self.pending():
                return True
        except Exception:
            pass
        self._finished = True
        return False

    def pending(self) -> bool:
        """Не начинать очередную прямую запись без канала или по истечении срока."""
        try:
            if (not self._finished and self._request is not None and self._connected() is True
                    and self._clock_ns() < self._request.deadline_ns):
                return True
        except Exception:
            pass
        self._finished = True
        return False

    def confirm(self) -> bool:
        """Проверить ответ и срок в процессе, который единолично решает исход."""
        if not self.pending():
            return False
        self._finished = True
        request = self._request
        answer = self._receive(request)
        return (type(answer) is ConfirmAccess and valid_draft_id(answer.operation_id)
                and answer.operation_id == request.operation_id and self._clock_ns() < request.deadline_ns)


class DraftWatchdogPort(Protocol):
    """Запустить операцию вне SSH. Неготовый исполнитель не вызывает apply."""

    def run(
        self, apply: Callable[[DraftAccessWindow], DraftJournalStatus | ErrorDetail], confirm_access: AccessPrompt,
    ) -> DraftJournalStatus | ErrorDetail: ...
