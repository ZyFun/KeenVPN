"""Одноразовый POSIX-исполнитель применения, отделённый от терминала SSH."""

from collections.abc import Callable
from dataclasses import replace
import errno
import os
import select
import signal
import socket
import struct
import threading
from time import monotonic_ns, sleep

from keenvpn.application.contract import Conflict, ConflictState, ConflictSubject, ErrorDetail
from keenvpn.application.draft_journal import JOURNAL_PENDING, DraftJournalStatus
from keenvpn.application.draft_journal_apply import GUARDED_APPLY_ERRORS
from keenvpn.application.draft_watchdog import (
    WATCHDOG_UNAVAILABLE, AccessPrompt, AccessRequest, ConfirmAccess, DraftAccessWindow,
)
from keenvpn.domain.draft_session import valid_draft_id
from keenvpn.domain.source_baseline import BaselineSource


# Канал приватен для одной пары процессов. Никаких путей, данных сессии,
# произвольных ошибок или десериализации объектов Python.
_REQUEST = struct.Struct("!36sQ")
_CONFLICT = struct.Struct("!BBB")
_OBJECTS = (tuple((subject, None) for subject in ConflictSubject)
            + tuple((ConflictSubject.SOURCE, source) for source in BaselineSource))
_STATES = tuple(ConflictState)
_START_TIMEOUT = 5
_RESULTS = {
    b"A": DraftJournalStatus.APPLIED,
    b"R": DraftJournalStatus.REJECTED,
    b"C": DraftJournalStatus.COMPENSATED,
    b"F": DraftJournalStatus.RECOVERY_REQUIRED,
    **{bytes([index]): error for index, error in enumerate(GUARDED_APPLY_ERRORS, start=128)},
}
type _Apply = Callable[[DraftAccessWindow], DraftJournalStatus | ErrorDetail]


def _read(channel: socket.socket, length: int, deadline_ns: int | None = None) -> bytes:
    data = bytearray()
    while len(data) < length:
        if deadline_ns is not None:
            remaining = deadline_ns - monotonic_ns()
            if remaining <= 0:
                raise TimeoutError
            channel.settimeout(remaining / 1_000_000_000)
        chunk = channel.recv(length - len(data))
        if not chunk:
            raise EOFError
        data.extend(chunk)
    return bytes(data)


def _encode_result(result: DraftJournalStatus | ErrorDetail) -> bytes:
    if type(result) is DraftJournalStatus:
        return next(code for code, value in _RESULTS.items() if value is result)
    code = next(code for code, value in reversed(_RESULTS.items()) if type(value) is ErrorDetail
                and value.category is result.category and value.code == result.code)
    return code + bytes([len(result.conflicts)]) + b"".join(
        _CONFLICT.pack(_OBJECTS.index((item.subject, item.source)),
                       _STATES.index(item.expected), _STATES.index(item.found))
        for item in result.conflicts
    )


def _read_result(channel: socket.socket, code: bytes) -> DraftJournalStatus | ErrorDetail:
    result = _RESULTS.get(code)
    if result is None:
        return JOURNAL_PENDING
    if type(result) is DraftJournalStatus:
        return result
    count = _read(channel, 1)[0]
    if count > len(_OBJECTS):
        return JOURNAL_PENDING
    conflicts = []
    try:
        for index, expected, found in _CONFLICT.iter_unpack(_read(channel, count * _CONFLICT.size)):
            subject, source = _OBJECTS[index]
            conflicts.append(Conflict(subject, _STATES[expected], _STATES[found], source))
        if tuple(conflicts) == result.conflicts:
            return result
        return replace(result, conflicts=tuple(conflicts))
    except (IndexError, TypeError):
        return JOURNAL_PENDING


def _detach(channel: socket.socket) -> None:
    """Вызывается до открытия хранилищ. Исключить наследование SSH и чужих замков."""
    os.setsid()
    if os.getsid(0) != os.getpid() or channel.fileno() < 3:
        raise OSError
    signal.set_wakeup_fd(-1)
    for number in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGPIPE):
        signal.signal(number, signal.SIG_IGN)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    with open(os.devnull, "r+b", buffering=0) as devnull:
        for fd in range(3):
            os.dup2(devnull.fileno(), fd)
    directory = "/dev/fd" if os.uname().sysname == "Darwin" else "/proc/self/fd"
    for name in os.listdir(directory):
        fd = int(name)
        if fd < 3 or fd == channel.fileno():
            continue
        try:
            os.close(fd)
        except OSError as error:
            if error.errno != errno.EBADF:
                raise


def _worker(channel: socket.socket, apply: _Apply) -> None:
    """Не возвращаться в меню даже при отказе подготовки или потере канала."""
    def connected() -> bool:
        # До запроса на канале не ожидается данных. EOF тоже означает отказ.
        return not select.select([channel], [], [], 0)[0]

    def receive(request: AccessRequest) -> ConfirmAccess | None:
        channel.sendall(b"?" + _REQUEST.pack(request.operation_id.encode("ascii"), request.deadline_ns))
        if _read(channel, 1, request.deadline_ns) != b"+":
            return None
        return ConfirmAccess(_read(channel, 36, request.deadline_ns).decode("ascii"))

    _detach(channel)
    channel.settimeout(_START_TIMEOUT)
    channel.sendall(b"!")
    if _read(channel, 1) != b">":
        return
    result = apply(DraftAccessWindow(monotonic_ns, connected, receive))
    channel.settimeout(_START_TIMEOUT)
    channel.sendall(_encode_result(result))


def _answer(channel: socket.socket, confirm_access: AccessPrompt) -> None:
    raw, deadline_ns = _REQUEST.unpack(_read(channel, _REQUEST.size))
    operation_id = raw.decode("ascii")
    if not valid_draft_id(operation_id) or monotonic_ns() >= deadline_ns:
        return
    try:
        reply = confirm_access(AccessRequest(operation_id, deadline_ns))
        accepted = (type(reply) is ConfirmAccess and valid_draft_id(reply.operation_id)
                    and reply.operation_id == operation_id)
    except Exception:
        accepted = False
    # Окончательное решение остаётся у сторожа. При опоздании читаем его итог.
    if monotonic_ns() < deadline_ns:
        try:
            channel.sendall(b"+" + raw if accepted else b"-")
        except BrokenPipeError:
            pass


def _stop_unready(pid: int) -> None:
    """Завершить только своего потомка, ещё не получавшего разрешения на запись."""
    try:
        if os.waitpid(pid, os.WNOHANG)[0] == pid:
            return
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        # Даже при зависании в ядре не продлевать ожидание неограниченно.
        deadline = monotonic_ns() + 250_000_000
        while os.waitpid(pid, os.WNOHANG)[0] == 0 and monotonic_ns() < deadline:
            sleep(0.01)
    except OSError:
        # Канал уже закрыт. Получить разрешение на применение невозможно.
        pass


class PosixDraftWatchdog:
    """Запуск из однопоточного управляющего процесса с портами, пригодными после fork."""

    def run(self, apply: _Apply, confirm_access: AccessPrompt) -> DraftJournalStatus | ErrorDetail:
        if (threading.current_thread() is not threading.main_thread() or threading.active_count() != 1
                or signal.getsignal(signal.SIGCHLD) != signal.SIG_DFL):
            return WATCHDOG_UNAVAILABLE
        try:
            if os.uname().sysname == "Linux" and len(os.listdir("/proc/self/task")) != 1:
                return WATCHDOG_UNAVAILABLE
            parent, child = socket.socketpair()
        except OSError:
            return WATCHDOG_UNAVAILABLE
        with parent, child:
            try:
                pid = os.fork()
            except OSError:
                return WATCHDOG_UNAVAILABLE
            if pid == 0:
                try:
                    parent.close()
                    _worker(child, apply)
                except BaseException:
                    os._exit(1)
                os._exit(0)
            started = False
            result = JOURNAL_PENDING
            try:
                child.close()
                parent.settimeout(_START_TIMEOUT)
                if _read(parent, 1) == b"!":
                    started = True
                    parent.sendall(b">")
                    parent.settimeout(None)
                    code = _read(parent, 1)
                    if code == b"?":
                        _answer(parent, confirm_access)
                        code = _read(parent, 1)
                    result = _read_result(parent, code)
            except (EOFError, OSError, ValueError):
                pass
            finally:
                # Закрыть канал до ожидания. Не посылать сигнал процессу,
                # который мог уже начать адресный возврат.
                parent.close()
                if started:
                    try:
                        _, status = os.waitpid(pid, 0)
                    except ChildProcessError:
                        status = None
                else:
                    _stop_unready(pid)
            if not started:
                return WATCHDOG_UNAVAILABLE
            return result if status == 0 else JOURNAL_PENDING
