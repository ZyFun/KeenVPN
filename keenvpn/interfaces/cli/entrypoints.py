"""Точки входа `vpn-menu` и `vpn-setup` с внедряемыми потоками.

Функции возвращают код завершения; потоки и аргументы процесса передаёт
тонкий скрипт. `vpn-menu` принимает `--read-router` для чтения или
`--apply-draft` для применения с подтверждением, `--add-profile` для добавления
в библиотеку, `--edit-profile` для редактирования. `vpn-setup` аргументов не принимает.
Неверные аргументы не повторяются в сообщении. Прерывание и непредвиденная
ошибка завершаются фиксированным текстом без traceback: в нём могли бы
оказаться пути и содержимое источников.
"""

from collections.abc import Callable, Sequence
from dataclasses import replace
import os

from keenvpn.interfaces.cli.composition import (
    MenuAssembly, assemble_main_menu, assemble_setup_menu, default_sources, router_sources,
)
from keenvpn.interfaces.cli.menu import MenuNavigator, UnavailableReason
from keenvpn.interfaces.cli.terminal import TextInput, TextOutput, run_menu


EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130
"""Код завершения после Ctrl+C: 128 плюс номер сигнала SIGINT."""

INTERRUPTED_MESSAGE = "Прервано."
FAILURE_MESSAGE = "Меню завершилось с внутренней ошибкой."
READ_ROUTER_FLAG = "--read-router"
"""Флаг `vpn-menu`: подключить источники чтения роутера.

`vpn-menu` без флага источники не подключает; `vpn-setup` использует
источники чтения роутера без аргументов.
"""
APPLY_DRAFT_FLAG = "--apply-draft"
ADD_PROFILE_FLAG = "--add-profile"
EDIT_PROFILE_FLAG = "--edit-profile"

Assembler = Callable[[], MenuAssembly]


def _run(assemble: Assembler, stdin: TextInput, stdout: TextOutput, stderr: TextOutput, *,
         interactive: bool = False, assemble_tty: Assembler | None = None) -> int:
    try:
        runner = run_menu
        if (interactive and os.environ.get("TERM", "dumb") not in ("", "dumb")
                and getattr(stdin, "isatty", lambda: False)() and getattr(stdout, "isatty", lambda: False)()):
            try:
                from keenvpn.interfaces.cli.interactive import can_use_terminal, run_interactive
            except ImportError:
                pass  # В минимальной сборке Python остаётся доступен построчный ввод.
            else:
                if can_use_terminal(stdin, stdout):
                    runner = run_interactive
        assembly = assemble_tty() if runner is not run_menu and assemble_tty else assemble()
        return runner(
            MenuNavigator(assembly.menu), assembly.actions, stdin, stdout, assembly.header, assembly.exit_check,
        )
    except KeyboardInterrupt:
        stderr.write(INTERRUPTED_MESSAGE + "\n")
        return EXIT_INTERRUPTED
    except Exception:
        # Текст исключения мог бы содержать пути, содержимое источников и введённые строки.
        stderr.write(FAILURE_MESSAGE + "\n")
        return EXIT_FAILURE


def vpn_menu(argv: Sequence[str], stdin: TextInput, stdout: TextOutput, stderr: TextOutput) -> int:
    """Открыть главное меню и вернуть код завершения; `--read-router` подключает источники чтения роутера."""
    arguments = tuple(argv)
    if arguments == (READ_ROUTER_FLAG,):
        sources = router_sources
    elif arguments == (APPLY_DRAFT_FLAG,):
        sources = lambda: router_sources(apply_draft=True)
    elif arguments == (ADD_PROFILE_FLAG,):
        sources = lambda: router_sources(add_profile=True)
    elif arguments == (EDIT_PROFILE_FLAG,):
        sources = lambda: router_sources(edit_profile=True)
    elif not arguments:
        sources = default_sources
    else:
        stderr.write(f"vpn-menu принимает один из флагов {READ_ROUTER_FLAG}, {APPLY_DRAFT_FLAG}, {ADD_PROFILE_FLAG} или {EDIT_PROFILE_FLAG}.\n")
        return EXIT_USAGE

    def assemble_lines() -> MenuAssembly:
        connected = sources()
        if connected.profile_factory is not None or connected.edit_profile:
            connected = replace(connected, profile_factory=None, edit_profile=False,
                                profile_unavailable=UnavailableReason.SECRET_INPUT_REQUIRED)
        return assemble_main_menu(connected)

    return _run(assemble_lines, stdin, stdout, stderr, interactive=True,
                assemble_tty=lambda: assemble_main_menu(sources()))


def vpn_setup(argv: Sequence[str], stdin: TextInput, stdout: TextOutput, stderr: TextOutput) -> int:
    """Открыть меню мастера и вернуть код завершения."""
    if len(argv):
        stderr.write("vpn-setup не принимает аргументов.\n")
        return EXIT_USAGE
    return _run(lambda: assemble_setup_menu(router_sources()), stdin, stdout, stderr)
