"""Закрытый ввод, обе компоновки и новый сеанс с постоянной библиотекой."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import io
import os
from pathlib import Path
import re
import select
import sys
import tempfile
import threading
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters import profile_library_files
from keenvpn.application.contract import ErrorCategory, ErrorDetail
from keenvpn.application.ports import StoreReason
from keenvpn.application.proxy_connections import ConnectionsView, InspectConnectionsHandler
from keenvpn.interfaces.cli import composition, entrypoints
from keenvpn.interfaces.cli.interactive import InteractiveMenu, _Keys
from keenvpn.interfaces.cli.menu import CardLevel, InputLevel, MenuNavigator, UnavailableReason
from tests.support.router_files import router_file_sources, ScriptedCommand, write_router_snapshot
from tests.test_cli_menu_screens import SIZES
from tests.test_profile_library import LibraryFixture, LINK
from tests.test_router_manager_files import read_only


def submit(menu, text):
    for char in str(text):
        menu.key(char)
    menu.key("enter")


class ProfileMenuTests(LibraryFixture):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.router = Path(folder.name).resolve()
        write_router_snapshot(self.router)
        self.command = ScriptedCommand()
        self.sources = router_file_sources(self.router, self.command)

    def sources_for(self, write):
        stores = self.connect(write)
        return replace(self.sources, profiles=stores.profiles, storage_error=stores.error,
                       profile_factory=self.factory if write else None)

    def session(self, sources=None):
        assembly = composition.assemble_main_menu(sources or self.sources_for(True))
        return InteractiveMenu(MenuNavigator(assembly.menu), assembly.actions, assembly.header, assembly.exit_check)

    def screen(self, menu, size):
        text = menu.render(*size, color=False)
        self.assertIn("Обзор роутера" if size[0] > 96 else "Компактный SSH", text)
        self.assertEqual(len(text.splitlines()), size[1])
        self.assertTrue(all(len(line) < size[0] for line in text.splitlines()))
        self.assert_private(text)
        return text

    def test_add_reopen_search_card_and_no_implicit_import_or_activation(self):
        # Отдельное наблюдение за конфигурацией, ссылками и управляемым состоянием.
        state = self.router / "controller.json"
        state.write_bytes(b'{"group":["primary","reserve"],"selected":"reserve","service":"up","traffic":"vpn"}')
        (self.router / "current").symlink_to(state)

        def snapshot():
            return {str(path.relative_to(self.router)): (path.lstat().st_ino, path.lstat().st_mode,
                    os.readlink(path) if path.is_symlink() else path.read_bytes() if path.is_file() else None)
                    for path in self.router.rglob("*")}

        before = snapshot()
        for index, size in enumerate(SIZES):
            with self.subTest(size=size), patch("subprocess.Popen") as run, patch("socket.socket") as network:
                menu = self.session()
                submit(menu, 3)
                with read_only():
                    submit(menu, 1)
                    self.assertEqual(len(menu.navigator.current.entries), 4 + index)
                    self.assertIn("Балансировщиков: 1", self.screen(menu, size))
                    menu.key("back")
                if not index:
                    self.assertFalse(self.directory.exists())
                if index:
                    submit(menu, 2)
                else:
                    menu.key("down")
                    menu.key("enter")
                self.assertIsInstance(menu.navigator.current, InputLevel)
                self.assertIn("Ввод скрыт", self.screen(menu, size))
                for ch in LINK:
                    menu.key(ch)
                self.screen(menu, size)
                menu.key("enter")
                preview = self.screen(menu, size)
                self.assertIn(f"+ Библиотека DATA: {index} → {index+1}", preview)
                self.assertIn("Сохранить без включения", preview)
                uid = re.search(r"UUID: ([a-f0-9-]{36})", preview)[1]
                self.assertFalse((self.directory / (uid + ".json")).exists())
                submit(menu, 2)
                result = self.screen(menu, size)
                self.assertIn("сохранён без включения", result)
                self.assertIn(uid, result)
                menu.key("back")
                self.assertEqual(menu.navigator.depth, 1)
                with read_only():
                    other = self.session(self.sources_for(False))
                    submit(other, 3)
                    submit(other, 1)
                    self.assertIn(uid, self.screen(other, size))
                    other.key("/")
                    submit(other, uid)
                    entry, = other.navigator.current.entries
                    self.assertGreater(entry.number, 4)
                    submit(other, entry.number)
                    self.assertIsInstance(other.navigator.current, CardLevel)
                    for label in (uid, "Привязки к Xray нет", "выбор контроллера неизвестен"):
                        self.assertIn(label, self.screen(other, size))
                    other.key("tab")
                    self.assertIn("версия: 1", self.screen(other, size))
                    other.key("back")
                    self.assertIsInstance(other.navigator.current, CardLevel)
                    other.key("back")
                    self.assertTrue(other.navigator.current.filtered)
                    other.key("back")
                    other.key("back")
                    self.assertEqual(other.navigator.depth, 1)
                run.assert_not_called()
                network.assert_not_called()
                self.assertEqual(snapshot(), before)
                self.assertEqual(self.command.calls, [])

    def test_joint_limit_reports_actual_xray_and_library_counts(self):
        saved = {self.save().stem, self.save().stem}
        execute = InspectConnectionsHandler.execute
        for total in (997, 998, 1000):
            def many(handler, command):
                result = execute(handler, command)
                item = result.data.connections[0]
                return replace(result, data=ConnectionsView(1, total, 0, 0, 0, 0, (item,) * total))

            with patch.object(InspectConnectionsHandler, "execute", many):
                menu = self.session()
                submit(menu, 3)
                submit(menu, 1)
            listing = menu.navigator.current.source
            self.assertEqual(len(listing.entries), 999)
            self.assertEqual({e.number for e in listing.entries[-2:]}, {998, 999})
            self.assertEqual({e.card[1].removeprefix("UUID: ") for e in listing.entries[-2:]}, saved)
            for lines in (listing.header, listing.summary):
                self.assertNotIn("первые 999", " ".join(lines))
                self.assertEqual(f"Показано из Xray: 997 из {total}. Из библиотеки: 2 из 2." in lines, total > 997)

    def test_cancel_during_entry_and_preview_does_not_write(self):
        for size in SIZES:
            for answer in ("back", "0", "1", "", "eof"):
                with self.subTest(size=size, answer=answer), read_only():
                    menu = self.session()
                    submit(menu, 3)
                    submit(menu, 2)
                    menu.key("x")
                    menu.key("back")
                    submit(menu, 2)
                    submit(menu, LINK)
                    self.assertIn("2 — сохранить", self.screen(menu, size))
                    if answer in ("eof", "back"):
                        menu.key(answer)
                    else:
                        submit(menu, answer)
                    self.assertEqual(menu.navigator.depth, 1)
                    self.assertEqual(menu.finished, answer == "eof")
                    self.assertFalse(self.directory.exists())

    def test_read_only_and_unavailable_reasons_apply_to_number_and_arrows(self):
        for size in SIZES:
            for sources, reason in (
                (self.sources_for(False), "только чтение"),
                (self.sources, "источник не подключён"),
                (replace(self.sources, storage_error=ErrorDetail(ErrorCategory.SOURCE_FAILED, "data_placement_unverified",
                                                                "Размещение не подтверждено.")), "DATA не подтверждён"),
                (replace(self.sources_for(False), profile_unavailable=UnavailableReason.PROFILE_PERMISSIONS),
                 "запись на DATA"),
            ):
                menu = self.session(sources)
                submit(menu, 3)
                self.assertIn(reason, self.screen(menu, size))
                submit(menu, 2)
                self.assertIn(reason, self.screen(menu, size))
                self.assertEqual(menu.navigator.depth, 1)
                menu.key("down")
                menu.key("enter")
                self.assertIn("Балансировщиков", self.screen(menu, size))
                if sources.storage_error:
                    self.assertIn("Библиотека недоступна", self.screen(menu, size))
        self.assertFalse(self.directory.exists())

    def test_invalid_input_revision_conflict_and_independent_library(self):
        menu = self.session()
        submit(menu, 3)
        submit(menu, 2)
        submit(menu, LINK.replace("=ws", "=tcp"))
        self.assertIn("unsupported", self.screen(menu, SIZES[0]))
        menu.key("r")
        submit(menu, LINK)
        self.save()
        submit(menu, 2)
        frame = self.screen(menu, SIZES[1])
        self.assertIn("profile_revision_conflict", frame)
        self.assertNotIn("сохранён без включения", frame)
        path, = self.directory.iterdir()
        menu = self.session(replace(self.sources_for(False), xray=None))
        submit(menu, 3)
        submit(menu, 1)
        self.assertIn(path.stem, self.screen(menu, SIZES[1]))
        self.assertIn("Xray недоступна", self.screen(menu, SIZES[1]))

    def test_composition_and_line_mode_never_request_unprotected_input(self):
        with patch.object(composition, "StoragePlacementFiles", return_value=self.disk.source), \
                patch.object(composition, "connect_router_manager_files",
                             side_effect=lambda source, **kw: self.connect(kw.get("add_profile", False))):
            permitted = composition.router_sources(add_profile=True)
            self.assertIsNotNone(permitted.profile_factory)
            self.assertIsNone(permitted.draft_apply)
            self.assertIsNone(composition.router_sources().profile_factory)
            self.directory.mkdir(mode=0o755)
            denied = composition.router_sources(add_profile=True)
            self.assertIsNone(denied.profile_factory)
            self.assertIs(denied.profile_unavailable, UnavailableReason.PROFILE_PERMISSIONS)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch.object(entrypoints, "router_sources", return_value=self.sources_for(True)) as connect:
            code = entrypoints.vpn_menu(["--add-profile"], io.StringIO("3\n2\n0\n0\n"), stdout, stderr)
        connect.assert_called_once_with(add_profile=True)
        self.assertEqual((code, stderr.getvalue()), (0, ""))
        self.assertIn("закрытого ввода", stdout.getvalue())
        self.assertNotIn("Введите ссылку", stdout.getvalue())

    def test_unavailable_atomic_publish_and_lost_data_have_distinct_reasons(self):
        stores = self.connect()
        with patch.object(composition, "connect_router_manager_files", return_value=stores), \
                patch.object(profile_library_files, "exclusive_rename_available", return_value=False):
            unsupported = composition.router_sources(add_profile=True)
        with patch.object(composition, "connect_router_manager_files", return_value=stores), \
                patch.object(stores.profiles, "_guard", return_value=StoreReason.REPLACED):
            replaced = composition.router_sources(add_profile=True)
        with patch.object(composition, "connect_router_manager_files", return_value=stores):
            self.directory.symlink_to(self.data, target_is_directory=True)
            link = composition.router_sources(add_profile=True)
            self.directory.unlink()
            self.directory.write_bytes(b"fixture")
            regular = composition.router_sources(add_profile=True)
            self.directory.unlink()
        for sources, message in ((unsupported, "нет атомарной записи"), (replaced, "DATA не подтверждён"),
                                 (link, "небезопасный каталог"), (regular, "небезопасный каталог")):
            self.assertIsNone(sources.profile_factory)
            for size in SIZES:
                menu = self.session(replace(self.sources_for(False), profile_unavailable=sources.profile_unavailable))
                submit(menu, 3)
                self.assertIn(message, self.screen(menu, size))
                submit(menu, 2)
                self.assertIn(message, self.screen(menu, size))
                self.assertEqual(menu.navigator.depth, 1)
                menu.key("down")
                menu.key("enter")
                self.assertIn("Балансировщиков", self.screen(menu, size))
        self.assertFalse(self.directory.exists())

    def test_control_byte_inside_paste_does_not_leave_input_for_the_next_program(self):
        import pty
        import termios

        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)
        configured = termios.tcgetattr(slave)
        configured[3] &= ~(termios.ICANON | termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, configured)
        keys = _Keys(slave, "utf-8")
        try:
            os.write(master, b"\x1b[200~abc\x04synthetic-marker\r\x1b[201~")
            result = keys.read()
        finally:
            termios.tcsetattr(slave, termios.TCSANOW, original)
        self.assertFalse(select.select([slave], [], [], 0.05)[0])
        self.assertEqual(result, "invalid_input")

    def test_posix_terminal_disables_echo_and_discards_pasted_confirmation(self):
        import pty
        import termios

        master, slave = pty.openpty()
        self.addCleanup(os.close, slave)
        termios.tcsetwinsize(slave, (26, 70))
        before = termios.tcgetattr(slave)
        output = bytearray()
        written = threading.Event()
        write = os.write
        interrupted = False

        def split_frame(fd, data):
            nonlocal interrupted
            if not interrupted and fd != master and "Сохранить без включения".encode() in bytes(data):
                interrupted = True
                length = write(fd, data[:16])
                write(master, b"2\r")
                return length
            return write(fd, data)

        discard = _Keys.discard_tail

        def discard_tail(keys, timeout):
            result = discard(keys, timeout)
            if timeout == 0:
                written.set()
            return result

        def wait_for(label):
            offset = len(output)
            deadline = time.monotonic() + 8
            while label.encode() not in output[offset:]:
                self.assertTrue(select.select([master], [], [], max(0, deadline - time.monotonic()))[0], label)
                output.extend(os.read(master, 8192))

        with os.fdopen(os.dup(slave), "r") as inp, os.fdopen(os.dup(slave), "w") as out, \
                patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}), \
                patch.object(entrypoints, "router_sources", return_value=self.sources_for(True)), \
                patch("os.write", split_frame), patch.object(_Keys, "discard_tail", discard_tail), \
                ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(entrypoints.vpn_menu, ["--add-profile"], inp, out, out)
            try:
                wait_for("Главное меню")
                os.write(master, b"3\r2\r")
                wait_for("Введите ссылку")
                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                os.write(master, LINK.encode().replace(b"fixture", b"fix\xffture") + b"\r")
                wait_for("Недопустимый символ")
                self.assertNotIn("Сохранить без включения".encode(), output)
                os.write(master, b"0\r2\r")
                wait_for("Введите ссылку")
                os.write(master, b"\x1b[200~" + LINK.encode() + b"\r")
                time.sleep(0.12)
                os.write(master, b"2\r\x1b[201~\r")
                wait_for("Недопустимый символ")
                self.assertNotIn("Сохранить без включения".encode(), output)
                self.assertIn(b"\x1b[?2004h", output)
                os.write(master, b"\x1b[200~" + LINK.encode() + b"\x1b[201~\r")
                time.sleep(0.035)
                os.write(master, b"2\r")
                wait_for("Сохранить без включения")
                deadline = time.monotonic() + 3
                while not written.is_set() and not future.done() and time.monotonic() < deadline:
                    if select.select([master], [], [], 0.05)[0]:
                        output.extend(os.read(master, 8192))
                self.assertTrue(written.is_set())
                self.assertTrue(interrupted)
                os.write(master, b"2\xff\r")
                wait_for("Неверный ввод")
                self.assertFalse(self.directory.exists())
                os.write(master, b"1\r")
                wait_for("Добавить из ссылки")
                self.assertFalse(self.directory.exists())
                self.assertNotIn("сохранён без включения".encode(), output)
                self.assert_private(output.decode(errors="replace"))
            finally:
                os.write(master, b"\x04")
                try:
                    deadline = time.monotonic() + 5
                    while not future.done() and time.monotonic() < deadline:
                        if select.select([master], [], [], 0.1)[0]:
                            output.extend(os.read(master, 8192))
                    self.assertEqual(future.result(timeout=1), 0)
                    after = termios.tcgetattr(slave)
                    flags = termios.ECHO | termios.ECHONL | termios.ICANON | termios.ISIG
                    self.assertEqual(after[3] & flags, before[3] & flags)
                    self.assertEqual(after[6], before[6])
                    self.assertIn(b"\x1b[?2004l", output)
                finally:
                    os.close(master)
