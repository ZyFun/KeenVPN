"""Проверка обоих входов в редактор и закрытого ввода на двух размерах терминала."""

from dataclasses import replace
import io
from pathlib import Path
import sys
from unittest.mock import Mock, patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.interfaces.cli import composition, entrypoints
from keenvpn.interfaces.cli.interactive import InteractiveMenu
from keenvpn.interfaces.cli.menu import CardLevel, InputLevel, MenuNavigator
from tests.support.router_files import router_file_sources, write_router_snapshot, ScriptedCommand
from tests.test_cli_menu_screens import SIZES
from tests.test_cli_profile_library import submit
from tests.test_profile_edit import EditFixture
from tests.test_router_manager_files import read_only


class ProfileEditMenuTests(EditFixture):
    def setUp(self):
        super().setUp()
        root = self.root / "router"
        root.mkdir()
        write_router_snapshot(root)
        self.proxy = router_file_sources(root, ScriptedCommand())

    def menu(self, writable=True):
        sources = replace(self.proxy, profiles=self.connect(writable).profiles, xray=self.source, edit_profile=writable)
        assembly = composition.assemble_main_menu(sources)
        return InteractiveMenu(MenuNavigator(assembly.menu), assembly.actions, assembly.header, assembly.exit_check)

    def screen(self, menu, size):
        frame = menu.render(*size, color=False)
        self.assertEqual(len(frame.splitlines()), size[1])
        self.assertTrue(all(len(line) < size[0] for line in frame.splitlines()))
        self.assertIn("Обзор роутера" if size[0] > 96 else "Компактный SSH", frame)
        self.assert_private(frame)
        self.assertNotIn("new-private", frame)
        return frame

    def confirm(self, menu, size):
        self.assertIsNotNone(menu._question)
        for _ in range(10):
            self.screen(menu, size)
            if menu._options_seen:
                break
            menu.key("page_down")
        self.assertTrue(menu._options_seen)
        submit(menu, 2)
        return self.screen(menu, size)

    def pick(self, menu, uid, size, *, card=False):
        submit(menu, 3)
        if card:
            submit(menu, 1)
        else:
            menu.key("down")
            menu.key("enter")
        menu.key("/")
        submit(menu, uid)
        self.assertIn(str(uid), self.screen(menu, size))
        if card:
            menu.key("enter")
            self.assertIsInstance(menu.navigator.current, CardLevel)
            self.assertIn("3 + Enter", self.screen(menu, size))
            submit(menu, 3)
        else:
            submit(menu, menu.navigator.current.entries[0].number)
        self.assertIsInstance(menu.navigator.current, InputLevel)
        self.assertIn(str(uid), self.screen(menu, size))

    def test_both_entrances_closed_entry_and_stable_identity(self):
        path = self.save()
        other = self.save()
        original = other.read_bytes()
        for index, size in enumerate(SIZES):
            menu = self.menu()
            self.pick(menu, path.stem, size, card=bool(index))
            submit(menu, 1 if index == 0 else 4)
            self.assertIn("Ввод скрыт", self.screen(menu, size))
            for char in "new-private":
                menu.key(char)
            self.screen(menu, size)
            menu.key("enter")
            self.assertIn("Правка библиотеки", self.screen(menu, size))
            self.assertIn("Сохранено", self.confirm(menu, size))
            menu.key("back")
            self.assertEqual(menu.navigator.depth, 1)
            profile = self.connect(False).profiles.get_profile(UUID(path.stem))
            self.assertEqual(profile.identity.name, "new-private")
            if index:
                self.assertEqual(profile.parameters.password.reveal(), "new-private")
            self.assertEqual(other.read_bytes(), original)

    def test_import_reject_reenter_accept_and_conflict(self):
        for size in SIZES:
            with read_only():
                menu = self.menu()
                submit(menu, 3)
                submit(menu, 1)
                submit(menu, 1)
                self.assertIn("Новый выход", self.screen(menu, size))
                submit(menu, 3)
                submit(menu, 2)
                self.assertIn("Первый импорт", self.screen(menu, size))
                submit(menu, 1)
                self.assertFalse(self.directory.exists())
        menu = self.menu()
        submit(menu, 3)
        submit(menu, 3)
        submit(menu, 1)
        submit(menu, 2)
        self.assertIn("Сохранено", self.confirm(menu, SIZES[1]))
        uid = self.library.snapshot().identities[0].profile_id
        self.edit("port", "1034")
        self.change_xray(password="new-private")
        menu = self.menu()
        self.pick(menu, uid, SIZES[0], card=True)
        submit(menu, 10)
        self.assertIn("отдельной копией", self.screen(menu, SIZES[0]))
        self.assertIn("Сохранено", self.confirm(menu, SIZES[0]))
        self.assertEqual(len(self.library.snapshot().identities), 2)

    def test_startup_section_open_and_recheck_after_selection(self):
        path = self.save()
        menu = self.menu()
        calls = self.source.calls
        self.assertGreater(calls, 0)
        submit(menu, 3)
        self.assertGreater(self.source.calls, calls)
        submit(menu, 3)
        entry = next(item for item in menu.navigator.current.entries if path.stem in item.label)
        submit(menu, entry.number)
        submit(menu, 2)
        self.source.indent = 4
        submit(menu, "new-private")
        self.assertIn("изменились", self.screen(menu, SIZES[1]))

    def test_cancellation_and_eof_no_write_no_reuse(self):
        path = self.save()
        original = path.read_bytes()
        for size in SIZES:
            for answer in ("eof", "back", "0", "1", ""):
                menu = self.menu()
                with read_only():
                    self.pick(menu, path.stem, size)
                    submit(menu, 1)
                    submit(menu, "new-private")
                    self.screen(menu, size)
                    old = menu._question
                    if answer in ("eof", "back"):
                        menu.key(answer)
                    else:
                        submit(menu, answer)
                    self.assertIn("изменились", " ".join(old.accept()))
                    self.assertEqual(path.read_bytes(), original)
                    self.assertEqual(menu.finished, answer == "eof")

    def test_read_only_and_line_mode(self):
        path = self.save()
        menu = self.menu(False)
        submit(menu, 3)
        submit(menu, 3)
        self.assertIn("--edit-profile", self.screen(menu, SIZES[0]))
        submit(menu, 1)
        submit(menu, menu.navigator.current.entries[-1].number)
        submit(menu, 3)
        self.assertIn("--edit-profile", self.screen(menu, SIZES[0]))
        out = io.StringIO()
        with patch.object(entrypoints, "router_sources", return_value=composition.MenuSources(
                profiles=self.library, edit_profile=True)) as sources:
            self.assertEqual(entrypoints.vpn_menu(["--edit-profile"], io.StringIO("3\n3\n0\n0\n"), out, out), 0)
            sources.assert_called_once_with(edit_profile=True)
        self.assertIn("закрытого ввода", out.getvalue())
        self.assertTrue(path.exists())

    def test_posix_import_discards_early_answer(self):
        self._terminal_import(confirm=False)

    def test_posix_import_requires_manual_answer_after_paste(self):
        self._terminal_import(confirm=True)

    def _terminal_import(self, *, confirm):
        from threading import Event
        from keenvpn.interfaces.cli.interactive import _Keys
        import os
        import pty
        import select
        import termios
        import time
        from concurrent.futures import ThreadPoolExecutor

        master, slave = pty.openpty()
        self.addCleanup(os.close, slave)
        termios.tcsetwinsize(slave, (31, 123))
        sources = replace(self.proxy, profiles=self.library, xray=self.source, edit_profile=True)
        output = bytearray()
        displayed = Event()
        discard = _Keys.discard_tail

        def after_display(keys, timeout):
            result = discard(keys, timeout)
            if not timeout:
                displayed.set()
            return result

        def read_until(label):
            deadline = time.monotonic() + 6
            while label.encode() not in output:
                self.assertTrue(select.select([master], [], [], max(0, deadline - time.monotonic()))[0], label)
                output.extend(os.read(master, 8192))

        with os.fdopen(os.dup(slave), "r") as inp, os.fdopen(os.dup(slave), "w") as out, \
                patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}), \
                patch.object(entrypoints, "router_sources", return_value=sources), \
                patch.object(_Keys, "discard_tail", after_display), ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(entrypoints.vpn_menu, ["--edit-profile"], inp, out, out)
            try:
                read_until("Главное меню")
                os.write(master, b"3\r3\r1\r")
                read_until("Только выбранный выход")
                os.write(master, b"2\r2\r")
                read_until("Первый импорт")
                if confirm:
                    deadline = time.monotonic() + 4
                    while not displayed.is_set() and time.monotonic() < deadline:
                        if select.select([master], [], [], 0.05)[0]:
                            output.extend(os.read(master, 8192))
                    self.assertTrue(displayed.is_set())
                    self.assertIn(b"\x1b[?2004h", output)
                    os.write(master, b"\x1b[200~2\x1b[201~\r")
                    read_until("Неверный ввод")
                    self.assertFalse(self.directory.exists())
                    os.write(master, b"2\r")
                    read_until("Сохранено")
                os.write(master, b"\x04")
                while not future.done() and select.select([master], [], [], 0.5)[0]:
                    output.extend(os.read(master, 8192))
                self.assertEqual(future.result(5), 0)
            finally:
                os.close(master)
        self.assertEqual("Сохранено".encode() in output, confirm)
        self.assertEqual(self.directory.exists(), confirm)

    def test_independent_xray_without_xkeen_or_with_failed_summary(self):
        for sources in (composition.MenuSources(xray=self.source),
                        replace(self.proxy, xray=self.source, xkeen_settings=Mock(current_xkeen_settings=Mock(
                            side_effect=OSError("TEST_ONLY"))))):
            menu = composition.assemble_main_menu(replace(sources, profiles=self.library, edit_profile=True))
            listing = menu.actions["connections.list"]()
            self.assertEqual(len(listing.entries), 2)
            self.assertTrue(all("Новый выход" in item.label for item in listing.entries))
            self.assertNotIn("Сверка с Xray недоступна", " ".join(listing.summary))
            self.assert_private(listing)
            editing = menu.actions["connections.edit"]()
            self.assertEqual(len(editing.entries), 2)
            self.assertIsInstance(editing.entries[0].action().prompt, tuple)

    def test_old_library_port_preserves_uuid_and_reports_unavailable_editor(self):
        from types import SimpleNamespace
        path = self.save()
        legacy = SimpleNamespace(snapshot=self.library.snapshot, get_profile=self.library.get_profile,
                                 create_profile=self.library.create_profile)
        assembly = composition.assemble_main_menu(composition.MenuSources(profiles=legacy, edit_profile=True))
        listing = assembly.actions["connections.list"]()
        self.assertIn(path.stem, listing.entries[0].label)
        self.assertNotIn("connections.edit", assembly.actions)
        self.assertIn("сверк", " ".join(listing.summary).lower())

    def test_name_joiners_in_typed_input_and_paste(self):
        from keenvpn.interfaces.cli.interactive import _Keys
        uid = self.save().stem
        for pasted, name in ((False, "Тест 👩\u200d💻"), (True, "А\u200cБ")):
            menu = self.menu()
            self.pick(menu, uid, SIZES[1])
            submit(menu, 1)
            raw = name.encode()
            if pasted:
                raw = b"\x1b[200~" + raw + b"\x1b[201~"
            keys = _Keys(0, "utf-8")
            with patch("os.read", side_effect=[bytes([ch]) for ch in raw] + [b"\x04"]), \
                    patch("select.select", return_value=([0], [], [])):
                while (event := keys.read()) != "eof":
                    if isinstance(event, tuple):
                        for char in event:
                            menu.key(char)
                    elif event is not None:
                        menu.key(event)
            menu.key("enter")
            self.assertNotIn(name, self.screen(menu, SIZES[1]))
            self.assertIn("Сохранено", self.confirm(menu, SIZES[1]))
            self.assertEqual(self.connect(False).profiles.get_profile(UUID(uid)).identity.name, name)
        for field, value in (("name", "А\u202eБ"), ("name", "trojan" + "://example"),
                             ("host", "А\u200dБ"), ("name", "А\x7fБ")):
            item = self.inspect()[0]
            self.assertEqual(self.editor.prepare_edit(item, field, value).name, "INVALID")

    def test_second_library_failure_keeps_xray_read_only(self):
        from keenvpn.application.profile_library import LibraryError, LibraryFailure
        self.save()
        assembly = composition.assemble_main_menu(replace(
            self.proxy, profiles=self.library, xray=self.source, edit_profile=True))
        for call in ("snapshot", "catalog"):
            with patch.object(self.library, call, side_effect=LibraryError(LibraryFailure.BUSY)):
                listing = assembly.actions["connections.list"]()
                self.assertEqual(len(listing.entries), 5)
                self.assertIn("profile_library_busy", " ".join(listing.header))
                self.assertTrue(all(row.action is None for row in listing.entries))
                self.assert_private(listing)

    def test_partner_choices_are_limited_to_shown_outbound_numbers(self):
        template = self.rows[:2]
        self.rows[:] = [dict(template[i % 2], tag=f"item-{i}") for i in range(2000)]
        sources = replace(self.proxy, profiles=self.library, xray=self.source, edit_profile=True)
        assembly = composition.assemble_main_menu(sources)
        for action in ("connections.list", "connections.edit"):
            listing = assembly.actions[action]()
            self.assertEqual(listing.entries[-1].number, 999)
            request = listing.entries[0].action()
            self.assertEqual(request.prompt[-2], "500. Вместе с выходом № 998")
            self.assertIsInstance(request.submit("501"), list)
            confirmation = request.submit("500")
            self.assertIn("Создать профиль для выходов № 1, 998", confirmation.lines)
            confirmation.cancel()
        self.assertFalse(self.directory.exists())
