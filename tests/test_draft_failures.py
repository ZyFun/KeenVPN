"""Отказы файловой попытки на границах публикации и подтверждения."""

from contextlib import contextmanager
import errno
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters import draft_config_files, private_files
from keenvpn.adapters.draft_journal_files import _JournalFile
from keenvpn.application.draft_recovery import RecoveryState
from keenvpn.domain.manager_metadata import metadata_revision
from tests.test_draft_recovery import DraftRecoveryFixture


def _short_write(descriptor, content):
    os.write(descriptor, content[:1])
    raise OSError(errno.ENOSPC, "TEST_нет_места")


class DraftFailureTests(DraftRecoveryFixture, unittest.TestCase):
    def assert_pair(self, status):
        content = self.log.read_bytes()
        document = json.loads(content)
        self.assertEqual(document["status"], status)
        self.assertEqual(document["sequence"], 1)
        self.assertEqual(document["backup_sha256"], metadata_revision(self.copy.read_bytes()))
        self.assertEqual(self.receipt.read_text(), f"{metadata_revision(self.initial)} {metadata_revision(content)}")
        self.assertNotIn(b"TEST_", content)
        return document

    @contextmanager
    def terminal_sync(self, status, *, legacy=False, intervene=None, fail=False):
        """Вмешаться при синхронизации каталога после последней замены итога."""
        replace = _JournalFile._replace
        fsync = os.fsync
        calls = []

        def publish(file, directory, content, revision, **checks):
            if file.file_name.startswith("journal-" if legacy else "receipt-"):
                if legacy:
                    record = json.loads(content)
                else:
                    log, = self.case.journals.glob("journal-*.json")
                    record = json.loads(log.read_bytes())
                if record["status"] == status and "pending_check" not in record:
                    def sync(fd):
                        if fd == directory and not calls:
                            calls.append(status)
                            if intervene is not None:
                                intervene()
                            if fail:
                                raise OSError(errno.EIO, "TEST_ошибка_синхронизации")
                        return fsync(fd)

                    with patch.object(os, "fsync", sync):
                        return replace(file, directory, content, revision, **checks)
            return replace(file, directory, content, revision, **checks)

        with patch.object(_JournalFile, "_replace", publish):
            yield
        self.assertEqual(calls, [status])

    def fail_terminal_sync(self, status, *, legacy=False, before_error=None):
        return self.terminal_sync(status, legacy=legacy, intervene=before_error, fail=True)

    def test_republished_candidate_during_successful_receipt_sync_blocks_history(self):
        replaced = []

        def republish():
            other = self.first.with_suffix(".other")
            other.write_bytes(self.first.read_bytes())
            other.chmod(self.first.stat().st_mode & 0o7777)
            replaced.append(other.stat().st_ino)
            os.replace(other, self.first)

        with self.terminal_sync("applied", intervene=republish):
            output = self.case.flow("7\n3\n2\n")
        self.assertNotIn("Изменения записаны.", output)
        self.assertIn("Требуется явное восстановление.", output)
        self.reopen()
        self.assertFalse(self.active.exists())
        self.assertEqual(replaced, [self.first.stat().st_ino])
        self.assertEqual(self.first.read_bytes(), self.candidate.xray_configs.parts[0].content)
        self.assert_pair("recovery_required")
        self.blocked()

    def test_external_edit_during_final_automatic_return_is_not_a_success(self):
        write = draft_config_files.write_all

        def limit_second(fd, content):
            if content == self.candidate.xray_configs.parts[1].content:
                _short_write(fd, content)
            write(fd, content)

        with patch.object(draft_config_files, "write_all", limit_second), self.terminal_sync(
            "compensated", intervene=lambda: self.first.write_bytes(b"{}"),
        ):
            output = self.case.flow("7\n3\n2\n")
        self.assertNotIn("Предыдущее состояние восстановлено.", output)
        self.assertIn("Требуется явное восстановление.", output)
        self.reopen()
        self.assertEqual(self.first.read_bytes(), b"{}")
        self.assertEqual(self.second.read_bytes(), self.case.part.content)
        self.assert_pair("recovery_required")
        self.blocked()

    def test_legacy_return_late_conflict_does_not_create_receipt(self):
        with self.terminal_sync("compensated", legacy=True, intervene=lambda: self.first.write_bytes(b"{}")):
            result = self.legacy_return()
        self.assertEqual(result.status, "recovery_required")
        self.reopen(legacy=True)
        self.assertEqual(self.first.read_bytes(), b"{}")
        self.assertEqual(json.loads(self.log.read_bytes())["status"], "recovery_required")
        self.blocked()

    def test_successful_save_followed_by_foreign_receipt_cannot_authorize_rewrite(self):
        save = self.case.journal.save
        receipts = []

        def replace_receipt(operation, content, revision):
            result = save(operation, content, revision)
            if json.loads(content)["status"] == "applied":
                receipt, = self.case.journals.glob("receipt-*")
                receipts.append(b"0" * 64 + receipt.read_bytes()[64:])
                receipt.write_bytes(receipts[-1])
            return result

        with patch.object(self.case.journal, "save", replace_receipt):
            output = self.case.flow("7\n3\n2\n")
        self.assertIn("Требуется явное восстановление.", output)
        self.reopen()
        self.assertEqual(receipts, [self.receipt.read_bytes()])
        self.assertEqual(json.loads(self.log.read_bytes())["status"], "applied")
        self.blocked()

    def test_receipt_sync_failure_after_close_blocks_future_writes(self):
        with self.fail_terminal_sync("applied"):
            output = self.case.flow("7\n3\n2\n")
        self.assertIn("Требуется явное восстановление.", output)
        self.reopen()
        self.assertFalse(self.active.exists())
        closed, = self.case.router.directory.glob("draft-close-*.json")
        self.assertEqual(closed.read_bytes(), self.initial)
        self.assertEqual(self.first.read_bytes(), self.candidate.xray_configs.parts[0].content)
        self.assertEqual(self.second.read_bytes(), self.candidate.xray_configs.parts[1].content)
        self.assert_pair("recovery_required")
        self.blocked()

    def test_legacy_return_sync_failure_keeps_numbered_history_blocked_without_receipt(self):
        with self.fail_terminal_sync("compensated", legacy=True):
            result = self.legacy_return()
        self.assertTrue(result.journal_failed)
        self.assertEqual(result.status, "recovery_required")
        self.reopen(legacy=True)
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertEqual(self.active.read_bytes(), self.initial)
        record = json.loads(self.log.read_bytes())
        self.assertEqual(record["sequence"], 1)
        self.assertNotIn("receipt_required", record)
        self.assertFalse(self.receipt.exists())
        self.assertEqual(record["status"], "recovery_required")
        self.blocked()

    def test_receipt_sync_failure_after_return_blocks_future_writes(self):
        self.interrupt()
        offer = self.handler.prepare()
        with self.fail_terminal_sync("compensated"):
            result = self.handler.confirm(offer)
        self.assertIs(result.state, RecoveryState.UNCONFIRMED)
        self.reopen()
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertEqual(self.active.read_bytes(), self.initial)
        self.assert_pair("recovery_required")
        self.blocked()

    def test_lost_final_acknowledgement_cannot_overwrite_foreign_journal(self):
        self.interrupt()
        offer = self.handler.prepare()
        with self.fail_terminal_sync("compensated", before_error=lambda: self.log.write_bytes(b"{}")):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.reopen()
        self.assertEqual(self.log.read_bytes(), b"{}")
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertIs(self.handler.inspect().state, RecoveryState.JOURNAL)
        self.blocked()

    def test_short_second_write_and_failed_undo_keep_only_first_change(self):
        second = self.second.stat().st_ino
        write = draft_config_files.write_all
        attempts = []

        def full_after_first(fd, content):
            attempts.append(content)
            if len(attempts) > 1:
                _short_write(fd, content)
            write(fd, content)

        with patch.object(draft_config_files, "write_all", full_after_first):
            output = self.case.flow("7\n3\n2\n")
        self.assertIn("Требуется явное восстановление.", output)
        self.reopen()
        new_first, new_second = self.candidate.xray_configs.parts
        self.assertEqual(attempts, [new_first.content, new_second.content,
                                    self.case.original.xray_configs.parts[0].content])
        self.assertEqual(self.first.read_bytes(), new_first.content)
        self.assertEqual(self.second.read_bytes(), self.case.part.content)
        self.assertEqual(self.second.stat().st_ino, second)
        self.assertEqual(self.active.read_bytes(), self.initial)
        self.assertFalse(list(self.first.parent.glob(".keenvpn-write-*")))
        events = self.assert_pair("recovery_required")["events"]
        files = [e for e in events[1::2] if e["stage"] == "file"]
        self.assertEqual([(e["direction"], e["part_index"], e["failure"]) for e in files],
                         [("apply", 0, None), ("apply", 1, "write_failed"), ("compensate", 0, "write_failed")])
        self.blocked()

    def test_exit_during_automatic_return_after_no_space_only_needs_verification(self):
        """Завершить только дочерний процесс, оставив файловую систему доступной."""
        second = self.second.stat().st_ino
        write, save = draft_config_files.write_all, self.case.journal.save

        def fill(fd, content):
            if content == self.candidate.xray_configs.parts[1].content:
                _short_write(fd, content)
            write(fd, content)

        def stop(operation, content, revision):
            digest = save(operation, content, revision)
            events = json.loads(content)["events"]
            if events and events[-1]["direction"] == "compensate" and events[-1]["stage"] == "verify" and any(
                e["direction"] == "compensate" and e["stage"] == "file" for e in events
            ):
                os._exit(42)
            return digest

        pid = os.fork()
        if pid == 0:
            try:
                with patch.object(draft_config_files, "write_all", fill), patch.object(self.case.journal, "save", stop):
                    self.case.flow("7\n3\n2\n")
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]), 42)
        self.reopen()
        events = self.assert_pair("in_progress")["events"]
        self.assertEqual(events[-1]["phase"], "started")
        self.assertEqual(events[-2]["stage"], "file")
        self.assertEqual(events[-2]["phase"], "finished")
        self.assertEqual([e["failure"] for e in events if e["failure"]], ["write_failed"])
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertEqual(self.second.read_bytes(), self.case.part.content)
        self.assertEqual(self.second.stat().st_ino, second)
        first = self.first.stat().st_ino
        self.assertIn("draft_apply_recovery_required", self.case.flow("7\n3\n"))
        with patch.object(self.files, "write_draft_file") as write_again:
            self.assertIn("Возврат завершён", self.case.flow("2\n5\n2\n"))
            write_again.assert_not_called()
        self.reopen()
        self.assertEqual(self.first.stat().st_ino, first)
        self.assertEqual(self.active.read_bytes(), self.initial)
        self.assertEqual(self.assert_pair("compensated")["events"][:-1], events)
        self.assertEqual(self.journal.next_sequence(), 2)

    def fail_final_write(self, target):
        """Оборвать временную запись только у выбранной половины окончательной пары."""
        self.interrupt(4)
        offer = self.handler.prepare()
        save, write = self.journal.save, private_files.write_all
        previous = []

        def fail(fd, content):
            if content.startswith(b"{") == (target == "journal"):
                _short_write(fd, content)
            write(fd, content)

        def publish(operation, content, revision):
            doc = json.loads(content)
            if doc["status"] == "compensated" and "pending_check" not in doc:
                previous.append((self.log.read_bytes(), self.receipt.read_bytes()))
                with patch.object(private_files, "write_all", fail):
                    return save(operation, content, revision)
            return save(operation, content, revision)

        with patch.object(self.journal, "save", publish):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.reopen()
        self.assertEqual(self.active.read_bytes(), self.initial)
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertEqual(self.second.read_bytes(), self.case.part.content)
        self.assertEqual(len(previous), 1)
        log, receipt = previous[0]
        self.assertTrue(json.loads(log)["pending_check"])
        self.assertEqual(self.receipt.read_bytes(), receipt)
        self.assertIn("draft_apply_recovery_required", self.case.flow("7\n3\n"))
        return log

    def test_full_disk_before_final_journal_keeps_pending_check_retryable(self):
        before = self.fail_final_write("journal")
        self.assertEqual(self.log.read_bytes(), before)
        self.assertTrue(self.assert_pair("compensated")["pending_check"])
        with patch.object(self.files, "write_draft_file") as write:
            self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
            write.assert_not_called()
        self.reopen()
        self.assertNotIn("pending_check", self.assert_pair("compensated"))
        self.assertIs(self.handler.inspect().state, RecoveryState.CLEAR)

    def test_full_disk_between_final_journal_and_receipt_forbids_retry(self):
        before = json.loads(self.fail_final_write("receipt"))
        del before["pending_check"]
        self.assertEqual(json.loads(self.log.read_bytes()), before)
        self.assertNotEqual(self.receipt.read_text().split()[1], metadata_revision(self.log.read_bytes()))
        self.assertIs(self.handler.inspect().state, RecoveryState.JOURNAL)
        self.blocked()
