"""Новая сессия меню после прерывания применения или самого возврата."""

from contextlib import contextmanager
from dataclasses import replace
import fcntl
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters.draft_backup_files import DraftBackupFiles
from keenvpn.adapters.draft_config_files import DraftConfigFiles
from keenvpn.adapters.draft_journal_files import DraftJournalFiles, _JournalFile
from keenvpn.adapters.router_manager_files import APPLY_JOURNAL_DIRECTORY
from keenvpn.adapters.draft_session_files import DRAFT_FILE_NAME, DraftSessionFiles
from keenvpn.application.draft_file_apply import FileStepFailure, FileStepResult
from keenvpn.application.draft_recovery import InspectDraftRecoveryHandler, RecoveryPreview, RecoveryState
from keenvpn.application.draft_rollback import rollback_draft
from keenvpn.application.draft_session import DRAFT_CHANGED, draft_revision_token
from keenvpn.application.saved_draft_apply import ApplySavedDraftHandler
from keenvpn.application.xray_candidate import XrayTestOutcome
from keenvpn.domain.manager_metadata import metadata_revision
from keenvpn.interfaces.cli import composition
from keenvpn.interfaces.cli.composition import assemble_main_menu
from keenvpn.interfaces.cli.interactive import InteractiveMenu
from keenvpn.interfaces.cli.menu import MenuNavigator
from tests import test_cli_draft_apply as menu_fixture
from tests.test_router_manager_files import read_only


class Interrupted(BaseException):
    """Имитировать выход без обработки отказа."""


class DraftRecoveryFixture:
    def setUp(self):
        self.case = case = menu_fixture.ApplyDraftMenuTests()
        case.setUp()
        self.addCleanup(case.doCleanups)
        self.first, self.candidate = case._save_two_file_draft()
        self.second = case.target
        self.active = case.router.directory / DRAFT_FILE_NAME
        self.initial = self.active.read_bytes()

    def reopen(self, *, legacy=False):
        case = self.case
        root = case.router.root
        identity = root.stat().st_dev, root.stat().st_ino
        store = DraftSessionFiles(str(case.router.directory))
        self.journal = DraftJournalFiles(str(case.journals), parent_identity=identity)
        self.files = DraftConfigFiles(root=str(root), read=case.router.rci)
        self.storage = DraftBackupFiles(str(case.backups), parent_identity=identity)
        self.apply = ApplySavedDraftHandler(
            store, store, self.files, self.storage, self.journal, tester=case.router.tester,
            readiness=lambda: None, geodata=case.sources.geodata, assets=case.sources.candidate_assets,
            catalogs=case.router.catalogs,
        )
        case.sources = replace(case.sources, drafts=store, draft_apply=self.apply)
        self.handler = self.apply.recovery
        self.log, = case.journals.glob("journal-*.json")
        self.receipt = self.log.with_name("receipt-" + self.log.stem.removeprefix("journal-"))
        self.assertEqual(list(case.journals.glob("receipt-*")), [] if legacy else [self.receipt])
        self.copy, = case.backups.glob("apply-*.json")

    def interrupt(self, events=2, *, undo=False):
        journal = self.journal if undo else self.case.journal
        save = journal.save

        def stop(operation, content, revision):
            result = save(operation, content, revision)
            if len(json.loads(content)["events"]) == events:
                raise Interrupted
            return result

        with patch.object(journal, "save", side_effect=stop), self.assertRaises(Interrupted):
            self.case.flow("2\n5\n2\n" if undo else "7\n3\n2\n")
        self.reopen()

    def blocked(self):
        before = self.case.router.snapshot()
        output = self.case.flow("2\n5\n")
        self.assertNotIn("Подтвердить возврат", output)
        self.assertIn("draft_apply_recovery_required", self.case.flow("7\n3\n"))
        self.assertEqual(before, self.case.router.snapshot())

    def test_old_switch_marker_does_not_change_file_recovery(self):
        from keenvpn.domain.manager_metadata import UnknownFields
        stored = self.case.store.read_draft()
        extra = UnknownFields({"profile_switch_v1": {"target": "obsolete"}})
        revision = self.case.store.replace_draft(replace(stored.session, extra=extra), stored.revision)
        from keenvpn.application.draft_session import DRAFT_CHANGED, draft_revision_token
        self.assertEqual(self.case.handler.prepare(stored.session.draft_id, draft_revision_token(revision)), DRAFT_CHANGED)
        # Старый файловый исполнитель сохранял неизвестное расширение.
        with patch("keenvpn.application.saved_draft_apply.SWITCH_KEY", "no_switch_support"):
            self.interrupt()
        self.assertFalse(self.handler.prepare().profile_switch)
        self.handler._switches = object()
        preview = self.handler.prepare()
        self.assertFalse(preview.profile_switch)
        self.assertEqual(self.handler.confirm(preview).state, "restored")

    def legacy_return(self):
        self.interrupt()
        document = json.loads(self.log.read_bytes())
        del document["receipt_required"]
        legacy = json.dumps(document, separators=(",", ":")).encode("ascii")
        expected = metadata_revision(legacy)
        self.log.write_bytes(legacy)
        self.receipt.unlink()
        self.blocked()
        return rollback_draft(
            self.case.store, self.files, self.storage, self.journal,
            operation_id=document["operation_id"], expected_revision=metadata_revision(self.initial),
            expected_journal_revision=expected,
            verify_restored=lambda: self.first.read_bytes() == self.case.original.xray_configs.parts[0].content,
        )


class DraftRecoveryTests(DraftRecoveryFixture, unittest.TestCase):
    def test_header_read_only_and_refusal_in_both_layouts(self):
        self.interrupt()
        before = self.case.router.snapshot()
        calls = len(self.case.router.tester.calls)
        with read_only():
            self.assertIn("Незавершённая операция", self.case.flow(""))
        self.assertEqual(len(self.case.router.tester.calls), calls)
        for size in ((123, 31), (70, 26)):
            assembly = assemble_main_menu(self.case.sources)
            menu = InteractiveMenu(MenuNavigator(assembly.menu), assembly.actions, assembly.header, assembly.exit_check)
            frame = menu.render(*size, color=False)
            self.assertIn("Незавершённая операция", frame)
            self.assertIn("2 → 5", frame)
            for key in ("2", "enter", "5", "enter"):
                menu.key(key)
            question = menu.render(*size, color=False)
            self.case.router.assert_private(frame + question)
            self.assertIn("Подтвердить возврат", question)
            self.assertIn("часть 1", question)
            menu.key("back")
            self.assertIn("Мастер установки", menu.render(*size, color=False))
        for answer in ("", "0\n", "1\n", "\n"):
            output = self.case.flow("2\n5\n" + answer)
            self.assertIn("Подтвердить возврат", output)
            self.assertNotIn("часть 2", output)
            self.assertNotIn(self.receipt.read_text().split()[1], output)
            self.assertNotIn(self.log.stem[8:], output)
        self.assertEqual(before, self.case.router.snapshot())

    def test_new_session_restores_only_confirmed_file_and_does_not_offer_it_again(self):
        other = self.second.stat().st_ino
        self.interrupt()
        self.assertIn("draft_apply_recovery_required", self.case.flow("7\n3\n"))
        output = self.case.flow("2\n5\n2\n")
        self.assertIn("Возврат завершён", output)
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)
        self.assertEqual(other, self.second.stat().st_ino)
        self.assertEqual(self.active.read_bytes(), self.initial)
        self.assertEqual(json.loads(self.log.read_bytes())["status"], "compensated")
        self.assertEqual(self.journal.next_sequence(), 2)
        self.reopen()
        before = self.case.router.snapshot()
        self.assertIn("Незавершённых операций в журнале нет", self.case.flow("2\n5\n"))
        self.assertEqual(before, self.case.router.snapshot())
        self.assertIn("Изменения записаны.", self.case.flow("7\n3\n2\n"))

    def test_resumes_after_reverse_publication_without_replacing_it_again(self):
        self.interrupt(4)
        self.interrupt(8, undo=True)
        second = self.second.stat().st_ino
        self.assertEqual(self.second.read_bytes(), self.case.part.content)
        output = self.case.flow("2\n5\n2\n")
        self.assertIn("возвращено 1", output)
        self.assertIn("Возврат завершён", output)
        self.assertIn("часть 1", output)
        self.assertNotIn("часть 2", output)
        self.assertEqual(second, self.second.stat().st_ino)
        self.assertTrue(self.journal.is_clear())
        self.assertEqual(self.first.read_bytes(), self.case.original.xray_configs.parts[0].content)

    def test_return_intent_with_original_publication_still_present(self):
        self.interrupt(4)
        self.interrupt(7, undo=True)
        self.assertIn("Возврат завершён", self.case.flow("2\n5\n2\n"))
        self.assertTrue(self.journal.is_clear())
        self.assertEqual(len(json.loads(self.log.read_bytes())["events"]), 14)

    def test_return_after_all_writes_only_verifies_and_completes_history(self):
        self.interrupt()
        self.interrupt(6, undo=True)
        with patch.object(self.files, "write_draft_file") as write:
            output = self.case.flow("2\n5\n2\n")
            self.assertIn("Файлы уже возвращены", output)
            self.assertIn("Возврат завершён", output)
            write.assert_not_called()
        self.assertTrue(self.journal.is_clear())

    def test_intent_alone_never_authorizes_return_or_new_apply(self):
        self.interrupt(3)
        self.assertIs(self.handler.inspect().state, RecoveryState.UNCERTAIN)
        self.blocked()

    def test_publication_before_finish_is_not_inferred_from_bytes(self):
        write = self.case.files.write_draft_file

        def stop(change, check):
            self.assertIsNone(write(change, check).code)
            raise Interrupted

        with patch.object(self.case.files, "write_draft_file", side_effect=stop), self.assertRaises(Interrupted):
            self.case.flow("7\n3\n2\n")
        self.reopen()
        self.assertEqual(self.first.read_bytes(), self.candidate.xray_configs.parts[0].content)
        self.blocked()

    def test_interrupted_reverse_with_no_receipt_of_publication_is_not_replayed(self):
        self.interrupt()
        write = self.files.write_draft_file

        def stop(change, check):
            self.assertIsNone(write(change, check).code)
            raise Interrupted

        with patch.object(self.files, "write_draft_file", side_effect=stop), self.assertRaises(Interrupted):
            self.case.flow("2\n5\n2\n")
        self.reopen()
        self.assertIs(self.handler.prepare().state, RecoveryState.CONFLICT)
        self.blocked()

    def test_started_close_does_not_allow_rollback(self):
        self.interrupt(9)
        self.assertIs(self.handler.inspect().state, RecoveryState.CLOSING)
        self.blocked()

    def test_no_trust_in_rehashed_files_or_missing_receipt(self):
        self.interrupt()
        self.receipt.unlink()
        self.assertIs(self.handler.inspect().state, RecoveryState.UNTRUSTED)
        self.blocked()

    def test_tampered_journal_and_missing_journal_leave_recovery_read_only(self):
        self.interrupt()
        document = json.loads(self.log.read_bytes())
        document["events"][1]["publication"]["version"][1] += 1
        self.log.write_bytes(json.dumps(document, separators=(",", ":")).encode())
        self.blocked()
        self.log.write_bytes(b"{")
        self.blocked()
        self.log.unlink()
        self.blocked()

    def test_missing_or_corrupt_backup(self):
        self.interrupt()
        self.copy.write_bytes(b"{}")
        self.blocked()
        self.copy.unlink()
        self.blocked()

    def test_busy_lock_is_not_an_abandoned_operation(self):
        self.interrupt()
        with self.case.store.lock_for_apply():
            self.assertIs(self.handler.inspect().state, RecoveryState.BUSY)
            self.assertIs(self.handler.prepare().state, RecoveryState.BUSY)
        self.assertIsInstance(self.handler.prepare(), RecoveryPreview)

    def test_read_mode_does_not_offer_confirmation_even_with_evidence(self):
        self.interrupt()
        inspect = InspectDraftRecoveryHandler(self.case.store.lock_for_apply, self.journal)
        self.case.sources = replace(self.case.sources, draft_apply=None, draft_inspection=inspect)
        with read_only():
            output = self.case.flow("2\n5\n")
        self.assertIn("Только просмотр", output)
        self.assertNotIn("Подтвердить возврат", output)

    def test_repeated_and_outdated_choices_are_refused(self):
        self.interrupt()
        old = self.handler.prepare()
        current = self.handler.prepare()
        self.assertIs(self.handler.confirm(old).state, RecoveryState.STALE)
        self.assertIs(self.handler.confirm(current).state, RecoveryState.RESTORED)
        self.assertIs(self.handler.confirm(current).state, RecoveryState.STALE)

    def test_another_session_completed_return_before_owner_confirmed(self):
        self.interrupt()
        previous = self.handler
        offer = previous.prepare()
        self.reopen()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        before = self.case.router.snapshot()
        self.assertIs(previous.confirm(offer).state, RecoveryState.STALE)
        self.assertEqual(before, self.case.router.snapshot())

    def test_changed_session_blocks_confirmation(self):
        self.interrupt()
        offer = self.handler.prepare()
        self.active.write_bytes(self.initial + b" ")
        self.assertIs(self.handler.confirm(offer).state, RecoveryState.SESSION)
        self.blocked()

    def test_same_bytes_foreign_inode_blocks_confirmation(self):
        self.interrupt()
        offer = self.handler.prepare()
        replacement = self.first.with_suffix(".other")
        replacement.write_bytes(self.first.read_bytes())
        os.replace(replacement, self.first)
        self.assertIs(self.handler.confirm(offer).state, RecoveryState.CONFLICT)
        self.blocked()

    def test_unrelated_external_edit_alone_blocks_confirmation(self):
        self.interrupt()
        offer = self.handler.prepare()
        self.second.write_bytes(b"{}")
        self.assertIs(self.handler.confirm(offer).state, RecoveryState.CONFLICT)
        self.blocked()

    def test_xray_must_check_original_again_after_confirmation(self):
        self.interrupt()
        offer = self.handler.prepare()
        tester = self.case.router.tester
        self.assertEqual(tester.calls[-1].parts, tuple((p.name, p.content)
                                                     for p in self.case.original.xray_configs.parts))
        with patch.object(tester, "test", return_value=XrayTestOutcome.ISOLATION):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.CHECK_FAILED)
            self.blocked()

    def test_real_read_only_placement_finds_pending_without_fsync(self):
        self.interrupt()
        router = self.case.router
        self.case.journals.rename(router.directory.parent / APPLY_JOURNAL_DIRECTORY)
        with patch.object(composition, "connect_router_manager_files", return_value=router.stores), read_only():
            sources = composition.router_sources()
            self.assertIsNone(sources.draft_apply)
            self.assertIs(sources.draft_inspection.inspect().state, RecoveryState.PENDING)
            self.assertIs(sources.draft_inspection.prepare().state, RecoveryState.READ_ONLY)

    def test_interruption_between_journal_and_receipt_cannot_authorize_recovery(self):
        write = _JournalFile._replace

        def stop(file, directory, content, revision):
            if file.file_name.startswith("receipt-"):
                log, = self.case.journals.glob("journal-*.json")
                if len(json.loads(log.read_bytes())["events"]) == 2:
                    raise Interrupted
            return write(file, directory, content, revision)

        with patch.object(_JournalFile, "_replace", stop), self.assertRaises(Interrupted):
            self.case.flow("7\n3\n2\n")
        self.reopen()
        self.assertIs(self.handler.inspect().state, RecoveryState.JOURNAL)
        self.blocked()

    def test_inconsistent_receipt_blocks_reuse_of_finished_operation(self):
        self.interrupt()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        self.receipt.write_text("0" * 64 + self.receipt.read_text()[64:])
        self.assertIs(self.handler.inspect().state, RecoveryState.JOURNAL)
        self.blocked()

    def test_legacy_journal_and_ambiguous_history_are_not_recovered(self):
        self.interrupt()
        document = json.loads(self.log.read_bytes())
        document["schema_version"] = 2
        self.receipt.unlink()
        self.log.write_text(json.dumps(document))
        self.assertIs(self.handler.inspect().state, RecoveryState.LEGACY)
        self.blocked()
        other = self.log.with_name("journal-00000000-0000-4000-8000-000000000001.json")
        other.write_bytes(self.log.read_bytes())
        other.chmod(0o600)
        self.assertIs(self.handler.inspect().state, RecoveryState.JOURNAL)
        self.blocked()

    def test_old_application_consent_is_stale_after_return_to_same_original(self):
        stored = self.case.store.read_draft()
        old = self.case.handler.prepare(stored.session.draft_id, draft_revision_token(stored.revision))
        self.interrupt()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        before = self.case.router.snapshot()
        self.assertIs(self.case.handler.apply(old), DRAFT_CHANGED)
        self.assertEqual(before, self.case.router.snapshot())

    def test_missing_evidence_after_final_record_does_not_report_success(self):
        self.interrupt()
        save = self.journal.save

        def lose(operation, content, revision):
            result = save(operation, content, revision)
            if json.loads(content)["status"] == "compensated":
                self.receipt.unlink()
            return result

        offer = self.handler.prepare()
        with patch.object(self.journal, "save", side_effect=lose):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)

    def test_missing_receipt_during_apply_blocks_the_next_publication(self):
        save = self.case.journal.save

        def drop(operation, content, revision):
            result = save(operation, content, revision)
            if len(json.loads(content)["events"]) == 2:
                receipt, = self.case.journals.glob("receipt-*")
                receipt.unlink()
            return result

        before = self.second.stat().st_ino
        with patch.object(self.case.journal, "save", side_effect=drop):
            output = self.case.flow("7\n3\n2\n")
        self.assertEqual(self.first.read_bytes(), self.candidate.xray_configs.parts[0].content)
        self.assertEqual(before, self.second.stat().st_ino)
        self.assertNotIn("Изменения записаны.", output)
        self.blocked()

    def test_missing_receipt_does_not_downgrade_new_terminal_to_old_history(self):
        self.interrupt()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        self.receipt.unlink()
        self.assertFalse(self.journal.is_clear())
        self.blocked()

    def test_legacy_v3_requires_external_revisions_and_still_allows_manual_return(self):
        result = self.legacy_return()
        self.assertEqual(result.status, "compensated")
        self.assertTrue(self.journal.is_clear())
        self.assertFalse(self.receipt.exists())

    def test_disappearance_of_backup_on_terminal_save_keeps_history_blocked(self):
        self.interrupt()
        save = self.journal.save

        def lose(operation, content, revision):
            result = save(operation, content, revision)
            if json.loads(content)["status"] == "compensated":
                self.copy.unlink()
            return result

        offer = self.handler.prepare()
        with patch.object(self.journal, "save", side_effect=lose):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.assertFalse(self.journal.is_clear())
        self.blocked()

    def test_partial_refusal_reports_the_confirmed_return_and_last_step(self):
        self.interrupt(4)
        write = self.files.write_draft_file

        def refuse(change, check):
            if change.target.part == self.first.name:
                return FileStepResult(FileStepFailure.WRITE_FAILED, False)
            return write(change, check)

        offer = self.handler.prepare()
        with patch.object(self.files, "write_draft_file", side_effect=refuse):
            result = self.handler.confirm(offer)
        self.reopen()
        current = self.handler.inspect()
        self.assertEqual(current.returned, 1)
        self.assertTrue(current.returning)
        self.assertEqual(result, replace(current, state=RecoveryState.UNCONFIRMED))
        self.blocked()

    def test_reopen_during_final_verification_only_completes_the_check(self):
        self.interrupt()
        save = self.journal.save

        def stop(operation, content, revision):
            result = save(operation, content, revision)
            if json.loads(content).get("pending_check"):
                raise Interrupted
            return result

        with patch.object(self.journal, "save", side_effect=stop), self.assertRaises(Interrupted):
            self.case.flow("2\n5\n2\n")
        self.reopen()
        self.assertIn("draft_apply_recovery_required", self.case.flow("7\n3\n"))
        before = self.case.router.snapshot()
        self.assertIn("Файлы уже возвращены", self.case.flow("2\n5\n1\n"))
        self.assertEqual(before, self.case.router.snapshot())
        with patch.object(self.files, "write_draft_file") as write, patch.object(
            self.journal, "save", wraps=self.journal.save,
        ) as finish:
            self.assertIn("Возврат завершён", self.case.flow("2\n5\n2\n"))
            write.assert_not_called()
            finish.assert_called_once()
        self.assertNotIn("pending_check", json.loads(self.log.read_bytes()))
        self.assertTrue(self.journal.is_clear())

    def _change_at_commit(self, change):
        self.interrupt()
        save = self.journal.save

        def before_commit(operation, content, revision):
            document = json.loads(content)
            if document["status"] == "compensated" and "pending_check" not in document:
                change()
            return save(operation, content, revision)

        offer = self.handler.prepare()
        with patch.object(self.journal, "save", side_effect=before_commit):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.assertEqual(json.loads(self.log.read_bytes())["status"], "recovery_required")
        self.assertFalse(self.journal.is_clear())

    def test_backup_lost_during_final_commit_blocks_next_session(self):
        self._change_at_commit(lambda: self.copy.unlink())
        self.blocked()

    def test_foreign_publication_at_final_commit_is_preserved_and_blocks_next_session(self):
        replaced = []

        def publish():
            other = self.first.with_suffix(".other")
            other.write_bytes(self.first.read_bytes())
            os.replace(other, self.first)
            replaced.append(self.first.stat().st_ino)

        self._change_at_commit(publish)
        self.reopen()
        self.blocked()
        self.assertEqual(replaced, [self.first.stat().st_ino])

    def test_changed_final_journal_is_not_overwritten_even_on_late_failure(self):
        self.interrupt()
        save = self.journal.save

        def change(operation, content, revision):
            result = save(operation, content, revision)
            document = json.loads(content)
            if document["status"] == "compensated" and "pending_check" not in document:
                self.log.write_bytes(b"{}")
                self.first.write_bytes(b"{}")
            return result

        offer = self.handler.prepare()
        with patch.object(self.journal, "save", side_effect=change):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.assertEqual(self.log.read_bytes(), b"{}")
        self.assertEqual(self.first.read_bytes(), b"{}")
        self.blocked()

    def _transient_journal_failure(self, stage):
        self.interrupt()
        read, pin = self.journal.read_pending, self.journal.pin_journal
        failures = []

        def fail_once(where):
            document = json.loads(self.log.read_bytes())
            if (stage == where and not failures and document["status"] == "compensated"
                    and "pending_check" not in document):
                failures.append(where)
                raise OSError("Однократный отказ журнала.")

        def read_once(*args):
            fail_once("read")
            return read(*args)

        @contextmanager
        def pin_once(operation):
            with pin(operation):
                yield
            fail_once("pin")

        offer = self.handler.prepare()
        with patch.object(self.journal, "read_pending", side_effect=read_once), patch.object(
            self.journal, "pin_journal", side_effect=pin_once,
        ):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.assertEqual(failures, [stage])
        self.reopen()
        self.assertEqual(json.loads(self.log.read_bytes())["status"], "recovery_required")
        self.blocked()

    def test_transient_journal_read_failure_after_final_save_blocks_next_apply(self):
        self._transient_journal_failure("read")

    def test_transient_journal_pin_failure_after_final_save_blocks_next_apply(self):
        self._transient_journal_failure("pin")

    def test_history_changed_during_xray_check_rejects_confirmed_sequence_before_backup(self):
        self.interrupt()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        stored = self.case.store.read_draft()
        preview = self.apply.prepare(stored.session.draft_id, draft_revision_token(stored.revision))
        self.assertEqual(preview._sequence, 2)
        tester = self.case.router.tester
        check = tester.test
        original = self.first.read_bytes(), self.second.read_bytes()

        def change_history(*args, **kwargs):
            self.log.unlink()
            self.receipt.unlink()
            return check(*args, **kwargs)

        with patch.object(tester, "test", side_effect=change_history) as test:
            result = self.apply.apply(preview)
        test.assert_called_once()
        self.assertIs(result, DRAFT_CHANGED)
        self.assertEqual(list(self.case.backups.glob("*.json")), [self.copy])
        self.assertEqual(list(self.case.journals.iterdir()), [])
        self.assertEqual(original, (self.first.read_bytes(), self.second.read_bytes()))

    def test_sibling_edit_during_last_geo_read_stops_return_before_publication(self):
        self.interrupt(4)
        offer = self.handler.prepare()
        original = self.second.stat().st_ino, self.second.read_bytes()
        write = self.files.write_draft_file
        verify = self.apply._verify_assets
        checks = []

        def read_assets(expected):
            checks.append(verify(expected))
            # Проверка всего состояния и затем последняя сверка у точки записи.
            if len(checks) == 2:
                self.first.write_bytes(b"{}")
            return checks[-1]

        def before_publish(change, check):
            with patch.object(self.apply, "_verify_assets", side_effect=read_assets):
                return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=before_publish):
            self.assertIs(self.handler.confirm(offer).state, RecoveryState.UNCONFIRMED)
        self.assertEqual(checks, [True, True])
        self.assertEqual(self.first.read_bytes(), b"{}")
        self.assertEqual(original, (self.second.stat().st_ino, self.second.read_bytes()))
        self.blocked()

    def test_short_windows_keep_priority_notice_without_another_read(self):
        self.interrupt()
        assembly = assemble_main_menu(self.case.sources)
        menu = InteractiveMenu(MenuNavigator(assembly.menu), assembly.actions, assembly.header, assembly.exit_check)
        with patch.object(self.handler, "inspect", wraps=self.handler.inspect) as inspection:
            for width, height in ((120, 17), (40, 20), (123, 31), (70, 26)):
                with self.subTest(width=width, height=height):
                    frame = menu.render(width, height, color=False)
                    self.assertIn("Незавершённая операция", frame)
                    self.assertIn("2 → 5", frame)
                    self.assertEqual(len(frame.splitlines()), height)
                    self.assertLess(max(map(len, frame.splitlines())), width)
            inspection.assert_called_once()
        for key in ("2", "enter"):
            menu.key(key)
        self.assertNotIn("Незавершённая операция", menu.render(40, 20, color=False))

    def test_competing_journal_reader_with_free_session_lock_is_busy(self):
        self.interrupt()
        self.assertIs(self.handler.confirm(self.handler.prepare()).state, RecoveryState.RESTORED)
        self.active.unlink()
        descriptor = os.open(self.case.journals, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with read_only():
                self.assertIs(self.handler.inspect().state, RecoveryState.BUSY)
                self.assertIs(self.handler.prepare().state, RecoveryState.BUSY)
                output = self.case.flow("2\n5\n")
            self.assertIn("Блокировка занята", output)
            self.assertNotIn("Журнал не подтверждён", output)
        finally:
            os.close(descriptor)
        self.assertIs(self.handler.inspect().state, RecoveryState.CLEAR)
