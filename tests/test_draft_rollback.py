"""Адресный возврат по сохранённым данным без объектов первого исполнителя."""

from contextlib import ExitStack
from dataclasses import replace
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters.draft_backup_files import DraftBackupFiles
from keenvpn.adapters.draft_config_files import DraftConfigFiles
from keenvpn.adapters.draft_journal_files import DraftJournalFiles
from keenvpn.adapters.draft_session_files import DRAFT_FILE_NAME, DraftSessionFiles
from keenvpn.adapters.keenetic_rci_http import RciResource
from keenvpn.application.draft_file_apply import FileStepFailure, FileStepResult
from keenvpn.application.draft_journal_apply import ProcessChange, ProcessSnapshot, ProcessState
from keenvpn.application.draft_rollback import rollback_draft
from keenvpn.domain.manager_metadata import metadata_revision
from keenvpn.domain.source_baseline import BaselineSource
from tests.test_draft_journal_apply import CANDIDATE, ORIGINAL, DraftJournalFixture, _Native, _Process, parts


class _Interrupted(BaseException):
    """Потеря исполнителя после закрепления события."""


def _encode(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


class DraftRollbackTests(DraftJournalFixture, unittest.TestCase):
    def interrupt(self, stage, *, mixed=False, phase="finished", count=1):
        save = self.journal.save

        def stop(operation_id, content, expected):
            digest = save(operation_id, content, expected)
            events = json.loads(content)["events"]
            matches = [e for e in events if e["stage"] == stage and e["phase"] == phase]
            if len(matches) == count:
                self.operation = operation_id
                self.confirmed = digest
                raise _Interrupted()
            return digest

        with self.assertRaises(_Interrupted), patch.object(self.journal, "save", side_effect=stop):
            self.apply(mixed=mixed)
        self.log, = self.journals.glob("journal-*.json")
        self.copy, = self.backups.glob("apply-*.json")
        self.assertFalse(self.journal.is_clear())
        info = self.root.stat()
        identity = info.st_dev, info.st_ino
        self.drafts = DraftSessionFiles(str(self.root / "draft"))
        self.storage = DraftBackupFiles(str(self.backups), parent_identity=identity)
        self.journal = DraftJournalFiles(str(self.journals), parent_identity=identity)
        self.files = DraftConfigFiles(root=str(self.root), read=self.resources.__getitem__)
        self.native = _Native(self.resources, lambda: self.assert_intent("native"))
        current = self.process.snapshot
        self.process = _Process(current.state, lambda: self.assert_intent("process"))
        self.process.snapshot = ProcessSnapshot(current.state, current.revision)
        self.target = None

    def rollback(self, **overrides):
        args = dict(operation_id=self.operation, expected_revision=self.revision,
                    expected_journal_revision=self.confirmed, native=self.native,
                    process=self.process, verify_restored=lambda: True)
        return rollback_draft(self.drafts, self.files, self.storage, self.journal, **(args | overrides))

    def test_only_confirmed_prefix_is_restored_under_lock_and_cannot_be_replayed(self):
        self.save(self.mixed_candidate)
        untouched = self.second.stat()
        self.interrupt("file", mixed=True)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

        def verify():
            self.assert_intent("verify_restored_route")
            with self.assertRaises(Exception):
                with self.drafts.lock_for_apply():
                    self.fail("Проверка должна удерживать блокировку.")
            return self.first.read_bytes() == ORIGINAL

        result = self.rollback(verify_restored=verify)
        self.assert_status(result, "compensated")
        self.assertEqual(stat.S_IMODE(self.first.stat().st_mode), 0o640)
        self.assertEqual(self.second.stat().st_ino, untouched.st_ino)
        self.assertEqual(self.second.read_bytes(), ORIGINAL)
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.process.calls, [])
        self.assertEqual(self.drafts.read_draft().revision, self.revision)
        restored = self.first.stat()
        terminal = self.log.read_bytes()
        for revision in (self.confirmed, metadata_revision(terminal)):
            self.assertEqual(self.rollback(expected_journal_revision=revision).code, "draft_apply_recovery_required")
        self.assertEqual(self.log.read_bytes(), terminal)
        self.assertEqual(self.first.stat().st_ino, restored.st_ino)

    def test_confirmed_partial_refusal_undoes_only_first_file(self):
        self.save(self.mixed_candidate)
        write = self.files.write_draft_file

        def refuse(change, check):
            if change.target.part == self.second.name:
                return FileStepResult(FileStepFailure.WRITE_FAILED, False)
            return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=refuse):
            self.interrupt("file", count=2, mixed=True)
        result = self.rollback()
        self.assert_status(result, "compensated")
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual([event.part_index for event in result.events if event.direction == "compensate"
                          and event.phase == "finished" and event.stage == "file"], [0])
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.process.calls, [])

    def test_mixed_return_reloads_only_after_restoring_native_and_files(self):
        self.save(self.mixed_candidate)
        self.interrupt("process", mixed=True)
        change = self.process.change

        def reload(request, check):
            self.assertTrue(request.reload)
            self.assertEqual(self.first.read_bytes(), ORIGINAL)
            self.assertEqual(self.resources[RciResource.HOTSPOT_SETTINGS]["mode"], "original")
            return change(request, check)

        with patch.object(self.process, "change", side_effect=reload):
            result = self.rollback()
        self.assert_status(result, "compensated")
        self.assertEqual(len(self.native.calls), 1)
        self.assertEqual(self.process.snapshot.state, ProcessState(True, False))
        self.assertNotIn("synthetic-private-value", self.log.read_text())
        self.assertNotIn(self.first.name, self.log.read_text())
        self.assertNotIn(self.operation, repr(result))

    def on_sync(self, target, number, action):
        """Выполнить внешнюю правку при синхронизации выбранного временного файла."""
        sync = os.fsync
        identity = target.stat()
        count = 0

        def synchronize(descriptor):
            nonlocal count
            sync(descriptor)
            if os.path.samestat(identity, os.fstat(descriptor)):
                count += 1
                if count == number:
                    action()

        return patch("os.fsync", side_effect=synchronize)

    def test_other_part_changed_during_last_backup_sync_prevents_restart(self):
        self.target = ProcessChange(self.process.snapshot, ProcessState(False, False))
        self.save(replace(self.original, xray_configs=parts(first=CANDIDATE, second=ORIGINAL)))
        self.interrupt("process", mixed=True)
        change = self.process.change

        def restart(request, check):
            with self.on_sync(self.copy, 2, lambda: self.second.write_bytes(b"{}")):
                return change(request, check)

        with patch.object(self.process, "change", side_effect=restart):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.second.read_bytes(), b"{}")
        self.assertFalse(self.process.calls)
        self.assertFalse(self.process.snapshot.state.running)

    def test_lost_backup_during_last_journal_sync_blocks_replacement(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        write = self.files.write_draft_file

        def publish(request, check):
            with self.on_sync(self.log, 3, self.copy.unlink):
                return write(request, check)

        with patch.object(self.files, "write_draft_file", side_effect=publish):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertFalse(self.copy.exists())
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_final_sync_checks_both_active_files_and_evidence(self):
        for defect in ("backup_lost", "backup_replaced", "file_changed"):
            with self.subTest(defect=defect):
                case = DraftRollbackTests()
                case.setUp()
                self.addCleanup(case.doCleanups)
                case.save(case.file_candidate)
                case.interrupt("file")
                save = case.journal.save
                changes = []

                def edit():
                    changes.append(defect)
                    if defect == "backup_lost":
                        case.copy.unlink()
                    elif defect == "backup_replaced":
                        other = case.copy.with_suffix(".tmp")
                        other.write_bytes(case.copy.read_bytes())
                        other.chmod(0o600)
                        other.replace(case.copy)
                    else:
                        case.first.write_bytes(b"{}")

                def last_check(operation_id, content, expected):
                    digest = save(operation_id, content, expected)
                    record = json.loads(content)
                    events = record["events"]
                    if (record["status"] == "in_progress" and events[-1]["phase"] == "finished"
                            and events[-1]["stage"] == "verify" and events[-3]["stage"] == "verify_restored_route"):
                        stack.enter_context(case.on_sync(case.copy if defect == "file_changed" else case.log, 2, edit))
                    return digest

                with ExitStack() as stack, patch.object(case.journal, "save", side_effect=last_check):
                    result = case.rollback()
                self.assertEqual(changes, [defect])
                case.assert_status(result, "recovery_required")
                if defect == "file_changed":
                    self.assertEqual(case.first.read_bytes(), b"{}")
                elif defect == "backup_lost":
                    self.assertFalse(case.copy.exists())

    def test_foreign_edit_to_untouched_part_during_last_rci_read_prevents_restart(self):
        self.target = ProcessChange(self.process.snapshot, ProcessState(False, False))
        self.save(replace(self.original, xray_configs=parts(first=CANDIDATE, second=ORIGINAL)))
        self.interrupt("process", mixed=True)
        read = self.files.current_fingerprint
        change = self.process.change
        external = b'{"outside":true}'

        def read_and_edit(source):
            result = read(source)
            if source is BaselineSource.KEENETIC_HOTSPOT_SETTINGS:
                self.second.write_bytes(external)
            return result

        def restart(request, check):
            with patch.object(self.files, "current_fingerprint", side_effect=read_and_edit):
                return change(request, check)

        with patch.object(self.process, "change", side_effect=restart):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.second.read_bytes(), external)
        self.assertEqual(self.process.calls, [])
        self.assertFalse(self.process.snapshot.state.running)

    def test_service_and_autostart_are_independent(self):
        for running in (False, True):
            for auto in (False, True):
                for toggle_service in (False, True):
                    with self.subTest(running=running, auto=auto, service=toggle_service):
                        case = DraftRollbackTests()
                        case.setUp()
                        self.addCleanup(case.doCleanups)
                        initial = ProcessState(running, auto)
                        after = ProcessState(not running, auto) if toggle_service else ProcessState(running, not auto)
                        case.process.snapshot = replace(case.process.snapshot, state=initial)
                        case.target = ProcessChange(case.process.snapshot, after)
                        case.save(case.file_candidate)
                        case.interrupt("process", mixed=True)
                        result = case.rollback(verify_restored=lambda: case.process.snapshot.state == initial)
                        case.assert_status(result, "compensated")
                        call, = case.process.calls
                        self.assertEqual(call.after, initial)
                        self.assertFalse(call.reload)
                        self.assertEqual(case.first.read_bytes(), ORIGINAL)
                        stages = [e.stage for e in result.events if e.direction == "compensate"
                                  and e.phase == "finished" and e.stage in ("process", "file")]
                        self.assertEqual(stages, ["file", "file", "process"] if running else ["process", "file", "file"])

    def test_start_auto_restores_exact_init_without_service_transition(self):
        initial = b'# custom\nstart_auto="no"\nproxy_router="on"\n'
        self.init.write_bytes(initial)
        self.init.chmod(0o750)
        self.original = replace(self.original, xkeen_init=initial)
        self.save(replace(self.original, xkeen_init=initial.replace(b'"no"', b'"yes"')))
        self.interrupt("file")
        self.assert_status(self.rollback(process=None), "compensated")
        self.assertEqual(self.init.read_bytes(), initial)
        self.assertEqual(stat.S_IMODE(self.init.stat().st_mode), 0o750)
        self.assertFalse(self.process.calls)

    def test_deleted_and_created_parts_use_backup_indices_and_preserve_untouched_inode(self):
        self.save(replace(self.original, xray_configs=parts(added=CANDIDATE, second=ORIGINAL)))
        untouched = self.second.stat().st_ino
        self.interrupt("file", count=2)
        self.assertFalse(self.first.exists())
        self.assert_status(self.rollback(), "compensated")
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(stat.S_IMODE(self.first.stat().st_mode), 0o640)
        self.assertFalse((self.xray / "added.json").exists())
        self.assertEqual(self.second.stat().st_ino, untouched)

    def test_changed_directory_access_blocks_recreation_before_rename_probe(self):
        self.xray.chmod(0o700)
        self.first.chmod(0o644)
        self.save(replace(self.original, xray_configs=parts(second=ORIGINAL)))
        self.interrupt("file")
        self.xray.chmod(0o755)
        with patch.object(self.files, "supports_exclusive_rename_in", return_value=True) as probe:
            self.assert_status(self.rollback(), "recovery_required")
        probe.assert_not_called()
        self.assertFalse(self.first.exists())
        self.assertEqual(stat.S_IMODE(self.xray.stat().st_mode), 0o755)

    def test_directory_mode_is_rechecked_after_staging(self):
        self.xray.chmod(0o700)
        self.save(self.file_candidate)
        self.interrupt("file")
        write = self.files.write_draft_file

        def allow_others(change, check):
            self.xray.chmod(0o755)
            return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=allow_others):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_directory_mode_changes_during_last_xray_read_before_recreation(self):
        self.xray.chmod(0o700)
        self.first.chmod(0o644)
        self.save(replace(self.original, xray_configs=parts(second=ORIGINAL)))
        self.interrupt("file")
        read = self.files.current_fingerprint
        check_directory = self.files.check_xray_directory_metadata
        write = self.files.write_draft_file
        checked = False

        def remember(metadata):
            nonlocal checked
            result = check_directory(metadata)
            checked = True
            return result

        def read_and_change(source):
            result = read(source)
            if checked and source is BaselineSource.XRAY_CONFIGS:
                self.xray.chmod(0o755)
            return result

        def publish(change, check):
            with patch.object(self.files, "check_xray_directory_metadata", side_effect=remember), \
                    patch.object(self.files, "current_fingerprint", side_effect=read_and_change):
                return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=publish):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(stat.S_IMODE(self.xray.stat().st_mode), 0o755)
        self.assertFalse(self.first.exists())

    def test_return_does_not_require_creation_for_a_later_or_already_created_part(self):
        for count in (1, 2):
            with self.subTest(count=count):
                case = DraftRollbackTests()
                case.setUp()
                self.addCleanup(case.doCleanups)
                candidate = parts(first=CANDIDATE, second=ORIGINAL, third=CANDIDATE)
                case.save(replace(case.original, xray_configs=candidate))
                case.interrupt("file", count=count)
                with patch.object(case.files, "supports_exclusive_rename", return_value=False) as probe:
                    case.assert_status(case.rollback(), "compensated")
                probe.assert_not_called()
                self.assertEqual(case.first.read_bytes(), ORIGINAL)
                self.assertFalse((case.xray / "third.json").exists())

    def test_recreation_still_requires_exclusive_rename(self):
        self.save(replace(self.original, xray_configs=parts(second=ORIGINAL)))
        self.interrupt("file")
        with patch.object(self.files, "supports_exclusive_rename", return_value=False):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertFalse(self.first.exists())

    def test_new_process_revision_during_terminal_save_blocks_rollback_success(self):
        self.save(self.mixed_candidate)
        self.interrupt("process", mixed=True)
        save = self.journal.save

        def restart(operation, content, revision):
            if json.loads(content)["status"] == "compensated":
                self.process.snapshot = replace(self.process.snapshot, revision="c" * 64)
            return save(operation, content, revision)

        with patch.object(self.journal, "save", restart):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.process.snapshot, ProcessSnapshot(ProcessState(True, False), "c" * 64))
        self.assertEqual(len(self.process.calls), 1)
        self.assertEqual(len(self.native.calls), 1)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_foreign_edit_during_final_journal_confirmation_blocks_terminal_success(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        save = self.journal.save

        def after_last_check(operation_id, content, expected):
            digest = save(operation_id, content, expected)
            record = json.loads(content)
            events = record["events"]
            if (record["status"] == "in_progress" and events[-1]["phase"] == "finished"
                    and events[-1]["stage"] == "verify" and events[-3]["stage"] == "verify_restored_route"):
                self.first.write_bytes(b"{}")
            return digest

        with patch.object(self.journal, "save", side_effect=after_last_check):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.first.read_bytes(), b"{}")

    def test_evidence_lost_during_last_rci_read_prevents_file_publication(self):
        for reverse in (False, True):
            for missing in ("backup", "journal"):
                with self.subTest(reverse=reverse, missing=missing):
                    case = DraftRollbackTests()
                    case.setUp()
                    self.addCleanup(case.doCleanups)
                    case.save(case.file_candidate)
                    if reverse:
                        case.interrupt("file")
                    write = case.files.write_draft_file
                    read = case.files.current_fingerprint
                    directory = case.backups if missing == "backup" else case.journals
                    removed = []

                    def lose_evidence(source):
                        result = read(source)
                        if source is BaselineSource.KEENETIC_HOTSPOT_SETTINGS and not removed:
                            path, = directory.glob("*.json")
                            path.unlink()
                            removed.append(path)
                        return result

                    def publish(change, check):
                        with patch.object(case.files, "current_fingerprint", side_effect=lose_evidence):
                            return write(change, check)

                    with patch.object(case.files, "write_draft_file", side_effect=publish):
                        result = case.rollback() if reverse else case.apply()
                    self.assertEqual(len(removed), 1)
                    self.assertFalse(removed[0].exists())
                    self.assertEqual(case.first.read_bytes(), CANDIDATE if reverse else ORIGINAL)
                    self.assertEqual(result.status, "recovery_required" if reverse else "rejected")
                    self.assertEqual(result.journal_failed, missing == "journal")

    def test_same_bytes_journal_replacement_during_pinned_read_stops_writes(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        read = self.files.current_fingerprint
        pin = self.journal.pin_journal
        saved = []

        def replace_journal(source):
            result = read(source)
            if not saved and source is BaselineSource.KEENETIC_HOTSPOT_SETTINGS:
                saved.append(self.log.read_bytes())
                other = self.log.with_suffix(".tmp")
                other.write_bytes(saved[0])
                other.chmod(0o600)
                other.replace(self.log)
            return result

        def during_check(operation_id):
            stack = ExitStack()
            stack.enter_context(pin(operation_id))
            stack.enter_context(patch.object(self.files, "current_fingerprint", side_effect=replace_journal))
            return stack

        with patch.object(self.journal, "pin_journal", side_effect=during_check):
            result = self.rollback()
        self.assertTrue(result.journal_failed)
        self.assertEqual(result.status, "recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(saved, [self.log.read_bytes()])

    def test_lost_backup_during_final_source_check_prevents_success(self):
        for reverse in (False, True):
            with self.subTest(reverse=reverse):
                case = DraftRollbackTests()
                case.setUp()
                self.addCleanup(case.doCleanups)
                case.save(case.file_candidate)
                if reverse:
                    case.interrupt("file")
                read = case.files.current_fingerprint
                removed = []

                def remove_at_end(source):
                    result = read(source)
                    if source is BaselineSource.KEENETIC_HOTSPOT_SETTINGS and not removed and case.journals.exists():
                        events = case.read_journal()["events"]
                        if not events:
                            return result
                        last = events[-1]
                        terminal = (last["stage"] == "verify" and last["phase"] == "finished"
                                    and events[-3]["stage"] == "verify_restored_route") if reverse else (
                                        last["stage"] == "verify_backup" and last["phase"] == "started")
                        if terminal:
                            path, = case.backups.glob("*.json")
                            path.unlink()
                            removed.append(path)
                    return result

                with patch.object(case.files, "current_fingerprint", side_effect=remove_at_end):
                    result = case.rollback() if reverse else case.apply()
                self.assertEqual(len(removed), 1)
                case.assert_status(result, "recovery_required")

    def test_external_native_edit_stops_before_any_reverse_write(self):
        self.save(self.mixed_candidate)
        self.interrupt("process", mixed=True)
        self.resources[RciResource.HOTSPOT_SETTINGS]["external"] = True
        self.assert_status(self.rollback(), "recovery_required")
        self.assertTrue(self.resources[RciResource.HOTSPOT_SETTINGS]["external"])
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.process.calls, [])

    def test_foreign_restart_with_same_state_prevents_return(self):
        self.save(self.mixed_candidate)
        self.interrupt("process", mixed=True)
        self.process.snapshot = replace(self.process.snapshot, revision="c" * 64)
        self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.process.calls, [])
        self.assertEqual(self.native.calls, [])
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_same_bytes_republished_are_not_ours(self):
        self.save(self.file_candidate)
        self.interrupt("file", count=2)
        other = self.root / "new"
        other.write_bytes(CANDIDATE)
        other.chmod(0o640)
        other.replace(self.first)
        self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.second.read_bytes(), CANDIDATE)

    def test_missing_draft_and_competing_revision_are_not_overwritten(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        active = self.root / "draft" / DRAFT_FILE_NAME
        active.write_bytes(active.read_bytes() + b" ")
        self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        active.unlink()
        self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        self.assertEqual(metadata_revision(self.log.read_bytes()), self.confirmed)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def _write_history(self, document):
        """Пропустить каноническую фикстуру через проверку ревизий до разбора структуры."""
        content = _encode(document)
        digest = metadata_revision(content)
        self.log.write_bytes(content)
        receipt = self.journals / ("receipt-" + self.operation)
        self.assertTrue(receipt.is_file())
        receipt.write_text(document["draft_revision"] + " " + digest, encoding="ascii")
        self.assertEqual(self.journal.read_pending(self.operation, digest), content)
        return content

    def test_inconsistent_receipt_blocks_manual_rollback_before_backup(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        receipt = self.journals / ("receipt-" + self.operation)
        receipt.write_text(self.revision + " " + "0" * 64, encoding="ascii")
        with patch.object(self.storage, "read_confirmed", wraps=self.storage.read_confirmed) as read:
            self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        read.assert_not_called()
        self.assertEqual(metadata_revision(self.log.read_bytes()), self.confirmed)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_pending_intent_and_unconfirmed_result_are_never_guessed(self):
        self.save(self.file_candidate)
        self.interrupt("file", phase="started", count=2)
        self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        document = self.read_journal()
        document["events"].append(dict(document["events"][-1], phase="finished", failure="unconfirmed"))
        content = self._write_history(document)
        self.assertEqual(self.rollback(expected_journal_revision=metadata_revision(content)).code,
                         "draft_apply_recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.second.read_bytes(), ORIGINAL)

    def test_invalid_history_is_read_only_even_with_matching_input_digest(self):
        self.save(self.mixed_candidate)
        self.interrupt("process", mixed=True)
        original = self.log.read_bytes()
        for defect in ("v1", "v2", "index", "plan", "skip", "order", "revision", "process", "extra", "closed"):
            with self.subTest(defect=defect):
                record = json.loads(original)
                events = record["events"]
                if defect in ("v1", "v2"):
                    record["schema_version"] = int(defect[1])
                elif defect == "index":
                    events[0]["part_index"] = events[1]["part_index"] = False
                elif defect == "plan":
                    record["file_plan"].pop()
                elif defect == "skip":
                    del events[:2]
                elif defect == "order":
                    events[0:4] = events[2:4] + events[:2]
                elif defect == "revision":
                    record["draft_revision"] = "a" * 64
                elif defect == "process":
                    record["process"]["before"]["running"] = False
                elif defect == "closed":
                    record["status"] = "applied"
                else:
                    record["unknown"] = "private"
                content = self._write_history(record)
                result = self.rollback(expected_journal_revision=metadata_revision(content))
                self.assertEqual(result.code, "draft_apply_recovery_required")
                self.assertEqual(self.log.read_bytes(), content)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertFalse(self.process.calls)

    def test_inconsistent_publications_do_not_start_compensation(self):
        self.save(self.file_candidate)
        self.interrupt("file", count=2)
        original = self.log.read_bytes()
        for defect in ("inode", "directory_inode", "other_parent", "size", "mode", "uid", "gid"):
            with self.subTest(defect=defect):
                document = json.loads(original)
                first, second = [event["publication"] for event in document["events"][1::2]]
                if defect == "inode":
                    second["version"][1] = first["version"][1]
                elif defect == "directory_inode":
                    first["version"][1] = first["parent_identity"][1]
                elif defect == "other_parent":
                    second["parent_identity"][1] += 1
                elif defect == "size":
                    first["version"][4] += 1
                else:
                    first["metadata"][defect] += 1
                content = self._write_history(document)
                with patch.object(self.journal, "save", wraps=self.journal.save) as save:
                    result = self.rollback(expected_journal_revision=metadata_revision(content))
                save.assert_not_called()
                self.assertEqual(result.code, "draft_apply_recovery_required")
                self.assertEqual(self.log.read_bytes(), content)
                self.assertEqual((self.first.read_bytes(), self.second.read_bytes()), (CANDIDATE, CANDIDATE))

    def test_replaced_copy_or_journal_and_rehashed_corruption_are_rejected(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        record = self.read_journal()
        copy = json.loads(self.copy.read_bytes())
        copy["sources"]["xray_configs"]["parts"]["first.json"]["base64"] = "e30="
        self.copy.write_bytes(_encode(copy))
        self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        record["backup_sha256"] = metadata_revision(self.copy.read_bytes())
        content = self._write_history(record)
        for revision in (self.confirmed, metadata_revision(content)):
            with patch.object(self.storage, "read_confirmed", wraps=self.storage.read_confirmed) as read:
                result = self.rollback(expected_journal_revision=revision)
            if revision == self.confirmed:
                read.assert_not_called()
            else:
                read.assert_called_once_with(self.operation, record["backup_sha256"])
            self.assertEqual(result.code, "draft_apply_recovery_required")
            self.assertNotIn("first.json", repr(result))
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.log.read_bytes(), content)

    def test_another_unverified_journal_or_busy_lock_blocks_writes(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        with self.drafts.lock_for_apply():
            self.assertEqual(self.rollback().code, "draft_store_busy")
        self.journal.save("0000abcd-0000-4000-8000-000000000088", b"{}", None)
        self.assertEqual(self.rollback().code, "draft_apply_recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(metadata_revision(self.log.read_bytes()), self.confirmed)

    def test_journal_replaced_during_reverse_preparation_stops_publication(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        write = self.files.write_draft_file

        def tamper(change, check):
            self.log.write_bytes(b"{}")
            return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=tamper):
            result = self.rollback()
        self.assertTrue(result.journal_failed)
        self.assertEqual(result.status, "recovery_required")
        self.assertEqual(self.log.read_bytes(), b"{}")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_failed_second_undo_is_not_retried_blindly(self):
        self.save(self.file_candidate)
        self.interrupt("file", count=2)
        write = self.files.write_draft_file

        def fail(change, check):
            if change.target.part == self.first.name:
                return FileStepResult(FileStepFailure.WRITE_FAILED, False)
            return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=fail):
            self.assert_status(self.rollback(), "recovery_required")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.second.read_bytes(), ORIGINAL)
        self.assertEqual(self.rollback(expected_journal_revision=metadata_revision(self.log.read_bytes())).code,
                         "draft_apply_recovery_required")

    def test_restart_refusal_after_restoring_files_cannot_confirm_or_repeat_return(self):
        self.save(self.mixed_candidate)
        before = self.process.read()
        self.interrupt("process", mixed=True)
        loaded = self.process.read()
        self.assertEqual(loaded.state, ProcessState(True, True))
        self.assertNotEqual(loaded.revision, before.revision)
        attempts = []
        probe = Mock(return_value=False)

        def refuse(change, check):
            self.assert_intent("process")
            self.assertIsNone(check())
            attempts.append((change, self.first.read_bytes(), self.second.read_bytes(),
                             self.resources[RciResource.HOTSPOT_SETTINGS]["mode"]))
            return FileStepFailure.WRITE_FAILED

        with patch.object(self.process, "change", refuse):
            result = self.rollback(verify_restored=probe)
            self.assert_status(result, "recovery_required")
            self.assertEqual(self.rollback(expected_journal_revision=metadata_revision(self.log.read_bytes())).code,
                             "draft_apply_recovery_required")
        self.assertEqual(attempts, [(ProcessChange(loaded, before.state, reload=True), ORIGINAL, ORIGINAL, "original")])
        probe.assert_not_called()
        self.assertEqual(self.process.read(), loaded)
        self.assertEqual(self.drafts.read_draft().revision, self.revision)
        self.assertEqual(result.events[-1].stage, "process")
        self.assertEqual(result.events[-1].direction, "compensate")
        self.assertIs(result.events[-1].failure, FileStepFailure.WRITE_FAILED)
        self.assertFalse(self.journal.is_clear())

    def test_stale_confirmation_and_invalid_input_never_start_rollback(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        self.assertEqual(self.rollback(expected_revision="0" * 64).code, "draft_apply_recovery_required")
        self.assertEqual(self.rollback(expected_journal_revision="0" * 64).code, "draft_apply_recovery_required")
        self.assertEqual(self.rollback(verify_restored=None).code, "invalid_command")
        self.assertEqual(self.rollback(operation_id="../private").code, "invalid_command")
        self.assertEqual(metadata_revision(self.log.read_bytes()), self.confirmed)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_external_edit_during_final_probe_cannot_be_confirmed(self):
        self.save(self.file_candidate)
        self.interrupt("file")

        def external():
            self.first.write_bytes(b"{}")
            return True

        self.assert_status(self.rollback(verify_restored=external), "recovery_required")
        self.assertEqual(self.first.read_bytes(), b"{}")

    def test_rollback_refuses_unavailable_process_or_native_before_file_writes(self):
        for port in ("native", "process"):
            with self.subTest(port=port):
                case = DraftRollbackTests()
                case.setUp()
                self.addCleanup(case.doCleanups)
                case.save(case.mixed_candidate)
                case.interrupt("process", mixed=True)
                case.assert_status(case.rollback(**{port: None}), "recovery_required")
                self.assertEqual(case.second.read_bytes(), CANDIDATE)
                self.assertEqual(case.native.calls, [])
                self.assertEqual(case.process.calls, [])

    def test_failed_verification_cannot_confirm_original_direct_mode(self):
        self.save(self.file_candidate)
        self.interrupt("file")
        result = self.rollback(verify_restored=lambda: False)
        self.assert_status(result, "recovery_required")
        self.assertEqual(result.events[-1].stage, "verify_restored_route")
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.process.calls, [])
