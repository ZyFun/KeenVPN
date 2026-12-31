"""Временный откат без роутера, штатного SSH и живых сетевых проб."""

from dataclasses import replace
import json
import os
from pathlib import Path
import signal
import sys
from time import monotonic, sleep
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters.draft_watchdog_process import PosixDraftWatchdog, _encode_result
from keenvpn.adapters.keenetic_rci_http import RciResource
from keenvpn.application.contract import Conflict, ConflictState, ConflictSubject
from keenvpn.application.draft_file_apply import FileStepFailure, FileStepResult
from keenvpn.application.draft_journal import JOURNAL_PENDING, DraftJournalStatus
from keenvpn.application.draft_journal_apply import run_guarded_draft_apply
from keenvpn.application.draft_journal_steps import ProcessChange, ProcessState
from keenvpn.application.draft_recovery import InspectDraftRecoveryHandler, RecoveryState
from keenvpn.application.draft_rollback import rollback_draft
from keenvpn.application.draft_watchdog import (
    WATCHDOG_UNAVAILABLE, ConfirmAccess, ConfirmedDraftApply, DraftAccessWindow,
)
from keenvpn.application.source_baseline import BASELINE_CHANGED
from keenvpn.domain.manager_metadata import metadata_revision
from keenvpn.domain.source_baseline import BaselineSource
from tests.test_draft_journal_apply import CANDIDATE, DRAFT_ID, ORIGINAL, DraftJournalFixture, parts


class _ControlledWatchdog:
    """Выполнить тот же сценарий с управляемыми часами и каналом."""

    def __init__(self):
        self.now = 123
        self.connected = True

    def run(self, apply, confirm_access):
        self.window = DraftAccessWindow(lambda: self.now, lambda: self.connected, confirm_access)
        return apply(self.window)


class DraftWatchdogTests(DraftJournalFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.guard = _ControlledWatchdog()
        self.candidate = replace(self.original, xray_configs=parts(first=CANDIDATE, second=ORIGINAL))
        self.save(self.candidate)
        self.command = ConfirmedDraftApply(DRAFT_ID, self.revision, timeout_seconds=7)

    def guarded(self, **overrides):
        options = dict(
            watchdog=self.guard, command=self.command, lock=self.drafts, files=self.files,
            storage=self.storage, journal_storage=self.journal, check_candidate=lambda stored: None,
            verify=lambda: self.first.read_bytes() == CANDIDATE, verify_restored=lambda: self.first.read_bytes() == ORIGINAL,
            confirm_access=lambda request: ConfirmAccess(request.operation_id),
        )
        return run_guarded_draft_apply(**(options | overrides))

    def test_separate_process_applies_after_explicit_confirmation(self):
        prompts = []

        def confirm(request):
            prompts.append(request.operation_id)
            return ConfirmAccess(request.operation_id)

        result = self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=confirm)
        self.assertIs(result, DraftJournalStatus.APPLIED)
        document = self.read_journal()
        self.assertEqual(prompts, [document["operation_id"]])
        self.assertEqual(document["status"], "applied")
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertIsNone(self.drafts.read_draft())

    def test_lost_backup_during_terminal_save_cancels_confirmed_watchdog_success(self):
        save = self.journal.save

        def lose_backup(operation, content, revision):
            if json.loads(content)["status"] == "applied":
                backup, = self.backups.glob("apply-*.json")
                backup.unlink()
            return save(operation, content, revision)

        with patch.object(self.journal, "save", lose_backup):
            result = self.guarded(watchdog=PosixDraftWatchdog())
        self.assertIs(result, DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.read_journal()["status"], "recovery_required")
        self.assertEqual(list(self.backups.glob("apply-*.json")), [])
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertIsNone(self.drafts.read_draft())

    def test_menu_distinguishes_live_watchdog_from_completed_unnumbered_attempt(self):
        inspection = InspectDraftRecoveryHandler(self.drafts.lock_for_apply, self.journal)
        states = []

        def confirm(request):
            states.append(inspection.inspect().state)
            return ConfirmAccess(request.operation_id)

        self.assertIs(self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=confirm), DraftJournalStatus.APPLIED)
        self.assertEqual(states, [RecoveryState.BUSY])
        self.assertIs(inspection.inspect().state, RecoveryState.TERMINAL)
        self.assertFalse(self.journal.is_clear())

    def test_orphaned_watchdog_with_confirmed_step_is_not_a_menu_attempt(self):
        save = self.journal.save

        def stop(operation, content, revision):
            result = save(operation, content, revision)
            if len(json.loads(content)["events"]) == 2:
                os._exit(22)
            return result

        with patch.object(self.journal, "save", side_effect=stop):
            self.assertIs(self.guarded(watchdog=PosixDraftWatchdog()), JOURNAL_PENDING)
        inspection = InspectDraftRecoveryHandler(self.drafts.lock_for_apply, self.journal)
        self.assertIs(inspection.prepare().state, RecoveryState.UNNUMBERED)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertFalse(self.journal.is_clear())

    def test_watchdog_exit_after_reverse_write_does_not_allow_replay(self):
        save = self.journal.save
        owner = os.getpid()
        states = []

        def disconnect(_request):
            inspection = InspectDraftRecoveryHandler(self.drafts.lock_for_apply, self.journal)
            states.append(inspection.inspect().state)
            return None

        def stop(operation, content, revision):
            digest = save(operation, content, revision)
            events = json.loads(content)["events"]
            if events and os.getpid() != owner:
                last = events[-1]
                if (last["direction"], last["stage"], last["phase"]) == ("compensate", "file", "finished"):
                    os._exit(22)
            return digest

        with patch.object(self.journal, "save", stop):
            self.assertIs(self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=disconnect), JOURNAL_PENDING)
        self.assertEqual(states, [RecoveryState.BUSY])
        log = self.read_journal()
        self.assertIsNone(log["sequence"])
        self.assertEqual(log["status"], "in_progress")
        last = log["events"][-1]
        self.assertEqual((last["direction"], last["stage"], last["phase"]), ("compensate", "file", "finished"))
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        inode = self.first.stat().st_ino
        self.assertEqual(last["publication"]["version"][1], inode)
        inspection = InspectDraftRecoveryHandler(self.drafts.lock_for_apply, self.journal)
        self.assertIs(inspection.prepare().state, RecoveryState.UNNUMBERED)
        self.assertIs(self.guarded(), JOURNAL_PENDING)
        self.assertEqual(self.drafts.read_draft().revision, self.revision)
        self.assertEqual(self.first.stat().st_ino, inode)
        self.assertEqual(self.read_journal(), log)

    def test_uncertain_worker_failure_leaves_intent_and_blocks_unverified_retry(self):
        def stop():
            os._exit(22)

        self.assertIs(self.guarded(watchdog=PosixDraftWatchdog(), verify=stop), JOURNAL_PENDING)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.read_journal()["status"], "in_progress")
        self.assertFalse(self.journal.is_clear())

    def interrupt_guarded(self, *, accepted, stage="confirm_access", phase="finished"):
        class Interrupted(BaseException):
            pass

        save = self.journal.save
        confirmed = {}

        def stop(operation_id, content, expected):
            revision = save(operation_id, content, expected)
            events = json.loads(content)["events"]
            if events and events[-1]["stage"] == stage and events[-1]["phase"] == phase:
                confirmed.update(operation_id=operation_id, expected_journal_revision=revision)
                raise Interrupted
            return revision

        with patch.object(self.journal, "save", side_effect=stop), self.assertRaises(Interrupted):
            self.guarded(confirm_access=lambda request: ConfirmAccess(request.operation_id) if accepted else None)
        pending = self.read_journal()
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertIs(self.guarded(), JOURNAL_PENDING)
        self.assertEqual(self.read_journal(), pending)
        self.assertEqual(self.drafts.read_draft().revision, self.revision)
        self.assertEqual(len(list(self.backups.glob("*.json"))), 1)
        return rollback_draft(
            self.drafts, self.files, self.storage, self.journal, **confirmed, expected_revision=self.revision,
            verify_restored=lambda: self.first.read_bytes() == ORIGINAL,
        )

    def test_manual_return_can_resume_after_confirmed_access_before_close(self):
        result = self.interrupt_guarded(accepted=True)
        self.assertIs(getattr(result, "status", None), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_manual_return_can_resume_after_refused_access_before_compensation(self):
        result = self.interrupt_guarded(accepted=False)
        self.assertIs(getattr(result, "status", None), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_manual_return_refuses_unpaired_access(self):
        self.assertIs(self.interrupt_guarded(accepted=False, phase="started"), JOURNAL_PENDING)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_manual_return_refuses_started_close_after_access(self):
        self.assertIs(self.interrupt_guarded(accepted=True, stage="close_draft", phase="started"), JOURNAL_PENDING)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)

    def test_posix_reports_busy_lock_with_safe_next_step(self):
        with self.drafts.lock_for_apply():
            result = self.guarded(watchdog=PosixDraftWatchdog())
        self.assertEqual(getattr(result, "code", None), "draft_store_busy")
        self.assertEqual(result.next_step.code, "retry_later")
        self.assertFalse(self.backups.exists())

    def test_posix_reports_existing_history_with_safe_next_step(self):
        with patch.object(self.journal, "next_sequence", return_value=2):
            result = self.guarded(watchdog=PosixDraftWatchdog())
        self.assertEqual(getattr(result, "code", None), "draft_journal_sequence_required")
        self.assertEqual(result.next_step.code, "consult_documentation")
        self.assertFalse(self.backups.exists())

    def test_early_read_errors_keep_safe_category_code_and_next_step(self):
        for guard in (self.guard, PosixDraftWatchdog()):
            with self.subTest(guard=guard, source="session"), patch.object(
                self.drafts, "_read", side_effect=OSError("synthetic-private-value"),
            ):
                result = self.guarded(watchdog=guard)
                self.assertEqual((result.category, result.code, result.next_step.code),
                                 ("source_failed", "draft_store_failed", "open_view"))
                self.assertNotIn("synthetic-private", repr(result))
                self.assertIsNone(result.reason)
            with self.subTest(guard=guard, source="baseline"), patch.object(
                self.files, "current_fingerprint", return_value="synthetic-private-value",
            ):
                result = self.guarded(watchdog=guard)
                self.assertEqual((result.category, result.code, result.next_step.code),
                                 ("invalid_source_data", "invalid_draft_baseline_source", "inspect_source_data"))
                self.assertNotIn("synthetic-private", repr(result))
                self.assertIsNone(result.reason)
        self.assertFalse(self.backups.exists())
        self.assertFalse(self.journals.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_posix_never_forwards_untrusted_error_text_or_reason(self):
        error = replace(JOURNAL_PENDING, message="synthetic-private-value", reason="synthetic-private-value")
        result = self.guarded(watchdog=PosixDraftWatchdog(), check_candidate=lambda _: error)
        self.assertIs(result, JOURNAL_PENDING)
        self.assertNotIn("synthetic-private-value", repr(result))

    def test_changed_xray_source_keeps_one_structured_conflict(self):
        self.first.write_bytes(b" " + ORIGINAL)
        expected = Conflict(ConflictSubject.SOURCE, ConflictState.PRESENT, ConflictState.CHANGED,
                            BaselineSource.XRAY_CONFIGS)
        for guard in (self.guard, PosixDraftWatchdog()):
            with self.subTest(guard=guard):
                result = self.guarded(watchdog=guard)
                self.assertEqual(result.code, "draft_baseline_changed")
                self.assertEqual(result.conflicts, (expected,))
                self.assertEqual(result.next_step.code, "recreate_draft")
        self.assertFalse(self.backups.exists())

    def test_unavailable_sources_keep_all_structured_conflicts_without_details(self):
        for guard in (self.guard, PosixDraftWatchdog()):
            with self.subTest(guard=guard), patch.object(
                self.files, "current_fingerprint", side_effect=OSError("synthetic-private-value"),
            ):
                result = self.guarded(watchdog=guard)
                self.assertEqual(result.code, "draft_baseline_unavailable")
                self.assertEqual(tuple(item.source for item in result.conflicts), tuple(BaselineSource))
                self.assertTrue(all(item.found is ConflictState.UNKNOWN for item in result.conflicts))
                self.assertIsNone(result.reason)
                self.assertNotIn("synthetic-private", repr(result))
        self.assertFalse(self.backups.exists())

    def test_invalid_conflict_count_object_state_or_duplicate_cannot_explain_failure(self):
        conflict = Conflict(ConflictSubject.SOURCE, ConflictState.PRESENT, ConflictState.CHANGED,
                            BaselineSource.XRAY_CONFIGS)
        packet = _encode_result(replace(BASELINE_CHANGED, conflicts=(conflict,)))
        code, item = packet[:1], packet[2:]
        for payload in (b"\xff", b"\x01", b"\x01\xff" + item[1:], b"\x01" + item[:2] + b"\xff", b"\x02" + item * 2):
            with self.subTest(payload=payload), patch(
                "keenvpn.adapters.draft_watchdog_process._encode_result", return_value=code + payload,
            ):
                self.assertIs(self.guarded(watchdog=PosixDraftWatchdog(), check_candidate=lambda _: BASELINE_CHANGED),
                              JOURNAL_PENDING)
        self.assertFalse(self.backups.exists())

    def test_unrecognized_watchdog_error_after_dispatch_cannot_claim_early_rejection(self):
        class UnexpectedReport:
            def run(self, apply, confirm_access):
                return replace(JOURNAL_PENDING, code="synthetic-private-code", message="synthetic-private-value")

        self.assertIs(self.guarded(watchdog=UnexpectedReport()), JOURNAL_PENDING)

    def test_watchdog_error_itself_cannot_forward_private_details(self):
        class UntrustedMessage:
            def run(self, apply, confirm_access):
                return replace(WATCHDOG_UNAVAILABLE, message="synthetic-private-value", reason="synthetic-private-code")

        self.assertIs(self.guarded(watchdog=UntrustedMessage()), WATCHDOG_UNAVAILABLE)

    def test_unknown_port_error_uses_a_fixed_preflight_message(self):
        error = replace(JOURNAL_PENDING, code="synthetic-private-code", message="synthetic-private-value")
        result = self.guarded(watchdog=PosixDraftWatchdog(), check_candidate=lambda _: error)
        self.assertEqual(result.code, "draft_journal_preflight_failed")
        self.assertNotIn("synthetic-private", repr(result))
        self.assertFalse(self.backups.exists())

    def test_candidate_exception_is_a_preflight_failure_before_backup(self):
        for guard in (self.guard, PosixDraftWatchdog()):
            for failure in (TimeoutError, OSError):
                def unavailable(_):
                    raise failure("synthetic-private-value")

                with self.subTest(guard=guard, failure=failure):
                    result = self.guarded(watchdog=guard, check_candidate=unavailable)
                    self.assertEqual(result.code, "draft_journal_preflight_failed")
                    self.assertIsNone(result.reason)
                    self.assertNotIn("synthetic-private", repr(result))
                    self.assertFalse(self.backups.exists())
                    self.assertFalse(self.journals.exists())
                    self.assertEqual(self.first.read_bytes(), ORIGINAL)
                    self.assertEqual(self.drafts.read_draft().revision, self.revision)

    def test_unexpected_candidate_reply_cannot_authorize_application(self):
        for guard in (self.guard, PosixDraftWatchdog()):
            result = self.guarded(watchdog=guard, check_candidate=lambda _: True)
            self.assertEqual(result.code, "draft_journal_preflight_failed")
        self.assertFalse(self.backups.exists())
        self.assertFalse(self.journals.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_network_flag_and_two_probes_alone_do_not_authorize_writes(self):
        result = self.apply(requires_network_verification=True, verify_restored=lambda: True)
        self.assertIs(result, WATCHDOG_UNAVAILABLE)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_requires_full_revision_and_bounded_timeout_and_all_checks(self):
        for seconds in (False, 0, -1, 1.5, 86401):
            self.assertEqual(self.guarded(command=replace(self.command, timeout_seconds=seconds)).code, "invalid_command")
        for key in ("verify", "verify_restored", "check_candidate", "confirm_access"):
            self.assertEqual(self.guarded(**{key: None}).code, "invalid_command")
        for revision in (self.token, "0" * 64):
            result = self.guarded(command=replace(self.command, revision=revision))
            self.assertIn(result.code, ("invalid_command", "draft_revision_conflict"))
        self.assertIs(self.guarded(check_candidate=lambda stored: JOURNAL_PENDING), JOURNAL_PENDING)
        self.assertIs(self.guarded(watchdog=None), WATCHDOG_UNAVAILABLE)
        self.assertFalse(self.backups.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_failed_fork_or_detachment_refuses_before_operation(self):
        for function in ("os.fork", "os.setsid"):
            with self.subTest(function=function), patch(function, side_effect=OSError("private")):
                self.assertIs(self.guarded(watchdog=PosixDraftWatchdog()), WATCHDOG_UNAVAILABLE)
        self.assertFalse(self.backups.exists())
        self.assertFalse(self.journals.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_stalled_detachment_is_stopped_before_permission_to_apply(self):
        module = "keenvpn.adapters.draft_watchdog_process"
        with (patch(module + "._START_TIMEOUT", 0.1),
              patch(module + "._detach", side_effect=lambda _: sleep(2)),
              patch("os.kill", wraps=os.kill) as kill):
            start = monotonic()
            result = self.guarded(watchdog=PosixDraftWatchdog())
            elapsed = monotonic() - start
        self.assertIs(result, WATCHDOG_UNAVAILABLE)
        self.assertLess(elapsed, 1.5)
        kill.assert_called_once()
        pid, number = kill.call_args.args
        self.assertEqual(number, signal.SIGKILL)
        with self.assertRaises(ChildProcessError):
            os.waitpid(pid, os.WNOHANG)
        self.assertFalse(self.backups.exists())
        self.assertFalse(self.journals.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_not_ready_after_backup_refuses_before_journal_and_active_writes(self):
        self.guard.connected = False
        self.assertIs(self.guarded(), WATCHDOG_UNAVAILABLE)
        self.assertEqual(len(list(self.backups.glob("*.json"))), 1)
        self.assertFalse(self.journals.exists())
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_lost_channel_at_first_publication_prevents_write(self):
        def lose_channel():
            self.guard.connected = False

        self.assertIs(self.guarded(check_before_publication=lose_channel), DraftJournalStatus.REJECTED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.read_journal()["status"], "rejected")

    def test_timeout_at_boundary_compensates_only_published_file_and_cannot_be_replayed(self):
        other = self.second.stat()
        prompts = []

        def late(request):
            self.assert_intent("confirm_access")
            self.assertEqual(self.read_journal()["status"], "in_progress")
            self.assertEqual(request.deadline_ns, 7_000_000_123)
            self.assertEqual(self.first.read_bytes(), CANDIDATE)
            prompts.append(request.operation_id)
            self.guard.now = request.deadline_ns
            return ConfirmAccess(request.operation_id)

        result = self.guarded(confirm_access=late)
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        log = self.read_journal()
        self.assertEqual(prompts, [log["operation_id"]])
        self.assertEqual(log["status"], "compensated")
        self.assertEqual(self.drafts.read_draft().revision, self.revision)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.first.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.second.stat().st_ino, other.st_ino)
        self.assertFalse(self.guard.window.confirm())
        self.assertFalse(self.guard.window.arm(prompts[0], 7))
        self.assertEqual(self.read_journal(), log)

    def test_unconfirmed_forward_write_never_triggers_blind_return(self):
        write = self.files.write_draft_file

        def partial(change, check):
            write(change, check)
            return FileStepResult(FileStepFailure.UNCONFIRMED, False)

        with patch.object(self.files, "write_draft_file", side_effect=partial):
            self.assertIs(self.guarded(), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(len(self.read_journal()["events"]), 2)

    def test_expired_during_probe_does_not_wait_or_apply(self):
        prompts = []
        late_reads = []
        fingerprint = self.files.current_fingerprint

        def read(source):
            if self.guard.now > 7_000_000_123:
                late_reads.append(self.read_journal()["events"][-1]["direction"])
            return fingerprint(source)

        def expire():
            self.guard.now += 8_000_000_000
            return True

        with patch.object(self.files, "current_fingerprint", side_effect=read):
            result = self.guarded(verify=expire, confirm_access=prompts.append)
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertEqual(set(late_reads), {"compensate"})
        self.assertEqual([e["stage"] for e in self.read_journal()["events"]
                          if e["direction"] == "apply" and e["phase"] == "finished"], ["file", "verify"])
        self.assertEqual(prompts, [])
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_lost_channel_between_checks_skips_access_stage_and_verifies_return(self):
        save = self.journal.save

        def disconnect(operation_id, content, expected):
            revision = save(operation_id, content, expected)
            events = json.loads(content)["events"]
            if events and events[-1]["stage"] == "verify_backup" and events[-1]["phase"] == "finished":
                self.guard.connected = False
            return revision

        with patch.object(self.journal, "save", side_effect=disconnect):
            self.assertIs(self.guarded(), DraftJournalStatus.COMPENSATED)
        stages = [event["stage"] for event in self.read_journal()["events"]]
        self.assertNotIn("confirm_access", stages)
        self.assertIn("verify_restored_route", stages)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_confirm_just_before_deadline_requires_repeated_checks_before_close(self):
        observations = []

        def verify():
            observations.append(self.read_journal()["events"][-1]["stage"])
            return self.first.read_bytes() == CANDIDATE

        def timely(request):
            self.guard.now = request.deadline_ns - 1
            return ConfirmAccess(request.operation_id)

        self.assertIs(self.guarded(confirm_access=timely, verify=verify), DraftJournalStatus.APPLIED)
        self.assertEqual(observations, ["verify", "confirm_access"])
        self.assertFalse(self.guard.window.confirm())
        self.assertEqual(self.read_journal()["events"][-1]["stage"], "close_draft")
        self.assertIsNone(self.drafts.read_draft())

    def test_different_attempt_is_not_confirmation(self):
        result = self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=lambda _: ConfirmAccess(DRAFT_ID))
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_boolean_consent_is_not_confirmation_of_access(self):
        self.assertIs(self.guarded(confirm_access=lambda _: True), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)

    def test_confirmed_access_does_not_override_failed_second_probe(self):
        outcomes = iter((True, False))
        self.assertIs(self.guarded(verify=lambda: next(outcomes)), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.read_journal()["events"][-3]["stage"], "verify_restored_route")

    def test_lost_contact_during_prompt_reverts_without_logging_exception(self):
        def disconnect(request):
            raise OSError("synthetic-private-value")

        result = self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=disconnect)
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertNotIn("synthetic-private-value", json.dumps(self.read_journal()))
        self.assertNotIn(self.revision, repr(self.command))

    def test_lost_backup_cannot_authorize_return_or_success(self):
        def damage(request):
            path, = self.backups.glob("*.json")
            path.unlink()
            return ConfirmAccess(request.operation_id)

        result = self.guarded(confirm_access=damage)
        self.assertIs(result, DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertFalse(self.journal.is_clear())
        self.assertEqual(self.read_journal()["status"], "recovery_required")

    def test_tampered_journal_cannot_authorize_reverse_steps(self):
        def damage(request):
            path, = self.journals.glob("*.json")
            log = self.read_journal()
            log["schema_version"] = 2
            path.write_text(json.dumps(log))

        self.assertIs(self.guarded(confirm_access=damage), JOURNAL_PENDING)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.read_journal()["schema_version"], 2)
        self.assertFalse(self.journal.is_clear())

    def test_foreign_identical_replacement_is_preserved_and_blocks_new_attempt(self):
        def replace_publication(request):
            other = self.first.with_suffix(".tmp")
            other.write_bytes(CANDIDATE)
            other.chmod(0o640)
            other.replace(self.first)
            self.foreign = self.first.stat()

        self.assertIs(self.guarded(confirm_access=replace_publication), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.first.stat().st_ino, self.foreign.st_ino)
        self.assertEqual(self.read_journal()["status"], "recovery_required")
        self.assertFalse(self.journal.is_clear())
        self.first.write_bytes(ORIGINAL)
        self.assertIs(self.guarded(), JOURNAL_PENDING)
        self.assertEqual(len(list(self.backups.glob("*.json"))), 1)

    def test_failed_restoration_cannot_be_reported_as_compensated(self):
        write = self.files.write_draft_file

        def refuse_undo(change, check):
            if change.content == ORIGINAL:
                return FileStepResult(FileStepFailure.WRITE_FAILED, False)
            return write(change, check)

        with patch.object(self.files, "write_draft_file", side_effect=refuse_undo):
            result = self.guarded(confirm_access=lambda _: None)
        self.assertIs(result, DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.first.read_bytes(), CANDIDATE)
        self.assertEqual(self.read_journal()["events"][-1]["failure"], "write_failed")
        self.assertFalse(self.journal.is_clear())

    def test_failed_original_route_requires_inspection_after_restoration(self):
        result = self.guarded(confirm_access=lambda _: None, verify_restored=lambda: False)
        self.assertIs(result, DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.read_journal()["status"], "recovery_required")

    def test_only_owner_can_finish_despite_concurrent_manual_return_and_new_apply(self):
        attempts = []

        def compete(request):
            path, = self.journals.glob("*.json")
            manual = rollback_draft(
                self.drafts, self.files, self.storage, self.journal, operation_id=request.operation_id,
                expected_revision=self.revision, expected_journal_revision=metadata_revision(path.read_bytes()),
                verify_restored=lambda: True,
            )
            attempts.extend([manual.code, self.guarded().code])

        result = self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=compete)
        self.assertEqual(attempts, ["draft_store_busy", "draft_store_busy"])
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        log = self.read_journal()
        self.assertEqual(len([e for e in log["events"] if e["direction"] == "compensate"
                              and e["phase"] == "finished" and e["stage"] == "file"]), 1)
        path, = self.journals.glob("*.json")
        self.assertIs(rollback_draft(
            self.drafts, self.files, self.storage, self.journal, operation_id=log["operation_id"],
            expected_revision=self.revision, expected_journal_revision=metadata_revision(path.read_bytes()),
            verify_restored=lambda: True,
        ), JOURNAL_PENDING)
        self.assertEqual(log, self.read_journal())

    def test_silent_menu_cannot_stop_timeout_or_confirm_during_rollback(self):
        observations = []

        def slow(request):
            limit = monotonic() + 5
            while self.read_journal()["status"] == "in_progress" and monotonic() < limit:
                sleep(0.02)
            observations.append((self.read_journal()["status"], self.first.read_bytes()))
            return ConfirmAccess(request.operation_id)

        result = self.guarded(watchdog=PosixDraftWatchdog(), command=replace(self.command, timeout_seconds=1),
                              confirm_access=slow)
        self.assertEqual(observations, [("compensated", ORIGINAL)])
        self.assertIs(result, DraftJournalStatus.COMPENSATED)

    def test_worker_survives_hangup_and_actual_exit_of_menu(self):
        released = self.root / "menu-exited"

        def disconnect(request):
            os.kill(os.getpid(), signal.SIGHUP)

        def check_after_exit():
            limit = monotonic() + 5
            while not released.exists() and monotonic() < limit:
                sleep(0.01)
            return released.exists() and self.first.read_bytes() == ORIGINAL and os.getsid(0) == os.getpid()

        menu = os.fork()
        if menu == 0:
            try:
                signal.signal(signal.SIGHUP, signal.SIG_DFL)
                self.guarded(watchdog=PosixDraftWatchdog(), confirm_access=disconnect, verify_restored=check_after_exit)
            finally:
                os._exit(2)
        _, status = os.waitpid(menu, 0)
        released.touch()
        self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGHUP)
        limit = monotonic() + 5
        while self.read_journal()["status"] == "in_progress" and monotonic() < limit:
            sleep(0.01)
        self.assertEqual(self.read_journal()["status"], "compensated")
        self.assertEqual(self.first.read_bytes(), ORIGINAL)
        self.assertEqual(self.drafts.read_draft().revision, self.revision)


class MixedWatchdogTests(DraftJournalFixture, unittest.TestCase):
    def test_definite_restart_refusal_compensates_only_files_and_native(self):
        self.save(self.mixed_candidate)
        before = self.process.read()
        observed = []

        def refuse(change, check):
            self.assert_intent("process")
            self.assertIsNone(check())
            observed.append((change, self.first.read_bytes(), self.resources[RciResource.HOTSPOT_SETTINGS]["mode"]))
            return FileStepFailure.WRITE_FAILED

        def restored():
            return (self.process.read() == before and self.first.read_bytes() == self.second.read_bytes() == ORIGINAL
                    and self.resources[RciResource.HOTSPOT_SETTINGS]["mode"] == "original")

        prompts = []
        with patch.object(self.process, "change", refuse):
            result = run_guarded_draft_apply(
                _ControlledWatchdog(), ConfirmedDraftApply(DRAFT_ID, self.revision, 9, self.target),
                self.drafts, self.files, self.storage, self.journal, native=self.native, process=self.process,
                check_candidate=lambda _: None, verify=lambda: True, verify_restored=restored, confirm_access=prompts.append,
            )
        self.assertEqual(prompts, [])
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertTrue(self.target.reload)
        self.assertEqual(observed, [(self.target, CANDIDATE, "next")])
        self.assertTrue(restored())
        self.assertEqual(self.process.read().state, ProcessState(True, False))
        log = self.read_journal()
        self.assertEqual(log["status"], "compensated")
        self.assertEqual([(e["stage"], e["failure"]) for e in log["events"][1::2] if e["stage"] == "process"],
                         [("process", "write_failed")])
        self.assertEqual([e["stage"] for e in log["events"][1::2] if e["direction"] == "compensate"],
                         ["verify", "native", "file", "file", "verify_restored_route", "verify"])
        self.assertFalse(self.journal.is_clear())

    def test_numbered_menu_history_never_accepts_access_confirmation(self):
        class Interrupted(BaseException):
            pass

        candidate = replace(self.original, xray_configs=parts(first=b" " + ORIGINAL, second=ORIGINAL))
        self.save(candidate)
        save = self.journal.save
        confirmed = {}

        def stop(operation_id, content, expected):
            document = json.loads(content)
            events = document["events"]
            if events and events[-1]["stage"] == "confirm_access" and events[-1]["phase"] == "finished":
                # Согласованный файловый diff, но недопустимый для меню дополнительный шаг.
                document.update(sequence=1, diff_parts=[0])
                numbered = json.dumps(document, ensure_ascii=True, separators=(",", ":")).encode("ascii")
                revision = save(operation_id, numbered, expected)
                confirmed.update(operation_id=operation_id, expected_journal_revision=revision)
                raise Interrupted
            return save(operation_id, content, expected)

        with patch.object(self.journal, "save", side_effect=stop), self.assertRaises(Interrupted):
            run_guarded_draft_apply(
                _ControlledWatchdog(), ConfirmedDraftApply(DRAFT_ID, self.revision, 9), self.drafts, self.files,
                self.storage, self.journal, check_candidate=lambda _: None, verify=lambda: True,
                verify_restored=lambda: True, confirm_access=lambda _: None,
            )
        result = rollback_draft(
            self.drafts, self.files, self.storage, self.journal, **confirmed, expected_revision=self.revision,
            verify_restored=lambda: True,
        )
        self.assertIs(result, JOURNAL_PENDING)
        self.assertEqual(self.first.read_bytes(), b" " + ORIGINAL)
        self.assertFalse(self.journal.is_clear())

    def test_timeout_restores_stopped_service_and_autostart_separately(self):
        self.save(self.mixed_candidate)
        before = ProcessState(False, True)
        self.process.snapshot = replace(self.process.snapshot, state=before)
        change = ProcessChange(self.process.snapshot, ProcessState(True, False))
        guard = _ControlledWatchdog()
        observations = []

        def expire(request):
            observations.append(self.process.snapshot.state)
            guard.now = request.deadline_ns
            return ConfirmAccess(request.operation_id)

        def restored():
            observations.append(self.process.snapshot.state)
            return (self.first.read_bytes() == ORIGINAL and self.process.snapshot.state == before
                    and self.resources[RciResource.HOTSPOT_SETTINGS]["mode"] == "original")

        result = run_guarded_draft_apply(
            guard, ConfirmedDraftApply(DRAFT_ID, self.revision, 17, change), self.drafts, self.files, self.storage,
            self.journal, check_candidate=lambda _: None, verify=lambda: True, verify_restored=restored,
            confirm_access=expire, native=self.native, process=self.process,
        )
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertEqual(observations, [change.after, before])
        self.assertEqual([item.after for item in self.process.calls], [change.after, before])
        self.assertEqual(len(self.native.calls), 2)

    def test_start_auto_return_is_a_file_step_without_process_action(self):
        initial = b'start_auto="off"\n'
        self.init.write_bytes(initial)
        self.original = replace(self.original, xkeen_init=initial)
        self.save(replace(self.original, xkeen_init=b'start_auto="on"\n'))
        result = run_guarded_draft_apply(
            _ControlledWatchdog(), ConfirmedDraftApply(DRAFT_ID, self.revision, 9), self.drafts, self.files,
            self.storage, self.journal, check_candidate=lambda _: None, verify=lambda: True,
            verify_restored=lambda: self.init.read_bytes() == initial, confirm_access=lambda _: None,
            process=self.process,
        )
        self.assertIs(result, DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.init.read_bytes(), initial)
        self.assertFalse(self.process.calls)
