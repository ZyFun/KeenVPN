"""Одиночный профиль на управляемых источниках DATA, Xray и контроллера."""

from dataclasses import replace
import json
import os
from pathlib import Path
from types import SimpleNamespace
import sys
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from keenvpn.adapters.draft_watchdog_process import PosixDraftWatchdog
from keenvpn.adapters.router_manager_files import APPLY_JOURNAL_DIRECTORY, DRAFT_DIRECTORY
from keenvpn.adapters.xray_profile_links import LinkIssue, PathFamily, XrayProfileBindings, inspect_profile_links
from keenvpn.adapters.xray_profile_reader import XrayProfileReader
from keenvpn.application.profile_edit import ProfileEditHandler
from keenvpn.application.profile_reconciliation import Difference
from keenvpn.adapters.xray_profile_switch import SingleProfileLayout, XrayProfileEngine
from keenvpn.application.contract import ErrorDetail
from keenvpn.application.draft_journal import DraftJournalStatus
from keenvpn.application.draft_session import draft_revision_token
from keenvpn.application.draft_watchdog import ConfirmAccess, DraftAccessWindow
from keenvpn.application.profile_switch import (
    ChannelProof, ControllerState, ProfileRoute, SwitchIssue, SwitchPlan, SwitchPreview, SwitchRuntime,
)
from keenvpn.application.saved_draft_apply import ApplySavedDraftHandler, DraftApplyPreview
from keenvpn.domain.config_document import ConfigDocument
from keenvpn.domain.source_baseline import BaselineSource
from keenvpn.domain.xray_config import XrayConfigSet
from tests import test_cli_draft_apply as menu, test_profile_library as library


def outbound(tag, family):
    return {"tag": tag, "protocol": "trojan", "settings": {"servers": [{
        "address": "node.example", "port": 443, "password": "private+fixture"}]},
        "streamSettings": {
            "network": "ws", "security": "tls",
            "tlsSettings": {"serverName": "test-sni", "fingerprint": "test-fp", "allowInsecure": False},
            "wsSettings": {"host": "test-host", "path": "/hidden-path"},
            "sockopt": {"domainStrategy": f"ForceIPv{family}", "mark": 255},
        }, "future": {"flag": True}}


def document():
    return {
        "outbounds": [outbound("old-4", 4), outbound("old-6", 6), {"tag": "deny", "protocol": "blackhole"},
                      {"tag": "open", "protocol": "freedom"}],
        "routing": {
            "rules": [{"domain": ["geosite:TEST_SITE"], "outboundTag": "old-4"},
                      {"ip": ["geoip:TEST_IP"], "outboundTag": "open"},
                      {"network": "tcp,udp", "balancerTag": "main"}],
            "balancers": [{"tag": "main", "selector": ["old-"], "fallbackTag": "deny"}],
        },
        "burstObservatory": {"subjectSelector": ["old-4", "old-6"], "future": 7},
        "future": {"custom": [True, 1, None, "private+fixture"]},
    }


class Controller:
    def __init__(self, route, root):
        self.file = root / "test-control.json"
        self.base = route.revision
        self.drop_bindings = False
        self.current = ControllerState(route, route.profile_id, route.paths[0], "control", True, True)
        self.calls = []
        self.alter = lambda proof: proof
        self.supported = True

    def route(self, data):
        revision = replace(self.base, parts=tuple(map(tuple, data["parts"])))
        return ProfileRoute(UUID(data["configured"]), revision, tuple(data["paths"]))

    @property
    def current(self):
        data = json.loads(self.file.read_bytes())
        old = data.get("previous")
        previous = (self.route(old), old["path"]) if old else None
        return ControllerState(self.route(data), UUID(data["selected"]), data["path"], data["control"],
                               data["protected"], data["confirmed"], previous)

    @current.setter
    def current(self, state):
        self.publish(state, ())

    def publish(self, state, bindings, previous=None):
        # Подмена общего для родителя и сторожа состояния контроллера.
        self.file.write_text(json.dumps({
            "parts": state.configured.revision.parts, "configured": str(state.configured.profile_id),
            "paths": state.configured.paths, "selected": str(state.selected), "path": state.path,
            "control": state.control_revision, "protected": state.protected, "confirmed": state.confirmed,
            "bindings": [(str(key), tags) for key, tags in bindings], "previous": previous,
        }))

    def state(self):
        return self.current

    def supports(self, plan):
        return self.supported

    def select(self, plan, *, restore, path, expected):
        if self.current != expected:
            return False
        self.calls.append(restore)
        route = plan.original if restore else plan.target
        state = replace(self.current, configured=route, selected=route.profile_id, path=path)
        bindings = plan.original_bindings if restore else plan.target_bindings
        previous = json.loads(self.file.read_bytes())
        previous.pop("previous", None)
        self.publish(state, () if self.drop_bindings else bindings, None if restore else previous)
        return True

    def probe(self, route, challenge, *, isolated, path):
        proof = ChannelProof(challenge, route.profile_id, route.revision,
                             path if isolated else self.current.path, True, False)
        return proof if isolated else self.alter(proof)


class Watchdog:
    def run(self, apply, confirm):
        return apply(DraftAccessWindow(lambda: 1, lambda: True, confirm))


class SwitchTests(unittest.TestCase):
    def setUp(self):
        self.case = menu.ApplyDraftMenuTests()
        self.case.setUp()
        self.addCleanup(self.case.doCleanups)
        self.data = library.LibraryFixture()
        self.data.setUp()
        self.addCleanup(self.data.doCleanups)
        self.library = self.data.library
        # Отдельный процесс получает собственный PID. В модели /proc обоим
        # процессам видна одна и та же таблица монтирования тестового носителя.
        disk = self.data.disk
        disk.source._mountinfo = lambda: disk.path(disk.mountinfo).read_bytes()
        self.first = UUID(self.data.save().stem)
        self.second = UUID(self.data.save(self.data.prepare(
            library.LINK.replace("node.example", "new.example").replace("private", "new"))).stem)
        self.third = UUID(self.data.save().stem)
        self.snapshot = self.library.snapshot()
        c = self.case
        c.store.remove_draft(c.store.read_draft().revision)
        c.journals = self.data.data / APPLY_JOURNAL_DIRECTORY
        data = self.data.data.stat()
        c.journal = menu.DraftJournalFiles(str(c.journals), parent_identity=(data.st_dev, data.st_ino))
        self.directory = self.data.data / DRAFT_DIRECTORY
        c.store = menu.DraftSessionFiles(str(self.directory), journal=c.journal)
        c.handler = self.handler(None)
        self.install(document())
        self.answer = lambda request: ConfirmAccess(request.operation_id)
        self.engine = XrayProfileEngine(self.layout_for)
        self.reopen()

    def install(self, data):
        c = self.case
        c.target.write_bytes(json.dumps(data).encode())
        c.target.chmod(0o600)
        c.part = ConfigDocument(c.part.name, c.target.read_bytes())
        self.config = XrayConfigSet((c.original.xray_configs.parts[0], c.part))
        self.original = replace(c.original, xray_configs=self.config)
        self.revision = c.files.current_fingerprint(BaselineSource.XRAY_CONFIGS)
        tags = ("old-4", "old-6")
        self.layout = SingleProfileLayout(
            XrayProfileBindings(self.snapshot.revision, self.revision,
                                ((self.first, tags), (self.second, ()), (self.third, ()))),
            self.first, (0, 2), "main", "control")
        self.controller = Controller(ProfileRoute(self.first, self.revision, tags), c.router.root)

    def layout_for(self, revision):
        if revision == self.revision:
            return self.layout
        current = json.loads(self.controller.file.read_bytes())
        for entry in (current, current.get("previous")):
            if entry and entry["bindings"] and self.controller.route(entry).revision == revision:
                bindings = replace(self.layout.bindings, xray_revision=revision,
                                   assignments=tuple((UUID(key), tuple(tags)) for key, tags in entry["bindings"]))
                return replace(self.layout, configured=UUID(entry["configured"]), bindings=bindings)

    def read_sources(self):
        parts = tuple(ConfigDocument(part.name, (self.case.target.parent / part.name).read_bytes())
                      for part in self.config.parts)
        return replace(self.original, xray_configs=XrayConfigSet(parts)), menu.fixture.REVISIONS

    def handler(self, runtime):
        c = self.case
        return ApplySavedDraftHandler(
            c.store, c.store, c.files, c.storage, c.journal, tester=c.router.tester,
            readiness=lambda: None, switches=runtime, geodata=c.router.sources.geodata,
            assets=c.router.sources.candidate_assets, catalogs=c.router.catalogs,
        )

    def reopen(self, watchdog=None):
        c = self.case
        self.runtime = SwitchRuntime(self.library, self.engine, self.controller, watchdog or Watchdog(),
                                     lambda request: self.answer(request), 10, self.read_sources)
        self.apply = self.handler(self.runtime)
        self.selection = self.apply.profile_selection
        c.sources = replace(c.sources, drafts=c.store, profiles=self.library, draft_apply=self.apply)

    def plan(self):
        plan = self.engine.plan(self.config, self.library, self.second)
        self.assertIsInstance(plan, SwitchPlan, plan)
        return plan

    def save(self):
        offer = self.selection.prepare(str(self.second))
        self.assertIsInstance(offer, SwitchPreview, offer)
        self.data.assert_private(repr(offer.diff) + repr(offer))
        self.assertIsNone(self.selection.save(offer))
        self.case.assert_original()
        return offer

    def preview(self):
        stored = self.case.store.read_draft()
        result = self.apply.prepare(stored.session.draft_id, draft_revision_token(stored.revision))
        self.assertIsInstance(result, DraftApplyPreview, result)
        self.assertIsNone(result.rejection, result)
        return result

    def test_references_and_preservation(self):
        paths = inspect_profile_links(self.first, self.snapshot, self.config, self.layout.bindings)
        self.assertEqual(tuple(p.family for p in paths), (PathFamily.IPV4, PathFamily.IPV6))
        self.assertEqual(paths[0].direct_rules, (0,))
        self.assertEqual(paths[1].balancer_rules, (2,))
        self.assertEqual(paths[0].selectors, ((0, 0),))
        self.assertEqual(paths[1].burst_observatory, (1,))
        self.assertEqual(inspect_profile_links(self.second, self.snapshot, self.config, self.layout.bindings), ())
        plan = self.plan()
        doc = plan.candidate.parts[-1].export()
        tags = list(plan.target.paths)
        self.assertEqual(doc["routing"]["rules"][0]["outboundTag"], tags[0])
        self.assertEqual(doc["routing"]["rules"][1], document()["routing"]["rules"][1])
        self.assertEqual(doc["routing"]["balancers"][0]["selector"], tags)
        self.assertEqual(doc["routing"]["balancers"][0]["fallbackTag"], "deny")
        self.assertEqual(doc["burstObservatory"]["subjectSelector"], tags)
        self.assertEqual(doc["future"], document()["future"])
        for i in (0, 1):
            item = doc["outbounds"][i]
            self.assertEqual(item["tag"], tags[i])
            self.assertEqual(item["settings"]["servers"][0]["address"], "new.example")
            self.assertEqual(item["future"], {"flag": True})
        self.assertEqual(doc["outbounds"][2:], document()["outbounds"][2:])
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.case.assert_original()

    def test_apply_and_reopen(self):
        self.save()
        self.reopen()
        preview = self.preview()
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.APPLIED)
        self.assertEqual(self.controller.calls, [False])
        self.assertEqual(self.controller.current.selected, self.second)
        self.assertEqual(self.case.target.read_bytes(), preview.switch.candidate.parts[-1].content)
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.assertIsNone(self.case.store.read_draft())
        self.reopen()
        self.assertEqual(self.apply.recovery.inspect().state, "clear")
        self.assertEqual(self.case.journal.next_sequence(), 2)

    def test_direct_is_failure_and_compensation_preserves_session(self):
        self.save()
        self.controller.alter = lambda proof: replace(proof, direct=proof.profile_id == self.second)
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.calls, [False, True])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.reopen()
        self.assertEqual(self.case.journal.next_sequence(), 2)
        self.assertEqual(self.apply.recovery.inspect().state, "clear")
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.case.journal.next_sequence(), 3)

    def test_posix_watchdog_cancel_then_apply_same_history(self):
        self.save()
        self.reopen(PosixDraftWatchdog())
        self.answer = lambda _request: None
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.case.journal.next_sequence(), 2)
        self.answer = lambda request: ConfirmAccess(request.operation_id)
        self.reopen(PosixDraftWatchdog())
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)
        self.assertEqual(self.case.journal.next_sequence(), 3)
        self.assertEqual(self.apply.recovery.inspect().state, "clear")
        self.reopen()
        self.assertEqual(self.selection.assignment().selected, self.second)
        for path in self.case.journals.glob("journal-*.json"):
            text = path.read_text()
            self.data.assert_private(text)
            self.assertNotIn(str(self.second), text)
            self.assertNotIn("old-4", text)
            self.assertTrue(json.loads(text)["profile_switch"])

    def interrupt(self, direction="apply", stage="file", *, saved=False):
        if not saved:
            self.save()
        self.reopen(PosixDraftWatchdog())
        save = self.case.journal.save

        def stop(*args):
            receipt = save(*args)
            events = json.loads(args[1])["events"]
            if events and events[-1]["direction"] == direction and events[-1]["stage"] == stage:
                if events[-1]["phase"] == "finished":
                    os._exit(23)
            return receipt

        self.answer = lambda _request: None
        with patch.object(self.case.journal, "save", side_effect=stop):
            result = self.apply.apply(self.preview())
        self.assertEqual(result.code, "draft_apply_recovery_required")
        self.reopen()
        self.assertEqual(self.apply.recovery.inspect().state, "pending")

    def test_resume_with_controller_required_and_new_confirmation(self):
        self.interrupt()
        self.assertEqual(self.case.handler.recovery.prepare().state, "profile_control")
        self.assertEqual(self.case.flow("2\n5\n1\n").count("Контроллер вернёт"), 1)
        self.assertNotEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertIn("Возврат завершён", self.case.flow("2\n5\n2\n"))
        self.assertEqual(self.controller.calls, [True])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.case.journal.next_sequence(), 2)
        self.assertEqual(self.apply.recovery.inspect().state, "clear")

    def test_resume_interrupted_compensation_after_published_original(self):
        self.interrupt("compensate")
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        with patch.object(self.case.files, "write_draft_file", side_effect=AssertionError) as write:
            preview = self.apply.recovery.prepare()
            self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
            write.assert_not_called()
        self.assertEqual(self.controller.calls, [True])

    def test_explicit_choice_cancel_and_reopen(self):
        c = self.case
        command = "3\n5\n" + str(self.second) + "\n"
        for answer in ("", "0\n", "1\n", "\n"):
            output = c.flow(command + answer)
            self.data.assert_private(output)
            self.assertIn("Сохранить черновик без переключения?", output)
            self.assertIsNone(c.store.read_draft())
        output = c.flow(command + "2\n")
        self.assertIn("Черновик сохранён", output)
        self.reopen()
        for answer in ("", "0\n", "1\n", "\n"):
            output = c.flow("7\n3\n" + answer)
            self.assertIn("Переключить одиночный профиль?", output)
            self.assertIn(str(self.second), output)
            self.data.assert_private(output)
            c.assert_original()
        self.assertIn("Профиль переключён", c.flow("7\n3\n2\n"))
        self.assertEqual(self.controller.calls, [False])
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_selection_requires_actual_uuid_no_guessing_by_label_or_tag(self):
        for invalid in ("1", "old-4", "test-label", str(uuid4()), str(UUID(int=0))):
            self.assertEqual(self.selection.prepare(invalid), SwitchIssue.UNKNOWN)
        self.assertEqual(self.selection.prepare(str(self.first)), SwitchIssue.SAME)
        self.save()
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.OCCUPIED)
        self.assertEqual(self.selection.prepare(str(self.third)), SwitchIssue.OCCUPIED)

    def test_no_supported_route_no_draft(self):
        self.controller.supported = False
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.CONTROL)
        self.controller.supported = True
        self.controller.current = replace(self.controller.current, confirmed=False)
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.CONTROL)
        self.assertIsNone(self.case.store.read_draft())
        self.case.assert_original()

    def test_controller_path_change_is_not_profile_change(self):
        self.save()
        preview = self.preview()
        self.controller.current = replace(self.controller.current, path="old-6")
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.APPLIED)
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_manual_edits_stale_selection_and_confirmation(self):
        offer = self.selection.prepare(str(self.second))
        self.assertIsInstance(offer, SwitchPreview)
        self.case.target.write_bytes(self.case.part.content + b" ")
        self.assertEqual(self.selection.save(offer), SwitchIssue.STALE)
        self.assertIsNone(self.case.store.read_draft())
        self.case.target.write_bytes(self.case.part.content)
        self.save()
        preview = self.preview()
        manual = self.case.part.content + b"\n"
        self.case.target.write_bytes(manual)
        self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.assertEqual(self.case.target.read_bytes(), manual)
        self.assertFalse(self.case.backups.exists())
        self.assertEqual(self.controller.calls, [])

    def test_library_changed_after_review(self):
        self.save()
        preview = self.preview()
        self.data.save()
        self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.case.assert_original()

    def test_candidate_cannot_add_other_edits(self):
        self.save()
        stored = self.case.store.read_draft()
        state = stored.session.candidate
        changed = replace(state.snapshot, xkeen_port_exclude=b"53\n")
        from keenvpn.domain.draft_candidate_state import build_draft_candidate
        extra = build_draft_candidate(state.original, changed, state.geo_revisions)
        revision = self.case.store.replace_draft(replace(stored.session, candidate=extra), stored.revision)
        result = self.apply.prepare(stored.session.draft_id, draft_revision_token(revision))
        self.assertIsInstance(result, ErrorDetail)
        self.case.assert_original()

    def test_stale_challenge_or_foreign_path_rejects_proof(self):
        plan = self.plan()
        for kwargs in ({"path": "old-6"}, {"profile_id": self.third}, {"challenge": uuid4()},
                       {"revision": plan.target.revision}, {"completed": False}, {"direct": True}):
            self.controller.alter = lambda proof: replace(proof, **kwargs)
            self.assertFalse(self.runtime.verify(plan, restored=True))

    def test_control_lost_before_confirm_and_replay(self):
        self.save()
        preview = self.preview()
        self.controller.current = replace(self.controller.current, protected=False)
        self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.controller.current = replace(self.controller.current, protected=True)
        self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.case.assert_original()

    def test_failed_return_cannot_be_reported_as_success(self):
        self.save()
        self.answer = lambda _request: None
        self.controller.alter = lambda proof: replace(proof, completed=self.controller.calls != [False, True])
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertFalse(self.case.journal.is_clear())
        self.assertEqual(self.apply.recovery.inspect().state, "uncertain")

    def test_reference_ambiguity_no_overwrite_or_import(self):
        def scenarios(data):
            return (lambda: data["outbounds"].append(outbound("old-4", 4)),
                    lambda: data["outbounds"].append(outbound("old-40", 4)),
                    lambda: data["outbounds"][1].update(tag="renamed"),
                    lambda: data["routing"]["rules"][0].update(balancerTag="main"),
                    lambda: data["outbounds"][0]["streamSettings"]["sockopt"].update(domainStrategy="ForceIPv6"),
                    lambda: data["outbounds"][0]["streamSettings"]["tlsSettings"].update(allowInsecure=True),
                    lambda: data["outbounds"][0]["streamSettings"]["wsSettings"].update(headers={"Host": "test"}),
                    lambda: data["outbounds"][0]["settings"]["servers"][0].update(password="TEST_EDITED"),
                    lambda: data["routing"]["balancers"][0].update(selector=["old-", "old-4"]),
                    lambda: data["routing"]["balancers"][0].update(fallbackTag="open"),
                    lambda: data["routing"]["balancers"][0].update(fallbackTag="missing"),
                    lambda: data["burstObservatory"].update(subjectSelector=["o"]),
                    lambda: data["burstObservatory"].update(SubjectSelector=["old-"]),
                    lambda: data.update(api={"tag": "old-api"}),
                    lambda: data["outbounds"][0].update(proxySettings={"tag": "open"}))
        for i in range(len(scenarios({}))):
            with self.subTest(case=i):
                data = document()
                scenarios(data)[i]()
                self.install(data)
                self.reopen()
                self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)
                self.assertIsNone(self.case.store.read_draft())
                self.case.assert_original()
                self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_dormant_bound_destination_and_single_prefix(self):
        data = document()
        data["observatory"] = {"subjectSelector": ["old-"]}
        data["routing"]["balancers"][0]["fallbackTag"] = "old-6"
        for family in (6, 4):
            item = outbound(f"idle-{family}", family)
            item["settings"]["servers"][0].update(address="new.example", password="new+fixture")
            data["outbounds"].append(item)
        self.install(data)
        assignments = ((self.first, ("old-4", "old-6")), (self.second, ("idle-4", "idle-6")), (self.third, ()))
        self.layout = replace(self.layout, bindings=replace(self.layout.bindings, assignments=assignments))
        plan = self.plan()
        after = plan.candidate.parts[-1].export()
        self.assertEqual(after["outbounds"], data["outbounds"])
        self.assertEqual(after["routing"]["balancers"][0]["fallbackTag"], "idle-6")
        self.assertEqual(after["observatory"]["subjectSelector"], ["idle-4", "idle-6"])
        self.assertEqual(after["routing"]["rules"][0]["outboundTag"], "idle-4")
        self.assertEqual(plan.target.paths, ("idle-6", "idle-4"))
        self.assertEqual(plan.probe_order, ("idle-4", "idle-6"))
        self.reopen()
        probe = self.controller.probe

        def only_ipv6(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            return replace(proof, completed=path != "idle-4")

        with patch.object(self.controller, "probe", side_effect=only_ipv6):
            self.assertIsNone(self.runtime.tested_path(plan))
        self.save()
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)
        self.assertEqual(self.controller.current.path, "idle-4")
        self.assertEqual(self.selection.assignment().selected, self.second)
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_require_bindings_stable_revisions_and_managed_rules(self):
        binding = self.layout.bindings
        for bad in (None, replace(binding, assignments=binding.assignments[:-1]),
                    replace(binding, assignments=(*binding.assignments, (self.third, ("old-4",)))),
                    replace(binding, library_revision="edited"),
                    replace(binding, xray_revision=self.plan().target.revision)):
            self.assertIsInstance(inspect_profile_links(self.second, self.snapshot, self.config, bad), LinkIssue)
        self.layout = replace(self.layout, rules=(2,))
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.UNSUPPORTED)
        self.case.assert_original()

    def test_unrelated_profile_preserved_and_cross_profile_prefix_refused(self):
        data = document()
        data["outbounds"].append(outbound("old-40", 4))
        self.install(data)
        bindings = replace(self.layout.bindings, assignments=(
            (self.first, ("old-4", "old-6")), (self.second, ()), (self.third, ("old-40",))))
        self.assertEqual(inspect_profile_links(self.first, self.snapshot, self.config, bindings), LinkIssue.SELECTOR)
        data["outbounds"][-1]["tag"] = "other"
        data["burstObservatory"]["subjectSelector"].append("other")
        self.install(data)
        bindings = replace(self.layout.bindings, assignments=(
            (self.first, ("old-4", "old-6")), (self.second, ()), (self.third, ("other",))))
        self.layout = replace(self.layout, bindings=bindings)
        changed = self.plan().candidate.parts[-1].export()
        self.assertEqual(changed["outbounds"][-1], data["outbounds"][-1])
        self.assertEqual(changed["burstObservatory"]["subjectSelector"][-1], "other")

    def test_controller_restart_failure_or_lost_response_compensates(self):
        self.save()
        select = self.controller.select

        def restart(plan, *, restore, path, expected):
            result = select(plan, restore=restore, path=path, expected=expected)
            if not restore:
                raise OSError("TEST_PRIVATE")
            return result

        with patch.object(self.controller, "select", side_effect=restart):
            self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.calls, [False, True])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def test_no_space_or_failure_before_publication(self):
        import errno
        self.save()
        with patch.object(self.case.storage, "save", side_effect=OSError(errno.ENOSPC, "TEST_PRIVATE")):
            result = self.apply.apply(self.preview())
            self.assertIsInstance(result, ErrorDetail)
            self.assertNotIn("TEST_PRIVATE", repr(result))
        with patch.object(self.case.files, "write_draft_file",
                          return_value=menu.FileStepResult(menu.FileStepFailure.WRITE_FAILED, False)):
            self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.REJECTED)
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.controller.calls, [])
        self.assertEqual(self.case.journal.next_sequence(), 2)

    def test_menu_keyboard_both_layouts(self):
        from tests.test_cli_profile_library import SIZES, submit

        def opened(sources):
            a = menu.assemble_main_menu(sources)
            return menu.InteractiveMenu(menu.MenuNavigator(a.menu), a.actions, a.header, a.exit_check)

        def frame(m, size):
            result = m.render(*size, color=False)
            self.assertEqual(len(result.splitlines()), size[1])
            self.assertTrue(all(len(line) < size[0] for line in result.splitlines()))
            self.data.assert_private(result)
            return result

        for size in SIZES:
            with self.subTest(size=size):
                m = opened(replace(self.case.sources, draft_apply=self.case.handler))
                submit(m, 3)
                submit(m, 5)
                self.assertIn("нет проверенного управления", frame(m, size))
                m = opened(self.case.sources)
                submit(m, 3)
                submit(m, 1)
                m.key("/")
                submit(m, self.first)
                submit(m, m.navigator.current.entries[0].number)
                screen = frame(m, size)
                self.assertIn("Назначен в конфигурации", screen)
                self.assertIn("Контроллер выбрал", screen)
                m = opened(self.case.sources)
                submit(m, 3)
                submit(m, 5)
                self.assertIn("UUID", frame(m, size))
                submit(m, self.second)
                screen = frame(m, size)
                self.assertIn(str(self.second), screen)
                submit(m, 1)
                self.assertIsNone(self.case.store.read_draft())
        self.save()
        for size in SIZES:
            m = opened(self.case.sources)
            submit(m, 7)
            submit(m, 3)
            screen = frame(m, size)
            for _ in range(3):
                m.key("page_down")
                screen += frame(m, size)
            self.assertIn("Переключить одиночный профиль?", screen)
            self.assertIn(str(self.second), screen)
            submit(m, 1)
            self.case.assert_original()

    def test_default_apply_does_not_open_network_write(self):
        self.save()
        self.case.sources = replace(self.case.sources, draft_apply=self.case.handler)
        self.assertIn("draft_network_apply_blocked", self.case.flow("7\n3\n2\n"))
        self.case.assert_original()

    def test_return_needs_same_file_and_journal(self):
        self.interrupt()
        preview = self.apply.recovery.prepare()
        manual = self.case.target.read_bytes() + b" "
        self.case.target.write_bytes(manual)
        self.assertEqual(self.apply.recovery.confirm(preview).state, "conflict")
        self.assertEqual(self.case.target.read_bytes(), manual)
        self.assertFalse(self.case.journal.is_clear())

    def test_file_and_profile_share_numbers_and_last_diff(self):
        data = document()
        data["routing"]["balancers"][0]["fallbackTag"] = "old-6"
        self.install(data)
        self.reopen()
        self.save()
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)
        self.assertEqual(self.apply.last_applied_diff().entries[0].area, "part")
        current = replace(self.original, xray_configs=XrayConfigSet((
            self.config.parts[0], ConfigDocument(self.case.part.name, self.case.target.read_bytes()))))
        updated = replace(current, xray_configs=XrayConfigSet((
            self.config.parts[0], ConfigDocument(self.case.part.name, self.case.target.read_bytes() + b" "))))
        self.case.store.create_draft(menu.fixture.session(original=current, candidate=updated))
        self.assertIn("Изменения записаны", self.case.flow("7\n3\n2\n"))
        self.assertEqual(self.case.journal.next_sequence(), 3)
        self.assertEqual(self.apply.last_applied_diff().entries[0].area, "representation")

    def test_configured_profile_and_different_observed_profile_are_separate(self):
        data = document()
        data["outbounds"].append(outbound("other", 4))
        self.install(data)
        bindings = replace(self.layout.bindings, assignments=(
            (self.first, ("old-4", "old-6")), (self.second, ()), (self.third, ("other",))))
        self.layout = replace(self.layout, bindings=bindings)
        self.controller.current = replace(self.controller.current, selected=self.third, path="other")
        self.reopen()
        assignment = self.selection.assignment()
        self.assertEqual((assignment.configured, assignment.selected), (self.first, self.third))
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.CONTROL)
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_cross_part_rollback_and_lost_access(self):
        c = self.case
        data = document()
        header = {"outbounds": data.pop("outbounds")}
        first = ConfigDocument(self.config.parts[0].name, json.dumps(header).encode())
        path = c.router.put(f"{menu.XRAY_CONFIG_DIRECTORY}/{first.name}", first.content)
        path.chmod(0o600)
        c.original = replace(c.original, xray_configs=XrayConfigSet((first, c.part)))
        self.install(data)
        self.reopen()
        self.save()

        def lost(_request):
            raise ConnectionError("TEST_PRIVATE")
        self.answer = lost
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(path.read_bytes(), first.content)
        self.assertEqual(c.target.read_bytes(), c.part.content)
        self.assertEqual(self.controller.current.selected, self.first)
        self.assertEqual(c.journal.next_sequence(), 2)

    def test_reopen_after_controller_step_and_refuse_wrong_restore_proof(self):
        self.interrupt(stage="profile")
        self.assertEqual(self.controller.current.selected, self.second)
        self.controller.alter = lambda proof: replace(proof, direct=True)
        preview = self.apply.recovery.prepare()
        self.assertTrue(preview.profile_switch)
        self.assertEqual(self.apply.recovery.confirm(preview).state, "unconfirmed")
        self.assertFalse(self.case.journal.is_clear())
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.controller.calls, [True])

    def test_second_switch_back_from_new_confirmed_layout(self):
        self.save()
        preview = self.preview()
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.APPLIED)
        self.reopen()
        self.assertEqual(self.selection.assignment().selected, self.second)
        next_offer = self.selection.prepare(str(self.first))
        self.assertIsInstance(next_offer, SwitchPreview)
        self.assertIsNone(self.selection.save(next_offer))
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)
        self.assertEqual(self.controller.current.selected, self.first)
        self.assertEqual(self.case.journal.next_sequence(), 3)
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_public_mode_refused_at_selection_and_after_confirmation(self):
        path = self.case.target
        path.chmod(0o644)
        self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        path.chmod(0o600)
        self.save()
        preview = self.preview()
        path.chmod(0o640)
        self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.assertEqual(path.stat().st_mode & 0o777, 0o640)
        self.case.assert_original()

    def test_lost_management_stops_before_first_reverse_write(self):
        self.save()
        preview = self.preview()

        def lost(_request):
            self.controller.supported = False
        self.answer = lost
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.case.target.read_bytes(), preview.switch.candidate.parts[-1].content)
        self.assertEqual(self.controller.calls, [False])

    def test_late_controller_drift_never_reports_applied(self):
        self.save()
        preview = self.preview()
        initial = self.controller.current
        count = 0

        def count_proofs(proof):
            nonlocal count
            if proof.profile_id == self.second:
                count += 1
            return proof

        def change(_plan):
            if count >= 3:
                self.controller.current = initial
            return True
        self.controller.alter = count_proofs
        self.controller.supports = change
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertFalse(self.case.journal.is_clear())

    def test_reject_numeric_destination_with_forced_dual_stack(self):
        original = self.library.get_profile
        for address in ("192.0.2.20", "2001:db8::20"):
            def read(key):
                record = original(key)
                if key == self.second:
                    return replace(record, parameters=replace(record.parameters, server=address))
                return record
            with patch.object(self.library, "get_profile", side_effect=read):
                self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)
        self.case.assert_original()

    def test_observatory_scalar_refused(self):
        for section in ("burstObservatory", "observatory"):
            data = document()
            data[section] = {"subjectSelector": "old-"}
            self.install(data)
            self.reopen()
            self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)

    def test_lost_assets_prevent_automatic_reverse_write(self):
        self.save()
        preview = self.preview()

        def lost(_request):
            self.apply._verify_assets = lambda assets: False

        self.answer = lost
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.case.target.read_bytes(), preview.switch.candidate.parts[-1].content)
        self.assertEqual(self.controller.calls, [False])

    def test_missing_new_assignment_is_not_success(self):
        self.save()
        self.controller.drop_bindings = True
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.calls, [False, True])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.selection.assignment().selected, self.first)

    def test_controller_must_take_the_isolated_path(self):
        self.save()
        preview = self.preview()
        ipv4, ipv6 = preview.switch.target.paths
        probe = self.controller.probe
        isolated_paths = []

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            if isolated:
                isolated_paths.append(path)
                return replace(proof, completed=path == ipv4)
            return proof

        with patch.object(self.controller, "probe", side_effect=measure):
            self.assertEqual(self.apply.apply(preview), DraftJournalStatus.APPLIED)
        self.assertEqual(isolated_paths, [ipv4])
        self.assertEqual(self.controller.current.path, ipv4)
        self.assertNotEqual(self.controller.current.path, ipv6)

    def test_controller_takes_other_family_only_after_fresh_proof(self):
        data = document()
        data["routing"]["rules"][0] = {"domain": ["geosite:TEST_SITE"], "balancerTag": "main"}
        self.install(data)
        self.reopen()
        self.save()
        preview = self.preview()
        ipv4, ipv6 = preview.switch.target.paths
        probe = self.controller.probe
        isolated_paths = []

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            if isolated:
                isolated_paths.append(path)
                return replace(proof, path=ipv6)
            return proof

        with patch.object(self.controller, "probe", side_effect=measure):
            self.assertEqual(self.apply.apply(preview), DraftJournalStatus.APPLIED)
        self.assertEqual(isolated_paths, [ipv4, ipv6])
        self.assertEqual(self.controller.current.path, ipv6)

    def test_public_mode_after_backup_refused(self):
        self.save()
        preview = self.preview()
        save = self.case.storage.save

        def changed(*args, **kwargs):
            result = save(*args, **kwargs)
            self.case.target.chmod(0o644)
            return result

        with patch.object(self.case.storage, "save", side_effect=changed):
            self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.assertEqual(self.case.target.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.controller.calls, [])

    def test_recovery_without_controller_explained_in_both_layouts(self):
        from tests.test_cli_profile_library import SIZES, submit
        self.interrupt()
        sources = replace(self.case.sources, draft_apply=self.case.handler)
        for size in SIZES:
            a = menu.assemble_main_menu(sources)
            m = menu.InteractiveMenu(menu.MenuNavigator(a.menu), a.actions, a.header, a.exit_check)
            submit(m, 2)
            submit(m, 5)
            screen = m.render(*size, color=False)
            self.data.assert_private(screen)
            self.assertIn("Нужен контроллер", screen)
            self.assertNotIn("--apply-draft", screen)
            self.assertEqual(len(screen.splitlines()), size[1])
            self.assertTrue(all(len(line) < size[0] for line in screen.splitlines()))
        self.assertNotEqual(self.case.target.read_bytes(), self.case.part.content)
        self.assertEqual(self.controller.calls, [])

    def test_last_return_check_does_not_accept_target_again(self):
        self.save()
        self.answer = lambda request: None
        preview = self.preview()
        proofs = checks = 0

        def measure(proof):
            nonlocal proofs
            if proof.profile_id == self.first and self.controller.calls == [False, True]:
                proofs += 1
            return proof

        def drift(plan):
            nonlocal checks
            if proofs >= 2:
                checks += 1
                if checks == 2:
                    self.controller.select(plan, restore=False, path=plan.target.paths[0],
                                           expected=self.controller.current)
            return True

        self.controller.alter = measure
        self.controller.supports = drift
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertFalse(self.case.journal.is_clear())

    def test_read_only_recovery_explains_controller_requirement(self):
        from keenvpn.application.draft_recovery import InspectDraftRecoveryHandler
        self.interrupt()
        inspect = InspectDraftRecoveryHandler(self.case.store.lock_for_apply, self.case.journal)
        self.assertEqual(inspect.prepare().state, "profile_control")

    def require_ipv6_on_return(self):
        data = document()
        data["routing"]["rules"][0] = {"domain": ["geosite:TEST_SITE"], "balancerTag": "main"}
        self.install(data)
        self.reopen()
        self.fail_direct_original(lambda: True)

    def test_return_keeps_working_ipv6(self):
        self.require_ipv6_on_return()
        self.save()
        self.answer = lambda _request: None
        self.reopen(PosixDraftWatchdog())
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.current.path, "old-6")
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def test_interrupted_after_profile_returns_to_ipv6(self):
        self.require_ipv6_on_return()
        self.interrupt(stage="profile")
        self.assertEqual(self.controller.current.selected, self.second)
        preview = self.apply.recovery.prepare()
        self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.assertEqual(self.controller.current.path, "old-6")

    def test_partial_publication_does_not_move_original_ipv6(self):
        self.require_ipv6_on_return()
        self.interrupt()
        self.assertEqual(self.controller.current.path, "old-6")
        preview = self.apply.recovery.prepare()
        self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.assertEqual(self.controller.current.path, "old-6")

    def test_interrupted_second_switch_recovers_previous_layout(self):
        self.save()
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)
        before = self.case.target.read_bytes()
        self.reopen()
        offer = self.selection.prepare(str(self.third))
        self.assertIsInstance(offer, SwitchPreview)
        self.assertIsNone(self.selection.save(offer))
        self.interrupt(stage="profile", saved=True)
        self.assertEqual(self.controller.current.selected, self.third)
        preview = self.apply.recovery.prepare()
        self.assertTrue(getattr(preview, "profile_switch", False), preview)
        self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.reopen()
        self.assertEqual(self.selection.assignment().selected, self.second)
        self.assertEqual(self.case.target.read_bytes(), before)
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.assertEqual(self.case.journal.next_sequence(), 3)

    def test_failed_isolated_return_never_selects_unverified_path(self):
        self.save()
        self.answer = lambda request: None
        probe = self.controller.probe

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            return replace(proof, direct=True) if isolated and route.profile_id == self.first else proof

        self.controller.probe = measure
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.controller.calls, [False])
        self.assertFalse(self.case.journal.is_clear())

    def test_lost_asset_during_reverse_probe_stops_before_control(self):
        self.save()
        self.answer = lambda request: None
        probe = self.controller.probe

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            if isolated and route.profile_id == self.first:
                self.apply._verify_assets = lambda assets: False
            return proof

        self.controller.probe = measure
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.controller.calls, [False])
        self.assertFalse(self.case.journal.is_clear())

    def test_loss_of_previous_state_is_not_success(self):
        self.save()

        def lose(request):
            control = self.controller.file
            value = json.loads(control.read_bytes())
            value.pop("previous")
            control.write_text(json.dumps(value))
            return ConfirmAccess(request.operation_id)

        self.answer = lose
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.controller.calls, [False])
        self.assertFalse(self.case.journal.is_clear())

    def test_disconnect_during_final_readiness_blocks_forward_select(self):
        connected = True
        checks = 0
        self.save()

        class Disconnect:
            def run(self, apply, confirm):
                return apply(DraftAccessWindow(lambda: 1, lambda: connected, confirm))

        def lose_connection(plan):
            nonlocal connected, checks
            if (not self.controller.calls and self.case.target.read_bytes() == plan.candidate.parts[-1].content):
                checks += 1
                if checks == 2:
                    connected = False
            return True

        self.reopen(Disconnect())
        self.controller.supports = lose_connection
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertFalse(connected)
        self.assertNotIn(False, self.controller.calls)
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def test_late_asset_loss_in_target_probe_cannot_be_applied(self):
        self.save()
        count = 0

        def lose(proof):
            nonlocal count
            if proof.profile_id == self.second:
                count += 1
                if count == 3:
                    self.apply._verify_assets = lambda assets: False
            return proof

        self.controller.alter = lose
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(count, 3)
        self.assertFalse(self.case.journal.is_clear())

    def test_late_asset_loss_in_recovery_probe_cannot_be_restored(self):
        self.interrupt(stage="profile")
        preview = self.apply.recovery.prepare()
        count = 0

        def lose(proof):
            nonlocal count
            if proof.profile_id == self.first:
                count += 1
                if count == 3:
                    self.apply._verify_assets = lambda assets: False
            return proof

        self.controller.alter = lose
        self.assertEqual(self.apply.recovery.confirm(preview).state, "unconfirmed")
        self.assertEqual(count, 3)
        self.assertFalse(self.case.journal.is_clear())

    def test_legacy_assignment_still_readable_without_snapshot_contract(self):
        self.engine = SimpleNamespace(assignment=self.engine.assignment, plan=self.engine.plan)
        self.reopen()
        assembly = menu.assemble_main_menu(replace(self.case.sources, edit_profile=True))
        listing = assembly.actions["connections.list"]()
        active = next(row for row in listing.entries if str(self.first) in row.label)
        self.assertIn("Назначен в конфигурации", active.label)
        self.assertNotIn("connections.edit", assembly.actions)
        self.assertIn("connections.select_group", assembly.actions)

    def test_trusted_assignment_requires_explicit_baseline_and_fresh_control(self):
        data = document()
        for row in data["outbounds"][:2]:
            row.pop("future")
        self.install(data)
        source = SimpleNamespace(current_xray_config=lambda: self.config)
        reader = XrayProfileReader(source, self.engine)
        editor = ProfileEditHandler(self.library, reader)
        statuses = {item.profile_id: item for item in editor.inspect().items}
        self.assertEqual(statuses[self.first].state, Difference.UNVERIFIED)
        self.assertEqual(statuses[self.second].state, Difference.UNBOUND)
        preview = editor.prepare_transfer(statuses[self.first])
        self.layout = replace(self.layout, control_revision="changed")
        error = editor.confirm(preview, confirmed=True)
        self.assertEqual(error.code, "profile_revision_conflict")
        self.assertEqual(error.reason, "profile_control_changed")
        self.assertIn("управление", error.message)
        self.assertEqual(error.conflicts, ())
        self.assertEqual(self.library.snapshot(), self.snapshot)

    def test_separate_add_profile_cannot_invalidate_recovery(self):
        self._pending_addition("file")

    def test_separate_add_profile_after_activation_cannot_invalidate_recovery(self):
        self._pending_addition("profile")

    def _pending_addition(self, stage):
        from keenvpn.application.profile_library import ProfileLibraryHandler
        self.interrupt(stage=stage)
        separate = ProfileLibraryHandler(self.data.connect().profiles, self.data.factory)
        addition = separate.prepare(library.LINK)
        self.assertTrue(addition.succeeded)
        refused = separate.confirm(addition.data, confirmed=True)
        self.assertFalse(refused.succeeded)
        self.assertEqual(refused.error.code, "profile_recovery_pending")
        editor = ProfileEditHandler(self.data.connect().profiles, XrayProfileReader(None))
        item = next(row for row in editor.inspect().items if row.profile_id == self.first)
        change = editor.prepare_edit(item, "name", "Изменение")
        self.assertEqual(editor.confirm(change, confirmed=True).code, "profile_recovery_pending")
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.assert_session_frozen(discard=False)
        self.assert_session_frozen(discard=True)
        preview = self.apply.recovery.prepare()
        self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.data.save()

    def test_unhealthy_direct_path_blocks_before_publication(self):
        data = document()
        data["routing"]["rules"][0]["outboundTag"] = "old-6"
        data["routing"]["rules"][2] = {"network": "tcp,udp", "outboundTag": "old-4"}
        del data["routing"]["balancers"]
        self.install(data)
        self.layout = replace(self.layout, balancer=None)
        self.reopen()
        self.save()
        probe = self.controller.probe
        for failed_index in (0, 1):
            preview = self.preview()
            failed = preview.switch.target.paths[failed_index]

            def measure(route, challenge, *, isolated, path):
                proof = probe(route, challenge, isolated=isolated, path=path)
                return replace(proof, completed=False) if path == failed else proof

            with patch.object(self.controller, "probe", side_effect=measure):
                self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
            self.assertEqual(self.controller.calls, [])
            self.case.assert_original()
        preview = self.preview()
        ipv6 = preview.switch.target.paths[1]

        def lost_after_choice(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            return replace(proof, completed=False) if self.controller.calls and path == ipv6 else proof

        with patch.object(self.controller, "probe", side_effect=lost_after_choice):
            self.assertEqual(self.apply.apply(preview), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.calls, [False, True])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def disrupt_policy_read(self, when, change, *, local=False):
        current = self.case.files.current_fingerprint
        self.triggered = False
        armed = False

        def read(source):
            nonlocal armed
            result = current(source)
            if source is BaselineSource.KEENETIC_POLICIES and not self.triggered and when():
                armed = True
            if armed and not self.triggered and (not local or source is BaselineSource.XRAY_CONFIGS):
                self.triggered = True
                change()
            return result

        self.case.files.current_fingerprint = read

    def disrupt_staged_file(self, change, *, reverse, local=False):
        publish = self.case.files.write_draft_file
        staged = False
        count = 0

        def write(file, check):
            nonlocal staged
            staged = bool(self.controller.calls) == reverse
            try:
                return publish(file, check)
            finally:
                staged = False

        def last():
            nonlocal count
            if staged:
                count += 1
            # Обратная запись дважды читает политики при сверке состояния
            # и ещё раз при проверке под закреплёнными версиями.
            return count == (3 if reverse else 2)

        self.case.files.write_draft_file = write
        self.disrupt_policy_read(last, change, local=local)

    def lose_assets(self):
        self.apply._verify_assets = lambda assets: False

    def lose_control(self):
        self.controller.supported = False

    def reverse_file_conflict(self, change, *, local=False):
        self.save()
        preview = self.preview()
        self.answer = lambda request: None
        self.disrupt_staged_file(change, reverse=True, local=local)
        self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertTrue(self.triggered)
        self.assertEqual(self.controller.calls, [False])
        self.assertTrue(self.case.target.read_bytes() == preview.switch.candidate.parts[-1].content)

    def test_late_reverse_file_control_loss(self):
        self.reverse_file_conflict(self.lose_control)

    def test_late_reverse_file_asset_loss(self):
        self.reverse_file_conflict(self.lose_assets)

    def test_local_reverse_file_control_loss(self):
        self.reverse_file_conflict(self.lose_control, local=True)

    def test_local_reverse_file_asset_loss(self):
        self.reverse_file_conflict(self.lose_assets, local=True)

    def test_local_reverse_command_asset_loss(self):
        self.reverse_command_loss(local=True)

    def test_late_reverse_command_asset_loss(self):
        self.reverse_command_loss(local=False)

    def reverse_command_loss(self, *, local):
        self.save()
        self.answer = lambda request: None
        probe = self.controller.probe

        def measure(route, challenge, *, isolated, path):
            if isolated and route.profile_id == self.first:
                self.disrupt_policy_read(lambda: True, self.lose_assets, local=local)
            return probe(route, challenge, isolated=isolated, path=path)

        self.controller.probe = measure
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertTrue(self.triggered)
        self.assertEqual(self.controller.calls, [False])

    def late_result(self, mode, change, *, local=False):
        if mode == "resume":
            self.interrupt(stage="profile")
            preview = self.apply.recovery.prepare()
        else:
            self.save()
            preview = self.preview()
            if mode == "cancel":
                self.answer = lambda request: None
        count = 0

        def measure(proof):
            nonlocal count
            if (mode == "apply" and proof.profile_id == self.second
                    or mode != "apply" and self.controller.calls and self.controller.calls[-1]):
                count += 1
                if count == (2 if mode == "cancel" else 3):
                    self.disrupt_policy_read(lambda: True, change, local=local)
            return proof

        self.controller.alter = measure
        if mode == "resume":
            self.assertEqual(self.apply.recovery.confirm(preview).state, "unconfirmed")
        else:
            self.assertEqual(self.apply.apply(preview), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertTrue(self.triggered)
        self.assertFalse(self.case.journal.is_clear())

    def change_family(self):
        state = self.controller.current
        data = json.loads(self.controller.file.read_bytes())
        data["path"] = next(path for path in state.configured.paths if path != state.path)
        self.controller.file.write_text(json.dumps(data))

    def test_final_local_read_apply_family_changed(self):
        self.late_result("apply", self.change_family, local=True)

    def test_final_local_read_cancel_family_changed(self):
        self.late_result("cancel", self.change_family, local=True)

    def test_final_local_read_resume_profile_changed(self):
        def changed():
            self.controller.current = replace(self.controller.current, selected=self.third)
        self.late_result("resume", changed, local=True)

    def test_final_remote_read_apply_family_changed(self):
        self.late_result("apply", self.change_family)

    def test_final_remote_read_apply_profile_changed(self):
        def changed():
            self.controller.current = replace(self.controller.current, selected=self.third)
        self.late_result("apply", changed)

    def test_final_remote_read_cancel_family_changed(self):
        self.late_result("cancel", self.change_family)

    def test_final_remote_read_resume_family_changed(self):
        self.late_result("resume", self.change_family)

    def test_final_remote_apply_asset_loss(self):
        self.late_result("apply", self.lose_assets)

    def test_final_remote_resume_asset_loss(self):
        self.late_result("resume", self.lose_assets)

    def test_final_remote_cancel_asset_loss(self):
        self.late_result("cancel", self.lose_assets)

    def forward_loss(self, change, *, publication, local=False):
        self.save()
        preview = self.preview()
        if publication:
            self.disrupt_staged_file(change, reverse=False, local=local)
        else:
            self.disrupt_policy_read(lambda: self.case.target.read_bytes() != self.case.part.content,
                                     change, local=local)
        result = self.apply.apply(preview)
        self.assertTrue(self.triggered)
        self.assertNotIn(False, self.controller.calls)
        if publication:
            self.assertEqual(result, DraftJournalStatus.REJECTED)
            self.assertEqual(self.case.target.read_bytes(), self.case.part.content)
        else:
            self.assertEqual(result, DraftJournalStatus.RECOVERY_REQUIRED)

    def test_local_forward_file_control_loss(self):
        self.forward_loss(self.lose_control, publication=True, local=True)

    def test_local_forward_file_asset_loss(self):
        self.forward_loss(self.lose_assets, publication=True, local=True)

    def test_local_forward_command_control_loss(self):
        self.forward_loss(self.lose_control, publication=False, local=True)

    def test_local_forward_command_asset_loss(self):
        self.forward_loss(self.lose_assets, publication=False, local=True)

    def test_local_forward_command_asset_loss_during_permissions(self):
        self.forward_loss(self.lose_assets_during_permissions, publication=False, local=True)

    def test_late_forward_file_control_loss(self):
        self.forward_loss(self.lose_control, publication=True)

    def test_late_forward_file_asset_loss(self):
        self.forward_loss(self.lose_assets, publication=True)

    def test_late_forward_command_control_loss(self):
        self.forward_loss(self.lose_control, publication=False)

    def test_late_forward_command_asset_loss(self):
        self.forward_loss(self.lose_assets, publication=False)

    def test_invalid_managed_area_after_backup(self):
        self.save()
        preview = self.preview()
        save = self.case.storage.save

        def changed(*args, **kwargs):
            result = save(*args, **kwargs)
            self.layout = replace(self.layout, rules=(1,), balancer=None)
            return result

        with patch.object(self.case.storage, "save", side_effect=changed):
            self.assertIsInstance(self.apply.apply(preview), ErrorDetail)
        self.assertIsNone(self.selection.assignment())
        self.assertEqual(self.controller.calls, [])
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def test_invalid_managed_area_for_new_revision(self):
        self.save()
        preview = self.preview()
        original = self.engine._layout

        def changed(revision):
            layout = original(revision)
            if revision == preview.switch.target.revision and layout:
                return replace(layout, balancer="different")
            return layout

        with patch.object(self.engine, "_layout", side_effect=changed):
            self.assertEqual(self.apply.apply(preview), DraftJournalStatus.COMPENSATED)
        self.assertEqual(self.controller.calls, [False, True])

    def move_after_copy(self, *, working):
        save = self.case.storage.save
        probe = self.controller.probe
        checked = []

        def changed(*args, **kwargs):
            result = save(*args, **kwargs)
            self.controller.current = replace(self.controller.current, path="old-6")
            return result

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            if path == "old-6" and not self.controller.calls:
                checked.append(path)
                return replace(proof, completed=working)
            return proof

        self.controller.probe = measure
        self.case.storage.save = changed
        self.save()
        result = self.apply.apply(self.preview())
        self.assertTrue(checked)
        if working:
            self.assertEqual(result, DraftJournalStatus.APPLIED)
            self.assertEqual(self.controller.current.previous[1], "old-6")
        else:
            self.assertNotEqual(result, DraftJournalStatus.APPLIED)
            self.assertEqual(self.controller.calls, [])
            self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def test_recheck_new_working_family_after_backup(self):
        self.move_after_copy(working=True)

    def test_reject_failed_family_after_backup(self):
        self.move_after_copy(working=False)

    def test_previous_path_must_be_the_checked_path(self):
        self.save()
        select = self.controller.select

        def wrong(plan, *, restore, path, expected):
            result = select(plan, restore=restore, path=path, expected=expected)
            if not restore:
                data = json.loads(self.controller.file.read_bytes())
                data["previous"]["path"] = "old-6"
                self.controller.file.write_text(json.dumps(data))
            return result

        self.controller.select = wrong
        self.assertNotEqual(self.apply.apply(self.preview()), DraftJournalStatus.APPLIED)

    def test_concurrent_addition_during_selection_blocks_stale_draft(self):
        offer = self.selection.prepare(str(self.second))
        self.disrupt_policy_read(lambda: True, self.data.save)
        self.assertIsNotNone(self.selection.save(offer))
        self.assertTrue(self.triggered)
        self.assertIsNone(self.case.store.read_draft())

    def test_addition_cannot_enter_checked_draft_publication(self):
        offer = self.selection.prepare(str(self.second))
        errors = []
        current = self.case.files.current_fingerprint

        def compete(source):
            if source is BaselineSource.KEENETIC_POLICIES and (self.data.data / DRAFT_DIRECTORY).exists():
                errors.append(self.data.refused(self.data.prepare()).code)
            return current(source)

        self.case.files.current_fingerprint = compete
        self.assertIsNone(self.selection.save(offer))
        self.assertEqual(errors, ["profile_library_busy"])
        self.assertEqual(self.library.snapshot(), self.snapshot)
        self.assertIsNotNone(self.case.store.read_draft())

    def test_replacing_switch_candidate_drops_only_switch_marker(self):
        from keenvpn.application.draft_update import UpdateDraft, UpdateDraftHandler
        from keenvpn.domain.manager_metadata import UnknownFields
        self.save()
        store = self.case.store
        stored = store.read_draft()
        extra = UnknownFields({**stored.session.extra.export(), "other": {"flag": True}})
        revision = store.replace_draft(replace(stored.session, extra=extra), stored.revision)
        original = stored.session.candidate.original
        first, last = original.xray_configs.parts
        formatted = ConfigDocument(last.name, last.content + b"\n")
        candidate = replace(original, xray_configs=XrayConfigSet((first, formatted)))
        result = UpdateDraftHandler(store).execute(UpdateDraft(
            draft_id=stored.session.draft_id, expected_revision=draft_revision_token(revision), candidate=candidate,
        ))
        self.assertTrue(result.succeeded, result.error)
        self.assertEqual(store.read_draft().session.extra.export(), {"other": {"flag": True}})

    def test_nested_prefix_cannot_expand_either_observatory(self):
        for section in ("observatory", "burstObservatory"):
            data = document()
            data["routing"]["rules"][0]["outboundTag"] = "old-4"
            data["routing"]["rules"][2] = {"network": "tcp,udp", "outboundTag": "old-6"}
            del data["routing"]["balancers"]
            data.pop("burstObservatory")
            data[section] = {"subjectSelector": ["old-4"]}
            for tag, family in (("next", 4), ("next-6", 6)):
                item = outbound(tag, family)
                item["settings"]["servers"][0].update(address="new.example", password="new+fixture")
                data["outbounds"].append(item)
            self.install(data)
            assignments = ((self.first, ("old-4", "old-6")), (self.second, ("next", "next-6")), (self.third, ()))
            self.layout = replace(self.layout, balancer=None,
                                  bindings=replace(self.layout.bindings, assignments=assignments))
            self.reopen()
            with self.subTest(section=section):
                self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)
                self.case.assert_original()

    def test_least_load_costs_cannot_silently_lose_their_targets(self):
        for match in ("old-6", "old-", "^old-.*$", "kv-"):
            data = document()
            data["routing"]["balancers"][0]["strategy"] = {
                "type": "leastLoad", "settings": {"costs": [{"match": match, "value": 2}]},
            }
            self.install(data)
            self.reopen()
            with self.subTest(pattern=match):
                self.assertIsInstance(self.selection.prepare(str(self.second)), SwitchIssue)
                self.case.assert_original()

    def test_switch_accepts_only_after_rendering_options_wide(self):
        self.confirm_after_scroll((123, 31))

    def test_switch_accepts_only_after_rendering_options_compact(self):
        self.confirm_after_scroll((70, 26))

    def confirm_after_scroll(self, size):
        from tests.test_cli_profile_library import submit
        from keenvpn.interfaces.cli.sections import draft
        self.save()
        a = menu.assemble_main_menu(self.case.sources)
        m = menu.InteractiveMenu(menu.MenuNavigator(a.menu), a.actions, a.header, a.exit_check)
        submit(m, 7)
        diff = draft.present_draft_diff
        with patch.object(draft, "present_draft_diff", side_effect=lambda changes: diff(changes) * 10):
            submit(m, 3)
        first = m.render(*size, color=False)
        self.assertNotIn("2. Переключить", first)
        submit(m, 2)
        self.assertEqual(self.controller.calls, [])
        for label in (str(self.first), str(self.second), "Возможен обрыв"):
            self.assertIn(label, first)
        for _ in range(100):
            m.key("page_down")
            last = m.render(*size, color=False)
            if "2. Переключить" in last:
                break
        self.assertIn("2. Переключить", last)
        submit(m, 2)
        self.assertEqual(self.controller.calls, [False])
        self.assertIn("Профиль переключён", m.render(*size, color=False))

    def test_management_loss_explained_before_and_after_confirmation(self):
        self.save()
        self.reopen(PosixDraftWatchdog())
        preview = self.preview()
        self.controller.current = replace(self.controller.current, protected=False)
        self.assertEqual(self.apply.apply(preview).code, "profile_switch_control")
        output = self.case.flow("7\n3\n")
        self.assertIn("profile_switch_control", output)
        self.assertNotIn("draft_revision_conflict", output)
        self.case.assert_original()

    def test_library_and_binding_changes_have_separate_reasons(self):
        self.save()
        layout = self.layout
        self.layout = replace(layout, rules=(1,))
        self.assertIn("profile_switch_bindings", self.case.flow("7\n3\n"))
        self.layout = layout
        self.data.save()
        self.assertIn("profile_switch_library", self.case.flow("7\n3\n"))
        self.case.assert_original()

    def test_manual_xray_edit_during_final_policy_read_cancels_draft(self):
        offer = self.selection.prepare(str(self.second))
        edited = self.case.target.read_bytes() + b"\n"
        reads = iter((False, True))
        self.disrupt_policy_read(lambda: next(reads, False), lambda: self.case.target.write_bytes(edited))
        self.assertIsNotNone(self.selection.save(offer))
        self.assertTrue(self.triggered)
        self.assertIsNone(self.case.store.read_draft())
        self.assertEqual(self.case.target.read_bytes(), edited)

    def test_family_change_inside_select_does_not_activate_target(self):
        self.save()
        select = self.controller.select
        moved = []

        def move(plan, *, restore, **kwargs):
            if not restore:
                moved.append(True)
                self.controller.current = replace(self.controller.current, path="old-6")
            return select(plan, restore=restore, **kwargs)

        self.controller.select = move
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.COMPENSATED)
        self.assertEqual(moved, [True])
        self.assertNotIn(False, self.controller.calls)
        self.assertEqual(self.controller.current.selected, self.first)
        self.assertEqual(self.controller.current.path, "old-6")
        self.assertEqual(self.case.target.read_bytes(), self.case.part.content)

    def fail_direct_original(self, when):
        self.controller.current = replace(self.controller.current, path="old-6")
        probe = self.controller.probe

        def measure(route, challenge, *, isolated, path):
            proof = probe(route, challenge, isolated=isolated, path=path)
            if path == "old-4" and when():
                return replace(proof, completed=False)
            return proof

        self.controller.probe = measure

    def test_direct_original_required_before_savepoint(self):
        self.fail_direct_original(lambda: True)
        self.save()
        self.assertIsInstance(self.apply.apply(self.preview()), ErrorDetail)
        self.assertEqual(self.controller.calls, [])
        self.case.assert_original()

    def test_direct_original_required_when_controller_returns(self):
        self.fail_direct_original(lambda: self.controller.calls == [False, True])
        self.save()
        self.answer = lambda request: None
        self.assertEqual(self.apply.apply(self.preview()), DraftJournalStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.controller.calls, [False, True])
        self.assertFalse(self.case.journal.is_clear())

    def test_direct_original_required_for_interrupted_return(self):
        self.fail_direct_original(lambda: self.controller.current.selected == self.second)
        self.interrupt(stage="profile")
        preview = self.apply.recovery.prepare()
        self.assertNotEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.assertEqual(self.controller.calls, [])
        self.assertFalse(self.case.journal.is_clear())

    def assert_session_frozen(self, *, discard):
        from keenvpn.application.draft_session import DiscardDraft, DiscardDraftHandler
        from keenvpn.application.draft_update import UpdateDraft, UpdateDraftHandler
        store = self.case.store
        stored = store.read_draft()
        args = dict(draft_id=stored.session.draft_id, expected_revision=draft_revision_token(stored.revision))
        if discard:
            result = DiscardDraftHandler(store).execute(DiscardDraft(**args))
        else:
            original = stored.session.candidate.original
            result = UpdateDraftHandler(store).execute(UpdateDraft(**args, candidate=original))
        self.assertFalse(result.succeeded)
        self.assertEqual(result.error.reason, "read_only")
        self.assertEqual(store.read_draft().revision, stored.revision)
        return args

    def guard_interrupted_draft(self, *, discard):
        from keenvpn.application.draft_session import DiscardDraft, DiscardDraftHandler
        self.interrupt(stage="profile")
        args = self.assert_session_frozen(discard=discard)
        self.reopen()
        preview = self.apply.recovery.prepare()
        self.assertEqual(self.apply.recovery.confirm(preview).state, "restored")
        self.assertTrue(DiscardDraftHandler(self.case.store).execute(DiscardDraft(**args)).succeeded)

    def test_interrupted_switch_protects_session_against_discard(self):
        self.guard_interrupted_draft(discard=True)

    def test_interrupted_switch_protects_session_against_update(self):
        self.guard_interrupted_draft(discard=False)

    def test_switch_edit_needs_confirmed_journal_under_lock(self):
        from keenvpn.application.ports import DraftSessionStoreError, DraftStoreFailure
        self.save()
        store = self.case.store
        stored = store.read_draft()
        reopened = menu.DraftSessionFiles(str(self.directory))
        with self.assertRaises(DraftSessionStoreError) as refused:
            reopened.remove_draft(stored.revision)
        self.assertEqual(refused.exception.reason, "read_only")
        locks = []

        def unavailable():
            with self.assertRaises(DraftSessionStoreError) as busy:
                with reopened.lock_for_apply():
                    self.fail("Проверка идёт без блокировки сессии")
            locks.append(busy.exception.failure)
            raise OSError("TEST_JOURNAL")

        with patch.object(self.case.journal, "is_clear", side_effect=unavailable):
            with self.assertRaises(DraftSessionStoreError) as refused:
                store.remove_draft(stored.revision)
            self.assertEqual(refused.exception.reason, "read_only")
        self.assertEqual(locks, [DraftStoreFailure.BUSY])
        self.assertEqual(store.read_draft().revision, stored.revision)

    def test_switch_refuses_different_session_journal(self):
        c = self.case
        root = c.router.root.stat()
        c.journal = menu.DraftJournalFiles(str(c.router.root / "other"), parent_identity=(root.st_dev, root.st_ino))
        self.reopen()
        self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.CONTROL)
        self.assertIsNone(c.store.read_draft())

    def test_reverse_file_sibling_edit_during_last_asset_check(self):
        sibling = self.case.target.parent / self.config.parts[0].name
        edited = sibling.read_bytes() + b"\n"
        verify = self.apply._verify_assets

        def edit_once(assets):
            self.apply._verify_assets = verify
            sibling.write_bytes(edited)
            return verify(assets)

        def arm():
            self.apply._verify_assets = edit_once

        self.reverse_file_conflict(arm, local=True)
        self.assertEqual(sibling.read_bytes(), edited)

    def test_final_local_apply_asset_loss(self):
        self.late_result("apply", self.lose_assets, local=True)

    def test_final_local_cancel_asset_loss(self):
        self.late_result("cancel", self.lose_assets, local=True)

    def test_final_local_resume_asset_loss(self):
        self.late_result("resume", self.lose_assets, local=True)

    def lose_assets_during_permissions(self):
        check = self.case.files.profile_files_private

        def lose(*args):
            result = check(*args)
            self.lose_assets()
            return result

        self.case.files.profile_files_private = lose

    def test_final_permissions_apply_asset_loss(self):
        self.late_result("apply", self.lose_assets_during_permissions, local=True)

    def test_final_permissions_cancel_asset_loss(self):
        self.late_result("cancel", self.lose_assets_during_permissions, local=True)

    def test_final_permissions_resume_asset_loss(self):
        self.late_result("resume", self.lose_assets_during_permissions, local=True)

    def during_session_read(self, change):
        read = self.case.store._read

        def disrupt(directory):
            self.case.store._read = read
            stored = read(directory)
            change()
            return stored

        self.case.store._read = disrupt

    def test_reverse_file_control_loss_during_session_read(self):
        self.reverse_file_conflict(lambda: self.during_session_read(self.lose_control), local=True)

    def test_reverse_file_session_replaced_while_reading_assets(self):
        path = self.directory / menu.DRAFT_FILE_NAME
        verify = self.apply._verify_assets

        def replace_once(assets):
            self.apply._verify_assets = verify
            path.write_bytes(b"{}")
            return verify(assets)

        def arm():
            self.apply._verify_assets = replace_once

        self.reverse_file_conflict(arm, local=True)
        self.assertEqual(path.read_bytes(), b"{}")

    def test_final_session_cancel_family_changed(self):
        self.late_result("cancel", lambda: self.during_session_read(self.change_family), local=True)

    def test_final_session_resume_family_changed(self):
        self.late_result("resume", lambda: self.during_session_read(self.change_family), local=True)

    def test_final_library_read_can_lose_control(self):
        snapshot = self.library.snapshot

        def arm():
            def changed():
                result = snapshot()
                self.lose_control()
                return result
            self.library.snapshot = changed

        self.late_result("apply", arm, local=True)

    def remove_first_asset_during_second(self):
        from keenvpn.adapters.geodata_files import XRAY_ASSET_DIRECTORY
        source = self.case.router.sources.candidate_assets
        read = source.read_asset
        self.removed = False
        previous = None

        def disrupt(name, limit):
            nonlocal previous
            content = read(name, limit)
            if previous is not None and previous.name != name:
                source.read_asset = read
                previous.unlink()
                self.removed = True
            previous = self.case.router.root / XRAY_ASSET_DIRECTORY.lstrip("/") / name
            return content

        source.read_asset = disrupt

    def test_final_pair_apply_loses_first_asset(self):
        self.late_result("apply", self.remove_first_asset_during_second, local=True)
        self.assertTrue(self.removed)

    def test_final_pair_cancel_loses_first_asset(self):
        self.late_result("cancel", self.remove_first_asset_during_second, local=True)
        self.assertTrue(self.removed)

    def test_final_pair_resume_loses_first_asset(self):
        self.late_result("resume", self.remove_first_asset_during_second, local=True)
        self.assertTrue(self.removed)

    def test_final_asset_disappears_during_library_read(self):
        from keenvpn.adapters.geodata_files import XRAY_ASSET_DIRECTORY
        snapshot = self.library.snapshot
        path = self.case.router.root / XRAY_ASSET_DIRECTORY.lstrip("/") / next(iter(menu.fixture.DATA))

        def arm():
            def changed():
                self.library.snapshot = snapshot
                result = snapshot()
                path.unlink()
                return result
            self.library.snapshot = changed

        self.late_result("apply", arm, local=True)
        self.assertFalse(path.exists())

    def test_final_profile_replaced_after_read(self):
        path = self.data.directory / f"{self.third}.json"
        snapshot = self.library.snapshot

        def arm():
            def changed():
                self.library.snapshot = snapshot
                result = snapshot()
                other = path.with_suffix(".other")
                other.write_bytes(path.read_bytes())
                other.chmod(0o600)
                other.replace(path)
                return result
            self.library.snapshot = changed

        self.late_result("apply", arm, local=True)

    def test_missing_asset_guard_refuses_switch(self):
        from keenvpn.application.ports import RouterReadError
        source = self.case.router.sources.candidate_assets
        for names in ((), ("../other",), ("missing.dat",)):
            with self.assertRaises(RouterReadError):
                source.asset_guard(names)
        with patch.object(source, "asset_guard", None):
            self.assertEqual(self.selection.prepare(str(self.second)), SwitchIssue.CONTROL)
        self.assertIsNone(self.case.store.read_draft())

    def test_forward_file_control_loss_during_session_read(self):
        self.forward_loss(lambda: self.during_session_read(self.lose_control), publication=True, local=True)

    def test_forward_command_asset_loss_during_session_read(self):
        self.forward_loss(lambda: self.during_session_read(self.lose_assets), publication=False, local=True)

    def test_forward_file_control_loss_during_version_check(self):
        guard = self.case.files.profile_source_guard

        def capture():
            unchanged = guard()

            def check():
                result = unchanged()
                if self.triggered:
                    self.lose_control()
                return result

            return check

        self.case.files.profile_source_guard = capture
        self.forward_loss(lambda: None, publication=True, local=True)
