"""Локальные источники, контроль байтов, прерывания и повторный вход без роутера."""

from copy import deepcopy
from dataclasses import replace
import errno
import json
from pathlib import Path
import sys
from unittest.mock import patch
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters import profile_library_files as files
from keenvpn.adapters.xray_configs import xray_config_from_files
from keenvpn.adapters.xray_profile_reader import XrayProfileReader
from keenvpn.application.contract import ErrorDetail
from keenvpn.application.profile_edit import Direction, EditIssue, EditPreview, ProfileEditHandler, Reconciliation
from keenvpn.application.profile_reconciliation import Difference
from tests.test_profile_library import LibraryFixture, LINK, PRIVATE
from tests.test_profile_switch import document
from tests.test_router_manager_files import read_only


class Source:
    def __init__(self):
        self.data = document()
        for row in self.data["outbounds"][:2]:
            row.pop("future")
        self.indent = None
        self.calls = 0

    def current_xray_config(self):
        self.calls += 1
        return xray_config_from_files({"outbounds.json": json.dumps(self.data, indent=self.indent).encode()})


class EditFixture(LibraryFixture):
    def setUp(self):
        super().setUp()
        self.source = Source()
        self.rows = self.source.data["outbounds"]
        self.reopen()

    def reopen(self):
        self.editor = ProfileEditHandler(self.connect().profiles, XrayProfileReader(self.source))

    def inspect(self):
        with read_only():
            report = self.editor.inspect()
        self.assertIsInstance(report, Reconciliation, report)
        self.assert_private(report)
        return report.items

    def review(self, preview, *, accept=True):
        self.assertIsInstance(preview, EditPreview, preview)
        self.assert_private(preview)
        before = deepcopy(self.source.data)
        result = self.editor.confirm(preview, confirmed=accept)
        self.assertEqual(before, self.source.data)
        self.assert_private(result)
        return result

    def imported(self):
        status, other = self.inspect()
        self.assertEqual(status.state, Difference.NEW)
        self.assertEqual(status.partners, (2,))
        preview = self.editor.prepare_transfer(status, partner=2)
        self.assertFalse(self.directory.exists())
        self.assertIsNone(self.review(preview))
        self.reopen()
        self.assertEqual(self.inspect()[0].state, Difference.SAME)
        return preview.target

    def change_xray(self, **fields):
        for row in self.rows[:2]:
            row["settings"]["servers"][0].update(fields)

    def edit(self, field, value):
        status, = self.inspect()
        offer = self.editor.prepare_edit(status, field, value)
        self.assertIsNone(self.review(offer))
        self.reopen()


class EditTests(EditFixture):
    def test_all_fields_rename_uuid_and_binding(self):
        uid = self.imported()
        self.edit("name", "Новое имя")
        self.assertEqual(self.library.get_profile(uid).identity.name, "Новое имя")
        self.assertEqual(self.inspect()[0].state, Difference.SAME)
        changes = {"server": "other.example", "port": "8443", "host": "alias.example", "sni": "tls.example",
                   "fingerprint": "firefox", "path": "/another", "password": "new-credential"}
        for field, value in changes.items():
            self.edit(field, value)
        item, = self.inspect()
        self.assertEqual(set(item.local), set(changes))
        self.assertEqual((item.profile_id, item.numbers, item.state), (uid, (1, 2), Difference.LOCAL))
        profile = self.library.get_profile(uid)
        self.assertEqual(profile.parameters.password.reveal(), changes["password"])
        self.assertEqual(profile.parameters.port, 8443)
        self.assertNotIn(changes["password"], repr(item))
        self.assertEqual({p.stat().st_mode & 0o777 for p in self.directory.iterdir()}, {0o600})

    def test_unbound_no_filename_or_name_match(self):
        uid = UUID(self.save().stem)
        self.edit_unbound(uid)
        self.assertEqual(self.library.get_profile(uid).identity.name, "old-4")
        items = self.inspect()
        self.assertEqual(items[0].state, Difference.UNBOUND)
        self.assertEqual(items[1].state, Difference.NEW)
        self.assertIsNone(self.editor.prepare_recovery())

    def edit_unbound(self, uid):
        item = next(row for row in self.inspect() if row.profile_id == uid)
        self.assertIsNone(self.review(self.editor.prepare_edit(item, "name", "old-4")))

    def test_invalid_input_no_write(self):
        path = self.save()
        before = path.read_bytes()
        for field, value in (("port", "0"), ("port", "65536"), ("server", "bad/host"), ("name", " "),
                             ("name", "x" * 257), ("security", "off"), ("host", "\r"), ("password", "")):
            self.assertEqual(self.editor.prepare_edit(self.inspect()[0], field, value), EditIssue.INVALID)
        self.assertEqual(path.read_bytes(), before)

    def test_three_way_copy_and_update(self):
        uid = self.imported()
        self.edit("port", "1234")
        self.change_xray(password="changed-password")
        status, = self.inspect()
        self.assertEqual((status.state, status.local, status.remote), (Difference.BOTH, ("port",), ("password",)))
        preview = self.editor.prepare_transfer(status, keep_both=True)
        self.assertNotIn("changed-password", repr(preview))
        self.assertEqual(set(preview.fields), {"port", "password"})
        self.assertNotEqual(preview.copy, uid)
        self.assertIsNone(self.review(preview))
        self.assertEqual(self.library.get_profile(uid).parameters.password.reveal(), "changed-password")
        self.assertEqual(self.library.get_profile(uid).parameters.port, 443)
        self.assertEqual(self.library.get_profile(preview.copy).parameters.port, 1234)
        self.assertEqual({p.profile_id: p.state for p in self.inspect()},
                         {uid: Difference.SAME, preview.copy: Difference.UNBOUND})

    def test_refuse_cancel_no_answer_repeat_and_one_shot(self):
        first = self.editor.prepare_transfer(self.inspect()[0])
        self.assertEqual(self.review(first, accept=False), EditIssue.DENIED)
        self.assertEqual(self.review(first), EditIssue.STALE)
        uid = self.imported()
        snapshot = self.library.snapshot()
        self.change_xray(password="other")
        for decision in ("cancel", "abandon", "refuse", "wrong"):
            status, = self.inspect()
            self.assertEqual(status.state, Difference.REMOTE)
            preview = self.editor.prepare_transfer(status)
            self.assertEqual(preview.fields, ("password",))
            if decision == "cancel":
                self.editor.cancel()
            elif decision == "refuse":
                self.assertEqual(self.review(preview, accept=False), EditIssue.DENIED)
            elif decision == "wrong":
                self.assertEqual(self.review(replace(preview, direction=Direction.EDIT)), EditIssue.STALE)
            self.reopen()
            self.assertEqual(snapshot, self.library.snapshot())
        preview = self.editor.prepare_transfer(self.inspect()[0])
        self.assertEqual(preview.target, uid)
        self.assertIsNone(self.review(preview))
        self.assertEqual(self.review(preview), EditIssue.STALE)
        self.change_xray(port=8443)
        self.assertEqual(self.inspect()[0].remote, ("port",))

    def test_semantic_changes_and_revision_after_preview(self):
        self.imported()
        self.source.indent = 4
        self.rows[:2] = self.rows[1::-1]
        self.assertEqual(self.inspect()[0].state, Difference.SAME)
        routing = self.source.data["routing"]
        routing["rules"][0]["domain"] = ["example.org"]
        routing["balancers"][0]["selector"] = ["old-6"]
        status, = self.inspect()
        self.assertTrue(status.rules_changed and status.group_changed)
        self.assertEqual(status.state, Difference.SAME)
        preview = self.editor.prepare_edit(status, "name", "Другой")
        before = self.library.snapshot()
        self.source.indent = None
        self.assertEqual(self.review(preview).code, "profile_revision_conflict")
        self.assertEqual(before, self.library.snapshot())

    def test_loss_rename_duplicate_unknown_and_divergent_paths(self):
        self.imported()
        original = deepcopy(self.rows)
        for mutate, issue in (
            (lambda: self.rows.pop(0), Difference.LOST),
            (lambda: self.rows[0].update(tag="old-40"), Difference.LOST),
            (lambda: self.rows[0].update(tag="old-6"), Difference.AMBIGUOUS),
            (lambda: self.rows[0]["settings"].update(future=True), Difference.UNSUPPORTED),
            (lambda: self.rows[0]["settings"]["servers"][0].update(port=1234), Difference.AMBIGUOUS),
        ):
            with self.subTest(issue=issue):
                self.rows[:] = deepcopy(original)
                mutate()
                items = self.inspect()
                self.assertEqual(items[0].state, issue)
                for item in items:
                    self.assertEqual(self.editor.prepare_edit(item, "port", "99"), EditIssue.DENIED)
                    self.assertEqual(self.editor.prepare_transfer(item), EditIssue.DENIED)

    def test_source_failure_and_changed_data(self):
        self.imported()
        with patch.object(self.source, "current_xray_config", side_effect=OSError(PRIVATE[0])):
            self.assertEqual(self.inspect()[0].state, Difference.UNAVAILABLE)
        preview = self.editor.prepare_edit(self.inspect()[0], "port", "445")
        self.data.rename(self.data.with_suffix(".old"))
        self.assertIsInstance(self.review(preview), ErrorDetail)
        self.assertFalse(self.data.exists())

    def test_interrupted_copy_rollback_and_no_partial_checkpoint(self):
        uid = self.imported()
        original = self.library.snapshot()
        self.change_xray(port=444)
        preview = self.editor.prepare_transfer(self.inspect()[0], keep_both=True)
        publish = files._ProfileFile._publish

        def interrupt(file, *args):
            publish(file, *args)
            if file.file_name == f"{uid}.json":
                raise KeyboardInterrupt

        with patch.object(files._ProfileFile, "_publish", interrupt), self.assertRaises(KeyboardInterrupt):
            self.review(preview)
        self.reopen()
        self.assertEqual(self.editor.inspect().code, "profile_edit_pending")
        self.assertEqual(self.handler.prepare(LINK).error.code, "profile_edit_pending")
        recovery = self.editor.prepare_recovery()
        self.assertEqual(recovery.copy, preview.copy)
        self.assertIsNone(self.review(recovery))
        self.assertEqual(self.library.snapshot(), original)
        self.assertEqual(self.inspect()[0].state, Difference.REMOTE)

    def test_compensation_no_space_concurrent_writer_and_late_source_change(self):
        uid = self.imported()
        self.change_xray(port=1234)
        path = self.directory / f"{uid}.json"
        original = path.read_bytes()
        publish = files._ProfileFile._publish
        for mode in ("space", "race", "late"):
            preview = self.editor.prepare_transfer(self.inspect()[0])

            def fail(file, *args):
                if file.file_name == path.name and not file.published:
                    if mode == "space":
                        raise OSError(errno.ENOSPC, PRIVATE[0])
                    if mode == "race":
                        self.source.indent = 3
                    elif mode == "late":
                        publish(file, *args)
                        self.source.indent = 2
                        return
                publish(file, *args)

            with patch.object(files._ProfileFile, "_publish", fail):
                error = self.review(preview)
            self.assertIsInstance(error, ErrorDetail)
            self.assertEqual(path.read_bytes(), original)
            self.assertIsNone(self.editor.prepare_recovery())
        preview = self.editor.prepare_transfer(self.inspect()[0])
        other = self.save()
        self.assertEqual(self.review(preview).code, "profile_revision_conflict")
        self.assertTrue(other.is_file())
        self.assertEqual(original, path.read_bytes())

    def test_single_path_new_group_member_and_other_profiles(self):
        self.rows.pop(1)
        self.rows[0]["settings"]["servers"][0]["address"] = "192.0.2.5"
        candidate, = self.inspect()
        preview = self.editor.prepare_transfer(candidate)
        self.assertIsNone(self.review(preview))
        original = self.library.snapshot()
        self.rows.append(deepcopy(self.rows[0]))
        self.rows[-1]["tag"] = "old-extra"
        status, fresh = self.inspect()
        self.assertEqual(status.state, Difference.SAME)
        self.assertTrue(status.group_changed)
        self.assertEqual(fresh.state, Difference.NEW)
        self.assertIsNone(self.review(self.editor.prepare_transfer(fresh)))
        self.assertEqual(len(self.library.snapshot().identities), 2)
        self.assertEqual(self.library.get_profile(preview.target).identity, original.identities[0])

    def test_replaced_data_does_not_create_another_library(self):
        uid = self.imported()
        preview = self.editor.prepare_edit(self.inspect()[0], "name", "Изменение")
        old = self.data.with_suffix(".prev")
        original = (self.directory / f"{uid}.json").read_bytes()
        self.data.rename(old)
        self.data.mkdir(mode=0o700)
        self.assertIsInstance(self.review(preview), ErrorDetail)
        self.assertFalse(self.directory.exists())
        self.assertEqual((old / self.directory.name / f"{uid}.json").read_bytes(), original)

    def test_racing_writer_before_publication_preserves_foreign_bytes(self):
        uid = self.imported()
        self.change_xray(port=1234)
        preview = self.editor.prepare_transfer(self.inspect()[0], keep_both=True)
        path = self.directory / f"{uid}.json"
        foreign = path.read_bytes() + b" "
        publish = files._ProfileFile._publish

        def write(file, *args):
            if file.file_name == path.name:
                path.write_bytes(foreign)
            publish(file, *args)

        with patch.object(files._ProfileFile, "_publish", write):
            self.assertEqual(self.review(preview).code, "profile_revision_conflict")
        self.assertEqual(path.read_bytes(), foreign)
        self.assertIsNone(self.library.get_profile(preview.copy))
        self.assertIsNone(self.editor.prepare_recovery())
        self.assertEqual(self.inspect()[0].state, Difference.REMOTE)

    def test_late_copy_disappearance_or_replacement_cannot_commit(self):
        uid = self.imported()
        target = self.directory / f"{uid}.json"
        original = target.read_bytes()
        self.change_xray(port=1234)
        read = self.source.current_xray_config
        for replace_copy in (False, True):
            preview = self.editor.prepare_transfer(self.inspect()[0], keep_both=True)
            other = self.directory / f"{preview.copy}.json"
            altered = []

            def intervene():
                if not altered and other.exists() and target.read_bytes() != original:
                    altered.append(other.read_bytes())
                    if replace_copy:
                        other.write_bytes(altered[0] + b" ")
                    else:
                        other.unlink()
                return read()

            with patch.object(self.source, "current_xray_config", intervene):
                result = self.review(preview)
            self.assertTrue(altered)
            self.assertIsInstance(result, ErrorDetail)
            self.assertEqual(target.read_bytes(), original)
            if replace_copy:
                self.assertEqual(other.read_bytes(), altered[0] + b" ")
                self.assertEqual(result.code, "profile_edit_pending")
                self.assertIsInstance(self.editor.prepare_recovery(), ErrorDetail)
            else:
                self.assertIsNone(self.editor.prepare_recovery())

    def test_pair_divergence_shows_masked_changes_per_path(self):
        self.imported()
        self.edit("port", "8443")
        self.rows[1]["settings"]["servers"][0]["password"] = "only-one-path"
        self.source.data["routing"]["rules"].pop()
        self.source.data["routing"]["balancers"].pop()
        status, = self.inspect()
        self.assertEqual(status.state, Difference.AMBIGUOUS)
        self.assertTrue(status.rules_changed and status.group_changed)
        self.assertEqual(status.local, ("port",))
        self.assertEqual(status.remote, ("password",))
        self.assertEqual(status.paths, ((2, ("password",)),))
        self.assertNotIn("only-one-path", repr(status))
        self.assertEqual(self.editor.prepare_transfer(status), EditIssue.DENIED)
        self.assertEqual(self.editor.prepare_edit(status, "port", "443"), EditIssue.DENIED)

    def test_untagged_paths_are_visible_but_cannot_be_imported(self):
        self.rows.pop(1)
        for tag in (None, "", "private\nvalue", "x" * 257):
            if tag is None:
                self.rows[0].pop("tag")
            else:
                self.rows[0]["tag"] = tag
            item, = self.inspect()
            self.assertEqual(item.state, Difference.NO_TAG)
            self.assertEqual(item.numbers, (1,))
            self.assertEqual(self.editor.prepare_transfer(item), EditIssue.DENIED)

    def test_private_temporary_files_only_cleaned_on_confirmed_change(self):
        self.save()
        names = ("..edit-pending", "..edit-previous", "..edit-previous-other", "..edit-pending", "..edit-extra")
        paths = []
        for i, name in enumerate(names):
            path = self.directory / f"{name}.tmp-{i:016x}"
            path.write_bytes(b"fixture")
            path.chmod(0o644 if i == 3 else 0o600)
            paths.append(path)
        item = self.inspect()[0]
        with read_only():
            self.editor.prepare_edit(item, "name", "Другое имя")
            self.editor.cancel()
        self.assertTrue(all(p.exists() for p in paths))
        self.assertIsNone(self.review(self.editor.prepare_edit(item, "name", "Другое имя")))
        self.assertEqual([p.exists() for p in paths], [False, False, True, True, True])

    def test_target_replaced_during_last_revision_read(self):
        uid = self.imported()
        target = self.directory / f"{uid}.json"
        original = target.read_bytes()
        for replace_inode in (True, False):
            preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
            foreign = target.read_bytes() + b" "
            version = target.stat()
            read, pread = files.os.read, files.os.pread
            armed = changed = False

            def arm(*args):
                nonlocal armed
                content = pread(*args)
                if b'"port":7443' in content:
                    armed = True
                return content

            def compete(fd, count):
                nonlocal changed
                data = read(fd, count)
                if armed and not changed and not data and files.os.path.samestat(files.os.fstat(fd), version):
                    changed = True
                    path = target.with_suffix(".other") if replace_inode else target
                    path.write_bytes(foreign)
                    path.chmod(0o600)
                    if replace_inode:
                        path.replace(target)
                return data

            with patch("os.pread", arm), patch("os.read", compete):
                error = self.review(preview)
            self.assertTrue(changed)
            self.assertIsInstance(error, ErrorDetail)
            self.assertEqual(target.read_bytes(), foreign)
            self.assertIsNone(self.editor.prepare_recovery())
        self.assertNotEqual(target.read_bytes(), original)

    def test_backup_loss_before_target_publication(self):
        uid = self.imported()
        target = self.directory / f"{uid}.json"
        original = target.read_bytes()
        backup = self.directory / ".edit-previous"
        marker = self.directory / ".edit-pending"
        read = self.source.current_xray_config
        for remove in (True, False):
            preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
            changed = False

            def intervene():
                nonlocal changed
                if marker.exists() and not changed:
                    changed = True
                    if remove:
                        backup.unlink()
                    else:
                        backup.write_bytes(original + b" ")
                return read()

            with patch.object(self.source, "current_xray_config", intervene):
                error = self.review(preview)
            self.assertTrue(changed)
            self.assertIsInstance(error, ErrorDetail)
            self.assertTrue(target.read_bytes() == original)
            self.assertFalse(marker.exists())
            self.assertIsNone(self.editor.prepare_recovery())

    def test_copy_removed_after_its_read_in_last_scan(self):
        uid = self.imported()
        before = self.library.snapshot()
        self.change_xray(port=8443)
        preview = self.editor.prepare_transfer(self.inspect()[0], keep_both=True)
        other = self.directory / f"{preview.copy}.json"
        target = self.directory / f"{uid}.json"
        original = target.read_bytes()
        read = files._ProfileFile._read
        changed = False

        def disappear(file, directory):
            nonlocal changed
            value = read(file, directory)
            if not changed and file.file_name == other.name and value and target.read_bytes() != original:
                changed = True
                other.unlink()
            return value

        with patch.object(files._ProfileFile, "_read", disappear):
            error = self.review(preview)
        self.assertTrue(changed)
        self.assertIsInstance(error, ErrorDetail)
        self.assertEqual(self.library.snapshot(), before)
        self.assertIsNone(self.editor.prepare_recovery())

    def test_source_changed_inside_last_library_scan(self):
        uid = self.imported()
        before = self.library.snapshot()
        self.change_xray(port=8443)
        preview = self.editor.prepare_transfer(self.inspect()[0])
        original = (self.directory / f"{uid}.json").read_bytes()
        scan = files.ProfileLibraryFiles._scan
        changed = False

        def intervene(library, directory, **kwargs):
            nonlocal changed
            result = scan(library, directory, **kwargs)
            records = kwargs.get("records")
            if not changed and records and records[f"{uid}.json"].content != original:
                changed = True
                self.change_xray(port=7443)
            return result

        with patch.object(files.ProfileLibraryFiles, "_scan", intervene):
            error = self.editor.confirm(preview, confirmed=True)
        self.assertTrue(changed)
        self.assertIsInstance(error, ErrorDetail)
        self.assertEqual(self.library.snapshot(), before)
        self.assertEqual(self.inspect()[0].state, Difference.REMOTE)

    def test_read_profile_serializes_against_compensated_edit(self):
        uid = self.imported()
        before = self.library.get_profile(uid).parameters.port
        preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
        read = files._ProfileFile._read
        stored = []
        writing = entered = False

        def overlap(file, directory):
            nonlocal writing, entered
            if entered or file.file_name != f"{uid}.json":
                return read(file, directory)
            entered = writing = True
            result = self.editor.confirm(preview, confirmed=True)
            writing = False
            self.assertIsInstance(result, ErrorDetail)
            return stored[0] if stored else read(file, directory)

        def observe():
            if writing:
                path = self.directory / f"{uid}.json"
                record = self.library._profile(uid)._decode(path.read_bytes())
                if record.record.profile.parameters.port == 7443:
                    stored.append(record)
                    raise OSError
            return source()

        source = self.source.current_xray_config
        with patch.object(files._ProfileFile, "_read", overlap), patch.object(
                self.source, "current_xray_config", observe):
            result = self.library.get_profile(uid)
        self.assertTrue(entered)
        self.assertEqual(result.parameters.port, before)
        self.assertFalse(stored)
        self.assertEqual(self.library.get_profile(uid).parameters.port, before)

    def test_remaining_path_and_library_differences_stay_visible(self):
        self.imported()
        self.edit("port", "8443")
        self.rows[0]["settings"]["servers"][0]["password"] = "only-surviving"
        self.source.data["routing"]["rules"].pop()
        self.source.data["routing"]["balancers"].pop()
        self.rows[1]["future"] = True
        for state in (Difference.UNSUPPORTED, Difference.LOST):
            if state is Difference.LOST:
                self.rows.pop(1)
            status, = self.inspect()
            self.assertEqual(status.state, state)
            self.assertEqual(status.local, ("port",))
            self.assertEqual(status.paths, ((1, ("password",)),))
            self.assertEqual(status.remote, ("password",))
            self.assertTrue(status.rules_changed and status.group_changed)
            self.assertNotIn("only-surviving", repr(status))
            self.assertFalse(status.editable or status.transferable)

    def test_null_sections_do_not_hide_other_xray_parts(self):
        self.imported()
        self.change_xray(password="changed-in-source")
        for section in ({"routing": None}, {"routing": {"rules": None}},
                        {"routing": {"balancers": None}}, {"outbounds": None}):
            data = deepcopy(self.source.data)
            if "routing" in section:
                del data["routing"]
            config = xray_config_from_files({"a.json": json.dumps(section).encode(),
                                             "b.json": json.dumps(data).encode()})
            with patch.object(self.source, "current_xray_config", return_value=config):
                item, = self.inspect()
                self.assertEqual(item.state, Difference.REMOTE)
                self.assertEqual(item.remote, ("password",))
        self.source.data["routing"]["rules"] = {}
        self.assertEqual(self.inspect()[0].state, Difference.UNAVAILABLE)

    def test_confirmation_reports_actual_source(self):
        self.imported()
        preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
        self.source.indent = 2
        result = self.review(preview)
        self.assertEqual(result.code, "profile_revision_conflict")
        self.assertIn("Xray", result.message)
        self.assertEqual(result.conflicts[0].source.value, "xray_configs")
        self.assertEqual(result.conflicts[0].found.value, "changed")
        preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
        with patch.object(self.source, "current_xray_config", side_effect=OSError(PRIVATE[0])):
            error = self.review(preview)
        self.assertIn("недоступ", error.message)
        self.assertEqual(error.conflicts[0].source.value, "xray_configs")
        self.assertEqual(error.conflicts[0].found.value, "unknown")
        preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
        self.save()
        error = self.review(preview)
        self.assertIn("Библиотека", error.message)
        self.assertEqual(error.conflicts[0].subject.value, "profile_library")

    def test_unrelated_tag_repeat_keeps_confirmed_paths(self):
        self.imported()
        self.change_xray(password="private-change")
        self.source.data["inbounds"] = [{"tag": "listener", "protocol": "socks"}]
        for other in ({"inbounds": [{"tag": "listener", "protocol": "socks"}]},
                      {"outbounds": [{"tag": "open", "protocol": "freedom"}]}):
            config = xray_config_from_files({"a.json": json.dumps(self.source.data).encode(),
                                             "b.json": json.dumps(other).encode()})
            with patch.object(self.source, "current_xray_config", return_value=config):
                status, = self.inspect()
                self.assertEqual(status.state, Difference.REMOTE)
                self.assertEqual(status.remote, ("password",))
        self.rows.append({"tag": "old-4", "protocol": "freedom"})
        status, = self.inspect()
        self.assertEqual(status.state, Difference.AMBIGUOUS)
        self.assertFalse(status.editable or status.transferable)
        self.rows.pop()
        self.source.data["routing"]["balancers"].append({"tag": "main", "selector": ["other"]})
        self.assertEqual(self.inspect()[0].state, Difference.AMBIGUOUS)

    def test_data_loss_after_commit_requires_uuid_check(self):
        preview = self.editor.prepare_transfer(self.inspect()[0])
        unlink = files._AuxiliaryFile._unlink
        old = self.data.with_suffix(".saved")

        def disappear(file, *args):
            unlink(file, *args)
            if file.file_name == ".edit-pending":
                self.data.rename(old)

        with patch.object(files._AuxiliaryFile, "_unlink", disappear):
            result = self.review(preview)
        self.assertEqual(result.code, "profile_write_unconfirmed")
        self.assertIn("UUID", result.message)
        old.rename(self.data)
        self.assertIsNotNone(self.library.get_profile(preview.target))
        self.assertIsNone(self.editor.prepare_recovery())

    def test_many_equivalent_paths_share_ordered_partner_numbers(self):
        template = self.rows[:2]
        self.rows[:] = [dict(template[index % 2], tag=f"item-{index}") for index in range(2000)]
        items = self.inspect()
        self.assertEqual(len(items), 2000)
        self.assertEqual(items[0].partners, tuple(range(2, 2001, 2)))
        self.assertEqual(items[1].partners, tuple(range(1, 2001, 2)))
        self.assertEqual(len({id(item.partners) for item in items}), 2)

    def test_backup_loss_during_temporary_or_target_read(self):
        uid = self.imported()
        target = self.directory / f"{uid}.json"
        original = target.read_bytes()
        backup = self.directory / ".edit-previous"
        read, pread = files.os.read, files.os.pread
        for stage in ("temporary", "target"):
            preview = self.editor.prepare_edit(self.inspect()[0], "port", "7443")
            armed = lost = False

            def arm(*args):
                nonlocal armed, lost
                content = pread(*args)
                if b'"port":7443' in content:
                    armed = True
                    if stage == "temporary":
                        backup.unlink()
                        lost = True
                return content

            def intervene(fd, count):
                nonlocal lost
                data = read(fd, count)
                if armed and not lost and data == original:
                    backup.unlink()
                    lost = True
                return data

            with patch("os.pread", arm), patch("os.read", intervene):
                error = self.review(preview)
            self.assertTrue(lost)
            self.assertIsInstance(error, ErrorDetail)
            self.assertTrue(target.read_bytes() == original)
            self.assertIsNone(self.editor.prepare_recovery())
