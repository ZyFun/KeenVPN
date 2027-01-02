"""Сохранение в приватной библиотеке на искусственном разделе без оборудования."""

from dataclasses import replace
import errno
import json
import os
from pathlib import Path
import stat
import sys
import unittest
from unittest.mock import patch
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from keenvpn.adapters import profile_library_files as files
from keenvpn.adapters.draft_session_files import DraftSessionFiles
from keenvpn.adapters.protocols import bundled_protocols
from keenvpn.adapters.router_manager_files import DRAFT_DIRECTORY, connect_router_manager_files
from keenvpn.application.contract import ConflictSubject, ErrorCategory, ErrorDetail
from keenvpn.application.ports import DraftSessionStoreError, DraftStoreFailure, StoreReason
from keenvpn.application.profile_library import LibraryError, LibraryFailure, LibrarySnapshot, ProfileLibraryHandler
from keenvpn.application.profile_preparation import ConnectionProfileFactory, ProfilePreparationError
from keenvpn.application.profiles import InspectConnectionProfile, InspectConnectionProfileHandler
from keenvpn.domain.connection import SecretValue, TrojanConnection
from keenvpn.domain.profile import ProfileIdentity
from tests import test_storage_placement_files as placement
from tests.test_draft_session_files import session
from tests.test_router_manager_files import read_only

PRIVATE = ("private+fixture", "node.example", "hidden-path", "test-sni", "test-host", "test-fp", "test-label")
LINK = ("trojan" + "://private%2Bfixture@node.example:443?security=tls&type=ws&path=%2Fhidden-path"
        "&host=test-host&sni=test-sni&fp=test-fp#test-label")


class LibraryFixture(unittest.TestCase):
    def setUp(self):
        self.disk = placement.SourceTests()
        self.disk.setUp()
        self.addCleanup(self.disk.doCleanups)
        self.root = self.disk.root
        self.data = self.disk.path(placement.MOUNTS[1])
        self.directory = self.data / files.PROFILE_DIRECTORY
        self.factory = ConnectionProfileFactory(bundled_protocols())
        self.stores = self.connect()
        self.library = self.stores.profiles
        self.handler = ProfileLibraryHandler(self.library, self.factory)

    def connect(self, writable=True):
        return connect_router_manager_files(self.disk.source, root=str(self.root), add_profile=writable)

    def assert_private(self, value):
        for marker in (*PRIVATE, "private%2Bfixture", LINK, *placement.UUIDS, str(self.root)):
            self.assertNotIn(marker, str(value))

    def prepare(self, link=LINK):
        result = self.handler.prepare(link)
        self.assertTrue(result.succeeded, result.error)
        self.assert_private(repr(result) + json.dumps(result.to_dict()))
        return result.data

    def save(self, preview=None):
        result = self.handler.confirm(preview or self.prepare(), confirmed=True)
        self.assert_private(repr(result) + json.dumps(result.to_dict()))
        self.assertTrue(result.succeeded, result.error)
        return self.directory / (result.data.profile_id + ".json")

    def refused(self, preview):
        result = self.handler.confirm(preview, confirmed=True)
        self.assertFalse(result.succeeded)
        self.assert_private(repr(result) + json.dumps(result.to_dict()))
        return result.error


class ProfileLibraryTests(LibraryFixture):
    def test_opaque_or_malformed_snapshot_never_reaches_views_or_confirmation(self):
        identity = ProfileIdentity(uuid4(), None, "trojan")
        opaque = ProfileIdentity(uuid4(), None, PRIVATE[0], 2)
        broken = replace(identity)
        object.__setattr__(broken, "profile_id", PRIVATE[0])
        for snapshot in (LibrarySnapshot("rev", (opaque,)), LibrarySnapshot("rev", (broken,)),
                         LibrarySnapshot("rev", (identity, identity)), LibrarySnapshot("", ()), object()):
            with patch.object(self.library, "snapshot", return_value=snapshot), read_only():
                for result in (self.handler.inspect(), self.handler.prepare(LINK)):
                    self.assertFalse(result.succeeded)
                    self.assert_private(repr(result) + json.dumps(result.to_dict()))
                    self.assertEqual(result.error.code, "invalid_profile_library")
        self.assertFalse(self.directory.exists())

    def test_port_cannot_inject_diagnostics_including_factory_errors(self):
        class Unexpected(LibraryError):
            def __str__(self):
                return PRIVATE[0]

            def detail(self, **kwargs):
                return ErrorDetail(ErrorCategory.INVALID_INPUT, "invalid_uri", PRIVATE[0])

        modified = LibraryError(LibraryFailure.UNSAFE)
        modified.args = (PRIVATE[0],)
        modified.reason = PRIVATE[0]
        other = ProfilePreparationError(ErrorDetail(ErrorCategory.INVALID_INPUT, "invalid_uri", PRIVATE[0]))
        for error in (Unexpected(LibraryFailure.INVALID), modified, other, OSError(PRIVATE[0])):
            preview = self.prepare()
            with patch.object(self.library, "snapshot", side_effect=error), \
                    patch.object(self.library, "create_profile", side_effect=error), read_only():
                for result in (self.handler.inspect(), self.handler.prepare(LINK)):
                    self.assertFalse(result.succeeded)
                    self.assert_private(repr(result) + json.dumps(result.to_dict()))
                self.refused(preview)
            with patch.object(self.library, "create_profile", side_effect=error):
                self.assertEqual(self.refused(self.prepare()).code, "profile_library_unsafe" if error is modified
                                 else "profile_write_unconfirmed")
        self.assertFalse(self.directory.exists())

    def test_first_directory_created_after_snapshot_causes_conflict(self):
        preview = self.prepare()
        mkdir = os.mkdir

        def race(name, mode=0o777, *, dir_fd=None):
            if name == files.PROFILE_DIRECTORY:
                mkdir(name, 0o700, dir_fd=dir_fd)
            return mkdir(name, mode, dir_fd=dir_fd)

        with patch("os.mkdir", race):
            self.assertEqual(self.refused(preview).code, "profile_revision_conflict")
        self.assertEqual(list(self.directory.iterdir()), [])

    def test_changed_parameters_in_readback_cannot_confirm_success(self):
        for update in ({"server": "other.example"}, {"password": SecretValue("changed")}, {"port": True}):
            def wrong_record(profile, revision):
                return replace(profile, parameters=replace(profile.parameters, **update))

            with patch.object(self.library, "create_profile", side_effect=wrong_record), read_only():
                self.assertEqual(self.refused(self.prepare()).code, "profile_write_unconfirmed")
        self.assertFalse(self.directory.exists())

    def test_persistent_round_trip_by_uuid_and_private_permissions(self):
        with read_only():
            self.assertIsNone(self.library.write_error())
            preview = self.prepare()
        self.assertFalse(self.directory.exists())
        self.assertEqual(preview.before, 0)
        self.assertFalse(preview.to_dict()["activate"])
        path = self.save(preview)
        self.assertEqual(stat.S_IMODE(self.directory.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertNotIn(LINK, path.read_text())
        self.assertEqual([path], list(self.directory.iterdir()))
        with read_only():
            store = self.connect(False).profiles
            self.assertEqual(store.write_error().reason, "read_only")
            uid = UUID(preview.profile.profile_id)
            profile = store.get_profile(uid)
            self.assertEqual(profile.identity.name, PRIVATE[-1])
            self.assertEqual(profile.identity.format_version, 1)
            self.assertIs(type(profile.parameters), TrojanConnection)
            params = profile.parameters
            self.assertEqual((params.security, params.transport, params.port), ("tls", "ws", 443))
            self.assertEqual((params.password.reveal(), params.server, params.path.lstrip("/"), params.sni,
                              params.host, params.fingerprint, params.name), PRIVATE)
            self.assertEqual(InspectConnectionProfileHandler(store).execute(InspectConnectionProfile(uid)).data,
                             preview.profile)
            self.assertEqual(ProfileLibraryHandler(store).inspect().data.profiles, (preview.profile,))
            self.assert_private(repr(profile) + repr(store.snapshot()))
        self.assertFalse((self.data / DRAFT_DIRECTORY).exists())

    def test_same_name_is_not_a_key_and_missing_label_gets_a_name(self):
        first = self.save()
        original = first.read_bytes()
        second = self.save()
        self.assertNotEqual(first, second)
        self.assertEqual(first.read_bytes(), original)
        third = self.save(self.prepare(LINK.split("#")[0]))
        self.assertTrue(self.library.get_profile(UUID(third.stem)).identity.name)
        self.assertEqual(len(self.handler.inspect().data.profiles), 3)

    def test_unsupported_and_invalid_input_never_write(self):
        for link in ("", "private+fixture", LINK.replace("trojan", "other"), LINK.replace("=tls", "=none"),
                     LINK.replace("=ws", "=tcp"), LINK.replace("&fp=", "&allowInsecure="), LINK + "%00"):
            with self.subTest(length=len(link)), read_only():
                result = self.handler.prepare(link)
                self.assertFalse(result.succeeded)
                self.assert_private(repr(result) + json.dumps(result.to_dict()))
        self.assertFalse(self.directory.exists())

    def test_confirmation_is_explicit_specific_and_single_use(self):
        with read_only():
            for accept in (False, 1, None):
                preview = self.prepare()
                self.assertFalse(self.handler.confirm(preview, confirmed=accept).succeeded)
                self.refused(preview)
            previous = self.prepare()
            self.prepare()
            self.refused(previous)
            self.refused(replace(self.prepare()))
        self.assertFalse(self.directory.exists())
        preview = self.prepare()
        self.save(preview)
        self.refused(preview)
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_parallel_addition_and_secret_only_change_invalidate_preview(self):
        other = ProfileLibraryHandler(self.connect().profiles, self.factory)
        preview = self.prepare()
        saved = other.confirm(other.prepare(LINK).data, confirmed=True)
        self.assertTrue(saved.succeeded)
        self.assertEqual(self.refused(preview).conflicts[0].subject, ConflictSubject.PROFILE_LIBRARY)
        path, = self.directory.iterdir()
        preview = self.prepare()
        changed = path.read_bytes().replace(b"private+fixture", b"private+changed")
        path.write_bytes(changed)
        self.assertEqual(self.refused(preview).code, "profile_revision_conflict")
        self.assertEqual(path.read_bytes(), changed)
        self.assertEqual(list(self.directory.iterdir()), [path])

    def test_list_limit_does_not_publish_an_invisible_entry(self):
        path = self.save()
        with read_only():
            handler = ProfileLibraryHandler(self.library, self.factory, max_profiles=1)
            self.assertEqual(handler.prepare(LINK).error.code, "profile_list_limit")
        self.assertEqual(list(self.directory.iterdir()), [path])

    def test_loss_of_verified_mount_never_creates_fallback(self):
        preview = self.prepare()
        self.disk.rows = [row for row in self.disk.rows if placement.MOUNTS[1] not in row]
        self.disk.write_mounts()
        self.assertIsNone(self.connect().profiles)
        self.refused(preview)
        self.assertFalse(self.handler.inspect().succeeded)
        self.assertFalse(list(self.root.rglob(files.PROFILE_DIRECTORY)))

    def test_write_rechecks_availability_without_substituting_a_permission_error(self):
        preview = self.prepare()
        with patch.object(files, "exclusive_rename_available", return_value=False):
            self.assertEqual(self.refused(preview).code, "profile_atomic_unavailable")
        preview = self.prepare()
        with patch.object(self.library, "_guard", return_value=StoreReason.REPLACED):
            self.assertEqual(self.refused(preview).reason, "replaced")
        self.assertFalse(self.directory.exists())

    def test_first_profile_and_first_draft_serialize_in_both_directions(self):
        from keenvpn.adapters.file_writes import write_all

        drafts = DraftSessionFiles(str(self.data / DRAFT_DIRECTORY))
        conflicts = []

        def during_profile(fd, data):
            with patch("keenvpn.adapters.private_files.write_all", write_all):
                try:
                    drafts.create_draft(session())
                except DraftSessionStoreError as error:
                    conflicts.append(error.failure)
            write_all(fd, data)

        with patch("keenvpn.adapters.private_files.write_all", during_profile):
            saved = self.save()
        self.assertEqual(conflicts, [DraftStoreFailure.BUSY])
        self.assertFalse((self.data / DRAFT_DIRECTORY).exists())
        preview = self.prepare()
        mkdir = os.mkdir

        def during_draft(name, mode=0o777, *, dir_fd=None):
            if name == DRAFT_DIRECTORY:
                conflicts.append(self.refused(preview).code)
            return mkdir(name, mode, dir_fd=dir_fd)

        with patch("os.mkdir", during_draft):
            drafts.create_draft(session())
        self.assertEqual(conflicts[-1], "profile_library_busy")
        self.assertEqual(list(self.directory.iterdir()), [saved])
        self.assertIsNotNone(drafts.read_draft())

    def test_shared_lock_and_library_lock_block_writers(self):
        (self.data / DRAFT_DIRECTORY).mkdir(mode=0o700)
        preview = self.prepare()
        with self.stores.drafts.lock_for_inspection():
            self.assertEqual(self.refused(preview).code, "profile_library_busy")
        self.assertFalse(self.directory.exists())
        self.directory.mkdir(mode=0o700)
        preview = self.prepare()
        with self.library._directory._locked_directory():
            self.assertEqual(self.refused(preview).code, "profile_library_busy")
        self.assertFalse(list(self.directory.iterdir()))

    def test_unknown_version_invalid_json_insecure_parameters_and_modes_block_addition(self):
        path = self.save()
        original = path.read_bytes()
        for old, new in ((b'"format_version":1', b'"format_version":2'), (b'"tls"', b'"none"'),
                         (b'"ws"', b'"tcp"'), (b'"port":443', b'"port":true'), (b'{', b'{"extra":1,'),
                         (b'"port":443', b'"port":443,"port":443'), (b'"port":443', b'"port":')):
            data = original.replace(old, new, 1)
            self.assertNotEqual(data, original)
            path.write_bytes(data)
            with read_only():
                self.assertFalse(self.handler.prepare(LINK).succeeded)
                self.assertFalse(self.handler.inspect().succeeded)
            self.assertEqual(path.read_bytes(), data)
        path.write_bytes(original)
        path.chmod(0o644)
        self.assertFalse(self.handler.prepare(LINK).succeeded)
        path.chmod(0o600)
        self.directory.chmod(0o755)
        self.assertIsNotNone(self.library.write_error())
        self.assertFalse(self.handler.prepare(LINK).succeeded)

    def test_corrupt_utf8_fields_and_unparseable_servers_are_rejected_without_mutation(self):
        path = self.save()
        original = path.read_bytes()
        for field, value in (("server", " "), ("server", "node/extra"), ("server", "bad%zz"),
                             ("server", "aa:bb"), ("server", "[::1]"), ("server", "::1%zone"),
                             *((key, "\ud800") for key in ("password", "host", "path", "sni", "fingerprint", "name"))):
            record = json.loads(original)
            record["parameters"][field] = value
            changed = json.dumps(record).encode()
            path.write_bytes(changed)
            with read_only():
                for result in (self.handler.inspect(), self.handler.prepare(LINK)):
                    self.assertFalse(result.succeeded)
                    self.assertEqual(result.error.code, "invalid_profile_library")
                    self.assert_private(repr(result))
            self.assertEqual(path.read_bytes(), changed)
        path.write_bytes(original)
        ipv6 = self.save(self.prepare(LINK.replace("node.example", "[2001:db8::1]")))
        self.assertEqual(self.library.get_profile(UUID(ipv6.stem)).parameters.server, "2001:db8::1")

    def test_directory_symlink_and_hardlink_are_not_used(self):
        self.directory.symlink_to(self.data, target_is_directory=True)
        self.assertIsNotNone(self.library.write_error())
        self.assertFalse(self.handler.prepare(LINK).succeeded)
        self.directory.unlink()
        path = self.save()
        os.link(path, self.data / "other")
        self.assertFalse(self.handler.prepare(LINK).succeeded)
        with self.assertRaises(LibraryError):
            self.library.get_profile(UUID(path.stem))

    def test_damaged_bytes_in_same_temporary_inode_never_reach_library(self):
        from keenvpn.adapters.file_writes import write_all

        previous = self.save()
        original = previous.read_bytes()
        for truncate in (True, False):
            def damage(fd, data):
                write_all(fd, data)
                if truncate:
                    os.ftruncate(fd, 10)
                else:
                    os.pwrite(fd, b"!", 2)

            preview = self.prepare()
            with patch("keenvpn.adapters.private_files.write_all", damage):
                self.assertEqual(self.refused(preview).code, "profile_write_failed")
            self.assertEqual(list(self.directory.iterdir()), [previous])
            self.assertEqual(previous.read_bytes(), original)
            self.assertEqual(self.handler.inspect().data.profiles[0].profile_id, previous.stem)

    def test_replaced_temporary_file_is_not_published_or_removed(self):
        from keenvpn.adapters.file_writes import write_all

        def intervene(fd, data):
            write_all(fd, data)
            temporary, = self.directory.iterdir()
            temporary.unlink()
            temporary.write_bytes(b"other")
            temporary.chmod(0o600)

        preview = self.prepare()
        with patch("keenvpn.adapters.private_files.write_all", intervene):
            self.assertEqual(self.refused(preview).code, "profile_library_unsafe")
        remaining, = self.directory.iterdir()
        self.assertIn(".tmp-", remaining.name)
        self.assertEqual(remaining.read_bytes(), b"other")

    def test_crash_leaves_private_temporary_until_next_confirmed_write_only(self):
        preview = self.prepare()
        child = os.fork()
        if child == 0:
            try:
                self.disk.mountinfo = "/proc/" + str(os.getpid()) + "/mountinfo"
                self.disk.write_mounts()
                with patch.object(files._ProfileFile, "_publish", side_effect=lambda *args: os._exit(42)):
                    self.handler.confirm(preview, confirmed=True)
            finally:
                os._exit(1)
        self.assertEqual(os.waitstatus_to_exitcode(os.waitpid(child, 0)[1]), 42)
        stale, = self.directory.iterdir()
        self.assertTrue(stale.name.startswith("." + preview.profile.profile_id + ".json.tmp-"))
        self.assertEqual(stat.S_IMODE(stale.stat().st_mode), 0o600)

        def other():
            return self.directory / f".{uuid4()}.json.tmp-0123456789abcdef"

        foreign = self.directory / ".unrelated.json.tmp-0123456789abcdef"
        foreign.write_bytes(b"keep")
        foreign.chmod(0o600)
        link = other()
        link.symlink_to(foreign)
        folder = other()
        folder.mkdir()
        mode = other()
        mode.write_bytes(b"keep")
        mode.chmod(0o644)
        hard = other()
        os.link(foreign, hard)
        with read_only():
            self.assertEqual(self.handler.inspect().data.profiles, ())
            self.handler.confirm(self.prepare(), confirmed=False)
            self.assertTrue(stale.exists())
        saved = self.save()
        self.assertFalse(stale.exists())
        self.assertNotEqual(preview.profile.profile_id, saved.stem)
        self.assertEqual(set(self.directory.iterdir()), {foreign, link, folder, mode, hard, saved})
        self.assertEqual(foreign.read_bytes(), b"keep")
        self.assertTrue(link.is_symlink())

    def test_truncated_write_and_no_space_clean_temporary_and_keep_previous_record(self):
        previous = self.save()
        content = previous.read_bytes()
        for code in (errno.EIO, errno.ENOSPC):
            preview = self.prepare()

            def broken(fd, data):
                os.write(fd, data[:10])
                raise OSError(code, PRIVATE[0])

            with patch("keenvpn.adapters.private_files.write_all", broken):
                error = self.refused(preview)
            self.assertEqual(error.code, "profile_write_failed")
            if code == errno.ENOSPC:
                self.assertEqual(error.reason, "no_space")
            self.assertEqual(list(self.directory.iterdir()), [previous])
            self.assertEqual(previous.read_bytes(), content)

    def test_revision_is_checked_again_after_writing_temporary(self):
        previous = self.save()
        preview = self.prepare()
        changed = previous.read_bytes() + b" "
        from keenvpn.adapters.file_writes import write_all

        def intervene(fd, data):
            write_all(fd, data)
            previous.write_bytes(changed)

        with patch("keenvpn.adapters.private_files.write_all", intervene):
            self.assertEqual(self.refused(preview).code, "profile_revision_conflict")
        self.assertEqual(list(self.directory.iterdir()), [previous])
        self.assertEqual(previous.read_bytes(), changed)

    def test_last_moment_collision_never_overwrites_an_existing_uuid(self):
        preview = self.prepare()
        path = self.directory / (preview.profile.profile_id + ".json")
        rename = files.rename_new_file

        def insert(source, target, **kwargs):
            if kwargs["src_dir_fd"] >= 0:
                path.write_bytes(b"concurrent")
            rename(source, target, **kwargs)

        with patch.object(files, "rename_new_file", insert):
            self.assertEqual(self.refused(preview).code, "profile_revision_conflict")
        self.assertEqual(path.read_bytes(), b"concurrent")
        self.assertEqual(list(self.directory.iterdir()), [path])

    def test_rename_io_error_is_uncertain_even_when_target_was_published(self):
        preview = self.prepare()
        rename = files.rename_new_file

        def rename_then_fail(*args, **kwargs):
            rename(*args, **kwargs)
            raise OSError(errno.EIO, PRIVATE[0])

        with patch.object(files, "rename_new_file", rename_then_fail):
            error = self.refused(preview)
        self.assertEqual(error.code, "profile_write_unconfirmed")
        self.assertIn("UUID", error.message)
        self.assertEqual(self.handler.inspect().data.profiles, (preview.profile,))
        self.assertEqual(len(list(self.directory.iterdir())), 1)

    def test_late_fsync_or_readback_failure_never_reports_success(self):
        real_sync = os.fsync
        preview = self.prepare()
        path = self.directory / (preview.profile.profile_id + ".json")

        def sync(fd):
            if path.exists() and stat.S_ISDIR(os.fstat(fd).st_mode):
                raise OSError(errno.EIO, PRIVATE[0])
            real_sync(fd)

        with patch("os.fsync", sync):
            self.assertEqual(self.refused(preview).code, "profile_write_unconfirmed")
        self.assertIsNotNone(self.library.get_profile(UUID(path.stem)))
        preview = self.prepare()
        with patch.object(self.library, "_get_profile_locked", return_value=None) as read:
            self.assertEqual(self.refused(preview).code, "profile_write_unconfirmed")
            read.assert_called_once()
            self.assertEqual(read.call_args.args[1], UUID(preview.profile.profile_id))
        self.assertEqual(len(self.handler.inspect().data.profiles), 2)
