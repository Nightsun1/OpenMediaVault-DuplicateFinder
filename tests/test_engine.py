#!/usr/bin/env python3
"""Comprehensive tests for omv_dedup_engine."""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENGINE_DIR = ROOT / "usr" / "lib" / "openmediavault-duplicatefinder"
sys.path.insert(0, str(ENGINE_DIR))

import omv_dedup_engine as engine  # noqa: E402


class DuplicateEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="omv_dedup_test_"))
        self.state_dir = str(self.tmp / "state")
        self.data_a = self.tmp / "folder_a"
        self.data_b = self.tmp / "folder_b"
        self.data_a.mkdir()
        self.data_b.mkdir()

        # Duplicate group 1: identical content across folder_a and folder_b (3 copies)
        content_1 = b"Hello Duplicate World! " * 2000  # ~46 KB
        (self.data_a / "doc1.txt").write_bytes(content_1)
        (self.data_b / "doc1_copy.txt").write_bytes(content_1)
        sub_b = self.data_b / "sub"
        sub_b.mkdir()
        (sub_b / "doc1_nested.txt").write_bytes(content_1)

        # Unique file
        (self.data_a / "unique.bin").write_bytes(b"Unique content 1234567890" * 500)

        # Large file pair with SAME head/mid/tail (250 KB) but DIFFERENT middle-ish byte
        # Tests partial_only vs full-content algorithms!
        size = 300 * 1024
        base = bytearray(b"A" * size)
        base[0:4] = b"HEAD"
        base[size // 2 - 4 : size // 2 + 4] = b"MIDD1234"
        base[-4:] = b"TAIL"
        variant = bytearray(base)
        variant[80 * 1024] = ord("Z")  # Outside head/mid/tail 64KB sample windows
        (self.data_a / "tricky.bin").write_bytes(base)
        (self.data_b / "tricky.bin").write_bytes(variant)

        # Same name & size, completely different content
        (self.data_a / "same_name.dat").write_bytes(b"X" * 1024)
        (self.data_b / "same_name.dat").write_bytes(b"Y" * 1024)

        # Empty file pair
        (self.data_a / "empty1.txt").write_bytes(b"")
        (self.data_b / "empty2.txt").write_bytes(b"")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _run_sync(self, algo: str, options=None) -> dict:
        st = engine.start_scan(
            self.state_dir,
            {
                "paths": [str(self.data_a), str(self.data_b)],
                "algorithm": algo,
                "options": options or {"min_size": 1},
            },
        )
        job_id = st["job_id"]
        # Wait for detached background worker to finish
        deadline = time.time() + 20.0
        while time.time() < deadline:
            cur = engine.get_status(self.state_dir, job_id)
            if cur["status"] != "running":
                return cur
            time.sleep(0.1)
        self.fail(f"Background worker timed out for algorithm {algo}")

    def test_all_full_content_algorithms_exact(self) -> None:
        for algo in (
            "size_partial_sha256",
            "blake2b",
            "sha256",
            "sha512",
            "md5",
            "sha1",
            "byte_by_byte",
        ):
            with self.subTest(algorithm=algo):
                st = self._run_sync(algo, {"min_size": 1})
                self.assertEqual(st["status"], "completed", st)
                self.assertEqual(st["percent"], 100.0)
                self.assertEqual(st["groups_found"], 1)
                self.assertEqual(st["duplicate_files_found"], 3)

                res = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
                self.assertTrue(res["has_results"])
                names = sorted(f["name"] for f in res["groups"][0]["files"])
                self.assertEqual(names, ["doc1.txt", "doc1_copy.txt", "doc1_nested.txt"])

    def test_partial_only_catches_tricky_file_as_expected_heuristic(self) -> None:
        st = self._run_sync("partial_only", {"min_size": 1})
        self.assertEqual(st["status"], "completed")
        # doc1 (3 copies) + tricky.bin (same head/mid/tail, different inner byte)
        self.assertEqual(st["groups_found"], 2)

    def test_name_size_algorithm(self) -> None:
        st = self._run_sync("name_size", {"min_size": 1})
        self.assertEqual(st["status"], "completed")
        # tricky.bin + same_name.dat share name and size (doc1 files have different names)
        self.assertEqual(st["groups_found"], 2)

    def test_verify_byte_by_byte_option(self) -> None:
        st = self._run_sync("md5", {"min_size": 1, "verify_byte_by_byte": True})
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["groups_found"], 1)
        res = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
        self.assertTrue(res["groups"][0]["signature"].endswith("+bytecmp"))

    def test_min_size_zero_includes_empty_files(self) -> None:
        st = self._run_sync("size_partial_sha256", {"min_size": 0})
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["groups_found"], 2)  # doc1 + empty files

    def test_delete_guard_blocks_all_copies_without_confirmation(self) -> None:
        st = self._run_sync("size_partial_sha256", {"min_size": 1})
        res = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
        all_paths = [f["path"] for f in res["groups"][0]["files"]]
        self.assertEqual(len(all_paths), 3)

        # Try deleting all 3 copies WITHOUT allow_delete_all_copies
        blocked = engine.delete_files(
            self.state_dir,
            {"job_id": st["job_id"], "paths": all_paths, "allow_delete_all_copies": False},
        )
        self.assertEqual(blocked["status"], "confirmation_required")
        self.assertEqual(blocked["code"], "ALL_COPIES_SELECTED")
        self.assertEqual(len(blocked["all_copies_groups"]), 1)
        for p in all_paths:
            self.assertTrue(os.path.exists(p), f"File should NOT have been deleted: {p}")

        # Delete 2 copies (leaving 1 intact) -> succeeds
        ok = engine.delete_files(
            self.state_dir,
            {"job_id": st["job_id"], "paths": all_paths[:2], "allow_delete_all_copies": False},
        )
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(ok["deleted_count"], 2)
        self.assertGreater(ok["freed_bytes"], 0)
        self.assertFalse(os.path.exists(all_paths[0]))
        self.assertFalse(os.path.exists(all_paths[1]))
        self.assertTrue(os.path.exists(all_paths[2]))

        # Results updated: group now has <2 files so it disappears
        res_after = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
        self.assertEqual(res_after["summary"]["groups_found"], 0)

    def test_delete_all_copies_when_explicitly_confirmed(self) -> None:
        st = self._run_sync("sha256", {"min_size": 1})
        res = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
        all_paths = [f["path"] for f in res["groups"][0]["files"]]

        ok = engine.delete_files(
            self.state_dir,
            {"job_id": st["job_id"], "paths": all_paths, "allow_delete_all_copies": True},
        )
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(ok["deleted_count"], 3)
        self.assertEqual(ok["all_copies_deleted_groups"], 1)
        for p in all_paths:
            self.assertFalse(os.path.exists(p))

    def test_delete_refuses_unauthorized_path(self) -> None:
        st = self._run_sync("sha256", {"min_size": 1})
        outside = self.tmp / "outside.txt"
        outside.write_bytes(b"Do not touch!")
        with self.assertRaises(PermissionError):
            engine.delete_files(
                self.state_dir,
                {"job_id": st["job_id"], "paths": [str(outside)], "allow_delete_all_copies": True},
            )
        self.assertTrue(outside.exists())

    def test_notifications_and_history(self) -> None:
        st = self._run_sync("blake2b", {"min_size": 1})
        notif = engine.get_notifications(self.state_dir)
        self.assertGreaterEqual(notif["unread_count"], 1)
        self.assertEqual(notif["items"][0]["job_id"], st["job_id"])

        dismissed = engine.dismiss_notification(self.state_dir, dismiss_all=True)
        self.assertEqual(dismissed["unread_count"], 0)

        hist = engine.get_history(self.state_dir)
        self.assertEqual(len(hist["jobs"]), 1)

        engine.clear_job(self.state_dir, st["job_id"])
        hist2 = engine.get_history(self.state_dir)
        self.assertEqual(len(hist2["jobs"]), 0)

    def test_export_and_clear_all_history(self) -> None:
        st = self._run_sync("sha256", {"min_size": 1})
        txt = engine.export_history_text(self.state_dir)
        self.assertIn(st["job_id"], txt)
        self.assertIn("SCANSIONI REGISTRATE (1)", txt)

        txt_full = engine.export_history_text(self.state_dir, include_duplicates=True, job_id=st["job_id"])
        self.assertIn("File Duplicati (1 gruppi)", txt_full)
        self.assertIn("doc1.txt", txt_full)
        self.assertIn("doc1_copy.txt", txt_full)

        res = engine.clear_all_history(self.state_dir)
        self.assertTrue(res["ok"])
        self.assertEqual(res["removed_jobs"], 1)
        hist = engine.get_history(self.state_dir)
        self.assertEqual(len(hist["jobs"]), 0)
        self.assertEqual(len(hist["deletions"]), 0)

    def test_auth_default_login_and_forced_password_change(self) -> None:
        st0 = engine.auth_status(self.state_dir, "")
        self.assertFalse(st0["authenticated"])

        with self.assertRaises(PermissionError):
            engine.auth_login(self.state_dir, {"username": "admin", "password": "wrong"})

        login_res = engine.auth_login(self.state_dir, {"username": "admin", "password": "openmediavault"})
        self.assertTrue(login_res["authenticated"])
        self.assertTrue(login_res["must_change_password"])
        tok = login_res["token"]

        # Reject reusing default password or short password
        with self.assertRaises(ValueError):
            engine.auth_change_password(
                self.state_dir,
                {"token": tok, "current_password": "openmediavault", "new_password": "openmediavault"},
            )
        with self.assertRaises(ValueError):
            engine.auth_change_password(
                self.state_dir,
                {"token": tok, "current_password": "openmediavault", "new_password": "short"},
            )

        ch = engine.auth_change_password(
            self.state_dir,
            {"token": tok, "current_password": "openmediavault", "new_password": "MySecureNasPass123!"},
        )
        self.assertTrue(ch["ok"])
        self.assertFalse(ch["must_change_password"])

        st1 = engine.auth_status(self.state_dir, tok)
        self.assertTrue(st1["authenticated"])
        self.assertFalse(st1["must_change_password"])

        engine.auth_logout(self.state_dir, tok)
        st2 = engine.auth_status(self.state_dir, tok)
        self.assertFalse(st2["authenticated"])

        # Direct password change from OMV Settings (auth_set_password)
        set_res = engine.auth_set_password(self.state_dir, {"new_password": "OmvAdminSetPass99!"})
        self.assertTrue(set_res["ok"])
        self.assertFalse(set_res["must_change_password"])
        login2 = engine.auth_login(self.state_dir, {"username": "admin", "password": "OmvAdminSetPass99!"})
        self.assertTrue(login2["authenticated"])
        self.assertFalse(login2["must_change_password"])

    def test_validate_preview_path_allowlist(self) -> None:
        st = self._run_sync("sha256", {"min_size": 1})
        res = engine.get_results(self.state_dir, job_id=st["job_id"], include_all=True)
        dup_path = res["groups"][0]["files"][0]["path"]

        info = engine.validate_preview_path(self.state_dir, st["job_id"], dup_path)
        self.assertTrue(info["allowed"])
        self.assertEqual(info["path"], dup_path)

        outside = self.tmp / "secret_outside.txt"
        outside.write_bytes(b"NOPE")
        with self.assertRaises(PermissionError):
            engine.validate_preview_path(self.state_dir, st["job_id"], str(outside))

    def test_list_directories(self) -> None:
        out = engine.list_directories(str(self.tmp))
        names = [d["name"] for d in out["directories"]]
        self.assertIn("folder_a", names)
        self.assertIn("folder_b", names)

    def test_nested_overlapping_paths_do_not_double_index(self) -> None:
        st = engine.start_scan(
            self.state_dir,
            {
                "paths": [str(self.data_b), str(self.data_b / "sub")],
                "algorithm": "size_partial_sha256",
                "options": {"min_size": 1},
            },
        )
        deadline = time.time() + 15.0
        while time.time() < deadline:
            cur = engine.get_status(self.state_dir, st["job_id"])
            if cur["status"] != "running":
                break
            time.sleep(0.1)
        self.assertEqual(cur["status"], "completed")
        self.assertEqual(cur["groups_found"], 1)
        self.assertEqual(cur["duplicate_files_found"], 2)

    def test_exclude_patterns_and_hidden_files(self) -> None:
        (self.data_a / ".secret.txt").write_bytes(b"HIDDEN_DUP" * 100)
        (self.data_b / ".secret.txt").write_bytes(b"HIDDEN_DUP" * 100)
        (self.data_a / "skip.tmp").write_bytes(b"TMP_DUP" * 100)
        (self.data_b / "skip.tmp").write_bytes(b"TMP_DUP" * 100)

        st1 = self._run_sync("sha256", {"min_size": 1, "include_hidden": False, "exclude_patterns": ["*.tmp"]})
        self.assertEqual(st1["groups_found"], 1)  # Only doc1

        st2 = self._run_sync("sha256", {"min_size": 1, "include_hidden": True, "exclude_patterns": []})
        self.assertEqual(st2["groups_found"], 3)  # doc1 + .secret.txt + skip.tmp

    def test_hardlink_detection_when_not_ignored(self) -> None:
        hl_target = self.data_a / "hl_orig.bin"
        hl_target.write_bytes(b"HARDLINK_CONTENT" * 500)
        hl_link = self.data_b / "hl_link.bin"
        try:
            os.link(hl_target, hl_link)
        except OSError:
            self.skipTest("Hardlinks unsupported on this filesystem")

        st_ign = self._run_sync("sha256", {"min_size": 1, "ignore_hardlinks": True})
        self.assertEqual(st_ign["groups_found"], 1)  # Only doc1

        st_inc = self._run_sync("sha256", {"min_size": 1, "ignore_hardlinks": False})
        self.assertEqual(st_inc["groups_found"], 2)  # doc1 + hardlink group
        res = engine.get_results(self.state_dir, job_id=st_inc["job_id"], include_all=True)
        hl_group = [g for g in res["groups"] if g["files"][0]["name"].startswith("hl_")][0]
        self.assertEqual(hl_group["wasted_bytes"], 0)
        self.assertTrue(all(f["is_hardlink_in_group"] for f in hl_group["files"]))


if __name__ == "__main__":
    unittest.main()
