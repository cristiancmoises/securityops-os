# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=0d0d0e0bb61f5def9971cc063d8633dd owner="Cristian Cezar Mois\u00e9s"
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run as root with pinned Guix in an isolated test environment."""
import ctypes
import ctypes.util
import os
from pathlib import Path
import secrets
import shutil
import stat
import subprocess
import tempfile
import unittest

from test_installer_credentials import installer_function


ROOT = Path(__file__).resolve().parents[1]
SYSTEM = "/gnu/store/" + "0" * 32 + "-system"
SPECS = "/gnu/store/" + "1" * 32 + "-installer-accounts"
# Guix's resolved tuples, including a service-added user and group.
DECLARATIONS = """(installer-accounts
  (("root" 0 "root" () "" "/root" #t "/bin/sh" "!" #f)
   ("operator" #f "users" ("wheel") "" "/home/operator" #t "/bin/sh" "!" #f)
   ("daemon-test" #f "daemon-test" () "" "/var/lib/daemon-test" #t "/bin/sh" #f #t))
  (("root" #f 0 #t) ("users" #f 100 #f) ("wheel" #f 998 #t)
   ("daemon-test" #f #f #t)))"""


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


class InstalledAccountTests(unittest.TestCase):
    def setUp(self):
        self.assertEqual(os.geteuid(), 0, "fixture needs a disposable root chroot")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "target"
        self.etc = self.target / "etc"
        self.etc.mkdir(parents=True, mode=0o700)
        self.config = self.etc / "config.scm"
        self.config.touch(mode=0o600)
        (Path(self.tmp.name) / "fixture-grub.cfg").write_text("# fixture\n")
        (self.target / "lost+found").mkdir(mode=0o700)
        (self.target / "tmp/.overlayfs-workdir").mkdir(mode=0o700, parents=True)
        self.closure = Path(self.tmp.name) / "closure"
        generation = self.closure / Path(SYSTEM).name
        generation.mkdir(parents=True)
        declarations = self.closure / Path(SPECS).name
        declarations.write_text(DECLARATIONS)
        declarations.chmod(0o444)
        (generation / "installer-accounts").symlink_to(SPECS)
        generation.chmod(0o555)
        self.host_identity = self.host_database_identity()

    def host_database_identity(self):
        return [(s.st_dev, s.st_ino, s.st_mtime_ns, s.st_size)
                for s in (os.stat("/etc/" + name) for name in ("passwd", "group", "shadow"))]

    def initialize(self, success=True, fault="none"):
        guix = shutil.which("guix")
        self.assertIsNotNone(guix)
        result = subprocess.run(
            [guix, "repl", "-q", "-L", str(ROOT), "--",
             str(ROOT / "tests/installed-accounts-check.scm"), str(ROOT),
             str(self.target), SYSTEM, fault], capture_output=True, text=True,
            env={**os.environ, "GUILE_AUTO_COMPILE": "0"}, timeout=90)
        self.assertIn("target populated", result.stdout, result.stderr)
        self.assertEqual(result.returncode == 0, success, result.stderr)
        self.assertEqual(self.host_database_identity(), self.host_identity)
        return result

    def test_clean_population_accounts_and_permissions(self):
        self.initialize()
        for name in ("passwd", "group", "shadow"):
            self.assertTrue((self.etc / name).is_file(), "missing target " + name)
        passwd = (self.etc / "passwd").read_text().splitlines()
        self.assertEqual({row.split(":")[0] for row in passwd},
                         {"root", "operator", "daemon-test"})
        groups = (self.etc / "group").read_text().splitlines()
        self.assertIn("wheel:x:998:operator", groups)
        self.assertTrue(any(row.startswith("root:x:0:0:") for row in passwd))
        self.assertTrue(all(row.split(":")[1] == "!" for row in
                            (self.etc / "shadow").read_text().splitlines()))
        self.assertFalse((self.target / "var/lib/daemon-test").exists())
        for path in ("etc", "bin", "gnu", "mnt", "home", "boot/grub", "var",
                     "var/empty", "var/log", "var/db", "var/guix", "var/guix/db",
                     "var/guix/profiles", "var/guix/gcroots"):
            self.assertEqual(mode(self.target / path), 0o755, path)
        self.assertEqual(mode(self.target / "gnu/store"), 0o1775)
        for path in ("tmp", "var/tmp", "var/lock"):
            self.assertEqual(mode(self.target / path), 0o1777, path)
        for path in ("lost+found", "tmp/.overlayfs-workdir"):
            self.assertEqual(mode(self.target / path), 0o700, path)
        self.assertEqual(mode(self.config), 0o600)
        self.assertEqual(mode(self.etc / "shadow"), 0o600)
        for name in ("passwd", "group"):
            self.assertEqual(mode(self.etc / name), 0o644)

    def test_admin_activation_and_repeat_preserve_ids_and_shadow(self):
        self.initialize()
        lib = ctypes.CDLL(ctypes.util.find_library("crypt"))
        lib.crypt_gensalt.restype = lib.crypt.restype = ctypes.c_char_p
        salt = lib.crypt_gensalt(b"$y$", 0, None, 0)
        self.assertTrue(bool(salt))
        verifier = lib.crypt(secrets.token_bytes(32).hex().encode(), salt)
        self.assertTrue(bool(verifier and verifier.startswith(b"$y$")))
        expected_ids = [(self.etc / name).read_bytes() for name in ("passwd", "group")]
        result = subprocess.run(["chpasswd", "--encrypted", "--root", str(self.target)],
                                input=b"operator:" + verifier + b"\n", capture_output=True)
        self.assertEqual(result.returncode, 0, "target chpasswd failed")
        expected_shadow = (self.etc / "shadow").read_bytes()
        rows = dict(row.split(b":", 2)[:2] for row in expected_shadow.splitlines())
        self.assertTrue(rows[b"operator"] == verifier)
        self.assertTrue(rows[b"root"] == b"!")
        self.initialize()
        subprocess.run(["guix", "repl", "-q", "-L", str(ROOT), "--",
                        str(ROOT / "tests/installed-accounts-check.scm"),
                        "first-boot", str(self.target)], check=True,
                       capture_output=True, timeout=90)
        self.assertTrue((self.etc / "shadow").read_bytes() == expected_shadow)
        self.assertEqual(expected_ids, [(self.etc / name).read_bytes()
                                       for name in ("passwd", "group")])

    def test_reject_unsafe_database_and_lock_before_writing(self):
        witness = Path(self.tmp.name) / "witness"
        witness.write_text("fixture")
        witness.chmod(0o600)
        for name, kind in ((".pwd.lock", "symlink"), ("shadow", "symlink"),
                           ("passwd", "hardlink"), ("group", "directory"),
                           ("shadow", "permissions")):
            with self.subTest(name=name, kind=kind):
                path = self.etc / name
                if kind == "symlink":
                    path.symlink_to(witness)
                elif kind == "hardlink":
                    os.link(witness, path)
                elif kind == "directory":
                    path.mkdir()
                else:
                    path.touch(mode=0o644)
                self.initialize(success=False)
                self.assertEqual(witness.read_text(), "fixture")
                self.assertFalse(any((self.etc / other).exists()
                                     for other in ("passwd", "group", "shadow")
                                     if other != name))
                if kind == "directory":
                    path.rmdir()
                else:
                    path.unlink()

    def test_incomplete_database_refuses_credential_activation(self):
        (self.etc / "passwd").touch(mode=0o644)
        self.initialize(success=False)
        self.assertFalse((self.etc / "shadow").exists())
        self.assertFalse((self.etc / "group").exists())

    def test_unlocked_root_is_rejected_without_disclosing_shadow(self):
        self.initialize()
        path = self.etc / "shadow"
        marker = "invalid-existing-credential"
        path.write_text(path.read_text().replace("root:!:", "root:" + marker + ":"))
        before = path.read_bytes()
        result = self.initialize(success=False)
        self.assertNotIn(marker, result.stdout + result.stderr)
        self.assertTrue(path.read_bytes() == before)

    def test_lock_failure_and_interrupted_write(self):
        self.initialize(success=False, fault="lock")
        for name in ("passwd", "group", "shadow"):
            self.assertFalse((self.etc / name).exists())
        self.initialize(success=False, fault="group-write")
        self.assertFalse((self.etc / "passwd").exists())
        self.assertFalse((self.etc / "group").exists())
        shadow = (self.etc / "shadow").stat()
        self.initialize()
        self.assertEqual(shadow.st_ino, (self.etc / "shadow").stat().st_ino)
        self.assertTrue((self.etc / "passwd").is_file())

    def test_symlinked_etc_is_rejected(self):
        outside = Path(self.tmp.name) / "outside"
        self.etc.rename(outside)
        self.etc.symlink_to(outside, target_is_directory=True)
        self.initialize(success=False)
        self.assertEqual([p.name for p in outside.iterdir()], ["config.scm"])

    def test_public_parents_and_private_installer_state(self):
        fresh = Path(self.tmp.name) / "fresh"
        fresh.mkdir()
        script = installer_function("create_target_directories") + """
set -eu
umask 077
create_target_directories "$1"
mkdir "$1/private"
touch "$1/private/verifier"
"""
        subprocess.run(["bash", "-c", script, "test", str(fresh)], check=True)
        for name in ("boot", "etc", "boot/efi", "etc/securityops"):
            self.assertEqual(mode(fresh / name), 0o755, name)
        self.assertEqual(mode(fresh / "private"), 0o700)
        self.assertEqual(mode(fresh / "private/verifier"), 0o600)

    def test_generated_system_includes_service_accounts(self):
        subprocess.run(["bash", str(ROOT / "securityops/installer/gen-config.sh"),
                        "--out", str(self.config), "--host", "fixture",
                        "--user", "operator", "--fullname", "Install Test",
                        "--locale", "en_US.UTF-8", "--tz", "UTC", "--keymap", "us",
                        "--xkbvariant", "", "--desktop", "sway", "--fs", "ext4",
                        "--encrypt", "no", "--efi-uuid", "1234-ABCD",
                        "--root-uuid", "11111111-1111-1111-1111-111111111111"],
                       check=True, capture_output=True, timeout=60)
        declarations = self.closure / Path(SPECS).name
        result = subprocess.run(
            ["guix", "repl", "-q", "-L", str(ROOT), "--",
             str(ROOT / "tests/installed-accounts-check.scm"), "declarations",
             str(ROOT), str(self.config), str(declarations)], capture_output=True,
            text=True, timeout=180)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.initialize()
        passwd = (self.etc / "passwd").read_text().splitlines()
        names = {row.split(":")[0] for row in passwd}
        self.assertTrue({"root", "operator", "nobody", "guixbuilder01"} <= names)
        operator = next(row for row in passwd if row.startswith("operator:"))
        self.assertRegex(operator.split(":")[-1], r"^/gnu/store/.+/bin/bash$")
