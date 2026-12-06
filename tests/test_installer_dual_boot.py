# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=9000c528138a5fe0b71a48a38ee04423 owner="Cristian Cezar Mois\u00e9s"
"""Install-alongside-Windows regressions for the guided installer.

Nothing here touches a real disk: helpers receive recorded lsblk/parted output,
the partition-table test edits a sparse regular file with parted/sfdisk, and the
configuration generator writes into a temporary directory.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "securityops/installer/security-ops-install"
GENERATOR = ROOT / "securityops/installer/gen-config.sh"
PRIVATE_STATE = ROOT / "securityops/installer/private-state.sh"
PROFILE = Path("/run/current-system/profile")
BASH = shutil.which("bash") or str(PROFILE / "bin/bash")

ESP = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b"
MSR = "e3c9e316-0b5c-4db8-817d-f92df00215ae"
BASIC = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7"
WINRE = "de94bba4-06d1-4d40-a16a-bfd50179d6ac"
LINUX = "0fc63daf-8483-4772-8e79-3d69d8477de4"
GIB = 1024**3
MIB = 1024**2

# A typical Windows 11 laptop after "Shrink Volume": ESP, MSR, C:, free, WinRE.
WINDOWS_LSBLK = "\n".join(
    [
        'NAME="/dev/nvme0n1" TYPE="disk" FSTYPE="" PARTTYPE=""',
        f'NAME="/dev/nvme0n1p1" TYPE="part" FSTYPE="vfat" PARTTYPE="{ESP}"',
        f'NAME="/dev/nvme0n1p2" TYPE="part" FSTYPE="" PARTTYPE="{MSR}"',
        f'NAME="/dev/nvme0n1p3" TYPE="part" FSTYPE="BitLocker" PARTTYPE="{BASIC}"',
        f'NAME="/dev/nvme0n1p4" TYPE="part" FSTYPE="ntfs" PARTTYPE="{WINRE}"',
    ]
)
WINDOWS_PARTED = """BYT;
/dev/nvme0n1:488386MiB:nvme:512:512:gpt:Samsung SSD 980:;
1:0.02MiB:1.00MiB:0.98MiB:free;
1:1.00MiB:261MiB:260MiB:fat32:EFI system partition:boot, esp;
2:261MiB:277MiB:16.0MiB::Microsoft reserved partition:msftres;
3:277MiB:406947MiB:406670MiB:ntfs:Basic data partition:msftdata;
1:406947MiB:487389.5MiB:80442.5MiB:free;
4:487389.5MiB:488385MiB:995.5MiB:ntfs::hidden, diag;
1:488385MiB:488386MiB:0.98MiB:free;
"""


def helper(
    script: str, *args: str, stdin: str = ""
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            BASH,
            "-p",
            "-euc",
            f'source "$1"; shift; {script}',
            "dual-boot-test",
            str(PRIVATE_STATE),
            *args,
        ],
        input=stdin,
        capture_output=True,
        check=False,
        text=True,
        timeout=20,
    )


def snapshot_line(node: str, start: int, size: int, ptype: str, partuuid: str) -> str:
    return f"{node} {start} {size} {ptype} {partuuid}"


BEFORE = "\n".join(
    [
        snapshot_line("/dev/sda1", 1 * MIB, 260 * MIB, ESP, "11111111-aaaa"),
        snapshot_line("/dev/sda2", 261 * MIB, 16 * MIB, MSR, "22222222-bbbb"),
        snapshot_line("/dev/sda3", 277 * MIB, 200 * GIB, BASIC, "33333333-cccc"),
        snapshot_line("/dev/sda4", 400 * GIB, 1 * GIB, WINRE, "44444444-dddd"),
    ]
)
REGION = (str(201 * GIB), str(399 * GIB))
NEW = snapshot_line("/dev/sda5", 201 * GIB, 100 * GIB, LINUX, "55555555-eeee")


class DualBootHelperTest(unittest.TestCase):
    def ok(self, script: str, *args: str, stdin: str = "") -> str:
        result = helper(script, *args, stdin=stdin)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def refused(self, script: str, *args: str, stdin: str = "") -> None:
        result = helper(script, *args, stdin=stdin)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout.strip(), "")

    def test_largest_free_region_keeps_guard_from_neighbours(self) -> None:
        self.assertEqual(
            self.ok("securityops_largest_free_region", stdin=WINDOWS_PARTED),
            "406948 487388 80440",
        )
        full = "BYT;\n/dev/sda:1000MiB:scsi:512:512:gpt:x:;\n1:1MiB:999MiB:998MiB:ext4::;\n"
        self.assertEqual(self.ok("securityops_largest_free_region", stdin=full), "")

    def test_disk_tags_and_esp(self) -> None:
        self.assertEqual(
            self.ok("securityops_disk_tags", stdin=WINDOWS_LSBLK),
            "windows bitlocker esp",
        )
        self.assertEqual(
            self.ok("securityops_find_esp", stdin=WINDOWS_LSBLK), "/dev/nvme0n1p1"
        )
        luks = 'NAME="/dev/sdb1" TYPE="part" FSTYPE="crypto_LUKS" PARTTYPE=""'
        self.assertEqual(self.ok("securityops_disk_tags", stdin=luks), "linux")
        self.assertEqual(self.ok("securityops_disk_tags", stdin=""), "")

    def test_find_esp_refuses_missing_or_ambiguous_esp(self) -> None:
        self.refused("securityops_find_esp", stdin='NAME="/dev/sdb" TYPE="disk"')
        two = (
            WINDOWS_LSBLK
            + f'\nNAME="/dev/nvme0n1p9" TYPE="part" FSTYPE="vfat" PARTTYPE="{ESP}"'
        )
        self.refused("securityops_find_esp", stdin=two)

    def test_fat_uuid_and_sizes(self) -> None:
        self.assertEqual(helper("securityops_valid_fat_uuid 1A2B-3C4D").returncode, 0)
        self.assertNotEqual(
            helper('securityops_valid_fat_uuid "1A2B-3C4D\\")"').returncode, 0
        )
        self.assertEqual(self.ok("securityops_human_mib 512"), "512 MiB")
        self.assertEqual(self.ok("securityops_human_mib 71680"), "70.0 GiB")

    def test_alongside_accepts_exactly_one_new_partition_in_region(self) -> None:
        after = f"{BEFORE}\n{NEW}"
        self.assertEqual(
            self.ok('securityops_alongside_new_partition "$@"', BEFORE, after, *REGION),
            NEW,
        )

    def test_alongside_refuses_any_change_to_existing_partitions(self) -> None:
        call = 'securityops_alongside_new_partition "$@"'
        moved = BEFORE.replace(f"{277 * MIB} {200 * GIB}", f"{277 * MIB} {199 * GIB}")
        self.refused(call, BEFORE, f"{moved}\n{NEW}", *REGION)
        retyped = BEFORE.replace(f"{WINRE} 44444444", f"{LINUX} 44444444")
        self.refused(call, BEFORE, f"{retyped}\n{NEW}", *REGION)
        renumbered = BEFORE.replace("/dev/sda4", "/dev/sda6")
        self.refused(call, BEFORE, f"{renumbered}\n{NEW}", *REGION)
        dropped = "\n".join(BEFORE.splitlines()[:-1])
        self.refused(call, BEFORE, f"{dropped}\n{NEW}", *REGION)

    def test_alongside_refuses_bad_new_partitions(self) -> None:
        call = 'securityops_alongside_new_partition "$@"'
        self.refused(call, BEFORE, BEFORE, *REGION)  # nothing created
        second = snapshot_line("/dev/sda6", 302 * GIB, 61 * GIB, LINUX, "66666666-ffff")
        self.refused(call, BEFORE, f"{BEFORE}\n{NEW}\n{second}", *REGION)
        outside = snapshot_line("/dev/sda5", 200 * GIB, 100 * GIB, LINUX, "5555")
        self.refused(call, BEFORE, f"{BEFORE}\n{outside}", *REGION)
        past_end = snapshot_line("/dev/sda5", 301 * GIB, 99 * GIB, LINUX, "5555")
        self.refused(call, BEFORE, f"{BEFORE}\n{past_end}", *REGION)
        small = snapshot_line("/dev/sda5", 201 * GIB, 59 * GIB, LINUX, "5555")
        self.refused(call, BEFORE, f"{BEFORE}\n{small}", *REGION)
        wrong_type = snapshot_line("/dev/sda5", 201 * GIB, 100 * GIB, BASIC, "5555")
        self.refused(call, BEFORE, f"{BEFORE}\n{wrong_type}", *REGION)
        no_uuid = f"/dev/sda5 {201 * GIB} {100 * GIB} {LINUX}"
        self.refused(call, BEFORE, f"{BEFORE}\n{no_uuid}", *REGION)
        self.refused(call, BEFORE, f"{BEFORE}\n{NEW}", "x", REGION[1])


@unittest.skipUnless(
    shutil.which("parted") and shutil.which("sfdisk"), "parted/sfdisk missing"
)
class AlongsideWindowsImageTest(unittest.TestCase):
    """The installer's real parted steps on a sparse Windows 11 disk image."""

    def run_ok(self, *cmd: str, stdin: str | None = None) -> str:
        result = subprocess.run(
            cmd, input=stdin, capture_output=True, text=True, check=False
        )
        self.assertEqual(result.returncode, 0, f"{cmd}: {result.stdout}{result.stderr}")
        return result.stdout

    def snapshot(self, image: Path) -> str:
        table = json.loads(self.run_ok("sfdisk", "-J", str(image)))["partitiontable"]
        sector = table.get("sectorsize", 512)
        return "\n".join(
            snapshot_line(
                "/dev/" + Path(p["node"]).name,  # image file -> /dev-style node
                p["start"] * sector,
                p["size"] * sector,
                p["type"].lower(),
                p["uuid"].lower(),
            )
            for p in table["partitions"]
        )

    def test_mkpart_in_free_space_leaves_windows_untouched(self) -> None:
        with tempfile.TemporaryDirectory(prefix="securityops-dualboot-") as tmp:
            image = Path(tmp) / "windows11.img"
            with image.open("wb") as disk:
                disk.truncate(160 * GIB)  # sparse
            # C: ends 300 KiB past a MiB boundary; WinRE sits at the disk end.
            layout = (
                "label: gpt\n"
                f'start=2048, size=532480, type={ESP}, name="EFI system partition"\n'
                f'start=534528, size=32768, type={MSR}, name="Microsoft reserved partition"\n'
                f'start=567296, size=167772760, type={BASIC}, name="Basic data partition"\n'
                f"start=333445120, size=2097152, type={WINRE}\n"
            )
            self.run_ok("sfdisk", "--quiet", str(image), stdin=layout)
            before = self.snapshot(image)
            starts = [int(line.split()[1]) for line in before.splitlines()]
            with image.open("r+b") as disk:
                for offset in starts:
                    disk.seek(offset)
                    disk.write(os.urandom(65536))
            marks = []
            with image.open("rb") as disk:
                for offset in starts:
                    disk.seek(offset)
                    marks.append(disk.read(65536))

            printed = self.run_ok(
                "parted", "-m", "-s", str(image), "unit", "MiB", "print", "free"
            )
            region = helper("securityops_largest_free_region", stdin=printed)
            self.assertEqual(region.returncode, 0, region.stderr)
            start, end, size = (int(x) for x in region.stdout.split())
            self.assertGreaterEqual(size, 64 * 1024)

            # The exact command security-ops-install runs in alongside mode.
            self.run_ok(
                "parted",
                "-s",
                "-a",
                "optimal",
                str(image),
                "unit",
                "MiB",
                "mkpart",
                "securityops-root",
                str(start),
                str(end),
            )

            after = self.snapshot(image)
            accepted = helper(
                'securityops_alongside_new_partition "$@"',
                before,
                after,
                str(start * MIB),
                str((end + 1) * MIB),
            )
            self.assertEqual(accepted.returncode, 0, accepted.stderr)
            self.assertEqual(accepted.stdout.split()[3], LINUX)
            with image.open("rb") as disk:
                for offset, mark in zip(starts, marks):
                    disk.seek(offset)
                    self.assertEqual(disk.read(65536), mark, "Windows data changed")


@unittest.skipUnless((PROFILE / "bin/guile").exists(), "Guix Guile is unavailable")
class WindowsChainloadConfigTest(unittest.TestCase):
    def generate(self, *extra: str) -> tuple[subprocess.CompletedProcess[str], str]:
        with tempfile.TemporaryDirectory(prefix="securityops-chainload-") as tmp:
            out = Path(tmp) / "config.scm"
            result = subprocess.run(
                [
                    str(GENERATOR),
                    "--out",
                    str(out),
                    "--host",
                    "laptop",
                    "--user",
                    "ana",
                    "--fullname",
                    "Ana",
                    "--locale",
                    "pt_BR.UTF-8",
                    "--tz",
                    "America/Sao_Paulo",
                    "--keymap",
                    "br",
                    "--xkbvariant",
                    "abnt2",
                    "--desktop",
                    "sway",
                    "--fs",
                    "ext4",
                    "--encrypt",
                    "no",
                    "--root-uuid",
                    "11111111-1111-1111-1111-111111111111",
                    "--efi-uuid",
                    "8A4E-1F2C",
                    "--luks-uuid",
                    "",
                    *extra,
                ],
                capture_output=True,
                check=False,
                text=True,
                timeout=60,
            )
            body = out.read_text(encoding="utf-8") if out.exists() else ""
            if body:
                parsed = subprocess.run(
                    [
                        str(PROFILE / "bin/guile"),
                        "-c",
                        (
                            "(call-with-input-file (cadr (command-line)) "
                            "(lambda (p) (let loop () (let ((x (read p))) "
                            "(unless (eof-object? x) (loop))))))"
                        ),
                        str(out),
                    ],
                    capture_output=True,
                    check=False,
                    text=True,
                    timeout=30,
                )
                self.assertEqual(parsed.returncode, 0, parsed.stderr)
            return result, body

    def test_chainload_entry_targets_shared_esp(self) -> None:
        result, body = self.generate("--windows-chainload", "yes")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("@@", body)
        self.assertIn('(chain-loader "/EFI/Microsoft/Boot/bootmgfw.efi")', body)
        self.assertIn('(device (uuid "8A4E-1F2C" \'fat32))', body)
        self.assertIn('(label "Windows")', body)
        self.assertIn("(bootloader securityops-grub-efi-bootloader)", body)

    def test_default_and_explicit_no_have_no_menu_entries(self) -> None:
        for extra in ((), ("--windows-chainload", "no")):
            result, body = self.generate(*extra)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn("menu-entries", body)
            self.assertNotIn("@@", body)

    def test_rejects_unknown_values_and_malformed_efi_uuid(self) -> None:
        result, _ = self.generate("--windows-chainload", "maybe")
        self.assertNotEqual(result.returncode, 0)
        result, _ = self.generate(
            "--efi-uuid", '8A4E-1F2C" ))', "--windows-chainload", "yes"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid EFI partition UUID", result.stderr)


class InstallerStructureTest(unittest.TestCase):
    def setUp(self) -> None:
        self.text = INSTALLER.read_text(encoding="utf-8")

    def branch(self) -> list[str]:
        start = self.text.index(
            "# --- add ONE partition in the largest unallocated region"
        )
        end = self.text.index("# --- partition: GPT, 512M ESP + rest for root", start)
        return [
            line
            for line in self.text[start:end].splitlines()
            if not line.lstrip().startswith("#")
        ]

    def test_alongside_branch_never_wipes_labels_or_formats(self) -> None:
        code = "\n".join(self.branch())
        for forbidden in (
            "wipefs",
            "mklabel",
            "mkfs",
            "resizepart",
            "ntfsresize",
            "resize2fs",
            "rm ",
        ):
            self.assertNotIn(forbidden, code)
        self.assertIn("P1=$ESP_DEV", code)
        self.assertIn("securityops_alongside_new_partition", code)

    def test_esp_format_is_erase_only(self) -> None:
        mkfs = self.text.index('mkfs.fat -F32 -n EFI "$P1"')
        erase = self.text.index("# --- partition: GPT, 512M ESP + rest for root")
        alongside = self.text.index(
            "# --- add ONE partition in the largest unallocated region"
        )
        self.assertLess(alongside, erase)
        self.assertLess(erase, mkfs)

    def test_reviewed_table_is_rechecked_before_first_write(self) -> None:
        recheck = self.text.index('[ "$SNAP_BEFORE" = "$SNAP_SELECTED" ]')
        first_write = self.text.index("WIPED=1 ")
        self.assertLess(recheck, first_write)

    def test_every_layout_gate_dispatches_by_mode(self) -> None:
        body = self.text[self.text.index("validate_created_partition_layout(){") :]
        head = body[: body.index("local p1_real")]
        self.assertIn("validate_alongside_partition_layout", head)

    def test_plain_word_confirmation_and_live_medium_excluded(self) -> None:
        self.assertIn('[ "$CONFIRM" = "$CONFIRM_WORD" ]', self.text)
        self.assertNotIn("type the target device path", self.text)
        survey = self.text.index('for candidate_disk in "${ALL_DISKS[@]}"')
        self.assertIn("is_live_backing_disk", self.text[survey : survey + 400])
        self.assertLess(self.text.index("LIVE_BACKING_DISKS=()"), survey)

    def test_secure_boot_remains_fail_closed(self) -> None:
        enabled = self.text.index("  enabled)\n    die ")
        self.assertIn("Turn Secure Boot off", self.text[enabled : enabled + 900])


if __name__ == "__main__":
    unittest.main()
