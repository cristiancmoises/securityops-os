# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=a27ffc390fc75b11b0e299a06c5ac061 owner="Cristian Cezar Mois\u00e9s"
"""Check the distribution adapter without touching a real disk or daemon."""

import dataclasses
import importlib.util
import json
import shutil
import subprocess
import tempfile
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / "securityops/guix-install/securityops_os.py"
RELEASE_KERNEL = json.loads((ROOT / "securityops/settings.json").read_text())["kernel"]


@dataclasses.dataclass
class Options:
    mode: str = "system"
    disk: str = "/dev/read-only-fixture"
    hostname: str = "securityops"
    username: str = "guest"
    timezone: str = "UTC"
    locale: str = "en_US.utf8"
    keyboard: str = "us"
    desktop: str = "sway"
    terminals: tuple = ("wezterm",)
    default_terminal: str = "wezterm"
    browsers: tuple = ("torbrowser",)
    default_browser: str = "torbrowser"
    channels: tuple = (
        "nonguix",
        "radix",
        "rosenthal",
        "small-guix",
        "securityops",
        "gocix",
        "sops-guix",
    )
    kernel: str = "securityops"
    kernel_version: str = "7.3.5"
    kernel_config: str = ""


class GuixInstallIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="securityops-installer-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "securityops-source"
        (self.source / "securityops").mkdir(parents=True)
        (self.source / "securityops/settings.json").write_text(
            json.dumps(
                {
                    "kernel": {
                        "version": "7.3.5",
                        "sha256": RELEASE_KERNEL["sha256"],
                    }
                }
            )
        )
        for name in (
            "kernel.scm",
            "kernel-config.scm",
            "hardening.scm",
            "settings.scm",
        ):
            (self.source / "securityops" / name).write_text(";; provider fixture\n")
        (self.source / "channels.guix").write_text(";; authenticated graph fixture\n")
        for name in ("substitutes.securityops.com.br.pub", "ci.guix.gnu.org.pub"):
            (self.source / name).write_text("(public-key (ecc (curve Ed25519)))\n")
        generator = self.source / "securityops/installer/gen-config.sh"
        generator.parent.mkdir()
        shutil.copyfile(ROOT / "securityops/installer/gen-config.sh", generator)
        self.calls = []
        self.rendered = []

        def render(options, *args, **kwargs):
            self.rendered.append(dataclasses.replace(options))
            return (
                "(use-modules (gnu))\n(operating-system\n  (services %base-services))\n"
            )

        def run(args, **kwargs):
            self.calls.append((list(args), kwargs))
            return "native result"

        self.core = types.SimpleNamespace(
            InstallError=RuntimeError,
            validate_options=lambda options: None,
            render_config=render,
            check_kernel_defconfig=lambda *args, **kwargs: "custom config",
            run=run,
            kernels=types.SimpleNamespace(BUNDLED_SHA256={}),
            channels_catalog=types.SimpleNamespace(OPTIONAL_NAMES=Options().channels),
            BROWSER_CHOICES={
                "torbrowser": ("torbrowser", "(securityops packages tor)"),
                "chromium": ("ungoogled-chromium", "(securityops packages browsers)"),
            },
            BROWSER_BINARIES={"torbrowser": "torbrowser", "chromium": "chromium"},
        )
        spec = importlib.util.spec_from_file_location(
            "securityops_installer_glue", MODULE
        )
        self.assertIsNotNone(spec)
        assert spec is not None and spec.loader is not None
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.module.activate(self.core, self.root)

    def render(self, options=None):
        return self.core.render_config(
            options or Options(), "00000000-0000-0000-0000-000000000000", "1234-ABCD"
        )

    def test_default_kernel_uses_os_provider_and_trusted_farm_services(self):
        text = self.render()
        self.assertIn("(packages %installed-packages)", text)
        self.assertIn("(securityops-specifications->packages %package-additions)", text)
        self.assertIn("(kernel linux-securityops)", text)
        self.assertIn("(securityops kernel)", text)
        self.assertIn("%securityops-kernel-hardening-arguments", text)
        self.assertIn("(initrd microcode-initrd)", text)
        self.assertNotIn("customize-linux", text)
        self.assertIn("(guix-configuration", text)
        self.assertIn("%securityops-substitute-key", text)
        self.assertIn("%ci-substitute-key", text)
        for url in self.module.SUBSTITUTE_URLS:
            self.assertIn(url, text)
        self.assertIsNone(self.core.check_kernel_defconfig(Options()))

    def test_release_kernel_pin_is_registered_for_offline_planning(self):
        self.assertEqual(
            self.core.kernels.BUNDLED_SHA256, {"7.3.5": RELEASE_KERNEL["sha256"]}
        )

    def test_unpinned_release_kernel_is_refused(self):
        settings = self.source / "securityops/settings.json"
        settings.write_text(json.dumps({"kernel": {"version": "7.3.5"}}))
        core = types.SimpleNamespace(kernels=types.SimpleNamespace(BUNDLED_SHA256={}))
        with self.assertRaisesRegex(ValueError, "kernel hash"):
            self.module.activate(core, self.root)
        self.assertEqual(core.kernels.BUNDLED_SHA256, {})

    def test_generated_configuration_has_valid_guile_syntax(self):
        guile = shutil.which("guile")
        self.assertIsNotNone(guile, "Guile is required; a missing parser is not PASS")
        assert guile is not None
        config = self.root / "generated.scm"
        config.write_text(self.render())
        result = subprocess.run(
            [
                guile,
                "-c",
                "(call-with-input-file (cadr (command-line)) (lambda (port) (let loop () (unless (eof-object? (read port)) (loop)))))",
                str(config),
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_other_release_is_refused_before_native_commands(self):
        with self.assertRaisesRegex(RuntimeError, "7.3.5"):
            self.render(Options(kernel_version="7.3.4"))
        self.assertFalse(self.rendered)
        self.assertFalse(self.calls)
        options = Options(kernel_version="")
        self.render(options)
        self.assertEqual(options.kernel_version, "7.3.5")

    def test_explicit_custom_configuration_preserves_upstream_path(self):
        options = Options(kernel_config="/custom/defconfig", kernel_version="7.3.5")
        text = self.render(options)
        self.assertEqual(self.rendered[-1], options)
        self.assertNotIn("(kernel linux-securityops)", text)
        self.assertEqual(self.core.check_kernel_defconfig(options), "custom config")

    def test_init_stages_exact_provider_and_sets_both_substitute_options(self):
        executable = self.source / "securityopsctl"
        executable.write_text("#!/bin/sh\nexit 0\n")
        executable.chmod(0o4755)
        target = self.root / "target"
        (target / "etc").mkdir(parents=True)
        config = target / "etc/config.scm"
        config.write_text(self.render())
        args = [
            "guix",
            "time-machine",
            "-C",
            "channels.scm",
            "--",
            "system",
            "init",
            str(config),
            str(target),
            "--fallback",
        ]
        original = list(args)
        self.assertEqual(self.core.run(args), "native result")
        self.assertEqual(args, original)
        command = self.calls[-1][0]
        self.assertEqual(
            sum(item.startswith("--substitute-urls=") for item in command), 2
        )
        destination = target / "etc/securityops/src"
        self.assertEqual(command[command.index("-L") + 1], str(destination))
        for relative in self.module.PROVIDER_FILES:
            self.assertEqual(
                (destination / relative).read_bytes(),
                (self.source / relative).read_bytes(),
            )
        self.assertEqual(
            (destination / "securityopsctl").stat().st_mode & 0o7777, 0o755
        )
        self.assertEqual((destination / "channels.guix").stat().st_mode & 0o7777, 0o644)

    def test_prerequisite_build_loads_provider_without_staging_target(self):
        config = self.root / "check.scm"
        config.write_text(self.render())
        self.core.run(
            [
                "guix",
                "time-machine",
                "-C",
                "channels.scm",
                "--",
                "system",
                "build",
                "--dry-run",
                str(config),
            ]
        )
        command = self.calls[-1][0]
        self.assertEqual(command[command.index("-L") + 1], str(self.source))
        self.assertFalse((self.root / "etc").exists())

    def test_manager_commands_are_preserved(self):
        command = ["bash", "vendor/guix-install.sh"]
        environment = {"GNUPGHOME": "/private-fixture-keyring"}
        self.core.run(command, env=environment)
        self.assertEqual(self.calls, [(command, {"env": environment})])

    def test_existing_provider_is_not_overwritten(self):
        target = self.root / "target"
        destination = target / "etc/securityops/src"
        destination.mkdir(parents=True)
        sentinel = destination / "preserve"
        sentinel.write_text("existing state")
        config = target / "etc/config.scm"
        config.write_text(self.render())
        with self.assertRaises(RuntimeError):
            self.core.run(
                [
                    "guix",
                    "time-machine",
                    "-C",
                    "channels.scm",
                    "--",
                    "system",
                    "init",
                    str(config),
                    str(target),
                ]
            )
        self.assertEqual(sentinel.read_text(), "existing state")
        self.assertFalse(self.calls)

    def test_release_configuration_requires_supported_desktop_and_all_channels(self):
        for options in (Options(desktop="minimal"), Options(channels=())):
            with self.assertRaises(RuntimeError):
                self.render(options)
        self.assertFalse(self.calls)

    def test_selected_terminal_and_browser_are_in_packages_and_sway_bindings(self):
        text = self.render(Options(terminals=("foot",), default_terminal="foot"))
        self.assertIn(
            '(securityops-specifications->packages \'("foot" "torbrowser"))', text
        )
        self.assertIn("set $term foot\\n", text)
        self.assertIn("bindsym $mod+e exec torbrowser\\n", text)

    def test_provider_symlinks_are_refused_before_target_creation(self):
        (self.source / "unexpected").symlink_to(self.root / "outside")
        target = self.root / "target"
        (target / "etc").mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "unsafe entry"):
            self.module._stage_provider(self.source, target)
        self.assertFalse((target / "etc/securityops").exists())

    def test_browser_selection_reuses_current_os_chromium_provider(self):
        text = self.render(Options(browsers=("chromium",), default_browser="chromium"))
        self.assertIn('"ungoogled-chromium-bin"', text)
        self.assertNotIn('"ungoogled-chromium"', text)
        self.assertIn("bindsym $mod+e exec chromium\\n", text)
