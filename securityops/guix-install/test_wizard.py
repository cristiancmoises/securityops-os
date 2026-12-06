# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=60e84b01031958c39974aef01564005b owner="Cristian Cezar Mois\u00e9s"
"""Accepting terminal defaults must retain the selected installation preset."""

# Copyright © 2026 Cristian Cezar Moisés
# SPDX-License-Identifier: AGPL-3.0-or-later

import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from guix_installer import core
from guix_installer.__main__ import choose_options
from guix_installer.securityops_os import activate

# Runs in a child process: activation rewires `core' for the whole interpreter.
OFFLINE_RELEASE_PIN = """
import json, urllib.request
from pathlib import Path
from guix_installer import core
from guix_installer.securityops_os import activate

def offline(*args, **kwargs):
    raise OSError("network disabled for this test")

urllib.request.urlopen = offline
activate(core)
kernel = json.loads(
    Path("securityops-source/securityops/settings.json").read_text())["kernel"]
assert core.kernels.resolve(kernel["version"]) == (kernel["version"], kernel["sha256"])
"""


class ReleaseKernelPinTests(unittest.TestCase):
    def test_release_kernel_plans_without_network(self):
        subprocess.run(
            [sys.executable, "-B", "-c", OFFLINE_RELEASE_PIN], check=True, timeout=60
        )

    def test_conflicting_bundled_hash_is_refused(self):
        version = min(core.kernels.BUNDLED_SHA256)
        with tempfile.TemporaryDirectory() as root:
            settings = Path(root) / "securityops-source/securityops/settings.json"
            settings.parent.mkdir(parents=True)
            settings.write_text(
                json.dumps({"kernel": {"version": version, "sha256": "0" * 64}})
            )
            with self.assertRaisesRegex(ValueError, "conflicts"):
                activate(core, Path(root))
        self.assertFalse(getattr(core, "_securityops_adapter_ready", False))


class WizardPresetTests(unittest.TestCase):
    def wizard(self, options, answer=""):
        with (
            patch("builtins.input", return_value=answer),
            patch.object(core, "inventory", return_value=[]),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            return choose_options(options, "en")

    def test_blank_answers_preserve_securityops_preset(self):
        options = core.Options(
            mode="system",
            desktop="sway",
            kernel="securityops",
            kernel_version="7.3.5",
            browsers=("torbrowser",),
            default_browser="torbrowser",
            channels=core.channels_catalog.OPTIONAL_NAMES,
        )
        self.assertEqual(
            self.wizard(options),
            core.Options(
                mode="system",
                desktop="sway",
                kernel="securityops",
                kernel_version="7.3.5",
                browsers=("torbrowser",),
                default_browser="torbrowser",
                channels=core.channels_catalog.OPTIONAL_NAMES,
            ),
        )

    def test_blank_answers_preserve_explicit_kernel_config(self):
        options = core.Options(
            mode="system",
            kernel="zen",
            kernel_version="7.3.5",
            kernel_config="/fixture/custom.config",
        )
        result = self.wizard(options)
        self.assertEqual(
            (result.mode, result.kernel, result.kernel_version, result.kernel_config),
            ("system", "zen", "7.3.5", "/fixture/custom.config"),
        )

    def test_manager_default_remains_manager(self):
        self.assertEqual(self.wizard(core.Options()).mode, "manager")


if __name__ == "__main__":
    unittest.main()
