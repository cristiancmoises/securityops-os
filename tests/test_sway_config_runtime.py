# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=104b824116755c598dff739e97e3dfe0 owner="Cristian Cezar Mois\u00e9s"
"""Validate live and installed Sway configurations with the real parser."""

import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from test_desktop_choices import generate

ROOT = Path(__file__).resolve().parents[1]
RENDER = r"""
(use-modules (guix gexp))
(define (mixed-text-file name . fragments) (apply string-append fragments))
(define %wallpaper (caddr (command-line)))
(define %wallpaper-path %wallpaper)
(let ((wanted (string->symbol (cadddr (command-line)))))
  (call-with-input-file (cadr (command-line))
    (lambda (port)
      (let loop ((form (read port)))
        (when (eof-object? form) (error "Sway config definition missing"))
        (if (and (pair? form) (eq? (car form) 'define)
                 (eq? (cadr form) wanted))
            (display (eval (caddr form) (current-module)))
            (loop (read port)))))))
"""
INSTALLED = r"""
(use-modules (guix gexp))
(define matches '())
(define (walk form)
  (when (pair? form)
    (when (and (eq? (car form) 'plain-file)
               (pair? (cdr form)) (equal? (cadr form) "sway-config")
               (pair? (cddr form)) (string? (caddr form)))
      (set! matches (cons (caddr form) matches)))
    (walk (car form))
    (walk (cdr form))))
(call-with-input-file (cadr (command-line))
  (lambda (port)
    (let loop ((form (read port)))
      (unless (eof-object? form)
        (walk form)
        (loop (read port))))))
(unless (= (length matches) 1) (error "one installed Sway skeleton required"))
(display (car matches))
"""


class SwayConfigRuntimeTests(unittest.TestCase):
    def parse_config(self, config: str) -> subprocess.CompletedProcess[str]:
        # Wayland sockets must fit Linux's 108-byte UNIX socket path limit,
        # even when the evaluator supplies a deeply nested TMPDIR.
        with tempfile.TemporaryDirectory(
            prefix="securityops-sway-", dir="/tmp"
        ) as directory:
            runtime = Path(directory)
            runtime.chmod(0o700)
            config_path = runtime / "config"
            config_path.write_text(config, encoding="utf-8")
            environment = dict(os.environ)
            for variable in ("SWAYSOCK", "WAYLAND_DISPLAY", "DISPLAY"):
                environment.pop(variable, None)
            environment.update(
                WLR_BACKENDS="headless",
                WLR_RENDERER="pixman",
                XDG_RUNTIME_DIR=str(runtime),
            )
            return subprocess.run(
                ["sway", "-C", "-d", "-c", str(config_path)],
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    def test_parser_rejects_the_original_inline_block(self) -> None:
        result = self.parse_config("input type:pointer { accel_profile flat }\n")
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn("Unmatched '}'", result.stderr)

    def test_parser_works_with_a_long_temporary_directory(self) -> None:
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            deep = Path(directory) / ("nested-" * 20)
            deep.mkdir()
            self.assertGreater(len(str(deep)), 108)
            with patch("tempfile.tempdir", str(deep)):
                result = self.parse_config(
                    "input type:pointer {\n accel_profile flat\n}\n"
                )
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_live_and_fallback_configs_parse(self) -> None:
        for source, symbol in (
            ("home.scm", "%sway-config"),
            ("sessions.scm", "%sway-config-fallback"),
        ):
            with self.subTest(source=source):
                rendered = subprocess.run(
                    [
                        "guile",
                        "--no-auto-compile",
                        "-c",
                        RENDER,
                        str(ROOT / "securityops" / source),
                        str(ROOT / "assets" / "sec.png"),
                        symbol,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                parsed = self.parse_config(rendered.stdout)
                self.assertEqual(parsed.returncode, 0, parsed.stderr)

    def test_generated_installed_sway_skeleton_parses(self) -> None:
        with tempfile.TemporaryDirectory(
            prefix="securityops-installed-sway-"
        ) as directory:
            configuration = Path(directory) / "system.scm"
            generated = generate(configuration, "sway")
            self.assertEqual(generated.returncode, 0, generated.stderr)
            rendered = subprocess.run(
                ["guile", "--no-auto-compile", "-c", INSTALLED, str(configuration)],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            parsed = self.parse_config(rendered.stdout)
            self.assertEqual(parsed.returncode, 0, parsed.stderr)


if __name__ == "__main__":
    unittest.main()
