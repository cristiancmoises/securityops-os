# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=0b8a380e3d145c5a8d30ecd5e6564a6b owner="Cristian Cezar Mois\u00e9s"
"""Reconcile declared system and folded Home manifests with package overrides."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = r"""
(use-modules (gnu system) (gnu packages) (gnu home) (gnu services)
             (gnu home services) (guix packages) (guix profiles) (guix describe)
             (srfi srfi-1) (securityops settings) (securityops package-selection))
(define root (cadr (command-line)))
(define mode (caddr (command-line)))
(parameterize ((%package-module-path
                (cons (cons root "securityops/packages")
                      (append %default-package-module-path (package-path-entries)))))
  (let* ((os (load (string-append root "/config.scm")))
         (home (module-ref (resolve-module '(securityops home)) '%home-environment))
         (packages
          (cond ((string=? mode "system") (operating-system-packages os))
                ((string=? mode "home")
                 (service-value
                  (fold-services (home-environment-services home)
                                 #:target-type home-profile-service-type)))
                (else (error "unknown profile fixture"))))
         (entries (manifest-transitive-entries (packages->manifest packages)))
         (overrides (securityops-specifications->packages %package-additions)))
    (unless (pair? entries) (error "profile manifest is empty"))
    (for-each
     (lambda (entry)
       (let ((expected
              (find (lambda (item)
                      (and (string=? (package-name (car item))
                                     (manifest-entry-name entry))
                           (string=? (cadr item) "out")
                           (string=? (manifest-entry-output entry) "out")))
                    overrides)))
         (when (and expected (not (eq? (car expected) (manifest-entry-item entry))))
           (error "propagated profile entry shadows an explicit system override"
                  (manifest-entry-name entry) (manifest-entry-version entry)
                  (package-version (car expected))))))
     entries)
    (display "MANIFEST_OVERRIDES_OK\n")))
"""


class ManifestPackageOverrideTests(unittest.TestCase):
    def check_manifest(self, mode):
        guix = shutil.which("guix")
        if guix is None:
            self.fail("Guix is required; missing tools are not PASS")
        environment = dict(os.environ, GUILE_AUTO_COMPILE="0")
        environment["GUIX_DAEMON_SOCKET"] = "/nonexistent/securityops-test-no-daemon"
        with tempfile.TemporaryDirectory(prefix="securityops-manifest-") as folder:
            script = Path(folder) / "check.scm"
            script.write_text(CHECK, encoding="utf-8")
            result = subprocess.run(
                [
                    guix,
                    "repl",
                    "-q",
                    "-L",
                    str(ROOT),
                    "--",
                    str(script),
                    str(ROOT),
                    mode,
                ],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=90,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "MANIFEST_OVERRIDES_OK\n")

    def test_declared_system_manifest_preserves_overrides_transitively(self):
        self.check_manifest("system")

    def test_folded_home_manifest_preserves_overrides_transitively(self):
        self.check_manifest("home")
