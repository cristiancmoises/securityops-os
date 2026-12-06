# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=82ad2dd37d9f5c02b93c410066b04435 owner="Cristian Cezar Mois\u00e9s"
"""Check the real Home selection against system package overrides."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = r"""
(use-modules (guix packages) (srfi srfi-1) (securityops settings)
             (gnu home) (gnu home services) (gnu services)
             ((securityops packages shells) #:prefix curated:))
(define mode (cadr (command-line)))
(define additions
  (cond ((string=? mode "default-outputs") '("fish@4.9.3" "mpv@0.42.0:out"))
        ((string=? mode "other-output") '("ffmpeg@9.0.2:debug" "fish@4.9.3:debug"))
        ((string=? mode "no-overrides") '())
        (else (error "unknown fixture"))))
(module-set! (resolve-module '(securityops settings)) '%package-additions additions)
(module-set! (resolve-module '(securityops settings)) '%package-removals '("zip"))
(define home (resolve-module '(securityops home)))
(define original-packages (module-ref home '%curated-home-packages))
(define original (map package-name original-packages))
(define selected
  (map package-name (module-ref home '%home-packages)))
(for-each (lambda (name)
            (unless (member name original) (error "fixture program absent" name)))
          '("fish" "mpv" "ffmpeg" "git" "zip"))
(when (member "zip" selected) (error "removal mask lost"))
(for-each
 (lambda (name)
   (let ((overridden? (and (string=? mode "default-outputs")
                           (member name '("fish" "mpv")))))
     (unless (eq? (not (not (member name selected))) (not overridden?))
       (error "Home shadows an override or drops an unrelated output" name))))
 '("fish" "mpv" "ffmpeg" "git"))
(define folded
  (service-value
   (fold-services
    (home-environment-services (module-ref home '%home-environment))
    #:target-type home-profile-service-type)))
(define folded-fish
  (filter-map (lambda (item)
                (let ((package (if (pair? item) (car item) item)))
                  (and (package? package)
                       (string=? (package-name package) "fish") package)))
              folded))
(define expected-fish
  (if (string=? mode "default-outputs") curated:fish
      (find (lambda (package) (string=? (package-name package) "fish"))
            original-packages)))
(unless (and (pair? folded-fish)
             (every (lambda (package) (eq? package expected-fish)) folded-fish))
  (error "folded Home service shadows the selected Fish provider"
         (map package-version folded-fish) (package-version expected-fish)))
(display "HOME_SELECTION_OK\n")
"""


class HomePackageOverrideTests(unittest.TestCase):
    def check_selection(self, mode):
        guix = shutil.which("guix")
        if guix is None:
            self.fail("Guix is required; missing tools are not PASS")
        environment = dict(os.environ, GUILE_AUTO_COMPILE="0")
        environment["GUIX_DAEMON_SOCKET"] = "/nonexistent/securityops-test-no-daemon"
        with tempfile.TemporaryDirectory(
            prefix="securityops-home-selection-"
        ) as folder:
            script = Path(folder) / "check.scm"
            script.write_text(CHECK, encoding="utf-8")
            result = subprocess.run(
                [guix, "repl", "-q", "-L", str(ROOT), "--", str(script), mode],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "HOME_SELECTION_OK\n")

    def test_system_default_outputs_take_precedence(self):
        self.check_selection("default-outputs")

    def test_other_outputs_keep_home_executables(self):
        self.check_selection("other-output")

    def test_unmodified_programs_and_removals_are_preserved(self):
        self.check_selection("no-overrides")
