# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=d09bce2909eb57d9b58dac267e03894f owner="Cristian Cezar Mois\u00e9s"
"""Exercise package-provider selection with real Guix package objects."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = r"""
(use-modules (guix packages) (srfi srfi-1) (securityops package-selection)
             ((securityops packages tor) #:prefix tor:)
             ((securityops packages librewolf) #:prefix browser:)
             ((securityops packages mpv) #:prefix player:)
             ((securityops packages video) #:prefix video:)
             ((securityops packages shells) #:prefix shell:))
(define mode (cadr (command-line)))
(cond
 ((string=? mode "providers")
  (for-each
   (lambda (expected)
     (let* ((spec (string-append (package-name expected) "@"
                                 (package-version expected)))
            (selected (car (securityops-specifications->packages (list spec)))))
       (unless (and (eq? (car selected) expected)
                    (equal? (cdr selected) '("out")))
         (error "channel provider replaced" spec))))
   (list tor:torbrowser browser:librewolf video:ffmpeg video:vlc player:mpv)))
 ((string=? mode "prefix")
  (unless (eq? (caar (securityops-specifications->packages '("fish@4.9")))
                shell:fish)
    (error "version prefix selected another provider")))
 ((string=? mode "mpv-ffmpeg")
  (let* ((player (caar (securityops-specifications->packages '("mpv"))))
         (propagated (assoc "ffmpeg" (package-propagated-inputs player)))
         (inputs (append (package-inputs player)
                         (package-propagated-inputs player)))
         (codecs (filter (lambda (input)
                           (string=? (package-name (cadr input)) "ffmpeg"))
                         inputs)))
    (unless (and propagated (eq? (cadr propagated) video:ffmpeg)
                 (pair? codecs)
                 (every (lambda (input) (eq? (cadr input) video:ffmpeg)) codecs))
      (error "mpv inherits a different FFmpeg build/propagation provider"
             (map (lambda (input) (package-version (cadr input))) codecs)
             (package-version video:ffmpeg)))))
 ((string=? mode "output")
  (let ((selected (car (securityops-specifications->packages '("glib:bin")))))
    (unless (and (string=? (package-name (car selected)) "glib")
                 (equal? (cdr selected) '("bin")))
      (error "ordinary package/output selection changed"))))
 ((string=? mode "bad-output")
  (securityops-specifications->packages '("fish@4.9:no-such-output")))
 ((string=? mode "bad-version")
  (securityops-specifications->packages '("fish@0.0.0")))
 (else (error "unknown fixture")))
(display "SELECTION_OK\n")
"""


class PackageSelectionTests(unittest.TestCase):
    def run_selection(self, mode: str) -> subprocess.CompletedProcess[str]:
        guix = shutil.which("guix")
        if guix is None:
            self.fail("Guix is required; missing tools are not PASS")
        environment = dict(os.environ, GUILE_AUTO_COMPILE="0")
        environment["GUIX_DAEMON_SOCKET"] = "/nonexistent/securityops-test-no-daemon"
        with tempfile.TemporaryDirectory(prefix="securityops-selection-") as directory:
            script = Path(directory) / "check.scm"
            script.write_text(CHECK, encoding="utf-8")
            return subprocess.run(
                [guix, "repl", "-q", "-L", str(ROOT), "--", str(script), mode],
                cwd=ROOT,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )

    def test_reviewed_channel_providers_win_name_collisions(self):
        result = self.run_selection("providers")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "SELECTION_OK\n")

    def test_guix_version_prefix_semantics_are_preserved(self):
        result = self.run_selection("prefix")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_mpv_build_and_propagated_ffmpeg_match_the_system(self):
        result = self.run_selection("mpv-ffmpeg")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_nonpreferred_packages_keep_the_requested_output(self):
        result = self.run_selection("output")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_outputs_are_rejected(self):
        result = self.run_selection("bad-output")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no-such-output", result.stderr)
        self.assertNotIn("SELECTION_OK", result.stdout)

    def test_unavailable_versions_are_rejected(self):
        result = self.run_selection("bad-version")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("0.0.0", result.stderr)
        self.assertNotIn("SELECTION_OK", result.stdout)
