# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=c08ac5d8b6735509bda89a4b76a14d1f owner="Cristian Cezar Mois\u00e9s"
"""Check package phase contracts without executing upstream downloaders."""

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = r"""
(use-modules (guix packages) (guix gexp) (guix build utils)
             (guix build gnu-build-system) (securityops packages guix-install))
(let* ((arguments (package-arguments guix-install))
       (expression (gexp->approximate-sexp (cadr (memq #:phases arguments))))
       (builder (make-module))
       ;; Approximate paths occur only inside phase procedures. Creating the
       ;; phase list neither lowers inputs nor invokes a builder or downloader.
       (phases
        (begin
          (module-use! builder (resolve-interface '(guile)))
          (module-use! builder (resolve-interface '(guix build utils)))
          (module-use! builder (resolve-interface '(guix build gnu-build-system)))
          (when (getenv "SECURITYOPS_TEST_PYTHON")
            ;; Guix replaces store references with (*approximate*). Configure's
            ;; only such input is TZDIR; path discovery and setenv remain real.
            (module-define! builder '*approximate*
              (lambda () (getenv "SECURITYOPS_TEST_TZDIR"))))
          ;; The builder embeds #:phases in an expression position. Top-level
          ;; eval would incorrectly accept definitions inside its begin form.
          (eval `(let ((effective-phases ,expression)) effective-phases)
                builder))))
  (when (assq 'bootstrap phases)
    (display "The Python package would execute upstream's network bootstrap.sh\n"
             (current-error-port))
    (exit 1))
  (for-each
   (lambda (name)
     (unless (and=> (assq name phases) (lambda (entry) (procedure? (cdr entry))))
       (display "Required native installer phase is missing: " (current-error-port))
       (write name (current-error-port))
       (newline (current-error-port))
       (exit 1)))
   '(unpack release-inputs configure check install check-installed-interfaces))
  (when (getenv "SECURITYOPS_TEST_PYTHON")
    (catch #t
      (lambda ()
        ((cdr (assq 'configure phases))
         #:inputs (list (cons "python" (getenv "SECURITYOPS_TEST_PYTHON"))
                        (cons "python-tk" (getenv "SECURITYOPS_TEST_PYTHON_TK")))))
      (lambda (key . arguments)
        (display "Tk configure phase rejected runtime inputs\n" (current-error-port))
        (write key (current-error-port))
        (newline (current-error-port))
        (exit 1)))
    (unless (and (equal? (getenv "GUIX_PYTHONPATH")
                        (getenv "SECURITYOPS_TEST_EXPECTED_TK_PATH"))
                 (equal? (getenv "PYTHONPATH")
                         (string-append (getcwd) ":"
                           (getenv "SECURITYOPS_TEST_EXPECTED_TK_PATH"))))
      (display "Configure did not expose both split Python runtime paths\n"
               (current-error-port))
      (exit 1)))
  (display "GUIX_INSTALL_PHASE_GRAPH_OK\n"))
"""


class GuixInstallPackageTests(unittest.TestCase):
    def phase_check(self, **extra_environment):
        guix = shutil.which("guix")
        self.assertIsNotNone(guix, "Guix is required; missing tools are not PASS")
        assert guix is not None
        environment = os.environ.copy()
        environment["GUIX_DAEMON_SOCKET"] = "/nonexistent/securityops-test-no-daemon"
        environment["GUILE_AUTO_COMPILE"] = "0"
        environment.update(extra_environment)
        with tempfile.TemporaryDirectory(
            prefix="securityops-installer-phases-"
        ) as temporary:
            script = Path(temporary) / "check.scm"
            script.write_text(CHECK)
            result = subprocess.run(
                [guix, "repl", "-q", "-L", str(ROOT), "--", str(script)],
                env=environment,
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
            )
        return result

    def test_python_package_never_runs_upstream_network_bootstrap(self):
        result = self.phase_check()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "GUIX_INSTALL_PHASE_GRAPH_OK\n")

    def test_tk_paths_follow_split_python_outputs_and_reject_ambiguity(self):
        with tempfile.TemporaryDirectory(
            prefix="securityops-python-outputs-"
        ) as temporary:
            root = Path(temporary)
            python = root / "python"
            python_tk = root / "python-tk"
            modules = python / "lib/python3.12/tkinter"
            extensions = python_tk / "lib/python3.12/site-packages"
            modules.mkdir(parents=True)
            extensions.mkdir(parents=True)
            (modules / "__init__.py").touch()
            extension = extensions / "_tkinter.cpython-312-x86_64-linux-gnu.so"
            duplicate = extensions / "_tkinter.duplicate.so"
            for variant, expected_exit in (
                ("complete", 0),
                ("missing", 1),
                ("ambiguous", 1),
            ):
                with self.subTest(variant=variant):
                    if variant == "complete":
                        extension.touch()
                    elif variant == "missing":
                        extension.unlink()
                    else:
                        extension.touch()
                        duplicate.touch()
                    result = self.phase_check(
                        SECURITYOPS_TEST_PYTHON=str(python),
                        SECURITYOPS_TEST_PYTHON_TK=str(python_tk),
                        SECURITYOPS_TEST_TZDIR=str(root),
                        SECURITYOPS_TEST_EXPECTED_TK_PATH=f"{modules.parent}:{extensions}",
                    )
                    if expected_exit == 0:
                        self.assertEqual(
                            result.returncode, 0, result.stdout + result.stderr
                        )
                    else:
                        self.assertNotEqual(
                            result.returncode, 0, result.stdout + result.stderr
                        )
