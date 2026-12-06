;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=774289321ffe5415bf6359b080b61eb0 owner="Cristian Cezar Mois\u00e9s"
;;; SPDX-License-Identifier: AGPL-3.0-or-later
;; Internal entry for the authenticated time-machine worker.  repl -L keeps
;; the staged checkout available for explicit imports.  Enumerate packages
;; only under securityops/packages so discovery cannot execute other scripts.
(use-modules (gnu packages) (guix describe) (guix ui)
             (ice-9 match) (srfi srfi-1) (srfi srfi-13))

(define (canonical-directory? path)
  (and (string-prefix? "/" path)
       (not (string=? path "/"))
       (string=? path (canonicalize-path path))
       (eq? 'directory (stat:type (lstat path)))))

(match (cdr (command-line))
  ((root substitute-urls config target)
   ;; The COW helper verifies ownership and the fixed install paths before
   ;; dispatch.  Require absolute operands so neither can become a Guix flag.
   (unless (and (canonical-directory? root)
                (canonical-directory? (string-append root "/securityops/packages"))
                (= 1 (count (lambda (path) (string=? path root)) %load-path))
                (string-prefix? "/" config)
                (string-prefix? "/" target)
                (not (string=? target "/")))
     (error "invalid system-init paths"))
   (let ((channels (append %default-package-module-path (package-path-entries))))
     (unless (equal? (%package-module-path) channels)
       (error "unexpected system-init discovery path"))
     (unless (canonical-directory? target)
       (error "invalid system-init target directory"))
     (parameterize ((%package-module-path
                     (cons (cons root "securityops/packages") channels)))
       ;; Guix uses mkdir-p for public parents such as /gnu, /var and /home.
       ;; Limit the public umask to population in this worker process.
       (let ((private-mask (umask))
             (target-root (lstat target)))
         (dynamic-wind
           (lambda () (umask #o022))
           (lambda ()
             (run-guix "system" "init"
                       (string-append "--substitute-urls=" substitute-urls)
                       "--fallback" config target))
           (lambda () (umask private-mask)))
         ((module-ref (resolve-interface '(securityops installer initialize-accounts))
                      'initialize-installed-accounts) target target-root))
       ;; The worker is now chrooted. Do not run host-side REPL exit hooks
       ;; against the installed root.
       (force-output)
       (primitive-exit 0))))
  (_ (error "invalid system-init arguments")))
