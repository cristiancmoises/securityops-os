;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=4aefabbfa57050da9ab4dd1345ce3d4f owner="Cristian Cezar Mois\u00e9s"
;;; SPDX-License-Identifier: AGPL-3.0-or-later
;; Exercise the real post-init dispatcher without a daemon, disk, or bootloader.
(use-modules (gnu build install) (gnu build accounts) (gnu system accounts)
             (gnu services) (gnu packages) (gnu system) (guix gexp) (guix store)
             (guix utils) (guix store database)
             (guix scripts system) (guix ui) (ice-9 match)
             (srfi srfi-1) (srfi srfi-11))
(match (cdr (command-line))
  (("declarations" root config output)
   ;; Evaluate the same service extension and lowered file builder that Guix
   ;; includes in the generation, using the real OS and its service accounts.
   ;; No OS or package builds are necessary to lower the account shell paths.
   (let* ((os (parameterize ((%package-module-path
                              (cons (cons root "securityops/packages")
                                    (%package-module-path))))
                (read-operating-system config)))
          (type (@ (securityops installer account-specifications)
                   installer-account-service-type))
          (svc (find (lambda (s) (eq? type (service-kind s)))
                     (operating-system-services os)))
          (extension (car (service-type-extensions type)))
          (entries ((service-extension-compute extension) (service-value svc)))
          (file (cadar (run-with-store #f entries))))
     (with-store store
       (set-build-options store #:max-build-jobs 1 #:build-cores 2
                          #:use-substitutes? #f)
       (setenv "out" output)
       (eval (run-with-store store
               ((@@ (guix gexp) gexp->sexp) (computed-file-gexp file)
                (%current-system) #f))
             (current-module)))))
  (("first-boot" target)
   (chdir target)
   (chroot ".")
   (chdir "/")
   (match (call-with-input-file
              "/var/guix/profiles/system-1-link/installer-accounts" read)
     (('installer-accounts users groups)
      (let-values (((group passwd shadow)
                    (user+group-databases (map sexp->user-account users)
                                          (map sexp->user-group groups))))
        (write-group group)
        (write-passwd passwd)
        (write-shadow shadow)))))
  ((root target generation fault)
   (define entry (string-append root "/securityops/installer/system-init.scm"))
   (module-set! (resolve-module '(guix ui)) 'run-guix
                (lambda args
                  (call-with-database
                   (store-database-file #:prefix target
                                        #:state-directory (string-append target "/var/guix"))
                   (lambda (db) #t))
                  (populate-root-file-system generation target)
                  (install-boot-config (string-append (dirname target) "/fixture-grub.cfg")
                                       "/boot/grub/grub.cfg" target)
                  ;; Stand in for Guix's closure copy. Its containing /gnu
                  ;; and /gnu/store were produced by real target population.
                  (for-each
                   (lambda (entry)
                     (rename-file (string-append (dirname target) "/closure/" entry)
                                  (string-append target "/gnu/store/" entry)))
                   ((@ (ice-9 ftw) scandir) (string-append (dirname target) "/closure")
                    (lambda (s) (not (member s '("." ".."))))))
                  (display "target populated\n")))
   (when (string=? fault "group-write")
     (module-set! (resolve-module '(gnu build accounts)) 'write-group
                  (lambda _ (error "simulated group write failure"))))
   (when (string=? fault "lock")
     (module-set! (resolve-module '(guix build syscalls)) 'fcntl-flock
                  (lambda _ (error "simulated lock failure"))))
   (umask #o077)
   (set-program-arguments
    (list entry root "" (string-append target "/etc/config.scm") target))
   (primitive-load entry)))
