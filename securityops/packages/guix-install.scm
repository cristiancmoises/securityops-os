;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=e1761e3a46235286abb42583a125ee68 owner="Cristian Cezar Mois\u00e9s"
;;; Copyright © 2026 Cristian Cezar Moisés
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(define-module (securityops packages guix-install)
  #:declarative? #f
  #:use-module (guix packages)
  #:use-module (guix download)
  #:use-module (guix gexp)
  #:use-module (guix channels)
  #:use-module (guix build-system gnu)
  #:use-module ((guix licenses) #:prefix license:)
  #:use-module (gnu packages base)
  #:use-module (gnu packages bash)
  #:use-module (gnu packages disk)
  #:use-module (gnu packages guile)
  #:use-module (gnu packages linux)
  #:use-module (gnu packages package-management)
  #:use-module (gnu packages python)
  #:use-module (gnu packages tls)
  #:use-module (gnu packages xorg)
  #:use-module (securityops settings)
  #:use-module (securityops source-selection)
  #:use-module (srfi srfi-1)
  #:use-module (json)
  #:export (guix-install))

(define (release-file name)
  (local-file (or (search-path %load-path name)
                  (error "Guix Install release input is missing" name))
              (basename name)))

(define %release-source
  (local-file (dirname (or (search-path %load-path "channels.guix")
                          (error "Guix Install release source is missing")))
              "securityops-src" #:recursive? #t
              #:select? securityops-source-file?))

(define %channels
  (load (or (search-path %load-path "channels.guix")
            (error "Guix Install pinned channel graph is missing"))))
(define (release-channel name)
  (or (find (lambda (channel) (eq? (channel-name channel) name)) %channels)
      (error "Required release channel is missing" name)))
(define %channel-metadata
  (scm->json-string
   `(("guix" . ,(channel-commit (release-channel 'guix)))
     ("securityops" . ,(channel-commit (release-channel 'securityops)))
     ("introduction" . ,(channel-introduction-first-signed-commit
                         (channel-introduction (release-channel 'securityops))))
     ("optional" . ,(list->vector
                       (map (lambda (channel) (symbol->string (channel-name channel)))
                            (remove (lambda (channel) (eq? (channel-name channel) 'guix))
                                    %channels)))))))

(define guix-install
  (package
    (name "guix-install")
    (version "0.5.4")
    (source
     (origin
       (method url-fetch)
       (uri "https://github.com/cristiancmoises/guix-install/archive/d1eb7f7bbf0dd1be2ec9cc69d490b697715ff677.tar.gz")
       (sha256 (base32 "1rxdjy31f5y8z7d6h0chjq3gbpbyrag73jlfg7mi22impbx0mmab"))))
    (build-system gnu-build-system)
    (arguments
     (list
      #:phases
      #~(let ()
          (use-modules (srfi srfi-1) (srfi srfi-13))
          (define (tk-paths inputs)
            (let* ((python-directory (assoc-ref inputs "python"))
                   (directory (assoc-ref inputs "python-tk"))
                   (modules (filter (lambda (file)
                                      (string-suffix? "/tkinter/__init__.py" file))
                                    (find-files python-directory "^__init__\\.py$")))
                   (extensions (find-files directory "^_tkinter.*\\.so$")))
              (unless (and (= 1 (length modules)) (= 1 (length extensions)))
                (error "The native Tk module or extension is missing or ambiguous"))
              (delete-duplicates
               (list (dirname (dirname (car modules))) (dirname (car extensions))))))
          (modify-phases %standard-phases
            ;; This is the end-user downloader, not an Autotools bootstrap.
            ;; The complete verified Python source is already unpacked.
            (delete 'bootstrap)
            ;; The bundled upstream installer has a verified provenance hash.
            (delete 'patch-source-shebangs)
            (delete 'patch-generated-file-shebangs)
            (add-after 'unpack 'release-inputs
              (lambda _
                (copy-file #$(release-file "securityops/guix-install/securityops_os.py")
                           "guix_installer/securityops_os.py")
                (copy-recursively #$%release-source "securityops-source")
                (copy-file #$(release-file "securityops/guix-install/test_wizard.py")
                           "tests/test_securityops_wizard.py")
                (invoke #$(file-append python "/bin/python3")
                        #$(release-file "securityops/guix-install/prepare.py")
                        #$%channel-metadata)))
            (replace 'configure
              (lambda* (#:key inputs #:allow-other-keys)
                (let ((paths (string-join (tk-paths inputs) ":")))
                  (setenv "GUIX_PYTHONPATH" paths)
                  (setenv "PYTHONPATH" (string-append (getcwd) ":" paths)))
                (setenv "PYTHONDONTWRITEBYTECODE" "1")
                (setenv "PYTHONNOUSERSITE" "1")
                (setenv "TZDIR" #$(file-append tzdata "/share/zoneinfo"))))
            (delete 'build)
            (replace 'check
              (lambda* (#:key tests? #:allow-other-keys)
                (when tests?
                  (invoke "xvfb-run" "-a" #$(file-append python "/bin/python3")
                          "-B" "-m" "unittest" "discover" "-s" "tests" "-p" "test_*.py")
                  (invoke "xvfb-run" "-a" #$(file-append python "/bin/python3")
                          "-B" "tests/gui_runtime.py"))))
            (replace 'install
              (lambda* (#:key inputs #:allow-other-keys)
                (let* ((app (string-append #$output "/share/guix-install"))
                       (bin (string-append #$output "/bin"))
                       (program (string-append bin "/guix-install"))
                       (preset (string-append bin "/securityops-guix-install"))
                       (doc (string-append #$output "/share/doc/guix-install")))
                  (mkdir-p app) (mkdir-p bin)
                  (for-each (lambda (directory)
                              (copy-recursively directory (string-append app "/" directory)))
                            '("guix_installer" "assets" "vendor" "securityops-source"))
                  (copy-file "run.py" (string-append app "/run.py"))
                  (substitute* (string-append app "/run.py")
                    (("from guix_installer.__main__ import main")
                     (format #f "import os, sys~%sys.dont_write_bytecode = True~%sys.path[:0] = [~a]~%os.environ['TZDIR'] = ~s~%from guix_installer import core~%from guix_installer.securityops_os import activate~%activate(core)~%from guix_installer.__main__ import main"
                             (string-join (map (lambda (path) (format #f "~s" path))
                                               (tk-paths inputs)) ", ")
                             #$(file-append tzdata "/share/zoneinfo"))))
                  (call-with-output-file program
                    (lambda (port)
                      (format port "#!~a~%exec ~a ~s \"$@\"~%"
                              #$(file-append bash-minimal "/bin/bash")
                              #$(file-append python "/bin/python3")
                              (string-append app "/run.py"))))
                  (chmod program #o555)
                  (wrap-program program
                    #:sh #$(file-append bash-minimal "/bin/bash")
                    `("GUIX_PYTHONPATH" = ,(tk-paths inputs))
                    `("PYTHONPATH" = ,(tk-paths inputs))
                    '("PYTHONNOUSERSITE" = ("1"))
                    '("PYTHONDONTWRITEBYTECODE" = ("1"))
                    `("TZDIR" = (#$(file-append tzdata "/share/zoneinfo")))
                    ;; Privilege elevation uses the OS's setuid sudo wrapper.
                    `("PATH" prefix
                      (#$(file-append bash-minimal "/bin")
                       #$(file-append coreutils "/bin")
                       #$(file-append util-linux "/bin") #$(file-append util-linux "/sbin")
                       #$(file-append parted "/sbin") #$(file-append dosfstools "/sbin")
                       #$(file-append e2fsprogs "/sbin")
                       #$(file-append eudev "/bin") #$(file-append eudev "/sbin")
                       #$(file-append openssl "/bin") #$(file-append guix "/bin")
                       #$(file-append guile-3.0 "/bin") #$(file-append sed "/bin"))))
                  (call-with-output-file preset
                    (lambda (port)
                      (format port "#!~a~%if [ \"$#\" -eq 0 ]; then~%  if [ -n \"${DISPLAY:-}${WAYLAND_DISPLAY:-}\" ]; then set -- gui; else set -- wizard; fi~%fi~%exec ~s --mode system --kernel securityops --kernel-version ~a --desktop sway --terminal wezterm --browser torbrowser~a \"$@\"~%"
                              #$(file-append bash-minimal "/bin/bash") program
                              #$%kernel-version
                              #$(string-concatenate
                                 (map (lambda (channel)
                                        (string-append " --channel " (symbol->string (channel-name channel))))
                                      (remove (lambda (channel) (eq? (channel-name channel) 'guix)) %channels))))))
                  (chmod preset #o555)
                  (install-file "packaging/linux/guix-install.desktop"
                                (string-append #$output "/share/applications"))
                  (install-file "assets/guix-logo.png" (string-append #$output "/share/pixmaps"))
                  (call-with-output-file (string-append #$output "/share/applications/co.securityops.GuixInstall.desktop")
                    (lambda (port)
                      (format port "[Desktop Entry]~%Type=Application~%Name=Install Security Ops OS (Guix Install)~%Exec=~a gui~%Icon=guix-logo~%Terminal=false~%Categories=System;Settings;~%" preset)))
                  (for-each (lambda (file) (install-file file doc))
                            '("README.md" "README.pt-BR.md" "LICENSE" "COPYING" "SECURITY.md"))
                  (install-file #$(release-file "LICENSE-AGPL-3.0") doc))))
            (add-after 'install 'check-installed-interfaces
              (lambda _
                (invoke "xvfb-run" "-a" #$(file-append python "/bin/python3") "-B"
                        #$(release-file "securityops/guix-install/native_check.py") #$output)))))))
    (inputs
     `(("python" ,python) ("python-tk" ,python "tk")
       ("bash" ,bash-minimal) ("coreutils" ,coreutils) ("util-linux" ,util-linux)
       ("parted" ,parted) ("dosfstools" ,dosfstools) ("e2fsprogs" ,e2fsprogs)
       ("eudev" ,eudev) ("openssl" ,openssl) ("guix" ,guix)
       ("guile" ,guile-3.0) ("sed" ,sed) ("tzdata" ,tzdata)))
    (native-inputs (list xvfb-run))
    (home-page "https://github.com/cristiancmoises/guix-install")
    (synopsis "Native graphical and terminal GNU Guix installer")
    (description "Guix Install provides a complete Tk interface, terminal wizard,
read-only planning, authenticated channels and guarded interactive installation.
The Security Ops preset installs the distribution's complete settings-driven
package selection, release kernel, desktop and runtime hardening, using all
release channels and the distribution's signed substitute services.  User-selected custom kernels
remain separate from the validated release kernel.")
    (license (list license:gpl3+ license:agpl3+ license:cc-by-sa4.0))))
