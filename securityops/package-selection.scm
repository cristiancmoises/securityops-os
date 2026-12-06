;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=f5e6b73f3396589d9e250ad603b75fe7 owner="Cristian Cezar Mois\u00e9s"
;;; Select the reviewed channel providers when package names overlap Guix.
;;; Copyright © 2026 Cristian Cezar Moisés
;;; SPDX-License-Identifier: AGPL-3.0-or-later

(define-module (securityops package-selection)
  #:use-module (gnu packages)
  #:use-module (guix packages)
  #:use-module ((guix ui) #:select (package-specification->name+version+output))
  #:use-module ((guix utils) #:select (version-prefix?))
  #:export (securityops-specifications->packages))

;; Fixed source bindings, never module names supplied by settings or the user.
;; Resolve lazily so unrelated package requests do not load every recipe.
(define %channel-providers
  '(("ffmpeg" video ffmpeg)
    ("fish" shells fish)
    ("fping" security fping)
    ("ghc-xmonad-contrib" xmonad ghc-xmonad-contrib)
    ("google-chrome-stable" browsers google-chrome-stable)
    ("guix-install" guix-install guix-install)
    ("guixvis" guixvis guixvis)
    ("kismet" security kismet)
    ("kitty" terminals kitty)
    ("lf" utils lf)
    ("librewolf" librewolf librewolf)
    ("lynis" security lynis)
    ("mako" river mako-latest)
    ("mpv" mpv mpv)
    ("mtr" security mtr)
    ("mullvad-vpn-desktop" vpn mullvad-vpn-desktop)
    ("nmap" security nmap)
    ("radare2" security radare2)
    ("torbrowser" tor torbrowser)
    ("ueberzugpp" utils ueberzugpp)
    ("ungoogled-chromium-bin" chromium ungoogled-chromium-bin)
    ("vlc" video vlc)
    ("wlr-randr" river wlr-randr-latest)
    ("xmonad" xmonad xmonad)
    ("zupt" zupt zupt)
    ("zupt-gui" zupt zupt-gui)))

(define (select-package specification)
  (call-with-values
      (lambda () (package-specification->name+version+output specification))
    (lambda (name version output)
      (let* ((binding (assoc name %channel-providers))
             (preferred
              (and binding
                   (module-ref
                    (resolve-interface `(securityops packages ,(cadr binding)))
                    (caddr binding)))))
        (if (and preferred
                 (or (not version)
                     (version-prefix? version (package-version preferred))))
            (begin
              (unless (and (string=? name (package-name preferred))
                           (member output (package-outputs preferred)))
                (error "reviewed package lacks requested name or output"
                       specification))
              (list preferred output))
            (call-with-values
                (lambda () (specification->package+output specification))
              list))))))

(define (securityops-specifications->packages specifications)
  (map select-package specifications))
