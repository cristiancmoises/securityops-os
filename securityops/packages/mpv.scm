;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=b39f0ac375895c559222b4fc97a6954f owner="Cristian Cezar Mois\u00e9s"
;;; SPDX-License-Identifier: AGPL-3.0-or-later
;;; Keep libmpv's build and propagated codec libraries on the OS FFmpeg provider.

(define-module (securityops packages mpv)
  #:use-module (guix packages)
  #:use-module ((securityops packages video) #:prefix channel:)
  #:export (mpv))

(define mpv
  (package
    (inherit channel:mpv)
    ;; libmpv.pc lists FFmpeg in Requires.private. Keep that development
    ;; dependency propagated, and build the player against the same provider
    ;; selected for the system profile instead of hiding the collision.
    (propagated-inputs
     (modify-inputs (package-propagated-inputs channel:mpv)
       (replace "ffmpeg" channel:ffmpeg)))))
