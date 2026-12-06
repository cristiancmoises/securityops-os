;; CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=6deb0664774e545ca5f8796c9a00340b owner="Cristian Cezar Mois\u00e9s"
;;; SPDX-License-Identifier: AGPL-3.0-or-later
(define-module (securityops installer account-specifications)
  #:use-module (gnu services)
  #:use-module (gnu system)
  #:use-module (gnu system shadow)
  #:use-module (guix gexp)
  #:use-module (guix monads)
  #:use-module (guix store)
  #:use-module (srfi srfi-1)
  #:export (installer-account-service-type))

(define (account-file-entry os)
  ;; Fold exactly the service graph used by this generation's activation.
  ;; This service extends only the system directory, so folding the account
  ;; service does not evaluate this extension recursively.
  (let* ((accounts (service-value
                    (fold-services (operating-system-services os)
                                   #:target-type account-service-type)))
         (users (delete-duplicates (filter user-account? accounts) eq?))
         (groups (delete-duplicates (filter user-group? accounts) eq?)))
    (unless (and (every (lambda (user)
                          (member (user-account-password user) '(#f "!" "*")))
                        users)
                 (every (lambda (group) (not (user-group-password group))) groups))
      (error "installer requires locked declarative accounts"))
    ;; The pinned Guix serializers also lower file-like login shells.  Consume
    ;; their tuples with the matching sexp->user-account/group constructors.
    (let ((users (map (@@ (gnu system shadow) user-account->gexp) users))
          (groups (map (@@ (gnu system shadow) user-group->gexp) groups)))
      (with-monad %store-monad
        (return
         `(("installer-accounts"
            ,(computed-file
              "installer-accounts"
              #~(call-with-output-file #$output
                  (lambda (port)
                    (write (list 'installer-accounts
                                 (list #$@users) (list #$@groups)) port)))))))))))

(define installer-account-service-type
  (service-type
   (name 'installer-account-specifications)
   (extensions (list (service-extension system-service-type account-file-entry)))
   (description "Record the locked account declarations of this installation.")))
