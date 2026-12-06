#!/run/current-system/profile/bin/bash -p
# CodeMark v1 project=4c63e0fe-589c-4944-8449-97e211a38b72 file=b238a88ba292593fb4a6ce1237b1c774 owner="Cristian Cezar Mois\u00e9s"
# gen-config.sh — emit a self-contained Security Ops OS /etc/config.scm from the
# installer's collected choices.  Uses @@PLACEHOLDER@@ tokens replaced with a
# Guile writer so Scheme special chars (\, ") are safe.
# © Cristian Cezar Moisés · sac@securityops.co · AGPL-3.0-or-later
set -Eeuo pipefail
umask 077                         # keep the generated administrative config private
declare -A A
while [ $# -gt 0 ]; do case "$1" in --*) k="${1#--}"; A[$k]="$2"; shift 2;; *) shift;; esac; done
OUT="${A[out]:-/mnt/etc/config.scm}"; mkdir -p "$(dirname "$OUT")"

# Escape a value destined for a Scheme string literal (backslash first, then "),
# and strip any literal @@ so a free-text value can never collide with a
# substitution token (e.g. a full name typed as "@@HOST@@").
scm_str(){ printf '%s' "$1" | sed -e 's/@@//g' -e 's/\\/\\\\/g' -e 's/"/\\"/g'; }
# glibc locale source name (codeset stripped): pt_BR.UTF-8 -> pt_BR
LOCALE_SRC="${A[locale]%%.*}"
HOST_E=$(scm_str "${A[host]}"); USER_E=$(scm_str "${A[user]}")
FULLNAME_E=$(scm_str "${A[fullname]}")

# --- per-choice Scheme fragments -------------------------------------------
case "${A[fs]}" in
  ext4)  FSTYPE='"ext4"';  MKMODS='' ;;
  btrfs) FSTYPE='"btrfs"'; MKMODS='"btrfs"' ;;
  xfs)   FSTYPE='"xfs"';   MKMODS='"xfs"' ;;
  zfs)   FSTYPE='"zfs"';   MKMODS='"zfs"' ;;
esac

if [ "${A[encrypt]}" = yes ]; then
  MAPPED="(mapped-devices
   (list (mapped-device
          (source (uuid \"${A[luks-uuid]}\"))
          (target \"cryptroot\")
          (type luks-device-mapping))))"
  ROOTFS="(file-system (mount-point \"/\") (device \"/dev/mapper/cryptroot\")
             (type ${FSTYPE}) (dependencies mapped-devices))"
  # Modules for the default LUKS2 cipher (aes-xts-plain64) so the initrd can
  # unlock root at boot — aes + xts + sha256 (PBKDF hash), plus dm-crypt.
  CRYPTMODS='"dm-crypt" "aes" "xts" "sha256"'
else
  MAPPED=""
  # dce-format UUID (the flavour blkid prints for ext4/btrfs/xfs); default type.
  ROOTFS="(file-system (mount-point \"/\") (device (uuid \"${A[root-uuid]}\")) (type ${FSTYPE}))"
  CRYPTMODS=''
fi

# The ESP serial is interpolated into Scheme: accept only blkid's FAT form.
[[ "${A[efi-uuid]:-}" =~ ^[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}$ ]] || {
  printf 'gen-config.sh: invalid EFI partition UUID: %s\n' "${A[efi-uuid]:-}" >&2
  exit 2
}

# --windows-chainload yes: the ESP is shared with an existing Windows install
# (install-alongside mode).  Add a GRUB entry handing over to Windows Boot
# Manager on that same partition; the firmware's own boot menu still works too.
case "${A[windows-chainload]:-no}" in
  yes)
    MENU="(menu-entries
                (list (menu-entry
                       (label \"Windows\")
                       (device (uuid \"${A[efi-uuid]}\" 'fat32))
                       (chain-loader \"/EFI/Microsoft/Boot/bootmgfw.efi\"))))" ;;
  no) MENU="" ;;
  *)
    printf 'gen-config.sh: unsupported --windows-chainload value: %s\n' \
      "${A[windows-chainload]}" >&2
    exit 2 ;;
esac

# Desktop package and service fragments.  The XMonad choice is inseparable from
# the real XLibre server: GDM's X server configuration is replaced explicitly,
# so an unavailable XLibre module makes evaluation fail instead of falling back
# to Xorg under a misleading label.
case "${A[desktop]}" in
  sway)
    DESKTOP_PKGS='sway swaybg swayidle swaylock waybar wezterm wofi mako wl-clipboard grim slurp librewolf'
    DESKTOP_MODULES=''
    DESKTOP_SERVICES=''
    ;;
  xmonad-xlibre)
    DESKTOP_PKGS='xlibre-server xmonad ghc-xmonad-contrib xmobar xterm dmenu feh picom rofi xset setxkbmap'
    DESKTOP_MODULES='(xlibre)                      ; pinned XLibre server and drivers'
    DESKTOP_SERVICES='(gdm-service-type config =>
        (gdm-configuration
         (inherit config)
         (xorg-configuration
          (xlibre-configuration
           (keyboard-layout %kbd)
           (modules
            (list xlibre-video-amdgpu xlibre-video-ati
                  xlibre-video-cirrus xlibre-video-fbdev
                  xlibre-video-nouveau xlibre-video-vesa
                  xlibre-input-libinput xlibre-input-evdev
                  xlibre-input-mouse))))))'
    ;;
  kde)
    DESKTOP_PKGS='plasma plasma-workspace plasma-desktop konsole dolphin'
    DESKTOP_MODULES=''
    DESKTOP_SERVICES=''
    ;;
  *)
    printf 'gen-config.sh: unsupported desktop choice: %s\n' "${A[desktop]}" >&2
    exit 2
    ;;
esac

# For sway, ship a working ~/.config/sway/config as a user skeleton — otherwise
# the installed system falls back to sway's STOCK config, which execs `foot'
# (we don't ship it) and `wmenu-run' (never installed) → no terminal/launcher.
# Uses wezterm (the default terminal) + wofi.  XMonad uses its compiled default
# with xterm/dmenu; KDE manages its own state.  Neither needs a skeleton.
if [ "${A[desktop]}" = sway ]; then
  SKELETONS="(skeletons (cons (list \".config/sway/config\" (plain-file \"sway-config\" \"set \$mod Mod4\\nset \$term wezterm\\nset \$menu wofi --show drun\\noutput * bg #000000 solid_color\\ndefault_border pixel 2\\nexec mako\\nbar {\\n  swaybar_command waybar\\n}\\nbindsym \$mod+Return exec \$term\\nbindsym \$mod+d exec \$menu\\nbindsym \$mod+e exec librewolf\\nbindsym \$mod+q kill\\nbindsym \$mod+Shift+c reload\\nbindsym \$mod+Shift+e exec swaymsg exit\\n\")) (default-skeletons)))"
else
  SKELETONS=""
fi

XKB=""
[ -n "${A[xkbvariant]}" ] && XKB=" \"${A[xkbvariant]}\""

# --- write the config with @@tokens@@, then substitute via Guile ----------
cat > "${OUT}.tmpl" <<'SCHEME'
;; -*- mode: scheme; -*-
;;; Security Ops OS — generated by security-ops-install
;;; © Cristian Cezar Moisés · sac@securityops.co · AGPL-3.0-or-later
;;; Declarative: keep this file. To rebuild the system after edits, run:
;;;   sudo guix time-machine -C /etc/guix/channels.scm \
;;;     --substitute-urls='https://substitutes.securityops.com.br https://ci.guix.gnu.org' --fallback -- \
;;;     system reconfigure -L /etc/securityops/src \
;;;     --substitute-urls='https://substitutes.securityops.com.br https://ci.guix.gnu.org' --fallback \
;;;     /etc/config.scm
;;; The pinned time-machine supplies Nonguix/small-guix modules; -L supplies the
;;; local (securityops …) modules copied to the target by the installer.
(use-modules (gnu) (gnu services) (gnu system nss) (gnu system shadow)
             (gnu system locale) (guix gexp) (guix packages)
             (srfi srfi-1)
             (securityops branding)        ; OS identity + branded uname
             (securityops bootloader)      ; branded installed UEFI identity
             (securityops installer account-specifications)
             (securityops kernel)          ; configurable hardened kernel
             (securityops hardening)       ; same runtime guards as live media
             (securityops settings)        ; maintainer package overrides
             (securityops package-selection) ; same providers as the live image
             @@DESKTOP_MODULES@@
             (nongnu packages linux)       ; linux-firmware
             (nongnu system linux-initrd)  ; early Intel/AMD CPU microcode
             (securityops packages games)  ; steam 1.0.0.87 bootstrap
             (securityops packages esquema)) ; Esquema container runtime
(use-service-modules base desktop networking sysctl xorg)
(use-package-modules wm xdisorg image image-viewers suckless xorg terminals librewolf compton
                     kde-plasma kde-systemtools password-utils gnupg linux
                     admin networking python tor ssh vpn)

;; Define the keyboard layout as a top-level binding: inside an operating-system
;; / bootloader-configuration form the field name `keyboard-layout' shadows the
;; constructor (define-record-type* thunks field values), so referencing a
;; shared %kbd is the only correct way — same pattern as the live config.
(define %kbd (keyboard-layout "@@KEYMAP@@"@@XKB@@))
(define %selected-desktop "@@DESKTOP@@")

;; Guix synthesizes a UID-0 account with an empty password when an operating
;; system does not declare one.  Installed Security Ops OS systems must never
;; inherit that first-install convenience account: administration is performed
;; by the password-protected wheel user declared below.
(define %installed-locked-root-account
  (user-account
   (name "root")
   (password "!")
   (uid 0)
   (group "root")
   (comment "System administrator (locked)")
   (home-directory "/root")))

(define %securityops-substitute-url "https://substitutes.securityops.com.br")
(define %ci-substitute-url "https://ci.guix.gnu.org")
(define %securityops-substitute-key
  (plain-file "substitutes.securityops.com.br.pub"
              "(public-key\n (ecc\n  (curve Ed25519)\n  (q #E1F0E3D0C9E78A62E21DA64CA81E0EA35215AA139449FE336DDDBAD47E35C48B#)))\n"))
(define %ci-substitute-key
  (plain-file "ci.guix.gnu.org.pub"
              "(public-key\n (ecc\n  (curve Ed25519)\n  (q #8D156F295D24B0D9A86FA5741A840FF2D24F60F7B6C4134814AD55625971B394#)))\n"))
(define %pinned-channels-source
  (or (search-path %load-path "channels.guix")
      (error "channels.guix is not reachable through the Security Ops source load path")))

(define (package-item-package item)
  (if (package? item) item (car item)))
(define (package-item-name item)
  (package-name (package-item-package item)))
(define (package-item-key item)
  (string-append (package-item-name item) ":"
                 (if (package? item) "out" (cadr item))))
(define (package-item=? left right)
  (string=? (package-item-key left) (package-item-key right)))

(define %installed-packages
  (delete-duplicates
   (filter
    (lambda (item)
      (not (member (package-item-name item) %package-removals)))
    (append
     ;; Replace the base Coreutils output by package/output key, avoiding a
     ;; profile collision while carrying the same identity as the live image.
     (list securityops-coreutils)
     (securityops-specifications->packages %package-additions)
     (list @@DESKTOP_PKGS@@
           keepassxc gnupg firejail nmap wireshark tcpdump tor torsocks
           openssh wireguard-tools openvpn nftables
           steam                           ; SecurityOps 1.0.0.87 bootstrap
           python                           ; settings-driven maintainer metadata
           esquema)                         ; Security Ops container runtime
     %base-packages))
   package-item=?))

(operating-system
  (host-name "@@HOST@@")
  (label (string-append "Security Ops OS " %release-version))
  (issue %securityops-issue)
  (essential-services
   (securityops-operating-system-essential-services this-operating-system))
  (locale "@@LOCALE@@")
  ;; make sure the chosen locale is actually generated (not just referenced)
  (locale-definitions
   (cons (locale-definition (name "@@LOCALE@@") (source "@@LOCALESRC@@"))
         %default-locale-definitions))
  (timezone "@@TZ@@")
  (keyboard-layout %kbd)
  (kernel linux-securityops)
  ;; Real-disk GRUB has none of the live ISO's multi-initrd loader constraint,
  ;; so install early microcode for both supported x86 CPU vendors.
  (initrd microcode-initrd)
  (firmware (list linux-firmware intel-microcode amd-microcode))
  (initrd-modules (append (list @@MKMODS@@ @@CRYPTMODS@@) %base-initrd-modules))
  (kernel-arguments
   (append %securityops-kernel-hardening-arguments
    '("quiet" "modprobe.blacklist=pcspkr" "module_blacklist=dccp,sctp,rds,tipc"
      "random.trust_cpu=on"
      "preempt=full" "transparent_hugepage=madvise")))

  (bootloader (bootloader-configuration
               (bootloader securityops-grub-efi-bootloader)
               (targets (list "/boot/efi"))
               (keyboard-layout %kbd)
               @@MENU@@))
  @@MAPPED@@
  (file-systems
   (cons* @@ROOTFS@@
          (file-system (mount-point "/boot/efi")
                       (device (uuid "@@EFIUUID@@" 'fat32)) (type "vfat"))
          %base-file-systems))

  (users (cons* %installed-locked-root-account
                (user-account
                 (name "@@USER@@") (comment "@@FULLNAME@@")
                 ;; Keep the declarative account locked.  The installer writes
                 ;; its yescrypt verifier only to the target's /etc/shadow after
                 ;; a successful system init; Guix preserves that state on
                 ;; subsequent reconfigurations without copying it to the store.
                 (group "users") (password "!")
                 (supplementary-groups
                  '("wheel" "netdev" "audio" "video" "input" "lp" "tty"
                    "dialout" "kvm")))
                %base-user-accounts))
  ;; Privileged commands never inherit the invoking user's PATH.  Wheel
  ;; elevation remains password-required; no password-free rule is installed.
  (sudoers-file
   (plain-file "sudoers" "Defaults secure_path=\"/run/privileged/bin:/run/setuid-programs:/run/current-system/profile/bin:/run/current-system/profile/sbin\"\nroot ALL=(ALL) ALL\n%wheel ALL=(ALL) ALL\n"))
  @@SKELETONS@@
  (packages %installed-packages)

  (services
   (append
    (list (service installer-account-service-type this-operating-system)
          ;; Preserve the audited release pins as the installed system-wide
          ;; `guix pull' default.  The installer copies this source tree before
          ;; evaluating the generated configuration.
          (extra-special-file "/etc/guix/channels.scm"
                              (local-file %pinned-channels-source))
          (extra-special-file "/etc/securityops/desktop"
                              (plain-file "selected-desktop"
                                          (string-append %selected-desktop "\n")))
          ;; Match the live image's default-drop inbound policy.  Installed
          ;; systems expose no remote administration service by default.
          (service nftables-service-type
            (nftables-configuration
             (ruleset
              (plain-file "nftables.conf" "
flush ruleset
table inet filter {
  chain input {
    type filter hook input priority filter; policy drop;
    ct state invalid drop
    ct state established,related accept
    iif \"lo\" accept
    ip protocol icmp accept
    ip6 nexthdr ipv6-icmp accept
    udp dport { 67, 68, 546 } accept
    counter drop
  }
  chain forward { type filter hook forward priority filter; policy drop; }
  chain output  { type filter hook output  priority filter; policy accept; }
}
")))))
    (modify-services %desktop-services
      @@DESKTOP_SERVICES@@
      (sysctl-service-type config =>
        (sysctl-configuration
         (inherit config)
         (settings (securityops-harden-sysctls
                    (sysctl-configuration-settings config)))))
      ;; The explicit root password is locked above.  Also refuse empty
      ;; passwords in console PAM so a future account regression cannot turn
      ;; the upstream first-install convenience policy into a root login.
      (login-service-type config =>
        (login-configuration
         (inherit config)
         (motd (plain-file "securityops-motd" %securityops-issue))
         (allow-empty-passwords? #f)))
      ;; Keep installed systems on the live image's ordered cache policy:
      ;; Security Ops first, GNU Guix CI second; misses compile from source.
      (guix-service-type config =>
        (guix-configuration
         (inherit config)
         (substitute-urls
          (list %securityops-substitute-url
                %ci-substitute-url))
         (authorized-keys
          (list %securityops-substitute-key %ci-substitute-key)))))))

  (name-service-switch %mdns-host-lookup-nss))
SCHEME

# Substitute placeholders safely with Guile (handles $, \, " in values).
guile -c '
(use-modules (ice-9 rdelim) (ice-9 regex))
(define (slurp f) (call-with-input-file f (lambda (p) (read-string p))))
(define t (slurp (string-append (cadr (command-line)) ".tmpl")))
(define (sub k v) (set! t (regexp-substitute/global #f (string-append "@@" k "@@") t (quote pre) v (quote post))))
(for-each (lambda (kv) (sub (car kv) (cdr kv)))
  (list (cons "HOST" (list-ref (command-line) 2))
        (cons "LOCALE" (list-ref (command-line) 3))
        (cons "TZ" (list-ref (command-line) 4))
        (cons "KEYMAP" (list-ref (command-line) 5))
        (cons "XKB" (list-ref (command-line) 6))
        (cons "MKMODS" (list-ref (command-line) 7))
        (cons "CRYPTMODS" (list-ref (command-line) 8))
        (cons "MAPPED" (list-ref (command-line) 9))
        (cons "ROOTFS" (list-ref (command-line) 10))
        (cons "EFIUUID" (list-ref (command-line) 11))
        (cons "USER" (list-ref (command-line) 12))
        (cons "FULLNAME" (list-ref (command-line) 13))
        (cons "DESKTOP_PKGS" (list-ref (command-line) 14))
        (cons "LOCALESRC" (list-ref (command-line) 15))
        (cons "SKELETONS" (list-ref (command-line) 16))
        (cons "DESKTOP" (list-ref (command-line) 17))
        (cons "DESKTOP_MODULES" (list-ref (command-line) 18))
        (cons "DESKTOP_SERVICES" (list-ref (command-line) 19))
        (cons "MENU" (list-ref (command-line) 20))))
(call-with-output-file (cadr (command-line)) (lambda (p) (display t p)))
' "$OUT" "$HOST_E" "${A[locale]}" "${A[tz]}" "${A[keymap]}" "$XKB" \
  "$MKMODS" "$CRYPTMODS" "$MAPPED" "$ROOTFS" "${A[efi-uuid]}" \
  "$USER_E" "$FULLNAME_E" "$DESKTOP_PKGS" "$LOCALE_SRC" "$SKELETONS" \
  "${A[desktop]}" "$DESKTOP_MODULES" "$DESKTOP_SERVICES" "$MENU"
chmod 600 "$OUT"
rm -f "${OUT}.tmpl"
echo "wrote $OUT"
