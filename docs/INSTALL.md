# Installing Security Ops OS

> **Experimental v1.14.1 r14 preview:** do not follow this procedure with
> the current image. Only QEMU live mode was tested. Complete installation,
> Windows dual boot and physical hardware are not validated. Do not resize
> partitions or write to existing disks. See the [live preview](../GET_THE_ISO.md).

## Reference for a validated release


This guide covers writing the live ISO to a USB stick, booting it, and
installing the system to disk with the guided installer. Windows users should
start with [Install from Windows](INSTALL-FROM-WINDOWS.md).

## 1. Get and verify the image

Download the ISO and its checksum from [GET_THE_ISO.md](../GET_THE_ISO.md) or
[securityops.co](https://securityops.co), then verify it:

```sh
sha256sum securityops-live-*.iso    # must match the published SHA-256
```

## 2. Write the USB stick

```sh
lsblk -o NAME,SIZE,MODEL,TRAN           # find the stick (e.g. /dev/sdX)
sudo umount /dev/sdX* 2>/dev/null
sudo dd if=securityops-live-*.iso of=/dev/sdX bs=4M status=progress oflag=sync conv=fsync
sync
# Optional: confirm the bytes landed (must match the ISO SHA-256)
sudo head -c <iso-byte-size> /dev/sdX | sha256sum
```

Alternatively, copy the `.iso` to a Ventoy partition and boot it with
*Boot in normal mode*.

## 3. Boot

GRUB offers five entries, each stamped with the build identifier:

| Entry | Use it when |
|---|---|
| **Security Ops (auto-detect GPU)** | Default; works on most machines |
| **Security Ops — Intel GPU (i915)** | Intel system with a working GPU |
| **Security Ops — AMD GPU (amdgpu)** | AMD/Radeon system with a working GPU |
| **Security Ops — Intel CPU (no GPU / safe graphics)** | Intel, `nomodeset` software fallback |
| **Security Ops — AMD CPU (no GPU / safe graphics)** | AMD, `nomodeset` software fallback |

## 4. Use the live session

- The live user is **`securityops`**. Each boot generates a new password that is
  shown only on the trusted local console (VT1): press `Ctrl+Alt+F1` to read it
  and `Ctrl+Alt+F7` to return to the login screen.
- The same one-boot password is required by `sudo`; root is locked.
- Press **F3** at the login screen to choose **Sway** (default),
  **XMonad + XLibre** or **KDE Plasma**. See [Desktops](DESKTOPS.md).
- `cat /etc/securityops/build-id` shows which build you booted.

Default Sway keys:

| Keys | Action |
|---|---|
| `Super+Return` | Terminal |
| `Super+d` | Launcher |
| `Super+e` | Browser |
| `Super+Shift+I` | Install to disk |
| `Super+q` | Close window |
| `Super+1..9` | Workspaces |
| `Super+Shift+e` | Exit |

## 5. Install to disk

```sh
security-ops-install
```

The installer walks through every choice, generates a self-contained
declarative `/etc/config.scm`, partitions the disk, creates the file system and
runs `guix system init` through the release's pinned channel time-machine — no
hand-written configuration is needed.

| Choice | Options |
|---|---|
| Install mode | **Alongside Windows** — one new partition in at least 64 GiB of unallocated space on a GPT disk; the existing EFI partition is reused, never formatted, and GRUB gains a *Windows* entry · **Erase a whole disk** |
| File system | ext4 · Btrfs · XFS (UEFI installs only; ZFS root is not available) |
| Encryption | Optional LUKS2-encrypted root with a pinned Argon2id profile (`t=4`, `64 MiB`, `p=1`); the EFI system partition stays unencrypted |
| Desktop | Sway (Wayland) · XMonad + XLibre (X11) · KDE Plasma (Wayland) |
| Locale, timezone, keyboard, hostname | Selected from menus |
| Account | A password-protected administrative user; root stays locked |

The installed system ships the hardened base and a curated core toolset; the
live image's full set is one `guix install` away. The installer also copies the
`(securityops …)` modules and pinned channels to the target, so the system stays
fully declarative.

### Safety guarantees

- Nothing is written until you type **INSTALL** (alongside Windows) or **ERASE**
  (whole disk). Erasing a disk that contains Windows needs an extra confirmation.
- Disks are listed with size, model and *[Windows]*, *[BitLocker]* or *[Linux]*
  tags. The disk backing the live system is never listed; mounted disks, swap
  and device holders are refused.
- In alongside mode the shared EFI partition is inspected read-only, the
  partition table must be unchanged after review, and after partitioning every
  pre-existing partition must be byte-for-byte identical, with exactly one new
  partition inside the reviewed free region. This invariant is re-checked
  before every later write.
- The installation is built through a private mount-namespace copy-on-write
  store, so packages land on the target disk instead of RAM.
- The installed boot chain is unsigned, so Secure Boot must be reported
  disabled before a disk can be erased.

### Credentials

- The administrative password must be 12–128 printable US-ASCII bytes. It is
  turned into a yescrypt verifier that stays in root-private volatile installer
  state and is written to the target `/etc/shadow` only after a successful
  installation. Plaintext, verifier and LUKS secrets never appear in arguments,
  environment variables or logs.
- LUKS passphrases must be 20–254 printable US-ASCII bytes. GRUB 2.14 asks for
  the passphrase before the installed keymap loads, so the installer visibly
  switches passphrase entry to the US layout and restores your layout
  afterwards. The passphrase is cleared from installer variables as soon as the
  mapping opens.
- Before reporting success, the installer synchronizes the target root, the
  EFI partition and the shadow update, and closes only the mounts and mappings
  it created.

## 6. Keep the installed system up to date

Reconfigure with the same pinned channel graph:

```sh
sudo guix time-machine -C /etc/guix/channels.scm \
  --substitute-urls='https://substitutes.securityops.com.br https://ci.guix.gnu.org' --fallback -- \
  system reconfigure -L /etc/securityops/src \
  --substitute-urls='https://substitutes.securityops.com.br https://ci.guix.gnu.org' --fallback \
  /etc/config.scm
```

For a graphical alternative to the guided installer, see GUIX-INSTALL in
[Tools](TOOLS.md).
