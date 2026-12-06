<div align="center">

# Security Ops OS

**A hardened, privacy-focused GNU/Linux distribution built declaratively with GNU Guix.**

*In Code We Trust.*

[Download](GET_THE_ISO.md) · [Documentation](#documentation) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Português](README.pt-BR.md)

`v1.14.1` · `Linux 7.3.5-SecurityOps` · `x86_64 BIOS/UEFI live ISO`

</div>

---

## Overview

Security Ops OS is a complete operating system defined by a pinned GNU Guix
configuration and shipped as a hybrid BIOS/UEFI live ISO for x86_64 PCs. Boot it
from a USB stick, use it live, or install it to disk — on its own or alongside
Windows — with the guided installer.

- **Declarative and pinned** — the whole system is `channels.guix`, `config.scm`,
  `securityops/settings.json` and the `securityops/` modules. The sanitized
  build source ships on the running system at `/etc/securityops/src`.
- **Pragmatic hardening** — a KSPP-based custom kernel, hardened boot parameters
  and sysctls, and a default-drop nftables firewall, tuned so offensive tooling
  keeps working.
- **Security toolkit** — a curated recon, network, wireless, reverse-engineering
  and forensics set, including Burp Suite Community and Maltego.
- **Tor on demand** — a loopback Tor SOCKS proxy, `torsocks`, `nyx`, Tor Browser,
  i2pd and the Torando control GUI. Tor is opt-in, not forced.
- **Three desktops** — Sway (default), XMonad on XLibre, and KDE Plasma.
- **Signed binary substitutes** — the Security Ops build farm first, GNU Guix CI
  second; cache misses build from source.

> [!IMPORTANT]
> Security Ops OS is stateless-live, **not** anti-forensic like Tails, and a
> hardened single domain, **not** VM-isolated like Qubes. Read
> [What this is not](SECURITY.md#what-this-is-not-honest-limitations) before
> relying on it for a serious threat model.

## Download

Release images, SHA-256 checksums, the direct link and the magnet link are
published in **[GET_THE_ISO.md](GET_THE_ISO.md)** and on
**[securityops.co](https://securityops.co)**. Always verify the checksum before
booting or installing.

## Quick start

1. **Write the ISO to a USB stick**

   ```sh
   lsblk -o NAME,SIZE,MODEL,TRAN    # identify the USB device, e.g. /dev/sdX
   sudo dd if=securityops-live.iso of=/dev/sdX bs=4M status=progress oflag=sync conv=fsync
   ```

   Ventoy also works (choose *Boot in normal mode*). On Windows, follow
   [Install from Windows](docs/INSTALL-FROM-WINDOWS.md).

2. **Boot and log in**

   Select **Security Ops (auto-detect GPU)** in GRUB; the other entries cover
   specific GPUs and safe graphics. The live user is `securityops`. A new
   password is generated on every boot and shown only on the local console:
   press `Ctrl+Alt+F1` to read it and `Ctrl+Alt+F7` to return. Press `F3` at the
   login screen to choose a desktop.

3. **Install to disk (optional)**

   ```sh
   security-ops-install
   ```

   The guided installer adds Security Ops OS next to Windows or uses a whole
   disk, with ext4, Btrfs or XFS and optional LUKS2 encryption. Nothing is
   written until you type `INSTALL` or `ERASE`. See
   [Installing to disk](docs/INSTALL.md).

## What's included

| Area | Highlights |
|---|---|
| Kernel | Custom Linux 7.3.5-SecurityOps — KSPP-based hardening and performance tuning |
| Desktops | Sway · XMonad + XLibre · KDE Plasma · WezTerm · fish |
| Security | Burp Suite CE · Maltego · Nmap · Wireshark · aircrack-ng · hashcat · John · Hydra · radare2/rizin · binwalk |
| Privacy | Tor Browser · Tor · torsocks · nyx · i2pd · LibreWolf · Torando |
| Creative | ArtCraft suite — 13 applications for photo, vector, video, audio, documents and CAD |
| System | `securityopsctl` · GUIX-INSTALL · guixvis · Zupt · Evelin · Esquema |

The complete inventory, with versions, is in [docs/PACKAGES.md](docs/PACKAGES.md).

## Documentation

| Guide | Contents |
|---|---|
| [Installing to disk](docs/INSTALL.md) | Boot menu, live session, guided installer, reconfiguration |
| [Install from Windows](docs/INSTALL-FROM-WINDOWS.md) | USB creation, readiness check, dual boot |
| [Desktops](docs/DESKTOPS.md) | Sway, XMonad + XLibre and KDE Plasma sessions |
| [Packages](docs/PACKAGES.md) | Complete package inventory |
| [Tools](docs/TOOLS.md) | `securityopsctl`, GUIX-INSTALL, guixvis and native tools |
| [Guix channel](docs/CHANNEL.md) | The `securityops` channel and binary substitutes |
| [Building](docs/BUILDING.md) | Building the ISO, source integrity, validation |
| [Security](SECURITY.md) | Hardening details and honest limitations |
| [Comparison](docs/COMPARISON.md) | Security Ops OS next to Tails, Whonix, Qubes, Kali and others |
| [OS identity](docs/OS-IDENTITY.md) | Naming, `uname` and `/etc/os-release` |
| [Sanitization](docs/SANITIZATION.md) | What the public image deliberately leaves out |
| [Licensing](docs/LICENSING.md) | License scope for first-party and bundled software |

## Build from source

```sh
git clone https://github.com/cristiancmoises/securityops-os.git
cd securityops-os
./make-iso.sh
```

The build uses the pinned channel graph and verifies the resulting image
checksum. Pinning makes the image reconstructible; it is not proof of
reproducibility. See [Building](docs/BUILDING.md) for prerequisites and options.

## Security

Please report vulnerabilities privately to **sac@securityops.co**. Hardening
details and limitations are documented in [SECURITY.md](SECURITY.md).

## License

- **First-party OS code:** AGPL-3.0-or-later, or a separate signed Security Ops
  OS commercial agreement. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
  [docs/LICENSING.md](docs/LICENSING.md).
- **GNU Guix-derived helpers** (`securityops/installer/cow-system-init.scm` and
  `securityops/bootloader.scm`): GPL-3.0-or-later only.
- **Bundled software:** Every dependency and packaged program retains its own license.

Copyright © Cristian Cezar Moisés · [securityops.co](https://securityops.co) · sac@securityops.co
