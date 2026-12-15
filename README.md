<div align="center">

# Security Ops OS

**A hardened, privacy-focused GNU/Linux distribution built declaratively with GNU Guix.**

*In Code We Trust.*

[Download](GET_THE_ISO.md) · [Documentation](#documentation) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md) · [Português](README.pt-BR.md)

`v1.14.1` · `Linux 7.3.5-SecurityOps` · `x86_64 BIOS/UEFI live ISO`

</div>

---

## Overview

Security Ops OS is a GNU/Linux distribution defined by a pinned GNU Guix configuration and shipped as a hybrid BIOS/UEFI live ISO for x86_64.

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

## Download and live test

**v1.14.1 r14 is an experimental preview, tested only in QEMU live mode.**
Complete installation, Windows dual boot and physical hardware are not validated.
Do not run the installer or attach physical disks to the VM.

Get the direct download, torrent, magnet and SHA-256 for the published image
(`v1.14.1-live-preview1`) from [GET_THE_ISO.md](GET_THE_ISO.md) or
[guix.securityops.co](https://guix.securityops.co/#download). Check the SHA-256
before booting and use the ISO as a virtual CD-ROM in QEMU.

## Development progress — 15 December 2026

### Kernel 7.3.8 candidate (not publicly downloadable)

A separate v1.14.1 r14 live image has been built with the Security Ops
7.3.8 kernel, ZAP 2.17.1, MatLivre 0.1.9 and Mullvad VPN 2026.5
(desktop, CLI and daemon). The image hash has been verified. The project
reports working Mullvad connectivity; this check confirmed the installed
components, not a new VPN connection or a complete installation test.

The direct download, torrent and magnet above are for the earlier 7.3.5
preview. The 7.3.8 build is not available on those links; redistribution
review and installation, dual-boot and hardware validation are pending.

- The candidate configuration selects Torando 2.0.2, Torando GUI 1.4.2,
  MatLivre 0.1.9 and the MatLibre Emacs workspace 0.1.0, and removes Google Chrome.
- Steam and Heroic startup changes prepare their container environments ahead
  of launch. Desktop startup changes and the SecurityOps wallpaper for KDE
  are prepared for validation in the new image.
- Published versions of SecurityOps packages, including Zupt, Zupt GUI, Evelin,
  Mirim and Esquema, are being reviewed for inclusion.
- Complete installation, the Linux → Windows → Linux boot sequence, application
  startup in the new live image, and physical hardware validation remain pending.


## Screenshots

![Desktop with GNU Guix Installer](docs/screenshots/guix-installer-desktop.jpg)

![Mullvad VPN sign-in window and the Zupt Web key-generation screen](docs/screenshots/mullvad-zupt-web.jpg)

These captures show the live desktop with the installer open at its configuration
screen, and Mullvad VPN at its account sign-in screen alongside Zupt Web. The
r14 preview was tested in QEMU live mode. Completed disk installation, Windows
dual boot and Guix Center production readiness remain pending validation.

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
| [Installing to disk](docs/INSTALL.md) | Reference only; not validated for this preview |
| [Install from Windows](docs/INSTALL-FROM-WINDOWS.md) | Reference only; not validated for this preview |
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
