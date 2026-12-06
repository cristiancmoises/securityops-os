# Security Ops OS tools

## securityopsctl — maintain the OS

Run the interactive maintainer console:

```sh
./securityopsctl
```

Or automate the same operations:

```sh
./securityopsctl status
./securityopsctl package add sqlmap yara
./securityopsctl package remove google-chrome-stable
./securityopsctl kernel set 7.3.5
./securityopsctl release set 1.14.1 --revision r14
./securityopsctl apply --add sqlmap --remove vlc --kernel 7.3.5 --build
./securityopsctl validate --full
./securityopsctl build --bundle --prune-old
```

`securityops/settings.json` is the single source of truth for release and
kernel metadata and for package add/remove overrides. `securityopsctl`
validates its schema, edits it atomically under the ISO build lock, obtains
kernel hashes from the official kernel.org tarball, and leaves the hand-written
package groups untouched. Package-only changes reuse the kernel and all
unchanged Guix store paths; kernel-only changes rebuild the kernel-dependent
path.

Local development images can keep the last published release identity. Before
publishing a formal release, use `release set` and regenerate the release notes
and download guide from the verified artifact; package and kernel experiments
never rewrite prose documentation.

## GUIX-INSTALL 0.5.4 — graphical and terminal installer

The native Tk installer and terminal wizard are built from signed upstream
commit `d1eb7f7bbf0dd1be2ec9cc69d490b697715ff677`.

| Command | Purpose |
|---|---|
| `securityops-guix-install` | Security Ops OS preset |
| `guix-install gui` | General graphical installer |
| `guix-install wizard` | General terminal wizard |

The Security Ops preset uses the guided installer's complete package selection,
the release kernel, runtime hardening and signed build-farm substitutes. It
supports Sway, XMonad/XLibre and KDE, keeps the release's eight pinned channels
and requires an explicit erase phrase before writing to disk. GUIX-INSTALL
currently installs UEFI systems with unencrypted ext4; use
`security-ops-install` for LUKS2 or other supported file systems (see
[Installing to disk](INSTALL.md)).

## guixvis 0.10.0 — package explorer

| Interface | Access |
|---|---|
| Terminal | `guixvis` |
| Web | `guixvis web`, then open `http://127.0.0.1:8787` |
| Emacs | `M-x guixvis-search`, `M-x guixvis-package`; press `v` for the dependency graph |

The package includes `guixvis.el` and `guixvis-graph.el`, and Emacs 31.1 is part
of the image. Load the integration with:

```elisp
(add-to-list 'load-path "/run/current-system/profile/share/emacs/site-lisp")
(require 'guixvis)
```

The web interface binds to loopback and starts only when requested. Browsing
packages and copying suggested Guix commands never installs or removes
anything.

## Native tools (securityops channel)

| Tool | Description | License |
|---|---|---|
| **Evelin** | Post-quantum secure tunnel: ML-KEM-1024, ML-DSA-87, ChaCha20-Poly1305 | AGPL-3.0-or-later or a separate signed commercial agreement |
| **Esquema** | Rootless, Guile-native container runtime with namespaces, `pivot_root`, capability drop and a seccomp-BPF allowlist | GPL-3.0-or-later |
| **Zupt 5.2.10** | Post-quantum backup and compression (ML-KEM-768 + X25519), CLI and Qt GUI | AGPL application scope / GPL codec scope, or a separate agreement |
| **Turbo Recorder** | Hardware-accelerated screen and audio recorder (NVENC, QSV, VAAPI, AMF) | GPL-3.0 |
| **Torando** | Transparent Tor proxy with leak killswitch for one user, plus a status GUI | AGPL-3.0-only |
| **mirim** | Small encrypted-at-rest embedded SQL database in safe Rust | AGPL-3.0-only engine scope (support files MIT), or a separate agreement |
| **BTP** *(planned)* | Berkeley Transport Protocol — a post-quantum successor to HTTP+TLS | Apache-2.0 |

For the inspected local Evelin, VaptVupt, libvuptsdk, Mirim, and Cofre Soberano
PQ repositories, the recorded scope describes a separate commercial path for
controlled first-party rights. Esquema remains
GPL-3.0-or-later with no separate commercial option in the canonical source
observed for Phase 30. VaptVupt Codec retains GPL-3.0-or-later as its public
option; BTP remains Apache-2.0/CC-BY-4.0 and has no separately declared
commercial path. Different terms always require a project-specific written
agreement signed by the applicable copyright holder and licensee. A commercial
notice is not a grant, and one project's agreement does not cover another.
See [Licensing](LICENSING.md).

## Third-party software on the image

| Software | License |
|---|---|
| Burp Suite Community 2026.10.1 | PortSwigger EULA |
| Maltego Graph 4.14.0 | Maltego proprietary EULA |
| ArtCraft suite (13 applications) | Proprietary binaries; per-application source terms |

Versions and descriptions for every package are in [Packages](PACKAGES.md).
