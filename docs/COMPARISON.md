# How Security Ops OS compares

A fair comparison with related systems (✅ strong · ⚠️ partial or with caveats · ❌ no).

| Dimension | **Security Ops OS** | Tails | Whonix | Qubes OS | Kicksecure | Kali / Parrot | Vanilla Guix |
|---|---|---|---|---|---|---|---|
| **Base** | Guix + nonguix | Debian | Debian | Xen | Debian | Debian | Guix |
| **Pinned, declarative system** | ✅ Scheme, pinned, rebuildable | ⚠️ vendor ISO only | ❌ | ⚠️ template split | ❌ | ❌ | ✅ |
| **Atomic rollback** | ✅ Guix generations | ❌ | ❌ | ⚠️ clone/revert | ❌ | ❌ | ✅ |
| **Live USB on any PC** | ✅ `dd`/Ventoy, RAM overlay | ✅ | ⚠️ VMs | ❌ installed | ❌ | ✅ | ⚠️ installer |
| **Amnesic** | ⚠️ stateless, not anti-forensic | ✅ engineered | ⚠️ | ✅ DisposableVM | ❌ | ⚠️ | ❌ |
| **Tor** | ⚠️ SOCKS, opt-in | ✅ forced, fail-closed | ✅ gateway VM | ⚠️ via Whonix | ❌ | ⚠️ AnonSurf | ❌ |
| **Isolation model** | Hardened single domain | Anonymity + amnesia | Two-VM network isolation | ✅ Xen hardware isolation | Hardening | None | DAC |
| **Kernel hardening** | ✅ KSPP subset, no lockdown by design | ⚠️ moderate | ✅ + AppArmor | ✅ dom0 | ✅✅ hardened_malloc | ❌ minimal | ⚠️ stock |
| **Pentest toolkit** | ✅ curated (no Metasploit; Burp CE and Maltego included) | ❌ | ❌ | ❌ | ❌ | ✅✅ exhaustive | ❌ |
| **Default desktop** | Sway; XMonad + XLibre or KDE selectable | GNOME | Xfce | Xfce | Xfce | Xfce/MATE | Any |
| **Learning curve** | High (Guix/Scheme) | Low | Moderate | High | Moderate | Moderate | High |

## Where it fits

Security Ops OS combines a pinned, declarative and rollback-capable system built
with GNU Guix with a portable live image, pragmatic hardening, opt-in Tor and a
curated security toolkit.

Choose another system when a single property matters most:

- **Enforced anonymity** — Tails or Whonix
- **Strongest isolation** — Qubes OS
- **Maximum hardening** — Kicksecure
- **Largest turnkey tool catalog** — Kali or Parrot

See [What this is not](../SECURITY.md#what-this-is-not-honest-limitations) for
the limitations that matter for a serious threat model.
