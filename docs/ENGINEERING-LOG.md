# Engineering log

Historical validation notes for the v1.14 source candidate, kept for
traceability. Each entry describes the state at its date; none of them is a
build, boot or release approval on its own.

Kernel version syntax, 2026-10-21: the CLI and Guile adapter accept canonical
`X.Y` initial releases and `X.Y.Z` patch releases literally, without adding or
removing `.0`. Release metadata still requires `X.Y.Z` or `X.Y.Z-rc.N`.
Historical check, 2026-10-21: the Linux 7.3 CLI dry run reached the
download prerequisite but Guix was then unavailable in the build environment. That attempt
left the then-current 7.2.11 pin and channels unchanged.
Parser tests are not source authentication, a kernel build, boot or ISO evidence.

Historical source candidate update, 2026-10-17: Linux 7.2.11 was pinned through
`./securityopsctl kernel set 7.2.11`, after a real dry run. The official archive's
SHA-256 and Guix nix-base32 match; its developer signature over the uncompressed
tar was freshly verified using an isolated public keyring. Channel pins,
package overrides and hardening are unchanged. This is source metadata, not a
compiled or booted kernel. The 29-value configure-only result below belongs to
7.2.8 and does not qualify 7.2.11; pinned derivation, configure/build, boot and
ISO checks remain required before release.

Historical kernel source update, 2026-09-26: Linux 7.2.8 was pinned through
`./securityopsctl kernel set 7.2.8`, with locally measured Guix/SHA-256 hashes
and a verified kernel.org developer signature. A configure-only Guix derivation
executed the real recipe through its strict guard: all 29 required values passed,
including HZ=1000, strict IOMMU and disabled VFIO no-IOMMU. The hardening recipe
and channel pins are unchanged. This does not compile or boot the kernel,
repair the previously reported live-boot errors, or provide a rebuilt ISO.
The release/build labels above remain source metadata, not a published artifact.

Packaging repair, 2026-09-26: the isolated Guix Center and Installer 2 recipes
now declare their Bash, Python and Qt/GTK runtime paths. Build both packages
with `guix build -L "$PWD" -e '(@ (securityops packages guix-center) securityops-guix-center)' -e '(@ (securityops packages installer2) security-ops-installer2)'`.
Check the returned Store outputs with
`python3 -I -B tests/check_gui_package_artifacts.py --guix-center STORE_OUTPUT --installer2 STORE_OUTPUT`.
This checks launchers, preserved source bodies and imports without starting
applications. These engineering builds do not update an ISO, authenticate its
channel graph, validate boot, or prove installation. Installer 2 remains a
planner: its destructive Apply operation is disabled. Release/source
reconciliation and live/install validation remain outstanding; the historical
release metadata below does not identify these new package outputs.

Application selection (2026-09-27, refreshed 2026-11-13): canonical overrides
now select Thunar 4.20.10, Guix Center 0.2.0, Installer 2 0.1.0, Heroic 2.22.1
from Nonguix, Steam 1.0.0.87 from the pinned SecurityOps channel, Tor Browser
16.0.1 from the pinned SecurityOps channel, and guixvis 0.10.0 (formerly
pacvis).
Inspect them with
`./securityopsctl package changes`. The overrides feed both the live OS and
generated installed systems; tests load the real OS package lists and check
provider identity, uniqueness and the default output in each supported desktop
configuration. This is source integration, not an application launch or a new
ISO. Installer 2 remains planner-only with installation disabled. Historical
Store provenance findings, boot and installation validation remain unresolved.
The Steam version identifies its bootstrap launcher, not its self-updating
client. No client launch, account login, license acceptance or game test is
included. The inherited Steam HTTP origin (hash-pinned) and Heroic's disabled
runpath validation remain explicit release-review concerns; see SECURITY.md.
The Tor override also supplies the browser to generated installed systems,
where it was previously absent. The shared package selector explicitly chooses
the reviewed Security Ops provider when Guix has the same package name and
version. Required selection tests enforce its package object and reject
provider drift. This is not a browser launch or an
anonymity/security audit; future pin changes require fresh validation.

Historical GUIXVIS 0.8.0 packaging validation used source origins at
`017b9e3aa09bbafca341dfba7c91ca96211e8020`: 121 Rust tests passed and two
upstream live/cache tests were ignored. That result belongs to the old package.
The replacement candidate selects 0.10.0 from the current pinned channel and
requires fresh package, interface and ISO validation.

Source validation restoration, 2026-09-26: run
`./tools/validation/securityops-validate quick` for the independent A/B source gate,
or `./tools/validation/securityops-validate full` for the additional pinned-graph
dry runs. Both use the same embedded-source selector as `config.scm` and keep
private receipts under ignored `.dsh/state/`. The restored evaluator and
selector passed 50 focused tests in each of two independent contexts. This
does not approve the whole project. Bash syntax checks now parse each of the
five scripts separately in each pass: one `bash -n` with several filenames
only parses the first script. ShellCheck still receives the complete list.
Historical grouped Bash checks do not establish syntax coverage of the other
four scripts. This correction is not build or ISO qualification.
When ShellCheck is absent from the admitted
base profiles, both modes accept `--check-tools-profile /gnu/store/...-profile`
only for a validated immutable singleton ShellCheck profile, not an arbitrary
PATH extension. A disposable profile made from the existing ShellCheck Store
item passed that admission without changing the host profile or trust keys.
When the personal Guix profile differs from the repository channels, use
`./tools/validation/securityops-validate quick --pinned-guix` (or `full`), appending
`--check-tools-profile /gnu/store/...-profile` if required. This opt-in resolves
`channels.guix` once for the evaluator, compares channel names, URLs, branches,
commits and introductions with the resulting immutable profile, and uses that
profile plus the current-system profile throughout A/B and full validation.
There is no personal-profile fallback after resolution. The bootstrap Guix and
selected tools are recorded separately. Resolution can fetch channel code and
write the Store; it does not update host profiles, pins, keys or build an ISO.
The existing 20 GiB free-space floor applies to both the worktree filesystem
and `/gnu/store`: a worktree on another SSD does not relocate the Store.
Full mode still performs the CLI's own pinned dry runs. Matching metadata is
not publisher authentication; existing channel trust warnings remain blockers
to stronger release claims. Without the option, historical behavior is unchanged.
Before the first validation in a new checkout, run
`./securityopsctl prepare-validation`. It only creates/verifies the private
`out/.iso-build.lock`; it does not invoke Guix, modify settings, or start a build.
The CLI and both build wrappers share the same no-follow, nonblocking opener.
Existing locks must be owned regular single-link files with mode `0600`; the
repository and `out/` must be owned and not writable by group/others. Unsafe
existing locks are refused, never chmodded, removed or replaced automatically.
The evaluator still requires an existing lock and retains all source/tool gates.
The isolated repair worktree now tracks the 34 reviewed GUI/package-check inputs.
Neither step authenticates publishers or provides a compiled runtime.
The historical test's orphaned child was fixed using readiness plus pipe EOF,
allowing the unchanged `flock` supervisor to reap its child. Three regressions
cover normal return, assertion failure and injected Python `KeyboardInterrupt`;
they do not simulate real signals or power loss.

Hardening restoration, 2026-09-26: the missing modules were found in the same
historical Phase 48 checkout as the evaluator. The shared policy now feeds both
live and generated installer configurations; the kernel recipe declares its
strict Kconfig verifier before and after compilation. HZ=1000, strict IOMMU
defaults and disabled VFIO no-IOMMU are requested policy, not hardware evidence.
At the hardening-restoration checkpoint, quick passed all 22 checks, with 189 tests in each A/B
context with zero failures/errors/skips. Tests also build the helper's actual
Guix imported-module closure and check synthetic inputs inside that builder.
This did not compile the kernel or execute its full build phases. That full gate
passed its A/B source suites but failed at `full-a`; `full-b` was not executed.
Pinned-graph/live/install validation remains outstanding. No channel pin, kernel
version, host configuration or production approval was changed by this repair.
Do not create substitute prerequisites or bypass checks to report PASS.
No new ISO was built.

Full-validation discovery repair, 2026-09-26: `securityopsctl validate --full`
now runs its three fixed dry runs through an internal Scheme entry inside the
same pinned `guix time-machine`. Local package enumeration is limited to
`securityops/packages`; explicit imports and relative assets still use the
checkout. This prevents recursive discovery of `out/cache` and test scripts.
Channel discovery entries, substitute order, fallback and locking are preserved.
Unexpected arguments, noncanonical source paths, nonempty `GUIX_PACKAGE_PATH`
and any inherited `GUIX_EXTENSIONS_PATH` are refused. Guile module, compiled
module and extension paths must resolve beneath root-owned nonwritable Store
items, preserving the evaluator's profile paths. This is a location check, not
admission of code or verification of every descendant's permissions. Present
but empty Guile paths are refused; unset paths retain upstream defaults.
Settings are never silently discarded. The generated installer path is dynamic
and must identify a private regular single-link file. This is not a Scheme sandbox,
channel authentication, kernel build, ISO build or live/install approval.

Validation snapshot for this repair: all ten focused tests pass in both current
and pinned Guix. Official quick/full now stop in source A (199 tests, one failure,
no errors/skips) because the current user Guix profile no longer supplies
`(nongnu packages linux)`. The host profile was not changed by this repair.
A separate fresh-copy diagnostic using the previous immutable profile passes
199 tests; its full CLI diagnostic completes the three pinned dry runs in
880 seconds. Neither replaces official A/B approval or channel authentication.
The earlier 300-second timeout is retained. No new ISO was built.

Normal-build discovery repair, 2026-09-27: both `build.sh` branches now use
`securityops/build-image.scm` to limit local package discovery to
`securityops/packages`, while keeping the checkout available for imports.
The entry accepts only the canonical root and positive `--max-jobs=N` /
`--cores=N` arguments, preserving their order and duplicates. Image type, label,
configuration, substitute order and fallback are fixed internally; the outer
pinned time-machine invocation and lock are unchanged. Unexpected discovery
entries fail closed. Unlike the full validator, this entry performs a real build
when invoked normally: its regression tests stop before returning an OS and use
an unavailable daemon socket. Those tests are not an ISO build or boot approval.
The full validator remains a separate, unchanged dry-run-only entry.
This repair does not sandbox Scheme or add the full validator's environment
guard to normal builds; use a controlled build environment.
