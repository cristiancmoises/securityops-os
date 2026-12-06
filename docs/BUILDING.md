# Building Security Ops OS

## Prerequisites

- GNU/Linux with Bash, Python 3, Git, `flock` (util-linux) and GNU coreutils
- GNU Guix, with both substitute keys authorized (see
  [Guix channel](CHANNEL.md#binary-substitutes))
- Enough free space for the Guix store and roughly one ISO in `out/`

## Build the ISO

```sh
git clone https://github.com/cristiancmoises/securityops-os.git securityops-iso
cd securityops-iso
./make-iso.sh                          # pinned build, preflight and checksum check
./make-iso.sh --bundle                 # also create verified 1900 MiB release parts
./make-iso.sh --bundle --prune-old     # keep only the newest local release
```

`make-iso.sh` uses the exact pinned channel graph, prevents concurrent ISO
builds, checks the project scripts and patch whitespace, calls
`./build.sh --pinned`, and verifies the result. It produces
`out/securityops-live-YYYYMMDD-HHMMSS-HASH.iso` with a `.sha256` sidecar. The
`out/` directory is ignored by Git.

- `--bundle` additionally creates checksum-addressed split transport parts and
  proves that they reassemble byte-for-byte. That is packaging evidence, not
  release readiness, and it needs roughly one more ISO's worth of free space.
- `--prune-old` removes older local ISOs and bundles only after the new output
  has been verified.
- `--jobs N` and `--cores N` bound build parallelism.

The first build compiles the custom kernel and anything missing from the
substitute caches; later builds reuse the Guix store. `build.sh` passes the
ordered Security Ops and GNU Guix CI substitute list to both time-machine stages,
with source fallback.

## Reproducibility

Pinned inputs and a successful build make the image reconstructible; they do
not by themselves prove reproducibility. Reproducibility for this candidate is
**BLOCKED** until two independent clean full ISO builds complete and their
unsigned payloads are compared. Any mismatch must be investigated rather than
reported as PASS.

## Validation

```sh
./securityopsctl prepare-validation           # create/verify the private build lock
./tools/validation/securityops-validate quick  # independent A/B source gate
./tools/validation/securityops-validate full   # adds pinned-graph dry runs
./securityopsctl validate --full
```

A test that is unavailable or blocked is not a PASS. Historical validation notes
are kept in the [engineering log](ENGINEERING-LOG.md).

## Source integrity with CodeMark

The release bundle workflow verifies the source with
[CodeMark 0.3.0](https://github.com/cristiancmoises/codemark/tree/12258d819d636a00453687db1cff9389372303a9)
before building and again before publishing. The portable executable is checked
in as `tools/codemark.pyz` (SHA-256
`d6c9dd09db850a704ff0a33a7a3c75f287d014281ccc4f63a4b9249e873da163`); its
GPL-3.0-or-later license is in `tools/CODEMARK-COPYING`.

```sh
python3 tools/codemark.pyz verify . --json
```

`.codemark/project.json` and `.codemark/manifest.json` are the reviewed source
reference, and the release bundle carries copies of both. After an intended
source change, review the diff, update the reference with
`python3 tools/codemark.pyz mark . --apply`, rerun the project tests, and commit
the source and metadata together. The release build never refreshes the
reference automatically.

CodeMark marks supported first-party text sources; its `skipped` report includes
`securityopsctl`, `securityops/settings.json`, documentation, binaries and the
ISO, which still rely on the published SHA-256 checksums. The reference is
currently unsigned: it detects changes against the committed manifest but does
not authenticate the publisher.
