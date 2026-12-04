# Reuse the native toolchain archive across checkouts

A clean release build should accept the installed cross compiler and the
matching native archive. Moving either checkout should leave the archive's
bytes and timestamp intact. A change to a packaged program or file should
still require the toolchain checkout to produce an updated archive.

The two builds of 1.99.1-5 strip the Motor executables with different
tools. Using the release's `llvm-strip` reproduces Lorry and mdbg exactly.
Packager and the Linux imager also compile dependencies outside their Cargo
workspace. Their binaries depend on the absolute checkout path. Remapping
the paths passed to rustc still produces different executable bytes. The
archive carries no record of the Motor OS sources used for these programs.

## Changes

1. In the external `motor-os-toolchain` repository, currently checked out
   at `../motor-os-toolchain.moved`, record the inputs and executable digest
   for each of the four programs when building the native archive. Package
   the record beside the native installer. Use the source snapshot actually
   compiled, including local edits. Hash checkout-relative paths and file
   contents for the program, its local dependencies and included assets.
   Include the Cargo manifests, lockfile, build configuration, target,
   profile and toolchain identity.
2. In Motor OS, use the released strip tool for the three guest programs.
   During archive assembly, keep a shipped executable when it matches
   byte for byte, or when its digest and recorded build inputs both match.
   Compare launchers, configuration and documentation by content as today.
   Repackage with the toolchain checkout when an owned payload changes,
   and write an updated input record for that output. Keep the existing
   checkout validation and support for archives without a record.
3. For archives without an embedded record, compare the executable bytes.
   On a clean build of 1.99.1-5, differing packager or imager bytes require
   the toolchain checkout to produce the local archive.

## Verification

Add offline cases to the host archive tests in `src/tests/full-test.sh`.
Exercise a clean output directory and two differently named source trees.
Check the release archive checksum and timestamp across a second build with
the checkout absent. Change Lorry, a shared local dependency and a packaged
documentation file separately. Check that each change requires the checkout
and that restoring the input allows archive reuse. Check a replaced archive
under the same version, debug builds, and a stale input record.
