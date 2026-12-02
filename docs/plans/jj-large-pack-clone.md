# Cloning the full jj repository on Motor OS

A full fetch of `moturus/jj` produced a 49.1 MiB pack with 97,355 objects
and 12,400 commits across `main` and `motor-os`. Cloning a local HTTPS
mirror as None in the running VM reproduced the 65,536-object error in
the Motor OS port of `gix-pack`.

The same pack also hits a second limit. With the entry check lifted in a
host replay, the fork's single-worker indexer exhausted its 512 MiB
cumulative allocation allowance. Measuring the complete run recorded
671.6 MiB of buffer reservations and about 67 MiB peak resident memory on
Linux. The indexer charges the full requested capacity on each growth and
never returns the charge when a buffer is freed.

## Implementation

1. In the external `moturus/gitoxide` fork, use the Linux pack entry count
   and allocation rules on Motor OS for both received objects and the bases
   appended to thin packs. Keep fallible allocations and Git format checks.
2. Remove the Motor-specific byte ceilings on writing and reading pack
   files. Keep exact-length checks on the Motor file reader. In the external
   `moturus/gix` checkout, allow HTTPS and SSH to receive full packs.
3. Exercise a thin pack with more than 65,536 entries in the existing gix
   native test. Clone the full mirror as None, compare both branch tips and
   their reachable history with host Git, and check a second fetch. Test
   reception of a pack larger than 128 MiB.
4. Update both gix manuals. The toolchain build requires the external
   `moturus/gix` and `moturus/jj` checkouts to pin the same gitoxide revision.
   The Motor OS full test checks Lorry’s lockfile against gix as well.
5. Do NOT bump the toolchain version: keep it at 1.99.1-5.

## Verification

The rebuilt `jj` cloned both the local HTTPS mirror and the GitHub repository
as None. All 12,400 reachable commits matched host Git, both bookmarks
matched their remote tips, and a second fetch left the working copy clean.
A separate fixture transferred a 135,308,013-byte pack over HTTPS and SSH,
with a large historical blob and a small checkout. The native gix test indexed a
65,537-object thin pack and appended its missing base.
