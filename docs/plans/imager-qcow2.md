# Imager QCOW2 simplifications and optimizations

Follow-up simplifications and performance improvements for `src/imager` now that
QCOW2 I/O is handled directly in Rust without shelling out to `qemu-img`.

## Target image scope

`imager` only needs to handle raw and QCOW2 images created by `imager` and
modified by QEMU or Cloud Hypervisor during Motor OS VM execution:

- QCOW2 v3 with 64 KiB clusters (`cluster_bits = 16`) and 16-bit refcounts
  (`refcount_order = 4`);
- `compatible_features = 0` (`lazy_refcounts` disabled, so `INCOMPAT_DIRTY` is
  not set);
- `nb_snapshots = 0` and standard `OFLAG_COPIED` L1/L2 entries.

Supporting arbitrary third-party QCOW2 images or flattening internal snapshots
is unnecessary and drives most of the remaining copy overhead below.

## In-place QCOW2 `chmod`

Files: `src/imager/src/chmod.rs`, `src/imager/src/image.rs`, `docs/imager.md`,
`img_files/motor-toolchain/user/lib/www/imager.html`,
`src/imager/tests/build_and_resize.rs`.

`chmod_image` currently edits raw images in place and routes QCOW2 images
through `staged_update_locked`, copying the entire image to flatten potential
snapshots. Opening QCOW2 images in place via `DiskImage::from_file(rw_file, true)`
matches the raw path and gives several benefits:

- removes the raw/QCOW2 branch in `chmod_image`;
- folds `staged_update_locked` back into `staged_update`;
- avoids multi-GiB image copies for single-inode permission updates;
- simplifies `docs/imager.md` and `img_files/motor-toolchain/user/lib/www/imager.html`
  and drops the snapshot-flattening test cases in
  `src/imager/tests/build_and_resize.rs`.

## Host-file cloning in `staged_update`

Files: `src/imager/src/image.rs`, `src/imager/src/disk.rs`,
`src/imager/src/main.rs`, `docs/imager.md`,
`img_files/motor-toolchain/user/lib/www/imager.html`.

Without internal snapshots to flatten, `mkdir`, `put`, `set`, and `publish-www`
do not need to logically reconstruct a new QCOW2 file cluster by cluster through
`DiskImage::copy_prefix_to`. Instead, `staged_update` can clone the locked host
file descriptor directly into `staged.file`:

1. Try `ioctl(dst_fd, FICLONE, src_fd)` first for O(1) copy-on-write reflinks on
   Btrfs and XFS.
2. Fall back to a `SEEK_DATA`/`SEEK_HOLE` + `copy_file_range` loop in kernel
   space, preserving host sparseness without user-space buffer copies.
3. Open `DiskImage::from_file(staged.file.try_clone()?, true)` and apply only
   the changed blocks in place before syncing and renaming.

`DiskImage::copy_prefix_to` is then only needed to copy the boot prefix in
`resize`. Because `DiskImage::from_file(..., true)` rejects QCOW2 images with
internal snapshots instead of stripping them, update the snapshot notes under
`set` in `src/imager/src/main.rs`, `docs/imager.md`, and
`img_files/motor-toolchain/user/lib/www/imager.html` accordingly.

## Coalesced multi-block writes in `DiskBlockDevice`

Files: `src/imager/src/disk.rs`.

`motor-fs` batches sequential journal and main-area writes into runs of up to
`MAX_IO_RUN = 16` consecutive 4 KiB blocks (64 KiB, one default QCOW2 cluster).
`DiskBlockDevice::write_blocks_with_completion` currently loops and writes each
4 KiB block individually.

Coalescing the run into a single contiguous `DiskImage::write_at` call (after
upfront block-count and length validation) avoids 16x L2 and refcount lookups
and eliminates `Qcow2File::write_fresh_cluster`'s 64 KiB zero-fill followed by
fifteen 4 KiB overwrites:

- fresh 64 KiB QCOW2 cluster writes drop from 124 KiB across 32 syscalls to
  64 KiB across 2 syscalls;
- raw image `pwrite` syscalls drop by up to 16x.

## Smaller cleanups

- **Cluster-aligned prefix copies (`src/imager/src/disk.rs`)**: in
  `DiskImage::copy_prefix_to`, cap `chunk_len` to the next 64 KiB buffer
  boundary (`buf.len() - (offset as usize % buf.len())`) after
  `next_data_offset` skips an unaligned hole so subsequent writes to a QCOW2
  target stay aligned instead of straddling clusters.
- **Read-only verification handle (`src/imager/src/set/image.rs`)**: open the
  post-flush verification handle with `DiskImage::from_file(staged.try_clone()?, false)`
  to skip writable L2 refcount checks and `Drop` metadata flushing.
- **Minor I/O tidy-ups**: remove the redundant `disk.seek(SeekFrom::Start(0))?`
  before `mbrman::MBR::read_from` in `src/imager/src/block_mount_fixture.rs`,
  and iterate `bytes.chunks(BLOCK_SIZE)` directly instead of
  `BufReader::new(Cursor::new(bytes))` in `create_motorfs_partition_async`
  (`src/imager/src/main.rs`).
