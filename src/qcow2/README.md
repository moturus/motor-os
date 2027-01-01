# moto-qcow2

A minimal, zero-dependency, pure-Rust library for QCOW2 disk images. It uses only the Rust
standard library and is part of the [Motor OS](https://github.com/moturus/motor-os) project.

## Example

```rust
use moto_qcow2::Qcow2File;

fn main() -> std::io::Result<()> {
    // A sparse 1 GiB image.
    let mut disk = Qcow2File::create("disk.qcow2", 1 << 30)?;
    disk.write_at(4096, b"hello")?;
    disk.resize(2 << 30)?;
    disk.flush()?;
    drop(disk);

    let mut disk = Qcow2File::open("disk.qcow2")?;
    let mut buf = [0; 5];
    disk.read_at(4096, &mut buf)?;
    assert_eq!(&buf, b"hello");
    assert_eq!(disk.virtual_size(), 2 << 30);
    Ok(())
}
```

`Qcow2File` also implements `Read`, `Write`, and `Seek`. Call `flush()` when done writing:
dropping an image writes out cached metadata too, but ignores errors and does not sync the file.

## Supported

- Opening v2 and v3 images, and creating v3 images.
- Clusters from 512 bytes to 2 MiB, and refcounts from 1 to 64 bits wide.
- Reading, writing, zeroing, growing, and shrinking. Virtual sizes given to `create` and `resize`
  must be multiples of 512 bytes.
- Sparse images: zeroes written to an unallocated cluster allocate nothing, and `write_zeroes_at`
  releases the whole clusters it covers for reuse within the image.

## Not supported

These return an error rather than wrong data:

- Backing files, encryption, external data files, extended L2 entries, and non-zlib compression.
- Images marked dirty or corrupt.
- Compressed clusters. A zlib-compressed image opens, but accessing such a cluster fails.
- Writing to images with internal snapshots. They can be opened read-only.

## License

MIT OR Apache-2.0
