# Porting aws-lc-rs to Motor OS

Curl uses the non-FIPS AWS-LC provider for rustls on
`x86_64-unknown-motor`. Its lockfile pins the published `motor-os-port`
branch of `moturus/aws-lc-rs`. That revision pins the C library in
`moturus/aws-lc`. The remaining consumers to evaluate are `httpd-axum`
and `httpd`.

## Cross-build and guest runtime

1. Select the `getentropy` implementation for `__motor__` in AWS-LC's
   `crypto/rand_extra/internal.h`. A fallback that opens `/dev/urandom`
   cannot supply entropy on Motor. Consider the separate no-fork
   classification in `crypto/ube/fork_ube_detect.c` to avoid redundant
   DRBG initialization.
2. Pin a matching aws-lc-rs/aws-lc-sys pair. Curl uses 1.19.0 and
   0.48.0 respectively. Use the target-independent crypto bindings and
   the x86-64 ELF assembly. Keep the feature selection narrow enough to
   avoid generating target bindings or building the C SSL library.
3. Supply the Motor target and mlibc sysroot explicitly to clang and link
   the consumer with the C runtime. Check the builder's target flags and
   thread support. Start with a guest fixture that obtains random bytes,
   checks a digest and performs a local rustls handshake.
4. Verify pthread operations from Rust-created threads, emulated TLS,
   allocator ownership across FFI and jitter entropy. Then exercise each
   HTTP server with its new provider. Measure executable and image size
   before extending the change to more consumers.

## Lorry and curl

Lorry fetches the C commit recorded in the `aws-lc-sys/aws-lc` gitlink.
It keeps the files selected by the crate's Cargo manifest and copies the
shared builder directory into the snapshot. The native test gate admits
the snapshot offline and builds curl with Motor's C toolchain. Curl's
loopback HTTP and HTTPS suites run as Interactive and None.
