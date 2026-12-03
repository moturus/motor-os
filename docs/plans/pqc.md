# Post-quantum cryptography in Motor OS

Use CNSA 2.0 as the migration target for Motor OS network connections and
package signatures. The NSA's December 2, 2026 advisory recommends this
profile for National Security Systems.
[NSA advisory](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## HTTPS

- Replace the `ring` provider in `curl`, `httpd`, and `httpd-axum`. The
  proposed `aws-lc-rs` port is one provider option. [Motor OS port plan](aws-lc-rs-port.md)
- Update the older `rustls` pins along with their `rustls-webpki` dependency.

## SSH

- Extend the external `moturus/russh` fork for CNSA 2.0 key exchange and
  authentication.
- Update `ssh-key` support in `russhd` and `imager` so `russhd` can load
  the host keys that `imager` generates.

## WireGuard

- In `wg`, extend or replace the external `moturus/boringtun` protocol
  implementation. Coordinate the change with WireGuard peers.

## Package signing

- In `packager`, select the CNSA 2.0 parameter set for both package signing
  and installer verification. The pinned `ml-dsa` crate already supports it.

## Transport consumers

- `lorry` inherits the HTTPS change through `curl`.
- `motor-gix` (the `gix` command) uses `curl` for HTTPS and the `ssh` client
  from `russhd` for SSH. `jj` inherits both transport changes through `motor-gix`.
