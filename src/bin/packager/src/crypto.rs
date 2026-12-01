use crate::invalid;
use ml_dsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use ml_dsa::signature::{DigestSigner, DigestVerifier, digest::Update};
use ml_dsa::{MlDsa65, Signature, SigningKey, VerifyingKey};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

#[cfg(target_os = "motor")]
pub const TRUSTED_KEY: &str = "/system/cfg/packaging.pub";

fn key_bytes(path: &Path) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| io::Error::new(e.kind(), format!("opening key {:?}: {e}", path)))?
        .take(8193)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 8192 {
        return Err(invalid("oversized DER key"));
    }
    Ok(bytes)
}

// RustCrypto's digest traits supply the pure ML-DSA transcript with its
// empty-context prefix already absorbed. Feed only the compressed payload.
fn absorb(mut payload: &File, digest: &mut impl Update) -> Result<(), ml_dsa::Error> {
    let mut buf = [0; 32 * 1024];
    loop {
        let n = payload.read(&mut buf).map_err(|_| ml_dsa::Error::new())?;
        if n == 0 {
            return Ok(());
        }
        digest.update(&buf[..n]);
    }
}

pub fn sign(key: &Path, payload: &File) -> io::Result<Vec<u8>> {
    let key = SigningKey::<MlDsa65>::from_pkcs8_der(&key_bytes(key)?)
        .map_err(|_| invalid("invalid ML-DSA-65 PKCS#8 signing key"))?;
    let signature: Signature<MlDsa65> = key
        .try_sign_digest(|digest| absorb(payload, digest))
        .map_err(|_| invalid("could not sign payload"))?;
    Ok(signature.encode().to_vec())
}

pub fn verify(key: &Path, payload: &File, bytes: &[u8]) -> io::Result<()> {
    let key = VerifyingKey::<MlDsa65>::from_public_key_der(&key_bytes(key)?)
        .map_err(|_| invalid("invalid ML-DSA-65 public key"))?;
    let signature = Signature::<MlDsa65>::try_from(bytes)
        .map_err(|_| invalid("malformed ML-DSA-65 signature"))?;
    key.verify_digest(|digest| absorb(payload, digest), &signature)
        .map_err(|_| invalid("package signature verification failed"))
}
