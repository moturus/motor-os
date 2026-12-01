//! Create ephemeral signing keys for a disposable test image.
use ml_dsa::{
    MlDsa65, SigningKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
    signature::Keypair,
};
use packager::temp::create_private_file;
use std::io::{self, Write};
use std::path::PathBuf;

fn main() -> io::Result<()> {
    let path = PathBuf::from(std::env::args_os().nth(1).expect("test_keys PRIVATE_KEY"));
    let mut seed = [0; 32];
    #[cfg(unix)]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    }
    #[cfg(target_os = "motor")]
    moto_sdk::rt::fill_random_bytes(&mut seed);
    let key = SigningKey::<MlDsa65>::from_seed(&seed.into());
    create_private_file(&path)?
        .write_all(key.to_pkcs8_der().map_err(io::Error::other)?.as_bytes())?;
    create_private_file(&path.with_extension("pub"))?.write_all(
        key.verifying_key()
            .to_public_key_der()
            .map_err(io::Error::other)?
            .as_bytes(),
    )
}
