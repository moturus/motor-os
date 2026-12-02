use crate::{archive, installation, package, temp::Scratch};
use ml_dsa::{
    MlDsa65, SigningKey,
    pkcs8::{EncodePrivateKey, EncodePublicKey},
    signature::Keypair,
};
use std::fs::{self, File};
use std::io::{self, Cursor};
use std::path::Path;

fn keys(dir: &Path, n: u8) -> (std::path::PathBuf, std::path::PathBuf) {
    let key = SigningKey::<MlDsa65>::from_seed(&[n; 32].into());
    let secret = dir.join(format!("key-{n}"));
    let public = secret.with_extension("pub");
    fs::write(&secret, key.to_pkcs8_der().unwrap().as_bytes()).unwrap();
    fs::write(
        &public,
        key.verifying_key().to_public_key_der().unwrap().as_bytes(),
    )
    .unwrap();
    (secret, public)
}

#[test]
fn rotate_and_strip_signatures_without_changing_contents() -> io::Result<()> {
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    let (first, old_pub) = keys(dir, 1);
    let (second, new_pub) = keys(dir, 2);
    let missing_pub = dir.join("unconfigured.pub");
    let spec = dir.join("spec.toml");
    let bundle = dir.join("bundle");
    fs::create_dir_all(dir.join("src/nested"))?;
    fs::write(dir.join("src/nested/file"), b"data")?;
    fs::write(
        &spec,
        "version = '1'\n[[files]]\nsource = {local = 'src'}\ndestination = '/none/data'\nmode = 'rwxrw-rw-'\n",
    )?;
    package::build(&spec, None, &bundle)?;
    let mut original = Vec::new();
    assert!(archive::unpack_outer(File::open(&bundle)?, &mut original)?.is_none());
    let contents = archive::read_payload(original.as_slice(), |file, data| {
        assert_eq!(file.unwrap().destination, "/none/data/nested/file");
        let mut contents = String::new();
        data.read_to_string(&mut contents)?;
        assert_eq!(contents, "data");
        Ok(())
    })?;
    assert_eq!(contents.files.len(), 1);
    let check = |key: &Path, reply: &[u8], succeeds, prompted| {
        let mut prompt = Vec::new();
        let mut staged = File::options()
            .create(true)
            .truncate(true)
            .read(true)
            .write(true)
            .open(dir.join("check"))
            .unwrap();
        let result =
            installation::accept(&bundle, &mut staged, key, Cursor::new(reply), &mut prompt);
        assert_eq!(result.is_ok(), succeeds, "{result:?}");
        assert_eq!(!prompt.is_empty(), prompted);
    };
    check(&missing_pub, b"yes\n", true, true);
    for (secret, trusted, wrong) in [(&first, &old_pub, &new_pub), (&second, &new_pub, &old_pub)] {
        package::change_signature(&bundle, Some(secret), &bundle)?;
        let mut bytes = Vec::new();
        assert!(archive::unpack_outer(File::open(&bundle)?, &mut bytes)?.is_some());
        assert_eq!(bytes, original);
        check(trusted, b"", true, false);
        check(wrong, b"yes\n", false, false);
    }
    check(&missing_pub, b"yes\n", false, false);
    let mut signature = archive::unpack_outer(File::open(&bundle)?, &mut Vec::new())?.unwrap();
    package::change_signature(&bundle, None, &bundle)?;
    let mut stripped = Vec::new();
    assert!(archive::unpack_outer(File::open(&bundle)?, &mut stripped)?.is_none());
    assert_eq!(stripped, original);
    for (reply, accepted) in [
        (&b"yes\n"[..], true),
        (b"n\n", false),
        (b"yes", false),
        (b"", false),
    ] {
        check(&new_pub, reply, accepted, true);
    }
    let valid = signature.clone();
    signature[0] ^= 1;
    for (payload, sig) in [
        (&original[..], &signature[..]),
        (&b"altered"[..], &valid[..]),
        (&original[..], &valid[..8]),
    ] {
        archive::write_tar(File::create(&bundle)?, |tar| {
            tar.append_file(archive::PAYLOAD, false, payload.len() as u64, payload)?;
            tar.append_file(archive::SIGNATURE, false, sig.len() as u64, sig)
        })?;
        check(&new_pub, b"yes\n", false, false);
    }
    Ok(())
}

#[test]
fn invalid_packages_and_protected_sources_are_rejected() -> io::Result<()> {
    for files in [
        "destination = '/a/../b'\nmode = 'rwx------'",
        "destination = '/a'\nmode = 'r--rwx---'",
        "destination = '/missing'\nmode = 'rwx------'",
    ] {
        let text = format!("version = '1'\n[[files]]\n{files}\n");
        let mut payload = Vec::new();
        archive::write_tar(&mut payload, |tar| {
            tar.append_file("package.toml", false, text.len() as u64, text.as_bytes())
        })?;
        assert!(archive::read_payload(payload.as_slice(), |_, _| Ok(())).is_err());
    }
    let scratch = Scratch::new()?;
    let dir = scratch.path();
    let spec = dir.join("spec.toml");
    fs::write(
        &spec,
        "version = '1'\n[[files]]\nsource = { local = '.' }\ndestination = '/user'\nmode = 'rwxrw-r--'\n",
    )?;
    let output = dir.join("output");
    fs::write(&output, "original")?;
    assert!(package::build(&spec, None, &output).is_err());
    assert_eq!(fs::read(&output)?, b"original");
    let other = Scratch::new()?;
    assert!(package::build(&spec, Some(&output), &other.path().join("package")).is_err());
    Ok(())
}
