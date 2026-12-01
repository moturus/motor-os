use crate::format::{HOOK, InstalledFile, MANIFEST, MAX_MANIFEST, Manifest};
use crate::invalid;
use motor_os_tar::{
    archive::{Kind, Member, Reader, Writer},
    zst,
};
use std::collections::BTreeMap;
use std::io::{self, BufReader, Read, Write};

pub const PAYLOAD: &str = "payload.tar.zst";
pub const SIGNATURE: &str = "payload.sig";
pub const SIGNATURE_LEN: usize = 3309;
pub const MAX_PAYLOAD: u64 = 1024 * 1024 * 1024;
pub const MAX_INNER: u64 = 4 * MAX_PAYLOAD;
const OUTER_LIMIT: u64 = MAX_PAYLOAD + 64 * 1024;

struct LimitedWriter<W>(W, u64);

impl<W: Write> Write for LimitedWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() as u64 > self.1 {
            return Err(invalid("package exceeds archive size limit"));
        }
        let n = self.0.write(bytes)?;
        self.1 -= n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

pub fn write_tar(
    out: impl Write,
    write: impl FnOnce(&mut Writer<&mut dyn Write>) -> io::Result<()>,
) -> io::Result<()> {
    let mut compressed = zst::encoder(out, zst::DEFAULT_LEVEL, None)?;
    let mut limited = LimitedWriter(&mut compressed, MAX_INNER);
    let mut tar = Writer::new(&mut limited as &mut dyn Write);
    write(&mut tar)?;
    tar.finish()?;
    compressed.finish()?.flush()
}

fn read_tar(
    input: impl Read,
    limit: u64,
    mut visit: impl FnMut(Member, &mut dyn Read) -> io::Result<()>,
) -> io::Result<()> {
    let mut tar = Reader::new(zst::decoder(BufReader::new(input)).take(limit + 1));
    while let Some(member) = tar.next_member()? {
        if member.kind != Kind::File || member.size > limit {
            return Err(invalid(format!("invalid tar member {:?}", member.name)));
        }
        visit(member, &mut tar)?;
    }
    // The general tar reader stops at the first zero block, and also accepts
    // bare EOF. Require the second terminator and consume the frame checksum.
    let mut decoder = tar.into_inner();
    let mut block = [0; 8192];
    let mut padding = 0;
    loop {
        let count = decoder.read(&mut block)?;
        if count == 0 {
            break;
        }
        if block[..count].iter().any(|&b| b != 0) {
            return Err(invalid("data after tar end marker"));
        }
        padding += count;
    }
    if padding < 512 || padding % 512 != 0 || decoder.limit() == 0 {
        return Err(invalid("incomplete or oversized tar stream"));
    }
    Ok(())
}

/// Spool the sole payload in the caller's private staging area. Only absence
/// of a signature in a completely validated envelope indicates unsigned input.
pub fn unpack_outer(input: impl Read, output: &mut impl Write) -> io::Result<Option<Vec<u8>>> {
    let mut payload = false;
    let mut signature = None;
    let mut input = input.take(OUTER_LIMIT + OUTER_LIMIT / 100 + 1);
    read_tar(&mut input, OUTER_LIMIT, |member, data| {
        match member.name.as_str() {
            PAYLOAD if !payload && member.size <= MAX_PAYLOAD => {
                io::copy(data, output)?;
                payload = true;
            }
            SIGNATURE if signature.is_none() && member.size == SIGNATURE_LEN as u64 => {
                let mut bytes = vec![0; SIGNATURE_LEN];
                data.read_exact(&mut bytes)?;
                signature = Some(bytes);
            }
            _ => {
                return Err(invalid(format!(
                    "unexpected or invalid outer member {:?}",
                    member.name
                )));
            }
        }
        Ok(())
    })?;
    if input.limit() == 0 {
        return Err(invalid("oversized outer package"));
    }
    if !payload {
        return Err(invalid("missing payload.tar.zst"));
    }
    output.flush()?;
    Ok(signature)
}

pub fn write_outer(
    out: impl Write,
    payload: std::fs::File,
    signature: Option<&[u8]>,
) -> io::Result<()> {
    let size = payload.metadata()?.len();
    if size > MAX_PAYLOAD {
        return Err(invalid("compressed payload exceeds 1 GiB"));
    }
    write_tar(out, |tar| {
        tar.append_file(PAYLOAD, false, size, payload)?;
        if let Some(bytes) = signature {
            tar.append_file(SIGNATURE, false, bytes.len() as u64, bytes)?;
        }
        Ok(())
    })
}

/// The visitor receives None for the optional hook. A validation pass can
/// discard member bodies; the tar reader consumes them before advancing.
pub fn read_payload(
    input: impl Read,
    mut visit: impl FnMut(Option<&InstalledFile>, &mut dyn Read) -> io::Result<()>,
) -> io::Result<Manifest> {
    let mut manifest: Option<Manifest> = None;
    let mut remaining = BTreeMap::new();
    let mut hook = false;
    read_tar(input, MAX_INNER, |member, data| {
        let Some(manifest) = &manifest else {
            if member.name != MANIFEST || member.size > MAX_MANIFEST as u64 {
                return Err(invalid("expected package.toml as first payload member"));
            }
            let mut text = String::new();
            data.read_to_string(&mut text)?;
            let parsed: Manifest =
                toml::from_str(&text).map_err(|e| invalid(format!("package.toml: {e}")))?;
            parsed.validate()?;
            for (index, file) in parsed.files.iter().enumerate() {
                remaining.insert(file.destination[1..].to_owned(), index);
            }
            manifest = Some(parsed);
            return Ok(());
        };
        if member.name == HOOK && manifest.install && !hook {
            hook = true;
            return visit(None, data);
        }
        let index = remaining.remove(&member.name).ok_or_else(|| {
            invalid(format!(
                "unexpected or duplicate payload member {:?}",
                member.name
            ))
        })?;
        visit(Some(&manifest.files[index]), data)
    })?;
    let manifest = manifest.ok_or_else(|| invalid("missing package.toml"))?;
    if hook != manifest.install || !remaining.is_empty() {
        return Err(invalid("missing declared payload member"));
    }
    Ok(manifest)
}
