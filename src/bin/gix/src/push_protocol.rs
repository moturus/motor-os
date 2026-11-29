use std::io::{self, Read, Write};

use gix_transport::client::{MessageKind, TransportWithoutIO, WriteMode, blocking_io::Transport};

use crate::{
    cancellation::Cancellation,
    push_pack::PackReader,
    push_report::{self, Report},
};

// Git pkt-lines permit 65,520 bytes including their four-byte length prefix.
const MAX_PACKET_DATA_BYTES: usize = 65_516;

/// Bound the aggregate command and option packets, their flushes, and the pack.
pub const MAX_REQUEST_BYTES: u64 = crate::push_pack::MAX_PACK_BYTES + MAX_COMMAND_BYTES as u64 + 8;

const MAX_COMMAND_BYTES: usize = 1024 * 1024;

/// Construct one bounded command before preparing a pack or sending any update.
pub fn command(
    old: Option<gix::ObjectId>,
    new: gix::ObjectId,
    destination: &gix::refs::FullNameRef,
) -> crate::Result<Vec<u8>> {
    let old = old.unwrap_or_else(|| gix::ObjectId::null(gix::hash::Kind::Sha1));
    if old.kind() != gix::hash::Kind::Sha1 || new.kind() != gix::hash::Kind::Sha1 || new.is_null() {
        return Err(invalid("push requires SHA-1 IDs and a non-null new object").into());
    }
    const SUFFIX: &[u8] = b"\0report-status\n";
    let length = 82usize
        .checked_add(destination.as_bstr().len())
        .and_then(|n| n.checked_add(SUFFIX.len()))
        .filter(|n| *n <= MAX_PACKET_DATA_BYTES)
        .ok_or_else(|| invalid("push destination does not fit one command packet"))?;
    let mut command = Vec::new();
    command.try_reserve_exact(length)?;
    write!(&mut command, "{old} {new} ")?;
    command.extend_from_slice(destination.as_bstr());
    command.extend_from_slice(SUFFIX);
    Ok(command)
}

/// End discovery without sending an update or pack (no-op or dry-run).
pub fn finish_discovery(
    transport: &mut dyn Transport,
    cancellation: &Cancellation,
) -> crate::Result {
    cancellation.check()?;
    // Only an SSH session stays open. Over HTTPS, Git sends no request either.
    if !transport.connection_persists_across_multiple_requests() {
        return Ok(());
    }
    let mut request = transport.request(WriteMode::Binary, MessageKind::Flush, false)?;
    request.write_message(MessageKind::Flush)?;
    request.flush()?;
    Ok(())
}

/// Send a completed pack and read the complete status for exactly one ref.
pub fn send(
    transport: &mut dyn Transport,
    command: &[u8],
    destination: &gix::refs::FullNameRef,
    pack: (PackReader, u64),
    cancellation: &Cancellation,
    update_started: &mut bool,
) -> crate::Result<Report> {
    let mut reports = send_batch(
        transport,
        &[command.to_vec()],
        &[destination.as_bstr()],
        Some(pack),
        &[],
        cancellation,
        update_started,
    )?;
    Ok(reports.remove(0))
}

pub(crate) fn batch_command(
    old: Option<gix::ObjectId>,
    new: Option<gix::ObjectId>,
    name: &gix::refs::FullNameRef,
    first: bool,
    options: bool,
) -> crate::Result<Vec<u8>> {
    let null = gix::ObjectId::null(gix::hash::Kind::Sha1);
    if old
        .iter()
        .chain(new.iter())
        .any(|id| id.kind() != gix::hash::Kind::Sha1 || id.is_null())
    {
        return Err(invalid("receive-pack requires SHA-1 object IDs").into());
    }
    let mut bytes = format!("{} {} ", old.unwrap_or(null), new.unwrap_or(null)).into_bytes();
    bytes.extend_from_slice(name.as_bstr());
    if first {
        bytes.extend_from_slice(b"\0report-status");
        if options {
            bytes.extend_from_slice(b" push-options");
        }
    }
    bytes.push(b'\n');
    if bytes.len() > MAX_PACKET_DATA_BYTES {
        return Err(invalid("oversized ref command").into());
    }
    Ok(bytes)
}

pub(crate) fn send_batch(
    transport: &mut dyn Transport,
    commands: &[Vec<u8>],
    destinations: &[&gix::bstr::BStr],
    pack: Option<(PackReader, u64)>,
    options: &[String],
    cancellation: &Cancellation,
    update_started: &mut bool,
) -> crate::Result<Vec<Report>> {
    let mut size = 0usize;
    for packet in commands
        .iter()
        .map(Vec::as_slice)
        .chain(options.iter().map(String::as_bytes))
    {
        size = size.saturating_add(packet.len() + 4);
        if size > MAX_COMMAND_BYTES || packet.len() > MAX_PACKET_DATA_BYTES {
            return Err(invalid("push commands exceed the size limit").into());
        }
    }
    if options
        .iter()
        .any(|o| o.contains(['\n', '\0']) || o.is_empty())
    {
        return Err(invalid("invalid push option").into());
    }
    let mut request = transport.request(WriteMode::Binary, MessageKind::Flush, false)?;
    cancellation.check()?;
    *update_started = true;
    for command in commands {
        request.write_all(command)?;
    }
    request.write_message(MessageKind::Flush)?;
    if !options.is_empty() {
        for option in options {
            request.write_all(option.as_bytes())?;
        }
        request.write_message(MessageKind::Flush)?;
    }
    let (mut writer, mut reader) = request.into_parts();
    if let Some((mut pack, length)) = pack {
        let mut remaining = length;
        let mut buffer = [0; 64 * 1024];
        while remaining != 0 {
            cancellation.check()?;
            let allowed = remaining.min(buffer.len() as u64) as usize;
            let count = pack.read(&mut buffer[..allowed])?;
            if count == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "finished push pack was truncated",
                )
                .into());
            }
            writer.write_all(&buffer[..count])?;
            remaining -= count as u64;
        }
        if pack.read(&mut [0])? != 0 {
            return Err(invalid("finished push pack grew while being sent").into());
        }
    }
    writer.flush()?;
    drop(writer);
    push_report::read_many(&mut *reader, destinations)
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gix_transport::client;

    #[test]
    fn command_fits_exactly_one_packet_at_the_limit() -> crate::Result {
        let id = gix::ObjectId::from_bytes_or_panic(&[1; 20]);
        let prefix = "refs/heads/";
        let fixed = command(
            None,
            id,
            gix::refs::FullName::try_from(prefix.to_owned() + "a")?.as_ref(),
        )?
        .len()
            - 1;
        let name = prefix.to_owned() + &"a".repeat(MAX_PACKET_DATA_BYTES - fixed);
        let destination = gix::refs::FullName::try_from(name.as_str())?;
        let bytes = command(None, id, destination.as_ref())?;
        assert_eq!(bytes.len(), MAX_PACKET_DATA_BYTES);
        let mut wire = Vec::new();
        gix_transport::packetline::blocking_io::Writer::new(&mut wire).write_all(&bytes)?;
        assert_eq!(wire.len(), MAX_PACKET_DATA_BYTES + 4);
        let too_long = gix::refs::FullName::try_from(name + "a")?;
        assert!(command(None, id, too_long.as_ref()).is_err());
        Ok(())
    }

    struct Stateless;

    impl TransportWithoutIO for Stateless {
        fn to_url(&self) -> std::borrow::Cow<'_, gix::bstr::BStr> {
            std::borrow::Cow::Borrowed("https://example.test/repo".into())
        }

        fn connection_persists_across_multiple_requests(&self) -> bool {
            false
        }

        fn configure(&mut self, _: &dyn std::any::Any) -> crate::Result {
            Ok(())
        }
    }

    impl Transport for Stateless {
        fn handshake<'a>(
            &mut self,
            _: gix_transport::Service,
            _: &'a [(&'a str, Option<&'a str>)],
        ) -> Result<gix_transport::client::blocking_io::SetServiceResponse<'_>, client::Error>
        {
            unreachable!("discovery is complete")
        }

        fn request(
            &mut self,
            _: WriteMode,
            _: MessageKind,
            _: bool,
        ) -> Result<gix_transport::client::blocking_io::RequestWriter<'_>, client::Error> {
            panic!("a stateless discovery must end without a request")
        }
    }

    #[test]
    fn stateless_discovery_ends_without_a_request() -> crate::Result {
        finish_discovery(&mut Stateless, &Cancellation::new())
    }
}
