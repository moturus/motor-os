use std::io::{self, Read};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crossterm::event::{self, Event};

use super::{command_of, Command};

pub(super) enum Update {
    Input(io::Result<Vec<u8>>),
    Terminal(io::Result<Event>),
}

/// An outstanding read on a slow producer must never prevent quitting or
/// paging backward. Read at most one requested chunk, then wait for demand.
pub(super) struct Stream {
    read: Sender<()>,
    events: Receiver<Update>,
    pending: bool,
}

pub(super) fn read_chunk() -> io::Result<Vec<u8>> {
    let mut chunk = vec![0; 8192];
    let n = io::stdin().read(&mut chunk)?;
    chunk.truncate(n);
    Ok(chunk)
}

impl Stream {
    pub fn start() -> io::Result<Self> {
        let (send, events) = mpsc::sync_channel(0);
        let (read, requests) = mpsc::channel();
        let data = send.clone();
        thread::Builder::new()
            .name("less-stdin".into())
            .spawn(move || {
                while requests.recv().is_ok() {
                    let chunk = read_chunk();
                    let finished = !matches!(&chunk, Ok(bytes) if !bytes.is_empty());
                    if data.send(Update::Input(chunk)).is_err() || finished {
                        break;
                    }
                }
            })?;
        thread::Builder::new()
            .name("less-keys".into())
            .spawn(move || loop {
                let key = event::read();
                let quit = match &key {
                    Ok(Event::Key(k)) if k.kind == event::KeyEventKind::Press => {
                        matches!(command_of(*k), Some(Command::Quit))
                    }
                    Err(_) => true,
                    _ => false,
                };
                if send.send(Update::Terminal(key)).is_err() || quit {
                    break;
                }
            })?;
        Ok(Self {
            read,
            events,
            pending: false,
        })
    }

    pub fn next(&mut self, need_more: bool) -> io::Result<Update> {
        if need_more && !self.pending {
            self.read.send(()).map_err(io::Error::other)?;
            self.pending = true;
        }
        let update = self.events.recv().map_err(io::Error::other)?;
        if matches!(update, Update::Input(_)) {
            self.pending = false;
        }
        Ok(update)
    }
}
