use std::collections::{HashMap, HashSet, VecDeque};

pub type ConnectionId = u64;
pub type OpenId = u64;
pub type EntryId = u128;

const MAX_QUEUED_PER_CONNECTION: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Shared,
    Exclusive,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Acquire<T> {
    Granted,
    WouldBlock,
    Queued,
    AlreadyOwned(T),
    QueueFull(T),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    AcquisitionPending,
}

struct Waiter<T> {
    connection: ConnectionId,
    open: OpenId,
    mode: Mode,
    token: T,
}

struct FileLocks<T> {
    exclusive: Option<(ConnectionId, OpenId)>,
    shared: HashSet<(ConnectionId, OpenId)>,
    waiters: VecDeque<Waiter<T>>,
}

impl<T> Default for FileLocks<T> {
    fn default() -> Self {
        Self {
            exclusive: None,
            shared: HashSet::new(),
            waiters: VecDeque::new(),
        }
    }
}

pub struct LockManager<T> {
    files: HashMap<EntryId, FileLocks<T>>,
    connections: HashMap<ConnectionId, ConnectionLocks>,
}

#[derive(Default)]
struct ConnectionLocks {
    entries: HashSet<EntryId>,
    queued: usize,
}

impl<T> Default for LockManager<T> {
    fn default() -> Self {
        Self {
            files: HashMap::new(),
            connections: HashMap::new(),
        }
    }
}

impl<T> LockManager<T> {
    pub fn acquire(
        &mut self,
        entry: EntryId,
        connection: ConnectionId,
        open: OpenId,
        mode: Mode,
        blocking: bool,
        token: T,
    ) -> Acquire<T> {
        let owner = (connection, open);
        let file = self.files.entry(entry).or_default();
        if file.exclusive == Some(owner)
            || file.shared.contains(&owner)
            || file
                .waiters
                .iter()
                .any(|waiter| (waiter.connection, waiter.open) == owner)
        {
            return Acquire::AlreadyOwned(token);
        }
        let compatible = file.waiters.is_empty()
            && file.exclusive.is_none()
            && (mode == Mode::Shared || file.shared.is_empty());
        if compatible {
            Self::hold(file, owner, mode);
            self.connections
                .entry(connection)
                .or_default()
                .entries
                .insert(entry);
            return Acquire::Granted;
        }
        if !blocking {
            return Acquire::WouldBlock;
        }
        let connection_locks = self.connections.entry(connection).or_default();
        if connection_locks.queued == MAX_QUEUED_PER_CONNECTION {
            return Acquire::QueueFull(token);
        }
        connection_locks.queued += 1;
        connection_locks.entries.insert(entry);
        file.waiters.push_back(Waiter {
            connection,
            open,
            mode,
            token,
        });
        Acquire::Queued
    }

    pub fn owns(&self, entry: EntryId, connection: ConnectionId, open: OpenId) -> bool {
        self.files.get(&entry).is_some_and(|file| {
            file.exclusive == Some((connection, open)) || file.shared.contains(&(connection, open))
        })
    }

    pub(crate) fn find_connection_if_contended<E>(
        &self,
        entry: EntryId,
        mode: Mode,
        mut predicate: impl FnMut(ConnectionId) -> Result<bool, E>,
    ) -> Result<Option<ConnectionId>, E> {
        let Some(file) = self.files.get(&entry) else {
            return Ok(None);
        };
        let contended = !file.waiters.is_empty()
            || file.exclusive.is_some()
            || (mode == Mode::Exclusive && !file.shared.is_empty());
        if !contended {
            return Ok(None);
        }
        if let Some((connection, _)) = file.exclusive
            && predicate(connection)?
        {
            return Ok(Some(connection));
        }
        for &(connection, _) in &file.shared {
            if predicate(connection)? {
                return Ok(Some(connection));
            }
        }
        for waiter in &file.waiters {
            if predicate(waiter.connection)? {
                return Ok(Some(waiter.connection));
            }
        }
        Ok(None)
    }

    pub fn release(
        &mut self,
        entry: EntryId,
        connection: ConnectionId,
        open: OpenId,
    ) -> Result<Vec<T>, ReleaseError> {
        let Some(file) = self.files.get_mut(&entry) else {
            return Ok(Vec::new());
        };
        let owner = (connection, open);
        if file
            .waiters
            .iter()
            .any(|waiter| (waiter.connection, waiter.open) == owner)
        {
            return Err(ReleaseError::AcquisitionPending);
        }
        if file.exclusive == Some(owner) {
            file.exclusive = None;
        } else {
            file.shared.remove(&owner);
        }
        let granted = self.grant(entry);
        self.remove_inactive_connection_entry(entry, connection);
        Ok(granted)
    }

    pub fn disconnect(&mut self, connection: ConnectionId) -> Vec<T> {
        let Some(connection_locks) = self.connections.remove(&connection) else {
            return Vec::new();
        };
        let mut granted = Vec::new();
        for entry in connection_locks.entries {
            // `entries` is a hint, not an index: `release` prunes it only for
            // the connection doing the releasing, so an entry can outlive the
            // locks it names. Having nothing to drop is a no-op, not an error.
            let Some(file) = self.files.get_mut(&entry) else {
                continue;
            };
            if file.exclusive.is_some_and(|owner| owner.0 == connection) {
                file.exclusive = None;
            }
            file.shared.retain(|owner| owner.0 != connection);
            file.waiters
                .retain(|waiter| waiter.connection != connection);
            granted.extend(self.grant(entry));
        }
        granted
    }

    fn hold(file: &mut FileLocks<T>, owner: (ConnectionId, OpenId), mode: Mode) {
        match mode {
            Mode::Shared => {
                file.shared.insert(owner);
            }
            Mode::Exclusive => file.exclusive = Some(owner),
        }
    }

    /// Give back the slot a waiter took against [`MAX_QUEUED_PER_CONNECTION`].
    ///
    /// A queued waiter always has live `ConnectionLocks`: `disconnect` drops a
    /// connection's waiters and its bookkeeping together. That is an invariant
    /// of this module rather than anything a client can steer, so a mismatch is
    /// logged instead of asserted -- sys-io is `panic = "abort"`, and one lost
    /// queue slot is cheaper than losing the filesystem and networking.
    fn release_queue_slot(
        connections: &mut HashMap<ConnectionId, ConnectionLocks>,
        connection: ConnectionId,
    ) {
        match connections.get_mut(&connection) {
            Some(locks) if locks.queued > 0 => locks.queued -= 1,
            _ => log::error!("lock_manager: connection {connection} waited without a queue slot"),
        }
    }

    fn grant(&mut self, entry: EntryId) -> Vec<T> {
        let mut granted = Vec::new();
        let mut remove = false;
        if let Some(file) = self.files.get_mut(&entry) {
            if file.exclusive.is_none()
                && file.shared.is_empty()
                && let Some(waiter) = file.waiters.pop_front()
            {
                Self::release_queue_slot(&mut self.connections, waiter.connection);
                let mode = waiter.mode;
                Self::hold(file, (waiter.connection, waiter.open), mode);
                granted.push(waiter.token);
                if mode == Mode::Shared {
                    while file.waiters.front().is_some_and(|w| w.mode == Mode::Shared) {
                        let waiter = file.waiters.pop_front().unwrap();
                        Self::release_queue_slot(&mut self.connections, waiter.connection);
                        Self::hold(file, (waiter.connection, waiter.open), Mode::Shared);
                        granted.push(waiter.token);
                    }
                }
            }
            remove = file.exclusive.is_none() && file.shared.is_empty() && file.waiters.is_empty();
        }
        if remove {
            self.files.remove(&entry);
        }
        granted
    }

    fn remove_inactive_connection_entry(&mut self, entry: EntryId, connection: ConnectionId) {
        let active = self.files.get(&entry).is_some_and(|file| {
            file.exclusive.is_some_and(|owner| owner.0 == connection)
                || file.shared.iter().any(|owner| owner.0 == connection)
                || file
                    .waiters
                    .iter()
                    .any(|waiter| waiter.connection == connection)
        });
        if !active && let Some(locks) = self.connections.get_mut(&connection) {
            locks.entries.remove(&entry);
            if locks.entries.is_empty() {
                self.connections.remove(&connection);
            }
        }
    }
}
