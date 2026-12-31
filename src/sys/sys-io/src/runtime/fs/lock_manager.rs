use std::collections::{HashMap, HashSet, VecDeque};

pub type ConnectionId = u64;
pub type OpenId = u64;
pub type EntryId = u128;

pub(crate) const MAX_QUEUED_PER_CONNECTION: usize = 64;
pub(crate) const MAX_LOCKS_PER_CONNECTION: usize = 256;

const _: () = assert!(MAX_QUEUED_PER_CONNECTION <= MAX_LOCKS_PER_CONNECTION);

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
    LimitReached(T),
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
    held: usize,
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
        let compatible = match self.files.get(&entry) {
            Some(file) => {
                if file.exclusive == Some(owner)
                    || file.shared.contains(&owner)
                    || file
                        .waiters
                        .iter()
                        .any(|waiter| (waiter.connection, waiter.open) == owner)
                {
                    return Acquire::AlreadyOwned(token);
                }
                file.waiters.is_empty()
                    && file.exclusive.is_none()
                    && (mode == Mode::Shared || file.shared.is_empty())
            }
            None => true,
        };
        if !compatible && !blocking {
            return Acquire::WouldBlock;
        }
        let (held, queued) = self
            .connections
            .get(&connection)
            .map_or((0, 0), |locks| (locks.held, locks.queued));
        // Count queued waiters against the total cap at admission so promotion
        // in `grant` is count-neutral (`queued -= 1`, `held += 1`).
        if held + queued >= MAX_LOCKS_PER_CONNECTION
            || (!compatible && queued >= MAX_QUEUED_PER_CONNECTION)
        {
            return Acquire::LimitReached(token);
        }

        let file = self.files.entry(entry).or_default();
        let connection_locks = self.connections.entry(connection).or_default();
        connection_locks.entries.insert(entry);
        if compatible {
            Self::hold(file, owner, mode);
            connection_locks.held += 1;
            Acquire::Granted
        } else {
            connection_locks.queued += 1;
            file.waiters.push_back(Waiter {
                connection,
                open,
                mode,
                token,
            });
            Acquire::Queued
        }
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
        let released = if file.exclusive == Some(owner) {
            file.exclusive = None;
            true
        } else {
            file.shared.remove(&owner)
        };
        if !released {
            return Ok(Vec::new());
        }
        Self::release_held_slot(&mut self.connections, connection);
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

    /// Move one slot from `queued` to `held` when `grant` promotes a waiter.
    ///
    /// A queued waiter always has live `ConnectionLocks`: `disconnect` drops a
    /// connection's waiters and its bookkeeping together. Mismatches are logged
    /// rather than asserted because sys-io is `panic = "abort"`.
    fn promote_waiter(
        connections: &mut HashMap<ConnectionId, ConnectionLocks>,
        connection: ConnectionId,
    ) {
        match connections.get_mut(&connection) {
            Some(locks) if locks.queued > 0 => {
                locks.queued -= 1;
                locks.held += 1;
            }
            _ => log::error!("lock_manager: connection {connection} waited without a queue slot"),
        }
    }

    fn release_held_slot(
        connections: &mut HashMap<ConnectionId, ConnectionLocks>,
        connection: ConnectionId,
    ) {
        match connections.get_mut(&connection) {
            Some(locks) if locks.held > 0 => locks.held -= 1,
            _ => log::error!("lock_manager: connection {connection} released without a held slot"),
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
                Self::promote_waiter(&mut self.connections, waiter.connection);
                let mode = waiter.mode;
                Self::hold(file, (waiter.connection, waiter.open), mode);
                granted.push(waiter.token);
                if mode == Mode::Shared {
                    while file.waiters.front().is_some_and(|w| w.mode == Mode::Shared) {
                        let waiter = file.waiters.pop_front().unwrap();
                        Self::promote_waiter(&mut self.connections, waiter.connection);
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
            if locks.entries.is_empty() && locks.held == 0 && locks.queued == 0 {
                self.connections.remove(&connection);
            }
        }
    }
}
