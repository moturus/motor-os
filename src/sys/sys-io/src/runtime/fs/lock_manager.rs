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
pub struct LockRequest {
    pub entry: EntryId,
    pub connection: ConnectionId,
    pub open: OpenId,
    pub request_id: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BeginError {
    Duplicate,
    LimitReached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReleaseError {
    AcquisitionPending,
}

struct Waiter<T> {
    connection: ConnectionId,
    open: OpenId,
    request_id: u64,
    mode: Mode,
    token: T,
}

struct FileLocks<T> {
    exclusive: Option<(ConnectionId, OpenId, u64)>,
    shared: HashMap<(ConnectionId, OpenId), u64>,
    waiters: VecDeque<Waiter<T>>,
}

impl<T> Default for FileLocks<T> {
    fn default() -> Self {
        Self {
            exclusive: None,
            shared: HashMap::new(),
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
    starting: Vec<(EntryId, OpenId, u64, bool)>,
    held: usize,
    queued: usize,
}

impl ConnectionLocks {
    fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.starting.is_empty() && self.held == 0 && self.queued == 0
    }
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
    /// Register an acquisition before awaiting filesystem metadata so a
    /// concurrent `cancel` can mark it cancelled before `acquire` runs.
    pub fn begin_acquire(&mut self, req: LockRequest) -> Result<(), BeginError> {
        if req.request_id == 0 {
            return Ok(());
        }
        if let Some(locks) = self.connections.get(&req.connection) {
            if locks
                .starting
                .iter()
                .any(|&(e, o, id, _)| (e, o, id) == (req.entry, req.open, req.request_id))
            {
                return Err(BeginError::Duplicate);
            }
            if locks.starting.len() >= MAX_LOCKS_PER_CONNECTION {
                return Err(BeginError::LimitReached);
            }
        }
        self.connections
            .entry(req.connection)
            .or_default()
            .starting
            .push((req.entry, req.open, req.request_id, false));
        Ok(())
    }

    /// Consume a [`Self::begin_acquire`] registration. Returns `true` if
    /// cancelled or disconnected.
    pub fn finish_acquire(&mut self, req: LockRequest) -> bool {
        if req.request_id == 0 {
            return false;
        }
        let Some(locks) = self.connections.get_mut(&req.connection) else {
            return true;
        };
        let Some(pos) = locks
            .starting
            .iter()
            .position(|&(e, o, id, _)| (e, o, id) == (req.entry, req.open, req.request_id))
        else {
            return true;
        };
        let cancelled = locks.starting.swap_remove(pos).3;
        if locks.is_empty() {
            self.connections.remove(&req.connection);
        }
        cancelled
    }

    pub fn acquire(
        &mut self,
        req: LockRequest,
        mode: Mode,
        blocking: bool,
        token: T,
    ) -> Acquire<T> {
        let owner = (req.connection, req.open);
        let compatible = match self.files.get(&req.entry) {
            Some(file) => {
                if file.exclusive.is_some_and(|(c, o, _)| (c, o) == owner)
                    || file.shared.contains_key(&owner)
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
            .get(&req.connection)
            .map_or((0, 0), |locks| (locks.held, locks.queued));
        // Count queued waiters against the total cap at admission so promotion
        // in `grant` is count-neutral (`queued -= 1`, `held += 1`).
        if held + queued >= MAX_LOCKS_PER_CONNECTION
            || (!compatible && queued >= MAX_QUEUED_PER_CONNECTION)
        {
            return Acquire::LimitReached(token);
        }

        let file = self.files.entry(req.entry).or_default();
        let connection_locks = self.connections.entry(req.connection).or_default();
        connection_locks.entries.insert(req.entry);
        if compatible {
            Self::hold(file, owner, mode, req.request_id);
            connection_locks.held += 1;
            Acquire::Granted
        } else {
            connection_locks.queued += 1;
            file.waiters.push_back(Waiter {
                connection: req.connection,
                open: req.open,
                request_id: req.request_id,
                mode,
                token,
            });
            Acquire::Queued
        }
    }

    pub fn owns(&self, entry: EntryId, connection: ConnectionId, open: OpenId) -> bool {
        self.files.get(&entry).is_some_and(|file| {
            file.exclusive
                .is_some_and(|(c, o, _)| (c, o) == (connection, open))
                || file.shared.contains_key(&(connection, open))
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
        if let Some((connection, _, _)) = file.exclusive
            && predicate(connection)?
        {
            return Ok(Some(connection));
        }
        for &(connection, _) in file.shared.keys() {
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
        if self.files.get(&entry).is_some_and(|file| {
            file.waiters
                .iter()
                .any(|waiter| (waiter.connection, waiter.open) == (connection, open))
        }) {
            return Err(ReleaseError::AcquisitionPending);
        }
        Ok(self.release_held(entry, connection, open, None))
    }

    /// Release a held lock only if its granting request ID matches `req.request_id`.
    pub fn release_request(&mut self, req: LockRequest) -> Vec<T> {
        self.release_held(req.entry, req.connection, req.open, Some(req.request_id))
    }

    fn release_held(
        &mut self,
        entry: EntryId,
        connection: ConnectionId,
        open: OpenId,
        request_id: Option<u64>,
    ) -> Vec<T> {
        let Some(file) = self.files.get_mut(&entry) else {
            return Vec::new();
        };
        let owner = (connection, open);
        let matches = |held_id: u64| request_id.is_none_or(|id| id == held_id);
        let released = if file
            .exclusive
            .is_some_and(|(c, o, id)| (c, o) == owner && matches(id))
        {
            file.exclusive = None;
            true
        } else if file.shared.get(&owner).is_some_and(|&id| matches(id)) {
            file.shared.remove(&owner);
            true
        } else {
            false
        };
        if !released {
            return Vec::new();
        }
        Self::release_held_slot(&mut self.connections, connection);
        let granted = self.grant(entry);
        self.remove_inactive_connection_entry(entry, connection);
        granted
    }

    /// Cancel an in-flight (`starting` or queued) or already-granted lock by request ID.
    pub fn cancel(&mut self, req: LockRequest) -> (Option<T>, Vec<T>) {
        if req.request_id == 0 {
            return (None, Vec::new());
        }
        if let Some(locks) = self.connections.get_mut(&req.connection) {
            for &mut (e, o, id, ref mut cancelled) in &mut locks.starting {
                if (e, o, id) == (req.entry, req.open, req.request_id) {
                    *cancelled = true;
                }
            }
        }
        if let Some(file) = self.files.get_mut(&req.entry)
            && let Some(pos) = file.waiters.iter().position(|w| {
                (w.connection, w.open, w.request_id) == (req.connection, req.open, req.request_id)
            })
        {
            let waiter = file.waiters.remove(pos).unwrap();
            Self::release_queued_slot(&mut self.connections, req.connection);
            let granted = self.grant(req.entry);
            self.remove_inactive_connection_entry(req.entry, req.connection);
            return (Some(waiter.token), granted);
        }
        (None, self.release_request(req))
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
            if file.exclusive.is_some_and(|(c, _, _)| c == connection) {
                file.exclusive = None;
            }
            file.shared.retain(|&(c, _), _| c != connection);
            file.waiters
                .retain(|waiter| waiter.connection != connection);
            granted.extend(self.grant(entry));
        }
        granted
    }

    fn hold(file: &mut FileLocks<T>, owner: (ConnectionId, OpenId), mode: Mode, request_id: u64) {
        match mode {
            Mode::Shared => {
                file.shared.insert(owner, request_id);
            }
            Mode::Exclusive => file.exclusive = Some((owner.0, owner.1, request_id)),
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

    fn release_queued_slot(
        connections: &mut HashMap<ConnectionId, ConnectionLocks>,
        connection: ConnectionId,
    ) {
        match connections.get_mut(&connection) {
            Some(locks) if locks.queued > 0 => locks.queued -= 1,
            _ => {
                log::error!("lock_manager: connection {connection} cancelled without a queue slot")
            }
        }
    }

    fn grant(&mut self, entry: EntryId) -> Vec<T> {
        let mut granted = Vec::new();
        let mut remove = false;
        if let Some(file) = self.files.get_mut(&entry) {
            while let Some(front) = file.waiters.front() {
                if file.exclusive.is_some()
                    || (front.mode == Mode::Exclusive && !file.shared.is_empty())
                {
                    break;
                }
                let waiter = file.waiters.pop_front().unwrap();
                Self::promote_waiter(&mut self.connections, waiter.connection);
                Self::hold(
                    file,
                    (waiter.connection, waiter.open),
                    waiter.mode,
                    waiter.request_id,
                );
                granted.push(waiter.token);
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
            file.exclusive.is_some_and(|(c, _, _)| c == connection)
                || file.shared.keys().any(|&(c, _)| c == connection)
                || file
                    .waiters
                    .iter()
                    .any(|waiter| waiter.connection == connection)
        });
        if !active && let Some(locks) = self.connections.get_mut(&connection) {
            locks.entries.remove(&entry);
            if locks.is_empty() {
                self.connections.remove(&connection);
            }
        }
    }
}
