//! Rust's stdlib FS (filesystem) backend.
//!
//! This module bridges Motor OS's "native" FS client in moto-io,
//! which is async and local-thread-only, with the posixy/Linuxy way
//! Rust's stdlib expect FS to behave (FDs, polling, etc.).
use crate::posix::PosixFile;
use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;
use core::any::Any;
use core::ops::Deref;
use core::pin::Pin;
use core::sync::atomic::{AtomicU8, AtomicU64};
use core::sync::atomic::{AtomicUsize, Ordering};
use moto_rt::Result;
use moto_rt::fs::HANDLE_URL_PREFIX;
use moto_rt::fs::MAX_PATH_LEN;
use moto_sdk::async_runtime::AsFuture;
use moto_sdk::io::fs::{
    AccessPermissions, EntryId, EntryKind, FsClient, ROOT_ID, Role, RolePermissions,
};
use moto_sdk::ipc::io_channel;
use moto_sys::SysHandle;

type IoTask = Box<
    dyn FnOnce(alloc::rc::Rc<moto_sdk::io::fs::FsClient>) -> Pin<Box<dyn Future<Output = ()>>>
        + Send,
>;

fn current_fs_role() -> Role {
    match moto_sys::caps::ProcessRole::from_caps(moto_sys::ProcessStaticPage::get().capabilities) {
        moto_sys::caps::ProcessRole::None => Role::None,
        moto_sys::caps::ProcessRole::Interactive => Role::Interactive,
        moto_sys::caps::ProcessRole::System => Role::System,
    }
}

// Given a path str from the user, figure out the absolute path, filename, etc.
#[derive(Clone)]
struct CanonicalPath {
    abs_path: String,
    fname_offset: usize, // The last component.
}

impl CanonicalPath {
    /// The leaf filename.
    fn filename(&self) -> &str {
        &self.abs_path.as_str()[self.fname_offset..]
    }

    fn parent(&self) -> Option<&str> {
        if self.is_root() {
            None
        } else {
            Some(&self.abs_path.as_str()[..self.fname_offset])
        }
    }

    fn is_root(&self) -> bool {
        self.abs_path == "/"
    }

    fn normalize(abs_path: &str) -> Result<Self> {
        if abs_path.is_empty() || (abs_path.len() >= MAX_PATH_LEN) {
            return Err(moto_rt::Error::InvalidFilename);
        }
        if &abs_path[0..1] != "/" {
            return Err(moto_rt::Error::InvalidFilename);
        }

        if abs_path == "/" {
            return Ok(CanonicalPath {
                abs_path: abs_path.to_owned(),
                fname_offset: 1,
            });
        }

        let mut components = alloc::vec![];
        for entry in abs_path.split('/') {
            if entry.is_empty() {
                continue;
            }
            if entry == "." {
                continue;
            }
            if entry.len() != entry.trim().len() {
                return Err(moto_rt::Error::InvalidFilename);
            }

            if entry == ".." {
                if components.is_empty() {
                    return Err(moto_rt::Error::InvalidFilename);
                }
                components.pop();
            } else {
                components.push(entry);
            }
        }

        if components.is_empty() {
            return Ok(CanonicalPath {
                abs_path: "/".to_owned(),
                fname_offset: 1,
            });
        }

        let mut result = String::new();
        for entry in &components {
            result.push('/');
            result.push_str(entry);
        }

        let fname_offset = result.len() - components[components.len() - 1].len();

        Ok(CanonicalPath {
            abs_path: result,
            fname_offset,
        })
    }

    fn parse(mut path: &str) -> Result<Self> {
        if path.is_empty() || (path.len() >= MAX_PATH_LEN) || (path.len() != path.trim().len()) {
            return Err(moto_rt::Error::InvalidFilename);
        }

        if path == "/" {
            return Ok(CanonicalPath {
                abs_path: path.to_owned(),
                fname_offset: 1, // Empty filename.
            });
        }

        path = path.trim_end_matches('/');
        if path.is_empty() {
            return Ok(CanonicalPath {
                abs_path: path.to_owned(),
                fname_offset: 1, // Empty filename.
            });
        }

        if path.starts_with('/') {
            return Self::normalize(path);
        }

        let mut abs_path = {
            match AsyncFsClient::get().unwrap().getcwd() {
                Ok(cwd) => cwd,
                Err(_) => {
                    // Can't work with rel paths without cwd.
                    return Err(moto_rt::Error::InvalidFilename);
                }
            }
        };

        if abs_path != "/" {
            abs_path.push('/');
        }
        abs_path.push_str(path);

        Self::normalize(abs_path.as_str())
    }
}

pub struct AsyncFsClient {
    tasks_tx: moto_sdk::async_runtime::channel::Sender<IoTask>,
    cwd: moto_rt::mutex::Mutex<String>, // Current Working Directory.
}

static ASYNC_CLIENT: AtomicUsize = AtomicUsize::new(CLIENT_NONE);

const CLIENT_NONE: usize = 0;
const CLIENT_PENDING: usize = 1;
const CLIENT_ERROR: usize = 2;

impl AsyncFsClient {
    pub fn get() -> Result<&'static Self> {
        let addr = ASYNC_CLIENT.load(core::sync::atomic::Ordering::Relaxed);
        if addr == CLIENT_ERROR {
            return Err(moto_rt::Error::NotFound);
        }
        if addr > CLIENT_ERROR {
            return Ok(unsafe { (addr as *const Self).as_ref_unchecked() });
        }

        if addr == CLIENT_NONE {
            // Try to "acquire" the pointer.
            if ASYNC_CLIENT
                .compare_exchange(
                    CLIENT_NONE,
                    CLIENT_PENDING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
            {
                // We succeeded in "acquiring" the pointer.
                return Self::create()
                    .inspect_err(|_| ASYNC_CLIENT.store(CLIENT_ERROR, Ordering::Release));
            }
        }

        // Wait for a concurrent initialization.
        loop {
            super::rt_thread::sleep(
                (moto_rt::time::Instant::now() + core::time::Duration::from_micros(20)).as_u64(),
            );

            let addr = ASYNC_CLIENT.load(core::sync::atomic::Ordering::Acquire);
            if addr == CLIENT_ERROR {
                return Err(moto_rt::Error::NotFound);
            }
            if addr > CLIENT_ERROR {
                return Ok(unsafe { (addr as *const Self).as_ref_unchecked() });
            }
        }
    }

    async fn main_runtime_task(
        mut tasks_rx: moto_sdk::async_runtime::channel::Receiver<IoTask>,
        fs_client: Rc<moto_sdk::io::fs::FsClient>,
    ) {
        fs_client.enable_response_pump();
        moto_sdk::async_runtime::LocalRuntime::spawn(fs_client.clone().run_response_pump());
        loop {
            let io_task = tasks_rx.recv().await.unwrap();
            let fs_client = fs_client.clone();
            moto_sdk::async_runtime::LocalRuntime::spawn(async move {
                io_task(fs_client).await;
            });
        }
    }

    /// Connects to sys-io's filesystem service, waiting for a free listener
    /// as `ConnectBackoff` says. The calling thread has no async runtime to
    /// wait on, so it sleeps.
    fn connect() -> Result<Rc<FsClient>> {
        let mut backoff = moto_sdk::io::ConnectBackoff::default();
        loop {
            match FsClient::connect() {
                Err(moto_rt::Error::NotReady) => {}
                result => return result,
            }
            match backoff.next_wake() {
                Some(wake) => super::rt_thread::sleep(wake.as_u64()),
                None => return Err(moto_rt::Error::NotReady),
            }
        }
    }

    fn create() -> Result<&'static Self> {
        let fs_client = Self::connect()?;
        let (tasks_tx, tasks_rx) = moto_sdk::async_runtime::channel(8);

        let this = alloc::boxed::Box::leak(alloc::boxed::Box::new(AsyncFsClient {
            tasks_tx,
            cwd: moto_rt::mutex::Mutex::new(
                if let Some(cwd) = super::rt_process::EnvRt::get("PWD") {
                    cwd
                } else {
                    "/".to_owned()
                },
            ),
        }));

        let addr = this as *mut _ as usize;

        // The Rc is uniquely owned until it reaches the runtime thread.
        struct SendFsClient(Rc<moto_sdk::io::fs::FsClient>);
        unsafe impl Send for SendFsClient {}
        let carrier = SendFsClient(fs_client);

        crate::io_runtime::spawn(move || {
            // Capture the whole wrapper, not its (non-Send) field.
            let carrier = carrier;
            Self::main_runtime_task(tasks_rx, carrier.0)
        });

        assert!(
            ASYNC_CLIENT
                .compare_exchange(CLIENT_PENDING, addr, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        );

        log::debug!("AsyncFsClient created.");

        unsafe { Ok((addr as *const Self).as_ref_unchecked()) }
    }

    fn getcwd(&self) -> Result<String> {
        Ok(self.cwd.lock().clone())
    }

    fn chdir(&self, path: &str) -> Result<()> {
        let path = path.trim();
        if path.is_empty() {
            return Err(moto_rt::Error::NotADirectory);
        }

        let path = if path.len() > 1 {
            path.strip_suffix('/').unwrap_or(path)
        } else {
            path
        };
        let path = CanonicalPath::parse(path)?;

        let (_entry_id, entry_kind) = self.stat_internal(path.clone())?;
        if entry_kind != EntryKind::Directory {
            return Err(moto_rt::Error::NotADirectory);
        }

        *self.cwd.lock() = path.abs_path;
        Ok(())
    }

    fn file_open(&self, path: &str, opts: u32) -> Result<File> {
        log::trace!("file_open('{path}', {opts:x})");
        validate_open_opts(opts)?;
        self.file_open_canonical(CanonicalPath::parse(path)?, opts)
            .map(|(file, _)| file)
    }

    /// Opens an already-canonicalized path, also reporting whether it created the entry.
    fn file_open_canonical(&self, path: CanonicalPath, opts: u32) -> Result<(File, bool)> {
        let (entry_id, entry_kind, created) = match self.stat_internal(path.clone()) {
            Ok((entry_id, entry_kind)) => (entry_id, entry_kind, false),
            Err(moto_rt::Error::NotFound)
                if (opts & (moto_rt::fs::O_CREATE_NEW | moto_rt::fs::O_CREATE)) != 0 =>
            {
                match self.create_internal(&path, EntryKind::File) {
                    Ok(entry_id) => (entry_id, EntryKind::File, true),
                    Err(moto_rt::Error::AlreadyInUse)
                        if (opts & moto_rt::fs::O_CREATE_NEW) == 0 =>
                    {
                        // A concurrent non-exclusive create may win after stat.
                        let (entry_id, entry_kind) = self.stat_internal(path.clone())?;
                        (entry_id, entry_kind, false)
                    }
                    Err(err) => return Err(err),
                }
            }
            Err(err) => return Err(err),
        };
        if !created && (opts & moto_rt::fs::O_CREATE_NEW) != 0 {
            return Err(moto_rt::Error::AlreadyInUse);
        }
        if entry_kind != EntryKind::File {
            return Err(moto_rt::Error::InvalidArgument);
        }
        if !created && (opts & moto_rt::fs::O_TRUNCATE) != 0 {
            self.resize(entry_id, 0)?;
        }

        let pos = if (opts & moto_rt::fs::O_APPEND) != 0 {
            self.metadata(entry_id)?.size
        } else {
            0
        };

        log::trace!("file_open('{}', {opts:x}) -> {entry_id:x}", path.abs_path);
        let file = File {
            entry_id,
            open_id: NEXT_OPEN_ID.fetch_add(1, Ordering::Relaxed),
            pos: moto_rt::mutex::Mutex::new(PosState {
                pos,
                input_relay: false,
                output_relays: 0,
                relay_append_end: 0,
            }),
            append: (opts & moto_rt::fs::O_APPEND) != 0,
            readable: (opts & moto_rt::fs::O_READ) != 0,
            // `O_APPEND` grants write access on its own: appending *is* writing,
            // and unlike POSIX's `open()` — where `O_APPEND` is a modifier on a
            // separate access mode — these are this ABI's own flags, with no way
            // to express "append" other than to intend a write. Requiring
            // `O_WRITE` here made every `>>` redirection silently lose its data:
            // the open succeeded, then each write failed with `E_NOT_ALLOWED`.
            writable: (opts & (moto_rt::fs::O_WRITE | moto_rt::fs::O_APPEND)) != 0,
            lock_state: AtomicU8::new(FILE_LOCK_UNLOCKED),
        };
        Ok((file, created))
    }

    /// Run `io_task` on the runtime thread.
    fn blocking_run<T, F, Fut>(&self, io_task: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(Rc<FsClient>) -> Fut + Send + 'static,
        Fut: Future<Output = T> + 'static,
    {
        moto_sdk::async_runtime::block_on_sync(self.async_run(io_task))
    }

    /// Run `io_task` on the core I/O runtime without blocking the caller's
    /// async executor.
    async fn async_run<T, F, Fut>(&self, io_task: F) -> T
    where
        T: Send + 'static,
        F: FnOnce(Rc<FsClient>) -> Fut + Send + 'static,
        Fut: Future<Output = T> + 'static,
    {
        let (tx_result, rx_result) = moto_sdk::async_runtime::oneshot();
        let task: IoTask = Box::new(move |fs_client: Rc<FsClient>| {
            Box::pin(async move {
                let _ = tx_result.send(io_task(fs_client).await);
            })
        });

        if self.tasks_tx.send(task).await.is_err() {
            panic!("core I/O runtime stopped");
        }
        rx_result.await.unwrap()
    }

    pub(crate) async fn read_owned(
        &self,
        file_id: EntryId,
        offset: u64,
        mut buf: Vec<u8>,
    ) -> (Vec<u8>, Result<usize>) {
        self.async_run(move |fs_client| async move {
            let result = fs_client.read(file_id, offset, &mut buf).await;
            (buf, result)
        })
        .await
    }

    pub(crate) async fn file_size(&self, file_id: EntryId) -> Result<u64> {
        self.async_run(move |fs_client| async move {
            fs_client
                .metadata(file_id)
                .await
                .map(|metadata| metadata.size)
        })
        .await
    }

    pub(crate) async fn write_owned(
        &self,
        file_id: EntryId,
        offset: u64,
        buf: Vec<u8>,
        range: core::ops::Range<usize>,
    ) -> (Vec<u8>, Result<usize>) {
        assert!(range.start <= range.end && range.end <= buf.len());
        self.async_run(move |fs_client| async move {
            let result = fs_client.write(file_id, offset, &buf[range]).await;
            (buf, result)
        })
        .await
    }

    fn create_internal(&self, path: &CanonicalPath, kind: EntryKind) -> Result<EntryId> {
        if path.is_root() {
            return Err(moto_rt::Error::AlreadyInUse);
        }
        let path = path.clone();

        self.blocking_run(move |fs_client| async move {
            let parent = path.parent().unwrap();
            let Ok((parent_id, parent_kind)) = fs_client.stat(parent).await else {
                return Err(moto_rt::Error::NotFound);
            };

            if parent_kind != EntryKind::Directory {
                return Err(moto_rt::Error::NotADirectory);
            }

            fs_client
                .create_entry(parent_id, kind, path.filename())
                .await
        })
    }

    fn stat_internal(&self, path: CanonicalPath) -> Result<(EntryId, EntryKind)> {
        if path.is_root() {
            return Ok((ROOT_ID, EntryKind::Directory));
        }

        self.blocking_run(move |fs_client| async move { fs_client.stat(&path.abs_path).await })
    }

    fn get_first_entry(&self, parent_id: EntryId) -> Result<Option<EntryId>> {
        self.blocking_run(
            move |fs_client| async move { fs_client.get_first_entry(parent_id).await },
        )
    }

    fn get_next_entry(&self, entry_id: EntryId) -> Result<Option<EntryId>> {
        self.blocking_run(move |fs_client| async move { fs_client.get_next_entry(entry_id).await })
    }

    fn name(&self, entry_id: EntryId) -> Result<String> {
        self.blocking_run(move |fs_client| async move { fs_client.name(entry_id).await })
    }

    fn write(&self, file_id: EntryId, offset: u64, buf: &[u8]) -> Result<usize> {
        let buf_addr = buf.as_ptr() as usize;
        let buf_len = buf.len();

        self.blocking_run(move |fs_client| async move {
            // Safety: The task blocks the caller, keeping the original slice valid.
            let buf = unsafe { core::slice::from_raw_parts(buf_addr as *const u8, buf_len) };
            fs_client.write(file_id, offset, buf).await
        })
    }

    fn read(&self, file_id: EntryId, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let buf_addr = buf.as_mut_ptr() as usize;
        let buf_len = buf.len();

        self.blocking_run(move |fs_client| async move {
            // Safety: The task blocks the caller, keeping the original slice valid.
            let buf = unsafe { core::slice::from_raw_parts_mut(buf_addr as *mut u8, buf_len) };
            fs_client.read(file_id, offset, buf).await
        })
    }

    fn stat(&self, path: &str) -> Result<moto_rt::fs::FileAttr> {
        let path = CanonicalPath::parse(path)?;
        let (entry_id, _) = self.stat_internal(path)?;

        self.metadata(entry_id)
    }

    /// See `moto_sdk::io::fs::FsClient::spawn`.
    pub(crate) fn spawn_child(&self, req: moto_sdk::sys_io::api_fs::SpawnRequest) -> Result<u64> {
        self.blocking_run(move |fs_client| async move { fs_client.spawn(&req).await })
    }

    fn metadata(&self, entry_id: EntryId) -> Result<moto_rt::fs::FileAttr> {
        let metadata =
            self.blocking_run(move |fs_client| async move { fs_client.metadata(entry_id).await })?;

        let mut file_attr = moto_rt::fs::FileAttr::new();
        file_attr.size = metadata.size;
        file_attr.perm = access_to_perm(metadata.access(current_fs_role())?);
        file_attr.file_type = match metadata.kind() {
            moto_sdk::io::fs::EntryKind::Directory => moto_rt::fs::FILETYPE_DIRECTORY,
            moto_sdk::io::fs::EntryKind::File => moto_rt::fs::FILETYPE_FILE,
        };
        file_attr.created = metadata.created.as_nanos();
        file_attr.modified = metadata.modified.as_nanos();
        file_attr.accessed = metadata.accessed.as_nanos();
        file_attr.entry_id = entry_id; // v2: unique file identity

        Ok(file_attr)
    }

    fn set_permissions(&self, entry_id: EntryId, access: AccessPermissions) -> Result<()> {
        self.blocking_run(move |fs_client| async move {
            fs_client.set_permissions(entry_id, access).await
        })
    }

    fn role_permissions(&self, entry_id: EntryId) -> Result<RolePermissions> {
        self.blocking_run(move |fs_client| async move {
            fs_client.metadata(entry_id).await?.permissions()
        })
    }

    fn set_all_permissions(&self, entry_id: EntryId, permissions: RolePermissions) -> Result<()> {
        self.blocking_run(move |fs_client| async move {
            fs_client.set_all_permissions(entry_id, permissions).await
        })
    }

    fn resize(&self, file_id: EntryId, new_size: u64) -> Result<()> {
        self.blocking_run(move |fs_client| async move { fs_client.resize(file_id, new_size).await })
    }

    /// A copy installs the source's mode, so it needs the caller's chmod
    /// authority over the destination even when only the contents change.
    /// Authorize that, hide the source from the lower roles that may not read
    /// it, then truncate. Returns the mode the finished copy installs.
    fn prepare_copy(
        &self,
        entry_id: EntryId,
        source: RolePermissions,
        created: bool,
        strip_none_write: bool,
    ) -> Result<RolePermissions> {
        self.blocking_run(move |fs_client| async move {
            let destination = fs_client.metadata(entry_id).await?.permissions()?;
            let caller = current_fs_role();
            if !destination.get(caller).can_write() {
                return Err(moto_rt::Error::NotAllowed);
            }
            // A finished mode the higher roles' bytes cannot hold is refused
            // before any data moves, not after the copy.
            let completed = copied_permissions(destination, source, strip_none_write);
            if !moto_sdk::io::fs::perms_monotonic(completed) {
                return Err(moto_rt::Error::NotAllowed);
            }
            let mut staging = destination;
            let lower = |role| {
                destination
                    .get(role)
                    .meet(source.get(role))
                    .meet(AccessPermissions::Rw)
            };
            match caller {
                Role::System => {
                    staging.system = AccessPermissions::Rw;
                    staging.interactive = lower(Role::Interactive);
                    staging.none = lower(Role::None);
                }
                Role::Interactive => {
                    staging.interactive = AccessPermissions::Rw;
                    staging.none = lower(Role::None);
                }
                Role::None => staging.none = AccessPermissions::Rw,
            }
            if strip_none_write && caller != Role::None {
                staging.none = staging.none.meet(AccessPermissions::Rx);
            }
            // Motor FS refuses this when the parent denies the caller `w`: the
            // copy fails here, with the destination untouched.
            fs_client.set_all_permissions(entry_id, staging).await?;
            if !created && let Err(error) = fs_client.resize(entry_id, 0).await {
                // Nothing was copied: the destination gets its mode back.
                restore_permissions(&fs_client, entry_id, destination).await;
                return Err(error);
            }
            Ok(completed)
        })
    }

    fn copy_file_range(&self, from: EntryId, to: EntryId, offset: u64, size: u64) -> Result<u64> {
        self.blocking_run(move |fs_client| async move {
            fs_client.copy_file_range(from, to, offset, size).await
        })
    }

    /// Copy the contents of file `from` into file `to`, creating or truncating
    /// the destination. Returns the number of bytes copied.
    fn copy(&self, from: &str, to: &str) -> Result<u64> {
        // Open the source: it must exist and be a regular file.
        let src = self.file_open(from, moto_rt::fs::O_READ)?;
        let source_permissions = self.role_permissions(src.entry_id)?;
        if !source_permissions.get(current_fs_role()).can_read() {
            return Err(moto_rt::Error::NotAllowed);
        }

        let opts = moto_rt::fs::O_CREATE | moto_rt::fs::O_WRITE;
        validate_open_opts(opts)?;
        let to = CanonicalPath::parse(to)?;
        let strip_none_write = is_protected_tree_path(&to.abs_path);
        // Open without truncating, so that the truncation and the permission
        // changes address the entry this open found, whatever the path names
        // by then.
        let (dst, created) = self.file_open_canonical(to, opts)?;
        let completed =
            self.prepare_copy(dst.entry_id, source_permissions, created, strip_none_write)?;

        const CHUNK_SIZE: u64 = 64 * 1024;

        // `offset` accumulates the total number of bytes copied so far, which
        // is also the offset of the next chunk in both files.
        let mut offset = 0_u64;
        loop {
            let copied = self.copy_file_range(src.entry_id, dst.entry_id, offset, CHUNK_SIZE)?;
            if copied == 0 {
                break; // Reached the end of the source file.
            }
            offset += copied;
        }

        self.set_all_permissions(dst.entry_id, completed)?;
        Ok(offset)
    }

    fn unlink(&self, path: &str, directory_only: bool) -> Result<()> {
        let path = CanonicalPath::parse(path)?;
        if path.is_root() {
            return Err(moto_rt::Error::NotAllowed);
        }

        self.blocking_run(move |fs_client| async move {
            let (entry_id, kind) = fs_client.stat(&path.abs_path).await?;
            if directory_only && kind != EntryKind::Directory {
                return Err(moto_rt::Error::NotADirectory);
            }
            fs_client.delete_entry(entry_id).await
        })
    }

    fn flush(&self) -> Result<()> {
        self.blocking_run(move |fs_client| async move { fs_client.flush().await })
    }

    fn move_entry(
        &self,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: String,
    ) -> Result<()> {
        self.blocking_run(move |fs_client| async move {
            fs_client
                .move_entry(entry_id, new_parent_id, new_name.as_str())
                .await
        })
    }

    fn move_noreplace(
        &self,
        entry_id: EntryId,
        new_parent_id: EntryId,
        new_name: String,
    ) -> Result<()> {
        self.blocking_run(move |fs_client| async move {
            fs_client
                .move_noreplace(entry_id, new_parent_id, new_name.as_str())
                .await
        })
    }

    fn unlink_recursively(&self, entry_id: EntryId) -> Result<()> {
        // We don't want to ddos sys-io, so we do the loop here.
        let metadata =
            self.blocking_run(move |fs_client| async move { fs_client.metadata(entry_id).await })?;
        if metadata.kind() != EntryKind::Directory {
            return self.blocking_run(move |fs_client| async move {
                fs_client.delete_entry(entry_id).await
            });
        }

        if let Some(first_entry) = self.get_first_entry(entry_id)? {
            let mut prev_entry = first_entry;

            loop {
                if let Some(next_entry) = self.get_next_entry(prev_entry)? {
                    self.unlink_recursively(prev_entry)?;
                    prev_entry = next_entry;
                } else {
                    self.unlink_recursively(prev_entry)?;
                    break;
                }
            }
        }

        self.blocking_run(move |fs_client| async move { fs_client.delete_entry(entry_id).await })
    }
}

pub(crate) struct File {
    entry_id: moto_sdk::io::fs::EntryId,
    open_id: u64,
    pos: moto_rt::mutex::Mutex<PosState>,
    // `O_APPEND`: every write through this handle starts at the current end
    // of the file. Writes through one handle serialize on `pos`; other
    // handles and processes can still race between the size lookup and the
    // write.
    append: bool,
    readable: bool,
    writable: bool,
    lock_state: AtomicU8,
}

struct PosState {
    pos: u64,
    input_relay: bool,
    output_relays: usize,
    // The end of the last range reserved by this handle's output relays, so
    // concurrent append relays (stdout and stderr) never overlap.
    relay_append_end: u64,
}

const FILE_LOCK_UNLOCKED: u8 = 0;
const FILE_LOCK_ACQUIRING: u8 = 1;
const FILE_LOCK_LOCKED: u8 = 2;
const FILE_LOCK_RELEASING: u8 = 3;

static NEXT_OPEN_ID: AtomicU64 = AtomicU64::new(1);

impl File {
    fn check_position_available(pos: &PosState) -> core::result::Result<(), moto_rt::ErrorCode> {
        if pos.input_relay || pos.output_relays != 0 {
            Err(moto_rt::E_ALREADY_IN_USE)
        } else {
            Ok(())
        }
    }

    fn read_locked(
        &self,
        pos: &mut PosState,
        buf: &mut [u8],
    ) -> core::result::Result<usize, moto_rt::ErrorCode> {
        pos.pos
            .checked_add(buf.len() as u64)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let read = AsyncFsClient::get()
            .expect("Couldn't initialize AsyncFsClient")
            .read(self.entry_id, pos.pos, buf)
            .map_err(|err| err as moto_rt::ErrorCode)?;
        pos.pos += read as u64;
        Ok(read)
    }

    /// Position an append-mode handle at the end of the file before a write.
    fn seek_append_end(&self, pos: &mut PosState) -> core::result::Result<(), moto_rt::ErrorCode> {
        if self.append {
            pos.pos = AsyncFsClient::get()
                .and_then(|client| client.metadata(self.entry_id))
                .map_err(|err| err as moto_rt::ErrorCode)?
                .size;
        }
        Ok(())
    }

    fn write_locked(
        &self,
        pos: &mut PosState,
        buf: &[u8],
    ) -> core::result::Result<usize, moto_rt::ErrorCode> {
        pos.pos
            .checked_add(buf.len() as u64)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let written = AsyncFsClient::get()
            .expect("Couldn't initialize AsyncFsClient")
            .write(self.entry_id, pos.pos, buf)
            .map_err(|err| err as moto_rt::ErrorCode)?;
        pos.pos += written as u64;
        Ok(written)
    }

    pub(crate) fn stdio_snapshot(
        &self,
    ) -> core::result::Result<crate::rt_process::StdioFileData, moto_rt::ErrorCode> {
        let pos = self.pos.lock();
        Self::check_position_available(&pos)?;
        Ok(crate::rt_process::StdioFileData {
            entry_id: self.entry_id,
            offset: pos.pos,
            readable: self.readable,
            writable: self.writable,
            append: self.append,
            parent_open_id: self.open_id,
        })
    }

    pub(crate) fn parent_open_id(&self) -> u64 {
        self.open_id
    }

    pub(crate) fn readable(&self) -> bool {
        self.readable
    }

    pub(crate) fn writable(&self) -> bool {
        self.writable
    }

    pub(crate) fn appends(&self) -> bool {
        self.append
    }

    pub(crate) fn register_output_relay(&self) -> core::result::Result<(), moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        if self.lock_state.load(Ordering::Acquire) != FILE_LOCK_UNLOCKED {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        if !self.writable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        if pos.input_relay {
            return Err(moto_rt::E_ALREADY_IN_USE);
        }
        if pos.output_relays == 0 {
            pos.relay_append_end = 0;
        }
        pos.output_relays = pos
            .output_relays
            .checked_add(1)
            .ok_or(moto_rt::E_ALREADY_IN_USE)?;
        Ok(())
    }

    pub(crate) fn register_input_relay(&self) -> core::result::Result<u64, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        if self.lock_state.load(Ordering::Acquire) != FILE_LOCK_UNLOCKED {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        if !self.readable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        if pos.input_relay || pos.output_relays != 0 {
            return Err(moto_rt::E_ALREADY_IN_USE);
        }
        pos.input_relay = true;
        Ok(pos.pos)
    }

    pub(crate) fn cancel_output_relay(&self) {
        let mut pos = self.pos.lock();
        assert!(pos.output_relays != 0);
        pos.output_relays -= 1;
    }

    pub(crate) fn cancel_input_relay(&self) {
        let mut pos = self.pos.lock();
        assert!(pos.input_relay);
        pos.input_relay = false;
    }

    /// Reserve `len` bytes for relayed output; an append-mode handle passes
    /// the file size it just observed in `append_end`.
    pub(crate) fn reserve_output_relay_range(
        &self,
        len: usize,
        append_end: Option<u64>,
    ) -> core::result::Result<u64, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        assert!(pos.output_relays != 0 && !pos.input_relay);
        let start = match append_end {
            Some(end) => end.max(pos.relay_append_end),
            None => pos.pos,
        };
        pos.pos = start
            .checked_add(len as u64)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        pos.relay_append_end = pos.pos;
        Ok(start)
    }

    pub(crate) fn finish_input_relay(
        &self,
        start: u64,
        consumed: usize,
    ) -> core::result::Result<(), moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        assert!(pos.input_relay && pos.output_relays == 0 && pos.pos == start);
        let new_pos = start
            .checked_add(consumed as u64)
            .ok_or(moto_rt::E_INVALID_ARGUMENT);
        if let Ok(new_pos) = new_pos {
            pos.pos = new_pos;
        }
        pos.input_relay = false;
        new_pos.map(|_| ())
    }

    pub(crate) fn entry_id(&self) -> EntryId {
        self.entry_id
    }

    pub(crate) fn from_stdio_snapshot(snapshot: crate::rt_process::StdioFileData) -> Self {
        Self {
            entry_id: snapshot.entry_id,
            open_id: NEXT_OPEN_ID.fetch_add(1, Ordering::Relaxed),
            pos: moto_rt::mutex::Mutex::new(PosState {
                pos: snapshot.offset,
                input_relay: false,
                output_relays: 0,
                relay_append_end: 0,
            }),
            append: snapshot.append,
            readable: snapshot.readable,
            writable: snapshot.writable,
            lock_state: AtomicU8::new(FILE_LOCK_UNLOCKED),
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        if self.lock_state.load(Ordering::Acquire) == FILE_LOCK_LOCKED
            && let Ok(client) = AsyncFsClient::get()
            && let Err(err) = client.blocking_run({
                let entry_id = self.entry_id;
                let open_id = self.open_id;
                move |fs_client| async move {
                    fs_client
                        .file_lock(entry_id, open_id, moto_rt::fs::UNLOCK)
                        .await
                }
            })
        {
            log::warn!("failed to release file lock during close: {err:?}");
        }
    }
}

impl PosixFile for File {
    fn kind(&self) -> crate::posix::PosixKind {
        crate::posix::PosixKind::File
    }

    fn descriptor_attr(
        &self,
        _object_id: core::num::NonZeroU64,
    ) -> core::result::Result<moto_rt::fs::FileAttr, moto_rt::ErrorCode> {
        AsyncFsClient::get()
            .map_err(|err| err as moto_rt::ErrorCode)?
            .metadata(self.entry_id)
            .map_err(|err| err as moto_rt::ErrorCode)
    }

    fn write(&self, buf: &[u8]) -> core::result::Result<usize, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        Self::check_position_available(&pos)?;
        if !self.writable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        self.seek_append_end(&mut pos)?;
        self.write_locked(&mut pos, buf)
    }

    fn read(&self, buf: &mut [u8]) -> core::result::Result<usize, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        Self::check_position_available(&pos)?;
        if !self.readable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        self.read_locked(&mut pos, buf)
    }
    unsafe fn read_vectored(
        &self,
        bufs: &mut [&mut [u8]],
    ) -> core::result::Result<usize, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        Self::check_position_available(&pos)?;
        if !self.readable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }

        let mut total = 0;
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            match self.read_locked(&mut pos, buf) {
                Ok(read) => {
                    total += read;
                    if read < buf.len() {
                        break;
                    }
                }
                Err(_) if total != 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }
    unsafe fn write_vectored(
        &self,
        bufs: &[&[u8]],
    ) -> core::result::Result<usize, moto_rt::ErrorCode> {
        let mut pos = self.pos.lock();
        Self::check_position_available(&pos)?;
        if !self.writable {
            return Err(moto_rt::E_NOT_ALLOWED);
        }
        self.seek_append_end(&mut pos)?;

        let mut total = 0;
        for buf in bufs {
            if buf.is_empty() {
                continue;
            }
            match self.write_locked(&mut pos, buf) {
                Ok(written) => {
                    total += written;
                    if written < buf.len() {
                        break;
                    }
                }
                Err(_) if total != 0 => break,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }

    fn flush(&self) -> core::result::Result<(), moto_rt::ErrorCode> {
        // Preserve the native global flush for authorized read-only handles.
        if !self.writable
            && (moto_sys::ProcessStaticPage::get().capabilities & moto_sys::caps::CAP_FS_WRITE) == 0
        {
            return Ok(());
        }
        AsyncFsClient::get()
            .unwrap()
            .flush()
            .map_err(|err| err as moto_rt::ErrorCode)
    }

    fn file_lock(&self, operation: u8) -> core::result::Result<(), moto_rt::ErrorCode> {
        let is_unlock = operation == moto_rt::fs::UNLOCK;
        if !is_unlock
            && !matches!(
                operation,
                moto_rt::fs::LOCK_SHARED
                    | moto_rt::fs::LOCK_EXCLUSIVE
                    | moto_rt::fs::TRY_LOCK_SHARED
                    | moto_rt::fs::TRY_LOCK_EXCLUSIVE
            )
        {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let rollback = if is_unlock {
            match self.lock_state.compare_exchange(
                FILE_LOCK_LOCKED,
                FILE_LOCK_RELEASING,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => FILE_LOCK_LOCKED,
                Err(FILE_LOCK_UNLOCKED) => return Ok(()),
                Err(_) => return Err(moto_rt::E_INVALID_ARGUMENT),
            }
        } else {
            let pos = self.pos.lock();
            if pos.input_relay || pos.output_relays != 0 {
                return Err(moto_rt::E_NOT_ALLOWED);
            }
            self.lock_state
                .compare_exchange(
                    FILE_LOCK_UNLOCKED,
                    FILE_LOCK_ACQUIRING,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .map_err(|_| moto_rt::E_INVALID_ARGUMENT)?;
            drop(pos);
            FILE_LOCK_UNLOCKED
        };

        let result = match AsyncFsClient::get() {
            Ok(client) => client
                .blocking_run({
                    let entry_id = self.entry_id;
                    let open_id = self.open_id;
                    move |fs_client| async move {
                        fs_client.file_lock(entry_id, open_id, operation).await
                    }
                })
                .map_err(|err| err as moto_rt::ErrorCode),
            Err(err) => Err(err as moto_rt::ErrorCode),
        };
        self.lock_state.store(
            if result.is_err() {
                rollback
            } else if is_unlock {
                FILE_LOCK_UNLOCKED
            } else {
                FILE_LOCK_LOCKED
            },
            Ordering::Release,
        );
        result
    }

    // rt_fd indicates which FD is closed.
    fn close(&self, rt_fd: moto_rt::RtFd) -> core::result::Result<(), moto_rt::ErrorCode> {
        Ok(())
    }

    fn set_nonblocking(&self, _val: bool) -> core::result::Result<(), moto_rt::ErrorCode> {
        Ok(())
    }

    /*
    fn poll_add(
        &self,
        r_id: u64,
        source_fd: moto_rt::RtFd,
        token: Token,
        interests: Interests,
    ) -> core::result::Result<(), moto_rt::ErrorCode> {
        todo!()
        // Err(E_INVALID_ARGUMENT)
    }
    fn poll_set(
        &self,
        r_id: u64,
        source_fd: moto_rt::RtFd,
        token: Token,
        interests: Interests,
    ) -> core::result::Result<(), moto_rt::ErrorCode> {
        todo!()
        // Err(E_INVALID_ARGUMENT)
    }
    fn poll_del(&self, r_id: u64, source_fd: RtFd) -> core::result::Result<(), moto_rt::ErrorCode> {
        panic!("Unexpected poll_del for {:?}", self.kind())
        // Err(E_INVALID_ARGUMENT)
    }
    */
}

// Iteration state: the id of the entry the NEXT readdir() call will return
// is prefetched while its predecessor still exists. This makes the classic
// "read entry, delete it, read next" pattern (rm -r, std::filesystem::
// remove_all, shutil.rmtree) work: motor-fs's get_next_entry(id) validates
// `id` itself, so a cursor pointing at an already-deleted entry is dead.
enum ReadDirCursor {
    NotStarted,
    Next(moto_sdk::io::fs::EntryId),
    Done,
}

struct ReadDir {
    dir_id: moto_sdk::io::fs::EntryId,
    cursor: moto_rt::mutex::Mutex<ReadDirCursor>,
}

impl PosixFile for ReadDir {
    fn kind(&self) -> crate::posix::PosixKind {
        crate::posix::PosixKind::ReadDir
    }

    fn descriptor_attr(
        &self,
        _object_id: core::num::NonZeroU64,
    ) -> core::result::Result<moto_rt::fs::FileAttr, moto_rt::ErrorCode> {
        AsyncFsClient::get()
            .map_err(|err| err as moto_rt::ErrorCode)?
            .metadata(self.dir_id)
            .map_err(|err| err as moto_rt::ErrorCode)
    }

    fn close(&self, rt_fd: moto_rt::RtFd) -> core::result::Result<(), moto_rt::ErrorCode> {
        Ok(())
    }
}

// ------------------------------------ public API ------------------------------ //

pub fn ok() -> bool {
    AsyncFsClient::get().is_ok()
}

// FileAttr/DirEntry grew in v2 (FileAttr::entry_id). Binaries built against
// the v1 structs pass smaller buffers; FileAttr::new()/DirEntry::new() stamp
// the caller's ABI version, so honor it: v1 callers get the v1 layout, with
// `version` written back as 1. The mirror structs below ARE the v1 layout —
// keep them frozen.

#[repr(C, align(16))]
struct FileAttrV1 {
    version: u64,
    size: u64,
    perm: u64,
    file_type: u8,
    _reserved: [u8; 7],
    created: u128,
    modified: u128,
    accessed: u128,
}
const _: () = assert!(core::mem::size_of::<FileAttrV1>() == 80);
const _: () = assert!(core::mem::offset_of!(moto_rt::fs::FileAttr, entry_id) == 80);

#[repr(C, align(16))]
struct DirEntryV1 {
    version: u64,
    _reserved: u64,
    attr: FileAttrV1,
    fname_size: u16,
    fname: [u8; moto_rt::fs::MAX_FILENAME_LEN],
}
const _: () = assert!(core::mem::size_of::<DirEntryV1>() == 368);

fn file_attr_v1(a: &moto_rt::fs::FileAttr) -> FileAttrV1 {
    FileAttrV1 {
        version: 1,
        size: a.size,
        perm: a.perm,
        file_type: a.file_type,
        _reserved: [0; 7],
        created: a.created,
        modified: a.modified,
        accessed: a.accessed,
    }
}

/// Writes `attr` into the caller's buffer honoring the caller's ABI version.
///
/// Safety: `dst` must point to a caller-initialized FileAttr (any version).
unsafe fn write_file_attr(dst: *mut moto_rt::fs::FileAttr, attr: moto_rt::fs::FileAttr) {
    if unsafe { (*dst).version } >= 2 {
        unsafe { *dst = attr };
    } else {
        unsafe { (dst as *mut FileAttrV1).write(file_attr_v1(&attr)) };
    }
}

pub extern "C" fn stat(
    path_ptr: *const u8,
    path_size: usize,
    attr: *mut moto_rt::fs::FileAttr,
) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };

    match AsyncFsClient::get().unwrap().stat(path) {
        Ok(a) => {
            unsafe { write_file_attr(attr, a) };
            moto_rt::Error::Ok.into()
        }
        Err(err) => err.into(),
    }
}

pub extern "C" fn open(path_ptr: *const u8, path_size: usize, opts: u32) -> i32 {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    if (path_bytes.len() > HANDLE_URL_PREFIX.len())
        && (&path_bytes[0..HANDLE_URL_PREFIX.len()] == HANDLE_URL_PREFIX.as_bytes())
    {
        match opts {
            moto_rt::fs::O_HANDLE_CHILD => {
                let Ok(handle_str) = core::str::from_utf8(&path_bytes[HANDLE_URL_PREFIX.len()..])
                else {
                    return -(moto_rt::E_INVALID_ARGUMENT as i32);
                };

                let Ok(handle) = handle_str.parse::<u64>() else {
                    return -(moto_rt::E_INVALID_ARGUMENT as i32);
                };
                return crate::proc_fd::new_child_fd(handle.into());
            }
            _ => return -(moto_rt::E_INVALID_ARGUMENT as i32),
        }
    }
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };
    let file = match AsyncFsClient::get()
        .expect("Couldn't initialize AsyncFsClient")
        .file_open(path, opts)
    {
        Ok(file) => file,
        Err(err) => return -(err as i32),
    };

    crate::posix::push_file(alloc::sync::Arc::new(file))
}

pub extern "C" fn get_file_attr(
    rt_fd: i32,
    attr: *mut moto_rt::fs::FileAttr,
) -> moto_rt::ErrorCode {
    let Some(entry) = crate::posix::get_entry(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };

    match entry.object.descriptor_attr(entry.object_id) {
        Ok(a) => {
            unsafe { write_file_attr(attr, a) };
            moto_rt::Error::Ok.into()
        }
        Err(err) => err,
    }
}

pub extern "C" fn seek(rt_fd: i32, offset: i64, whence: u8) -> i64 {
    use core::any::Any;

    let Some(posix_file) = crate::posix::get_file(rt_fd) else {
        return -(moto_rt::E_BAD_HANDLE as i64);
    };
    let Some(file) = (posix_file.as_ref() as &dyn Any).downcast_ref::<File>() else {
        return -(moto_rt::E_BAD_HANDLE as i64);
    };

    let mut pos = file.pos.lock();
    if let Err(err) = File::check_position_available(&pos) {
        return -(err as i64);
    }

    if whence == moto_rt::fs::SEEK_CUR && offset == 0 {
        return pos.pos as i64;
    }

    // A position past the end is valid (reads there return 0, writes zero
    // the gap), so only SEEK_END needs the file size: one round trip to
    // sys-io, which SEEK_SET/SEEK_CUR do not pay.
    let base = match whence {
        moto_rt::fs::SEEK_SET => 0,
        moto_rt::fs::SEEK_CUR => pos.pos,
        moto_rt::fs::SEEK_END => {
            let attr = match AsyncFsClient::get().unwrap().metadata(file.entry_id) {
                Ok(attr) => attr,
                Err(err) => return -(err as u16 as i64),
            };
            if attr.file_type != moto_rt::fs::FILETYPE_FILE {
                return -(moto_rt::Error::InvalidArgument as u16 as i64);
            }
            attr.size
        }
        _ => return -(moto_rt::Error::InvalidArgument as u16 as i64),
    };
    let new_pos = base
        .checked_add_signed(offset)
        .filter(|pos| *pos <= i64::MAX as u64);
    let Some(new_pos) = new_pos else {
        return -(moto_rt::Error::InvalidArgument as u16 as i64);
    };
    pos.pos = new_pos;
    new_pos as i64
}

pub extern "C" fn truncate(rt_fd: i32, size: u64) -> moto_rt::ErrorCode {
    use core::any::Any;

    let Some(posix_file) = crate::posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };
    let Some(file) = (posix_file.as_ref() as &dyn Any).downcast_ref::<File>() else {
        return moto_rt::E_BAD_HANDLE;
    };
    if !file.writable {
        return moto_rt::E_NOT_ALLOWED;
    }

    AsyncFsClient::get()
        .unwrap()
        .resize(file.entry_id, size)
        .map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn unlink(path_ptr: *const u8, path_size: usize) -> moto_rt::ErrorCode {
    unlink_path(path_ptr, path_size, false)
}

pub extern "C" fn rmdir(path_ptr: *const u8, path_size: usize) -> moto_rt::ErrorCode {
    unlink_path(path_ptr, path_size, true)
}

fn unlink_path(path_ptr: *const u8, path_size: usize, directory_only: bool) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };

    AsyncFsClient::get()
        .and_then(|client| client.unlink(path, directory_only))
        .map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn getcwd(out_ptr: *mut u8, out_size: *mut usize) -> moto_rt::ErrorCode {
    let cwd = match AsyncFsClient::get().unwrap().getcwd() {
        Ok(cwd) => cwd,
        Err(err) => return err.into(),
    };

    let out_bytes = cwd.as_bytes();
    assert!(out_bytes.len() <= moto_rt::fs::MAX_PATH_LEN);
    unsafe {
        core::ptr::copy_nonoverlapping(out_bytes.as_ptr(), out_ptr, out_bytes.len());
        *out_size = out_bytes.len();
    }

    moto_rt::E_OK
}

pub extern "C" fn chdir(path_ptr: *const u8, path_size: usize) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };

    AsyncFsClient::get()
        .unwrap()
        .chdir(path)
        .map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn canonicalize(
    in_ptr: *const u8,
    in_size: usize,
    out_ptr: *mut u8,
    out_size: *mut usize,
) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(in_ptr, in_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };

    let c_path = match CanonicalPath::parse(path) {
        Ok(cp) => cp,
        Err(err) => return err.into(),
    };
    match AsyncFsClient::get().unwrap().stat_internal(c_path.clone()) {
        Ok(_) => {}
        Err(err) => return err.into(),
    }

    let out_bytes = c_path.abs_path.as_bytes();
    assert!(out_bytes.len() <= moto_rt::fs::MAX_PATH_LEN);
    unsafe {
        core::ptr::copy_nonoverlapping(out_bytes.as_ptr(), out_ptr, out_bytes.len());
        *out_size = out_bytes.len();
    }

    moto_rt::E_OK
}

pub extern "C" fn opendir(path_ptr: *const u8, path_size: usize) -> i32 {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };

    // NB: this returns an fd on success, so errors must be NEGATIVE (like
    // open()): moto-rt's to_result! treats any non-negative i32 as a valid fd.
    let c_path = match CanonicalPath::parse(path) {
        Ok(cp) => cp,
        Err(err) => return -(err as u16 as i32),
    };
    let (entry_id, entry_kind) = match AsyncFsClient::get().unwrap().stat_internal(c_path) {
        Ok(val) => val,
        Err(err) => return -(err as u16 as i32),
    };

    if entry_kind != EntryKind::Directory {
        return -(moto_rt::Error::NotADirectory as u16 as i32);
    }

    let rdr = ReadDir {
        dir_id: entry_id,
        cursor: moto_rt::mutex::Mutex::new(ReadDirCursor::NotStarted),
    };

    crate::posix::push_file(alloc::sync::Arc::new(rdr))
}

pub extern "C" fn readdir(rt_fd: i32, dentry: *mut moto_rt::fs::DirEntry) -> moto_rt::ErrorCode {
    let Some(posix_file) = crate::posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };
    let Some(dir) = (posix_file.as_ref() as &dyn Any).downcast_ref::<ReadDir>() else {
        return moto_rt::E_BAD_HANDLE;
    };

    let fs_client = AsyncFsClient::get().unwrap();

    let mut cursor = dir.cursor.lock();
    // Consume the current cursor before doing I/O. If the entry disappeared
    // concurrently, report that error once and leave the stream exhausted;
    // otherwise callers which skip per-entry errors can retry it forever.
    let entry_id = match core::mem::replace(&mut *cursor, ReadDirCursor::Done) {
        ReadDirCursor::NotStarted => match fs_client.get_first_entry(dir.dir_id) {
            Ok(Some(val)) => val,
            Ok(None) => {
                return moto_rt::Error::NotFound.into();
            }
            Err(err) => return err.into(),
        },
        ReadDirCursor::Next(id) => id,
        ReadDirCursor::Done => return moto_rt::Error::NotFound.into(),
    };

    // Prefetch the successor NOW, before the caller gets (and may delete)
    // this entry. Entries the caller has not yet seen can only vanish via
    // concurrent modification, which readdir does not have to survive.
    match fs_client.get_next_entry(entry_id) {
        Ok(Some(next)) => *cursor = ReadDirCursor::Next(next),
        Ok(None) => {}
        Err(err) => return err.into(),
    }
    drop(cursor);

    let attr = match fs_client.metadata(entry_id) {
        Ok(val) => val,
        Err(err) => return err.into(),
    };

    let name = match fs_client.name(entry_id) {
        Ok(val) => val,
        Err(err) => return err.into(),
    };

    if name.len() > moto_rt::fs::MAX_FILENAME_LEN {
        return moto_rt::Error::InvalidData.into();
    }

    // Safety: we (have to) trust the caller.
    unsafe {
        if (*dentry).version >= 2 {
            let dentry_mut: &mut moto_rt::fs::DirEntry = dentry.as_mut().unwrap();
            *dentry_mut = moto_rt::fs::DirEntry::default();
            dentry_mut.attr = attr;
            dentry_mut.fname_size = name.len() as u16;
            dentry_mut.fname[..name.len()].clone_from_slice(&name.as_bytes()[..name.len()]);
        } else {
            // v1 caller: 368-byte layout, fname block 16 bytes lower.
            let mut v1 = DirEntryV1 {
                version: 1,
                _reserved: 0,
                attr: file_attr_v1(&attr),
                fname_size: name.len() as u16,
                fname: [0; moto_rt::fs::MAX_FILENAME_LEN],
            };
            v1.fname[..name.len()].clone_from_slice(&name.as_bytes()[..name.len()]);
            (dentry as *mut DirEntryV1).write(v1);
        }
    }

    moto_rt::E_OK
}

pub extern "C" fn rename(
    old_ptr: *const u8,
    old_size: usize,
    new_ptr: *const u8,
    new_size: usize,
) -> moto_rt::ErrorCode {
    let old_bytes = unsafe { core::slice::from_raw_parts(old_ptr, old_size) };
    let old = unsafe { core::str::from_utf8_unchecked(old_bytes) };
    let new_bytes = unsafe { core::slice::from_raw_parts(new_ptr, new_size) };
    let new = unsafe { core::str::from_utf8_unchecked(new_bytes) };
    move_path(old, new, true)
}

pub extern "C" fn move_noreplace(
    old_ptr: *const u8,
    old_size: usize,
    new_ptr: *const u8,
    new_size: usize,
) -> moto_rt::ErrorCode {
    let old_bytes = unsafe { core::slice::from_raw_parts(old_ptr, old_size) };
    let old = unsafe { core::str::from_utf8_unchecked(old_bytes) };
    let new_bytes = unsafe { core::slice::from_raw_parts(new_ptr, new_size) };
    let new = unsafe { core::str::from_utf8_unchecked(new_bytes) };
    move_path(old, new, false)
}

fn move_path(old: &str, new: &str, replace: bool) -> moto_rt::ErrorCode {
    let client = AsyncFsClient::get().unwrap();

    let old_path = match CanonicalPath::parse(old) {
        Ok(val) => val,
        Err(err) => return err as u16,
    };

    let new_path = match CanonicalPath::parse(new) {
        Ok(val) => val,
        Err(err) => return err as u16,
    };

    if new_path.filename().len() > moto_rt::fs::MAX_FILENAME_LEN {
        return moto_rt::Error::InvalidFilename as u16;
    }

    // Figure out the entry ID.
    let Ok((entry_id, _)) = client.stat_internal(old_path) else {
        return moto_rt::Error::InvalidFilename as u16;
    };

    // Figure out the new parent ID.
    let Some(new_parent) = new_path.parent() else {
        return moto_rt::Error::InvalidFilename as u16;
    };
    let new_parent_path = CanonicalPath::normalize(new_parent).unwrap();

    let Ok((new_parent_id, new_parent_kind)) = client.stat_internal(new_parent_path) else {
        return moto_rt::Error::InvalidFilename as u16;
    };
    if new_parent_kind != EntryKind::Directory {
        return moto_rt::Error::InvalidFilename as u16;
    }

    // Do the move.
    let result = if replace {
        client.move_entry(entry_id, new_parent_id, new_path.filename().to_owned())
    } else {
        client.move_noreplace(entry_id, new_parent_id, new_path.filename().to_owned())
    };
    result.map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn rmdir_all(path_ptr: *const u8, path_size: usize) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };
    log::debug!("rmdir_all({path})");

    let Ok(path) = CanonicalPath::parse(path) else {
        return moto_rt::Error::InvalidFilename as u16;
    };
    if path.is_root() {
        return moto_rt::Error::NotAllowed as u16;
    }

    let client = AsyncFsClient::get().unwrap();
    let Ok((entry_id, entry_kind)) = client.stat_internal(path) else {
        return moto_rt::Error::InvalidFilename as u16;
    };
    if entry_kind != EntryKind::Directory {
        return moto_rt::Error::NotADirectory as u16;
    }

    client
        .unlink_recursively(entry_id)
        .map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn mkdir(path_ptr: *const u8, path_size: usize) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let path = unsafe { core::str::from_utf8_unchecked(path_bytes) };
    log::debug!("mkdir({path})");

    let Ok(path) = CanonicalPath::parse(path) else {
        return moto_rt::Error::InvalidFilename as u16;
    };
    if path.is_root() {
        return moto_rt::Error::AlreadyInUse as u16;
    }

    AsyncFsClient::get()
        .unwrap()
        .create_internal(&path, moto_sdk::io::fs::EntryKind::Directory)
        .map_or_else(|err| err as moto_rt::ErrorCode, |_| 0)
}

pub extern "C" fn is_terminal(rt_fd: i32) -> i32 {
    // The answer describes the object the descriptor refers to
    // (docs/tui.md): stdio streams answer
    // independently, duplicates agree with their source, and everything
    // else — files, sockets, null streams, invalid descriptors — is not
    // a terminal.
    crate::posix::get_file(rt_fd).is_some_and(|file| file.is_terminal()) as i32
}

pub extern "C" fn fsync(rt_fd: i32) -> moto_rt::ErrorCode {
    crate::posix::posix_flush(rt_fd)
}

pub extern "C" fn datasync(rt_fd: i32) -> moto_rt::ErrorCode {
    // The native flush also persists metadata; use that stronger operation.
    crate::posix::posix_flush(rt_fd)
}

pub extern "C" fn set_perm(path_ptr: *const u8, path_size: usize, perm: u64) -> moto_rt::ErrorCode {
    let path_bytes = unsafe { core::slice::from_raw_parts(path_ptr, path_size) };
    let Ok(path) = core::str::from_utf8(path_bytes) else {
        return moto_rt::E_INVALID_FILENAME;
    };
    let access = match perm_to_access(perm) {
        Ok(access) => access,
        Err(err) => return err.into(),
    };
    let client = match AsyncFsClient::get() {
        Ok(client) => client,
        Err(err) => return err.into(),
    };
    let path = match CanonicalPath::parse(path) {
        Ok(path) => path,
        Err(err) => return err.into(),
    };
    let (entry_id, _) = match client.stat_internal(path) {
        Ok(entry) => entry,
        Err(err) => return err.into(),
    };

    match client.set_permissions(entry_id, access) {
        Ok(()) => moto_rt::E_OK,
        Err(err) => err.into(),
    }
}

pub extern "C" fn set_file_perm(rt_fd: moto_rt::RtFd, perm: u64) -> moto_rt::ErrorCode {
    let access = match perm_to_access(perm) {
        Ok(access) => access,
        Err(err) => return err.into(),
    };
    let Some(posix_file) = crate::posix::get_file(rt_fd) else {
        return moto_rt::E_BAD_HANDLE;
    };
    let Some(file) = (posix_file.as_ref() as &dyn Any).downcast_ref::<File>() else {
        return moto_rt::E_BAD_HANDLE;
    };

    match AsyncFsClient::get().and_then(|client| client.set_permissions(file.entry_id, access)) {
        Ok(()) => moto_rt::E_OK,
        Err(err) => err.into(),
    }
}

fn access_to_perm(access: AccessPermissions) -> u64 {
    let (read, write, execute) = access.triple();
    let mut perm = 0;
    if read {
        perm |= moto_rt::fs::PERM_READ;
    }
    if write {
        perm |= moto_rt::fs::PERM_WRITE;
    }
    if execute {
        perm |= moto_rt::fs::PERM_EXEC;
    }
    perm
}

fn copied_access(access: AccessPermissions) -> AccessPermissions {
    match access {
        AccessPermissions::Rwx => AccessPermissions::Rx,
        access => access,
    }
}

fn validate_open_opts(opts: u32) -> Result<()> {
    if (opts & moto_rt::fs::O_NONBLOCK) != 0 {
        return Err(moto_rt::Error::NotImplemented);
    }
    if ((opts & moto_rt::fs::O_TRUNCATE) != 0) && ((opts & moto_rt::fs::O_APPEND) != 0) {
        return Err(moto_rt::Error::InvalidArgument);
    }
    // Sys-io refuses modifications without CAP_FS_WRITE; refuse the intent
    // up front, even for an existing file, before any create or truncate.
    const WRITE_INTENT: u32 = moto_rt::fs::O_WRITE
        | moto_rt::fs::O_APPEND
        | moto_rt::fs::O_TRUNCATE
        | moto_rt::fs::O_CREATE
        | moto_rt::fs::O_CREATE_NEW;
    if (opts & WRITE_INTENT) != 0
        && (moto_sys::ProcessStaticPage::get().capabilities & moto_sys::caps::CAP_FS_WRITE) == 0
    {
        return Err(moto_rt::Error::NotAllowed);
    }
    Ok(())
}

fn is_protected_tree_path(path: &str) -> bool {
    path == "/system"
        || path.starts_with("/system/")
        || path == "/user"
        || path.starts_with("/user/")
}

/// The mode a finished copy gives `destination`: the source's, for the
/// caller's role and below, without granting `Role::None` write under
/// `/system` or `/user`.
fn copied_permissions(
    destination: RolePermissions,
    source: RolePermissions,
    strip_none_write: bool,
) -> RolePermissions {
    let mut permissions = destination;
    let caller = current_fs_role();
    match caller {
        Role::System => {
            let system = copied_access(source.system);
            let interactive = source.interactive.meet(system);
            permissions = RolePermissions::new(system, interactive, source.none.meet(interactive));
        }
        Role::Interactive => {
            let interactive = copied_access(source.interactive);
            permissions.interactive = interactive;
            permissions.none = source.none.meet(interactive);
        }
        Role::None => permissions.none = copied_access(source.none),
    }
    if strip_none_write && caller != Role::None {
        permissions.none = permissions.none.meet(AccessPermissions::Rx);
    }
    permissions
}

/// Best effort: a staged destination whose truncation failed gets `installed`
/// back. `Rw` cannot widen to `Rwx` directly, so an executable own byte returns
/// through `Rx`, with the lower roles narrowed into it on the way.
async fn restore_permissions(
    fs_client: &Rc<FsClient>,
    entry_id: EntryId,
    installed: RolePermissions,
) {
    let caller = current_fs_role();
    if installed.get(caller) == AccessPermissions::Rwx {
        let within = |access: AccessPermissions| access.meet(AccessPermissions::Rx);
        let step = match caller {
            Role::System => RolePermissions::new(
                AccessPermissions::Rx,
                within(installed.interactive),
                within(installed.none),
            ),
            Role::Interactive => RolePermissions::new(
                installed.system,
                AccessPermissions::Rx,
                within(installed.none),
            ),
            Role::None => RolePermissions::new(
                installed.system,
                installed.interactive,
                AccessPermissions::Rx,
            ),
        };
        if fs_client.set_all_permissions(entry_id, step).await.is_err() {
            return;
        }
    }
    let _ = fs_client.set_all_permissions(entry_id, installed).await;
}

fn perm_to_access(perm: u64) -> Result<AccessPermissions> {
    use moto_rt::fs::{PERM_EXEC, PERM_READ, PERM_WRITE};

    let known = PERM_READ | PERM_WRITE | PERM_EXEC;
    match (
        perm & PERM_READ != 0,
        perm & PERM_WRITE != 0,
        perm & PERM_EXEC != 0,
        perm & !known == 0,
    ) {
        (false, false, false, true) => Ok(AccessPermissions::None),
        (true, false, false, true) => Ok(AccessPermissions::R),
        (true, true, false, true) => Ok(AccessPermissions::Rw),
        (true, false, true, true) => Ok(AccessPermissions::Rx),
        (true, true, true, true) => Ok(AccessPermissions::Rwx),
        _ => Err(moto_rt::Error::InvalidArgument),
    }
}

pub extern "C" fn copy(
    from_ptr: *const u8,
    from_size: usize,
    to_ptr: *const u8,
    to_size: usize,
) -> i64 {
    let from_bytes = unsafe { core::slice::from_raw_parts(from_ptr, from_size) };
    let from = unsafe { core::str::from_utf8_unchecked(from_bytes) };
    let to_bytes = unsafe { core::slice::from_raw_parts(to_ptr, to_size) };
    let to = unsafe { core::str::from_utf8_unchecked(to_bytes) };
    log::debug!("copy('{from}', '{to}')");

    let client = match AsyncFsClient::get() {
        Ok(client) => client,
        Err(err) => return -(err as u16 as i64),
    };

    match client.copy(from, to) {
        Ok(copied) => copied as i64,
        Err(err) => -(err as u16 as i64),
    }
}
