//! Implementation of SysRay::dbg_* set of syscalls.

use core::sync::atomic::{AtomicBool, Ordering};

use alloc::sync::{Arc, Weak};
use moto_sys::{syscalls::SyscallResult, ErrorCode, SysHandle, SysRay};

use crate::mm::AllocationFailure;
use crate::uspace::{
    oom::wait::{HandleOp, Retry},
    syscall::{ResultBuilder, SyscallArgs},
    Process, SysObject,
};

/// Debuggee::debug_session holds a Weak<DebugSession>; Debugger holds a
/// WaitObject pointing at a SysObject whose owner is the Arc<DebugSession>.
pub struct DebugSession {
    debugger_kernel_pid: u64,
    debuggee: Weak<Process>,
    detached: AtomicBool,
}

impl DebugSession {
    fn new_session(
        retry: &Retry,
        debugger: Arc<Process>,
        debuggee: Arc<Process>,
    ) -> Result<SysHandle, AllocationFailure> {
        let permit;
        let session = {
            let mut ss = debuggee.debug_session.lock(line!());
            if ss.as_ref().is_some_and(|w| w.strong_count() > 0) {
                return Err(moto_rt::E_ALREADY_IN_USE.into());
            }

            permit = debugger.prepare_handle(retry, HandleOp::NamedObject)?;
            let session = Arc::new(Self {
                debugger_kernel_pid: debugger.kernel_pid(),
                debuggee: Arc::downgrade(&debuggee),
                detached: AtomicBool::new(false),
            });
            *ss = Some(Arc::downgrade(&session));
            session
        };
        let desc = alloc::format!(
            "debug session {} -> {}",
            debugger.pid().as_u64(),
            debuggee.pid().as_u64()
        );
        log::debug!("New {desc}");

        let sys_object = SysObject::new_owned(Arc::new(desc), session, Arc::downgrade(&debugger));

        Ok(permit.add(sys_object))
    }

    pub(super) fn claim_detach(&self) -> bool {
        !self.detached.swap(true, Ordering::AcqRel)
    }

    pub(super) fn is_detached(&self) -> bool {
        self.detached.load(Ordering::Acquire)
    }

    pub(super) fn finish_detach(&self) {
        if let Some(debuggee) = self.debuggee.upgrade() {
            let mut slot = debuggee.debug_session.lock(line!());
            if slot
                .as_ref()
                .is_some_and(|w| core::ptr::eq(w.as_ptr(), self))
            {
                debuggee.dbg_on_detach();
                *slot = None;
            }
        }
    }

    fn with_active_debuggee<R>(
        &self,
        f: impl FnOnce(&Process) -> Result<R, ErrorCode>,
    ) -> Result<R, ErrorCode> {
        let Some(debuggee) = self.debuggee.upgrade() else {
            return Err(moto_rt::E_NOT_READY);
        };
        let slot = debuggee.debug_session.lock(line!());
        if self.is_detached()
            || !slot
                .as_ref()
                .is_some_and(|w| core::ptr::eq(w.as_ptr(), self))
        {
            return Err(moto_rt::E_BAD_HANDLE);
        }
        f(&debuggee)
    }
}

pub(super) fn on_drop(sys_object: &SysObject) {
    if let Some(session) = sys_object.owner().downcast_ref::<DebugSession>() {
        if session.claim_detach() {
            session.finish_detach();
        }
    }
}

fn sys_dbg_attach(thread: &crate::uspace::process::Thread, args: &SyscallArgs) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[1..] != [0; 5] {
        return ResultBuilder::invalid_argument();
    }

    let mut retry = Retry::default();
    loop {
        match try_attach(&retry, thread.owner(), args.args[0]) {
            Ok(handle) => return ResultBuilder::ok_1(handle.into()),
            Err(failure) => {
                if let Err(err) = retry.after_failure(thread, failure) {
                    return ResultBuilder::result(err);
                }
            }
        }
    }
}

fn try_attach(
    retry: &Retry,
    debugger: Arc<Process>,
    pid: u64,
) -> Result<SysHandle, AllocationFailure> {
    use moto_sys::caps::{ProcessRole, CAP_IO_MANAGER, CAP_LOG, CAP_SYS};
    let debugger_caps = debugger.capabilities();
    if ProcessRole::from_caps(debugger_caps) == ProcessRole::None {
        return Err(moto_rt::E_NOT_ALLOWED.into());
    }

    if pid < 2 {
        // Cannot debug system processes.
        return Err(moto_rt::E_NOT_ALLOWED.into());
    }

    let debuggee = Process::from_pid(pid).ok_or(moto_rt::E_NOT_FOUND)?;

    // Cannot debug self or ancestors, e.g. because of stdio dependencies.
    let debuggee_kpid = debuggee.kernel_pid();
    if debugger.kernel_pid() == debuggee_kpid {
        return Err(moto_rt::E_NOT_ALLOWED.into());
    }
    let mut stats = debugger.stats().parent();
    while let Some(parent) = stats {
        if parent.kernel_pid() == debuggee_kpid {
            #[cfg(debug_assertions)]
            log::info!(
                "sys_dbg_attach: not allowed: parent: {}, target: {pid}",
                parent.pid().as_u64()
            );
            return Err(moto_rt::E_NOT_ALLOWED.into());
        }
        stats = parent.parent();
    }

    let target_caps = debuggee.capabilities();
    let allowed = (debugger_caps & CAP_SYS != 0)
        || ((target_caps & (CAP_SYS | CAP_IO_MANAGER) == 0)
            && ((target_caps & !CAP_LOG) & !debugger_caps == 0));
    if !allowed {
        return Err(moto_rt::E_NOT_ALLOWED.into());
    }

    DebugSession::new_session(retry, debugger, debuggee)
}

fn get_session(
    debugger: &super::process::Process,
    debug_handle: SysHandle,
) -> Result<Arc<DebugSession>, ErrorCode> {
    let Some(session) =
        super::sysobject::object_from_handle::<DebugSession>(debugger, debug_handle)
    else {
        return Err(moto_rt::E_BAD_HANDLE);
    };
    if session.is_detached() {
        return Err(moto_rt::E_BAD_HANDLE);
    }

    assert_eq!(debugger.kernel_pid(), session.debugger_kernel_pid);

    Ok(session)
}

fn sys_dbg_pause_process(
    debugger: Arc<super::process::Process>,
    args: &SyscallArgs,
) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[1..] != [0; 5] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let session = match get_session(&debugger, dbg_handle) {
        Ok(s) => s,
        Err(err) => return ResultBuilder::result(err),
    };

    match session.with_active_debuggee(Process::dbg_pause) {
        Ok(()) => ResultBuilder::ok(),
        Err(err) => ResultBuilder::result(err),
    }
}

fn sys_dbg_list_threads(
    debugger: Arc<super::process::Process>,
    args: &SyscallArgs,
) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[4..] != [0; 2] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let session = match get_session(&debugger, dbg_handle) {
        Ok(s) => s,
        Err(err) => return ResultBuilder::result(err),
    };
    let Some(debuggee) = session.debuggee.upgrade() else {
        return ResultBuilder::ok_1(0);
    };

    let start_tid = super::process::ThreadId::from_u64(args.args[1]);
    let buf_start = args.args[2];
    let buf_len = args.args[3];

    let mut tids = [0_u64; 32];
    let sz = tids.len().min(buf_len as usize);
    let copied_tids = debuggee.list_tids(&start_tid, &mut tids[0..sz]);

    #[allow(clippy::needless_range_loop)]
    for idx in 0..copied_tids {
        let tid = tids[idx];
        unsafe {
            let tid_bytes = core::slice::from_raw_parts(
                &tid as *const _ as usize as *const u8,
                core::mem::size_of::<u64>(),
            );
            if let Err(err) = debugger
                .address_space()
                .copy_to_user(tid_bytes, buf_start + (8 * idx as u64))
            {
                // TODO: maybe just kill the debugger?
                return err.into_syscall_result(debugger.address_space());
            }
        }
    }

    ResultBuilder::ok_1(copied_tids as u64)
}

fn sys_dbg_get_thread_data(
    debugger: Arc<super::process::Process>,
    args: &SyscallArgs,
) -> SyscallResult {
    use moto_sys::stats::ThreadDataV1;

    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[3..] != [0; 3] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let debuggee = if dbg_handle == SysHandle::SELF {
        debugger.clone()
    } else {
        let session = match get_session(&debugger, dbg_handle) {
            Ok(s) => s,
            Err(err) => return ResultBuilder::result(err),
        };
        let Some(debuggee) = session.debuggee.upgrade() else {
            return ResultBuilder::result(moto_rt::E_NOT_FOUND);
        };
        debuggee
    };

    let tid = args.args[1];
    if let Some(thread_data) = debuggee.get_thread_data(tid) {
        unsafe {
            let bytes = core::slice::from_raw_parts(
                &thread_data as *const _ as usize as *const u8,
                core::mem::size_of::<ThreadDataV1>(),
            );
            if let Err(err) = debugger.address_space().copy_to_user(bytes, args.args[2]) {
                // TODO: maybe just kill the debugger?
                return err.into_syscall_result(debugger.address_space());
            }
        }
        ResultBuilder::ok()
    } else {
        ResultBuilder::result(moto_rt::E_NOT_FOUND)
    }
}

fn sys_dbg_resume_process(
    debugger: Arc<super::process::Process>,
    args: &SyscallArgs,
) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[1..] != [0; 5] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let session = match get_session(&debugger, dbg_handle) {
        Ok(s) => s,
        Err(err) => return ResultBuilder::result(err),
    };

    match session.with_active_debuggee(Process::dbg_resume) {
        Ok(()) => ResultBuilder::ok(),
        Err(err) => ResultBuilder::result(err),
    }
}

fn sys_dbg_resume_thread(
    debugger: Arc<super::process::Process>,
    args: &SyscallArgs,
) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[2..] != [0; 4] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let session = match get_session(&debugger, dbg_handle) {
        Ok(s) => s,
        Err(err) => return ResultBuilder::result(err),
    };

    let tid = super::process::ThreadId::from_u64(args.args[1]);
    match session.with_active_debuggee(|p| p.dbg_resume_thread(tid)) {
        Ok(()) => ResultBuilder::ok(),
        Err(err) => ResultBuilder::result(err),
    }
}

fn sys_dbg_detach(debugger: Arc<super::process::Process>, args: &SyscallArgs) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[1..] != [0; 5] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    match debugger.detach_debug_session(&dbg_handle) {
        Ok(()) => ResultBuilder::ok(),
        Err(err) => ResultBuilder::result(err),
    }
}

fn sys_dbg_get_mem(debugger: Arc<super::process::Process>, args: &SyscallArgs) -> SyscallResult {
    if args.version < 1 {
        return ResultBuilder::version_too_low();
    }
    if args.version > 1 {
        return ResultBuilder::version_too_high();
    }
    if args.args[4..] != [0; 2] {
        return ResultBuilder::invalid_argument();
    }

    let dbg_handle = SysHandle::from_u64(args.args[0]);
    let session = match get_session(&debugger, dbg_handle) {
        Ok(s) => s,
        Err(err) => return ResultBuilder::result(err),
    };
    let Some(debuggee) = session.debuggee.upgrade() else {
        return ResultBuilder::invalid_argument();
    };

    let start_addr = args.args[1];
    let buf_addr = args.args[2];
    let buf_len = args.args[3];

    if buf_len == 0 {
        return ResultBuilder::ok_1(0);
    }
    if buf_len > SysRay::MAX_DBG_MEM_LEN as u64 {
        return ResultBuilder::invalid_argument();
    }

    let n = buf_len as usize;
    let mut chunk = [0_u8; SysRay::MAX_DBG_MEM_LEN];
    if let Err(err) = debuggee
        .address_space()
        .read_from_user_into(start_addr, &mut chunk[..n])
    {
        return ResultBuilder::result(err.into());
    }
    let debugger_space = debugger.address_space();
    if let Err(err) = debugger_space.copy_to_user(&chunk[..n], buf_addr) {
        return err.into_syscall_result(debugger_space);
    }

    ResultBuilder::ok_1(buf_len)
}

pub fn sys_ray_dbg_impl(
    thread: &crate::uspace::process::Thread,
    args: &SyscallArgs,
) -> SyscallResult {
    match args.flags {
        SysRay::F_DBG_ATTACH => sys_dbg_attach(thread, args),
        SysRay::F_DBG_GET_MEM => sys_dbg_get_mem(thread.owner(), args),
        SysRay::F_DBG_PAUSE_PROCESS => sys_dbg_pause_process(thread.owner(), args),
        SysRay::F_DBG_LIST_THREADS => sys_dbg_list_threads(thread.owner(), args),
        SysRay::F_DBG_GET_THREAD_DATA => sys_dbg_get_thread_data(thread.owner(), args),
        SysRay::F_DBG_RESUME_PROCESS => sys_dbg_resume_process(thread.owner(), args),
        SysRay::F_DBG_RESUME_THREAD => sys_dbg_resume_thread(thread.owner(), args),
        SysRay::F_DBG_DETACH => sys_dbg_detach(thread.owner(), args),
        _ => ResultBuilder::invalid_argument(),
    }
}
