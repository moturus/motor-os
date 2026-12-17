//! This module handles SysObj syscalls. For SysObject, go to sysobject.rs.
use super::oom::wait::{HandleOp, Retry};
use crate::mm::user_copy::UserCopyError;
use crate::mm::{AllocationClass, AllocationFailure, PageType};

use super::syscall::*;
use super::SysObject;
use alloc::sync::Arc;
use moto_sys::ErrorCode;
use moto_sys::*;
use syscalls::SyscallResult;

fn get_url<'a>(
    owner: &super::process::Process,
    bytes_addr: u64,
    bytes_len: u64,
    buf: &'a mut [u8],
) -> Result<&'a str, UserCopyError> {
    if bytes_len > crate::config::MAX_URL_SIZE {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }

    let bytes = &mut buf[..bytes_len as usize];
    owner
        .address_space()
        .read_from_user_into(bytes_addr, bytes)?;
    core::str::from_utf8(bytes).map_err(|_| moto_rt::E_INVALID_ARGUMENT.into())
}

fn sys_handle_create(
    retry: &Retry,
    thread: &super::process::Thread,
    parent: SysHandle,
    url: &str,
) -> Result<(SysHandle, u64), AllocationFailure> {
    if let Some((prefix, suffix)) = url.split_once(':') {
        match prefix {
            "address_space" => {
                if parent != SysHandle::NONE {
                    return Err(moto_rt::E_INVALID_ARGUMENT.into());
                }
                if thread.capabilities() & moto_sys::caps::CAP_SPAWN == 0 {
                    return Err(moto_rt::E_NOT_ALLOWED.into());
                }

                let Some(debug_name) = suffix.strip_prefix("debug_name=") else {
                    log::debug!("SysHandle::create: bad url: '{url}'");
                    return Err(moto_rt::E_INVALID_ARGUMENT.into());
                };

                let owner = thread.owner();
                let permit = owner.reserve_handle()?;
                retry.check_kheap(AllocationClass::User, HandleOp::AddressSpace)?;
                let address_space = crate::mm::user::UserAddressSpace::new()?;
                let sys_object = SysObject::new_owned(
                    Arc::new(moto_sys::url_decode(debug_name)),
                    address_space,
                    alloc::sync::Weak::new(),
                );
                log::debug!("created {url}");
                return Ok((permit.add(sys_object), 0));
            }
            "process" => {
                match super::process::Process::new_child(thread, parent, suffix) {
                    Ok((handle, delegated)) => {
                        log::debug!("created {url}");
                        return Ok((handle, delegated));
                    }
                    Err(err) => {
                        // Propagate the real error (e.g. E_NOT_ALLOWED for a
                        // detached spawn without CAP_SPAWN_DETACHED) rather than
                        // flattening every failure to E_INVALID_ARGUMENT.
                        log::debug!("Error creating process '{url}': {err:?}");
                        return Err(err.into());
                    }
                }
            }
            "shared" => {
                return sys_handle_shared(retry, SysObj::OP_CREATE, thread, parent, suffix)
                    .map(|handle| (handle, 0));
            }
            _ => {}
        }
    }
    log::debug!("SysHandle::CREATE: bad url: '{url}'");
    Err(moto_rt::E_INVALID_ARGUMENT.into())
}

fn sys_handle_shared(
    retry: &Retry,
    op: u8,
    thread: &super::process::Thread,
    parent: SysHandle,
    args: &str,
) -> Result<SysHandle, AllocationFailure> {
    if parent != SysHandle::SELF {
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    }

    let mut url = None;
    let mut address = None;
    let mut page_type = None;
    let mut page_num = None;

    for entry in args.split(';') {
        if let Some((prefix, suffix)) = entry.split_once('=') {
            match prefix {
                "url" => url = Some(suffix),
                "address" => {
                    if let Ok(num) = suffix.parse::<u64>() {
                        address = Some(num);
                    } else {
                        log::debug!("SysHandle::CREATE shared: bad argument: {entry}");
                        return Err(moto_rt::E_INVALID_ARGUMENT.into());
                    }
                }
                "page_type" => match suffix {
                    "small" => page_type = Some(PageType::SmallPage),
                    "mid" => page_type = Some(PageType::MidPage),
                    _ => {
                        log::debug!("SysHandle::CREATE shared: bad argument: {entry}");
                        return Err(moto_rt::E_INVALID_ARGUMENT.into());
                    }
                },
                "page_num" => {
                    if let Ok(num) = suffix.parse::<u16>() {
                        page_num = Some(num);
                    } else {
                        log::debug!("SysHandle::CREATE shared: bad argument: {entry}");
                        return Err(moto_rt::E_INVALID_ARGUMENT.into());
                    }
                }
                _ => {
                    log::debug!("SysHandle::CREATE shared: bad argument: {entry}");
                    return Err(moto_rt::E_INVALID_ARGUMENT.into());
                }
            }
        } else {
            log::debug!("SysHandle::CREATE shared: bad argument: {entry}");
            return Err(moto_rt::E_INVALID_ARGUMENT.into());
        }
    }

    let (Some(url), Some(address), Some(page_type), Some(page_num)) =
        (url, address, page_type, page_num)
    else {
        log::debug!("sys_handle_shared: bad arguments: {args}");
        return Err(moto_rt::E_INVALID_ARGUMENT.into());
    };

    let owner = thread.owner();
    let operation = if op == SysObj::OP_CREATE {
        HandleOp::Listen
    } else {
        HandleOp::Connect
    };
    let permit = owner.prepare_handle(retry, operation)?;
    let url = moto_sys::url_decode(url);
    if op == SysObj::OP_CREATE {
        let listener = super::shared::create(&owner, url, address, page_type, page_num)?;
        Ok(permit.add_endpoint(listener))
    } else {
        let client = super::shared::get(retry, &owner, url, address, page_type, page_num)?;
        Ok(permit.add_connected_endpoint(client)?)
    }
}

fn sys_handle_get(
    retry: &Retry,
    thread: &super::process::Thread,
    parent: SysHandle,
    url: &str,
    wake_peer: bool,
) -> Result<SysHandle, AllocationFailure> {
    match url {
        "capabilities" => {
            if wake_peer {
                return Err(moto_rt::E_INVALID_ARGUMENT.into());
            }
            if parent == SysHandle::SELF {
                Ok(SysHandle::from_u64(thread.owner().capabilities()))
            } else {
                log::error!("Implement gettings caps for !SELF.");
                Err(moto_rt::E_NOT_IMPLEMENTED.into())
            }
        }
        "main_thread" => {
            let owner = thread.owner();
            let Some(process) =
                super::sysobject::object_from_handle::<super::process::Process>(&owner, parent)
            else {
                log::error!("bad handle");
                return Err(moto_rt::E_INVALID_ARGUMENT.into());
            };
            let main = process.main_thread().ok_or(moto_rt::E_INVALID_ARGUMENT)?;
            let obj = main.self_object().ok_or(moto_rt::E_INVALID_ARGUMENT)?;
            let permit = owner.prepare_handle(retry, HandleOp::Existing)?;
            if wake_peer {
                super::sys_cpu::wake_thread(thread, &main);
            }
            Ok(permit.add(obj))
        }
        _ => {
            if let Some((prefix, suffix)) = url.split_once(':') {
                match prefix {
                    "irq_wait" => {
                        if wake_peer || parent != SysHandle::KERNEL {
                            return Err(moto_rt::E_INVALID_ARGUMENT.into());
                        }
                        if let Ok(irq) = suffix.parse::<u8>() {
                            let owner = thread.owner();
                            let res = crate::sched::get_irq_wait_handle(&owner, irq)?;
                            let permit = owner.prepare_handle(retry, HandleOp::Existing)?;

                            #[cfg(debug_assertions)]
                            log::trace!(
                                "Created IRQ wait handle for irq {} for proc {}",
                                irq,
                                thread.debug_name()
                            );
                            return Ok(permit.add(res));
                        }
                    }
                    "shared" => {
                        return sys_handle_shared(retry, SysObj::OP_GET, thread, parent, suffix);
                    }
                    "serial_console" => {
                        if wake_peer || parent != SysHandle::KERNEL {
                            return Err(moto_rt::E_INVALID_ARGUMENT.into());
                        }
                        let owner = thread.owner();
                        let permit = owner.prepare_handle(retry, HandleOp::Existing)?;
                        let res = super::serial_console::get_for_process(&owner, suffix)?;

                        #[cfg(debug_assertions)]
                        log::trace!("Delegated serial console to {}", thread.debug_name());
                        return Ok(permit.add(res));
                    }
                    _ => {}
                }
            }
            log::debug!("SysHandle::GET: bad url: '{url}'");
            Err(moto_rt::E_INVALID_ARGUMENT.into())
        }
    }
}

/// `put_remote_1`'s `arg` for abandoning a delegated child (see
/// sys_handle_put); sys-io only. moto-sys's `SysObj::ABANDON_DELEGATED`.
const ABANDON_DELEGATED: u64 = 1;

fn sys_handle_put(
    thread: &super::process::Thread,
    owner: SysHandle,
    handle: SysHandle,
    arg: u64,
) -> Result<(), ErrorCode> {
    if owner == SysHandle::SELF && handle == SysHandle::SELF {
        log::debug!("sys_handle_put: thread exit");
        thread.finish();
    }

    let this_process = thread.owner();
    if owner == SysHandle::SELF {
        if arg != 0 {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        return this_process
            .put_object(&handle)
            .map_err(|_| moto_rt::E_BAD_HANDLE);
    }

    let Some(target) = this_process.get_object(&owner) else {
        log::debug!("sys_handle_put: bad process handle");
        return Err(moto_rt::E_INVALID_ARGUMENT);
    };
    let Some(proc) = super::sysobject::object_from_sysobject::<super::Process>(&target.sys_object)
    else {
        log::debug!("sys_handle_put: bad process handle");
        return Err(moto_rt::E_INVALID_ARGUMENT);
    };
    match arg {
        0 => proc
            .put_object(&handle)
            .map_err(|_| moto_rt::E_INVALID_ARGUMENT),
        // sys-io abandoning a delegated child (`requester=`) whose handle it
        // could not hand over: `owner` is sys-io's own handle to the child,
        // `handle` the number placed in the requester's table. A child that
        // was never woken, killed now if still alive, has its number taken
        // back from the requester, which is the child's parent, reached
        // through the child because the connection may be closed by now; the
        // number goes only while it still refers to that child. A child the
        // requester has woken is the requester's, and nothing happens.
        ABANDON_DELEGATED if this_process.pid() == super::process::SYS_IO_PID => {
            if !proc.abandon_if_never_woken() {
                return Err(moto_rt::E_ALREADY_IN_USE);
            }
            let requester = proc.parent().ok_or(moto_rt::E_BAD_HANDLE)?;
            requester
                .put_object_of(&handle, &target.sys_object)
                .map_err(|_| moto_rt::E_BAD_HANDLE)
        }
        _ => Err(moto_rt::E_INVALID_ARGUMENT),
    }
}

fn sys_query_handle(thread: &super::process::Thread, args: &SyscallArgs) -> SyscallResult {
    if args.version > 0 {
        return ResultBuilder::version_too_high();
    }

    let handle = SysHandle::from_u64(args.args[0]);

    let (return_pid, return_caps, query_peer) = match args.flags {
        0 => (false, false, false),
        SysObj::F_QUERY_PID => (true, false, false),
        SysObj::F_QUERY_CAPS => (false, true, false),
        SysObj::F_QUERY_PEER => (false, false, true),
        _ => return ResultBuilder::invalid_argument(),
    };

    // See process_wait_handle in SysCpu.
    let process = thread.owner();
    let obj = process.get_object(&handle);
    if let Some(obj) = obj {
        if obj.sys_object.sibling_dropped() {
            log::debug!(
                "sys_query_handle: object {} has it's sibling dropped in pid {}.",
                handle.as_u64(),
                process.pid().as_u64()
            );
            return ResultBuilder::bad_handle(handle);
        }

        if query_peer {
            match super::shared::has_peer(&obj.sys_object) {
                Ok(connected) => {
                    if connected {
                        return ResultBuilder::ok();
                    } else {
                        return ResultBuilder::result(moto_rt::E_NOT_CONNECTED);
                    }
                }
                Err(err) => return ResultBuilder::result(err),
            }
        }

        if !return_pid && !return_caps {
            return ResultBuilder::ok();
        }

        let Some(proc) = super::shared::peer_owner(thread.owner().pid(), &obj.sys_object) else {
            return ResultBuilder::result(moto_rt::E_NOT_FOUND);
        };

        if return_pid {
            ResultBuilder::ok_1(proc.pid().as_u64())
        } else {
            ResultBuilder::ok_1(proc.capabilities())
        }
    } else {
        log::debug!(
            "sys_query_handle: object not found in pid {} for handle {}.",
            process.pid().as_u64(),
            handle.as_u64()
        );
        ResultBuilder::bad_handle(handle)
    }
}

pub(super) fn sys_obj_impl(thread: &super::process::Thread, args: &SyscallArgs) -> SyscallResult {
    let mut retry = Retry::default();
    loop {
        match try_sys_obj(thread, args, &retry) {
            Ok(result) => return result,
            Err(failure) => {
                if let Err(code) = retry.after_failure(thread, failure) {
                    return ResultBuilder::result(code);
                }
            }
        }
    }
}

// URL strings (including decoded shared URLs) and connection/construction
// references belong to this attempt, never to the suspended syscall frame.
fn try_sys_obj(
    thread: &super::process::Thread,
    args: &SyscallArgs,
    retry: &Retry,
) -> Result<SyscallResult, AllocationFailure> {
    let parent = SysHandle::from_u64(args.args[0]);

    match args.operation {
        SysObj::OP_CREATE | SysObj::OP_GET => {
            if args.version > 0 {
                return Ok(ResultBuilder::version_too_high());
            }

            let wake_peer = args.operation == SysObj::OP_GET && args.flags == SysObj::F_WAKE_PEER;
            if args.flags != 0 && !wake_peer {
                return Ok(ResultBuilder::invalid_argument());
            }

            let mut buf = [0; crate::config::MAX_URL_SIZE as usize];
            let owner = thread.owner();
            let url = match get_url(&owner, args.args[1], args.args[2], &mut buf) {
                Ok(url) => url,
                Err(err) => return Ok(err.into_syscall_result(owner.address_space())),
            };

            if args.operation == SysObj::OP_CREATE {
                let (handle, extra) = if url == "ipc_pair" {
                    let (h1, h2) = super::shared::create_ipc_pair(
                        retry,
                        thread,
                        parent,
                        SysHandle::from_u64(args.args[3]),
                    )?;
                    (h1, h2.as_u64())
                } else {
                    sys_handle_create(retry, thread, parent, url)?
                };
                return Ok(ResultBuilder::ok_2(handle.as_u64(), extra));
            }

            let handle = sys_handle_get(retry, thread, parent, url, wake_peer)?;
            Ok(ResultBuilder::ok_1(handle.as_u64()))
        }
        SysObj::OP_PUT => {
            if args.version > 0 {
                return Ok(ResultBuilder::version_too_high());
            }

            if args.flags != 0 {
                return Ok(ResultBuilder::invalid_argument());
            }

            match sys_handle_put(
                thread,
                parent,
                SysHandle::from_u64(args.args[1]),
                args.args[2],
            ) {
                Ok(()) => Ok(ResultBuilder::ok()),
                Err(err) => Ok(ResultBuilder::result(err)),
            }
        }
        SysObj::OP_QUERY_HANDLE => Ok(sys_query_handle(thread, args)),

        SysObj::OP_DUP => {
            if args.version > 0 {
                return Ok(ResultBuilder::version_too_high());
            }

            if args.flags != 0 {
                return Ok(ResultBuilder::invalid_argument());
            }

            // The new handle gets its own missed-wake latch
            // (WaitObject::wake_count), so waiters on the two handles
            // cannot consume each other's pending wakes.
            let handle = SysHandle::from_u64(args.args[0]);
            match thread.owner().dup_object(retry, &handle) {
                Ok(dup) => Ok(ResultBuilder::ok_1(dup.as_u64())),
                Err(AllocationFailure::Code(moto_rt::E_BAD_HANDLE)) => {
                    Ok(ResultBuilder::bad_handle(handle))
                }
                Err(err) => Err(err),
            }
        }

        _ => Ok(ResultBuilder::invalid_argument()),
    }
}

#[cfg(debug_assertions)]
pub(super) fn self_test(thread: &super::process::Thread, process: Arc<SysObject>) {
    use core::sync::atomic::Ordering;

    let owner = thread.owner();
    let parent = owner.reserve_handle().unwrap().add(process);
    let retry = Retry::default();
    let get = |parent, url: &str, wake| sys_handle_get(&retry, thread, parent, url, wake);
    let invalid = Err(moto_rt::E_INVALID_ARGUMENT.into());

    // CAP_IO_MANAGER is numerically SELF. A capability word must never
    // reach handle cleanup, where putting SELF would exit this thread.
    assert_eq!(
        get(SysHandle::SELF, "capabilities", false),
        Ok(SysHandle::SELF)
    );
    assert_eq!(get(SysHandle::SELF, "capabilities", true), invalid);
    assert_eq!(get(SysHandle::KERNEL, "irq_wait:64", true), invalid);

    // Supply a usable ring and control page before sys-tty owns the console.
    let size = moto_sys::kernel_log::KERNEL_LOG_RING_SIZE as u64;
    let ring = owner
        .address_space()
        .alloc_user_heap(size / crate::mm::PAGE_SIZE_SMALL + 1)
        .unwrap();
    let console = alloc::format!("serial_console:{}:{}", ring.start, ring.start + size);
    assert_eq!(get(SysHandle::KERNEL, &console, true), invalid);
    assert!(!super::serial_console::logging_to_uspace());
    owner.address_space().unmap(ring.start).unwrap();

    // The fixture's main thread is in a syscall, so its wake stays pending.
    assert!(!thread.has_pending_wakes());
    let main = get(parent, "main_thread", true).unwrap();
    assert_eq!(main.as_u64(), parent.as_u64() + 1);
    assert!(thread.has_pending_wakes());
    assert_eq!(thread.diag.syscall_wakes.load(Ordering::Relaxed), 1);
    assert_eq!(
        thread.diag.last_waker_tid.load(Ordering::Relaxed),
        thread.tid().as_u64()
    );
    assert!(thread.take_wakers().is_empty());
    owner.put_object(&main).unwrap();
    owner.put_object(&parent).unwrap();

    crate::raw_log!("sys_obj wake-before-publish tests PASS");
}
