//! A simplex pipe used exclusively by rt.vdso for cross-process stdio.
//!
//! The module belongs into rt.vdso, but then it would be difficult to test it,
//! as `cargo test` isn't easy for cross-compiled stuff, and our vdso is an even
//! more exotic target than a normal motor-os binary.
//!
//! DO NOT USE outside of rt.vdso.

use alloc::{vec, vec::Vec};
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use moto_rt::spinlock::SpinLock;
use moto_sys::*;

struct PipeBuffer {
    buf_addr: usize,
    work_buf_len: usize,
    work_buf: &'static mut [u8],
    error_code: ErrorCode,
    ipc_handle: SysHandle,
}

impl Drop for PipeBuffer {
    fn drop(&mut self) {
        moto_sys::SysObj::put(self.ipc_handle).unwrap();
        moto_sys::SysMem::unmap(SysHandle::SELF, 0, u64::MAX, self.buf_addr as u64).unwrap();
    }
}

impl PipeBuffer {
    const CACHELINE_SIZE: usize = 64;
    // Place reader/writer counters on their own cache lines.
    const READER_COUNTER_OFFSET: usize = 0;
    const WRITER_COUNTER_OFFSET: usize = Self::CACHELINE_SIZE;
    const DATA_OFFSET: usize = Self::CACHELINE_SIZE * 2;

    const VERSION_OFFSET: usize = Self::READER_COUNTER_OFFSET + 16;
    const WRITER_CLOSED_OFFSET: usize = Self::VERSION_OFFSET + 8;
    const READER_CLOSING_OFFSET: usize = Self::WRITER_CLOSED_OFFSET + 8;
    const CTRL_C_STATE_OFFSET: usize = Self::READER_CLOSING_OFFSET + 8;
    const CTRL_C_HANDLER_RAISED_OFFSET: usize = Self::CTRL_C_STATE_OFFSET + 8;

    unsafe fn new(buf_addr: usize, buf_size: usize, ipc_handle: SysHandle) -> Self {
        assert!(buf_addr & (Self::CACHELINE_SIZE - 1) == 0); // Require cacheline alignment.
        assert!(buf_size & (Self::CACHELINE_SIZE - 1) == 0); // Require cacheline alignment.
        assert!((buf_size >> 1) + Self::DATA_OFFSET < buf_size);
        assert!(buf_size.is_power_of_two());

        assert!(Self::version(buf_addr) == 0);

        let work_buf_len = buf_size >> 1;
        PipeBuffer {
            buf_addr,
            work_buf_len,
            work_buf: unsafe {
                core::slice::from_raw_parts_mut(
                    (buf_addr + Self::DATA_OFFSET) as *mut u8,
                    work_buf_len,
                )
            },
            error_code: moto_rt::E_OK,
            ipc_handle,
        }
    }

    fn version(buf_addr: usize) -> u64 {
        unsafe {
            let addr = buf_addr + Self::VERSION_OFFSET;
            *(addr as *const u64).as_ref().unwrap_unchecked()
        }
    }

    /// The counters live on the shared page rather than behind the buffer
    /// lock, so [`Counters`] can read them without taking it.
    fn reader_counter_at(buf_addr: usize) -> &'static AtomicUsize {
        unsafe {
            let addr = buf_addr + Self::READER_COUNTER_OFFSET;
            (addr as *const AtomicUsize).as_ref().unwrap_unchecked()
        }
    }

    fn writer_counter_at(buf_addr: usize) -> &'static AtomicUsize {
        unsafe {
            let addr = buf_addr + Self::WRITER_COUNTER_OFFSET;
            (addr as *const AtomicUsize).as_ref().unwrap_unchecked()
        }
    }

    fn writer_closed_at(buf_addr: usize) -> &'static AtomicUsize {
        unsafe {
            let addr = buf_addr + Self::WRITER_CLOSED_OFFSET;
            (addr as *const AtomicUsize).as_ref().unwrap_unchecked()
        }
    }

    fn reader_closing_at(buf_addr: usize) -> &'static AtomicUsize {
        unsafe {
            let addr = buf_addr + Self::READER_CLOSING_OFFSET;
            (addr as *const AtomicUsize).as_ref().unwrap_unchecked()
        }
    }

    fn ctrl_c_state_at(buf_addr: usize) -> &'static AtomicU64 {
        unsafe {
            let addr = buf_addr + Self::CTRL_C_STATE_OFFSET;
            (addr as *const AtomicU64).as_ref().unwrap_unchecked()
        }
    }

    fn ctrl_c_handler_raised_at(buf_addr: usize) -> &'static AtomicU64 {
        unsafe {
            let addr = buf_addr + Self::CTRL_C_HANDLER_RAISED_OFFSET;
            (addr as *const AtomicU64).as_ref().unwrap_unchecked()
        }
    }

    fn reader_counter(&self) -> &AtomicUsize {
        Self::reader_counter_at(self.buf_addr)
    }

    fn writer_counter(&self) -> &AtomicUsize {
        Self::writer_counter_at(self.buf_addr)
    }

    fn writer_closed(&self) -> bool {
        Self::writer_closed_at(self.buf_addr).load(Ordering::Acquire) != 0
    }

    /// What the ring still holds once the writer has closed (0 at the end of
    /// input), or `None` while it is open. The writer publishes its last bytes
    /// before the flag, so a caller that found the ring empty before it saw
    /// the flag must look again, or it would report EOF over unread bytes.
    fn read_after_close(&mut self, dst: &mut [u8]) -> Option<usize> {
        self.writer_closed().then(|| self.read(dst))
    }

    /// The reader is shutting this pipe down but has not gone yet: it will
    /// still drain what the ring holds, so bytes already published are
    /// delivered and no further ones may be added. Distinct from the reader
    /// being *gone*, which the writer learns from a failing wake and answers
    /// with [`Self::unwrite`] -- retracting undrained bytes is exactly what
    /// must not happen while the reader is still taking them.
    fn reader_closing(&self) -> bool {
        Self::reader_closing_at(self.buf_addr).load(Ordering::SeqCst) != 0
    }

    // The reader publishes its close flag before it drops the IPC handle.
    // A failed wake or wait may be the writer's first observation of either.
    fn write_error(&self, err: ErrorCode) -> ErrorCode {
        if matches!(err, moto_rt::E_OK | moto_rt::E_BAD_HANDLE) && self.reader_closing() {
            moto_rt::E_NOT_CONNECTED
        } else {
            err
        }
    }

    fn failed_write(&mut self, err: ErrorCode, written: usize) -> Result<usize, ErrorCode> {
        self.error_code = err;
        let written = written.saturating_sub(self.unwrite());
        if written == 0 {
            Err(self.write_error(err))
        } else {
            Ok(written)
        }
    }

    fn assert_invariants(&self) {
        assert!(
            self.reader_counter().load(Ordering::SeqCst)
                <= self.writer_counter().load(Ordering::SeqCst)
        );
    }

    fn can_read(&self) -> bool {
        self.reader_counter().load(Ordering::Relaxed)
            < self.writer_counter().load(Ordering::Relaxed)
    }

    fn can_write(&self) -> bool {
        self.writer_counter().load(Ordering::Relaxed)
            < ((self.reader_counter().load(Ordering::Relaxed)) + self.work_buf_len)
    }

    fn write(&mut self, src: &[u8]) -> usize {
        let reader_counter = self.reader_counter().load(Ordering::SeqCst);
        let writer_counter = self.writer_counter().load(Ordering::SeqCst);

        let mut to_write = reader_counter + self.work_buf_len - writer_counter;

        if to_write > src.len() {
            to_write = src.len();
        }

        if to_write == 0 {
            return 0;
        }

        let writer_offset = writer_counter & (self.work_buf_len - 1);
        if (writer_offset + to_write) <= self.work_buf_len {
            self.work_buf[writer_offset..(writer_offset + to_write)]
                .copy_from_slice(&src[0..to_write]);
            self.writer_counter().fetch_add(to_write, Ordering::SeqCst);
            return to_write;
        }

        let first_write = self.work_buf_len - writer_offset;
        self.work_buf[writer_offset..self.work_buf_len].copy_from_slice(&src[0..first_write]);

        let second_write = to_write - first_write;
        self.work_buf[0..second_write].copy_from_slice(&src[first_write..to_write]);

        self.writer_counter().fetch_add(to_write, Ordering::SeqCst);
        to_write
    }

    /// Copy up to `dst.len()` unread bytes into `dst` without consuming them.
    fn peek(&self, dst: &mut [u8]) -> usize {
        let writer_counter = self.writer_counter().load(Ordering::SeqCst);
        let reader_counter = self.reader_counter().load(Ordering::SeqCst);

        let to_read = (writer_counter - reader_counter).min(dst.len());
        let reader_offset = reader_counter & (self.work_buf_len - 1);
        let first_read = to_read.min(self.work_buf_len - reader_offset);
        dst[..first_read]
            .copy_from_slice(&self.work_buf[reader_offset..(reader_offset + first_read)]);
        dst[first_read..to_read].copy_from_slice(&self.work_buf[..(to_read - first_read)]);
        to_read
    }

    fn read(&mut self, dst: &mut [u8]) -> usize {
        let to_read = self.peek(dst);
        if to_read > 0 {
            self.reader_counter().fetch_add(to_read, Ordering::SeqCst);
        }
        to_read
    }

    /// Deliver buffered bytes before reporting a peer error. A failed wake
    /// belongs to a later read, once the reader has drained the ring.
    fn read_available(&mut self, dst: &mut [u8]) -> Option<usize> {
        let read = self.read(dst);
        if read == 0 {
            return self.read_after_close(dst);
        }
        if self.error_code == moto_rt::E_OK
            && let Err(err) = SysCpu::wake(self.ipc_handle)
        {
            self.error_code = err;
        }
        Some(read)
    }

    // Assuming the reader is gone, restore the unread bytes.
    fn unwrite(&mut self) -> usize {
        let writer_counter = self.writer_counter().load(Ordering::SeqCst);
        let reader_counter = self.reader_counter().load(Ordering::SeqCst);

        if writer_counter == reader_counter {
            return 0;
        }

        self.writer_counter()
            .store(reader_counter, Ordering::SeqCst);

        writer_counter - reader_counter
    }

    // Assuming the reader is gone, recover and retract its unread bytes.
    fn take_unread(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let writer_counter = self.writer_counter().load(Ordering::SeqCst);
        let reader_counter = self.reader_counter().load(Ordering::SeqCst);
        let unread = writer_counter
            .checked_sub(reader_counter)
            .filter(|unread| *unread <= self.work_buf_len)
            .ok_or(moto_rt::E_INVALID_ARGUMENT)?;

        let mut result = vec![0; unread];
        let reader_offset = reader_counter & (self.work_buf_len - 1);
        let first = unread.min(self.work_buf_len - reader_offset);
        result[..first].copy_from_slice(&self.work_buf[reader_offset..reader_offset + first]);
        result[first..].copy_from_slice(&self.work_buf[..unread - first]);
        self.writer_counter()
            .store(reader_counter, Ordering::SeqCst);
        Ok(result)
    }
}

const CTRL_C_HANDLER: u64 = 1;
const CTRL_C_FORWARD: u64 = 2;
const CTRL_C_FIELD_BITS: u32 = 31;
const CTRL_C_FIELD_MASK: u64 = (1 << CTRL_C_FIELD_BITS) - 1;
const CTRL_C_GENERATION_SHIFT: u32 = 2;
const CTRL_C_COUNT_SHIFT: u32 = CTRL_C_GENERATION_SHIFT + CTRL_C_FIELD_BITS;
const CTRL_C_GENERATION_MASK: u64 = CTRL_C_FIELD_MASK << CTRL_C_GENERATION_SHIFT;
const CTRL_C_COUNT_MASK: u64 = CTRL_C_FIELD_MASK << CTRL_C_COUNT_SHIFT;

const _: () = assert!(PipeBuffer::CTRL_C_STATE_OFFSET == 40);
const _: () = assert!(PipeBuffer::CTRL_C_HANDLER_RAISED_OFFSET == 48);
const _: () = assert!(PipeBuffer::CTRL_C_HANDLER_RAISED_OFFSET + 8 <= PipeBuffer::DATA_OFFSET);
const _: () = assert!(CTRL_C_HANDLER | CTRL_C_FORWARD == 3);
const _: () = assert!(CTRL_C_GENERATION_MASK & CTRL_C_COUNT_MASK == 0);
const _: () = assert!(
    CTRL_C_HANDLER | CTRL_C_FORWARD | CTRL_C_GENERATION_MASK | CTRL_C_COUNT_MASK == u64::MAX
);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CtrlCForwardRoute {
    generation: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CtrlCAction {
    Default,
    Handler(u64),
    Forward(CtrlCForwardRoute, u32),
    Dropped,
}

#[derive(Clone, Copy)]
struct CtrlCHeader {
    buf_addr: usize,
}

impl CtrlCHeader {
    fn scan(self, buf: &[u8], mut raised: impl FnMut(CtrlCAction)) -> Option<usize> {
        let last = buf.iter().rposition(|byte| *byte == 0x03)?;
        for _ in buf[..=last].iter().filter(|byte| **byte == 0x03) {
            raised(self.raise());
        }
        Some(last + 1)
    }

    fn state(&self) -> &AtomicU64 {
        PipeBuffer::ctrl_c_state_at(self.buf_addr)
    }

    fn handler_raised(&self) -> &AtomicU64 {
        PipeBuffer::ctrl_c_handler_raised_at(self.buf_addr)
    }

    fn register_handler(&self) -> Result<u64, ErrorCode> {
        let baseline = self.handler_raised().load(Ordering::SeqCst);
        let mut state = self.state().load(Ordering::SeqCst);
        loop {
            if state & CTRL_C_HANDLER != 0 {
                return Err(moto_rt::E_ALREADY_IN_USE);
            }
            match self.state().compare_exchange(
                state,
                state | CTRL_C_HANDLER,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Ok(baseline),
                Err(current) => state = current,
            }
        }
    }

    fn install_forward(&self) -> CtrlCForwardRoute {
        let mut state = self.state().load(Ordering::SeqCst);
        loop {
            assert_eq!(state & CTRL_C_FORWARD, 0, "Ctrl+C route already installed");
            let generation = ((state & CTRL_C_GENERATION_MASK) >> CTRL_C_GENERATION_SHIFT)
                .checked_add(1)
                .filter(|value| *value <= CTRL_C_FIELD_MASK)
                .expect("Ctrl+C route generation exhausted");
            let new_state =
                (state & CTRL_C_HANDLER) | CTRL_C_FORWARD | (generation << CTRL_C_GENERATION_SHIFT);
            match self.state().compare_exchange(
                state,
                new_state,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return CtrlCForwardRoute {
                        generation: generation as u32,
                    };
                }
                Err(current) => state = current,
            }
        }
    }

    fn clear_forward(&self, route: CtrlCForwardRoute) -> bool {
        self.clear_forward_from(route, self.state().load(Ordering::SeqCst))
    }

    fn clear_forward_from(&self, route: CtrlCForwardRoute, mut state: u64) -> bool {
        loop {
            if state & CTRL_C_FORWARD == 0 || self.generation(state) != route.generation {
                return false;
            }
            match self.state().compare_exchange(
                state,
                state & !CTRL_C_FORWARD,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(current) => state = current,
            }
        }
    }

    fn raise(&self) -> CtrlCAction {
        self.raise_from(self.state().load(Ordering::SeqCst))
    }

    fn raise_from(&self, mut state: u64) -> CtrlCAction {
        loop {
            if state & CTRL_C_FORWARD == 0 {
                if state & CTRL_C_HANDLER == 0 {
                    return CtrlCAction::Default;
                }
                let sequence = self
                    .handler_raised()
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                        value.checked_add(1)
                    })
                    .expect("Ctrl+C handler sequence exhausted")
                    + 1;
                return CtrlCAction::Handler(sequence);
            }

            let generation = self.generation(state);
            let count = (state & CTRL_C_COUNT_MASK) >> CTRL_C_COUNT_SHIFT;
            let next = count
                .checked_add(1)
                .filter(|value| *value <= CTRL_C_FIELD_MASK)
                .expect("Ctrl+C forward-event count exhausted");
            let new_state = (state & !CTRL_C_COUNT_MASK) | (next << CTRL_C_COUNT_SHIFT);
            match self.state().compare_exchange(
                state,
                new_state,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return CtrlCAction::Forward(CtrlCForwardRoute { generation }, next as u32);
                }
                Err(current)
                    if current & CTRL_C_FORWARD != 0 && self.generation(current) == generation =>
                {
                    state = current;
                }
                Err(_) => return CtrlCAction::Dropped,
            }
        }
    }

    fn generation(&self, state: u64) -> u32 {
        ((state & CTRL_C_GENERATION_MASK) >> CTRL_C_GENERATION_SHIFT) as u32
    }

    fn forward_count(&self, route: CtrlCForwardRoute) -> Option<u32> {
        let state = self.state().load(Ordering::SeqCst);
        (state & CTRL_C_FORWARD != 0 && self.generation(state) == route.generation)
            .then_some(((state & CTRL_C_COUNT_MASK) >> CTRL_C_COUNT_SHIFT) as u32)
    }
}

/// A pipe's head and tail, read without the buffer lock.
///
/// Readiness is a comparison of two atomics on the shared page and needs no
/// exclusion, while a blocking read holds the buffer lock across a kernel
/// wait — so asking through the lock would spin a CPU for as long as the
/// reader sleeps. A poller asks here instead.
#[derive(Clone, Copy)]
struct Counters {
    buf_addr: usize,
    work_buf_len: usize,
}

impl Counters {
    fn can_read(&self) -> bool {
        PipeBuffer::reader_counter_at(self.buf_addr).load(Ordering::Relaxed)
            < PipeBuffer::writer_counter_at(self.buf_addr).load(Ordering::Relaxed)
            || self.writer_closed()
    }

    fn can_write(&self) -> bool {
        PipeBuffer::writer_counter_at(self.buf_addr).load(Ordering::Relaxed)
            < PipeBuffer::reader_counter_at(self.buf_addr).load(Ordering::Relaxed)
                + self.work_buf_len
    }

    fn reader_total(&self) -> usize {
        PipeBuffer::reader_counter_at(self.buf_addr).load(Ordering::Acquire)
    }

    fn close_writer(&self) {
        PipeBuffer::writer_closed_at(self.buf_addr).store(1, Ordering::Release);
    }

    fn writer_closed(&self) -> bool {
        PipeBuffer::writer_closed_at(self.buf_addr).load(Ordering::Acquire) != 0
    }

    fn close_reader(&self) {
        PipeBuffer::reader_closing_at(self.buf_addr).store(1, Ordering::SeqCst);
    }
}

pub struct StdioPipe {
    buffer: Option<SpinLock<PipeBuffer>>,
    counters: Option<Counters>,
    is_reader: bool,
    handle: SysHandle,
}

impl StdioPipe {
    pub const fn new_empty(is_reader: bool) -> Self {
        Self {
            buffer: None,
            counters: None,
            is_reader,
            handle: SysHandle::NONE,
        }
    }

    pub fn is_reader(&self) -> bool {
        self.is_reader
    }

    pub fn can_read(&self) -> bool {
        self.is_reader && self.counters.is_none_or(|counters| counters.can_read())
    }

    pub fn can_write(&self) -> bool {
        !self.is_reader && self.counters.is_none_or(|counters| counters.can_write())
    }

    pub fn is_err(&self) -> bool {
        let Some(buffer) = self.buffer.as_ref() else {
            return false;
        };

        buffer.lock().error_code != moto_rt::E_OK
    }

    /// Construct a reader pipe.
    ///
    /// # Safety
    ///
    /// pipe_data must be properly set up.
    pub unsafe fn new_reader(pipe_data: RawPipeData) -> Self {
        Self {
            buffer: Some(SpinLock::new(unsafe {
                PipeBuffer::new(
                    pipe_data.buf_addr,
                    pipe_data.buf_size,
                    SysHandle::from_u64(pipe_data.ipc_handle),
                )
            })),
            counters: Some(Counters {
                buf_addr: pipe_data.buf_addr,
                work_buf_len: pipe_data.buf_size >> 1,
            }),
            is_reader: true,
            handle: SysHandle::from_u64(pipe_data.ipc_handle),
        }
    }

    /// Construct a writer pipe.
    ///
    /// # Safety
    ///
    /// pipe_data must be properly set up.
    pub unsafe fn new_writer(pipe_data: RawPipeData) -> Self {
        Self {
            buffer: Some(SpinLock::new(unsafe {
                PipeBuffer::new(
                    pipe_data.buf_addr,
                    pipe_data.buf_size,
                    SysHandle::from_u64(pipe_data.ipc_handle),
                )
            })),
            counters: Some(Counters {
                buf_addr: pipe_data.buf_addr,
                work_buf_len: pipe_data.buf_size >> 1,
            }),
            is_reader: false,
            handle: SysHandle::from_u64(pipe_data.ipc_handle),
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        if !self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return Ok(0);
        };
        let mut buffer = buffer.lock();
        buffer.assert_invariants();
        if buf.is_empty() {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        loop {
            if let Some(read) = buffer.read_available(buf) {
                return Ok(read);
            }
            if buffer.error_code != moto_rt::E_OK {
                return Err(buffer.error_code);
            }
            if let Err(err) = SysCpu::wait(&mut [self.handle], self.handle, SysHandle::NONE, None) {
                buffer.error_code = err;
            }
        }
    }

    pub fn nonblocking_read(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        if !self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return Ok(0);
        };

        let mut buffer = buffer.lock();

        if let Some(read) = buffer.read_available(buf) {
            return Ok(read);
        }
        if buffer.error_code != moto_rt::E_OK {
            return Err(buffer.error_code);
        }
        Err(moto_rt::E_NOT_READY)
    }

    /// What [`Self::nonblocking_read`] would return, without consuming it: the
    /// reader counter stays where it is and the writer is not woken.
    pub fn nonblocking_peek(&self, buf: &mut [u8]) -> Result<usize, ErrorCode> {
        if !self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return Ok(0);
        };

        let buffer = buffer.lock();
        let sz = buffer.peek(buf);
        if sz > 0 {
            return Ok(sz);
        }
        // The writer publishes its last bytes before it closes: look again.
        if buffer.writer_closed() {
            return Ok(buffer.peek(buf));
        }
        if buffer.error_code != moto_rt::E_OK {
            return Err(buffer.error_code);
        }
        Err(moto_rt::E_NOT_READY)
    }

    pub fn flush_nonblocking(&self) -> Result<(), ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let Some(buffer_ref) = self.buffer.as_ref() else {
            return Ok(());
        };

        let mut buffer = buffer_ref.lock();

        if !buffer.can_read() {
            return Ok(());
        }
        if buffer.error_code == moto_rt::E_OK
            && let Err(err) = SysCpu::wake(self.handle)
        {
            buffer.error_code = err;
        }
        if !buffer.can_read() {
            return Ok(());
        }
        if buffer.error_code != moto_rt::E_OK {
            return Err(buffer.write_error(buffer.error_code));
        }
        Err(moto_rt::E_NOT_READY)
    }

    pub fn flush(&self) -> Result<(), ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let Some(buffer_ref) = self.buffer.as_ref() else {
            return Ok(());
        };

        let mut buffer = buffer_ref.lock();

        while buffer.can_read() {
            // A departing reader may have drained the pipe before it closed.
            // Otherwise leave the unread tail available to the writer.
            if buffer.error_code != moto_rt::E_OK {
                return Err(buffer.write_error(buffer.error_code));
            }
            if let Err(err) = SysCpu::wait(
                &mut [buffer.ipc_handle],
                buffer.ipc_handle,
                SysHandle::NONE,
                None,
            ) {
                buffer.error_code = err;
            }
        }

        Ok(())
    }

    pub fn write(&self, buf: &[u8]) -> Result<usize, ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return Ok(buf.len());
        };
        let mut buffer = buffer.lock();
        let err = buffer.write_error(buffer.error_code);
        if err != moto_rt::E_OK {
            return Err(err);
        }
        buffer.assert_invariants();
        if buf.is_empty() {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let mut written = 0_usize;

        loop {
            while !buffer.can_write() {
                // Do not unwrite here: the reader is still draining, so bytes
                // already in the ring are still on their way to it, and
                // rewinding the write counter under a live reader would race
                // with the counter it is advancing.
                if buffer.reader_closing() {
                    if written > 0 {
                        return Ok(written);
                    }
                    return Err(moto_rt::E_NOT_CONNECTED);
                }
                if let Err(err) =
                    SysCpu::wait(&mut [self.handle], self.handle, SysHandle::NONE, None)
                {
                    return buffer.failed_write(err, written);
                }
            }

            let published = written;
            written += buffer.write(&buf[written..]);
            if buffer.reader_closing() {
                if published > 0 {
                    return Ok(published);
                }
                return Err(moto_rt::E_NOT_CONNECTED);
            }
            if written == buf.len() {
                if let Err(err) = SysCpu::wake(buffer.ipc_handle) {
                    return buffer.failed_write(err, written);
                }
                return Ok(written);
            }
        }
    }

    pub fn nonblocking_write(&self, buf: &[u8]) -> Result<usize, ErrorCode> {
        let (published, result) = self.nonblocking_write_progress(buf);
        result.map(|()| published)
    }

    /// Attempt a non-blocking write and report bytes published before an error.
    ///
    /// A relay reclaiming a departed reader's ring needs the count to separate
    /// the published bytes from the suffix that never entered the ring.
    pub fn nonblocking_write_progress(&self, buf: &[u8]) -> (usize, Result<(), ErrorCode>) {
        if self.is_reader {
            return (0, Err(moto_rt::E_INVALID_ARGUMENT));
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return (buf.len(), Ok(()));
        };

        let mut buffer = buffer.lock();
        let err = buffer.write_error(buffer.error_code);
        if err != moto_rt::E_OK {
            return (0, Err(err));
        }

        let published = buffer.write(buf);
        if published == 0 {
            return (0, Err(moto_rt::E_NOT_READY));
        }
        if buffer.reader_closing() {
            return (published, Err(moto_rt::E_NOT_CONNECTED));
        }

        if let Err(e) = SysCpu::wake(self.handle) {
            // Cache the error.
            buffer.error_code = e;
            return (published, Err(buffer.write_error(e)));
        }

        (published, Ok(()))
    }

    pub fn handle(&self) -> SysHandle {
        self.handle
    }

    fn ctrl_c_header(&self) -> Result<CtrlCHeader, ErrorCode> {
        self.counters
            .map(|counters| CtrlCHeader {
                buf_addr: counters.buf_addr,
            })
            .ok_or(moto_rt::E_INVALID_ARGUMENT)
    }

    pub fn ctrl_c_register_handler(&self) -> Result<u64, ErrorCode> {
        self.ctrl_c_header()?.register_handler()
    }

    pub fn ctrl_c_handler_sequence(&self) -> Result<u64, ErrorCode> {
        Ok(self
            .ctrl_c_header()?
            .handler_raised()
            .load(Ordering::SeqCst))
    }

    pub fn ctrl_c_install_forward(&self) -> Result<CtrlCForwardRoute, ErrorCode> {
        Ok(self.ctrl_c_header()?.install_forward())
    }

    pub fn ctrl_c_clear_forward(&self, route: CtrlCForwardRoute) -> Result<bool, ErrorCode> {
        Ok(self.ctrl_c_header()?.clear_forward(route))
    }

    pub fn ctrl_c_raise(&self) -> Result<CtrlCAction, ErrorCode> {
        Ok(self.ctrl_c_header()?.raise())
    }

    /// Classify every Ctrl+C through the last one in `buf`.
    ///
    /// Returns the prefix consumed by the control events, or `None` when the
    /// batch is ordinary data. The caller owns delivery of each action and the
    /// ordinary write of the unconsumed tail.
    pub fn ctrl_c_scan(
        &self,
        buf: &[u8],
        raised: impl FnMut(CtrlCAction),
    ) -> Result<Option<usize>, ErrorCode> {
        if !buf.contains(&0x03) {
            return Ok(None);
        }
        Ok(self.ctrl_c_header()?.scan(buf, raised))
    }

    pub fn ctrl_c_forward_count(&self, route: CtrlCForwardRoute) -> Result<Option<u32>, ErrorCode> {
        Ok(self.ctrl_c_header()?.forward_count(route))
    }

    pub fn total_read(&self) -> usize {
        if !self.is_reader {
            return 0;
        }

        if let Some(buffer) = self.buffer.as_ref() {
            buffer.lock().reader_counter().load(Ordering::Relaxed)
        } else {
            0
        }
    }

    pub fn total_written(&self) -> usize {
        if self.is_reader {
            return 0;
        }
        if let Some(buffer) = self.buffer.as_ref() {
            buffer.lock().writer_counter().load(Ordering::Relaxed)
        } else {
            0
        }
    }

    /// Snapshot the number of bytes published by this reader's peer.
    pub fn peer_bytes_written(&self) -> usize {
        debug_assert!(self.is_reader);
        self.counters.map_or(0, |counters| {
            PipeBuffer::writer_counter_at(counters.buf_addr).load(Ordering::Acquire)
        })
    }

    /// Return how many bytes the peer has consumed from this writer.
    pub fn peer_bytes_read(&self) -> Result<usize, ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        self.counters
            .map(|counters| counters.reader_total())
            .ok_or(moto_rt::E_INVALID_ARGUMENT)
    }

    /// Recover bytes that a departed reader left in this writer's ring.
    pub fn take_unread(&self) -> Result<Vec<u8>, ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let Some(buffer) = self.buffer.as_ref() else {
            return Ok(Vec::new());
        };
        buffer.lock().take_unread()
    }

    /// Stop the peer adding bytes, without giving up the ones already in the
    /// ring. A reader draining before it disappears -- a file relay flushing at
    /// process exit -- calls this first, so the drain that follows is bounded
    /// by the ring and cannot be extended by the writer.
    ///
    /// A writer already inside a publish is covered too. The flag and the ring
    /// counters are sequentially consistent, so if the writer's publish lands
    /// after the reader's last drain in that total order, the writer's recheck
    /// afterwards is guaranteed to observe this flag and disown those bytes.
    /// The reader may still have taken them, so the writer can under-report,
    /// never over-report: bytes it was told went through are never dropped.
    pub fn close_reader(&self) -> Result<(), ErrorCode> {
        if !self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let counters = self.counters.ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        counters.close_reader();
        // Wake a writer blocked on a full ring so it observes the bit instead
        // of waiting for space that is about to stop mattering.
        let _ = SysCpu::wake(self.handle);
        Ok(())
    }

    /// Mark a writer-side close as EOF rather than an unexpected peer loss.
    pub fn close_writer(&self) -> Result<(), ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let counters = self.counters.ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        counters.close_writer();
        // The bit is authoritative. A wake failure only means the reader is
        // already gone; dropping this endpoint will wake a live reader too.
        let _ = SysCpu::wake(self.handle);
        Ok(())
    }
}

#[repr(C)]
pub struct RawPipeData {
    pub buf_addr: usize,
    pub buf_size: usize,
    pub ipc_handle: u64,
}

impl RawPipeData {
    /// Release self (memory, handle).
    ///
    /// # Safety
    ///
    /// self must be properly initialized.
    pub unsafe fn release(self, owner_process: SysHandle) {
        moto_sys::SysObj::put_remote(owner_process, SysHandle::from_u64(self.ipc_handle)).unwrap();

        moto_sys::SysMem::unmap(owner_process, 0, u64::MAX, self.buf_addr as u64).unwrap();
    }

    pub fn unsafe_copy(&self) -> Self {
        Self {
            buf_addr: self.buf_addr,
            buf_size: self.buf_size,
            ipc_handle: self.ipc_handle,
        }
    }
}

// Make a simplex pipe. One of the handles must be SysHandle::Self.
pub fn make_pair(
    process_1: SysHandle,
    process_2: SysHandle,
) -> Result<(RawPipeData, RawPipeData), ErrorCode> {
    make_pair_with_page_count(process_1, process_2, 1)
}

/// Make a simplex pipe backed by `page_count` shared small pages.
///
/// The ring occupies half the mapping, so `page_count` must be a power of two
/// to preserve the ring's power-of-two indexing.
pub fn make_pair_with_page_count(
    process_1: SysHandle,
    process_2: SysHandle,
    page_count: u64,
) -> Result<(RawPipeData, RawPipeData), ErrorCode> {
    use moto_sys::syscalls::*;

    if page_count == 0 || !page_count.is_power_of_two() {
        return Err(moto_rt::E_INVALID_ARGUMENT);
    }
    let buf_size = sys_mem::PAGE_SIZE_SMALL
        .checked_mul(page_count)
        .ok_or(moto_rt::E_INVALID_ARGUMENT)?;

    let remote_process = if process_1 == SysHandle::SELF {
        process_2
    } else {
        process_1
    };
    let flags = SysMem::F_SHARE_SELF | SysMem::F_READABLE | SysMem::F_WRITABLE;
    let (remote, local) = SysMem::map2(
        remote_process,
        flags,
        u64::MAX,
        u64::MAX,
        sys_mem::PAGE_SIZE_SMALL,
        page_count,
    )?;

    let (h1, h2) = SysObj::create_ipc_pair(process_1, process_2, 0).inspect_err(|_| {
        SysMem::unmap(SysHandle::SELF, 0, u64::MAX, local).unwrap();
        // Pair creation can wait for memory. The remote process may have
        // exited and unmapped its end while the caller was waiting.
        if let Err(err) = SysMem::unmap(remote_process, 0, u64::MAX, remote) {
            assert!(remote_process != SysHandle::SELF && err == moto_rt::E_INVALID_ARGUMENT);
        }
    })?;

    if process_1 == SysHandle::SELF {
        Ok((
            RawPipeData {
                buf_addr: local as usize,
                buf_size: buf_size as usize,
                ipc_handle: h1.as_u64(),
            },
            RawPipeData {
                buf_addr: remote as usize,
                buf_size: buf_size as usize,
                ipc_handle: h2.as_u64(),
            },
        ))
    } else {
        Ok((
            RawPipeData {
                buf_addr: remote as usize,
                buf_size: buf_size as usize,
                ipc_handle: h1.as_u64(),
            },
            RawPipeData {
                buf_addr: local as usize,
                buf_size: buf_size as usize,
                ipc_handle: h2.as_u64(),
            },
        ))
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::boxed::Box;
    use core::mem::ManuallyDrop;

    #[repr(C, align(64))]
    struct TestMapping([u8; 4096]);

    fn test_buffer() -> (Box<TestMapping>, ManuallyDrop<PipeBuffer>) {
        let mapping = Box::new(TestMapping([0; 4096]));
        let buffer = unsafe {
            PipeBuffer::new(
                mapping.0.as_ptr() as usize,
                mapping.0.len(),
                SysHandle::NONE,
            )
        };
        (mapping, ManuallyDrop::new(buffer))
    }

    fn ctrl_c_header(mapping: &TestMapping) -> CtrlCHeader {
        CtrlCHeader {
            buf_addr: mapping.0.as_ptr() as usize,
        }
    }

    #[test]
    fn writes_classify_a_cached_peer_error_using_the_close_flag() {
        for (closing, expected) in [
            (true, moto_rt::E_NOT_CONNECTED),
            (false, moto_rt::E_BAD_HANDLE),
        ] {
            let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
            let reader = unsafe { StdioPipe::new_reader(rx) };
            let writer = unsafe { StdioPipe::new_writer(tx) };
            assert_eq!(writer.write(b"a"), Ok(1));
            if closing {
                reader.close_reader().unwrap();
            }
            drop(reader);
            // Flushing the outstanding byte observes and caches the failed wake.
            assert_eq!(writer.flush_nonblocking(), Err(expected));
            assert_eq!(writer.write(b"b"), Err(expected));
            assert_eq!(writer.nonblocking_write_progress(b"c"), (0, Err(expected)));
            assert_eq!(writer.total_written(), 1);
        }
    }

    #[test]
    fn flush_reports_reader_loss_and_preserves_the_unread_tail() {
        for (closing, expected) in [
            (false, moto_rt::E_BAD_HANDLE),
            (true, moto_rt::E_NOT_CONNECTED),
        ] {
            let (rx, tx) = make_pair(SysHandle::SELF, SysHandle::SELF).unwrap();
            let reader = unsafe { StdioPipe::new_reader(rx) };
            let writer = unsafe { StdioPipe::new_writer(tx) };
            assert_eq!(writer.write(b"abcd"), Ok(4));
            assert_eq!(reader.nonblocking_read(&mut [0; 2]), Ok(2));
            if closing {
                reader.close_reader().unwrap();
            }
            drop(reader);
            assert_eq!(writer.flush(), Err(expected));
            assert_eq!(writer.flush_nonblocking(), Err(expected));
            assert_eq!(writer.take_unread().unwrap(), b"cd");
            assert_eq!(writer.flush(), Ok(()));
            assert_eq!(writer.flush_nonblocking(), Ok(()));
        }
    }

    #[test]
    fn failed_write_reports_only_the_prefix_taken_by_the_reader() {
        for consumed in [0, 2, 4] {
            let (mapping, mut buffer) = test_buffer();
            assert_eq!(buffer.write(b"abcd"), 4);
            assert_eq!(buffer.read(&mut [0; 4][..consumed]), consumed);
            PipeBuffer::reader_closing_at(mapping.0.as_ptr() as usize).store(1, Ordering::SeqCst);
            let expected = if consumed == 0 {
                Err(moto_rt::E_NOT_CONNECTED)
            } else {
                Ok(consumed)
            };
            assert_eq!(buffer.failed_write(moto_rt::E_BAD_HANDLE, 4), expected);
            assert!(!buffer.can_read());
        }
    }

    #[test]
    fn ctrl_c_default_and_handler_classification() {
        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);
        assert_eq!(header.raise(), CtrlCAction::Default);

        assert_eq!(header.register_handler(), Ok(0));
        assert_eq!(header.register_handler(), Err(moto_rt::E_ALREADY_IN_USE));
        assert_eq!(header.raise(), CtrlCAction::Handler(1));
        assert_eq!(header.raise(), CtrlCAction::Handler(2));
        assert_eq!(header.handler_raised().load(Ordering::SeqCst), 2);
    }

    #[test]
    fn ctrl_c_handler_publication_does_not_lose_a_post_registration_event() {
        use std::sync::{Arc, Barrier};

        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);
        let barrier = Arc::new(Barrier::new(2));
        let (baseline, action) = std::thread::scope(|scope| {
            let register_barrier = barrier.clone();
            let register = scope.spawn(move || {
                register_barrier.wait();
                header.register_handler().unwrap()
            });
            let raise_barrier = barrier.clone();
            let raise = scope.spawn(move || {
                raise_barrier.wait();
                header.raise()
            });
            (register.join().unwrap(), raise.join().unwrap())
        });

        assert_eq!(baseline, 0);
        assert!(matches!(
            action,
            CtrlCAction::Default | CtrlCAction::Handler(1)
        ));
        if action == CtrlCAction::Handler(1) {
            assert!(header.handler_raised().load(Ordering::SeqCst) > baseline);
        }
    }

    #[test]
    fn ctrl_c_forward_counts_are_generation_scoped() {
        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);
        let first = header.install_forward();
        assert_eq!(header.raise(), CtrlCAction::Forward(first, 1));
        assert_eq!(header.raise(), CtrlCAction::Forward(first, 2));
        assert_eq!(header.forward_count(first), Some(2));

        assert_eq!(header.register_handler(), Ok(0));
        assert_eq!(header.raise(), CtrlCAction::Forward(first, 3));
        assert_eq!(header.handler_raised().load(Ordering::SeqCst), 0);
        assert!(header.clear_forward(first));
        assert_eq!(header.raise(), CtrlCAction::Handler(1));
    }

    #[test]
    fn ctrl_c_handler_survives_forward_route_teardown() {
        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);
        let route = header.install_forward();
        let before_handler = header.state().load(Ordering::SeqCst);

        assert_eq!(header.register_handler(), Ok(0));
        assert!(header.clear_forward_from(route, before_handler));
        assert_eq!(header.raise(), CtrlCAction::Handler(1));
    }

    #[test]
    fn ctrl_c_route_boundary_drops_only_stale_writer_snapshots() {
        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);

        let first = header.install_forward();
        let before_teardown = header.state().load(Ordering::SeqCst);
        assert_eq!(
            header.raise_from(before_teardown),
            CtrlCAction::Forward(first, 1)
        );
        assert!(header.clear_forward(first));
        assert_eq!(header.raise_from(before_teardown), CtrlCAction::Dropped);

        let second = header.install_forward();
        assert_ne!(first, second);
        assert_eq!(header.raise_from(before_teardown), CtrlCAction::Dropped);
        assert_eq!(header.forward_count(second), Some(0));
    }

    #[test]
    fn ctrl_c_scan_discards_through_the_last_event() {
        let (mapping, _buffer) = test_buffer();
        let header = ctrl_c_header(&mapping);
        let batch = b"old\x03middle\x03tail";
        let mut actions = Vec::new();

        let consumed = header.scan(batch, |action| actions.push(action)).unwrap();

        assert_eq!(actions, [CtrlCAction::Default, CtrlCAction::Default]);
        assert_eq!(&batch[consumed..], b"tail");
    }

    #[test]
    fn ctrl_c_scan_does_not_need_ring_space() {
        let (mapping, mut buffer) = test_buffer();
        let full = vec![0; buffer.work_buf_len];
        assert_eq!(buffer.write(&full), full.len());
        assert!(!buffer.can_write());

        let mut action = None;
        assert_eq!(
            ctrl_c_header(&mapping).scan(b"\x03", |raised| action = Some(raised)),
            Some(1)
        );
        assert_eq!(action, Some(CtrlCAction::Default));
        assert!(!buffer.can_write());
    }

    #[test]
    fn an_unscanned_pipe_keeps_ctrl_c_as_data() {
        let (_mapping, mut buffer) = test_buffer();
        assert_eq!(buffer.write(b"a\x03b"), 3);
        let mut read = [0; 3];
        assert_eq!(buffer.read(&mut read), 3);
        assert_eq!(&read, b"a\x03b");
    }

    #[test]
    fn take_unread_returns_only_the_unread_tail() {
        let (_mapping, mut buffer) = test_buffer();
        assert_eq!(buffer.write(b"abcdef"), 6);
        let mut prefix = [0; 2];
        assert_eq!(buffer.read(&mut prefix), 2);
        assert_eq!(&prefix, b"ab");

        assert_eq!(buffer.take_unread().unwrap(), b"cdef");
        assert_eq!(
            buffer.reader_counter().load(Ordering::SeqCst),
            buffer.writer_counter().load(Ordering::SeqCst)
        );
    }

    #[test]
    fn take_unread_rejects_corrupt_counters() {
        let (_mapping, mut buffer) = test_buffer();
        buffer.reader_counter().store(2, Ordering::SeqCst);
        buffer.writer_counter().store(1, Ordering::SeqCst);
        assert_eq!(buffer.take_unread(), Err(moto_rt::E_INVALID_ARGUMENT));

        buffer.reader_counter().store(0, Ordering::SeqCst);
        buffer
            .writer_counter()
            .store(buffer.work_buf_len + 1, Ordering::SeqCst);
        assert_eq!(buffer.take_unread(), Err(moto_rt::E_INVALID_ARGUMENT));
    }

    #[test]
    fn peek_leaves_the_bytes_for_read() {
        let (_mapping, mut buffer) = test_buffer();
        assert_eq!(buffer.write(b"abcdef"), 6);

        let mut peeked = [0; 8];
        assert_eq!(buffer.peek(&mut peeked), 6);
        assert_eq!(&peeked[..6], b"abcdef");
        assert_eq!(buffer.reader_counter().load(Ordering::SeqCst), 0);
        let mut short = [0; 2];
        assert_eq!(buffer.peek(&mut short), 2);
        assert_eq!(&short, b"ab");

        let mut read = [0; 8];
        assert_eq!(buffer.read(&mut read), 6);
        assert_eq!(&read[..6], b"abcdef");
        assert_eq!(buffer.peek(&mut peeked), 0);
    }

    #[test]
    fn peek_copies_across_the_ring_wrap() {
        let (_mapping, mut buffer) = test_buffer();
        let filler = vec![0; buffer.work_buf_len - 3];
        assert_eq!(buffer.write(&filler), filler.len());
        let mut drained = vec![0; filler.len()];
        assert_eq!(buffer.read(&mut drained), filler.len());
        assert_eq!(buffer.write(b"wrapped"), 7);

        let mut peeked = [0; 7];
        assert_eq!(buffer.peek(&mut peeked), 7);
        assert_eq!(&peeked, b"wrapped");
        let mut read = [0; 7];
        assert_eq!(buffer.read(&mut read), 7);
        assert_eq!(&read, b"wrapped");
    }

    /// A reader endpoint over a test mapping. Never dropped: its `Drop` would
    /// release the (absent) IPC handle and mapping through syscalls.
    fn test_reader() -> (Box<TestMapping>, ManuallyDrop<StdioPipe>) {
        let mapping = Box::new(TestMapping([0; 4096]));
        let pipe = unsafe {
            StdioPipe::new_reader(RawPipeData {
                buf_addr: mapping.0.as_ptr() as usize,
                buf_size: mapping.0.len(),
                ipc_handle: SysHandle::NONE.as_u64(),
            })
        };
        (mapping, ManuallyDrop::new(pipe))
    }

    #[test]
    fn nonblocking_peek_never_consumes() {
        let (_mapping, pipe) = test_reader();
        let buffer = pipe.buffer.as_ref().unwrap();
        let mut peeked = [0; 8];
        assert_eq!(
            pipe.nonblocking_peek(&mut peeked),
            Err(moto_rt::E_NOT_READY)
        );

        assert_eq!(buffer.lock().write(b"abc"), 3);
        assert_eq!(pipe.nonblocking_peek(&mut peeked), Ok(3));
        assert_eq!(pipe.nonblocking_peek(&mut peeked), Ok(3));
        assert_eq!(&peeked[..3], b"abc");
        assert_eq!(pipe.total_read(), 0);

        // A closed writer's bytes are still there, and EOF comes after them.
        pipe.counters.unwrap().close_writer();
        assert_eq!(pipe.nonblocking_peek(&mut peeked), Ok(3));
        let mut read = [0; 8];
        assert_eq!(buffer.lock().read(&mut read), 3);
        assert_eq!(pipe.nonblocking_peek(&mut peeked), Ok(0));
    }

    #[test]
    fn nonblocking_peek_reports_a_peer_error_only_once_drained() {
        let (_mapping, pipe) = test_reader();
        let buffer = pipe.buffer.as_ref().unwrap();
        assert_eq!(buffer.lock().write(b"left"), 4);
        buffer.lock().error_code = moto_rt::E_BAD_HANDLE;

        let mut peeked = [0; 8];
        assert_eq!(pipe.nonblocking_peek(&mut peeked), Ok(4));
        let mut read = [0; 8];
        assert_eq!(buffer.lock().read(&mut read), 4);
        assert_eq!(
            pipe.nonblocking_peek(&mut peeked),
            Err(moto_rt::E_BAD_HANDLE)
        );
    }

    #[test]
    fn nonblocking_peek_needs_a_reader() {
        let mut peeked = [0; 1];
        assert_eq!(
            StdioPipe::new_empty(false).nonblocking_peek(&mut peeked),
            Err(moto_rt::E_INVALID_ARGUMENT)
        );
        assert_eq!(
            StdioPipe::new_empty(true).nonblocking_peek(&mut peeked),
            Ok(0)
        );
    }

    #[test]
    fn close_rechecks_after_an_empty_read() {
        let (_mapping, mut buffer) = test_buffer();
        let counters = Counters {
            buf_addr: buffer.buf_addr,
            work_buf_len: buffer.work_buf_len,
        };
        let mut read = [0; 3];

        assert_eq!(buffer.read(&mut read), 0);
        assert_eq!(buffer.write(b"end"), 3);
        counters.close_writer();

        assert_eq!(buffer.read_after_close(&mut read), Some(3));
        assert_eq!(&read, b"end");
        assert_eq!(buffer.read_after_close(&mut read), Some(0));
    }
}
