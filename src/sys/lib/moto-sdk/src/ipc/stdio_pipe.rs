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
    is_reader: bool,
    local_counter: usize,
    peer_counter: usize,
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

    unsafe fn new(
        buf_addr: usize,
        buf_size: usize,
        ipc_handle: SysHandle,
        is_reader: bool,
    ) -> Self {
        assert!(buf_addr & (Self::CACHELINE_SIZE - 1) == 0); // Require cacheline alignment.
        assert!(buf_size & (Self::CACHELINE_SIZE - 1) == 0); // Require cacheline alignment.
        assert!((buf_size >> 1) + Self::DATA_OFFSET < buf_size);
        assert!(buf_size.is_power_of_two());

        let work_buf_len = buf_size >> 1;
        let version = Self::version_at(buf_addr).load(Ordering::Acquire);
        let reader_counter = Self::reader_counter_at(buf_addr).load(Ordering::SeqCst);
        let writer_counter = Self::writer_counter_at(buf_addr).load(Ordering::SeqCst);
        let valid = version == 0 && writer_counter.wrapping_sub(reader_counter) <= work_buf_len;
        let (local_counter, peer_counter, error_code) = if !valid {
            (0, 0, moto_rt::E_INVALID_DATA)
        } else if is_reader {
            (reader_counter, writer_counter, moto_rt::E_OK)
        } else {
            (writer_counter, reader_counter, moto_rt::E_OK)
        };

        PipeBuffer {
            buf_addr,
            work_buf_len,
            is_reader,
            local_counter,
            peer_counter,
            error_code,
            ipc_handle,
        }
    }

    fn data_ptr(&self) -> *const u8 {
        (self.buf_addr + Self::DATA_OFFSET) as *const u8
    }

    fn data_mut_ptr(&mut self) -> *mut u8 {
        (self.buf_addr + Self::DATA_OFFSET) as *mut u8
    }

    fn version_at(buf_addr: usize) -> &'static AtomicU64 {
        unsafe {
            let addr = buf_addr + Self::VERSION_OFFSET;
            (addr as *const AtomicU64).as_ref().unwrap_unchecked()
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
    fn read_after_close(&mut self, dst: &mut [u8]) -> Result<Option<usize>, ErrorCode> {
        if self.writer_closed() {
            Ok(Some(self.read(dst)?))
        } else {
            Ok(None)
        }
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
        let unwound = self.unwrite()?;
        let written = written.saturating_sub(unwound);
        if written == 0 {
            Err(self.write_error(err))
        } else {
            Ok(written)
        }
    }

    /// Validate the shared-page counters against our private shadow counters
    /// and ring capacity, returning `(reader_counter, writer_counter, buffered)`.
    ///
    /// Latches `E_INVALID_DATA` permanently if the peer corrupted either counter.
    fn snapshot_counters(&mut self) -> Result<(usize, usize, usize), ErrorCode> {
        if self.error_code == moto_rt::E_INVALID_DATA {
            return Err(moto_rt::E_INVALID_DATA);
        }

        let reader_counter = self.reader_counter().load(Ordering::SeqCst);
        let writer_counter = self.writer_counter().load(Ordering::SeqCst);
        let buffered = writer_counter.wrapping_sub(reader_counter);

        let valid = if self.is_reader {
            let prev_buffered = self.peer_counter.wrapping_sub(self.local_counter);
            reader_counter == self.local_counter
                && buffered >= prev_buffered
                && buffered <= self.work_buf_len
        } else {
            let prev_buffered = self.local_counter.wrapping_sub(self.peer_counter);
            writer_counter == self.local_counter && buffered <= prev_buffered
        };

        if !valid {
            self.error_code = moto_rt::E_INVALID_DATA;
            return Err(moto_rt::E_INVALID_DATA);
        }

        self.peer_counter = if self.is_reader {
            writer_counter
        } else {
            reader_counter
        };
        Ok((reader_counter, writer_counter, buffered))
    }

    fn update_local_counter(&mut self, expected: usize, next: usize) -> Result<(), ErrorCode> {
        let counter = if self.is_reader {
            self.reader_counter()
        } else {
            self.writer_counter()
        };
        if counter
            .compare_exchange(expected, next, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            self.error_code = moto_rt::E_INVALID_DATA;
            return Err(moto_rt::E_INVALID_DATA);
        }
        self.local_counter = next;
        Ok(())
    }

    fn has_unread(&mut self) -> Result<bool, ErrorCode> {
        Ok(self.snapshot_counters()?.2 > 0)
    }

    fn copy_from_ring(&self, reader_counter: usize, dst: &mut [u8]) {
        let len = dst.len();
        debug_assert!(len <= self.work_buf_len);
        let reader_offset = reader_counter & (self.work_buf_len - 1);
        let first = len.min(self.work_buf_len - reader_offset);
        let data = self.data_ptr();
        // Safety: `first <= work_buf_len - reader_offset`, `len - first <= reader_offset`
        // when `first < len`, and `dst` is private caller memory disjoint from the ring.
        unsafe {
            core::ptr::copy_nonoverlapping(data.add(reader_offset), dst.as_mut_ptr(), first);
            if first < len {
                core::ptr::copy_nonoverlapping(data, dst.as_mut_ptr().add(first), len - first);
            }
        }
    }

    fn write(&mut self, src: &[u8]) -> Result<usize, ErrorCode> {
        let (_, writer_counter, buffered) = self.snapshot_counters()?;
        let to_write = (self.work_buf_len - buffered).min(src.len());
        if to_write == 0 {
            return Ok(0);
        }

        let writer_offset = writer_counter & (self.work_buf_len - 1);
        let first_write = to_write.min(self.work_buf_len - writer_offset);
        let data = self.data_mut_ptr();
        // Safety: `first_write <= work_buf_len - writer_offset`,
        // `to_write - first_write <= writer_offset` when `first_write < to_write`,
        // and `src` is private caller memory disjoint from the ring.
        unsafe {
            core::ptr::copy_nonoverlapping(src.as_ptr(), data.add(writer_offset), first_write);
            if first_write < to_write {
                core::ptr::copy_nonoverlapping(
                    src.as_ptr().add(first_write),
                    data,
                    to_write - first_write,
                );
            }
        }

        self.update_local_counter(writer_counter, writer_counter.wrapping_add(to_write))?;
        Ok(to_write)
    }

    /// Copy up to `dst.len()` unread bytes into `dst` without consuming them.
    fn peek(&mut self, dst: &mut [u8]) -> Result<usize, ErrorCode> {
        let (reader_counter, _, buffered) = self.snapshot_counters()?;
        let to_read = buffered.min(dst.len());
        if to_read > 0 {
            self.copy_from_ring(reader_counter, &mut dst[..to_read]);
        }
        Ok(to_read)
    }

    fn read(&mut self, dst: &mut [u8]) -> Result<usize, ErrorCode> {
        let (reader_counter, _, buffered) = self.snapshot_counters()?;
        let to_read = buffered.min(dst.len());
        if to_read == 0 {
            return Ok(0);
        }
        self.copy_from_ring(reader_counter, &mut dst[..to_read]);

        self.update_local_counter(reader_counter, reader_counter.wrapping_add(to_read))?;
        Ok(to_read)
    }

    /// Deliver buffered bytes before reporting a peer error. A failed wake
    /// belongs to a later read, once the reader has drained the ring.
    fn read_available(&mut self, dst: &mut [u8]) -> Result<Option<usize>, ErrorCode> {
        let read = self.read(dst)?;
        if read == 0 {
            return self.read_after_close(dst);
        }
        if self.error_code == moto_rt::E_OK
            && let Err(err) = SysCpu::wake(self.ipc_handle)
        {
            self.error_code = err;
        }
        Ok(Some(read))
    }

    // Assuming the reader is gone, restore the unread bytes.
    fn unwrite(&mut self) -> Result<usize, ErrorCode> {
        let (reader_counter, writer_counter, buffered) = self.snapshot_counters()?;
        if buffered == 0 {
            return Ok(0);
        }

        self.update_local_counter(writer_counter, reader_counter)?;
        Ok(buffered)
    }

    // Assuming the reader is gone, recover and retract its unread bytes.
    fn take_unread(&mut self) -> Result<Vec<u8>, ErrorCode> {
        let (reader_counter, writer_counter, buffered) = self.snapshot_counters()?;
        let mut result = vec![0; buffered];
        if buffered > 0 {
            self.copy_from_ring(reader_counter, &mut result);
            self.update_local_counter(writer_counter, reader_counter)?;
        }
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
    fn scan(
        self,
        buf: &[u8],
        mut raised: impl FnMut(CtrlCAction),
    ) -> Result<Option<usize>, ErrorCode> {
        let Some(last) = buf.iter().rposition(|byte| *byte == 0x03) else {
            return Ok(None);
        };
        for _ in buf[..=last].iter().filter(|byte| **byte == 0x03) {
            raised(self.raise()?);
        }
        Ok(Some(last + 1))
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

    fn install_forward(&self) -> Result<CtrlCForwardRoute, ErrorCode> {
        let mut state = self.state().load(Ordering::SeqCst);
        loop {
            if state & CTRL_C_FORWARD != 0 {
                return Err(moto_rt::E_ALREADY_IN_USE);
            }
            let generation = ((state & CTRL_C_GENERATION_MASK) >> CTRL_C_GENERATION_SHIFT)
                .checked_add(1)
                .filter(|value| *value <= CTRL_C_FIELD_MASK)
                .ok_or(moto_rt::E_INVALID_DATA)?;
            let new_state =
                (state & CTRL_C_HANDLER) | CTRL_C_FORWARD | (generation << CTRL_C_GENERATION_SHIFT);
            match self.state().compare_exchange(
                state,
                new_state,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(CtrlCForwardRoute {
                        generation: generation as u32,
                    });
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

    fn raise(&self) -> Result<CtrlCAction, ErrorCode> {
        self.raise_from(self.state().load(Ordering::SeqCst))
    }

    fn raise_from(&self, mut state: u64) -> Result<CtrlCAction, ErrorCode> {
        loop {
            if state & CTRL_C_FORWARD == 0 {
                if state & CTRL_C_HANDLER == 0 {
                    return Ok(CtrlCAction::Default);
                }
                let sequence = self
                    .handler_raised()
                    .try_update(Ordering::SeqCst, Ordering::SeqCst, |value| {
                        value.checked_add(1)
                    })
                    .map_err(|_| moto_rt::E_INVALID_DATA)?
                    + 1;
                return Ok(CtrlCAction::Handler(sequence));
            }

            let generation = self.generation(state);
            let count = (state & CTRL_C_COUNT_MASK) >> CTRL_C_COUNT_SHIFT;
            let next = count
                .checked_add(1)
                .filter(|value| *value <= CTRL_C_FIELD_MASK)
                .ok_or(moto_rt::E_INVALID_DATA)?;
            let new_state = (state & !CTRL_C_COUNT_MASK) | (next << CTRL_C_COUNT_SHIFT);
            match self.state().compare_exchange(
                state,
                new_state,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Ok(CtrlCAction::Forward(
                        CtrlCForwardRoute { generation },
                        next as u32,
                    ));
                }
                Err(current)
                    if current & CTRL_C_FORWARD != 0 && self.generation(current) == generation =>
                {
                    state = current;
                }
                Err(_) => return Ok(CtrlCAction::Dropped),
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
        // Load reader before writer with Acquire so a live unread delta cannot
        // tear into a false negative; corrupt deltas stay non-zero and wake reads.
        let reader = PipeBuffer::reader_counter_at(self.buf_addr).load(Ordering::Acquire);
        let writer = PipeBuffer::writer_counter_at(self.buf_addr).load(Ordering::Acquire);
        writer != reader || self.writer_closed()
    }

    fn can_write(&self) -> bool {
        // Load writer before reader with Acquire so available space cannot tear
        // into a false-negative `== work_buf_len`; corrupt deltas wake writes.
        let writer = PipeBuffer::writer_counter_at(self.buf_addr).load(Ordering::Acquire);
        let reader = PipeBuffer::reader_counter_at(self.buf_addr).load(Ordering::Acquire);
        writer.wrapping_sub(reader) != self.work_buf_len
    }

    fn peer_bytes_written(&self) -> usize {
        let reader = PipeBuffer::reader_counter_at(self.buf_addr);
        let before = reader.load(Ordering::Acquire);
        let writer = PipeBuffer::writer_counter_at(self.buf_addr).load(Ordering::Acquire);
        let distance = writer.wrapping_sub(before);
        if distance <= self.work_buf_len {
            return writer;
        }

        // Every byte beyond one ring required the reader to make space before
        // publication. By now the reader may even have passed this writer sample.
        // Treat a jump of half the counter range or more as a rewind.
        let consumed = reader.load(Ordering::Acquire).wrapping_sub(before);
        if consumed <= isize::MAX as usize && distance - self.work_buf_len <= consumed {
            writer
        } else {
            0
        }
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
                    true,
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
                    false,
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
        if buf.is_empty() {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        loop {
            if let Some(read) = buffer.read_available(buf)? {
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

        if let Some(read) = buffer.read_available(buf)? {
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

        let mut buffer = buffer.lock();
        let sz = buffer.peek(buf)?;
        if sz > 0 {
            return Ok(sz);
        }
        // The writer publishes its last bytes before it closes: look again.
        if buffer.writer_closed() {
            return buffer.peek(buf);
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

        if !buffer.has_unread()? {
            return Ok(());
        }
        if buffer.error_code == moto_rt::E_OK
            && let Err(err) = SysCpu::wake(self.handle)
        {
            buffer.error_code = err;
        }
        if !buffer.has_unread()? {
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

        while buffer.has_unread()? {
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
        if buf.is_empty() {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }

        let mut written = 0_usize;

        loop {
            let published = written;
            let delta = buffer.write(&buf[written..])?;
            if delta == 0 {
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
                continue;
            }

            written += delta;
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

        let published = match buffer.write(buf) {
            Ok(published) => published,
            Err(err) => return (0, Err(err)),
        };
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
        self.ctrl_c_header()?.install_forward()
    }

    pub fn ctrl_c_clear_forward(&self, route: CtrlCForwardRoute) -> Result<bool, ErrorCode> {
        Ok(self.ctrl_c_header()?.clear_forward(route))
    }

    pub fn ctrl_c_raise(&self) -> Result<CtrlCAction, ErrorCode> {
        self.ctrl_c_header()?.raise()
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
        self.ctrl_c_header()?.scan(buf, raised)
    }

    pub fn ctrl_c_forward_count(&self, route: CtrlCForwardRoute) -> Result<Option<u32>, ErrorCode> {
        Ok(self.ctrl_c_header()?.forward_count(route))
    }

    pub fn total_read(&self) -> usize {
        if !self.is_reader {
            return 0;
        }

        if let Some(buffer) = self.buffer.as_ref() {
            buffer.lock().local_counter
        } else {
            0
        }
    }

    pub fn total_written(&self) -> usize {
        if self.is_reader {
            return 0;
        }
        if let Some(buffer) = self.buffer.as_ref() {
            buffer.lock().local_counter
        } else {
            0
        }
    }

    /// Snapshot the number of bytes published by this reader's peer.
    pub fn peer_bytes_written(&self) -> usize {
        if !self.is_reader {
            return 0;
        }
        self.counters
            .map_or(0, |counters| counters.peer_bytes_written())
    }

    /// Return how many bytes the peer has consumed from this writer.
    pub fn peer_bytes_read(&self) -> Result<usize, ErrorCode> {
        if self.is_reader {
            return Err(moto_rt::E_INVALID_ARGUMENT);
        }
        let buffer = self.buffer.as_ref().ok_or(moto_rt::E_INVALID_ARGUMENT)?;
        let (reader_counter, _, _) = buffer.lock().snapshot_counters()?;
        Ok(reader_counter)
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
