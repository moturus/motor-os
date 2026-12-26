use alloc::collections::VecDeque;

use crate::ipc::io_channel;
use crate::sys_io::api_net;
use moto_rt::mutex::Mutex;
use moto_sys::ErrorCode;

/// IPC pages awaiting pickup by the driver. A subchannel keeps the same
/// owner until all of its TX markers and its close have been sent.
pub(super) struct PendingStreamTx {
    pages: Mutex<VecDeque<PendingTxPage>>,
}

struct PendingTxPage {
    page: io_channel::IoPage,
    filled: usize,
}

impl PendingStreamTx {
    pub(super) fn new() -> Self {
        Self {
            pages: Mutex::new(VecDeque::new()),
        }
    }

    pub(super) fn clear(&self) {
        self.pages.lock().clear();
    }

    pub(super) fn has_room(&self) -> bool {
        self.pages
            .lock()
            .back()
            .is_some_and(|back| back.filled < io_channel::PAGE_SIZE)
    }

    /// Append into the unclaimed back page. Its already-published marker will
    /// bind the final length when the channel driver claims the page.
    pub(super) fn append(&self, bufs: &[&[u8]], offset: usize) -> usize {
        let mut pages = self.pages.lock();
        let Some(back) = pages.back_mut() else {
            return 0;
        };
        if back.filled == io_channel::PAGE_SIZE {
            return 0;
        }
        let copied = copy_at(bufs, offset, &mut back.page.bytes_mut()[back.filled..]);
        back.filled += copied;
        copied
    }

    /// Add a new page and publish its marker atomically with respect to the
    /// channel driver's claim. A full staging queue leaves no pending page.
    pub(super) fn try_push(
        &self,
        page: io_channel::IoPage,
        bufs: &[&[u8]],
        offset: usize,
        stage: impl FnOnce() -> Result<(), ErrorCode>,
    ) -> Result<usize, ErrorCode> {
        let filled = copy_at(bufs, offset, page.bytes_mut());
        debug_assert!(filled > 0);

        let mut pages = self.pages.lock();
        stage()?;
        pages.push_back(PendingTxPage { page, filled });
        Ok(filled)
    }

    /// Bind lengths when the marker reaches the driver. Batching amortizes
    /// ring and dispatch costs. Only the last page can be partially filled.
    pub(super) fn claim(&self, command: api_net::NetCmd, handle: u64) -> Option<io_channel::Msg> {
        let mut pages = self.pages.lock();
        let first = pages.pop_front()?;
        let timestamp = moto_rt::time::Instant::now().as_u64();
        if first.filled < io_channel::PAGE_SIZE || pages.is_empty() {
            return Some(api_net::stream_page_msg(
                command,
                handle,
                first.page,
                first.filled,
                timestamp,
            ));
        }
        let mut ids = [0; api_net::TCP_TX_MAX_PAGES];
        ids[0] = io_channel::IoPage::into_u16(first.page);
        let mut count = 1;
        let mut total = first.filled;
        while count < ids.len()
            && let Some(entry) = pages.pop_front()
        {
            ids[count] = io_channel::IoPage::into_u16(entry.page);
            count += 1;
            total += entry.filled;
            if entry.filled < io_channel::PAGE_SIZE {
                break;
            }
        }
        Some(api_net::stream_tx_multi_msg(
            command,
            handle,
            &ids[..count],
            total as u32,
            timestamp,
        ))
    }
}

fn copy_at(src: &[&[u8]], mut offset: usize, dst: &mut [u8]) -> usize {
    let mut written = 0;
    for buf in src {
        if offset >= buf.len() {
            offset -= buf.len();
            continue;
        }
        let src_bytes = &buf[offset..];
        offset = 0;

        let to_write = src_bytes.len().min(dst.len() - written);
        dst[written..(written + to_write)].copy_from_slice(&src_bytes[..to_write]);
        written += to_write;
        if written == dst.len() {
            break;
        }
    }
    written
}
