//! Shared stream IPC page validation, framing, and slice cursors for TCP and
//! virtio-vsock data paths.

use moto_sdk::{
    ipc::io_channel::{CHANNEL_PAGE_COUNT, IoPage, Msg, PAGE_SIZE, Sender},
    sys_io::{api_net, api_vsock},
};
use std::collections::VecDeque;

/// Maximum client-donated TX pages queued per stream: one full subchannel.
pub(crate) const MAX_PENDING_TX_PAGES: usize =
    CHANNEL_PAGE_COUNT / (api_net::IO_SUBCHANNELS as usize);

const _: () = {
    assert!(MAX_PENDING_TX_PAGES == 16);
    assert!(api_vsock::STREAM_TX_MAX_PAGES == api_net::TCP_TX_MAX_PAGES);
    assert!(api_vsock::STREAM_TX_MAX_BYTES == api_net::TCP_TX_MAX_BYTES);
};

/// One client-donated TX page plus its unread slice cursor.
pub(crate) struct StreamTxPage {
    page: IoPage,
    len: usize,
    consumed: usize,
}

impl StreamTxPage {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.page.bytes()[self.consumed..self.len]
    }

    pub(crate) fn remaining(&self) -> usize {
        self.len - self.consumed
    }

    /// Advance the cursor by `n` bytes; returns `true` when the page is fully
    /// consumed and ready to drop back into the client's subchannel pool.
    pub(crate) fn advance(&mut self, n: usize) -> bool {
        debug_assert!(n <= self.remaining());
        self.consumed += n;
        self.consumed == self.len
    }
}

/// Stack-allocated decoded stream TX message (single-page or multi-page).
///
/// Decoding recovers every distinct valid client-donated page before returning
/// an error so invalid lengths, duplicate/forged page indices, or later socket
/// errors never leak client pages or touch server-pool pages.
pub(crate) struct StreamTxBatch {
    pages: [Option<StreamTxPage>; api_net::TCP_TX_MAX_PAGES],
    len: usize,
    total_bytes: usize,
}

impl StreamTxBatch {
    /// Decode a `TcpStreamTx` or `VsockStreamTx` message without heap
    /// allocation. When `allow_empty` is `true`, a single-page message with
    /// `len == 0` is accepted (its page is recovered and immediately dropped);
    /// when `false`, `len == 0` returns `InvalidArgument`.
    pub(crate) fn decode(msg: &Msg, sender: &Sender, allow_empty: bool) -> moto_rt::Result<Self> {
        let mut batch = Self {
            pages: [const { None }; api_net::TCP_TX_MAX_PAGES],
            len: 0,
            total_bytes: 0,
        };

        if msg.flags == 0 {
            let page = sender.get_remote_page(msg.payload.shared_pages()[0])?;
            let len = usize::try_from(msg.payload.args_64()[1])
                .map_err(|_| moto_rt::Error::InvalidArgument)?;
            if len > PAGE_SIZE || (!allow_empty && len == 0) {
                return Err(moto_rt::Error::InvalidArgument);
            }
            if len != 0 {
                batch.pages[0] = Some(StreamTxPage {
                    page,
                    len,
                    consumed: 0,
                });
                batch.len = 1;
                batch.total_bytes = len;
            }
            return Ok(batch);
        }

        let total = msg.flags as usize;
        if !(1..=api_net::TCP_TX_MAX_BYTES).contains(&total) {
            return Err(moto_rt::Error::InvalidArgument);
        }
        let page_count = total.div_ceil(PAGE_SIZE);
        let indices = &msg.payload.shared_pages()[..page_count];

        let mut seen = [0u16; api_net::TCP_TX_MAX_PAGES];
        let mut seen_len = 0usize;
        let mut remaining = total;
        let mut failed = false;

        // Recover every distinct valid peer page even after a bad or duplicate
        // entry so no donated client page in the suffix leaks on error.
        for &index in indices {
            if seen[..seen_len].contains(&index) {
                failed = true;
                continue;
            }
            match sender.get_remote_page(index) {
                Ok(page) => {
                    seen[seen_len] = index;
                    seen_len += 1;
                    let page_len = remaining.min(PAGE_SIZE);
                    remaining -= page_len;
                    batch.pages[batch.len] = Some(StreamTxPage {
                        page,
                        len: page_len,
                        consumed: 0,
                    });
                    batch.len += 1;
                }
                Err(_) => failed = true,
            }
        }
        if failed {
            return Err(moto_rt::Error::InvalidArgument);
        }
        batch.total_bytes = total;
        Ok(batch)
    }

    pub(crate) fn page_count(&self) -> usize {
        self.len
    }

    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub(crate) fn take_next(&mut self, index: usize) -> Option<StreamTxPage> {
        self.pages[index].take()
    }

    pub(crate) fn drain_into(&mut self, queue: &mut VecDeque<StreamTxPage>) {
        for slot in &mut self.pages[..self.len] {
            if let Some(page) = slot.take() {
                queue.push_back(page);
            }
        }
        self.len = 0;
    }
}

/// Single-page RX buffer cursor shared by TCP and virtio-vsock receive loops.
pub(crate) struct StreamRxPage {
    page: IoPage,
    consumed: usize,
}

impl StreamRxPage {
    pub(crate) fn new(page: IoPage) -> Self {
        Self { page, consumed: 0 }
    }

    pub(crate) fn len(&self) -> usize {
        self.consumed
    }

    pub(crate) fn consume(&mut self, sz: usize) {
        self.consumed += sz;
        assert!(self.consumed <= PAGE_SIZE);
    }

    pub(crate) fn bytes_mut(&mut self) -> &mut [u8] {
        &mut self.page.bytes_mut()[self.consumed..]
    }

    pub(crate) fn into_tcp_msg(self, socket_id: u64) -> Msg {
        let mut msg = api_net::tcp_stream_rx_msg(socket_id, self.page, self.consumed, 0);
        msg.status = moto_rt::E_OK;
        msg
    }

    pub(crate) fn into_vsock_msg(self, socket_id: u64) -> Msg {
        api_vsock::stream_rx_msg(socket_id, self.page, self.consumed, 0)
    }
}
