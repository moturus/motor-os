//! Transaction-log related routines here.
//!
//! Terminology: TXN is committed when it is written
//! to the txn log. TXN is checkpointed when the blocks
//! it modified are copied out of the txn log into the
//! main filesystem block area.
//!
//! Algorithm:
//! (1) batch txns in-memory until reached BLOCKS_IN_TXN_LOG
//! (2) prepare superblock
//! (3) write all blocks in the txn log to the txn log on BD
//! (4) write block 0 in the txn log #0
//! (5) copy blocks from the txn log to the main block area
//! (6) write block 0
//!
//! We also need a single long-running task to checkpoint
//! (= write to disk) txn batches asynchronously:
//! - asynchronously because of timeouts
//! - a single task to serialize batch writing (to avoid
//!   out of order writes)

use crate::MAX_BLOCKS_IN_TXN_LOG;
use crate::MAX_FLUSH_DELAY_MS;
use crate::Superblock;
use crate::TxnCache;
use crate::TxnLogData;
use moto_sdk::async_fs::AsyncBlockDevice;
use moto_sdk::async_fs::MAX_IO_RUN;
use moto_sdk::async_fs::block_cache::AsyncStub;
use moto_sdk::async_fs::block_cache::BlockCache;
use moto_sdk::async_fs::block_cache::CachedBlock;
use moto_sdk::async_fs::block_cache::CheckpointedBlock;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::io::Result;
use std::rc::Rc;

#[cfg(target_os = "motor")]
use moto_sdk::async_runtime::{Instant, oneshot};
#[cfg(not(target_os = "motor"))]
use tokio::{sync::oneshot, time::Instant};

struct TxnBatch {
    block_map: BTreeMap<u64, CheckpointedBlock>,
    txn_id: u64,
}

impl TxnBatch {
    fn new(txn_id: u64) -> Self {
        Self {
            block_map: BTreeMap::new(),
            txn_id,
        }
    }

    fn renew(&mut self) -> Self {
        let next = Self::new(self.txn_id + 1);
        core::mem::replace(self, next)
    }

    fn needs_rotation(&self, blocks: &TxnCache) -> Result<bool> {
        // A timeout can take the last batch while the transaction awaits I/O.
        if self.txn_id == u64::MAX {
            return Err(ErrorKind::InvalidData.into());
        }
        let used = self.block_map.len();
        if used + blocks.len() < MAX_BLOCKS_IN_TXN_LOG {
            return Ok(false);
        }

        // Only count new targets near the limit. A nonempty batch always
        // contains the superblock, and overwrites replace existing slots.
        let added = blocks
            .iter()
            .filter(|(id, b)| b.is_dirty() && !self.block_map.contains_key(&id.as_u64()))
            .count();
        if used + added < MAX_BLOCKS_IN_TXN_LOG {
            return Ok(false);
        }
        if self.txn_id == u64::MAX - 1 {
            return Err(ErrorKind::InvalidData.into());
        }
        Ok(true)
    }
}

type TxnBatchHolder = Rc<RefCell<TxnBatch>>;

/// Every checkpoint request names the batch it was issued for. A cancelled
/// flush or a late timer must never take a newer batch out of order.
struct PendingBatch {
    holder: TxnBatchHolder,
    id: u64,
}

impl PendingBatch {
    fn take(self) -> Option<TxnBatch> {
        let mut batch = self.holder.borrow_mut();
        if batch.block_map.is_empty() || batch.txn_id != self.id {
            return None;
        }
        Some(batch.renew())
    }
}

enum CommitterMessage {
    // An explicit flush also waits for the device, even if a timer got here first.
    Checkpoint(PendingBatch, Option<oneshot::Sender<Result<()>>>),

    #[cfg(test)]
    SetErrorPct(u8),
}

#[cfg(target_os = "motor")]
type TxnBatchSender = moto_sdk::async_runtime::channel::Sender<CommitterMessage>;

#[cfg(not(target_os = "motor"))]
type TxnBatchSender = tokio::sync::mpsc::Sender<CommitterMessage>;

#[cfg(test)]
fn maybe_inject_test_error(error_pct: u8) -> Result<()> {
    use rand::Rng;

    if error_pct == 0 {
        return Ok(());
    }

    let mut rng = rand::rng();

    let rng_val: u32 = rng.next_u32();
    if rng_val as f64 / (u32::MAX as f64) < (error_pct as f64) * 0.01 {
        log::warn!("MOTOR FS: Injecting an error.");
        Err(std::io::Error::from(ErrorKind::InvalidData))
    } else {
        Ok(())
    }
}

// In-memory.
pub(crate) struct TxnLogger {
    superblock: CachedBlock,
    txn_batch_holder: TxnBatchHolder,

    txn_batch_sink: TxnBatchSender,
    replayed_log_on_open: bool,
}

impl TxnLogger {
    #[cfg(test)]
    pub(crate) async fn set_error_pct(&mut self, error_pct: u8) {
        self.txn_batch_sink
            .send(CommitterMessage::SetErrorPct(error_pct))
            .await
            .unwrap();
    }

    #[cfg(test)]
    pub(crate) fn queue_timeout(&self) -> tokio::sync::oneshot::Receiver<Result<()>> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.txn_batch_sink
            .try_send(CommitterMessage::Checkpoint(self.pending_batch(), None))
            .unwrap();
        // A stale flush provides a device barrier without taking this batch.
        let stale = PendingBatch {
            id: 0,
            ..self.pending_batch()
        };
        self.txn_batch_sink
            .try_send(CommitterMessage::Checkpoint(stale, Some(sender)))
            .unwrap();
        receiver
    }

    pub(crate) fn replayed_txn_log_on_open(&self) -> bool {
        self.replayed_log_on_open
    }

    fn txn_log_start(block_cache_stub: &AsyncStub) -> u64 {
        block_cache_stub.num_blocks() - MAX_BLOCKS_IN_TXN_LOG as u64
    }

    fn pending_batch(&self) -> PendingBatch {
        PendingBatch {
            id: self.txn_batch_holder.borrow().txn_id,
            holder: self.txn_batch_holder.clone(),
        }
    }

    /// Called when the first transaction is appended to a batch.
    fn spawn_timeout_flusher(&self) {
        let batch = self.pending_batch();
        let sender = self.txn_batch_sink.clone();
        let timeout = Instant::now() + std::time::Duration::from_millis(MAX_FLUSH_DELAY_MS);

        let timeout_task = async move {
            #[cfg(target_os = "motor")]
            moto_sdk::async_runtime::sleep_until(timeout).await;

            #[cfg(not(target_os = "motor"))]
            tokio::time::sleep_until(timeout).await;

            let _ = sender.send(CommitterMessage::Checkpoint(batch, None)).await;
        };

        #[cfg(target_os = "motor")]
        let _handle = moto_sdk::async_runtime::LocalRuntime::spawn(timeout_task);

        #[cfg(not(target_os = "motor"))]
        let _handle = tokio::task::spawn_local(timeout_task);
    }

    fn spawn_txn_committer_task(block_cache_stub: AsyncStub) -> TxnBatchSender {
        #[cfg(target_os = "motor")]
        let (sender, mut receiver) = moto_sdk::async_runtime::channel(2);

        #[cfg(not(target_os = "motor"))]
        let (sender, mut receiver) = tokio::sync::mpsc::channel(2);

        let committer_task = async move {
            #[cfg(test)]
            let mut error_pct = 0;

            while let Some(msg) = receiver.recv().await {
                let (batch, flush) = match msg {
                    CommitterMessage::Checkpoint(pending, flush) => (pending.take(), flush),
                    #[cfg(test)]
                    CommitterMessage::SetErrorPct(val) => {
                        error_pct = val;
                        continue;
                    }
                };

                if let Some(batch) = batch
                    && let Err(err) = Self::commit_txn_batch(
                        batch,
                        &block_cache_stub,
                        #[cfg(test)]
                        error_pct,
                    )
                    .await
                {
                    log::error!("FS error: {err:?}.");
                    if let Some(sender) = flush {
                        let _ = sender.send(Err(err));
                    }
                    return;
                }
                if let Some(sender) = flush {
                    // A cancelled requester may have dropped the receiver.
                    let _ = sender.send(block_cache_stub.flush().await);
                }
            }
        };

        #[cfg(target_os = "motor")]
        let _handle = moto_sdk::async_runtime::LocalRuntime::spawn(committer_task);

        #[cfg(not(target_os = "motor"))]
        let _handle = tokio::task::spawn_local(committer_task);

        sender
    }

    fn start(
        superblock: CachedBlock,
        stub: AsyncStub,
        next_txn_id: u64,
        replayed_log_on_open: bool,
    ) -> Self {
        Self {
            superblock,
            txn_batch_sink: Self::spawn_txn_committer_task(stub),
            txn_batch_holder: Rc::new(RefCell::new(TxnBatch::new(next_txn_id))),
            replayed_log_on_open,
        }
    }

    pub(crate) async fn new<BD: AsyncBlockDevice + 'static>(
        block_cache: &BlockCache<BD>,
    ) -> Result<Self> {
        Ok(Self::start(
            block_cache.get_block(0).await?,
            block_cache.async_stub(),
            1,
            false,
        ))
    }

    pub(crate) async fn open<BD: AsyncBlockDevice + 'static>(
        cache: &BlockCache<BD>,
        recovery: crate::RecoveryPolicy,
    ) -> Result<Self> {
        let mut main = cache.get_block(0).await?;
        let log_start = cache.pinned_blocks_start();
        debug_assert_eq!(cache.pinned_blocks_num(), MAX_BLOCKS_IN_TXN_LOG);
        debug_assert_eq!(
            log_start,
            cache.total_blocks() - MAX_BLOCKS_IN_TXN_LOG as u64
        );
        let header = cache.get_block(log_start).await?;
        let (last_id, replay) = {
            let main_ref = main.block();
            let header_ref = header.block();
            let sb = main_ref.get_at_offset::<Superblock>(0);
            let logged = header_ref.get_at_offset::<Superblock>(0);
            sb.validate(cache.total_blocks())?;
            let last_id = logged.txn_log_data.txn_id;
            if last_id == sb.txn_log_data.txn_id {
                (last_id, None)
            } else {
                let count = logged.validate_replay(sb)?;
                if recovery == crate::RecoveryPolicy::RequireClean {
                    return Err(std::io::Error::new(
                        ErrorKind::InvalidData,
                        "Motor FS journal recovery required on read-only backing",
                    ));
                }
                (last_id, Some((logged.txn_log_data, count)))
            }
        };

        let stub = cache.async_stub();
        if let Some((data, count)) = replay {
            // Only the journal and block zero are cached before open. Write
            // directly from pinned slots, pairing each with its original target
            // before sorting, since older journals can be in any order.
            log::info!("Motor FS: replaying TXN log.");
            let mut blocks = BTreeMap::new();
            for (idx, &target) in data.txn_blocks[..count].iter().enumerate().skip(1) {
                let slot = cache.get_block(log_start + idx as u64).await?;
                blocks.insert(target, CheckpointedBlock::new(&slot));
            }
            if !blocks.is_empty() {
                Self::write_main_blocks(
                    blocks,
                    &stub,
                    #[cfg(test)]
                    0,
                )
                .await?;
                // A successful flush also waits for every write completion.
                stub.flush().await?;
            }
            stub.write_block(0, CheckpointedBlock::new(&header)).await?;
            stub.flush().await?;
            *main.block_mut() = *header.block();
            main.consume_dirty();
        }

        // Both the main and any pending superblock exclude u64::MAX.
        Ok(Self::start(main, stub, last_id + 1, replay.is_some()))
    }

    pub(crate) async fn log_txn<BD: AsyncBlockDevice + 'static>(
        &mut self,
        blocks: &mut TxnCache,
        cache: &BlockCache<BD>,
    ) -> Result<()> {
        cache.check_write_error()?;
        if self.txn_batch_holder.borrow().needs_rotation(blocks)? {
            // Leave the batch available to its timer until the queue accepts
            // the request. Cancellation then needs no restoration or new timer.
            let pending = self.pending_batch();
            let next_id = pending.id + 1;
            self.txn_batch_sink
                .send(CommitterMessage::Checkpoint(pending, None))
                .await
                .map_err(|_| ErrorKind::NotConnected)?;
            self.txn_batch_holder = Rc::new(RefCell::new(TxnBatch::new(next_id)));
            // The worker may have failed while we waited for queue space.
            cache.check_write_error()?;
        }

        // No failure or await after taking ownership of dirty blocks.
        let mut txn_batch = self.txn_batch_holder.borrow_mut();
        let need_to_spawn_watcher = txn_batch.block_map.is_empty();
        for (block_no, block) in blocks.drain() {
            debug_assert_eq!(block_no.as_u64(), block.block_no());
            if !block.is_dirty() {
                continue;
            }
            block.consume_dirty();
            if block_no.is_null() {
                debug_assert_eq!(self.superblock.unique_id(), block.unique_id());
            } else {
                txn_batch
                    .block_map
                    .insert(block_no.as_u64(), CheckpointedBlock::new(&block));
            }
        }
        txn_batch
            .block_map
            .insert(0, CheckpointedBlock::new(&self.superblock));

        drop(txn_batch);

        if need_to_spawn_watcher {
            self.spawn_timeout_flusher();
        }

        Ok(())
    }

    async fn commit_txn_batch(
        mut txn_batch: TxnBatch,
        block_cache_stub: &AsyncStub,
        #[cfg(test)] error_pct: u8,
    ) -> Result<()> {
        use bytemuck::Zeroable;

        // First, flush the log.
        assert!(txn_batch.block_map.len() < MAX_BLOCKS_IN_TXN_LOG);
        assert!(!txn_batch.block_map.is_empty());

        let txn_log_start = Self::txn_log_start(block_cache_stub);

        let mut txn_log_data = TxnLogData::zeroed();

        txn_log_data.txn_id = txn_batch.txn_id;
        txn_log_data.num_blocks = txn_batch.block_map.len() as u64;
        txn_log_data.txn_blocks[0] = 0;

        let mut sb = txn_batch.block_map.remove(&0).unwrap();

        // Write the batch to the log: log slots are consecutive by
        // construction, so the whole batch goes out in scatter-gather chunks
        // of up to MAX_IO_RUN blocks (slot 0 is for the superblock; the
        // block at slot idx belongs at txn_blocks[idx]).
        let mut entries = txn_batch.block_map.iter();
        for first in (1..txn_log_data.num_blocks as usize).step_by(MAX_IO_RUN) {
            let mut run = Vec::with_capacity(entries.len().min(MAX_IO_RUN));
            for (idx, (&block_no, block)) in entries.by_ref().take(MAX_IO_RUN).enumerate() {
                txn_log_data.txn_blocks[first + idx] = block_no;
                run.push(block.clone());
            }
            #[cfg(test)]
            maybe_inject_test_error(error_pct)?;

            block_cache_stub
                .write_blocks(txn_log_start + first as u64, run)
                .await?;
        }

        #[cfg(test)]
        maybe_inject_test_error(error_pct)?;

        block_cache_stub.commit().await;
        sb.block_mut()
            .get_mut_at_offset::<Superblock>(0)
            .txn_log_data = txn_log_data;

        #[cfg(test)]
        maybe_inject_test_error(error_pct)?;

        // Commit the log.
        block_cache_stub
            .write_block(txn_log_start, sb.clone())
            .await?;

        #[cfg(test)]
        maybe_inject_test_error(error_pct)?;

        block_cache_stub.commit().await;

        if !txn_batch.block_map.is_empty() {
            Self::write_main_blocks(
                txn_batch.block_map,
                block_cache_stub,
                #[cfg(test)]
                error_pct,
            )
            .await?;
            #[cfg(test)]
            maybe_inject_test_error(error_pct)?;
            block_cache_stub.commit().await;
        }

        #[cfg(test)]
        maybe_inject_test_error(error_pct)?;
        block_cache_stub.write_block(0, sb).await?;

        #[cfg(test)]
        maybe_inject_test_error(error_pct)?;
        block_cache_stub.commit().await;
        Ok(())
    }

    async fn write_main_blocks(
        main_blocks: BTreeMap<u64, CheckpointedBlock>,
        block_cache_stub: &AsyncStub,
        #[cfg(test)] error_pct: u8,
    ) -> Result<()> {
        // Flush blocks to the main area: `main_blocks` is already sorted, so
        // group consecutive block numbers into one scatter-gather write per run
        // (streaming writes allocate data blocks sequentially, so most of a
        // batch is a few long runs).
        let mut run_first = 0_u64;
        let mut run: Vec<CheckpointedBlock> = Vec::new();
        for (block_no, block) in main_blocks {
            debug_assert_ne!(block_no, 0);
            if !run.is_empty() && block_no == run_first + run.len() as u64 && run.len() < MAX_IO_RUN
            {
                run.push(block);
                continue;
            }
            if !run.is_empty() {
                #[cfg(test)]
                maybe_inject_test_error(error_pct)?;

                block_cache_stub
                    .write_blocks(run_first, core::mem::take(&mut run))
                    .await?;
            }
            run_first = block_no;
            run.push(block);
        }
        if !run.is_empty() {
            #[cfg(test)]
            maybe_inject_test_error(error_pct)?;

            block_cache_stub.write_blocks(run_first, run).await?;
        }

        Ok(())
    }

    pub(crate) async fn flush(&mut self) -> Result<()> {
        #[cfg(target_os = "motor")]
        let (sender, receiver) = moto_sdk::async_runtime::oneshot();

        #[cfg(not(target_os = "motor"))]
        let (sender, receiver) = tokio::sync::oneshot::channel();

        self.txn_batch_sink
            .send(CommitterMessage::Checkpoint(
                self.pending_batch(),
                Some(sender),
            ))
            .await
            .map_err(|_err| std::io::Error::from(ErrorKind::NotConnected))?;

        // Need to wait for flush to complete.
        receiver
            .await
            .map_err(|_err| std::io::Error::from(ErrorKind::NotConnected))?
    }
}
