//! Exercise the same flush interleavings with Motor and Tokio channels.
use moto_sdk::async_fs::{
    AsyncBlockDevice, BLOCK_SIZE, FileSystem, block_cache::CheckpointedBlock,
};
use motor_fs::{MIN_BLOCKS, MotorFs};
use std::cell::RefCell;
use std::io::{Error, ErrorKind, Result};
use std::task::{Context, Waker};

#[cfg(target_os = "motor")]
use moto_sdk::{
    async_runtime::{LocalRuntime, sleep},
    iobuf::VirtioIoBuf as IoBuf,
};
#[cfg(not(target_os = "motor"))]
use {
    moto_sdk::iobuf::IoBuf,
    tokio::{runtime::LocalRuntime, time::sleep},
};

fn runtime() -> LocalRuntime {
    #[cfg(target_os = "motor")]
    return LocalRuntime::new();
    #[cfg(not(target_os = "motor"))]
    LocalRuntime::new().unwrap()
}

#[derive(Debug)]
struct FlushError;

impl std::fmt::Display for FlushError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("device flush failed")
    }
}

impl std::error::Error for FlushError {}

struct Device(RefCell<Vec<[u8; BLOCK_SIZE]>>);

#[async_trait::async_trait(?Send)]
impl AsyncBlockDevice for Device {
    type Completion = std::future::Ready<(Vec<CheckpointedBlock>, Result<()>)>;

    fn num_blocks(&self) -> u64 {
        MIN_BLOCKS
    }

    async fn read_block<T: AsMut<IoBuf> + Unpin>(&self, n: u64, mut block: T) -> (T, Result<()>) {
        AsMut::<[u8]>::as_mut(block.as_mut()).copy_from_slice(&self.0.borrow()[n as usize]);
        (block, Ok(()))
    }

    async fn write_block<T: AsRef<IoBuf> + Unpin>(&self, n: u64, block: T) -> (T, Result<()>) {
        self.0.borrow_mut()[n as usize].copy_from_slice(AsRef::<[u8]>::as_ref(block.as_ref()));
        (block, Ok(()))
    }

    async fn write_blocks_with_completion(
        &self,
        _: u64,
        _: Vec<CheckpointedBlock>,
    ) -> Result<Self::Completion> {
        panic!("empty flush submitted a checkpoint")
    }

    async fn flush(&self) -> Result<()> {
        Err(Error::other(FlushError))
    }
}

async fn format() -> MotorFs<Device> {
    let device = Device(RefCell::new(vec![[0; BLOCK_SIZE]; MIN_BLOCKS as usize]));
    MotorFs::format(Box::new(device)).await.unwrap()
}

#[test]
fn cancelled_flush_does_not_strand_queued_reply() {
    runtime().block_on(async {
        let mut fs = format().await;
        // Poll once and cancel. Queue the second request before either
        // worker runs, so its reply sender is still in the queue on failure.
        assert!(
            fs.flush()
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let mut queued = fs.flush();
        let mut deadline = std::pin::pin!(sleep(std::time::Duration::from_secs(1)));
        let err = std::future::poll_fn(|cx| {
            assert!(deadline.as_mut().poll(cx).is_pending(), "stranded flush");
            queued.as_mut().poll(cx)
        })
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), FlushError.to_string());
    });
}

#[test]
fn first_flush_preserves_error_payload() {
    runtime().block_on(async {
        let mut fs = format().await;
        let err = fs.flush().await.unwrap_err();
        assert!(err.get_ref().unwrap().is::<FlushError>());
        assert_eq!(
            fs.check_err().unwrap_err().to_string(),
            FlushError.to_string()
        );
    });
}

#[test]
fn flush_after_runtime_drop() {
    let mut fs = runtime().block_on(format());
    assert_eq!(fs.check_err().unwrap_err().kind(), ErrorKind::NotConnected);
    let err = runtime().block_on(fs.flush()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotConnected);
}

#[test]
fn runtime_drop_releases_queued_flush() {
    let rt = runtime();
    #[cfg(target_os = "motor")]
    let mut rt = rt;
    let mut fs = rt.block_on(format());
    let mut queued = fs.flush();
    let mut cx = Context::from_waker(Waker::noop());
    assert!(queued.as_mut().poll(&mut cx).is_pending());
    drop(rt);
    let std::task::Poll::Ready(Err(err)) = queued.as_mut().poll(&mut cx) else {
        panic!("unanswered flush after runtime shutdown");
    };
    assert_eq!(err.kind(), ErrorKind::NotConnected);
}
