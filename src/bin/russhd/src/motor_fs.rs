//! russhd's connections to sys-io's filesystem service, which it opens itself
//! for what std has no call for: Motor OS's permissions and a flush.

use moto_sdk::io::fs::FsClient;
use std::rc::Rc;

pub(crate) fn io_error(error: moto_sdk::rt::Error) -> std::io::Error {
    std::io::Error::from_raw_os_error(i32::from(moto_sdk::rt::ErrorCode::from(error)))
}

/// Run the connection backoff and the thread-local Motor IPC on a blocking
/// worker so the SSH event loop can continue serving other sessions.
pub async fn with_client<T: Send + 'static>(
    operation: impl AsyncFnOnce(Rc<FsClient>) -> moto_sdk::rt::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    tokio::task::spawn_blocking(move || {
        moto_sdk::async_runtime::LocalRuntime::try_new()?
            .block_on(async { operation(FsClient::connect_with_backoff().await?).await })
    })
    .await
    .map_err(std::io::Error::other)?
    .map_err(io_error)
}

#[cfg(test)]
mod tests {
    #[tokio::test(flavor = "current_thread")]
    async fn filesystem_operation_runs_off_the_ssh_event_loop() {
        let (started, worker_started) = tokio::sync::oneshot::channel();
        let (release, released) = std::sync::mpsc::channel();
        let operation = super::with_client(async move |client| {
            started.send(()).unwrap();
            released
                .recv_timeout(std::time::Duration::from_secs(5))
                .expect("SSH event loop stalled during a filesystem operation");
            client.stat("/").await
        });
        let event_loop = async {
            worker_started.await.unwrap();
            release.send(()).unwrap();
        };
        let (result, ()) = tokio::join!(operation, event_loop);
        result.unwrap();
    }
}
