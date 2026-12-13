use std::net::{TcpListener, TcpStream};
use std::thread::{self, JoinHandle};

/// A redirect test may finish before the client makes every expected request.
pub struct Server<T> {
    listener: TcpListener,
    worker: JoinHandle<T>,
}

impl<T: Send + 'static> Server<T> {
    pub fn spawn(
        listener: TcpListener,
        serve: impl FnOnce(TcpListener) -> T + Send + 'static,
    ) -> Self {
        let worker_listener = listener.try_clone().unwrap();
        let worker = thread::spawn(move || serve(worker_listener));
        Self { listener, worker }
    }

    pub fn join(self) -> thread::Result<T> {
        // Wake a pending accept with EOF. The fixture must still verify that
        // each expected connection carried a request.
        if !self.worker.is_finished() {
            drop(TcpStream::connect(self.listener.local_addr().unwrap()).unwrap());
        }
        self.worker.join()
    }
}
