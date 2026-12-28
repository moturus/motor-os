use std::{
    io::{ErrorKind, Write},
    net::{SocketAddr, TcpListener},
    thread,
    time::{Duration, Instant},
};

const ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);

fn main() {
    let bind_addr: SocketAddr = std::env::args()
        .nth(1)
        .expect("usage: tcp-peer-source <bind-addr>")
        .parse()
        .expect("invalid bind address");

    let listener = TcpListener::bind(bind_addr).expect("failed to bind tcp listener");
    listener
        .set_nonblocking(true)
        .expect("failed to set nonblocking");

    println!("READY");
    std::io::stdout().flush().unwrap();

    let deadline = Instant::now() + ACCEPT_TIMEOUT;
    loop {
        match listener.accept() {
            Ok((_stream, peer)) => {
                println!("PEER={}", peer.ip());
                std::io::stdout().flush().unwrap();
                return;
            }
            Err(err) if err.kind() == ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    eprintln!("TIMEOUT");
                    std::process::exit(1);
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                eprintln!("ACCEPT_ERROR={err}");
                std::process::exit(1);
            }
        }
    }
}
