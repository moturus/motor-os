# Hello Motor OS

In this example, we compile the final project—a
[multithreaded web server](https://doc.rust-lang.org/book/ch21-00-final-project-a-web-server.html)
from the [Rust Book](https://doc.rust-lang.org/book/title-page.html)—for Motor OS, copy it into a
running Motor OS VM, and open it from the host.

First, make sure you can [build and run Motor OS](../build.md).

To build the program inside a VM with the native toolchain installed instead, see
[Hello Motor OS, natively](hello-motor-os-native.md).

## The program

On the host, start from the Motor OS checkout. Create the project inside it so that the
repository's `rust-toolchain.toml` selects the installed Motor OS toolchain (`build/` is ignored
by git):

```sh
mkdir -p build/examples
cargo new build/examples/hello
cd build/examples/hello
```

Replace `src/main.rs` with this:

```rust
use hello::ThreadPool;
use std::fs;
use std::io::prelude::*;
use std::net::TcpListener;
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

fn main() {
    let listener = TcpListener::bind("0.0.0.0:5542").unwrap();
    let pool = ThreadPool::new(4);

    for stream in listener.incoming().take(2) {
        let stream = stream.unwrap();

        pool.execute(|| {
            handle_connection(stream);
        });
    }

    println!("Shutting down.");
}

fn handle_connection(mut stream: TcpStream) {
    let mut buffer = [0; 1024];
    stream.read(&mut buffer).unwrap();

    let get = b"GET / HTTP/1.1\r\n";
    let sleep = b"GET /sleep HTTP/1.1\r\n";

    let (status_line, filename) = if buffer.starts_with(get) {
        ("HTTP/1.1 200 OK", "hello.html")
    } else if buffer.starts_with(sleep) {
        thread::sleep(Duration::from_secs(5));
        ("HTTP/1.1 200 OK", "hello.html")
    } else {
        ("HTTP/1.1 404 NOT FOUND", "404.html")
    };

    let contents = fs::read_to_string(filename).unwrap();

    let response = format!(
        "{}\r\nContent-Length: {}\r\n\r\n{}",
        status_line,
        contents.len(),
        contents
    );

    stream.write_all(response.as_bytes()).unwrap();
    stream.flush().unwrap();
}
```

This code is adapted from the Rust Book, listening on `0.0.0.0:5542` instead of
`127.0.0.1:7878` so the host can reach the VM's network (TAP) address rather than only guest
loopback. (Current editions of Chapter 21 use `BufReader` to parse requests; this fixed-buffer
version compiles and behaves identically for the example.)

Then create `src/lib.rs`, as in the Rust Book:

```rust
use std::{
    sync::{mpsc, Arc, Mutex},
    thread,
};

pub struct ThreadPool {
    workers: Vec<Worker>,
    sender: Option<mpsc::Sender<Job>>,
}

type Job = Box<dyn FnOnce() + Send + 'static>;

impl ThreadPool {
    /// Create a new ThreadPool.
    ///
    /// The size is the number of threads in the pool.
    ///
    /// # Panics
    ///
    /// The `new` function will panic if the size is zero.
    pub fn new(size: usize) -> ThreadPool {
        assert!(size > 0);

        let (sender, receiver) = mpsc::channel();

        let receiver = Arc::new(Mutex::new(receiver));

        let mut workers = Vec::with_capacity(size);

        for id in 0..size {
            workers.push(Worker::new(id, Arc::clone(&receiver)));
        }

        ThreadPool {
            workers,
            sender: Some(sender),
        }
    }

    pub fn execute<F>(&self, f: F)
    where
        F: FnOnce() + Send + 'static,
    {
        let job = Box::new(f);

        self.sender.as_ref().unwrap().send(job).unwrap();
    }
}

impl Drop for ThreadPool {
    fn drop(&mut self) {
        drop(self.sender.take());

        for worker in &mut self.workers {
            println!("Shutting down worker {}", worker.id);

            if let Some(thread) = worker.thread.take() {
                thread.join().unwrap();
            }
        }
    }
}

struct Worker {
    id: usize,
    thread: Option<thread::JoinHandle<()>>,
}

impl Worker {
    fn new(id: usize, receiver: Arc<Mutex<mpsc::Receiver<Job>>>) -> Worker {
        let thread = thread::spawn(move || loop {
            let message = receiver.lock().unwrap().recv();

            match message {
                Ok(job) => {
                    println!("Worker {id} got a job; executing.");

                    job();
                }
                Err(_) => {
                    println!("Worker {id} disconnected; shutting down.");
                    break;
                }
            }
        });

        Worker {
            id,
            thread: Some(thread),
        }
    }
}
```

Create the two pages the server reads, next to `Cargo.toml`.

`hello.html`:

```html
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Hello!</title>
  </head>
  <body>
    <h1>Hello!</h1>
    <p>Hi from Motor OS</p>
  </body>
</html>
```

`404.html`:

```html
<!DOCTYPE html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Hello!</title>
  </head>
  <body>
    <h1>Oops!</h1>
    <p>Sorry, I don't know what you're asking for.</p>
  </body>
</html>
```

## Build it for Motor OS

```sh
cargo build --release --target x86_64-unknown-motor
```

No toolchain selector flag is needed: the checkout's `rust-toolchain.toml` selects the installed
Motor OS toolchain (`x86_64-unknown-motor`). For a project outside the checkout, copy that file
next to its `Cargo.toml`; see [toolchain.md](../toolchain.md). The compiled binary is
`target/x86_64-unknown-motor/release/hello`.

## Copy it into the VM

In a second host terminal, start from the Motor OS checkout and boot the standard image:

```sh
cd vm_images/release
./run-qemu.sh
```

In another host terminal, again from the Motor OS checkout, upload the binary and its HTML files
over SFTP through the SSH server. `/user/bin` is where an interactive session may install
programs, and `/user/tmp` is scratch space; the server reads its two pages from the current
directory, so give it a directory of its own:

```sh
KEY=vm_images/release/test.key
ssh -p 2222 -o IdentitiesOnly=yes -i "$KEY" \
  motor@192.168.4.2 /user/bin/mkdir -p /user/tmp/hello
scp -P 2222 -o IdentitiesOnly=yes -i "$KEY" \
  build/examples/hello/target/x86_64-unknown-motor/release/hello \
  build/examples/hello/hello.html \
  build/examples/hello/404.html \
  motor@192.168.4.2:/user/tmp/hello/
ssh -p 2222 -o IdentitiesOnly=yes -i "$KEY" \
  motor@192.168.4.2 /user/bin/chmod rwxr-xr-x /user/tmp/hello/hello
```

`test.key` lives in the image directory next to `run-qemu.sh` (`src/vm_scripts/test.key` is the
same key). `scp` preserves the executable bit; the `chmod` ensures it is set. Motor OS `chmod`
takes a nine-character mode such as `rwxr-xr-x`, or a change such as `n+w`, not an octal number.

## Run it

On the VM's console, or over `ssh-into-motor-os-vm.sh`:

```sh
cd /user/tmp/hello
./hello
```

Or start the server from the host in one command:

```sh
ssh -p 2222 -o IdentitiesOnly=yes -i "$KEY" motor@192.168.4.2 \
  'cd /user/tmp/hello && ./hello'
```

The SSH server runs the quoted line in `rush`, so the `cd` applies to `./hello`.

On the host, open `http://192.168.4.2:5542/`. You should see `hello.html` served from Motor OS;
a request to `/sleep` is answered after five seconds. As in the book, the server accepts two
connections (`.take(2)`) and then shuts down its pool and exits; a browser may open more than one
connection per page, so it can exit sooner than you expect.

To ship a program inside an image instead of copying it in, add its files to the image description
in `src/imager/` (or to a directory under `img_files/` that the description already includes) and
rebuild the image.
