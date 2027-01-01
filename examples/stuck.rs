//! Gets stuck on purpose, in the way named by the first argument. The tests run whywait on it.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Duration;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().map(String::as_str).unwrap_or("");
    match mode {
        "stdin" => {
            let mut b = [0u8; 64];
            let _ = std::io::stdin().read(&mut b);
        }
        "keyboard" => {
            let keyboard = if cfg!(windows) { "CONIN$" } else { "/dev/tty" };
            let mut c = std::fs::OpenOptions::new().read(true).write(true).open(keyboard).unwrap();
            let _ = c.read(&mut [0u8; 16]);
        }
        #[cfg(windows)]
        "socketsleep" => {
            // The way ssh waits: a sleep that ends early when data arrives.
            extern "system" {
                fn SleepEx(ms: u32, alertable: i32) -> u32;
            }
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            let _c = TcpStream::connect(addr).unwrap();
            let _held = l.accept().unwrap();
            drop(l);
            unsafe { SleepEx(600_000, 1) };
        }
        "sleep" => std::thread::sleep(Duration::from_secs(600)),
        "poll" => loop {
            std::thread::sleep(Duration::from_millis(50));
        },
        "spin" => loop {
            std::hint::spin_loop()
        },
        "socket" => {
            // Listens, connects to itself and waits for a reply that never comes.
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            let _held = l.accept().unwrap();
            let _ = c.read(&mut [0u8; 16]);
        }
        "connect" => {
            // 10.255.255.1 doesn't answer, so the connection never opens.
            let _ = TcpStream::connect("10.255.255.1:81");
            std::thread::sleep(Duration::from_secs(600));
        }
        "accept" => {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let _ = l.accept();
        }
        "child" => {
            let me = std::env::current_exe().unwrap();
            let _ = Command::new(me).arg("sleep").status();
        }
        "output" => {
            let me = std::env::current_exe().unwrap();
            let _ = Command::new(me).arg("sleep").output();
        }
        "pipefull" => {
            // Writes to a child that never reads.
            let me = std::env::current_exe().unwrap();
            let mut c = Command::new(me).arg("sleep").stdin(Stdio::piped()).spawn().unwrap();
            let _ = c.stdin.take().unwrap().write_all(&vec![0u8; 1 << 22]);
        }
        "print" => loop {
            println!("still printing");
            std::thread::sleep(Duration::from_millis(5));
        },
        "lock" => {
            // Holds the lock, or waits for it if another copy already has it.
            let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&args[1]).unwrap();
            f.lock().unwrap();
            println!("locked");
            std::thread::sleep(Duration::from_secs(600));
        }
        "deadlock" => {
            let m: &'static Mutex<()> = Box::leak(Box::new(Mutex::new(())));
            let _held = m.lock().unwrap();
            let t = std::thread::spawn(move || drop(m.lock()));
            let _ = t.join();
        }
        _ => {
            eprintln!("stuck: unknown mode {mode:?}");
            std::process::exit(2);
        }
    }
}
