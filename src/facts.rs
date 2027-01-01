//! What the platform code found out about a process. Nothing in here depends on the system.
// Each system only finds some of these.
#![allow(dead_code)]
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq)]
pub struct Who {
    pub pid: u32,
    pub name: String,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Net {
    Connect,
    Read,
    Write,
    Accept,
    Any,
}

/// What one thread is waiting for.
#[derive(Clone, Debug, PartialEq)]
pub enum Wait {
    /// Not waiting at the moment it was looked at.
    Running,
    /// A spare worker thread with nothing to do.
    Idle,
    Keyboard,
    /// Reading something that is probably the keyboard.
    MaybeKeyboard,
    /// Printing to a console that has stopped taking output.
    ConsolePaused,
    /// The process that writes to the pipe, if it is known.
    PipeRead { stdin: bool, from: Option<u32> },
    PipeWrite { to: Option<u32> },
    PipeClient,
    Process(u32),
    /// Any program it started.
    Children,
    Thread(u32),
    FileLock { path: Option<String>, holders: Vec<Who> },
    File { path: Option<String> },
    Mutex { owner: Option<Who> },
    Message { owner: Option<Who> },
    Sleep,
    /// Waiting for something with a time limit on it.
    Limited,
    Dns,
    /// Another program on this computer, over a local socket.
    Socket,
    /// Files or folders to change.
    Watch,
    Net(Net),
    Window,
    AdminPrompt,
    Service,
    EventLoop,
    /// Somewhere in the Unix layer that Git Bash programs run on. It checks for input on a timer,
    /// so reading and sleeping look the same from outside.
    Msys,
    /// A lock or signal inside the program.
    Internal,
}

#[derive(Clone, Debug)]
pub struct Thread {
    pub id: u32,
    /// At least this long. Windows starts counting again when another program looks at the thread.
    pub waited_ms: u64,
    /// How many times it ran during the sample.
    pub ran: u32,
    pub wait: Wait,
    /// The functions it is in, innermost first. Only for --verbose.
    pub stack: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum ConnState {
    Connecting,
    Open,
    Closing,
    Listening,
}

#[derive(Clone, Debug)]
pub struct Conn {
    pub state: ConnState,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    /// The name that was looked up to get this address, if the system still remembers it.
    pub host: Option<String>,
    /// The program at the other end, when it is on this computer.
    pub peer: Option<Who>,
}

#[derive(Clone, Debug, Default)]
pub struct Proc {
    pub pid: u32,
    pub name: String,
    /// The command as a person would type it.
    pub label: String,
    pub age_ms: u64,
    /// False when the system wouldn't let us look inside.
    pub open: bool,
    pub paused: bool,
    /// Processor use during the sample, where 1.0 is one core.
    pub cores: f64,
    pub bytes_per_sec: u64,
    /// Oldest first, so the first one is the main thread.
    pub threads: Vec<Thread>,
    pub conns: Vec<Conn>,
    pub window: Option<String>,
    /// Standard input is a console, so a person could be typing into it.
    pub typed: bool,
    pub children: Vec<u32>,
}
