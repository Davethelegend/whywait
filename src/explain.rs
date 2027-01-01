//! Works out which of the facts is the reason, and says it in plain words.
use crate::facts::*;
use std::collections::HashMap;
use std::net::SocketAddr;

const LINUX: bool = cfg!(target_os = "linux");

pub type Procs = HashMap<u32, Proc>;

#[derive(Clone, Debug, PartialEq)]
pub enum Cause {
    Working { cores: f64, bytes_per_sec: u64 },
    Paused,
    Keyboard { sure: bool },
    ConsolePaused,
    Window(String),
    AdminPrompt,
    Lock { path: Option<String>, holders: Vec<Who> },
    File,
    Mutex(Option<Who>),
    Message(Option<Who>),
    Dns,
    Connecting(Vec<Place>),
    Reply { from: Vec<Place>, sure: bool },
    Sending(Vec<Place>),
    Input,
    Output,
    Server(Vec<u16>),
    PipeClient,
    Service,
    Sleeping { often: bool },
    Local,
    Watching,
    /// Starting one short program after another.
    Repeating,
    Msys,
    Inside,
    NoAccess,
}

/// The other end of a connection.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub addr: SocketAddr,
    pub host: Option<String>,
    pub peer: Option<Who>,
}

#[derive(Clone, Debug)]
pub struct Answer {
    /// From the process that was asked about to the one that is really waiting.
    pub path: Vec<u32>,
    pub cause: Cause,
    pub waited_ms: u64,
}

impl Cause {
    /// How much this explains. Something a person has to do comes first, and a vague cause never
    /// hides a clear one further down.
    fn weight(&self) -> u8 {
        use Cause::*;
        match self {
            Keyboard { sure: true } | ConsolePaused | Window(_) | AdminPrompt => 6,
            Working { .. } => 5,
            Paused | Lock { .. } | File | Mutex(_) | Message(_) | Dns | Connecting(_) | Sending(_) | Reply { sure: true, .. } => 4,
            Reply { sure: false, .. } | Keyboard { sure: false } | Repeating => 3,
            Output | Server(_) | PipeClient | Service | Sleeping { .. } | Local | Watching => 2,
            Input => 1,
            Msys | Inside | NoAccess => 0,
        }
    }

    pub fn id(&self) -> &'static str {
        use Cause::*;
        match self {
            Working { .. } => "working",
            Paused => "paused",
            Keyboard { .. } => "keyboard",
            ConsolePaused => "console-paused",
            Window(_) => "window",
            AdminPrompt => "admin-prompt",
            Lock { .. } => "file-lock",
            File => "file",
            Mutex(_) => "shared-lock",
            Message(_) => "frozen-window",
            Dns => "name-lookup",
            Connecting(_) => "connecting",
            Reply { .. } => "network-reply",
            Sending(_) => "network-send",
            Input => "input",
            Output => "output",
            Server(_) => "server",
            PipeClient => "pipe-client",
            Service => "windows-service",
            Sleeping { .. } => "sleeping",
            Local => "local-reply",
            Watching => "watching-files",
            Repeating => "repeating",
            Msys | Inside => "unknown",
            NoAccess => "no-access",
        }
    }
}

fn places<'a>(conns: impl Iterator<Item = &'a Conn>) -> Vec<Place> {
    let mut out: Vec<Place> = vec![];
    for c in conns {
        if !out.iter().any(|p| p.addr == c.remote) {
            out.push(Place { addr: c.remote, host: c.host.clone(), peer: c.peer.clone() });
        }
    }
    out
}

struct Network<'a>(&'a Proc);

impl Network<'_> {
    fn ports(&self) -> Vec<u16> {
        let mut p: Vec<u16> = self.0.conns.iter().filter(|c| c.state == ConnState::Listening).map(|c| c.local.port()).collect();
        p.sort();
        p.dedup();
        p
    }

    fn connecting(&self) -> Vec<Place> {
        places(self.0.conns.iter().filter(|c| c.state == ConnState::Connecting))
    }

    /// Connections this process opened, leaving out ones it only uses to talk to itself.
    fn open(&self) -> Vec<Place> {
        let ports = self.ports();
        let open = || self.0.conns.iter().filter(|c| c.state == ConnState::Open);
        let me = |c: &&Conn| c.peer.as_ref().is_some_and(|w| w.pid == self.0.pid);
        let out = places(open().filter(|c| !me(c) && !ports.contains(&c.local.port())));
        if !out.is_empty() {
            return out;
        }
        places(open().filter(|c| !ports.contains(&c.local.port())))
    }

    fn cause(&self, op: Net) -> Cause {
        let (connecting, open, ports) = (self.connecting(), self.open(), self.ports());
        match op {
            Net::Connect => Cause::Connecting(connecting),
            Net::Write => Cause::Sending(open),
            Net::Accept => Cause::Server(ports),
            Net::Read => Cause::Reply { from: open, sure: true },
            Net::Any if !connecting.is_empty() => Cause::Connecting(connecting),
            Net::Any if !ports.is_empty() => Cause::Server(ports),
            Net::Any => Cause::Reply { from: open, sure: true },
        }
    }
}

/// Follows threads that wait for other threads in the same program.
fn follow<'a>(p: &'a Proc, first: &'a Thread) -> &'a Thread {
    let mut t = first;
    for _ in 0..8 {
        match t.wait {
            Wait::Thread(id) => match p.threads.iter().find(|x| x.id == id) {
                Some(next) if next.id != first.id => t = next,
                _ => break,
            },
            _ => break,
        }
    }
    t
}

/// What a thread's wait says by itself, or None if it says nothing useful.
fn direct(p: &Proc, w: &Wait) -> Option<Cause> {
    Some(match w {
        Wait::Keyboard => Cause::Keyboard { sure: true },
        Wait::MaybeKeyboard => Cause::Keyboard { sure: false },
        Wait::Socket => Cause::Local,
        Wait::Watch => Cause::Watching,
        Wait::ConsolePaused => Cause::ConsolePaused,
        Wait::AdminPrompt => Cause::AdminPrompt,
        Wait::FileLock { path, holders } => Cause::Lock { path: path.clone(), holders: holders.clone() },
        Wait::File { .. } => Cause::File,
        Wait::Mutex { owner } => Cause::Mutex(owner.clone()),
        Wait::Message { owner } => Cause::Message(owner.clone()),
        Wait::Dns => Cause::Dns,
        Wait::Net(op) => Network(p).cause(*op),
        Wait::Window => Cause::Window(p.window.clone()?),
        _ => return None,
    })
}

fn own(p: &Proc) -> (Cause, u64) {
    if !p.open {
        return (Cause::NoAccess, 0);
    }
    if p.paused {
        return (Cause::Paused, 0);
    }
    let Some(first) = p.threads.first() else { return (Cause::Inside, 0) };
    let main = follow(p, first);
    // Any thread may be the one that needs a person.
    for t in std::iter::once(main).chain(&p.threads) {
        if let Some(c) = direct(p, &t.wait).filter(|c| c.weight() == 6) {
            return (c, t.waited_ms);
        }
    }
    let working = (Cause::Working { cores: p.cores, bytes_per_sec: p.bytes_per_sec }, 0);
    if p.cores > 0.5 || p.bytes_per_sec > 200_000 {
        return working;
    }
    let found = waiting(p, main);
    // Drawing a spinner takes a little work too, so a little doesn't rule out a clear cause.
    if p.cores > 0.1 && found.0.weight() < 3 { working } else { found }
}

fn waiting(p: &Proc, main: &Thread) -> (Cause, u64) {
    if let Some(c) = direct(p, &main.wait) {
        return (c, main.waited_ms);
    }
    let cause = match main.wait {
        // Once could be another program looking at it, such as a virus scanner.
        Wait::Sleep => Cause::Sleeping { often: main.ran >= 2 },
        Wait::PipeRead { .. } => Cause::Input,
        Wait::PipeWrite { .. } => Cause::Output,
        Wait::PipeClient => Cause::PipeClient,
        Wait::Children if main.ran >= 3 => Cause::Repeating,
        Wait::Process(_) | Wait::Children => Cause::Inside,
        Wait::Msys => Cause::Msys,
        _ => {
            // The main thread only says "something will wake me", so ask the others.
            let net = Network(p);
            if !net.ports().is_empty() {
                return (Cause::Server(net.ports()), main.waited_ms);
            }
            if let Some((c, ms)) = p.threads.iter().filter_map(|t| Some((direct(p, &t.wait)?, t.waited_ms))).max_by_key(|(c, _)| c.weight()) {
                return (c, ms);
            }
            if !net.connecting().is_empty() {
                Cause::Connecting(net.connecting())
            } else if !net.open().is_empty() {
                Cause::Reply { from: net.open(), sure: false }
            } else if p.typed && p.children.is_empty() && main.wait == Wait::EventLoop {
                Cause::Keyboard { sure: false }
            } else if main.wait == Wait::Service {
                Cause::Service
            } else {
                Cause::Inside
            }
        }
    };
    (cause, main.waited_ms)
}

pub fn explain(pid: u32, all: &Procs) -> Option<Answer> {
    solve(pid, all, &mut vec![])
}

fn solve(pid: u32, all: &Procs, seen: &mut Vec<u32>) -> Option<Answer> {
    if seen.contains(&pid) {
        return None;
    }
    seen.push(pid);
    let p = all.get(&pid)?;
    let (cause, waited_ms) = own(p);
    let mine = Answer { path: vec![pid], cause, waited_ms };
    // A program that waits for one particular process is waiting for whatever that one waits for.
    let main = p.threads.first().map(|t| &follow(p, t).wait);
    let next: Vec<u32> = match main {
        Some(Wait::Process(c) | Wait::PipeRead { from: Some(c), .. } | Wait::PipeWrite { to: Some(c) }) if all.contains_key(c) && !seen.contains(c) => vec![*c],
        _ => p.children.clone(),
    };
    let follows = matches!(main, Some(Wait::Process(_) | Wait::Children | Wait::PipeRead { from: Some(_), .. } | Wait::PipeWrite { to: Some(_) }));
    let best = next.iter().filter_map(|&c| solve(c, all, seen)).max_by_key(|a| a.cause.weight());
    match best {
        // A child that waits for input is waiting for us, so it isn't the reason.
        Some(b) if b.cause != Cause::NoAccess && b.cause.weight() >= mine.cause.weight() && (b.cause != Cause::Input || follows) => {
            Some(Answer { path: mine.path.into_iter().chain(b.path).collect(), ..b })
        }
        _ => Some(mine),
    }
}

pub fn ago(ms: u64) -> String {
    let s = ms / 1000;
    let (n, unit) = match s {
        0..=119 => (s, "second"),
        120..=7199 => (s / 60, "minute"),
        7200..=172_799 => (s / 3600, "hour"),
        _ => (s / 86400, "day"),
    };
    format!("{n} {unit}{}", if n == 1 { "" } else { "s" })
}

fn person(w: &Who) -> String {
    if w.name.is_empty() {
        format!("process {}", w.pid)
    } else {
        format!("{} (pid {})", w.name, w.pid)
    }
}

fn list(items: Vec<String>, joiner: &str) -> String {
    let n = items.len();
    if n > 4 {
        return format!("{} and {} more", items[..3].join(", "), n - 3);
    }
    match items.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} {joiner} {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

fn place(p: &Place, me: u32) -> String {
    match (&p.peer, &p.host) {
        (Some(w), _) if w.pid == me => format!("itself, on port {}", p.addr.port()),
        (Some(w), _) => format!("{} on this computer, port {}", person(w), p.addr.port()),
        (None, Some(h)) => format!("{h} ({})", p.addr),
        (None, None) if p.addr.ip().is_loopback() => format!("this computer, port {}", p.addr.port()),
        _ => p.addr.to_string(),
    }
}

fn whom(to: &[Place], me: u32) -> String {
    match to.is_empty() {
        true => "the network".into(),
        false => list(to.iter().map(|p| place(p, me)).collect(), "or"),
    }
}

impl Answer {
    /// The reason, and something to do about it if there is anything.
    pub fn words(&self, me: u32) -> (String, Option<String>) {
        use Cause::*;
        let some = |s: &str| Some(s.to_string());
        match &self.cause {
            Working { cores, bytes_per_sec } => {
                let mut doing = vec![];
                if *cores > 0.1 {
                    doing.push(match *cores {
                        c if c < 1.5 => format!("using {:.0}% of a processor core", c * 100.0),
                        c => format!("using {c:.1} processor cores"),
                    });
                }
                if *bytes_per_sec > 200_000 {
                    doing.push(format!("moving {:.1} MB of data a second", *bytes_per_sec as f64 / 1e6));
                }
                (format!("Not stuck. It's {}.", doing.join(" and ")), None)
            }
            Paused if LINUX => ("Stopped. Somebody pressed Ctrl+Z, or it wanted the terminal while running in the background.".into(), Some(format!("Type fg in its terminal, or run kill -CONT {me}."))),
            Paused => ("Paused. Something suspended it, such as a debugger or Task Manager.".into(), some("Resume it from there.")),
            Keyboard { sure: true } => ("Waiting for you to type something.".into(), some("Go to its terminal and answer. The question may have scrolled away.")),
            Keyboard { sure: false } => ("Probably waiting for you to type something or press a key.".into(), some("Look at its terminal for a question.")),
            ConsolePaused if LINUX => ("Its terminal is paused, so it can't print anything.".into(), some("Press Ctrl+Q there. Ctrl+S pauses it.")),
            ConsolePaused => ("Its terminal is paused, so it can't print anything.".into(), some("Click in that window and press Esc. Selecting text pauses it.")),
            Window(t) => (format!("Waiting for you to use its window, \"{t}\"."), some("The window may be behind another one.")),
            AdminPrompt => ("Waiting for you to answer the Windows admin prompt.".into(), some("Look for a flashing shield on the taskbar.")),
            Lock { path, holders } => {
                let file = path.clone().unwrap_or_else(|| "a file".into());
                let by = match holders.is_empty() {
                    true => String::new(),
                    false => format!(" {} has it open.", list(holders.iter().map(person).collect(), "or")),
                };
                (format!("Waiting for its turn to use {file}.{by}"), some("It carries on once the other program finishes or is closed."))
            }
            File => ("Waiting for a disk or network drive to answer.".into(), some("Check that the drive is connected.")),
            Mutex(Some(w)) => (format!("Waiting for {} to let go of a lock they share.", person(w)), Some(format!("Run whywait {} to see what that one is doing.", w.pid))),
            Mutex(None) => ("Waiting for a lock it shares with another program.".into(), None),
            Message(Some(w)) => (format!("Waiting for a window of {} to answer.", person(w)), Some(format!("Run whywait {} to see what that one is doing.", w.pid))),
            Message(None) => ("Waiting for another program's window to answer.".into(), None),
            Dns => ("Looking up an internet address. No answer has come back yet.".into(), some("Check your internet connection, VPN or DNS settings.")),
            Connecting(to) => (format!("Trying to connect to {}, which hasn't answered yet.", whom(to, me)), some("Check the address, and whether a VPN or firewall is in the way.")),
            Reply { from, sure: true } => (format!("Waiting for a reply from {}.", whom(from, me)), None),
            Reply { from, sure: false } => (format!("Most likely waiting for a reply from {}.", whom(from, me)), None),
            Sending(to) => (format!("Sending to {}, which has stopped accepting data.", whom(to, me)), None),
            Input => ("Waiting for input from the program that started it or is piped into it.".into(), some("If nothing is meant to be sent to it, check the command for a missing file name.")),
            Output => ("Waiting for another program to read its output.".into(), None),
            Server(ports) if ports.is_empty() => ("It's a server waiting for connections. That's normal.".into(), None),
            Server(ports) => {
                let s = if ports.len() == 1 { "" } else { "s" };
                (format!("It's a server waiting for connections on port{s} {}. That's normal.", list(ports.iter().map(u16::to_string).collect(), "and")), None)
            }
            Local => ("Waiting for a reply from another program on this computer.".into(), None),
            Repeating => ("It keeps starting short programs one after another, so it may be checking for something over and over.".into(), None),
            Watching => ("Waiting for files to change. That's normal if it's meant to watch them.".into(), None),
            PipeClient => ("Waiting for another program to connect to it.".into(), None),
            Service => ("Waiting for a part of Windows to answer.".into(), None),
            Msys => ("Waiting, but whywait can't see what for in Git Bash's own programs.".into(), some("It may be waiting for you to type something.")),
            Sleeping { often: true } => ("Sleeping for short spells, so it's probably checking for something over and over.".into(), None),
            Sleeping { often: false } => ("Sleeping on purpose. It set a timer and will carry on by itself.".into(), None),
            Inside => (format!("Waiting for something inside the program itself. {} can't say what.", if LINUX { "Linux" } else { "Windows" }), some("If this never changes, it may be a bug in the program. --verbose shows where it is.")),
            NoAccess if LINUX => ("It belongs to another user, so whywait can't look at it.".into(), Some(format!("Run it again with sudo: sudo whywait {me}"))),
            NoAccess => ("Windows won't let whywait look at this one.".into(), some("Run whywait again from a terminal opened as administrator.")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn thread(id: u32, wait: Wait) -> Thread {
        Thread { id, waited_ms: 5000, ran: 0, wait, stack: vec![] }
    }

    fn proc(pid: u32, waits: Vec<Wait>, children: Vec<u32>) -> Proc {
        let threads = waits.into_iter().enumerate().map(|(i, w)| thread(pid * 100 + i as u32, w)).collect();
        Proc { pid, name: format!("p{pid}"), open: true, threads, children, ..Proc::default() }
    }

    fn conn(state: ConnState, local: &str, remote: &str) -> Conn {
        Conn { state, local: local.parse().unwrap(), remote: remote.parse().unwrap(), host: None, peer: None }
    }

    fn ask(pid: u32, procs: Vec<Proc>) -> Answer {
        explain(pid, &procs.into_iter().map(|p| (p.pid, p)).collect()).unwrap()
    }

    #[test]
    fn finds_the_reason_in_a_grandchild() {
        let a = ask(1, vec![
            proc(1, vec![Wait::Process(2)], vec![2]),
            proc(2, vec![Wait::PipeRead { stdin: false, from: None }], vec![3]),
            proc(3, vec![Wait::Keyboard], vec![]),
        ]);
        assert_eq!(a.path, [1, 2, 3]);
        assert_eq!(a.cause, Cause::Keyboard { sure: true });
    }

    #[test]
    fn a_helper_waiting_for_its_parent_is_not_the_reason() {
        let mut build = proc(1, vec![Wait::EventLoop], vec![2]);
        build.conns = vec![conn(ConnState::Open, "10.0.0.2:5000", "93.184.216.34:443")];
        let a = ask(1, vec![build, proc(2, vec![Wait::PipeRead { stdin: true, from: None }], vec![])]);
        assert_eq!(a.path, [1]);
        assert_eq!(a.cause.id(), "network-reply");
    }

    #[test]
    fn a_busy_child_means_not_stuck() {
        let mut busy = proc(2, vec![Wait::Running], vec![]);
        busy.cores = 1.0;
        let a = ask(1, vec![proc(1, vec![Wait::Process(2)], vec![2]), busy]);
        assert_eq!(a.cause.id(), "working");
        assert!(a.words(1).0.starts_with("Not stuck."));
    }

    #[test]
    fn a_spinner_does_not_hide_a_dead_connection() {
        let mut p = proc(1, vec![Wait::EventLoop], vec![]);
        p.cores = 0.2;
        assert_eq!(ask(1, vec![p.clone()]).cause.id(), "working");
        p.conns = vec![conn(ConnState::Connecting, "10.0.0.2:5000", "10.255.255.1:80")];
        assert_eq!(ask(1, vec![p.clone()]).cause.id(), "connecting");
        p.cores = 0.9;
        assert_eq!(ask(1, vec![p]).cause.id(), "working");
    }

    #[test]
    fn a_server_with_visitors_is_still_a_server() {
        let mut p = proc(1, vec![Wait::EventLoop], vec![]);
        p.conns = vec![conn(ConnState::Listening, "0.0.0.0:3000", "0.0.0.0:0"), conn(ConnState::Open, "127.0.0.1:3000", "127.0.0.1:6000")];
        assert_eq!(ask(1, vec![p]).cause, Cause::Server(vec![3000]));
    }

    #[test]
    fn follows_threads_and_survives_loops() {
        let a = ask(1, vec![proc(1, vec![Wait::Thread(101), Wait::Dns], vec![])]);
        assert_eq!(a.cause, Cause::Dns);
        let a = ask(1, vec![proc(1, vec![Wait::Thread(101), Wait::Thread(100)], vec![])]);
        assert_eq!(a.cause, Cause::Inside);
        let a = ask(1, vec![proc(1, vec![Wait::Process(2)], vec![2]), proc(2, vec![Wait::Process(1)], vec![1])]);
        assert_eq!(a.cause, Cause::Inside);
    }

    #[test]
    fn a_message_loop_without_a_window_says_nothing() {
        assert_eq!(ask(1, vec![proc(1, vec![Wait::Window], vec![])]).cause, Cause::Inside);
    }

    #[test]
    fn a_short_wait_alone_does_not_mean_short_sleeps() {
        let mut p = proc(1, vec![Wait::Sleep], vec![]);
        p.threads[0].waited_ms = 800;
        p.threads[0].ran = 1;
        assert_eq!(ask(1, vec![p.clone()]).cause, Cause::Sleeping { often: false });
        p.threads[0].ran = 9;
        assert_eq!(ask(1, vec![p]).cause, Cause::Sleeping { often: true });
    }

    #[test]
    fn follows_a_pipe_to_the_program_writing_to_it() {
        let mut curl = proc(2, vec![Wait::EventLoop], vec![]);
        curl.conns = vec![conn(ConnState::Connecting, "10.0.0.2:5000", "10.255.255.1:80")];
        let a = ask(3, vec![curl, proc(3, vec![Wait::PipeRead { stdin: true, from: Some(2) }], vec![])]);
        assert_eq!((a.path, a.cause.id()), (vec![3, 2], "connecting"));
        let a = ask(3, vec![proc(3, vec![Wait::PipeRead { stdin: true, from: Some(2) }], vec![])]);
        assert_eq!(a.cause, Cause::Input);
    }

    #[test]
    fn a_loop_of_short_programs_is_not_one_sleep() {
        let mut p = proc(1, vec![Wait::Children], vec![2]);
        let sleep = proc(2, vec![Wait::Sleep], vec![]);
        assert_eq!(ask(1, vec![p.clone(), sleep.clone()]).cause, Cause::Sleeping { often: false });
        p.threads[0].ran = 9;
        assert_eq!(ask(1, vec![p, sleep]).cause, Cause::Repeating);
    }

    #[test]
    fn says_when_it_could_not_look() {
        let mut p = proc(1, vec![], vec![]);
        p.open = false;
        assert_eq!(ask(1, vec![p]).cause, Cause::NoAccess);
        assert!(explain(9, &Procs::new()).is_none());
    }

    #[test]
    fn writes_times_and_lists() {
        assert_eq!(ago(1000), "1 second");
        assert_eq!(ago(119_000), "119 seconds");
        assert_eq!(ago(120_000), "2 minutes");
        assert_eq!(ago(7_200_000), "2 hours");
        let l = |n: usize| list((0..n).map(|i| i.to_string()).collect(), "or");
        assert_eq!((l(0).as_str(), l(1).as_str(), l(3).as_str()), ("", "0", "0, 1 or 2"));
        assert_eq!(l(6), "0, 1, 2 and 3 more");
    }
}
