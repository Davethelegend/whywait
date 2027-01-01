//! Finds out what processes are waiting for on Linux. Everything comes from reading /proc.
//!
//! Most systems only let root see a thread's system call and its arguments. Everybody can see the
//! kernel function their own threads wait in, so that decides, and the system call fills in which
//! file it is about when it can be read.
use crate::facts::*;
use crate::label;
use std::cell::OnceCell;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::time::{Duration, Instant};

const SAMPLE: Duration = Duration::from_millis(700);
/// The kernel reports times to programs in hundredths of a second, whatever it uses itself.
const TICK_MS: u64 = 10;

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

extern "C" {
    fn poll(fds: *mut PollFd, n: std::ffi::c_ulong, timeout: i32) -> i32;
}

pub struct Entry {
    pid: u32,
    ppid: u32,
    group: u32,
    session: u32,
    tty: u32,
    /// The process group its terminal listens to.
    front: i32,
    ticks: u64,
    started: u64,
    uid: u32,
    comm: String,
}

pub type Table = HashMap<u32, Entry>;

fn text(path: String) -> String {
    fs::read(path).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
}

fn numbers(dir: &str) -> Vec<u32> {
    let Ok(d) = fs::read_dir(dir) else { return vec![] };
    let mut out: Vec<u32> = d.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect();
    out.sort();
    out
}

/// A stat line has the name in brackets, and the name can have spaces and brackets of its own.
fn stat(line: &str) -> Option<(&str, Vec<&str>)> {
    let (open, close) = (line.find('(')?, line.rfind(')')?);
    Some((line.get(open + 1..close)?, line[close + 1..].split_whitespace().collect()))
}

fn entry(pid: u32) -> Option<Entry> {
    let line = text(format!("/proc/{pid}/stat"));
    let (comm, f) = stat(&line)?;
    let n = |i: usize| f.get(i).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    // Finished, but its parent hasn't noticed yet.
    if matches!(f.first(), Some(&"Z") | Some(&"X")) && n(17) <= 1 {
        return None;
    }
    Some(Entry {
        pid,
        ppid: n(1) as u32,
        group: n(2) as u32,
        session: n(3) as u32,
        tty: n(4) as u32,
        front: n(5) as i32,
        ticks: (n(11) + n(12)) as u64,
        started: n(19) as u64,
        uid: fs::metadata(format!("/proc/{pid}")).map_or(u32::MAX, |m| m.uid()),
        comm: comm.to_string(),
    })
}

pub fn processes() -> Table {
    numbers("/proc").into_iter().filter_map(|p| Some((p, entry(p)?))).collect()
}

fn children(table: &Table, pid: u32) -> Vec<u32> {
    let mut kids: Vec<&Entry> = table.values().filter(|e| e.ppid == pid).collect();
    kids.sort_by_key(|e| (e.started, e.pid));
    kids.iter().map(|e| e.pid).collect()
}

/// The command as a line, and whether the program wrote its own title over it, as npm does.
fn command_line(pid: u32) -> (String, bool) {
    join(&text(format!("/proc/{pid}/cmdline")))
}

fn join(raw: &str) -> (String, bool) {
    let raw = raw.trim_end_matches('\0');
    if !raw.contains('\0') && raw.contains(' ') {
        return (raw.trim_end().to_string(), true);
    }
    if raw.is_empty() {
        return (String::new(), false);
    }
    let args = raw.split('\0').map(|a| {
        let a = a.replace('"', "'");
        if a.is_empty() || a.contains(char::is_whitespace) { format!("\"{a}\"") } else { a }
    });
    (args.collect::<Vec<_>>().join(" "), false)
}

fn name(e: &Entry) -> String {
    let exe = fs::read_link(format!("/proc/{}/exe", e.pid)).ok();
    let base = exe.as_ref().and_then(|p| p.file_name()?.to_str()).map(|n| n.trim_end_matches(" (deleted)"));
    match base {
        // One program that goes by many names.
        Some(n) if !["busybox", "toybox", "coreutils"].contains(&n) => n.to_string(),
        _ => e.comm.clone(),
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Kind {
    Terminal,
    Pipe(u64),
    Socket(u64),
    Epoll,
    Inotify,
    Other,
}

struct Fd {
    n: i32,
    kind: Kind,
    reads: bool,
    writes: bool,
}

fn kind(link: &str) -> Kind {
    let inode = |prefix: &str| link.strip_prefix(prefix)?.strip_suffix(']')?.parse().ok();
    if let Some(i) = inode("pipe:[") {
        Kind::Pipe(i)
    } else if let Some(i) = inode("socket:[") {
        Kind::Socket(i)
    } else if link.starts_with("/dev/pts/") && link != "/dev/pts/ptmx" || link.starts_with("/dev/tty") || link == "/dev/console" {
        Kind::Terminal
    } else if link == "anon_inode:[eventpoll]" {
        Kind::Epoll
    } else if link == "anon_inode:inotify" {
        Kind::Inotify
    } else {
        Kind::Other
    }
}

/// The open files of a process, or None if we may not look.
fn files(pid: u32) -> Option<Vec<Fd>> {
    let dir = format!("/proc/{pid}/fd");
    fs::read_dir(&dir).ok()?;
    let found = numbers(&dir).into_iter().filter_map(|n| {
        let path = format!("{dir}/{n}");
        let link = fs::read_link(&path).ok()?;
        let mut k = kind(&link.to_string_lossy());
        let mode = fs::symlink_metadata(&path).ok()?.mode();
        // A named pipe shows up under its path.
        if k == Kind::Other {
            if let Some(m) = fs::metadata(&path).ok().filter(|m| m.mode() & 0o170000 == 0o010000) {
                k = Kind::Pipe(m.ino());
            }
        }
        Some(Fd { n: n as i32, kind: k, reads: mode & 0o400 != 0, writes: mode & 0o200 != 0 })
    });
    Some(found.collect())
}

/// Who has which pipes and sockets open. Looking through every process is slow, so it is only done
/// when something needs it.
struct Ends {
    open: HashMap<u64, Vec<(u32, bool, bool)>>,
}

impl Ends {
    fn new(table: &Table) -> Ends {
        let mut open: HashMap<u64, Vec<(u32, bool, bool)>> = HashMap::new();
        for &pid in table.keys() {
            for f in files(pid).unwrap_or_default() {
                if let Kind::Pipe(i) | Kind::Socket(i) = f.kind {
                    open.entry(i).or_default().push((pid, f.reads, f.writes));
                }
            }
        }
        Ends { open }
    }
}

fn hex_address(s: &str) -> Option<SocketAddr> {
    let (ip, port) = s.split_once(':')?;
    let word = |i: usize| Some(u32::from_str_radix(ip.get(i * 8..i * 8 + 8)?, 16).ok()?.to_ne_bytes());
    let ip = if ip.len() == 8 {
        IpAddr::V4(Ipv4Addr::from(word(0)?))
    } else {
        let mut b = [0u8; 16];
        for i in 0..4 {
            b[i * 4..i * 4 + 4].copy_from_slice(&word(i)?);
        }
        IpAddr::V6(Ipv6Addr::from(b)).to_canonical()
    };
    Some(SocketAddr::new(ip, u16::from_str_radix(port, 16).ok()?))
}

struct Sock {
    inode: u64,
    state: ConnState,
    local: SocketAddr,
    remote: SocketAddr,
}

fn sockets(table: &str) -> Vec<Sock> {
    let one = |l: &str| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let state = match *f.get(3)? {
            "01" => ConnState::Open,
            "02" => ConnState::Connecting,
            "0A" => ConnState::Listening,
            _ => ConnState::Closing,
        };
        Some(Sock { inode: f.get(9)?.parse().ok()?, state, local: hex_address(f[1])?, remote: hex_address(f[2])? })
    };
    table.lines().skip(1).filter_map(one).collect()
}

/// The sockets of one network. Containers have their own.
struct Network {
    tcp: Vec<Sock>,
    udp: Vec<Sock>,
}

impl Network {
    fn of(pid: u32) -> Network {
        let both = |name: &str| sockets(&text(format!("/proc/{pid}/net/{name}"))).into_iter().chain(sockets(&text(format!("/proc/{pid}/net/{name}6")))).collect();
        Network { tcp: both("tcp"), udp: both("udp") }
    }
}

#[derive(Debug, PartialEq)]
struct Lock {
    id: String,
    waits: bool,
    pid: i64,
    inode: u64,
}

fn locks(list: &str) -> Vec<Lock> {
    let one = |l: &str| {
        let mut f: Vec<&str> = l.split_whitespace().collect();
        let waits = f.get(1) == Some(&"->");
        if waits {
            f.remove(1);
        }
        Some(Lock { id: f.first()?.to_string(), waits, pid: f.get(4)?.parse().ok()?, inode: f.get(5)?.rsplit(':').next()?.parse().ok()? })
    };
    list.lines().filter_map(one).collect()
}

/// A system call that waits for files, and which ones. Only known to root on most systems.
struct Call {
    fds: Vec<i32>,
    writes: bool,
}

#[cfg(target_arch = "x86_64")]
fn call(pid: u32, tid: u32) -> Option<Call> {
    let line = text(format!("/proc/{pid}/task/{tid}/syscall"));
    let mut f = line.split_whitespace();
    let nr: u32 = f.next()?.parse().ok()?;
    let a: Vec<u64> = f.filter_map(|v| u64::from_str_radix(v.strip_prefix("0x")?, 16).ok()).collect();
    let memory = |at: u64, len: usize| {
        let mut b = vec![0u8; len];
        fs::File::open(format!("/proc/{pid}/mem")).ok()?.read_exact_at(&mut b, at).ok()?;
        Some(b)
    };
    let (read, write) = (|fds| Some(Call { fds, writes: false }), |fds| Some(Call { fds, writes: true }));
    let first = *a.first()?;
    match nr {
        // read, readv, recvfrom, recvmsg, accept, accept4
        0 | 19 | 45 | 47 | 43 | 288 => read(vec![first as i32]),
        // write, writev, sendto, sendmsg, connect
        1 | 20 | 44 | 46 | 42 => write(vec![first as i32]),
        // poll, ppoll
        7 | 271 => {
            let n = (*a.get(1)? as usize).min(1024);
            let b = if n == 0 { vec![] } else { memory(first, n * 8)? };
            read(b.chunks(8).map(|c| i32::from_ne_bytes([c[0], c[1], c[2], c[3]])).filter(|&f| f >= 0).collect())
        }
        // select, pselect6. Only the set it wants to read from.
        23 | 270 => {
            let n = (first as usize).min(1024);
            let set = *a.get(1)?;
            if n == 0 {
                return read(vec![]);
            }
            if set == 0 {
                return None;
            }
            // The kernel copies the set when the call begins and only writes it back at the end.
            let b = memory(set, n.div_ceil(64) * 8)?;
            read((0..n).filter(|i| b[i / 8] & (1 << (i % 8)) != 0).map(|i| i as i32).collect())
        }
        _ => None,
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn call(_: u32, _: u32) -> Option<Call> {
    None
}

/// When a thread last ran, in milliseconds on the scheduler's own clock.
fn last_ran(pid: u32, tid: u32) -> Option<f64> {
    let sched = text(format!("/proc/{pid}/task/{tid}/sched"));
    sched.lines().find(|l| l.starts_with("se.exec_start"))?.rsplit(':').next()?.trim().parse().ok()
}

fn switches(pid: u32, tid: u32) -> u32 {
    let status = text(format!("/proc/{pid}/task/{tid}/status"));
    status.lines().filter(|l| l.contains("ctxt_switches")).filter_map(|l| l.rsplit(':').next()?.trim().parse::<u32>().ok()).sum()
}

fn bytes(pid: u32) -> u64 {
    let io = text(format!("/proc/{pid}/io"));
    io.lines().filter(|l| l.starts_with("rchar") || l.starts_with("wchar")).filter_map(|l| l.rsplit(':').next()?.trim().parse::<u64>().ok()).sum()
}

fn terminal(tty: u32) -> Option<String> {
    let (major, minor) = ((tty >> 8) & 0xfff, (tty & 0xff) | ((tty >> 12) & 0xfff00));
    match major {
        136..=143 => Some(format!("/dev/pts/{}", (major - 136) * 256 + minor)),
        4 => Some(format!("/dev/tty{minor}")),
        _ => None,
    }
}

/// Whether a terminal has stopped taking output, as it does after Ctrl+S.
fn stopped(tty: u32) -> bool {
    const NO_CONTROL_NO_BLOCK: i32 = 0o400 | 0o4000;
    const CAN_WRITE: i16 = 4;
    let Some(path) = terminal(tty) else { return false };
    let Ok(f) = fs::OpenOptions::new().write(true).custom_flags(NO_CONTROL_NO_BLOCK).open(path) else { return false };
    let mut p = PollFd { fd: std::os::fd::AsRawFd::as_raw_fd(&f), events: CAN_WRITE, revents: 0 };
    unsafe { poll(&mut p, 1, 0) == 0 }
}

struct Target<'a> {
    e: &'a Entry,
    fds: Vec<Fd>,
    conns: Vec<ConnState>,
    /// It has asked a name server something.
    dns: bool,
    udp: bool,
    table: &'a Table,
    ends: &'a OnceCell<Ends>,
    locks: &'a [Lock],
}

impl Target<'_> {
    fn fd(&self, n: i32) -> Option<&Fd> {
        self.fds.iter().find(|f| f.n == n)
    }

    fn in_front(&self) -> bool {
        self.e.tty != 0 && self.e.front == self.e.group as i32
    }

    fn typed(&self) -> bool {
        self.in_front() && (self.fd(0).is_some_and(|f| f.kind == Kind::Terminal) || self.asks())
    }

    /// Has opened the terminal itself, which programs do to ask for a password.
    fn asks(&self) -> bool {
        self.fds.iter().any(|f| f.n > 2 && f.kind == Kind::Terminal && f.reads)
    }

    /// The process at the other end of a pipe, when that is somebody else.
    fn other_end(&self, call: &Option<Call>, reading: bool) -> Option<Option<u32>> {
        let wanted = |f: &&Fd| matches!(f.kind, Kind::Pipe(_)) && if reading { f.reads } else { f.writes };
        let pipes: Vec<&Fd> = match call {
            Some(c) => c.fds.iter().filter_map(|&n| self.fd(n)).filter(wanted).collect(),
            None => self.fds.iter().filter(wanted).collect(),
        };
        let ends = self.ends.get_or_init(|| Ends::new(self.table));
        let above = ancestors(self.table, self.e.pid);
        let mut alone = !pipes.is_empty();
        let mut found: Vec<u32> = vec![];
        for p in pipes {
            let Kind::Pipe(i) = p.kind else { continue };
            let here = ends.open.get(&i).map(Vec::as_slice).unwrap_or(&[]);
            let others: Vec<u32> = here.iter().filter(|(pid, r, w)| *pid != self.e.pid && if reading { *w } else { *r }).map(|o| o.0).collect();
            let mine = here.iter().any(|(pid, r, w)| *pid == self.e.pid && if reading { *w } else { *r });
            alone &= mine && others.is_empty();
            found.extend(others.iter().filter(|p| !above.contains(p)));
        }
        // The newest one is the program itself and not the shell around it.
        (!alone).then(|| found.into_iter().max_by_key(|p| self.table.get(p).map(|e| (e.started, e.pid))))
    }

    fn file_lock(&self) -> Option<Wait> {
        let mine = self.locks.iter().find(|l| l.waits && l.pid == self.e.pid as i64)?;
        let who = |pid: u32| self.table.get(&pid).map(|e| Who { pid, name: name(e) });
        let holding = self.locks.iter().filter(|l| !l.waits && l.id == mine.id);
        let mut holders: Vec<Who> = holding.filter_map(|l| who(u32::try_from(l.pid).ok()?)).collect();
        if holders.is_empty() {
            // The one that took the lock has ended, but something it started still has the file.
            let has = |pid: u32| {
                numbers(&format!("/proc/{pid}/fdinfo")).into_iter().any(|n| {
                    let info = text(format!("/proc/{pid}/fdinfo/{n}"));
                    let held = info.lines().filter_map(|l| l.strip_prefix("lock:")).flat_map(locks).any(|l| !l.waits && l.inode == mine.inode);
                    held
                })
            };
            holders = self.table.keys().filter(|&&p| p != self.e.pid && has(p)).filter_map(|&p| who(p)).collect();
            holders.sort_by_key(|w| w.pid);
        }
        let path = self.fds.iter().map(|f| format!("/proc/{}/fd/{}", self.e.pid, f.n)).find(|p| fs::metadata(p).is_ok_and(|m| m.ino() == mine.inode));
        let path = path.and_then(|p| fs::read_link(p).ok()).map(|p| p.to_string_lossy().into_owned());
        Some(Wait::FileLock { path, holders })
    }

    /// Waiting for any one of several things.
    fn several(&self, call: &Option<Call>, epoll: bool) -> Wait {
        let watched: Option<Vec<i32>> = if epoll {
            let lists = self.fds.iter().filter(|f| f.kind == Kind::Epoll).map(|f| text(format!("/proc/{}/fdinfo/{}", self.e.pid, f.n)));
            Some(lists.flat_map(|l| l.lines().filter_map(|l| l.strip_prefix("tfd:")?.split_whitespace().next()?.parse().ok()).collect::<Vec<i32>>()).collect())
        } else {
            call.as_ref().map(|c| c.fds.clone())
        };
        let is = |n: &i32, k: fn(&Kind) -> bool| self.fd(*n).is_some_and(|f| k(&f.kind));
        if let Some(w) = &watched {
            if w.is_empty() && !epoll {
                return Wait::Sleep;
            }
            if self.typed() && !epoll && w.iter().all(|n| is(n, |k| *k == Kind::Terminal)) {
                return Wait::Keyboard;
            }
        }
        if self.dns {
            return Wait::Dns;
        }
        let busy = self.conns.iter().any(|c| *c != ConnState::Closing);
        let changes = match &watched {
            Some(w) => w.iter().any(|n| is(n, |k| *k == Kind::Inotify)),
            None => self.fds.iter().any(|f| f.kind == Kind::Inotify),
        };
        if changes && !busy {
            return Wait::Watch;
        }
        match &watched {
            // It isn't listening to the keyboard.
            Some(w) if !w.iter().any(|n| is(n, |k| *k == Kind::Terminal)) => Wait::Limited,
            _ => Wait::EventLoop,
        }
    }

    /// Reading or writing a terminal and talking over a connection share one wait in the kernel.
    fn terminal_or_network(&self, call: &Option<Call>) -> Wait {
        let connecting = self.conns.contains(&ConnState::Connecting);
        let on = call.as_ref().and_then(|c| Some((self.fd(*c.fds.first()?)?, c.writes)));
        match on {
            Some((f, true)) if f.kind == Kind::Terminal => return Wait::ConsolePaused,
            Some((f, false)) if f.kind == Kind::Terminal => return Wait::Keyboard,
            Some(_) if connecting => return Wait::Net(Net::Connect),
            Some((f, _)) if matches!(f.kind, Kind::Socket(_)) => return Wait::Net(Net::Read),
            Some(_) => return Wait::Internal,
            None => {}
        }
        let has_terminal = self.fds.iter().any(|f| f.kind == Kind::Terminal);
        if connecting {
            Wait::Net(Net::Connect)
        } else if has_terminal && stopped(self.e.tty) {
            Wait::ConsolePaused
        } else if self.conns.contains(&ConnState::Open) {
            match (self.typed(), self.asks()) {
                (true, true) => Wait::MaybeKeyboard,
                (true, false) => Wait::EventLoop,
                _ => Wait::Net(Net::Read),
            }
        } else if self.typed() {
            Wait::Keyboard
        } else {
            Wait::Internal
        }
    }

    fn classify(&self, tid: u32, state: &str, at: &str) -> Wait {
        let call = call(self.e.pid, tid);
        let has = |parts: &[&str]| parts.iter().any(|p| at.contains(p));
        if state == "R" {
            Wait::Running
        } else if has(&["nanosleep", "nsleep"]) {
            Wait::Sleep
        } else if has(&["do_wait", "kernel_wait", "kernel_clone", "do_fork", "vfork"]) {
            Wait::Children
        } else if has(&["lock_inode_wait", "fcntl_setlk", "flock"]) {
            self.file_lock().unwrap_or(Wait::Internal)
        } else if has(&["wait_for_partner", "fifo_open"]) {
            Wait::PipeClient
        } else if has(&["pipe_read", "pipe_wait"]) {
            let stdin = call.as_ref().is_none_or(|c| c.fds == [0]) && self.fd(0).is_some_and(|f| matches!(f.kind, Kind::Pipe(_)));
            self.other_end(&call, true).map_or(Wait::Internal, |from| Wait::PipeRead { stdin, from })
        } else if has(&["pipe_write"]) {
            self.other_end(&call, false).map_or(Wait::Internal, |to| Wait::PipeWrite { to })
        } else if has(&["csk_accept"]) {
            Wait::Net(Net::Accept)
        } else if has(&["sk_stream_wait_memory"]) {
            Wait::Net(Net::Write)
        } else if has(&["skb_wait_for_more_packets", "skb_recv"]) {
            match (self.dns, self.udp) {
                (true, _) => Wait::Dns,
                (_, true) => Wait::Net(Net::Read),
                _ => Wait::Socket,
            }
        } else if at.starts_with("unix_") {
            Wait::Socket
        } else if has(&["n_tty_read"]) {
            Wait::Keyboard
        } else if has(&["wait_woken", "sk_wait_data"]) {
            self.terminal_or_network(&call)
        } else if has(&["inotify_read"]) {
            Wait::Watch
        } else if has(&["epoll", "ep_poll"]) {
            self.several(&call, true)
        } else if has(&["poll_schedule", "do_poll", "do_select", "cqring_wait"]) {
            self.several(&call, false)
        } else if state == "D" || has(&["rpc_wait", "nfs", "request_wait_answer", "io_schedule"]) {
            Wait::File { path: None }
        } else {
            Wait::Internal
        }
    }
}

/// Looks at the given processes, everything they started and everything they wait for.
pub fn look(roots: &[u32]) -> HashMap<u32, Proc> {
    let before = processes();
    let (start, mut old, mut todo) = (Instant::now(), HashMap::new(), roots.to_vec());
    while let Some(pid) = todo.pop() {
        if old.len() < 200 && !old.contains_key(&pid) {
            let ran: HashMap<u32, u32> = numbers(&format!("/proc/{pid}/task")).into_iter().take(256).map(|t| (t, switches(pid, t))).collect();
            old.insert(pid, (bytes(pid), ran));
            todo.extend(children(&before, pid));
        }
    }
    std::thread::sleep(SAMPLE.saturating_sub(start.elapsed()));
    let table = processes();
    let secs = start.elapsed().as_secs_f64();
    let up = text("/proc/uptime".into()).split(' ').next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0) * 1000.0;
    let ends = OnceCell::new();
    let locks = locks(&text("/proc/locks".into()));
    let mut networks: HashMap<String, Network> = HashMap::new();
    let mut out = HashMap::new();
    todo = roots.to_vec();
    while let Some(pid) = todo.pop() {
        if out.contains_key(&pid) || out.len() >= 200 {
            continue;
        }
        let Some(e) = table.get(&pid) else { continue };
        let kids = children(&table, pid);
        todo.extend(&kids);
        let fds = files(pid);
        let open = fds.is_some();
        let space = fs::read_link(format!("/proc/{pid}/ns/net")).map_or_else(|_| pid.to_string(), |p| p.to_string_lossy().into_owned());
        let net = networks.entry(space).or_insert_with(|| Network::of(pid));
        let fds = fds.unwrap_or_default();
        let owns = |s: &&Sock| fds.iter().any(|f| f.kind == Kind::Socket(s.inode));
        let peer = |s: &Sock| {
            let back = net.tcp.iter().find(|o| s.state == ConnState::Open && o.local == s.remote && o.remote == s.local)?;
            let who = ends.get_or_init(|| Ends::new(&table)).open.get(&back.inode)?.first()?.0;
            Some(Who { pid: who, name: name(table.get(&who)?) })
        };
        let conns: Vec<Conn> = net.tcp.iter().filter(owns).map(|s| Conn { state: s.state, local: s.local, remote: s.remote, host: None, peer: peer(s) }).collect();
        let udp: Vec<&Sock> = net.udp.iter().filter(owns).collect();
        let target = Target {
            e,
            conns: conns.iter().map(|c| c.state).collect(),
            dns: udp.iter().any(|s| s.remote.port() == 53),
            udp: !udp.is_empty(),
            table: &table,
            ends: &ends,
            locks: &locks,
            fds,
        };
        let was = old.get(&pid).filter(|_| before.get(&pid).is_some_and(|b| b.started == e.started));
        let age = (up - (e.started * TICK_MS) as f64).max(0.0);
        let (mut threads, mut states) = (vec![], vec![]);
        for tid in numbers(&format!("/proc/{pid}/task")).into_iter().take(256) {
            let line = text(format!("/proc/{pid}/task/{tid}/stat"));
            let Some((_, f)) = stat(&line) else { continue };
            let state = f.first().copied().unwrap_or("");
            states.push(state.to_string());
            let at = text(format!("/proc/{pid}/task/{tid}/wchan"));
            let waited = last_ran(pid, tid).zip(last_ran(std::process::id(), std::process::id())).map_or(0.0, |(then, now)| (now - then).clamp(0.0, age));
            threads.push(Thread {
                id: tid,
                waited_ms: if state == "R" { 0 } else { waited as u64 },
                ran: was.and_then(|(_, r)| r.get(&tid)).map_or(0, |r| switches(pid, tid).wrapping_sub(*r)),
                wait: if open { target.classify(tid, state, &at) } else { Wait::Internal },
                stack: if at.is_empty() || at == "0" { vec![] } else { vec![at] },
            });
        }
        if threads.is_empty() {
            // It ended while we were looking.
            continue;
        }
        // The kernel lists threads by number, and the main one shares the number of its process.
        threads.sort_by_key(|t| (t.id != pid, t.id));
        // Nobody may look inside sudo, but with nothing started yet it can only want a password.
        let password = !open && kids.is_empty() && target.in_front() && ["sudo", "su", "doas", "passwd"].contains(&e.comm.as_str());
        if password {
            threads.iter_mut().for_each(|t| t.wait = Wait::MaybeKeyboard);
        }
        todo.extend(threads.iter().filter_map(|t| match t.wait {
            Wait::PipeRead { from: p, .. } | Wait::PipeWrite { to: p } => p,
            _ => None,
        }));
        let (line, title) = command_line(pid);
        let name = name(e);
        out.insert(
            pid,
            Proc {
                pid,
                label: label::label(if title { line.split(' ').next().unwrap_or("") } else { &name }, &line),
                name,
                age_ms: age as u64,
                open: open || password,
                paused: !states.is_empty() && states.iter().all(|s| s == "T" || s == "t"),
                cores: before.get(&pid).filter(|b| b.started == e.started).map_or(0.0, |b| (e.ticks.saturating_sub(b.ticks) * TICK_MS) as f64 / 1000.0 / secs),
                bytes_per_sec: was.map_or(0, |(b, _)| (bytes(pid).saturating_sub(*b) as f64 / secs) as u64),
                threads,
                conns,
                window: None,
                typed: target.typed(),
                children: kids,
            },
        );
    }
    out
}

const SHELLS: [&str; 12] = ["bash", "zsh", "fish", "sh", "dash", "ash", "ksh", "tcsh", "csh", "nu", "elvish", "xonsh"];

/// True for a shell somebody is typing into, false for one that was started to run a single thing.
fn interactive(e: &Entry) -> bool {
    let (line, _) = command_line(e.pid);
    let mut args = label::split(&line).into_iter();
    let first = args.next().unwrap_or_default();
    SHELLS.contains(&label::stem(&first).trim_start_matches('-')) && args.all(|a| a.starts_with('-') && (a.starts_with("--") || !a.contains('c')))
}

fn ancestors(table: &Table, pid: u32) -> Vec<u32> {
    let mut out = vec![pid];
    while let Some(e) = table.get(out.last().unwrap()) {
        if e.ppid == 0 || out.contains(&e.ppid) {
            break;
        }
        out.push(e.ppid);
    }
    out
}

/// Newest first, leaving out anything started by something else in the list.
fn outermost(table: &Table, mut pids: Vec<u32>) -> Vec<u32> {
    let all = pids.clone();
    pids.retain(|&p| !ancestors(table, p)[1..].iter().any(|a| all.contains(a)));
    pids.sort_by_key(|p| std::cmp::Reverse((table[p].started, *p)));
    pids
}

/// Commands that are running in the user's terminals right now.
pub fn commands(table: &Table) -> Vec<u32> {
    let mine = ancestors(table, std::process::id());
    let Some(me) = table.get(&std::process::id()) else { return vec![] };
    let found = table.values().filter(|e| {
        let theirs = e.uid == me.uid || table.get(&e.ppid).is_some_and(|p| p.uid == me.uid);
        // The first program of each pipeline leads its group. A terminal's own shell leads a session.
        let leads = e.group == e.pid || !table.contains_key(&e.group);
        e.tty != 0 && theirs && leads && e.group != me.group && !mine.contains(&e.pid) && !["agetty", "login"].contains(&e.comm.as_str()) && !(e.session == e.pid && e.ppid <= 1) && !interactive(e)
    });
    outermost(table, found.map(|e| e.pid).collect())
}

/// Processes people would call by this name: "npm" also finds the node that is running npm.
pub fn named(table: &Table, want: &str) -> Vec<u32> {
    let mine = ancestors(table, std::process::id());
    let want = label::stem(want).to_lowercase();
    let runs_scripts = ["node", "python", "ruby", "perl", "php", "java", "bun", "deno", "bash", "sh", "dash", "zsh"];
    let found = table.values().filter(|e| {
        if mine.contains(&e.pid) || e.pid == 2 || e.ppid == 2 {
            return false;
        }
        let (line, title) = command_line(e.pid);
        let name = name(e).to_lowercase();
        let first = line.split(' ').next().unwrap_or("").to_lowercase();
        name == want || e.comm.to_lowercase() == want || title && label::stem(&first) == want || runs_scripts.iter().any(|r| name.starts_with(r)) && label::calls(&line, &want)
    });
    outermost(table, found.map(|e| e.pid).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_names_with_brackets_and_spaces() {
        let (name, f) = stat("12 (a) b (c)) S 1 12 12").unwrap();
        assert_eq!((name, f), ("a) b (c)", vec!["S", "1", "12", "12"]));
        assert!(stat("").is_none());
        assert!(stat(")(").is_none());
    }

    #[test]
    fn joins_command_lines() {
        assert_eq!(join("git\0commit\0-m\0two words\0"), ("git commit -m \"two words\"".into(), false));
        assert_eq!(join("npm install left-pad\0\0\0\0"), ("npm install left-pad".into(), true));
        assert_eq!(join("a\0\0b\0"), ("a \"\" b".into(), false));
        assert_eq!(join(""), (String::new(), false));
    }

    #[test]
    fn reads_addresses() {
        assert_eq!(hex_address("0100007F:1F90").unwrap(), "127.0.0.1:8080".parse().unwrap());
        assert_eq!(hex_address("00000000000000000000000001000000:0050").unwrap(), "[::1]:80".parse().unwrap());
        assert_eq!(hex_address("0000000000000000FFFF00000100007F:0050").unwrap(), "127.0.0.1:80".parse().unwrap());
        assert!(hex_address("zz:1").is_none());
        assert!(hex_address("").is_none());
    }

    #[test]
    fn reads_locks() {
        let l = locks("2: FLOCK  ADVISORY  WRITE 10240 08:30:108757 0 EOF\n2: -> FLOCK  ADVISORY  WRITE 10245 08:30:108757 0 EOF\nrubbish\n");
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].waits, l[0].pid, l[0].inode), (false, 10240, 108757));
        assert_eq!((l[1].waits, l[1].pid, l[1].id.as_str()), (true, 10245, "2:"));
    }

    #[test]
    fn names_terminals() {
        assert_eq!(terminal(34818).unwrap(), "/dev/pts/2");
        assert_eq!(terminal(1025).unwrap(), "/dev/tty1");
        assert!(terminal(0).is_none());
    }

    #[test]
    fn sees_itself() {
        let table = processes();
        let me = std::process::id();
        assert!(!name(&table[&me]).is_empty());
        assert!(!commands(&table).contains(&me));
    }
}
