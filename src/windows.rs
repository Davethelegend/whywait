//! Finds out what processes are waiting for on Windows. It only reads, and needs no admin rights
//! for the user's own programs.
use crate::facts::*;
use crate::label;
use std::collections::{HashMap, HashSet};
use std::ffi::{c_void, CStr};
use std::mem::{size_of, zeroed};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr::{null, null_mut};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::NetworkManagement::Dns::*;
use windows_sys::Win32::NetworkManagement::IpHelper::*;
use windows_sys::Win32::Storage::FileSystem::*;
use windows_sys::Win32::System::Diagnostics::Debug::*;
use windows_sys::Win32::System::RestartManager::*;
use windows_sys::Win32::System::Threading::*;
use windows_sys::Win32::UI::WindowsAndMessaging::*;

#[link(name = "ntdll")]
extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtQueryInformationProcess(p: HANDLE, class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtQueryInformationThread(t: HANDLE, class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtQueryObject(h: HANDLE, class: u32, buf: *mut c_void, len: u32, ret: *mut u32) -> i32;
    fn NtQueryVolumeInformationFile(h: HANDLE, io: *mut [usize; 2], buf: *mut c_void, len: u32, class: u32) -> i32;
}

const TOO_SMALL: i32 = 0xC0000004u32 as i32;
const SUSPENDED: u32 = 5;
const WAITING: u32 = 5;

unsafe fn read<T: Copy>(p: *const u8, at: usize) -> T {
    std::ptr::read_unaligned(p.add(at) as *const T)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn from_wide(s: &[u16]) -> String {
    String::from_utf16_lossy(&s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())])
}

struct Handle(HANDLE);

impl Handle {
    fn new(h: HANDLE) -> Option<Handle> {
        (!h.is_null() && h != INVALID_HANDLE_VALUE).then_some(Handle(h))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

#[derive(Clone)]
struct RawThread {
    id: u32,
    created: i64,
    switches: u32,
    state: u32,
    reason: u32,
}

#[derive(Clone)]
pub struct Entry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    session: u32,
    created: i64,
    cpu: i64,
    bytes: i64,
    threads: Vec<RawThread>,
}

pub type Table = HashMap<u32, Entry>;

pub fn processes() -> Table {
    let mut buf = vec![0u64; 1 << 17];
    unsafe {
        for _ in 0..8 {
            let mut need = 0;
            let len = (buf.len() * 8) as u32;
            if NtQuerySystemInformation(5, buf.as_mut_ptr() as _, len, &mut need) != TOO_SMALL {
                break;
            }
            buf = vec![0; need as usize / 8 + (1 << 14)];
        }
        let mut table = Table::new();
        let mut p = buf.as_ptr() as *const u8;
        loop {
            let name: *const u16 = read(p, 0x40);
            let name = if name.is_null() {
                "System Idle Process".into()
            } else {
                String::from_utf16_lossy(std::slice::from_raw_parts(name, read::<u16>(p, 0x38) as usize / 2))
            };
            let threads = (0..read::<u32>(p, 4) as usize).map(|i| {
                let t = p.add(0x100 + i * 0x50);
                RawThread { id: read::<u64>(t, 0x30) as u32, created: read(t, 0x10), switches: read(t, 0x40), state: read(t, 0x44), reason: read(t, 0x48) }
            });
            let e = Entry {
                pid: read::<u64>(p, 0x50) as u32,
                ppid: read::<u64>(p, 0x58) as u32,
                name,
                session: read(p, 0x64),
                created: read(p, 0x20),
                cpu: read::<i64>(p, 0x28) + read::<i64>(p, 0x30),
                bytes: read::<i64>(p, 0xe8) + read::<i64>(p, 0xf0) + read::<i64>(p, 0xf8),
                threads: threads.collect(),
            };
            table.insert(e.pid, e);
            match read::<u32>(p, 0) {
                0 => return table,
                next => p = p.add(next as usize),
            }
        }
    }
}

/// The parent, unless that process ended and its number went to a newer one.
pub fn parent<'a>(table: &'a Table, e: &Entry) -> Option<&'a Entry> {
    table.get(&e.ppid).filter(|p| p.pid != e.pid && p.pid != 0 && p.created <= e.created)
}

pub fn children(table: &Table, pid: u32) -> Vec<u32> {
    let mut kids: Vec<&Entry> = table
        .values()
        .filter(|e| e.ppid == pid && parent(table, e).is_some() && !e.name.eq_ignore_ascii_case("conhost.exe"))
        .collect();
    kids.sort_by_key(|e| (e.created, e.pid));
    kids.iter().map(|e| e.pid).collect()
}

pub fn command_line(pid: u32) -> String {
    unsafe {
        let Some(p) = Handle::new(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)) else { return String::new() };
        let mut buf = vec![0u64; 9000];
        if NtQueryInformationProcess(p.0, 60, buf.as_mut_ptr() as _, 72000, &mut 0) < 0 {
            return String::new();
        }
        unicode(&buf)
    }
}

/// Reads a UNICODE_STRING at the start of a buffer.
unsafe fn unicode(buf: &[u64]) -> String {
    let p = buf.as_ptr() as *const u8;
    let text: *const u16 = read(p, 8);
    if text.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(text, read::<u16>(p, 0) as usize / 2))
}

/// Asking about a file that has a read pending can block until that read ends, so these questions
/// are asked on a spare thread and given up on.
fn timed<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(f()));
    rx.recv_timeout(Duration::from_millis(150)).ok()
}

fn object_text(h: HANDLE, class: u32) -> Option<String> {
    let h = h as usize;
    timed(move || unsafe {
        let mut buf = vec![0u64; 9000];
        if NtQueryObject(h as HANDLE, class, buf.as_mut_ptr() as _, 72000, &mut 0) < 0 {
            return String::new();
        }
        unicode(&buf)
    })
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Device {
    Console,
    Pipe,
    Disk,
    Other,
}

fn device(h: HANDLE) -> Option<Device> {
    let h = h as usize;
    timed(move || unsafe {
        let mut info = [0u32; 2];
        if NtQueryVolumeInformationFile(h as HANDLE, &mut [0; 2], info.as_mut_ptr() as _, 8, 4) < 0 {
            return Device::Other;
        }
        match info[0] {
            0x50 => Device::Console,
            0x11 => Device::Pipe,
            0x07 | 0x08 | 0x14 => Device::Disk,
            _ => Device::Other,
        }
    })
}

/// "\Device\HarddiskVolume3\x" to "C:\x".
fn dos_path(nt: &str) -> String {
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let mut buf = [0u16; 512];
        if unsafe { QueryDosDeviceW(wide(&drive).as_ptr(), buf.as_mut_ptr(), 512) } > 0 {
            if let Some(rest) = nt.strip_prefix(&from_wide(&buf)) {
                if rest.starts_with('\\') {
                    return drive + rest;
                }
            }
        }
    }
    nt.to_string()
}

/// The path of a file somebody is waiting to lock. The waiting handle can't be asked, so the same
/// file is opened again, without any access to what's in it.
fn locked_path(h: HANDLE) -> Option<String> {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let again = Handle::new(unsafe { ReOpenFile(h, 0, share, FILE_FLAG_OVERLAPPED) })?;
    object_text(again.0, 1).filter(|n| !n.is_empty()).map(|n| dos_path(&n))
}

/// Other processes that have this file open.
fn users_of(path: &str, me: u32, table: &Table) -> Vec<Who> {
    unsafe {
        let (mut session, mut key) = (0, [0u16; 64]);
        if RmStartSession(&mut session, 0, key.as_mut_ptr()) != 0 {
            return vec![];
        }
        let file = wide(path);
        let mut out = vec![];
        if RmRegisterResources(session, 1, &file.as_ptr(), 0, null(), 0, null()) == 0 {
            let mut list: Vec<RM_PROCESS_INFO> = vec![zeroed(); 64];
            let (mut need, mut n, mut why) = (0, 64, 0);
            if RmGetList(session, &mut need, &mut n, list.as_mut_ptr(), &mut why) == 0 {
                let mut users: Vec<u32> = list[..n as usize].iter().map(|i| i.Process.dwProcessId).filter(|&p| p != me).collect();
                // Virus scanners and indexers open everything. Leave them out if anything else has it.
                let session = |p: &u32| table.get(p).map(|e| e.session);
                if users.iter().any(|p| session(p) == session(&me)) {
                    users.retain(|p| session(p) == session(&me));
                }
                out = users.into_iter().map(|p| who(p, table)).collect();
            }
        }
        RmEndSession(session);
        out
    }
}

fn who(pid: u32, table: &Table) -> Who {
    Who { pid, name: table.get(&pid).map_or(String::new(), |e| label::stem(&e.name).to_string()) }
}

/// Follows Windows' own record of who holds what. Knows about mutexes and window messages.
fn chain_owner(tid: u32, table: &Table) -> Option<Who> {
    unsafe {
        let session = OpenThreadWaitChainSession(0, None);
        if session.is_null() {
            return None;
        }
        let mut nodes: [WAITCHAIN_NODE_INFO; 16] = zeroed();
        let (mut n, mut cycle) = (16, 0);
        let ok = GetThreadWaitChain(session, 0, 0, tid, &mut n, nodes.as_mut_ptr(), &mut cycle);
        CloseThreadWaitChainSession(session);
        if ok == 0 {
            return None;
        }
        let threads = nodes[..(n as usize).min(16)].iter().filter(|x| x.ObjectType == WctThreadType);
        threads.map(|x| x.Anonymous.ThreadObject).find(|t| t.ThreadId != tid && t.ProcessId != 0).map(|t| who(t.ProcessId, table))
    }
}

struct Target {
    pid: u32,
    handle: Handle,
    stdin: u64,
    console: bool,
    wow: bool,
}

impl Target {
    fn open(pid: u32) -> Option<Target> {
        unsafe {
            let handle = Handle::new(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | PROCESS_DUP_HANDLE, 0, pid))?;
            let none = wide("C:\\nowhere");
            SymSetOptions(
                SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_IGNORE_NT_SYMPATH | SYMOPT_INCLUDE_32BIT_MODULES,
            );
            SymInitializeW(handle.0, none.as_ptr(), 1);
            let mut wow = 0;
            IsWow64Process(handle.0, &mut wow);
            let mut t = Target { pid, handle, stdin: 0, console: false, wow: wow != 0 };
            if let Some((console, stdin)) = t.start_info() {
                (t.console, t.stdin) = (console, stdin);
            }
            Some(t)
        }
    }

    fn peek(&self, at: u64) -> Option<u64> {
        let mut v = 0u64;
        let ok = unsafe { ReadProcessMemory(self.handle.0, at as _, &mut v as *mut _ as _, 8, null_mut()) };
        (ok != 0).then_some(v)
    }

    /// Whether the process has a console, and the handle it was given as standard input.
    fn start_info(&self) -> Option<(bool, u64)> {
        let mut info = [0u64; 6];
        if unsafe { NtQueryInformationProcess(self.handle.0, 0, info.as_mut_ptr() as _, 48, &mut 0) } < 0 {
            return None;
        }
        let params = self.peek(info[1] + 0x20)?;
        let console = self.peek(params + 0x10)? as i64;
        Some((console > 0, self.peek(params + 0x20)?))
    }

    fn duplicate(&self, h: u64) -> Option<Handle> {
        let mut out = null_mut();
        unsafe { DuplicateHandle(self.handle.0, h as HANDLE, GetCurrentProcess(), &mut out, 0, 0, DUPLICATE_SAME_ACCESS) };
        Handle::new(out)
    }

    unsafe fn walk(&self, thread: HANDLE, machine: u32, ctx: *mut c_void, start: [u64; 3], out: &mut Vec<String>) {
        let mut f: STACKFRAME64 = zeroed();
        for (a, v) in [(&mut f.AddrPC, start[0]), (&mut f.AddrStack, start[1]), (&mut f.AddrFrame, start[2])] {
            a.Offset = v;
            a.Mode = AddrModeFlat;
        }
        for _ in 0..48 {
            let ok = StackWalk64(machine, self.handle.0, thread, &mut f, ctx, None, Some(SymFunctionTableAccess64), Some(SymGetModuleBase64), None);
            if ok == 0 || f.AddrPC.Offset == 0 {
                break;
            }
            let mut m: IMAGEHLP_MODULE64 = zeroed();
            m.SizeOfStruct = size_of::<IMAGEHLP_MODULE64>() as u32;
            if SymGetModuleInfo64(self.handle.0, f.AddrPC.Offset, &mut m) == 0 {
                out.push("?".into());
                continue;
            }
            let module = CStr::from_ptr(m.ModuleName.as_ptr() as _).to_string_lossy().to_ascii_lowercase();
            let mut buf = [0u64; 80];
            let s = buf.as_mut_ptr() as *mut SYMBOL_INFO;
            (*s).SizeOfStruct = size_of::<SYMBOL_INFO>() as u32;
            (*s).MaxNameLen = 256;
            let name = if SymFromAddr(self.handle.0, f.AddrPC.Offset, &mut 0, s) != 0 {
                CStr::from_ptr((*s).Name.as_ptr() as _).to_string_lossy().into_owned()
            } else {
                "?".into()
            };
            let name = if module == "ntdll" && name.starts_with("Zw") { name.replacen("Zw", "Nt", 1) } else { name };
            out.push(format!("{module}!{name}"));
        }
    }

    /// The functions a thread is in, and where its stack starts.
    fn stack(&self, thread: HANDLE) -> (Vec<String>, u64) {
        #[repr(align(16))]
        struct Aligned(CONTEXT);
        let (mut out, mut sp) = (vec![], 0);
        unsafe {
            let mut c: Aligned = zeroed();
            c.0.ContextFlags = CONTEXT_FULL_AMD64;
            if GetThreadContext(thread, &mut c.0) != 0 {
                let start = [c.0.Rip, c.0.Rsp, c.0.Rbp];
                sp = c.0.Rsp;
                self.walk(thread, 0x8664, &mut c as *mut _ as _, start, &mut out);
            }
            if self.wow {
                // The 64-bit half is only the layer that runs 32-bit programs.
                out.clear();
                let mut c: WOW64_CONTEXT = zeroed();
                c.ContextFlags = WOW64_CONTEXT_FULL;
                if Wow64GetThreadContext(thread, &mut c) != 0 {
                    let start = [c.Eip as u64, c.Esp as u64, c.Ebp as u64];
                    self.walk(thread, 0x14c, &mut c as *mut _ as _, start, &mut out);
                }
            }
        }
        (out, sp)
    }

    /// What a wait on several things includes. The list isn't in a register by now, so it is
    /// found on the stack: that many handles in a row, all of them real.
    fn wait_list(&self, count: u64, sp: u64) -> Vec<Handle> {
        if self.wow || !(1..=64).contains(&count) {
            return vec![];
        }
        let words: Vec<u64> = (0..160).map_while(|i| self.peek(sp + i * 8)).collect();
        let real = |&h: &u64| h != 0 && h < 1 << 24 && h % 4 == 0;
        for run in words.windows(count as usize).filter(|w| w.iter().all(real)) {
            let list: Vec<Handle> = run.iter().map_while(|&h| self.duplicate(h)).collect();
            let waitable = ["Process", "Thread", "Timer", "IRTimer", "Event", "Mutant", "Semaphore"];
            if list.len() == run.len() && list.iter().all(|h| waitable.contains(&object_text(h.0, 2).unwrap_or_default().as_str())) {
                return list;
            }
        }
        vec![]
    }

    fn wait_for(&self, h: &Handle, tid: u32, table: &Table) -> Wait {
        match object_text(h.0, 2).unwrap_or_default().as_str() {
            "Process" => Wait::Process(unsafe { GetProcessId(h.0) }),
            "Thread" => Wait::Thread(unsafe { GetThreadId(h.0) }),
            "Timer" | "IRTimer" => Wait::Sleep,
            "Mutant" => Wait::Mutex { owner: chain_owner(tid, table) },
            _ => Wait::Internal,
        }
    }

    fn look(&self, raw: &RawThread, before: Option<&Entry>, table: &Table, seen: &mut Seen) -> Thread {
        let old = before.and_then(|b| b.threads.iter().find(|t| t.id == raw.id && t.created == raw.created));
        let ran = old.map_or(0, |t| raw.switches.wrapping_sub(t.switches));
        let mut t = Thread { id: raw.id, waited_ms: 0, ran, wait: Wait::Running, stack: vec![] };
        if raw.state != WAITING {
            return t;
        }
        unsafe {
            let Some(h) = Handle::new(OpenThread(THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION, 0, raw.id)) else {
                t.wait = Wait::Internal;
                return t;
            };
            // First argument, call number, and how long it has been in the call in 100 ns units.
            let mut last = [0u64; 3];
            if NtQueryInformationThread(h.0, 21, last.as_mut_ptr() as _, 24, &mut 0) >= 0 {
                let call = (last[0] as i64).wrapping_mul(4096) ^ (last[1] & 0xffff) as i64;
                t.waited_ms = seen.waited((raw.id, raw.created), call, clock_ms(), (last[2] / 10_000) as i64).max(0) as u64;
            }
            let (stack, sp) = self.stack(h.0);
            t.wait = self.classify(raw.id, &stack, last[0], sp, table);
            t.stack = stack;
        }
        t
    }

    fn classify(&self, tid: u32, stack: &[String], arg: u64, sp: u64, table: &Table) -> Wait {
        let top = stack.first().map(|f| f.rsplit('!').next().unwrap_or("")).unwrap_or("");
        // Only system modules: a program can call its own functions anything it likes.
        let inside = |module: &str, names: &[&str]| {
            stack.iter().any(|f| f.split_once('!').is_some_and(|(m, n)| m == module && names.iter().any(|k| n.starts_with(k))))
        };
        let handle = || self.duplicate(arg);
        if stack.iter().any(|f| f.starts_with("msys-2.0!") || f.starts_with("cygwin1!")) {
            return Wait::Msys;
        }

        if inside("ws2_32", &["getaddrinfo", "GetAddrInfo", "gethostby", "WSALookupService"]) || inside("dnsapi", &["Dns"]) {
            return Wait::Dns;
        }
        let net = [
            (Net::Connect, &["connect", "WSAConnect"][..]),
            (Net::Read, &["recv", "WSARecv"][..]),
            (Net::Write, &["send", "WSASend"][..]),
            (Net::Accept, &["accept", "WSAAccept"][..]),
            (Net::Any, &["select", "WSAPoll"][..]),
        ];
        if let Some((op, _)) = net.iter().find(|(_, names)| inside("ws2_32", names)) {
            return Wait::Net(*op);
        }
        if inside("winhttp", &["WinHttp"]) || inside("wininet", &["Internet", "Http"]) {
            return Wait::Net(Net::Read);
        }
        match top {
            "NtDeviceIoControlFile" if inside("kernelbase", &["ReadConsole", "PeekConsoleInput"]) => Wait::Keyboard,
            "NtDeviceIoControlFile" if inside("kernelbase", &["WriteConsole"]) => Wait::ConsolePaused,
            "NtReadFile" | "NtWriteFile" => {
                let reading = top == "NtReadFile";
                match handle().and_then(|h| device(h.0).or_else(|| pending_device(h.0))) {
                    Some(Device::Console) if reading => Wait::Keyboard,
                    Some(Device::Console) => Wait::ConsolePaused,
                    Some(Device::Disk) => Wait::File { path: None },
                    _ if reading => Wait::PipeRead { stdin: arg == self.stdin, from: None },
                    _ => Wait::PipeWrite { to: None },
                }
            }
            "NtLockFile" => {
                let path = handle().and_then(|h| locked_path(h.0));
                let holders = path.as_deref().map_or(vec![], |p| users_of(p, self.pid, table));
                Wait::FileLock { path, holders }
            }
            // The argument says whether finished reads and writes can end the sleep early. .NET
            // always allows that, so it says nothing there.
            "NtDelayExecution" if arg & 0xff != 0 && !stack.iter().any(|f| f.starts_with("clr!") || f.starts_with("coreclr!")) => Wait::Limited,
            "NtDelayExecution" => Wait::Sleep,
            "NtFsControlFile" if inside("kernelbase", &["ConnectNamedPipe", "WaitNamedPipe"]) => Wait::PipeClient,
            "NtWaitForSingleObject" | "NtSignalAndWaitForSingleObject" => {
                handle().map_or(Wait::Internal, |h| self.wait_for(&h, tid, table))
            }
            "NtWaitForMultipleObjects" => {
                let all = self.wait_list(arg, sp);
                match all.iter().map(|h| self.wait_for(h, tid, table)).find(|w| *w != Wait::Internal) {
                    // A timer next to other things is a time limit on them, not a sleep. Python is
                    // the exception: it only waits like this in time.sleep, to notice Ctrl+C.
                    Some(Wait::Sleep) if all.len() > 1 && !stack.iter().any(|f| f.starts_with("python")) => Wait::Limited,
                    w => w.unwrap_or(Wait::Internal),
                }
            }
            "NtRemoveIoCompletion" | "NtRemoveIoCompletionEx" => Wait::EventLoop,
            "NtWaitForWorkViaWorkerFactory" => Wait::Idle,
            "NtUserMessageCall" => Wait::Message { owner: chain_owner(tid, table) },
            "NtUserGetMessage" | "NtUserWaitMessage" | "NtUserMsgWaitForMultipleObjectsEx" => Wait::Window,
            "NtAlpcSendWaitReceivePort" => {
                let asks = inside("shell32", &["ShellExec"]) || inside("windows.storage", &["ShellExec"]) || inside("kernelbase", &["CreateProcess"]);
                if asks && table.values().any(|e| e.name.eq_ignore_ascii_case("consent.exe")) {
                    Wait::AdminPrompt
                } else {
                    Wait::Service
                }
            }
            _ => Wait::Internal,
        }
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        unsafe { SymCleanup(self.handle.0) };
    }
}

/// Used when a handle is too busy to say what it is. A pipe made for reading can't be written to,
/// but a console handle always allows both.
fn pending_device(h: HANDLE) -> Option<Device> {
    let mut info = [0u32; 14];
    if unsafe { NtQueryObject(h, 0, info.as_mut_ptr() as _, 56, &mut 0) } < 0 {
        return None;
    }
    const BOTH: u32 = FILE_READ_DATA | FILE_WRITE_DATA;
    (info[1] & BOTH != BOTH).then_some(Device::Pipe)
}

fn visible_window(pid: u32) -> Option<String> {
    struct Search {
        pid: u32,
        found: Option<String>,
    }
    unsafe extern "system" fn each(w: HWND, arg: LPARAM) -> BOOL {
        let s = &mut *(arg as *mut Search);
        let mut pid = 0;
        GetWindowThreadProcessId(w, &mut pid);
        if pid != s.pid || IsWindowVisible(w) == 0 {
            return 1;
        }
        let mut class = [0u16; 64];
        GetClassNameW(w, class.as_mut_ptr(), 64);
        if ["ConsoleWindowClass", "PseudoConsoleWindow"].contains(&from_wide(&class).as_str()) {
            return 1;
        }
        // InternalGetWindowText doesn't send a message, so a frozen window can't freeze us.
        let mut text = [0u16; 256];
        InternalGetWindowText(w, text.as_mut_ptr(), 256);
        let text = from_wide(&text);
        if text.trim().is_empty() {
            return 1;
        }
        s.found = Some(text);
        0
    }
    let mut s = Search { pid, found: None };
    unsafe { EnumWindows(Some(each), &mut s as *mut _ as _) };
    s.found
}

struct Row {
    pid: u32,
    conn: Conn,
}

fn connections(table: &Table) -> Vec<Row> {
    fn rows(family: u32) -> Vec<u32> {
        let mut size = 1 << 16;
        for _ in 0..6 {
            let mut buf = vec![0u32; size as usize / 4 + 1];
            size = (buf.len() * 4) as u32;
            match unsafe { GetExtendedTcpTable(buf.as_mut_ptr() as _, &mut size, 0, family, TCP_TABLE_OWNER_PID_ALL, 0) } {
                0 => return buf,
                ERROR_INSUFFICIENT_BUFFER => size += 1 << 14,
                _ => break,
            }
        }
        vec![0]
    }
    fn state(s: u32) -> ConnState {
        match s {
            2 => ConnState::Listening,
            3 | 4 => ConnState::Connecting,
            5 => ConnState::Open,
            _ => ConnState::Closing,
        }
    }
    let port = |p: u32| u16::from_be(p as u16);
    let v4 = |a: u32, p: u32| SocketAddr::new(Ipv4Addr::from(a.to_ne_bytes()).into(), port(p));
    let v6 = |a: &[u32], p: u32| {
        let mut b = [0u8; 16];
        for (i, w) in a.iter().enumerate() {
            b[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
        }
        SocketAddr::new(IpAddr::from(Ipv6Addr::from(b)).to_canonical(), port(p))
    };
    let conn = |s, local, remote| Conn { state: state(s), local, remote, host: None, peer: None };
    let mut out = vec![];
    let t = rows(2);
    for r in t[1..].chunks_exact(6).take(t[0] as usize) {
        out.push(Row { pid: r[5], conn: conn(r[0], v4(r[1], r[2]), v4(r[3], r[4])) });
    }
    let t = rows(23);
    for r in t[1..].chunks_exact(14).take(t[0] as usize) {
        out.push(Row { pid: r[13], conn: conn(r[12], v6(&r[0..4], r[5]), v6(&r[6..10], r[11])) });
    }
    let ends: HashMap<_, _> = out.iter().map(|r| ((r.conn.local, r.conn.remote), r.pid)).collect();
    for r in &mut out {
        r.conn.peer = ends.get(&(r.conn.remote, r.conn.local)).map(|&p| who(p, table));
    }
    out
}

/// Sites that developer tools talk to without naming them on the command line.
const SITES: [&str; 28] = [
    "registry.npmjs.org", "registry.yarnpkg.com", "nodejs.org", "pypi.org", "files.pythonhosted.org", "github.com",
    "api.github.com", "codeload.github.com", "raw.githubusercontent.com", "objects.githubusercontent.com",
    "release-assets.githubusercontent.com", "gitlab.com", "bitbucket.org", "crates.io", "index.crates.io", "static.crates.io",
    "static.rust-lang.org", "proxy.golang.org", "sum.golang.org", "repo.maven.apache.org", "repo1.maven.org",
    "plugins.gradle.org", "api.nuget.org", "rubygems.org", "repo.packagist.org", "registry-1.docker.io", "auth.docker.io", "ghcr.io",
];

/// Which of these sites the addresses belong to. Only asks Windows what it already remembers, so
/// nothing is sent over the network.
fn host_names(wanted: &HashSet<IpAddr>, hosts: &[String]) -> HashMap<IpAddr, String> {
    // DNS_QUERY_CACHE_NO_FLAGS_MATCH: find the answer however the other program asked for it.
    const ANY_FLAGS: u32 = 0x8000;
    let mut out = HashMap::new();
    if wanted.is_empty() {
        return out;
    }
    // Sites named in the command come first, because two sites can share an address.
    for host in hosts.iter().map(String::as_str).chain(SITES) {
        for kind in [DNS_TYPE_A, DNS_TYPE_AAAA] {
            unsafe {
                let mut first: *mut DNS_RECORDW = null_mut();
                if DnsQuery_W(wide(host).as_ptr(), kind, DNS_QUERY_NO_WIRE_QUERY | ANY_FLAGS, null_mut(), &mut first as *mut _ as _, null_mut()) != 0 {
                    continue;
                }
                let mut r = first;
                while !r.is_null() {
                    let ip = match (*r).wType {
                        DNS_TYPE_A => Some(IpAddr::from((*r).Data.A.IpAddress.to_ne_bytes())),
                        DNS_TYPE_AAAA => Some(IpAddr::from((*r).Data.AAAA.Ip6Address.IP6Byte)),
                        _ => None,
                    };
                    if let Some(ip) = ip.filter(|ip| wanted.contains(ip)) {
                        out.entry(ip).or_insert_with(|| host.to_string());
                    }
                    r = (*r).pNext;
                }
                DnsFree(first as _, DnsFreeRecordList);
            }
        }
    }
    out
}

/// Looking at a thread makes Windows restart its count of how long the thread has waited. This
/// keeps the real start of each wait between runs, so asking twice doesn't give a shorter time.
struct Seen {
    file: std::path::PathBuf,
    old: HashMap<(u32, i64), [i64; 3]>,
    new: HashMap<(u32, i64), [i64; 3]>,
}

fn clock_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

impl Seen {
    fn load() -> Seen {
        let file = std::env::temp_dir().join("whywait-seen.txt");
        Seen { old: Seen::read(&file), file, new: HashMap::new() }
    }

    fn read(file: &std::path::Path) -> HashMap<(u32, i64), [i64; 3]> {
        let text = std::fs::read_to_string(file).unwrap_or_default();
        let old = text.lines().filter_map(|l| {
            let n: Vec<i64> = l.split(' ').map_while(|w| w.parse().ok()).collect();
            (n.len() == 5).then(|| ((n[0] as u32, n[1]), [n[2], n[3], n[4]]))
        });
        old.collect()
    }

    /// `call` is what the thread is doing. Returns how long it has really been doing it.
    fn waited(&mut self, thread: (u32, i64), call: i64, now: i64, waited: i64) -> i64 {
        let mut start = now - waited;
        if let Some([began, looked, before]) = self.old.get(&thread) {
            if *before == call && began < &start && (start - looked).abs() <= 60 {
                start = *began;
            }
        }
        self.new.insert(thread, [start, now, call]);
        now - start
    }

    fn save(mut self) {
        let day_ago = clock_ms() - 86_400_000;
        // Read again, in case another copy of whywait saved something meanwhile.
        for (k, v) in Seen::read(&self.file) {
            if v[1] > day_ago && self.new.len() < 5000 {
                self.new.entry(k).or_insert(v);
            }
        }
        let lines: Vec<String> = self.new.iter().map(|(k, v)| format!("{} {} {} {} {}", k.0, k.1, v[0], v[1], v[2])).collect();
        let _ = std::fs::write(self.file, lines.join("\n"));
    }
}

/// Looks at the given processes, everything they started and everything they wait for.
pub fn look(roots: &[u32]) -> HashMap<u32, Proc> {
    let before = processes();
    let start = Instant::now();
    std::thread::sleep(Duration::from_millis(700));
    let table = processes();
    let secs = start.elapsed().as_secs_f64();
    let now = unsafe {
        let mut t = zeroed();
        windows_sys::Win32::System::SystemInformation::GetSystemTimeAsFileTime(&mut t);
        ((t.dwHighDateTime as i64) << 32) | t.dwLowDateTime as i64
    };
    let conns = connections(&table);
    let mut out: HashMap<u32, Proc> = HashMap::new();
    let mut todo: Vec<u32> = roots.to_vec();
    let mut seen = Seen::load();
    let mut hosts = vec![];
    while let Some(pid) = todo.pop() {
        if out.contains_key(&pid) || out.len() >= 200 {
            continue;
        }
        let Some(e) = table.get(&pid) else { continue };
        let was = before.get(&pid).filter(|b| b.created == e.created);
        let mut raw = e.threads.clone();
        raw.sort_by_key(|t| (t.created, t.id));
        let target = Target::open(pid);
        let threads: Vec<Thread> = target.iter().flat_map(|t| raw.iter().take(256).map(|r| t.look(r, was, &table, &mut seen)).collect::<Vec<_>>()).collect();
        let kids = children(&table, pid);
        todo.extend(&kids);
        todo.extend(threads.iter().filter_map(|t| match t.wait {
            Wait::Process(p) => Some(p),
            _ => None,
        }));
        let line = command_line(pid);
        hosts.extend(label::hosts(&line));
        out.insert(
            pid,
            Proc {
                pid,
                name: label::stem(&e.name).to_string(),
                label: label::label(&e.name, &line),
                age_ms: ((now - e.created) / 10_000).max(0) as u64,
                open: target.is_some(),
                paused: !raw.is_empty() && raw.iter().all(|t| t.state == WAITING && t.reason == SUSPENDED),
                cores: was.map_or(0.0, |b| (e.cpu - b.cpu) as f64 / 1e7 / secs),
                bytes_per_sec: was.map_or(0, |b| ((e.bytes - b.bytes).max(0) as f64 / secs) as u64),
                threads,
                conns: conns.iter().filter(|r| r.pid == pid).map(|r| r.conn.clone()).collect(),
                window: visible_window(pid),
                typed: target.as_ref().is_some_and(|t| t.console && t.duplicate(t.stdin).is_some_and(|h| device(h.0) == Some(Device::Console))),
                children: kids,
            },
        );
    }
    let wanted = out.values().flat_map(|p| &p.conns).filter(|c| c.state != ConnState::Listening).map(|c| c.remote.ip()).filter(|ip| !ip.is_loopback()).collect();
    seen.save();
    let names = host_names(&wanted, &hosts);
    for c in out.values_mut().flat_map(|p| &mut p.conns) {
        c.host = names.get(&c.remote.ip()).cloned();
    }
    out
}

const SHELLS: [&str; 10] = ["cmd", "powershell", "pwsh", "bash", "zsh", "fish", "sh", "nu", "elvish", "xonsh"];

/// True for a shell somebody is typing into, false for one that was started to run a single thing.
fn interactive(e: &Entry) -> bool {
    if !SHELLS.contains(&label::stem(&e.name).to_ascii_lowercase().as_str()) {
        return false;
    }
    let args: Vec<String> = label::split(&command_line(e.pid)).into_iter().skip(1).map(|a| a.to_ascii_lowercase()).collect();
    let has = |names: &[&str]| args.iter().any(|a| names.contains(&a.as_str()));
    if has(&["-noexit", "/k", "-i"]) {
        return true;
    }
    !has(&["/c", "-c", "-command", "-file", "-f", "-encodedcommand", "-e", "-ec"]) && args.iter().all(|a| a.starts_with(['-', '/']))
}

fn ancestors(table: &Table, pid: u32) -> Vec<u32> {
    let mut out = vec![pid];
    while let Some(p) = table.get(out.last().unwrap()).and_then(|e| parent(table, e)) {
        if out.contains(&p.pid) {
            break;
        }
        out.push(p.pid);
    }
    out
}

/// Newest first, leaving out anything started by something else in the list.
fn outermost(table: &Table, mut pids: Vec<u32>) -> Vec<u32> {
    let all = pids.clone();
    pids.retain(|&p| !ancestors(table, p)[1..].iter().any(|a| all.contains(a)));
    pids.sort_by_key(|p| std::cmp::Reverse(table[p].created));
    pids
}

/// Commands that are running in the user's terminals right now.
pub fn commands(table: &Table) -> Vec<u32> {
    let mine = ancestors(table, std::process::id());
    let session = table.get(&std::process::id()).map(|e| e.session);
    let shells: Vec<u32> = table.values().filter(|e| Some(e.session) == session && interactive(e)).map(|e| e.pid).collect();
    let found = shells.iter().flat_map(|&s| children(table, s)).filter(|p| !mine.contains(p) && !shells.contains(p));
    let found = found.filter(|&p| Target::open(p).is_none_or(|t| t.console)).collect();
    outermost(table, found)
}

/// Processes people would call by this name: "npm" also finds the node that is running npm.
pub fn named(table: &Table, name: &str) -> Vec<u32> {
    let mine = ancestors(table, std::process::id());
    let want = label::stem(name).to_lowercase();
    let found = table.values().filter(|e| {
        let stem = label::stem(&e.name).to_lowercase();
        let runs_scripts = ["node", "python", "python3", "pythonw", "ruby", "perl", "php", "java", "bun", "deno", "cmd", "powershell", "pwsh", "bash", "sh"];
        !mine.contains(&e.pid) && (stem == want || runs_scripts.iter().any(|r| stem.starts_with(r)) && label::calls(&command_line(e.pid), &want))
    });
    outermost(table, found.map(|e| e.pid).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_look_keeps_the_real_start() {
        let mut s = Seen { file: "unused".into(), old: HashMap::new(), new: HashMap::new() };
        let t = (7, 1);
        assert_eq!(s.waited(t, 5, 10_000, 4000), 4000);
        s.old = std::mem::take(&mut s.new);
        // Windows restarted its count when we looked at 10,000.
        assert_eq!(s.waited(t, 5, 13_000, 2990), 7000);
        // A different call, or a wait that began later, is a new wait.
        assert_eq!(s.waited(t, 6, 13_000, 2990), 2990);
        assert_eq!(s.waited(t, 5, 13_000, 1000), 1000);
    }

    #[test]
    fn sees_itself() {
        let table = processes();
        let me = std::process::id();
        assert!(!table[&me].name.is_empty());
        assert!(ancestors(&table, me).len() > 1);
        assert!(!commands(&table).contains(&me));
    }
}
