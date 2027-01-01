//! Runs whywait on programs that are really stuck.
#![cfg(any(windows, target_os = "linux"))]
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

/// WHYWAIT_EXE is for trying a copy that was built somewhere else.
fn exe() -> PathBuf {
    std::env::var_os("WHYWAIT_EXE").map_or(env!("CARGO_BIN_EXE_whywait").into(), PathBuf::from)
}

/// Without a window, or in a process group that can be ended in one go.
#[cfg(windows)]
fn alone(c: &mut Command) {
    use std::os::windows::process::CommandExt;
    c.creation_flags(0x0800_0000);
}

#[cfg(target_os = "linux")]
fn alone(c: &mut Command) {
    use std::os::unix::process::CommandExt;
    c.process_group(0);
}

struct Stuck(Child);

impl Stuck {
    fn new(args: &[&str]) -> Stuck {
        let exe = exe().with_file_name("examples").join("stuck").with_extension(std::env::consts::EXE_EXTENSION);
        let mut command = Command::new(&exe);
        if cfg!(target_os = "linux") && args == ["keyboard"] {
            // It needs a terminal, and script makes one.
            command = Command::new("script");
            command.args(["-qec", &format!("'{}' keyboard", exe.display()), "/dev/null"]);
        } else {
            command.args(args);
        }
        command.stdin(Stdio::piped()).stdout(Stdio::null());
        alone(&mut command);
        let child = command.spawn();
        std::thread::sleep(Duration::from_millis(600));
        Stuck(child.expect("build the example first: cargo build --example stuck"))
    }

    fn ask(&self) -> String {
        text(&whywait(&["--json", &self.0.id().to_string()]))
    }

    fn cause(&self) -> String {
        let json = self.ask();
        json.split("\"cause\": \"").nth(1).unwrap_or(&json).split('"').next().unwrap().to_string()
    }
}

impl Drop for Stuck {
    fn drop(&mut self) {
        let id = self.0.id();
        let _ = match cfg!(windows) {
            true => Command::new("taskkill").args(["/T", "/F", "/PID", &id.to_string()]).output(),
            false => Command::new("kill").args(["-9", "--", &format!("-{id}")]).output(),
        };
        let _ = self.0.wait();
    }
}

fn whywait(args: &[&str]) -> Output {
    Command::new(exe()).args(args).output().unwrap()
}

fn text(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

#[test]
fn names_each_cause() {
    let expected = [
        ("keyboard", "keyboard"),
        ("stdin", "input"),
        ("sleep", "sleeping"),
        ("spin", "working"),
        ("socket", "network-reply"),
        #[cfg(windows)]
        ("socketsleep", "network-reply"),
        ("connect", "connecting"),
        ("accept", "server"),
        ("child", "sleeping"),
        ("output", "sleeping"),
        ("pipefull", "sleeping"),
        ("deadlock", "unknown"),
    ];
    let running: Vec<_> = expected.iter().map(|(mode, cause)| (mode, cause, Stuck::new(&[mode]))).collect();
    for (mode, cause, p) in &running {
        assert_eq!(p.cause(), **cause, "{mode}: {}", p.ask());
    }
}

#[test]
fn names_the_locked_file_and_who_has_it() {
    let file = std::env::temp_dir().join(format!("whywait-é-{}.lock", std::process::id()));
    let path = file.to_str().unwrap();
    let first = Stuck::new(&["lock", path]);
    let second = Stuck::new(&["lock", path]);
    let json = second.ask();
    assert!(json.contains("\"file-lock\""), "{json}");
    assert!(json.contains(file.file_name().unwrap().to_str().unwrap()), "{json}");
    assert!(json.contains(&format!("(pid {}) has it open", first.0.id())), "{json}");
    drop((first, second));
    let _ = std::fs::remove_file(file);
}

#[test]
fn asking_twice_does_not_lose_time() {
    let waited = |s: &Stuck| -> u64 { s.ask().split("\"waited_ms\": ").nth(1).unwrap().split(',').next().unwrap().parse().unwrap() };
    let p = Stuck::new(&["sleep"]);
    std::thread::sleep(Duration::from_secs(1));
    let first = waited(&p);
    let second = waited(&p);
    assert!(second > first, "{first} then {second}");
}

#[test]
fn tells_one_long_sleep_from_many_short_ones() {
    let (long, short) = (Stuck::new(&["sleep"]), Stuck::new(&["poll"]));
    assert!(long.ask().contains("Sleeping on purpose"), "{}", long.ask());
    assert!(short.ask().contains("short spells"), "{}", short.ask());
}

#[test]
fn does_not_disturb_the_program() {
    let mut p = Stuck::new(&["stdin"]);
    p.ask();
    assert!(p.0.try_wait().unwrap().is_none());
    drop(p.0.stdin.take());
    std::thread::sleep(Duration::from_millis(300));
    assert!(p.0.try_wait().unwrap().is_some_and(|s| s.success()));
}

#[test]
fn copes_with_bad_arguments() {
    assert_eq!(whywait(&["no-such-program"]).status.code(), Some(1));
    assert_eq!(whywait(&["4294967295"]).status.code(), Some(1));
    assert_eq!(whywait(&["99999999999999999999"]).status.code(), Some(1));
    assert_eq!(whywait(&[""]).status.code(), Some(2));
    assert_eq!(whywait(&["--nope"]).status.code(), Some(2));
    assert_eq!(whywait(&["日本語 \" \\"]).status.code(), Some(1));
    assert_eq!(text(&whywait(&["--json", "no-such-program"])), "[]\n");
    assert!(text(&whywait(&["--help"])).contains("Usage"));
}
