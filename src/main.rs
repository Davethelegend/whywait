#[cfg(any(windows, target_os = "linux"))]
mod explain;
#[cfg(any(windows, target_os = "linux"))]
mod facts;
#[cfg(any(windows, target_os = "linux"))]
mod label;
#[cfg(any(windows, target_os = "linux"))]
mod output;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
use linux as system;
#[cfg(windows)]
use windows as system;

const HELP: &str = "\
Tells you what a stuck command is waiting for.

Usage: whywait [options] [name or pid]...

With no name, it looks at the commands running in your other terminals.

  whywait            what are my commands waiting for?
  whywait npm        what is npm waiting for?
  whywait 4120       what is process 4120 waiting for?

Options:
  -v, --verbose      also show every thread and where it is
      --json         print the answer as JSON
  -h, --help         show this help
  -V, --version      show the version

Exit codes: 0 if it found something to look at, 1 if not, 2 for a mistake in the command.";

fn main() {
    let (mut json, mut verbose, mut names) = (false, false, vec![]);
    for a in std::env::args_os().skip(1) {
        match a.to_string_lossy().as_ref() {
            "-h" | "--help" => return println!("{HELP}"),
            "-V" | "--version" => return println!("whywait {}", env!("CARGO_PKG_VERSION")),
            "-v" | "--verbose" => verbose = true,
            "--json" => json = true,
            a if a.starts_with('-') => {
                eprintln!("whywait: there is no option {a}. Try whywait --help.");
                std::process::exit(2);
            }
            a if a.trim().is_empty() => {
                eprintln!("whywait: that name is empty. Give a name or a pid.");
                std::process::exit(2);
            }
            a => names.push(a.trim().to_string()),
        }
    }
    std::process::exit(run(&names, json, verbose));
}

#[cfg(not(any(windows, target_os = "linux")))]
fn run(_: &[String], _: bool, _: bool) -> i32 {
    eprintln!("whywait only works on Windows and Linux so far.");
    2
}

#[cfg(any(windows, target_os = "linux"))]
fn run(names: &[String], json: bool, verbose: bool) -> i32 {
    const MOST: usize = 6;
    let table = system::processes();
    let (mut pids, mut missing) = (vec![], false);
    for n in names {
        let found = match n.parse::<u32>() {
            Ok(pid) => table.contains_key(&pid).then_some(pid).into_iter().collect(),
            Err(_) => system::named(&table, n),
        };
        if found.is_empty() {
            eprintln!("whywait: nothing called \"{n}\" is running.");
            missing = true;
        }
        pids.extend(found);
    }
    if names.is_empty() {
        pids = system::commands(&table);
        if pids.is_empty() && !json {
            println!("Nothing is running in your other terminals. To look at something else, give its name or pid: whywait npm");
        }
    }
    let mut seen = std::collections::HashSet::new();
    pids.retain(|p| seen.insert(*p));
    let more = pids.len().saturating_sub(MOST);
    pids.truncate(MOST);
    let all = system::look(&pids);
    let answers: Vec<_> = pids.iter().filter_map(|&p| explain::explain(p, &all)).collect();
    let text = if json { output::json(&answers, &all) } else { output::text(&answers, &all, verbose) };
    use std::io::Write;
    // The reader may have gone away, as in "whywait | head".
    let _ = std::io::stdout().write_all(text.as_bytes());
    if more > 0 {
        eprintln!("There are {more} more. Give a pid to look at just one.");
    }
    i32::from(missing || answers.is_empty())
}
