use crate::explain::{ago, Answer, Cause, Procs};
use crate::facts::Wait;
use std::fmt::Write;

fn label(all: &Procs, pid: u32) -> &str {
    let p = &all[&pid];
    if p.label.is_empty() { &p.name } else { &p.label }
}

pub fn text(answers: &[Answer], all: &Procs, verbose: bool) -> String {
    let mut o = String::new();
    for (i, a) in answers.iter().enumerate() {
        let root = &all[&a.path[0]];
        let last = *a.path.last().unwrap();
        let (why, tip) = a.words(last);
        if i > 0 {
            o.push('\n');
        }
        let _ = writeln!(o, "{}  (pid {}, started {} ago)", label(all, root.pid), root.pid, ago(root.age_ms));
        let _ = writeln!(o, "  {why}");
        if a.waited_ms >= 1000 && !matches!(a.cause, Cause::Server(_)) {
            let _ = writeln!(o, "  It has been waiting for at least {}.", ago(a.waited_ms));
        }
        // Many tools start a second copy of themselves, which isn't worth a mention.
        let steps: Vec<u32> = a.path.windows(2).filter(|w| label(all, w[0]) != label(all, w[1])).map(|w| w[1]).collect();
        if !steps.is_empty() {
            let names: Vec<_> = steps.iter().map(|&p| format!("{} (pid {p})", label(all, p))).collect();
            let _ = writeln!(o, "  Held up by: {}", names.join(" > "));
        }
        if let Some(t) = tip {
            let _ = writeln!(o, "  {t}");
        }
        if verbose {
            for p in a.path.iter().map(|p| &all[p]) {
                let _ = writeln!(o, "\n  {} (pid {})", p.name, p.pid);
                for t in p.threads.iter().filter(|t| t.wait != Wait::Idle) {
                    let _ = writeln!(o, "    thread {}: {:?}, {} ms", t.id, t.wait, t.waited_ms);
                    for f in t.stack.iter().take(12) {
                        let _ = writeln!(o, "      {f}");
                    }
                }
                for c in &p.conns {
                    let _ = writeln!(o, "    {:?} {} to {}", c.state, c.local, c.remote);
                }
            }
        }
    }
    o
}

fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(o, "\\u{:04x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o + "\""
}

pub fn json(answers: &[Answer], all: &Procs) -> String {
    let items: Vec<String> = answers
        .iter()
        .map(|a| {
            let last = *a.path.last().unwrap();
            let (why, tip) = a.words(last);
            let path: Vec<String> = a.path.iter().map(|&p| format!("{{\"pid\": {p}, \"command\": {}}}", quote(label(all, p)))).collect();
            format!(
                "  {{\"pid\": {}, \"command\": {}, \"cause\": \"{}\", \"reason\": {}, \"tip\": {}, \"waited_ms\": {}, \"running_ms\": {}, \"path\": [{}]}}",
                a.path[0],
                quote(label(all, a.path[0])),
                a.cause.id(),
                quote(&why),
                tip.map_or("null".into(), |t| quote(&t)),
                a.waited_ms,
                all[&a.path[0]].age_ms,
                path.join(", ")
            )
        })
        .collect();
    if items.is_empty() { "[]\n".into() } else { format!("[\n{}\n]\n", items.join(",\n")) }
}
