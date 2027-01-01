//! Turns a raw command line into something short enough to recognise.

pub fn split(line: &str) -> Vec<String> {
    let (mut out, mut cur, mut quoted, mut any) = (vec![], String::new(), false, false);
    for c in line.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                any = true;
            }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
                any = false;
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn base(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

pub fn stem(name: &str) -> &str {
    let b = base(name);
    match b.rfind('.') {
        Some(i) if ["exe", "cmd", "bat", "com"].contains(&b[i + 1..].to_ascii_lowercase().as_str()) => &b[..i],
        _ => b,
    }
}

fn is_path(a: &str) -> bool {
    a.starts_with('/') && a[1..].contains('/') || a.as_bytes().get(1) == Some(&b':') && a.len() > 3
}

fn secret_name(a: &str) -> bool {
    let a = a.to_ascii_lowercase();
    ["password", "passwd", "token", "secret", "apikey", "api-key", "api_key", "credential"].iter().any(|k| a.contains(k))
}

/// People paste this output into bug reports, so passwords are covered up.
fn hide(a: &str) -> String {
    if let Some((k, _)) = a.split_once('=') {
        if secret_name(k) {
            return format!("{k}=***");
        }
    }
    if let Some((scheme, rest)) = a.split_once("://") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        if let Some(at) = rest[..end].rfind('@') {
            return format!("{scheme}://***@{}", &rest[at + 1..]);
        }
    }
    a.to_string()
}

/// Sites named in a command line, as in "https://host/x" or "git@host:x".
#[cfg_attr(not(windows), allow(dead_code))]
pub fn hosts(line: &str) -> Vec<String> {
    let args = split(line);
    let found = args.iter().filter_map(|a| {
        let rest = match a.split_once("://") {
            Some((_, rest)) => rest.split(['/', '?', '#']).next()?,
            None => a.split_once('@').filter(|(user, _)| !user.contains(['/', '\\', '=']))?.1,
        };
        let host = rest.rsplit('@').next()?.split([':', '/']).next()?.to_ascii_lowercase();
        let fine = host.rsplit_once('.').is_some_and(|(_, end)| end.starts_with(|c: char| c.is_ascii_alphabetic())) && host.len() < 254 && host.chars().all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
        fine.then_some(host)
    });
    found.collect()
}

/// Whether a command line runs this script or tool, by its short name in lower case.
pub fn calls(line: &str, want: &str) -> bool {
    let argv = split(line);
    let Some(script) = argv.iter().skip(1).find(|a| !a.starts_with('-') && !["/c", "/k", "/d", "/s"].contains(&a.to_ascii_lowercase().as_str())) else {
        return false;
    };
    let script = base(script).to_lowercase();
    let short = script.split('.').next().unwrap_or("");
    script == want || short == want || short.strip_suffix("-cli") == Some(want)
}

pub fn label(name: &str, line: &str) -> String {
    let argv = split(line);
    let mut words = vec![stem(name).to_string()];
    let mut args = argv.iter().skip(1).peekable();
    if let Some(first) = args.peek() {
        let tool = match base(first).to_ascii_lowercase().as_str() {
            "npm-cli.js" => "npm",
            "npx-cli.js" => "npx",
            "yarn.js" => "yarn",
            "npm" | "npx" | "yarn" | "pnpm" if words[0] == "node" => base(first),
            "pnpm.cjs" | "pnpm.mjs" => "pnpm",
            _ => "",
        };
        if !tool.is_empty() {
            words[0] = tool.into();
            args.next();
        }
    }
    if words[0].eq_ignore_ascii_case("cmd") && argv.iter().any(|a| a.eq_ignore_ascii_case("/c")) {
        // Tools like npm are started through "cmd /c", which nobody typed.
        while args.next().is_some_and(|a| !a.eq_ignore_ascii_case("/c")) {}
        if let Some(command) = args.next() {
            words = vec![stem(command).to_string()];
        }
    }
    let mut hide_next = false;
    for a in args {
        let shown = if hide_next { "***".into() } else if is_path(a) { base(a).to_string() } else { hide(a) };
        hide_next = !hide_next && a.starts_with('-') && !a.contains('=') && secret_name(a);
        words.push(shown);
    }
    let text: String = words.join(" ").chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if text.chars().count() > 60 {
        text.chars().take(57).collect::<String>().trim_end().to_string() + "..."
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_tool_people_typed() {
        let npm = r#""C:\Program Files\nodejs\node.exe" "C:\Program Files\nodejs\node_modules\npm\bin\npm-cli.js" install left-pad"#;
        assert_eq!(label("node.exe", npm), "npm install left-pad");
        assert_eq!(label("node.exe", r"node C:\work\app\server.js --port 3000"), "node server.js --port 3000");
        assert_eq!(label("git.exe", "git.exe commit -m \"two words\""), "git commit -m two words");
        assert_eq!(label("cmd.exe", r#"cmd.exe /d /s /c "C:\Program Files\nodejs\npm.cmd" run build"#), "npm run build");
        assert_eq!(label("cmd.exe", "cmd /c"), "cmd");
        assert_eq!(label("System", ""), "System");
    }

    #[test]
    fn names_tools_started_by_their_linux_scripts() {
        assert_eq!(label("node", "node /usr/bin/npm install"), "npm install");
        assert_eq!(label("npm", "npm install left-pad"), "npm install left-pad");
        assert_eq!(label("timeout", "timeout 5 npm"), "timeout 5 npm");
    }

    #[test]
    fn covers_up_passwords() {
        assert_eq!(label("x.exe", "x --password hunter2 go"), "x --password *** go");
        assert_eq!(label("x.exe", "x --api-key=abc go"), "x --api-key=*** go");
        assert_eq!(label("git.exe", "git clone https://me:tok@example.com/a.git"), "git clone https://***@example.com/a.git");
    }

    #[test]
    fn finds_scripts_by_name() {
        let npm = r#""C:\Program Files\nodejs\node.exe" "C:\x\npm\bin\npm-cli.js" install"#;
        assert!(calls(npm, "npm"));
        assert!(calls("node --inspect server.js", "server"));
        assert!(calls("cmd /d /s /c vite build", "vite"));
        assert!(!calls("node server.js npm", "npm"));
        assert!(!calls("node", "npm"));
    }

    #[test]
    fn finds_sites() {
        assert_eq!(hosts("git clone https://me:tok@Example.com:8443/a?b=c@d"), ["example.com"]);
        assert_eq!(hosts("git clone git@github.com:a/b.git"), ["github.com"]);
        assert!(hosts("npm i left-pad@1.0.0 @scope/x a@ :// ://@ @").is_empty());
    }

    #[test]
    fn copes_with_odd_input() {
        assert_eq!(label("a.exe", "a \"\""), "a ");
        assert_eq!(label("a.exe", "a \u{1b}[31mred"), "a  [31mred");
        let long = label("a.exe", &format!("a {}", "é".repeat(500)));
        assert_eq!(long.chars().count(), 60);
        assert_eq!(label("é.exe", "é"), "é");
    }
}
