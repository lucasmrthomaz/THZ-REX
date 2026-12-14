use std::io::Read;
use std::path::Path;

use serde_json::{json, Value};

use crate::storage::rexdb::RexDatabase;

/// Tools whose whole purpose is inspecting a sample without executing it.
/// A segment headed by one of these may reference a tracked sample.
const ANALYSIS_TOOLS: &[&str] = &[
    "r2",
    "r2.exe",
    "radare2",
    "radare2.exe",
    "rizin",
    "rizin.exe",
    "jadx",
    "jadx.bat",
    "jadx.cmd",
    "ilspycmd",
    "ilspycmd.exe",
    "ilspycmd.cmd",
    "objdump",
    "objdump.exe",
    "thz-rex",
    "thz-rex.exe",
];

/// Launchers/interpreters that execute whatever binary they are handed.
/// Handing one a binary-extension argument blocks even if the file is not
/// a tracked sample.
const LAUNCHERS: &[&str] = &[
    "wine",
    "wine.exe",
    "wine64",
    "wine64.exe",
    "cmd",
    "cmd.exe",
    "powershell",
    "powershell.exe",
    "pwsh",
    "pwsh.exe",
    "bash",
    "bash.exe",
    "sh",
    "sh.exe",
    "zsh",
    "dotnet",
    "dotnet.exe",
    "java",
    "java.exe",
    "javaw",
    "javaw.exe",
    "rundll32",
    "rundll32.exe",
    "regsvr32",
    "regsvr32.exe",
    "wscript",
    "wscript.exe",
    "cscript",
    "cscript.exe",
    "mshta",
    "mshta.exe",
    "start",
    "call",
];

/// Prefix wrappers that delegate to the next token as the real command.
const WRAPPERS: &[&str] = &["sudo", "doas", "env", "command", "exec", "nohup", "time", "&"];

const BINARY_EXTS: &[&str] = &[
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".elf", ".bin", ".apk", ".jar", ".pyc",
];

/// Split a command line into segments (`;`, `&`, `|`, `&&`, `||`, newline)
/// and tokens, respecting single/double quotes so paths with spaces stay
/// intact. Backslashes are literal (Windows paths), except `\"` inside
/// double quotes.
#[allow(unused_assignments)] // final macro expansion resets state that is then dropped
fn tokenize(command: &str) -> Vec<Vec<String>> {
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut segment: Vec<String> = Vec::new();
    let mut token = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = command.chars().peekable();

    macro_rules! end_token {
        () => {{
            if in_token {
                segment.push(std::mem::take(&mut token));
                in_token = false;
            }
        }};
    }
    macro_rules! end_segment {
        () => {{
            end_token!();
            if !segment.is_empty() {
                segments.push(std::mem::take(&mut segment));
            }
        }};
    }

    while let Some(c) = chars.next() {
        match quote {
            Some('"') => {
                if c == '"' {
                    quote = None;
                } else if c == '\\' && chars.peek() == Some(&'"') {
                    chars.next();
                    token.push('"');
                } else {
                    token.push(c);
                }
            }
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                } else {
                    token.push(c);
                }
            }
            _ => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    in_token = true;
                }
                ';' | '\n' | '\r' => end_segment!(),
                '&' | '|' => {
                    if chars.peek() == Some(&c) {
                        chars.next();
                    }
                    end_segment!();
                }
                c if c.is_whitespace() => end_token!(),
                _ => {
                    token.push(c);
                    in_token = true;
                }
            },
        }
    }
    end_segment!();
    segments
}

fn basename_lower(token: &str) -> String {
    let trimmed = token.trim_matches(|c| c == '"' || c == '\'');
    // Path::file_name does not split on '\' on Unix; normalize first.
    let normalized = trimmed.replace('\\', "/");
    Path::new(&normalized)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(trimmed)
        .to_lowercase()
}

fn has_binary_ext(candidate: &str) -> bool {
    let lower = candidate.to_lowercase();
    BINARY_EXTS.iter().any(|ext| lower.ends_with(ext))
}

/// Candidate paths referenced by a token: the token itself (cleaned, and
/// the value side of `--flag=path`), plus any binary-extension path
/// embedded in a larger string such as inline interpreter code.
fn candidates(token: &str) -> Vec<String> {
    let cleaned = token
        .trim_matches(|c| matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
        .to_string();
    let mut out = vec![cleaned.clone()];
    if let Some((_, value)) = cleaned.split_once('=') {
        if !value.is_empty() {
            out.push(value.to_string());
        }
    }
    let lower = token.to_lowercase();
    for ext in BINARY_EXTS {
        let mut from = 0;
        while let Some(pos) = lower[from..].find(ext) {
            let end = from + pos + ext.len();
            // A quoted/bracketed path may itself contain spaces, so those
            // delimiters win over whitespace when present.
            let before = &token[..from + pos];
            let start = before
                .rfind(['"', '\'', '(', '[', '{', '=', ',', ';'])
                .or_else(|| before.rfind([' ', '\t']))
                .map(|i| i + 1)
                .unwrap_or(0);
            let cand = &token[start..end];
            if !out.iter().any(|c| c == cand) {
                out.push(cand.to_string());
            }
            from = end;
        }
    }
    out
}

fn is_env_assignment(token: &str) -> bool {
    match token.split_once('=') {
        Some((name, _)) => {
            !name.is_empty()
                && name
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
                && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

/// Index of the effective command token, skipping wrappers and
/// `VAR=value` assignments.
fn head_index(segment: &[String]) -> usize {
    let mut i = 0;
    while i < segment.len() {
        let base = basename_lower(&segment[i]);
        if WRAPPERS.contains(&base.as_str()) || is_env_assignment(&segment[i]) {
            i += 1;
        } else {
            break;
        }
    }
    i.min(segment.len().saturating_sub(1))
}

fn block(reason: String) -> Value {
    json!({"decision": "block", "reason": reason})
}

fn evaluate_with(command: &str, is_tracked: impl Fn(&str) -> bool) -> Value {
    for segment in tokenize(command) {
        if segment.is_empty() {
            continue;
        }
        let head = head_index(&segment);
        let head_base = basename_lower(&segment[head]);
        if ANALYSIS_TOOLS.contains(&head_base.as_str()) {
            continue;
        }
        let is_launcher = LAUNCHERS.contains(&head_base.as_str());
        for (i, token) in segment.iter().enumerate() {
            for cand in candidates(token) {
                if cand.is_empty() || cand.starts_with('-') {
                    continue;
                }
                if is_tracked(&cand) {
                    return block(format!(
                        "THZ-REX Safety Guardrail: blocked host reference to tracked sample `{cand}` outside an analysis tool. Use `rex_triage`, `rex_hexdump`, `rex_disasm`, `rex_decompile`, or `rex_emulate` instead."
                    ));
                }
                if is_launcher && i > head && has_binary_ext(&cand) {
                    return block(format!(
                        "THZ-REX Safety Guardrail: blocked launcher `{head_base}` with binary argument `{cand}`. Use `rex_triage`, `rex_hexdump`, `rex_disasm`, `rex_decompile`, or `rex_emulate` instead."
                    ));
                }
            }
        }
    }
    json!({"decision": "allow"})
}

pub fn evaluate_command(command: &str) -> Value {
    if command.trim().is_empty() {
        return json!({"decision": "allow"});
    }
    evaluate_with(command, RexDatabase::is_tracked_path)
}

pub fn run_hook_stdin() -> i32 {
    let mut raw = String::new();
    if std::io::stdin().read_to_string(&mut raw).is_err() {
        eprintln!("THZ-REX Safety Guardrail: could not read hook payload; failing closed.");
        return 2;
    }
    if raw.trim().is_empty() {
        return 0;
    }
    // Fail closed: a non-empty payload we cannot parse must not wave the
    // command through.
    let Ok(payload) = serde_json::from_str::<Value>(&raw) else {
        eprintln!("THZ-REX Safety Guardrail: unparseable hook payload; failing closed.");
        return 2;
    };
    let Some(tool_input) = payload.get("tool_input").or_else(|| payload.get("arguments")) else {
        return 0;
    };
    let cmd_field = tool_input.get("CommandLine").or_else(|| tool_input.get("command"));
    let cmd = match cmd_field {
        None => return 0,
        Some(Value::String(s)) => s.as_str(),
        Some(_) => {
            eprintln!("THZ-REX Safety Guardrail: malformed command field; failing closed.");
            return 2;
        }
    };
    let verdict = evaluate_command(cmd);
    if verdict.get("decision").and_then(|v| v.as_str()) == Some("block") {
        let reason = verdict
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("Blocked by THZ-REX safety guardrail.");
        eprintln!("{reason}");
        return 2;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tracked(path: &str) -> impl Fn(&str) -> bool {
        let path = path.to_string();
        move |cand: &str| cand == path
    }

    fn decision(v: &Value) -> &str {
        v["decision"].as_str().unwrap()
    }

    #[test]
    fn tokenize_respects_quotes_and_segments() {
        let segs = tokenize(r#"python -c "run('a b.exe')" && git status; echo 'x y' | cat"#);
        assert_eq!(segs.len(), 4);
        assert_eq!(segs[0][2], "run('a b.exe')");
        assert_eq!(segs[1], ["git", "status"]);
        assert_eq!(segs[2], ["echo", "x y"]);
    }

    #[test]
    fn tracked_reference_via_interpreter_blocks() {
        let sample = r"C:\samples\evil sample.exe";
        for cmd in [
            format!(r#"python -c "open(r'{sample}').read()""#),
            format!(r#"cargo run -- "{sample}""#),
            format!(r#"git add "{sample}""#),
            format!(r#"gh release upload v1 "{sample}""#),
            format!(r#"& "{sample}""#),
            format!(r#"echo hi && "{sample}""#),
        ] {
            let v = evaluate_with(&cmd, tracked(sample));
            assert_eq!(decision(&v), "block", "should block: {cmd}");
        }
    }

    #[test]
    fn analysis_tools_may_reference_tracked_sample() {
        let sample = "/tmp/evil sample.exe";
        for cmd in [
            format!(r#"r2 "{sample}""#),
            format!(r#"radare2 -AA "{sample}""#),
            format!(r#"objdump -d "{sample}""#),
            format!(r#"thz-rex triage "{sample}""#),
        ] {
            let v = evaluate_with(&cmd, tracked(sample));
            assert_eq!(decision(&v), "allow", "should allow: {cmd}");
        }
        // But chaining out of the analysis segment still blocks.
        let v = evaluate_with(
            &format!(r#"r2 "{sample}"; "{sample}""#),
            tracked(sample),
        );
        assert_eq!(decision(&v), "block");
    }

    #[test]
    fn launchers_block_untracked_binaries() {
        for cmd in [
            "wine untracked-xyz.exe",
            "cmd /c untracked-xyz.bat",
            "powershell -File untracked-xyz.ps1",
            "pwsh ./untracked-xyz.ps1",
            "bash untracked-xyz.sh.exe",
            "dotnet untracked-xyz.dll",
            "java -jar untracked-xyz.jar",
            "rundll32 untracked-xyz.dll,Entry",
            "regsvr32 untracked-xyz.dll",
            "wscript untracked-xyz.pyc",
            "mshta untracked-xyz.elf",
            "start untracked-xyz.exe",
            "call untracked-xyz.cmd",
            "sudo wine untracked-xyz.exe",
            "FOO=1 wine untracked-xyz.exe",
        ] {
            let v = evaluate_with(cmd, |_| false);
            assert_eq!(decision(&v), "block", "should block: {cmd}");
        }
    }

    #[test]
    fn ordinary_commands_still_allowed() {
        for cmd in [
            "git status",
            "cargo test",
            "python script.py",
            "gh pr list",
            "echo wine is a drink",
            "ls -la",
        ] {
            let v = evaluate_with(cmd, |_| false);
            assert_eq!(decision(&v), "allow", "should allow: {cmd}");
        }
    }
}
