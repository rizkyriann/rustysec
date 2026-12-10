//! Allowlisted shell templates (D2-4): read-only Git only, argument-array
//! execution, no shell interpolation anywhere. This is the ONLY module in
//! the codebase that spawns a process (grep gate, AC-3).

use crate::envelope::{Counts, ErrorCode};
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub struct ShellTemplate;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShellArgs {
    template: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    staged: bool,
    #[serde(default = "default_max_count")]
    max_count: u64,
}
fn default_max_count() -> u64 {
    20
}

const TEMPLATES: [&str; 3] = ["git_status", "git_diff", "git_log"];

impl Tool for ShellTemplate {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "shell_template",
            description: "Run an allowlisted read-only Git template (git_status, git_diff, git_log) in a confined root.",
            parameters: json!({"type":"object","properties":{
                "template":{"type":"string","enum":["git_status","git_diff","git_log"]},
                "path":{"type":"string"},
                "staged":{"type":"boolean","default":false},
                "max_count":{"type":"integer","minimum":1,"maximum":50,"default":20}},
                "required":["template"],"additionalProperties":false}),
            risk_class: RiskClass::ShellTemplate,
            allowed_modes: &[Mode::Lab, Mode::BugBounty, Mode::Audit],
            timeout_default: Duration::from_secs(30),
            timeout_max: Duration::from_secs(300),
            rate_limit_class: RateLimitClass::Local,
        }
    }

    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ShellArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !TEMPLATES.contains(&a.template.as_str()) {
            return Err(ToolError::validation(format!(
                "template must be one of {}; arbitrary commands do not exist",
                TEMPLATES.join("|")
            )));
        }
        if !(1..=50).contains(&a.max_count) {
            return Err(ToolError::validation("max_count must be in 1..=50"));
        }
        if a.staged && a.template != "git_diff" {
            return Err(ToolError::validation("staged is only valid for git_diff"));
        }
        let path = a.path.clone().unwrap_or_else(|| ".".to_string());
        if path.trim().is_empty() || path.contains('\0') {
            return Err(ToolError::validation("path must be a non-empty string"));
        }
        let target = path.clone();
        Ok(PreparedCall {
            tool: "shell_template".into(),
            risk_class: RiskClass::ShellTemplate,
            target: Some(target),
            canonical_args: args.to_string(),
            args_redacted: args.clone(),
            scope_check: ScopeCheck::Filesystem(vec![path]),
            execute: Box::new(move |ctx, resolved| run_template(&a, ctx, &resolved[0])),
        })
    }
}

fn git_worktree_root(start: &Path, roots: &[PathBuf]) -> Option<PathBuf> {
    let mut cur = if start.is_dir() {
        start.to_path_buf()
    } else {
        start.parent()?.to_path_buf()
    };
    loop {
        if cur.join(".git").exists() {
            return Some(cur);
        }
        if roots.iter().any(|r| &cur == r) {
            return None;
        }
        if !cur.pop() {
            return None;
        }
    }
}

fn run_template(args: &ShellArgs, ctx: &ToolContext, resolved: &Path) -> ToolOutcome {
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    let Some(worktree) = git_worktree_root(resolved, &ctx.roots) else {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            "not inside a git worktree under the configured roots",
        );
    };
    // Pathspec relative to the worktree, passed after `--` as one argv item.
    let pathspec: Option<String> = if resolved == worktree {
        None
    } else {
        resolved
            .strip_prefix(&worktree)
            .ok()
            .map(|p| p.to_string_lossy().to_string())
    };

    let mut argv: Vec<String> = vec![
        "--no-optional-locks".into(),
        "-C".into(),
        worktree.to_string_lossy().to_string(),
        "-c".into(),
        "core.pager=cat".into(),
        "-c".into(),
        "core.fsmonitor=false".into(),
        "-c".into(),
        "diff.external=".into(),
    ];
    match args.template.as_str() {
        "git_status" => {
            argv.extend(["status".into(), "--porcelain=v1".into(), "--branch".into()]);
        }
        "git_diff" => {
            argv.extend([
                "diff".into(),
                "--no-ext-diff".into(),
                "--no-textconv".into(),
            ]);
            if args.staged {
                argv.push("--staged".into());
            }
        }
        "git_log" => {
            argv.extend([
                "log".into(),
                "--oneline".into(),
                "--no-decorate".into(),
                "-n".into(),
                args.max_count.to_string(),
            ]);
        }
        _ => unreachable!("template validated in prepare"),
    }
    if let Some(spec) = &pathspec {
        argv.push("--".into());
        argv.push(spec.clone());
    }

    let mut command = Command::new("git");
    command
        .args(&argv)
        .current_dir(&worktree)
        .env_clear()
        .env(
            "PATH",
            std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
        )
        .env(
            "HOME",
            std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".into()),
        )
        .env("LANG", "C.UTF-8")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_PAGER", "cat")
        .env("PAGER", "cat")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = match command.spawn() {
        Ok(c) => c,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return ToolOutcome::error(
                ErrorCode::ToolMissing,
                "git executable not found on PATH; install git to use shell templates",
            );
        }
        Err(e) => {
            return ToolOutcome::error(ErrorCode::ToolFailed, format!("cannot start git: {e}"));
        }
    };

    let cap = ctx.capture_cap_bytes;
    let stdout_thread = child.stdout.take().map(|mut out| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                match out.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if buf.len() < cap {
                            let take = (cap - buf.len()).min(n);
                            buf.extend_from_slice(&chunk[..take]);
                            if take < n {
                                truncated = true;
                            }
                        } else {
                            truncated = true;
                        }
                    }
                    Err(_) => break,
                }
            }
            (buf, truncated)
        })
    });
    let stderr_thread = child.stderr.take().map(|mut err| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = err.by_ref().take(64 * 1024).read_to_end(&mut buf);
            buf
        })
    });

    let deadline = Instant::now() + ctx.timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
                    let _ = child.kill();
                    let _ = child.wait();
                    return ToolOutcome::error(ErrorCode::Timeout, "cancelled by user");
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let mut outcome = ToolOutcome::error(
                        ErrorCode::Timeout,
                        format!(
                            "{} timed out after {}s and was killed",
                            args.template,
                            ctx.timeout.as_secs()
                        ),
                    );
                    outcome.exit_status = None;
                    return outcome;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!("cannot wait for git: {e}"),
                );
            }
        }
    };
    let exit_status = status.and_then(|s| s.code()).map(|c| c as i64);
    let (stdout, truncated) = stdout_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let stderr = stderr_thread
        .and_then(|t| t.join().ok())
        .unwrap_or_default();
    let text = String::from_utf8_lossy(&stdout).to_string();
    let secret = crate::contains_secret_patterns(&text);
    let lines: Vec<&str> = text.lines().collect();
    let total = lines.len() as u64;
    let shown_lines: Vec<String> = lines
        .iter()
        .take(200)
        .map(|l| rustysec_core::redact::truncate(&rustysec_core::redact::redact(l), 300))
        .collect();
    let shown = shown_lines.len() as u64;

    let mut raw = stdout.clone();
    if !stderr.is_empty() {
        raw.extend_from_slice(b"\n[stderr]\n");
        raw.extend_from_slice(&stderr);
    }
    let raw_truncated = truncated || raw.len() > cap;
    raw.truncate(cap);

    if exit_status != Some(0) {
        let mut outcome = ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!(
                "{} exited with status {}: {}",
                args.template,
                exit_status
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "signal".into()),
                rustysec_core::redact::truncate(&String::from_utf8_lossy(&stderr), 200)
            ),
        );
        outcome.raw = raw;
        outcome.raw_truncated = raw_truncated;
        outcome.exit_status = exit_status;
        outcome.contains_secret_patterns = secret;
        return outcome;
    }

    let summary = match args.template.as_str() {
        "git_status" => {
            let changed = lines.iter().filter(|l| !l.starts_with("##")).count();
            if changed == 0 {
                "git status: clean tree".to_string()
            } else {
                format!("git status: {changed} changed path(s)")
            }
        }
        "git_diff" => {
            let added = lines
                .iter()
                .filter(|l| l.starts_with('+') && !l.starts_with("+++"))
                .count();
            let removed = lines
                .iter()
                .filter(|l| l.starts_with('-') && !l.starts_with("---"))
                .count();
            format!("git diff: +{added} -{removed} lines")
        }
        _ => format!("git log: {total} commit(s)"),
    };
    let mut outcome = ToolOutcome::ok(
        summary,
        json!({"template": args.template, "lines": shown_lines}),
        Counts::new(total, shown),
        raw,
    );
    outcome.raw_truncated = raw_truncated;
    outcome.contains_secret_patterns = secret;
    outcome.exit_status = exit_status;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_tools::tests::gate_for;
    use crate::policy::{ApprovalDecision, ApprovalHandler, ApprovalRequest, DenyAll};
    use rustysec_core::Mode;

    struct ApproveOnce;
    impl ApprovalHandler for ApproveOnce {
        fn request(&mut self, _r: &ApprovalRequest) -> ApprovalDecision {
            ApprovalDecision::Once
        }
    }

    fn git(args: &[&str], dir: &Path) {
        let ok = Command::new("git")
            .args(args)
            .current_dir(dir)
            .env("GIT_AUTHOR_NAME", "Test")
            .env("GIT_AUTHOR_EMAIL", "test@example.com")
            .env("GIT_COMMITTER_NAME", "Test")
            .env("GIT_COMMITTER_EMAIL", "test@example.com")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?} failed in test setup");
    }

    #[test]
    fn git_templates_require_approval_and_run_argv_only() {
        if Command::new("git").arg("--version").output().is_err() {
            return; // git absent: tool-missing path covered by spawn error
        }
        let dir = tempfile::tempdir().unwrap();
        git(&["init", "-q"], dir.path());
        std::fs::write(dir.path().join("a.txt"), "hello\n").unwrap();
        git(&["add", "a.txt"], dir.path());
        git(&["commit", "-qm", "init"], dir.path());
        std::fs::write(dir.path().join("a.txt"), "hello\nworld\n").unwrap();

        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        // Assisted + shell-template: denial blocks, nothing executes.
        let mut deny = DenyAll;
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_status"}"#,
            &mut deny,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Blocked);
        assert_eq!(out.envelope.error_code, Some(ErrorCode::ApprovalDenied));

        let mut approve = ApproveOnce;
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_status"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert!(out.envelope.summary.contains("1 changed"));
        let out = gate.process(
            "shell_template",
            r#"{"template":"git_log","max_count":5}"#,
            &mut approve,
            0,
        );
        assert_eq!(out.envelope.status, crate::Status::Ok);
        assert!(out.envelope.data.to_string().contains("init"));
    }

    #[test]
    fn template_injection_attempts_are_inert() {
        let dir = tempfile::tempdir().unwrap();
        let mut gate = gate_for(dir.path(), Mode::Audit);
        gate.set_task("task_TEST");
        let mut approve = ApproveOnce;
        for args in [
            r#"{"template":"git_status; rm -rf /"}"#,
            r#"{"template":"$(id)"}"#,
            r#"{"template":"git_log","max_count":99999}"#,
            r#"{"template":"git_diff","path":"--upload-pack=touch pwned"}"#,
            r#"{"template":"git_status","path":"../../etc"}"#,
            r#"{"template":"git_status","command":"id"}"#,
        ] {
            let out = gate.process("shell_template", args, &mut approve, 0);
            assert_ne!(
                out.envelope.status,
                crate::Status::Ok,
                "injection must not succeed: {args} -> {}",
                out.envelope.summary
            );
        }
        assert!(!dir.path().join("pwned").exists());
    }
}
