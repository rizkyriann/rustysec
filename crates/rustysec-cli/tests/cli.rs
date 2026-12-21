//! CLI integration tests: offline behavior, exit codes, masking (plan §11).
//! Process execution appears only in tests, never in the application.

use std::path::PathBuf;
use std::process::{Command, Output};

fn run(home: &std::path::Path, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustysec"));
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env_remove("RUSTYSEC_API_KEY")
        .env_remove("RUSTYSEC_BASE_URL")
        .env_remove("RUSTYSEC_MODEL")
        .env_remove("RUSTYSEC_LANG")
        // Hermetic PATH: Phase 5 adapters must appear missing in
        // tests regardless of operator-installed scanners (and
        // version probes of real tools are slow).
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_stdin(home: &std::path::Path, args: &[&str], stdin_text: &str) -> Output {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustysec"));
    cmd.args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env_remove("RUSTYSEC_API_KEY")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin_text.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

#[test]
fn help_documents_exit_codes_and_stubs() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["--help"], &[]);
    assert_eq!(out.status.code(), Some(0));
    let text = stdout(&out);
    assert!(text.contains("Exit codes"), "{text}");
    assert!(text.contains("scan"), "{text}");
    assert!(text.contains("130"), "{text}");
    assert!(text.contains("4 budget"), "{text}");
    assert!(text.contains("--budget-tokens"), "{text}");
    assert!(text.contains("--no-budget"), "{text}");
    assert!(text.contains("--no-cache"), "{text}");
    // Grouped commands, in order, with no phase/wave history.
    let headings: Vec<usize> = ["\nStart:", "\nRecon:", "\nReport:", "\nAdvanced:"]
        .iter()
        .map(|h| {
            text.find(h)
                .unwrap_or_else(|| panic!("heading {h} missing: {text}"))
        })
        .collect();
    assert!(headings.windows(2).all(|w| w[0] < w[1]), "{text}");
    for cmd in [
        "tui",
        "chat",
        "config",
        "provider",
        "scope",
        "tools",
        "skills",
        "scan",
        "audit",
        "hunt",
        "engage",
        "workflow",
        "auth",
        "engagement",
        "findings",
        "report",
        "candidate",
        "discipline",
        "triage",
        "graph",
        "intent",
        "proof",
        "session",
        "memory",
        "data",
        "usage",
        "proxy",
    ] {
        assert!(text.contains(&format!("\n  {cmd} ")), "cmd {cmd}: {text}");
    }
    for history in ["Phase ", "Wave ", "bb-methodology", "BM-", "AX-"] {
        assert!(!text.contains(history), "history {history} in help: {text}");
    }
    // Short help is grouped too and stays short.
    let out = run(dir.path(), &["-h"], &[]);
    let text = stdout(&out);
    assert!(
        text.contains("\nStart:") && text.contains("\nAdvanced:"),
        "{text}"
    );
    assert!(!text.contains("Exit codes"), "{text}");
}

#[test]
fn lang_flag_env_and_config() {
    let dir = tempfile::tempdir().unwrap();
    // Help documents the flag.
    let out = run(dir.path(), &["--help"], &[]);
    assert!(stdout(&out).contains("--lang"), "{}", stdout(&out));
    // Invalid value is a usage error (exit 2), never a fallback.
    let out = run(dir.path(), &["--lang", "fr", "config", "show"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // Flag wins and shows in effective config with its source.
    let out = run(dir.path(), &["--lang", "id", "config", "show"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("ui.language"), "{text}");
    assert!(text.contains("\"id\""), "{text}");
    // Env beats the auto default; flag beats env.
    let out = run(dir.path(), &["config", "show"], &[("RUSTYSEC_LANG", "id")]);
    assert!(stdout(&out).contains("\"id\""), "{}", stdout(&out));
    let out = run(
        dir.path(),
        &["--lang", "en", "config", "show"],
        &[("RUSTYSEC_LANG", "id")],
    );
    let text = stdout(&out);
    assert!(text.contains("ui.language = \"en\""), "{text}");
    // Invalid env/config values fail validation, not silently.
    let out = run(
        dir.path(),
        &["config", "validate"],
        &[("RUSTYSEC_LANG", "fr")],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn phase6_commands_are_live_not_stubs() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["session", "list"],
        vec!["findings", "list"],
        vec!["memory", "list"],
        vec!["data", "status"],
        vec!["data", "audit-verify"],
    ] {
        let out = run(dir.path(), &args, &[]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert!(!stderr(&out).contains("not implemented yet"));
    }
    // Unknown subcommand / not-found id: exit 2.
    let out = run(dir.path(), &["session", "show", "sess_nope"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn phase5_tools_and_scan_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    // tools list/doctor offline, graceful when binaries are missing.
    for args in [
        vec!["tools", "list"],
        vec!["tools", "doctor"],
        vec!["--json", "tools", "list"],
    ] {
        let out = run(dir.path(), &args, &[]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        let text = stdout(&out);
        for tool in [
            "gitleaks_scan",
            "semgrep_scan",
            "subfinder_enum",
            "httpx_probe",
            "nuclei_scan",
            "nmap_scan",
            "katana_crawl",
            "ffuf_discover",
            "whatweb_fingerprint",
            "trivy_scan",
            "dalfox_xss",
        ] {
            assert!(text.contains(tool), "{args:?} missing {tool}: {text}");
        }
    }
    // scan without scope: exit 3 before any model/key check.
    let out = run(dir.path(), &["scan", "example.com"], &[]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("scope"), "{}", stderr(&out));
    // scan out-of-scope target: exit 3.
    let scope = dir.path().join("scope.toml");
    std::fs::write(
        &scope,
        "allowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
    )
    .unwrap();
    let scope_arg = scope.to_string_lossy().to_string();
    let out = run(
        dir.path(),
        &["--scope", &scope_arg, "scan", "evil.com"],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    // Pinned disabled tool: exit 6 with hint, never silently skipped.
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "[tools]\ndisabled_tools=[\"httpx_probe\"]\n").unwrap();
    let config_arg = config.to_string_lossy().to_string();
    let out = run(
        dir.path(),
        &[
            "--config",
            &config_arg,
            "--scope",
            &scope_arg,
            "scan",
            "example.com",
            "--tool",
            "httpx_probe",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(stderr(&out).contains("httpx_probe"), "{}", stderr(&out));
    // In-scope scan without --tool and no scanners installed
    // (hermetic PATH): deterministic default pipeline has no
    // available steps -> exit 6 before any key/model check.
    let out = run(
        dir.path(),
        &["--scope", &scope_arg, "scan", "example.com"],
        &[],
    );
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("no scanner tools available"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn phase10_wave_b_doctor_and_guided_pins() {
    let dir = tempfile::tempdir().unwrap();
    // Doctor discloses wordlist/DB provisioning state (offline).
    let out = run(dir.path(), &["tools", "doctor"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("ffuf fuzzing wordlist:"), "{text}");
    assert!(text.contains("SecLists"), "{text}");
    assert!(
        text.contains("SecLists") && text.contains("ffuf")
            || text.contains("source: autodetected SecLists/dirb"),
        "{text}"
    );
    assert!(text.contains("trivy DB: not provisioned"), "{text}");
    let out = run(dir.path(), &["--json", "tools", "list"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("\"ffuf_wordlist\""), "{text}");
    assert!(text.contains("\"ready_for_fuzzing\""), "{text}");
    assert!(text.contains("SecLists"), "{text}");
    assert!(text.contains("\"trivy_db\""), "{text}");
    // Pinned missing Wave B scanners: exit 6 with hint. Point the
    // tool paths at nonexistent files explicitly: hermetic PATH
    // alone is not enough once an operator installs whatweb/nmap
    // into /usr/bin via apt (live-verified 2026-12-11).
    let config_dir = dir.path().join(".config/rustysec");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        "[tools]\nffuf_path=\"/nonexistent/ffuf\"\nwhatweb_path=\"/nonexistent/whatweb\"\n",
    )
    .unwrap();
    let scope = dir.path().join("scope.toml");
    std::fs::write(&scope, "allowlist=[\"127.0.0.1:8080\"]\n").unwrap();
    let scope_arg = scope.to_string_lossy().to_string();
    for tool in ["ffuf_discover", "whatweb_fingerprint"] {
        let out = run(
            dir.path(),
            &[
                "--scope",
                &scope_arg,
                "scan",
                "127.0.0.1:8080",
                "--tool",
                tool,
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(6), "{tool}: {}", stderr(&out));
        assert!(stderr(&out).contains(tool), "{tool}: {}", stderr(&out));
    }
    // Unknown audit scanner still exit 2; trivy_scan is a known pin
    // (fails later on the missing provider key, never as unknown).
    let out = run(dir.path(), &["audit", ".", "--tool", "bogus_scan"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("trivy_scan"), "{}", stderr(&out));
}

#[test]
fn phase10_auth_vault_cli_flow_and_secrecy() {
    let dir = tempfile::tempdir().unwrap();
    let scope = dir.path().join("scope.toml");
    std::fs::write(&scope, "name=\"dvwa\"\nallowlist=[\"127.0.0.1:8080\"]\n").unwrap();
    let scope_arg = scope.to_string_lossy().to_string();
    let secret = "synthetic-session-value-0001";
    // Add via stdin (never argv): label/kind/expiry only in output.
    let out = run_stdin(
        dir.path(),
        &["--scope", &scope_arg, "auth", "add", "dvwa-lab"],
        &format!("PHPSESSID={secret}; security=low\n"),
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("dvwa-lab"), "{}", stdout(&out));
    assert!(!stdout(&out).contains(secret));
    assert!(!stderr(&out).contains(secret));
    // Vault file is 0600 under data dir; secret only there.
    let vault_file = dir.path().join(".local/share/rustysec/auth/dvwa-lab.toml");
    assert!(vault_file.is_file());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&vault_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // list/show/doctor: metadata only.
    for args in [
        vec!["auth", "list"],
        vec!["auth", "show", "dvwa-lab"],
        vec!["--json", "auth", "list"],
        vec!["tools", "doctor"],
    ] {
        let out = run(dir.path(), &args, &[]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
        assert!(
            stdout(&out).contains("dvwa-lab"),
            "{args:?}: {}",
            stdout(&out)
        );
        assert!(!stdout(&out).contains(secret), "{args:?} leaks secret");
        assert!(
            !stdout(&out).contains("PHPSESSID"),
            "{args:?} leaks header name"
        );
    }
    // Add without scope: exit 3. Unknown profile: exit 2.
    let out = run_stdin(dir.path(), &["auth", "add", "other"], "a=b\n");
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let out = run(dir.path(), &["auth", "show", "nope"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // Scan --auth with a misbound target host: exit 3 before key check.
    let other_scope = dir.path().join("other.toml");
    std::fs::write(&other_scope, "allowlist=[\"example.com\"]\n").unwrap();
    let other_arg = other_scope.to_string_lossy().to_string();
    let out = run(
        dir.path(),
        &[
            "--scope",
            &other_arg,
            "scan",
            "example.com",
            "--tool",
            "katana_crawl",
            "--auth",
            "dvwa-lab",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(!stderr(&out).contains(secret));
    // Pinned missing katana (hermetic PATH): exit 6 with hint.
    let out = run(
        dir.path(),
        &[
            "--scope",
            &scope_arg,
            "scan",
            "127.0.0.1:8080",
            "--tool",
            "katana_crawl",
            "--auth",
            "dvwa-lab",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(stderr(&out).contains("katana"), "{}", stderr(&out));
    // Forget requires --yes non-interactively, then deletes material.
    let out = run(dir.path(), &["auth", "forget", "dvwa-lab"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(vault_file.is_file());
    let out = run(dir.path(), &["auth", "forget", "dvwa-lab", "--yes"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!vault_file.exists());
    let out = run(dir.path(), &["auth", "list"], &[]);
    assert!(
        stdout(&out).contains("no auth profiles"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn phase4_flags_are_live_and_clean_without_key() {
    let dir = tempfile::tempdir().unwrap();
    // Live flags: with no API key the failure is the clean key error,
    // never a reserved-flag error.
    for args in [
        vec!["--budget-tokens", "100", "chat", "hi"],
        vec!["--no-cache", "chat", "hi"],
        vec!["--no-budget", "chat", "hi"],
        vec!["chat", "--budget-tokens", "100", "hi"],
    ] {
        let out = run(dir.path(), &args, &[]);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
        assert!(
            stderr(&out).contains("RUSTYSEC_API_KEY"),
            "{args:?}: {}",
            stderr(&out)
        );
        assert!(!stderr(&out).contains("not available"), "{}", stderr(&out));
    }
    // Invalid combinations are usage errors.
    let out = run(dir.path(), &["--budget-tokens", "0", "chat", "hi"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("at least 1"), "{}", stderr(&out));
    let out = run(
        dir.path(),
        &["--budget-tokens", "100", "--no-budget", "chat", "hi"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // --scope is live since Phase 2: a missing scope file errors before any
    // model call.
    let out = run(
        dir.path(),
        &["--scope", "missing-scope.toml", "chat", "hi"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("scope file"), "{}", stderr(&out));
    // Intrusive can never be pre-approved.
    let out = run(
        dir.path(),
        &["chat", "hi", "--approve-class", "intrusive"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("never be pre-approved"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn benchmark_requires_acknowledgement_and_mock_runs() {
    let dir = tempfile::tempdir().unwrap();
    // Refused without --mock/--live acknowledgement.
    let out = run(dir.path(), &["benchmark"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("--mock"), "{}", stderr(&out));
    // Live refused without a fresh key in the environment.
    let out = run(dir.path(), &["benchmark", "--live"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("refused"), "{}", stderr(&out));
    // Mock runs offline with no key; fixtures resolve from the repo.
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/fixtures");
    let out = run(
        dir.path(),
        &["benchmark", "--mock", "--runs", "2"],
        &[("RUSTYSEC_BENCHMARK_FIXTURES", fixtures.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("MOCK-MEASURED"), "{text}");
    assert!(text.contains("baseline"), "{text}");
    assert!(text.contains("optimized"), "{text}");
    assert!(text.contains("Hypothesis evaluation"), "{text}");
    // JSON form carries the same totals.
    let out = run(
        dir.path(),
        &["--json", "benchmark", "--mock", "--runs", "1"],
        &[("RUSTYSEC_BENCHMARK_FIXTURES", fixtures.to_str().unwrap())],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["kind"], "mock-measured");
    assert_eq!(v["repeatable"], true);
    assert_eq!(v["totals"].as_array().unwrap().len(), 3);
}

#[test]
fn config_path_show_and_usage_work_offline_without_key() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["config", "path"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("rustysec.db"));

    let out = run(
        dir.path(),
        &["config", "show"],
        &[("RUSTYSEC_API_KEY", "synthetic-secret-value-9999")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("set via RUSTYSEC_API_KEY (env)"),
        "{}",
        stdout(&out)
    );
    // Budgets/cache are live in Phase 4: no inert/display-only notes.
    assert!(!stdout(&out).contains("display only"), "{}", stdout(&out));
    assert!(
        !stdout(&out).contains("inert in Phase 3"),
        "{}",
        stdout(&out)
    );
    assert!(!stdout(&out).contains("synthetic-secret-value-9999"));
    assert!(!stderr(&out).contains("synthetic-secret-value-9999"));

    let out = run(dir.path(), &["usage"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("no usage recorded yet"));
    assert!(stdout(&out).contains("cache: hits=0"), "{}", stdout(&out));
    assert!(stdout(&out).contains("budgets:"), "{}", stdout(&out));
    assert!(stdout(&out).contains("estimator:"), "{}", stdout(&out));

    let out = run(dir.path(), &["usage", "--json"], &[]);
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["totals"]["calls"], 0);
    // Additive Phase 4 fields.
    for key in ["by_phase", "by_task", "cache", "budgets", "estimator"] {
        assert!(v.get(key).is_some(), "missing additive field {key}: {v}");
    }
    assert_eq!(v["cache"]["hits"], 0);
    assert!(v["budgets"]["session"]["limit"].as_u64().unwrap() > 0);
}

#[test]
fn config_init_scaffolds_and_refuses_overwrite() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["config", "init"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let cfg = dir.path().join(".config/rustysec/config.toml");
    assert!(cfg.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let out = run(dir.path(), &["config", "validate"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(dir.path(), &["config", "init"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("refusing to overwrite"));
}

#[test]
fn secret_in_config_file_rejected_and_masked() {
    let dir = tempfile::tempdir().unwrap();
    let cfg: PathBuf = dir.path().join("bad.toml");
    std::fs::write(&cfg, "[provider]\napi_key = \"supersecretvalue123\"\n").unwrap();
    let cfg_arg = cfg.to_string_lossy().to_string();
    let out = run(
        dir.path(),
        &["--config", &cfg_arg, "config", "validate"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(!stderr(&out).contains("supersecretvalue123"));
    let out = run(dir.path(), &["--config", &cfg_arg, "config", "show"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(!stdout(&out).contains("supersecretvalue123"));
    assert!(!stderr(&out).contains("supersecretvalue123"));
}

#[test]
fn chat_without_key_is_clean_actionable_error() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["chat", "hello"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn chat_with_placeholder_config_refuses_before_network() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &["chat", "hello"],
        &[("RUSTYSEC_API_KEY", "synthetic-secret-value-9999")],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("placeholders"), "{}", stderr(&out));
    assert!(!stderr(&out).contains("synthetic-secret-value-9999"));
}

#[test]
fn audit_missing_path_and_no_key_errors() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(dir.path(), &["audit", "does-not-exist"], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(stderr(&out).contains("does not exist"), "{}", stderr(&out));
    let target = dir.path().join("sample");
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("a.txt"), "hello\n").unwrap();
    let out = run(dir.path(), &["audit", target.to_str().unwrap()], &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
}

// ---------------------------------------------------------- mock provider ---

use std::io::{Read as IoRead, Write as IoWrite};
use std::sync::{Arc, Mutex};

fn sse_tool_call(id: &str, name: &str, args_json: &str) -> String {
    let args_escaped = args_json.replace('\\', "\\\\").replace('"', "\\\"");
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"tool_calls\":[{{\"index\":0,\"id\":\"{id}\",\"function\":{{\"name\":\"{name}\",\"arguments\":\"{args_escaped}\"}}}}]}},\"finish_reason\":\"tool_calls\"}}]}}\n\n\
         data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":100,\"completion_tokens\":20}}}}\n\n\
         data: [DONE]\n\n"
    )
}

fn sse_final(text: &str) -> String {
    format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}},\"finish_reason\":\"stop\"}}]}}\n\n\
         data: {{\"choices\":[],\"usage\":{{\"prompt_tokens\":120,\"completion_tokens\":30}}}}\n\n\
         data: [DONE]\n\n"
    )
}

/// Serve scripted SSE responses, one per connection; capture request bodies.
fn mock_provider(responses: Vec<String>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let cap = captured.clone();
    std::thread::spawn(move || {
        for body in responses {
            let Ok((mut socket, _)) = listener.accept() else {
                break;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut content_length = 0usize;
            loop {
                let n = socket.read(&mut tmp).unwrap_or(0);
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some(pos) = text.find("\r\n\r\n") {
                    for line in text[..pos].lines() {
                        if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                    if buf.len() >= pos + 4 + content_length {
                        break;
                    }
                }
            }
            cap.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).to_string());
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(response.as_bytes());
            let _ = socket.flush();
        }
    });
    (format!("http://{addr}/v1"), captured)
}

fn write_mock_config(home: &std::path::Path, base_url: &str) -> PathBuf {
    let cfg = home.join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            "[provider]\nbase_url = \"{base_url}\"\n\
             [models]\ncheap = \"mock-cheap\"\nstandard = \"mock-standard\"\nstrong = \"mock-strong\"\n\
             [models.pricing]\nstandard_input = 1.0\nstandard_output = 2.0\ncheap_input = 0.5\ncheap_output = 1.0\n\
             [agent]\nmode = \"audit\"\nautonomy = \"assisted\"\n"
        ),
    )
    .unwrap();
    cfg
}

#[test]
fn mock_agent_task_end_to_end_json_events() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("config.txt"),
        "api_key = \"synthetic-secret-value-4242\"\n",
    )
    .unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&work)
        .output()
        .ok();
    let (url, captured) = mock_provider(vec![
        sse_tool_call("call_1", "fs_list", "{}"),
        sse_tool_call("call_2", "fs_read", "{\"path\":\"config.txt\"}"),
        sse_tool_call("call_3", "shell_template", "{\"template\":\"git_status\"}"),
        sse_final("Audit done: one secret-pattern observation, value redacted."),
    ]);
    let cfg = write_mock_config(dir.path(), &url);
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rustysec"));
    let out = cmd
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "chat",
            "audit this directory",
            "--approve-class",
            "shell-template",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .current_dir(&work)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    let events: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| e["event"].as_str().unwrap())
        .collect();
    assert_eq!(kinds.first(), Some(&"task_started"), "{kinds:?}");
    assert!(kinds.contains(&"classification"), "{kinds:?}");
    assert!(kinds.contains(&"context_assembled"), "{kinds:?}");
    let context_event = events
        .iter()
        .find(|e| e["event"] == "context_assembled")
        .unwrap();
    let segment_names: Vec<&str> = context_event["segments"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert!(
        segment_names.contains(&"instruction:security-policy"),
        "{segment_names:?}"
    );
    assert!(
        !segment_names.iter().any(|n| n.starts_with("skill:")),
        "no skill routed without a skills dir: {segment_names:?}"
    );
    assert!(kinds.contains(&"tool_result"), "{kinds:?}");
    assert_eq!(kinds.last(), Some(&"task_terminated"), "{kinds:?}");
    let terminated = events.last().unwrap();
    assert_eq!(terminated["termination"], "completed");
    assert_eq!(terminated["tool_calls"], 3);
    // Secret never reaches stdout, stderr, or the provider.
    assert!(!text.contains("synthetic-secret-value-4242"));
    assert!(!stderr(&out).contains("synthetic-secret-value-4242"));
    for req in captured.lock().unwrap().iter() {
        assert!(
            !req.contains("synthetic-secret-value-4242"),
            "secret leaked to provider"
        );
        assert!(
            req.contains("instruction:security-policy"),
            "instruction segments must reach the provider"
        );
        assert!(!req.contains("CANARY"), "fixture bodies must not leak");
    }
    // Usage recorded with analysis phase; audit/evidence persisted locally.
    let usage = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "usage", "--json"],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&usage)).unwrap();
    assert_eq!(v["totals"]["calls"], 4);
    assert!(
        v["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["phase"] == "analysis")
    );
    let evidence_root = dir.path().join(".local/share/rustysec/evidence");
    assert!(evidence_root.exists(), "evidence store missing");
}

#[test]
fn mock_budget_hard_stop_exits_4_without_provider_call() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("a.txt"), "hello\n").unwrap();
    let (url, captured) = mock_provider(vec![sse_final("should never be requested")]);
    let cfg = write_mock_config(dir.path(), &url);
    for extra in [vec![], vec!["--no-tools"]] {
        let mut args = vec![
            "--config",
            cfg.to_str().unwrap(),
            "--budget-tokens",
            // Context slimming (live-test fix) lowered the initial
            // estimate; 4000 keeps analysis (2000) below it.
            "4000",
            "chat",
            "audit this directory",
        ];
        args.extend(extra.iter());
        let out = Command::new(env!("CARGO_BIN_EXE_rustysec"))
            .args(&args)
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join(".config"))
            .env("XDG_DATA_HOME", dir.path().join(".local/share"))
            .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
            .current_dir(&work)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(4),
            "args {args:?} stderr: {} stdout: {}",
            stderr(&out),
            stdout(&out)
        );
        assert!(
            stderr(&out).to_lowercase().contains("budget")
                || stdout(&out).to_lowercase().contains("budget"),
            "stderr: {} stdout: {}",
            stderr(&out),
            stdout(&out)
        );
    }
    assert!(
        captured.lock().unwrap().is_empty(),
        "budget hard stop must happen before any provider request"
    );
}

#[test]
fn mock_agent_noninteractive_denial_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    Command::new("git")
        .args(["init", "-q"])
        .current_dir(&work)
        .output()
        .ok();
    let (url, _captured) = mock_provider(vec![
        sse_tool_call("call_1", "shell_template", "{\"template\":\"git_status\"}"),
        sse_final("Approval was denied; stopping."),
    ]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "chat",
            "audit this directory",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .current_dir(&work)
        .output()
        .unwrap();
    // Denied tool does not execute; model gets the blocked envelope and the
    // task still completes with the denial visible on stderr.
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("blocked"), "{}", stderr(&out));
    assert!(stderr(&out).contains("fail-closed"), "{}", stderr(&out));
}

#[test]
fn mock_no_tools_plain_chat_and_audit_guided_form() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("a.txt"), "hello\n").unwrap();
    // --no-tools: plain chat, no tool schemas in the request.
    let (url, captured) = mock_provider(vec![sse_final("plain answer")]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "chat",
            "hello there",
            "--no-tools",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .current_dir(&work)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("plain answer"));
    assert!(!captured.lock().unwrap()[0].contains("\"tools\""));
    // audit <path>: guided form drives the agent loop.
    let (url, _captured) = mock_provider(vec![
        sse_tool_call("call_1", "fs_list", "{}"),
        sse_final("Structure looks fine."),
    ]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "audit",
            work.to_str().unwrap(),
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("Structure looks fine."));
}

fn fixture_skills_dir() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../rustysec-skills/tests/fixtures/skills")
        .display()
        .to_string()
}

#[test]
fn skills_commands_offline_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = fixture_skills_dir();

    let out = run(
        dir.path(),
        &["skills", "list", "--skills-dir", &fixtures],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("hardcoded-secrets"), "{text}");
    assert!(text.contains("unavailable (missing: subfinder)"), "{text}");
    assert!(
        !text.contains("CANARY-ROUTED-BODY"),
        "list is metadata only"
    );

    let out = run(
        dir.path(),
        &["--json", "skills", "list", "--skills-dir", &fixtures],
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(v["skills"].as_array().unwrap().len() >= 6);

    // Fixture collection contains invalid skills -> validate exits 2.
    let out = run(
        dir.path(),
        &["skills", "validate", "--skills-dir", &fixtures],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(stdout(&out).contains("UNAVAILABLE"), "{}", stdout(&out));
    assert!(stdout(&out).contains("required_tools"), "{}", stdout(&out));

    let out = run(
        dir.path(),
        &[
            "skills",
            "show",
            "hardcoded-secrets",
            "--skills-dir",
            &fixtures,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("fs_search"));

    let out = run(
        dir.path(),
        &["skills", "show", "no-such-skill", "--skills-dir", &fixtures],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));

    let out = run(
        dir.path(),
        &[
            "--mode",
            "audit",
            "skills",
            "explain",
            "audit this repo for hardcoded secrets",
            "--skills-dir",
            &fixtures,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("selected: hardcoded-secrets"),
        "{}",
        stdout(&out)
    );
    assert!(
        !stdout(&out).contains("unrouted-canary\n"),
        "{}",
        stdout(&out)
    );

    // Empty dir: clean zero-skill listing.
    let empty = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &[
            "skills",
            "list",
            "--skills-dir",
            empty.path().to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("no skills found"), "{}", stdout(&out));

    // Missing explicit dir is a usage error.
    let out = run(
        dir.path(),
        &["skills", "list", "--skills-dir", "/nonexistent/skills"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn chat_skill_pin_errors_before_key_check() {
    let dir = tempfile::tempdir().unwrap();
    let fixtures = fixture_skills_dir();
    // Unknown pin: exit 2 naming the pin, before any API-key error.
    let out = run(
        dir.path(),
        &[
            "chat",
            "hello",
            "--skill",
            "no-such-skill",
            "--skills-dir",
            &fixtures,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("no-such-skill"), "{}", stderr(&out));

    // Unavailable pin without --allow-missing-tools.
    let out = run(
        dir.path(),
        &[
            "chat",
            "enumerate subdomains",
            "--skill",
            "subdomain-enumeration",
            "--skills-dir",
            &fixtures,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("subfinder"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("--allow-missing-tools"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn mock_e2e_audit_fixture_final_answer_roots_and_context_target() {
    // Live-test regression bundle: audit from a foreign cwd must root
    // only at the fixture, pin must not add a second skill, initial
    // context must stay under the slimmed target, and the task must
    // complete WITH a final answer inside the default budget.
    let dir = tempfile::tempdir().unwrap();
    let repo_like = dir.path().join("repo-like");
    let fixture = dir.path().join("fixture");
    std::fs::create_dir_all(&repo_like).unwrap();
    std::fs::create_dir_all(fixture.join("src")).unwrap();
    std::fs::write(repo_like.join("outside.txt"), "OUTSIDE-ROOT-CANARY\n").unwrap();
    std::fs::write(
        fixture.join("src/config.rs"),
        "let api_key = \"synthetic-secret-value-7777\";\n",
    )
    .unwrap();
    let (url, captured) = mock_provider(vec![
        sse_tool_call(
            "call_1",
            "fs_search",
            "{\"pattern\":\"api_key|secret|password\"}",
        ),
        sse_final("Finding: hardcoded secret pattern in src/config.rs (value redacted)."),
    ]);
    let cfg = write_mock_config(dir.path(), &url);
    let skills = fixture_skills_dir();
    let out = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args([
            "--config",
            cfg.to_str().unwrap(),
            "audit",
            fixture.to_str().unwrap(),
            "--skill",
            "hardcoded-secrets",
            "--skills-dir",
            &skills,
            "--approve-class",
            "shell-template",
        ])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .current_dir(&repo_like)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(
        stdout(&out).contains("Finding: hardcoded secret"),
        "{}",
        stdout(&out)
    );
    let requests = captured.lock().unwrap();
    let first = &requests[0];
    assert!(
        !first.contains("OUTSIDE-ROOT-CANARY") && !first.contains("repo-like"),
        "audit roots leaked cwd: {first}"
    );
    assert!(
        !first.contains("unrouted-canary"),
        "pin gained a second skill"
    );
    assert!(
        !first.contains("reference/hardcoded-secrets"),
        "reference path invented in context"
    );
    // Initial-context target: live run was ~4405 est. tokens; slimmed
    // selection must keep the estimator-reported initial context
    // under 3200 est. tokens.
    let err = stderr(&out);
    let est_tokens: u64 = err
        .split("segments, ~")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("context line missing: {err}"));
    assert!(est_tokens < 3200, "initial context est {est_tokens} tokens");
    drop(requests);
    // Usage display shape: latest task vs caps, all-time separate.
    let out = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "usage", "--json"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["budgets"]["latest_task"]["used"], 270);
    assert_eq!(v["budgets"]["all_time"]["used"], 270);
    assert_eq!(v["budgets"]["session"]["scope"], "latest session");
    assert_eq!(v["budgets"]["phases"][1]["scope"], "latest task");
}

#[test]
fn instructions_relative_to_config_file_from_foreign_cwd() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    let inst = cfg_dir.join("instructions");
    std::fs::create_dir_all(&inst).unwrap();
    for stem in [
        "system",
        "security-policy",
        "scope-policy",
        "token-policy",
        "tool-policy",
        "reporting-policy",
    ] {
        std::fs::write(inst.join(format!("{stem}.md")), format!("# {stem}\ntext\n")).unwrap();
    }
    let cfg = cfg_dir.join("config.toml");
    std::fs::write(&cfg, "[paths]\ninstructions_dir = \"instructions\"\n").unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    // cwd is neither the config dir nor the repo: resolution must use
    // the config file location, so the only error is the missing key.
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "audit",
            target.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
    assert!(
        !stderr(&out).contains("instructions directory not found"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn instructions_auto_install_on_first_run_never_overwrites() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_dir = dir.path().join("cfg");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    let cfg = cfg_dir.join("config.toml");
    // Configured dir does not exist yet: first agent run must
    // install the embedded instructions instead of failing with
    // "instructions directory not found" (no manual cp step).
    std::fs::write(&cfg, "[paths]\ninstructions_dir = \"instructions\"\n").unwrap();
    let target = dir.path().join("target");
    std::fs::create_dir_all(&target).unwrap();
    let args = [
        "--config",
        cfg.to_str().unwrap(),
        "audit",
        target.to_str().unwrap(),
    ];
    let out = run(dir.path(), &args, &[]);
    // Only the missing API key may fail the run now.
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
    assert!(
        stderr(&out).contains("installed 6 instruction file(s)"),
        "{}",
        stderr(&out)
    );
    let inst = cfg_dir.join("instructions");
    for stem in [
        "system",
        "security-policy",
        "scope-policy",
        "token-policy",
        "tool-policy",
        "reporting-policy",
    ] {
        assert!(inst.join(format!("{stem}.md")).is_file(), "{stem}");
    }
    // User edit wins; a deleted file is refilled, edit untouched.
    std::fs::write(inst.join("system.md"), "# my edit\nCustom.\n").unwrap();
    std::fs::remove_file(inst.join("token-policy.md")).unwrap();
    let out = run(dir.path(), &args, &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("installed 1 instruction file(s)"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        std::fs::read_to_string(inst.join("system.md")).unwrap(),
        "# my edit\nCustom.\n"
    );
    assert!(inst.join("token-policy.md").is_file());
}

#[cfg(unix)]
#[test]
fn mock_e2e_scan_pipeline_with_fake_httpx() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    // Fake httpx: version probe + fixture JSONL; counts real runs so
    // the repeat scan must be served from cache (decision 0007).
    let counter = dir.path().join("httpx-runs");
    let fake = dir.path().join("httpx");
    std::fs::write(
        &fake,
        format!(
            "#!/bin/sh\nif [ \"$1\" = \"-version\" ]; then echo \"httpx version 1.6.0\"; exit 0; fi\necho run >> {}\necho '{{\"url\":\"https://www.example.com\",\"host\":\"www.example.com\",\"status_code\":200,\"title\":\"Example\",\"tech\":[\"nginx\"]}}'\n",
            counter.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let scope = dir.path().join("scope.toml");
    std::fs::write(
        &scope,
        "allowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
    )
    .unwrap();
    let run_scan = |url: &str| {
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[provider]\nbase_url = \"{url}\"\n[models]\ncheap=\"mock-cheap\"\nstandard=\"mock-standard\"\nstrong=\"mock-strong\"\n[agent]\nmode=\"bug-bounty\"\nautonomy=\"assisted\"\n[tools]\nhttpx_path=\"{}\"\n",
                fake.display()
            ),
        )
        .unwrap();
        Command::new(env!("CARGO_BIN_EXE_rustysec"))
            .args([
                "--config",
                cfg.to_str().unwrap(),
                "--scope",
                scope.to_str().unwrap(),
                "scan",
                "example.com",
                "--tool",
                "httpx_probe",
                "--approve-class",
                "network-active",
            ])
            .env("HOME", dir.path())
            .env("XDG_CONFIG_HOME", dir.path().join(".config"))
            .env("XDG_DATA_HOME", dir.path().join(".local/share"))
            .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
            .current_dir(dir.path())
            .output()
            .unwrap()
    };
    // First scan: deterministic httpx, then exactly one synthesis call.
    let (url, captured) = mock_provider(vec![sse_final(
        "Scan done: www.example.com alive (200, nginx), evidence cited.",
    )]);
    let out = run_scan(&url);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("Scan done"), "{}", stdout(&out));
    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 1, "one synthesis LLM call");
    let request = &requests[0];
    assert!(
        !request.contains("\"tools\""),
        "no tools advertised in synthesis: {request}"
    );
    assert!(
        request.contains("www.example.com"),
        "envelope reached model"
    );
    assert!(request.contains("already enforced by Rust"), "{request}");
    assert!(
        !request.contains("scope.toml"),
        "scope file path must not reach the model"
    );
    assert!(
        !request.contains("instruction:scope-policy"),
        "scope-policy slimmed from guided synthesis"
    );
    drop(requests);
    // Guided scan context target (live was ~4304 est. tokens).
    let err = stderr(&out);
    let est_tokens: u64 = err
        .split("segments, ~")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("context line missing: {err}"));
    assert!(est_tokens < 3000, "guided scan context est {est_tokens}");
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1
    );
    // Repeat scan: cache hit + age disclosure, zero re-execution.
    let (url, captured) = mock_provider(vec![sse_final("Scan done (cached).")]);
    let out = run_scan(&url);
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert_eq!(captured.lock().unwrap().len(), 1);
    assert_eq!(
        std::fs::read_to_string(&counter).unwrap().lines().count(),
        1,
        "repeat guided scan must not re-execute httpx"
    );
    let err = stderr(&out);
    assert!(err.contains("cache hits=1"), "cache hit disclosed: {err}");
    let request = captured.lock().unwrap()[0].clone();
    assert!(
        request.contains("cache_age_seconds"),
        "cache age in envelope: {request}"
    );
}

// ---------------------------------------------------------- Phase 6 --

#[test]
fn phase6_offline_session_findings_memory_data_flow() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // Findings: add (candidate), dedup, status machine, export.
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "Hardcoded secret pattern: generic-api-key",
            "--asset",
            "config.txt:1",
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let find_id = stdout(&out).split_whitespace().nth(1).unwrap().to_string();
    assert!(find_id.starts_with("find_"), "{find_id}");
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "Hardcoded secret pattern: generic-api-key",
            "--asset",
            "config.txt:1",
            "--severity",
            "high",
        ],
        &[],
    );
    assert!(stdout(&out).contains("already existed"), "{}", stdout(&out));
    // Illegal jump candidate -> reported refused; validated w/o
    // proof refused (DH-10, even with a bare evidence id).
    let out = run(home, &["findings", "status", &find_id, "reported"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(home, &["findings", "status", &find_id, "validated"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("proof"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "findings",
            "status",
            &find_id,
            "validated",
            "--evidence",
            "ev_TEST1234",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("proof bind"), "{}", stderr(&out));
    // Candidate -> unverified is the legal non-proof transition.
    let out = run(home, &["findings", "status", &find_id, "unverified"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // Prefix addressing + JSON shapes.
    let prefix = &find_id[..12];
    let out = run(home, &["--json", "findings", "show", prefix], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "finding-show/v1");
    assert_eq!(v["finding"]["status"], "unverified");
    // The refused validated transition rolled back its evidence link.
    assert_eq!(v["finding"]["evidence_ids"].as_array().unwrap().len(), 0);
    assert!(
        v["finding"].get("source_class").is_none(),
        "provenance outside finding/v1"
    );
    assert_eq!(v["provenance"]["source_class"], "manual");
    let out = run(home, &["findings", "export", "--format", "md"], &[]);
    assert!(stdout(&out).contains(&find_id));
    // Delete fails closed non-interactively without --yes.
    let out = run(home, &["findings", "delete", &find_id], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    // Memory: add, secret rejection, list, forget guard.
    let out = run(
        home,
        &[
            "memory",
            "add",
            "--kind",
            "false-positive-note",
            "generic-api-key in config.txt is a synthetic fixture",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let mem_id = stdout(&out).split_whitespace().nth(1).unwrap().to_string();
    let out = run(
        home,
        &[
            "memory",
            "add",
            "the api_key = \"synthetic-secret-value-9999\" for staging",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "secret memory must reject: {}",
        stdout(&out)
    );
    let out = run(home, &["--json", "memory", "list"], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "memory-list/v1");
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    let out = run(home, &["memory", "forget", &mem_id], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "forget without --yes fails closed"
    );
    let out = run(home, &["memory", "forget", &mem_id, "--yes"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Data: status/check/prune dry-run/audit-verify/backup/restore/wipe guard.
    let out = run(home, &["--json", "data", "status"], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "data-status/v1");
    assert_eq!(v["status"]["findings"], 1);
    let out = run(home, &["data", "check"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let out = run(home, &["data", "prune"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("dry-run"), "{}", stdout(&out));
    let out = run(home, &["data", "audit-verify"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(stdout(&out).contains("audit chain OK"));
    let backup = home.join("backup.db");
    let out = run(
        home,
        &["data", "backup", "--out", backup.to_str().unwrap()],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("evidence NOT included"),
        "{}",
        stdout(&out)
    );
    // Restore over existing DB refused without --force; with --force ok.
    let out = run(home, &["data", "restore", backup.to_str().unwrap()], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(
        home,
        &["data", "restore", backup.to_str().unwrap(), "--force"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(home, &["findings", "list"], &[]);
    assert!(stdout(&out).contains(&find_id), "finding survives restore");
    // Wipe guard: no typed phrase -> refused, data intact.
    let out = run(home, &["data", "wipe", "--all", "--yes"], &[]);
    assert_eq!(out.status.code(), Some(2));
    let out = run(
        home,
        &["data", "wipe", "--all", "--yes", "--confirm", "WIPE"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(home, &["findings", "list"], &[]);
    assert!(stdout(&out).contains("no findings"), "{}", stdout(&out));
}

fn run_with_key(home: &std::path::Path, cwd: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args(args)
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("RUSTYSEC_API_KEY", "synthetic-key-0000")
        .env("PATH", "/usr/bin:/bin")
        .current_dir(cwd)
        .output()
        .unwrap()
}

#[test]
fn phase6_two_process_resume_restores_context_and_idle() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(work.join("a.txt"), "hello\n").unwrap();
    // Process 1: plain chat task, summary transcript by default.
    let (url, _captured) = mock_provider(vec![sse_final(
        "First answer: scope is example.com only, finding unverified.",
    )]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run_with_key(
        dir.path(),
        &work,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "chat",
            "audit example.com scope notes",
            "--no-tools",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("transcript: summary"),
        "{}",
        stderr(&out)
    );
    // Session listed, idle (not closed), auto-titled.
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "list",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "session-list/v1");
    let session = &v["sessions"][0];
    let session_id = session["id"].as_str().unwrap().to_string();
    assert_eq!(session["status"], "idle", "{session}");
    assert!(
        session["title"]
            .as_str()
            .unwrap()
            .contains("audit example.com")
    );
    assert_eq!(session["task_count"], 1);
    // Show: task summary + prompt stored redacted/capped.
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "show",
            &session_id,
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(
        v["tasks"][0]["prompt_redacted"],
        "audit example.com scope notes"
    );
    assert!(
        v["task_summaries"][0]["summary"]["summary"]
            .as_str()
            .unwrap()
            .contains("First answer")
    );
    // Export -> import roundtrip: new id, provenance imported.
    let bundle = dir.path().join("bundle.json");
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "session",
            "export",
            &session_id,
            "--out",
            bundle.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("contains target data"));
    let bundle_text = std::fs::read_to_string(&bundle).unwrap();
    assert!(bundle_text.contains("session-bundle/v1"));
    assert!(bundle_text.contains("\"contains_target_data\": true"));
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "import",
            bundle.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_ne!(v["session_id"].as_str().unwrap(), session_id);
    assert_eq!(v["provenance"], "imported");
    // Process 2: resume; request carries resume-context segment.
    let (url, captured) = mock_provider(vec![sse_final("Resumed answer.")]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run_with_key(
        dir.path(),
        &work,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "session",
            "resume",
            &session_id,
            "follow up on the prior audit",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("resumed session"), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("approvals not carried"),
        "{}",
        stderr(&out)
    );
    let requests = captured.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert!(requests[0].contains("resume-context"), "{}", requests[0]);
    assert!(
        requests[0].contains("First answer"),
        "prior summary rehydrated"
    );
    drop(requests);
    // Delete guard + delete keeps audit record (audit-verify still ok).
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "session",
            "delete",
            &session_id,
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "delete without --yes fails closed"
    );
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "session",
            "delete",
            &session_id,
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "data", "audit-verify"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
}

#[test]
fn phase6_resume_scope_mismatch_and_exhausted_before_key() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let scope_a = dir.path().join("scope-a.toml");
    std::fs::write(&scope_a, "allowlist=[\"example.com\"]\n").unwrap();
    let scope_b = dir.path().join("scope-b.toml");
    std::fs::write(&scope_b, "allowlist=[\"other.example.com\"]\n").unwrap();
    let (url, _captured) = mock_provider(vec![sse_final("Scoped answer.")]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run_with_key(
        dir.path(),
        &work,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            scope_a.to_str().unwrap(),
            "chat",
            "scoped notes",
            "--no-tools",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "list",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let session_id = v["sessions"][0]["id"].as_str().unwrap().to_string();
    assert!(v["sessions"][0]["scope_hash"].is_string());
    // Wrong scope, no API key: exit 3 before key check, zero provider calls.
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            scope_b.to_str().unwrap(),
            "session",
            "resume",
            &session_id,
            "continue",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("does not match"), "{}", stderr(&out));
    // Matching scope, no key: passes scope check, fails on key (exit 2).
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            scope_a.to_str().unwrap(),
            "session",
            "resume",
            &session_id,
            "continue",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
    // Exhausted session budget (config lowered): exit 4, no key needed.
    let cfg2 = dir.path().join("config-small.toml");
    std::fs::write(
        &cfg2,
        format!(
            "[provider]\nbase_url = \"{url}\"\n[models]\ncheap=\"mock-cheap\"\nstandard=\"mock-standard\"\nstrong=\"mock-strong\"\n[budgets]\nsession_tokens = 100\n"
        ),
    )
    .unwrap();
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg2.to_str().unwrap(),
            "--scope",
            scope_a.to_str().unwrap(),
            "session",
            "resume",
            &session_id,
            "continue",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(4), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("budget exhausted"),
        "{}",
        stderr(&out)
    );
    // Explicit raise passes the exhausted check (then key error).
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg2.to_str().unwrap(),
            "--scope",
            scope_a.to_str().unwrap(),
            "--budget-tokens",
            "40000",
            "session",
            "resume",
            &session_id,
            "continue",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn phase6_guided_gitleaks_findings_dedup_across_runs() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::write(
        work.join("config.txt"),
        "api_key = \"synthetic-secret-value-4242\"\n",
    )
    .unwrap();
    // Fake gitleaks: version probe + report file with a synthetic secret.
    let fake = dir.path().join("gitleaks");
    std::fs::write(
        &fake,
        "#!/bin/sh\n\
         if [ \"$1\" = \"version\" ]; then echo \"8.30.1\"; exit 0; fi\n\
         report=\"\"\n\
         prev=\"\"\n\
         for a in \"$@\"; do if [ \"$prev\" = \"-r\" ]; then report=\"$a\"; fi; prev=\"$a\"; done\n\
         cat > \"$report\" <<'JSON'\n\
         [{\"RuleID\":\"generic-api-key\",\"File\":\"config.txt\",\"StartLine\":1,\"Fingerprint\":\"config.txt:generic-api-key:1\",\"Description\":\"Generic API Key\",\"Secret\":\"synthetic-secret-value-4242\",\"Match\":\"api_key = synthetic-secret-value-4242\"}]\n\
         JSON\n\
         exit 1\n",
    )
    .unwrap();
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
    let run_audit = |url: &str| {
        let cfg = dir.path().join("config.toml");
        std::fs::write(
            &cfg,
            format!(
                "[provider]\nbase_url = \"{url}\"\n[models]\ncheap=\"mock-cheap\"\nstandard=\"mock-standard\"\nstrong=\"mock-strong\"\n[agent]\nmode=\"audit\"\nautonomy=\"assisted\"\n[tools]\ngitleaks_path=\"{}\"\n",
                fake.display()
            ),
        )
        .unwrap();
        run_with_key(
            dir.path(),
            dir.path(),
            &[
                "--config",
                cfg.to_str().unwrap(),
                "audit",
                work.to_str().unwrap(),
                "--tool",
                "gitleaks_scan",
            ],
        )
    };
    let (url, captured) = mock_provider(vec![sse_final("One unverified finding.")]);
    let out = run_audit(&url);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(!stdout(&out).contains("synthetic-secret-value-4242"));
    assert!(!stderr(&out).contains("synthetic-secret-value-4242"));
    let request = captured.lock().unwrap()[0].clone();
    assert!(
        !request.contains("synthetic-secret-value-4242"),
        "secret to provider"
    );
    assert!(
        request.contains("durable findings"),
        "sink note in envelope: {request}"
    );
    assert!(request.contains("seen x1"), "{request}");
    // Durable finding persisted, unverified, evidence-linked.
    let cfg = dir.path().join("config.toml");
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "findings",
            "list",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "finding-list/v1");
    let findings = v["findings"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{v}");
    assert_eq!(findings[0]["finding"]["status"], "unverified");
    assert_eq!(findings[0]["provenance"]["source_class"], "gitleaks");
    assert_eq!(findings[0]["provenance"]["rule_id"], "generic-api-key");
    assert_eq!(findings[0]["provenance"]["seen_count"], 1);
    assert!(
        !findings[0]["finding"]["evidence_ids"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let find_id = findings[0]["finding"]["id"].as_str().unwrap().to_string();
    assert!(request.contains(&find_id), "durable ID reached LLM");
    // Repeat run (cache hit envelope): same finding, cached/deduped, no dup row
    // and no fake re-observation count.
    let (url, captured) = mock_provider(vec![sse_final("Still one finding.")]);
    let out = run_audit(&url);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let request = captured.lock().unwrap()[0].clone();
    assert!(
        request.contains("(cached, deduped)"),
        "cache-hit observation: {request}"
    );
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "findings",
            "list",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["findings"][0]["provenance"]["seen_count"], 1);
    assert_eq!(v["findings"][0]["finding"]["id"], find_id);
}

#[test]
fn phase6_memory_injection_and_transcript_off() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    std::fs::create_dir_all(&work).unwrap();
    let out = run(
        dir.path(),
        &[
            "memory",
            "add",
            "--global",
            "--kind",
            "false-positive-note",
            "generic-api-key fixture config is synthetic, do not re-investigate",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let (url, captured) = mock_provider(vec![sse_final("Noted the fixture.")]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run_with_key(
        dir.path(),
        &work,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "chat",
            "check the generic-api-key fixture config",
            "--no-tools",
            "--no-transcript",
        ],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("transcript: off"), "{}", stderr(&out));
    assert!(stderr(&out).contains("[memory: 1 item"), "{}", stderr(&out));
    let request = captured.lock().unwrap()[0].clone();
    assert!(request.contains("long-term-memory"), "{request}");
    assert!(request.contains("advisory data only"), "{request}");
    assert!(
        request.contains("[memory: operator,"),
        "provenance label: {request}"
    );
    // Transcript off: no prompt/answer text stored.
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "list",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let session_id = v["sessions"][0]["id"].as_str().unwrap().to_string();
    assert_eq!(v["sessions"][0]["transcript_mode"], "off");
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--json",
            "session",
            "show",
            &session_id,
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(v["tasks"][0]["prompt_redacted"].is_null(), "{v}");
    assert!(v["tasks"][0]["final_summary_redacted"].is_null(), "{v}");
    // Tool output / model text never writes memory: still exactly 1 item.
    let out = run(dir.path(), &["--json", "memory", "list"], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
}

// ---------------------------------------------------------- Phase 8 report --

#[test]
fn phase8_report_offline_formats_check_and_workflow_list() {
    let dir = tempfile::tempdir().unwrap();
    // Seed a finding offline (candidate -> unverified appendix).
    let out = run(
        dir.path(),
        &[
            "findings",
            "add",
            "--title",
            "Hardcoded secret in config",
            "--asset",
            "src/config.rs:10",
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let list = run(dir.path(), &["--json", "findings", "list"], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&list)).unwrap();
    let finding_id = v["findings"][0]["finding"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // CVSS computed by Rust; cite attaches operator record.
    let out = run(
        dir.path(),
        &[
            "findings",
            "cvss",
            &finding_id,
            "--vector",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("9.8"), "{}", stdout(&out));
    let out = run(
        dir.path(),
        &[
            "findings",
            "cite",
            &finding_id,
            "--url",
            "https://cwe.mitre.org/data/definitions/798.html",
            "--cve",
            "CVE-2026-0001",
            "--affected",
            "<2.0",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Deterministic report to stdout, no API key (AC-15), zero LLM.
    let out = run(dir.path(), &["report", "--out", "-"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let md = stdout(&out);
    assert!(md.contains("UNVERIFIED"), "{md}");
    assert!(md.contains(&finding_id), "{md}");
    assert!(md.contains("CVE-2026-0001"), "{md}");

    for format in ["json", "html", "csv", "sarif"] {
        let out = run(
            dir.path(),
            &["report", "--format", format, "--out", "-"],
            &[],
        );
        assert_eq!(out.status.code(), Some(0), "{format}: {}", stderr(&out));
        assert!(!stdout(&out).is_empty());
    }
    let out = run(
        dir.path(),
        &["report", "--format", "json", "--out", "-"],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "report/v1");

    // report check writes nothing, exit 0 with warnings allowed.
    let out = run(dir.path(), &["report", "check"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("report check OK"), "{}", stdout(&out));

    // File write: atomic, no overwrite without --force.
    let report_path = dir.path().join("report.md");
    let rp = report_path.to_string_lossy().to_string();
    let out = run(dir.path(), &["report", "--out", &rp], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(report_path.exists());
    let out = run(dir.path(), &["report", "--out", &rp], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(dir.path(), &["report", "--out", &rp, "--force"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Audit chain still verifies after report_exported events.
    let out = run(dir.path(), &["data", "audit-verify"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Workflow list + unknown workflow exit 2.
    let out = run(dir.path(), &["workflow", "list"], &[]);
    assert_eq!(out.status.code(), Some(0));
    assert!(stdout(&out).contains("recon-report"));
    let out = run(dir.path(), &["workflow", "run", "nope", "--yes"], &[]);
    assert_eq!(out.status.code(), Some(2));
    // bounty-single workflow: review pause + report, offline.
    let out = run(
        dir.path(),
        &[
            "workflow",
            "run",
            "bounty-single",
            "--finding",
            &finding_id,
            "--yes",
            "--out",
            "-",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("Bug Bounty"), "{}", stdout(&out));
}

#[test]
fn phase8_narrative_mock_grounded_and_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &[
            "findings",
            "add",
            "--title",
            "Hardcoded secret in config",
            "--asset",
            "src/config.rs:10",
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let list = run(dir.path(), &["--json", "findings", "list"], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&list)).unwrap();
    let finding_id = v["findings"][0]["finding"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let json_reply = |text: &str| {
        serde_json::json!({
            "choices": [{"message": {"content": text}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 200, "completion_tokens": 40}
        })
        .to_string()
    };
    // Grounded narrative accepted.
    let (url, _captured) = mock_provider(vec![json_reply(&format!(
        "One high severity finding {finding_id} requires rotation of the exposed credential."
    ))]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "report",
            "--out",
            "-",
            "--narrative",
            "executive",
            "--yes",
        ],
        &[("RUSTYSEC_API_KEY", "synthetic-key-0000")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("AI-drafted summary"),
        "{}",
        stdout(&out)
    );

    // Invented finding rejected -> deterministic fallback, exit 0.
    let (url, _captured) = mock_provider(vec![json_reply(
        "Critical finding find_INVENTED99 compromises everything.",
    )]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "report",
            "--out",
            "-",
            "--narrative",
            "executive",
            "--yes",
        ],
        &[("RUSTYSEC_API_KEY", "synthetic-key-0000")],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stderr(&out).contains("rejected"), "{}", stderr(&out));
    assert!(
        !stdout(&out).contains("find_INVENTED99"),
        "{}",
        stdout(&out)
    );

    // Narrative usage attributed to reporting phase.
    let usage = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "usage", "--json"],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&usage)).unwrap();
    assert!(
        v["records"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["phase"] == "reporting"),
        "{v}"
    );
}

#[cfg(unix)]
#[test]
fn broken_pipe_exits_quietly_not_panic() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args(["usage"])
        .env("HOME", dir.path())
        .env("XDG_CONFIG_HOME", dir.path().join(".config"))
        .env("XDG_DATA_HOME", dir.path().join(".local/share"))
        .env("PATH", "/usr/bin:/bin")
        .current_dir(dir.path())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Close the read end before the child writes: first println
    // must die by SIGPIPE (141), not panic (101).
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_ne!(out.status.code(), Some(101), "{}", stderr(&out));
    assert!(
        out.status.signal() == Some(13) || out.status.code() == Some(0),
        "status {:?}: {}",
        out.status,
        stderr(&out)
    );
    assert!(!stderr(&out).contains("panicked"), "{}", stderr(&out));
}

#[test]
fn skills_compat_opt_in_exit_codes_and_export() {
    let dir = tempfile::tempdir().unwrap();
    let collection = dir.path().join("collection");
    let skill_dir = collection.join("playbooks/hunt-ssrf");
    std::fs::create_dir_all(&skill_dir).unwrap();
    std::fs::write(
        skill_dir.join("SKILL.md"),
        "---\nname: hunt-ssrf\ndescription: Use when hunting SSRF on any target with OOB confirmation.\nsources: github\nreport_count: 9\n---\n# SSRF\n\n> **Bug bounty safety:** only in-scope assets.\n\n## Methodology\n\nProbe URL parameters.\n\n## Bypass Techniques\n\nRedirect chains.\n",
    )
    .unwrap();
    std::fs::write(collection.join("AGENTS.md"), "CANARY-AGENTS\n").unwrap();
    let collection = collection.display().to_string();

    // Without opt-in: strict native validation, exit 2.
    let out = run(
        dir.path(),
        &["skills", "validate", "--skills-dir", &collection],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(stdout(&out).contains("invalid:      1"), "{}", stdout(&out));

    // With --skills-compat: compat verdict, exit 0.
    let out = run(
        dir.path(),
        &["skills", "validate", "--skills-compat", &collection],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let text = stdout(&out);
    assert!(text.contains("compat:       1"), "{text}");
    assert!(text.contains("COMPAT"), "{text}");
    assert!(!text.contains("CANARY-AGENTS"), "{text}");

    // Show discloses derivation + provenance + sections.
    let out = run(
        dir.path(),
        &[
            "skills",
            "show",
            "hunt-ssrf",
            "--skills-compat",
            &collection,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("verdict=compat"), "{text}");
    assert!(text.contains("derived: category=web-security"), "{text}");
    assert!(text.contains("provenance: report_count: 9"), "{text}");
    assert!(
        text.contains("--reference hunt-ssrf:bypass-techniques"),
        "{text}"
    );

    // Explain routes the compat skill.
    let out = run(
        dir.path(),
        &[
            "--mode",
            "bug-bounty",
            "skills",
            "explain",
            "hunt SSRF on a target",
            "--skills-compat",
            &collection,
        ],
        &[],
    );
    // No scope configured: network-active compat skill is excluded with
    // the reason named (routing semantics unchanged).
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("hunt-ssrf"), "{}", stdout(&out));

    // Export-native to a new dir passes strict validation; exporting
    // inside the source collection is refused (exit 2).
    let export_dir = dir.path().join("exported");
    let out = run(
        dir.path(),
        &[
            "skills",
            "export-native",
            "hunt-ssrf",
            "--out",
            export_dir.to_str().unwrap(),
            "--skills-compat",
            &collection,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(
        dir.path(),
        &[
            "skills",
            "validate",
            "--skills-dir",
            export_dir.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stdout(&out));
    let inside = PathBuf::from(&collection).join("exported");
    let out = run(
        dir.path(),
        &[
            "skills",
            "export-native",
            "hunt-ssrf",
            "--out",
            inside.to_str().unwrap(),
            "--skills-compat",
            &collection,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));

    // [skills] compat_dirs config opt-in.
    let cfg = dir.path().join("config.toml");
    std::fs::write(&cfg, format!("[skills]\ncompat_dirs = [{collection:?}]\n")).unwrap();
    let out = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "skills", "list"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("1 compat"), "{}", stdout(&out));
}

// ------------------------------------------------- Phase 10 Wave C --

#[test]
fn wave_c_findings_validate_promotion_and_denial() {
    use std::io::{Read, Write};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // Fake lab target: reflects the q parameter raw (DVWA-class).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = std::sync::Arc::new(AtomicUsize::new(0));
    let server_counter = counter.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { break };
            server_counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 8192];
            let read = stream.read(&mut buf).unwrap_or(0);
            let text = String::from_utf8_lossy(&buf[..read]).to_string();
            // Echo the decoded q value back unencoded.
            let q = text
                .split("q=")
                .nth(1)
                .unwrap_or("")
                .split(|c: char| c.is_whitespace() || c == '&')
                .next()
                .unwrap_or("")
                .replace("%22", "\"")
                .replace("%27", "'")
                .replace("%3C", "<")
                .replace("%3E", ">");
            let body = format!("<html>hello {q}</html>");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .as_bytes(),
            );
        }
    });
    let scope_path = home.join("scope.toml");
    std::fs::write(
        &scope_path,
        format!("name=\"lab\"\nallowlist=[\"127.0.0.1:{}\"]\n", addr.port()),
    )
    .unwrap();
    let scope_arg = scope_path.to_str().unwrap().to_string();
    let asset = format!("http://{addr}/vuln/xss/?q=test");
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "Reflected XSS (dalfox V): param q",
            "--asset",
            &asset,
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let find_id = stdout(&out).split_whitespace().nth(1).unwrap().to_string();
    // Candidate -> unverified so promotion is the Wave C transition.
    let out = run(home, &["findings", "status", &find_id, "unverified"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Dry-run: plan printed, zero requests.
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "findings",
            "validate",
            &find_id,
            "--dry-run",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("dry-run"), "{}", stdout(&out));
    assert_eq!(counter.load(Ordering::SeqCst), 0);

    // Non-interactive without --yes: denied, zero requests.
    let out = run(
        home,
        &["--scope", &scope_arg, "findings", "validate", &find_id],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert_eq!(counter.load(Ordering::SeqCst), 0);

    // Approved single run: marker probe promotes with evidence.
    let out = run(
        home,
        &[
            "--scope", &scope_arg, "findings", "validate", &find_id, "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("positive"), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("unverified -> validated"),
        "{}",
        stdout(&out)
    );
    // BM-10: no-marker baseline + marker + special-char = 3.
    assert_eq!(counter.load(Ordering::SeqCst), 3);
    let out = run(home, &["--json", "findings", "show", &find_id], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["finding"]["status"], "validated");
    assert!(
        !v["finding"]["evidence_ids"].as_array().unwrap().is_empty(),
        "{v}"
    );

    // Secret findings are never probed.
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "Hardcoded secret pattern: generic-api-key",
            "--asset",
            "config.txt:1",
        ],
        &[],
    );
    let secret_id = stdout(&out).split_whitespace().nth(1).unwrap().to_string();
    let before = counter.load(Ordering::SeqCst);
    let out = run(
        home,
        &[
            "--scope", &scope_arg, "findings", "validate", &secret_id, "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("never validated"), "{}", stderr(&out));
    assert_eq!(counter.load(Ordering::SeqCst), before);

    // tools doctor lists dalfox_xss with v3 hint when missing.
    let out = run(home, &["tools", "doctor"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("dalfox_xss"), "{}", stdout(&out));
}

#[test]
fn wave_d_knowledge_prioritize_coverage_workflows() {
    let dir = tempfile::tempdir().unwrap();
    let out = run(
        dir.path(),
        &[
            "findings",
            "add",
            "--title",
            "Reflected XSS in search",
            "--asset",
            "http://127.0.0.1:8080/search?q=x",
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // Prioritize: deterministic label + validate next step.
    let out = run(dir.path(), &["--json", "findings", "prioritize"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["schema_version"], "prioritization/v1");
    assert!(v["label"].as_str().unwrap().contains("deterministic"));
    assert_eq!(v["items"].as_array().unwrap().len(), 1);
    assert!(
        v["items"][0]["next_step"]
            .as_str()
            .unwrap()
            .contains("findings validate"),
        "{v}"
    );
    // Coverage: gaps disclosed, no-adapter classes named.
    let out = run(dir.path(), &["findings", "coverage"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("NOT covered"), "{text}");
    assert!(text.contains("authenticated"), "{text}");
    assert!(text.contains("sqlmap"), "{text}");
    // Report carries prioritization + coverage + CWE mapping.
    let out = run(dir.path(), &["report", "--out", "-"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let md = stdout(&out);
    assert!(
        md.contains("Prioritized next steps (deterministic)"),
        "{md}"
    );
    assert!(md.contains("Coverage and gaps (deterministic)"), "{md}");
    assert!(md.contains("CWE-79"), "{md}");
    assert!(
        md.to_ascii_lowercase().contains("no live cve fetch"),
        "{md}"
    );
    // Wave D workflow templates listed; web-authenticated needs --auth.
    let out = run(dir.path(), &["workflow", "list"], &[]);
    let text = stdout(&out);
    for name in ["recon-full", "web-authenticated", "validate-findings"] {
        assert!(text.contains(name), "{text}");
    }
    let out = run(
        dir.path(),
        &[
            "workflow",
            "run",
            "web-authenticated",
            "--target",
            "http://127.0.0.1:8080/?q=x",
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("--auth"), "{}", stderr(&out));
}

#[test]
fn phase11_wave_a_engagement_graph_intent_offline() {
    let dir = tempfile::tempdir().unwrap();
    let scope = dir.path().join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();

    // Create + list + show (offline, no API key).
    let out = run(
        dir.path(),
        &[
            "engagement",
            "new",
            "--name",
            "example",
            "--scope-file",
            &scope_arg,
            "--budget-tokens",
            "100000",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("engagement"), "{}", stdout(&out));
    // Duplicate name is a usage error.
    let out = run(
        dir.path(),
        &[
            "engagement",
            "new",
            "--name",
            "example",
            "--scope-file",
            &scope_arg,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    let out = run(
        dir.path(),
        &["--json", "engagement", "show", "example"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["engagement"]["name"], "example");
    assert_eq!(value["engagement"]["schema_version"], "engagement/v2");
    assert_eq!(value["counts"]["assets"], 0);

    // Empty graph surfaces are honest, exit 0.
    for args in [
        vec!["graph", "assets", "--engagement", "example"],
        vec!["graph", "coverage", "--engagement", "example"],
        vec!["graph", "gaps", "--engagement", "example"],
        vec!["graph", "exploration", "--engagement", "example"],
        vec!["intent", "list", "--engagement", "example"],
    ] {
        let out = run(dir.path(), &args, &[]);
        assert_eq!(out.status.code(), Some(0), "{args:?}: {}", stderr(&out));
    }
    // Unknown engagement: exit 2.
    let out = run(
        dir.path(),
        &["graph", "assets", "--engagement", "nope"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    // Intent propose (no asset) -> approve -> list -> skip invalid.
    let out = run(
        dir.path(),
        &[
            "--json",
            "intent",
            "propose",
            "--engagement",
            "example",
            "--kind",
            "enumerate",
            "--risk-class",
            "network-passive",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let intent_id = value["intent"]["id"].as_str().unwrap().to_string();
    assert_eq!(value["coalesced"], false);
    // Duplicate coalesces.
    let out = run(
        dir.path(),
        &[
            "--json",
            "intent",
            "propose",
            "--engagement",
            "example",
            "--kind",
            "enumerate",
            "--risk-class",
            "network-passive",
        ],
        &[],
    );
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["coalesced"], true);
    assert_eq!(value["intent"]["id"], intent_id.as_str());

    let out = run(dir.path(), &["intent", "approve", &intent_id], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("approve-each"), "{}", stdout(&out));
    let out = run(dir.path(), &["intent", "show", &intent_id], &[]);
    assert!(stdout(&out).contains("approved"), "{}", stdout(&out));

    // Export bundle is versioned JSON.
    let out = run(dir.path(), &["engagement", "export", "example"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(value["schema_version"], "engagement-export/v1");

    // Scan bound to the engagement with a mismatched scope exits 3
    // before any provider/key check.
    let other_scope = dir.path().join("other.toml");
    std::fs::write(&other_scope, "allowlist=[\"other.example\"]\n").unwrap();
    let out = run(
        dir.path(),
        &[
            "--scope",
            other_scope.to_str().unwrap(),
            "scan",
            "other.example",
            "--engagement",
            "example",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("Zero provider calls"),
        "{}",
        stderr(&out)
    );

    // Archive stops the engagement; list hides it without --all.
    let out = run(dir.path(), &["engagement", "archive", "example"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(dir.path(), &["engagement", "list"], &[]);
    assert!(!stdout(&out).contains("example"), "{}", stdout(&out));
    let out = run(dir.path(), &["engagement", "list", "--all"], &[]);
    assert!(stdout(&out).contains("archived"), "{}", stdout(&out));
}

#[test]
fn phase11_wave_b_hunt_loop_fake_tools_resume_budget() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // Fake typed adapters: version probe + fixture JSONL + run counter.
    let fake = |name: &str, body: &str| -> PathBuf {
        let counter = home.join(format!("{name}-runs"));
        let path = home.join(name);
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\ncase \"$*\" in *version*|*\"-V\"*) echo \"{name} version 9.9.9\"; exit 0;; esac\necho run >> {}\n{body}\n",
                counter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    };
    let subfinder = fake(
        "subfinder",
        "echo '{\"host\":\"www.example.com\",\"source\":\"crtsh\"}'\necho '{\"host\":\"admin.example.com\",\"source\":\"crtsh\"}'\necho '{\"host\":\"evil.other.com\",\"source\":\"crtsh\"}'",
    );
    let httpx = fake(
        "httpx",
        "echo '{\"url\":\"https://www.example.com\",\"host\":\"www.example.com\",\"status_code\":200,\"title\":\"Example\",\"tech\":[\"nginx\"]}'",
    );
    let katana = fake(
        "katana",
        "echo '{\"request\":{\"method\":\"GET\",\"endpoint\":\"https://www.example.com/item?id=1\"},\"response\":{\"status_code\":200,\"technologies\":[\"nginx\"]}}'",
    );
    let nuclei = fake(
        "nuclei",
        "echo '{\"template-id\":\"missing-security-headers\",\"info\":{\"name\":\"Missing headers\",\"severity\":\"info\",\"tags\":[\"misconfig\"]},\"matched-at\":\"https://www.example.com/login\",\"host\":\"www.example.com\"}'",
    );
    let dalfox = fake("dalfox", "echo '{\"meta\":{}}'");
    let runs = |name: &str| -> usize {
        std::fs::read_to_string(home.join(format!("{name}-runs")))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=600\n",
    )
    .unwrap();
    let cfg = home.join("config.toml");
    std::fs::write(
        &cfg,
        format!(
            "[provider]\nbase_url=\"https://provider.invalid/v1\"\n[models]\ncheap=\"mock-cheap\"\nstandard=\"mock-standard\"\nstrong=\"mock-strong\"\n[agent]\nmode=\"bug-bounty\"\nautonomy=\"assisted\"\n[tools]\nsubfinder_path=\"{}\"\nhttpx_path=\"{}\"\nkatana_path=\"{}\"\nnuclei_path=\"{}\"\ndalfox_path=\"{}\"\ndisabled_tools=[\"archive_urls\",\"cert_mining\",\"dns_resolve\",\"js_analyze\",\"param_discover\"]\n",
            subfinder.display(), httpx.display(), katana.display(), nuclei.display(), dalfox.display()
        ),
    )
    .unwrap();
    let base: Vec<String> = vec![
        "--config".into(),
        cfg.to_str().unwrap().into(),
        "--scope".into(),
        scope.to_str().unwrap().into(),
    ];
    let run_args = |extra: &[&str]| -> Output {
        let mut args: Vec<&str> = base.iter().map(|s| s.as_str()).collect();
        args.extend_from_slice(extra);
        run(home, &args, &[])
    };

    // Usage errors: workers cap, intrusive pre-approval, LLM key.
    let out = run_args(&["hunt", "--engagement", "example", "--workers", "4"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run_args(&[
        "hunt",
        "--engagement",
        "example",
        "--approve-class",
        "intrusive",
    ]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("approve-each"), "{}", stderr(&out));
    let out = run_args(&["hunt", "--engagement", "example", "--planner", "llm"]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("RUSTYSEC_API_KEY"),
        "{}",
        stderr(&out)
    );

    // Engagement + plan-only: zero tokens, no intents written.
    let out = run_args(&[
        "engagement",
        "new",
        "--name",
        "example",
        "--scope-file",
        scope.to_str().unwrap(),
        "--budget-tokens",
        "100000",
        "--type",
        "bug-bounty",
        "--platform",
        "hackerone",
    ]);
    assert!(
        stdout(&out).contains("engagement_type: bug-bounty"),
        "{}",
        stdout(&out)
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run_args(&[
        "--json",
        "hunt",
        "--engagement",
        "example",
        "--plan-only",
        "--define",
        "example.com",
        "--impact",
        "ato",
        "--select",
        "xss,misconfig",
        "--route",
        "wide",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(plan["planner_tokens"], 0);
    assert_eq!(plan["engagement_type"], "bug-bounty");
    assert_eq!(plan["notes_first_line"], "engagement_type: bug-bounty");
    assert_eq!(plan["definition"]["selected_classes"][0], "xss");
    let out = run_args(&["intent", "list", "--engagement", "example"]);
    assert!(stdout(&out).contains("no intents"), "{}", stdout(&out));

    // Full deterministic hunt: enumerate -> fingerprint -> crawl ->
    // validate gaps; intrusive dalfox waits for operator approval.
    let out = run_args(&[
        "--json",
        "hunt",
        "--engagement",
        "example",
        "--approve-class",
        "network-passive",
        "--approve-class",
        "network-active",
        "--workers",
        "3",
        "--max-intents",
        "50",
        "--define",
        "example.com",
        "--impact",
        "ato",
        "--select",
        "xss,misconfig",
        "--route",
        "wide",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {} stdout: {}",
        stderr(&out),
        stdout(&out)
    );
    let summary: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(summary["schema_version"], "hunt-summary/v1");
    assert_eq!(summary["engagement_type"], "bug-bounty");
    assert_eq!(summary["notes_first_line"], "engagement_type: bug-bounty");
    assert_eq!(summary["definition"]["route"], "wide");
    assert_eq!(summary["planner"], "deterministic");
    assert_eq!(
        summary["tokens"]["planner_provider_tokens"], 0,
        "zero-token routine decisions"
    );
    assert_eq!(summary["tokens"]["planner_calls"], 0);
    assert_eq!(summary["rate_per_second"], 10);
    // Wave B BM-8: newly observed login endpoint scores >=20, so
    // the non-interactive hunt records the pause and stops cleanly
    // instead of auto-continuing.
    assert_eq!(summary["stop_reason"], "interest_pause", "{summary}");
    assert_eq!(summary["phase"], "map", "{summary}");
    assert_eq!(summary["effort_guidance"]["find_pct"], 70);
    assert_eq!(
        summary["methodology"]["interest_pauses"][0]["decision"], "pending",
        "{summary}"
    );
    let pause_asset = summary["methodology"]["interest_pauses"][0]["asset_id"]
        .as_str()
        .unwrap()
        .to_string();
    let out = run_args(&["engagement", "pause", "example"]);
    assert!(stdout(&out).contains("[pending]"), "{}", stdout(&out));
    let out = run_args(&[
        "engagement",
        "pause",
        "example",
        "--asset",
        &pause_asset,
        "--decision",
        "continue",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("-> continue"), "{}", stdout(&out));
    // Phase view: session-start -> recon -> map recorded.
    let out = run_args(&["engagement", "phase", "example"]);
    assert!(
        stdout(&out).contains("phase=map")
            && stdout(&out).contains("session-start -> recon")
            && stdout(&out).contains("effort guidance (SaaS bug-bounty)"),
        "{}",
        stdout(&out)
    );
    // Resume after the decision: each newly observed interesting
    // asset pauses once (BM-8); decide continue and resume until
    // the hunt reaches awaiting approval.
    let mut summary = summary;
    for _ in 0..6 {
        let out = run_args(&[
            "--json",
            "hunt",
            "resume",
            "example",
            "--approve-class",
            "network-passive",
            "--approve-class",
            "network-active",
            "--workers",
            "3",
            "--max-intents",
            "50",
        ]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "stderr: {} stdout: {}",
            stderr(&out),
            stdout(&out)
        );
        summary = serde_json::from_str(&stdout(&out)).unwrap();
        if summary["stop_reason"] != "interest_pause" {
            break;
        }
        let pending = summary["methodology"]["interest_pauses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["decision"] == "pending")
            .expect("pending pause recorded");
        let asset_id = pending["asset_id"].as_str().unwrap().to_string();
        let out = run_args(&[
            "engagement",
            "pause",
            "example",
            "--asset",
            &asset_id,
            "--decision",
            "continue",
        ]);
        assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    }
    assert_eq!(summary["stop_reason"], "awaiting_approval", "{summary}");
    assert_eq!(summary["phase"], "find", "{summary}");
    // Done intents are split across pause/resume runs; cumulative
    // graph totals carry the full count.
    assert!(
        summary["graph"]["intents_total"].as_u64().unwrap() >= 6,
        "{summary}"
    );
    assert!(
        summary["stats"]["intents_awaiting_approval"]
            .as_u64()
            .unwrap()
            >= 1
    );
    assert!(
        summary["graph"]["assets"].as_u64().unwrap() >= 4,
        "{summary}"
    );
    assert!(summary["graph"]["exploration"].as_u64().unwrap() >= 4);
    assert_eq!(runs("subfinder"), 1);
    assert!(runs("httpx") >= 1);
    assert!(runs("katana") >= 1);
    assert_eq!(runs("dalfox"), 0, "intrusive never auto-executes");
    // Excluded/out-of-scope hosts never entered the graph.
    let out = run_args(&["graph", "assets", "--engagement", "example"]);
    let assets = stdout(&out);
    assert!(assets.contains("www.example.com"), "{assets}");
    assert!(!assets.contains("admin.example.com"), "{assets}");
    assert!(!assets.contains("evil.other.com"), "{assets}");
    // Findings integration: nuclei hygiene observation is durable
    // but classified context in bug-bounty mode (BM-3), never a finding.
    let out = run_args(&["findings", "list"]);
    assert!(
        stdout(&out).contains("missing-security-headers") && stdout(&out).contains("[context]"),
        "{}",
        stdout(&out)
    );
    let out = run_args(&["engagement", "context", "example"]);
    assert!(stdout(&out).contains("[context]"), "{}", stdout(&out));
    let out = run_args(&["engagement", "sessions", "example"]);
    assert!(
        stdout(&out).contains("engagement_type: bug-bounty")
            && stdout(&out).contains("select: xss,misconfig"),
        "{}",
        stdout(&out)
    );

    // Resume: no duplicate tool execution (intent dedup), approvals
    // not carried (dalfox still waiting, still not executed).
    let before = (
        runs("subfinder"),
        runs("httpx"),
        runs("katana"),
        runs("nuclei"),
    );
    let out = run_args(&[
        "--json",
        "hunt",
        "resume",
        "example",
        "--approve-class",
        "network-passive",
        "--approve-class",
        "network-active",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let summary: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    // A previously blocked intent may be retried once on resume
    // (transient blocks must not stall the engagement) but it
    // blocks again without executing any tool (run counts below).
    assert!(
        summary["stats"]["intents_executed"].as_u64().unwrap() <= 1,
        "{summary}"
    );
    assert_eq!(summary["stats"]["intents_done"], 0, "{summary}");
    assert_eq!(
        (
            runs("subfinder"),
            runs("httpx"),
            runs("katana"),
            runs("nuclei")
        ),
        before
    );
    assert_eq!(runs("dalfox"), 0);

    // Scope mismatch on resume exits 3 before any work.
    let other = home.join("other.toml");
    std::fs::write(&other, "allowlist=[\"other.example\"]\n").unwrap();
    let out = run(
        home,
        &[
            "--config",
            cfg.to_str().unwrap(),
            "--scope",
            other.to_str().unwrap(),
            "hunt",
            "resume",
            "example",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("Zero provider calls"),
        "{}",
        stderr(&out)
    );

    // Budget hard stop: tiny engagement budget exits 4 with summary.
    let out = run_args(&[
        "--json",
        "--budget-tokens",
        "10",
        "hunt",
        "--engagement",
        "tiny",
        "--type",
        "lab",
        "--define",
        "example.com",
        "--impact",
        "confidentiality",
        "--select",
        "xss",
        "--route",
        "wide",
        "--approve-class",
        "network-passive",
        "--approve-class",
        "network-active",
    ]);
    assert_eq!(
        out.status.code(),
        Some(4),
        "stderr: {} stdout: {}",
        stderr(&out),
        stdout(&out)
    );
    let summary: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(summary["stop_reason"], "budget_exhausted", "{summary}");
    assert_eq!(summary["tokens"]["budget_tokens"], 10);
}

#[test]
fn phase11_wave_c_proxy_proof_retester_e2e() {
    use std::io::{Read, Write};
    // Fixture upstream on loopback (mock/fixture only, no live target).
    let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in upstream.incoming() {
            let Ok(mut stream) = stream else { break };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let body = "SQL syntax error near 'proof-quote-123' for admin";
                let _ = stream.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: PHPSESSID=synthetic-e2e-session; Path=/\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                );
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        format!(
            "name=\"lab\"\nallowlist=[\"127.0.0.1:{upstream_port}\"]\nallowed_risk_classes=[\"network-active\",\"intrusive\"]\n"
        ),
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    let out = run(
        home,
        &[
            "engagement",
            "new",
            "--name",
            "lab",
            "--scope-file",
            &scope_arg,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // CA init: key 0600, overwrite refused, never installed.
    let ca_dir = home.join("ca");
    let ca_arg = ca_dir.to_str().unwrap().to_string();
    let out = run(home, &["proxy", "ca", "init", "--out-dir", &ca_arg], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("never installs"), "{}", stdout(&out));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(ca_dir.join("ca-key.pem"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let out = run(home, &["proxy", "ca", "init", "--out-dir", &ca_arg], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));

    // Non-loopback bind refused; unapproved run fails closed.
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "proxy",
            "run",
            "--engagement",
            "lab",
            "--listen",
            "0.0.0.0:18080",
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("loopback only"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "proxy",
            "run",
            "--engagement",
            "lab",
            "--listen",
            "127.0.0.1:0",
            "--max-requests",
            "1",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));

    // Approved proxy run: 1 forwarded + 1 blocked, then stops.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_port = probe.local_addr().unwrap().port();
    drop(probe);
    let listen = format!("127.0.0.1:{proxy_port}");
    let child = Command::new(env!("CARGO_BIN_EXE_rustysec"))
        .args([
            "--scope",
            &scope_arg,
            "proxy",
            "run",
            "--engagement",
            "lab",
            "--listen",
            &listen,
            "--ca-dir",
            &ca_arg,
            "--max-requests",
            "2",
            "--yes",
        ])
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("XDG_DATA_HOME", home.join(".local/share"))
        .env("PATH", "/usr/bin:/bin")
        .current_dir(home)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Wait for the listener, then send traffic through it.
    let mut connected = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", proxy_port)).is_ok() {
            connected = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    assert!(connected, "proxy did not start listening");
    let send = |request: String| -> String {
        let mut stream = std::net::TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        stream.write_all(request.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = stream.read_to_string(&mut out);
        out
    };
    let resp = send(format!(
        "GET http://127.0.0.1:{upstream_port}/vuln?id=1 HTTP/1.1\r\nHost: 127.0.0.1:{upstream_port}\r\nCookie: PHPSESSID=synthetic-e2e-cookie\r\nConnection: close\r\n\r\n"
    ));
    assert!(resp.contains("proof-quote-123"), "{resp}");
    let resp = send(
        "GET http://127.0.0.1:9/admin HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: close\r\n\r\n"
            .to_string(),
    );
    assert!(resp.contains("403"), "{resp}");
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("forwarded=1 blocked=1"),
        "{}",
        stdout(&out)
    );

    // Captures recorded, secrets redacted in evidence on disk.
    let out = run(
        home,
        &["--json", "proxy", "captures", "--engagement", "lab"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let value: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let captures = value["captures"].as_array().unwrap();
    assert_eq!(captures.len(), 2, "{value}");
    let forwarded = captures
        .iter()
        .find(|c| c["outcome"] == "forwarded")
        .unwrap();
    let capture_id = forwarded["id"].as_str().unwrap().to_string();
    assert!(!stdout(&out).contains("synthetic-e2e-cookie"));
    assert!(!stdout(&out).contains("synthetic-e2e-session"));

    // Finding + proof binding (wrong quote refused, right binds),
    // promotion gate, retester, report citation.
    let asset = format!("http://127.0.0.1:{upstream_port}/vuln?id");
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "SQLi in id",
            "--asset",
            &asset,
            "--severity",
            "high",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let finding_id = stdout(&out).split_whitespace().nth(1).unwrap().to_string();
    let out = run(
        home,
        &["findings", "status", &finding_id, "unverified"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(home, &["findings", "status", &finding_id, "validated"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("proof"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "proof",
            "bind",
            "--finding",
            &finding_id,
            "--capture",
            &capture_id,
            "--quote",
            "not present in response",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "proof",
            "bind",
            "--finding",
            &finding_id,
            "--capture",
            &capture_id,
            "--quote",
            "proof-quote-123",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("verified verbatim"),
        "{}",
        stdout(&out)
    );
    let out = run(home, &["findings", "status", &finding_id, "validated"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Retest without approval fails closed; dry-run sends nothing;
    // approved replay diffs still-vulnerable.
    let out = run(
        home,
        &["--scope", &scope_arg, "findings", "retest", &finding_id],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "findings",
            "retest",
            &finding_id,
            "--dry-run",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("dry-run"), "{}", stdout(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "findings",
            "retest",
            &finding_id,
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("still-vulnerable"),
        "{}",
        stdout(&out)
    );
    let out = run(home, &["proof", "list", "--finding", &finding_id], &[]);
    assert!(stdout(&out).contains("retest"), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("still-vulnerable"),
        "{}",
        stdout(&out)
    );

    // Report cites proof.
    let out = run(
        home,
        &["report", "--type", "findings", "--format", "md"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("Proof:"), "{}", stdout(&out));
    assert!(stdout(&out).contains("proof-quote-123"), "{}", stdout(&out));
    assert!(!stdout(&out).contains("synthetic-e2e-session"));
}

#[test]
fn phase11_wave_d_deep_recon_doctor_and_pins() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    // tools doctor: deep-recon adapters listed; built-ins available
    // offline, gau/dnsx missing with hints (hermetic PATH), jsluice
    // optional-unavailable disclosed.
    let out = run(home, &["--json", "tools", "list"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let tools = v["tools"].as_array().unwrap();
    let find = |name: &str| {
        tools
            .iter()
            .find(|t| t["tool"] == name)
            .unwrap_or_else(|| panic!("{name} in tools list: {v}"))
            .clone()
    };
    for name in ["cert_mining", "js_analyze", "param_discover"] {
        assert_eq!(find(name)["available"], true, "{name} built-in");
        assert_eq!(find(name)["availability"], "built-in");
    }
    for name in ["archive_urls", "dns_resolve"] {
        assert_eq!(
            find(name)["available"],
            false,
            "{name} missing on hermetic PATH"
        );
    }
    assert_eq!(find("archive_urls")["risk_class"], "network-passive");
    assert_eq!(find("archive_urls")["cache_class"], "passive-network");
    assert_eq!(find("js_analyze")["cache_class"], "active-network");
    assert_eq!(v["jsluice"]["available"], false);

    // Scan pins: unknown deep-recon target shapes fail usage (2)
    // before any provider call; missing gau pin exits 6.
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1:8080\"]\nexclusions=[\"admin.example.com\"]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "example.com",
            "--tool",
            "archive_urls",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(stderr(&out).contains("archive_urls"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "https://www.example.com/",
            "--tool",
            "cert_mining",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("bare domain"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "www.example.com",
            "--tool",
            "js_analyze",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    // Out-of-scope deep-recon target exits 3.
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "admin.example.com",
            "--tool",
            "cert_mining",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
}

#[test]
fn phase11_wave_e_active_validation_doctor_and_pins() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let out = run(home, &["--json", "tools", "list"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let tools = v["tools"].as_array().unwrap();
    let find = |name: &str| {
        tools
            .iter()
            .find(|t| t["tool"] == name)
            .unwrap_or_else(|| panic!("{name} in tools list: {v}"))
            .clone()
    };
    for name in [
        "ssrf_probe",
        "ssti_probe",
        "idor_probe",
        "race_probe",
        "cache_probe",
        "smuggling_probe",
        "timing_probe",
        "bypass_probe",
    ] {
        assert_eq!(find(name)["available"], true, "{name} built-in");
        assert_eq!(find(name)["risk_class"], "intrusive", "{name}");
        assert_eq!(
            find(name)["cache_class"],
            "none (active payloads)",
            "{name}"
        );
    }
    // sqlmap missing on hermetic PATH: typed unavailable + hint.
    assert_eq!(find("sqlmap_detect")["available"], false);
    assert_eq!(find("sqlmap_detect")["risk_class"], "intrusive");
    assert!(
        find("sqlmap_detect")["install_hint"]
            .as_str()
            .unwrap_or("")
            .contains("never bundled")
    );
    assert_eq!(v["ssrf_callback"]["mode"], "loopback-listener");

    // Pins: parameterized URL required; missing sqlmap exits 6;
    // all before any provider call.
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1:8080\"]\nexclusions=[]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "https://www.example.com/item",
            "--tool",
            "ssti_probe",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("parameterized"), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "scan",
            "https://www.example.com/item?id=1",
            "--tool",
            "sqlmap_detect",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(6), "{}", stderr(&out));
    assert!(stderr(&out).contains("sqlmap_detect"), "{}", stderr(&out));
    // Public OAST callback config is rejected at config validation.
    let config = home.join("config.toml");
    std::fs::write(
        &config,
        "[tools]\nssrf_callback_url = \"https://abc.oast.fun\"\n",
    )
    .unwrap();
    let out = run(
        home,
        &["--config", config.to_str().unwrap(), "tools", "list"],
        &[],
    );
    assert_ne!(out.status.code(), Some(0), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("public OAST") || stdout(&out).contains("public OAST"),
        "{}{}",
        stdout(&out),
        stderr(&out)
    );
}

#[test]
fn phase11_wave_f_chains_prioritize_report_synthesis() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nexclusions=[]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    let out = run(
        home,
        &[
            "engagement",
            "new",
            "--name",
            "example",
            "--scope-file",
            &scope_arg,
            "--budget-tokens",
            "100000",
            "--type",
            "bug-bounty",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Hunt plan-only: transparent score breakdown in reasons, zero
    // provider calls (no API key in env).
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "example",
            "--plan-only",
            "--define",
            "example.com",
            "--impact",
            "ato",
            "--select",
            "idor",
            "--route",
            "wide",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("engagement_type: bug-bounty"),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains("score=") || stdout(&out).contains("no intents"),
        "{}",
        stdout(&out)
    );

    // Chains on an empty graph: honest, no fabricated chains.
    let out = run(
        home,
        &["--json", "graph", "chains", "--engagement", "example"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["chains_validated"], 0);
    assert!(v["note"].as_str().unwrap().contains("DH-18"));

    // Propose + approve a chain intent (read-only correlation).
    let out = run(
        home,
        &[
            "--json",
            "intent",
            "propose",
            "--engagement",
            "example",
            "--kind",
            "chain",
            "--risk-class",
            "read-only",
            "--priority",
            "35",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let intent_id = v["intent"]["id"].as_str().unwrap().to_string();

    // Prioritize shows disclosed components + formula.
    let out = run(
        home,
        &["graph", "prioritize", "--engagement", "example"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("asset_value(0-25)"), "{text}");
    assert!(text.contains(&intent_id), "{text}");
    assert!(text.contains("components asset="), "{text}");
    let out = run(home, &["intent", "approve", &intent_id], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Report bound to engagement carries synthesis sections (md+json).
    let out = run(
        home,
        &[
            "report",
            "--engagement",
            "example",
            "--format",
            "md",
            "--out",
            "-",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Engagement synthesis"), "{text}");
    assert!(text.contains("Coverage ledger"), "{text}");
    assert!(text.contains("Proof and retest"), "{text}");
    assert!(text.contains("Attack chains"), "{text}");
    assert!(text.contains("Prioritized intents"), "{text}");

    let out = run(
        home,
        &[
            "report",
            "--engagement",
            "example",
            "--type",
            "bug-bounty",
            "--format",
            "json",
            "--out",
            "-",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    // Bug-bounty strips internal coverage/intent queue.
    assert_eq!(v["synthesis"]["coverage"]["applicable_cells"], 0);
    assert_eq!(
        v["synthesis"]["prioritized_intents"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // Unknown engagement in report: usage error, no report.
    let out = run(
        home,
        &[
            "report",
            "--engagement",
            "nope",
            "--format",
            "md",
            "--out",
            "-",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
}

#[test]
fn skills_install_local_path_registers_without_config_editing() {
    let dir = tempfile::tempdir().unwrap();
    let collection = dir.path().join("bug-bounty-skill");
    let skill = collection.join("playbooks/hunt-ssrf");
    std::fs::create_dir_all(&skill).unwrap();
    std::fs::write(
        skill.join("SKILL.md"),
        "---\nname: hunt-ssrf\ndescription: Hunt SSRF in in-scope targets.\n---\n\n# Hunt SSRF\n",
    )
    .unwrap();
    let source = collection.display().to_string();

    // No config exists yet; install creates and registers into it.
    let out = run(dir.path(), &["skills", "install", &source], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("installed bug-bounty-skill (compat"),
        "{text}"
    );
    assert!(text.contains("1 compat"), "{text}");
    let config = std::fs::read_to_string(dir.path().join(".config/rustysec/config.toml")).unwrap();
    assert!(config.contains("compat_dirs"), "{config}");
    assert!(config.contains("bug-bounty-skill"), "{config}");

    // Idempotent reinstall + list shows the installed collection.
    let out = run(dir.path(), &["skills", "install", &source], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("already-registered"),
        "{}",
        stdout(&out)
    );
    let out = run(dir.path(), &["skills", "list"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("installed collections:"), "{text}");
    assert!(text.contains("hunt-ssrf"), "{text}");

    // Remove unregisters; local files stay.
    let out = run(dir.path(), &["skills", "remove", "bug-bounty-skill"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(skill.join("SKILL.md").exists());
    let config = std::fs::read_to_string(dir.path().join(".config/rustysec/config.toml")).unwrap();
    assert!(!config.contains("bug-bounty-skill"), "{config}");

    // Bad git URLs are rejected before any clone attempt.
    let out = run(
        dir.path(),
        &["skills", "install", "https://user:pass@example.com/a/b.git"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(
        stderr(&out).contains("embedded credentials"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn bb_methodology_wave_a_mode_gate_program_define_select() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"127.0.0.1:8080\"]\nallowed_risk_classes=[\"network-passive\",\"network-active\",\"intrusive\"]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    // Create without --type: unset, asks once proposing bug-bounty.
    let out = run(
        home,
        &[
            "engagement",
            "new",
            "--name",
            "dvwa",
            "--scope-file",
            &scope_arg,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("engagement_type: unset")
            && stdout(&out).contains("propose bug-bounty"),
        "{}",
        stdout(&out)
    );
    // Hunt refuses active work until type confirmed (exit 3, ask once).
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--plan-only",
            "--define",
            "127.0.0.1:8080",
            "--impact",
            "ato",
            "--select",
            "idor",
            "--route",
            "deep",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(
        stderr(&out).contains("refuses active intents")
            && stderr(&out).contains("--type bug-bounty"),
        "{}",
        stderr(&out)
    );
    // Confirm lab (DVWA) + program rules via engagement program.
    let out = run(
        home,
        &["engagement", "set-type", "dvwa", "--type", "lab"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("engagement_type: lab"),
        "{}",
        stdout(&out)
    );
    let out = run(
        home,
        &[
            "engagement",
            "program",
            "dvwa",
            "--platform",
            "none",
            "--ineligible",
            "open-redirect",
            "--prohibited",
            "sqlmap",
            "--required-header",
            "X-Lab: researcher",
            "--test-account-rules",
            "two test accounts only",
            "--disclosure",
            "lab only, no disclosure",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // Define/Select required: hunt without definition asks (exit 2).
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--plan-only",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("Define/Select"), "{}", stderr(&out));
    // Ineligible selected class refused.
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--plan-only",
            "--define",
            "127.0.0.1:8080",
            "--impact",
            "ato",
            "--select",
            "open-redirect",
            "--route",
            "deep",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stderr(&out).contains("ineligible"), "{}", stderr(&out));
    // Valid plan-only: header first line + definition, zero writes.
    let out = run(
        home,
        &[
            "--json",
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--plan-only",
            "--define",
            "127.0.0.1:8080",
            "--impact",
            "ato",
            "--select",
            "idor,xss",
            "--route",
            "deep",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(plan["engagement_type"], "lab");
    assert_eq!(plan["notes_first_line"], "engagement_type: lab");
    assert_eq!(plan["definition"]["selected_classes"][1], "xss");
    // Real hunt (no tools needed: max-intents 0 rounds stop cleanly
    // via no_valid_intents/awaiting) records the session; widening
    // without a reason is then refused, with a reason recorded.
    let out = run(
        home,
        &[
            "--json",
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--define",
            "127.0.0.1:8080",
            "--impact",
            "ato",
            "--select",
            "idor,xss",
            "--route",
            "deep",
            "--max-intents",
            "1",
            "--max-seconds",
            "5",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {} stdout: {}",
        stderr(&out),
        stdout(&out)
    );
    let summary: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(summary["engagement_type"], "lab");
    let out = run(
        home,
        &[
            "--scope",
            &scope_arg,
            "hunt",
            "--engagement",
            "dvwa",
            "--plan-only",
            "--define",
            "127.0.0.1:8080",
            "--impact",
            "rce",
            "--select",
            "sqli",
            "--route",
            "deep",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stderr(&out));
    assert!(stderr(&out).contains("--widen-reason"), "{}", stderr(&out));
    let out = run(home, &["engagement", "sessions", "dvwa"], &[]);
    assert!(
        stdout(&out).contains("engagement_type: lab") && stdout(&out).contains("select: idor,xss"),
        "{}",
        stdout(&out)
    );
    // Audit control mapping CLI.
    let out = run(
        home,
        &[
            "findings",
            "add",
            "--title",
            "missing-security-headers: audit",
            "--asset",
            "http://127.0.0.1:8080/login",
            "--severity",
            "info",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let id = stdout(&out)
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    assert!(id.starts_with("find_"), "{}", stdout(&out));
    let out = run(
        home,
        &["findings", "control-mapping", &id, "NIST", "SC-8"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("control_mapping=NIST SC-8"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn bb_wave_b_manual_intent_slices_timers_phase() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\nrate_limit_per_target_per_minute=600\n",
    )
    .unwrap();
    let cfg = home.join("config.toml");
    // Hermetic: built-in network adapters (cert_mining queries
    // crt.sh) must not run here — whether crt.sh answers decides
    // recon vs map, which made this test flaky by network
    // (issue #1). External adapters are already missing via the
    // hermetic PATH in run().
    std::fs::write(
        &cfg,
        "[provider]\nbase_url=\"https://provider.invalid/v1\"\n[models]\ncheap=\"mock-cheap\"\nstandard=\"mock-standard\"\nstrong=\"mock-strong\"\n[agent]\nmode=\"lab\"\nautonomy=\"assisted\"\n[tools]\ndisabled_tools=[\"archive_urls\",\"cert_mining\",\"dns_resolve\",\"js_analyze\",\"param_discover\"]\n",
    )
    .unwrap();
    // Compat skills fixture: bb-methodology (authority) + hunt-xss.
    let skills = home.join("skills");
    for (name, body) in [
        (
            "bb-methodology",
            "## Workflow\nRecon then map then find then prove then validate and report. Rotate every twenty minutes.\n",
        ),
        (
            "hunt-xss",
            "## Checklist\nCheck reflected parameters with a unique marker and confirm context.\n",
        ),
    ] {
        let skill_dir = skills.join("core").join(name);
        std::fs::create_dir_all(&skill_dir).unwrap();
        std::fs::write(
            skill_dir.join("SKILL.md"),
            format!(
                "---\nname: {name}\ndescription: Fixture skill for Wave B slice routing tests.\n---\n{body}"
            ),
        )
        .unwrap();
    }
    let base: Vec<String> = vec![
        "--config".into(),
        cfg.to_str().unwrap().into(),
        "--scope".into(),
        scope.to_str().unwrap().into(),
    ];
    let run_args = |extra: &[&str]| -> Output {
        let mut args: Vec<&str> = base.iter().map(|s| s.as_str()).collect();
        args.extend_from_slice(extra);
        run(home, &args, &[])
    };
    let out = run_args(&[
        "engagement",
        "new",
        "--name",
        "waveb",
        "--scope-file",
        scope.to_str().unwrap(),
        "--type",
        "lab",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Plan-only with skill slices: phase + effort + slice cap.
    let out = run_args(&[
        "--json",
        "hunt",
        "--engagement",
        "waveb",
        "--plan-only",
        "--define",
        "example.com",
        "--impact",
        "ato",
        "--select",
        "xss",
        "--route",
        "wide",
        "--skills-compat",
        skills.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let plan: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(plan["phase"], "session-start", "{plan}");
    assert_eq!(plan["interest_threshold"], 20);
    assert!(
        plan["effort_guidance"]["label"]
            .as_str()
            .unwrap()
            .contains("lab")
    );

    // Seed graph via a short hunt (no tools available: external
    // adapters missing via hermetic PATH, built-in network
    // adapters disabled above, so the plan only seeds scope
    // assets, then stops with no valid intents in recon; with a
    // working cert_mining the new surface would move it to map,
    // which is correct product behavior but not this fixture).
    let out = run_args(&[
        "--json",
        "hunt",
        "--engagement",
        "waveb",
        "--define",
        "example.com",
        "--impact",
        "ato",
        "--select",
        "xss",
        "--route",
        "wide",
        "--interest-threshold",
        "100",
        "--max-intents",
        "5",
        "--approve-class",
        "network-passive",
        "--approve-class",
        "network-active",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    // Approval events may precede the pretty summary JSON.
    let text = stdout(&out);
    let summary: serde_json::Value =
        serde_json::from_str(text[text.rfind("\n{\n").map(|i| i + 1).unwrap_or(0)..].trim())
            .unwrap();
    assert_eq!(summary["phase"], "recon", "{summary}");
    assert_eq!(summary["stop_reason"], "no_valid_intents", "{summary}");
    assert_eq!(summary["stats"]["intents_executed"], 0, "{summary}");
    assert!(
        summary["methodology"]["phase_transitions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["event"] == "session-defined"),
        "{summary}"
    );

    // Manual hypothesis intent: typed + budgeted, shell refused.
    let out = run_args(&["--json", "graph", "assets", "--engagement", "waveb"]);
    let assets: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let asset_id = assets["assets"][0]["id"].as_str().unwrap().to_string();
    let out = run_args(&[
        "intent",
        "propose",
        "--engagement",
        "waveb",
        "--kind",
        "hypothesis",
        "--asset",
        &asset_id,
        "--vuln-class",
        "xss",
        "--risk-class",
        "read-only",
        "--note",
        "search parameter may reflect without encoding",
        "--budget-tokens",
        "1200",
        "--budget-tools",
        "0",
        "--budget-seconds",
        "1200",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("proposed"), "{}", stdout(&out));
    // Shell-shaped note refused.
    let out = run_args(&[
        "intent",
        "propose",
        "--engagement",
        "waveb",
        "--kind",
        "hypothesis",
        "--asset",
        &asset_id,
        "--vuln-class",
        "xss",
        "--risk-class",
        "read-only",
        "--note",
        "curl https://example.com; id",
        "--budget-tokens",
        "1200",
        "--budget-tools",
        "0",
        "--budget-seconds",
        "1200",
    ]);
    assert_ne!(out.status.code(), Some(0), "{}", stdout(&out));
    // Unbudgeted manual intent refused.
    let out = run_args(&[
        "intent",
        "propose",
        "--engagement",
        "waveb",
        "--kind",
        "triage",
        "--asset",
        &asset_id,
        "--risk-class",
        "read-only",
        "--note",
        "triage the candidate",
    ]);
    assert_ne!(out.status.code(), Some(0), "{}", stdout(&out));

    // Phase move + timers + negatives views (offline).
    let out = run_args(&[
        "engagement",
        "phase",
        "waveb",
        "--move",
        "map",
        "--reason",
        "operator mapping pass",
    ]);
    assert!(stdout(&out).contains("recon -> map"), "{}", stdout(&out));
    let out = run_args(&["engagement", "timers", "waveb"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("class-rotation:xss"),
        "{}",
        stdout(&out)
    );
    let out = run_args(&["engagement", "negatives", "waveb"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run_args(&["engagement", "show", "waveb"]);
    assert!(stdout(&out).contains("phase=map"), "{}", stdout(&out));
}

#[test]
fn wave_c_candidate_and_discipline_cli() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();

    // Marker gate: generated marker is valid + OOB sub-tagged;
    // an English-word marker is refused (BM-10).
    let out = run(
        home,
        &["--json", "discipline", "marker", "--sink", "ssrf-param-url"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(v["marker"].as_str().unwrap().len() >= 8);
    assert!(
        v["oob"]["token"]
            .as_str()
            .unwrap()
            .ends_with("-ssrf-param-url")
    );
    let out = run(
        home,
        &["discipline", "marker", "--check", "rustysecmarker12"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));

    // Candidate lifecycle: hypothesis -> signal -> reproduced,
    // skipping and evidence-less advances refused (BM-14).
    let out = run(
        home,
        &[
            "--json",
            "candidate",
            "new",
            "--title",
            "IDOR on /orders",
            "--class",
            "idor",
            "--signal",
            "account B got 200 on A order",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let id = v["id"].as_str().unwrap().to_string();
    assert_eq!(v["state"], "hypothesis");
    let out = run(
        home,
        &[
            "candidate",
            "advance",
            &id,
            "reproduced",
            "--evidence",
            "ev_1",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "skip must fail: {}",
        stdout(&out)
    );
    let out = run(
        home,
        &["candidate", "advance", &id, "signal", "--evidence", "ev_1"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("hypothesis -> signal"),
        "{}",
        stdout(&out)
    );

    // Body-diff gate persisted against the candidate: volatile-only
    // diff refuses the bypass claim (BM-11).
    let baseline = home.join("baseline.json");
    let test = home.join("test.json");
    std::fs::write(&baseline, r#"{"user":"alice","ts":1735689600}"#).unwrap();
    std::fs::write(&test, r#"{"user":"alice","ts":1735689605}"#).unwrap();
    let out = run(
        home,
        &[
            "--json",
            "discipline",
            "body-diff",
            "--baseline-file",
            baseline.to_str().unwrap(),
            "--test-file",
            test.to_str().unwrap(),
            "--candidate",
            &id,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["class"], "volatile-only");
    assert_eq!(v["bypass_claim_allowed"], false);
    assert_eq!(
        v["baseline_normalized_sha256"], v["test_normalized_sha256"],
        "normalized hashes retained"
    );

    // Timing gate: n<10 insufficient; interleaved signal at >=2 sigma.
    let out = run(
        home,
        &[
            "--json",
            "discipline",
            "timing",
            "--samples",
            "control:100,suspect:900",
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["label"], "insufficient");
    let mut samples = Vec::new();
    for i in 0..10 {
        samples.push(format!("control:{}", 100 + i % 3));
        samples.push(format!("suspect:{}", 300 + i % 3));
    }
    let out = run(
        home,
        &[
            "--json",
            "discipline",
            "timing",
            "--samples",
            &samples.join(","),
            "--candidate",
            &id,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["label"], "signal");
    assert_eq!(v["request_volume"], 20);

    // Layer-ordering: no retest -> refused; trap -> refused.
    let malformed = home.join("malformed.txt");
    let well = home.join("well.txt");
    std::fs::write(&malformed, "Invalid JSON: unexpected token").unwrap();
    std::fs::write(&well, "unauthorized: login required").unwrap();
    let out = run(
        home,
        &[
            "--json",
            "discipline",
            "layer",
            "--malformed-status",
            "400",
            "--malformed-file",
            malformed.to_str().unwrap(),
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["requires_well_formed_retest"], true);
    assert_eq!(v["bypass_claim_allowed"], false);
    let out = run(
        home,
        &[
            "--json",
            "discipline",
            "layer",
            "--malformed-status",
            "400",
            "--malformed-file",
            malformed.to_str().unwrap(),
            "--well-formed-status",
            "401",
            "--well-formed-file",
            well.to_str().unwrap(),
        ],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["well_formed_layer"], "auth-denied");
    assert_eq!(v["bypass_claim_allowed"], false);

    // Retraction is first-class; terminal state cannot resurrect.
    let out = run(
        home,
        &[
            "candidate",
            "retract",
            &id,
            "--disproving-evidence",
            "ev_9 body-identical login page",
            "--why",
            "status-only check",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let out = run(
        home,
        &[
            "candidate",
            "advance",
            &id,
            "reproduced",
            "--evidence",
            "ev_2",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "terminal must not resurrect");
    let out = run(home, &["--json", "candidate", "show", &id], &[]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["candidate"]["state"], "retracted");
    assert_eq!(v["transitions"].as_array().unwrap().len(), 2);
    assert_eq!(
        v["transitions"][1]["original_signal"],
        "account B got 200 on A order"
    );
    assert_eq!(v["discipline_records"].as_array().unwrap().len(), 2);
}

#[test]
fn wave_d_triage_gates_and_platform_report_cli() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let write = |name: &str, content: &str| {
        let path = home.join(name);
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    };

    // Candidate walked to chain-proven; 7q-passed is blocked
    // until a passing 7-Question record exists (BM-15).
    let out = run(
        home,
        &[
            "--json",
            "candidate",
            "new",
            "--title",
            "IDOR on /orders",
            "--class",
            "idor",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    let id = v["id"].as_str().unwrap().to_string();
    for state in ["signal", "reproduced", "chain-proven"] {
        let out = run(
            home,
            &["candidate", "advance", &id, state, "--evidence", "ev_1"],
            &[],
        );
        assert_eq!(out.status.code(), Some(0), "{state}: {}", stderr(&out));
    }
    let out = run(
        home,
        &[
            "candidate",
            "advance",
            &id,
            "7q-passed",
            "--evidence",
            "ev_1",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "7Q record required");
    assert!(stderr(&out).contains("7-Question"), "{}", stderr(&out));

    // Classify: open redirect held as context in BB mode.
    let out = run(
        home,
        &[
            "--json",
            "triage",
            "classify",
            "--class",
            "open-redirect",
            "--title",
            "Open redirect on /login",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["disposition"], "chain-required");

    // Submittable bundle: all gates pass at High with two stacks.
    let bundle = write(
        "bundle.json",
        r#"{
          "seven_question": {
            "claimed_severity": "high",
            "q1": {"setup": "own free account", "request": "GET /api/users/456/orders HTTP/1.1",
                   "result": "read victim orders", "impact": "mass PII read",
                   "cost_minutes": 5, "cost_capital": "$0", "preconditions": ["free account"]},
            "q2_impact_accepted": true, "q3_in_scope_asset": true,
            "q4_access": "realistic", "q5_searched": ["hacktivity"],
            "q6_proof_beyond_theoretical": true, "q6_proof_ref": "ev_1"
          },
          "pre_submission": {
            "reality": {"real_http_confirmed": true, "in_scope_checked": true,
                        "reproducible_fresh_session": true, "evidence_ready": true},
            "impact": {"attacker_gain_answered": true, "more_than_nonsensitive_data": true,
                       "real_victim": true, "not_unlikely_victim_action": true},
            "deduplication": {"searched_disclosed_reports": true, "searched_github_issues": true,
                              "read_recent_disclosed": true, "checked_known_issue_docs": true,
                              "searched_web": true},
            "report_quality": {"title_formula": true, "paste_ready_steps": true,
                               "evidence_of_impact": true, "severity_matches": true,
                               "remediation_1_2_sentences": true, "no_theoretical_phrasing": true}
          },
          "pre_severity": {
            "claimed_severity": "high", "full_chain_validated": true,
            "attacker_gain": "attacker reads any customer order history",
            "reproductions": [
              {"stack": "curl", "command": "curl -s 'https://example.com/api/users/456/orders'", "succeeded": true},
              {"stack": "python-requests", "command": "python3 repro.py", "succeeded": true}
            ],
            "remaining_gates_checked": true
          },
          "classify": {"vuln_class": "idor", "title": "IDOR on /orders",
                       "engagement_type": "bug-bounty"},
          "evidence_text": "GET /api/users/456/orders\nAuthorization: Bearer <redacted>\nx-request-id: req-1",
          "platform": "hackerone",
          "platform_report": {
            "vuln_class": "IDOR", "endpoint": "/api/users/{id}/orders",
            "attacker_role": "authenticated user",
            "impact": "read any customer order history",
            "victim_scope": "for all registered users",
            "impact_sentence": "An authenticated attacker can read any customer order history by changing the user_id parameter.",
            "request": "GET /api/users/456/orders HTTP/1.1\nHost: example.com",
            "response": "{\"orders\":[{\"id\":789}]}",
            "quantified_impact": "All 100000 registered users are exposed to any free account.",
            "severity": "high",
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
            "remediation": "Add server-side ownership verification. Return 403 on mismatch.",
            "evidence_filenames": ["04-step2-idor-orders.png"]
          }
        }"#,
    );
    let out = run(
        home,
        &[
            "--json",
            "triage",
            "submittable",
            "--file",
            &bundle,
            "--candidate",
            &id,
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{} {}",
        stdout(&out),
        stderr(&out)
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["submittable"], true, "{v}");
    assert_eq!(v["effective_severity"], "high");

    // Now 7q-passed and report-ready advance on the records.
    for state in ["7q-passed", "report-ready"] {
        let out = run(
            home,
            &["candidate", "advance", &id, state, "--evidence", "ev_1"],
            &[],
        );
        assert_eq!(out.status.code(), Some(0), "{state}: {}", stderr(&out));
    }
    let out = run(
        home,
        &["--json", "triage", "records", "--candidate", &id],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert!(v.as_array().unwrap().len() >= 2, "{v}");

    // Hygiene + HAR + filename + steps.
    let evidence = write(
        "evidence.txt",
        "Cookie: PHPSESSID=synthetic-session-1\nx-request-id: req-9\n",
    );
    let redacted = home.join("redacted.txt");
    let out = run(
        home,
        &[
            "triage",
            "hygiene",
            "--file",
            &evidence,
            "--out",
            redacted.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = std::fs::read_to_string(&redacted).unwrap();
    assert!(!text.contains("synthetic-session-1"), "{text}");
    assert!(text.contains("req-9"), "{text}");
    let out = run(
        home,
        &["triage", "hygiene", "--file", &evidence, "--check-only"],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "check-only fails on raw secrets"
    );

    let har = write(
        "capture.har",
        r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://example.com/x",
          "headers":[{"name":"Authorization","value":"Bearer abcdef1234567890"}],
          "cookies":[{"name":"sid","value":"synthetic-session-9"}]},
          "response":{"status":200,"headers":[],"cookies":[],"content":{"text":"ok"}}}]}}"#,
    );
    let har_out = home.join("capture.sanitized.har");
    let out = run(
        home,
        &[
            "triage",
            "har",
            "--file",
            &har,
            "--out",
            har_out.to_str().unwrap(),
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = std::fs::read_to_string(&har_out).unwrap();
    assert!(!text.contains("synthetic-session-9"), "{text}");
    assert!(!text.contains("abcdef1234567890"), "{text}");

    let out = run(
        home,
        &[
            "triage",
            "filename",
            "--finding",
            "4",
            "--step",
            "2",
            "--description",
            "IDOR orders response",
        ],
        &[],
    );
    assert!(stdout(&out).contains("04-step2-idor-orders-response.png"));
    let out = run(
        home,
        &[
            "triage",
            "steps",
            "--present",
            "pre,bug,post-negative,post-positive,out-of-band",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0));
    let out = run(home, &["triage", "steps", "--present", "pre,bug"], &[]);
    assert_eq!(out.status.code(), Some(1));

    // Platform report: theoretical phrasing blocked.
    let report = write(
        "report.json",
        r#"{"vuln_class":"IDOR","endpoint":"/api/users/{id}/orders",
            "attacker_role":"authenticated user","impact":"read orders",
            "victim_scope":"for all users",
            "impact_sentence":"An attacker can read orders.",
            "request":"GET /api/users/456/orders HTTP/1.1","response":"{}",
            "quantified_impact":"This could potentially allow access to 1000 records.",
            "severity":"medium","remediation":"Add ownership checks."}"#,
    );
    let out = run(
        home,
        &[
            "triage",
            "report",
            "--platform",
            "hackerone",
            "--file",
            &report,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(stdout(&out).contains("theoretical"), "{}", stdout(&out));
}

#[test]
fn wave_f_pushback_deep_escalation_siblings_vocab_cli() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path();
    let scope = home.join("scope.toml");
    std::fs::write(
        &scope,
        "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\"]\n",
    )
    .unwrap();
    let scope_arg = scope.to_str().unwrap().to_string();
    let out = run(
        home,
        &[
            "engagement",
            "new",
            "--name",
            "wavef",
            "--scope-file",
            &scope_arg,
            "--type",
            "bug-bounty",
            "--platform",
            "hackerone",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Pushback (BM-22): 3 additional hunt skills + re-attack plan;
    // report is blocked until re-attack + negatives + tested list.
    let out = run(
        home,
        &[
            "--json",
            "engagement",
            "pushback",
            "wavef",
            "--note",
            "find more, look harder",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["pushback_plan"]["skills"].as_array().unwrap().len(), 3);
    let out = run(home, &["engagement", "pushback", "wavef", "--report"], &[]);
    assert_eq!(
        out.status.code(),
        Some(2),
        "report gate blocks: {}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("BLOCKED"), "{}", stdout(&out));

    // Deep coverage (BM-23): last-stage only, explicit acceptance,
    // decline after accept is a state-machine error.
    let out = run(
        home,
        &["engagement", "deep-coverage", "wavef", "--offer"],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "not last-stage yet: {}",
        stderr(&out)
    );
    let out = run(
        home,
        &[
            "engagement",
            "deep-coverage",
            "wavef",
            "--offer",
            "--stopping-point",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("never broadens"), "{}", stdout(&out));
    let out = run(
        home,
        &["engagement", "deep-coverage", "wavef", "--accept"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("accepted"), "{}", stdout(&out));
    let out = run(
        home,
        &["engagement", "deep-coverage", "wavef", "--decline"],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "decline needs undecided offer");
    let out = run(
        home,
        &["engagement", "deep-coverage", "wavef", "--complete"],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));

    // Escalation paths + quantification (BM-24): invented numbers
    // refused, sampled basis recorded.
    let out = run(
        home,
        &[
            "engagement",
            "escalate",
            "wavef",
            "--class",
            "idor",
            "--clicks",
            "0",
            "--affected-sampled",
            "0",
            "--affected-total",
            "100000",
        ],
        &[],
    );
    assert_eq!(
        out.status.code(),
        Some(2),
        "invented quantification refused"
    );
    let out = run(
        home,
        &[
            "--json",
            "engagement",
            "escalate",
            "wavef",
            "--class",
            "xss",
            "--clicks",
            "1",
            "--affected-sampled",
            "2",
            "--affected-total",
            "5000",
            "--basis",
            "stored payload visible to all members; 2 own accounts sampled",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["paths"].as_array().unwrap().len(), 2, "XSS->ATO variants");
    assert_eq!(v["quantification"]["clicks"], 1);

    // Siblings + coverage vocabulary honesty.
    let out = run(
        home,
        &[
            "engagement",
            "siblings",
            "wavef",
            "--class",
            "idor",
            "--asset",
            "https://example.com/api/orders/42",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(stdout(&out).contains("{id}"), "{}", stdout(&out));
    let out = run(home, &["engagement", "coverage-vocab", "wavef"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    for class in [
        "csrf",
        "cors",
        "oauth",
        "jwt",
        "graphql",
        "xxe",
        "business-logic",
        "ato",
        "deserialization",
    ] {
        assert!(text.contains(class), "{class} in vocab: {text}");
    }
    assert!(text.contains("never fake-tested"), "{text}");
}

#[test]
fn provider_status_masked_env_precedence_and_credential_file() {
    let dir = tempfile::tempdir().unwrap();
    let config_dir = dir.path().join(".config/rustysec");
    std::fs::create_dir_all(&config_dir).unwrap();
    std::fs::write(
        config_dir.join("config.toml"),
        "[provider]\nbase_url = \"https://api.example.org/v1\"\n[models]\ncheap = \"c\"\nstandard = \"s\"\nstrong = \"t\"\n",
    )
    .unwrap();
    // No key anywhere: setup needed, nothing secret printed.
    let out = run(dir.path(), &["provider", "status"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("api key:        not set (source: none)"),
        "{text}"
    );
    assert!(text.contains("Provider Setup"), "{text}");
    // Credential file (0600) is picked up, masked.
    let cred = config_dir.join("credentials.toml");
    std::fs::write(&cred, "[provider]\napi_key = \"synthetic-file-key-123\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cred, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let out = run(dir.path(), &["provider", "status"], &[]);
    let text = stdout(&out);
    assert!(text.contains("(source: file)"), "{text}");
    assert!(!text.contains("synthetic-file-key"), "{text}");
    // Env wins over file.
    let out = run(
        dir.path(),
        &["--json", "provider", "status"],
        &[("RUSTYSEC_API_KEY", "synthetic-env-key-456")],
    );
    let text = stdout(&out);
    assert!(text.contains("\"key_source\": \"env\""), "{text}");
    assert!(!text.contains("synthetic-env-key"), "{text}");
    assert!(!text.contains("synthetic-file-key"), "{text}");
    // Secret in config.toml is still rejected.
    std::fs::write(
        config_dir.join("config.toml"),
        "[provider]\nbase_url = \"https://api.example.org/v1\"\napi_key = \"synthetic-config-key-789\"\n",
    )
    .unwrap();
    let out = run(dir.path(), &["config", "validate"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        !stderr(&out).contains("synthetic-config-key"),
        "{}",
        stderr(&out)
    );
}

#[test]
fn scope_setup_phase_b_d_cli() {
    let dir = tempfile::tempdir().unwrap();
    // Help surfaces both subcommands.
    let out = run(dir.path(), &["scope", "--help"], &[]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("init"), "{text}");
    assert!(text.contains("import"), "{text}");

    // Non-interactive incomplete init fails closed.
    let out = run(dir.path(), &["scope", "init"], &[]);
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(
        stderr(&out).contains("--allow is required"),
        "{}",
        stderr(&out)
    );
    assert!(!dir.path().join("scope.toml").exists());

    // Dry-run renders without writing.
    let out = run(
        dir.path(),
        &[
            "scope",
            "init",
            "--name",
            "example-program",
            "--allow",
            "*.example.com",
            "--allow",
            "example.com",
            "--exclude",
            "admin.example.com",
            "--rate",
            "30",
            "--header",
            "X-HackerOne-Research: researcher-97",
            "--platform",
            "hackerone",
            "--type",
            "bug-bounty",
            "--dry-run",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("dry-run: nothing written"), "{text}");
    assert!(text.contains("not legal permission"), "{text}");
    assert!(!dir.path().join("scope.toml").exists());

    // --yes writes; project config only with explicit flag.
    let out = run(
        dir.path(),
        &[
            "scope",
            "init",
            "--name",
            "example-program",
            "--allow",
            "*.example.com",
            "--exclude",
            "admin.example.com",
            "--rate",
            "30",
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    assert!(dir.path().join("scope.toml").exists());
    assert!(!dir.path().join(".rustysec/config.toml").exists());

    // Import compiles md/csv deterministically with a report.
    std::fs::write(
        dir.path().join("scope.md"),
        "# Scope — contoh\n## Dalam cakupan\n- *.contoh.example\n## Di luar cakupan\n- admin.contoh.example\n## Aturan\n- Header wajib: X-Research: peneliti-1\n- Jangan DoS\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("target.csv"),
        "target,notes\napi.contoh.example,ok\nlain.example.net,out\n",
    )
    .unwrap();
    let out = run(
        dir.path(),
        &[
            "scope",
            "import",
            "scope.md",
            "--targets",
            "target.csv",
            "--out",
            "imported.toml",
            "--yes",
            "--write-project-config",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("1 in-scope asset(s), 1 rejected"), "{text}");
    assert!(text.contains("unenforced prose"), "{text}");
    assert!(text.contains("provenance scope.md sha256="), "{text}");
    assert!(dir.path().join("imported.toml").exists());
    let config = std::fs::read_to_string(dir.path().join(".rustysec/config.toml")).unwrap();
    assert!(
        config.contains("scope_file = \"imported.toml\""),
        "{config}"
    );

    // Secret column in CSV refuses the import.
    std::fs::write(
        dir.path().join("bad.csv"),
        "target,password\napi.contoh.example,x\n",
    )
    .unwrap();
    let out = run(
        dir.path(),
        &[
            "scope",
            "import",
            "scope.md",
            "--targets",
            "bad.csv",
            "--out",
            "bad.toml",
            "--yes",
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(2), "{}", stdout(&out));
    assert!(!dir.path().join("bad.toml").exists());
}

#[test]
fn chat_scope_guidance_zero_llm() {
    let dir = tempfile::tempdir().unwrap();
    // No scope, no API key: deterministic guidance, exit 3.
    let out = run(dir.path(), &["chat", "recon example.com sekarang"], &[]);
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("rustysec scope init"), "{text}");
    assert!(text.contains("press s"), "{text}");
    assert!(text.contains("--scope ./scope.toml"), "{text}");
    assert!(text.contains("not legal permission"), "{text}");

    // Out-of-scope target with a scope file: same guidance path.
    std::fs::write(
        dir.path().join("scope.toml"),
        "name = \"example\"\nallowlist = [\"*.example.com\"]\nexclusions = [\"admin.example.com\"]\n",
    )
    .unwrap();
    let out = run(
        dir.path(),
        &["--scope", "scope.toml", "chat", "scan admin.example.com"],
        &[],
    );
    assert_eq!(out.status.code(), Some(3), "{}", stderr(&out));
    assert!(stdout(&out).contains("excluded"), "{}", stdout(&out));

    // Learn question is not blocked by guidance (fails later on
    // missing provider config, not with scope guidance).
    let out = run(
        dir.path(),
        &["chat", "jelaskan apa itu recon subdomain"],
        &[],
    );
    assert!(
        !stdout(&out).contains("rustysec scope init"),
        "{}",
        stdout(&out)
    );
}

#[test]
fn engage_without_scope_refuses_before_any_provider_call() {
    // Regression: help says engage requires --scope (like scan),
    // but engage used to fall through to the LLM with no scope.
    // With a live mock provider + key configured, it must still
    // exit 3 deterministically and make zero provider calls.
    let dir = tempfile::tempdir().unwrap();
    let (url, captured) = mock_provider(vec![sse_final("should never be requested")]);
    let cfg = write_mock_config(dir.path(), &url);
    let out = run(
        dir.path(),
        &[
            "--config",
            cfg.to_str().unwrap(),
            "engage",
            "Target: http://127.0.0.1:8080 find the flag",
        ],
        &[("RUSTYSEC_API_KEY", "synthetic-key-0000")],
    );
    assert_eq!(
        out.status.code(),
        Some(3),
        "stdout: {} stderr: {}",
        stdout(&out),
        stderr(&out)
    );
    let err = stderr(&out);
    assert!(
        err.contains("engage requires a network scope file"),
        "{err}"
    );
    assert!(err.contains("--scope"), "{err}");
    assert!(err.contains("rustysec scope init"), "{err}");
    assert!(err.contains("Zero provider calls"), "{err}");
    assert!(err.contains("not legal permission"), "{err}");
    assert!(
        captured.lock().unwrap().is_empty(),
        "provider must not be called without a scope"
    );
    // Usage accounting agrees: no calls, no tokens recorded.
    let usage = run(
        dir.path(),
        &["--config", cfg.to_str().unwrap(), "usage", "--json"],
        &[],
    );
    let v: serde_json::Value = serde_json::from_str(&stdout(&usage)).unwrap();
    assert_eq!(v["totals"]["calls"], 0, "{v}");
}
