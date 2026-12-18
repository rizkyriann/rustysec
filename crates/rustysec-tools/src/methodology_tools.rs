//! bb-methodology Wave E tool routing (plan §7, BM-19..BM-21):
//! adopt naabu + wafw00f, native kxss-style reflection triage +
//! uro-style URL dedup, constrained interactsh / waymore / arjun /
//! nomore403 / amass / puredns / s3scanner / trufflehog.
//!
//! Invariants: typed args only, argv allowlists built in Rust,
//! scope validated by the gate and post-filtered on results
//! (exclusions win), rate capped at the 10 req/s class ceiling
//! (scope/config may only lower), constrained tools are Intrusive
//! so every run is approve-each (never session/pre-approved,
//! BM-20), missing binaries are registered-but-unavailable, and
//! GPL/AGPL tools (arjun, puredns, trufflehog) are external
//! subprocesses only — never bundled or linked. Rejected tools
//! (BM-21) have no adapter; see [`REJECTED_TOOLS`]. Results are
//! routing context / candidates, never validated findings.

use crate::deep_recon::{strip_query_values, typed_fetch};
use crate::envelope::{Counts, ErrorCode};
use crate::external::{
    Adapter, Availability, ExternalDescriptor, ExternalSettings, TempDir, add_auth_disclosure,
    cap_data, clean_field, descriptor, finding, parse_failed, parse_jsonl, run_argv,
    timeout_or_failed, tool_failed, validate_target, with_auth_label, write_merged_header_file,
};
use crate::observations as obs;
use crate::{
    PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Duration;

/// BM-21 reject list: documented, deliberately no adapter.
pub const REJECTED_TOOLS: &[(&str, &str)] = &[
    ("ghauri", "duplicates sqlmap_detect; exploitation-oriented"),
    ("mantra", "duplicates js_analyze + gitleaks_scan"),
    (
        "subzy",
        "duplicates dns_resolve takeover candidates + nuclei",
    ),
    (
        "byp4xx",
        "unverified licence; weaker evidence model; prefer nomore403_bypass",
    ),
    ("cewl", "password-attack routing out of scope"),
    ("paramspider", "subset of archive_urls/waymore_archive"),
];

/// Wave E routing table (tool, class): adopt / native / constrained.
pub const WAVE_E_ROUTING: &[(&str, &str)] = &[
    ("naabu_ports", "adopt"),
    ("wafw00f_fingerprint", "adopt"),
    ("reflection_triage", "native"),
    ("url_dedup", "native"),
    ("interactsh_oob", "constrained"),
    ("waymore_archive", "constrained"),
    ("arjun_params", "constrained"),
    ("nomore403_bypass", "constrained"),
    ("amass_enum", "constrained"),
    ("puredns_resolve", "constrained"),
    ("s3scanner_buckets", "constrained"),
    ("trufflehog_scan", "constrained"),
];

const MODES: &[Mode] = &[Mode::Lab, Mode::BugBounty];

fn spec(
    name: &'static str,
    description: &'static str,
    parameters: Value,
    risk_class: RiskClass,
    timeout_default: u64,
    timeout_max: u64,
) -> ToolSpec {
    ToolSpec {
        name,
        description,
        parameters,
        risk_class,
        allowed_modes: MODES,
        timeout_default: Duration::from_secs(timeout_default),
        timeout_max: Duration::from_secs(timeout_max),
        rate_limit_class: RateLimitClass::PerTarget,
    }
}

#[allow(clippy::too_many_arguments)]
fn prepared(
    tool: &str,
    risk_class: RiskClass,
    target: Option<String>,
    normalized: Value,
    scope_check: ScopeCheck,
    cache_extra: Vec<String>,
    revalidate: bool,
    auth: Option<crate::AuthBinding>,
    execute: crate::ExecuteFn,
) -> PreparedCall {
    PreparedCall {
        tool: tool.into(),
        risk_class,
        target,
        canonical_args: normalized.to_string(),
        normalized_args: normalized.clone(),
        args_redacted: normalized,
        scope_check,
        cache_extra,
        revalidate,
        auth,
        requires_privilege: false,
        execute,
    }
}

fn parse_args<T: for<'de> Deserialize<'de>>(args: &Value) -> Result<T, ToolError> {
    serde_json::from_value(args.clone())
        .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))
}

fn scope_or_error(ctx: &ToolContext) -> Result<&crate::scope::NetworkScope, Box<ToolOutcome>> {
    ctx.scope.as_ref().ok_or_else(|| {
        Box::new(ToolOutcome::error(
            ErrorCode::Scope,
            "network tools require a scope file (--scope); none is loaded",
        ))
    })
}

/// Bare domain (waymore/amass/puredns root pinned to scope).
fn bare_domain(raw: &str) -> Result<String, ToolError> {
    let domain = validate_target(raw)?;
    if domain.contains("://")
        || domain.contains('/')
        || domain.contains(':')
        || domain.parse::<std::net::IpAddr>().is_ok()
        || !domain.contains('.')
    {
        return Err(ToolError::validation(
            "domain must be a bare domain (not a URL, host:port, or IP)",
        ));
    }
    Ok(domain)
}

/// http(s) URL target; query values never shown in normalized args.
fn url_target(raw: &str) -> Result<String, ToolError> {
    let target = validate_target(raw)?;
    if !target.starts_with("http://") && !target.starts_with("https://") {
        return Err(ToolError::validation("target must be an http(s) URL"));
    }
    Ok(target)
}

/// Host (or IP) extracted from a host / host:port / URL target.
fn host_target(raw: &str) -> Result<String, ToolError> {
    let target = validate_target(raw)?;
    crate::scope::target_host(&target)
        .ok_or_else(|| ToolError::validation(format!("invalid host target '{raw}'")))
}

/// Scope verdict for a discovered host:port: kept when host or
/// host:port is allowlisted and neither is excluded.
fn host_port_in_scope(scope: &crate::scope::NetworkScope, host: &str, port: u16) -> bool {
    use crate::scope::ScopeVerdict;
    let host_port = crate::scope::host_port_target(host, port);
    if scope.verdict(host) == ScopeVerdict::Excluded
        || scope.verdict(&host_port) == ScopeVerdict::Excluded
    {
        return false;
    }
    scope.verdict(host).allowed() || scope.verdict(&host_port).allowed()
}

/// Requested rate (model may only lower): 1..=10, else validation.
fn requested_rate(raw: Option<u64>) -> Result<Option<u64>, ToolError> {
    match raw {
        Some(r) if (1..=10).contains(&r) => Ok(Some(r)),
        Some(r) => Err(ToolError::validation(format!(
            "rate_per_second must be in 1..=10 (class ceiling; got {r})"
        ))),
        None => Ok(None),
    }
}

fn effective_rate(adapter: &Adapter, ctx: &ToolContext, requested: Option<u64>) -> u64 {
    let ceiling = adapter.rate_capped_10(ctx);
    requested.map_or(ceiling, |r| r.min(ceiling)).clamp(1, 10)
}

fn empty_config(temp: &TempDir, name: &str) -> Result<String, Box<ToolOutcome>> {
    // Ambient-config suppression: a stray user config cannot inject
    // providers/proxies/keys into a typed run (ffuf/gau rule).
    let path = temp.0.join(name);
    std::fs::write(&path, "").map_err(|e| {
        Box::new(ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write controlled config: {e}"),
        ))
    })?;
    Ok(path.to_string_lossy().to_string())
}

fn fresh_marker_text() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let entropy = format!("{}-{now}", std::process::id());
    rustysec_core::discipline::marker_from_entropy(entropy.as_bytes())
}

// ---------------------------------------------------------------- naabu

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NaabuArgs {
    targets: Vec<String>,
    #[serde(default = "top100")]
    top_ports: u64,
    #[serde(default)]
    ports: Vec<u64>,
    #[serde(default)]
    rate_per_second: Option<u64>,
    #[serde(default)]
    revalidate: bool,
}
fn top100() -> u64 {
    100
}

pub struct NaabuPorts(pub(crate) Adapter);
impl Tool for NaabuPorts {
    fn spec(&self) -> ToolSpec {
        spec(
            "naabu_ports",
            "Breadth port scan of in-scope hosts with naabu CONNECT (unprivileged, top-100/1000 or pinned ports, CDN-excluded, rate-capped); feeds httpx/nmap depth.",
            json!({"type":"object","properties":{
                "targets":{"type":"array","items":{"type":"string"},"maxItems":32},
                "top_ports":{"type":"integer","enum":[100,1000],"default":100},
                "ports":{"type":"array","items":{"type":"integer","minimum":1,"maximum":65535},"maxItems":100},
                "rate_per_second":{"type":"integer","minimum":1,"maximum":10},
                "revalidate":{"type":"boolean","default":false}},
                "required":["targets"],"additionalProperties":false}),
            RiskClass::NetworkActive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: NaabuArgs = parse_args(args)?;
        if a.targets.len() > 32 {
            return Err(ToolError::validation(
                "naabu targets capped at 32 per call (volume containment)",
            ));
        }
        let mut hosts: Vec<String> = a
            .targets
            .iter()
            .map(|t| host_target(t))
            .collect::<Result<_, _>>()?;
        hosts.sort();
        hosts.dedup();
        if hosts.is_empty() {
            return Err(ToolError::validation("targets must not be empty"));
        }
        if !matches!(a.top_ports, 100 | 1000) {
            return Err(ToolError::validation("top_ports must be 100 or 1000"));
        }
        if a.ports.len() > 100 || a.ports.iter().any(|p| !(1..=65535).contains(p)) {
            return Err(ToolError::validation(
                "ports capped at 100 entries, each 1..=65535",
            ));
        }
        let mut ports = a.ports.clone();
        ports.sort_unstable();
        ports.dedup();
        let rate = requested_rate(a.rate_per_second)?;
        let port_count = if ports.is_empty() {
            a.top_ports
        } else {
            ports.len() as u64
        };
        let adapter = self.0.clone();
        let normalized = json!({
            "targets": hosts, "top_ports": a.top_ports, "ports": ports,
            "scan_type": "CONNECT (unprivileged; SYN/root has no argv path)",
            "exclude_cdn": true,
            "rate_per_second_requested": rate,
            "volume_estimate": {
                "hosts": hosts.len(), "ports_per_host": port_count,
                "probes": hosts.len() as u64 * port_count,
                "note": "at <=10 pps class ceiling; CDN hosts scan 80/443 only",
            },
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "naabu_ports",
            RiskClass::NetworkActive,
            hosts.first().cloned(),
            normalized,
            ScopeCheck::NetworkMulti(hosts.clone()),
            vec![format!("naabu@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| run_naabu(&adapter, &hosts, a.top_ports, &ports, rate, ctx)),
        ))
    }
}

fn run_naabu(
    adapter: &Adapter,
    hosts: &[String],
    top_ports: u64,
    ports: &[u64],
    requested: Option<u64>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    // Targets generated from scope ∩ intent; excluded hosts also
    // passed to naabu -exclude-hosts so a redirect/DNS alias cannot
    // pull them back in.
    let (generated, dropped, _truncated) = scope.generate_targets(hosts, 32);
    let mut scan_hosts: Vec<String> = Vec::new();
    for target in &generated {
        if let Some(host) = crate::scope::target_host(target)
            && !scan_hosts.contains(&host)
        {
            scan_hosts.push(host);
        }
    }
    if scan_hosts.is_empty() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "no in-scope naabu hosts after scope generation (exclusions win)",
        );
    }
    let temp = match TempDir::new("naabu") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let config = match empty_config(&temp, "naabu.yaml") {
        Ok(c) => c,
        Err(o) => return *o,
    };
    let rate = effective_rate(adapter, ctx, requested);
    let mut argv: Vec<String> = vec![
        "-host".into(),
        scan_hosts.join(","),
        "-scan-type".into(),
        "c".into(),
        "-rate".into(),
        rate.to_string(),
        "-c".into(),
        "10".into(),
        "-retries".into(),
        "1".into(),
        "-timeout".into(),
        "1s".into(),
        "-exclude-cdn".into(),
        "-json".into(),
        "-silent".into(),
        "-duc".into(),
        "-nc".into(),
        "-no-stdin".into(),
        // Skip host discovery: CONNECT probes are the check, and
        // ICMP/ARP discovery hangs unprivileged in restricted
        // netns (live-verified naabu 2.8.0 on localhost).
        "-Pn".into(),
        "-config".into(),
        config,
    ];
    if ports.is_empty() {
        argv.push("-top-ports".into());
        argv.push(top_ports.to_string());
    } else {
        argv.push("-p".into());
        argv.push(
            ports
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    // No -exclude-hosts: scope generation already removed excluded
    // hosts and results are post-filtered; live naabu 2.8.0 aborts
    // the whole run when an excluded hostname does not resolve.
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("naabu", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("naabu", &out);
    }
    match parse_naabu(&out.stdout, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("rate_per_second".into(), json!(rate));
                obj.insert("hosts_scanned".into(), json!(scan_hosts));
                obj.insert("intent_dropped_out_of_scope".into(), json!(dropped));
            }
            outcome
        }
        Err(e) => parse_failed("naabu", e, out.stdout.clone()),
    }
}

/// Parse naabu `-json` JSONL. Scope post-filter per host:port;
/// service observations pre-cap; handoff targets for httpx.
pub fn parse_naabu(
    bytes: &[u8],
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 50_000);
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable naabu records ({malformed} malformed line(s))"
        ));
    }
    let mut services: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<(String, u64)> = BTreeSet::new();
    let mut out_of_scope = 0usize;
    let mut observations = obs::Observations::default();
    for record in &records {
        let host =
            clean_field(record.get("host").or_else(|| record.get("ip")), 253).to_ascii_lowercase();
        let port = record.get("port").and_then(|p| p.as_u64()).unwrap_or(0);
        if host.is_empty() || !(1..=65535).contains(&port) {
            out_of_scope += 1;
            continue;
        }
        if !host_port_in_scope(scope, &host, port as u16) {
            out_of_scope += 1;
            continue;
        }
        if !seen.insert((host.clone(), port)) {
            continue;
        }
        let ip = clean_field(record.get("ip"), 64);
        let cdn = record.get("cdn").and_then(|c| c.as_bool()).unwrap_or(false);
        services.push(json!({
            "host": host, "ip": ip, "port": port, "protocol": "tcp",
            "tls": record.get("tls").and_then(|t| t.as_bool()).unwrap_or(false),
            "cdn": cdn,
        }));
        if let Some(host_asset) = obs::host_asset(&host) {
            observations.asset(
                obs::service_asset(&host, port as u16, "tcp"),
                Some(host_asset),
                json!({"source": "naabu_ports", "cdn": cdn}),
            );
        }
    }
    services.sort_by(|a, b| {
        a["host"]
            .as_str()
            .cmp(&b["host"].as_str())
            .then(a["port"].as_u64().cmp(&b["port"].as_u64()))
    });
    let total = services.len() as u64;
    let handoff: Vec<String> = services
        .iter()
        .take(50)
        .map(|s| {
            let scheme = if s["tls"].as_bool() == Some(true) {
                "https"
            } else {
                "http"
            };
            let host = s["host"].as_str().unwrap_or("");
            let port = s["port"].as_u64().unwrap_or(0) as u16;
            if (scheme == "https" && port == 443) || (scheme == "http" && port == 80) {
                format!("{scheme}://{host}")
            } else {
                format!("{scheme}://{}", crate::scope::host_port_target(host, port))
            }
        })
        .collect();
    let shown: Vec<Value> = services.iter().take(60).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "services": shown,
            "handoff_targets": handoff,
            "counts_detail": {
                "open_ports_in_scope": total,
                "out_of_scope_results": out_of_scope,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "CONNECT breadth scan; probe handoff_targets with httpx_probe, depth with nmap_scan; open port is routing context, not a finding",
        }),
        1200,
        &["services", "handoff_targets"],
    );
    let evidence = serde_json::to_vec(&json!({"services": services})).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!("naabu_ports: {total} open in-scope port(s), {out_of_scope} out-of-scope excluded"),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.observations = observations;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

// --------------------------------------------------------------- wafw00f

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WafArgs {
    target: String,
    #[serde(default)]
    find_all: bool,
    #[serde(default)]
    revalidate: bool,
}

pub struct Wafw00fFingerprint(pub(crate) Adapter);
impl Tool for Wafw00fFingerprint {
    fn spec(&self) -> ToolSpec {
        spec(
            "wafw00f_fingerprint",
            "Fingerprint WAF/CDN in front of one in-scope URL with wafw00f (routing context for rate/payload/403 interpretation; never a finding).",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "find_all":{"type":"boolean","default":false},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            RiskClass::NetworkActive,
            180,
            300,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: WafArgs = parse_args(args)?;
        let target = url_target(&a.target)?;
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": strip_query_values(&target), "find_all": a.find_all,
                "follow_redirects": false,
                "volume_estimate": {"requests": "~7 generic-detection probes (live-verified wafw00f 2.4.2); find_all may send more"},
                "note": "WAF presence is routing context (rate, payload profile, 403 interpretation), never a finding",
                "revalidate": a.revalidate,
            }),
        );
        let auth = adapter.auth_binding(std::slice::from_ref(&target));
        let cache_extra = {
            let mut v = vec![format!("wafw00f@{}", adapter.version())];
            v.extend(adapter.auth_cache_extra());
            v
        };
        Ok(prepared(
            "wafw00f_fingerprint",
            RiskClass::NetworkActive,
            Some(strip_query_values(&target)),
            normalized,
            ScopeCheck::Network(target.clone()),
            cache_extra,
            a.revalidate,
            auth,
            Box::new(move |ctx, _| run_wafw00f(&adapter, &target, a.find_all, ctx)),
        ))
    }
}

fn run_wafw00f(adapter: &Adapter, target: &str, find_all: bool, ctx: &ToolContext) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "wafw00f target is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("wafw00f") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let output = temp.0.join("waf.json");
    let mut argv: Vec<String> = vec![
        target.to_string(),
        "-o".into(),
        output.to_string_lossy().to_string(),
        "-f".into(),
        "json".into(),
        "--no-colors".into(),
        "-r".into(),
        "-T".into(),
        "10".into(),
    ];
    if find_all {
        argv.push("-a".into());
    }
    // SS-6: merged auth + required headers, one 0600 file.
    match write_merged_header_file(adapter, ctx, &temp.0) {
        Ok(Some(path)) => {
            argv.push("-H".into());
            argv.push(path.to_string_lossy().to_string());
        }
        Ok(None) => {}
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    // run_argv env allowlist strips proxy variables: wafw00f via an
    // ambient proxy was live-observed stalling on localhost.
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("wafw00f", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("wafw00f", &out);
    }
    let bytes = std::fs::read(&output).unwrap_or_default();
    match parse_wafw00f(&bytes, target) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            add_auth_disclosure(&mut outcome, adapter, None);
            outcome
        }
        Err(e) => parse_failed("wafw00f", e, bytes),
    }
}

/// Parse wafw00f `-f json` output (array of
/// {detected, firewall, manufacturer, trigger_url, url};
/// live-verified 2.4.2). Routing context only.
pub fn parse_wafw00f(bytes: &[u8], target: &str) -> Result<ToolOutcome, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid wafw00f JSON: {e}"))?;
    let records: Vec<Value> = match value {
        Value::Array(items) => items,
        Value::Object(_) => vec![value],
        _ => return Err("wafw00f JSON is not an array/object".into()),
    };
    let mut detections: Vec<Value> = Vec::new();
    let mut observations = obs::Observations::default();
    for record in &records {
        let detected = record
            .get("detected")
            .and_then(|d| d.as_bool())
            .unwrap_or(false);
        let firewall = clean_field(record.get("firewall"), 120);
        let manufacturer = clean_field(record.get("manufacturer"), 120);
        detections.push(json!({
            "detected": detected,
            "firewall": if firewall.is_empty() { "None".into() } else { firewall.clone() },
            "manufacturer": manufacturer,
        }));
        if detected
            && !firewall.is_empty()
            && firewall != "None"
            && let Some(tech) = obs::technology_asset(&format!("waf:{firewall}"))
        {
            observations.asset(
                tech,
                obs::endpoint_parent(target),
                json!({"source": "wafw00f_fingerprint", "routing_context": true}),
            );
        }
    }
    let any = detections
        .iter()
        .any(|d| d["detected"].as_bool() == Some(true));
    let total = detections.len() as u64;
    let data = json!({
        "detections": detections,
        "waf_detected": any,
        "routing_context": {
            "rate": if any { "keep at/below class ceiling; expect challenge/block responses" } else { "standard class ceiling" },
            "payload_profile": if any { "prefer encoding-aware, low-noise probes; dalfox/nuclei results may be WAF-filtered" } else { "standard" },
            "status_403_interpretation": if any { "403 may be WAF-generated, not app authz; confirm with body-diff before bypass claims (BM-11)" } else { "403 likely application-generated" },
        },
        "note": "WAF fingerprint is routing context, never a finding",
    });
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "wafw00f_fingerprint: {} on {}",
            if any {
                "WAF detected"
            } else {
                "no WAF detected"
            },
            strip_query_values(target)
        ),
        data,
        Counts::new(total, total),
        evidence,
    );
    outcome.observations = observations;
    Ok(outcome)
}

// ------------------------------------------------- reflection triage

/// XSS-significant characters probed for unescaped reflection.
pub const REFLECTION_CHARS: &[char] =
    &['<', '>', '"', '\'', '`', '/', '=', '(', ')', ';', '{', '}'];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReflectionArgs {
    target: String,
    #[serde(default)]
    params: Vec<String>,
    #[serde(default)]
    rate_per_second: Option<u64>,
    #[serde(default)]
    revalidate: bool,
}

pub struct ReflectionTriage(pub(crate) Adapter);
impl Tool for ReflectionTriage {
    fn spec(&self) -> ToolSpec {
        spec(
            "reflection_triage",
            "Native kxss-style triage: which XSS-significant characters reflect unescaped per pinned parameter (candidate-only shortlist before dalfox).",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "params":{"type":"array","items":{"type":"string"},"maxItems":10},
                "rate_per_second":{"type":"integer","minimum":1,"maximum":10},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            RiskClass::NetworkActive,
            180,
            300,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ReflectionArgs = parse_args(args)?;
        let target = url_target(&a.target)?;
        if !target.contains('?') {
            return Err(ToolError::validation(
                "reflection_triage requires a parameterized URL (params are pinned, never mined)",
            ));
        }
        let mut params = a.params.clone();
        if params.is_empty() {
            if let Some((_, query)) = target.split_once('?') {
                for pair in query.split('&') {
                    let name = pair.split('=').next().unwrap_or("");
                    if !name.is_empty() && !params.iter().any(|p| p == name) {
                        params.push(name.to_string());
                    }
                }
            }
        }
        if params.is_empty() || params.len() > 10 {
            return Err(ToolError::validation(
                "reflection_triage params capped at 1..=10 pinned parameters",
            ));
        }
        for p in &params {
            if p.len() > 128
                || !p
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '[' | ']'))
            {
                return Err(ToolError::validation(format!(
                    "invalid parameter name '{p}'"
                )));
            }
        }
        params.sort();
        params.dedup();
        let rate = requested_rate(a.rate_per_second)?;
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": strip_query_values(&target), "params": params,
                "probe_chars": REFLECTION_CHARS.iter().collect::<String>(),
                "volume_estimate": {"requests": params.len() + 1, "note": "1 baseline + 1 marker probe per parameter"},
                "rate_per_second_requested": rate,
                "note": "candidate-only reflection triage; shortlists parameters for dalfox_xss, never a finding",
                "revalidate": a.revalidate,
            }),
        );
        let auth = adapter.auth_binding(std::slice::from_ref(&target));
        Ok(prepared(
            "reflection_triage",
            RiskClass::NetworkActive,
            Some(strip_query_values(&target)),
            normalized,
            ScopeCheck::Network(target.clone()),
            vec!["reflection-triage/native".into()],
            a.revalidate,
            auth,
            Box::new(move |ctx, _| run_reflection(&adapter, &target, &params, rate, ctx)),
        ))
    }
}

fn url_encode_component(raw: &str) -> String {
    let mut out = String::new();
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Replace one query parameter's value, preserving the rest verbatim.
fn replace_param(url: &str, param: &str, value: &str) -> String {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut pairs: Vec<String> = Vec::new();
    let mut replaced = false;
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let name = pair.split('=').next().unwrap_or("");
        if name == param && !replaced {
            pairs.push(format!("{param}={}", url_encode_component(value)));
            replaced = true;
        } else {
            pairs.push(pair.to_string());
        }
    }
    if !replaced {
        pairs.push(format!("{param}={}", url_encode_component(value)));
    }
    format!("{base}?{}", pairs.join("&"))
}

/// Which probe characters reflect unescaped right after the marker,
/// which reflect entity-encoded, and the reflection context guess.
pub fn analyze_reflection(body: &str, marker: &str) -> (bool, Vec<char>, Vec<char>, &'static str) {
    let Some(pos) = body.find(marker) else {
        return (false, Vec::new(), Vec::new(), "none");
    };
    let after = &body[pos + marker.len()..];
    let mut unescaped = Vec::new();
    let mut encoded = Vec::new();
    // Probe payload is marker + chars in REFLECTION_CHARS order;
    // walk the reflected tail consuming raw or entity forms.
    let mut rest = after;
    for ch in REFLECTION_CHARS {
        if let Some(tail) = rest.strip_prefix(*ch) {
            unescaped.push(*ch);
            rest = tail;
            continue;
        }
        let entities: &[&str] = match ch {
            '<' => &["&lt;", "&#60;", "&#x3c;", "&#X3C;"],
            '>' => &["&gt;", "&#62;", "&#x3e;", "&#X3E;"],
            '"' => &["&quot;", "&#34;", "&#x22;"],
            '\'' => &["&#39;", "&apos;", "&#x27;"],
            '`' => &["&#96;", "&#x60;"],
            '/' => &["&#47;", "&#x2f;"],
            '=' => &["&#61;", "&#x3d;"],
            '(' => &["&#40;", "&#x28;"],
            ')' => &["&#41;", "&#x29;"],
            ';' => &["&#59;", "&#x3b;"],
            '{' => &["&#123;", "&#x7b;"],
            '}' => &["&#125;", "&#x7d;"],
            _ => &[],
        };
        let mut matched = false;
        for entity in entities {
            if rest.len() >= entity.len() && rest[..entity.len()].eq_ignore_ascii_case(entity) {
                encoded.push(*ch);
                rest = &rest[entity.len()..];
                matched = true;
                break;
            }
        }
        if !matched {
            // Character stripped/transformed: neither list; the
            // walk cannot resync reliably, so stop consuming.
            break;
        }
    }
    let before = &body[..pos];
    let context = if before
        .rfind("<script")
        .is_some_and(|s| before[s..].find("</script").is_none())
    {
        "script"
    } else if before
        .rfind('<')
        .is_some_and(|lt| before[lt..].find('>').is_none())
    {
        "tag-or-attribute"
    } else {
        "text"
    };
    (true, unescaped, encoded, context)
}

fn run_reflection(
    adapter: &Adapter,
    target: &str,
    params: &[String],
    requested: Option<u64>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "reflection_triage target is out of scope or excluded",
        );
    }
    let rate = effective_rate(adapter, ctx, requested);
    let pace = Duration::from_millis(1000 / rate.max(1));
    let auth = adapter.settings.auth.as_deref();
    let per_request = Duration::from_secs(15);
    let baseline = match typed_fetch(
        "GET",
        target,
        None,
        auth,
        Some(scope),
        per_request,
        512 * 1024,
    ) {
        Ok(resp) => resp,
        Err(e) => {
            return ToolOutcome::error(
                ErrorCode::ToolFailed,
                format!("reflection_triage baseline fetch failed: {e}"),
            );
        }
    };
    let baseline_body = String::from_utf8_lossy(&baseline.body).to_string();
    let mut marker = fresh_marker_text();
    if baseline_body.contains(&marker) {
        marker = fresh_marker_text();
    }
    let probe_value = format!("{marker}{}", REFLECTION_CHARS.iter().collect::<String>());
    let mut results: Vec<Value> = Vec::new();
    let mut observations = obs::Observations::default();
    let mut shortlisted = 0u64;
    for param in params {
        std::thread::sleep(pace);
        if ctx.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return ToolOutcome::error(ErrorCode::Timeout, "reflection_triage cancelled by user");
        }
        let probe_url = replace_param(target, param, &probe_value);
        match typed_fetch(
            "GET",
            &probe_url,
            None,
            auth,
            Some(scope),
            per_request,
            512 * 1024,
        ) {
            Ok(resp) => {
                let body = String::from_utf8_lossy(&resp.body).to_string();
                let (reflected, unescaped, encoded, context) = analyze_reflection(&body, &marker);
                let shortlist = reflected
                    && unescaped
                        .iter()
                        .any(|c| matches!(c, '<' | '>' | '"' | '\''));
                if shortlist {
                    shortlisted += 1;
                }
                results.push(json!({
                    "param": param, "status": resp.status, "reflected": reflected,
                    "unescaped_chars": unescaped.iter().collect::<String>(),
                    "encoded_chars": encoded.iter().collect::<String>(),
                    "context": context,
                    "shortlist_for_dalfox": shortlist,
                    "candidate_only": true,
                }));
                if reflected {
                    obs::observe_endpoint(
                        &mut observations,
                        target,
                        json!({"source": "reflection_triage", "param": param,
                               "unescaped_chars": unescaped.iter().collect::<String>()}),
                    );
                }
            }
            Err(e) => results.push(json!({
                "param": param, "reflected": false, "error": clean_field(Some(&json!(e)), 200),
                "candidate_only": true,
            })),
        }
    }
    let total = results.len() as u64;
    let data = cap_data(
        json!({
            "target": strip_query_values(target),
            "baseline_status": baseline.status,
            "results": results,
            "shortlisted_params": shortlisted,
            "rate_per_second": rate,
            "note": "candidate-only: unescaped reflection shortlists a parameter for dalfox_xss; it is not an XSS finding",
        }),
        1200,
        &["results"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "reflection_triage: {shortlisted}/{total} parameter(s) shortlisted for dalfox (candidate-only)"
        ),
        data,
        Counts::new(total, total),
        evidence,
    );
    outcome.observations = observations;
    add_auth_disclosure(&mut outcome, adapter, None);
    outcome
}

// ---------------------------------------------------------- url dedup

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DedupArgs {
    urls: Vec<String>,
    #[serde(default = "default_true")]
    drop_static: bool,
    #[serde(default)]
    revalidate: bool,
}
fn default_true() -> bool {
    true
}

pub struct UrlDedup(pub(crate) Adapter);
impl Tool for UrlDedup {
    fn spec(&self) -> ToolSpec {
        spec(
            "url_dedup",
            "Native uro-style structural URL dedup of a supplied corpus before httpx/dalfox/nuclei (decisions counted, query values stripped).",
            json!({"type":"object","properties":{
                "urls":{"type":"array","items":{"type":"string"},"maxItems":5000},
                "drop_static":{"type":"boolean","default":true},
                "revalidate":{"type":"boolean","default":false}},
                "required":["urls"],"additionalProperties":false}),
            RiskClass::ReadOnly,
            60,
            120,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: DedupArgs = parse_args(args)?;
        if a.urls.is_empty() || a.urls.len() > 5000 {
            return Err(ToolError::validation(
                "url_dedup urls capped at 1..=5000 per call",
            ));
        }
        if a.urls.iter().any(|u| u.len() > 8192) {
            return Err(ToolError::validation("url_dedup URL length capped at 8192"));
        }
        let adapter = self.0.clone();
        // Normalized args carry counts + hash, never raw URLs (query
        // values may be secret-bearing).
        let normalized = json!({
            "url_count": a.urls.len(),
            "urls_sha256": crate::sha256_hex(a.urls.join("\n").as_bytes()),
            "drop_static": a.drop_static,
            "note": "structural dedup; every removal counted by reason, never silent",
            "revalidate": a.revalidate,
        });
        let urls = a.urls.clone();
        Ok(prepared(
            "url_dedup",
            RiskClass::ReadOnly,
            None,
            normalized,
            ScopeCheck::None,
            vec!["url-dedup/native".into()],
            a.revalidate,
            None,
            Box::new(move |ctx, _| {
                let _ = &adapter;
                dedup_outcome(&urls, a.drop_static, ctx.scope.as_ref())
            }),
        ))
    }
}

const STATIC_EXTENSIONS: &[&str] = &[
    "css", "js", "png", "jpg", "jpeg", "gif", "svg", "ico", "woff", "woff2", "ttf", "eot", "map",
    "mp4", "mp3", "pdf", "zip", "gz",
];

/// Structural dedup key: endpoint canonical with numeric / UUID /
/// long-hex path segments folded, query names kept, values gone.
pub fn structural_key(canonical: &str) -> String {
    let (base, query) = match canonical.split_once('?') {
        Some((b, q)) => (b, Some(q)),
        None => (canonical, None),
    };
    let folded: Vec<String> = base
        .split('/')
        .map(|segment| {
            if !segment.is_empty() && segment.chars().all(|c| c.is_ascii_digit()) {
                "{n}".to_string()
            } else if segment.len() == 36
                && segment.chars().filter(|c| *c == '-').count() == 4
                && segment.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
            {
                "{uuid}".to_string()
            } else if segment.len() >= 16 && segment.chars().all(|c| c.is_ascii_hexdigit()) {
                "{hex}".to_string()
            } else {
                segment.to_string()
            }
        })
        .collect();
    match query {
        Some(q) => format!("{}?{q}", folded.join("/")),
        None => folded.join("/"),
    }
}

pub struct DedupResult {
    pub kept: Vec<String>,
    pub input: usize,
    pub duplicates_removed: usize,
    pub static_dropped: usize,
    pub malformed: usize,
    pub out_of_scope: usize,
    pub groups: Vec<Value>,
}

/// uro-style dedup core, shared by url_dedup and waymore's
/// mandatory dedup/scope pipeline. Scope filter applies when a
/// scope is loaded; without one, `scope_unverified` is disclosed
/// by the caller.
pub fn dedup_urls(
    urls: &[String],
    drop_static: bool,
    scope: Option<&crate::scope::NetworkScope>,
) -> DedupResult {
    let mut by_key: BTreeMap<String, (String, usize)> = BTreeMap::new();
    let (mut duplicates, mut static_dropped, mut malformed, mut out_of_scope) = (0, 0, 0, 0);
    for raw in urls {
        let Some((endpoint, _params)) = obs::endpoint_asset(raw.trim()) else {
            malformed += 1;
            continue;
        };
        let canonical = endpoint.canonical;
        if let Some(scope) = scope
            && !scope.verdict(&canonical).allowed()
        {
            out_of_scope += 1;
            continue;
        }
        if drop_static {
            let path = canonical.split('?').next().unwrap_or(&canonical);
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if path.contains('.') && STATIC_EXTENSIONS.contains(&ext.as_str()) {
                static_dropped += 1;
                continue;
            }
        }
        let key = structural_key(&canonical);
        match by_key.get_mut(&key) {
            Some((_, count)) => {
                *count += 1;
                duplicates += 1;
            }
            None => {
                by_key.insert(key, (canonical, 1));
            }
        }
    }
    let mut kept: Vec<String> = by_key.values().map(|(url, _)| url.clone()).collect();
    kept.sort();
    let groups: Vec<Value> = by_key
        .iter()
        .filter(|(_, (_, count))| *count > 1)
        .take(20)
        .map(|(key, (url, count))| json!({"key": key, "representative": url, "collapsed": count}))
        .collect();
    DedupResult {
        kept,
        input: urls.len(),
        duplicates_removed: duplicates,
        static_dropped,
        malformed,
        out_of_scope,
        groups,
    }
}

fn dedup_outcome(
    urls: &[String],
    drop_static: bool,
    scope: Option<&crate::scope::NetworkScope>,
) -> ToolOutcome {
    let result = dedup_urls(urls, drop_static, scope);
    let total = result.kept.len() as u64;
    let shown: Vec<String> = result.kept.iter().take(60).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "urls": shown,
            "counts_detail": {
                "input": result.input,
                "kept": total,
                "duplicates_removed": result.duplicates_removed,
                "static_dropped": result.static_dropped,
                "malformed": result.malformed,
                "out_of_scope": result.out_of_scope,
                "scope_unverified": scope.is_none(),
            },
            "collapsed_groups": result.groups,
            "note": "query values stripped; dedup decisions counted by reason (coverage ledger), never silent; representatives are candidates for httpx/dalfox/nuclei",
        }),
        1200,
        &["urls", "collapsed_groups"],
    );
    let evidence = serde_json::to_vec(&json!({"urls": result.kept})).unwrap_or_default();
    ToolOutcome::ok(
        format!(
            "url_dedup: {} kept of {} ({} duplicates, {} static, {} malformed, {} out-of-scope)",
            total,
            result.input,
            result.duplicates_removed,
            result.static_dropped,
            result.malformed,
            result.out_of_scope
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    )
}

// ---------------------------------------------------- interactsh (OOB)

/// Public OAST defaults shipped by interactsh-client; used only
/// with the explicit per-call acknowledgement (BM-20).
pub const PUBLIC_OAST_SERVERS: &str = "oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractshArgs {
    /// In-scope asset the blind payload is bound to.
    asset: String,
    /// Vuln class slug for the OOB sub-tag (ssrf|xxe|sqli|...).
    vuln_class: String,
    #[serde(default = "default_wait")]
    wait_seconds: u64,
    #[serde(default)]
    use_public_oast: bool,
    #[serde(default)]
    acknowledge_public_oast: bool,
    #[serde(default)]
    revalidate: bool,
}
fn default_wait() -> u64 {
    60
}

pub struct InteractshOob(pub(crate) Adapter);
impl Tool for InteractshOob {
    fn spec(&self) -> ToolSpec {
        spec(
            "interactsh_oob",
            "Constrained blind-proof OOB listener via interactsh-client (self-hosted preferred; public OAST needs explicit acknowledgement; approve-each).",
            json!({"type":"object","properties":{
                "asset":{"type":"string"},
                "vuln_class":{"type":"string"},
                "wait_seconds":{"type":"integer","minimum":5,"maximum":300,"default":60},
                "use_public_oast":{"type":"boolean","default":false},
                "acknowledge_public_oast":{"type":"boolean","default":false},
                "revalidate":{"type":"boolean","default":false}},
                "required":["asset","vuln_class"],"additionalProperties":false}),
            RiskClass::Intrusive,
            360,
            420,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: InteractshArgs = parse_args(args)?;
        let asset = validate_target(&a.asset)?;
        let class = a.vuln_class.trim().to_ascii_lowercase();
        if class.is_empty()
            || class.len() > 32
            || !class.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err(ToolError::validation(
                "vuln_class must be a short slug (e.g. ssrf, xxe, sqli)",
            ));
        }
        if !(5..=300).contains(&a.wait_seconds) {
            return Err(ToolError::validation(
                "wait_seconds must be in 5..=300 (bounded wait)",
            ));
        }
        let adapter = self.0.clone();
        let operator_server = adapter.settings.interactsh_server.clone();
        let (server, server_kind) = if a.use_public_oast {
            if !a.acknowledge_public_oast {
                return Err(ToolError::validation(
                    "public OAST requires acknowledge_public_oast=true: WARNING interaction data (source IPs, payload timing) goes to a third-party public server; self-hosted tools.interactsh_server is preferred",
                ));
            }
            (PUBLIC_OAST_SERVERS.to_string(), "public-oast-acknowledged")
        } else {
            match operator_server {
                Some(server) => (server, "operator-self-hosted"),
                None => {
                    return Err(ToolError::validation(
                        "no operator interactsh server configured: set tools.interactsh_server to your self-hosted server (preferred), or pass use_public_oast=true with acknowledge_public_oast=true",
                    ));
                }
            }
        };
        let normalized = json!({
            "asset": strip_query_values(&asset), "vuln_class": class,
            "wait_seconds": a.wait_seconds,
            "server_kind": server_kind,
            "server": if server_kind == "operator-self-hosted" { json!(server) } else { json!("public OAST defaults (oast.*)") },
            "token_env": adapter.settings.interactsh_token_env,
            "warning": if server_kind == "public-oast-acknowledged" {
                json!("PUBLIC OAST: third party sees interaction metadata; never embed secrets in payloads")
            } else { Value::Null },
            "note": "unique payload per asset/class (OOB sub-tagged, BM-10); bounded listen window; payload is not reusable after the window unless tools.interactsh_session_file is configured for resume",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "interactsh_oob",
            RiskClass::Intrusive,
            Some(strip_query_values(&asset)),
            normalized,
            ScopeCheck::Network(asset.clone()),
            vec![format!("interactsh@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| {
                run_interactsh(
                    &adapter,
                    &asset,
                    &class,
                    &server,
                    server_kind,
                    a.wait_seconds,
                    ctx,
                )
            }),
        ))
    }
}

fn run_interactsh(
    adapter: &Adapter,
    asset: &str,
    class: &str,
    server: &str,
    server_kind: &str,
    wait_seconds: u64,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(asset).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "interactsh_oob asset is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("interactsh") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let config = match empty_config(&temp, "interactsh.yaml") {
        Ok(c) => c,
        Err(o) => return *o,
    };
    let output = temp.0.join("interactions.jsonl");
    let payload_file = temp.0.join("payload.txt");
    let mut argv: Vec<String> = vec![
        "-server".into(),
        server.to_string(),
        "-n".into(),
        "1".into(),
        "-pi".into(),
        "5".into(),
        "-json".into(),
        "-o".into(),
        output.to_string_lossy().to_string(),
        "-psf".into(),
        payload_file.to_string_lossy().to_string(),
        "-duc".into(),
        "-config".into(),
        config,
    ];
    if let Some(session) = &adapter.settings.interactsh_session_file {
        argv.push("-sf".into());
        argv.push(session.to_string_lossy().to_string());
    }
    if let Some(env_name) = &adapter.settings.interactsh_token_env {
        match std::env::var(env_name) {
            Ok(token) if !token.is_empty() => {
                // Token via argv is visible in the local process
                // list while listening; disclosed in the outcome.
                argv.push("-t".into());
                argv.push(token);
            }
            _ => {
                return ToolOutcome::error(
                    ErrorCode::ToolFailed,
                    format!("interactsh token env var {env_name} is not set"),
                );
            }
        }
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    // Bounded wait: the client listens until killed at the window
    // end; a timeout here is the normal completion path.
    let run = run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        Duration::from_secs(wait_seconds),
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    );
    let cancelled = ctx.cancel.load(std::sync::atomic::Ordering::Relaxed);
    if cancelled {
        return ToolOutcome::error(ErrorCode::Timeout, "interactsh_oob cancelled by user");
    }
    if let Err(e) = &run
        && !e.contains("timed out")
    {
        return timeout_or_failed("interactsh-client", e.clone());
    }
    let payload = std::fs::read_to_string(&payload_file)
        .unwrap_or_default()
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    let interactions = std::fs::read(&output).unwrap_or_default();
    let subtag = format!("{}-{}", class, &crate::sha256_hex(asset.as_bytes())[..8]);
    match parse_interactsh(&interactions, &payload, &subtag, asset, class, server_kind) {
        Ok(mut outcome) => {
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("wait_seconds".into(), json!(wait_seconds));
                if adapter.settings.interactsh_token_env.is_some() {
                    obj.insert(
                        "token_disclosure".into(),
                        json!("token passed via argv from env; visible in local process list while listening"),
                    );
                }
            }
            outcome
        }
        Err(e) => parse_failed("interactsh-client", e, interactions),
    }
}

/// Parse interactsh `-json` interaction JSONL. Interaction fields
/// are metadata only (protocol, remote address, timestamp); raw
/// request/response bodies are dropped.
pub fn parse_interactsh(
    bytes: &[u8],
    payload: &str,
    subtag: &str,
    asset: &str,
    class: &str,
    server_kind: &str,
) -> Result<ToolOutcome, String> {
    let (records, malformed, _capped) = parse_jsonl(bytes, 1000);
    let mut interactions: Vec<Value> = Vec::new();
    for record in &records {
        interactions.push(json!({
            "protocol": clean_field(record.get("protocol"), 16),
            "remote_address": clean_field(record.get("remote-address").or_else(|| record.get("remote_address")), 64),
            "timestamp": clean_field(record.get("timestamp"), 64),
            "unique_id": clean_field(record.get("unique-id").or_else(|| record.get("unique_id")), 64),
        }));
    }
    let total = interactions.len() as u64;
    let labelled = if payload.is_empty() {
        String::new()
    } else {
        format!("{subtag}.{payload}")
    };
    let data = cap_data(
        json!({
            "asset": strip_query_values(asset), "vuln_class": class,
            "server_kind": server_kind,
            "payload": payload,
            "labelled_payload": labelled,
            "oob_subtag": subtag,
            "interactions": interactions,
            "counts_detail": {"interactions": total, "malformed_lines": malformed},
            "note": "interaction = blind-proof candidate bound to this asset/class sub-tag; bind proxy/evidence proof before reporting as validated",
        }),
        1200,
        &["interactions"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    Ok(ToolOutcome::ok(
        format!(
            "interactsh_oob: {total} interaction(s) for {class} on {} ({server_kind})",
            strip_query_values(asset)
        ),
        data,
        Counts::new(total, total),
        evidence,
    ))
}

// ------------------------------------------------------- waymore

pub const WAYMORE_SOURCES: &[&str] = &["wayback", "commoncrawl", "otx", "urlscan"];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WaymoreArgs {
    domain: String,
    #[serde(default)]
    sources: Vec<String>,
    #[serde(default)]
    include_subdomains: bool,
    #[serde(default = "default_max_urls")]
    max_urls: u64,
    #[serde(default = "default_max_requests")]
    max_requests: u64,
    #[serde(default)]
    revalidate: bool,
}
fn default_max_urls() -> u64 {
    10_000
}
fn default_max_requests() -> u64 {
    50
}

pub struct WaymoreArchive(pub(crate) Adapter);
impl Tool for WaymoreArchive {
    fn spec(&self) -> ToolSpec {
        spec(
            "waymore_archive",
            "Constrained deep archive URLs via waymore (keyless source allowlist, hard caps, mandatory dedup/scope pipeline; approve-each).",
            json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "sources":{"type":"array","items":{"type":"string","enum":["wayback","commoncrawl","otx","urlscan"]}},
                "include_subdomains":{"type":"boolean","default":false},
                "max_urls":{"type":"integer","minimum":100,"maximum":50000,"default":10000},
                "max_requests":{"type":"integer","minimum":1,"maximum":200,"default":50},
                "revalidate":{"type":"boolean","default":false}},
                "required":["domain"],"additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: WaymoreArgs = parse_args(args)?;
        let domain = bare_domain(&a.domain)?;
        let mut sources: Vec<String> = Vec::new();
        for s in &a.sources {
            let s = s.trim().to_ascii_lowercase();
            if !WAYMORE_SOURCES.contains(&s.as_str()) {
                return Err(ToolError::validation(format!(
                    "source '{s}' is not allowlisted (wayback|commoncrawl|otx|urlscan keyless-first; virustotal/intelx/ghostarchive have no argv path)"
                )));
            }
            if !sources.contains(&s) {
                sources.push(s);
            }
        }
        if sources.is_empty() {
            sources = vec!["wayback".into(), "commoncrawl".into()];
        }
        sources.sort();
        if !(100..=50_000).contains(&a.max_urls) {
            return Err(ToolError::validation("max_urls must be in 100..=50000"));
        }
        if !(1..=200).contains(&a.max_requests) {
            return Err(ToolError::validation("max_requests must be in 1..=200"));
        }
        let adapter = self.0.clone();
        let normalized = json!({
            "domain": domain, "sources": sources,
            "include_subdomains": a.include_subdomains,
            "max_urls": a.max_urls, "max_requests": a.max_requests,
            "mode": "U (URLs only; archived responses are never downloaded)",
            "third_party_disclosure": "queries the allowlisted archive sources with the domain name, keyless (empty controlled config; no API keys)",
            "pipeline": "mandatory uro dedup + scope post-filter + query-value stripping before any handoff",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "waymore_archive",
            RiskClass::Intrusive,
            Some(domain.clone()),
            normalized,
            ScopeCheck::NetworkDomain(domain.clone()),
            vec![format!("waymore@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| {
                run_waymore(
                    &adapter,
                    &domain,
                    &sources,
                    a.include_subdomains,
                    a.max_urls,
                    a.max_requests,
                    ctx,
                )
            }),
        ))
    }
}

fn run_waymore(
    adapter: &Adapter,
    domain: &str,
    sources: &[String],
    include_subdomains: bool,
    max_urls: u64,
    max_requests: u64,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.domain_query_verdict(domain).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "waymore domain is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("waymore") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let config = match empty_config(&temp, "config.yml") {
        Ok(c) => c,
        Err(o) => return *o,
    };
    let output = temp.0.join("waymore.txt");
    let mut argv: Vec<String> = vec![
        "-i".into(),
        domain.to_string(),
        "-mode".into(),
        "U".into(),
        "-oU".into(),
        output.to_string_lossy().to_string(),
        "-ow".into(),
        "-c".into(),
        config,
        "-p".into(),
        "1".into(),
        "-r".into(),
        "1".into(),
        "-lr".into(),
        max_requests.to_string(),
        "-lcc".into(),
        "1".into(),
    ];
    if !include_subdomains {
        argv.push("-n".into());
    }
    // Source allowlist via exclusion flags; keyed/paid sources are
    // always excluded.
    for (source, flag) in [
        ("wayback", "-xwm"),
        ("commoncrawl", "-xcc"),
        ("otx", "-xav"),
        ("urlscan", "-xus"),
    ] {
        if !sources.iter().any(|s| s == source) {
            argv.push(flag.into());
        }
    }
    argv.extend(["-xvt".into(), "-xix".into(), "-xga".into()]);
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("waymore", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("waymore", &out);
    }
    let text = std::fs::read_to_string(&output).unwrap_or_default();
    let mut urls: Vec<String> = text
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| l.starts_with("http://") || l.starts_with("https://"))
        .collect();
    let found = urls.len();
    let capped = found > max_urls as usize;
    urls.truncate(max_urls as usize);
    // Mandatory pipeline: dedup + scope + value stripping.
    let result = dedup_urls(&urls, true, Some(scope));
    let mut observations = obs::Observations::default();
    for url in result.kept.iter().take(5000) {
        obs::observe_endpoint(
            &mut observations,
            url,
            json!({"source": "waymore_archive", "historical": true}),
        );
    }
    let total = result.kept.len() as u64;
    let shown: Vec<String> = result.kept.iter().take(50).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "endpoints": shown,
            "sources": sources,
            "counts_detail": {
                "urls_found": found, "urls_capped": capped, "max_urls": max_urls,
                "kept_after_pipeline": total,
                "duplicates_removed": result.duplicates_removed,
                "static_dropped": result.static_dropped,
                "malformed": result.malformed,
                "out_of_scope": result.out_of_scope,
            },
            "note": "historical archive URLs (may be dead); dedup/scope pipeline applied and counted; verify liveness with httpx_probe before testing",
        }),
        1200,
        &["endpoints"],
    );
    let evidence = serde_json::to_vec(&json!({"endpoints": result.kept})).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "waymore_archive: {total} in-scope endpoint(s) after dedup pipeline ({found} found)"
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.exit_status = out.exit_status;
    outcome.observations = observations;
    outcome
}

// ---------------------------------------------------------- arjun

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArjunArgs {
    target: String,
    #[serde(default = "get_method")]
    method: String,
    #[serde(default = "small_wordlist")]
    wordlist_profile: String,
    #[serde(default)]
    rate_per_second: Option<u64>,
    #[serde(default)]
    revalidate: bool,
}
fn get_method() -> String {
    "GET".into()
}
fn small_wordlist() -> String {
    "small".into()
}

pub struct ArjunParams(pub(crate) Adapter);
impl Tool for ArjunParams {
    fn spec(&self) -> ToolSpec {
        spec(
            "arjun_params",
            "Constrained hidden-parameter discovery with arjun (AGPL external only; GET default, POST/JSON/XML approve-each, rate-capped) on interest-scored endpoints.",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "method":{"type":"string","enum":["GET","POST","JSON","XML"],"default":"GET"},
                "wordlist_profile":{"type":"string","enum":["small","medium","large"],"default":"small"},
                "rate_per_second":{"type":"integer","minimum":1,"maximum":10},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ArjunArgs = parse_args(args)?;
        let target = url_target(&a.target)?;
        let method = a.method.to_ascii_uppercase();
        if !matches!(method.as_str(), "GET" | "POST" | "JSON" | "XML") {
            return Err(ToolError::validation("method must be GET|POST|JSON|XML"));
        }
        if !matches!(a.wordlist_profile.as_str(), "small" | "medium" | "large") {
            return Err(ToolError::validation(
                "wordlist_profile must be small|medium|large (arjun built-in lists only)",
            ));
        }
        let rate = requested_rate(a.rate_per_second)?;
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": strip_query_values(&target), "method": method,
                "wordlist_profile": a.wordlist_profile,
                "rate_per_second_requested": rate,
                "state_changing": method != "GET",
                "note": "interest-scored endpoints only; POST/JSON/XML are state-changing and this run is approve-each; auth headers, if any, travel via argv (local process list) and are scrubbed from output",
                "revalidate": a.revalidate,
            }),
        );
        let auth = adapter.auth_binding(std::slice::from_ref(&target));
        Ok(prepared(
            "arjun_params",
            RiskClass::Intrusive,
            Some(strip_query_values(&target)),
            normalized,
            ScopeCheck::Network(target.clone()),
            vec![format!("arjun@{}", adapter.version())],
            a.revalidate,
            auth,
            Box::new(move |ctx, _| {
                run_arjun(&adapter, &target, &method, &a.wordlist_profile, rate, ctx)
            }),
        ))
    }
}

fn run_arjun(
    adapter: &Adapter,
    target: &str,
    method: &str,
    wordlist_profile: &str,
    requested: Option<u64>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(target).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "arjun target is out of scope or excluded");
    }
    let temp = match TempDir::new("arjun") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let output = temp.0.join("arjun.json");
    let rate = effective_rate(adapter, ctx, requested);
    let mut argv: Vec<String> = vec![
        "-u".into(),
        target.to_string(),
        "-m".into(),
        method.to_string(),
        "-w".into(),
        wordlist_profile.to_string(),
        "-t".into(),
        "1".into(),
        "--rate-limit".into(),
        rate.to_string(),
        "-T".into(),
        "15".into(),
        "--disable-redirects".into(),
        "-oJ".into(),
        output.to_string_lossy().to_string(),
        "-q".into(),
    ];
    // SS-6: auth + required headers via arjun's argv channel
    // (no header-file channel; required wins collisions).
    {
        let required = ctx.effective_required_headers();
        let auth_pairs: Vec<(&str, &str)> = adapter
            .settings
            .auth
            .as_ref()
            .map(|m| m.header_pairs())
            .unwrap_or_default();
        if !auth_pairs.is_empty() || !required.is_empty() {
            let headers = crate::required_headers::merged_pairs(auth_pairs, &required)
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect::<Vec<_>>()
                .join("\n");
            argv.push("--headers".into());
            argv.push(headers);
        }
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("arjun", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("arjun", &out);
    }
    let bytes = std::fs::read(&output).unwrap_or_default();
    match parse_arjun(&bytes, target, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("rate_per_second".into(), json!(rate));
                obj.insert("method".into(), json!(method));
            }
            add_auth_disclosure(&mut outcome, adapter, None);
            outcome
        }
        Err(e) => parse_failed(
            "arjun",
            e,
            adapter
                .scrub_auth(&String::from_utf8_lossy(&bytes))
                .into_bytes(),
        ),
    }
}

/// Parse arjun `-oJ` JSON ({url: {method, params, headers}});
/// headers (may carry auth) are dropped, params are candidates.
pub fn parse_arjun(
    bytes: &[u8],
    target: &str,
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let value: Value =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid arjun JSON: {e}"))?;
    let obj = value
        .as_object()
        .ok_or_else(|| "arjun JSON is not an object".to_string())?;
    let mut params: Vec<String> = Vec::new();
    let mut out_of_scope = 0usize;
    for (url, data) in obj {
        if !scope.verdict(url).allowed() {
            out_of_scope += 1;
            continue;
        }
        if let Some(list) = data.get("params").and_then(|p| p.as_array()) {
            for param in list {
                let name = clean_field(Some(param), 128);
                if !name.is_empty() && !params.contains(&name) {
                    params.push(name);
                }
            }
        }
    }
    params.sort();
    let total = params.len() as u64;
    let mut observations = obs::Observations::default();
    if let Some((endpoint, _)) = obs::endpoint_asset(target) {
        for param in &params {
            observations.asset(
                obs::parameter_asset(&endpoint, param),
                Some(endpoint.clone()),
                json!({"source": "arjun_params", "candidate": true}),
            );
        }
    }
    let data = cap_data(
        json!({
            "target": strip_query_values(target),
            "params": params,
            "counts_detail": {"params_found": total, "out_of_scope_results": out_of_scope},
            "note": "hidden-parameter candidates (differential heuristic); validate before testing; credential-shaped names still need the discipline gates",
        }),
        1200,
        &["params"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "arjun_params: {total} candidate parameter(s) on {}",
            strip_query_values(target)
        ),
        data,
        Counts::new(total, total),
        evidence,
    );
    outcome.observations = observations;
    Ok(outcome)
}

// ------------------------------------------------------- nomore403

pub const NOMORE403_DEFAULT_TECHNIQUES: &[&str] = &[
    "headers",
    "header-confusion",
    "host-override",
    "forwarded-trust",
    "proto-confusion",
    "endpaths",
    "midpaths",
    "path-case",
    "path-normalization",
    "suffix-tricks",
    "double-encoding",
    "absolute-uri",
    "http-versions",
];
pub const NOMORE403_ALLOWED_TECHNIQUES: &[&str] = &[
    "headers",
    "header-confusion",
    "host-override",
    "forwarded-trust",
    "proto-confusion",
    "hop-by-hop",
    "ip-encoding",
    "endpaths",
    "midpaths",
    "path-case",
    "path-normalization",
    "suffix-tricks",
    "double-encoding",
    "unicode",
    "absolute-uri",
    "http-versions",
    "http-parser",
    "verbs",
    "verbs-case",
    "method-override",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Nomore403Args {
    target: String,
    #[serde(default)]
    techniques: Vec<String>,
    #[serde(default)]
    acknowledge_non_get: bool,
    #[serde(default)]
    rate_per_second: Option<u64>,
    #[serde(default)]
    revalidate: bool,
}

pub struct Nomore403Bypass(pub(crate) Adapter);
impl Tool for Nomore403Bypass {
    fn spec(&self) -> ToolSpec {
        spec(
            "nomore403_bypass",
            "Constrained 401/403 parser-differential matrix via nomore403 on one discovered in-scope endpoint (GET-first, replay+content proof required; approve-each).",
            json!({"type":"object","properties":{
                "target":{"type":"string"},
                "techniques":{"type":"array","items":{"type":"string"},"maxItems":20},
                "acknowledge_non_get":{"type":"boolean","default":false},
                "rate_per_second":{"type":"integer","minimum":1,"maximum":10},
                "revalidate":{"type":"boolean","default":false}},
                "required":["target"],"additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: Nomore403Args = parse_args(args)?;
        let target = url_target(&a.target)?;
        let mut techniques: Vec<String> = Vec::new();
        for t in &a.techniques {
            let t = t.trim().to_ascii_lowercase();
            if t == "raw-desync" || t.starts_with("raw-") {
                return Err(ToolError::validation(
                    "raw-desync/raw-* techniques have no argv path (desync-adjacent; use the safe smuggling_probe differential)",
                ));
            }
            if !NOMORE403_ALLOWED_TECHNIQUES.contains(&t.as_str()) {
                return Err(ToolError::validation(format!(
                    "technique '{t}' is not allowlisted"
                )));
            }
            if !techniques.contains(&t) {
                techniques.push(t);
            }
        }
        if techniques.is_empty() {
            techniques = NOMORE403_DEFAULT_TECHNIQUES
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        let non_get = techniques
            .iter()
            .any(|t| matches!(t.as_str(), "verbs" | "verbs-case" | "method-override"));
        if non_get && !a.acknowledge_non_get {
            return Err(ToolError::validation(
                "verbs/method-override techniques send non-GET methods and require acknowledge_non_get=true (GET-first default)",
            ));
        }
        let rate = requested_rate(a.rate_per_second)?;
        let adapter = self.0.clone();
        let normalized = with_auth_label(
            &adapter,
            json!({
                "target": strip_query_values(&target), "techniques": techniques,
                "non_get": non_get,
                "rate_per_second_requested": rate,
                "note": "discovered 401/403 endpoint only; no default-credential testing; candidates need replay + normalized body-diff proof (BM-11), status-only never validates; auth headers, if any, travel via argv and are scrubbed from output",
                "revalidate": a.revalidate,
            }),
        );
        let auth = adapter.auth_binding(std::slice::from_ref(&target));
        Ok(prepared(
            "nomore403_bypass",
            RiskClass::Intrusive,
            Some(strip_query_values(&target)),
            normalized,
            ScopeCheck::Network(target.clone()),
            vec![format!("nomore403@{}", adapter.version())],
            a.revalidate,
            auth,
            Box::new(move |ctx, _| run_nomore403(&adapter, &target, &techniques, rate, ctx)),
        ))
    }
}

fn run_nomore403(
    adapter: &Adapter,
    target: &str,
    techniques: &[String],
    requested: Option<u64>,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(target).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "nomore403 target is out of scope or excluded",
        );
    }
    // Baseline: confirm the endpoint actually answers 401/403
    // (discovered-endpoint rule); otherwise warn, do not fabricate.
    let baseline_status = typed_fetch(
        "GET",
        target,
        None,
        adapter.settings.auth.as_deref(),
        Some(scope),
        Duration::from_secs(15),
        256 * 1024,
    )
    .map(|resp| resp.status)
    .ok();
    let temp = match TempDir::new("nomore403") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let output = temp.0.join("findings.jsonl");
    let rate = effective_rate(adapter, ctx, requested);
    let host_delay_ms = 1000 / rate.max(1);
    let mut argv: Vec<String> = vec![
        "-u".into(),
        target.to_string(),
        "-k".into(),
        techniques.join(","),
        "--jsonl".into(),
        "-o".into(),
        output.to_string_lossy().to_string(),
        "--strict-calibrate".into(),
        "--retry-count".into(),
        "0".into(),
        "--host-delay".into(),
        host_delay_ms.to_string(),
    ];
    // SS-6: auth + required headers via argv -H (required wins).
    {
        let required = ctx.effective_required_headers();
        let auth_pairs: Vec<(&str, &str)> = adapter
            .settings
            .auth
            .as_ref()
            .map(|m| m.header_pairs())
            .unwrap_or_default();
        for (name, value) in crate::required_headers::merged_pairs(auth_pairs, &required) {
            argv.push("-H".into());
            argv.push(format!("{name}: {value}"));
        }
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("nomore403", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("nomore403", &out);
    }
    let bytes = std::fs::read(&output).unwrap_or_default();
    match parse_nomore403(&bytes, target, baseline_status) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("rate_per_second".into(), json!(rate));
                obj.insert("techniques".into(), json!(techniques));
            }
            if !matches!(baseline_status, Some(401) | Some(403)) {
                outcome.warnings.push(format!(
                    "baseline status is {baseline_status:?}, not 401/403: nomore403 is for discovered blocked endpoints; treat variations as parser context only"
                ));
            }
            add_auth_disclosure(&mut outcome, adapter, None);
            outcome
        }
        Err(e) => parse_failed(
            "nomore403",
            e,
            adapter
                .scrub_auth(&String::from_utf8_lossy(&bytes))
                .into_bytes(),
        ),
    }
}

/// Parse nomore403 `--jsonl` defensively (upstream schema is
/// young): technique/status/score/item aliases; curl repro fields
/// dropped (may carry auth headers). Candidates only.
pub fn parse_nomore403(
    bytes: &[u8],
    target: &str,
    baseline_status: Option<u64>,
) -> Result<ToolOutcome, String> {
    let (records, malformed, _capped) = parse_jsonl(bytes, 5000);
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable nomore403 records ({malformed} malformed line(s))"
        ));
    }
    let mut candidates: Vec<Value> = Vec::new();
    let mut dropped_curl = 0usize;
    for record in &records {
        if record.get("curl").is_some() {
            dropped_curl += 1;
        }
        let status = record
            .get("status")
            .or_else(|| record.get("status_code"))
            .and_then(|s| s.as_u64());
        candidates.push(json!({
            "technique": clean_field(record.get("technique").or_else(|| record.get("alias")), 64),
            "status": status,
            "baseline_status": baseline_status,
            "score": record.get("score").and_then(|s| s.as_f64()),
            "item": clean_field(record.get("item").or_else(|| record.get("payload")), 200),
            "candidate_only": true,
            "proof_required": "replay + normalized body-diff vs baseline (BM-11); status-only never validates",
        }));
    }
    candidates.sort_by(|a, b| {
        b["score"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["score"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    let total = candidates.len() as u64;
    let shown: Vec<Value> = candidates.iter().take(40).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "target": strip_query_values(target),
            "baseline_status": baseline_status,
            "candidates": shown,
            "counts_detail": {
                "candidates": total, "malformed_lines": malformed,
                "curl_fields_dropped": dropped_curl,
            },
            "note": "parser-differential candidates only; no default-credential testing was performed",
        }),
        1200,
        &["candidates"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    Ok(ToolOutcome::ok(
        format!(
            "nomore403_bypass: {total} candidate variation(s) on {} (proof required)",
            strip_query_values(target)
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    ))
}

// ---------------------------------------------------------- amass

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AmassArgs {
    domain: String,
    #[serde(default = "default_amass_timeout")]
    timeout_minutes: u64,
    #[serde(default)]
    revalidate: bool,
}
fn default_amass_timeout() -> u64 {
    5
}

pub struct AmassEnum(pub(crate) Adapter);
impl Tool for AmassEnum {
    fn spec(&self) -> ToolSpec {
        spec(
            "amass_enum",
            "Constrained deep-recon passive-only enumeration via amass, root pinned to scope; results are candidates requiring scope re-validation (approve-each).",
            json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "timeout_minutes":{"type":"integer","minimum":1,"maximum":30,"default":5},
                "revalidate":{"type":"boolean","default":false}},
                "required":["domain"],"additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: AmassArgs = parse_args(args)?;
        let domain = bare_domain(&a.domain)?;
        if !(1..=30).contains(&a.timeout_minutes) {
            return Err(ToolError::validation("timeout_minutes must be in 1..=30"));
        }
        let adapter = self.0.clone();
        let normalized = json!({
            "domain": domain, "timeout_minutes": a.timeout_minutes,
            "mode": "passive only (no active/brute/alts argv path)",
            "third_party_disclosure": "queries amass passive data sources with the root domain; empty controlled config (no API keys)",
            "note": "highest scope-expansion risk: results are candidates, scope post-filtered, never auto-promoted into the graph",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "amass_enum",
            RiskClass::Intrusive,
            Some(domain.clone()),
            normalized,
            ScopeCheck::NetworkDomain(domain.clone()),
            vec![format!("amass@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| run_amass(&adapter, &domain, a.timeout_minutes, ctx)),
        ))
    }
}

fn run_amass(
    adapter: &Adapter,
    domain: &str,
    timeout_minutes: u64,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.domain_query_verdict(domain).allowed() {
        return ToolOutcome::error(ErrorCode::Scope, "amass domain is out of scope or excluded");
    }
    let temp = match TempDir::new("amass") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let config = match empty_config(&temp, "amass.yaml") {
        Ok(c) => c,
        Err(o) => return *o,
    };
    let output = temp.0.join("amass.json");
    let argv: Vec<String> = vec![
        "enum".into(),
        "-passive".into(),
        "-d".into(),
        domain.to_string(),
        "-json".into(),
        output.to_string_lossy().to_string(),
        "-dir".into(),
        temp.0.to_string_lossy().to_string(),
        "-config".into(),
        config,
        "-nocolor".into(),
        "-silent".into(),
        "-timeout".into(),
        timeout_minutes.to_string(),
    ];
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("amass", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("amass", &out);
    }
    let bytes = std::fs::read(&output).unwrap_or_default();
    match parse_amass(&bytes, domain, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome
        }
        Err(e) => parse_failed("amass", e, bytes),
    }
}

/// Parse amass `-json` (JSONL or array of {name, domain, sources,
/// addresses}). Candidates only: scope post-filtered, deliberately
/// no graph observations (never auto-promoted).
pub fn parse_amass(
    bytes: &[u8],
    domain: &str,
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let text = String::from_utf8_lossy(bytes);
    let trimmed = text.trim();
    let records: Vec<Value> = if trimmed.starts_with('[') {
        serde_json::from_str::<Vec<Value>>(trimmed)
            .map_err(|e| format!("invalid amass JSON: {e}"))?
    } else {
        let (records, malformed, _capped) = parse_jsonl(bytes, 50_000);
        if records.is_empty() && malformed > 0 {
            return Err(format!(
                "no parseable amass records ({malformed} malformed line(s))"
            ));
        }
        records
    };
    let mut candidates: Vec<Value> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut out_of_scope = 0usize;
    for record in &records {
        let name = clean_field(record.get("name"), 253).to_ascii_lowercase();
        if name.is_empty() || !seen.insert(name.clone()) {
            continue;
        }
        if !scope.verdict(&name).allowed() {
            out_of_scope += 1;
            continue;
        }
        let sources: Vec<String> = record
            .get("sources")
            .and_then(|s| s.as_array())
            .map(|items| {
                items
                    .iter()
                    .take(10)
                    .map(|s| clean_field(Some(s), 64))
                    .collect()
            })
            .unwrap_or_default();
        candidates.push(json!({
            "name": name, "sources": sources,
            "candidate_only": true, "promoted": false,
        }));
    }
    candidates.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    let total = candidates.len() as u64;
    let shown: Vec<Value> = candidates.iter().take(60).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "domain": domain,
            "candidates": shown,
            "counts_detail": {
                "candidates_in_scope": total,
                "out_of_scope_results": out_of_scope,
            },
            "note": "passive candidates only, never auto-promoted; re-validate scope and resolve (dns_resolve) before any active step",
        }),
        1200,
        &["candidates"],
    );
    let evidence = serde_json::to_vec(&json!({"candidates": candidates})).unwrap_or_default();
    Ok(ToolOutcome::ok(
        format!(
            "amass_enum: {total} in-scope candidate name(s) for {domain} (not promoted), {out_of_scope} out-of-scope excluded"
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    ))
}

// -------------------------------------------------------- puredns

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PurednsArgs {
    domain: String,
    /// Why dnsx wildcard filtering was insufficient (recorded).
    justification: String,
    #[serde(default = "default_puredns_rate")]
    rate_per_second: u64,
    #[serde(default)]
    revalidate: bool,
    /// Hybrid additions over the operator base; config
    /// tools.puredns_hybrid_wordlist=false disables regardless.
    #[serde(default)]
    hybrid_wordlist: Option<bool>,
    #[serde(default)]
    target_profile_terms: Vec<String>,
    /// AI-suggested subdomain labels, cap 100, shown in approval.
    #[serde(default)]
    ai_suggested_words: Vec<String>,
}
fn default_puredns_rate() -> u64 {
    100
}

pub struct PurednsResolve(pub(crate) Adapter);
impl Tool for PurednsResolve {
    fn spec(&self) -> ToolSpec {
        spec(
            "puredns_resolve",
            "Wildcard-filtered subdomain bruteforce via puredns; hybrid target/AI labels (max 100, approval-shown) over operator base; justification required.",
            json!({"type":"object","properties":{
                "domain":{"type":"string"},
                "justification":{"type":"string"},
                "rate_per_second":{"type":"integer","minimum":1,"maximum":100,"default":100},
                "revalidate":{"type":"boolean","default":false},
                "hybrid_wordlist":{"type":"boolean"},
                "target_profile_terms":{"type":"array","items":{"type":"string"},"maxItems":100},
                "ai_suggested_words":{"type":"array","items":{"type":"string"},"maxItems":100}},
                "required":["domain","justification"],"additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: PurednsArgs = parse_args(args)?;
        let domain = bare_domain(&a.domain)?;
        let justification = a.justification.trim().to_string();
        if justification.len() < 10 || justification.len() > 500 {
            return Err(ToolError::validation(
                "justification required (10..=500 chars): why dnsx wildcard filtering was insufficient (measured false-positive evidence)",
            ));
        }
        if !(1..=100).contains(&a.rate_per_second) {
            return Err(ToolError::validation(
                "rate_per_second must be in 1..=100 (DNS resolver queries)",
            ));
        }
        let adapter = self.0.clone();
        if adapter.settings.puredns_wordlist.is_none()
            || adapter.settings.puredns_resolvers.is_none()
        {
            return Err(ToolError::validation(
                "puredns requires operator provenance: set tools.puredns_wordlist and tools.puredns_resolvers (local files, never downloaded, never model-supplied)",
            ));
        }
        let hybrid = build_puredns_hybrid(&adapter, &domain, &a)?;
        let normalized = json!({
            "domain": domain, "justification": justification,
            "wordlist_hybrid": hybrid.1,
            "rate_per_second": a.rate_per_second,
            "wordlist": adapter.settings.puredns_wordlist.as_ref().map(|p| p.display().to_string()),
            "resolvers": adapter.settings.puredns_resolvers.as_ref().map(|p| p.display().to_string()),
            "resolvers_trusted": adapter.settings.puredns_resolvers_trusted.as_ref().map(|p| p.display().to_string()),
            "note": "GPL-3.0 external subprocess only; massdns binary required by puredns; wildcard filtering on, validation on",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "puredns_resolve",
            RiskClass::Intrusive,
            Some(domain.clone()),
            normalized,
            ScopeCheck::NetworkDomain(domain.clone()),
            vec![format!("puredns@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| {
                run_puredns(&adapter, &domain, a.rate_per_second, &hybrid.0, ctx)
            }),
        ))
    }
}

const PUREDNS_MAX_ENTRIES: usize = 100_000;

/// Read + validate the operator base wordlist at prepare time so
/// the approved merged volume is the executed volume.
fn load_puredns_base(path: &Path) -> Result<Vec<String>, ToolError> {
    let bytes = std::fs::read(path)
        .map_err(|e| ToolError::validation(format!("cannot read tools.puredns_wordlist: {e}")))?;
    if bytes.len() > 16 * 1024 * 1024 {
        return Err(ToolError::validation("puredns wordlist capped at 16 MiB"));
    }
    let text = String::from_utf8_lossy(&bytes);
    let mut out: Vec<String> = Vec::new();
    for line in text.lines() {
        let entry = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        if !entry.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        }) {
            return Err(ToolError::validation(format!(
                "puredns wordlist entry '{}' is not a valid subdomain label",
                crate::compact_summary(&entry)
            )));
        }
        if !out.contains(&entry) {
            out.push(entry);
        }
        if out.len() > PUREDNS_MAX_ENTRIES {
            return Err(ToolError::validation(format!(
                "puredns wordlist capped at {PUREDNS_MAX_ENTRIES} entries per run"
            )));
        }
    }
    if out.is_empty() {
        return Err(ToolError::validation(
            "puredns wordlist has no usable entries",
        ));
    }
    Ok(out)
}

fn build_puredns_hybrid(
    adapter: &Adapter,
    domain: &str,
    a: &PurednsArgs,
) -> Result<(crate::hybrid_wordlist::HybridAdditions, Value), ToolError> {
    let base_path = adapter.settings.puredns_wordlist.as_ref().unwrap();
    let base = load_puredns_base(base_path)?;
    let enabled = adapter.settings.puredns_hybrid_wordlist && a.hybrid_wordlist.unwrap_or(true);
    let additions = crate::hybrid_wordlist::build_additions(
        crate::hybrid_wordlist::HybridKind::Subdomain,
        enabled,
        domain,
        &a.target_profile_terms,
        &a.ai_suggested_words,
        &base,
        500,
        &|_| false,
    )?;
    if base.len() + additions.all().len() > PUREDNS_MAX_ENTRIES {
        return Err(ToolError::validation(format!(
            "hybrid puredns wordlist exceeds cap {PUREDNS_MAX_ENTRIES}; use a smaller base wordlist or disable hybrid (hybrid_wordlist=false)"
        )));
    }
    let mut disclosure = additions.disclosure(
        base.len(),
        "operator base wordlist plus bounded target-derived and AI-suggested subdomain labels; subdomains outside the merged wordlist are not covered (no 100% discovery guarantee)",
    );
    if let Some(obj) = disclosure.as_object_mut() {
        obj.insert(
            "base_name".into(),
            json!(
                base_path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default()
            ),
        );
        obj.insert(
            "base_sha256_prefix".into(),
            json!(&crate::sha256_hex(base.join("\n").as_bytes())[..12]),
        );
    }
    Ok((additions, disclosure))
}

fn count_lines_capped(path: &Path, cap: usize) -> Result<usize, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let count = text.lines().filter(|l| !l.trim().is_empty()).count();
    if count > cap {
        return Err(format!(
            "{} has {count} entries, capped at {cap} per run",
            path.display()
        ));
    }
    Ok(count)
}

fn run_puredns(
    adapter: &Adapter,
    domain: &str,
    rate: u64,
    additions: &crate::hybrid_wordlist::HybridAdditions,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.domain_query_verdict(domain).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "puredns domain is out of scope or excluded",
        );
    }
    let (Some(wordlist), Some(resolvers)) = (
        adapter.settings.puredns_wordlist.clone(),
        adapter.settings.puredns_resolvers.clone(),
    ) else {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            "puredns wordlist/resolvers not configured (tools.puredns_wordlist, tools.puredns_resolvers)",
        );
    };
    let base = match load_puredns_base(&wordlist) {
        Ok(b) => b,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e.to_string()),
    };
    let word_count = base.len() + additions.all().len();
    if let Err(e) = count_lines_capped(&resolvers, 10_000) {
        return ToolOutcome::error(ErrorCode::ToolFailed, e);
    }
    let temp = match TempDir::new("puredns") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    // Merged temp wordlist when hybrid additions exist; the
    // operator base file is never modified.
    let effective_wordlist = if additions.all().is_empty() {
        wordlist.clone()
    } else {
        let merged_path = temp.0.join("hybrid-wordlist.txt");
        let mut merged = additions.all();
        merged.extend(base.iter().cloned());
        if let Err(e) = std::fs::write(&merged_path, merged.join("\n")) {
            return ToolOutcome::error(
                ErrorCode::ToolFailed,
                format!("cannot write merged hybrid wordlist: {e}"),
            );
        }
        merged_path
    };
    let output = temp.0.join("valid.txt");
    let wildcards = temp.0.join("wildcards.txt");
    let mut argv: Vec<String> = vec![
        "bruteforce".into(),
        effective_wordlist.to_string_lossy().to_string(),
        domain.to_string(),
        "--resolvers".into(),
        resolvers.to_string_lossy().to_string(),
        "--rate-limit".into(),
        rate.to_string(),
        "--rate-limit-trusted".into(),
        "10".into(),
        "--write".into(),
        output.to_string_lossy().to_string(),
        "--write-wildcards".into(),
        wildcards.to_string_lossy().to_string(),
        "-q".into(),
    ];
    if let Some(trusted) = &adapter.settings.puredns_resolvers_trusted {
        argv.push("--resolvers-trusted".into());
        argv.push(trusted.to_string_lossy().to_string());
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("puredns", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("puredns", &out);
    }
    let valid = std::fs::read_to_string(&output).unwrap_or_default();
    let wild = std::fs::read_to_string(&wildcards).unwrap_or_default();
    match parse_puredns(&valid, &wild, domain, scope) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            if let Some(obj) = outcome.data.as_object_mut() {
                obj.insert("wordlist_entries".into(), json!(word_count));
                obj.insert(
                    "wordlist_hybrid".into(),
                    additions.disclosure(base.len(), "operator base plus bounded target-derived and AI-suggested labels; subdomains outside the merged wordlist are not covered"),
                );
                obj.insert("rate_per_second".into(), json!(rate));
            }
            outcome
        }
        Err(e) => parse_failed("puredns", e, valid.into_bytes()),
    }
}

/// Parse puredns `--write` valid domains + `--write-wildcards`
/// roots. Scope post-filtered; resolved hosts observed.
pub fn parse_puredns(
    valid: &str,
    wildcards: &str,
    domain: &str,
    scope: &crate::scope::NetworkScope,
) -> Result<ToolOutcome, String> {
    let mut hosts: Vec<String> = Vec::new();
    let mut out_of_scope = 0usize;
    for line in valid.lines() {
        let host = line.trim().trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty() {
            continue;
        }
        if !scope.verdict(&host).allowed() {
            out_of_scope += 1;
            continue;
        }
        if !hosts.contains(&host) {
            hosts.push(host);
        }
    }
    hosts.sort();
    let wildcard_roots: Vec<String> = wildcards
        .lines()
        .map(|l| l.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|l| !l.is_empty())
        .take(50)
        .collect();
    let mut observations = obs::Observations::default();
    for host in &hosts {
        if let Some(asset) = obs::host_asset(host) {
            observations.asset(
                asset,
                obs::host_asset(domain),
                json!({"source": "puredns_resolve", "wildcard_filtered": true}),
            );
        }
    }
    let total = hosts.len() as u64;
    let shown: Vec<String> = hosts.iter().take(60).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "domain": domain, "hosts": shown,
            "wildcard_roots": wildcard_roots,
            "counts_detail": {
                "resolved_in_scope": total,
                "out_of_scope_results": out_of_scope,
            },
            "note": "wildcard-filtered resolution; verify with httpx_probe before active testing",
        }),
        1200,
        &["hosts"],
    );
    let evidence = serde_json::to_vec(&json!({"hosts": hosts})).unwrap_or_default();
    let mut outcome = ToolOutcome::ok(
        format!(
            "puredns_resolve: {total} resolved in-scope host(s) for {domain}, {out_of_scope} out-of-scope excluded"
        ),
        data,
        Counts::new(total, shown_count),
        evidence,
    );
    outcome.observations = observations;
    Ok(outcome)
}

// ------------------------------------------------------- s3scanner

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct S3Args {
    buckets: Vec<String>,
    /// In-scope asset where these bucket names were discovered.
    discovered_from: String,
    #[serde(default = "aws_provider")]
    provider: String,
    #[serde(default)]
    revalidate: bool,
}
fn aws_provider() -> String {
    "aws".into()
}

fn valid_bucket_name(name: &str) -> bool {
    (3..=63).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.'))
        && !name.starts_with(['-', '.'])
        && !name.ends_with(['-', '.'])
        && !name.contains("..")
        && name.parse::<std::net::IpAddr>().is_err()
}

pub struct S3scannerBuckets(pub(crate) Adapter);
impl Tool for S3scannerBuckets {
    fn spec(&self) -> ToolSpec {
        spec(
            "s3scanner_buckets",
            "Constrained permission-metadata check of bucket names discovered from in-scope assets via s3scanner (no enumeration/download, never wordlist guessing; approve-each).",
            json!({"type":"object","properties":{
                "buckets":{"type":"array","items":{"type":"string"},"maxItems":50},
                "discovered_from":{"type":"string"},
                "provider":{"type":"string","enum":["aws","gcp","digitalocean","dreamhost","linode","scaleway"],"default":"aws"},
                "revalidate":{"type":"boolean","default":false}},
                "required":["buckets","discovered_from"],"additionalProperties":false}),
            RiskClass::Intrusive,
            300,
            600,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: S3Args = parse_args(args)?;
        if a.buckets.is_empty() || a.buckets.len() > 50 {
            return Err(ToolError::validation(
                "buckets capped at 1..=50 discovered names per call",
            ));
        }
        let mut buckets: Vec<String> = Vec::new();
        for bucket in &a.buckets {
            let bucket = bucket.trim().to_ascii_lowercase();
            if !valid_bucket_name(&bucket) {
                return Err(ToolError::validation(format!(
                    "invalid bucket name '{bucket}'"
                )));
            }
            if !buckets.contains(&bucket) {
                buckets.push(bucket);
            }
        }
        buckets.sort();
        let discovered_from = validate_target(&a.discovered_from)?;
        if !matches!(
            a.provider.as_str(),
            "aws" | "gcp" | "digitalocean" | "dreamhost" | "linode" | "scaleway"
        ) {
            return Err(ToolError::validation(
                "provider must be aws|gcp|digitalocean|dreamhost|linode|scaleway (custom has no argv path)",
            ));
        }
        let adapter = self.0.clone();
        let normalized = json!({
            "buckets": buckets,
            "discovered_from": strip_query_values(&discovered_from),
            "provider": a.provider,
            "enumerate": false,
            "note": "discovered bucket names only (never wordlist guessing); permission metadata only, no object enumeration or download",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "s3scanner_buckets",
            RiskClass::Intrusive,
            Some(strip_query_values(&discovered_from)),
            normalized,
            ScopeCheck::Network(discovered_from.clone()),
            vec![format!("s3scanner@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, _| {
                run_s3scanner(&adapter, &buckets, &discovered_from, &a.provider, ctx)
            }),
        ))
    }
}

fn run_s3scanner(
    adapter: &Adapter,
    buckets: &[String],
    discovered_from: &str,
    provider: &str,
    ctx: &ToolContext,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    let scope = match scope_or_error(ctx) {
        Ok(s) => s,
        Err(o) => return *o,
    };
    if !scope.verdict(discovered_from).allowed() {
        return ToolOutcome::error(
            ErrorCode::Scope,
            "s3scanner discovered_from asset is out of scope or excluded",
        );
    }
    let temp = match TempDir::new("s3scanner") {
        Ok(t) => t,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let bucket_file = temp.0.join("buckets.txt");
    if let Err(e) = std::fs::write(&bucket_file, buckets.join("\n")) {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("cannot write bucket file: {e}"),
        );
    }
    let argv: Vec<String> = vec![
        "-bucket-file".into(),
        bucket_file.to_string_lossy().to_string(),
        "-provider".into(),
        provider.to_string(),
        "-threads".into(),
        "1".into(),
        "-json".into(),
    ];
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(&temp.0),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("s3scanner", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("s3scanner", &out);
    }
    match parse_s3scanner(&out.stdout, buckets) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            outcome
        }
        Err(e) => parse_failed("s3scanner", e, out.stdout.clone()),
    }
}

/// Parse s3scanner `-json` log lines; keep only requested buckets'
/// existence/region/permission metadata. Object listings, if a
/// future version emits them, are dropped and counted.
pub fn parse_s3scanner(bytes: &[u8], requested: &[String]) -> Result<ToolOutcome, String> {
    let (records, malformed, _capped) = parse_jsonl(bytes, 5000);
    let mut buckets: Vec<Value> = Vec::new();
    let mut unexpected = 0usize;
    let mut dropped_objects = 0usize;
    for record in &records {
        let Some(bucket) = record.get("bucket") else {
            continue;
        };
        let name = clean_field(bucket.get("name"), 63).to_ascii_lowercase();
        if !requested.iter().any(|r| r == &name) {
            unexpected += 1;
            continue;
        }
        if bucket.get("objects").is_some() || record.get("objects").is_some() {
            dropped_objects += 1;
        }
        let permissions: Vec<String> = bucket
            .get("permissions")
            .and_then(|p| p.as_array())
            .map(|items| {
                items
                    .iter()
                    .take(10)
                    .map(|p| clean_field(Some(p), 64))
                    .collect()
            })
            .unwrap_or_default();
        buckets.push(json!({
            "name": name,
            "exists": bucket.get("exists").and_then(|e| e.as_u64()).map(|e| e == 1)
                .or_else(|| bucket.get("exists").and_then(|e| e.as_bool())),
            "region": clean_field(bucket.get("region"), 32),
            "permissions": permissions,
            "candidate_only": true,
        }));
    }
    if buckets.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable s3scanner bucket records ({malformed} malformed line(s))"
        ));
    }
    let total = buckets.len() as u64;
    let data = cap_data(
        json!({
            "buckets": buckets,
            "counts_detail": {
                "buckets_reported": total,
                "unexpected_buckets_dropped": unexpected,
                "object_listings_dropped": dropped_objects,
                "malformed_lines": malformed,
            },
            "note": "permission metadata only; no enumeration/download performed; public-permission candidates need manual validation",
        }),
        1200,
        &["buckets"],
    );
    let evidence = serde_json::to_vec(&data).unwrap_or_default();
    Ok(ToolOutcome::ok(
        format!("s3scanner_buckets: {total} discovered bucket(s) reported"),
        data,
        Counts::new(total, total),
        evidence,
    ))
}

// ------------------------------------------------------ trufflehog

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrufflehogArgs {
    #[serde(default = "dot_path")]
    path: String,
    #[serde(default = "filesystem_profile")]
    profile: String,
    #[serde(default)]
    verify_credentials: bool,
    #[serde(default)]
    acknowledge_verification: bool,
    #[serde(default)]
    revalidate: bool,
}
fn dot_path() -> String {
    ".".into()
}
fn filesystem_profile() -> String {
    "filesystem".into()
}

pub struct TrufflehogScan(pub(crate) Adapter);
impl Tool for TrufflehogScan {
    fn spec(&self) -> ToolSpec {
        spec(
            "trufflehog_scan",
            "Constrained secret scan of in-scope git/filesystem artifacts via trufflehog (AGPL external only, --no-verification default; gitleaks remains default).",
            json!({"type":"object","properties":{
                "path":{"type":"string","default":"."},
                "profile":{"type":"string","enum":["filesystem","git"],"default":"filesystem"},
                "verify_credentials":{"type":"boolean","default":false},
                "acknowledge_verification":{"type":"boolean","default":false},
                "revalidate":{"type":"boolean","default":false}},
                "additionalProperties":false}),
            RiskClass::Intrusive,
            600,
            900,
        )
    }
    fn availability(&self) -> Availability {
        self.0.availability.clone()
    }
    fn external_descriptor(&self) -> Option<ExternalDescriptor> {
        Some(descriptor(&self.0))
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: TrufflehogArgs = parse_args(args)?;
        if !matches!(a.profile.as_str(), "filesystem" | "git") {
            return Err(ToolError::validation("profile must be filesystem|git"));
        }
        if a.path.trim().is_empty() || a.path.contains('\0') || a.path.contains("://") {
            return Err(ToolError::validation(
                "path must be a local in-scope path (remote git URLs have no argv path)",
            ));
        }
        if a.verify_credentials && !a.acknowledge_verification {
            return Err(ToolError::validation(
                "credential verification is a separate approve-each action: WARNING trufflehog will contact third-party APIs with discovered credentials; pass acknowledge_verification=true to proceed",
            ));
        }
        let adapter = self.0.clone();
        let normalized = json!({
            "path": a.path, "profile": a.profile,
            "verify_credentials": a.verify_credentials,
            "warning": if a.verify_credentials {
                json!("VERIFICATION: discovered credentials will be sent to third-party APIs to test validity")
            } else { Value::Null },
            "note": "AGPL external subprocess only; --no-verification default; secret values dropped pre-persist; gitleaks_scan remains the default",
            "revalidate": a.revalidate,
        });
        Ok(prepared(
            "trufflehog_scan",
            RiskClass::Intrusive,
            Some(a.path.clone()),
            normalized,
            ScopeCheck::Filesystem(vec![a.path.clone()]),
            vec![format!("trufflehog@{}", adapter.version())],
            a.revalidate,
            None,
            Box::new(move |ctx, resolved| {
                run_trufflehog(
                    &adapter,
                    &a.profile,
                    a.verify_credentials,
                    ctx,
                    &resolved[0],
                )
            }),
        ))
    }
}

fn run_trufflehog(
    adapter: &Adapter,
    profile: &str,
    verify: bool,
    ctx: &ToolContext,
    resolved: &Path,
) -> ToolOutcome {
    let Some(binary) = adapter.binary_path() else {
        return adapter.missing_outcome();
    };
    if !resolved.exists() {
        return ToolOutcome::error(
            ErrorCode::ToolFailed,
            format!("path does not exist: {}", resolved.display()),
        );
    }
    let target = if profile == "git" {
        format!("file://{}", resolved.display())
    } else {
        resolved.to_string_lossy().to_string()
    };
    let mut argv: Vec<String> = vec![
        profile.to_string(),
        target,
        "--json".into(),
        "--no-color".into(),
        "--no-update".into(),
        "--concurrency".into(),
        "2".into(),
    ];
    if verify {
        argv.push("--results=verified,unverified,unknown".into());
    } else {
        argv.push("--no-verification".into());
        argv.push("--results=unverified,unknown".into());
    }
    let refs: Vec<&str> = argv.iter().map(|s| s.as_str()).collect();
    let out = match run_argv(
        &binary,
        &refs,
        Some(resolved),
        ctx.timeout,
        ctx.capture_cap_bytes,
        Some(&ctx.cancel),
        &[],
    ) {
        Ok(o) => o,
        Err(e) => return timeout_or_failed("trufflehog", e),
    };
    if out.exit_status != Some(0) {
        return tool_failed("trufflehog", &out);
    }
    match parse_trufflehog(&out.stdout, verify) {
        Ok(mut outcome) => {
            outcome.exit_status = out.exit_status;
            outcome.raw_truncated = out.stdout_truncated;
            outcome
        }
        Err(e) => parse_failed("trufflehog", e, sanitized_trufflehog_evidence(&out.stdout)),
    }
}

/// Evidence for trufflehog output: detector/verified/location
/// only; Raw/RawV2/Redacted secret material never persists.
fn sanitized_trufflehog_evidence(bytes: &[u8]) -> Vec<u8> {
    let (records, _malformed, _capped) = parse_jsonl(bytes, 5000);
    let safe: Vec<Value> = records.iter().map(trufflehog_record_summary).collect();
    serde_json::to_vec(&safe).unwrap_or_default()
}

fn trufflehog_record_summary(record: &Value) -> Value {
    let source = record
        .get("SourceMetadata")
        .and_then(|m| m.get("Data"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut location = String::new();
    if let Some(data) = source.as_object() {
        for value in data.values() {
            if let Some(file) = value.get("file").and_then(|f| f.as_str()) {
                location = file.to_string();
                if let Some(line) = value.get("line").and_then(|l| l.as_u64()) {
                    location = format!("{location}:{line}");
                }
                break;
            }
        }
    }
    json!({
        "detector": clean_field(record.get("DetectorName"), 80),
        "verified": record.get("Verified").and_then(|v| v.as_bool()).unwrap_or(false),
        "location": clean_field(Some(&json!(location)), 300),
    })
}

/// Parse trufflehog `--json` JSONL; secret fields dropped,
/// findings unverified (even Verified=true needs triage gates).
pub fn parse_trufflehog(bytes: &[u8], verify: bool) -> Result<ToolOutcome, String> {
    let (records, malformed, capped) = parse_jsonl(bytes, 5000);
    if records.is_empty() && malformed > 0 {
        return Err(format!(
            "no parseable trufflehog records ({malformed} malformed line(s))"
        ));
    }
    let mut findings: Vec<Value> = Vec::new();
    let mut verified_count = 0u64;
    for record in &records {
        let summary = trufflehog_record_summary(record);
        if summary["verified"].as_bool() == Some(true) {
            verified_count += 1;
        }
        let detector = summary["detector"].as_str().unwrap_or("unknown");
        let location = summary["location"].as_str().unwrap_or("");
        findings.push(finding(
            &format!("trufflehog {detector} secret candidate"),
            "high",
            if location.is_empty() {
                "local artifact"
            } else {
                location
            },
            "low",
            "in-scope local artifact (filesystem-confined)",
        ));
    }
    let total = findings.len() as u64;
    let shown: Vec<Value> = findings.iter().take(40).cloned().collect();
    let shown_count = shown.len() as u64;
    let data = cap_data(
        json!({
            "findings": shown,
            "verification_performed": verify,
            "counts_detail": {
                "candidates": total,
                "verified_by_tool": verified_count,
                "malformed_lines": malformed,
                "records_capped": capped,
            },
            "note": "secret values dropped pre-persist; candidates need triage gates before reporting; rotate, never test beyond approved verification",
        }),
        1500,
        &["findings"],
    );
    let mut outcome = ToolOutcome::ok(
        format!(
            "trufflehog_scan: {total} secret candidate(s) (verification {})",
            if verify { "performed" } else { "off" }
        ),
        data,
        Counts::new(total, shown_count),
        sanitized_trufflehog_evidence(bytes),
    );
    outcome.contains_secret_patterns = total > 0;
    if malformed > 0 {
        outcome
            .warnings
            .push(format!("{malformed} malformed output line(s) skipped"));
    }
    Ok(outcome)
}

// ------------------------------------------------------------ register

/// Register Wave E adapters (called from `register_adapters`).
/// Missing binaries stay registered-but-unavailable.
pub fn register_methodology_tools(registry: &mut crate::Registry, settings: &ExternalSettings) {
    registry.register(Box::new(NaabuPorts(Adapter::new("naabu_ports", settings))));
    registry.register(Box::new(Wafw00fFingerprint(Adapter::new(
        "wafw00f_fingerprint",
        settings,
    ))));
    registry.register(Box::new(ReflectionTriage(Adapter::new(
        "reflection_triage",
        settings,
    ))));
    registry.register(Box::new(UrlDedup(Adapter::new("url_dedup", settings))));
    registry.register(Box::new(InteractshOob(Adapter::new(
        "interactsh_oob",
        settings,
    ))));
    registry.register(Box::new(WaymoreArchive(Adapter::new(
        "waymore_archive",
        settings,
    ))));
    registry.register(Box::new(ArjunParams(Adapter::new(
        "arjun_params",
        settings,
    ))));
    registry.register(Box::new(Nomore403Bypass(Adapter::new(
        "nomore403_bypass",
        settings,
    ))));
    registry.register(Box::new(AmassEnum(Adapter::new("amass_enum", settings))));
    registry.register(Box::new(PurednsResolve(Adapter::new(
        "puredns_resolve",
        settings,
    ))));
    registry.register(Box::new(S3scannerBuckets(Adapter::new(
        "s3scanner_buckets",
        settings,
    ))));
    registry.register(Box::new(TrufflehogScan(Adapter::new(
        "trufflehog_scan",
        settings,
    ))));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{ApprovalDecision, ApprovalHandler, GateConfig, MemoryAuditSink};
    use crate::scope::NetworkScope;
    use crate::{PolicyGate, Registry};
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    fn scope() -> NetworkScope {
        NetworkScope::parse(
            "name=\"lab\"\nallowlist=[\"example.com\",\"*.example.com\",\"127.0.0.1\"]\nexclusions=[\"admin.example.com\"]\nrate_limit_per_target_per_minute=300\n",
        )
        .unwrap()
    }

    fn fixture(tool: &str, file: &str) -> Vec<u8> {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(tool)
            .join(file);
        std::fs::read(path).unwrap()
    }

    #[test]
    fn puredns_hybrid_merged_wordlist_fake_binary() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("base.txt");
        std::fs::write(&base, "www\napi\n").unwrap();
        let resolvers = dir.path().join("resolvers.txt");
        std::fs::write(&resolvers, "127.0.0.1\n").unwrap();
        // Fake puredns: records the wordlist it was given, resolves
        // only labels present in it that look custom.
        let seen = dir.path().join("seen.txt");
        let script = dir.path().join("puredns");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\ncase \"$1\" in *version*|-v|--version) echo puredns version 2.1.1; exit 0;; esac\ncp \"$2\" {seen}\nwhile [ $# -gt 0 ]; do case \"$1\" in --write) out=\"$2\";; --write-wildcards) wild=\"$2\";; esac; shift; done\ngrep -qx rizkybank-vault {seen} && echo rizkybank-vault.example.com > \"$out\"\ngrep -qx ai-panel {seen} && echo ai-panel.example.com >> \"$out\"\ngrep -qx www {seen} && echo www.example.com >> \"$out\"\n: > \"$wild\"\n",
                seen = seen.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut settings = ExternalSettings {
            puredns_wordlist: Some(base.clone()),
            puredns_resolvers: Some(resolvers),
            ..ExternalSettings::default()
        };
        settings
            .binary_paths
            .insert("puredns_resolve".into(), script);
        let tool = PurednsResolve(Adapter::new("puredns_resolve", &settings));
        let args = json!({
            "domain": "example.com",
            "justification": "dnsx wildcard false positives measured",
            "target_profile_terms": ["RizkyBank Vault"],
            "ai_suggested_words": ["ai-panel"]
        });
        let prepared = tool.prepare(&args).unwrap();
        // Approval surface shows AI words in full + coverage note.
        assert_eq!(
            prepared.normalized_args["wordlist_hybrid"]["ai_suggested_words"][0],
            "ai-panel"
        );
        assert!(
            prepared.normalized_args["wordlist_hybrid"]["coverage_note"]
                .as_str()
                .unwrap()
                .contains("no 100%")
        );
        let ctx = crate::ToolContext {
            roots: vec![dir.path().to_path_buf()],
            timeout: Duration::from_secs(30),
            capture_cap_bytes: 1024 * 1024,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            session_id: "test".into(),
            evidence: None,
            scope: Some(scope()),
            required_headers: Vec::new(),
        };
        let outcome = (prepared.execute)(&ctx, &[]);
        assert_eq!(
            outcome.status,
            crate::envelope::Status::Ok,
            "{}",
            outcome.summary
        );
        let hosts = outcome.data["hosts"].to_string();
        assert!(hosts.contains("rizkybank-vault.example.com"), "{hosts}");
        assert!(hosts.contains("ai-panel.example.com"), "{hosts}");
        assert!(hosts.contains("www.example.com"), "{hosts}");
        // Base file preserved verbatim.
        assert_eq!(std::fs::read_to_string(&base).unwrap(), "www\napi\n");
        // Disable: base only, no additions in approval disclosure.
        let mut off = args.clone();
        off["hybrid_wordlist"] = json!(false);
        let prepared = tool.prepare(&off).unwrap();
        assert_eq!(
            prepared.normalized_args["wordlist_hybrid"]["effective_entries"],
            2
        );
    }

    #[test]
    fn parser_fixtures_scope_post_filter_and_secrecy() {
        // naabu: excluded + out-of-scope dropped, malformed counted.
        let out = parse_naabu(&fixture("naabu", "results.jsonl"), &scope()).unwrap();
        assert_eq!(out.counts.total, 2, "{}", out.data);
        assert_eq!(out.data["counts_detail"]["out_of_scope_results"], 2);
        assert_eq!(out.data["counts_detail"]["malformed_lines"], 1);
        assert_eq!(out.data["handoff_targets"][0], "https://www.example.com");
        assert!(!out.data.to_string().contains("evil.other.com"));
        assert!(out.observations.len() >= 2, "service observations pre-cap");

        // wafw00f: routing context, never a finding.
        let out = parse_wafw00f(
            &fixture("wafw00f", "results.json"),
            "https://www.example.com/",
        )
        .unwrap();
        assert_eq!(out.data["waf_detected"], true);
        assert_eq!(out.data["detections"][0]["firewall"], "Cloudflare");
        assert!(
            out.data["routing_context"]["status_403_interpretation"]
                .as_str()
                .unwrap()
                .contains("BM-11")
        );

        // interactsh: metadata only, raw request dropped.
        let out = parse_interactsh(
            &fixture("interactsh", "interactions.jsonl"),
            "abc123.oast.example.net",
            "ssrf-deadbeef",
            "https://www.example.com/fetch?url=x",
            "ssrf",
            "operator-self-hosted",
        )
        .unwrap();
        assert_eq!(out.counts.total, 2);
        assert_eq!(
            out.data["labelled_payload"],
            "ssrf-deadbeef.abc123.oast.example.net"
        );
        assert!(!out.data.to_string().contains("secret"));
        assert!(!String::from_utf8_lossy(&out.raw).contains("raw-request"));

        // arjun: headers dropped, out-of-scope URL dropped.
        let out = parse_arjun(
            &fixture("arjun", "results.json"),
            "https://www.example.com/search",
            &scope(),
        )
        .unwrap();
        assert_eq!(out.counts.total, 2);
        assert!(!out.data.to_string().contains("synthetic-session"));
        assert!(!out.data.to_string().contains("evil.other.com"));

        // nomore403: curl repro (auth-bearing) dropped, proof noted.
        let out = parse_nomore403(
            &fixture("nomore403", "results.jsonl"),
            "https://www.example.com/admin",
            Some(403),
        )
        .unwrap();
        assert_eq!(out.counts.total, 2);
        assert_eq!(out.data["counts_detail"]["curl_fields_dropped"], 1);
        assert!(!out.data.to_string().contains("synthetic-session"));
        assert!(
            out.data["candidates"][0]["proof_required"]
                .as_str()
                .unwrap()
                .contains("BM-11")
        );

        // amass: candidates only, no graph promotion.
        let out = parse_amass(&fixture("amass", "results.jsonl"), "example.com", &scope()).unwrap();
        assert_eq!(out.counts.total, 1);
        assert_eq!(out.data["candidates"][0]["promoted"], false);
        assert!(out.observations.is_empty());

        // puredns: scope post-filter + wildcard roots.
        let out = parse_puredns(
            "api.example.com\nadmin.example.com\nevil.other.com\n",
            "*.example.com\n",
            "example.com",
            &scope(),
        )
        .unwrap();
        assert_eq!(out.counts.total, 1);
        assert_eq!(out.data["wildcard_roots"][0], "*.example.com");

        // s3scanner: requested buckets only, objects dropped.
        let out = parse_s3scanner(
            &fixture("s3scanner", "results.jsonl"),
            &["example-uploads".to_string()],
        )
        .unwrap();
        assert_eq!(out.counts.total, 1);
        assert_eq!(out.data["counts_detail"]["unexpected_buckets_dropped"], 1);
        assert_eq!(out.data["counts_detail"]["object_listings_dropped"], 1);
        assert!(!out.data.to_string().contains("secret.txt"));

        // trufflehog: secret values never in envelope or evidence.
        let out = parse_trufflehog(&fixture("trufflehog", "results.jsonl"), false).unwrap();
        assert_eq!(out.counts.total, 1);
        assert_eq!(out.data["verification_performed"], false);
        assert!(!out.data.to_string().contains("synthetic-secret"));
        assert!(!String::from_utf8_lossy(&out.raw).contains("synthetic-secret"));
        assert_eq!(out.data["findings"][0]["status"], "unverified");

        // Malformed-only inputs are parse failures, not zeroes.
        assert!(parse_naabu(b"junk\n", &scope()).is_err());
        assert!(parse_trufflehog(b"junk\n", false).is_err());
        assert!(parse_wafw00f(b"junk", "https://www.example.com/").is_err());
    }

    #[test]
    fn reflection_analysis_unescaped_encoded_context() {
        let marker = "rsx7k2p9q4";
        let body = format!("<html><div>{marker}<>\"'`/=();{{}}</div></html>");
        let (reflected, unescaped, encoded, context) = analyze_reflection(&body, marker);
        assert!(reflected);
        assert_eq!(unescaped.len(), REFLECTION_CHARS.len());
        assert!(encoded.is_empty());
        assert_eq!(context, "text");

        let body = format!("<script>var x='{marker}&lt;&gt;&quot;&#39;';</script>");
        let (reflected, unescaped, encoded, context) = analyze_reflection(&body, marker);
        assert!(reflected);
        assert!(unescaped.is_empty(), "{unescaped:?}");
        assert_eq!(encoded, vec!['<', '>', '"', '\'']);
        assert_eq!(context, "script");

        let (reflected, ..) = analyze_reflection("<html>clean</html>", marker);
        assert!(!reflected);
    }

    #[test]
    fn url_dedup_structural_counts_never_silent() {
        let urls: Vec<String> = [
            "https://www.example.com/item/123?id=1&token=synthetic-secret",
            "https://www.example.com/item/456?id=2",
            "https://www.example.com/item/789?id=3#frag",
            "https://www.example.com/app.css",
            "https://www.example.com/search?q=a",
            "https://www.example.com/search?q=b&page=2",
            "https://evil.other.com/x?id=1",
            "not a url",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let result = dedup_urls(&urls, true, Some(&scope()));
        assert_eq!(result.input, 8);
        // item/123 carries an extra param name (token) so it is a
        // distinct structural key; item/456+789 collapse.
        assert_eq!(result.kept.len(), 4, "{:?}", result.kept);
        assert_eq!(result.duplicates_removed, 1);
        assert_eq!(result.static_dropped, 1);
        assert_eq!(result.out_of_scope, 1);
        assert_eq!(result.malformed, 1);
        assert!(!result.kept.join(" ").contains("synthetic-secret"));
        assert!(!result.groups.is_empty());
        // Without scope: kept but disclosed unverified by caller.
        let result = dedup_urls(&urls, false, None);
        assert_eq!(result.out_of_scope, 0);
        assert_eq!(result.static_dropped, 0);
    }

    #[test]
    fn registry_wave_e_count_rejects_and_missing_unavailable() {
        let settings = ExternalSettings::default();
        let registry = crate::registry::phase5_registry(&settings);
        for (tool, _class) in WAVE_E_ROUTING {
            assert!(registry.contains(tool), "missing {tool}");
        }
        // BM-21: rejected tools have no adapter, by any name.
        for (tool, _reason) in REJECTED_TOOLS {
            assert!(!registry.contains(tool), "rejected {tool} registered");
            assert!(
                !registry.names().iter().any(|n| n.contains(tool)),
                "rejected {tool} present in {:?}",
                registry.names()
            );
        }
        // 25 pre-Wave-E adapters + 12 Wave E = 37 descriptors.
        let descriptors = crate::external::descriptors(&settings);
        assert_eq!(
            descriptors.len(),
            37,
            "{:?}",
            descriptors.iter().map(|d| d.tool).collect::<Vec<_>>()
        );
        // Constrained = intrusive (approve-each); adopted/native not.
        for (tool, class) in WAVE_E_ROUTING {
            let spec = registry.spec(tool).unwrap();
            if *class == "constrained" {
                assert_eq!(spec.risk_class, RiskClass::Intrusive, "{tool}");
                assert!(
                    crate::cache::cache_kind_for(tool).is_none(),
                    "{tool} must not cache"
                );
            }
        }
        assert!(crate::cache::cache_kind_for("naabu_ports").is_some());
        assert!(crate::cache::cache_kind_for("reflection_triage").is_none());
        // Native tools available without binaries; external missing
        // tools are registered but not advertised.
        let available = registry.available_names();
        assert!(available.contains(&"reflection_triage"));
        assert!(available.contains(&"url_dedup"));
        let advertised: Vec<&str> = registry
            .advertised(Mode::BugBounty, rustysec_core::Autonomy::Assisted, true)
            .iter()
            .map(|s| s.name)
            .collect();
        for (tool, _class) in WAVE_E_ROUTING {
            let descriptor = descriptors.iter().find(|d| d.tool == *tool).unwrap();
            if !descriptor.availability.is_available() {
                assert!(
                    !advertised.contains(tool),
                    "{tool} advertised while missing"
                );
            }
        }
    }

    #[test]
    fn prepare_validation_gates() {
        let settings = ExternalSettings::default();
        let registry = crate::registry::phase5_registry(&settings);
        let prepare = |tool: &str, args: Value| registry.get(tool).unwrap().prepare(&args);
        // naabu: top-ports allowlist + rate ceiling.
        assert!(
            prepare(
                "naabu_ports",
                json!({"targets":["www.example.com"],"top_ports":500})
            )
            .is_err()
        );
        assert!(
            prepare(
                "naabu_ports",
                json!({"targets":["www.example.com"],"rate_per_second":100})
            )
            .is_err()
        );
        assert!(
            prepare(
                "naabu_ports",
                json!({"targets":["www.example.com"],"scan_type":"s"})
            )
            .is_err()
        );
        // interactsh: public OAST needs acknowledgement; no server = error.
        assert!(
            prepare(
                "interactsh_oob",
                json!({"asset":"www.example.com","vuln_class":"ssrf"})
            )
            .is_err()
        );
        assert!(
            prepare(
                "interactsh_oob",
                json!({"asset":"www.example.com","vuln_class":"ssrf","use_public_oast":true})
            )
            .is_err()
        );
        let ok = prepare("interactsh_oob", json!({"asset":"www.example.com","vuln_class":"ssrf","use_public_oast":true,"acknowledge_public_oast":true})).unwrap();
        assert!(ok.normalized_args.to_string().contains("PUBLIC OAST"));
        // waymore: keyed sources denied.
        assert!(
            prepare(
                "waymore_archive",
                json!({"domain":"example.com","sources":["virustotal"]})
            )
            .is_err()
        );
        // arjun: method allowlist.
        assert!(
            prepare(
                "arjun_params",
                json!({"target":"https://www.example.com/x","method":"DELETE"})
            )
            .is_err()
        );
        // nomore403: raw-desync denied; verbs need acknowledgement.
        assert!(
            prepare(
                "nomore403_bypass",
                json!({"target":"https://www.example.com/admin","techniques":["raw-desync"]})
            )
            .is_err()
        );
        assert!(
            prepare(
                "nomore403_bypass",
                json!({"target":"https://www.example.com/admin","techniques":["verbs"]})
            )
            .is_err()
        );
        assert!(prepare("nomore403_bypass", json!({"target":"https://www.example.com/admin","techniques":["verbs"],"acknowledge_non_get":true})).is_ok());
        // puredns: justification + operator provenance required.
        assert!(prepare("puredns_resolve", json!({"domain":"example.com","justification":"dnsx wildcard false positives measured at 40%"})).is_err());
        assert!(
            prepare(
                "puredns_resolve",
                json!({"domain":"example.com","justification":"short"})
            )
            .is_err()
        );
        // s3scanner: discovered_from required, bucket names validated.
        assert!(prepare("s3scanner_buckets", json!({"buckets":["example-uploads"]})).is_err());
        assert!(
            prepare(
                "s3scanner_buckets",
                json!({"buckets":["Bad_Bucket!"],"discovered_from":"www.example.com"})
            )
            .is_err()
        );
        // trufflehog: verification needs acknowledgement; remote denied.
        assert!(
            prepare(
                "trufflehog_scan",
                json!({"path":".","verify_credentials":true})
            )
            .is_err()
        );
        assert!(
            prepare(
                "trufflehog_scan",
                json!({"path":"https://github.com/x/y","profile":"git"})
            )
            .is_err()
        );
        let ok = prepare("trufflehog_scan", json!({"path":"."})).unwrap();
        assert_eq!(ok.normalized_args["verify_credentials"], false);
        // reflection: parameterized URL required.
        assert!(
            prepare(
                "reflection_triage",
                json!({"target":"https://www.example.com/search"})
            )
            .is_err()
        );
    }

    #[cfg(unix)]
    fn fake_binary(dir: &Path, name: &str, version_line: &str, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        let script = format!(
            "#!/bin/sh\ncase \"$1\" in -version|--version|-h) echo \"{version_line}\"; exit 0;; esac\necho \"$@\" >> \"{}/argv.log\"\n{body}\n",
            dir.display()
        );
        std::fs::write(&path, script).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    struct CaptureApproval {
        seen: Vec<crate::policy::ApprovalRequest>,
        decision: ApprovalDecision,
    }
    impl ApprovalHandler for CaptureApproval {
        fn request(&mut self, request: &crate::policy::ApprovalRequest) -> ApprovalDecision {
            self.seen.push(request.clone());
            self.decision
        }
    }

    fn gate_with(settings: &ExternalSettings, root: &Path) -> PolicyGate {
        let registry: Registry = crate::registry::phase5_registry(settings);
        let mut permissions = BTreeMap::new();
        permissions.insert("read-only".to_string(), "auto".to_string());
        permissions.insert("network-active".to_string(), "approval".to_string());
        permissions.insert("intrusive".to_string(), "approval".to_string());
        PolicyGate::new(
            registry,
            GateConfig {
                mode: Mode::Lab,
                autonomy: rustysec_core::Autonomy::Assisted,
                permissions,
                roots: vec![root.to_path_buf()],
                scope: Some(scope()),
                require_scope_for_network_active: true,
                default_timeout: Duration::from_secs(120),
                max_timeout: Duration::from_secs(900),
                capture_cap_bytes: 16 * 1024 * 1024,
                rate_limit_per_target_per_minute: 600,
                rate_limit_global_per_minute: 6000,
                session_id: "sess_test".into(),
                preapproved_classes: vec![RiskClass::NetworkActive],
                lab_preapproved: false,
            },
            Box::new(MemoryAuditSink::default()),
            Box::new(MemoryAuditSink::default()),
        )
    }

    #[cfg(unix)]
    #[test]
    fn fake_naabu_argv_connect_cdn_rate_and_gate() {
        let dir = tempfile::tempdir().unwrap();
        let fixture_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/naabu/results.jsonl");
        let mut settings = ExternalSettings::default();
        let path = fake_binary(
            dir.path(),
            "naabu",
            "Current Version: 2.8.0",
            &format!("cat \"{}\"", fixture_path.display()),
        );
        settings.binary_paths.insert("naabu_ports".into(), path);
        let registry = crate::registry::phase5_registry(&settings);
        assert!(registry.available_names().contains(&"naabu_ports"));

        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "naabu_ports",
            r#"{"targets":["www.example.com"],"top_ports":100}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["counts_detail"]["open_ports_in_scope"], 2);
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        for expected in [
            "-scan-type c",
            "-top-ports 100",
            "-exclude-cdn",
            "-rate 5",
            "-json",
            "-Pn",
        ] {
            assert!(argv.contains(expected), "argv missing {expected}: {argv}");
        }
        assert!(
            !argv.contains("-scan-type s"),
            "SYN must have no argv path: {argv}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fake_arjun_unversioned_probe_and_intrusive_denial() {
        let dir = tempfile::tempdir().unwrap();
        let fixture_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/arjun/results.json");
        let mut settings = ExternalSettings::default();
        // arjun -h prints usage without a version: still available.
        let body = format!(
            "out=\"\"; prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"-oJ\" ]; then out=\"$a\"; fi; prev=\"$a\"; done; cp \"{}\" \"$out\"",
            fixture_path.display()
        );
        let path = fake_binary(dir.path(), "arjun", "usage: arjun [-h] [-u URL]", &body);
        settings.binary_paths.insert("arjun_params".into(), path);
        let registry = crate::registry::phase5_registry(&settings);
        assert!(
            registry.available_names().contains(&"arjun_params"),
            "arjun unversioned probe must be available"
        );

        // Intrusive: network-active pre-approval does not cover it;
        // denial means zero execution (no argv.log).
        let mut gate = gate_with(&settings, dir.path());
        let mut deny = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Deny,
        };
        let out = gate.process(
            "arjun_params",
            r#"{"target":"https://www.example.com/search"}"#,
            &mut deny,
            0,
        );
        assert_ne!(out.envelope.status, crate::Status::Ok);
        assert!(
            !dir.path().join("argv.log").exists(),
            "denied call executed"
        );
        assert_eq!(deny.seen.len(), 1);

        // Approved once: runs with GET + rate cap argv.
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "arjun_params",
            r#"{"target":"https://www.example.com/search"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 2);
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv.contains("-m GET"), "{argv}");
        assert!(argv.contains("--rate-limit 5"), "{argv}");
        assert!(argv.contains("--disable-redirects"), "{argv}");
    }

    #[cfg(unix)]
    #[test]
    fn fake_wafw00f_and_trufflehog_argv() {
        let dir = tempfile::tempdir().unwrap();
        let waf_fixture =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/wafw00f/results.json");
        let th_fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/trufflehog/results.jsonl");
        let mut settings = ExternalSettings::default();
        let waf_body = format!(
            "out=\"\"; prev=\"\"; for a in \"$@\"; do if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi; prev=\"$a\"; done; cp \"{}\" \"$out\"",
            waf_fixture.display()
        );
        settings.binary_paths.insert(
            "wafw00f_fingerprint".into(),
            fake_binary(dir.path(), "wafw00f", "WAFW00F v2.4.2", &waf_body),
        );
        settings.binary_paths.insert(
            "trufflehog_scan".into(),
            fake_binary(
                dir.path(),
                "trufflehog",
                "trufflehog 3.90.0",
                &format!("cat \"{}\"", th_fixture.display()),
            ),
        );
        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "wafw00f_fingerprint",
            r#"{"target":"https://www.example.com/"}"#,
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["waf_detected"], true);

        let out = gate.process("trufflehog_scan", r#"{"path":"."}"#, &mut approve, 0);
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 1);
        let argv = std::fs::read_to_string(dir.path().join("argv.log")).unwrap();
        assert!(argv.contains("--no-verification"), "{argv}");
        assert!(!argv.contains("--results=verified"), "{argv}");
    }

    /// Live localhost check (opt-in): real naabu/wafw00f binaries
    /// from ~/.local/bin + native reflection against a loopback
    /// reflecting server. Run with RUSTYSEC_LIVE_WAVE_E=1.
    /// DVWA (127.0.0.1:8080) was not running on the VM at Wave E
    /// build time, so a loopback fixture is the safe target.
    #[cfg(unix)]
    #[test]
    fn live_localhost_naabu_wafw00f_reflection() {
        if std::env::var("RUSTYSEC_LIVE_WAVE_E").is_err() {
            return;
        }
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).to_string();
                // Reflect the q parameter value verbatim (decoded
                // %XX) so reflection triage sees unescaped chars.
                let mut reflected = String::new();
                if let Some(q) = request.split("q=").nth(1) {
                    let raw = q.split([' ', '&']).next().unwrap_or("");
                    let bytes = raw.as_bytes();
                    let mut i = 0;
                    while i < bytes.len() {
                        if bytes[i] == b'%'
                            && i + 2 < bytes.len()
                            && let Ok(v) = u8::from_str_radix(&raw[i + 1..i + 3], 16)
                        {
                            reflected.push(v as char);
                            i += 3;
                        } else {
                            reflected.push(bytes[i] as char);
                            i += 1;
                        }
                    }
                }
                let body = format!("<html><body>hello {reflected}</body></html>");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        let home = std::env::var("HOME").unwrap();
        let mut settings = ExternalSettings::default();
        for (tool, binary) in [("naabu_ports", "naabu"), ("wafw00f_fingerprint", "wafw00f")] {
            let path = PathBuf::from(&home).join(".local/bin").join(binary);
            assert!(path.exists(), "live check needs {binary} in ~/.local/bin");
            settings.binary_paths.insert(tool.into(), path);
        }
        let dir = tempfile::tempdir().unwrap();
        let mut gate = gate_with(&settings, dir.path());
        let mut approve = CaptureApproval {
            seen: Vec::new(),
            decision: ApprovalDecision::Once,
        };
        let out = gate.process(
            "naabu_ports",
            &format!(r#"{{"targets":["127.0.0.1"],"ports":[{port}]}}"#),
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.counts.total, 1, "{}", out.envelope.data);

        let out = gate.process(
            "wafw00f_fingerprint",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/"}}"#),
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(out.envelope.data["waf_detected"], false);

        let out = gate.process(
            "reflection_triage",
            &format!(r#"{{"target":"http://127.0.0.1:{port}/search?q=test"}}"#),
            &mut approve,
            0,
        );
        assert_eq!(
            out.envelope.status,
            crate::Status::Ok,
            "{}",
            out.envelope.summary
        );
        assert_eq!(
            out.envelope.data["shortlisted_params"], 1,
            "{}",
            out.envelope.data
        );
    }
}
