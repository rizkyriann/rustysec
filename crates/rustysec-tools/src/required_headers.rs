//! Scope Setup Phase A (SS-5..SS-7, RH-1..RH-5): program required
//! research headers (`[program] required_headers` +
//! `required_user_agent`) are engine-injected, never model-settable.
//!
//! The scope file is the single source of truth; an engagement
//! program may add/override entries, but the merged set is computed
//! in Rust (`merge_program`) and handed to execution only through
//! [`crate::ToolContext`]. Values must never reach the model prompt,
//! tool envelope, audit, or evidence: every surface records header
//! *names* only, and [`scrub_values`] removes exact values from
//! anything persisted or shown.
//!
//! Header-support map (SS-7): every registered tool is classified by
//! how it can carry required headers to an in-scope target:
//! - `Native`: in-process typed HTTP (`http_tools`/`typed_fetch`);
//!   injection is central and cannot be overridden by model args.
//! - `HeaderFile`: external adapter with an existing `-H <file>`
//!   channel; auth + required headers merge into one 0600 file.
//! - `Argv`: external adapter whose only channel is argv `-H`
//!   (existing DX-13 disclosure applies; research identity is not a
//!   credential, SS-6).
//! - `RequestFile`: adapter driven by a 0600 raw request file.
//! - `Unsupported`: sends HTTP (or raw TCP) to the target with no
//!   verified header channel. Not advertised when required headers
//!   exist, and blocked by the gate unless the operator explicitly
//!   overrides (`--allow-unsupported-header-adapters`, audited).
//! - `NotApplicable`: never sends HTTP to the program target (local
//!   scans, DNS, passive third-party sources such as crt.sh/gau/
//!   subfinder providers, OOB listener). Required headers must NOT
//!   be sent there — that would leak research identity to third
//!   parties — so these stay available.

use rustysec_core::methodology::{ProgramRules, RequiredHeader};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderSupport {
    Native,
    HeaderFile,
    Argv,
    RequestFile,
    Unsupported,
    NotApplicable,
}

impl HeaderSupport {
    pub fn label(&self) -> &'static str {
        match self {
            HeaderSupport::Native => "native-injection",
            HeaderSupport::HeaderFile => "header-file-0600",
            HeaderSupport::Argv => "argv",
            HeaderSupport::RequestFile => "request-file-0600",
            HeaderSupport::Unsupported => "unsupported",
            HeaderSupport::NotApplicable => "not-applicable",
        }
    }
    /// Can this tool run under a program with required headers
    /// without leaking an un-headered request to the target?
    pub fn carries_required_headers(&self) -> bool {
        !matches!(self, HeaderSupport::Unsupported)
    }
}

/// SS-7 support map. Unknown tools fail closed (`Unsupported`): a
/// newly registered network tool must be classified here before it
/// can run under a header-requiring program.
pub fn header_support(tool: &str) -> HeaderSupport {
    use HeaderSupport::*;
    match tool {
        // Native typed HTTP (http_tools::do_http / deep_recon::typed_fetch).
        "http_request" | "http_probe_set" | "auth_login" | "site_map" | "auth_register"
        | "sqli_probe" | "ssti_probe2" | "lfi_probe" | "xss_probe" | "cmdi_probe"
        | "ssrf_check" | "deser_probe" | "idor_check" | "upload_probe" | "jwt_probe"
        | "smuggling_check" | "js_analyze" | "param_discover" | "ssrf_probe" | "ssti_probe"
        | "idor_probe" | "race_probe" | "cache_probe" | "smuggling_probe" | "timing_probe"
        | "bypass_probe" | "reflection_triage" => Native,
        // Existing 0600 header-file channel (DX-13).
        "httpx_probe" | "nuclei_scan" | "katana_crawl" | "wafw00f_fingerprint" => HeaderFile,
        // Existing argv header channel (DX-13, disclosed).
        "ffuf_discover" | "dalfox_xss" | "arjun_params" | "nomore403_bypass" => Argv,
        // 0600 raw request file.
        "sqlmap_detect" => RequestFile,
        // Target-facing with no verified header channel.
        "nmap_scan" | "whatweb_fingerprint" | "naabu_ports" | "browser_visit" => Unsupported,
        // Local / DNS / passive third-party / OOB: no target HTTP.
        "fs_list" | "fs_read" | "fs_search" | "fs_hash" | "fs_diff" | "shell_template"
        | "evidence_slice" | "crypto_probe" | "hypothesis_record" | "gitleaks_scan"
        | "semgrep_scan" | "trivy_scan" | "trufflehog_scan" | "url_dedup" | "subfinder_enum"
        | "archive_urls" | "waymore_archive" | "cert_mining" | "dns_resolve"
        | "puredns_resolve" | "amass_enum" | "s3scanner_buckets" | "interactsh_oob" => {
            NotApplicable
        }
        _ => Unsupported,
    }
}

/// Merge engagement program rules over the scope-file program
/// (RH-2): the scope file is the base so plain chat/scan with
/// `--scope` enforces `[program]` even with no engagement bound;
/// an explicitly bound engagement may add/override. Required
/// headers union by case-insensitive name (engagement wins);
/// scalar/list fields take the engagement value when set, else the
/// scope value. `None` engagement = scope program as-is.
pub fn merge_program(
    scope_program: Option<&ProgramRules>,
    engagement: Option<ProgramRules>,
) -> Option<ProgramRules> {
    let Some(eng) = engagement else {
        return scope_program.cloned();
    };
    let Some(base) = scope_program else {
        return Some(eng);
    };
    let mut headers = base.required_headers.clone();
    for h in &eng.required_headers {
        headers.retain(|x| !x.name.eq_ignore_ascii_case(&h.name));
        headers.push(h.clone());
    }
    let pick =
        |eng_v: &Option<String>, base_v: &Option<String>| eng_v.clone().or_else(|| base_v.clone());
    let pick_list = |eng_v: &Vec<String>, base_v: &Vec<String>| {
        if eng_v.is_empty() {
            base_v.clone()
        } else {
            eng_v.clone()
        }
    };
    Some(ProgramRules {
        platform: pick(&eng.platform, &base.platform),
        ineligible_classes: pick_list(&eng.ineligible_classes, &base.ineligible_classes),
        required_headers: headers,
        required_user_agent: pick(&eng.required_user_agent, &base.required_user_agent),
        test_account_rules: pick(&eng.test_account_rules, &base.test_account_rules),
        prohibited_techniques: pick_list(&eng.prohibited_techniques, &base.prohibited_techniques),
        severity_reward: pick(&eng.severity_reward, &base.severity_reward),
        disclosure_notes: pick(&eng.disclosure_notes, &base.disclosure_notes),
        testing_window_start: pick(&eng.testing_window_start, &base.testing_window_start),
        testing_window_end: pick(&eng.testing_window_end, &base.testing_window_end),
        roe_notes: pick(&eng.roe_notes, &base.roe_notes),
    })
}

/// Required header pairs for a program (incl. required UA), or empty.
pub fn pairs(program: Option<&ProgramRules>) -> Vec<RequiredHeader> {
    program
        .map(|p| p.required_header_pairs())
        .unwrap_or_default()
}

/// Header names only — the only form allowed in prompt/envelope/audit.
pub fn names(headers: &[RequiredHeader]) -> Vec<String> {
    headers.iter().map(|h| h.name.clone()).collect()
}

pub fn is_required_name(headers: &[RequiredHeader], name: &str) -> bool {
    headers.iter().any(|h| h.name.eq_ignore_ascii_case(name))
}

/// Remove exact required-header values from text before it is
/// persisted or shown (RH-5). Short values (<4 chars) are still
/// removed when they appear as a whole `Name: value` echo is not
/// distinguishable; exact-substring removal of a 1-3 char value
/// would mangle unrelated text, so only values >= 4 chars are
/// scrubbed here — injection surfaces never print values at all,
/// this is defense-in-depth for target echoes.
pub fn scrub_values(text: &str, headers: &[RequiredHeader]) -> String {
    let mut out = text.to_string();
    for h in headers {
        if h.value.len() >= 4 {
            out = rustysec_core::redact::redact_exact(&out, &h.value);
        }
    }
    out
}

pub fn scrub_value_json(
    value: &serde_json::Value,
    headers: &[RequiredHeader],
) -> serde_json::Value {
    if headers.is_empty() {
        return value.clone();
    }
    match value {
        serde_json::Value::String(s) => serde_json::Value::String(scrub_values(s, headers)),
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(|v| scrub_value_json(v, headers)).collect())
        }
        serde_json::Value::Object(map) => serde_json::Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), scrub_value_json(v, headers)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// Merge operator auth pairs with required headers for an adapter
/// channel: required headers win name collisions (model/auth can
/// never override research identity, SS-6). Returns owned pairs.
pub fn merged_pairs<'a>(
    auth_pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
    required: &[RequiredHeader],
) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = auth_pairs
        .into_iter()
        .filter(|(name, _)| !is_required_name(required, name))
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    for h in required {
        out.push((h.name.clone(), h.value.clone()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn program(headers: Vec<(&str, &str)>, ua: Option<&str>) -> ProgramRules {
        ProgramRules {
            required_headers: headers
                .into_iter()
                .map(|(name, value)| RequiredHeader {
                    name: name.into(),
                    value: value.into(),
                })
                .collect(),
            required_user_agent: ua.map(|s| s.to_string()),
            ..Default::default()
        }
    }

    #[test]
    fn support_map_classification() {
        assert_eq!(header_support("http_request"), HeaderSupport::Native);
        assert_eq!(header_support("httpx_probe"), HeaderSupport::HeaderFile);
        assert_eq!(header_support("ffuf_discover"), HeaderSupport::Argv);
        assert_eq!(header_support("sqlmap_detect"), HeaderSupport::RequestFile);
        assert_eq!(header_support("nmap_scan"), HeaderSupport::Unsupported);
        assert_eq!(
            header_support("whatweb_fingerprint"),
            HeaderSupport::Unsupported
        );
        assert_eq!(
            header_support("subfinder_enum"),
            HeaderSupport::NotApplicable
        );
        assert_eq!(header_support("cert_mining"), HeaderSupport::NotApplicable);
        // Unknown tools fail closed.
        assert_eq!(header_support("future_tool"), HeaderSupport::Unsupported);
        assert!(!HeaderSupport::Unsupported.carries_required_headers());
        assert!(HeaderSupport::NotApplicable.carries_required_headers());
    }

    #[test]
    fn merge_scope_base_engagement_overrides() {
        let scope = program(
            vec![("X-Research", "scope-val"), ("X-Other", "keep")],
            Some("scope-ua"),
        );
        // No engagement: scope program enforced as-is (plain chat).
        let merged = merge_program(Some(&scope), None).unwrap();
        assert_eq!(pairs(Some(&merged)).len(), 3);
        // Empty engagement program must not erase scope headers.
        let merged = merge_program(Some(&scope), Some(ProgramRules::default())).unwrap();
        assert_eq!(pairs(Some(&merged)).len(), 3);
        // Engagement override wins by name, additions union.
        let eng = program(vec![("x-research", "eng-val"), ("X-Extra", "e")], None);
        let merged = merge_program(Some(&scope), Some(eng)).unwrap();
        let pairs = pairs(Some(&merged));
        assert_eq!(
            pairs
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case("x-research"))
                .unwrap()
                .value,
            "eng-val"
        );
        assert!(pairs.iter().any(|h| h.name == "X-Other"));
        assert!(pairs.iter().any(|h| h.name == "X-Extra"));
        assert!(
            pairs
                .iter()
                .any(|h| h.name == "User-Agent" && h.value == "scope-ua")
        );
    }

    #[test]
    fn merged_pairs_required_wins_and_scrub() {
        let required = vec![RequiredHeader {
            name: "X-Research".into(),
            value: "researcher-97".into(),
        }];
        let merged = merged_pairs(
            [
                ("Cookie", "a=b"),
                ("x-research", "attacker"),
                ("User-Agent", "x"),
            ],
            &required,
        );
        assert_eq!(merged.len(), 3);
        assert!(
            merged
                .iter()
                .any(|(n, v)| n == "X-Research" && v == "researcher-97")
        );
        assert!(!merged.iter().any(|(_, v)| v == "attacker"));
        assert_eq!(
            scrub_values("echo researcher-97 done", &required),
            "echo [REDACTED] done"
        );
    }
}
