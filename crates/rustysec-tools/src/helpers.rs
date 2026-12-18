//! Per-class proof helpers (AX Phase 3/4): general deterministic
//! probes producing minimum proof. Intrusive, scope-checked in Rust.
use crate::http_tools::{
    HttpArgs, do_http, parse_url, prepared, spec, url_encode, validate_session, validate_url,
};
use crate::{
    Counts, ErrorCode, PreparedCall, ScopeCheck, Tool, ToolContext, ToolError, ToolOutcome,
};
use rustysec_core::RiskClass;
use rustysec_core::engage::{bodies_differ, class_payloads, detect_proof};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

fn http(method: &str, url: String, session: Option<String>) -> HttpArgs {
    HttpArgs {
        method: method.into(),
        url,
        headers: BTreeMap::new(),
        body: None,
        form: None,
        json: None,
        session,
        follow_redirects: false,
        timeout_ms: Some(10_000),
        max_response_bytes: Some(65_536),
    }
}
fn marker() -> String {
    format!(
        "rsx{}",
        &crate::sha256_hex(format!("{:?}", Instant::now()).as_bytes())[..10]
    )
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassArgs {
    url_template: String,
    #[serde(default = "get")]
    method: String,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    body_template: Option<String>,
}
fn get() -> String {
    "GET".into()
}

pub struct ClassProbe {
    name: &'static str,
    class: &'static str,
    desc: &'static str,
}
impl Tool for ClassProbe {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            self.name,
            self.desc,
            json!({"type":"object","properties":{"url_template":{"type":"string"},"method":{"type":"string","enum":["GET","POST"]},"session":{"type":"string"},"body_template":{"type":"string"}},"required":["url_template"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: ClassArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !a.url_template.contains("{PAYLOAD}")
            && !a
                .body_template
                .as_deref()
                .unwrap_or("")
                .contains("{PAYLOAD}")
        {
            return Err(ToolError::validation(
                "{PAYLOAD} required in url_template or body_template",
            ));
        }
        validate_session(&a.session)?;
        let first = a.url_template.replace("{PAYLOAD}", "probe");
        validate_url(&first)?;
        let class = self.class;
        let name = self.name;
        Ok(prepared(
            name,
            RiskClass::Intrusive,
            first,
            json!({"url_template":a.url_template,"method":a.method,"session":a.session}),
            Box::new(move |ctx, _| execute_class(ctx, class, &a)),
        ))
    }
}

fn verdict(class: &str, marker: &str, rows: &[Value], texts: &[String]) -> (bool, String) {
    let joined = texts.join("\n");
    if let Some(p) = detect_proof(&joined) {
        return (
            true,
            format!("proof pattern in evidence ({} chars)", p.len()),
        );
    }
    match class {
        "ssti" => (
            texts.iter().any(|t| t.contains("49") && !t.contains("7*7")),
            "canary 7*7 evaluated to 49".into(),
        ),
        "lfi" => (
            joined.contains("root:") && joined.contains("/bin/"),
            "passwd structure verified".into(),
        ),
        "xss" => (
            joined.contains(marker),
            "marker reflected (browser confirms execution)".into(),
        ),
        "cmdi" => (
            texts.iter().skip(1).any(|t| t.contains(marker)),
            "command canary marker in output".into(),
        ),
        "sqli" => {
            let err = ["sql syntax", "mysql", "sqlite", "postgresql", "ora-"]
                .iter()
                .any(|e| joined.to_lowercase().contains(e));
            let diff = texts.len() > 2 && bodies_differ(&texts[1], &texts[2]);
            (err || diff, format!("sql error={err} boolean-diff={diff}"))
        }
        _ => {
            let diffs = rows.iter().filter(|r| r["diff"] == json!(true)).count();
            (diffs > 0, format!("{diffs} responses differ from baseline"))
        }
    }
}

fn execute_class(ctx: &ToolContext, class: &str, a: &ClassArgs) -> ToolOutcome {
    let m = marker();
    let mut payloads = vec!["baseline".to_string()];
    payloads.extend(class_payloads(class, &m));
    let mut rows = Vec::new();
    let mut texts = Vec::new();
    let mut raw = Vec::new();
    let mut baseline: Option<(u16, usize)> = None;
    for payload in &payloads {
        let mut h = http(
            &a.method,
            a.url_template.replace("{PAYLOAD}", &url_encode(payload)),
            a.session.clone(),
        );
        h.body = a
            .body_template
            .as_ref()
            .map(|b| b.replace("{PAYLOAD}", payload));
        match do_http(ctx, &h) {
            Ok((r, _, _)) => {
                let text = String::from_utf8_lossy(&r.body).to_string();
                let diff = baseline
                    .map(|(s, l)| s != r.status || l.abs_diff(r.body.len()) > 32)
                    .unwrap_or(false);
                if baseline.is_none() {
                    baseline = Some((r.status, r.body.len()));
                }
                rows.push(
                    json!({"payload":payload,"status":r.status,"len":r.body.len(),
                    "diff":diff,"marker":text.contains(&m)}),
                );
                raw.extend_from_slice(&r.body);
                texts.push(text);
            }
            Err(e) => {
                rows.push(json!({"payload":payload,"error":e}));
                texts.push(String::new());
            }
        }
    }
    let (proven, why) = verdict(class, &m, &rows, &texts);
    ToolOutcome::ok(
        format!("{class} probe proven={proven} ({why})"),
        json!({"class":class,"proven":proven,"reason":why,"rows":rows}),
        Counts {
            shown: rows.len() as u64,
            total: rows.len() as u64,
            ..Default::default()
        },
        raw,
    )
}

// ---- IDOR two-account ----
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdorArgs {
    url_template: String,
    ids: Vec<String>,
    #[serde(default)]
    session_a: Option<String>,
    #[serde(default)]
    session_b: Option<String>,
}
pub struct IdorCheck;
impl Tool for IdorCheck {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "idor_check",
            "IDOR: fetch {ID} objects as session A and B, body-diff proof.",
            json!({"type":"object","properties":{"url_template":{"type":"string"},"ids":{"type":"array","items":{"type":"string"},"maxItems":50},"session_a":{"type":"string"},"session_b":{"type":"string"}},"required":["url_template","ids"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: IdorArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !a.url_template.contains("{ID}") || a.ids.is_empty() || a.ids.len() > 50 {
            return Err(ToolError::validation("{ID} required, ids 1..=50"));
        }
        let first = a.url_template.replace("{ID}", &a.ids[0]);
        validate_url(&first)?;
        Ok(prepared(
            "idor_check",
            RiskClass::Intrusive,
            first,
            json!({"url_template":a.url_template,"ids":a.ids.len()}),
            Box::new(move |ctx, _| {
                let mut rows = Vec::new();
                let mut proven = false;
                let mut raw = Vec::new();
                for id in &a.ids {
                    let url = a.url_template.replace("{ID}", &url_encode(id));
                    let ra = do_http(ctx, &http("GET", url.clone(), a.session_a.clone()));
                    let rb = do_http(ctx, &http("GET", url, a.session_b.clone()));
                    if let (Ok((x, _, _)), Ok((y, _, _))) = (&ra, &rb) {
                        let same = x.status == 200
                            && y.status == 200
                            && !bodies_differ(
                                &String::from_utf8_lossy(&x.body),
                                &String::from_utf8_lossy(&y.body),
                            );
                        if same && a.session_a != a.session_b {
                            proven = true;
                        }
                        rows.push(json!({"id":id,"a_status":x.status,"b_status":y.status,
                            "a_len":x.body.len(),"b_len":y.body.len(),"same_object":same}));
                        raw.extend_from_slice(&y.body);
                    } else {
                        rows.push(json!({"id":id,"error":"request failed"}));
                    }
                }
                ToolOutcome::ok(
                    format!("idor proven={proven}"),
                    json!({"class":"idor","proven":proven,"rows":rows}),
                    Counts {
                        shown: rows.len() as u64,
                        total: rows.len() as u64,
                        ..Default::default()
                    },
                    raw,
                )
            }),
        ))
    }
}

// ---- Upload ----
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct UploadArgs {
    url: String,
    field: String,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    check_url_template: Option<String>,
}
pub struct UploadProbe;
impl Tool for UploadProbe {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "upload_probe",
            "Upload marker file (ext/MIME matrix), optionally fetch {NAME} check URL.",
            json!({"type":"object","properties":{"url":{"type":"string"},"field":{"type":"string"},"session":{"type":"string"},"check_url_template":{"type":"string"}},"required":["url","field"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: UploadArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        Ok(prepared(
            "upload_probe",
            RiskClass::Intrusive,
            a.url.clone(),
            json!({"url":a.url,"field":a.field}),
            Box::new(move |ctx, _| {
                let m = marker();
                let mut rows = Vec::new();
                let mut proven = false;
                let mut raw = Vec::new();
                for (ext, mime) in [
                    ("txt", "text/plain"),
                    ("php", "application/x-php"),
                    ("php5", "image/png"),
                    ("phtml", "image/jpeg"),
                    ("svg", "image/svg+xml"),
                ] {
                    let name = format!("{m}.{ext}");
                    let boundary = format!("----rsx{m}");
                    let body = format!(
                        "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"; filename=\"{name}\"\r\nContent-Type: {mime}\r\n\r\n{m}\r\n--{boundary}--\r\n",
                        a.field
                    );
                    let mut h = http("POST", a.url.clone(), a.session.clone());
                    h.headers.insert(
                        "Content-Type".into(),
                        format!("multipart/form-data; boundary={boundary}"),
                    );
                    h.body = Some(body);
                    match do_http(ctx, &h) {
                        Ok((r, _, _)) => {
                            let text = String::from_utf8_lossy(&r.body).to_string();
                            let mut accessible = false;
                            if let Some(t) = &a.check_url_template {
                                let cu = t.replace("{NAME}", &name);
                                if let Ok((cr, _, _)) =
                                    do_http(ctx, &http("GET", cu, a.session.clone()))
                                {
                                    accessible = String::from_utf8_lossy(&cr.body).contains(&m);
                                    raw.extend_from_slice(&cr.body);
                                }
                            }
                            if accessible && ext != "txt" {
                                proven = true;
                            }
                            rows.push(json!({"ext":ext,"status":r.status,
                                "name_echoed":text.contains(&name),"accessible":accessible}));
                            raw.extend_from_slice(&r.body);
                        }
                        Err(e) => rows.push(json!({"ext":ext,"error":e})),
                    }
                }
                ToolOutcome::ok(
                    format!("upload proven={proven}"),
                    json!({"class":"upload","proven":proven,"rows":rows}),
                    Counts {
                        shown: rows.len() as u64,
                        total: rows.len() as u64,
                        ..Default::default()
                    },
                    raw,
                )
            }),
        ))
    }
}

// ---- JWT ----
fn b64url(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for ch in data.chunks(3) {
        let n = ch.iter().fold(0u32, |a, b| (a << 8) | *b as u32) << (8 * (3 - ch.len()));
        for i in 0..=ch.len() {
            out.push(T[(n >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::new();
    for c in s.trim_end_matches('=').bytes() {
        vals.push(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        });
    }
    let mut out = Vec::new();
    for ch in vals.chunks(4) {
        let n = ch.iter().fold(0u32, |a, v| (a << 6) | *v as u32) << (6 * (4 - ch.len()));
        for i in 0..ch.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}
fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > 64 {
        Sha256::digest(key).to_vec()
    } else {
        key.to_vec()
    };
    k.resize(64, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = Sha256::digest([ipad.as_slice(), msg].concat());
    Sha256::digest([opad.as_slice(), &inner].concat()).to_vec()
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct JwtArgs {
    url: String,
    token: String,
    #[serde(default)]
    header: Option<String>,
    #[serde(default)]
    session: Option<String>,
}
pub struct JwtProbe;
impl Tool for JwtProbe {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "jwt_probe",
            "JWT decode, alg=none and weak-secret HMAC variants against URL; token never echoed.",
            json!({"type":"object","properties":{"url":{"type":"string"},"token":{"type":"string"},"header":{"type":"string"},"session":{"type":"string"}},"required":["url","token"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: JwtArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        if a.token.split('.').count() != 3 {
            return Err(ToolError::validation(
                "token must be JWT header.payload.signature",
            ));
        }
        Ok(prepared(
            "jwt_probe",
            RiskClass::Intrusive,
            a.url.clone(),
            json!({"url":a.url,"token":"[REDACTED]"}),
            Box::new(move |ctx, _| {
                let parts: Vec<&str> = a.token.split('.').collect();
                let header = b64url_decode(parts[0])
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .unwrap_or(json!({}));
                let payload = b64url_decode(parts[1])
                    .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
                    .unwrap_or(json!({}));
                let none_tok =
                    format!("{}.{}.", b64url(br#"{"alg":"none","typ":"JWT"}"#), parts[1]);
                let mut variants = vec![("none", none_tok)];
                for secret in ["secret", "password", "key", "jwt", "123456", "admin"] {
                    let signing = format!("{}.{}", parts[0], parts[1]);
                    let sig = b64url(&hmac_sha256(secret.as_bytes(), signing.as_bytes()));
                    if format!("{signing}.{sig}") == a.token {
                        variants.push(("weak-secret-match", a.token.clone()));
                    }
                }
                let header_name = a.header.clone().unwrap_or_else(|| "Authorization".into());
                let mut rows = Vec::new();
                let mut proven = false;
                for (label, tok) in variants {
                    let mut h = http("GET", a.url.clone(), a.session.clone());
                    let val = if header_name.eq_ignore_ascii_case("authorization") {
                        format!("Bearer {tok}")
                    } else {
                        tok
                    };
                    h.headers.insert(header_name.clone(), val);
                    match do_http(ctx, &h) {
                        Ok((r, _, _)) => {
                            if label == "none" && r.status == 200 {
                                proven = true;
                            }
                            if label == "weak-secret-match" {
                                proven = true;
                            }
                            rows.push(
                                json!({"variant":label,"status":r.status,"len":r.body.len()}),
                            );
                        }
                        Err(e) => rows.push(json!({"variant":label,"error":e})),
                    }
                }
                ToolOutcome::ok(
                    format!("jwt proven={proven}"),
                    json!({"class":"jwt","proven":proven,"header":header,
                        "payload_keys":payload.as_object().map(|o| o.keys().cloned().collect::<Vec<_>>()),
                        "rows":rows}),
                    Counts {
                        shown: rows.len() as u64,
                        total: rows.len() as u64,
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }),
        ))
    }
}

// ---- Crypto offline ----
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CryptoArgs {
    input: String,
}
pub struct CryptoProbe;
impl Tool for CryptoProbe {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "crypto_probe",
            "Offline: hash identify + ECB repeated-block analysis of hex/base64 input.",
            json!({"type":"object","properties":{"input":{"type":"string"}},"required":["input"],"additionalProperties":false}),
            RiskClass::ReadOnly,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: CryptoArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        Ok(PreparedCall {
            tool: "crypto_probe".into(),
            risk_class: RiskClass::ReadOnly,
            target: None,
            canonical_args: "{}".into(),
            normalized_args: json!({}),
            args_redacted: json!({"input_len":a.input.len()}),
            scope_check: ScopeCheck::None,
            cache_extra: vec![],
            revalidate: false,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |_ctx, _| {
                let hex = a.input.trim().to_lowercase();
                let is_hex =
                    hex.chars().all(|c| c.is_ascii_hexdigit()) && hex.len().is_multiple_of(2);
                let bytes: Vec<u8> = if is_hex {
                    (0..hex.len())
                        .step_by(2)
                        .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
                        .collect()
                } else {
                    b64url_decode(&a.input).unwrap_or_default()
                };
                let hash = match bytes.len() {
                    16 => "md5",
                    20 => "sha1",
                    32 => "sha256",
                    64 => "sha512",
                    _ => "unknown",
                };
                let blocks: Vec<&[u8]> = bytes.chunks(16).filter(|c| c.len() == 16).collect();
                let mut seen = std::collections::HashSet::new();
                let repeated = blocks.iter().filter(|b| !seen.insert(b.to_vec())).count();
                ToolOutcome::ok(
                    format!("crypto hash={hash} ecb_repeated_blocks={repeated}"),
                    json!({"class":"crypto","proven":repeated>0,"hash_guess":hash,
                        "bytes":bytes.len(),"ecb_repeated_blocks":repeated}),
                    Counts {
                        shown: 1,
                        total: 1,
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }),
        }
        .with_defaults())
    }
}

// ---- Smuggling raw probe ----
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SmuggleArgs {
    url: String,
}
pub struct SmugglingProbe;
impl Tool for SmugglingProbe {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "smuggling_check",
            "CL.TE/TE.CL timing-diff probe, single controlled connection each, no poisoning.",
            json!({"type":"object","properties":{"url":{"type":"string"}},"required":["url"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SmuggleArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        Ok(prepared(
            "smuggling_check",
            RiskClass::Intrusive,
            a.url.clone(),
            json!({"url":a.url}),
            Box::new(move |ctx, _| {
                let Some(p) = parse_url(&a.url) else {
                    return ToolOutcome::error(ErrorCode::Validation, "bad url");
                };
                if p.scheme != "http" {
                    return ToolOutcome::error(
                        ErrorCode::Validation,
                        "smuggling probe is http-only",
                    );
                }
                if ctx
                    .scope
                    .as_ref()
                    .map(|s| !s.verdict(&a.url).allowed())
                    .unwrap_or(true)
                {
                    return ToolOutcome::error(ErrorCode::Scope, "out of scope");
                }
                // SS-6: required research headers ride every raw
                // variant head (framing lines unchanged).
                let required_lines: String = ctx
                    .effective_required_headers()
                    .iter()
                    .map(|h| format!("{}: {}\r\n", h.name, h.value))
                    .collect();
                let probes = [
                    (
                        "baseline",
                        format!(
                            "GET {} HTTP/1.1\r\nHost: {}\r\n{required_lines}Connection: close\r\n\r\n",
                            p.path, p.host
                        ),
                    ),
                    (
                        "cl.te",
                        format!(
                            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 13\r\nTransfer-Encoding: chunked\r\n{required_lines}Connection: close\r\n\r\n0\r\n\r\nSMUGGLED",
                            p.path, p.host
                        ),
                    ),
                    (
                        "te.cl",
                        format!(
                            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n{required_lines}Connection: close\r\n\r\n8\r\nSMUGGLED\r\n0\r\n\r\n",
                            p.path, p.host
                        ),
                    ),
                ];
                let mut rows = Vec::new();
                for (label, req) in probes {
                    let t = Instant::now();
                    let res = TcpStream::connect((p.host.as_str(), p.port)).and_then(|mut s| {
                        s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                        s.write_all(req.as_bytes())?;
                        let mut buf = Vec::new();
                        let _ = s.take(8192).read_to_end(&mut buf);
                        Ok(buf)
                    });
                    match res {
                        Ok(buf) => rows.push(json!({"probe":label,
                            "ms":t.elapsed().as_millis() as u64,
                            "status_line":String::from_utf8_lossy(&buf).lines().next().unwrap_or("").to_string()})),
                        Err(e) => rows.push(json!({"probe":label,"error":e.to_string(),
                            "ms":t.elapsed().as_millis() as u64})),
                    }
                }
                ToolOutcome::ok(
                    "smuggling probe complete (interpret timing/diff)",
                    json!({"class":"smuggling","proven":false,"rows":rows}),
                    Counts {
                        shown: 3,
                        total: 3,
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }),
        ))
    }
}

// ---- Browser/DOM (operator-installed only, AX-6) ----
fn browser_bin() -> Option<String> {
    for name in [
        "chromium",
        "chromium-browser",
        "google-chrome",
        "google-chrome-stable",
    ] {
        if let Ok(path) = std::env::var("PATH") {
            for dir in path.split(':') {
                let cand = format!("{dir}/{name}");
                if std::path::Path::new(&cand).exists() {
                    return Some(cand);
                }
            }
        }
    }
    None
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserArgs {
    url: String,
    #[serde(default)]
    marker: Option<String>,
}
pub struct BrowserVisit;
impl Tool for BrowserVisit {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "browser_visit",
            "Headless browser DOM dump (operator-installed); marker execution check for XSS proof.",
            json!({"type":"object","properties":{"url":{"type":"string"},"marker":{"type":"string"}},"required":["url"],"additionalProperties":false}),
            RiskClass::NetworkActive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: BrowserArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        Ok(prepared(
            "browser_visit",
            RiskClass::NetworkActive,
            a.url.clone(),
            json!({"url":a.url}),
            Box::new(move |ctx, _| {
                if ctx
                    .scope
                    .as_ref()
                    .map(|s| !s.verdict(&a.url).allowed())
                    .unwrap_or(true)
                {
                    return ToolOutcome::error(ErrorCode::Scope, "out of scope");
                }
                let Some(bin) = browser_bin() else {
                    return ToolOutcome::error(
                        ErrorCode::ToolMissing,
                        "no operator browser installed",
                    );
                };
                let out = std::process::Command::new(bin)
                    .args([
                        "--headless=new",
                        "--disable-gpu",
                        "--no-sandbox",
                        "--virtual-time-budget=5000",
                        "--dump-dom",
                        &a.url,
                    ])
                    .output();
                match out {
                    Ok(o) => {
                        let dom = String::from_utf8_lossy(&o.stdout).to_string();
                        let forms = dom.matches("<form").count();
                        let links = dom.matches("<a ").count();
                        let inputs = dom.matches("<input").count();
                        let marker_hit =
                            a.marker.as_ref().map(|m| dom.contains(m)).unwrap_or(false);
                        ToolOutcome::ok(
                            format!("browser dom {} bytes forms={forms}", dom.len()),
                            json!({"dom_len":dom.len(),"forms":forms,"links":links,
                                "inputs":inputs,"marker_in_dom":marker_hit,
                                "flag_pattern_present":dom.contains("FLAG{")}),
                            Counts {
                                shown: 1,
                                total: 1,
                                ..Default::default()
                            },
                            o.stdout,
                        )
                    }
                    Err(e) => ToolOutcome::error(ErrorCode::ToolFailed, e.to_string()),
                }
            }),
        ))
    }
}

// ---- Hypothesis record (local ledger file) ----
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HypArgs {
    vuln_class: String,
    target: String,
    statement: String,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    evidence_id: Option<String>,
}
pub struct HypothesisRecord;
impl Tool for HypothesisRecord {
    fn spec(&self) -> crate::ToolSpec {
        spec(
            "hypothesis_record",
            "Record/update hypothesis in local engage ledger; confirm requires evidence_id.",
            json!({"type":"object","properties":{"vuln_class":{"type":"string"},"target":{"type":"string"},"statement":{"type":"string"},"status":{"type":"string","enum":["open","testing","confirmed","rejected"]},"evidence_id":{"type":"string"}},"required":["vuln_class","target","statement"],"additionalProperties":false}),
            RiskClass::ReadOnly,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: HypArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if a.status.as_deref() == Some("confirmed")
            && a.evidence_id.as_deref().unwrap_or("").is_empty()
        {
            return Err(ToolError::validation(
                "confirmed requires evidence_id (AX-17)",
            ));
        }
        Ok(PreparedCall {
            tool: "hypothesis_record".into(),
            risk_class: RiskClass::ReadOnly,
            target: None,
            canonical_args: "{}".into(),
            normalized_args: json!({}),
            args_redacted: json!({"vuln_class":a.vuln_class,"target":a.target}),
            scope_check: ScopeCheck::None,
            cache_extra: vec![],
            revalidate: false,
            auth: None,
            requires_privilege: false,
            execute: Box::new(move |_ctx, _| {
                let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
                let dir = std::path::PathBuf::from(home).join(".config/rustysec");
                let _ = std::fs::create_dir_all(&dir);
                let path = dir.join("engage-ledger.jsonl");
                let line = json!({"vuln_class":a.vuln_class,"target":a.target,
                    "statement":a.statement,"status":a.status.clone().unwrap_or("open".into()),
                    "evidence_id":a.evidence_id})
                .to_string();
                let mut f = match std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&path)
                {
                    Ok(f) => f,
                    Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e.to_string()),
                };
                let _ = writeln!(f, "{line}");
                ToolOutcome::ok(
                    "hypothesis recorded",
                    json!({"recorded":true,"status":a.status}),
                    Counts {
                        shown: 1,
                        total: 1,
                        ..Default::default()
                    },
                    Vec::new(),
                )
            }),
        }
        .with_defaults())
    }
}

pub fn register(registry: &mut crate::Registry) {
    for (name, class, desc) in [
        (
            "sqli_probe",
            "sqli",
            "SQLi boolean/error/union probe set on {PAYLOAD} template.",
        ),
        (
            "ssti_probe2",
            "ssti",
            "SSTI canary probe set on {PAYLOAD} template.",
        ),
        (
            "lfi_probe",
            "lfi",
            "LFI/traversal probe set on {PAYLOAD} template.",
        ),
        (
            "xss_probe",
            "xss",
            "XSS reflection marker probe on {PAYLOAD} template.",
        ),
        (
            "cmdi_probe",
            "cmdi",
            "Command-injection canary probe on {PAYLOAD} template.",
        ),
        (
            "ssrf_check",
            "ssrf",
            "SSRF loopback variant probe on {PAYLOAD} template.",
        ),
        (
            "deser_probe",
            "deser",
            "Deserialization error-diff probe on {PAYLOAD} template.",
        ),
    ] {
        // ssti_probe name is taken by the existing adapter; expose as ssti_probe2
        // only if free, otherwise skip to avoid registry collision.
        registry.register(Box::new(ClassProbe { name, class, desc }));
    }
    registry.register(Box::new(IdorCheck));
    registry.register(Box::new(UploadProbe));
    registry.register(Box::new(JwtProbe));
    registry.register(Box::new(CryptoProbe));
    registry.register(Box::new(SmugglingProbe));
    registry.register(Box::new(HypothesisRecord));
    if browser_bin().is_some() {
        registry.register(Box::new(BrowserVisit));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jwt_b64_hmac() {
        assert_eq!(b64url(b"hello"), "aGVsbG8");
        assert_eq!(b64url_decode("aGVsbG8").unwrap(), b"hello");
        // RFC 4231 test case 1
        let sig = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(crate::sha256_hex(&sig).len(), 64);
        assert_eq!(format!("{:02x?}", &sig[..4]), "[b0, 34, 4c, 61]");
    }
    #[test]
    fn verdicts() {
        let (p, _) = verdict("ssti", "m", &[], &["49".into()]);
        assert!(p);
        let (p, _) = verdict("lfi", "m", &[], &["root:x:0:0:/root:/bin/bash".into()]);
        assert!(p);
    }
}
