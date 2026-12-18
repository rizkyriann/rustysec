//! Typed HTTP tools (AX-4/AX-5): http_request, http_probe_set, auth_login.
//! Scope checked in Rust before every request and redirect hop; session
//! cookies stored 0600 locally, never model-visible.
use crate::{
    Counts, ErrorCode, PreparedCall, RateLimitClass, ScopeCheck, Tool, ToolContext, ToolError,
    ToolOutcome, ToolSpec,
};
use rustysec_core::{Mode, RiskClass};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::time::Duration;

const MODES: &[Mode] = &[Mode::Lab, Mode::BugBounty, Mode::Audit];
pub(crate) fn spec(
    name: &'static str,
    desc: &'static str,
    params: Value,
    risk: RiskClass,
) -> ToolSpec {
    ToolSpec {
        name,
        description: desc,
        parameters: params,
        risk_class: risk,
        allowed_modes: MODES,
        timeout_default: Duration::from_secs(30),
        timeout_max: Duration::from_secs(120),
        rate_limit_class: RateLimitClass::PerTarget,
    }
}
pub(crate) fn prepared(
    tool: &str,
    risk: RiskClass,
    url: String,
    args: Value,
    exec: crate::ExecuteFn,
) -> PreparedCall {
    PreparedCall {
        tool: tool.into(),
        risk_class: risk,
        target: Some(url.clone()),
        canonical_args: args.to_string(),
        normalized_args: args.clone(),
        args_redacted: args,
        scope_check: ScopeCheck::Network(url),
        cache_extra: vec![],
        revalidate: true,
        auth: None,
        requires_privilege: false,
        execute: exec,
    }
    .with_defaults()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HttpArgs {
    pub(crate) method: String,
    pub(crate) url: String,
    #[serde(default)]
    pub(crate) headers: BTreeMap<String, String>,
    #[serde(default)]
    pub(crate) body: Option<String>,
    #[serde(default)]
    pub(crate) form: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub(crate) json: Option<Value>,
    #[serde(default)]
    pub(crate) session: Option<String>,
    #[serde(default = "default_true")]
    pub(crate) follow_redirects: bool,
    #[serde(default)]
    pub(crate) timeout_ms: Option<u64>,
    #[serde(default)]
    pub(crate) max_response_bytes: Option<usize>,
}
fn default_true() -> bool {
    true
}
pub(crate) fn validate_url(u: &str) -> Result<(), ToolError> {
    let p = parse_url(u)
        .ok_or_else(|| ToolError::validation("url must be http(s)://host[:port]/path"))?;
    if p.host.is_empty() {
        return Err(ToolError::validation("url host empty"));
    }
    Ok(())
}
pub(crate) fn validate_session(s: &Option<String>) -> Result<(), ToolError> {
    if let Some(s) = s
        && (s.is_empty()
            || s.len() > 64
            || !s
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return Err(ToolError::validation("session name: [A-Za-z0-9_-]{1,64}"));
    }
    Ok(())
}
fn risk_for(method: &str) -> RiskClass {
    match method {
        "GET" | "HEAD" | "OPTIONS" => RiskClass::NetworkActive,
        _ => RiskClass::Intrusive,
    }
}

pub struct HttpRequest;
impl Tool for HttpRequest {
    fn spec(&self) -> ToolSpec {
        spec(
            "http_request",
            "Typed HTTP request in scope. Example {method:GET,url:http://127.0.0.1:8080/,session:\"a\"}. Mutating methods intrusive.",
            json!({"type":"object","properties":{"method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},"url":{"type":"string"},"headers":{"type":"object","additionalProperties":{"type":"string"}},"body":{"type":"string"},"form":{"type":"object","additionalProperties":{"type":"string"}},"json":{},"session":{"type":"string"},"follow_redirects":{"type":"boolean","default":true},"timeout_ms":{"type":"integer","minimum":100,"maximum":30000},"max_response_bytes":{"type":"integer","minimum":256,"maximum":262144}},"required":["method","url"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: HttpArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        validate_session(&a.session)?;
        if a.headers.len() > 32 {
            return Err(ToolError::validation("max 32 headers"));
        }
        for (k, v) in &a.headers {
            if k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
                return Err(ToolError::validation(
                    "host/content-length headers are engine-controlled",
                ));
            }
            // Header injection via model args is refused outright;
            // required research headers are engine-injected and a
            // colliding model value is replaced, never forwarded.
            if k.is_empty()
                || !k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || v.chars().any(|c| c.is_control())
            {
                return Err(ToolError::validation(
                    "header names must be HTTP tokens and values must not contain control characters",
                ));
            }
        }
        let risk = risk_for(&a.method);
        let url = a.url.clone();
        let norm = serde_json::to_value(&a).unwrap_or_default();
        Ok(prepared(
            "http_request",
            risk,
            url,
            norm,
            Box::new(move |ctx, _| execute_http(ctx, &a)),
        ))
    }
}
impl serde::Serialize for HttpArgs {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut m = s.serialize_map(None)?;
        m.serialize_entry("method", &self.method)?;
        m.serialize_entry("url", &self.url)?;
        m.serialize_entry("session", &self.session)?;
        m.serialize_entry("follow_redirects", &self.follow_redirects)?;
        m.end()
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProbeArgs {
    pub(crate) method: String,
    url_template: String,
    #[serde(default)]
    body_template: Option<String>,
    payloads: Vec<String>,
    #[serde(default)]
    pub(crate) session: Option<String>,
    #[serde(default)]
    marker: Option<String>,
}
pub struct HttpProbeSet;
impl Tool for HttpProbeSet {
    fn spec(&self) -> ToolSpec {
        spec(
            "http_probe_set",
            "Batch typed probes: {PAYLOAD} in url_template/body_template, max 200 payloads, returns status/len/hash/marker diff vs first.",
            json!({"type":"object","properties":{"method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},"url_template":{"type":"string"},"body_template":{"type":"string"},"payloads":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":200},"session":{"type":"string"},"marker":{"type":"string"}},"required":["method","url_template","payloads"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        // Recovery hint on every validation failure: the exact
        // shape to retry with (payloads is an array of strings,
        // the literal {PAYLOAD} placeholder marks substitution).
        // Validation itself is unchanged or stricter (method now
        // checked against the advertised enum); scope/approval
        // gating downstream is untouched.
        const SHAPE: &str = "expected {\"method\":\"GET\",\"url_template\":\"http://127.0.0.1:8080/path?q={PAYLOAD}\",\"payloads\":[\"baseline\",\"probe\"],\"session\":\"optional\",\"marker\":\"optional\"} (payloads must be an array of 1..=200 strings, not a single string; put the literal {PAYLOAD} in url_template or body_template)";
        let a: ProbeArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}; {SHAPE}")))?;
        if !matches!(
            a.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            return Err(ToolError::validation(format!(
                "method must be GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS (uppercase); {SHAPE}"
            )));
        }
        if a.payloads.is_empty() || a.payloads.len() > 200 {
            return Err(ToolError::validation(format!("payloads 1..=200; {SHAPE}")));
        }
        if !a.url_template.contains("{PAYLOAD}")
            && !a
                .body_template
                .as_deref()
                .unwrap_or("")
                .contains("{PAYLOAD}")
        {
            return Err(ToolError::validation(format!(
                "{{PAYLOAD}} required in url_template or body_template; {SHAPE}"
            )));
        }
        validate_session(&a.session)
            .map_err(|e| ToolError::validation(format!("{}; {SHAPE}", e.message)))?;
        let first = a.url_template.replace("{PAYLOAD}", "probe");
        validate_url(&first)
            .map_err(|e| ToolError::validation(format!("{}; {SHAPE}", e.message)))?;
        let risk = risk_for(&a.method);
        let norm = json!({"method":a.method,"url_template":a.url_template,"payload_count":a.payloads.len(),"session":a.session});
        Ok(prepared(
            "http_probe_set",
            risk,
            first,
            norm,
            Box::new(move |ctx, _| execute_probe(ctx, &a)),
        ))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginArgs {
    pub(crate) url: String,
    pub(crate) session: String,
    username_field: String,
    password_field: String,
    username_env: String,
    password_env: String,
    #[serde(default)]
    extra_form: BTreeMap<String, String>,
}
pub struct AuthLogin;
impl Tool for AuthLogin {
    fn spec(&self) -> ToolSpec {
        spec(
            "auth_login",
            "Form login into named session; credentials read from operator env vars named by username_env/password_env, never model-visible.",
            json!({"type":"object","properties":{"url":{"type":"string"},"session":{"type":"string"},"username_field":{"type":"string"},"password_field":{"type":"string"},"username_env":{"type":"string"},"password_env":{"type":"string"},"extra_form":{"type":"object","additionalProperties":{"type":"string"}}},"required":["url","session","username_field","password_field","username_env","password_env"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: LoginArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        validate_session(&Some(a.session.clone()))?;
        for e in [&a.username_env, &a.password_env] {
            if !e
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
            {
                return Err(ToolError::validation("env var names must be [A-Z0-9_]"));
            }
        }
        let url = a.url.clone();
        let norm = json!({"url":a.url,"session":a.session,"username_field":a.username_field,"password_field":a.password_field});
        Ok(prepared(
            "auth_login",
            RiskClass::Intrusive,
            url,
            norm,
            Box::new(move |ctx, _| execute_login(ctx, &a)),
        ))
    }
}

#[derive(Clone)]
pub(crate) struct Parsed {
    pub(crate) scheme: String,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) path: String,
}
pub(crate) fn parse_url(u: &str) -> Option<Parsed> {
    let (scheme, rest) = u.split_once("://")?;
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return None;
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, p) = stripped.split_once("]:")?;
        (h.to_string(), p.parse().ok()?)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if p.chars().all(|c| c.is_ascii_digit())
            && (h.parse::<std::net::IpAddr>().is_ok() || !h.contains(':'))
        {
            (h.to_string(), p.parse().ok()?)
        } else {
            (
                authority.to_string(),
                if scheme == "https" { 443 } else { 80 },
            )
        }
    } else {
        (
            authority.to_string(),
            if scheme == "https" { 443 } else { 80 },
        )
    };
    Some(Parsed {
        scheme: scheme.into(),
        host,
        port,
        path: path.into(),
    })
}
fn resolve_redirect(base: &Parsed, loc: &str) -> Option<String> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        Some(loc.into())
    } else if loc.starts_with('/') {
        Some(format!(
            "{}://{}:{}{}",
            base.scheme, base.host, base.port, loc
        ))
    } else {
        None
    }
}
pub(crate) fn url_encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "+".into(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn session_path(name: &str) -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".config/rustysec/sessions")
        .join(format!("{name}.json"))
}
fn load_cookies(name: &str) -> BTreeMap<String, String> {
    std::fs::read_to_string(session_path(name))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}
fn save_cookies(name: &str, cookies: &BTreeMap<String, String>) {
    let p = session_path(name);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _ = std::fs::write(&p, serde_json::to_string(cookies).unwrap_or_default());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
}

pub(crate) struct Resp {
    pub(crate) status: u16,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) set_cookies: Vec<String>,
    pub(crate) body: Vec<u8>,
    pub(crate) truncated: bool,
}
fn single_request(ctx: &ToolContext, a: &HttpArgs, url: &str) -> Result<Resp, String> {
    let scope = ctx
        .scope
        .as_ref()
        .ok_or("network tools require a scope file")?;
    if !scope.verdict(url).allowed() {
        return Err(format!("url out of scope or excluded: {url}"));
    }
    let p = parse_url(url).ok_or("invalid url")?;
    let addrs: Vec<_> = (p.host.as_str(), p.port)
        .to_socket_addrs()
        .map_err(|e| e.to_string())?
        .collect();
    if addrs.is_empty() {
        return Err("dns: no addresses".into());
    }
    // DNS rebinding guard: non-loopback scope host must not resolve to private/loopback unless host itself is IP in scope.
    let host_is_ip = p.host.parse::<std::net::IpAddr>().is_ok();
    if !host_is_ip
        && p.host != "localhost"
        && addrs.iter().any(|a| {
            a.ip().is_loopback() || matches!(a.ip(),std::net::IpAddr::V4(v) if v.is_private())
        })
    {
        return Err("dns rebinding guard: hostname resolves to private/loopback".into());
    }
    let timeout = Duration::from_millis(a.timeout_ms.unwrap_or(10_000).clamp(100, 30_000));
    let tcp = TcpStream::connect_timeout(&addrs[0], timeout).map_err(|e| e.to_string())?;
    tcp.set_read_timeout(Some(timeout)).ok();
    tcp.set_write_timeout(Some(timeout)).ok();
    let mut body_bytes: Vec<u8> = Vec::new();
    let mut content_type: Option<String> = None;
    if let Some(f) = &a.form {
        body_bytes = f
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes();
        content_type = Some("application/x-www-form-urlencoded".into());
    } else if let Some(j) = &a.json {
        body_bytes = serde_json::to_vec(j).unwrap_or_default();
        content_type = Some("application/json".into());
    } else if let Some(b) = &a.body {
        body_bytes = b.clone().into_bytes();
    }
    // Scope Setup Phase A (SS-6): required research headers are
    // injected here, after the per-hop scope verdict above, so a
    // redirect out of scope never carries them. Model headers
    // colliding by name are dropped; the required value wins.
    let required = ctx.effective_required_headers();
    let required_ua = required
        .iter()
        .any(|h| h.name.eq_ignore_ascii_case("user-agent"));
    let mut req = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\n{}Accept-Encoding: identity\r\nConnection: close\r\n",
        a.method,
        p.path,
        p.host,
        if required_ua {
            ""
        } else {
            "User-Agent: rustysec/0.1.0\r\n"
        }
    );
    if let Some(s) = &a.session {
        let c = load_cookies(s);
        if !c.is_empty() {
            req += &format!(
                "Cookie: {}\r\n",
                c.iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("; ")
            );
        }
    }
    for (k, v) in &a.headers {
        if k.eq_ignore_ascii_case("cookie")
            || crate::required_headers::is_required_name(&required, k)
        {
            continue;
        }
        req += &format!("{k}: {v}\r\n");
    }
    for h in &required {
        req += &format!("{}: {}\r\n", h.name, h.value);
    }
    if !body_bytes.is_empty() || matches!(a.method.as_str(), "POST" | "PUT" | "PATCH") {
        req += &format!("Content-Length: {}\r\n", body_bytes.len());
        if let Some(ct) = content_type {
            req += &format!("Content-Type: {ct}\r\n");
        }
    }
    req += "\r\n";
    let cap = a.max_response_bytes.unwrap_or(65_536).clamp(256, 262_144);
    let raw = if p.scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        roots.add_parsable_certificates(webpki_roots());
        let config = rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name =
            rustls::pki_types::ServerName::try_from(p.host.clone()).map_err(|e| e.to_string())?;
        let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), name)
            .map_err(|e| e.to_string())?;
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&body_bytes).map_err(|e| e.to_string())?;
        read_capped(&mut stream, cap + 65_536)?
    } else {
        let mut stream = tcp;
        stream
            .write_all(req.as_bytes())
            .map_err(|e| e.to_string())?;
        stream.write_all(&body_bytes).map_err(|e| e.to_string())?;
        read_capped(&mut stream, cap + 65_536)?
    };
    parse_response(raw, cap)
}
fn webpki_roots() -> Vec<rustls::pki_types::CertificateDer<'static>> {
    rustls_native_certs::load_native_certs().certs
}
fn read_capped(r: &mut dyn Read, cap: usize) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = r.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > cap {
            break;
        }
    }
    Ok(buf)
}
fn parse_response(raw: Vec<u8>, cap: usize) -> Result<Resp, String> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .ok_or("malformed status")?;
    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if k == "set-cookie" {
                set_cookies.push(v)
            } else {
                headers.insert(k, v);
            }
        }
    }
    let mut body = raw[split + 4..].to_vec();
    if headers
        .get("transfer-encoding")
        .map(|v| v.contains("chunked"))
        .unwrap_or(false)
    {
        body = decode_chunked(&body);
    }
    let truncated = body.len() > cap;
    body.truncate(cap);
    Ok(Resp {
        status,
        headers,
        set_cookies,
        body,
        truncated,
    })
}
fn decode_chunked(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(
            String::from_utf8_lossy(&rest[..pos])
                .trim()
                .split(';')
                .next()
                .unwrap_or("0"),
            16,
        )
        .unwrap_or(0);
        if size == 0 {
            break;
        }
        let start = pos + 2;
        let end = (start + size).min(rest.len());
        out.extend_from_slice(&rest[start..end]);
        if end + 2 > rest.len() {
            break;
        }
        rest = &rest[end + 2..];
    }
    out
}

pub(crate) fn do_http(ctx: &ToolContext, a: &HttpArgs) -> Result<(Resp, String, usize), String> {
    let mut url = a.url.clone();
    let mut hops = 0usize;
    loop {
        let resp = single_request(ctx, a, &url)?;
        if let Some(s) = &a.session
            && !resp.set_cookies.is_empty()
        {
            let mut c = load_cookies(s);
            for sc in &resp.set_cookies {
                if let Some((k, v)) = sc.split(';').next().and_then(|p| p.split_once('=')) {
                    c.insert(k.trim().into(), v.trim().into());
                }
            }
            save_cookies(s, &c);
        }
        if a.follow_redirects
            && matches!(resp.status, 301 | 302 | 303 | 307 | 308)
            && hops < 5
            && let Some(loc) = resp.headers.get("location")
        {
            let base = parse_url(&url).ok_or("bad url")?;
            let next = resolve_redirect(&base, loc).ok_or("unsupported redirect")?;
            url = next;
            hops += 1;
            continue;
        }
        return Ok((resp, url, hops));
    }
}
fn execute_http(ctx: &ToolContext, a: &HttpArgs) -> ToolOutcome {
    match do_http(ctx, a) {
        Ok((r, final_url, hops)) => {
            let required = ctx.effective_required_headers();
            let text =
                crate::required_headers::scrub_values(&String::from_utf8_lossy(&r.body), &required);
            let preview =
                rustysec_core::redact::truncate(&rustysec_core::redact::redact(&text), 2000);
            let overridden: Vec<String> = a
                .headers
                .keys()
                .filter(|k| crate::required_headers::is_required_name(&required, k))
                .cloned()
                .collect();
            let data = json!({"status":r.status,"final_url":final_url,"redirect_hops":hops,"headers":r.headers.iter().filter(|(k,_)|matches!(k.as_str(),"content-type"|"location"|"server"|"x-powered-by")).collect::<BTreeMap<_,_>>(),"body_len":r.body.len(),"body_sha256":crate::sha256_hex(&r.body),"truncated":r.truncated,"body_preview":preview,"flag_pattern_present":text.contains("FLAG{"),"required_header_names":crate::required_headers::names(&required),"overridden_header_names":overridden});
            ToolOutcome::ok(
                format!("HTTP {} {} ({} bytes)", r.status, final_url, r.body.len()),
                data,
                Counts {
                    shown: 1,
                    total: 1,
                    ..Default::default()
                },
                r.body,
            )
        }
        Err(e) => ToolOutcome::error(ErrorCode::ToolFailed, e),
    }
}
fn execute_probe(ctx: &ToolContext, a: &ProbeArgs) -> ToolOutcome {
    let mut rows = Vec::new();
    let mut baseline: Option<(u16, usize, String)> = None;
    let mut raw_all = Vec::new();
    for (i, payload) in a.payloads.iter().enumerate() {
        let enc = url_encode(payload);
        let http = HttpArgs {
            method: a.method.clone(),
            url: a.url_template.replace("{PAYLOAD}", &enc),
            headers: BTreeMap::new(),
            body: a
                .body_template
                .as_ref()
                .map(|b| b.replace("{PAYLOAD}", payload)),
            form: None,
            json: None,
            session: a.session.clone(),
            follow_redirects: false,
            timeout_ms: Some(10_000),
            max_response_bytes: Some(65_536),
        };
        match do_http(ctx, &http) {
            Ok((r, _, _)) => {
                let hash = crate::sha256_hex(&r.body);
                let text = String::from_utf8_lossy(&r.body);
                let marker = a.marker.as_ref().map(|m| text.contains(m.as_str()));
                let diff = baseline
                    .as_ref()
                    .map(|(s, l, h)| *s != r.status || *l != r.body.len() || *h != hash)
                    .unwrap_or(false);
                if i == 0 {
                    baseline = Some((r.status, r.body.len(), hash.clone()));
                }
                raw_all.extend_from_slice(&r.body);
                rows.push(json!({"i":i,"payload":payload,"status":r.status,"len":r.body.len(),"sha256":&hash[..16],"diff_vs_first":diff,"marker":marker,"flag_pattern_present":text.contains("FLAG{")}));
            }
            Err(e) => rows.push(json!({"i":i,"payload":payload,"error":e})),
        }
    }
    let diffs = rows
        .iter()
        .filter(|r| r["diff_vs_first"] == json!(true))
        .count();
    ToolOutcome::ok(
        format!("probe_set {} requests, {} diff vs first", rows.len(), diffs),
        json!({"rows":rows,"diff_count":diffs}),
        Counts {
            shown: rows.len() as u64,
            total: rows.len() as u64,
            ..Default::default()
        },
        raw_all,
    )
}
fn execute_login(ctx: &ToolContext, a: &LoginArgs) -> ToolOutcome {
    let (Ok(user), Ok(pass)) = (
        std::env::var(&a.username_env),
        std::env::var(&a.password_env),
    ) else {
        return ToolOutcome::error(
            ErrorCode::Validation,
            format!(
                "env vars {} / {} not set by operator",
                a.username_env, a.password_env
            ),
        );
    };
    let mut form = a.extra_form.clone();
    form.insert(a.username_field.clone(), user);
    form.insert(a.password_field.clone(), pass);
    let http = HttpArgs {
        method: "POST".into(),
        url: a.url.clone(),
        headers: BTreeMap::new(),
        body: None,
        form: Some(form),
        json: None,
        session: Some(a.session.clone()),
        follow_redirects: true,
        timeout_ms: Some(10_000),
        max_response_bytes: Some(65_536),
    };
    match do_http(ctx, &http) {
        Ok((r, final_url, _)) => {
            let cookies = load_cookies(&a.session);
            ToolOutcome::ok(
                format!(
                    "login POST {} -> {} session {} cookies {}",
                    a.url,
                    r.status,
                    a.session,
                    cookies.len()
                ),
                json!({"status":r.status,"final_url":final_url,"session":a.session,"cookie_count":cookies.len()}),
                Counts {
                    shown: 1,
                    total: 1,
                    ..Default::default()
                },
                Vec::new(),
            )
        }
        Err(e) => ToolOutcome::error(ErrorCode::ToolFailed, e),
    }
}
pub fn register(registry: &mut crate::Registry) {
    registry.register(Box::new(HttpRequest));
    registry.register(Box::new(HttpProbeSet));
    registry.register(Box::new(AuthLogin));
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parse_and_redirect() {
        let p = parse_url("http://127.0.0.1:8080/a?b=1").unwrap();
        assert_eq!(p.port, 8080);
        assert_eq!(
            resolve_redirect(&p, "/x").unwrap(),
            "http://127.0.0.1:8080/x"
        );
    }
    #[test]
    fn chunked() {
        assert_eq!(decode_chunked(b"4\r\nWiki\r\n0\r\n\r\n"), b"Wiki");
    }
    #[test]
    fn risk() {
        assert_eq!(risk_for("GET"), RiskClass::NetworkActive);
        assert_eq!(risk_for("POST"), RiskClass::Intrusive);
    }
    #[test]
    fn probe_set_validation_errors_carry_recovery_shape() {
        // payloads as a single string (common model slip), missing
        // {PAYLOAD}, and a lowercase/unknown method each fail with
        // the exact retry shape; none is silently coerced.
        for bad in [
            json!({"method":"GET","url_template":"http://127.0.0.1:8080/?q={PAYLOAD}","payloads":"one"}),
            json!({"method":"GET","url_template":"http://127.0.0.1:8080/","payloads":["one"]}),
            json!({"method":"get","url_template":"http://127.0.0.1:8080/?q={PAYLOAD}","payloads":["one"]}),
            json!({"method":"GET","url_template":"http://127.0.0.1:8080/?q={PAYLOAD}","payloads":[]}),
        ] {
            let err = HttpProbeSet.prepare(&bad).err().unwrap();
            assert_eq!(err.code, ErrorCode::Validation);
            assert!(
                err.message
                    .contains("\"payloads\":[\"baseline\",\"probe\"]"),
                "{}",
                err.message
            );
            assert!(err.message.contains("{PAYLOAD}"), "{}", err.message);
        }
        // The documented shape still prepares.
        assert!(
            HttpProbeSet
                .prepare(&json!({"method":"GET","url_template":"http://127.0.0.1:8080/?q={PAYLOAD}","payloads":["baseline","probe"]}))
                .is_ok()
        );
    }
}

#[cfg(test)]
mod live_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    #[test]
    fn http_roundtrip_and_scope() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut b = [0u8; 4096];
                    let _ = s.read(&mut b);
                    let body = "hello FLAG{test}";
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: sid=abc; Path=/\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                }
            }
        });
        let scope = crate::scope::NetworkScope::parse(&format!("allowlist=[\"127.0.0.1:{port}\"]"))
            .unwrap();
        let ctx = ToolContext {
            roots: vec![],
            timeout: Duration::from_secs(5),
            capture_cap_bytes: 65536,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            session_id: "t".into(),
            evidence: None,
            scope: Some(scope),
            required_headers: vec![],
        };
        let a = HttpArgs {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/"),
            headers: BTreeMap::new(),
            body: None,
            form: None,
            json: None,
            session: None,
            follow_redirects: true,
            timeout_ms: Some(5000),
            max_response_bytes: None,
        };
        let out = execute_http(&ctx, &a);
        assert_eq!(out.data["status"], 200);
        assert_eq!(out.data["flag_pattern_present"], true);
        let mut bad = a.clone();
        bad.url = "http://127.0.0.1:9/".into();
        let out = execute_http(&ctx, &bad);
        assert_eq!(out.status, crate::Status::Error);
    }

    #[test]
    fn required_headers_injected_and_model_cannot_override() {
        // SS-6/RH-1/RH-3: scope [program] header + UA reach the
        // server exactly; a model attempt to set the same header
        // (or UA) loses; the value never appears in the outcome.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = std::sync::mpsc::channel::<String>();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut b = [0u8; 8192];
                    let n = s.read(&mut b).unwrap_or(0);
                    let _ = tx.send(String::from_utf8_lossy(&b[..n]).to_string());
                    // Echo the header back: outcome must scrub it.
                    let body = "echo researcher-97";
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                }
            }
        });
        let scope = crate::scope::NetworkScope::parse(&format!(
            "allowlist=[\"127.0.0.1:{port}\"]\n[program]\nrequired_user_agent=\"researcher-agent\"\n[[program.required_headers]]\nname=\"X-HackerOne-Research\"\nvalue=\"researcher-97\"\n"
        ))
        .unwrap();
        let ctx = ToolContext {
            roots: vec![],
            timeout: Duration::from_secs(5),
            capture_cap_bytes: 65536,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            session_id: "t".into(),
            evidence: None,
            scope: Some(scope),
            required_headers: vec![],
        };
        let mut headers = BTreeMap::new();
        headers.insert("X-HackerOne-Research".to_string(), "attacker".to_string());
        headers.insert("User-Agent".to_string(), "attacker-ua".to_string());
        let a = HttpArgs {
            method: "GET".into(),
            url: format!("http://127.0.0.1:{port}/"),
            headers,
            body: None,
            form: None,
            json: None,
            session: None,
            follow_redirects: false,
            timeout_ms: Some(5000),
            max_response_bytes: None,
        };
        let out = execute_http(&ctx, &a);
        assert_eq!(out.data["status"], 200);
        let request = rx.recv().unwrap();
        assert!(
            request.contains("X-HackerOne-Research: researcher-97"),
            "{request}"
        );
        assert!(
            request.contains("User-Agent: researcher-agent"),
            "{request}"
        );
        assert!(!request.contains("attacker"), "{request}");
        assert_eq!(
            out.data["overridden_header_names"],
            json!(["User-Agent", "X-HackerOne-Research"])
        );
        assert!(
            !out.data.to_string().contains("researcher-97"),
            "value leaked into outcome data: {}",
            out.data
        );
        // http_probe_set carries it too.
        let probe = ProbeArgs {
            method: "GET".into(),
            url_template: format!("http://127.0.0.1:{port}/?q={{PAYLOAD}}"),
            body_template: None,
            payloads: vec!["one".into()],
            session: None,
            marker: None,
        };
        let out = execute_probe(&ctx, &probe);
        assert_eq!(out.data["rows"][0]["status"], 200);
        let request = rx.recv().unwrap();
        assert!(
            request.contains("X-HackerOne-Research: researcher-97"),
            "{request}"
        );
    }
}
