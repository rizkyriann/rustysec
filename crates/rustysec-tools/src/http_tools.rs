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
fn auth_path(name: &str) -> PathBuf {
    session_path(name).with_extension("auth.json")
}
fn load_authorization(name: &str) -> Option<String> {
    std::fs::read_to_string(auth_path(name))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .and_then(|v| {
            v.get("authorization")
                .and_then(|x| x.as_str())
                .map(String::from)
        })
}
fn save_authorization(name: &str, value: &str) {
    let p = auth_path(name);
    if let Some(d) = p.parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let _ = std::fs::write(&p, json!({"authorization":value}).to_string());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600));
    }
}
fn capture_authorization(name: &str, resp: &Resp) {
    if let Some(v) = resp.headers.get("authorization")
        && !v.trim().is_empty()
    {
        save_authorization(name, v.trim());
        return;
    }
    let Ok(v) = serde_json::from_slice::<Value>(&resp.body) else {
        return;
    };
    fn find(v: &Value) -> Option<String> {
        match v {
            Value::Object(m) => {
                for k in ["access_token", "auth_token", "id_token", "token"] {
                    if let Some(t) = m.get(k).and_then(|x| x.as_str())
                        && t.len() >= 8
                    {
                        return Some(t.to_string());
                    }
                }
                m.values().find_map(find)
            }
            Value::Array(a) => a.iter().find_map(find),
            _ => None,
        }
    }
    if let Some(t) = find(&v) {
        let value = if t.to_ascii_lowercase().starts_with("bearer ") {
            t
        } else {
            format!("Bearer {t}")
        };
        save_authorization(name, &value);
    }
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
    if let Some(s) = &a.session
        && !a
            .headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("authorization"))
        && let Some(auth) = load_authorization(s)
    {
        req += &format!("Authorization: {auth}\r\n");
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
    let mut owned = a.clone();
    let a = &mut owned;
    let mut url = a.url.clone();
    let mut hops = 0usize;
    loop {
        let resp = single_request(ctx, a, &url)?;
        if let Some(s) = &a.session {
            capture_authorization(s, &resp);
        }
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
            let next = resolve_redirect(&base, loc)
                .or_else(|| absolutize(&url, loc))
                .ok_or("unsupported redirect")?;
            if resp.status == 303 || (matches!(resp.status, 301 | 302) && a.method == "POST") {
                a.method = "GET".into();
                a.body = None;
                a.form = None;
                a.json = None;
            }
            url = next;
            hops += 1;
            continue;
        }
        return Ok((resp, url, hops));
    }
}

/// Deterministic attack-surface digest for compact envelopes. The
/// model otherwise sees only the first body bytes and repeatedly
/// re-reads evidence hunting for forms/links/parameters that Rust
/// can extract exactly, generically, and without another LLM call.
pub(crate) fn surface_digest(text: &str, final_url: &str) -> Value {
    let lower = text.to_ascii_lowercase();
    let attr = |tag: &str, name: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = lower.as_str();
        let needle = format!("<{tag}");
        while let Some(i) = rest.find(&needle) {
            let seg = &rest[i..rest[i..].find('>').map(|j| i + j).unwrap_or(rest.len())];
            for q in ['"', '\''] {
                let pat = format!("{name}={q}");
                if let Some(j) = seg.find(&pat) {
                    let v = &seg[j + pat.len()..];
                    if let Some(k) = v.find(q) {
                        let val = v[..k].trim().to_string();
                        if !val.is_empty() && val.len() <= 240 && !out.contains(&val) {
                            out.push(val);
                        }
                    }
                }
            }
            rest = &rest[i + needle.len()..];
            if out.len() >= 24 {
                break;
            }
        }
        out
    };
    let mut links = attr("a", "href");
    links.extend(attr("form", "action"));
    links.sort();
    links.dedup();
    links.truncate(24);
    let mut forms = Vec::new();
    let mut rest = lower.as_str();
    while let Some(i) = rest.find("<form") {
        let seg_end = rest[i..]
            .find("</form>")
            .map(|j| i + j)
            .unwrap_or(rest.len().min(i + 4000));
        let seg = &rest[i..seg_end];
        let get = |name: &str| -> Option<String> {
            for q in ['"', '\''] {
                let pat = format!("{name}={q}");
                if let Some(j) = seg.find(&pat) {
                    let v = &seg[j + pat.len()..];
                    if let Some(k) = v.find(q) {
                        return Some(v[..k].to_string());
                    }
                }
            }
            None
        };
        let mut fields = Vec::new();
        let mut frest = seg;
        while let Some(j) = frest.find("<input") {
            let input = &frest[j..frest[j..].find('>').map(|k| j + k).unwrap_or(frest.len())];
            for q in ['"', '\''] {
                if let Some(k) = input.find(&format!("name={q}")) {
                    let v = &input[k + 6..];
                    if let Some(e) = v.find(q) {
                        let val = v[..e].to_string();
                        if !val.is_empty() && !fields.contains(&val) {
                            fields.push(val);
                        }
                    }
                }
            }
            frest = &frest[j + 6..];
            if fields.len() >= 16 {
                break;
            }
        }
        forms.push(json!({"action":get("action").unwrap_or_default(),
            "method":get("method").unwrap_or_else(||"get".into()),
            "enctype":get("enctype").unwrap_or_default(),"fields":fields}));
        rest = &rest[seg_end..];
        if forms.len() >= 8 {
            break;
        }
    }
    // Routes quoted in JS/JSON/OpenAPI (SPA/API surfaces have no anchors).
    for q in ['"', '\''] {
        let mut rest = text;
        while let Some(i) = rest.find(&format!("{q}/")) {
            let seg = &rest[i + 2..];
            if let Some(j) = seg.find(q) {
                let route = format!("/{}", &seg[..j]);
                if route.len() <= 160
                    && !route.contains(' ')
                    && !route.starts_with("//")
                    && !links.contains(&route)
                {
                    links.push(route);
                }
            }
            rest = &rest[i + 2..];
            if links.len() >= 40 {
                break;
            }
        }
    }
    links.truncate(40);
    let mut params = Vec::new();
    for link in links.iter().chain(std::iter::once(&final_url.to_string())) {
        if let Some((_, q)) = link.split_once('?') {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let item = json!({"name":k,"value":v.chars().take(40).collect::<String>()});
                    if !params.contains(&item) {
                        params.push(item);
                    }
                }
            }
        }
    }
    params.truncate(24);
    let mut signals = Vec::new();
    for (label, needles) in [
        (
            "upload",
            &["type=\"file\"", "multipart/form-data", "upload"][..],
        ),
        (
            "auth",
            &["type=\"password\"", "login", "register", "sign up"][..],
        ),
        (
            "object-id",
            &[
                "id=",
                "/users/",
                "/user/",
                "/orders/",
                "/documents/",
                "user_id",
                "account_id",
            ][..],
        ),
        (
            "file-param",
            &["file=", "page=", "path=", "download", "include"][..],
        ),
        ("search-query", &["search", "query", "q="][..]),
        ("api", &["/api/", "openapi", "swagger", "graphql"][..]),
        ("jwt", &["bearer ", "eyj"][..]),
    ] {
        if needles.iter().any(|n| lower.contains(n)) {
            signals.push(label);
        }
    }
    json!({"links":links,"forms":forms,"params":params,"signals":signals,
        "scripts":attr("script","src")})
}
fn interesting_preview(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    for needle in [
        "flag{", "root:", "error", "warning", "upload", "success", "denied", "invalid",
    ] {
        if let Some(i) = lower.find(needle) {
            let start = i.saturating_sub(80);
            let end = (i + 240).min(text.len());
            let mut a = start;
            while a > 0 && !text.is_char_boundary(a) {
                a -= 1;
            }
            let mut b = end;
            while b < text.len() && !text.is_char_boundary(b) {
                b += 1;
            }
            return rustysec_core::redact::truncate(
                &rustysec_core::redact::redact(&text[a..b]),
                320,
            );
        }
    }
    rustysec_core::redact::truncate(&rustysec_core::redact::redact(text), 320)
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
            let data = json!({"status":r.status,"final_url":final_url,"redirect_hops":hops,"headers":r.headers.iter().filter(|(k,_)|matches!(k.as_str(),"content-type"|"location"|"server"|"x-powered-by")).collect::<BTreeMap<_,_>>(),"body_len":r.body.len(),"body_sha256":crate::sha256_hex(&r.body),"truncated":r.truncated,"body_preview":preview,"surface":surface_digest(&text,&final_url),"flag_pattern_present":text.contains("FLAG{"),"required_header_names":crate::required_headers::names(&required),"overridden_header_names":overridden});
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
        let mut headers = BTreeMap::new();
        if a.body_template.as_deref().is_some_and(|b| b.contains('=')) {
            headers.insert(
                "Content-Type".into(),
                "application/x-www-form-urlencoded".into(),
            );
        }
        let http = HttpArgs {
            method: a.method.clone(),
            url: a.url_template.replace("{PAYLOAD}", &enc),
            headers,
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
                let flag = text.contains("FLAG{");
                let preview = if diff || marker == Some(true) || flag {
                    interesting_preview(&text)
                } else {
                    String::new()
                };
                rows.push(json!({"i":i,"payload":payload,"status":r.status,"len":r.body.len(),"sha256":&hash[..16],"diff_vs_first":diff,"marker":marker,"flag_pattern_present":flag,"preview":preview}));
            }
            Err(e) => rows.push(json!({"i":i,"payload":payload,"error":e})),
        }
    }
    let diffs = rows
        .iter()
        .filter(|r| r["diff_vs_first"] == json!(true))
        .count();
    ToolOutcome::ok(
        format!(
            "probe_set {} requests, {} diff vs first; verdict={}",
            rows.len(),
            diffs,
            if diffs > 0 {
                "differential-response: inspect differing row previews and deepen one variable"
            } else {
                "no-differential: rotate hypothesis or change endpoint/parameter"
            }
        ),
        json!({"rows":rows,"diff_count":diffs,"verdict":if diffs>0{"differential"}else{"no-differential"},
            "next_action":if diffs>0{"deepen differing payload one variable; fetch proof"}else{"rotate hypothesis/endpoint"}}),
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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct SiteMapArgs {
    url: String,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    max_pages: Option<usize>,
}
pub struct SiteMap;
impl Tool for SiteMap {
    fn spec(&self) -> ToolSpec {
        spec(
            "site_map",
            "Deterministic same-origin crawl: links/forms/params/signals/auth-wall in one call.",
            json!({"type":"object","properties":{"url":{"type":"string"},"session":{"type":"string"},"max_pages":{"type":"integer","minimum":1,"maximum":40}},"required":["url"],"additionalProperties":false}),
            RiskClass::NetworkActive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: SiteMapArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        validate_session(&a.session)?;
        Ok(prepared(
            "site_map",
            RiskClass::NetworkActive,
            a.url.clone(),
            json!({"url":a.url,"session":a.session,"max_pages":a.max_pages}),
            Box::new(move |ctx, _| execute_site_map(ctx, &a)),
        ))
    }
}
fn origin(u: &str) -> Option<String> {
    let p = parse_url(u)?;
    Some(format!("{}://{}:{}", p.scheme, p.host, p.port))
}
fn absolutize(base: &str, link: &str) -> Option<String> {
    let link = link.trim();
    if link.is_empty()
        || link.starts_with('#')
        || link.starts_with("mailto:")
        || link.starts_with("javascript:")
    {
        return None;
    }
    if link.starts_with("http://") || link.starts_with("https://") {
        return Some(link.split('#').next().unwrap_or(link).into());
    }
    let p = parse_url(base)?;
    if let Some(path) = link.strip_prefix('/') {
        return Some(format!(
            "{}://{}:{}/{}",
            p.scheme,
            p.host,
            p.port,
            path.split('#').next().unwrap_or(path)
        ));
    }
    let dir = p.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Some(format!(
        "{}://{}:{}{}/{}",
        p.scheme,
        p.host,
        p.port,
        dir,
        link.split('#').next().unwrap_or(link)
    ))
}
fn execute_site_map(ctx: &ToolContext, a: &SiteMapArgs) -> ToolOutcome {
    let max = a.max_pages.unwrap_or(24).clamp(1, 40);
    let root_origin = origin(&a.url).unwrap_or_default();
    let mut queue = vec![a.url.clone()];
    let mut seen = std::collections::HashSet::new();
    let mut pages = Vec::new();
    let mut raw = Vec::new();
    let mut all_forms = Vec::new();
    let mut all_signals = std::collections::HashSet::new();
    let mut probed_api_docs = false;
    while let Some(url) = queue.first().cloned() {
        queue.remove(0);
        if !seen.insert(url.clone()) || pages.len() >= max {
            continue;
        }
        let h = HttpArgs {
            method: "GET".into(),
            url: url.clone(),
            headers: BTreeMap::new(),
            body: None,
            form: None,
            json: None,
            session: a.session.clone(),
            follow_redirects: true,
            timeout_ms: Some(10_000),
            max_response_bytes: Some(131_072),
        };
        match do_http(ctx, &h) {
            Ok((r, final_url, _)) => {
                let text = String::from_utf8_lossy(&r.body).to_string();
                let surface = surface_digest(&text, &final_url);
                if let Some(forms) = surface["forms"].as_array() {
                    for f in forms {
                        let mut f = f.clone();
                        f["page"] = json!(final_url);
                        if !all_forms.contains(&f) {
                            all_forms.push(f);
                        }
                    }
                }
                if let Some(sigs) = surface["signals"].as_array() {
                    for x in sigs {
                        if let Some(x) = x.as_str() {
                            all_signals.insert(x.to_string());
                        }
                    }
                }
                if let Some(links) = surface["links"].as_array() {
                    for l in links {
                        if let Some(abs) = l.as_str().and_then(|l| absolutize(&final_url, l))
                            && origin(&abs).as_deref() == Some(root_origin.as_str())
                            && !seen.contains(&abs)
                            && !queue.contains(&abs)
                            && !abs.rsplit('.').next().is_some_and(|e| {
                                [
                                    "png", "jpg", "jpeg", "gif", "css", "ico", "woff", "woff2",
                                    "svg",
                                ]
                                .contains(&e.split('?').next().unwrap_or(e))
                            })
                        {
                            queue.push(abs);
                        }
                    }
                }
                let title = text
                    .to_ascii_lowercase()
                    .split("<title>")
                    .nth(1)
                    .and_then(|t| t.split("</title>").next())
                    .unwrap_or("")
                    .trim()
                    .chars()
                    .take(120)
                    .collect::<String>();
                pages.push(json!({"url":final_url,"status":r.status,"len":r.body.len(),"title":title,
                    "surface":surface,"cookie_names":r.set_cookies.iter().filter_map(|c|c.split('=').next()).collect::<Vec<_>>()}));
                raw.extend_from_slice(&r.body);
            }
            Err(e) => pages.push(json!({"url":url,"error":e})),
        }
        if queue.is_empty() && !probed_api_docs && pages.len() < max {
            probed_api_docs = true;
            if all_signals.contains("api") || all_signals.contains("auth") || pages.len() <= 2 {
                for path in [
                    "/openapi.json",
                    "/swagger.json",
                    "/api/openapi.json",
                    "/api/docs",
                ] {
                    if let Some(abs) = absolutize(&a.url, path)
                        && !seen.contains(&abs)
                    {
                        queue.push(abs);
                    }
                }
            }
        }
    }
    let auth_wall = all_signals.contains("auth");
    ToolOutcome::ok(
        format!(
            "site_map {} pages forms={} signals={} auth_wall={}; next={}",
            pages.len(),
            all_forms.len(),
            all_signals.iter().cloned().collect::<Vec<_>>().join(","),
            auth_wall,
            if auth_wall {
                "auth_register own lab account, then map authenticated surface"
            } else {
                "pick strongest signal helper"
            }
        ),
        json!({"pages":pages,"forms":all_forms,"signals":all_signals,"auth_wall":auth_wall,
            "next_action":if auth_wall{"auth_register own account then site_map with session"}else{"pick strongest signal helper"}}),
        Counts {
            shown: pages.len() as u64,
            total: pages.len() as u64,
            ..Default::default()
        },
        raw,
    )
}

#[derive(Debug, Clone)]
struct ParsedField {
    name: String,
    kind: String,
    value: String,
}
#[derive(Debug, Clone)]
struct ParsedForm {
    action: String,
    method: String,
    enctype: String,
    fields: Vec<ParsedField>,
}
fn parse_forms(text: &str) -> Vec<ParsedForm> {
    fn attr(s: &str, name: &str) -> String {
        for q in ['"', '\''] {
            let pat = format!("{name}={q}");
            if let Some(j) = s.find(&pat) {
                let v = &s[j + pat.len()..];
                if let Some(k) = v.find(q) {
                    return v[..k].into();
                }
            }
        }
        String::new()
    }
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut offset = 0usize;
    while let Some(rel) = lower[offset..].find("<form") {
        let i = offset + rel;
        let end = lower[i..]
            .find("</form>")
            .map(|j| i + j)
            .unwrap_or(lower.len());
        let seg = &lower[i..end];
        let oseg = &text[i..end];
        let mut fields = Vec::new();
        let mut foff = 0usize;
        while let Some(rel) = seg[foff..].find("<input") {
            let j = foff + rel;
            let e = seg[j..].find('>').map(|k| j + k).unwrap_or(seg.len());
            let input = &seg[j..e];
            let name = attr(input, "name");
            if !name.is_empty() {
                fields.push(ParsedField {
                    name,
                    kind: attr(input, "type"),
                    value: attr(&oseg[j..e], "value"),
                });
            }
            foff = e;
        }
        out.push(ParsedForm {
            action: attr(seg, "action"),
            method: attr(seg, "method"),
            enctype: attr(seg, "enctype"), // retained for form-shape diagnostics
            fields,
        });
        offset = end;
        if out.len() >= 8 {
            break;
        }
    }
    out
}
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterArgs {
    url: String,
    session: String,
}
pub struct AuthRegister;
impl Tool for AuthRegister {
    fn spec(&self) -> ToolSpec {
        spec(
            "auth_register",
            "Discover register/login form, create own lab account into named session; generated password stored 0600, never returned.",
            json!({"type":"object","properties":{"url":{"type":"string"},"session":{"type":"string"}},"required":["url","session"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let a: RegisterArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        validate_url(&a.url)?;
        validate_session(&Some(a.session.clone()))?;
        Ok(prepared(
            "auth_register",
            RiskClass::Intrusive,
            a.url.clone(),
            json!({"url":a.url,"session":a.session}),
            Box::new(move |ctx, _| execute_register(ctx, &a)),
        ))
    }
}
fn execute_register(ctx: &ToolContext, a: &RegisterArgs) -> ToolOutcome {
    let get = HttpArgs {
        method: "GET".into(),
        url: a.url.clone(),
        headers: BTreeMap::new(),
        body: None,
        form: None,
        json: None,
        session: Some(a.session.clone()),
        follow_redirects: true,
        timeout_ms: Some(10_000),
        max_response_bytes: Some(131_072),
    };
    let (r, final_url, _) = match do_http(ctx, &get) {
        Ok(x) => x,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let text = String::from_utf8_lossy(&r.body).to_string();
    let mut candidates: Vec<(ParsedForm, String)> = parse_forms(&text)
        .into_iter()
        .map(|f| (f, final_url.clone()))
        .collect();
    // Follow register/signup links deterministically; a login/token
    // form alone cannot create the own lab account.
    let surface0 = surface_digest(&text, &final_url);
    if let Some(links) = surface0["links"].as_array() {
        for l in links
            .iter()
            .filter_map(|x| x.as_str())
            .filter(|l| {
                let x = l.to_ascii_lowercase();
                x.contains("register") || x.contains("signup") || x.contains("sign-up")
            })
            .take(3)
        {
            if let Some(abs) = absolutize(&final_url, l) {
                let h = HttpArgs {
                    method: "GET".into(),
                    url: abs,
                    headers: BTreeMap::new(),
                    body: None,
                    form: None,
                    json: None,
                    session: Some(a.session.clone()),
                    follow_redirects: true,
                    timeout_ms: Some(10_000),
                    max_response_bytes: Some(131_072),
                };
                if let Ok((rr, fu, _)) = do_http(ctx, &h) {
                    let tt = String::from_utf8_lossy(&rr.body).to_string();
                    candidates.extend(parse_forms(&tt).into_iter().map(|f| (f, fu.clone())));
                }
            }
        }
    }
    let score = |f: &ParsedForm| -> i64 {
        let action = f.action.to_ascii_lowercase();
        let mut sc = 0;
        if action.contains("register") || action.contains("signup") {
            sc += 10;
        }
        if f.fields.iter().filter(|x| x.kind == "password").count() > 1 {
            sc += 5;
        }
        if f.fields
            .iter()
            .any(|x| x.name.to_ascii_lowercase().contains("confirm"))
        {
            sc += 5;
        }
        if action.contains("login") || action.contains("token") {
            sc -= 3;
        }
        sc
    };
    candidates.sort_by_key(|(f, _)| -score(f));
    let Some((form, form_page)) = candidates
        .into_iter()
        .find(|(f, _)| f.fields.iter().any(|x| x.kind == "password"))
    else {
        return ToolOutcome::error(
            ErrorCode::Validation,
            "no password form discovered at url; site_map first and pass register/login page",
        );
    };
    let seed =
        crate::sha256_hex(format!("{:?}{}", std::time::Instant::now(), a.session).as_bytes());
    let mut username = format!("rsx{}", &seed[..10]);
    let mut password = format!("Rsx!{}9", &seed[10..26]);
    let mut email = format!("{username}@example.test");
    let mut data = BTreeMap::new();
    for f in &form.fields {
        let n = f.name.to_ascii_lowercase();
        let v = if f.kind == "password" || n.contains("pass") {
            password.clone()
        } else if n.contains("email") || f.kind == "email" {
            email.clone()
        } else if n.contains("user") || n.contains("name") || n.contains("login") {
            username.clone()
        } else if f.kind == "hidden" {
            f.value.clone()
        } else if f.kind == "checkbox" {
            "on".into()
        } else if !f.value.is_empty() {
            f.value.clone()
        } else {
            username.clone()
        };
        data.insert(f.name.clone(), v);
    }
    let action = if form.action.is_empty() {
        form_page.clone()
    } else {
        absolutize(&form_page, &form.action).unwrap_or(form_page.clone())
    };
    let post = HttpArgs {
        method: if form.method.eq_ignore_ascii_case("get") {
            "GET".into()
        } else {
            "POST".into()
        },
        url: action.clone(),
        headers: BTreeMap::new(),
        body: None,
        form: Some(data),
        json: None,
        session: Some(a.session.clone()),
        follow_redirects: true,
        timeout_ms: Some(10_000),
        max_response_bytes: Some(131_072),
    };
    match do_http(ctx, &post) {
        Ok((mut r, mut final2, _)) => {
            // Fallbacks when the discovered form is login/token only:
            // (1) JSON register variants with the generated own account;
            // (2) credentials explicitly advertised as demo/test on the
            // page, loopback/lab only. Never guess real credentials.
            if load_cookies(&a.session).is_empty() && load_authorization(&a.session).is_none() {
                let mut attempts: Vec<HttpArgs> = Vec::new();
                for path in [
                    "/register",
                    "/signup",
                    "/api/register",
                    "/api/auth/register",
                ] {
                    if let Some(u) = absolutize(&form_page, path) {
                        attempts.push(HttpArgs { method: "POST".into(), url: u, headers: BTreeMap::new(), body: None, form: None,
                            json: Some(json!({"username":username,"email":email,"password":password,"password_confirm":password,"confirm_password":password})),
                            session: Some(a.session.clone()), follow_redirects: true, timeout_ms: Some(10_000), max_response_bytes: Some(131_072) });
                    }
                }
                // OAuth password-grant shape for /token-style forms.
                let mut grant = BTreeMap::new();
                grant.insert("grant_type".into(), "password".into());
                grant.insert("username".into(), username.clone());
                grant.insert("password".into(), password.clone());
                attempts.push(HttpArgs {
                    method: "POST".into(),
                    url: action.clone(),
                    headers: BTreeMap::new(),
                    body: None,
                    form: Some(grant),
                    json: None,
                    session: Some(a.session.clone()),
                    follow_redirects: true,
                    timeout_ms: Some(10_000),
                    max_response_bytes: Some(131_072),
                });
                let host_loopback = parse_url(&a.url).is_some_and(|u| {
                    u.host == "127.0.0.1" || u.host == "localhost" || u.host == "::1"
                });
                let page_lower = text.to_ascii_lowercase();
                let advertised = if host_loopback && page_lower.contains("demo") {
                    Some(("demo".to_string(), "demo".to_string()))
                } else if host_loopback && page_lower.contains("test account") {
                    Some(("test".to_string(), "test".to_string()))
                } else {
                    None
                };
                if let Some((du, dp)) = advertised {
                    let mut d = BTreeMap::new();
                    for f in &form.fields {
                        let n = f.name.to_ascii_lowercase();
                        d.insert(
                            f.name.clone(),
                            if f.kind == "password" || n.contains("pass") {
                                dp.clone()
                            } else if f.kind == "hidden" {
                                f.value.clone()
                            } else {
                                du.clone()
                            },
                        );
                    }
                    attempts.push(HttpArgs {
                        method: "POST".into(),
                        url: action.clone(),
                        headers: BTreeMap::new(),
                        body: None,
                        form: Some(d),
                        json: None,
                        session: Some(a.session.clone()),
                        follow_redirects: true,
                        timeout_ms: Some(10_000),
                        max_response_bytes: Some(131_072),
                    });
                    // Remember advertised identity only if it works below.
                    username = du;
                    password = dp;
                    email = format!("{username}@example.test");
                }
                for att in attempts {
                    if let Ok((rr, fu, _)) = do_http(ctx, &att) {
                        let ok = !load_cookies(&a.session).is_empty()
                            || load_authorization(&a.session).is_some();
                        r = rr;
                        final2 = fu;
                        if ok {
                            break;
                        }
                    }
                }
            }
            let cookies = load_cookies(&a.session);
            // Persist generated credentials beside session, 0600, for later login.
            let cred_path = session_path(&a.session).with_extension("cred.json");
            let _ = std::fs::write(
                &cred_path,
                json!({"username":username,"email":email,"password":password}).to_string(),
            );
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600));
            }
            let body = String::from_utf8_lossy(&r.body).to_string();
            let surface = surface_digest(&body, &final2);
            let bearer_present = load_authorization(&a.session).is_some();
            let authenticated = (!cookies.is_empty() || bearer_present)
                && !surface["signals"]
                    .as_array()
                    .is_some_and(|s| s.iter().any(|x| x == "auth") && r.status >= 400);
            ToolOutcome::ok(
                format!(
                    "auth_register {} -> {} session {} cookies {} authenticated={}; next=site_map with session",
                    action,
                    r.status,
                    a.session,
                    cookies.len(),
                    authenticated
                ),
                json!({"status":r.status,"final_url":final2,"session":a.session,"username":username,
                    "cookie_count":cookies.len(),"bearer_present":bearer_present,"authenticated":authenticated,"form_enctype":form.enctype,"surface":surface,
                    "next_action":"site_map with session, then strongest signal helper"}),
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

pub fn register(registry: &mut crate::Registry) {
    registry.register(Box::new(HttpRequest));
    registry.register(Box::new(HttpProbeSet));
    registry.register(Box::new(AuthLogin));
    registry.register(Box::new(SiteMap));
    registry.register(Box::new(AuthRegister));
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
    fn surface_and_form_digest() {
        let html = r#"<a href="/users/42?id=42">u</a><form action="/register" method="post">
            <input type="hidden" name="csrf" value="tok"><input name="email" type="email">
            <input name="password" type="password"><input name="avatar" type="file"></form>"#;
        let d = surface_digest(html, "http://127.0.0.1/");
        assert!(
            d["signals"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == "upload")
        );
        assert!(
            d["signals"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x == "object-id")
        );
        assert_eq!(d["forms"][0]["fields"][0], "csrf");
        let forms = parse_forms(html);
        assert_eq!(forms[0].fields[0].value, "tok");
        assert_eq!(forms[0].action, "/register");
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
