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
    if u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(ToolError::validation(
            "url must not contain whitespace or control characters",
        ));
    }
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
            "Typed HTTP request in scope; json accepts an object or stringified JSON object. Example {method:GET,url:http://127.0.0.1:8080/,session:\"a\"}.",
            json!({"type":"object","properties":{"method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},"url":{"type":"string"},"headers":{"type":"object","additionalProperties":{"type":"string"}},"body":{"type":"string"},"form":{"type":"object","additionalProperties":{"type":"string"}},"json":{},"session":{"type":"string"},"follow_redirects":{"type":"boolean","default":true},"timeout_ms":{"type":"integer","minimum":100,"maximum":30000},"max_response_bytes":{"type":"integer","minimum":256,"maximum":262144}},"required":["method","url"],"additionalProperties":false}),
            RiskClass::Intrusive,
        )
    }
    fn prepare(&self, args: &Value) -> Result<PreparedCall, ToolError> {
        let mut a: HttpArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}")))?;
        if !matches!(
            a.method.as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS"
        ) {
            return Err(ToolError::validation(
                "method must be GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS (uppercase)",
            ));
        }
        // Exactly one body encoding: silently preferring form over
        // json (the old behaviour) sent the wrong Content-Type and
        // shape to JSON APIs when a model supplied both.
        let bodies = [a.body.is_some(), a.form.is_some(), a.json.is_some()]
            .iter()
            .filter(|x| **x)
            .count();
        if bodies > 1 {
            return Err(ToolError::validation(
                "supply exactly one of body, form, or json",
            ));
        }
        if let Some(j) = a.json.take() {
            a.json = Some(normalize_json_value(j));
        }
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
    body_template: Option<Value>,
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
            json!({"type":"object","properties":{"method":{"type":"string","enum":["GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS"]},"url_template":{"type":"string"},"body_template":{},"payloads":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":200},"session":{"type":"string"},"marker":{"type":"string"}},"required":["method","url_template","payloads"],"additionalProperties":false}),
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
        let mut a: ProbeArgs = serde_json::from_value(args.clone())
            .map_err(|e| ToolError::validation(format!("invalid arguments: {e}; {SHAPE}")))?;
        // body_template may arrive as a JSON object (the natural
        // shape for a JSON API probe) instead of a string; flatten
        // it deterministically, {PAYLOAD} placeholders included.
        if let Some(bt) = a.body_template.take() {
            let Some(s) = body_template_string(&bt) else {
                return Err(ToolError::validation(format!(
                    "body_template must be a string or JSON object; {SHAPE}"
                )));
            };
            a.body_template = Some(Value::String(s));
        }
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
                .as_ref()
                .and_then(|v| v.as_str())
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
            "Form or JSON login into named session, verified against a protected page; credentials from operator env vars, never model-visible.",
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
        // Fragments are client-side (SPA hash routes); never send.
        path: path.split('#').next().unwrap_or(path).into(),
    })
}
/// scheme://host[:port], omitting the default port so
/// discovered/candidate URLs match the operator's URL shape.
fn authority(p: &Parsed) -> String {
    if (p.scheme == "http" && p.port == 80) || (p.scheme == "https" && p.port == 443) {
        format!("{}://{}", p.scheme, p.host)
    } else {
        format!("{}://{}:{}", p.scheme, p.host, p.port)
    }
}
fn resolve_redirect(base: &Parsed, loc: &str) -> Option<String> {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        Some(loc.into())
    } else if loc.starts_with('/') {
        Some(format!("{}{}", authority(base), loc))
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

/// Unwrap stringified JSON: models routinely pass
/// `json: "{\"email\":...}"` (a JSON string containing an object)
/// where the API expects the object itself. Serializing that
/// verbatim double-encodes it (`"{\"email\"...}"`) and every
/// JSON register/login endpoint rejects it. Only object/array
/// payloads unwrap; a plain JSON string body stays a string.
pub(crate) fn normalize_json_value(mut v: Value) -> Value {
    for _ in 0..3 {
        let Value::String(s) = &v else { break };
        let t = s.trim();
        if t.starts_with('"') {
            // Quoted stringified JSON: "\"{\\"a\\":1}\""
            match serde_json::from_str::<Value>(t) {
                Ok(Value::String(inner)) => {
                    v = Value::String(inner);
                    continue;
                }
                _ => break,
            }
        }
        if !(t.starts_with('{') || t.starts_with('[')) {
            break;
        }
        match serde_json::from_str::<Value>(t) {
            Ok(parsed @ (Value::Object(_) | Value::Array(_))) => v = parsed,
            _ => break,
        }
    }
    v
}
/// Flatten a probe body_template that may be a string, a
/// stringified JSON object, or a JSON object/array value.
pub(crate) fn body_template_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            // Double-stringified template: "\"{\\\"q\\\":...}\""
            let t = s.trim();
            if t.starts_with('"')
                && let Ok(Value::String(inner)) = serde_json::from_str::<Value>(t)
                && (inner.trim().starts_with('{') || inner.trim().starts_with('['))
            {
                return Some(inner);
            }
            Some(s.clone())
        }
        Value::Object(_) | Value::Array(_) => Some(v.to_string()),
        _ => None,
    }
}
/// Content-Type implied by a raw body/template shape.
pub(crate) fn body_content_type(body: &str) -> Option<&'static str> {
    let t = body.trim_start();
    if t.starts_with('{') || t.starts_with('[') {
        Some("application/json")
    } else if t.contains('=') {
        Some("application/x-www-form-urlencoded")
    } else {
        None
    }
}
/// Encode the request body exactly once, with its Content-Type.
/// A raw `body` that is a JSON object/array (or a quoted,
/// stringified one) is sent as that object with
/// `application/json`, never double-encoded and never left
/// without a Content-Type for the API to reject.
fn encode_body(a: &HttpArgs) -> (Vec<u8>, Option<String>) {
    if let Some(f) = &a.form {
        let bytes = f
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&")
            .into_bytes();
        return (bytes, Some("application/x-www-form-urlencoded".into()));
    }
    if let Some(j) = &a.json {
        let bytes = serde_json::to_vec(&normalize_json_value(j.clone())).unwrap_or_default();
        return (bytes, Some("application/json".into()));
    }
    if let Some(b) = &a.body {
        let t = b.trim();
        if (t.starts_with('{') || t.starts_with('['))
            && matches!(
                serde_json::from_str::<Value>(t),
                Ok(Value::Object(_) | Value::Array(_))
            )
        {
            return (b.clone().into_bytes(), Some("application/json".into()));
        }
        if t.starts_with('"')
            && let Ok(Value::String(inner)) = serde_json::from_str::<Value>(t)
            && matches!(
                serde_json::from_str::<Value>(inner.trim()),
                Ok(Value::Object(_) | Value::Array(_))
            )
        {
            return (inner.into_bytes(), Some("application/json".into()));
        }
        return (b.clone().into_bytes(), None);
    }
    (Vec::new(), None)
}

#[cfg(test)]
thread_local! {
    static SESSION_DIR_OVERRIDE: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}
fn session_path(name: &str) -> PathBuf {
    #[cfg(test)]
    if let Some(dir) = SESSION_DIR_OVERRIDE.with(|d| d.borrow().clone()) {
        return dir.join(format!("{name}.json"));
    }
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    PathBuf::from(home)
        .join(".config/rustysec/sessions")
        .join(format!("{name}.json"))
}
/// Drop stored cookie/bearer material for a session. Used before
/// a fresh registration (stale material must not make a failed
/// attempt look authenticated) and after a positively refuted
/// verification (an unauthenticated PHPSESSID is not a session).
fn clear_session(name: &str) {
    let _ = std::fs::remove_file(session_path(name));
    let _ = std::fs::remove_file(auth_path(name));
}
fn session_material(name: &str) -> (usize, bool) {
    (load_cookies(name).len(), load_authorization(name).is_some())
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
/// Extract a bearer token from a response, if one is really
/// there. Strong keys (access_token/auth_token/...) and auth
/// headers always count. A bare `token` key counts only when it
/// looks like a JWT or the request was a POST to an auth-ish
/// endpoint — otherwise an unauthenticated page's CSRF `token`
/// would be stored as a bearer and fake an authenticated
/// session. CSRF/refresh/captcha keys never count.
fn extract_token(resp: &Resp, method: &str, url: &str) -> Option<String> {
    for h in [
        "authorization",
        "x-auth-token",
        "x-access-token",
        "auth-token",
    ] {
        if let Some(v) = resp.headers.get(h) {
            let v = v.trim();
            if v.len() >= 8 && !v.chars().any(|c| c.is_control()) {
                return Some(
                    if v.to_ascii_lowercase().starts_with("bearer ")
                        || v.to_ascii_lowercase().starts_with("basic ")
                    {
                        v.to_string()
                    } else {
                        format!("Bearer {v}")
                    },
                );
            }
        }
    }
    let v = serde_json::from_slice::<Value>(&resp.body).ok()?;
    let path = parse_url(url)
        .map(|p| p.path.to_ascii_lowercase())
        .unwrap_or_default();
    let auth_post = matches!(method, "POST" | "PUT" | "PATCH")
        && [
            "login", "signin", "sign-in", "register", "signup", "sign-up", "auth", "token",
        ]
        .iter()
        .any(|k| path.contains(k));
    fn plausible(t: &str) -> bool {
        t.len() >= 8 && !t.chars().any(|c| c.is_whitespace() || c.is_control())
    }
    fn jwt_like(t: &str) -> bool {
        t.len() >= 20 && t.matches('.').count() == 2
    }
    fn find(v: &Value, strong_only: bool, auth_post: bool) -> Option<String> {
        match v {
            Value::Object(m) => {
                for (k, val) in m {
                    let lk = k.to_ascii_lowercase();
                    if lk.contains("csrf")
                        || lk.contains("xsrf")
                        || lk.contains("refresh")
                        || lk.contains("captcha")
                    {
                        continue;
                    }
                    let strong = matches!(
                        lk.as_str(),
                        "access_token"
                            | "auth_token"
                            | "id_token"
                            | "jwt"
                            | "bearer_token"
                            | "session_token"
                    );
                    let weak = matches!(lk.as_str(), "token" | "authorization");
                    if (strong || (weak && !strong_only))
                        && let Some(t) = val.as_str()
                        && plausible(t)
                        && (strong
                            || auth_post
                            || jwt_like(t)
                            || t.to_ascii_lowercase().starts_with("bearer "))
                    {
                        return Some(t.to_string());
                    }
                }
                m.values().find_map(|x| find(x, strong_only, auth_post))
            }
            Value::Array(a) => a.iter().find_map(|x| find(x, strong_only, auth_post)),
            _ => None,
        }
    }
    // Strong keys anywhere first (e.g. authentication.token is
    // weak-keyed but JWT-shaped; data.access_token is strong).
    let t = find(&v, true, auth_post).or_else(|| find(&v, false, auth_post))?;
    Some(if t.to_ascii_lowercase().starts_with("bearer ") {
        t
    } else {
        format!("Bearer {t}")
    })
}
fn capture_authorization(name: &str, resp: &Resp, method: &str, url: &str) -> bool {
    match extract_token(resp, method, url) {
        Some(value) => {
            save_authorization(name, &value);
            true
        }
        None => false,
    }
}
/// Scrub a captured token (and its bare form) out of text that
/// is about to become model-visible.
fn scrub_token(text: &str, authorization: Option<&str>) -> String {
    let Some(auth) = authorization else {
        return text.to_string();
    };
    let bare = auth
        .strip_prefix("Bearer ")
        .or_else(|| auth.strip_prefix("bearer "))
        .unwrap_or(auth);
    let out = rustysec_core::redact::redact_exact(text, auth);
    rustysec_core::redact::redact_exact(&out, bare)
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
    let (body_bytes, content_type) = encode_body(a);
    // An explicit model Content-Type (e.g. application/vnd.api+json)
    // wins; the engine value is then not appended as a duplicate
    // header, which servers resolve inconsistently.
    let user_content_type = a
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let effective_content_type = user_content_type.clone().or(content_type);
    let json_exchange = effective_content_type
        .as_deref()
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("json"));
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
    if json_exchange
        && !a.headers.keys().any(|k| k.eq_ignore_ascii_case("accept"))
        && !required
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("accept"))
    {
        req += "Accept: application/json\r\n";
    }
    if !body_bytes.is_empty() || matches!(a.method.as_str(), "POST" | "PUT" | "PATCH") {
        req += &format!("Content-Length: {}\r\n", body_bytes.len());
        if user_content_type.is_none()
            && let Some(ct) = effective_content_type
        {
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
    let mut token_captured = false;
    loop {
        let resp = single_request(ctx, a, &url)?;
        // First token in a redirect chain wins: a later hop's
        // page token must not overwrite the login bearer.
        if let Some(s) = &a.session
            && !token_captured
        {
            token_captured = capture_authorization(s, &resp, &a.method, &url);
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
            // A token captured into the session must not also be
            // model-visible in the preview/surface digest.
            let captured = extract_token(&r, &a.method, &final_url)
                .or_else(|| a.session.as_deref().and_then(load_authorization));
            let text = scrub_token(
                &crate::required_headers::scrub_values(
                    &String::from_utf8_lossy(&r.body),
                    &required,
                ),
                captured.as_deref(),
            );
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
        let template = a.body_template.as_ref().and_then(|v| v.as_str());
        if let Some(ct) = template.and_then(body_content_type) {
            headers.insert("Content-Type".into(), ct.into());
        }
        let http = HttpArgs {
            method: a.method.clone(),
            url: a.url_template.replace("{PAYLOAD}", &enc),
            headers,
            body: template.map(|b| b.replace("{PAYLOAD}", payload)),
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
    // Fresh session, same rule as auth_register: stale material
    // must not make a failed login look authenticated. The
    // operator identity is used only as a verification marker
    // and is never returned.
    clear_session(&a.session);
    let identity = Identity {
        email: if user.contains('@') {
            user.clone()
        } else {
            String::new()
        },
        username: user.clone(),
        password: pass.clone(),
    };
    let mut flow = AuthFlow {
        ctx,
        session: a.session.clone(),
        base_url: a.url.clone(),
        links: Vec::new(),
        attempts: Vec::new(),
        posts: 0,
        last_status: 0,
        last_final: a.url.clone(),
        last_body: Vec::new(),
        method: String::new(),
        register_url: String::new(),
        login_url: String::new(),
        account_created: false,
        token_from_auth: false,
        verification: None,
    };
    // Form login first (classic apps): GET the login page so
    // hidden CSRF/user_token and submit fields are preserved,
    // then POST the discovered form. Fall back to the named
    // fields when no password form is present.
    let mut login_target = a.url.clone();
    let mut form = a.extra_form.clone();
    if let Ok((page, final_url, _)) = do_http(
        ctx,
        &http_args("GET", a.url.clone(), Some(a.session.clone())),
    ) {
        let text = String::from_utf8_lossy(&page.body);
        if let Some(discovered) = parse_forms(&text)
            .into_iter()
            .find(|f| f.fields.iter().any(|x| x.kind == "password"))
        {
            let mut filled = fill_form(&discovered, &identity);
            filled.extend(a.extra_form.clone());
            form = filled;
            if !discovered.action.is_empty()
                && let Some(action) = absolutize(&final_url, &discovered.action)
            {
                login_target = action;
            } else {
                login_target = final_url;
            }
        }
    }
    form.insert(a.username_field.clone(), user.clone());
    form.insert(a.password_field.clone(), pass.clone());
    let mut args = http_args("POST", login_target.clone(), Some(a.session.clone()));
    args.form = Some(form);
    if let Some(res) = flow.post("form-login", &login_target, "form", args, &identity)
        && res.successish
    {
        flow.login_url = login_target.clone();
        flow.method = "form-login".into();
        flow.maybe_verify(&login_target, &identity, &res);
    }
    // JSON login fallback for SPA/API endpoints: the named
    // fields as JSON keys first, then email/username shapes.
    if !flow.verified() {
        let mut variants: Vec<(&str, Value)> = vec![(
            "named-fields",
            json!({a.username_field.clone():user, a.password_field.clone():pass}),
        )];
        if a.username_field != "email" {
            variants.push(("email-password", json!({"email":user,"password":pass})));
        }
        if a.username_field != "username" {
            variants.push((
                "username-password",
                json!({"username":user,"password":pass}),
            ));
        }
        variants.dedup_by(|x, y| x.1 == y.1);
        for (schema, payload) in variants {
            let Some(res) = flow.post_json("json-login", &a.url, schema, payload, &identity) else {
                continue;
            };
            if res.successish {
                flow.login_url = a.url.clone();
                flow.method = "json-login".into();
                flow.maybe_verify(&a.url, &identity, &res);
                break;
            }
            if res.html_shell || matches!(res.status, 404 | 405) {
                break; // not a JSON endpoint
            }
        }
    }
    let (authenticated, verification, cookies, bearer, cleared) = flow.finalize(&identity);
    ToolOutcome::ok(
        format!(
            "auth_login {} -> {} session {} cookies {} bearer={} authenticated={} verification={} ({})",
            if flow.method.is_empty() {
                "none"
            } else {
                &flow.method
            },
            flow.last_status,
            a.session,
            cookies,
            bearer,
            authenticated,
            verification.state,
            verification.reason
        ),
        json!({"status":flow.last_status,"final_url":flow.last_final,"session":a.session,
            "cookie_count":cookies,"bearer_present":bearer,"authenticated":authenticated,
            "auth_method":flow.method,"session_cleared":cleared,
            "verification":verification.to_json(),"attempts":flow.attempts}),
        Counts {
            shown: 1,
            total: 1,
            ..Default::default()
        },
        Vec::new(),
    )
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
    Some(authority(&p))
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
            "{}/{}",
            authority(&p),
            path.split('#').next().unwrap_or(path)
        ));
    }
    let dir = p.path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
    Some(format!(
        "{}{}/{}",
        authority(&p),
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
    // Attribute lookup is case-insensitive on the name but the
    // value keeps its original case (field names and actions
    // are case-sensitive on many apps). `lower` is an ASCII-
    // lowercased copy, so byte offsets align with `orig`.
    fn attr(lower: &str, orig: &str, name: &str) -> String {
        for q in ['"', '\''] {
            let pat = format!("{name}={q}");
            if let Some(j) = lower.find(&pat) {
                let start = j + pat.len();
                if let Some(k) = lower[start..].find(q) {
                    return orig[start..start + k].into();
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
        let head_end = seg.find('>').unwrap_or(seg.len());
        let mut fields = Vec::new();
        let mut foff = 0usize;
        loop {
            // Earliest of <input / <select / <textarea.
            let next = ["<input", "<select", "<textarea"]
                .iter()
                .filter_map(|tag| seg[foff..].find(tag).map(|j| (foff + j, *tag)))
                .min_by_key(|(j, _)| *j);
            let Some((j, tag)) = next else { break };
            let close = match tag {
                "<select" => "</select>",
                "<textarea" => "</textarea>",
                _ => ">",
            };
            let e = seg[j..].find(close).map(|k| j + k).unwrap_or(seg.len());
            let head = &seg[j..seg[j..].find('>').map(|k| j + k).unwrap_or(e)];
            let ohead = &oseg[j..head.len() + j];
            let name = attr(head, ohead, "name");
            if !name.is_empty() {
                let (kind, value) = match tag {
                    "<select" => {
                        // First non-empty option value.
                        let mut value = String::new();
                        let mut ooff = j;
                        while let Some(rel) = seg[ooff..e].find("<option") {
                            let oj = ooff + rel;
                            let oe = seg[oj..e].find('>').map(|k| oj + k).unwrap_or(e);
                            let v = attr(&seg[oj..oe], &oseg[oj..oe], "value");
                            if !v.is_empty() {
                                value = v;
                                break;
                            }
                            ooff = oe;
                        }
                        ("select".to_string(), value)
                    }
                    "<textarea" => ("textarea".to_string(), String::new()),
                    _ => (
                        attr(head, ohead, "type").to_ascii_lowercase(),
                        attr(head, ohead, "value"),
                    ),
                };
                fields.push(ParsedField { name, kind, value });
            }
            foff = e.max(j + tag.len());
            if foff >= seg.len() {
                break;
            }
        }
        out.push(ParsedForm {
            action: attr(&seg[..head_end], &oseg[..head_end], "action"),
            method: attr(&seg[..head_end], &oseg[..head_end], "method").to_ascii_lowercase(),
            enctype: attr(&seg[..head_end], &oseg[..head_end], "enctype").to_ascii_lowercase(),
            fields,
        });
        offset = end;
        if out.len() >= 8 {
            break;
        }
    }
    out
}

// ---- Auth discovery / verification (SPA + JSON API + forms) ----
//
// auth_register must work where there is no HTML form at all
// (SPA shell + JSON API), and must never call a session
// authenticated merely because a cookie exists: an
// unauthenticated DVWA login sets PHPSESSID and returns the
// login page with HTTP 200. Authenticated therefore means a
// protected page/API was fetched with the session and proved
// it (identity/logout marker, or unauthenticated access to the
// same page is denied / walled while the session's is not).

#[derive(Debug, Clone)]
struct Identity {
    username: String,
    email: String,
    password: String,
}

#[derive(Debug, Clone)]
struct Verification {
    verified: bool,
    /// "verified" | "refuted" (protected page walled/denied the
    /// session) | "inconclusive" (no candidate proved either way)
    state: &'static str,
    url: String,
    status: u16,
    final_url: String,
    reason: String,
}
impl Verification {
    fn inconclusive(reason: &str) -> Self {
        Self {
            verified: false,
            state: "inconclusive",
            url: String::new(),
            status: 0,
            final_url: String::new(),
            reason: reason.into(),
        }
    }
    fn to_json(&self) -> Value {
        json!({"verified":self.verified,"state":self.state,"url":self.url,
            "status":self.status,"final_url":self.final_url,"reason":self.reason})
    }
}

fn http_args(method: &str, url: String, session: Option<String>) -> HttpArgs {
    HttpArgs {
        method: method.into(),
        url,
        headers: BTreeMap::new(),
        body: None,
        form: None,
        json: None,
        session,
        follow_redirects: true,
        timeout_ms: Some(10_000),
        max_response_bytes: Some(131_072),
    }
}

/// A response that is an auth wall rather than protected
/// content: 401/403, a password form, a login-page final URL,
/// or a JSON authentication error.
fn is_login_wall(status: u16, final_url: &str, text: &str) -> bool {
    if matches!(status, 401 | 403) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    if lower.contains("type=\"password\"")
        || lower.contains("type='password'")
        || lower.contains("type=password")
    {
        return true;
    }
    let path = parse_url(final_url)
        .map(|p| p.path.to_ascii_lowercase())
        .unwrap_or_else(|| final_url.to_ascii_lowercase());
    if (path.contains("login") || path.contains("signin") || path.contains("sign-in"))
        && (lower.contains("password") || lower.contains("login") || lower.contains("sign in"))
    {
        return true;
    }
    status >= 400
        && [
            "unauthorized",
            "not authenticated",
            "authentication required",
            "invalid token",
        ]
        .iter()
        .any(|n| lower.contains(n))
}
fn identity_hit(text: &str, id: &Identity) -> bool {
    let lower = text.to_ascii_lowercase();
    [&id.email, &id.username]
        .iter()
        .any(|s| s.len() >= 6 && lower.contains(&s.to_ascii_lowercase()))
}
fn logout_hit(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("logout") || lower.contains("log out") || lower.contains("sign out")
}

/// Protected-page/API candidates to verify a session against,
/// most specific first: auth-endpoint family siblings
/// (/rest/user/whoami, /users/v1/<username>, /api/auth/me),
/// discovered profile/dashboard links, the page behind a
/// login/register form (DVWA login.php -> index.php), then
/// conventional dashboard/API-me paths.
fn protected_candidates(
    base_url: &str,
    auth_url: &str,
    links: &[String],
    username: &str,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let push = |u: String, out: &mut Vec<String>| {
        if !u.is_empty() && !out.contains(&u) && out.len() < 10 {
            out.push(u);
        }
    };
    let base_origin = origin(base_url).unwrap_or_default();
    if let Some(p) = parse_url(auth_url) {
        let auth_origin = authority(&p);
        let path = p.path.split('?').next().unwrap_or(&p.path).to_string();
        let lower = path.to_ascii_lowercase();
        if [
            "register", "signup", "sign-up", "login", "signin", "sign-in", "auth", "user",
        ]
        .iter()
        .any(|k| lower.contains(k))
        {
            let dir = path.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
            let siblings: &[&str] = if lower.contains("/rest/user/") {
                &["whoami", "me", "profile"]
            } else {
                &["me", "profile", "whoami", "current-user"]
            };
            for seg in siblings {
                push(format!("{auth_origin}{dir}/{seg}"), &mut out);
            }
            if lower.contains("/users/v1/") && !username.is_empty() {
                push(
                    format!("{auth_origin}/users/v1/{}", url_encode(username)),
                    &mut out,
                );
            }
        }
    }
    let mut link_count = 0;
    for link in links {
        if link_count >= 3 || link.contains('#') {
            continue;
        }
        let l = link.to_ascii_lowercase();
        if (["whoami", "profile", "dashboard", "account", "settings"]
            .iter()
            .any(|k| l.contains(k))
            || l.trim_end_matches('/').ends_with("/me"))
            && let Some(abs) = absolutize(base_url, link)
            && origin(&abs).as_deref() == Some(base_origin.as_str())
        {
            push(abs, &mut out);
            link_count += 1;
        }
    }
    if let Some(p) = parse_url(base_url) {
        let path = p.path.split('?').next().unwrap_or(&p.path).to_string();
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        let auth_idx = segments.iter().position(|s| {
            let s = s.to_ascii_lowercase();
            s.contains("login")
                || s.contains("register")
                || s.contains("signup")
                || s.contains("signin")
                || s.contains("sign-in")
        });
        match auth_idx {
            Some(i) => {
                let dir = if i == 0 {
                    String::new()
                } else {
                    format!("/{}", segments[..i].join("/"))
                };
                if segments[i].to_ascii_lowercase().ends_with(".php") {
                    push(format!("{base_origin}{dir}/index.php"), &mut out);
                }
                push(format!("{base_origin}{dir}/"), &mut out);
            }
            None => push(format!("{base_origin}{path}"), &mut out),
        }
    }
    for path in [
        "/dashboard",
        "/profile",
        "/api/me",
        "/api/auth/me",
        "/api/users/me",
        "/account",
    ] {
        push(format!("{base_origin}{path}"), &mut out);
    }
    out
}

/// Fetch protected candidates with the session; verified only
/// on identity/logout evidence or a session-vs-unauthenticated
/// differential where unauthenticated is walled/denied. A
/// public page that answers both identically (SPA shell)
/// proves nothing either way.
fn verify_session(
    ctx: &ToolContext,
    session: &str,
    base_url: &str,
    auth_url: &str,
    links: &[String],
    id: &Identity,
) -> Verification {
    let candidates = protected_candidates(base_url, auth_url, links, &id.username);
    let mut refuted: Option<Verification> = None;
    let mut inconclusive: Option<Verification> = None;
    for cand in candidates {
        let get = http_args("GET", cand.clone(), Some(session.to_string()));
        let (r, final_url, _) = match do_http(ctx, &get) {
            Ok(x) => x,
            Err(e) => {
                inconclusive.get_or_insert(Verification {
                    verified: false,
                    state: "inconclusive",
                    url: cand,
                    status: 0,
                    final_url: String::new(),
                    reason: format!("protected candidate fetch failed: {e}"),
                });
                continue;
            }
        };
        let text = String::from_utf8_lossy(&r.body).to_string();
        let wall = is_login_wall(r.status, &final_url, &text);
        let mk = |verified: bool, state: &'static str, reason: String| Verification {
            verified,
            state,
            url: cand.clone(),
            status: r.status,
            final_url: final_url.clone(),
            reason,
        };
        if (200..300).contains(&r.status) && !wall {
            if identity_hit(&text, id) {
                return mk(
                    true,
                    "verified",
                    "protected page contains own identity".into(),
                );
            }
            if logout_hit(&text) {
                return mk(true, "verified", "protected page offers logout".into());
            }
            // Differential: same page without the session.
            let anon = http_args("GET", cand.clone(), None);
            if let Ok((ar, afinal, _)) = do_http(ctx, &anon) {
                let atext = String::from_utf8_lossy(&ar.body).to_string();
                if is_login_wall(ar.status, &afinal, &atext) {
                    return mk(
                        true,
                        "verified",
                        "session reaches protected page; unauthenticated is walled".into(),
                    );
                }
            }
            inconclusive.get_or_insert(mk(
                false,
                "inconclusive",
                "candidate answers session and unauthenticated alike (public page?)".into(),
            ));
        } else if wall {
            refuted.get_or_insert(mk(
                false,
                "refuted",
                "protected page walled/denied the session (login page or 401/403)".into(),
            ));
        } else {
            inconclusive.get_or_insert(mk(
                false,
                "inconclusive",
                format!("candidate returned HTTP {}", r.status),
            ));
        }
    }
    refuted
        .or(inconclusive)
        .unwrap_or_else(|| Verification::inconclusive("no protected candidate available"))
}

/// Auth API routes quoted in HTML/JS/JSON/OpenAPI text, split
/// into register and login endpoints (same-origin, page routes
/// like login.php excluded — those are forms, not JSON APIs).
fn extract_auth_routes(text: &str, base_url: &str) -> (Vec<String>, Vec<String>) {
    let base_origin = origin(base_url).unwrap_or_default();
    let (mut register, mut login) = (Vec::new(), Vec::new());
    for token in text.split(|c: char| {
        !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '~' | ':'))
    }) {
        let token = token.trim_matches('.');
        if token.len() < 5 || token.len() > 160 || !token.contains('/') || token.contains("..") {
            continue;
        }
        let lower = token.to_ascii_lowercase();
        let is_register = lower.contains("register")
            || lower.contains("signup")
            || lower.contains("sign-up")
            || lower.contains("create-account");
        let is_login =
            lower.contains("login") || lower.contains("signin") || lower.contains("sign-in");
        if !is_register && !is_login {
            continue;
        }
        if [
            ".js", ".css", ".php", ".html", ".htm", ".png", ".jpg", ".svg", ".map",
        ]
        .iter()
        .any(|e| lower.ends_with(e))
        {
            continue;
        }
        let url = if token.starts_with("http://") || token.starts_with("https://") {
            if origin(token).as_deref() != Some(base_origin.as_str()) {
                continue;
            }
            token.to_string()
        } else if let Some(path) = token.strip_prefix('/') {
            format!("{base_origin}/{path}")
        } else {
            format!("{base_origin}/{}", token.trim_start_matches("./"))
        };
        let list = if is_register {
            &mut register
        } else {
            &mut login
        };
        if !list.contains(&url) && list.len() < 8 {
            list.push(url);
        }
    }
    (register, login)
}

/// JSON register payload shapes, endpoint-family first, then
/// generic minimal-to-superset. Strict validators reject
/// unknown fields, so exact/minimal shapes precede supersets;
/// a 400/422 advances to the next shape, a 404 abandons the
/// endpoint. Includes the /rest/user/register shape
/// (passwordRepeat + securityQuestion) and the
/// /users/v1/register shape (username/email/password).
fn register_schemas(endpoint: &str, id: &Identity) -> Vec<(&'static str, Value)> {
    let lower = endpoint.to_ascii_lowercase();
    let security_question = (
        "email-password-repeat-security-question",
        json!({"email":id.email,"password":id.password,"passwordRepeat":id.password,
            "securityQuestion":{"id":1,"answer":"rsx-answer"}}),
    );
    let username_email = (
        "username-email-password",
        json!({"username":id.username,"email":id.email,"password":id.password}),
    );
    let email_only = (
        "email-password",
        json!({"email":id.email,"password":id.password}),
    );
    let email_confirm = (
        "email-password-confirm",
        json!({"email":id.email,"password":id.password,"password_confirm":id.password,
            "confirm_password":id.password,"passwordRepeat":id.password,"name":id.username}),
    );
    let superset = (
        "superset",
        json!({"username":id.username,"email":id.email,"password":id.password,
            "password_confirm":id.password,"confirm_password":id.password,
            "passwordRepeat":id.password,"name":id.username,
            "firstName":id.username,"lastName":id.username}),
    );
    let mut out = if lower.contains("/rest/user/") {
        vec![security_question.clone(), email_only, superset]
    } else if lower.contains("/users/v1/") {
        vec![
            username_email,
            (
                "username-password",
                json!({"username":id.username,"password":id.password}),
            ),
            superset,
        ]
    } else {
        vec![
            username_email,
            email_only,
            email_confirm,
            superset,
            security_question,
        ]
    };
    out.dedup_by(|a, b| a.1 == b.1);
    out
}
fn login_schemas(endpoint: &str, id: &Identity) -> Vec<(&'static str, Value)> {
    let lower = endpoint.to_ascii_lowercase();
    let by_username = (
        "username-password",
        json!({"username":id.username,"password":id.password}),
    );
    let by_email = (
        "email-password",
        json!({"email":id.email,"password":id.password}),
    );
    let username_as_email = (
        "username-as-email-password",
        json!({"username":id.email,"password":id.password}),
    );
    if lower.contains("/rest/user/") {
        vec![by_email, username_as_email]
    } else if lower.contains("/users/v1/") {
        vec![by_username, username_as_email]
    } else {
        vec![by_username, by_email, username_as_email]
    }
}
fn dedup_cap(mut v: Vec<String>, cap: usize) -> Vec<String> {
    v.retain(|u| !u.is_empty());
    let mut seen = std::collections::HashSet::new();
    v.retain(|u| seen.insert(u.clone()));
    v.truncate(cap);
    v
}
/// Login endpoints to try after a register endpoint: the
/// sibling transform (register->login, signup->signin/login),
/// discovered login routes, then conventional API logins.
fn login_candidates(register_url: &str, discovered_login: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (from, to) in [
        ("register", "login"),
        ("signup", "signin"),
        ("signup", "login"),
        ("sign-up", "sign-in"),
        ("sign-up", "login"),
    ] {
        if register_url.to_ascii_lowercase().contains(from) {
            // Replace case-insensitively by locating in the lower copy.
            let lower = register_url.to_ascii_lowercase();
            if let Some(i) = lower.find(from) {
                out.push(format!(
                    "{}{}{}",
                    &register_url[..i],
                    to,
                    &register_url[i + from.len()..]
                ));
            }
        }
    }
    out.extend(discovered_login.iter().cloned());
    if register_url.contains("/api/")
        && let Some(o) = origin(register_url)
    {
        out.push(format!("{o}/api/auth/login"));
        out.push(format!("{o}/api/login"));
    }
    out.retain(|u| u != register_url);
    dedup_cap(out, 4)
}
/// Register endpoints: discovered routes first, a register
/// sibling derived from a discovered login route, the passed
/// URL itself if it is one, then — only for SPA/API surfaces,
/// never as a blind sweep against a classic form app —
/// conventional JSON register paths.
fn register_candidates(
    discovered_register: &[String],
    discovered_login: &[String],
    base_url: &str,
    spa_or_api: bool,
) -> Vec<String> {
    let mut out: Vec<String> = discovered_register.to_vec();
    for login in discovered_login {
        for (from, to) in [
            ("login", "register"),
            ("signin", "signup"),
            ("sign-in", "sign-up"),
        ] {
            let lower = login.to_ascii_lowercase();
            if let Some(i) = lower.find(from) {
                out.push(format!("{}{}{}", &login[..i], to, &login[i + from.len()..]));
                break;
            }
        }
    }
    if let Some(p) = parse_url(base_url) {
        let path = p
            .path
            .split('?')
            .next()
            .unwrap_or(&p.path)
            .to_ascii_lowercase();
        if (path.contains("register") || path.contains("signup"))
            && !path.ends_with(".php")
            && !path.ends_with(".html")
        {
            out.push(
                base_url
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(base_url)
                    .to_string(),
            );
        }
    }
    if spa_or_api && let Some(o) = origin(base_url) {
        for path in [
            "/rest/user/register",
            "/users/v1/register",
            "/api/auth/register",
            "/api/v1/auth/register",
            "/api/register",
            "/api/users/register",
            "/auth/register",
            "/api/auth/signup",
            "/api/signup",
            "/register",
            "/signup",
        ] {
            out.push(format!("{o}{path}"));
        }
    }
    dedup_cap(out, 12)
}

fn is_register_form(form: &ParsedForm) -> bool {
    let action = form.action.to_ascii_lowercase();
    action.contains("register")
        || action.contains("signup")
        || action.contains("sign-up")
        || form.fields.iter().filter(|f| f.kind == "password").count() > 1
        || form
            .fields
            .iter()
            .any(|f| f.name.to_ascii_lowercase().contains("confirm"))
}
/// Fill a discovered form with the own-account identity,
/// preserving hidden/CSRF values and answering common
/// register fields (confirm, name parts, phone, birth date,
/// security question, select/checkbox/radio) generically.
fn fill_form(form: &ParsedForm, id: &Identity) -> BTreeMap<String, String> {
    let mut data = BTreeMap::new();
    for f in &form.fields {
        let n = f.name.to_ascii_lowercase();
        if f.kind == "radio" && data.contains_key(&f.name) {
            continue; // first radio option wins
        }
        let v = if f.kind == "password" || n.contains("pass") {
            id.password.clone()
        } else if n.contains("email") || f.kind == "email" {
            id.email.clone()
        } else if n.contains("security") && (n.contains("answer") || n.contains("question")) {
            if f.kind == "select" && !f.value.is_empty() {
                f.value.clone()
            } else if n.contains("answer") {
                "rsx-answer".into()
            } else {
                "1".into()
            }
        } else if f.kind == "hidden" || n.contains("csrf") || n.contains("_token") {
            f.value.clone()
        } else if f.kind == "checkbox" {
            if f.value.is_empty() {
                "on".into()
            } else {
                f.value.clone()
            }
        } else if f.kind == "select" {
            if f.value.is_empty() {
                "1".into()
            } else {
                f.value.clone()
            }
        } else if n.contains("phone") || n.contains("tel") || f.kind == "tel" {
            "08123456789".into()
        } else if n.contains("birth") || n.contains("dob") || f.kind == "date" {
            "1990-01-01".into()
        } else if n.contains("first")
            || n.contains("last")
            || n.contains("full")
            || n.contains("user")
            || n.contains("name")
            || n.contains("login")
        {
            id.username.clone()
        } else if !f.value.is_empty() {
            f.value.clone()
        } else {
            id.username.clone()
        };
        data.insert(f.name.clone(), v);
    }
    data
}

#[derive(Debug, Clone)]
struct AttemptResult {
    status: u16,
    text: String,
    token_captured: bool,
    successish: bool,
    html_shell: bool,
}

/// Shared register/login attempt engine: bounded POSTs, an
/// attempt log with no secrets, token capture via do_http, and
/// protected-page verification after any promising attempt.
struct AuthFlow<'a> {
    ctx: &'a ToolContext,
    session: String,
    base_url: String,
    links: Vec<String>,
    attempts: Vec<Value>,
    posts: usize,
    last_status: u16,
    last_final: String,
    last_body: Vec<u8>,
    method: String,
    register_url: String,
    login_url: String,
    account_created: bool,
    token_from_auth: bool,
    verification: Option<Verification>,
}
impl AuthFlow<'_> {
    fn verified(&self) -> bool {
        self.verification.as_ref().is_some_and(|v| v.verified)
    }
    fn post(
        &mut self,
        kind: &str,
        url: &str,
        schema: &str,
        args: HttpArgs,
        id: &Identity,
    ) -> Option<AttemptResult> {
        if self.posts >= 32 {
            return None;
        }
        self.posts += 1;
        let (r, final_url, _) = match do_http(self.ctx, &args) {
            Ok(x) => x,
            Err(e) => {
                self.attempts
                    .push(json!({"kind":kind,"url":url,"schema":schema,
                    "error":e}));
                return None;
            }
        };
        let text = String::from_utf8_lossy(&r.body).to_string();
        let token_captured = extract_token(&r, &args.method, url).is_some();
        let wall = is_login_wall(r.status, &final_url, &text);
        let content_type = r
            .headers
            .get("content-type")
            .cloned()
            .unwrap_or_default()
            .to_ascii_lowercase();
        // An HTML page answering a JSON endpoint is an SPA
        // fallback / wrong route, not a successful API call —
        // unless it is a server-rendered dashboard.
        let html_shell = content_type.contains("text/html")
            && serde_json::from_slice::<Value>(&r.body).is_err()
            && !identity_hit(&text, id)
            && !logout_hit(&text);
        let successish = if kind.starts_with("json") {
            (200..300).contains(&r.status) && !wall && !html_shell
        } else {
            r.status < 400 && !wall
        };
        if token_captured && successish {
            self.token_from_auth = true;
        }
        self.attempts
            .push(json!({"kind":kind,"url":url,"schema":schema,
            "status":r.status,"final_url":final_url,"token_captured":token_captured,
            "successish":successish}));
        self.last_status = r.status;
        self.last_final = final_url.clone();
        self.last_body = r.body.clone();
        Some(AttemptResult {
            status: r.status,
            text,
            token_captured,
            successish,
            html_shell,
        })
    }
    fn post_json(
        &mut self,
        kind: &str,
        url: &str,
        schema: &str,
        payload: Value,
        id: &Identity,
    ) -> Option<AttemptResult> {
        let mut args = http_args("POST", url.to_string(), Some(self.session.clone()));
        args.headers
            .insert("Accept".into(), "application/json".into());
        args.json = Some(payload);
        self.post(kind, url, schema, args, id)
    }
    fn maybe_verify(&mut self, auth_url: &str, id: &Identity, res: &AttemptResult) -> bool {
        if self.verified() {
            return true;
        }
        let (cookies, bearer) = session_material(&self.session);
        if res.successish
            && (res.token_captured
                || cookies > 0
                || bearer
                || identity_hit(&res.text, id)
                || logout_hit(&res.text))
        {
            self.verification = Some(verify_session(
                self.ctx,
                &self.session,
                &self.base_url,
                auth_url,
                &self.links,
                id,
            ));
        }
        self.verified()
    }
    fn try_json_login(&mut self, endpoints: &[String], id: &Identity) -> bool {
        for endpoint in endpoints.iter().take(4) {
            for (schema, payload) in login_schemas(endpoint, id) {
                let Some(res) = self.post_json("json-login", endpoint, schema, payload, id) else {
                    continue;
                };
                if res.successish {
                    self.login_url = endpoint.clone();
                    if self.method.is_empty() || self.method == "json-register" {
                        self.method = "json-register+json-login".into();
                    }
                    return self.maybe_verify(endpoint, id, &res);
                }
                if matches!(res.status, 404 | 405) || res.html_shell {
                    break; // wrong endpoint, not wrong schema
                }
                // 400/401/422: next credential shape.
            }
            if self.verified() {
                return true;
            }
        }
        self.verified()
    }
    fn try_json_register(
        &mut self,
        endpoints: &[String],
        discovered_login: &[String],
        id: &Identity,
    ) -> bool {
        for endpoint in endpoints {
            for (schema, payload) in register_schemas(endpoint, id) {
                let Some(res) = self.post_json("json-register", endpoint, schema, payload, id)
                else {
                    continue;
                };
                let lower = res.text.to_ascii_lowercase();
                let already = res.status == 409
                    || lower.contains("already exists")
                    || lower.contains("already registered")
                    || lower.contains("email taken")
                    || lower.contains("username taken");
                if res.successish || already {
                    self.account_created = true;
                    self.register_url = endpoint.clone();
                    if self.method.is_empty() {
                        self.method = "json-register".into();
                    }
                    if res.successish && self.maybe_verify(endpoint, id, &res) {
                        return true;
                    }
                    // Registered but no (verified) session yet:
                    // log in with the same own account.
                    let logins = login_candidates(endpoint, discovered_login);
                    return self.try_json_login(&logins, id);
                }
                if matches!(res.status, 404 | 405 | 401 | 403) || res.html_shell {
                    break; // wrong endpoint, not wrong schema
                }
                // 400/422 validation: next payload shape.
            }
            if self.verified() || self.account_created {
                break;
            }
        }
        self.verified()
    }
    fn try_form(
        &mut self,
        kind: &str,
        form: &ParsedForm,
        form_page: &str,
        id: &Identity,
    ) -> Option<AttemptResult> {
        let action = if form.action.is_empty() {
            form_page.to_string()
        } else {
            absolutize(form_page, &form.action).unwrap_or_else(|| form_page.to_string())
        };
        let mut args = http_args(
            if form.method.eq_ignore_ascii_case("get") {
                "GET"
            } else {
                "POST"
            },
            action.clone(),
            Some(self.session.clone()),
        );
        args.form = Some(fill_form(form, id));
        let res = self.post(kind, &action, "form", args, id)?;
        if res.successish {
            if kind == "form-register" {
                self.account_created = true;
                self.register_url = action.clone();
                if self.method.is_empty() {
                    self.method = "form-register".into();
                }
            } else if kind == "form-login" {
                self.login_url = action.clone();
                if self.method.is_empty() {
                    self.method = "form-login".into();
                }
            }
            self.maybe_verify(&action, id, &res);
        }
        Some(res)
    }
    /// After a form registration that set no verified session,
    /// log in through the sibling login action with the same
    /// identity fields.
    fn try_form_login_sibling(&mut self, form: &ParsedForm, form_page: &str, id: &Identity) {
        let action = if form.action.is_empty() {
            form_page.to_string()
        } else {
            absolutize(form_page, &form.action).unwrap_or_else(|| form_page.to_string())
        };
        let lower = action.to_ascii_lowercase();
        let mut sibling = None;
        for (from, to) in [
            ("register", "login"),
            ("signup", "signin"),
            ("sign-up", "sign-in"),
        ] {
            if let Some(i) = lower.find(from) {
                sibling = Some(format!(
                    "{}{}{}",
                    &action[..i],
                    to,
                    &action[i + from.len()..]
                ));
                break;
            }
        }
        let Some(sibling) = sibling.filter(|s| s != &action) else {
            return;
        };
        let mut data = BTreeMap::new();
        for (k, v) in fill_form(form, id) {
            let n = k.to_ascii_lowercase();
            if n.contains("user")
                || n.contains("email")
                || n.contains("pass")
                || n.contains("login")
                || n.contains("csrf")
                || n.contains("_token")
            {
                data.insert(k, v);
            }
        }
        let mut args = http_args("POST", sibling.clone(), Some(self.session.clone()));
        args.form = Some(data);
        if let Some(res) = self.post("form-login", &sibling, "form-sibling", args, id)
            && res.successish
        {
            self.login_url = sibling.clone();
            self.maybe_verify(&sibling, id, &res);
        }
    }
    /// Final verification + session-material disposition.
    /// Returns (authenticated, verification, cookie_count,
    /// bearer_present, session_cleared). Unverified material is
    /// cleared when verification refuted it, or when it is
    /// cookie-only (an unauthenticated PHPSESSID); a bearer
    /// token from a successful auth response whose protected
    /// page could not be located is kept but reported
    /// authenticated=false / inconclusive, never as verified.
    fn finalize(&mut self, id: &Identity) -> (bool, Verification, usize, bool, bool) {
        if !self.verified() {
            let (cookies, bearer) = session_material(&self.session);
            if cookies > 0 || bearer {
                let auth_url = if !self.login_url.is_empty() {
                    self.login_url.clone()
                } else if !self.register_url.is_empty() {
                    self.register_url.clone()
                } else {
                    self.base_url.clone()
                };
                self.verification = Some(verify_session(
                    self.ctx,
                    &self.session,
                    &self.base_url,
                    &auth_url,
                    &self.links,
                    id,
                ));
            }
        }
        let verification = self
            .verification
            .clone()
            .unwrap_or_else(|| Verification::inconclusive("no session material to verify"));
        let authenticated = verification.verified;
        let (mut cookies, mut bearer) = session_material(&self.session);
        let mut cleared = false;
        if !authenticated && (verification.state == "refuted" || !self.token_from_auth) {
            cleared = cookies > 0 || bearer;
            clear_session(&self.session);
            (cookies, bearer) = session_material(&self.session);
        }
        (authenticated, verification, cookies, bearer, cleared)
    }
}

fn save_credentials(session: &str, id: &Identity) {
    let cred_path = session_path(session).with_extension("cred.json");
    if let Some(d) = cred_path.parent() {
        let _ = std::fs::create_dir_all(d);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _ = std::fs::write(
        &cred_path,
        json!({"username":id.username,"email":id.email,"password":id.password}).to_string(),
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600));
    }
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
            "Create own account into named session via HTML form or SPA/JSON register+login discovery; authenticated only after protected-page verification. Password stored 0600, never returned.",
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
    // Fresh session: stale cookies/bearer from an earlier run
    // must not make this attempt look authenticated.
    clear_session(&a.session);
    let get = http_args("GET", a.url.clone(), Some(a.session.clone()));
    let (r, final_url, _) = match do_http(ctx, &get) {
        Ok(x) => x,
        Err(e) => return ToolOutcome::error(ErrorCode::ToolFailed, e),
    };
    let initial_status = r.status;
    let initial_content_type = r
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let text = String::from_utf8_lossy(&r.body).to_string();
    let surface0 = surface_digest(&text, &final_url);
    let links: Vec<String> = surface0["links"]
        .as_array()
        .map(|v| {
            v.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let signals: Vec<String> = surface0["signals"]
        .as_array()
        .map(|v| {
            v.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    // Form discovery: initial page plus register/signup (and,
    // if no password form yet, login/signin) links. SPA hash
    // routes are not fetchable pages; their APIs are found via
    // route extraction + conventional endpoints below.
    let mut candidates: Vec<(ParsedForm, String)> = parse_forms(&text)
        .into_iter()
        .map(|f| (f, final_url.clone()))
        .collect();
    let follow = |needle: &[&str], cap: usize, candidates: &mut Vec<(ParsedForm, String)>| {
        for l in links
            .iter()
            .filter(|l| !l.contains('#'))
            .filter(|l| {
                let x = l.to_ascii_lowercase();
                needle.iter().any(|n| x.contains(n))
            })
            .take(cap)
        {
            if let Some(abs) = absolutize(&final_url, l)
                && origin(&abs) == origin(&final_url)
            {
                let h = http_args("GET", abs, Some(a.session.clone()));
                if let Ok((rr, fu, _)) = do_http(ctx, &h) {
                    let tt = String::from_utf8_lossy(&rr.body).to_string();
                    candidates.extend(parse_forms(&tt).into_iter().map(|f| (f, fu.clone())));
                }
            }
        }
    };
    follow(&["register", "signup", "sign-up"], 3, &mut candidates);
    if !candidates
        .iter()
        .any(|(f, _)| f.fields.iter().any(|x| x.kind == "password"))
    {
        follow(&["login", "signin", "sign-in"], 2, &mut candidates);
    }
    // JSON API discovery: routes quoted in the page, in
    // same-origin script bundles (SPA), and in OpenAPI docs.
    let (mut discovered_register, mut discovered_login) = extract_auth_routes(&text, &final_url);
    let mut scripts_fetched = 0usize;
    if let Some(scripts) = surface0["scripts"].as_array() {
        for s in scripts.iter().filter_map(|x| x.as_str()).take(3) {
            if let Some(abs) = absolutize(&final_url, s)
                && origin(&abs) == origin(&final_url)
            {
                let mut h = http_args("GET", abs, Some(a.session.clone()));
                h.max_response_bytes = Some(262_144);
                if let Ok((rr, _, _)) = do_http(ctx, &h) {
                    scripts_fetched += 1;
                    let (reg, login) =
                        extract_auth_routes(&String::from_utf8_lossy(&rr.body), &final_url);
                    for u in reg {
                        if !discovered_register.contains(&u) {
                            discovered_register.push(u);
                        }
                    }
                    for u in login {
                        if !discovered_login.contains(&u) {
                            discovered_login.push(u);
                        }
                    }
                }
            }
        }
    }
    if signals.iter().any(|s| s == "api")
        || text.to_ascii_lowercase().contains("openapi")
        || text.to_ascii_lowercase().contains("swagger")
    {
        for path in ["/openapi.json", "/api/openapi.json"] {
            if let Some(abs) = absolutize(&final_url, path) {
                let h = http_args("GET", abs, Some(a.session.clone()));
                if let Ok((rr, _, _)) = do_http(ctx, &h) {
                    let (reg, login) =
                        extract_auth_routes(&String::from_utf8_lossy(&rr.body), &final_url);
                    for u in reg {
                        if !discovered_register.contains(&u) {
                            discovered_register.push(u);
                        }
                    }
                    for u in login {
                        if !discovered_login.contains(&u) {
                            discovered_login.push(u);
                        }
                    }
                }
            }
        }
    }
    let password_forms: Vec<&(ParsedForm, String)> = candidates
        .iter()
        .filter(|(f, _)| f.fields.iter().any(|x| x.kind == "password"))
        .collect();
    let register_form = password_forms
        .iter()
        .find(|(f, _)| is_register_form(f))
        .map(|x| (*x).clone());
    let login_form = password_forms
        .iter()
        .find(|(f, _)| !is_register_form(f))
        .map(|x| (*x).clone());
    // Conventional JSON endpoints are swept only on SPA/API
    // surfaces (no password form, API signal, discovered auth
    // routes, JSON root) — not blindly against a classic
    // form app such as DVWA.
    let spa_or_api = password_forms.is_empty()
        || signals.iter().any(|s| s == "api")
        || !discovered_register.is_empty()
        || initial_content_type.contains("json");

    let seed =
        crate::sha256_hex(format!("{:?}{}", std::time::Instant::now(), a.session).as_bytes());
    let mut identity = Identity {
        username: format!("rsx{}", &seed[..10]),
        email: String::new(),
        password: format!("Rsx!{}9", &seed[10..26]),
    };
    identity.email = format!("{}@example.test", identity.username);

    let mut flow_links = links.clone();
    flow_links.extend(discovered_register.iter().cloned());
    flow_links.extend(discovered_login.iter().cloned());
    let mut flow = AuthFlow {
        ctx,
        session: a.session.clone(),
        base_url: final_url.clone(),
        links: flow_links,
        attempts: Vec::new(),
        posts: 0,
        last_status: initial_status,
        last_final: final_url.clone(),
        last_body: r.body.clone(),
        method: String::new(),
        register_url: String::new(),
        login_url: String::new(),
        account_created: false,
        token_from_auth: false,
        verification: None,
    };

    // 1. HTML register form, then sibling/JSON login if the
    //    registration set no verified session.
    if let Some((form, form_page)) = &register_form
        && let Some(res) = flow.try_form("form-register", form, form_page, &identity)
    {
        let lower = res.text.to_ascii_lowercase();
        if lower.contains("already exists") || lower.contains("already registered") {
            flow.account_created = true;
        }
        if flow.account_created && !flow.verified() {
            flow.try_form_login_sibling(form, form_page, &identity);
            if !flow.verified() && (spa_or_api || !discovered_login.is_empty()) {
                let action =
                    absolutize(form_page, &form.action).unwrap_or_else(|| form_page.clone());
                let logins = login_candidates(&action, &discovered_login);
                flow.try_json_login(&logins, &identity);
            }
        }
    }
    // 2. JSON register/login discovery (SPA/API). Skipped once
    //    an account exists, to avoid duplicate registrations.
    if !flow.verified() && !flow.account_created {
        let endpoints = register_candidates(
            &discovered_register,
            &discovered_login,
            &final_url,
            spa_or_api,
        );
        if !endpoints.is_empty() {
            flow.try_json_register(&endpoints, &discovered_login, &identity);
        }
    }
    // 3. Login-only form with the generated account (covers a
    //    registration that happened out of band), plus the
    //    OAuth password-grant shape for /token-style forms.
    if !flow.verified()
        && let Some((form, form_page)) = &login_form
    {
        flow.try_form("form-login", form, form_page, &identity);
        if !flow.verified()
            && (form.action.to_ascii_lowercase().contains("token")
                || form.action.to_ascii_lowercase().contains("oauth"))
        {
            let action = absolutize(form_page, &form.action).unwrap_or_else(|| form_page.clone());
            let mut grant = BTreeMap::new();
            grant.insert("grant_type".into(), "password".into());
            grant.insert("username".into(), identity.username.clone());
            grant.insert("password".into(), identity.password.clone());
            let mut args = http_args("POST", action.clone(), Some(a.session.clone()));
            args.form = Some(grant);
            if let Some(res) = flow.post(
                "form-login",
                &action,
                "oauth-password-grant",
                args,
                &identity,
            ) && res.successish
            {
                flow.login_url = action.clone();
                flow.maybe_verify(&action, &identity, &res);
            }
        }
    }
    // 4. Credentials explicitly advertised as demo/test on the
    //    page, loopback/lab only. Never guess real credentials.
    if !flow.verified() && !flow.account_created {
        let host_loopback = parse_url(&a.url)
            .is_some_and(|u| u.host == "127.0.0.1" || u.host == "localhost" || u.host == "::1");
        let page_lower = text.to_ascii_lowercase();
        let advertised = if host_loopback && page_lower.contains("demo") {
            Some(("demo".to_string(), "demo".to_string()))
        } else if host_loopback && page_lower.contains("test account") {
            Some(("test".to_string(), "test".to_string()))
        } else {
            None
        };
        if let (Some((du, dp)), Some((form, form_page))) = (advertised, &login_form) {
            let demo = Identity {
                email: format!("{du}@example.test"),
                username: du,
                password: dp,
            };
            flow.try_form("form-login", form, form_page, &demo);
            if flow.verified() {
                identity = demo;
                flow.method = "advertised-demo-login".into();
            }
        }
    }

    let (authenticated, verification, cookies, bearer, cleared) = flow.finalize(&identity);
    save_credentials(&a.session, &identity);
    let captured = load_authorization(&a.session);
    let body_text = scrub_token(
        &String::from_utf8_lossy(&flow.last_body),
        captured.as_deref(),
    );
    let surface = surface_digest(&body_text, &flow.last_final);
    let next_action = if authenticated {
        "site_map with session, then strongest signal helper"
    } else if bearer {
        "bearer token captured but protected page unverified; site_map with session or http_request a known protected API path with session"
    } else if flow.account_created {
        "account created but session unverified; auth_login/http_request login with stored credentials, then verify a protected page"
    } else {
        "no verified session; site_map to find register/login surface, then auth_register on that page or http_request the JSON auth endpoint with session"
    };
    ToolOutcome::ok(
        format!(
            "auth_register {} -> {} session {} cookies {} bearer={} authenticated={} verification={} ({}); next={}",
            if flow.method.is_empty() {
                "none"
            } else {
                &flow.method
            },
            flow.last_status,
            a.session,
            cookies,
            bearer,
            authenticated,
            verification.state,
            verification.reason,
            next_action
        ),
        json!({"status":flow.last_status,"final_url":flow.last_final,"session":a.session,
            "username":identity.username,"email":identity.email,
            "cookie_count":cookies,"bearer_present":bearer,"authenticated":authenticated,
            "auth_method":flow.method,"register_url":flow.register_url,"login_url":flow.login_url,
            "account_created":flow.account_created,"session_cleared":cleared,
            "verification":verification.to_json(),"attempts":flow.attempts,
            "discovered":{"register_endpoints":discovered_register,
                "login_endpoints":discovered_login,"scripts_fetched":scripts_fetched,
                "spa_or_api":spa_or_api,
                "form_enctype":register_form.as_ref().map(|(f,_)|f.enctype.clone()).unwrap_or_default()},
            "surface":surface,"next_action":next_action}),
        Counts {
            shown: 1,
            total: 1,
            ..Default::default()
        },
        flow.last_body.clone(),
    )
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
    #[test]
    fn json_body_encoding_unwraps_stringified() {
        let mut a = http_args("POST", "http://127.0.0.1/rest/user/login".into(), None);
        // json as stringified object: sent as the object, once.
        a.json = Some(json!("{\"email\":\"a@example.test\",\"password\":\"x\"}"));
        let (bytes, ct) = encode_body(&a);
        assert_eq!(ct.as_deref(), Some("application/json"));
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["email"],
            "a@example.test"
        );
        // Double-stringified also unwraps; plain string stays.
        assert_eq!(
            normalize_json_value(json!("\"{\\\"a\\\":1}\"")),
            json!({"a": 1})
        );
        assert_eq!(normalize_json_value(json!("hello")), json!("hello"));
        // Raw body object: bytes unchanged, JSON content type.
        a.json = None;
        a.body = Some("{\"email\":\"a@example.test\"}".into());
        let (bytes, ct) = encode_body(&a);
        assert_eq!(bytes, b"{\"email\":\"a@example.test\"}");
        assert_eq!(ct.as_deref(), Some("application/json"));
        // Quoted stringified body unwraps to the object text.
        a.body = Some("\"{\\\"email\\\":\\\"a@example.test\\\"}\"".into());
        let (bytes, ct) = encode_body(&a);
        assert_eq!(bytes, b"{\"email\":\"a@example.test\"}");
        assert_eq!(ct.as_deref(), Some("application/json"));
        // Form-like body gets no engine JSON type.
        a.body = Some("username=a&password=b".into());
        assert_eq!(encode_body(&a).1, None);
        assert_eq!(body_content_type("{\"q\":1}"), Some("application/json"));
        assert_eq!(
            body_content_type("q=1"),
            Some("application/x-www-form-urlencoded")
        );
        // Probe templates: object and double-stringified forms.
        assert_eq!(
            body_template_string(&json!({"q": "{PAYLOAD}"})).unwrap(),
            "{\"q\":\"{PAYLOAD}\"}"
        );
        assert_eq!(
            body_template_string(&json!("\"{\\\"q\\\":\\\"{PAYLOAD}\\\"}\"")).unwrap(),
            "{\"q\":\"{PAYLOAD}\"}"
        );
    }
    #[test]
    fn http_request_prepare_normalizes_and_rejects_ambiguity() {
        assert!(
            HttpRequest
                .prepare(
                    &json!({"method":"POST","url":"http://127.0.0.1/rest/user/login",
                    "json":"{\"email\":\"a@example.test\"}"})
                )
                .is_ok()
        );
        // form+json together used to silently send form encoding.
        assert!(
            HttpRequest
                .prepare(&json!({"method":"POST","url":"http://127.0.0.1/",
                    "form":{"a":"b"},"json":{"a":"b"}}))
                .is_err()
        );
        assert!(
            HttpRequest
                .prepare(&json!({"method":"post","url":"http://127.0.0.1/"}))
                .is_err()
        );
    }
    fn test_identity() -> Identity {
        Identity {
            username: "rsx0123456789".into(),
            email: "rsx0123456789@example.test".into(),
            password: "Rsx!secret9".into(),
        }
    }
    #[test]
    fn register_login_schemas_and_candidates() {
        let id = test_identity();
        let rest = register_schemas("http://127.0.0.1/rest/user/register", &id);
        assert_eq!(rest[0].0, "email-password-repeat-security-question");
        assert_eq!(rest[0].1["passwordRepeat"], id.password);
        assert_eq!(rest[0].1["securityQuestion"]["id"], 1);
        let vampi = register_schemas("http://127.0.0.1/users/v1/register", &id);
        assert_eq!(vampi[0].0, "username-email-password");
        let keys: Vec<&String> = vampi[0].1.as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), 3, "exact VAmPI shape first: {keys:?}");
        let generic = register_schemas("http://127.0.0.1/api/auth/register", &id);
        assert!(generic.iter().any(|(n, _)| *n == "superset"));
        assert_eq!(
            login_schemas("http://127.0.0.1/rest/user/login", &id)[0].0,
            "email-password"
        );
        assert_eq!(
            login_schemas("http://127.0.0.1/users/v1/login", &id)[0].0,
            "username-password"
        );
        assert_eq!(
            login_candidates("http://127.0.0.1/rest/user/register", &[])[0],
            "http://127.0.0.1/rest/user/login"
        );
        assert_eq!(
            login_candidates("http://127.0.0.1/users/v1/register", &[])[0],
            "http://127.0.0.1/users/v1/login"
        );
        // No blind conventional sweep against a form app; SPA/API
        // surfaces get the known JSON register paths.
        let form_app = register_candidates(&[], &[], "http://127.0.0.1/login.php", false);
        assert!(form_app.is_empty(), "{form_app:?}");
        let spa = register_candidates(&[], &[], "http://127.0.0.1/", true);
        assert!(spa.contains(&"http://127.0.0.1/rest/user/register".to_string()));
        assert!(spa.contains(&"http://127.0.0.1/users/v1/register".to_string()));
        let discovered = register_candidates(
            &["http://127.0.0.1/custom/register".to_string()],
            &[],
            "http://127.0.0.1/",
            true,
        );
        assert_eq!(discovered[0], "http://127.0.0.1/custom/register");
    }
    #[test]
    fn extract_auth_routes_from_spa_js() {
        let js = r#"fetch("/rest/user/register");post('rest/user/login');
            const a="/users/v1/register";href="login.php";
            fetch("https://evil.example/register");"#;
        let (reg, login) = extract_auth_routes(js, "http://127.0.0.1:3000/");
        assert!(
            reg.contains(&"http://127.0.0.1:3000/rest/user/register".to_string()),
            "{reg:?}"
        );
        assert!(
            reg.contains(&"http://127.0.0.1:3000/users/v1/register".to_string()),
            "{reg:?}"
        );
        assert!(
            login.contains(&"http://127.0.0.1:3000/rest/user/login".to_string()),
            "{login:?}"
        );
        assert!(
            !reg.iter()
                .chain(&login)
                .any(|u| u.contains("evil") || u.ends_with(".php"))
        );
    }
    #[test]
    fn login_wall_and_protected_candidates() {
        let dvwa_login = "<title>Login :: DVWA</title><form action=\"login.php\">\
            <input name=\"username\"><input type=\"password\" name=\"password\"></form>";
        assert!(is_login_wall(200, "http://127.0.0.1/login.php", dvwa_login));
        assert!(is_login_wall(
            401,
            "http://127.0.0.1/api/me",
            "{\"error\":\"unauthorized\"}"
        ));
        assert!(!is_login_wall(
            200,
            "http://127.0.0.1/index.php",
            "Welcome admin <a href=\"logout.php\">Logout</a>"
        ));
        // SPA shell is not itself a wall; differential decides.
        assert!(!is_login_wall(
            200,
            "http://127.0.0.1/",
            "<app-root></app-root>"
        ));
        let c = protected_candidates(
            "http://127.0.0.1/",
            "http://127.0.0.1/rest/user/login",
            &[],
            "rsx0123456789",
        );
        assert_eq!(c[0], "http://127.0.0.1/rest/user/whoami");
        let c = protected_candidates(
            "http://127.0.0.1/",
            "http://127.0.0.1/users/v1/login",
            &[],
            "rsx0123456789",
        );
        assert!(
            c.contains(&"http://127.0.0.1/users/v1/rsx0123456789".to_string()),
            "{c:?}"
        );
        let c = protected_candidates(
            "http://127.0.0.1/dvwa/login.php",
            "http://127.0.0.1/dvwa/login.php",
            &[],
            "rsx0123456789",
        );
        assert!(
            c.contains(&"http://127.0.0.1/dvwa/index.php".to_string()),
            "{c:?}"
        );
    }
    #[test]
    fn extract_token_rules() {
        let resp = |headers: &[(&str, &str)], body: &str| Resp {
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            set_cookies: vec![],
            body: body.as_bytes().to_vec(),
            truncated: false,
        };
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123";
        let r = resp(
            &[],
            &format!("{{\"authentication\":{{\"token\":\"{jwt}\",\"umail\":\"a@b.c\"}}}}"),
        );
        assert_eq!(
            extract_token(&r, "POST", "http://127.0.0.1/rest/user/login").unwrap(),
            format!("Bearer {jwt}")
        );
        let r = resp(&[], "{\"auth_token\":\"opaque-token-123\"}");
        assert_eq!(
            extract_token(&r, "POST", "http://127.0.0.1/users/v1/login").unwrap(),
            "Bearer opaque-token-123"
        );
        // CSRF / bare opaque token on a plain page: not a bearer.
        let r = resp(
            &[],
            "{\"csrf_token\":\"csrf-value-123\",\"token\":\"page-token-123\"}",
        );
        assert_eq!(extract_token(&r, "GET", "http://127.0.0.1/form"), None);
        // Bare token from an auth POST does count.
        assert_eq!(
            extract_token(&r, "POST", "http://127.0.0.1/api/login").unwrap(),
            "Bearer page-token-123"
        );
        let r = resp(&[("x-auth-token", "header-token-123")], "{}");
        assert_eq!(
            extract_token(&r, "GET", "http://127.0.0.1/").unwrap(),
            "Bearer header-token-123"
        );
    }
    #[test]
    fn parse_forms_case_select_textarea_and_fill() {
        let html = r#"<form action="/Register" method="post">
            <input type="hidden" name="csrf" value="Tok123">
            <input name="UserName"><input name="email" type="email">
            <input name="password" type="password">
            <input name="password_confirm" type="password">
            <select name="security_question"><option value="">pick</option>
            <option value="2">mother</option></select>
            <textarea name="bio"></textarea></form>"#;
        let forms = parse_forms(html);
        assert_eq!(forms[0].action, "/Register");
        assert!(is_register_form(&forms[0]));
        let data = fill_form(&forms[0], &test_identity());
        assert_eq!(data["UserName"], "rsx0123456789");
        assert_eq!(data["csrf"], "Tok123");
        assert_eq!(data["security_question"], "2");
        assert_eq!(data["password_confirm"], "Rsx!secret9");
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
    // ---- Mock-server auth flows (SPA/JSON + DVWA wall) ----
    #[derive(Debug, Clone)]
    struct Req {
        method: String,
        path: String,
        headers: String,
        body: String,
    }
    /// handler returns (status, content_type, body, extra_headers)
    fn mock_server<F>(handler: F) -> (u16, std::sync::Arc<std::sync::Mutex<Vec<Req>>>)
    where
        F: Fn(&Req) -> (u16, &'static str, String, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen2 = seen.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                s.set_read_timeout(Some(Duration::from_secs(5))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match s.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            let text = String::from_utf8_lossy(&buf).to_string();
                            if let Some(head_end) = text.find("\r\n\r\n") {
                                let cl: usize = text[..head_end]
                                    .to_ascii_lowercase()
                                    .lines()
                                    .find_map(|l| {
                                        l.strip_prefix("content-length:")
                                            .and_then(|v| v.trim().parse().ok())
                                    })
                                    .unwrap_or(0);
                                if buf.len() >= head_end + 4 + cl {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let (head, body) = text
                    .split_once("\r\n\r\n")
                    .map(|(h, b)| (h.to_string(), b.to_string()))
                    .unwrap_or_default();
                let mut parts = head.split_whitespace();
                let req = Req {
                    method: parts.next().unwrap_or("").to_string(),
                    path: parts.next().unwrap_or("").to_string(),
                    headers: head,
                    body,
                };
                seen2.lock().unwrap().push(req.clone());
                let (status, ct, resp_body, extra) = handler(&req);
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    302 => "Found",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Status",
                };
                let _ = write!(
                    s,
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n{extra}Connection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
            }
        });
        (port, seen)
    }
    fn test_ctx(port: u16) -> ToolContext {
        let scope = crate::scope::NetworkScope::parse(&format!("allowlist=[\"127.0.0.1:{port}\"]"))
            .unwrap();
        ToolContext {
            roots: vec![],
            timeout: Duration::from_secs(5),
            capture_cap_bytes: 65536,
            cancel: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            session_id: "t".into(),
            evidence: None,
            scope: Some(scope),
            required_headers: vec![],
        }
    }
    fn session_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rustysec-auth-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        SESSION_DIR_OVERRIDE.with(|d| *d.borrow_mut() = Some(dir.clone()));
        dir
    }
    fn session_cleanup(dir: &PathBuf) {
        SESSION_DIR_OVERRIDE.with(|d| *d.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn juice_like_spa_register_login_verified() {
        let dir = session_dir("juice");
        let stored = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let stored2 = stored.clone();
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature123";
        let (port, seen) = mock_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/") => (
                200,
                "text/html",
                "<html><app-root></app-root><script src=\"/main.js\"></script></html>".into(),
                String::new(),
            ),
            ("GET", "/main.js") => (
                200,
                "application/javascript",
                "fetch(\"/rest/user/register\");fetch(\"/rest/user/login\");".into(),
                String::new(),
            ),
            ("POST", "/rest/user/register") => {
                let Ok(v) = serde_json::from_str::<Value>(&req.body) else {
                    return (
                        400,
                        "application/json",
                        "{\"error\":\"bad json\"}".into(),
                        String::new(),
                    );
                };
                if !req
                    .headers
                    .to_ascii_lowercase()
                    .contains("content-type: application/json")
                    || v.get("securityQuestion").is_none()
                    || v.get("passwordRepeat").is_none()
                {
                    return (
                        400,
                        "application/json",
                        "{\"error\":\"schema\"}".into(),
                        String::new(),
                    );
                }
                let email = v["email"].as_str().unwrap_or("").to_string();
                *stored2.lock().unwrap() = email.clone();
                (
                    201,
                    "application/json",
                    json!({"status":"success","data":{"email":email}}).to_string(),
                    String::new(),
                )
            }
            ("POST", "/rest/user/login") => {
                let v: Value = serde_json::from_str(&req.body).unwrap_or_default();
                if v["email"].as_str() == Some(stored2.lock().unwrap().as_str())
                    && !stored2.lock().unwrap().is_empty()
                {
                    (
                        200,
                        "application/json",
                        json!({"authentication":{"token":token,"umail":v["email"]}}).to_string(),
                        String::new(),
                    )
                } else {
                    (
                        401,
                        "application/json",
                        "{\"error\":\"invalid\"}".into(),
                        String::new(),
                    )
                }
            }
            ("GET", "/rest/user/whoami") => {
                if req.headers.to_ascii_lowercase().contains(&format!(
                    "authorization: bearer {}",
                    token.to_ascii_lowercase()
                )) {
                    (
                        200,
                        "application/json",
                        json!({"user":{"email":stored2.lock().unwrap().clone()}}).to_string(),
                        String::new(),
                    )
                } else {
                    (
                        200,
                        "application/json",
                        "{\"user\":{}}".into(),
                        String::new(),
                    )
                }
            }
            _ => (
                404,
                "application/json",
                "{\"error\":\"not found\"}".into(),
                String::new(),
            ),
        });
        let ctx = test_ctx(port);
        let out = execute_register(
            &ctx,
            &RegisterArgs {
                url: format!("http://127.0.0.1:{port}/"),
                session: "juice-test".into(),
            },
        );
        assert_eq!(out.data["authenticated"], true, "{}", out.summary);
        assert_eq!(out.data["verification"]["state"], "verified");
        assert!(
            out.data["verification"]["url"]
                .as_str()
                .unwrap()
                .contains("/rest/user/whoami")
        );
        assert_eq!(out.data["bearer_present"], true);
        assert_eq!(out.data["auth_method"], "json-register+json-login");
        assert!(load_authorization("juice-test").is_some());
        // Token stored, never model-visible.
        assert!(!out.data.to_string().contains(token));
        assert!(!out.summary.contains(token));
        let reqs = seen.lock().unwrap();
        let register = reqs
            .iter()
            .find(|r| r.path == "/rest/user/register")
            .expect("register attempted");
        assert!(
            register.body.trim_start().starts_with('{'),
            "{}",
            register.body
        );
        assert!(reqs.iter().any(|r| r.path == "/rest/user/login"));
        drop(reqs);
        session_cleanup(&dir);
    }

    #[test]
    fn vampi_like_users_v1_register_login_verified() {
        let dir = session_dir("vampi");
        let stored = std::sync::Arc::new(std::sync::Mutex::new((String::new(), String::new())));
        let stored2 = stored.clone();
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoieCJ9.signature456";
        let (port, _seen) =
            mock_server(move |req| match (req.method.as_str(), req.path.as_str()) {
                ("GET", "/") => (
                    200,
                    "application/json",
                    "{\"message\":\"VAmPI\",\"endpoints\":[]}".into(),
                    String::new(),
                ),
                ("POST", "/users/v1/register") => {
                    let Ok(v) = serde_json::from_str::<Value>(&req.body) else {
                        return (400, "application/json", "{}".into(), String::new());
                    };
                    let keys: Vec<&String> = v
                        .as_object()
                        .map(|o| o.keys().collect())
                        .unwrap_or_default();
                    if keys.len() != 3 {
                        return (
                            400,
                            "application/json",
                            "{\"message\":\"bad fields\"}".into(),
                            String::new(),
                        );
                    }
                    *stored2.lock().unwrap() = (
                        v["username"].as_str().unwrap_or("").into(),
                        v["email"].as_str().unwrap_or("").into(),
                    );
                    (
                        201,
                        "application/json",
                        "{\"message\":\"Successfully registered\"}".into(),
                        String::new(),
                    )
                }
                ("POST", "/users/v1/login") => {
                    let v: Value = serde_json::from_str(&req.body).unwrap_or_default();
                    if v["username"].as_str() == Some(stored2.lock().unwrap().0.as_str())
                        && !stored2.lock().unwrap().0.is_empty()
                    {
                        (
                            200,
                            "application/json",
                            json!({"auth_token":token}).to_string(),
                            String::new(),
                        )
                    } else {
                        (
                            401,
                            "application/json",
                            "{\"message\":\"invalid\"}".into(),
                            String::new(),
                        )
                    }
                }
                ("GET", path) if path.starts_with("/users/v1/") => {
                    let (username, email) = stored2.lock().unwrap().clone();
                    if path != format!("/users/v1/{username}") {
                        return (404, "application/json", "{}".into(), String::new());
                    }
                    if req
                        .headers
                        .to_ascii_lowercase()
                        .contains("authorization: bearer")
                    {
                        (
                            200,
                            "application/json",
                            json!({"username":username,"email":email}).to_string(),
                            String::new(),
                        )
                    } else {
                        (
                            401,
                            "application/json",
                            "{\"message\":\"Unauthorized\"}".into(),
                            String::new(),
                        )
                    }
                }
                _ => (
                    404,
                    "application/json",
                    "{\"message\":\"not found\"}".into(),
                    String::new(),
                ),
            });
        let ctx = test_ctx(port);
        let out = execute_register(
            &ctx,
            &RegisterArgs {
                url: format!("http://127.0.0.1:{port}/"),
                session: "vampi-test".into(),
            },
        );
        assert_eq!(out.data["authenticated"], true, "{}", out.summary);
        assert_eq!(out.data["verification"]["state"], "verified");
        assert_eq!(out.data["bearer_present"], true);
        assert!(
            out.data["attempts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a["schema"] == "username-email-password" && a["successish"] == true),
            "{}",
            out.data["attempts"]
        );
        session_cleanup(&dir);
    }

    #[test]
    fn dvwa_like_login_wall_never_authenticated() {
        let dir = session_dir("dvwa");
        let login_page = "<title>Login :: DVWA</title><form action=\"login.php\" method=\"post\">\
            <input name=\"username\"><input type=\"password\" name=\"password\">\
            <input type=\"submit\" name=\"Login\" value=\"Login\"></form>";
        let (port, seen) = mock_server(move |req| match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/login.php") | ("POST", "/login.php") => (
                200,
                "text/html",
                login_page.to_string(),
                "Set-Cookie: PHPSESSID=anon123; Path=/\r\n".into(),
            ),
            ("GET", "/index.php") | ("GET", "/") => (
                302,
                "text/html",
                String::new(),
                "Location: /login.php\r\n".into(),
            ),
            _ => (404, "text/html", "not found".into(), String::new()),
        });
        // Stale material from an earlier run must not count.
        let mut stale = BTreeMap::new();
        stale.insert("PHPSESSID".into(), "stale".into());
        save_cookies("dvwa-test", &stale);
        save_authorization("dvwa-test", "Bearer stale-token-123");
        let ctx = test_ctx(port);
        let out = execute_register(
            &ctx,
            &RegisterArgs {
                url: format!("http://127.0.0.1:{port}/login.php"),
                session: "dvwa-test".into(),
            },
        );
        assert_eq!(out.data["authenticated"], false, "{}", out.summary);
        assert_eq!(out.data["verification"]["state"], "refuted");
        assert_eq!(out.data["cookie_count"], 0);
        assert_eq!(out.data["bearer_present"], false);
        assert_eq!(out.data["session_cleared"], true);
        assert!(load_cookies("dvwa-test").is_empty());
        assert!(load_authorization("dvwa-test").is_none());
        let reqs = seen.lock().unwrap();
        // Classic form app: no blind JSON conventional sweep.
        assert!(
            !reqs
                .iter()
                .any(|r| r.path.contains("/rest/user/") || r.path.contains("/users/v1/")),
            "{reqs:?}"
        );
        drop(reqs);
        session_cleanup(&dir);
    }

    #[test]
    fn http_request_stringified_json_captures_and_scrubs_token() {
        let dir = session_dir("httpjson");
        let token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIyIn0.signature789";
        let (port, seen) = mock_server(move |req| {
            if req.method == "POST" && req.path == "/rest/user/login" {
                let v: Value = serde_json::from_str(&req.body).unwrap_or_default();
                if v["email"] == "a@example.test" {
                    return (
                        200,
                        "application/json",
                        json!({"authentication":{"token":token}}).to_string(),
                        String::new(),
                    );
                }
                return (
                    400,
                    "application/json",
                    "{\"error\":\"schema\"}".into(),
                    String::new(),
                );
            }
            (404, "application/json", "{}".into(), String::new())
        });
        let ctx = test_ctx(port);
        // json passed as a stringified object.
        let mut a = http_args(
            "POST",
            format!("http://127.0.0.1:{port}/rest/user/login"),
            Some("httpjson-test".into()),
        );
        a.json = Some(json!("{\"email\":\"a@example.test\",\"password\":\"x\"}"));
        let out = execute_http(&ctx, &a);
        assert_eq!(out.data["status"], 200, "{}", out.summary);
        assert!(load_authorization("httpjson-test").is_some());
        assert!(
            !out.data.to_string().contains(token),
            "token leaked: {}",
            out.data
        );
        // body passed as a quoted stringified object, with an
        // explicit Content-Type that must not be duplicated.
        let mut b = http_args(
            "POST",
            format!("http://127.0.0.1:{port}/rest/user/login"),
            Some("httpjson-test".into()),
        );
        b.body =
            Some("\"{\\\"email\\\":\\\"a@example.test\\\",\\\"password\\\":\\\"x\\\"}\"".into());
        b.headers
            .insert("Content-Type".into(), "application/json".into());
        let out = execute_http(&ctx, &b);
        assert_eq!(out.data["status"], 200, "{}", out.summary);
        let reqs = seen.lock().unwrap();
        assert_eq!(reqs.len(), 2);
        for r in reqs.iter() {
            assert!(r.body.trim_start().starts_with('{'), "{}", r.body);
            assert_eq!(
                r.headers
                    .to_ascii_lowercase()
                    .matches("content-type:")
                    .count(),
                1,
                "{}",
                r.headers
            );
            assert!(
                r.headers
                    .to_ascii_lowercase()
                    .contains("content-type: application/json")
            );
        }
        drop(reqs);
        session_cleanup(&dir);
    }
}
