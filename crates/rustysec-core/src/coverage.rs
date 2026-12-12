//! Coverage-ledger vocabulary shared by tools (parser signals),
//! storage (ledger + gap derivation), and CLI (Phase 11 Wave A).
//! Coverage is asset × vuln-class × auth-state; a cell is derived
//! from evidence-backed execution, never asserted by a model.

/// Canonical vuln classes for coverage cells. Intent proposals may
/// use other validated slugs; these are the classes the ledger
/// knows how to derive gaps for per asset kind.
pub const KNOWN_VULN_CLASSES: &[&str] = &[
    "xss",
    "sqli",
    "ssrf",
    "ssti",
    "idor",
    "csrf",
    "rce",
    "lfi",
    "open-redirect",
    "cors",
    "auth",
    "info-disclosure",
    "misconfig",
    "cve",
    "secrets",
    "subdomain-takeover",
    "race",
    "cache",
    "smuggling",
    "exposed-file",
    // bb-methodology Wave F (plan §8): coverage vocabulary
    // extension. csrf/cors were already named; these join with
    // honest adapter/gap status (see `class_support`) — disclosed
    // gaps, never fake-tested.
    "oauth",
    "jwt",
    "graphql",
    "xxe",
    "business-logic",
    "ato",
    "deserialization",
];

/// Applicable coverage classes per asset kind (gap derivation).
/// Deliberately conservative: a gap means "not yet tested", never
/// "vulnerable"; tested-clean wording avoids "secure" claims.
pub fn applicable_vuln_classes(kind: &str) -> &'static [&'static str] {
    match kind {
        "endpoint" => &[
            "xss",
            "sqli",
            "ssrf",
            "ssti",
            "idor",
            "csrf",
            "open-redirect",
            "cors",
            "auth",
            "info-disclosure",
            "race",
            "cache",
            "smuggling",
            "oauth",
            "jwt",
            "graphql",
            "xxe",
            "business-logic",
            "ato",
            "deserialization",
        ],
        "parameter" => &[
            "xss",
            "sqli",
            "ssrf",
            "ssti",
            "idor",
            "open-redirect",
            "oauth",
            "jwt",
            "deserialization",
        ],
        "service" => &["cve", "misconfig", "info-disclosure"],
        "host" | "domain" | "subdomain" => &["subdomain-takeover", "misconfig", "info-disclosure"],
        "technology" | "package" => &["cve"],
        "file" => &["secrets", "info-disclosure"],
        _ => &[],
    }
}

/// Valid auth-state: `unauthenticated`, `authenticated`, or
/// `authenticated:<profile-label>` (label is operator-chosen,
/// never material).
pub fn valid_auth_state(s: &str) -> bool {
    if s == "unauthenticated" || s == "authenticated" {
        return true;
    }
    match s.strip_prefix("authenticated:") {
        Some(label) => {
            !label.is_empty()
                && label.len() <= 64
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        }
        None => false,
    }
}

/// Valid vuln-class slug (known classes plus operator extensions).
pub fn valid_vuln_class(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

// ---------------------------------------------------------- relevance
// Live-found (DVWA hunt verification): every endpoint — CSS, JS,
// README included — was multiplied by 13 classes × 2 auth-states,
// inflating the coverage denominator to 1,276 cells and making the
// planner propose idor/race/cache probes for static files. The
// functions below derive applicability from the asset itself:
// static assets carry no vuln-class cells, injection classes need
// parameters, idor needs an object reference, race needs a
// state-changing surface. Deterministic, zero tokens.

const STATIC_EXTENSIONS: &[&str] = &[
    "css", "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "woff", "woff2", "ttf",
    "otf", "eot", "map", "mp4", "mp3", "wav", "pdf", "zip", "gz", "tar", "md", "txt", "xml", "rss",
    "atom", "bmp", "tif", "tiff",
];

fn path_of(canonical: &str) -> &str {
    let no_query = canonical.split(['?', '#']).next().unwrap_or(canonical);
    match no_query.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        },
        None => no_query,
    }
}

fn extension_of(canonical: &str) -> Option<String> {
    let path = path_of(canonical);
    let last = path.rsplit('/').next().unwrap_or("");
    last.rsplit_once('.')
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .filter(|ext| !ext.is_empty() && ext.len() <= 8)
}

/// True for static content (styles, images, fonts, docs) that has
/// no testable vuln-class surface. JS is NOT static here: it gets
/// secrets/info-disclosure cells via js_analyze.
pub fn is_static_asset(canonical: &str) -> bool {
    match extension_of(canonical) {
        Some(ext) => STATIC_EXTENSIONS.contains(&ext.as_str()),
        None => {
            let path = path_of(canonical).to_ascii_lowercase();
            path.ends_with("/readme") || path.ends_with("/license") || path.ends_with("/robots")
        }
    }
}

pub fn is_js_asset(canonical: &str) -> bool {
    matches!(extension_of(canonical).as_deref(), Some("js" | "mjs"))
}

/// Query parameter names of an endpoint/parameter canonical.
/// Parameter assets are stored as `url#param` or `url?name=`.
fn param_names(canonical: &str) -> Vec<String> {
    let mut names = Vec::new();
    if let Some((_, query)) = canonical.split_once('?') {
        for pair in query.split('&') {
            let name = pair.split('=').next().unwrap_or("").trim();
            if !name.is_empty() {
                names.push(name.to_ascii_lowercase());
            }
        }
    }
    if let Some((_, frag)) = canonical.split_once('#')
        && !frag.is_empty()
        && !frag.contains('/')
    {
        names.push(frag.to_ascii_lowercase());
    }
    names
}

pub fn is_parameterized(kind: &str, canonical: &str) -> bool {
    kind == "parameter" || (kind == "endpoint" && canonical.contains('?'))
}

const ID_LIKE_PARAMS: &[&str] = &[
    "id",
    "uid",
    "user",
    "userid",
    "user_id",
    "account",
    "account_id",
    "order",
    "order_id",
    "invoice",
    "file",
    "file_id",
    "doc",
    "document",
    "record",
    "profile",
    "customer",
    "member",
    "ticket",
    "post",
    "page_id",
    "item",
    "object",
    "ref",
    "key",
    "uuid",
    "guid",
];

fn has_id_reference(canonical: &str) -> bool {
    if param_names(canonical)
        .iter()
        .any(|n| ID_LIKE_PARAMS.contains(&n.as_str()) || n.ends_with("_id"))
    {
        return true;
    }
    // Numeric or UUID path segment: /users/42, /orders/<uuid>.
    path_of(canonical).split('/').any(|seg| {
        (!seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit()))
            || (seg.len() == 36 && seg.matches('-').count() == 4)
    })
}

const STATE_CHANGING_MARKERS: &[&str] = &[
    "login", "logout", "register", "signup", "password", "reset", "transfer", "payment",
    "checkout", "coupon", "redeem", "vote", "like", "follow", "upload", "delete", "update",
    "create", "edit", "settings", "profile", "admin", "order", "cart", "withdraw", "deposit",
    "claim", "apply", "submit", "approve", "invite",
];

fn is_state_changing(canonical: &str) -> bool {
    let lower = path_of(canonical).to_ascii_lowercase();
    STATE_CHANGING_MARKERS.iter().any(|m| lower.contains(m))
}

const AUTH_MARKERS: &[&str] = &[
    "login",
    "logout",
    "auth",
    "account",
    "profile",
    "admin",
    "dashboard",
    "settings",
    "user",
    "session",
    "token",
    "password",
    "register",
    "private",
    "internal",
    "api",
];

fn is_auth_surface(canonical: &str) -> bool {
    let lower = canonical.to_ascii_lowercase();
    AUTH_MARKERS.iter().any(|m| lower.contains(m))
}

const REDIRECT_PARAMS: &[&str] = &[
    "redirect",
    "return",
    "returnurl",
    "return_url",
    "next",
    "url",
    "goto",
    "dest",
    "destination",
    "continue",
    "callback",
    "target",
    "link",
    "out",
    "ref_url",
];

fn is_redirect_surface(canonical: &str) -> bool {
    param_names(canonical)
        .iter()
        .any(|n| REDIRECT_PARAMS.contains(&n.as_str()))
        || path_of(canonical).to_ascii_lowercase().contains("redirect")
}

// ------------------------------------------------- Wave F surfaces
// bb-methodology Wave F (plan §8): relevance detectors for the
// extended vocabulary. Each is deliberately narrow — a cell is
// created only where the surface plausibly exists, so the
// denominator stays meaningful and gaps stay honest.

fn path_contains(canonical: &str, markers: &[&str]) -> bool {
    let path = path_of(canonical).to_ascii_lowercase();
    markers.iter().any(|m| path.contains(m))
}

fn param_in(canonical: &str, names: &[&str]) -> bool {
    param_names(canonical)
        .iter()
        .any(|n| names.contains(&n.as_str()))
}

pub fn is_oauth_surface(canonical: &str) -> bool {
    path_contains(
        canonical,
        &[
            "oauth",
            "oidc",
            "/authorize",
            "sso",
            "openid",
            "/connect/token",
        ],
    ) || param_in(
        canonical,
        &[
            "redirect_uri",
            "client_id",
            "response_type",
            "code_challenge",
        ],
    )
}

pub fn is_jwt_surface(canonical: &str) -> bool {
    path_contains(canonical, &["jwt", "/token", "jwks"])
        || param_in(
            canonical,
            &["access_token", "id_token", "refresh_token", "jwt"],
        )
}

pub fn is_graphql_surface(canonical: &str) -> bool {
    path_contains(canonical, &["graphql", "/gql"])
}

pub fn is_xxe_surface(canonical: &str) -> bool {
    // XML-consuming endpoints: import/upload/soap with an XML hint,
    // or an explicit format/content-type parameter. A static .xml
    // file alone is not an XXE surface.
    let xml_hint = path_contains(canonical, &["xml", "soap", "wsdl", "saml"])
        || param_in(canonical, &["format", "content_type", "content-type"]);
    xml_hint
        && (path_contains(
            canonical,
            &[
                "import", "upload", "parse", "soap", "saml", "feed", "convert", "api",
            ],
        ) || param_in(canonical, &["format", "content_type", "content-type"]))
}

const TRANSACTION_MARKERS: &[&str] = &[
    "checkout",
    "payment",
    "coupon",
    "transfer",
    "redeem",
    "withdraw",
    "deposit",
    "discount",
    "price",
    "quantity",
    "refund",
    "subscription",
    "billing",
    "wallet",
    "points",
    "reward",
];

pub fn is_business_logic_surface(canonical: &str) -> bool {
    path_contains(canonical, TRANSACTION_MARKERS)
        || param_in(
            canonical,
            &["price", "amount", "quantity", "discount", "coupon", "total"],
        )
}

pub fn is_ato_surface(canonical: &str) -> bool {
    path_contains(
        canonical,
        &[
            "login",
            "password",
            "reset",
            "forgot",
            "register",
            "signup",
            "session",
            "account/recovery",
            "change-email",
            "change_email",
            "otp",
            "mfa",
            "2fa",
        ],
    )
}

pub fn is_deserialization_surface(canonical: &str) -> bool {
    path_contains(
        canonical,
        &[
            "deserialize",
            "viewstate",
            "serialized",
            "pickle",
            "marshal",
            "unserialize",
        ],
    ) || param_in(
        canonical,
        &["__viewstate", "viewstate", "serialized", "pickle"],
    )
}

/// Trust-boundary label for one asset + auth-state (Wave F gap
/// map): which boundary a gap sits behind, so deep-coverage
/// planning groups by surface/trust boundary, not raw URL count.
pub fn trust_boundary(kind: &str, canonical: &str, auth_state: &str) -> &'static str {
    let lower = canonical.to_ascii_lowercase();
    if is_oauth_surface(canonical) || is_ato_surface(canonical) || is_jwt_surface(canonical) {
        return "auth-flow";
    }
    if ["admin", "dashboard", "manage", "console"]
        .iter()
        .any(|m| lower.contains(m))
    {
        return "admin";
    }
    if is_business_logic_surface(canonical) {
        return "payment";
    }
    if ["upload", "import", "export", "download"]
        .iter()
        .any(|m| lower.contains(m))
    {
        return "file-transfer";
    }
    if is_graphql_surface(canonical) || lower.contains("/api") || kind == "parameter" {
        return "api";
    }
    if auth_state.starts_with("authenticated") {
        return "authenticated-user";
    }
    "unauthenticated-public"
}

/// Applicable vuln classes for one concrete asset (kind + canonical),
/// relevance-filtered. This is the denominator source for coverage
/// gaps and synthesis; `applicable_vuln_classes(kind)` remains the
/// coarse per-kind vocabulary.
pub fn applicable_classes_for(kind: &str, canonical: &str) -> Vec<&'static str> {
    match kind {
        "endpoint" | "parameter" => {
            if is_js_asset(canonical) {
                return vec!["secrets", "info-disclosure"];
            }
            if is_static_asset(canonical) {
                return Vec::new();
            }
            let parameterized = is_parameterized(kind, canonical);
            let mut classes: Vec<&'static str> = Vec::new();
            if parameterized {
                classes.extend(["xss", "sqli", "ssrf", "ssti"]);
                if is_redirect_surface(canonical) {
                    classes.push("open-redirect");
                }
            }
            if has_id_reference(canonical) {
                classes.push("idor");
            }
            if is_auth_surface(canonical) || is_state_changing(canonical) {
                classes.extend(["csrf", "auth"]);
            }
            if is_state_changing(canonical) {
                classes.push("race");
            }
            // Cache deception/poisoning needs an authenticated or
            // parameterized dynamic response; info-disclosure cells
            // only where disclosure is plausible (auth/API/param
            // surface) — host-level exposure is covered by the
            // service/host cells. Smuggling is service-level.
            // CORS likewise needs a credentialed/API response to
            // matter; it joins the denominator here (Wave F) as a
            // disclosed manual-only gap, never fake-tested.
            if parameterized || is_auth_surface(canonical) {
                classes.push("cache");
                classes.push("info-disclosure");
                classes.push("cors");
            }
            // Wave F vocabulary (plan §8): narrow surface detectors.
            if is_oauth_surface(canonical) {
                classes.push("oauth");
            }
            if is_jwt_surface(canonical) {
                classes.push("jwt");
            }
            if is_graphql_surface(canonical) {
                classes.push("graphql");
            }
            if is_xxe_surface(canonical) {
                classes.push("xxe");
            }
            if is_business_logic_surface(canonical) {
                classes.push("business-logic");
            }
            if is_ato_surface(canonical) {
                classes.push("ato");
            }
            if is_deserialization_surface(canonical) {
                classes.push("deserialization");
            }
            classes
        }
        "service" => vec!["cve", "misconfig", "info-disclosure", "smuggling"],
        "host" | "domain" | "subdomain" => {
            vec!["subdomain-takeover", "misconfig", "info-disclosure"]
        }
        "technology" | "package" => vec!["cve"],
        "file" => vec!["secrets", "info-disclosure"],
        _ => Vec::new(),
    }
}

/// Whether one class is relevant for one concrete asset.
pub fn class_applicable(kind: &str, canonical: &str, class: &str) -> bool {
    applicable_classes_for(kind, canonical).contains(&class)
}

/// Auth-states that count in the coverage denominator for a class.
/// Both states only where auth changes the test (idor/csrf/auth/
/// race); other classes count once (unauthenticated) so the
/// denominator stays meaningful. Evidence recorded under an
/// authenticated state still satisfies the cell in gap derivation.
pub fn applicable_auth_states(class: &str) -> &'static [&'static str] {
    match class {
        // Wave F: ato/oauth/jwt/graphql tests change materially
        // with a session (own-account flows vs unauthenticated
        // tampering), so both states count.
        "idor" | "csrf" | "auth" | "race" | "ato" | "oauth" | "jwt" | "graphql" => {
            &["unauthenticated", "authenticated"]
        }
        // Business-logic abuse needs an account by definition;
        // counting an unauthenticated cell would inflate the
        // denominator with an untestable cell.
        "business-logic" => &["authenticated"],
        _ => &["unauthenticated"],
    }
}

// ------------------------------------------------- honest support
// Wave F (plan §8): every coverage class carries an honest
// adapter/gap status. `adapter` = a typed tool/probe can test it
// today; `manual` = operator checklist + proxy evidence only;
// `gap` = no typed test exists. Manual/gap cells are disclosed
// in summaries and the gap map; nothing marks them tested except
// recorded operator evidence (negative results / coverage state
// set explicitly), never a scanner run that did not test them.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassSupportStatus {
    Adapter,
    Manual,
    Gap,
}

impl ClassSupportStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Adapter => "adapter",
            Self::Manual => "manual-only",
            Self::Gap => "gap",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ClassSupport {
    pub status: ClassSupportStatus,
    /// Typed tools that can test the class (empty for manual/gap).
    pub tools: &'static [&'static str],
    pub note: &'static str,
}

pub fn class_support(class: &str) -> ClassSupport {
    use ClassSupportStatus::{Adapter, Gap, Manual};
    let (status, tools, note): (ClassSupportStatus, &'static [&'static str], &'static str) =
        match class {
            "xss" => (
                Adapter,
                &["dalfox_xss", "reflection_triage"],
                "reflected probe; stored is separate approve-each",
            ),
            "sqli" => (
                Adapter,
                &["sqlmap_detect", "nuclei_scan"],
                "detection-only, no dump/enumeration",
            ),
            "ssrf" => (
                Adapter,
                &["ssrf_probe", "interactsh_oob"],
                "operator callback; DNS-only is not a finding",
            ),
            "ssti" => (
                Adapter,
                &["ssti_probe"],
                "arithmetic canary, detection only",
            ),
            "idor" => (
                Adapter,
                &["idor_probe"],
                "two-account read-only differential + body-diff",
            ),
            "race" => (Adapter, &["race_probe"], "bounded burst on own accounts"),
            "cache" => (
                Adapter,
                &["cache_probe"],
                "safe differential, unique markers",
            ),
            "smuggling" => (Adapter, &["smuggling_probe"], "safe differential only"),
            "auth" => (
                Adapter,
                &["bypass_probe", "nomore403_bypass"],
                "layer-ordering + body-diff proof",
            ),
            "cve" => (
                Adapter,
                &["nuclei_scan", "trivy_scan"],
                "template/SCA match is a candidate until validated",
            ),
            "misconfig" => (
                Adapter,
                &["nuclei_scan", "whatweb_fingerprint"],
                "hygiene in bug-bounty mode, context not finding",
            ),
            "info-disclosure" => (
                Adapter,
                &["nuclei_scan", "js_analyze"],
                "exposure candidate until impact proven",
            ),
            "secrets" => (
                Adapter,
                &["gitleaks_scan", "trufflehog_scan", "js_analyze"],
                "values dropped pre-persist; verification approve-each",
            ),
            "subdomain-takeover" => (
                Adapter,
                &["dns_resolve", "nuclei_scan"],
                "dangling-CNAME candidate; claiming is a non-goal",
            ),
            "exposed-file" => (
                Adapter,
                &["nuclei_scan", "ffuf_discover"],
                "soft-404 body-diff required",
            ),
            "open-redirect" => (
                Manual,
                &[],
                "no typed probe; chain-required (OAuth/phishing) per triage table",
            ),
            "csrf" => (
                Manual,
                &[],
                "no typed probe; operator PoC on own account + proxy evidence; chain-required standalone",
            ),
            "cors" => (
                Manual,
                &[],
                "no typed probe; credentialed-read PoC required, wildcard alone is hygiene",
            ),
            "oauth" => (
                Gap,
                &[],
                "no typed probe; manual flow review (redirect_uri, state/PKCE, code replay) on own accounts",
            ),
            "jwt" => (
                Gap,
                &[],
                "no typed probe; manual own-token tamper review (alg/kid/exp), never other users' tokens",
            ),
            "graphql" => (
                Gap,
                &[],
                "no typed probe; introspection alone is hygiene, authz/IDOR on node() is the test",
            ),
            "xxe" => (
                Manual,
                &[],
                "no typed probe; operator payload via proxy, interactsh_oob may prove blind callback",
            ),
            "business-logic" => (
                Manual,
                &[],
                "no adapter can judge intent; operator flow abuse on own accounts, reversible only",
            ),
            "ato" => (
                Manual,
                &[],
                "composite outcome class; proven via a chained primitive on own accounts, never credential attacks",
            ),
            "deserialization" => (
                Gap,
                &[],
                "no typed probe; detection-only review, stop at proof of sink — no gadget exploitation",
            ),
            "rce" => (
                Gap,
                &[],
                "no exploitation adapter by design; detection evidence only, minimum sufficient proof",
            ),
            "lfi" => (
                Manual,
                &[],
                "no typed probe; bounded read proof of a known-safe file only",
            ),
            _ => (Gap, &[], "operator-defined class; no typed adapter known"),
        };
    ClassSupport {
        status,
        tools,
        note,
    }
}

/// True when a typed adapter can test the class today (the hunt
/// planner routes only these; the rest are disclosed gaps).
pub fn class_has_adapter(class: &str) -> bool {
    class_support(class).status == ClassSupportStatus::Adapter
}

/// Applicable (class, auth-state) cells for one asset: the single
/// denominator definition shared by gaps, synthesis, benchmark.
pub fn applicable_cells(kind: &str, canonical: &str) -> Vec<(&'static str, &'static str)> {
    applicable_classes_for(kind, canonical)
        .into_iter()
        .flat_map(|class| {
            applicable_auth_states(class)
                .iter()
                .map(move |auth| (class, *auth))
        })
        .collect()
}

#[cfg(test)]
mod relevance_tests {
    use super::*;

    #[test]
    fn static_assets_have_no_cells() {
        for url in [
            "http://127.0.0.1:8080/dvwa/css/main.css",
            "http://h/logo.png",
            "http://h/README.md",
            "http://h/favicon.ico",
            "http://h/font.woff2",
        ] {
            assert!(is_static_asset(url), "{url}");
            assert!(applicable_cells("endpoint", url).is_empty(), "{url}");
        }
    }

    #[test]
    fn js_gets_secrets_cells_only() {
        let cells = applicable_classes_for("endpoint", "http://h/app.js?v=2");
        assert_eq!(cells, vec!["secrets", "info-disclosure"]);
    }

    #[test]
    fn parameterized_endpoint_gets_injection_classes() {
        let classes = applicable_classes_for(
            "endpoint",
            "http://127.0.0.1:8080/vulnerabilities/sqli/?id=1&Submit=Submit",
        );
        for expected in ["xss", "sqli", "ssrf", "ssti", "idor"] {
            assert!(classes.contains(&expected), "{expected} in {classes:?}");
        }
        assert!(!classes.contains(&"race"), "no race without state change");
        assert!(!classes.contains(&"smuggling"));
    }

    #[test]
    fn plain_endpoint_has_no_injection_or_idor() {
        let classes = applicable_classes_for("endpoint", "http://h/about");
        assert!(!classes.contains(&"xss"));
        assert!(!classes.contains(&"idor"));
        assert!(!classes.contains(&"race"));
        assert!(classes.is_empty(), "plain page: {classes:?}");
    }

    #[test]
    fn state_changing_auth_surface_gets_csrf_race_auth() {
        let classes = applicable_classes_for("endpoint", "http://h/login.php");
        for expected in ["csrf", "auth", "race"] {
            assert!(classes.contains(&expected), "{expected} in {classes:?}");
        }
        // Both auth-states count for auth-sensitive classes only.
        assert_eq!(applicable_auth_states("idor").len(), 2);
        assert_eq!(applicable_auth_states("xss").len(), 1);
    }

    #[test]
    fn numeric_path_segment_is_idor_surface() {
        assert!(class_applicable(
            "endpoint",
            "http://h/api/users/42",
            "idor"
        ));
        assert!(!class_applicable("endpoint", "http://h/api/users", "idor"));
    }
    #[test]
    fn wave_f_vocabulary_relevance_and_honest_support() {
        // New classes are in the vocabulary with honest status.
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
            assert!(KNOWN_VULN_CLASSES.contains(&class), "{class}");
            let support = class_support(class);
            assert_ne!(
                support.status,
                ClassSupportStatus::Adapter,
                "{class} must not claim an adapter it does not have"
            );
            assert!(!support.note.is_empty());
        }
        assert!(class_has_adapter("idor"));
        assert!(!class_has_adapter("oauth"));
        // Narrow relevance detectors.
        assert!(class_applicable(
            "endpoint",
            "http://h/oauth/authorize?client_id=x&redirect_uri=y",
            "oauth"
        ));
        assert!(class_applicable("endpoint", "http://h/api/token", "jwt"));
        assert!(class_applicable("endpoint", "http://h/graphql", "graphql"));
        assert!(class_applicable("endpoint", "http://h/import/xml", "xxe"));
        assert!(class_applicable(
            "endpoint",
            "http://h/checkout",
            "business-logic"
        ));
        assert!(class_applicable(
            "endpoint",
            "http://h/password/reset",
            "ato"
        ));
        assert!(class_applicable(
            "endpoint",
            "http://h/app?__viewstate=abc",
            "deserialization"
        ));
        assert!(class_applicable(
            "endpoint",
            "http://h/api/users?id=1",
            "cors"
        ));
        // Plain page gains none of the new cells.
        let plain = applicable_classes_for("endpoint", "http://h/about");
        assert!(plain.is_empty(), "{plain:?}");
        // Auth-state denominators.
        assert_eq!(applicable_auth_states("business-logic"), &["authenticated"]);
        assert_eq!(applicable_auth_states("ato").len(), 2);
        assert_eq!(
            trust_boundary("endpoint", "http://h/oauth/authorize", "unauthenticated"),
            "auth-flow"
        );
        assert_eq!(
            trust_boundary("endpoint", "http://h/checkout", "authenticated"),
            "payment"
        );
    }
}
