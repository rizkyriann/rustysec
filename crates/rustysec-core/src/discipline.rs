//! bb-methodology Wave C discipline gates (alignment plan §5,
//! BM-10..BM-14): false-positive discipline as deterministic Rust,
//! not prompt advice. Pure functions only — no network/process I/O
//! (core crate rule); callers supply entropy, bodies, samples, and
//! hashes, and persist the returned verdicts as evidence.
//!
//! Rejecting a candidate continues coverage; nothing here expands
//! scope or raises request volume. Timing volume is disclosed
//! before approval and the caller's rate ceiling still applies.

use serde::Serialize;
use std::fmt;
use std::str::FromStr;

// ------------------------------------------------------------ markers

/// Minimum marker length (BM-10).
pub const MIN_MARKER_LEN: usize = 8;
/// Generated marker length: comfortably above the minimum while
/// staying short enough for URLs/headers.
pub const GENERATED_MARKER_LEN: usize = 16;
/// Regeneration attempts before a marker search fails closed.
pub const MAX_MARKER_ATTEMPTS: u32 = 64;

/// English/protocol words that must never appear in a marker
/// (case-insensitive substring). A marker containing one can occur
/// naturally in a page, collide with protocol text, or read as a
/// payload keyword to a WAF — all false-positive sources.
pub const FORBIDDEN_MARKER_WORDS: &[&str] = &[
    "admin",
    "alert",
    "auth",
    "benchmark",
    "bypass",
    "callback",
    "canary",
    "cookie",
    "csrf",
    "data",
    "error",
    "example",
    "false",
    "http",
    "https",
    "idor",
    "internal",
    "javascript",
    "localhost",
    "login",
    "marker",
    "null",
    "password",
    "private",
    "probe",
    "public",
    "root",
    "rustysec",
    "script",
    "secret",
    "select",
    "session",
    "sleep",
    "sqli",
    "ssrf",
    "test",
    "token",
    "true",
    "union",
    "user",
    "value",
    "waitfor",
    "xss",
];

const MARKER_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

/// Why a marker is unacceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkerError {
    TooShort { len: usize },
    NotAlphanumeric,
    SingleAlphabetClass,
    RepeatedChar,
    ForbiddenWord(&'static str),
    BaselineCollision,
    AttemptsExhausted,
}

impl fmt::Display for MarkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MarkerError::TooShort { len } => {
                write!(f, "marker is {len} chars; minimum is {MIN_MARKER_LEN}")
            }
            MarkerError::NotAlphanumeric => {
                write!(f, "marker must be ASCII alphanumeric only")
            }
            MarkerError::SingleAlphabetClass => {
                write!(f, "marker must mix letters and digits")
            }
            MarkerError::RepeatedChar => write!(f, "marker is a single repeated character"),
            MarkerError::ForbiddenWord(word) => {
                write!(f, "marker contains forbidden word '{word}'")
            }
            MarkerError::BaselineCollision => {
                write!(
                    f,
                    "marker occurs naturally in the no-marker baseline response"
                )
            }
            MarkerError::AttemptsExhausted => {
                write!(
                    f,
                    "no acceptable marker in {MAX_MARKER_ATTEMPTS} attempts; failing closed"
                )
            }
        }
    }
}

/// Validate one marker against BM-10 (length, alphanumeric, mixed
/// letter/digit, no forbidden English/protocol word).
pub fn validate_marker(marker: &str) -> Result<(), MarkerError> {
    if marker.chars().count() < MIN_MARKER_LEN {
        return Err(MarkerError::TooShort { len: marker.len() });
    }
    if !marker.chars().all(|c| c.is_ascii_alphanumeric()) {
        return Err(MarkerError::NotAlphanumeric);
    }
    let has_letter = marker.chars().any(|c| c.is_ascii_alphabetic());
    let has_digit = marker.chars().any(|c| c.is_ascii_digit());
    if !has_letter || !has_digit {
        return Err(MarkerError::SingleAlphabetClass);
    }
    let mut chars = marker.chars();
    if let Some(first) = chars.next()
        && chars.all(|c| c == first)
    {
        return Err(MarkerError::RepeatedChar);
    }
    let lower = marker.to_ascii_lowercase();
    for word in FORBIDDEN_MARKER_WORDS {
        if lower.contains(word) {
            return Err(MarkerError::ForbiddenWord(word));
        }
    }
    Ok(())
}

/// Derive a marker from caller-supplied entropy bytes (OS random
/// via `new_id`, or a hash of a seed). Deterministic in the bytes;
/// validity is enforced by [`fresh_marker`], not assumed here.
pub fn marker_from_entropy(entropy: &[u8]) -> String {
    let mut out = String::with_capacity(GENERATED_MARKER_LEN);
    let mut state: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, byte) in entropy.iter().enumerate() {
        state ^= u64::from(*byte) << ((i % 8) * 8);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    if entropy.is_empty() {
        state ^= 0x9e37_79b9_7f4a_7c15;
    }
    for i in 0..GENERATED_MARKER_LEN {
        // xorshift64* step per character.
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let mixed = state.wrapping_mul(0x2545_f491_4f6c_dd1d);
        let idx = ((mixed >> 59) as usize + i) % MARKER_ALPHABET.len();
        out.push(MARKER_ALPHABET[idx] as char);
    }
    out
}

/// A marker that passed every BM-10 check, with its audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FreshMarker {
    pub marker: String,
    /// 1-based attempt that produced the accepted marker.
    pub attempts: u32,
    /// True when a no-marker baseline body was searched first.
    pub baseline_checked: bool,
    /// How many candidates were rejected for occurring naturally
    /// in the baseline (regenerated, never reused).
    pub baseline_collisions: u32,
}

/// Generate a marker, regenerating until it is valid and absent
/// from the no-marker `baseline` response (searched first, BM-10).
/// `next(attempt)` supplies candidate entropy per attempt; the
/// caller wires it to OS randomness or a seed hash. Fails closed
/// after [`MAX_MARKER_ATTEMPTS`].
pub fn fresh_marker(
    baseline: Option<&str>,
    mut next: impl FnMut(u32) -> Vec<u8>,
) -> Result<FreshMarker, MarkerError> {
    let mut collisions = 0u32;
    for attempt in 1..=MAX_MARKER_ATTEMPTS {
        let candidate = marker_from_entropy(&next(attempt));
        if validate_marker(&candidate).is_err() {
            continue;
        }
        if let Some(body) = baseline
            && marker_in_baseline(&candidate, body)
        {
            collisions += 1;
            continue;
        }
        return Ok(FreshMarker {
            marker: candidate,
            attempts: attempt,
            baseline_checked: baseline.is_some(),
            baseline_collisions: collisions,
        });
    }
    Err(MarkerError::AttemptsExhausted)
}

/// True when `marker` already occurs in a baseline body that was
/// fetched without the marker — reflection of it would prove
/// nothing. Case-insensitive: reflection checks downstream are
/// not uniformly case-sensitive either.
pub fn marker_in_baseline(marker: &str, baseline_body: &str) -> bool {
    !marker.is_empty()
        && baseline_body
            .to_ascii_lowercase()
            .contains(&marker.to_ascii_lowercase())
}

/// OOB marker sub-tagged per sink (BM-10): the callback token
/// itself identifies which sink fired, so one listener can serve
/// many probes without ambiguity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OobMarker {
    pub marker: String,
    /// Operator sink label, e.g. `ssrf-param-url`.
    pub sink: String,
    /// Token placed in the callback URL path: `<marker>-<sink>`.
    pub token: String,
}

pub fn oob_marker(marker: &str, sink: &str) -> Result<OobMarker, String> {
    validate_marker(marker).map_err(|e| e.to_string())?;
    let sink = sink.trim().to_ascii_lowercase();
    if sink.is_empty()
        || sink.len() > 32
        || !sink
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || sink.starts_with('-')
        || sink.ends_with('-')
    {
        return Err(format!(
            "invalid OOB sink label '{sink}' (1-32 chars of [a-z0-9-], no edge hyphens)"
        ));
    }
    Ok(OobMarker {
        token: format!("{marker}-{sink}"),
        marker: marker.to_string(),
        sink,
    })
}

/// Recover `(marker, sink)` from a callback token/path segment.
/// Returns `None` for anything that is not a well-formed
/// sub-tagged token, so stray listener hits are never attributed.
pub fn parse_oob_token(token: &str) -> Option<(String, String)> {
    let token = token.trim().trim_matches('/');
    let (marker, sink) = token.split_once('-')?;
    validate_marker(marker).ok()?;
    let parsed = oob_marker(marker, sink).ok()?;
    Some((parsed.marker, parsed.sink))
}

// ----------------------------------------------------------- body-diff

/// Volatile JSON/form keys whose values are normalized away before
/// diffing: timestamps, correlation/trace IDs, nonces. Anything
/// not listed is content and counts toward the diff.
pub const VOLATILE_KEYS: &[&str] = &[
    "timestamp",
    "ts",
    "time",
    "date",
    "created_at",
    "updated_at",
    "request_id",
    "requestid",
    "correlation_id",
    "correlationid",
    "trace_id",
    "traceid",
    "span_id",
    "spanid",
    "nonce",
    "csrf",
    "csrf_token",
    "_csrf",
    "authenticity_token",
    "request_token",
    "etag",
];

fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}

/// Replace volatile spans in `body` with stable placeholders so
/// two responses that differ only in timestamps / correlation IDs
/// / nonces normalize to the same text. Rules (disclosed in
/// evidence): volatile key values, UUIDs, ISO-8601 datetimes,
/// epoch seconds/millis in a plausible range, long hex strings
/// (≥24 chars). Short numbers and ordinary IDs are content.
pub fn normalize_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        // Volatile key value: "key": "value" | "key": 123 | key=value
        if let Some((consumed, rendered)) = match_volatile_key(&chars, i) {
            out.push_str(&rendered);
            i += consumed;
            continue;
        }
        // UUID 8-4-4-4-12 hex.
        if i + 36 <= chars.len() && is_uuid(&chars[i..i + 36]) {
            out.push_str("<uuid>");
            i += 36;
            continue;
        }
        // ISO-8601 datetime YYYY-MM-DD[T ]HH:MM:SS(.fff)(Z|±HH:MM)
        if let Some(len) = iso_datetime_len(&chars, i) {
            out.push_str("<datetime>");
            i += len;
            continue;
        }
        // Long hex run (>=24) or epoch number.
        if chars[i].is_ascii_alphanumeric() {
            let start = i;
            while i < chars.len() && chars[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let run: String = chars[start..i].iter().collect();
            if run.len() >= 24 && run.chars().all(is_hex) {
                out.push_str("<hex>");
            } else if is_epoch(&run) {
                out.push_str("<epoch>");
            } else {
                out.push_str(&run);
            }
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn is_uuid(s: &[char]) -> bool {
    s.len() == 36
        && s.iter().enumerate().all(|(idx, c)| match idx {
            8 | 13 | 18 | 23 => *c == '-',
            _ => is_hex(*c),
        })
}

fn digits(chars: &[char], start: usize, n: usize) -> bool {
    start + n <= chars.len() && chars[start..start + n].iter().all(|c| c.is_ascii_digit())
}

fn iso_datetime_len(chars: &[char], i: usize) -> Option<usize> {
    // YYYY-MM-DD
    if !(digits(chars, i, 4)
        && chars.get(i + 4) == Some(&'-')
        && digits(chars, i + 5, 2)
        && chars.get(i + 7) == Some(&'-')
        && digits(chars, i + 8, 2))
    {
        return None;
    }
    let mut len = 10;
    // Optional time part.
    if matches!(chars.get(i + len), Some('T') | Some(' '))
        && digits(chars, i + len + 1, 2)
        && chars.get(i + len + 3) == Some(&':')
        && digits(chars, i + len + 4, 2)
    {
        len += 6;
        if chars.get(i + len) == Some(&':') && digits(chars, i + len + 1, 2) {
            len += 3;
        }
        if chars.get(i + len) == Some(&'.') {
            let mut j = i + len + 1;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + len + 1 {
                len = j - i;
            }
        }
        match chars.get(i + len) {
            Some('Z') => len += 1,
            Some('+') | Some('-') if digits(chars, i + len + 1, 2) => {
                len += 3;
                if chars.get(i + len) == Some(&':') && digits(chars, i + len + 1, 2) {
                    len += 3;
                }
            }
            _ => {}
        }
    }
    Some(len)
}

fn is_epoch(run: &str) -> bool {
    // Epoch seconds (10 digits, 2017..2033-ish prefix 15..19) or
    // millis (13 digits, same prefix). Ordinary record IDs do not
    // start in this range at these lengths in practice; the rule
    // is disclosed wherever the diff is shown.
    (run.len() == 10 || run.len() == 13)
        && run.chars().all(|c| c.is_ascii_digit())
        && matches!(&run[..2], "15" | "16" | "17" | "18" | "19")
}

fn match_volatile_key(chars: &[char], i: usize) -> Option<(usize, String)> {
    // Key must start at a word boundary (quote or non-word char).
    if i > 0 && (chars[i - 1].is_ascii_alphanumeric() || chars[i - 1] == '_') {
        return None;
    }
    for key in VOLATILE_KEYS {
        let key_chars: Vec<char> = key.chars().collect();
        let mut j = i;
        if chars.get(j) == Some(&'"') || chars.get(j) == Some(&'\'') {
            j += 1;
        }
        if j + key_chars.len() > chars.len()
            || !chars[j..j + key_chars.len()]
                .iter()
                .zip(&key_chars)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            continue;
        }
        let mut k = j + key_chars.len();
        if chars.get(k) == Some(&'"') || chars.get(k) == Some(&'\'') {
            k += 1;
        }
        // Separator: ':' or '=' with optional spaces.
        let mut m = k;
        while chars.get(m) == Some(&' ') {
            m += 1;
        }
        if !matches!(chars.get(m), Some(':') | Some('=')) {
            continue;
        }
        m += 1;
        while chars.get(m) == Some(&' ') {
            m += 1;
        }
        // Value: quoted string, or bare token.
        let value_start = m;
        if matches!(chars.get(m), Some('"') | Some('\'')) {
            let quote = chars[m];
            m += 1;
            while m < chars.len() && chars[m] != quote {
                m += 1;
            }
            if m < chars.len() {
                m += 1;
            }
        } else {
            while m < chars.len()
                && (chars[m].is_ascii_alphanumeric() || matches!(chars[m], '-' | '.' | '_'))
            {
                m += 1;
            }
        }
        if m == value_start {
            continue;
        }
        let head: String = chars[i..value_start].iter().collect();
        return Some((m - i, format!("{head}<volatile>")));
    }
    None
}

/// How a test body differs from its baseline (BM-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyDiffClass {
    /// Byte-identical: not a bypass, whatever the status says.
    Identical,
    /// Differs only in volatile spans (timestamps/IDs/nonces).
    VolatileOnly,
    /// Small normalized diff (≤16 bytes changed): shown, classified,
    /// never silently rounded up to a bypass.
    SmallContent,
    /// Substantial normalized content difference.
    Content,
}

impl BodyDiffClass {
    pub fn as_str(&self) -> &'static str {
        match self {
            BodyDiffClass::Identical => "identical",
            BodyDiffClass::VolatileOnly => "volatile-only",
            BodyDiffClass::SmallContent => "small-content",
            BodyDiffClass::Content => "content",
        }
    }
}

/// Normalized body differential with retained hashes (BM-11).
/// Hashes are caller-computed (core has no hash dependency) and
/// cover both the raw and normalized bodies.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BodyDiff {
    pub class: BodyDiffClass,
    pub baseline_len: usize,
    pub test_len: usize,
    pub len_delta: i64,
    pub baseline_sha256: String,
    pub test_sha256: String,
    pub baseline_normalized_sha256: String,
    pub test_normalized_sha256: String,
    /// Bytes changed in the normalized bodies (prefix/suffix trim).
    pub normalized_changed_bytes: usize,
    /// First normalized difference, truncated; caller redacts.
    pub first_diff_excerpt: String,
    pub normalization: &'static str,
}

pub const NORMALIZATION_DISCLOSURE: &str = "volatile key values (timestamp/correlation/trace/nonce/csrf/etag), UUIDs, ISO-8601 datetimes, epoch s/ms, hex>=24 normalized; everything else is content";

/// Diff `test` against `baseline`. `hash` computes the retained
/// body hashes (SHA-256 hex in every caller).
pub fn body_diff(baseline: &str, test: &str, hash: impl Fn(&[u8]) -> String) -> BodyDiff {
    let baseline_norm = normalize_body(baseline);
    let test_norm = normalize_body(test);
    let (changed, excerpt) = normalized_change(&baseline_norm, &test_norm);
    let class = if baseline == test {
        BodyDiffClass::Identical
    } else if baseline_norm == test_norm {
        BodyDiffClass::VolatileOnly
    } else if changed <= 16 {
        BodyDiffClass::SmallContent
    } else {
        BodyDiffClass::Content
    };
    BodyDiff {
        class,
        baseline_len: baseline.len(),
        test_len: test.len(),
        len_delta: test.len() as i64 - baseline.len() as i64,
        baseline_sha256: hash(baseline.as_bytes()),
        test_sha256: hash(test.as_bytes()),
        baseline_normalized_sha256: hash(baseline_norm.as_bytes()),
        test_normalized_sha256: hash(test_norm.as_bytes()),
        normalized_changed_bytes: changed,
        first_diff_excerpt: excerpt,
        normalization: NORMALIZATION_DISCLOSURE,
    }
}

fn normalized_change(a: &str, b: &str) -> (usize, String) {
    if a == b {
        return (0, String::new());
    }
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let mut prefix = 0usize;
    while prefix < ab.len().min(bb.len()) && ab[prefix] == bb[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < (ab.len() - prefix).min(bb.len() - prefix)
        && ab[ab.len() - 1 - suffix] == bb[bb.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let changed_a = ab.len() - prefix - suffix;
    let changed_b = bb.len() - prefix - suffix;
    let start = prefix.saturating_sub(24);
    let excerpt = |s: &str| -> String {
        let end = (prefix + 40).min(s.len());
        let mut end = end;
        while end > start && !s.is_char_boundary(end) {
            end -= 1;
        }
        let mut start = start;
        while start < end && !s.is_char_boundary(start) {
            start += 1;
        }
        s[start..end].replace(['\n', '\r'], " ")
    };
    (
        changed_a.max(changed_b),
        format!("baseline~{:?} test~{:?}", excerpt(a), excerpt(b)),
    )
}

/// BM-11 gate: may this differential support a bypass/authz claim?
/// Byte-identical or volatile-only bodies never can, regardless
/// of status codes. A content diff is necessary, not sufficient —
/// the caller still needs the claim-specific proof.
pub fn bypass_claim_allowed(diff: &BodyDiff) -> (bool, &'static str) {
    match diff.class {
        BodyDiffClass::Identical => (
            false,
            "byte-identical body: not a bypass regardless of status (BM-11)",
        ),
        BodyDiffClass::VolatileOnly => (
            false,
            "body differs only in volatile spans (timestamp/correlation-ID/nonce): not a bypass (BM-11)",
        ),
        BodyDiffClass::SmallContent => (
            true,
            "small normalized content diff: classified and shown; claim needs the diff itself to be the protected content",
        ),
        BodyDiffClass::Content => (
            true,
            "normalized content diff present; status alone was not used",
        ),
    }
}

// -------------------------------------------------------------- timing

/// Minimum trials per group for any timing claim (BM-12).
pub const MIN_TIMING_TRIALS: usize = 10;
/// Signal threshold: suspect mean at least this many control
/// standard deviations above the control mean (BM-12).
pub const TIMING_SIGMA_THRESHOLD: f64 = 2.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TimingGroup {
    Control,
    Suspect,
}

impl TimingGroup {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimingGroup::Control => "control",
            TimingGroup::Suspect => "suspect",
        }
    }
}

impl FromStr for TimingGroup {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "control" => Ok(TimingGroup::Control),
            "suspect" => Ok(TimingGroup::Suspect),
            other => Err(format!(
                "invalid timing group '{other}' (expected control|suspect)"
            )),
        }
    }
}

/// One timed trial, in execution order.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct TimingSample {
    pub group: TimingGroup,
    pub millis: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct GroupStats {
    pub n: usize,
    pub mean_ms: f64,
    pub median_ms: f64,
    pub stddev_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
}

fn group_stats(values: &[f64]) -> GroupStats {
    let n = values.len();
    if n == 0 {
        return GroupStats {
            n: 0,
            mean_ms: 0.0,
            median_ms: 0.0,
            stddev_ms: 0.0,
            min_ms: 0.0,
            max_ms: 0.0,
        };
    }
    let mean = values.iter().sum::<f64>() / n as f64;
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median = if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    // Sample standard deviation (n-1); a single sample has none.
    let stddev = if n > 1 {
        (values.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1) as f64).sqrt()
    } else {
        0.0
    };
    GroupStats {
        n,
        mean_ms: mean,
        median_ms: median,
        stddev_ms: stddev,
        min_ms: sorted[0],
        max_ms: sorted[n - 1],
    }
}

/// Interleaved = the two groups alternate through the run instead
/// of one blocked batch after the other (drift would otherwise
/// masquerade as signal). Both groups must appear in each half
/// and no run may exceed half the smaller group.
pub fn timing_interleaved(samples: &[TimingSample]) -> bool {
    let control = samples
        .iter()
        .filter(|s| s.group == TimingGroup::Control)
        .count();
    let suspect = samples.len() - control;
    if control == 0 || suspect == 0 {
        return false;
    }
    let half = samples.len() / 2;
    let in_half =
        |slice: &[TimingSample], group: TimingGroup| slice.iter().any(|s| s.group == group);
    if !(in_half(&samples[..half], TimingGroup::Control)
        && in_half(&samples[..half], TimingGroup::Suspect)
        && in_half(&samples[half..], TimingGroup::Control)
        && in_half(&samples[half..], TimingGroup::Suspect))
    {
        return false;
    }
    let max_run_allowed = (control.min(suspect) / 2).max(2);
    let mut run = 1usize;
    for pair in samples.windows(2) {
        if pair[0].group == pair[1].group {
            run += 1;
            if run > max_run_allowed {
                return false;
            }
        } else {
            run = 1;
        }
    }
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimingLabel {
    /// n≥10 interleaved per group and suspect mean ≥2σ above
    /// control: a timing signal worth a candidate.
    Signal,
    /// Enough data, no signal: the slow trials are jitter.
    Jitter,
    /// Too few trials or not interleaved: no claim either way;
    /// single outliers are labelled jitter, never findings.
    Insufficient,
}

impl TimingLabel {
    pub fn as_str(&self) -> &'static str {
        match self {
            TimingLabel::Signal => "signal",
            TimingLabel::Jitter => "jitter",
            TimingLabel::Insufficient => "insufficient",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimingVerdict {
    pub label: TimingLabel,
    pub control: GroupStats,
    pub suspect: GroupStats,
    pub interleaved: bool,
    /// Total requests the sampling cost (volume disclosed).
    pub request_volume: usize,
    /// (suspect mean − control mean) / control σ, when σ > 0.
    pub sigma_above_control: Option<f64>,
    pub reason: String,
    pub disclosure: String,
}

/// BM-12 gate over samples in execution order.
pub fn analyze_timing(samples: &[TimingSample]) -> TimingVerdict {
    let control_values: Vec<f64> = samples
        .iter()
        .filter(|s| s.group == TimingGroup::Control)
        .map(|s| s.millis)
        .collect();
    let suspect_values: Vec<f64> = samples
        .iter()
        .filter(|s| s.group == TimingGroup::Suspect)
        .map(|s| s.millis)
        .collect();
    let control = group_stats(&control_values);
    let suspect = group_stats(&suspect_values);
    let interleaved = timing_interleaved(samples);
    let sigma = if control.stddev_ms > 0.0 {
        Some((suspect.mean_ms - control.mean_ms) / control.stddev_ms)
    } else {
        None
    };
    let disclosure = format!(
        "timing sampling: {} requests ({} control + {} suspect), interleaved={}, rate ceiling still applies; mean/median/sigma recorded, outliers labelled jitter",
        samples.len(),
        control.n,
        suspect.n,
        interleaved
    );
    let (label, reason) = if control.n < MIN_TIMING_TRIALS || suspect.n < MIN_TIMING_TRIALS {
        (
            TimingLabel::Insufficient,
            format!(
                "n>={MIN_TIMING_TRIALS} interleaved trials per group required (control n={}, suspect n={}); single outliers are jitter, never findings (BM-12)",
                control.n, suspect.n
            ),
        )
    } else if !interleaved {
        (
            TimingLabel::Insufficient,
            "trials were not interleaved (blocked batches let drift masquerade as signal); re-run interleaved in randomized order (BM-12)".to_string(),
        )
    } else if suspect.mean_ms >= control.mean_ms + TIMING_SIGMA_THRESHOLD * control.stddev_ms
        && suspect.mean_ms > control.mean_ms
        && suspect.median_ms > control.median_ms
    {
        (
            TimingLabel::Signal,
            format!(
                "suspect mean {:.1}ms is >= {:.0} sigma above control mean {:.1}ms (control sigma {:.1}ms, medians {:.1} vs {:.1}ms)",
                suspect.mean_ms,
                TIMING_SIGMA_THRESHOLD,
                control.mean_ms,
                control.stddev_ms,
                suspect.median_ms,
                control.median_ms
            ),
        )
    } else {
        (
            TimingLabel::Jitter,
            format!(
                "suspect mean {:.1}ms is not >= {:.0} sigma above control mean {:.1}ms (control sigma {:.1}ms); slow trials labelled jitter, not a finding (BM-12)",
                suspect.mean_ms, TIMING_SIGMA_THRESHOLD, control.mean_ms, control.stddev_ms
            ),
        )
    };
    TimingVerdict {
        label,
        control,
        suspect,
        interleaved,
        request_volume: samples.len(),
        sigma_above_control: sigma,
        reason,
        disclosure,
    }
}

/// A pre-approval timing plan: interleaved randomized execution
/// order plus the volume disclosure shown before approval.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct TimingPlan {
    pub trials_per_group: usize,
    /// Execution order; deterministic in `seed` so the approved
    /// plan is the executed plan.
    pub order: Vec<TimingGroup>,
    pub request_volume: usize,
    pub disclosure: String,
}

pub fn timing_plan(trials_per_group: usize, seed: &[u8]) -> Result<TimingPlan, String> {
    if trials_per_group < MIN_TIMING_TRIALS {
        return Err(format!(
            "timing claims need n>={MIN_TIMING_TRIALS} trials per group; {trials_per_group} requested (BM-12)"
        ));
    }
    if trials_per_group > 200 {
        return Err("timing trials per group capped at 200 (volume bound)".into());
    }
    // Start strictly alternating, then apply seeded adjacent swaps
    // that keep the sequence interleaved by construction.
    let mut order: Vec<TimingGroup> = (0..trials_per_group * 2)
        .map(|i| {
            if i % 2 == 0 {
                TimingGroup::Control
            } else {
                TimingGroup::Suspect
            }
        })
        .collect();
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for byte in seed {
        state ^= u64::from(*byte);
        state = state.wrapping_mul(0x0000_0100_0000_01b3);
    }
    for _ in 0..order.len() * 2 {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let i = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % (order.len() - 1);
        order.swap(i, i + 1);
        // Undo a swap that breaks interleaving (long same-group run).
        let samples: Vec<TimingSample> = order
            .iter()
            .map(|g| TimingSample {
                group: *g,
                millis: 0.0,
            })
            .collect();
        if !timing_interleaved(&samples) {
            order.swap(i, i + 1);
        }
    }
    Ok(TimingPlan {
        trials_per_group,
        request_volume: order.len(),
        disclosure: format!(
            "timing plan: {} requests ({} control + {} suspect) interleaved in randomized order; rate ceiling still applies; signal requires suspect mean >= {:.0} sigma above control",
            order.len(),
            trials_per_group,
            trials_per_group,
            TIMING_SIGMA_THRESHOLD
        ),
        order,
    })
}

// ------------------------------------------------------- layer ordering

/// Simplest well-formed JSON body for the layer-ordering retest.
pub const WELL_FORMED_RETEST_BODY: &str = "{}";

/// Which layer answered a probe (plan §5 layer-ordering trap).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ResponseLayer {
    /// Parser/sanitizer rejected the shape before auth/domain ran.
    ParserSanitizer,
    /// Domain field validation (the request reached app logic).
    DomainField,
    /// Edge/WAF answered, not the origin.
    EdgeWaf,
    /// Authentication/authorization denied the request.
    AuthDenied,
    /// 2xx from the origin.
    Success,
    Unknown,
}

impl ResponseLayer {
    pub fn as_str(&self) -> &'static str {
        match self {
            ResponseLayer::ParserSanitizer => "parser-sanitizer",
            ResponseLayer::DomainField => "domain-field",
            ResponseLayer::EdgeWaf => "edge-waf",
            ResponseLayer::AuthDenied => "auth-denied",
            ResponseLayer::Success => "success",
            ResponseLayer::Unknown => "unknown",
        }
    }
}

const EDGE_SIGNATURES: &[&str] = &[
    "cloudflare",
    "attention required",
    "checking your browser",
    "akamai",
    "access denied",
    "request blocked",
    "blocked by",
    "web application firewall",
    "waf",
    "captcha",
    "bot detection",
    "incapsula",
    "imperva",
    "sucuri",
    "mod_security",
    "modsecurity",
];

const PARSER_SIGNATURES: &[&str] = &[
    "invalid json",
    "json parse",
    "parse error",
    "unexpected token",
    "unexpected end of",
    "malformed",
    "syntaxerror",
    "failed to parse",
    "invalid request body",
    "body is not valid",
    "unsupported media type",
    "content-type",
    "unrecognized field",
    "unknown field",
    "deserialization",
    "cannot deserialize",
];

const DOMAIN_SIGNATURES: &[&str] = &[
    "is required",
    "field required",
    "must be",
    "invalid value",
    "validation failed",
    "validation error",
    "unprocessable",
    "missing required",
    "too short",
    "too long",
    "out of range",
];

/// Classify which layer produced a response. Edge/WAF wins over
/// parser/domain (an edge block page can echo either vocabulary);
/// auth wins over domain (a login wall proves nothing about
/// fields). Heuristic and disclosed as such in evidence.
pub fn classify_response_layer(status: u64, body: &str) -> ResponseLayer {
    let lower = body.to_ascii_lowercase();
    if EDGE_SIGNATURES.iter().any(|s| lower.contains(s)) && matches!(status, 403 | 406 | 429 | 503)
    {
        return ResponseLayer::EdgeWaf;
    }
    if status == 401
        || (status == 403
            && (lower.contains("unauthorized")
                || lower.contains("forbidden")
                || lower.contains("login")
                || lower.contains("sign in")
                || lower.contains("authentication")))
        || ((300..400).contains(&status) && (lower.contains("login") || lower.contains("sign in")))
    {
        return ResponseLayer::AuthDenied;
    }
    if status == 415 || PARSER_SIGNATURES.iter().any(|s| lower.contains(s)) {
        return ResponseLayer::ParserSanitizer;
    }
    if status == 422 || DOMAIN_SIGNATURES.iter().any(|s| lower.contains(s)) {
        return ResponseLayer::DomainField;
    }
    if (200..300).contains(&status) {
        return ResponseLayer::Success;
    }
    ResponseLayer::Unknown
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LayerOrderingVerdict {
    pub malformed_layer: ResponseLayer,
    pub well_formed_layer: Option<ResponseLayer>,
    /// True until the `{}` retest has been run: a validation error
    /// from a malformed body proves nothing about auth.
    pub requires_well_formed_retest: bool,
    /// May the pair support an auth-bypass claim? Only when the
    /// well-formed retest reached domain/success — and even then
    /// the body-diff gate (BM-11) still applies.
    pub bypass_claim_allowed: bool,
    pub reason: String,
    pub retest_body: &'static str,
}

/// Layer-ordering trap check: compare the malformed-body response
/// with the simplest well-formed (`{}`) retest. `well_formed` is
/// `None` when the retest has not run yet.
pub fn layer_ordering_check(
    malformed: (u64, &str),
    well_formed: Option<(u64, &str)>,
) -> LayerOrderingVerdict {
    let malformed_layer = classify_response_layer(malformed.0, malformed.1);
    let Some((status, body)) = well_formed else {
        return LayerOrderingVerdict {
            malformed_layer,
            well_formed_layer: None,
            requires_well_formed_retest: true,
            bypass_claim_allowed: false,
            reason: format!(
                "malformed body answered by {} layer; validation errors from malformed bodies do not prove auth bypass — re-test with the simplest well-formed body {} first",
                malformed_layer.as_str(),
                WELL_FORMED_RETEST_BODY
            ),
            retest_body: WELL_FORMED_RETEST_BODY,
        };
    };
    let well_layer = classify_response_layer(status, body);
    let (allowed, reason) = match well_layer {
        ResponseLayer::AuthDenied => (
            false,
            "well-formed {} retest is auth-denied: the malformed-body validation error was a layer-ordering trap, not a bypass".to_string(),
        ),
        ResponseLayer::EdgeWaf => (
            false,
            "well-formed {} retest was answered by the edge/WAF, not the origin: no bypass claim".to_string(),
        ),
        ResponseLayer::ParserSanitizer => (
            false,
            "even the well-formed {} body is rejected by the parser/sanitizer layer: auth was never reached, no bypass claim".to_string(),
        ),
        ResponseLayer::DomainField => (
            true,
            "well-formed {} reached domain field validation (past auth/parser): bypass claim may proceed to the body-diff gate".to_string(),
        ),
        ResponseLayer::Success => (
            true,
            "well-formed {} succeeded: bypass claim may proceed to the body-diff gate (status alone never validates)".to_string(),
        ),
        ResponseLayer::Unknown => (
            false,
            "well-formed {} response layer is unknown: fail closed, no bypass claim".to_string(),
        ),
    };
    LayerOrderingVerdict {
        malformed_layer,
        well_formed_layer: Some(well_layer),
        requires_well_formed_retest: false,
        bypass_claim_allowed: allowed,
        reason,
        retest_body: WELL_FORMED_RETEST_BODY,
    }
}

// ---------------------------------------------------- iteration ledger

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum IterationOutcome {
    Completed,
    Failed,
    Skipped,
}

impl IterationOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            IterationOutcome::Completed => "completed",
            IterationOutcome::Failed => "failed",
            IterationOutcome::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IterationItem {
    pub label: String,
    pub outcome: IterationOutcome,
    pub detail: String,
}

/// Typed iteration accounting (BM-13): every multi-item probe
/// records expected vs actual with per-item results. Silent
/// zero-iteration success is impossible: a shortfall is always
/// disclosed and blocks a clean-success verdict.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IterationLedger {
    pub expected: usize,
    pub items: Vec<IterationItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IterationSummary {
    pub expected: usize,
    pub actual: usize,
    pub completed: usize,
    pub failed: usize,
    pub skipped: usize,
    pub shortfall: usize,
    /// Present whenever actual < expected or any item failed.
    pub disclosure: Option<String>,
    /// True only when every expected item completed.
    pub clean_success: bool,
}

impl IterationLedger {
    pub fn new(expected: usize) -> Self {
        Self {
            expected,
            items: Vec::new(),
        }
    }

    pub fn record(
        &mut self,
        label: impl Into<String>,
        outcome: IterationOutcome,
        detail: impl Into<String>,
    ) {
        self.items.push(IterationItem {
            label: label.into(),
            outcome,
            detail: detail.into(),
        });
    }

    pub fn summary(&self) -> IterationSummary {
        let actual = self.items.len();
        let count = |o: IterationOutcome| self.items.iter().filter(|i| i.outcome == o).count();
        let completed = count(IterationOutcome::Completed);
        let failed = count(IterationOutcome::Failed);
        let skipped = count(IterationOutcome::Skipped);
        let shortfall = self.expected.saturating_sub(actual);
        let disclosure = if shortfall > 0 || failed > 0 {
            Some(format!(
                "iteration shortfall disclosed: expected {}, actual {} ({} completed, {} failed, {} skipped); {} item(s) never ran — result is not a clean success (BM-13)",
                self.expected, actual, completed, failed, skipped, shortfall
            ))
        } else {
            None
        };
        IterationSummary {
            expected: self.expected,
            actual,
            completed,
            failed,
            skipped,
            shortfall,
            disclosure,
            clean_success: shortfall == 0 && failed == 0 && skipped == 0 && actual == self.expected,
        }
    }
}

// -------------------------------------------------- candidate lifecycle

/// Candidate state machine (BM-14):
/// `hypothesis → signal → reproduced → chain-proven → 7q-passed →
/// report-ready`, plus first-class `rejected` / `retracted`.
/// Forward movement is one step at a time; terminal states never
/// resurrect (a revived idea is a new candidate, history intact).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CandidateState {
    Hypothesis,
    Signal,
    Reproduced,
    ChainProven,
    SevenQPassed,
    ReportReady,
    Rejected,
    Retracted,
}

pub const CANDIDATE_STATES: &[&str] = &[
    "hypothesis",
    "signal",
    "reproduced",
    "chain-proven",
    "7q-passed",
    "report-ready",
    "rejected",
    "retracted",
];

impl CandidateState {
    pub fn as_str(&self) -> &'static str {
        match self {
            CandidateState::Hypothesis => "hypothesis",
            CandidateState::Signal => "signal",
            CandidateState::Reproduced => "reproduced",
            CandidateState::ChainProven => "chain-proven",
            CandidateState::SevenQPassed => "7q-passed",
            CandidateState::ReportReady => "report-ready",
            CandidateState::Rejected => "rejected",
            CandidateState::Retracted => "retracted",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, CandidateState::Rejected | CandidateState::Retracted)
    }

    /// The single legal forward step, if any.
    pub fn next_forward(&self) -> Option<CandidateState> {
        match self {
            CandidateState::Hypothesis => Some(CandidateState::Signal),
            CandidateState::Signal => Some(CandidateState::Reproduced),
            CandidateState::Reproduced => Some(CandidateState::ChainProven),
            CandidateState::ChainProven => Some(CandidateState::SevenQPassed),
            CandidateState::SevenQPassed => Some(CandidateState::ReportReady),
            CandidateState::ReportReady | CandidateState::Rejected | CandidateState::Retracted => {
                None
            }
        }
    }
}

impl FromStr for CandidateState {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hypothesis" => Ok(CandidateState::Hypothesis),
            "signal" => Ok(CandidateState::Signal),
            "reproduced" => Ok(CandidateState::Reproduced),
            "chain-proven" => Ok(CandidateState::ChainProven),
            "7q-passed" => Ok(CandidateState::SevenQPassed),
            "report-ready" => Ok(CandidateState::ReportReady),
            "rejected" => Ok(CandidateState::Rejected),
            "retracted" => Ok(CandidateState::Retracted),
            other => Err(format!(
                "invalid candidate state '{other}' (expected {})",
                CANDIDATE_STATES.join("|")
            )),
        }
    }
}

/// Evidence a transition must carry. Forward steps need an
/// evidence reference (evidence/proof/gate/report id); rejection
/// needs a reason; retraction needs the full first-class record
/// (original signal, disproving evidence, why it looked like a
/// bug) — the date is stamped by storage.
#[derive(Debug, Clone, Default)]
pub struct CandidateTransition {
    pub reason: Option<String>,
    pub evidence_ref: Option<String>,
    pub original_signal: Option<String>,
    pub disproving_evidence: Option<String>,
    pub why_looked_like_bug: Option<String>,
}

fn present(value: &Option<String>) -> bool {
    value.as_deref().is_some_and(|v| !v.trim().is_empty())
}

/// Validate a candidate transition. Returns the reason it is
/// refused; nothing is mutated here.
pub fn validate_candidate_transition(
    from: CandidateState,
    to: CandidateState,
    input: &CandidateTransition,
) -> Result<(), String> {
    if from == to {
        return Err(format!("candidate is already {}", from.as_str()));
    }
    if from.is_terminal() {
        return Err(format!(
            "candidate is {} (terminal, first-class history); a revived idea is a new candidate, never a resurrection (BM-14)",
            from.as_str()
        ));
    }
    match to {
        CandidateState::Rejected => {
            if !present(&input.reason) {
                return Err("rejection requires --reason (why the candidate died)".into());
            }
            Ok(())
        }
        CandidateState::Retracted => {
            let missing: Vec<&str> = [
                ("original signal", &input.original_signal),
                ("disproving evidence", &input.disproving_evidence),
                ("why it looked like a bug", &input.why_looked_like_bug),
            ]
            .iter()
            .filter(|(_, v)| !present(v))
            .map(|(name, _)| *name)
            .collect();
            if !missing.is_empty() {
                return Err(format!(
                    "retraction is first-class and requires: {} (plus the recorded date); silent deletes are impossible (BM-14)",
                    missing.join(", ")
                ));
            }
            Ok(())
        }
        _ => {
            if from.next_forward() != Some(to) {
                return Err(format!(
                    "illegal candidate transition {} -> {}: forward movement is one step (hypothesis -> signal -> reproduced -> chain-proven -> 7q-passed -> report-ready), or rejected/retracted (BM-14)",
                    from.as_str(),
                    to.as_str()
                ));
            }
            if !present(&input.evidence_ref) {
                return Err(format!(
                    "{} requires an evidence reference (--evidence <id>): model opinion never advances a candidate",
                    to.as_str()
                ));
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(bytes: &[u8]) -> String {
        // Test double: length+checksum shaped like a hash slot.
        format!(
            "{:016x}",
            bytes
                .iter()
                .fold(0u64, |a, b| a.wrapping_mul(31) ^ u64::from(*b))
        )
    }

    #[test]
    fn marker_rules_forbidden_and_shape() {
        assert!(validate_marker("q7x2k9m4z8").is_ok());
        assert_eq!(
            validate_marker("q7x2k9"),
            Err(MarkerError::TooShort { len: 6 })
        );
        assert_eq!(
            validate_marker("q7x2k9m4!z"),
            Err(MarkerError::NotAlphanumeric)
        );
        assert_eq!(
            validate_marker("abcdefghij"),
            Err(MarkerError::SingleAlphabetClass)
        );
        assert_eq!(
            validate_marker("1111111111"),
            Err(MarkerError::SingleAlphabetClass)
        );
        // English/protocol words anywhere in the marker fail.
        for bad in [
            "rustysecmarker12",
            "xxtestxx99",
            "admin12345",
            "zzhttpszz1",
            "q7script99",
            "zzsleepzz1",
        ] {
            assert!(
                matches!(validate_marker(bad), Err(MarkerError::ForbiddenWord(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn marker_generation_baseline_collision_regenerates() {
        // Baseline contains the first candidate: it must be
        // regenerated, never reused (BM-10 fixture).
        let first = marker_from_entropy(b"seed-attempt-1");
        let baseline = format!("<html>natural {first} content</html>");
        let fresh = fresh_marker(Some(&baseline), |attempt| {
            format!("seed-attempt-{attempt}").into_bytes()
        })
        .unwrap();
        assert_ne!(fresh.marker, first);
        assert!(fresh.baseline_checked);
        assert_eq!(fresh.baseline_collisions, 1);
        assert!(fresh.attempts >= 2);
        validate_marker(&fresh.marker).unwrap();
        assert!(!marker_in_baseline(&fresh.marker, &baseline));
        // No baseline: still valid, honestly unchecked.
        let unchecked = fresh_marker(None, |a| format!("s{a}").into_bytes()).unwrap();
        assert!(!unchecked.baseline_checked);
        validate_marker(&unchecked.marker).unwrap();
        // Generated markers are >=8 and alphanumeric by construction.
        for i in 0..50 {
            let m = fresh_marker(None, |a| format!("entropy-{i}-{a}").into_bytes()).unwrap();
            assert!(m.marker.len() >= MIN_MARKER_LEN);
            validate_marker(&m.marker).unwrap();
        }
    }

    #[test]
    fn oob_subtag_identifies_sink() {
        let marker = fresh_marker(None, |a| format!("oob-{a}").into_bytes())
            .unwrap()
            .marker;
        let tagged = oob_marker(&marker, "ssrf-param-url").unwrap();
        assert_eq!(tagged.token, format!("{marker}-ssrf-param-url"));
        assert_eq!(
            parse_oob_token(&tagged.token),
            Some((marker.clone(), "ssrf-param-url".to_string()))
        );
        assert_eq!(parse_oob_token("/not-a-token/"), None);
        assert!(oob_marker(&marker, "Bad Sink!").is_err());
        assert!(oob_marker("test12345", "ssrf").is_err());
    }

    #[test]
    fn body_diff_identical_and_volatile_never_bypass() {
        let baseline = r#"{"user":"alice","ts":1735689600,"request_id":"550e8400-e29b-41d4-a716-446655440000"}"#;
        // Byte-identical despite a different status upstream.
        let same = body_diff(baseline, baseline, hash);
        assert_eq!(same.class, BodyDiffClass::Identical);
        assert!(!bypass_claim_allowed(&same).0);
        assert_eq!(same.baseline_sha256, same.test_sha256);
        // ~5-byte volatile diff: timestamp/correlation only.
        let volatile = r#"{"user":"alice","ts":1735689605,"request_id":"550e8400-e29b-41d4-a716-446655440001"}"#;
        let diff = body_diff(baseline, volatile, hash);
        assert_eq!(diff.class, BodyDiffClass::VolatileOnly);
        assert!(!bypass_claim_allowed(&diff).0);
        assert_ne!(diff.baseline_sha256, diff.test_sha256);
        assert_eq!(
            diff.baseline_normalized_sha256, diff.test_normalized_sha256,
            "normalized hashes retained and equal for volatile-only"
        );
        // Real content diff of similar size is classified, shown.
        let content = r#"{"user":"bob99","ts":1735689600,"request_id":"550e8400-e29b-41d4-a716-446655440000"}"#;
        let diff = body_diff(baseline, content, hash);
        assert_eq!(diff.class, BodyDiffClass::SmallContent);
        assert!(bypass_claim_allowed(&diff).0);
        assert!(diff.first_diff_excerpt.contains("alice"));
        assert!(diff.normalized_changed_bytes > 0);
        // Substantial content.
        let big = body_diff(
            baseline,
            r#"{"user":"alice","role":"administrator","balance":99999,"email":"a@example.com"}"#,
            hash,
        );
        assert_eq!(big.class, BodyDiffClass::Content);
        // ISO datetime + long hex normalize away.
        let a = "at 2026-12-12T10:00:00Z id abcdef0123456789abcdef0123456789 done";
        let b = "at 2026-12-12T10:00:07Z id 0123456789abcdef0123456789abcdef done";
        assert_eq!(body_diff(a, b, hash).class, BodyDiffClass::VolatileOnly);
    }

    fn interleaved(control: &[f64], suspect: &[f64]) -> Vec<TimingSample> {
        let mut out = Vec::new();
        for i in 0..control.len().max(suspect.len()) {
            if let Some(v) = control.get(i) {
                out.push(TimingSample {
                    group: TimingGroup::Control,
                    millis: *v,
                });
            }
            if let Some(v) = suspect.get(i) {
                out.push(TimingSample {
                    group: TimingGroup::Suspect,
                    millis: *v,
                });
            }
        }
        out
    }

    #[test]
    fn timing_signal_jitter_and_insufficient() {
        let control = [
            100.0, 102.0, 98.0, 101.0, 99.0, 100.0, 103.0, 97.0, 100.0, 101.0,
        ];
        // Clear signal: suspect ~300ms, tight control sigma.
        let suspect = [
            300.0, 305.0, 295.0, 302.0, 298.0, 301.0, 299.0, 303.0, 297.0, 300.0,
        ];
        let verdict = analyze_timing(&interleaved(&control, &suspect));
        assert_eq!(verdict.label, TimingLabel::Signal);
        assert_eq!(verdict.request_volume, 20);
        assert!(verdict.interleaved);
        assert!(verdict.sigma_above_control.unwrap() > 2.0);
        assert!((verdict.control.median_ms - 100.0).abs() < 1.0);
        assert!(verdict.disclosure.contains("20 requests"));
        // One huge outlier, rest identical: jitter, never a finding.
        let mut jitter = control;
        jitter[3] = 5000.0;
        let verdict = analyze_timing(&interleaved(&control, &jitter));
        assert_eq!(verdict.label, TimingLabel::Jitter, "{}", verdict.reason);
        // n<10: insufficient even with a huge gap.
        let verdict = analyze_timing(&interleaved(&control[..5], &suspect[..5]));
        assert_eq!(verdict.label, TimingLabel::Insufficient);
        // Blocked batches (all control, then all suspect): refused.
        let mut blocked: Vec<TimingSample> = control
            .iter()
            .map(|v| TimingSample {
                group: TimingGroup::Control,
                millis: *v,
            })
            .collect();
        blocked.extend(suspect.iter().map(|v| TimingSample {
            group: TimingGroup::Suspect,
            millis: *v,
        }));
        let verdict = analyze_timing(&blocked);
        assert_eq!(verdict.label, TimingLabel::Insufficient);
        assert!(!verdict.interleaved);
    }

    #[test]
    fn timing_plan_interleaved_randomized_volume_disclosed() {
        assert!(timing_plan(9, b"seed").is_err());
        let plan = timing_plan(10, b"seed").unwrap();
        assert_eq!(plan.request_volume, 20);
        assert!(plan.disclosure.contains("20 requests"));
        let samples: Vec<TimingSample> = plan
            .order
            .iter()
            .map(|g| TimingSample {
                group: *g,
                millis: 0.0,
            })
            .collect();
        assert!(timing_interleaved(&samples));
        // Deterministic in the seed: approved plan == executed plan.
        assert_eq!(plan.order, timing_plan(10, b"seed").unwrap().order);
    }

    #[test]
    fn layer_ordering_trap_requires_well_formed_retest() {
        // Malformed body -> parser error; no retest yet: no claim.
        let verdict = layer_ordering_check((400, "Invalid JSON: unexpected token"), None);
        assert_eq!(verdict.malformed_layer, ResponseLayer::ParserSanitizer);
        assert!(verdict.requires_well_formed_retest);
        assert!(!verdict.bypass_claim_allowed);
        assert_eq!(verdict.retest_body, "{}");
        // {} retest auth-denied: it was a trap.
        let verdict = layer_ordering_check(
            (400, "Invalid JSON: unexpected token"),
            Some((401, "unauthorized")),
        );
        assert_eq!(verdict.well_formed_layer, Some(ResponseLayer::AuthDenied));
        assert!(!verdict.bypass_claim_allowed);
        // {} reaches domain validation: may proceed to body-diff.
        let verdict =
            layer_ordering_check((400, "malformed body"), Some((422, "email is required")));
        assert_eq!(verdict.well_formed_layer, Some(ResponseLayer::DomainField));
        assert!(verdict.bypass_claim_allowed);
        // Edge/WAF is not the origin.
        let verdict = layer_ordering_check(
            (403, "Attention Required! Cloudflare"),
            Some((403, "request blocked by WAF")),
        );
        assert_eq!(verdict.well_formed_layer, Some(ResponseLayer::EdgeWaf));
        assert!(!verdict.bypass_claim_allowed);
    }

    #[test]
    fn iteration_shortfall_disclosed_never_silent_zero() {
        let mut ledger = IterationLedger::new(4);
        let summary = ledger.summary();
        assert_eq!(summary.actual, 0);
        assert_eq!(summary.shortfall, 4);
        assert!(!summary.clean_success);
        assert!(summary.disclosure.unwrap().contains("expected 4, actual 0"));
        ledger.record("id-1", IterationOutcome::Completed, "200");
        ledger.record("id-2", IterationOutcome::Failed, "timeout");
        let summary = ledger.summary();
        assert_eq!(summary.shortfall, 2);
        assert!(!summary.clean_success);
        assert!(summary.disclosure.is_some());
        let mut full = IterationLedger::new(2);
        full.record("a", IterationOutcome::Completed, "");
        full.record("b", IterationOutcome::Completed, "");
        let summary = full.summary();
        assert!(summary.clean_success);
        assert!(summary.disclosure.is_none());
    }

    #[test]
    fn candidate_state_machine_steps_and_terminals() {
        let ev = CandidateTransition {
            evidence_ref: Some("ev_123".into()),
            ..Default::default()
        };
        // Full forward path, one step at a time.
        let mut state = CandidateState::Hypothesis;
        for next in [
            CandidateState::Signal,
            CandidateState::Reproduced,
            CandidateState::ChainProven,
            CandidateState::SevenQPassed,
            CandidateState::ReportReady,
        ] {
            validate_candidate_transition(state, next, &ev).unwrap();
            state = next;
        }
        // Skipping steps is illegal.
        assert!(
            validate_candidate_transition(
                CandidateState::Hypothesis,
                CandidateState::Reproduced,
                &ev
            )
            .is_err()
        );
        assert!(
            validate_candidate_transition(
                CandidateState::Reproduced,
                CandidateState::SevenQPassed,
                &ev
            )
            .is_err()
        );
        // Forward without evidence is illegal.
        assert!(
            validate_candidate_transition(
                CandidateState::Hypothesis,
                CandidateState::Signal,
                &CandidateTransition::default()
            )
            .is_err()
        );
        // Rejection needs a reason; retraction needs the full record.
        assert!(
            validate_candidate_transition(
                CandidateState::Signal,
                CandidateState::Rejected,
                &CandidateTransition::default()
            )
            .is_err()
        );
        let reject = CandidateTransition {
            reason: Some("body-identical, volatile-only diff".into()),
            ..Default::default()
        };
        validate_candidate_transition(CandidateState::Signal, CandidateState::Rejected, &reject)
            .unwrap();
        let partial_retract = CandidateTransition {
            original_signal: Some("403 -> 200 on /admin".into()),
            ..Default::default()
        };
        let err = validate_candidate_transition(
            CandidateState::Reproduced,
            CandidateState::Retracted,
            &partial_retract,
        )
        .unwrap_err();
        assert!(err.contains("disproving evidence"), "{err}");
        let retract = CandidateTransition {
            original_signal: Some("403 -> 200 on /admin".into()),
            disproving_evidence: Some("ev_999 body-identical login page".into()),
            why_looked_like_bug: Some("status-only check".into()),
            ..Default::default()
        };
        validate_candidate_transition(
            CandidateState::Reproduced,
            CandidateState::Retracted,
            &retract,
        )
        .unwrap();
        // Terminal states never resurrect.
        assert!(
            validate_candidate_transition(CandidateState::Retracted, CandidateState::Signal, &ev)
                .is_err()
        );
        assert_eq!(
            "7q-passed".parse::<CandidateState>().unwrap(),
            CandidateState::SevenQPassed
        );
    }
}
