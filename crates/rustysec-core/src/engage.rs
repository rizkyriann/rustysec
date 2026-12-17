//! Autonomous engage planner primitives (AX-8/AX-13/AX-17): hypothesis
//! ledger, deterministic anti-loop, proof detection, lab pre-approval
//! validation. General capabilities only; no benchmark-specific logic.
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HypothesisStatus {
    Open,
    Testing,
    Confirmed,
    Rejected,
}
impl HypothesisStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Testing => "testing",
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(Self::Open),
            "testing" => Some(Self::Testing),
            "confirmed" => Some(Self::Confirmed),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hypothesis {
    pub id: String,
    pub vuln_class: String,
    pub target: String,
    pub statement: String,
    pub status: HypothesisStatus,
    pub evidence_for: Vec<String>,
    pub evidence_against: Vec<String>,
    pub probes: u32,
    pub tokens: u64,
}

/// Persistent-ledger model; storage mirrors this shape in SQLite.
#[derive(Debug, Default, Clone)]
pub struct Ledger {
    pub hypotheses: Vec<Hypothesis>,
    seen_requests: HashSet<String>,
    probes_since_progress: u32,
}

pub fn request_hash(method: &str, url: &str, body: &str) -> String {
    // FNV-1a; dedupe only, not a security boundary.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in format!("{} {} {}", method.to_uppercase(), url, body).bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

impl Ledger {
    pub fn add(&mut self, id: &str, class: &str, target: &str, statement: &str) -> bool {
        if self.hypotheses.iter().any(|h| {
            h.vuln_class == class && h.target == target && h.status != HypothesisStatus::Rejected
        }) {
            return false;
        }
        self.hypotheses.push(Hypothesis {
            id: id.into(),
            vuln_class: class.into(),
            target: target.into(),
            statement: statement.into(),
            status: HypothesisStatus::Open,
            evidence_for: vec![],
            evidence_against: vec![],
            probes: 0,
            tokens: 0,
        });
        true
    }
    /// Returns false when the identical request was already sent.
    pub fn record_request(&mut self, method: &str, url: &str, body: &str) -> bool {
        self.seen_requests.insert(request_hash(method, url, body))
    }
    pub fn record_probe(&mut self, id: &str, progress: bool, evidence: Option<&str>) {
        if progress {
            self.probes_since_progress = 0;
        } else {
            self.probes_since_progress += 1;
        }
        if let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            h.probes += 1;
            if h.status == HypothesisStatus::Open {
                h.status = HypothesisStatus::Testing;
            }
            if let Some(e) = evidence {
                if progress {
                    h.evidence_for.push(e.into());
                } else {
                    h.evidence_against.push(e.into());
                }
            }
        }
    }
    /// Confirm only with bound evidence (AX-17); model claim alone fails.
    pub fn confirm(&mut self, id: &str, evidence_id: &str) -> bool {
        if evidence_id.is_empty() {
            return false;
        }
        if let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            h.evidence_for.push(evidence_id.into());
            h.status = HypothesisStatus::Confirmed;
            self.probes_since_progress = 0;
            return true;
        }
        false
    }
    pub fn reject(&mut self, id: &str, reason: &str) {
        if let Some(h) = self.hypotheses.iter_mut().find(|h| h.id == id) {
            h.status = HypothesisStatus::Rejected;
            h.evidence_against.push(reason.into());
        }
    }
    /// Rotation due after N probes without progress (bb-methodology).
    pub fn rotation_due(&self, n: u32) -> bool {
        self.probes_since_progress >= n
    }
    pub fn next_open(&self) -> Option<&Hypothesis> {
        self.hypotheses
            .iter()
            .find(|h| matches!(h.status, HypothesisStatus::Open | HypothesisStatus::Testing))
    }
    /// Compact summary for the model instead of raw transcript (AX-8).
    pub fn summary(&self, max_chars: usize) -> String {
        let mut out = String::new();
        for h in &self.hypotheses {
            let line = format!(
                "[{}] {} {} {} probes={} ev+={} ev-={}\n",
                h.status.as_str(),
                h.vuln_class,
                h.target,
                truncate(&h.statement, 80),
                h.probes,
                h.evidence_for.len(),
                h.evidence_against.len()
            );
            if out.len() + line.len() > max_chars {
                out.push_str("…\n");
                break;
            }
            out.push_str(&line);
        }
        out
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect::<String>() + "…"
    }
}

/// Generic flag/proof pattern detection in evidence text (AX-17).
pub fn detect_proof(text: &str) -> Option<String> {
    for pat in ["FLAG{", "flag{", "CTF{"] {
        if let Some(i) = text.find(pat) {
            if let Some(j) = text[i..].find('}') {
                let cand = &text[i..i + j + 1];
                if cand.len() >= 8 && cand.len() <= 200 && !cand.contains(char::is_whitespace) {
                    return Some(cand.to_string());
                }
            }
        }
    }
    None
}

/// Lab pre-approval is loopback-only (AX-13). Public/lab-external
/// targets are refused in code, never by prompt.
pub fn lab_preapproval_allowed(host: &str) -> bool {
    let h = host.trim_matches(|c| c == '[' || c == ']').to_lowercase();
    h == "localhost"
        || h == "::1"
        || h.parse::<std::net::Ipv4Addr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// Rough token estimate used for context/step measurement gates.
pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

/// Per-class probe payload sets (general, deterministic; Phase 3/4).
pub fn class_payloads(class: &str, marker: &str) -> Vec<String> {
    match class {
        "sqli" => vec![
            "'".into(),
            "' OR '1'='1".into(),
            "' OR '1'='2".into(),
            "1 AND 1=1".into(),
            "1 AND 1=2".into(),
            "' UNION SELECT NULL--".into(),
        ],
        "ssti" => vec![
            "{{7*7}}".into(),
            "${7*7}".into(),
            "<%= 7*7 %>".into(),
            "#{7*7}".into(),
            "{{7*'7'}}".into(),
        ],
        "lfi" => vec![
            "../".repeat(4) + "etc/passwd",
            "..%2f".repeat(4) + "etc%2fpasswd",
            "....//".repeat(4) + "etc/passwd",
            "/etc/passwd".into(),
            "php://filter/convert.base64-encode/resource=index".into(),
        ],
        "xss" => vec![
            format!("<{marker}>"),
            format!("\"><{marker}>"),
            format!("'><{marker}>"),
            format!("javascript:{marker}"),
        ],
        "cmdi" => vec![
            format!(";echo {marker}"),
            format!("|echo {marker}"),
            format!("$(echo {marker})"),
            format!("`echo {marker}`"),
            format!("&& echo {marker}"),
        ],
        "ssrf" => vec![
            "http://127.0.0.1/".into(),
            "http://localhost/".into(),
            "http://[::1]/".into(),
            "http://0.0.0.0/".into(),
        ],
        _ => vec![marker.to_string()],
    }
}

/// Timing verdict: n>=10 and suspect mean >= control mean + 2 sigma.
pub fn timing_significant(control: &[f64], suspect: &[f64]) -> bool {
    if control.len() < 10 || suspect.len() < 10 {
        return false;
    }
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let (mc, ms) = (mean(control), mean(suspect));
    let var = control.iter().map(|x| (x - mc).powi(2)).sum::<f64>() / control.len() as f64;
    ms >= mc + 2.0 * var.sqrt() && ms > mc * 1.5
}

/// Body-diff significance for boolean/IDOR probes.
pub fn bodies_differ(a: &str, b: &str) -> bool {
    if a == b {
        return false;
    }
    let (la, lb) = (a.len() as f64, b.len() as f64);
    (la - lb).abs() > 32.0 || a.lines().count() != b.lines().count()
}

pub fn dedupe_counts(items: &[String]) -> HashMap<String, usize> {
    let mut m = HashMap::new();
    for i in items {
        *m.entry(i.clone()).or_insert(0) += 1;
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ledger_anti_loop_and_proof_binding() {
        let mut l = Ledger::default();
        assert!(l.add("h1", "sqli", "http://127.0.0.1:8080/x", "id param"));
        assert!(!l.add("h2", "sqli", "http://127.0.0.1:8080/x", "dup"));
        assert!(l.record_request("GET", "http://127.0.0.1/x?id=1", ""));
        assert!(!l.record_request("GET", "http://127.0.0.1/x?id=1", ""));
        assert!(!l.confirm("h1", ""), "no evidence, no confirm");
        assert!(l.confirm("h1", "ev_1"));
        for _ in 0..5 {
            l.record_probe("h1", false, None);
        }
        assert!(l.rotation_due(5));
        assert!(l.summary(500).contains("confirmed"));
    }
    #[test]
    fn proof_and_lab_gate() {
        assert_eq!(
            detect_proof("x FLAG{abc123} y").as_deref(),
            Some("FLAG{abc123}")
        );
        assert_eq!(detect_proof("no proof here"), None);
        assert!(lab_preapproval_allowed("127.0.0.1"));
        assert!(lab_preapproval_allowed("localhost"));
        assert!(!lab_preapproval_allowed("example.com"));
        assert!(!lab_preapproval_allowed("8.8.8.8"));
    }
    #[test]
    fn timing_and_payloads() {
        let c = vec![10.0; 10];
        let s = vec![900.0; 10];
        assert!(timing_significant(&c, &s));
        assert!(!timing_significant(&c[..5], &s));
        assert!(
            class_payloads("ssti", "m")
                .iter()
                .any(|p| p.contains("7*7"))
        );
    }
}
