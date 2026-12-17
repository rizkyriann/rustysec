//! AX-8 persistent hypothesis ledger (migration 0012).
use crate::{StorageError, Store};
use rusqlite::params;
use rustysec_core::engage::{Hypothesis, HypothesisStatus};

impl Store {
    pub fn ledger_add(&self, engagement: &str, h: &Hypothesis) -> Result<bool, StorageError> {
        let now = rustysec_core::now_rfc3339();
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO hypotheses(id,engagement,vuln_class,target,statement,status,created_at,updated_at)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?7)",
            params![h.id, engagement, h.vuln_class, h.target, h.statement, h.status.as_str(), now])?;
        Ok(n > 0)
    }
    pub fn ledger_list(&self, engagement: &str) -> Result<Vec<Hypothesis>, StorageError> {
        let mut stmt = self.conn.prepare(
            "SELECT id,vuln_class,target,statement,status,evidence_for_json,evidence_against_json,probes,tokens
             FROM hypotheses WHERE engagement=?1 ORDER BY created_at")?;
        let rows = stmt.query_map(params![engagement], |r| {
            let parse = |s: String| serde_json::from_str::<Vec<String>>(&s).unwrap_or_default();
            Ok(Hypothesis {
                id: r.get(0)?,
                vuln_class: r.get(1)?,
                target: r.get(2)?,
                statement: r.get(3)?,
                status: HypothesisStatus::parse(&r.get::<_, String>(4)?)
                    .unwrap_or(HypothesisStatus::Open),
                evidence_for: parse(r.get(5)?),
                evidence_against: parse(r.get(6)?),
                probes: r.get::<_, i64>(7)? as u32,
                tokens: r.get::<_, i64>(8)? as u64,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }
    pub fn ledger_update(&self, h: &Hypothesis) -> Result<(), StorageError> {
        self.conn.execute(
            "UPDATE hypotheses SET status=?2,evidence_for_json=?3,evidence_against_json=?4,probes=?5,tokens=?6,updated_at=?7 WHERE id=?1",
            params![h.id, h.status.as_str(),
                serde_json::to_string(&h.evidence_for).unwrap_or_default(),
                serde_json::to_string(&h.evidence_against).unwrap_or_default(),
                h.probes as i64, h.tokens as i64, rustysec_core::now_rfc3339()])?;
        Ok(())
    }
    /// Anti-loop dedupe across runs: false = already sent.
    pub fn engage_request_seen(&self, engagement: &str, hash: &str) -> Result<bool, StorageError> {
        let n = self.conn.execute(
            "INSERT OR IGNORE INTO engage_requests(hash,engagement,created_at) VALUES(?1,?2,?3)",
            params![hash, engagement, rustysec_core::now_rfc3339()],
        )?;
        Ok(n == 0)
    }
    /// Proof binding (AX-17): evidence id required, proof stored redacted-length only.
    pub fn engage_proof_bind(
        &self,
        engagement: &str,
        hypothesis: Option<&str>,
        evidence_id: &str,
        proof_len: usize,
    ) -> Result<String, StorageError> {
        if evidence_id.is_empty() {
            return Err(StorageError::Corrupt {
                path: self.path.clone(),
                detail: "proof requires evidence_id".into(),
            });
        }
        let id = rustysec_core::new_id("proof");
        self.conn.execute(
            "INSERT INTO engage_proofs(id,engagement,hypothesis_id,evidence_id,proof_redacted,created_at)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![id, engagement, hypothesis, evidence_id,
                format!("[proof {proof_len} chars bound to {evidence_id}]"),
                rustysec_core::now_rfc3339()])?;
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ledger_persists_and_dedupes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("r.db")).unwrap();
        let h = Hypothesis {
            id: "h1".into(),
            vuln_class: "sqli".into(),
            target: "http://127.0.0.1/x".into(),
            statement: "id".into(),
            status: HypothesisStatus::Open,
            evidence_for: vec![],
            evidence_against: vec![],
            probes: 0,
            tokens: 0,
        };
        assert!(store.ledger_add("eng", &h).unwrap());
        assert!(!store.ledger_add("eng", &h).unwrap());
        assert_eq!(store.ledger_list("eng").unwrap().len(), 1);
        assert!(!store.engage_request_seen("eng", "abc").unwrap());
        assert!(store.engage_request_seen("eng", "abc").unwrap());
        assert!(store.engage_proof_bind("eng", Some("h1"), "", 10).is_err());
        assert!(
            store
                .engage_proof_bind("eng", Some("h1"), "ev_1", 10)
                .is_ok()
        );
    }
}
