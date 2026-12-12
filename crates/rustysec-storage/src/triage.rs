//! bb-methodology Wave D storage (alignment plan §6,
//! BM-15..BM-18, migration 0010): triage gate records
//! (7-Question, four pre-submission gates, Pre-Severity,
//! never-submit classification, evidence hygiene, platform
//! report shape, submittable aggregate). Candidate advancement
//! to `7q-passed` / `report-ready` is enforced against these
//! records in `discipline.rs`, so no caller can mark a finding
//! submittable on opinion alone.

use crate::{AuditEventRow, StorageError, Store, insert_audit_conn};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn clean(text: &str, max: usize) -> String {
    rustysec_core::redact::truncate(&rustysec_core::redact::redact(text.trim()), max)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriageRecordRow {
    pub id: String,
    pub candidate_id: Option<String>,
    pub finding_id: Option<String>,
    pub kind: String,
    pub verdict: String,
    pub summary: String,
    pub detail_json: String,
    pub created_at: String,
}

pub const TRIAGE_KINDS: &[&str] = &[
    "seven-question",
    "pre-submission",
    "pre-severity",
    "never-submit",
    "evidence-hygiene",
    "platform-report",
    "submittable",
];

/// Verdicts that count as passing for candidate advancement.
fn verdict_passes(kind: &str, verdict: &str) -> bool {
    match kind {
        "seven-question" => matches!(verdict, "pass" | "downgrade"),
        "submittable" => verdict == "submittable",
        _ => matches!(verdict, "pass" | "allowed" | "verified" | "submittable"),
    }
}

const TRIAGE_COLUMNS: &str = "id, candidate_id, finding_id, kind, verdict, summary, \
     detail_json, created_at";

fn triage_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TriageRecordRow> {
    Ok(TriageRecordRow {
        id: row.get(0)?,
        candidate_id: row.get(1)?,
        finding_id: row.get(2)?,
        kind: row.get(3)?,
        verdict: row.get(4)?,
        summary: row.get(5)?,
        detail_json: row.get(6)?,
        created_at: row.get(7)?,
    })
}

impl Store {
    /// Persist one triage gate verdict. Detail JSON is redacted
    /// before persist; kinds are a closed vocabulary.
    pub fn record_triage(
        &self,
        kind: &str,
        verdict: &str,
        summary: &str,
        detail_json: &str,
        candidate_id: Option<&str>,
        finding_id: Option<&str>,
    ) -> Result<TriageRecordRow, StorageError> {
        if !TRIAGE_KINDS.contains(&kind) {
            return Err(validation(format!(
                "invalid triage kind '{kind}' (expected {})",
                TRIAGE_KINDS.join("|")
            )));
        }
        let detail: serde_json::Value = serde_json::from_str(detail_json)
            .map_err(|e| validation(format!("detail_json: {e}")))?;
        let candidate_id = match candidate_id {
            Some(id) => Some(self.get_candidate(id)?.id),
            None => None,
        };
        let finding_id = match finding_id {
            Some(id) => Some(self.resolve_id("findings", id)?),
            None => None,
        };
        let row = TriageRecordRow {
            id: rustysec_core::new_id("triage"),
            candidate_id,
            finding_id,
            kind: kind.to_string(),
            verdict: clean(verdict, 64),
            summary: clean(summary, 500),
            detail_json: clean(&detail.to_string(), 16_384),
            created_at: rustysec_core::now_rfc3339(),
        };
        self.conn.execute(
            &format!(
                "INSERT INTO triage_records({TRIAGE_COLUMNS}) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8)"
            ),
            params![
                row.id,
                row.candidate_id,
                row.finding_id,
                row.kind,
                row.verdict,
                row.summary,
                row.detail_json,
                row.created_at
            ],
        )?;
        insert_audit_conn(
            &self.conn,
            &AuditEventRow {
                id: rustysec_core::new_id("audit"),
                session_id: None,
                task_id: None,
                event_type: "triage_recorded".to_string(),
                detail_redacted_json: serde_json::json!({
                    "triage_id": row.id,
                    "kind": row.kind,
                    "verdict": row.verdict,
                    "candidate_id": row.candidate_id,
                    "finding_id": row.finding_id,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )?;
        Ok(row)
    }

    pub fn list_triage_records(
        &self,
        candidate_id: Option<&str>,
        finding_id: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Vec<TriageRecordRow>, StorageError> {
        if let Some(kind) = kind
            && !TRIAGE_KINDS.contains(&kind)
        {
            return Err(validation(format!(
                "invalid triage kind '{kind}' (expected {})",
                TRIAGE_KINDS.join("|")
            )));
        }
        let candidate_id = match candidate_id {
            Some(id) => Some(self.get_candidate(id)?.id),
            None => None,
        };
        let finding_id = match finding_id {
            Some(id) => Some(self.resolve_id("findings", id)?),
            None => None,
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {TRIAGE_COLUMNS} FROM triage_records \
             WHERE (?1 IS NULL OR candidate_id = ?1) \
               AND (?2 IS NULL OR finding_id = ?2) \
               AND (?3 IS NULL OR kind = ?3) \
             ORDER BY created_at, id LIMIT 500"
        ))?;
        let rows = stmt.query_map(params![candidate_id, finding_id, kind], triage_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Latest record of `kind` for a candidate passes its gate.
    /// A later failing record supersedes an earlier pass (a
    /// finding that stops reproducing is not still submittable).
    pub fn latest_triage_passes(
        &self,
        candidate_id: &str,
        kind: &str,
    ) -> Result<bool, StorageError> {
        let verdict: Option<String> = self
            .conn
            .query_row(
                "SELECT verdict FROM triage_records \
                 WHERE candidate_id = ?1 AND kind = ?2 \
                 ORDER BY created_at DESC, rowid DESC LIMIT 1",
                params![candidate_id, kind],
                |r| r.get(0),
            )
            .optional()?;
        Ok(verdict.is_some_and(|v| verdict_passes(kind, &v)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_records_persist_redacted_and_latest_wins() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        let candidate = store
            .create_candidate("IDOR", Some("idor"), None, None, None, None)
            .unwrap();
        assert!(
            !store
                .latest_triage_passes(&candidate.id, "seven-question")
                .unwrap()
        );
        let record = store
            .record_triage(
                "seven-question",
                "pass",
                "all 7 questions pass",
                r#"{"authorization":"Bearer abcdef1234567890"}"#,
                Some(&candidate.id),
                None,
            )
            .unwrap();
        assert!(!record.detail_json.contains("abcdef1234567890"));
        assert!(
            store
                .latest_triage_passes(&candidate.id, "seven-question")
                .unwrap()
        );
        // Later kill supersedes the pass.
        store
            .record_triage(
                "seven-question",
                "kill",
                "Q6 no longer reproduces",
                "{}",
                Some(&candidate.id),
                None,
            )
            .unwrap();
        assert!(
            !store
                .latest_triage_passes(&candidate.id, "seven-question")
                .unwrap()
        );
        assert!(
            store
                .record_triage("nope", "pass", "x", "{}", None, None)
                .is_err()
        );
        assert_eq!(
            store
                .list_triage_records(Some(&candidate.id), None, None)
                .unwrap()
                .len(),
            2
        );
    }
}
