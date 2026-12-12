//! bb-methodology Wave F storage (alignment plan §8,
//! BM-22/BM-23/BM-24, migration 0011): pushback plans/reports,
//! deep-coverage offer/accept/decline state, escalation plans,
//! sibling clusters, and quantification records.
//!
//! Storage is the choke point for the state machines, so no
//! caller (CLI, TUI, LLM planner) can skip them:
//! - deep-coverage accept/decline require a prior undecided
//!   offer; a decline blocks re-offer without a recorded
//!   material change (no pressure loop, BM-23);
//! - a pushback report requires a prior pushback plan and a
//!   detail record showing the re-attack closed, negatives
//!   documented, and a non-empty tested list (BM-22);
//! - quantification records are validated in core (sampled
//!   basis required, BM-24).

use crate::{AuditEventRow, StorageError, Store, insert_audit_conn};
use rusqlite::params;
use serde::{Deserialize, Serialize};

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn clean(text: &str, max: usize) -> String {
    rustysec_core::redact::truncate(&rustysec_core::redact::redact(text.trim()), max)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WaveFRecordRow {
    pub id: String,
    pub engagement_id: String,
    pub kind: String,
    pub state: String,
    pub summary: String,
    pub detail_json: String,
    pub created_at: String,
}

pub const WAVE_F_KINDS: &[&str] = &[
    "pushback-plan",
    "pushback-report",
    "deep-offer",
    "deep-accept",
    "deep-decline",
    "deep-complete",
    "escalation-plan",
    "sibling-plan",
    "quantification",
];

const WAVE_F_COLUMNS: &str = "id, engagement_id, kind, state, summary, detail_json, created_at";

fn wave_f_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<WaveFRecordRow> {
    Ok(WaveFRecordRow {
        id: row.get(0)?,
        engagement_id: row.get(1)?,
        kind: row.get(2)?,
        state: row.get(3)?,
        summary: row.get(4)?,
        detail_json: row.get(5)?,
        created_at: row.get(6)?,
    })
}

impl Store {
    /// Latest Wave F record of one kind for an engagement.
    pub fn latest_wave_f_record(
        &self,
        engagement_id: &str,
        kind: &str,
    ) -> Result<Option<WaveFRecordRow>, StorageError> {
        let eng = self.get_engagement(engagement_id)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {WAVE_F_COLUMNS} FROM wave_f_records \
             WHERE engagement_id = ?1 AND kind = ?2 \
             ORDER BY created_at DESC, rowid DESC LIMIT 1"
        ))?;
        let mut rows = stmt.query_map(params![eng.id, kind], wave_f_from_row)?;
        match rows.next() {
            Some(row) => Ok(Some(row?)),
            None => Ok(None),
        }
    }

    pub fn list_wave_f_records(
        &self,
        engagement_id: &str,
        kind: Option<&str>,
        limit: u64,
    ) -> Result<Vec<WaveFRecordRow>, StorageError> {
        if let Some(kind) = kind
            && !WAVE_F_KINDS.contains(&kind)
        {
            return Err(validation(format!(
                "invalid wave-f kind '{kind}' (expected {})",
                WAVE_F_KINDS.join("|")
            )));
        }
        let eng = self.get_engagement(engagement_id)?;
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {WAVE_F_COLUMNS} FROM wave_f_records \
             WHERE engagement_id = ?1 AND (?2 IS NULL OR kind = ?2) \
             ORDER BY created_at DESC, rowid DESC LIMIT ?3"
        ))?;
        let rows = stmt.query_map(
            params![eng.id, kind, limit.clamp(1, 500) as i64],
            wave_f_from_row,
        )?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Current deep-coverage state derived from records:
    /// none | offered | accepted | declined | completed.
    /// The latest deep-* record decides.
    pub fn deep_coverage_state(&self, engagement_id: &str) -> Result<String, StorageError> {
        let records = self.list_wave_f_records(engagement_id, None, 500)?;
        for record in records {
            match record.kind.as_str() {
                "deep-offer" => return Ok("offered".into()),
                "deep-accept" => return Ok("accepted".into()),
                "deep-decline" => return Ok("declined".into()),
                "deep-complete" => return Ok("completed".into()),
                _ => {}
            }
        }
        Ok("none".into())
    }

    /// Persist one Wave F record, enforcing the pushback and
    /// deep-coverage state machines. Detail JSON is redacted
    /// before persist; kinds are a closed vocabulary.
    pub fn record_wave_f(
        &self,
        engagement_id: &str,
        kind: &str,
        state: &str,
        summary: &str,
        detail_json: &str,
    ) -> Result<WaveFRecordRow, StorageError> {
        if !WAVE_F_KINDS.contains(&kind) {
            return Err(validation(format!(
                "invalid wave-f kind '{kind}' (expected {})",
                WAVE_F_KINDS.join("|")
            )));
        }
        let eng = self.get_engagement(engagement_id)?;
        let detail: serde_json::Value = serde_json::from_str(detail_json)
            .map_err(|e| validation(format!("detail_json: {e}")))?;
        match kind {
            "deep-offer" => {
                let current = self.deep_coverage_state(&eng.id)?;
                let material_change = detail
                    .get("material_change")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if current == "declined" && !material_change {
                    return Err(validation(
                        "deep coverage was declined for this engagement; re-offering requires a recorded material change, not repetition (BM-23)",
                    ));
                }
                if current == "offered" {
                    return Err(validation(
                        "a deep-coverage offer is already undecided; accept or decline it first (BM-23)",
                    ));
                }
                if current == "accepted" {
                    return Err(validation(
                        "deep coverage is already accepted and in progress (BM-23)",
                    ));
                }
            }
            "deep-accept" => {
                if self.deep_coverage_state(&eng.id)? != "offered" {
                    return Err(validation(
                        "deep-coverage acceptance requires a prior undecided offer; it is never inferred (BM-23)",
                    ));
                }
                let acceptance: rustysec_core::wave_f::DeepAcceptance =
                    serde_json::from_value(detail.get("acceptance").cloned().unwrap_or_default())
                        .map_err(|e| validation(format!("acceptance: {e}")))?;
                rustysec_core::wave_f::validate_deep_acceptance(&acceptance).map_err(validation)?;
            }
            "deep-decline" => {
                if self.deep_coverage_state(&eng.id)? != "offered" {
                    return Err(validation(
                        "deep-coverage decline requires a prior undecided offer (BM-23)",
                    ));
                }
            }
            "deep-complete" => {
                if self.deep_coverage_state(&eng.id)? != "accepted" {
                    return Err(validation(
                        "deep-coverage completion requires an accepted offer (BM-23)",
                    ));
                }
            }
            "pushback-report" => {
                if self
                    .latest_wave_f_record(&eng.id, "pushback-plan")?
                    .is_none()
                {
                    return Err(validation(
                        "pushback report requires a prior pushback plan (3 skills + re-attack) — no immediate defensive summary (BM-22)",
                    ));
                }
                let reattack_open = detail
                    .get("reattack_open")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(u64::MAX);
                let negatives = detail
                    .get("negatives_documented")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                let tested = detail
                    .get("tested")
                    .and_then(|v| v.as_array())
                    .map(|a| a.len())
                    .unwrap_or(0);
                if reattack_open > 0 || negatives == 0 || tested == 0 {
                    return Err(validation(format!(
                        "pushback report gate blocked (BM-22): reattack_open={reattack_open}, negatives_documented={negatives}, tested_entries={tested}; finish the re-attack, document negatives, and carry the concrete tested list"
                    )));
                }
            }
            "quantification" => {
                let q: rustysec_core::wave_f::Quantification = serde_json::from_value(
                    detail.get("quantification").cloned().unwrap_or_default(),
                )
                .map_err(|e| validation(format!("quantification: {e}")))?;
                rustysec_core::wave_f::validate_quantification(&q).map_err(validation)?;
            }
            _ => {}
        }
        let row = WaveFRecordRow {
            id: rustysec_core::new_id("wavef"),
            engagement_id: eng.id.clone(),
            kind: kind.to_string(),
            state: clean(state, 64),
            summary: clean(summary, 500),
            detail_json: clean(&detail.to_string(), 32_768),
            created_at: rustysec_core::now_rfc3339(),
        };
        self.conn.execute(
            &format!("INSERT INTO wave_f_records({WAVE_F_COLUMNS}) VALUES (?1,?2,?3,?4,?5,?6,?7)"),
            params![
                row.id,
                row.engagement_id,
                row.kind,
                row.state,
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
                event_type: "wave_f_recorded".to_string(),
                detail_redacted_json: serde_json::json!({
                    "wave_f_id": row.id,
                    "engagement_id": row.engagement_id,
                    "kind": row.kind,
                    "state": row.state,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )?;
        Ok(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store_with_engagement() -> (tempfile::TempDir, Store, String) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("rustysec.db")).unwrap();
        let eng = store
            .create_engagement_typed(
                "wave-f",
                "scopehash",
                None,
                "bug-bounty",
                "assisted",
                None,
                Some("bug-bounty"),
                &rustysec_core::methodology::ProgramRules::default(),
            )
            .unwrap();
        (dir, store, eng.id)
    }

    #[test]
    fn deep_coverage_state_machine_no_pressure() {
        let (_dir, store, eng) = store_with_engagement();
        // Accept without offer is refused.
        assert!(
            store
                .record_wave_f(
                    &eng,
                    "deep-accept",
                    "accepted",
                    "x",
                    r#"{"acceptance":{"explicit":true,"acknowledge_no_broadening":true}}"#,
                )
                .is_err()
        );
        store
            .record_wave_f(&eng, "deep-offer", "offered", "offer", "{}")
            .unwrap();
        assert_eq!(store.deep_coverage_state(&eng).unwrap(), "offered");
        // Broadening acceptance refused even with an offer.
        assert!(
            store
                .record_wave_f(
                    &eng,
                    "deep-accept",
                    "accepted",
                    "x",
                    r#"{"acceptance":{"explicit":true,"acknowledge_no_broadening":true,"broaden_scope":true}}"#,
                )
                .is_err()
        );
        store
            .record_wave_f(&eng, "deep-decline", "declined", "declined", "{}")
            .unwrap();
        assert_eq!(store.deep_coverage_state(&eng).unwrap(), "declined");
        // Re-offer without material change refused; with it, allowed.
        assert!(
            store
                .record_wave_f(&eng, "deep-offer", "offered", "again", "{}")
                .is_err()
        );
        store
            .record_wave_f(
                &eng,
                "deep-offer",
                "offered",
                "new surface",
                r#"{"material_change":true}"#,
            )
            .unwrap();
        store
            .record_wave_f(
                &eng,
                "deep-accept",
                "accepted",
                "accepted",
                r#"{"acceptance":{"explicit":true,"acknowledge_no_broadening":true}}"#,
            )
            .unwrap();
        store
            .record_wave_f(&eng, "deep-complete", "completed", "done", "{}")
            .unwrap();
        assert_eq!(store.deep_coverage_state(&eng).unwrap(), "completed");
    }

    #[test]
    fn pushback_report_gate_enforced_in_storage() {
        let (_dir, store, eng) = store_with_engagement();
        // No plan yet: report refused.
        assert!(
            store
                .record_wave_f(
                    &eng,
                    "pushback-report",
                    "reported",
                    "summary",
                    r#"{"reattack_open":0,"negatives_documented":2,"tested":[{"vuln_class":"idor"}]}"#,
                )
                .is_err()
        );
        store
            .record_wave_f(&eng, "pushback-plan", "planned", "3 skills", "{}")
            .unwrap();
        // Open re-attack: refused.
        assert!(
            store
                .record_wave_f(
                    &eng,
                    "pushback-report",
                    "reported",
                    "summary",
                    r#"{"reattack_open":1,"negatives_documented":2,"tested":[{"vuln_class":"idor"}]}"#,
                )
                .is_err()
        );
        store
            .record_wave_f(
                &eng,
                "pushback-report",
                "reported",
                "tested list",
                r#"{"reattack_open":0,"negatives_documented":2,"tested":[{"vuln_class":"idor"}]}"#,
            )
            .unwrap();
    }

    #[test]
    fn quantification_validated_in_storage() {
        let (_dir, store, eng) = store_with_engagement();
        assert!(
            store
                .record_wave_f(
                    &eng,
                    "quantification",
                    "recorded",
                    "invented",
                    r#"{"quantification":{"clicks":0,"affected_sampled":0,"affected_total":100000,"basis":"","extrapolated":true}}"#,
                )
                .is_err()
        );
        store
            .record_wave_f(
                &eng,
                "quantification",
                "recorded",
                "sampled",
                r#"{"quantification":{"clicks":1,"affected_sampled":3,"affected_total":12000,"basis":"sequential ids","extrapolated":true}}"#,
            )
            .unwrap();
    }
}
