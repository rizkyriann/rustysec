//! bb-methodology Wave C storage (alignment plan §5, BM-10..BM-14,
//! migration 0009): candidate state machine rows with first-class
//! rejected/retracted history, and discipline gate records
//! (marker/body-diff/timing/layer-ordering/iteration verdicts).
//! Transitions are validated by `rustysec_core::discipline` here
//! in storage, so no caller (CLI, hunt, model) can skip a step,
//! advance without evidence, or delete a retraction.

use crate::{AuditEventRow, StorageError, Store, insert_audit_conn};
use rusqlite::{OptionalExtension, params};
use rustysec_core::discipline::{
    CandidateState, CandidateTransition, validate_candidate_transition,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

fn validation(msg: impl Into<String>) -> StorageError {
    StorageError::Validation(msg.into())
}

fn clean(text: &str, max: usize) -> String {
    rustysec_core::redact::truncate(&rustysec_core::redact::redact(text.trim()), max)
}

fn clean_opt(text: &Option<String>, max: usize) -> Option<String> {
    text.as_deref()
        .map(|t| clean(t, max))
        .filter(|t| !t.is_empty())
}

/// One candidate row (migration 0009). `state` is the BM-14
/// lifecycle; the linked finding keeps its own status until
/// Wave D maps the two.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateRow {
    pub id: String,
    pub finding_id: Option<String>,
    pub engagement_id: Option<String>,
    pub title: String,
    pub vuln_class: Option<String>,
    pub asset: Option<String>,
    pub state: String,
    pub original_signal: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// One recorded candidate transition. Retraction rows carry the
/// original signal, disproving evidence, why it looked like a
/// bug, and the date (`created_at`) — first-class, never deleted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CandidateTransitionRow {
    pub id: String,
    pub candidate_id: String,
    pub from_state: String,
    pub to_state: String,
    pub reason: Option<String>,
    pub evidence_ref: Option<String>,
    pub original_signal: Option<String>,
    pub disproving_evidence: Option<String>,
    pub why_looked_like_bug: Option<String>,
    pub created_at: String,
}

/// One discipline gate verdict (marker, body-diff, timing,
/// layer-ordering, iteration). `detail_json` is the redacted
/// gate evidence (hashes, stats, classifications).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisciplineRecordRow {
    pub id: String,
    pub candidate_id: Option<String>,
    pub finding_id: Option<String>,
    pub kind: String,
    pub verdict: String,
    pub summary: String,
    pub detail_json: String,
    pub created_at: String,
}

pub const DISCIPLINE_KINDS: &[&str] = &[
    "marker",
    "body-diff",
    "timing",
    "layer-ordering",
    "iteration",
];

const CANDIDATE_COLUMNS: &str = "id, finding_id, engagement_id, title, vuln_class, asset, \
     state, original_signal, created_at, updated_at";

fn candidate_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<CandidateRow> {
    Ok(CandidateRow {
        id: row.get(0)?,
        finding_id: row.get(1)?,
        engagement_id: row.get(2)?,
        title: row.get(3)?,
        vuln_class: row.get(4)?,
        asset: row.get(5)?,
        state: row.get(6)?,
        original_signal: row.get(7)?,
        created_at: row.get(8)?,
        updated_at: row.get(9)?,
    })
}

impl Store {
    /// Create a candidate in `hypothesis`. Linking to a finding
    /// and/or engagement is optional but, when given, must resolve.
    pub fn create_candidate(
        &self,
        title: &str,
        vuln_class: Option<&str>,
        asset: Option<&str>,
        finding_id: Option<&str>,
        engagement_id: Option<&str>,
        original_signal: Option<&str>,
    ) -> Result<CandidateRow, StorageError> {
        let title = clean(title, 300);
        if title.is_empty() {
            return Err(validation("candidate title must not be empty"));
        }
        let finding_id = match finding_id {
            Some(id) => Some(self.resolve_id("findings", id)?),
            None => None,
        };
        let engagement_id = match engagement_id {
            Some(id_or_name) => Some(self.get_engagement(id_or_name)?.id),
            None => None,
        };
        let now = rustysec_core::now_rfc3339();
        let row = CandidateRow {
            id: rustysec_core::new_id("cand"),
            finding_id,
            engagement_id,
            title,
            vuln_class: vuln_class.map(|c| clean(c, 64)).filter(|c| !c.is_empty()),
            asset: asset.map(|a| clean(a, 500)).filter(|a| !a.is_empty()),
            state: CandidateState::Hypothesis.as_str().to_string(),
            original_signal: original_signal
                .map(|s| clean(s, 1000))
                .filter(|s| !s.is_empty()),
            created_at: now.clone(),
            updated_at: now,
        };
        self.conn.execute(
            &format!(
                "INSERT INTO candidates({CANDIDATE_COLUMNS}) \
                 VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)"
            ),
            params![
                row.id,
                row.finding_id,
                row.engagement_id,
                row.title,
                row.vuln_class,
                row.asset,
                row.state,
                row.original_signal,
                row.created_at,
                row.updated_at
            ],
        )?;
        insert_audit_conn(
            &self.conn,
            &AuditEventRow {
                id: rustysec_core::new_id("audit"),
                session_id: None,
                task_id: None,
                event_type: "candidate_created".to_string(),
                detail_redacted_json: serde_json::json!({
                    "candidate_id": row.id,
                    "state": row.state,
                    "finding_id": row.finding_id,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )?;
        Ok(row)
    }

    pub fn get_candidate(&self, id_or_prefix: &str) -> Result<CandidateRow, StorageError> {
        let id = self.resolve_id("candidates", id_or_prefix)?;
        self.conn
            .query_row(
                &format!("SELECT {CANDIDATE_COLUMNS} FROM candidates WHERE id = ?1"),
                params![id],
                candidate_from_row,
            )
            .optional()?
            .ok_or_else(|| StorageError::NotFound(format!("candidate {id}")))
    }

    pub fn list_candidates(
        &self,
        state: Option<&str>,
        engagement_id: Option<&str>,
    ) -> Result<Vec<CandidateRow>, StorageError> {
        if let Some(state) = state {
            CandidateState::from_str(state).map_err(validation)?;
        }
        let engagement_id = match engagement_id {
            Some(id_or_name) => Some(self.get_engagement(id_or_name)?.id),
            None => None,
        };
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {CANDIDATE_COLUMNS} FROM candidates \
             WHERE (?1 IS NULL OR state = ?1) \
               AND (?2 IS NULL OR engagement_id = ?2) \
             ORDER BY created_at, id LIMIT 500"
        ))?;
        let rows = stmt.query_map(params![state, engagement_id], candidate_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Advance/reject/retract a candidate. The core state machine
    /// decides legality (one forward step, evidence required,
    /// retraction record complete, terminals never resurrect);
    /// the transition row and audit event are written with the
    /// state change. There is deliberately no delete.
    pub fn transition_candidate(
        &self,
        id_or_prefix: &str,
        to: CandidateState,
        input: &CandidateTransition,
    ) -> Result<(CandidateRow, CandidateTransitionRow), StorageError> {
        let candidate = self.get_candidate(id_or_prefix)?;
        let from = CandidateState::from_str(&candidate.state).map_err(validation)?;
        // A retraction may reuse the original signal recorded at
        // creation; the disproving evidence and the why are new.
        let mut input = input.clone();
        if to == CandidateState::Retracted
            && input
                .original_signal
                .as_deref()
                .is_none_or(|s| s.trim().is_empty())
        {
            input.original_signal = candidate.original_signal.clone();
        }
        validate_candidate_transition(from, to, &input).map_err(validation)?;
        // Wave D (BM-15): 7q-passed requires a passing recorded
        // 7-Question Gate for this candidate; report-ready
        // requires a passing submittable aggregate. An evidence
        // reference alone no longer advances either step.
        match to {
            CandidateState::SevenQPassed
                if !self.latest_triage_passes(&candidate.id, "seven-question")? =>
            {
                return Err(validation(
                    "7q-passed requires a passing 7-Question Gate record for this candidate                      (run `rustysec triage seven-question --file <answers.json> --candidate <id>`);                      opinion never advances a candidate (BM-15)",
                ));
            }
            CandidateState::ReportReady
                if !self.latest_triage_passes(&candidate.id, "submittable")? =>
            {
                return Err(validation(
                    "report-ready requires a passing submittable aggregate for this candidate                      (run `rustysec triage submittable --file <bundle.json> --candidate <id>`:                      7Q + four gates + Pre-Severity + class + hygiene + platform shape, BM-15)",
                ));
            }
            _ => {}
        }
        let now = rustysec_core::now_rfc3339();
        let transition = CandidateTransitionRow {
            id: rustysec_core::new_id("ctrans"),
            candidate_id: candidate.id.clone(),
            from_state: from.as_str().to_string(),
            to_state: to.as_str().to_string(),
            reason: clean_opt(&input.reason, 1000),
            evidence_ref: clean_opt(&input.evidence_ref, 200),
            original_signal: clean_opt(&input.original_signal, 1000),
            disproving_evidence: clean_opt(&input.disproving_evidence, 1000),
            why_looked_like_bug: clean_opt(&input.why_looked_like_bug, 1000),
            created_at: now.clone(),
        };
        let tx = self.conn.unchecked_transaction()?;
        tx.execute(
            "INSERT INTO candidate_transitions(id, candidate_id, from_state, to_state, \
                 reason, evidence_ref, original_signal, disproving_evidence, \
                 why_looked_like_bug, created_at) \
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            params![
                transition.id,
                transition.candidate_id,
                transition.from_state,
                transition.to_state,
                transition.reason,
                transition.evidence_ref,
                transition.original_signal,
                transition.disproving_evidence,
                transition.why_looked_like_bug,
                transition.created_at
            ],
        )?;
        tx.execute(
            "UPDATE candidates SET state = ?2, updated_at = ?3 WHERE id = ?1",
            params![candidate.id, to.as_str(), now],
        )?;
        insert_audit_conn(
            &tx,
            &AuditEventRow {
                id: rustysec_core::new_id("audit"),
                session_id: None,
                task_id: None,
                event_type: "candidate_transition".to_string(),
                detail_redacted_json: serde_json::json!({
                    "candidate_id": candidate.id,
                    "from": from.as_str(),
                    "to": to.as_str(),
                    "evidence_ref": transition.evidence_ref,
                })
                .to_string(),
                created_at: rustysec_core::now_rfc3339(),
            },
        )?;
        tx.commit()?;
        Ok((self.get_candidate(&candidate.id)?, transition))
    }

    pub fn candidate_transitions(
        &self,
        id_or_prefix: &str,
    ) -> Result<Vec<CandidateTransitionRow>, StorageError> {
        let candidate = self.get_candidate(id_or_prefix)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, candidate_id, from_state, to_state, reason, evidence_ref, \
                    original_signal, disproving_evidence, why_looked_like_bug, created_at \
             FROM candidate_transitions WHERE candidate_id = ?1 \
             ORDER BY created_at, id",
        )?;
        let rows = stmt.query_map(params![candidate.id], |row| {
            Ok(CandidateTransitionRow {
                id: row.get(0)?,
                candidate_id: row.get(1)?,
                from_state: row.get(2)?,
                to_state: row.get(3)?,
                reason: row.get(4)?,
                evidence_ref: row.get(5)?,
                original_signal: row.get(6)?,
                disproving_evidence: row.get(7)?,
                why_looked_like_bug: row.get(8)?,
                created_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Persist one discipline gate verdict. Detail JSON is
    /// redacted before persist; kinds are a closed vocabulary.
    pub fn record_discipline(
        &self,
        kind: &str,
        verdict: &str,
        summary: &str,
        detail_json: &str,
        candidate_id: Option<&str>,
        finding_id: Option<&str>,
    ) -> Result<DisciplineRecordRow, StorageError> {
        if !DISCIPLINE_KINDS.contains(&kind) {
            return Err(validation(format!(
                "invalid discipline kind '{kind}' (expected {})",
                DISCIPLINE_KINDS.join("|")
            )));
        }
        // Detail must be valid JSON; stored redacted, never raw.
        let detail: serde_json::Value = serde_json::from_str(detail_json)
            .map_err(|e| validation(format!("detail_json: {e}")))?;
        let detail_json = clean(&detail.to_string(), 16_384);
        let candidate_id = match candidate_id {
            Some(id) => Some(self.get_candidate(id)?.id),
            None => None,
        };
        let finding_id = match finding_id {
            Some(id) => Some(self.resolve_id("findings", id)?),
            None => None,
        };
        let row = DisciplineRecordRow {
            id: rustysec_core::new_id("disc"),
            candidate_id,
            finding_id,
            kind: kind.to_string(),
            verdict: clean(verdict, 64),
            summary: clean(summary, 500),
            detail_json,
            created_at: rustysec_core::now_rfc3339(),
        };
        self.conn.execute(
            "INSERT INTO discipline_records(id, candidate_id, finding_id, kind, verdict, \
                 summary, detail_json, created_at) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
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
        Ok(row)
    }

    pub fn list_discipline_records(
        &self,
        candidate_id: Option<&str>,
        finding_id: Option<&str>,
        kind: Option<&str>,
    ) -> Result<Vec<DisciplineRecordRow>, StorageError> {
        let candidate_id = match candidate_id {
            Some(id) => Some(self.get_candidate(id)?.id),
            None => None,
        };
        let finding_id = match finding_id {
            Some(id) => Some(self.resolve_id("findings", id)?),
            None => None,
        };
        let mut stmt = self.conn.prepare(
            "SELECT id, candidate_id, finding_id, kind, verdict, summary, detail_json, \
                    created_at FROM discipline_records \
             WHERE (?1 IS NULL OR candidate_id = ?1) \
               AND (?2 IS NULL OR finding_id = ?2) \
               AND (?3 IS NULL OR kind = ?3) \
             ORDER BY created_at, id LIMIT 500",
        )?;
        let rows = stmt.query_map(params![candidate_id, finding_id, kind], |row| {
            Ok(DisciplineRecordRow {
                id: row.get(0)?,
                candidate_id: row.get(1)?,
                finding_id: row.get(2)?,
                kind: row.get(3)?,
                verdict: row.get(4)?,
                summary: row.get(5)?,
                detail_json: row.get(6)?,
                created_at: row.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open(dir: &tempfile::TempDir) -> Store {
        Store::open(&dir.path().join("rustysec.db")).unwrap()
    }

    fn evidence() -> CandidateTransition {
        CandidateTransition {
            evidence_ref: Some("ev_123".into()),
            ..Default::default()
        }
    }

    #[test]
    fn candidate_lifecycle_and_retraction_first_class() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let candidate = store
            .create_candidate(
                "IDOR on /orders",
                Some("idor"),
                Some("https://example.com/orders/1"),
                None,
                None,
                Some("account B got 200 on A's order"),
            )
            .unwrap();
        assert_eq!(candidate.state, "hypothesis");
        // Skipping a step and advancing without evidence both fail.
        assert!(
            store
                .transition_candidate(&candidate.id, CandidateState::Reproduced, &evidence())
                .is_err()
        );
        assert!(
            store
                .transition_candidate(
                    &candidate.id,
                    CandidateState::Signal,
                    &CandidateTransition::default()
                )
                .is_err()
        );
        let (candidate, _) = store
            .transition_candidate(&candidate.id, CandidateState::Signal, &evidence())
            .unwrap();
        assert_eq!(candidate.state, "signal");
        let (candidate, _) = store
            .transition_candidate(&candidate.id, CandidateState::Reproduced, &evidence())
            .unwrap();
        // Retraction without the full record fails; with it, the
        // original signal recorded at creation is carried over.
        assert!(
            store
                .transition_candidate(
                    &candidate.id,
                    CandidateState::Retracted,
                    &CandidateTransition::default()
                )
                .is_err()
        );
        let retract = CandidateTransition {
            disproving_evidence: Some("ev_999 body-identical login page".into()),
            why_looked_like_bug: Some("status-only check, bodies never diffed".into()),
            ..Default::default()
        };
        let (candidate, transition) = store
            .transition_candidate(&candidate.id, CandidateState::Retracted, &retract)
            .unwrap();
        assert_eq!(candidate.state, "retracted");
        assert_eq!(
            transition.original_signal.as_deref(),
            Some("account B got 200 on A's order")
        );
        assert!(!transition.created_at.is_empty(), "retraction is dated");
        // Terminal: no resurrection, history intact.
        assert!(
            store
                .transition_candidate(&candidate.id, CandidateState::Signal, &evidence())
                .is_err()
        );
        let history = store.candidate_transitions(&candidate.id).unwrap();
        assert_eq!(history.len(), 3);
        assert_eq!(history[2].to_state, "retracted");
        // Prefix resolution + state filter.
        assert_eq!(
            store.get_candidate(&candidate.id[..12]).unwrap().id,
            candidate.id
        );
        assert_eq!(
            store
                .list_candidates(Some("retracted"), None)
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store.list_candidates(Some("signal"), None).unwrap().len(),
            0
        );
    }

    #[test]
    fn discipline_records_persist_redacted() {
        let dir = tempfile::tempdir().unwrap();
        let store = open(&dir);
        let candidate = store
            .create_candidate("timing enum", Some("user-enum"), None, None, None, None)
            .unwrap();
        let record = store
            .record_discipline(
                "timing",
                "jitter",
                "suspect mean not >= 2 sigma above control",
                r#"{"n":10,"authorization":"Bearer abcdefghijklmnop"}"#,
                Some(&candidate.id),
                None,
            )
            .unwrap();
        assert!(!record.detail_json.contains("abcdefghijklmnop"));
        assert!(
            store
                .record_discipline("nope", "x", "y", "{}", None, None)
                .is_err()
        );
        assert!(
            store
                .record_discipline("timing", "x", "y", "not json", None, None)
                .is_err()
        );
        let records = store
            .list_discipline_records(Some(&candidate.id), None, Some("timing"))
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].verdict, "jitter");
    }
}
