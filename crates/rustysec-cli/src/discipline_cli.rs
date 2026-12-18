//! bb-methodology Wave C CLI (alignment plan §5, BM-10..BM-14):
//! `candidate` state machine commands and offline `discipline`
//! gate checks (marker / body-diff / timing / layer-ordering).
//! Gates are deterministic Rust (`rustysec_core::discipline`);
//! verdicts can be persisted as discipline records linked to a
//! candidate/finding. No network, no LLM calls.

use crate::phase6_cli::{open_store, storage_err};
use crate::{Cli, CliError, CliResult};
use clap::Subcommand;
use rustysec_core::discipline::{
    CandidateState, CandidateTransition, TimingGroup, TimingSample, analyze_timing, body_diff,
    bypass_claim_allowed, fresh_marker, layer_ordering_check, oob_marker, validate_marker,
};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Subcommand, Debug)]
pub enum CandidateAction {
    /// Create a candidate in `hypothesis` (BM-14)
    New {
        #[arg(long)]
        title: String,
        #[arg(long = "class")]
        vuln_class: Option<String>,
        #[arg(long)]
        asset: Option<String>,
        /// Link to a finding id/prefix
        #[arg(long)]
        finding: Option<String>,
        /// Link to an engagement id/name
        #[arg(long)]
        engagement: Option<String>,
        /// The original signal that raised the hypothesis
        #[arg(long = "signal")]
        original_signal: Option<String>,
    },
    /// List candidates (offline)
    List {
        #[arg(long)]
        state: Option<String>,
        #[arg(long)]
        engagement: Option<String>,
    },
    /// Show one candidate with transition history + gate records
    Show { id: String },
    /// Advance one step: signal|reproduced|chain-proven|7q-passed|report-ready (evidence required)
    Advance {
        id: String,
        state: String,
        /// Evidence/proof/gate/report reference
        #[arg(long)]
        evidence: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Reject a candidate (reason required; coverage continues)
    Reject {
        id: String,
        #[arg(long)]
        reason: String,
    },
    /// Retract a candidate: first-class record, never a delete
    Retract {
        id: String,
        /// Original signal (defaults to the one recorded at creation)
        #[arg(long = "original-signal")]
        original_signal: Option<String>,
        /// Evidence that disproves the candidate
        #[arg(long = "disproving-evidence")]
        disproving_evidence: String,
        /// Why it looked like a bug
        #[arg(long = "why")]
        why_looked_like_bug: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum DisciplineAction {
    /// Generate a BM-10 marker (optionally baseline-checked + OOB sub-tagged)
    Marker {
        /// No-marker baseline body file to search first
        #[arg(long = "baseline-file")]
        baseline_file: Option<PathBuf>,
        /// OOB sink label to sub-tag the marker for
        #[arg(long)]
        sink: Option<String>,
        /// Validate an operator-supplied marker instead of generating
        #[arg(long)]
        check: Option<String>,
    },
    /// Normalized body differential vs baseline (BM-11)
    BodyDiff {
        #[arg(long = "baseline-file")]
        baseline_file: PathBuf,
        #[arg(long = "test-file")]
        test_file: PathBuf,
        /// Persist the verdict as a discipline record
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Statistical timing analysis (BM-12): interleaved samples in execution order
    Timing {
        /// Comma list in execution order, e.g. control:101,suspect:305,...
        #[arg(long)]
        samples: String,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Layer-ordering trap check (malformed vs well-formed {} retest)
    Layer {
        #[arg(long = "malformed-status")]
        malformed_status: u64,
        #[arg(long = "malformed-file")]
        malformed_file: PathBuf,
        /// Well-formed retest status (omit if not run yet: claim refused)
        #[arg(long = "well-formed-status")]
        well_formed_status: Option<u64>,
        #[arg(long = "well-formed-file")]
        well_formed_file: Option<PathBuf>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// List persisted discipline gate records
    Records {
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
        #[arg(long)]
        kind: Option<String>,
    },
}

fn emit(cli: &Cli, value: serde_json::Value, human: String) {
    if cli.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("{human}");
    }
}

fn read_file(path: &PathBuf) -> CliResult<String> {
    std::fs::read_to_string(path)
        .map_err(|e| CliError::new(2, format!("cannot read {}: {e}", path.display())))
}

pub fn candidate_command(cli: &Cli, action: &CandidateAction) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    match action {
        CandidateAction::New {
            title,
            vuln_class,
            asset,
            finding,
            engagement,
            original_signal,
        } => {
            let row = store
                .create_candidate(
                    title,
                    vuln_class.as_deref(),
                    asset.as_deref(),
                    finding.as_deref(),
                    engagement.as_deref(),
                    original_signal.as_deref(),
                )
                .map_err(storage_err)?;
            emit(
                cli,
                serde_json::to_value(&row).unwrap_or_default(),
                format!("candidate {} [{}] {}", row.id, row.state, row.title),
            );
        }
        CandidateAction::List { state, engagement } => {
            let rows = store
                .list_candidates(state.as_deref(), engagement.as_deref())
                .map_err(storage_err)?;
            let human = if rows.is_empty() {
                "no candidates".to_string()
            } else {
                rows.iter()
                    .map(|r| {
                        let mut line = format!("{} [{}] {}", r.id, r.state, r.title);
                        if let Some(asset) = &r.asset {
                            line.push_str(&format!("\n  asset: {asset}"));
                        }
                        if let Some(signal) = &r.original_signal {
                            line.push_str(&format!("\n  signal: {signal}"));
                        }
                        line
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit(cli, serde_json::to_value(&rows).unwrap_or_default(), human);
        }
        CandidateAction::Show { id } => {
            let row = store.get_candidate(id).map_err(storage_err)?;
            let transitions = store.candidate_transitions(id).map_err(storage_err)?;
            let records = store
                .list_discipline_records(Some(id), None, None)
                .map_err(storage_err)?;
            let mut human = format!(
                "candidate {} [{}] {}\nclass: {} asset: {} finding: {} engagement: {}",
                row.id,
                row.state,
                row.title,
                row.vuln_class.as_deref().unwrap_or("-"),
                row.asset.as_deref().unwrap_or("-"),
                row.finding_id.as_deref().unwrap_or("-"),
                row.engagement_id.as_deref().unwrap_or("-"),
            );
            for t in &transitions {
                human.push_str(&format!(
                    "\n  {} {} -> {}{}{}",
                    t.created_at,
                    t.from_state,
                    t.to_state,
                    t.evidence_ref
                        .as_deref()
                        .map(|e| format!(" evidence={e}"))
                        .unwrap_or_default(),
                    t.reason
                        .as_deref()
                        .map(|r| format!(" reason={r}"))
                        .unwrap_or_default(),
                ));
                if let Some(disproving) = &t.disproving_evidence {
                    human.push_str(&format!(
                        "\n    retracted: original={:?} disproving={disproving:?} why={:?}",
                        t.original_signal.as_deref().unwrap_or(""),
                        t.why_looked_like_bug.as_deref().unwrap_or("")
                    ));
                }
            }
            for r in &records {
                human.push_str(&format!(
                    "\n  gate {} [{}] {}",
                    r.kind, r.verdict, r.summary
                ));
            }
            emit(
                cli,
                serde_json::json!({
                    "candidate": row,
                    "transitions": transitions,
                    "discipline_records": records,
                }),
                human,
            );
        }
        CandidateAction::Advance {
            id,
            state,
            evidence,
            reason,
        } => {
            let to = CandidateState::from_str(state).map_err(|e| CliError::new(2, e))?;
            if matches!(to, CandidateState::Rejected | CandidateState::Retracted) {
                return Err(CliError::new(
                    2,
                    "use `candidate reject` / `candidate retract` (first-class records required)",
                ));
            }
            let input = CandidateTransition {
                reason: reason.clone(),
                evidence_ref: Some(evidence.clone()),
                ..Default::default()
            };
            let (row, transition) = store
                .transition_candidate(id, to, &input)
                .map_err(storage_err)?;
            emit(
                cli,
                serde_json::json!({"candidate": row, "transition": transition}),
                format!(
                    "candidate {} {} -> {} (evidence {})",
                    row.id, transition.from_state, row.state, evidence
                ),
            );
        }
        CandidateAction::Reject { id, reason } => {
            let input = CandidateTransition {
                reason: Some(reason.clone()),
                ..Default::default()
            };
            let (row, transition) = store
                .transition_candidate(id, CandidateState::Rejected, &input)
                .map_err(storage_err)?;
            emit(
                cli,
                serde_json::json!({"candidate": row, "transition": transition}),
                format!(
                    "candidate {} rejected: {reason} (coverage continues; rejection never expands scope or volume)",
                    row.id
                ),
            );
        }
        CandidateAction::Retract {
            id,
            original_signal,
            disproving_evidence,
            why_looked_like_bug,
        } => {
            let input = CandidateTransition {
                original_signal: original_signal.clone(),
                disproving_evidence: Some(disproving_evidence.clone()),
                why_looked_like_bug: Some(why_looked_like_bug.clone()),
                ..Default::default()
            };
            let (row, transition) = store
                .transition_candidate(id, CandidateState::Retracted, &input)
                .map_err(storage_err)?;
            emit(
                cli,
                serde_json::json!({"candidate": row, "transition": transition}),
                format!(
                    "candidate {} retracted on {} (first-class record kept; never a silent delete)",
                    row.id, transition.created_at
                ),
            );
        }
    }
    Ok(0)
}

pub fn discipline_command(cli: &Cli, action: &DisciplineAction) -> CliResult<u8> {
    match action {
        DisciplineAction::Marker {
            baseline_file,
            sink,
            check,
        } => {
            if let Some(marker) = check {
                validate_marker(marker)
                    .map_err(|e| CliError::new(2, format!("marker refused: {e}")))?;
                emit(
                    cli,
                    serde_json::json!({"marker": marker, "valid": true}),
                    format!("marker {marker} valid (BM-10)"),
                );
                return Ok(0);
            }
            let baseline = match baseline_file {
                Some(path) => Some(read_file(path)?),
                None => None,
            };
            let fresh = fresh_marker(baseline.as_deref(), |attempt| {
                rustysec_tools::sha256_hex(
                    format!("{}:{attempt}", rustysec_core::new_id("marker")).as_bytes(),
                )
                .into_bytes()
            })
            .map_err(|e| CliError::new(2, e.to_string()))?;
            let oob = match sink {
                Some(sink) => {
                    Some(oob_marker(&fresh.marker, sink).map_err(|e| CliError::new(2, e))?)
                }
                None => None,
            };
            let human = match &oob {
                Some(oob) => format!(
                    "marker {} oob_token {} sink {} (baseline_checked={} collisions={})",
                    fresh.marker,
                    oob.token,
                    oob.sink,
                    fresh.baseline_checked,
                    fresh.baseline_collisions
                ),
                None => format!(
                    "marker {} (baseline_checked={} collisions={} attempts={})",
                    fresh.marker, fresh.baseline_checked, fresh.baseline_collisions, fresh.attempts
                ),
            };
            emit(
                cli,
                serde_json::json!({
                    "marker": fresh.marker,
                    "attempts": fresh.attempts,
                    "baseline_checked": fresh.baseline_checked,
                    "baseline_collisions": fresh.baseline_collisions,
                    "oob": oob,
                }),
                human,
            );
            Ok(0)
        }
        DisciplineAction::BodyDiff {
            baseline_file,
            test_file,
            candidate,
            finding,
        } => {
            let baseline = read_file(baseline_file)?;
            let test = read_file(test_file)?;
            let diff = body_diff(&baseline, &test, rustysec_tools::sha256_hex);
            let (allowed, reason) = bypass_claim_allowed(&diff);
            let value = serde_json::json!({
                "class": diff.class.as_str(),
                "baseline_len": diff.baseline_len,
                "test_len": diff.test_len,
                "len_delta": diff.len_delta,
                "baseline_sha256": diff.baseline_sha256,
                "test_sha256": diff.test_sha256,
                "baseline_normalized_sha256": diff.baseline_normalized_sha256,
                "test_normalized_sha256": diff.test_normalized_sha256,
                "normalized_changed_bytes": diff.normalized_changed_bytes,
                "first_diff_excerpt": rustysec_core::redact::redact(&diff.first_diff_excerpt),
                "bypass_claim_allowed": allowed,
                "reason": reason,
                "normalization": diff.normalization,
            });
            persist(
                cli,
                "body-diff",
                diff.class.as_str(),
                reason,
                &value,
                candidate,
                finding,
            )?;
            emit(
                cli,
                value,
                format!(
                    "body-diff {} (len {} -> {}, normalized changed {} bytes); bypass claim {}: {reason}",
                    diff.class.as_str(),
                    diff.baseline_len,
                    diff.test_len,
                    diff.normalized_changed_bytes,
                    if allowed { "allowed" } else { "refused" }
                ),
            );
            Ok(0)
        }
        DisciplineAction::Timing {
            samples,
            candidate,
            finding,
        } => {
            let mut parsed: Vec<TimingSample> = Vec::new();
            for item in samples.split(',').filter(|i| !i.trim().is_empty()) {
                let (group, millis) = item.split_once(':').ok_or_else(|| {
                    CliError::new(
                        2,
                        format!("invalid sample '{item}' (expected control:<ms>|suspect:<ms>)"),
                    )
                })?;
                parsed.push(TimingSample {
                    group: TimingGroup::from_str(group).map_err(|e| CliError::new(2, e))?,
                    millis: millis
                        .trim()
                        .parse::<f64>()
                        .map_err(|_| CliError::new(2, format!("invalid millis in '{item}'")))?,
                });
            }
            let verdict = analyze_timing(&parsed);
            let value = serde_json::to_value(&verdict).unwrap_or_default();
            persist(
                cli,
                "timing",
                verdict.label.as_str(),
                &verdict.reason,
                &value,
                candidate,
                finding,
            )?;
            emit(
                cli,
                value,
                format!(
                    "timing {}: {} (control n={} mean={:.1}ms median={:.1}ms sigma={:.1}ms; suspect n={} mean={:.1}ms median={:.1}ms sigma={:.1}ms; volume={} requests)",
                    verdict.label.as_str(),
                    verdict.reason,
                    verdict.control.n,
                    verdict.control.mean_ms,
                    verdict.control.median_ms,
                    verdict.control.stddev_ms,
                    verdict.suspect.n,
                    verdict.suspect.mean_ms,
                    verdict.suspect.median_ms,
                    verdict.suspect.stddev_ms,
                    verdict.request_volume,
                ),
            );
            Ok(0)
        }
        DisciplineAction::Layer {
            malformed_status,
            malformed_file,
            well_formed_status,
            well_formed_file,
            candidate,
            finding,
        } => {
            let malformed_body = read_file(malformed_file)?;
            let well_formed = match (well_formed_status, well_formed_file) {
                (Some(status), Some(path)) => Some((*status, read_file(path)?)),
                (None, None) => None,
                _ => {
                    return Err(CliError::new(
                        2,
                        "--well-formed-status and --well-formed-file must be given together",
                    ));
                }
            };
            let verdict = layer_ordering_check(
                (*malformed_status, &malformed_body),
                well_formed
                    .as_ref()
                    .map(|(status, body)| (*status, body.as_str())),
            );
            let value = serde_json::to_value(&verdict).unwrap_or_default();
            persist(
                cli,
                "layer-ordering",
                if verdict.bypass_claim_allowed {
                    "claim-allowed"
                } else if verdict.requires_well_formed_retest {
                    "retest-required"
                } else {
                    "claim-refused"
                },
                &verdict.reason,
                &value,
                candidate,
                finding,
            )?;
            emit(
                cli,
                value,
                format!(
                    "layer-ordering malformed={} well-formed={} bypass claim {}: {}",
                    verdict.malformed_layer.as_str(),
                    verdict
                        .well_formed_layer
                        .map(|l| l.as_str())
                        .unwrap_or("not-run"),
                    if verdict.bypass_claim_allowed {
                        "allowed (body-diff gate still applies)"
                    } else {
                        "refused"
                    },
                    verdict.reason
                ),
            );
            Ok(0)
        }
        DisciplineAction::Records {
            candidate,
            finding,
            kind,
        } => {
            let (_loaded, store) = open_store(cli)?;
            let rows = store
                .list_discipline_records(candidate.as_deref(), finding.as_deref(), kind.as_deref())
                .map_err(storage_err)?;
            let human = if rows.is_empty() {
                "no discipline records".to_string()
            } else {
                rows.iter()
                    .map(|r| format!("{} {} [{}] {}", r.id, r.kind, r.verdict, r.summary))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            emit(cli, serde_json::to_value(&rows).unwrap_or_default(), human);
            Ok(0)
        }
    }
}

/// Persist a gate verdict when linked to a candidate/finding;
/// unlinked checks stay ephemeral (no silent writes).
fn persist(
    cli: &Cli,
    kind: &str,
    verdict: &str,
    summary: &str,
    detail: &serde_json::Value,
    candidate: &Option<String>,
    finding: &Option<String>,
) -> CliResult<()> {
    if candidate.is_none() && finding.is_none() {
        return Ok(());
    }
    let (_loaded, store) = open_store(cli)?;
    store
        .record_discipline(
            kind,
            verdict,
            summary,
            &detail.to_string(),
            candidate.as_deref(),
            finding.as_deref(),
        )
        .map_err(storage_err)?;
    Ok(())
}
