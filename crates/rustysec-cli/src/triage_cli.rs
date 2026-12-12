//! bb-methodology Wave D CLI (alignment plan §6, BM-15..BM-18):
//! `triage` validation gates — 7-Question Gate, four
//! pre-submission gates, Pre-Severity + multi-tool reproduction,
//! never-submit/chain-required classification, evidence hygiene
//! (text + HAR), numbered evidence filenames, five-step pattern,
//! platform-shaped reports, and the submittable aggregate.
//! Deterministic Rust, offline, zero LLM calls. Verdicts persist
//! as triage records when linked to a candidate/finding;
//! candidate `7q-passed`/`report-ready` advancement is enforced
//! against those records in storage.

use crate::phase6_cli::{open_store, storage_err};
use crate::{Cli, CliError, CliResult};
use clap::Subcommand;
use rustysec_core::methodology::Platform;
use rustysec_core::triage::{
    ClassifyInput, EvidenceStep, PreSeverityInput, PreSubmissionInput, SevenQOutcome,
    SevenQuestionInput, classify_submission, evaluate_pre_severity, evaluate_pre_submission,
    evaluate_seven_questions, evaluate_submittable, evidence_filename, evidence_hygiene_gate,
    five_step_problems, hygiene_violations,
};
use rustysec_report::platform::{PlatformReportInput, render_platform_report, sanitize_har};
use serde::Deserialize;
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Subcommand, Debug)]
pub enum TriageAction {
    /// 7-Question Gate from structured answers JSON (ordered; one failure kills the finding)
    SevenQuestion {
        #[arg(long)]
        file: PathBuf,
        /// Optional classify JSON for Q7 (never-submit/chain-required)
        #[arg(long = "classify-file")]
        classify_file: Option<PathBuf>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Four pre-submission gates (reality 30s, impact 2m, dedup 5m, report quality 10m)
    Gates {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Pre-Severity Gate + multi-tool reproduction (Critical/High: >=2 reps, >=2 stacks)
    PreSeverity {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Never-submit / chain-required classification (mode/program aware)
    Classify {
        #[arg(long = "class")]
        vuln_class: Option<String>,
        #[arg(long, default_value = "")]
        title: String,
        /// bug-bounty|red-team|pentest|internal-audit|lab|learn
        #[arg(long, default_value = "bug-bounty")]
        mode: String,
        /// Program ineligible class (repeatable; always wins)
        #[arg(long = "ineligible")]
        ineligible: Vec<String>,
        /// Required chain proven end-to-end
        #[arg(long = "chain-proven")]
        chain_proven: bool,
        #[arg(long = "chain")]
        chain_description: Option<String>,
        #[arg(long = "control-mapping")]
        control_mapping_present: bool,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Evidence hygiene gate on a text export (redact + verify by search)
    Hygiene {
        #[arg(long)]
        file: PathBuf,
        /// Write the redacted export here (only when verified)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Keep value (test-account id/email; repeatable)
        #[arg(long)]
        keep: Vec<String>,
        /// Fail if the original contains unredacted material
        #[arg(long = "check-only")]
        check_only: bool,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// HAR sanitization verified by search
    Har {
        #[arg(long)]
        file: PathBuf,
        /// Write the sanitized HAR here (only when verified)
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        keep: Vec<String>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Numbered evidence filename {finding}-step{n}-{description}.{ext}
    Filename {
        #[arg(long)]
        finding: u32,
        #[arg(long)]
        step: u32,
        #[arg(long)]
        description: String,
        #[arg(long, default_value = "png")]
        ext: String,
    },
    /// Five-step state-change pattern check (pre,bug,post-negative,post-positive,out-of-band)
    Steps {
        /// Comma list of captured steps in order
        #[arg(long)]
        present: String,
    },
    /// Platform-shaped report (hackerone|bugcrowd|intigriti|immunefi); shape errors block
    Report {
        #[arg(long)]
        platform: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// Submittable aggregate: 7Q + four gates + Pre-Severity + class + hygiene + platform shape
    Submittable {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
    },
    /// List persisted triage gate records
    Records {
        #[arg(long)]
        candidate: Option<String>,
        #[arg(long)]
        finding: Option<String>,
        #[arg(long)]
        kind: Option<String>,
    },
}

/// Bundle for `triage submittable`.
#[derive(Debug, Deserialize)]
struct SubmittableBundle {
    seven_question: SevenQuestionInput,
    pre_submission: PreSubmissionInput,
    pre_severity: PreSeverityInput,
    classify: ClassifyInput,
    /// Evidence export text run through the hygiene gate.
    evidence_text: Option<String>,
    #[serde(default)]
    keep: Vec<String>,
    platform: Option<String>,
    platform_report: Option<PlatformReportInput>,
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

fn read_json<T: for<'de> Deserialize<'de>>(path: &PathBuf) -> CliResult<T> {
    let text = read_file(path)?;
    serde_json::from_str(&text)
        .map_err(|e| CliError::new(2, format!("{}: invalid JSON: {e}", path.display())))
}

fn write_out(path: &PathBuf, content: &str) -> CliResult<()> {
    std::fs::write(path, content)
        .map_err(|e| CliError::new(1, format!("cannot write {}: {e}", path.display())))
}

/// Persist a verdict when linked; returns the record id.
#[allow(clippy::too_many_arguments)]
fn persist(
    cli: &Cli,
    kind: &str,
    verdict: &str,
    summary: &str,
    detail: &serde_json::Value,
    candidate: &Option<String>,
    finding: &Option<String>,
) -> CliResult<Option<String>> {
    if candidate.is_none() && finding.is_none() {
        return Ok(None);
    }
    let (_loaded, store) = open_store(cli)?;
    let row = store
        .record_triage(
            kind,
            verdict,
            summary,
            &detail.to_string(),
            candidate.as_deref(),
            finding.as_deref(),
        )
        .map_err(storage_err)?;
    Ok(Some(row.id))
}

pub fn triage_command(cli: &Cli, action: &TriageAction) -> CliResult<u8> {
    match action {
        TriageAction::SevenQuestion {
            file,
            classify_file,
            candidate,
            finding,
        } => {
            let input: SevenQuestionInput = read_json(file)?;
            let class_verdict = match classify_file {
                Some(path) => {
                    let classify: ClassifyInput = read_json(path)?;
                    Some(classify_submission(&classify))
                }
                None => None,
            };
            let verdict = evaluate_seven_questions(&input, class_verdict.as_ref());
            let (label, code) = match verdict.outcome {
                SevenQOutcome::Pass => ("pass", 0),
                SevenQOutcome::Downgrade => ("downgrade", 0),
                SevenQOutcome::Kill => ("kill", 1),
            };
            let mut value = serde_json::to_value(&verdict).unwrap_or_default();
            let summary = verdict
                .reasons
                .first()
                .cloned()
                .unwrap_or_else(|| "all 7 questions pass".into());
            if let Some(id) = persist(
                cli,
                "seven-question",
                label,
                &summary,
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            let mut human = format!(
                "7-Question Gate: {label} (evaluated {:?}, effective severity {})",
                verdict.evaluated,
                verdict.effective_severity.as_str()
            );
            for reason in &verdict.reasons {
                human.push_str(&format!("\n  {reason}"));
            }
            for warning in &verdict.warnings {
                human.push_str(&format!("\n  warning: {warning}"));
            }
            if verdict.outcome == SevenQOutcome::Kill {
                human.push_str("\n  the finding is killed, not the engagement; coverage continues");
            }
            emit(cli, value, human);
            Ok(code)
        }
        TriageAction::Gates {
            file,
            candidate,
            finding,
        } => {
            let input: PreSubmissionInput = read_json(file)?;
            let verdict = evaluate_pre_submission(&input);
            let mut value = serde_json::to_value(&verdict).unwrap_or_default();
            let label = if verdict.passed { "pass" } else { "fail" };
            if let Some(id) = persist(
                cli,
                "pre-submission",
                label,
                &verdict.blockers().join("; "),
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            let mut human = format!("pre-submission gates: {label}");
            for gate in &verdict.gates {
                human.push_str(&format!(
                    "\n  {} ({}s): {}{}",
                    gate.gate,
                    gate.budget_seconds,
                    if gate.passed { "pass" } else { "FAIL" },
                    if gate.missing.is_empty() {
                        String::new()
                    } else {
                        format!(" missing: {}", gate.missing.join(", "))
                    }
                ));
            }
            emit(cli, value, human);
            Ok(if verdict.passed { 0 } else { 1 })
        }
        TriageAction::PreSeverity {
            file,
            candidate,
            finding,
        } => {
            let input: PreSeverityInput = read_json(file)?;
            let verdict = evaluate_pre_severity(&input);
            let mut value = serde_json::to_value(&verdict).unwrap_or_default();
            let label = if verdict.passed { "pass" } else { "downgrade" };
            if let Some(id) = persist(
                cli,
                "pre-severity",
                label,
                &verdict.blockers.join("; "),
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            let mut human = format!(
                "Pre-Severity Gate: {} claimed={} effective={} reproductions={} stacks={}",
                label,
                verdict.claimed_severity.as_str(),
                verdict.effective_severity.as_str(),
                verdict.successful_reproductions,
                verdict.independent_stacks.join(",")
            );
            for blocker in &verdict.blockers {
                human.push_str(&format!("\n  blocker: {blocker}"));
            }
            for reason in &verdict.downgrade_reasons {
                human.push_str(&format!("\n  {reason}"));
            }
            emit(cli, value, human);
            Ok(if verdict.passed { 0 } else { 1 })
        }
        TriageAction::Classify {
            vuln_class,
            title,
            mode,
            ineligible,
            chain_proven,
            chain_description,
            control_mapping_present,
            candidate,
            finding,
        } => {
            let verdict = classify_submission(&ClassifyInput {
                vuln_class: vuln_class.clone(),
                title: title.clone(),
                engagement_type: Some(mode.clone()),
                program_ineligible_classes: ineligible.clone(),
                chain_proven: *chain_proven,
                chain_description: chain_description.clone(),
                control_mapping_present: *control_mapping_present,
            });
            let mut value = serde_json::to_value(&verdict).unwrap_or_default();
            let label = serde_json::to_value(verdict.disposition)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default();
            if let Some(id) = persist(
                cli,
                "never-submit",
                &label,
                &verdict.reason,
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            emit(
                cli,
                value,
                format!("classification: {label} — {}", verdict.reason),
            );
            Ok(if verdict.blocks_submission() { 1 } else { 0 })
        }
        TriageAction::Hygiene {
            file,
            out,
            keep,
            check_only,
            candidate,
            finding,
        } => {
            let text = read_file(file)?;
            let original_violations = hygiene_violations(&text, keep);
            let report = evidence_hygiene_gate(&text, keep);
            let mut value = serde_json::json!({
                "verified": report.verified,
                "redactions": report.redactions,
                "remaining": report.remaining,
                "original_violations": original_violations,
            });
            let label = if report.verified { "verified" } else { "fail" };
            if let Some(id) = persist(
                cli,
                "evidence-hygiene",
                label,
                &format!(
                    "{} redaction kind(s), verified={}",
                    report.redactions.len(),
                    report.verified
                ),
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            if let Some(out) = out {
                if !report.verified {
                    return Err(CliError::new(
                        1,
                        "evidence hygiene gate failed verification; redacted export not written",
                    ));
                }
                write_out(out, &report.redacted_text)?;
                value["out"] = serde_json::Value::String(out.display().to_string());
            }
            let mut human = format!(
                "evidence hygiene: verified={} redactions={}",
                report.verified,
                report.redactions.len()
            );
            for violation in &report.redactions {
                human.push_str(&format!(
                    "\n  redacted {}: {}",
                    violation.kind, violation.detail
                ));
            }
            for violation in &report.remaining {
                human.push_str(&format!(
                    "\n  REMAINING {}: {}",
                    violation.kind, violation.detail
                ));
            }
            emit(cli, value, human);
            if !report.verified || (*check_only && !original_violations.is_empty()) {
                return Ok(1);
            }
            Ok(0)
        }
        TriageAction::Har {
            file,
            out,
            keep,
            candidate,
            finding,
        } => {
            let text = read_file(file)?;
            let mut har: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| CliError::new(2, format!("{}: invalid JSON: {e}", file.display())))?;
            let report = sanitize_har(&mut har, keep).map_err(|e| CliError::new(2, e))?;
            let mut value = serde_json::to_value(&report).unwrap_or_default();
            let label = if report.verified { "verified" } else { "fail" };
            if let Some(id) = persist(
                cli,
                "evidence-hygiene",
                label,
                &format!(
                    "HAR {} entries, {} redactions, verified={}",
                    report.entries, report.redactions, report.verified
                ),
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            if let Some(out) = out {
                if !report.verified {
                    return Err(CliError::new(
                        1,
                        "HAR sanitization failed verification by search; sanitized HAR not written",
                    ));
                }
                write_out(out, &serde_json::to_string_pretty(&har).unwrap_or_default())?;
                value["out"] = serde_json::Value::String(out.display().to_string());
            }
            emit(
                cli,
                value,
                format!(
                    "HAR sanitization: entries={} redactions={} verified={}{}",
                    report.entries,
                    report.redactions,
                    report.verified,
                    if report.remaining.is_empty() {
                        String::new()
                    } else {
                        format!(" remaining: {}", report.remaining.join("; "))
                    }
                ),
            );
            Ok(if report.verified { 0 } else { 1 })
        }
        TriageAction::Filename {
            finding,
            step,
            description,
            ext,
        } => {
            let name = evidence_filename(*finding, *step, description, ext)
                .map_err(|e| CliError::new(2, e))?;
            emit(cli, serde_json::json!({"filename": name}), name.clone());
            Ok(0)
        }
        TriageAction::Steps { present } => {
            let steps: Vec<EvidenceStep> = present
                .split(',')
                .map(|s| EvidenceStep::from_str(s.trim()))
                .collect::<Result<_, _>>()
                .map_err(|e| CliError::new(2, e))?;
            let problems = five_step_problems(&steps);
            emit(
                cli,
                serde_json::json!({"complete": problems.is_empty(), "problems": problems}),
                if problems.is_empty() {
                    "five-step pattern complete (pre -> bug -> post-negative -> post-positive -> out-of-band)"
                        .into()
                } else {
                    format!("five-step pattern incomplete: {}", problems.join("; "))
                },
            );
            Ok(if problems.is_empty() { 0 } else { 1 })
        }
        TriageAction::Report {
            platform,
            file,
            out,
            candidate,
            finding,
        } => {
            let platform = Platform::from_str(platform).map_err(|e| CliError::new(2, e))?;
            let input: PlatformReportInput = read_json(file)?;
            match render_platform_report(platform, &input) {
                Ok(report) => {
                    let mut value = serde_json::json!({
                        "platform": report.platform,
                        "title": report.title,
                        "word_count": report.word_count,
                        "cvss_score": report.cvss_score,
                    });
                    if let Some(id) = persist(
                        cli,
                        "platform-report",
                        "pass",
                        &report.title,
                        &value,
                        candidate,
                        finding,
                    )? {
                        value["triage_record_id"] = serde_json::Value::String(id);
                    }
                    if let Some(out) = out {
                        write_out(out, &report.body)?;
                        value["out"] = serde_json::Value::String(out.display().to_string());
                        emit(
                            cli,
                            value,
                            format!(
                                "platform report written to {} ({} words): {}",
                                out.display(),
                                report.word_count,
                                report.title
                            ),
                        );
                    } else if cli.json {
                        value["body"] = serde_json::Value::String(report.body);
                        emit(cli, value, String::new());
                    } else {
                        println!("{}", report.body);
                    }
                    Ok(0)
                }
                Err(errors) => {
                    let value = serde_json::json!({"errors": errors});
                    persist(
                        cli,
                        "platform-report",
                        "fail",
                        &errors.join("; "),
                        &value,
                        candidate,
                        finding,
                    )?;
                    emit(
                        cli,
                        value,
                        format!(
                            "platform report blocked:\n{}",
                            errors
                                .iter()
                                .map(|e| format!("  - {e}"))
                                .collect::<Vec<_>>()
                                .join("\n")
                        ),
                    );
                    Ok(1)
                }
            }
        }
        TriageAction::Submittable {
            file,
            candidate,
            finding,
        } => {
            let bundle: SubmittableBundle = read_json(file)?;
            let class_verdict = classify_submission(&bundle.classify);
            let seven_q = evaluate_seven_questions(&bundle.seven_question, Some(&class_verdict));
            let gates = evaluate_pre_submission(&bundle.pre_submission);
            let pre_severity = evaluate_pre_severity(&bundle.pre_severity);
            let hygiene_verified = match &bundle.evidence_text {
                Some(text) => evidence_hygiene_gate(text, &bundle.keep).verified,
                None => false,
            };
            let platform_errors = match (&bundle.platform, &bundle.platform_report) {
                (Some(platform), Some(report)) => {
                    let platform =
                        Platform::from_str(platform).map_err(|e| CliError::new(2, e))?;
                    match render_platform_report(platform, report) {
                        Ok(_) => Vec::new(),
                        Err(errors) => errors,
                    }
                }
                (Some(_), None) | (None, Some(_)) => {
                    vec!["platform and platform_report must be supplied together".into()]
                }
                (None, None) => vec![
                    "platform report not supplied; shape checks (title/impact-first/<600 words/phrasing) not run"
                        .into(),
                ],
            };
            let verdict = evaluate_submittable(
                &seven_q,
                &gates,
                &pre_severity,
                &class_verdict,
                hygiene_verified,
                &platform_errors,
            );
            let mut value = serde_json::json!({
                "submittable": verdict.submittable,
                "blockers": verdict.blockers,
                "effective_severity": verdict.effective_severity,
                "downgrade_reasons": verdict.downgrade_reasons,
                "seven_question": seven_q,
                "pre_submission": gates,
                "pre_severity": pre_severity,
                "class": class_verdict,
                "hygiene_verified": hygiene_verified,
                "platform_errors": platform_errors,
            });
            let label = if verdict.submittable {
                "submittable"
            } else {
                "blocked"
            };
            if let Some(id) = persist(
                cli,
                "submittable",
                label,
                &verdict.blockers.join("; "),
                &value,
                candidate,
                finding,
            )? {
                value["triage_record_id"] = serde_json::Value::String(id);
            }
            // Also record the 7Q verdict so candidate 7q-passed
            // advancement sees it from the same bundle.
            if candidate.is_some() || finding.is_some() {
                let seven_label = match seven_q.outcome {
                    SevenQOutcome::Pass => "pass",
                    SevenQOutcome::Downgrade => "downgrade",
                    SevenQOutcome::Kill => "kill",
                };
                persist(
                    cli,
                    "seven-question",
                    seven_label,
                    &seven_q.reasons.join("; "),
                    &serde_json::to_value(&seven_q).unwrap_or_default(),
                    candidate,
                    finding,
                )?;
            }
            let mut human = format!(
                "submittable: {} (effective severity {})",
                verdict.submittable,
                verdict.effective_severity.as_str()
            );
            for blocker in &verdict.blockers {
                human.push_str(&format!("\n  blocker: {blocker}"));
            }
            for reason in &verdict.downgrade_reasons {
                human.push_str(&format!("\n  downgrade: {reason}"));
            }
            emit(cli, value, human);
            Ok(if verdict.submittable { 0 } else { 1 })
        }
        TriageAction::Records {
            candidate,
            finding,
            kind,
        } => {
            let (_loaded, store) = open_store(cli)?;
            let rows = store
                .list_triage_records(candidate.as_deref(), finding.as_deref(), kind.as_deref())
                .map_err(storage_err)?;
            let human = if rows.is_empty() {
                "no triage records".to_string()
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
