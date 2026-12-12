//! bb-methodology Wave F CLI (alignment plan §8, BM-22/BM-23/
//! BM-24): pushback protocol, deep-coverage opt-in, escalation
//! paths + quantification, A→B sibling clusters, and the honest
//! coverage vocabulary. CLI first; the TUI Engage screen mirrors
//! these actions through the same service functions below.
//! Deterministic, offline, zero LLM calls.

use crate::phase6_cli::{open_store, storage_err};
use crate::{Cli, CliError, CliResult};
use rustysec_core::coverage::{KNOWN_VULN_CLASSES, class_support};
use rustysec_core::wave_f::{
    DeepAcceptance, ESCALATION_PATHS, GapCell, Quantification, TestedEntry,
    deep_coverage_eligibility, deep_coverage_offer, deep_declined_limitations,
    escalation_paths_for, gap_map, high_impact_stop, is_pushback, pushback_plan,
    pushback_report_gate, ranked_hypotheses, sibling_cluster, validate_deep_acceptance,
    validate_quantification,
};
use rustysec_storage::{IntentProposal, Store};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn print_json(value: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".into())
    );
}

fn gaps_of(store: &Store, engagement_id: &str) -> CliResult<Vec<rustysec_storage::CoverageGap>> {
    store
        .coverage_gaps(
            engagement_id,
            &["unauthenticated".to_string(), "authenticated".to_string()],
            100_000,
        )
        .map_err(storage_err)
}

fn gap_cells(gaps: &[rustysec_storage::CoverageGap]) -> Vec<GapCell> {
    gaps.iter()
        .map(|g| GapCell {
            asset: g.asset.clone(),
            asset_kind: g.asset_kind.clone(),
            vuln_class: g.vuln_class.clone(),
            auth_state: g.auth_state.clone(),
        })
        .collect()
}

/// Surface classes ranked by gap breadth (same surface the
/// operator pushed back on), selected classes first-weighted.
fn surface_classes(
    store: &Store,
    engagement_id: &str,
    gaps: &[rustysec_storage::CoverageGap],
) -> Vec<(String, u64)> {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for gap in gaps {
        *counts.entry(gap.vuln_class.clone()).or_default() += 1;
    }
    if let Ok(Some(session)) = store.latest_hunt_session(engagement_id) {
        for class in &session.definition.selected_classes {
            *counts.entry(class.clone()).or_default() += 100;
        }
    }
    counts.into_iter().collect()
}

// ---------------------------------------------------------- pushback

pub struct PushbackOutcome {
    pub plan: rustysec_core::wave_f::PushbackPlan,
    pub intents_proposed: Vec<String>,
    pub intent_refusals: Vec<String>,
    pub skills_verified: bool,
}

/// Shared pushback service (CLI + TUI): build the BM-22 plan,
/// record it, and queue re-attack hypothesis intents (typed,
/// budgeted, read-only records; execution still passes every
/// gate). Refusals (e.g. class not selected, BM-4) are disclosed,
/// never bypassed.
pub fn run_pushback(
    store: &Store,
    engagement_ref: &str,
    trigger: &str,
    already_loaded: &[String],
    available_skills: Option<&BTreeSet<String>>,
) -> CliResult<PushbackOutcome> {
    let eng = store.get_engagement(engagement_ref).map_err(storage_err)?;
    let gaps = gaps_of(store, &eng.id)?;
    let surface = surface_classes(store, &eng.id, &gaps);
    let skills_verified = available_skills.is_some();
    let plan = pushback_plan(trigger, &surface, already_loaded, &|name| {
        available_skills.is_none_or(|set| set.contains(name))
    });
    store
        .record_wave_f(
            &eng.id,
            "pushback-plan",
            "planned",
            &format!(
                "pushback: {} additional hunt skill(s), re-attack {} class(es)",
                plan.skills.len(),
                plan.reattack.len()
            ),
            &serde_json::json!({"plan": plan, "skills_verified": skills_verified}).to_string(),
        )
        .map_err(storage_err)?;
    // Queue one re-attack hypothesis intent per loaded skill on
    // the highest-gap asset of its class.
    let mut proposed = Vec::new();
    let mut refusals = Vec::new();
    for skill in &plan.skills {
        let class = skill.strip_prefix("hunt-").unwrap_or(skill).to_string();
        let asset_id = gaps
            .iter()
            .find(|g| g.vuln_class == class)
            .map(|g| g.asset_id.clone());
        let Some(asset_id) = asset_id else {
            refusals.push(format!(
                "{skill}: no gap asset for class '{class}'; checklist still recorded in the plan"
            ));
            continue;
        };
        match store.propose_intent(
            &eng.id,
            &IntentProposal {
                kind: "hypothesis".into(),
                asset_id: Some(asset_id),
                vuln_class: Some(class.clone()),
                auth_state: "unauthenticated".into(),
                skill_ref: Some(skill.clone()),
                risk_class: "read-only".into(),
                priority: 65,
                budget_tokens: Some(1200),
                budget_tools: Some(0),
                budget_seconds: Some(1200),
                created_by: "operator".into(),
                note: Some(format!(
                    "pushback re-attack: walk {skill} checklist on the same {class} surface; document negatives"
                )),
                skill_refs: vec![skill.clone()],
                ..Default::default()
            },
        ) {
            Ok((row, _)) => proposed.push(row.id),
            Err(e) => refusals.push(format!("{skill}: intent refused: {e}")),
        }
    }
    Ok(PushbackOutcome {
        plan,
        intents_proposed: proposed,
        intent_refusals: refusals,
        skills_verified,
    })
}

pub fn pushback_command(
    cli: &Cli,
    engagement: &str,
    note: Option<&str>,
    loaded: &[String],
    skills_compat: &[PathBuf],
    report: bool,
) -> CliResult<u8> {
    let (loaded_cfg, store) = open_store(cli)?;
    let eng = store.get_engagement(engagement).map_err(storage_err)?;
    if report {
        // BM-22 report gate over recorded state.
        let plan_record = store
            .latest_wave_f_record(&eng.id, "pushback-plan")
            .map_err(storage_err)?;
        let Some(plan_record) = plan_record else {
            return Err(CliError::new(
                2,
                "no pushback plan recorded; run `engagement pushback` first — no immediate defensive summary (BM-22)",
            ));
        };
        let intents = store
            .list_intents(Some(&eng.id), None, 100_000)
            .map_err(storage_err)?;
        let reattack_open = intents
            .iter()
            .filter(|i| {
                i.note
                    .as_deref()
                    .is_some_and(|n| n.starts_with("pushback re-attack"))
                    && matches!(
                        i.status.as_str(),
                        "proposed" | "approved" | "claimed" | "running" | "blocked"
                    )
            })
            .count() as u64;
        let negatives = store
            .list_negatives(&eng.id, 100_000)
            .map_err(storage_err)?;
        let negatives_since = negatives
            .iter()
            .filter(|n| n.created_at >= plan_record.created_at)
            .count() as u64;
        let cells = store.list_coverage(&eng.id, 100_000).map_err(storage_err)?;
        let mut tested: Vec<TestedEntry> = cells
            .iter()
            .filter(|c| matches!(c.state.as_str(), "tested-clean" | "finding" | "validated"))
            .map(|c| TestedEntry {
                vuln_class: c.vuln_class.clone(),
                asset: c.asset.clone(),
                auth_state: c.auth_state.clone(),
                outcome: c.state.clone(),
            })
            .collect();
        for negative in negatives.iter().take(200) {
            tested.push(TestedEntry {
                vuln_class: negative.vuln_class.clone().unwrap_or_else(|| "-".into()),
                asset: negative.summary.clone(),
                auth_state: "-".into(),
                outcome: "negative".into(),
            });
        }
        let gate = pushback_report_gate(reattack_open, negatives_since, tested);
        if !gate.allowed {
            if cli.json {
                print_json(&serde_json::json!({"pushback_report_gate": gate}));
            } else {
                println!("pushback report BLOCKED (BM-22):");
                for blocker in &gate.blockers {
                    println!("  - {blocker}");
                }
            }
            return Ok(2);
        }
        store
            .record_wave_f(
                &eng.id,
                "pushback-report",
                "reported",
                &format!("tested: {}", gate.tested_summary),
                &serde_json::json!({
                    "reattack_open": reattack_open,
                    "negatives_documented": negatives_since,
                    "tested": gate.tested,
                })
                .to_string(),
            )
            .map_err(storage_err)?;
        if cli.json {
            print_json(&serde_json::json!({"pushback_report_gate": gate}));
        } else {
            println!("pushback report (BM-22) — concrete tested list:");
            println!("  tested: {}", gate.tested_summary);
            for entry in gate.tested.iter().take(50) {
                println!(
                    "  [{}] {} {} ({})",
                    entry.outcome, entry.vuln_class, entry.asset, entry.auth_state
                );
            }
            if gate.tested.len() > 50 {
                println!("  … +{} more (see --json)", gate.tested.len() - 50);
            }
        }
        return Ok(0);
    }
    let trigger = note.unwrap_or("find more");
    if note.is_some() && !is_pushback(trigger) {
        println!(
            "note: '{trigger}' does not match a pushback phrase; running the structured expansion anyway at operator request"
        );
    }
    let available: Option<BTreeSet<String>> = if skills_compat.is_empty() {
        None
    } else {
        Some(
            crate::scan_skills(&loaded_cfg, &[], skills_compat, false)?
                .entries
                .into_iter()
                .map(|e| e.name)
                .collect(),
        )
    };
    let outcome = run_pushback(&store, &eng.id, trigger, loaded, available.as_ref())?;
    if cli.json {
        print_json(&serde_json::json!({
            "pushback_plan": outcome.plan,
            "intents_proposed": outcome.intents_proposed,
            "intent_refusals": outcome.intent_refusals,
            "skills_verified": outcome.skills_verified,
        }));
    } else {
        println!("pushback protocol (BM-22) for '{}':", eng.name);
        println!(
            "  additional hunt skills ({}): {}",
            outcome.plan.skills.len(),
            outcome.plan.skills.join(", ")
        );
        if outcome.plan.skill_shortfall > 0 {
            println!(
                "  skill shortfall: {} (collection cannot supply 3 surface-matched hunt skills; disclosed, not padded)",
                outcome.plan.skill_shortfall
            );
        }
        if !outcome.skills_verified {
            println!(
                "  note: skill availability unverified (pass --skills-compat <dir> to verify against your collection; slices load per intent in hunt)"
            );
        }
        for (class, steps) in &outcome.plan.reattack {
            println!("  re-attack {class}:");
            for step in steps {
                println!("    - {step}");
            }
        }
        println!(
            "  re-attack intents proposed: {}",
            outcome.intents_proposed.len()
        );
        for refusal in &outcome.intent_refusals {
            println!("  refusal: {refusal}");
        }
        println!("  report gate: {}", outcome.plan.report_gate.join("; "));
        println!("  {}", outcome.plan.note);
    }
    Ok(0)
}

// ----------------------------------------------------- deep coverage

pub enum DeepAction {
    Show,
    Offer { material_change: bool },
    Accept,
    Decline,
    Complete,
}

/// Shared deep-coverage service (CLI + TUI). Returns a notice
/// line; state-machine enforcement lives in storage.
pub fn run_deep(
    store: &Store,
    engagement_ref: &str,
    action: &DeepAction,
    stopping_point: bool,
) -> CliResult<String> {
    let eng = store.get_engagement(engagement_ref).map_err(storage_err)?;
    let gaps = gaps_of(store, &eng.id)?;
    let map = gap_map(&gap_cells(&gaps));
    let boundaries: Vec<String> = {
        let mut set: Vec<String> = map.iter().map(|e| e.trust_boundary.clone()).collect();
        set.sort();
        set.dedup();
        set
    };
    match action {
        DeepAction::Show => Ok(format!(
            "deep-coverage state={} gap_cells={} boundaries=[{}]",
            store.deep_coverage_state(&eng.id).map_err(storage_err)?,
            gaps.len(),
            boundaries.join(", ")
        )),
        DeepAction::Offer { material_change } => {
            let declined = store.deep_coverage_state(&eng.id).map_err(storage_err)? == "declined";
            let stopping = stopping_point || eng.phase == "validate-report";
            let eligibility =
                deep_coverage_eligibility(stopping, gaps.len() as u64, declined, *material_change);
            if !eligibility.eligible {
                return Err(CliError::new(
                    2,
                    format!(
                        "deep coverage not eligible: {}",
                        eligibility.blockers.join("; ")
                    ),
                ));
            }
            let offer = deep_coverage_offer(&eng.name, gaps.len() as u64, &boundaries);
            store
                .record_wave_f(
                    &eng.id,
                    "deep-offer",
                    "offered",
                    &offer,
                    &serde_json::json!({
                        "material_change": material_change,
                        "eligibility": eligibility,
                        "gap_map": map,
                        "hypotheses": ranked_hypotheses(&map, 20),
                    })
                    .to_string(),
                )
                .map_err(storage_err)?;
            Ok(offer)
        }
        DeepAction::Accept => {
            let acceptance = DeepAcceptance {
                explicit: true,
                acknowledge_no_broadening: true,
                ..Default::default()
            };
            validate_deep_acceptance(&acceptance).map_err(|e| CliError::new(2, e))?;
            // High-impact stop gate before the deeper pass starts.
            let findings = store
                .list_engagement_findings(&eng.id, None, 500)
                .map_err(storage_err)?;
            let validated: Vec<_> = findings
                .iter()
                .filter(|f| f.status == "validated")
                .collect();
            let confirmed_classes: Vec<String> = validated
                .iter()
                .filter_map(|f| {
                    rustysec_report::synthesis::derive_vuln_class(&f.title, f.rule_id.as_deref())
                })
                .collect();
            let stop = high_impact_stop(
                validated
                    .iter()
                    .filter(|f| f.severity == "critical")
                    .count() as u64,
                validated.iter().filter(|f| f.severity == "high").count() as u64,
                &confirmed_classes,
            );
            store
                .record_wave_f(
                    &eng.id,
                    "deep-accept",
                    "accepted",
                    "deep coverage accepted; scope/accounts/techniques/rate/RoE unchanged",
                    &serde_json::json!({
                        "acceptance": acceptance,
                        "high_impact_stop": stop,
                        "hypotheses": ranked_hypotheses(&map, 20),
                    })
                    .to_string(),
                )
                .map_err(storage_err)?;
            if stop.stop {
                Ok(format!(
                    "deep coverage accepted, but HIGH-IMPACT STOP gate is on: {}",
                    stop.reasons.join("; ")
                ))
            } else {
                Ok(
                    "deep coverage accepted (explicit; nothing broadens). Ranked hypotheses recorded; passive/existing evidence first."
                        .into(),
                )
            }
        }
        DeepAction::Decline => {
            let limitations = deep_declined_limitations(&eng.name, gaps.len() as u64);
            store
                .record_wave_f(
                    &eng.id,
                    "deep-decline",
                    "declined",
                    &limitations,
                    &serde_json::json!({"gap_cells": gaps.len()}).to_string(),
                )
                .map_err(storage_err)?;
            Ok(limitations)
        }
        DeepAction::Complete => {
            store
                .record_wave_f(
                    &eng.id,
                    "deep-complete",
                    "completed",
                    "deep coverage pass completed",
                    &serde_json::json!({"remaining_gap_cells": gaps.len()}).to_string(),
                )
                .map_err(storage_err)?;
            Ok(format!(
                "deep coverage completed; {} gap cell(s) remain documented",
                gaps.len()
            ))
        }
    }
}

pub fn deep_coverage_command(
    cli: &Cli,
    engagement: &str,
    action: DeepAction,
    stopping_point: bool,
) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    let eng = store.get_engagement(engagement).map_err(storage_err)?;
    let gaps = gaps_of(&store, &eng.id)?;
    let map = gap_map(&gap_cells(&gaps));
    let hypotheses = ranked_hypotheses(&map, 20);
    let notice = run_deep(&store, &eng.id, &action, stopping_point)?;
    let state = store.deep_coverage_state(&eng.id).map_err(storage_err)?;
    if cli.json {
        print_json(&serde_json::json!({
            "engagement": eng.name,
            "deep_coverage_state": state,
            "notice": notice,
            "gap_cells": gaps.len(),
            "gap_map": map,
            "ranked_hypotheses": hypotheses,
        }));
    } else {
        println!("{notice}");
        println!("deep-coverage state: {state}");
        if !map.is_empty() {
            println!("gap map (trust boundary × class, honest support):");
            for entry in map.iter().take(30) {
                println!(
                    "  {:<24} {:<18} cells={:<4} [{}] e.g. {}",
                    entry.trust_boundary,
                    entry.vuln_class,
                    entry.cells,
                    entry.support,
                    entry.example_asset
                );
            }
            println!("ranked hypotheses (passive/existing evidence first):");
            for h in &hypotheses {
                println!(
                    "  #{} [score {}] {} — {}",
                    h.rank, h.score, h.hypothesis, h.first_step
                );
            }
        }
    }
    Ok(0)
}

// -------------------------------------------------------- escalation

#[allow(clippy::too_many_arguments)]
pub fn escalate_command(
    cli: &Cli,
    engagement: &str,
    class: &str,
    finding: Option<&str>,
    clicks: Option<u8>,
    affected_sampled: Option<u64>,
    affected_total: Option<u64>,
    basis: Option<&str>,
) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    let eng = store.get_engagement(engagement).map_err(storage_err)?;
    let paths = escalation_paths_for(class);
    if paths.is_empty() {
        let mut known: Vec<&str> = ESCALATION_PATHS.iter().map(|p| p.from_class).collect();
        known.sort_unstable();
        known.dedup();
        return Err(CliError::new(
            2,
            format!(
                "no methodology escalation path for class '{class}' (classes with paths: {})",
                known.join(", ")
            ),
        ));
    }
    let quantification = match (clicks, affected_sampled) {
        (Some(clicks), Some(sampled)) => {
            let q = Quantification {
                clicks,
                affected_sampled: sampled,
                affected_total,
                basis: basis.unwrap_or_default().to_string(),
                extrapolated: affected_total.is_some_and(|t| t > sampled),
            };
            validate_quantification(&q).map_err(|e| CliError::new(2, e))?;
            Some(q)
        }
        (None, None) => None,
        _ => {
            return Err(CliError::new(
                2,
                "quantification requires both --clicks and --affected-sampled (sampled basis, never invented)",
            ));
        }
    };
    store
        .record_wave_f(
            &eng.id,
            "escalation-plan",
            "planned",
            &format!(
                "escalation paths for {class}: {}",
                paths.iter().map(|p| p.id).collect::<Vec<_>>().join(", ")
            ),
            &serde_json::json!({
                "class": class,
                "finding_id": finding,
                "paths": paths,
                "quantification": quantification,
            })
            .to_string(),
        )
        .map_err(storage_err)?;
    if let Some(q) = &quantification {
        store
            .record_wave_f(
                &eng.id,
                "quantification",
                "recorded",
                &q.summary_line(),
                &serde_json::json!({"quantification": q, "class": class, "finding_id": finding})
                    .to_string(),
            )
            .map_err(storage_err)?;
    }
    if cli.json {
        print_json(&serde_json::json!({
            "class": class,
            "paths": paths,
            "quantification": quantification,
        }));
    } else {
        println!("escalation/chaining paths for {class} (minimum sufficient proof, BM-24):");
        for path in &paths {
            println!(
                "  {} -> {} ({}-click)",
                path.id, path.to_impact, path.clicks
            );
            println!("    prerequisites: {}", path.prerequisites.join("; "));
            println!("    minimum proof: {}", path.minimum_proof);
            println!("    stop: {}", path.stop_condition);
            println!("    prohibited: {}", path.prohibited);
            println!("    quantification: {}", path.quantification);
        }
        if let Some(q) = &quantification {
            println!("quantification recorded: {}", q.summary_line());
        }
    }
    Ok(0)
}

// ---------------------------------------------------------- siblings

pub fn siblings_command(
    cli: &Cli,
    engagement: &str,
    class: &str,
    asset: Option<&str>,
    finding: Option<&str>,
    limit: usize,
    propose: bool,
) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    let eng = store.get_engagement(engagement).map_err(storage_err)?;
    let anchor = match (asset, finding) {
        (Some(asset), _) => asset.to_string(),
        (None, Some(finding_id)) => {
            let findings = store
                .list_engagement_findings(&eng.id, None, 500)
                .map_err(storage_err)?;
            findings
                .iter()
                .find(|f| f.id == finding_id || f.id.starts_with(finding_id))
                .map(|f| f.asset.clone())
                .ok_or_else(|| {
                    CliError::new(2, format!("finding '{finding_id}' not in engagement"))
                })?
        }
        (None, None) => {
            return Err(CliError::new(
                2,
                "siblings requires --asset <canonical> or --finding <id> (the confirmed A)",
            ));
        }
    };
    let assets = store
        .list_assets(&eng.id, None, 100_000)
        .map_err(storage_err)?;
    let canonicals: Vec<String> = assets.iter().map(|a| a.canonical.clone()).collect();
    let cluster = sibling_cluster(&anchor, class, &canonicals, limit.clamp(1, 50));
    let mut proposed = Vec::new();
    let mut refusals = Vec::new();
    if propose {
        for sibling in &cluster.siblings {
            let Some(row) = assets.iter().find(|a| &a.canonical == sibling) else {
                continue;
            };
            match store.propose_intent(
                &eng.id,
                &IntentProposal {
                    kind: "sibling-hunt".into(),
                    asset_id: Some(row.id.clone()),
                    vuln_class: Some(class.to_string()),
                    auth_state: "unauthenticated".into(),
                    skill_ref: Some(format!("hunt-{class}")),
                    risk_class: "network-active".into(),
                    priority: 60,
                    budget_tokens: Some(1200),
                    budget_tools: Some(3),
                    budget_seconds: Some(1200),
                    created_by: "operator".into(),
                    note: Some(format!(
                        "A->B sibling hunt: same template as confirmed {class} anchor; 20-min timer"
                    )),
                    skill_refs: vec![format!("hunt-{class}")],
                    ..Default::default()
                },
            ) {
                Ok((intent, _)) => proposed.push(intent.id),
                Err(e) => refusals.push(format!("{sibling}: {e}")),
            }
        }
    }
    store
        .record_wave_f(
            &eng.id,
            "sibling-plan",
            "planned",
            &format!(
                "sibling cluster {} ({} sibling(s), {} truncated)",
                cluster.template,
                cluster.siblings.len(),
                cluster.truncated
            ),
            &serde_json::json!({
                "anchor": anchor,
                "cluster": cluster,
                "intents_proposed": proposed,
                "intent_refusals": refusals,
            })
            .to_string(),
        )
        .map_err(storage_err)?;
    if cli.json {
        print_json(&serde_json::json!({
            "anchor": anchor,
            "cluster": cluster,
            "intents_proposed": proposed,
            "intent_refusals": refusals,
        }));
    } else {
        println!("A→B sibling cluster for {class} anchor {anchor}:");
        println!("  template: {}", cluster.template);
        for sibling in &cluster.siblings {
            println!("  sibling: {sibling}");
        }
        if cluster.truncated > 0 {
            println!(
                "  truncated: {} more sibling(s) beyond the bound",
                cluster.truncated
            );
        }
        for step in &cluster.steps {
            println!("  - {step}");
        }
        if propose {
            println!("  sibling-hunt intents proposed: {}", proposed.len());
            for refusal in &refusals {
                println!("  refusal: {refusal}");
            }
        }
    }
    Ok(0)
}

// ------------------------------------------------------ coverage vocab

pub fn coverage_vocab_command(cli: &Cli, engagement: &str) -> CliResult<u8> {
    let (_loaded, store) = open_store(cli)?;
    let eng = store.get_engagement(engagement).map_err(storage_err)?;
    let syn = rustysec_report::synthesis::from_store(&store, &eng.id).map_err(storage_err)?;
    let rows: Vec<serde_json::Value> = KNOWN_VULN_CLASSES
        .iter()
        .map(|class| {
            let support = class_support(class);
            let (tested, applicable) = syn.coverage.by_class.get(*class).copied().unwrap_or((0, 0));
            serde_json::json!({
                "class": class,
                "support": support.status.as_str(),
                "tools": support.tools,
                "note": support.note,
                "tested_cells": tested,
                "applicable_cells": applicable,
                "gap_cells": applicable.saturating_sub(tested),
            })
        })
        .collect();
    if cli.json {
        print_json(&serde_json::json!({
            "engagement": eng.name,
            "coverage_vocabulary": rows,
            "note": "manual-only/gap classes are disclosed gaps, never fake-tested",
        }));
    } else {
        println!(
            "coverage vocabulary for '{}' (honest adapter/gap status):",
            eng.name
        );
        for row in &rows {
            println!(
                "  {:<18} [{:<11}] tested {}/{} — {}",
                row["class"].as_str().unwrap_or(""),
                row["support"].as_str().unwrap_or(""),
                row["tested_cells"],
                row["applicable_cells"],
                row["note"].as_str().unwrap_or("")
            );
        }
        println!("manual-only/gap classes are disclosed gaps, never fake-tested.");
    }
    Ok(0)
}
