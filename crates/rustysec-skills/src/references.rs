//! Deterministic reference slicing (D3-9): heading sections of declared
//! `references/*.md` files, keyword-matched, capped, attributed.
//! Reference text is data (priority 7), redacted before context.

use crate::routing::keywords;
use crate::{Segment, SkillEntry};

/// Load reference slices for routed skills. `forced` entries are
/// `<skill>:<file>` from --reference (whole file, still capped).
/// Returns segments whose total estimate is within `cap_tokens`.
pub fn reference_slices(
    entries: &[&SkillEntry],
    prompt: &str,
    cap_tokens: u64,
    forced: &[String],
) -> Vec<Segment> {
    let prompt_keywords = keywords(prompt);
    let mut out: Vec<Segment> = Vec::new();
    let mut used: u64 = 0;
    for entry in entries {
        let Some(meta) = &entry.metadata else {
            continue;
        };
        let Some(skill_dir) = entry.path.parent() else {
            continue;
        };
        let refs_dir = skill_dir.join("references");
        let Ok(refs_canonical) = refs_dir.canonicalize() else {
            continue;
        };
        for reference in &meta.references {
            if used >= cap_tokens {
                return out;
            }
            let path = refs_dir.join(reference);
            let Ok(resolved) = path.canonicalize() else {
                continue;
            };
            if !resolved.starts_with(&refs_canonical) {
                continue; // symlink escape: rejected silently, never loaded
            }
            let Ok(text) = std::fs::read_to_string(&resolved) else {
                continue;
            };
            let is_forced = forced
                .iter()
                .any(|f| f == &format!("{}:{}", meta.name, reference));
            // Live-test fix: reference slices load only on explicit
            // need (--reference), never by keyword guess. Keyword
            // loading cost context and taught the model to invent
            // reference/<skill>/... filesystem paths.
            if !is_forced {
                continue;
            }
            let sections = split_sections(&text);
            for (heading, body) in sections {
                if used >= cap_tokens {
                    break;
                }
                let heading_keywords = keywords(&heading);
                let matches = heading_keywords.iter().any(|k| prompt_keywords.contains(k));
                if !is_forced && !matches {
                    continue;
                }
                let slice = format!(
                    "[Reference slice already loaded by Rust from skill `{}`;                      do not search or read reference files with filesystem tools.]\n## {heading}\n{body}",
                    meta.name
                );
                let clean = crate::instructions::strip_html_comments(&slice);
                let redacted = rustysec_core::redact::redact(&clean);
                let est = rustysec_token::estimate_tokens(&redacted);
                if used + est > cap_tokens && !out.is_empty() {
                    continue;
                }
                // Single oversized forced/first slice is truncated to cap
                // by chars, disclosed in the segment name.
                let (text_final, truncated) = if est > cap_tokens {
                    let max_chars = (cap_tokens as usize) * 4;
                    (
                        format!(
                            "{}\n[reference slice truncated to {cap_tokens} est. tokens]",
                            redacted.chars().take(max_chars).collect::<String>()
                        ),
                        true,
                    )
                } else {
                    (redacted, false)
                };
                let segment = Segment::new(
                    format!(
                        "reference:{}/{}#{}{}",
                        meta.name,
                        reference,
                        heading.to_ascii_lowercase().replace(' ', "-"),
                        if truncated { " (truncated)" } else { "" }
                    ),
                    7,
                    entry.source.as_str().to_string(),
                    text_final,
                    true,
                );
                used += segment.est_tokens;
                out.push(segment);
                if is_forced {
                    // Forced = whole file; sections already cover it, but
                    // stop after loading all its sections via loop.
                    continue;
                }
            }
        }
    }
    out
}

fn split_sections(text: &str) -> Vec<(String, String)> {
    let mut sections: Vec<(String, String)> = Vec::new();
    let mut heading = "intro".to_string();
    let mut body = String::new();
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            if !body.trim().is_empty() || heading != "intro" {
                sections.push((heading.clone(), body.trim().to_string()));
            }
            heading = h.trim().to_string();
            body = String::new();
        } else if line.starts_with("# ") && body.trim().is_empty() && heading == "intro" {
            heading = line[2..].trim().to_string();
        } else {
            body.push_str(line);
            body.push('\n');
        }
    }
    if !body.trim().is_empty() || sections.is_empty() {
        sections.push((heading, body.trim().to_string()));
    }
    sections
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::{SkillRoot, Source, scan_roots, tests::write_skill};
    use std::collections::HashSet;

    #[test]
    fn slices_match_headings_and_cap() {
        let dir = tempfile::tempdir().unwrap();
        write_skill(
            dir.path(),
            "source-code-security",
            "hardcoded-secrets",
            &crate::discovery::tests::GOOD_FM.replace(
                "output_format:",
                "references: [patterns.md]\noutput_format:",
            ),
            "body",
        );
        let refs = dir
            .path()
            .join("source-code-security/hardcoded-secrets/references");
        std::fs::create_dir_all(&refs).unwrap();
        std::fs::write(
            refs.join("patterns.md"),
            "# Patterns\n\n## AWS keys\nAKIA pattern notes.\n\n## Cooking\nUnrelated section.\n",
        )
        .unwrap();
        let tools: HashSet<String> = ["fs_search", "fs_read"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let index = scan_roots(
            &[SkillRoot {
                path: dir.path().to_path_buf(),
                source: Source::User,
                trusted: true,
                explicit: true,
            }],
            &tools,
        )
        .unwrap();
        let entry = index.get("hardcoded-secrets").unwrap();
        // No explicit need: nothing loads.
        assert!(reference_slices(&[entry], "check aws keys in repo", 600, &[]).is_empty());
        let slices = reference_slices(
            &[entry],
            "check aws keys in repo",
            600,
            &["hardcoded-secrets:patterns.md".to_string()],
        );
        assert!(!slices.is_empty(), "{slices:?}");
        assert!(slices.iter().any(|s| s.text.contains("AKIA")));
        assert!(
            slices
                .iter()
                .all(|s| s.text.contains("already loaded by Rust"))
        );
        assert_eq!(slices[0].priority, 7);
    }
}
