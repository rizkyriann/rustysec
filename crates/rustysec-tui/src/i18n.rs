//! TUI localization (English / Indonesian).
//!
//! Selection, highest precedence first: `--lang en|id|auto`
//! flag, `RUSTYSEC_LANG` env, `[ui] language` config,
//! `tui.language` config alias, then `auto` = POSIX locale
//! (`LC_ALL`, then `LANG`) with an English fallback. See
//! `rustysec_core::language` for resolution and validation.
//!
//! Coverage: tabs, header/footer, Dashboard panels (overview,
//! provider, scope, budget, findings/sessions/tools/engagement
//! summaries), Agent (empty state, safety banner, stats,
//! placeholder), Sessions/Findings/Tools/Scope/Report/Auth/
//! Engage titles and empty states, help overlay, approval modal
//! (decision/impact/risk/scope summaries and choices), and the
//! Provider/Scope/Engage form footers.
//!
//! Fallback: anything not yet translated — deep detail views,
//! backend/status messages, tool/finding/session data, report
//! preview content, and CLI output — stays in English. That is
//! deliberate: identifiers, commands, config keys, tool names,
//! risk-class slugs, and status values are never localized, so
//! what you read in the TUI still matches CLI output, config
//! files, and audit records exactly.

pub use rustysec_core::UiLanguage;

/// Pick `id` when the UI language is Indonesian, else `en`.
/// Call sites keep both strings side by side so a missing
/// translation is visible in review, not hidden behind a key.
pub fn tr<'a>(lang: UiLanguage, en: &'a str, id: &'a str) -> &'a str {
    lang.pick(en, id)
}
