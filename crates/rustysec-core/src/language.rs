//! UI language selection (TUI localization).
//!
//! Supported UI languages are English (`en`, the fallback) and
//! Indonesian (`id`). The operator setting is `en | id | auto`:
//! `auto` (the default) follows the POSIX locale environment
//! (`LC_ALL`, then `LANG`) and falls back to English for anything
//! that is not Indonesian. Identifiers, commands, config keys, and
//! tool names are never localized — only human-facing labels.

use std::fmt;
use std::str::FromStr;

/// A resolved UI language. `auto` is a setting, not a language:
/// it always resolves to one of these before rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum UiLanguage {
    #[default]
    En,
    Id,
}

impl UiLanguage {
    pub fn as_str(&self) -> &'static str {
        match self {
            UiLanguage::En => "en",
            UiLanguage::Id => "id",
        }
    }

    pub fn is_id(&self) -> bool {
        matches!(self, UiLanguage::Id)
    }

    /// Pick the Indonesian string when this language is `id`,
    /// otherwise the English string. Untranslated surfaces pass
    /// the English text for both, which is the documented
    /// fallback — never a blank or a key name.
    pub fn pick<'a>(&self, en: &'a str, id: &'a str) -> &'a str {
        match self {
            UiLanguage::En => en,
            UiLanguage::Id => id,
        }
    }

    /// Resolve an operator setting (`en|id|auto`, also accepting
    /// locale spellings like `id_ID.UTF-8` / `en-US`) against a
    /// locale string used only for `auto`. Unknown settings
    /// resolve to English here; config validation rejects them
    /// before this point, so rendering never fails on language.
    pub fn resolve(setting: &str, locale: Option<&str>) -> UiLanguage {
        match normalize(setting).as_deref() {
            Some("id") => UiLanguage::Id,
            Some("en") => UiLanguage::En,
            // "auto" (and anything unexpected): follow locale.
            _ => locale.map(Self::from_locale).unwrap_or_default(),
        }
    }

    /// Indonesian locales: `id`, `id_ID`, `id-ID.UTF-8`, and the
    /// legacy ISO code `in` / `in_ID`. Everything else (including
    /// `C`, `POSIX`, empty) is English.
    pub fn from_locale(locale: &str) -> UiLanguage {
        match normalize(locale).as_deref() {
            Some("id") => UiLanguage::Id,
            _ => UiLanguage::En,
        }
    }

    /// Resolve from the process locale environment (`LC_ALL`
    /// wins over `LANG`, per POSIX). Used by the TUI entry point
    /// when the setting is `auto`.
    pub fn from_env() -> UiLanguage {
        let locale = std::env::var("LC_ALL")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .or_else(|| std::env::var("LANG").ok());
        locale.as_deref().map(Self::from_locale).unwrap_or_default()
    }
}

/// Normalize a setting/locale to its primary language subtag:
/// `id_ID.UTF-8` -> `id`, `en-US` -> `en`, legacy `in` -> `id`.
/// Returns `None` for empty/`C`/`POSIX` values.
fn normalize(value: &str) -> Option<String> {
    let primary = value
        .trim()
        .split(['_', '-', '.', '@'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match primary.as_str() {
        "" | "c" | "posix" => None,
        "in" => Some("id".to_string()),
        other => Some(other.to_string()),
    }
}

/// True when `setting` is a valid operator value for
/// `ui.language` / `tui.language` / `--lang` / `RUSTYSEC_LANG`:
/// `auto`, or a locale spelling whose primary subtag is `en`/`id`.
pub fn is_valid_setting(setting: &str) -> bool {
    let trimmed = setting.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return true;
    }
    matches!(normalize(trimmed).as_deref(), Some("en") | Some("id"))
}

impl fmt::Display for UiLanguage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for UiLanguage {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match normalize(s).as_deref() {
            Some("en") => Ok(UiLanguage::En),
            Some("id") => Ok(UiLanguage::Id),
            _ => Err(format!("invalid language '{s}' (expected en|id|auto)")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_settings_win_over_locale() {
        assert_eq!(
            UiLanguage::resolve("id", Some("en_US.UTF-8")),
            UiLanguage::Id
        );
        assert_eq!(
            UiLanguage::resolve("en", Some("id_ID.UTF-8")),
            UiLanguage::En
        );
        assert_eq!(UiLanguage::resolve("id-ID", None), UiLanguage::Id);
        assert_eq!(UiLanguage::resolve("EN", None), UiLanguage::En);
    }

    #[test]
    fn auto_follows_locale_with_english_fallback() {
        assert_eq!(
            UiLanguage::resolve("auto", Some("id_ID.UTF-8")),
            UiLanguage::Id
        );
        assert_eq!(UiLanguage::resolve("auto", Some("in_ID")), UiLanguage::Id);
        assert_eq!(
            UiLanguage::resolve("auto", Some("en_US.UTF-8")),
            UiLanguage::En
        );
        assert_eq!(
            UiLanguage::resolve("auto", Some("fr_FR.UTF-8")),
            UiLanguage::En
        );
        assert_eq!(UiLanguage::resolve("auto", Some("C.UTF-8")), UiLanguage::En);
        assert_eq!(UiLanguage::resolve("auto", None), UiLanguage::En);
        assert_eq!(UiLanguage::resolve("", None), UiLanguage::En);
    }

    #[test]
    fn setting_validation() {
        for ok in ["en", "id", "auto", "AUTO", "id_ID.UTF-8", "en-US", "in"] {
            assert!(is_valid_setting(ok), "{ok}");
        }
        for bad in ["", "fr", "de_DE", "indonesian", "english"] {
            assert!(!is_valid_setting(bad), "{bad}");
        }
    }

    #[test]
    fn pick_selects_by_language() {
        assert_eq!(UiLanguage::En.pick("Dashboard", "Dasbor"), "Dashboard");
        assert_eq!(UiLanguage::Id.pick("Dashboard", "Dasbor"), "Dasbor");
        assert_eq!(UiLanguage::default(), UiLanguage::En);
    }
}
