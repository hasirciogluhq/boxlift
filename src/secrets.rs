//! Decides whether something looks like a secret. When in doubt it says yes:
//! a skipped file is shown to the user, a leaked key is not.

use std::sync::LazyLock;

use regex::Regex;

const KEY: &str = concat!(
    r"[a-z0-9_.-]*(?:passw(?:or)?d|passphrase|requirepass|masterauth|secret|token|api[_-]?key|",
    r"access[_-]?key|private[_-]?key|credential|auth[_-]?key|dsn)[a-z0-9_.-]*"
);

static ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    // `key = value` anywhere, `key value` only as a directive or a flag, not in prose.
    Regex::new(&format!(
        r#"(?i)(?:{KEY}["']?\s*[:=]\s*|(?:^\s*|\s--?){KEY}\s+)["']?([^\s"';,]+)"#
    ))
    .unwrap()
});

static LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"PRIVATE KEY|://[^/\s:@]*:[^/\s@]+@|(?i:authorization:?\s*(?:bearer|basic)\s+\S)|",
        r"\bAKIA[0-9A-Z]{16}|\bgh[pousr]_[A-Za-z0-9]{20}|\bgithub_pat_|\bxox[abprs]-|",
        r"\b[sr]k_(?:live|test)_|\bsk-[A-Za-z0-9_-]{16}|\beyJ[A-Za-z0-9_-]{10,}\.|",
        r"(?:^|\s)(?:-u|--user)[ =]?\S+:\S+"
    ))
    .unwrap()
});

pub fn in_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    name == ".env"
        || name.starts_with(".env.")
        || name.ends_with(".env")
        || name.starts_with("id_")
        || name.contains("htpasswd")
        || [".key", ".p12", ".pfx", ".jks"]
            .iter()
            .any(|ext| name.ends_with(ext))
        || name == "key.json"
}

pub fn in_text(text: &str) -> bool {
    text.lines().any(|line| {
        LITERAL.is_match(line)
            || ASSIGNMENT
                .captures_iter(line)
                .any(|found| !is_harmless(&found[1]))
    })
}

/// Switches, paths and variable references next to a key name are not secrets.
fn is_harmless(value: &str) -> bool {
    let lower = value.to_lowercase();
    value.starts_with('/')
        || value.starts_with('$')
        || matches!(
            lower.as_str(),
            "yes" | "no" | "true" | "false" | "on" | "off" | "none" | "null" | "prohibit-password"
        )
}
