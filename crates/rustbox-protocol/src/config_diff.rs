//! RouterOS `.rsc` export normalization and deterministic diffing.

use std::collections::HashMap;

/// One normalized export statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RscStatement {
    /// Active menu path, e.g. `/ip firewall filter`.
    pub section: String,
    /// Statement text without the section prefix.
    pub text: String,
    /// 1-based source line where the statement started.
    pub line: usize,
}

impl RscStatement {
    fn identity(&self) -> (&str, &str) {
        (&self.section, &self.text)
    }
}

/// Kind of one diff entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// Only in the right side.
    Added,
    /// Only in the left side.
    Removed,
    /// Paired removed/added statement.
    Modified,
    /// Identical statement.
    Unchanged,
}

/// One diff entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RscDiff {
    /// Entry kind.
    pub kind: DiffKind,
    /// Left statement.
    pub left: Option<RscStatement>,
    /// Right statement.
    pub right: Option<RscStatement>,
}

const VERBS: &[&str] = &[
    "add", "set", "remove", "enable", "disable", "move", "print", "export", "find", "get", "unset",
    "reset", "monitor",
];

fn is_section_header(statement: &str) -> bool {
    statement.starts_with('/')
        && !statement.contains('=')
        && !statement
            .split_whitespace()
            .any(|token| VERBS.contains(&token))
}

/// Normalize a `/export` document.
///
/// - Drops `#` comment/header lines.
/// - Unfolds trailing `\` continuations.
/// - Tracks the active `/menu path` section.
/// - Trims and skips blank statements.
pub fn normalize_rsc_export(raw: &str) -> Vec<RscStatement> {
    let mut statements = Vec::new();
    let mut section = String::new();
    let mut logical = String::new();
    let mut start_line = 0usize;
    let mut pending = false;

    for (index, line) in raw.lines().enumerate() {
        let trimmed = line.trim();
        if !pending {
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            start_line = index + 1;
        }

        if let Some(prefix) = trimmed.strip_suffix('\\') {
            logical.push_str(prefix.trim_end());
            logical.push(' ');
            pending = true;
            continue;
        }

        logical.push_str(trimmed);
        pending = false;
        let statement = std::mem::take(&mut logical).trim().to_string();
        if statement.is_empty() {
            continue;
        }
        if is_section_header(&statement) {
            section = statement;
            continue;
        }
        statements.push(RscStatement {
            section: section.clone(),
            text: statement,
            line: start_line,
        });
    }

    if !logical.trim().is_empty() {
        statements.push(RscStatement {
            section,
            text: logical.trim().to_string(),
            line: start_line,
        });
    }

    statements
}

/// Longest-common-subsequence diff with removed/added runs paired as
/// [`DiffKind::Modified`].
pub fn diff_rsc(left: &[RscStatement], right: &[RscStatement]) -> Vec<RscDiff> {
    let n = left.len();
    let m = right.len();
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];

    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if left[i].identity() == right[j].identity() {
                lcs[i + 1][j + 1] + 1
            } else {
                lcs[i + 1][j].max(lcs[i][j + 1])
            };
        }
    }

    enum Raw {
        Keep(usize, usize),
        Remove(usize),
        Add(usize),
    }

    let mut raw = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < n && j < m {
        if left[i].identity() == right[j].identity() {
            raw.push(Raw::Keep(i, j));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            raw.push(Raw::Remove(i));
            i += 1;
        } else {
            raw.push(Raw::Add(j));
            j += 1;
        }
    }
    while i < n {
        raw.push(Raw::Remove(i));
        i += 1;
    }
    while j < m {
        raw.push(Raw::Add(j));
        j += 1;
    }

    let mut diff = Vec::new();
    let mut cursor = 0;
    while cursor < raw.len() {
        match raw[cursor] {
            Raw::Keep(l, r) => {
                diff.push(RscDiff {
                    kind: DiffKind::Unchanged,
                    left: Some(left[l].clone()),
                    right: Some(right[r].clone()),
                });
                cursor += 1;
            }
            Raw::Remove(_) | Raw::Add(_) => {
                let mut removed = Vec::new();
                let mut added = Vec::new();
                while cursor < raw.len() {
                    match raw[cursor] {
                        Raw::Remove(l) => removed.push(left[l].clone()),
                        Raw::Add(r) => added.push(right[r].clone()),
                        Raw::Keep(_, _) => break,
                    }
                    cursor += 1;
                }
                let paired = removed.len().min(added.len());
                for index in 0..paired {
                    diff.push(RscDiff {
                        kind: DiffKind::Modified,
                        left: Some(removed[index].clone()),
                        right: Some(added[index].clone()),
                    });
                }
                for statement in removed.into_iter().skip(paired) {
                    diff.push(RscDiff {
                        kind: DiffKind::Removed,
                        left: Some(statement),
                        right: None,
                    });
                }
                for statement in added.into_iter().skip(paired) {
                    diff.push(RscDiff {
                        kind: DiffKind::Added,
                        left: None,
                        right: Some(statement),
                    });
                }
            }
        }
    }

    diff
}

/// Build an executable-ish `.rsc` remediation patch from Left to Right.
///
/// Added/Modified statements are emitted as-is. Removals become
/// `<section>/remove [find where key="value"]` when a stable key is
/// present, otherwise a manual-removal comment.
pub fn generate_patch(diff: &[RscDiff]) -> String {
    let mut out = String::new();

    for entry in diff {
        match entry.kind {
            DiffKind::Unchanged => {}
            DiffKind::Added => {
                if let Some(right) = &entry.right {
                    out.push_str(&right.text);
                    out.push('\n');
                }
            }
            DiffKind::Modified => {
                if let (Some(left), Some(right)) = (&entry.left, &entry.right) {
                    out.push_str(&format!("# was: {}\n", left.text));
                    out.push_str(&right.text);
                    out.push('\n');
                }
            }
            DiffKind::Removed => {
                if let Some(left) = &entry.left {
                    let section = left.section.replace(' ', "/");
                    match stable_key(&left.text) {
                        Some((key, value)) => {
                            out.push_str(&format!(
                                "{section}/remove [find where {key}=\"{}\"]\n",
                                value.replace('"', "\\\"")
                            ));
                        }
                        None => {
                            out.push_str(&format!("# manual removal: {}\n", left.text));
                        }
                    }
                }
            }
        }
    }

    out
}

/// Sections that warrant an extra confirmation before applying a patch.
pub const HIGH_RISK_PREFIXES: &[&str] = &["/user", "/system", "/certificate", "/ip/service"];

/// Return the executable patch lines that touch high-risk sections.
pub fn high_risk_statements(patch: &str) -> Vec<String> {
    patch
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            let lower = line.to_ascii_lowercase();
            HIGH_RISK_PREFIXES
                .iter()
                .any(|prefix| lower.starts_with(prefix))
        })
        .map(str::to_string)
        .collect()
}

fn stable_key(statement: &str) -> Option<(String, String)> {
    let mut attributes: HashMap<String, String> = HashMap::new();
    for token in statement.split_whitespace() {
        if let Some((key, value)) = token.split_once('=') {
            attributes.insert(key.to_string(), value.trim_matches('"').to_string());
        }
    }

    for key in ["name", "comment", "address", "dst-address", "interface"] {
        if let Some(value) = attributes.get(key) {
            return Some((key.to_string(), value.clone()));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEFT: &str = "\
# 2026-01-01 10:00:00 by RouterOS 7.20.8
# model = RB4011
/interface bridge
add name=bridge1
/ip firewall filter
add chain=input action=accept comment=\"keep\"
add chain=input action=drop comment=\"old\"
/ip address
add address=192.168.88.1/24 interface=bridge1
";

    const RIGHT: &str = "\
# 2026-01-02 10:00:00 by RouterOS 7.20.8
/interface bridge
add name=bridge1
/ip firewall filter
add chain=input action=accept comment=\"keep\"
add chain=input action=drop comment=\"new\"
/ip address
add address=192.168.88.1/24 interface=bridge1
";

    #[test]
    fn normalizes_comments_sections_and_continuations() {
        let raw = "\
# header
/ip firewall filter
add chain=input action=accept \\
    comment=\"multi line\"
";
        let statements = normalize_rsc_export(raw);
        assert_eq!(statements.len(), 1);
        assert_eq!(statements[0].section, "/ip firewall filter");
        assert_eq!(
            statements[0].text,
            "add chain=input action=accept comment=\"multi line\""
        );
        assert_eq!(statements[0].line, 3);
    }

    #[test]
    fn diff_reports_added_removed_modified_unchanged() {
        fn statement(text: &str) -> RscStatement {
            RscStatement {
                section: String::from("/x"),
                text: text.to_string(),
                line: 1,
            }
        }
        let a = statement("a");
        let b = statement("b");
        let c = statement("c");

        let diff = diff_rsc(&[a.clone(), b.clone()], &[a.clone(), c.clone()]);
        assert_eq!(diff[0].kind, DiffKind::Unchanged);
        assert_eq!(diff[1].kind, DiffKind::Modified);

        let diff = diff_rsc(&[a.clone(), b.clone()], std::slice::from_ref(&a));
        assert_eq!(diff[1].kind, DiffKind::Removed);

        let diff = diff_rsc(&[a], &[c]);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].kind, DiffKind::Modified);
    }

    #[test]
    fn export_diff_finds_modified_statements() {
        let left = normalize_rsc_export(LEFT);
        let right = normalize_rsc_export(RIGHT);
        let diff = diff_rsc(&left, &right);

        assert!(diff.iter().any(|entry| entry.kind == DiffKind::Unchanged));
        assert!(diff.iter().any(|entry| {
            entry.kind == DiffKind::Modified
                && entry
                    .right
                    .as_ref()
                    .is_some_and(|statement| statement.text.contains("comment=\"new\""))
        }));
    }

    #[test]
    fn diff_detects_pure_removal() {
        let left = normalize_rsc_export("/ip address\nadd address=10.0.0.1/24 interface=ether1\n");
        let right = normalize_rsc_export("/ip address\n");
        let diff = diff_rsc(&left, &right);
        assert_eq!(diff.len(), 1);
        assert_eq!(diff[0].kind, DiffKind::Removed);
    }

    #[test]
    fn patch_emits_changed_statements_and_removals() {
        let left = normalize_rsc_export(
            "/ip firewall filter\nadd chain=input action=drop comment=\"old\"\n",
        );
        let right = normalize_rsc_export(
            "/ip firewall filter\nadd chain=input action=accept comment=\"new\"\n",
        );
        let patch = generate_patch(&diff_rsc(&left, &right));
        assert!(patch.contains("add chain=input action=accept comment=\"new\""));
        assert!(patch.contains("# was: add chain=input action=drop comment=\"old\""));

        let left = normalize_rsc_export("/ip address\nadd address=10.0.0.1/24 interface=ether1\n");
        let right = normalize_rsc_export("/ip address\n");
        let patch = generate_patch(&diff_rsc(&left, &right));
        assert!(patch.contains("/ip/address/remove [find where address=\"10.0.0.1/24\"]"));
    }

    #[test]
    fn identical_exports_are_all_unchanged() {
        let left = normalize_rsc_export(LEFT);
        let right = normalize_rsc_export(LEFT);
        let diff = diff_rsc(&left, &right);
        assert!(diff.iter().all(|entry| entry.kind == DiffKind::Unchanged));
        assert!(generate_patch(&diff).is_empty());
    }

    #[test]
    fn high_risk_patch_lines_are_flagged() {
        let patch = "\
/ip/address/remove [find where address=\"10.0.0.1/24\"]
/user/remove [find where name=\"guest\"]
# was: /system/reboot
/system/reboot
/certificate/remove [find where name=\"old\"]
/ip/service/disable [find where name=\"telnet\"]
/interface/bridge/add name=bridge9
";
        let risky = high_risk_statements(patch);
        assert_eq!(risky.len(), 4, "{risky:?}");
        assert!(risky.iter().any(|line| line.contains("/user/remove")));
        assert!(risky.iter().any(|line| line.contains("/system/reboot")));
        assert!(risky
            .iter()
            .any(|line| line.contains("/certificate/remove")));
        assert!(risky
            .iter()
            .any(|line| line.contains("/ip/service/disable")));
        assert!(!risky.iter().any(|line| line.contains("bridge9")));
    }
}
