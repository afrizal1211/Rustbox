//! Compressed, timestamped `.rsc` snapshots per router.

use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use flate2::{read::GzDecoder, write::GzEncoder, Compression};
use serde::{Deserialize, Serialize};

use crate::{default_config_dir, StorageError};

/// One saved configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RscSnapshot {
    /// Router profile id.
    pub profile_id: String,
    /// Unix timestamp (seconds).
    pub timestamp: u64,
    /// RouterOS version string at capture time.
    pub routeros_version: String,
    /// Exported `.rsc` text.
    pub rsc: String,
}

/// Lightweight snapshot metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotMeta {
    /// Router profile id.
    pub profile_id: String,
    /// Unix timestamp.
    pub timestamp: u64,
    /// RouterOS version.
    pub routeros_version: String,
    /// On-disk path.
    pub path: PathBuf,
}

/// Per-profile snapshot directory.
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    root: PathBuf,
}

impl SnapshotStore {
    /// Use an explicit root directory.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Default `snapshots/` directory beside `config.toml`.
    pub fn default_location() -> Self {
        Self::new(default_config_dir().join("snapshots"))
    }

    /// Root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn profile_dir(&self, profile_id: &str) -> PathBuf {
        self.root.join(sanitize(profile_id))
    }

    fn path_for(&self, snapshot: &RscSnapshot) -> PathBuf {
        self.profile_dir(&snapshot.profile_id).join(format!(
            "{}-{}.snap.gz",
            snapshot.timestamp,
            sanitize(&snapshot.routeros_version)
        ))
    }

    /// Save one snapshot (TOML metadata + gzip-compressed `.rsc`).
    ///
    /// Secrets in the `.rsc` text are redacted before writing.
    pub fn save(&self, snapshot: &RscSnapshot) -> Result<PathBuf, StorageError> {
        let snapshot = &RscSnapshot {
            rsc: sanitize_rsc(&snapshot.rsc),
            ..snapshot.clone()
        };
        let path = self.path_for(snapshot);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| StorageError::SnapshotIo {
                path: parent.to_path_buf(),
                source,
            })?;
        }

        let toml = toml::to_string(snapshot)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(toml.as_bytes())
            .map_err(|source| StorageError::SnapshotIo {
                path: path.clone(),
                source,
            })?;
        let compressed = encoder
            .finish()
            .map_err(|source| StorageError::SnapshotIo {
                path: path.clone(),
                source,
            })?;
        fs::write(&path, compressed).map_err(|source| StorageError::SnapshotIo {
            path: path.clone(),
            source,
        })?;
        Ok(path)
    }

    /// Load the snapshot with `timestamp` for a profile.
    pub fn load(&self, profile_id: &str, timestamp: u64) -> Result<RscSnapshot, StorageError> {
        let prefix = format!("{timestamp}-");
        let dir = self.profile_dir(profile_id);
        let entries = fs::read_dir(&dir).map_err(|source| StorageError::SnapshotIo {
            path: dir.clone(),
            source,
        })?;
        for entry in entries {
            let entry = entry.map_err(|source| StorageError::SnapshotIo {
                path: dir.clone(),
                source,
            })?;
            let name = entry.file_name();
            if name.to_string_lossy().starts_with(&prefix) {
                return read_snapshot(&entry.path());
            }
        }
        Err(StorageError::SnapshotFormat {
            path: dir,
            message: format!("no snapshot for timestamp {timestamp}"),
        })
    }

    /// List snapshots for a profile, newest first.
    pub fn list(&self, profile_id: &str) -> Result<Vec<SnapshotMeta>, StorageError> {
        let dir = self.profile_dir(profile_id);
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let entries = fs::read_dir(&dir).map_err(|source| StorageError::SnapshotIo {
            path: dir.clone(),
            source,
        })?;

        let mut snapshots = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| StorageError::SnapshotIo {
                path: dir.clone(),
                source,
            })?;
            let path = entry.path();
            if !path.to_string_lossy().ends_with(".snap.gz") {
                continue;
            }
            match read_snapshot(&path) {
                Ok(snapshot) => snapshots.push(SnapshotMeta {
                    profile_id: snapshot.profile_id,
                    timestamp: snapshot.timestamp,
                    routeros_version: snapshot.routeros_version,
                    path,
                }),
                Err(_) => continue,
            }
        }
        snapshots.sort_by_key(|snapshot| std::cmp::Reverse(snapshot.timestamp));
        Ok(snapshots)
    }

    /// Keep the newest `keep` snapshots, deleting the rest.
    pub fn prune(&self, profile_id: &str, keep: usize) -> Result<usize, StorageError> {
        let snapshots = self.list(profile_id)?;
        let mut removed = 0;
        for snapshot in snapshots.into_iter().skip(keep) {
            fs::remove_file(&snapshot.path).map_err(|source| StorageError::SnapshotIo {
                path: snapshot.path.clone(),
                source,
            })?;
            removed += 1;
        }
        Ok(removed)
    }
}

/// Redact values of password/secret/key attributes in an `.rsc` export.
pub fn sanitize_rsc(input: &str) -> String {
    let mut out = input
        .lines()
        .map(sanitize_line)
        .collect::<Vec<_>>()
        .join("\n");
    if input.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn sanitize_line(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut index = 0;

    while index < chars.len() {
        let ch = chars[index];
        if ch == '=' {
            let key = out
                .rsplit_once(char::is_whitespace)
                .map(|(_, key)| key)
                .unwrap_or(out.as_str())
                .trim()
                .to_ascii_lowercase();
            if is_sensitive_key(&key) {
                out.push('=');
                out.push_str("<redacted>");
                index += 1;
                if index < chars.len() && (chars[index] == '"' || chars[index] == '\'') {
                    let quote = chars[index];
                    index += 1;
                    while index < chars.len() {
                        if chars[index] == '\\' {
                            index = (index + 2).min(chars.len());
                            continue;
                        }
                        let current = chars[index];
                        index += 1;
                        if current == quote {
                            break;
                        }
                    }
                } else {
                    while index < chars.len() && !chars[index].is_whitespace() {
                        index += 1;
                    }
                }
                continue;
            }
        }
        out.push(ch);
        index += 1;
    }
    out
}

fn is_sensitive_key(key: &str) -> bool {
    key == "key"
        || key.contains("password")
        || key.contains("secret")
        || key.contains("private-key")
        || key.contains("pre-shared-key")
        || key.contains("passphrase")
}

fn read_snapshot(path: &Path) -> Result<RscSnapshot, StorageError> {
    let bytes = fs::read(path).map_err(|source| StorageError::SnapshotIo {
        path: path.to_path_buf(),
        source,
    })?;
    let mut decoder = GzDecoder::new(&bytes[..]);
    let mut toml = String::new();
    decoder
        .read_to_string(&mut toml)
        .map_err(|source| StorageError::SnapshotIo {
            path: path.to_path_buf(),
            source,
        })?;
    toml::from_str(&toml).map_err(|err| StorageError::SnapshotFormat {
        path: path.to_path_buf(),
        message: err.to_string(),
    })
}

fn sanitize(value: &str) -> String {
    value
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' || ch == '.' {
                ch
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_root() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "rustbox-snapshot-test-{}-{unique}",
            std::process::id()
        ))
    }

    fn snapshot(timestamp: u64, version: &str) -> RscSnapshot {
        RscSnapshot {
            profile_id: String::from("router-1"),
            timestamp,
            routeros_version: version.to_string(),
            rsc: format!("/interface bridge\nadd name=bridge1 # {timestamp}\n"),
        }
    }

    #[test]
    fn save_load_round_trip_is_compressed() {
        let root = temp_root();
        let store = SnapshotStore::new(&root);
        let saved = snapshot(1_700_000_000, "7.20.8");
        let path = store.save(&saved).unwrap();

        let bytes = fs::read(&path).unwrap();
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "gzip magic expected");
        assert_eq!(store.load("router-1", 1_700_000_000).unwrap(), saved);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn list_is_newest_first_and_prunes() {
        let root = temp_root();
        let store = SnapshotStore::new(&root);
        store.save(&snapshot(100, "7.20.8")).unwrap();
        store.save(&snapshot(300, "7.21.1")).unwrap();
        store.save(&snapshot(200, "6.49.21")).unwrap();

        let listed = store.list("router-1").unwrap();
        assert_eq!(
            listed.iter().map(|meta| meta.timestamp).collect::<Vec<_>>(),
            vec![300, 200, 100]
        );

        assert_eq!(store.prune("router-1", 2).unwrap(), 1);
        let listed = store.list("router-1").unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].timestamp, 300);
        assert_eq!(listed[1].timestamp, 200);

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn snapshots_redact_secrets_before_disk() {
        let root = temp_root();
        let store = SnapshotStore::new(&root);
        let snapshot = RscSnapshot {
            profile_id: String::from("router-1"),
            timestamp: 42,
            routeros_version: String::from("7.20.8"),
            rsc: String::from(
                "/user\nadd name=admin password=supersecret\n/interface wireguard\nadd name=wg1 private-key=\"abc123\"\n/ip service\nset ssh port=22",
            ),
        };
        let path = store.save(&snapshot).unwrap();
        let mut decoder = GzDecoder::new(fs::File::open(&path).unwrap());
        let mut text = String::new();
        decoder.read_to_string(&mut text).unwrap();
        assert!(!text.contains("supersecret"));
        assert!(!text.contains("abc123"));
        assert!(text.contains("<redacted>"));
        assert!(text.contains("set ssh port=22"));

        let loaded = store.load("router-1", 42).unwrap();
        assert!(!loaded.rsc.contains("supersecret"));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn profile_ids_are_sanitized() {
        let store = SnapshotStore::new("/tmp/root");
        assert_eq!(
            store.profile_dir("../../etc/passwd"),
            PathBuf::from("/tmp/root/.._.._etc_passwd")
        );
    }
}
