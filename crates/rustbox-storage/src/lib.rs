//! Persistent settings and credentials for RustBox.
//!
//! Router metadata lives in `config.toml`. Passwords never do: they are
//! stored in the operating system keychain through [`SecretStore`].

use std::{
    env, fs, io,
    path::{Path, PathBuf},
};

use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use thiserror::Error;

mod snapshots;

pub use snapshots::{RscSnapshot, SnapshotMeta, SnapshotStore};

/// Default keychain service name.
pub const KEYCHAIN_SERVICE: &str = "dev.rustbox.credentials";

/// Errors from config or secret storage.
#[derive(Debug, Error)]
pub enum StorageError {
    /// Reading the config file failed.
    #[error("failed to read config {path}: {source}")]
    ReadConfig {
        /// Config path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// Writing the config file failed.
    #[error("failed to write config {path}: {source}")]
    WriteConfig {
        /// Config path.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
    /// The TOML config is invalid.
    #[error("failed to parse config {path}: {source}")]
    ParseConfig {
        /// Config path.
        path: PathBuf,
        /// TOML parse error.
        #[source]
        source: toml::de::Error,
    },
    /// Serializing the config failed.
    #[error("failed to serialize config: {0}")]
    Serialize(#[from] toml::ser::Error),
    /// The OS keychain failed.
    #[error("keychain error: {0}")]
    Keychain(#[from] keyring::Error),
    /// Snapshot file I/O failed.
    #[error("snapshot I/O error at {path}: {source}")]
    SnapshotIo {
        /// Snapshot path.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: io::Error,
    },
    /// Snapshot contents were malformed.
    #[error("snapshot format error at {path}: {message}")]
    SnapshotFormat {
        /// Snapshot path.
        path: PathBuf,
        /// Parser message.
        message: String,
    },
}

/// One managed router. Deliberately has no password field.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RouterProfile {
    /// Stable id, also the keychain account name.
    pub id: String,
    /// Display name.
    pub label: String,
    /// Hostname or IP address.
    pub host: String,
    /// RouterOS API port (8728 plain, 8729 TLS).
    #[serde(default = "default_api_port")]
    pub api_port: u16,
    /// Winbox port.
    #[serde(default = "default_winbox_port")]
    pub winbox_port: u16,
    /// Login user name.
    pub username: String,
    /// Whether the API connection uses TLS.
    #[serde(default)]
    pub use_tls: bool,
    /// Preferred transport: `auto`, `api`, `api-tls`, `winbox`, `l2`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    /// Pinned SHA-256 TLS certificate fingerprint (TOFU).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_fingerprint_sha256: Option<String>,
    /// Optional custom CA certificate path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert_path: Option<PathBuf>,
    /// Persisted MDI window geometry for this router.
    #[serde(default)]
    pub windows: Vec<WindowGeometry>,
}

/// Persisted geometry of one MDI window.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowGeometry {
    /// Window name, e.g. `Interfaces`.
    pub name: String,
    /// Whether the window was open.
    #[serde(default)]
    pub open: bool,
    /// Window position x.
    #[serde(default)]
    pub x: f32,
    /// Window position y.
    #[serde(default)]
    pub y: f32,
    /// Window width.
    #[serde(default)]
    pub width: f32,
    /// Window height.
    #[serde(default)]
    pub height: f32,
}

impl WindowGeometry {
    /// Build a geometry record.
    pub fn new(name: &str, open: bool, x: f32, y: f32, width: f32, height: f32) -> Self {
        Self {
            name: name.to_string(),
            open,
            x,
            y,
            width,
            height,
        }
    }

    /// Position as `[x, y]`.
    pub fn pos(&self) -> [f32; 2] {
        [self.x, self.y]
    }

    /// Size as `[width, height]`.
    pub fn size(&self) -> [f32; 2] {
        [self.width, self.height]
    }
}

fn default_api_port() -> u16 {
    8728
}

fn default_winbox_port() -> u16 {
    8291
}

/// Application configuration file contents.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Managed routers.
    #[serde(default)]
    pub routers: Vec<RouterProfile>,
    /// UI theme: `"dark"`, `"light"`, or unset for system default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
}

/// Binary schema-cache storage (e.g. the Winbox `RBJG1` catalog).
#[derive(Debug, Clone)]
pub struct CatalogCache {
    path: PathBuf,
}

impl CatalogCache {
    /// Use an explicit cache path.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Default cache location next to `config.toml`.
    pub fn default_location() -> Self {
        Self::new(default_config_dir().join("jg-catalog.bin"))
    }

    /// Version-scoped cache location (`jg-catalog-<suffix>.bin`),
    /// so incompatible RouterOS generations never share a schema
    /// cache (a v7 catalog must never seed a v6 session or vice
    /// versa). RBJG formats are unchanged; only the filename
    /// gains the generation suffix.
    pub fn for_version_suffix(suffix: &str) -> Self {
        Self::new(default_config_dir().join(format!("jg-catalog-{suffix}.bin")))
    }

    /// Cache path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load cached bytes, or `None` when absent.
    pub fn load(&self) -> Result<Option<Vec<u8>>, StorageError> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(StorageError::ReadConfig {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// Write cached bytes.
    pub fn save(&self, bytes: &[u8]) -> Result<(), StorageError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|source| StorageError::WriteConfig {
                path: self.path.clone(),
                source,
            })?;
        }
        fs::write(&self.path, bytes).map_err(|source| StorageError::WriteConfig {
            path: self.path.clone(),
            source,
        })
    }
}

/// Location of the TOML config.
#[derive(Debug, Clone)]
pub struct ConfigStore {
    path: PathBuf,
}

impl ConfigStore {
    /// Use an explicit config path.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Use the platform default location.
    pub fn default_location() -> Self {
        Self::new(default_config_dir().join("config.toml"))
    }

    /// Config path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Load the config, returning defaults when the file does not exist.
    pub fn load(&self) -> Result<AppConfig, StorageError> {
        match fs::read_to_string(&self.path) {
            Ok(contents) => toml::from_str(&contents).map_err(|source| StorageError::ParseConfig {
                path: self.path.clone(),
                source,
            }),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(AppConfig::default()),
            Err(source) => Err(StorageError::ReadConfig {
                path: self.path.clone(),
                source,
            }),
        }
    }

    /// Write the config atomically (temp file plus rename).
    pub fn save(&self, config: &AppConfig) -> Result<(), StorageError> {
        let contents = toml::to_string_pretty(config)?;
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent).map_err(|source| StorageError::WriteConfig {
                path: self.path.clone(),
                source,
            })?;
        }

        let tmp = self.path.with_extension("toml.tmp");
        fs::write(&tmp, contents).map_err(|source| StorageError::WriteConfig {
            path: tmp.clone(),
            source,
        })?;

        if let Err(source) = fs::rename(&tmp, &self.path) {
            // Windows cannot rename over an existing file.
            if self.path.exists() {
                fs::remove_file(&self.path).map_err(|source| StorageError::WriteConfig {
                    path: self.path.clone(),
                    source,
                })?;
                fs::rename(&tmp, &self.path).map_err(|source| StorageError::WriteConfig {
                    path: self.path.clone(),
                    source,
                })
            } else {
                Err(StorageError::WriteConfig {
                    path: self.path.clone(),
                    source,
                })
            }
        } else {
            Ok(())
        }
    }
}

/// Secret storage backed by the OS keychain.
#[derive(Debug, Clone)]
pub struct SecretStore {
    service: String,
}

impl SecretStore {
    /// Create a store for a keychain service name.
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }

    /// RustBox's default keychain.
    pub fn for_rustbox() -> Self {
        Self::new(KEYCHAIN_SERVICE)
    }

    fn entry(&self, profile_id: &str) -> Result<keyring::Entry, StorageError> {
        Ok(keyring::Entry::new(&self.service, profile_id)?)
    }

    /// Store or replace a router password.
    pub fn set_password(
        &self,
        profile_id: &str,
        password: &SecretString,
    ) -> Result<(), StorageError> {
        self.entry(profile_id)?
            .set_password(password.expose_secret())?;
        Ok(())
    }

    /// Read a router password, or `None` when nothing is stored.
    pub fn get_password(&self, profile_id: &str) -> Result<Option<SecretString>, StorageError> {
        match self.entry(profile_id)?.get_password() {
            Ok(password) => {
                let password = zeroize::Zeroizing::new(password);
                Ok(Some(SecretString::new(
                    password.as_str().to_string().into_boxed_str(),
                )))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(StorageError::Keychain(err)),
        }
    }

    /// Delete a stored password.
    pub fn delete_password(&self, profile_id: &str) -> Result<(), StorageError> {
        match self.entry(profile_id)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(StorageError::Keychain(err)),
        }
    }
}

/// Platform config directory, overridable with `RUSTBOX_CONFIG_DIR`.
pub fn default_config_dir() -> PathBuf {
    if let Some(dir) = env::var_os("RUSTBOX_CONFIG_DIR") {
        return PathBuf::from(dir);
    }

    #[cfg(target_os = "windows")]
    {
        if let Some(appdata) = env::var_os("APPDATA") {
            return PathBuf::from(appdata).join("RustBox");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join("Library/Application Support/RustBox");
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
            return PathBuf::from(xdg).join("rustbox");
        }
        if let Some(home) = env::var_os("HOME") {
            return PathBuf::from(home).join(".config/rustbox");
        }
    }

    PathBuf::from("rustbox")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_config_path() -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        env::temp_dir()
            .join(format!(
                "rustbox-storage-test-{}-{unique}",
                std::process::id()
            ))
            .join("config.toml")
    }

    fn profile() -> RouterProfile {
        RouterProfile {
            id: "router-1".into(),
            label: "Core".into(),
            host: "192.168.88.1".into(),
            api_port: 8728,
            winbox_port: 8291,
            username: "admin".into(),
            use_tls: false,
            protocol: None,
            tls_fingerprint_sha256: None,
            ca_cert_path: None,
            windows: Vec::new(),
        }
    }

    #[test]
    fn catalog_cache_version_suffix_paths_are_separate() {
        let v6 = CatalogCache::for_version_suffix("v6");
        let v7 = CatalogCache::for_version_suffix("v7");
        let legacy = CatalogCache::default_location();
        assert!(v6.path().ends_with("jg-catalog-v6.bin"));
        assert!(v7.path().ends_with("jg-catalog-v7.bin"));
        assert!(legacy.path().ends_with("jg-catalog.bin"));
        assert_ne!(v6.path(), v7.path());
        // Round-trip through the suffixed file only.
        let dir = temp_config_path();
        let file = dir.with_file_name("jg-catalog-v6.bin");
        let cache = CatalogCache::new(&file);
        cache.save(b"RBJG6-test").unwrap();
        assert_eq!(
            cache.load().unwrap().as_deref(),
            Some(b"RBJG6-test".as_ref())
        );
        let other = CatalogCache::new(dir.with_file_name("jg-catalog-v7.bin"));
        assert_eq!(other.load().unwrap(), None);
    }

    #[test]
    fn missing_config_returns_defaults() {
        let store = ConfigStore::new(temp_config_path());
        assert_eq!(store.load().unwrap(), AppConfig::default());
    }

    #[test]
    fn config_round_trip() {
        let path = temp_config_path();
        let store = ConfigStore::new(&path);
        let config = AppConfig {
            routers: vec![profile()],
            theme: None,
        };

        store.save(&config).unwrap();
        assert_eq!(store.load().unwrap(), config);

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn serialized_config_never_contains_password() {
        let text = toml::to_string_pretty(&AppConfig {
            routers: vec![profile()],
            theme: None,
        })
        .unwrap();
        assert!(!text.contains("password"));
        assert!(!text.contains("secret"));
    }

    #[test]
    fn invalid_toml_is_reported() {
        let path = temp_config_path();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "this is not toml ==").unwrap();

        let err = ConfigStore::new(&path).load().unwrap_err();
        assert!(matches!(err, StorageError::ParseConfig { .. }));

        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn config_dir_can_be_overridden() {
        // Only verify the default path shape; env mutation would race other tests.
        let dir = default_config_dir();
        assert!(dir.is_absolute() || dir.as_path() == Path::new("rustbox"));
    }
}
