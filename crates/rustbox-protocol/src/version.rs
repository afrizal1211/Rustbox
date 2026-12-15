//! RouterOS version detection used to choose v6/v7 API paths.

/// Major RouterOS generation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RouterVersion {
    /// Not detected yet.
    #[default]
    Unknown,
    /// RouterOS 6.x.
    V6,
    /// RouterOS 7.x.
    V7,
}

impl RouterVersion {
    /// Detect from a `/system/resource/print` version string such as
    /// `7.20.8 (stable)` or `6.49.21 (long-term)`.
    pub fn detect(version: &str) -> Self {
        let first = version.split_whitespace().next().unwrap_or_default();
        if first.starts_with("6.") {
            Self::V6
        } else if first.starts_with("7.") {
            Self::V7
        } else {
            Self::Unknown
        }
    }

    /// True for RouterOS 7.
    pub fn is_v7(self) -> bool {
        self == Self::V7
    }

    /// True for RouterOS 6.
    pub fn is_v6(self) -> bool {
        self == Self::V6
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_major_versions() {
        assert_eq!(RouterVersion::detect("7.20.8 (stable)"), RouterVersion::V7);
        assert_eq!(
            RouterVersion::detect("6.49.21 (long-term)"),
            RouterVersion::V6
        );
        assert_eq!(RouterVersion::detect("7.26beta5"), RouterVersion::V7);
        assert_eq!(RouterVersion::detect("CHR"), RouterVersion::Unknown);
        assert_eq!(RouterVersion::detect(""), RouterVersion::Unknown);
    }
}
