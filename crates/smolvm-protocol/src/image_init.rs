/// Agent capability required for guarded native OCI image initialization.
pub const IMAGE_IMPORT_CAPABILITY: &str = "native-image-import-v1";

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Closed identity and budget tuple for one guest image initialization.
pub struct ImageInitializeOptions {
    /// Lowercase UUID identifying the one initialization request.
    pub request_id: String,
    /// SHA-256 digest of the uploaded OCI archive.
    pub archive_sha256: String,
    /// Exact archive length in bytes.
    pub archive_bytes: u64,
    /// SHA-256 digest of the selected OCI image manifest.
    pub manifest_digest: String,
    /// SHA-256 digest of the selected OCI image configuration.
    pub config_digest: String,
    /// Required image platform, the native guest platform of this build.
    pub platform: String,
    /// Maximum cumulative archive and expanded-layer bytes for this import.
    pub activation_budget_bytes: u64,
}

impl ImageInitializeOptions {
    /// Check canonical identities, platform, and the archive budget.
    pub fn validate(&self) -> Result<(), &'static str> {
        let valid_digest = |value: &str| {
            value.strip_prefix("sha256:").is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            })
        };
        let valid_request_id = |value: &str| {
            value.len() == 36
                && value.bytes().enumerate().all(|(index, byte)| {
                    if matches!(index, 8 | 13 | 18 | 23) {
                        byte == b'-'
                    } else {
                        byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()
                    }
                })
        };
        if !valid_request_id(&self.request_id) {
            return Err("request id must be a lowercase UUID");
        }
        if !valid_digest(&self.archive_sha256)
            || !valid_digest(&self.manifest_digest)
            || !valid_digest(&self.config_digest)
        {
            return Err("archive, manifest and config must use lowercase SHA-256 digests");
        }
        if self.platform != NATIVE_GUEST_PLATFORM {
            return Err(concat!("platform must be ", crate::native_guest_platform!()));
        }
        if self.archive_bytes == 0
            || self.activation_budget_bytes == 0
            || self.archive_bytes > self.activation_budget_bytes
        {
            return Err("archive bytes must fit the nonzero activation budget");
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
/// Guest-authenticated result of importing the requested OCI image.
pub struct ImageInitializeReceipt {
    /// Lowercase UUID identifying the completed request.
    pub request_id: String,
    /// SHA-256 digest of the imported OCI archive.
    pub archive_sha256: String,
    /// Exact imported archive length in bytes.
    pub archive_bytes: u64,
    /// SHA-256 digest of the imported OCI manifest.
    pub manifest_digest: String,
    /// SHA-256 digest of the imported OCI configuration.
    pub config_digest: String,
    /// Imported image platform.
    pub platform: String,
    /// Caller-supplied cumulative import budget.
    pub activation_budget_bytes: u64,
    /// Canonical local reference installed by the agent.
    pub image_reference: String,
    /// Total decompressed layer tar bytes for unique layer digests.
    pub expanded_tar_bytes: u64,
    /// Total declared regular-file bytes across ordered layers.
    pub expanded_file_bytes: u64,
    /// Number of unique OCI layer blobs installed.
    pub layer_count: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> ImageInitializeOptions {
        ImageInitializeOptions {
            request_id: "01234567-89ab-cdef-0123-456789abcdef".into(),
            archive_sha256: format!("sha256:{}", "a".repeat(64)),
            archive_bytes: 8,
            manifest_digest: format!("sha256:{}", "b".repeat(64)),
            config_digest: format!("sha256:{}", "c".repeat(64)),
            platform: NATIVE_GUEST_PLATFORM.into(),
            activation_budget_bytes: 16,
        }
    }

    #[test]
    fn image_initialize_options_are_closed_and_bounded() {
        assert!(options().validate().is_ok());
        let mut invalid = options();
        invalid.archive_bytes = 17;
        assert!(invalid.validate().is_err());
        let mut invalid = options();
        invalid.request_id = invalid.request_id.to_uppercase();
        assert!(invalid.validate().is_err());
        let mut json = serde_json::to_value(options()).unwrap();
        json["unexpected"] = serde_json::json!(true);
        assert!(serde_json::from_value::<ImageInitializeOptions>(json).is_err());
    }
}

/// Expands to the OCI platform literal of the native guest this build boots.
#[cfg(target_arch = "aarch64")]
#[macro_export]
macro_rules! native_guest_platform {
    () => {
        "linux/arm64"
    };
}

/// Expands to the OCI platform literal of the native guest this build boots.
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! native_guest_platform {
    () => {
        "linux/amd64"
    };
}

/// OCI platform of the native guest this build boots.
pub const NATIVE_GUEST_PLATFORM: &str = native_guest_platform!();

/// OCI image architecture of the native guest this build boots.
#[cfg(target_arch = "aarch64")]
pub const NATIVE_GUEST_ARCHITECTURE: &str = "arm64";

/// OCI image architecture of the native guest this build boots.
#[cfg(target_arch = "x86_64")]
pub const NATIVE_GUEST_ARCHITECTURE: &str = "amd64";
