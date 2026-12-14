//! TOML profile schema and error types.

use std::fmt;

use holt_abi::{AbiError, MountMode, NetworkMode, TierMode};
use holt_vfs_core::PathError;
use serde::{Deserialize, Serialize};

/// Errors returned while parsing, validating, or compiling a sandbox profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    TomlParse(String),
    EmptyProfileName,
    InvalidVariableSyntax(String),
    UnknownVariable(String),
    UnsetAppDirVariable,
    UncPathNotAllowed(String),
    RelativePathNotAllowed(String),
    UnmappedDrive(char),
    TraversalNotAllowed(String),
    AlternateDataStreamNotAllowed(String),
    InvalidNtPath(PathError),
    BroadDirectoryDenied(String),
    SensitiveDirectoryDenied(String),
    AbiCompile(AbiError),
    UnsupportedTier(&'static str),
    UnsupportedToken(&'static str),
    InvalidLimit(&'static str),
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TomlParse(e) => write!(f, "failed to parse TOML profile: {e}"),
            Self::EmptyProfileName => write!(f, "profile name must not be empty"),
            Self::InvalidVariableSyntax(s) => write!(f, "unclosed variable reference in '{s}'"),
            Self::UnknownVariable(v) => write!(f, "unknown path variable '%{v}%'"),
            Self::UnsetAppDirVariable => write!(f, "'%APP_DIR%' used without profile.app_dir set"),
            Self::UncPathNotAllowed(p) => write!(f, "UNC path not permitted in policy: '{p}'"),
            Self::RelativePathNotAllowed(p) => write!(f, "relative path not permitted: '{p}'"),
            Self::UnmappedDrive(d) => write!(f, "drive '{d}:' has no NT volume mapping"),
            Self::TraversalNotAllowed(p) => write!(f, "path traversal ('..') not permitted: '{p}'"),
            Self::AlternateDataStreamNotAllowed(p) => {
                write!(
                    f,
                    "alternate data stream not permitted in policy path: '{p}'"
                )
            }
            Self::InvalidNtPath(e) => write!(f, "invalid NT path: {e:?}"),
            Self::BroadDirectoryDenied(p) => {
                write!(
                    f,
                    "direct read-write mount rejected for broad directory: '{p}'"
                )
            }
            Self::SensitiveDirectoryDenied(p) => {
                write!(
                    f,
                    "direct read-write mount rejected for sensitive store: '{p}'"
                )
            }
            Self::AbiCompile(e) => write!(f, "failed to compile binary policy blob: {e:?}"),
            Self::UnsupportedTier(t) => write!(
                f,
                "tier \"{t}\" cannot be launched yet; use \"native\" or \"secure-desktop\""
            ),
            Self::UnsupportedToken(t) => write!(
                f,
                "token \"{t}\" cannot be launched yet; use \"restricted-low\""
            ),
            Self::InvalidLimit(msg) => write!(f, "invalid resource limit: {msg}"),
        }
    }
}

impl std::error::Error for PolicyError {}

/// Isolation tier configured in a TOML profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileTier {
    #[default]
    Native,
    SecureDesktop,
    Microvm,
}

impl ProfileTier {
    /// Fails for tiers that have no launch backend, so a profile never
    /// silently runs under a weaker tier than it declares.
    pub fn ensure_launchable(self) -> Result<(), PolicyError> {
        match self {
            Self::Native | Self::SecureDesktop => Ok(()),
            Self::Microvm => Err(PolicyError::UnsupportedTier("microvm")),
        }
    }
}

impl From<ProfileTier> for TierMode {
    fn from(value: ProfileTier) -> Self {
        match value {
            ProfileTier::Native => TierMode::Native,
            ProfileTier::SecureDesktop => TierMode::SecureDesktop,
            ProfileTier::Microvm => TierMode::MicroVm,
        }
    }
}

/// Network policy configured in a TOML profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileNetwork {
    #[default]
    Offline,
    WanOnly,
    Tunnel,
}

impl From<ProfileNetwork> for NetworkMode {
    fn from(value: ProfileNetwork) -> Self {
        match value {
            ProfileNetwork::Offline => NetworkMode::Offline,
            ProfileNetwork::WanOnly => NetworkMode::WanOnly,
            ProfileNetwork::Tunnel => NetworkMode::Tunnel,
        }
    }
}

/// Token isolation mode configured in a TOML profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenModel {
    #[default]
    RestrictedLow,
    Appcontainer,
}

impl TokenModel {
    /// Returns `Ok(())` for every token model with a supported launch backend.
    pub fn ensure_launchable(self) -> Result<(), PolicyError> {
        match self {
            Self::RestrictedLow | Self::Appcontainer => Ok(()),
        }
    }
}

/// Optional Job Object resource quotas declared in `[limits]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceLimits {
    #[serde(default)]
    pub memory_limit_mb: Option<u64>,
    #[serde(default)]
    pub max_processes: Option<u32>,
    #[serde(default)]
    pub cpu_rate_percent: Option<u32>,
}

impl ResourceLimits {
    pub fn validate(self) -> Result<(), PolicyError> {
        if self.memory_limit_mb == Some(0) {
            return Err(PolicyError::InvalidLimit("memory_limit_mb must be > 0"));
        }
        if self.max_processes == Some(0) {
            return Err(PolicyError::InvalidLimit("max_processes must be > 0"));
        }
        if let Some(pct) = self.cpu_rate_percent
            && !(1..=100).contains(&pct)
        {
            return Err(PolicyError::InvalidLimit(
                "cpu_rate_percent must be between 1 and 100",
            ));
        }
        Ok(())
    }
}

/// Optional process mitigation toggles declared in `[mitigations]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MitigationPolicy {
    #[serde(default)]
    pub disable_win32k_syscalls: bool,
    #[serde(default)]
    pub disallow_dynamic_code: bool,
    /// Opt-in escape hatch (used during offline sandboxed installs) allowing
    /// the process to load Low-IL DLLs extracted into its own per-box `%TEMP%`.
    #[serde(default)]
    pub allow_low_label_image_loads: bool,
}

/// Mount mode parsed from a TOML profile entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileMountMode {
    Deny,
    ReadOnly,
    OverlayCow,
    DirectRw,
}

impl From<ProfileMountMode> for MountMode {
    fn from(value: ProfileMountMode) -> Self {
        match value {
            ProfileMountMode::Deny => MountMode::Deny,
            ProfileMountMode::ReadOnly => MountMode::ReadOnly,
            ProfileMountMode::OverlayCow => MountMode::OverlayCoW,
            ProfileMountMode::DirectRw => MountMode::DirectRw,
        }
    }
}

/// Explicit mount rule declared in a TOML profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountRule {
    pub path: String,
    pub mode: ProfileMountMode,
}

/// HID firewall configuration inside a TOML profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HidConfig {
    #[serde(default = "default_true")]
    pub allow_gamepads: bool,
}

impl Default for HidConfig {
    fn default() -> Self {
        Self {
            allow_gamepads: true,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Declarative sandbox profile loaded from TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    #[serde(default)]
    pub tier: ProfileTier,
    #[serde(default)]
    pub network: ProfileNetwork,
    #[serde(default)]
    pub token: TokenModel,
    #[serde(default = "default_true")]
    pub read_only_app_dir: bool,
    #[serde(default)]
    pub app_dir: Option<String>,
    /// Optional default executable path launched when running this profile
    /// without specifying a binary explicitly (supports `%APP_DIR%`).
    #[serde(default)]
    pub default_exe: Option<String>,
    #[serde(default)]
    pub save_paths: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<MountRule>,
    #[serde(default)]
    pub hid: HidConfig,
    #[serde(default)]
    pub limits: ResourceLimits,
    #[serde(default)]
    pub mitigations: MitigationPolicy,
}

impl Profile {
    /// Parses a TOML sandbox profile string.
    pub fn from_toml(input: &str) -> Result<Self, PolicyError> {
        let profile: Self =
            toml::from_str(input).map_err(|e| PolicyError::TomlParse(e.to_string()))?;
        if profile.name.trim().is_empty() {
            return Err(PolicyError::EmptyProfileName);
        }
        profile.limits.validate()?;
        Ok(profile)
    }
}
