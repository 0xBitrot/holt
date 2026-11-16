//! TOML profile schema and error types.

use std::fmt;

use holt_abi::{AbiError, MountMode, NetworkMode, TierMode};
use holt_vfs_core::PathError;
use serde::Deserialize;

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
        }
    }
}

impl std::error::Error for PolicyError {}

/// Isolation tier configured in a TOML profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileTier {
    #[default]
    Native,
    SecureDesktop,
    Microvm,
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TokenModel {
    #[default]
    RestrictedLow,
    Appcontainer,
}

/// Mount mode parsed from a TOML profile entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountRule {
    pub path: String,
    pub mode: ProfileMountMode,
}

/// HID firewall configuration inside a TOML profile.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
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
    #[serde(default)]
    pub save_paths: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<MountRule>,
    #[serde(default)]
    pub hid: HidConfig,
}

impl Profile {
    /// Parses a TOML sandbox profile string.
    pub fn from_toml(input: &str) -> Result<Self, PolicyError> {
        let profile: Self =
            toml::from_str(input).map_err(|e| PolicyError::TomlParse(e.to_string()))?;
        if profile.name.trim().is_empty() {
            return Err(PolicyError::EmptyProfileName);
        }
        Ok(profile)
    }
}
