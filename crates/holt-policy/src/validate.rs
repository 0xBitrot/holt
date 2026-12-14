//! Path variable expansion, Win32-to-NT translation, and broad/sensitive
//! directory safety validation.

use std::collections::BTreeMap;

use holt_vfs_core::{CanonicalNtPath, PathError};

use crate::schema::PolicyError;

/// Host environment mapping used to expand `%VAR%` placeholders and translate
/// Win32 drive paths into canonical NT device paths.
#[derive(Debug, Clone)]
pub struct ExpansionContext {
    pub drive_map: BTreeMap<char, String>,
    pub user_profile: String,
    pub app_data: String,
    pub local_app_data: String,
    pub documents: String,
    pub saved_games: String,
    pub program_data: String,
    pub public: String,
    pub windows_dir: String,
}

impl ExpansionContext {
    /// Constructs a standard Windows 11 single-volume context (`C:` -> `\Device\HarddiskVolume3`).
    pub fn standard_windows(username: &str, c_volume: &str) -> Self {
        let mut drive_map = BTreeMap::new();
        drive_map.insert('C', c_volume.to_string());
        let user_profile = format!(r"C:\Users\{username}");
        Self {
            drive_map,
            app_data: format!(r"{user_profile}\AppData\Roaming"),
            local_app_data: format!(r"{user_profile}\AppData\Local"),
            documents: format!(r"{user_profile}\Documents"),
            saved_games: format!(r"{user_profile}\Saved Games"),
            program_data: r"C:\ProgramData".to_string(),
            public: r"C:\Users\Public".to_string(),
            windows_dir: r"C:\Windows".to_string(),
            user_profile,
        }
    }

    /// Re-points every per-user directory at `profile_dir`, the user's real
    /// profile folder. Windows does not guarantee it is `C:\Users\<account
    /// name>`: renamed accounts, Microsoft accounts, and name collisions all
    /// produce a folder that differs from the account name.
    pub fn set_user_profile(&mut self, profile_dir: &str) {
        let profile = profile_dir.trim().trim_end_matches('\\');
        self.app_data = format!(r"{profile}\AppData\Roaming");
        self.local_app_data = format!(r"{profile}\AppData\Local");
        self.documents = format!(r"{profile}\Documents");
        self.saved_games = format!(r"{profile}\Saved Games");
        self.user_profile = profile.to_string();
    }

    fn lookup_var(&self, name: &str, app_dir: Option<&str>) -> Result<String, PolicyError> {
        match name.to_ascii_uppercase().as_str() {
            "USERPROFILE" => Ok(self.user_profile.clone()),
            "APPDATA" => Ok(self.app_data.clone()),
            "LOCALAPPDATA" => Ok(self.local_app_data.clone()),
            "DOCUMENTS" => Ok(self.documents.clone()),
            "SAVEDGAMES" => Ok(self.saved_games.clone()),
            "PROGRAMDATA" => Ok(self.program_data.clone()),
            "PUBLIC" => Ok(self.public.clone()),
            "WINDIR" | "SYSTEMROOT" => Ok(self.windows_dir.clone()),
            "APP_DIR" => app_dir
                .map(|s| s.to_string())
                .ok_or(PolicyError::UnsetAppDirVariable),
            _ => Err(PolicyError::UnknownVariable(name.to_string())),
        }
    }
}

const SENSITIVE_USER_SUBPATHS: &[&str] = &[
    r".ssh",
    r".gnupg",
    r".aws",
    r".kube",
    r".azure",
    r".docker",
    r".config\gcloud",
    r"AppData\Local\Google\Chrome",
    r"AppData\Local\Microsoft\Edge",
    r"AppData\Local\BraveSoftware",
    r"AppData\Local\Vivaldi",
    r"AppData\Local\Chromium",
    r"AppData\Roaming\Mozilla\Firefox",
    r"AppData\Roaming\Discord",
    r"AppData\Roaming\Slack",
    r"AppData\Roaming\Telegram Desktop",
    r"AppData\Roaming\Signal",
    r"AppData\Local\1Password",
    r"AppData\Roaming\Bitwarden",
    r"AppData\Roaming\KeePass",
    r"AppData\Local\Microsoft\Credentials",
    r"AppData\Roaming\Microsoft\Credentials",
    r"AppData\Roaming\Microsoft\Protect",
    r"AppData\Local\Microsoft\Vault",
];

const BROAD_USER_SUBPATHS: &[&str] = &[
    r"AppData",
    r"AppData\Roaming",
    r"AppData\Local",
    r"AppData\LocalLow",
    r"Documents",
    r"Saved Games",
    r"Desktop",
    r"Downloads",
    r"Pictures",
    r"Videos",
    r"Music",
];

const BROAD_SYSTEM_PATHS: &[&str] = &[
    r"C:\Users",
    r"C:\Users\Public",
    r"C:\Windows",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
];

/// Expands `%VAR%` references in `raw` against `ctx`.
pub fn expand_variables(
    raw: &str,
    ctx: &ExpansionContext,
    app_dir: Option<&str>,
) -> Result<String, PolicyError> {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let rest = &raw[i + 1..];
            let Some(rel_end) = rest.find('%') else {
                return Err(PolicyError::InvalidVariableSyntax(raw.to_string()));
            };
            let var_name = &rest[..rel_end];
            if var_name.is_empty() {
                return Err(PolicyError::InvalidVariableSyntax(raw.to_string()));
            }
            let val = ctx.lookup_var(var_name, app_dir)?;
            out.push_str(&val);
            i += rel_end + 2;
        } else {
            let ch = raw[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    Ok(out)
}

/// Expands variables and converts a Win32 drive path or NT device path into a
/// validated [`CanonicalNtPath`], rejecting UNC paths, relative paths, `..`,
/// and Alternate Data Streams.
pub fn resolve_policy_path(
    raw: &str,
    ctx: &ExpansionContext,
    app_dir: Option<&str>,
) -> Result<CanonicalNtPath, PolicyError> {
    let expanded = expand_variables(raw.trim(), ctx, app_dir)?;
    if expanded.starts_with(r"\\") {
        return Err(PolicyError::UncPathNotAllowed(raw.to_string()));
    }
    if expanded.contains('/') {
        return Err(PolicyError::InvalidNtPath(PathError::InvalidCharacter(
            b'/' as u16,
        )));
    }
    if expanded.split('\\').any(|seg| seg == "..") {
        return Err(PolicyError::TraversalNotAllowed(raw.to_string()));
    }

    let nt_raw = if expanded.starts_with('\\') {
        expanded
    } else {
        let mut chars = expanded.chars();
        let Some(drive) = chars.next() else {
            return Err(PolicyError::RelativePathNotAllowed(raw.to_string()));
        };
        let Some(colon) = chars.next() else {
            return Err(PolicyError::RelativePathNotAllowed(raw.to_string()));
        };
        let Some(slash) = chars.next() else {
            return Err(PolicyError::RelativePathNotAllowed(raw.to_string()));
        };
        if !drive.is_ascii_alphabetic() || colon != ':' || slash != '\\' {
            return Err(PolicyError::RelativePathNotAllowed(raw.to_string()));
        }
        let drive_upper = drive.to_ascii_uppercase();
        let Some(vol) = ctx.drive_map.get(&drive_upper) else {
            return Err(PolicyError::UnmappedDrive(drive_upper));
        };
        let remainder = &expanded[3..];
        if remainder.is_empty() {
            vol.clone()
        } else {
            format!(r"{vol}\{remainder}")
        }
    };

    let canonical = CanonicalNtPath::parse_str(&nt_raw).map_err(PolicyError::InvalidNtPath)?;
    if canonical.has_ads() {
        return Err(PolicyError::AlternateDataStreamNotAllowed(raw.to_string()));
    }
    Ok(canonical)
}

/// Validates that a `DirectRw` mount path (including `save_paths`) does not
/// expose a volume root, broad user/system directory, or sensitive credential store.
pub fn validate_direct_rw_target(
    raw: &str,
    target: &CanonicalNtPath,
    ctx: &ExpansionContext,
) -> Result<(), PolicyError> {
    if target.is_device_root() {
        return Err(PolicyError::BroadDirectoryDenied(raw.to_string()));
    }

    let user_profile = resolve_policy_path(&ctx.user_profile, ctx, None)?;
    if target.is_prefix_of(&user_profile) {
        return Err(PolicyError::BroadDirectoryDenied(raw.to_string()));
    }

    for broad_win in [
        ctx.app_data.as_str(),
        ctx.local_app_data.as_str(),
        ctx.documents.as_str(),
        ctx.saved_games.as_str(),
        ctx.program_data.as_str(),
        ctx.public.as_str(),
        ctx.windows_dir.as_str(),
    ] {
        if let Ok(broad_nt) = resolve_policy_path(broad_win, ctx, None)
            && (target == &broad_nt || target.is_prefix_of(&broad_nt))
        {
            return Err(PolicyError::BroadDirectoryDenied(raw.to_string()));
        }
    }

    for sub in BROAD_USER_SUBPATHS {
        let joined = format!(r"{}\{sub}", ctx.user_profile);
        if let Ok(broad_nt) = resolve_policy_path(&joined, ctx, None)
            && (target == &broad_nt || target.is_prefix_of(&broad_nt))
        {
            return Err(PolicyError::BroadDirectoryDenied(raw.to_string()));
        }
    }

    for sys in BROAD_SYSTEM_PATHS {
        if let Ok(sys_nt) = resolve_policy_path(sys, ctx, None)
            && (target == &sys_nt || target.is_prefix_of(&sys_nt))
        {
            return Err(PolicyError::BroadDirectoryDenied(raw.to_string()));
        }
    }

    if let Ok(win_nt) = resolve_policy_path(&ctx.windows_dir, ctx, None)
        && win_nt.is_prefix_of(target)
    {
        return Err(PolicyError::SensitiveDirectoryDenied(raw.to_string()));
    }

    for sensitive in SENSITIVE_USER_SUBPATHS {
        let joined = format!(r"{}\{sensitive}", ctx.user_profile);
        if let Ok(sens_nt) = resolve_policy_path(&joined, ctx, None)
            && (sens_nt.is_prefix_of(target) || target.is_prefix_of(&sens_nt))
        {
            return Err(PolicyError::SensitiveDirectoryDenied(raw.to_string()));
        }
    }

    Ok(())
}

/// Returns `true` if `raw` resolves to a volume root, broad user/system
/// directory (`Downloads`, `Desktop`, `Documents`, `%USERPROFILE%`,
/// `Program Files`, `C:\Windows`, etc.), sensitive credential store, or fails
/// policy path validation. Ad-hoc launchers use this to avoid exposing whole
/// user directories as `app_dir` when launching a standalone executable.
pub fn is_broad_or_sensitive_dir(raw: &str, ctx: &ExpansionContext) -> bool {
    let Ok(target) = resolve_policy_path(raw, ctx, None) else {
        return true;
    };
    validate_direct_rw_target(raw, &target, ctx).is_err()
}

/// [`is_broad_or_sensitive_dir`] for callers that only have the path itself:
/// no resolved drive map and no known user. Every drive letter is accepted,
/// and a path under `<drive>:\Users\<name>` is judged against that user's
/// profile, so `D:\Games\Foo` is specific while `D:\`, `E:\Users\Bob` and
/// `C:\Users\Alice\Downloads` are broad.
pub fn is_broad_host_dir(dir: &str) -> bool {
    let trimmed = dir.trim().trim_end_matches('\\');
    if trimmed.is_empty() {
        return true;
    }
    let mut parts = trimmed.split('\\');
    let (drive, users, user) = (parts.next(), parts.next(), parts.next());
    let mut ctx = ExpansionContext::standard_windows("Public", LEXICAL_VOLUME_C);
    for letter in 'A'..='Z' {
        ctx.drive_map
            .entry(letter)
            .or_insert_with(|| format!(r"\Device\HoltLexicalVolume{letter}"));
    }
    if let (Some(drive), Some(users), Some(user)) = (drive, users, user)
        && drive.len() == 2
        && drive.ends_with(':')
        && users.eq_ignore_ascii_case("Users")
        && !user.is_empty()
    {
        ctx.set_user_profile(&format!(r"{drive}\{users}\{user}"));
    }
    is_broad_or_sensitive_dir(dir, &ctx)
}

/// Placeholder NT volume for [`is_broad_host_dir`]; never sent to the driver.
const LEXICAL_VOLUME_C: &str = r"\Device\HoltLexicalVolumeC";

/// Expands `profile.default_exe` (including `%APP_DIR%`) into the Win32 path
/// to launch when a run names no executable, validating it like every other
/// policy path. Returns `None` when the profile declares no default.
pub fn resolve_default_exe(
    default_exe: Option<&str>,
    app_dir: Option<&str>,
    ctx: &ExpansionContext,
) -> Result<Option<String>, PolicyError> {
    let Some(raw) = default_exe.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let expanded_app_dir = match app_dir {
        Some(dir) => Some(expand_variables(dir.trim(), ctx, None)?),
        None => None,
    };
    let expanded = expand_variables(raw, ctx, expanded_app_dir.as_deref())?;
    resolve_policy_path(&expanded, ctx, None)?;
    Ok(Some(expanded))
}
