#![deny(unsafe_op_in_unsafe_fn)]
#![forbid(unsafe_code)]

//! Declarative TOML sandbox profile parser, `save_paths` variable expander,
//! broad-user-directory validator, and binary `holt-abi` mount-trie compiler.

pub mod schema;
pub mod validate;

use holt_abi::{
    MountMode, NetworkMode, POLICY_NODE_FLAG_MOUNT_ROOT, POLICY_NODE_FLAG_NO_SYMLINK,
    PolicyBlobView, TierMode,
};
use holt_vfs_core::{CanonicalNtPath, RadixTrie, RadixTrieBuilder};

pub use schema::{
    HidConfig, MitigationPolicy, MountRule, PolicyError, Profile, ProfileMountMode, ProfileNetwork,
    ProfileTier, ResourceLimits, TokenModel,
};
pub use validate::{
    ExpansionContext, expand_variables, resolve_policy_path, validate_direct_rw_target,
};

/// Output of compiling a [`Profile`] into kernel-ready `holt-abi` format.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub name: String,
    pub tier: TierMode,
    pub network: NetworkMode,
    pub token: TokenModel,
    pub allow_gamepads: bool,
    pub limits: ResourceLimits,
    pub mitigations: MitigationPolicy,
    pub trie: RadixTrie,
    pub resolved_save_paths: Vec<CanonicalNtPath>,
}

impl CompiledPolicy {
    /// Returns the validated `holt-abi` binary mount policy blob.
    pub fn policy_blob(&self) -> &[u8] {
        self.trie.as_blob()
    }
}

/// Compiles a parsed [`Profile`] into a validated binary `holt-abi` mount policy
/// radix trie ready for transmission to `holt.sys`.
pub fn compile_profile(
    profile: &Profile,
    ctx: &ExpansionContext,
) -> Result<CompiledPolicy, PolicyError> {
    let expanded_app_dir = match &profile.app_dir {
        Some(raw) => Some(expand_variables(raw.trim(), ctx, None)?),
        None => None,
    };

    let mut builder = RadixTrieBuilder::new(MountMode::Deny);

    let windows_nt = resolve_policy_path(&ctx.windows_dir, ctx, None)?;
    builder
        .insert(
            &windows_nt,
            MountMode::ReadOnly,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .map_err(PolicyError::AbiCompile)?;

    let program_data_nt = resolve_policy_path(&ctx.program_data, ctx, None)?;
    builder
        .insert(
            &program_data_nt,
            MountMode::OverlayCoW,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .map_err(PolicyError::AbiCompile)?;

    let user_profile_nt = resolve_policy_path(&ctx.user_profile, ctx, None)?;
    builder
        .insert(
            &user_profile_nt,
            MountMode::Deny,
            POLICY_NODE_FLAG_MOUNT_ROOT,
        )
        .map_err(PolicyError::AbiCompile)?;

    if let Some(ref raw_app) = profile.app_dir {
        let app_nt = resolve_policy_path(raw_app, ctx, None)?;
        let app_mode = if profile.read_only_app_dir {
            MountMode::ReadOnly
        } else {
            MountMode::OverlayCoW
        };
        builder
            .insert(&app_nt, app_mode, POLICY_NODE_FLAG_MOUNT_ROOT)
            .map_err(PolicyError::AbiCompile)?;
    }

    for rule in &profile.mounts {
        let nt = resolve_policy_path(&rule.path, ctx, expanded_app_dir.as_deref())?;
        let mode: MountMode = rule.mode.into();
        let mut flags = POLICY_NODE_FLAG_MOUNT_ROOT;
        if mode == MountMode::DirectRw {
            validate_direct_rw_target(&rule.path, &nt, ctx)?;
            flags |= POLICY_NODE_FLAG_NO_SYMLINK;
        }
        builder
            .insert(&nt, mode, flags)
            .map_err(PolicyError::AbiCompile)?;
    }

    let mut resolved_save_paths = Vec::with_capacity(profile.save_paths.len());
    for raw_save in &profile.save_paths {
        let nt = resolve_policy_path(raw_save, ctx, expanded_app_dir.as_deref())?;
        validate_direct_rw_target(raw_save, &nt, ctx)?;
        builder
            .insert(
                &nt,
                MountMode::DirectRw,
                POLICY_NODE_FLAG_MOUNT_ROOT | POLICY_NODE_FLAG_NO_SYMLINK,
            )
            .map_err(PolicyError::AbiCompile)?;
        resolved_save_paths.push(nt);
    }

    let trie = builder.build().map_err(PolicyError::AbiCompile)?;
    let _ = PolicyBlobView::parse(trie.as_blob()).map_err(PolicyError::AbiCompile)?;

    Ok(CompiledPolicy {
        name: profile.name.clone(),
        tier: profile.tier.into(),
        network: profile.network.into(),
        token: profile.token,
        allow_gamepads: profile.hid.allow_gamepads,
        limits: profile.limits,
        mitigations: profile.mitigations,
        trie,
        resolved_save_paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> ExpansionContext {
        let mut c = ExpansionContext::standard_windows("Alice", r"\Device\HarddiskVolume3");
        c.drive_map
            .insert('D', r"\Device\HarddiskVolume5".to_string());
        c
    }

    #[test]
    fn compiles_valid_game_profile_into_abi_blob() {
        let toml = r#"
            name = "elden-ring"
            tier = "native"
            network = "offline"
            token = "restricted-low"
            read_only_app_dir = true
            app_dir = 'D:\Games\EldenRing'
            save_paths = [
                '%APPDATA%\EldenRing',
                '%DOCUMENTS%\My Games\EldenRing',
            ]

            [[mounts]]
            path = '%APP_DIR%\mods'
            mode = 'overlay-cow'

            [hid]
            allow_gamepads = true
        "#;

        let profile = Profile::from_toml(toml).unwrap();
        let compiled = compile_profile(&profile, &ctx()).unwrap();
        assert_eq!(compiled.network, NetworkMode::Offline);
        assert_eq!(compiled.tier, TierMode::Native);
        assert!(compiled.allow_gamepads);
        assert_eq!(compiled.resolved_save_paths.len(), 2);

        let view = PolicyBlobView::parse(compiled.policy_blob()).unwrap();
        assert_eq!(view.default_mode(), MountMode::Deny);

        let save_file = CanonicalNtPath::parse_str(
            r"\Device\HarddiskVolume3\Users\Alice\AppData\Roaming\EldenRing\ER0000.sl2",
        )
        .unwrap();
        let res = compiled.trie.lookup(&save_file);
        assert_eq!(res.mode, MountMode::DirectRw);
        assert_ne!(res.flags & POLICY_NODE_FLAG_NO_SYMLINK, 0);

        let ssh_key =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume3\Users\Alice\.ssh\id_ed25519")
                .unwrap();
        assert_eq!(compiled.trie.lookup(&ssh_key).mode, MountMode::Deny);

        let game_exe =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume5\Games\EldenRing\game.exe")
                .unwrap();
        assert_eq!(compiled.trie.lookup(&game_exe).mode, MountMode::ReadOnly);

        let mod_file =
            CanonicalNtPath::parse_str(r"\Device\HarddiskVolume5\Games\EldenRing\mods\patch.bin")
                .unwrap();
        assert_eq!(compiled.trie.lookup(&mod_file).mode, MountMode::OverlayCoW);
    }

    #[test]
    fn rejects_broad_user_directories_and_sensitive_stores() {
        let bad_cases = [
            r"%USERPROFILE%",
            r"%APPDATA%",
            r"%LOCALAPPDATA%",
            r"%DOCUMENTS%",
            r"%USERPROFILE%\Desktop",
            r"%USERPROFILE%\Downloads",
            r"C:\",
            r"C:\Users",
            r"C:\Windows",
        ];
        for bad in bad_cases {
            let toml = format!("name = 'bad'\nsave_paths = ['{bad}']\n");
            let p = Profile::from_toml(&toml).unwrap();
            let err = compile_profile(&p, &ctx()).unwrap_err();
            assert!(
                matches!(err, PolicyError::BroadDirectoryDenied(_)),
                "expected BroadDirectoryDenied for {bad}, got {err:?}"
            );
        }

        let sensitive_cases = [
            r"%USERPROFILE%\.ssh",
            r"%USERPROFILE%\.ssh\keys",
            r"%LOCALAPPDATA%\Google\Chrome\User Data",
            r"%APPDATA%\Discord\Local Storage",
            r"C:\Windows\System32",
        ];
        for bad in sensitive_cases {
            let toml = format!("name = 'sens'\nsave_paths = ['{bad}']\n");
            let p = Profile::from_toml(&toml).unwrap();
            let err = compile_profile(&p, &ctx()).unwrap_err();
            assert!(
                matches!(err, PolicyError::SensitiveDirectoryDenied(_)),
                "expected SensitiveDirectoryDenied for {bad}, got {err:?}"
            );
        }
    }

    #[test]
    fn rejects_traversal_unc_ads_and_unknown_vars() {
        let cases = [
            (r"%APPDATA%\Game\..\..\.ssh", "traversal"),
            (r"\\fileserver\share\saves", "unc"),
            (r"%APPDATA%\Game:stream", "ads"),
            (r"%NO_SUCH_VAR%\Game", "unknown var"),
            (r"relative\path", "relative"),
        ];
        for (raw, label) in cases {
            let toml = format!("name = 'x'\nsave_paths = ['{raw}']\n");
            let p = Profile::from_toml(&toml).unwrap();
            assert!(
                compile_profile(&p, &ctx()).is_err(),
                "expected error for {label}: {raw}"
            );
        }
    }

    #[test]
    fn only_tiers_and_tokens_with_a_backend_are_launchable() {
        for (tier, launchable) in [
            ("native", true),
            ("secure-desktop", true),
            ("microvm", false),
        ] {
            let p = Profile::from_toml(&format!("name = 't'\ntier = '{tier}'\n")).unwrap();
            assert_eq!(
                p.tier.ensure_launchable().is_ok(),
                launchable,
                "tier {tier}"
            );
        }

        for (token, launchable) in [("restricted-low", true), ("appcontainer", true)] {
            let p = Profile::from_toml(&format!("name = 't'\ntoken = '{token}'\n")).unwrap();
            assert_eq!(
                p.token.ensure_launchable().is_ok(),
                launchable,
                "token {token}"
            );
        }
    }

    #[test]
    fn validates_limits_and_mitigations() {
        let ok_toml = r#"
            name = "worker"
            token = "appcontainer"

            [limits]
            memory_limit_mb = 512
            max_processes = 4
            cpu_rate_percent = 50

            [mitigations]
            disable_win32k_syscalls = true
            disallow_dynamic_code = true
        "#;
        let p = Profile::from_toml(ok_toml).unwrap();
        assert_eq!(p.limits.memory_limit_mb, Some(512));
        assert_eq!(p.limits.max_processes, Some(4));
        assert_eq!(p.limits.cpu_rate_percent, Some(50));
        assert!(p.mitigations.disable_win32k_syscalls);
        assert!(p.mitigations.disallow_dynamic_code);

        let compiled = compile_profile(&p, &ctx()).unwrap();
        assert_eq!(compiled.limits, p.limits);
        assert_eq!(compiled.mitigations, p.mitigations);

        for bad in [
            "[limits]\nmemory_limit_mb = 0\n",
            "[limits]\nmax_processes = 0\n",
            "[limits]\ncpu_rate_percent = 0\n",
            "[limits]\ncpu_rate_percent = 101\n",
        ] {
            let err = Profile::from_toml(&format!("name = 'bad'\n{bad}")).unwrap_err();
            assert!(matches!(err, PolicyError::InvalidLimit(_)), "{bad}: {err}");
        }
    }
}
