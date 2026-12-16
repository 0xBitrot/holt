//! Environment block handed to sandboxed processes.
//!
//! The broker runs as `LocalSystem`, so letting a child inherit its
//! environment would point `%USERPROFILE%`, `%APPDATA%`, and `%TEMP%` at
//! `systemprofile`. The block built here keeps only machine-wide variables
//! from the broker and fills in the calling user's own profile paths plus the
//! box's private `%TEMP%`.

use std::collections::BTreeMap;

/// Machine-wide variables copied from the broker's environment. Everything
/// else (including anything naming `LocalSystem`'s profile) is dropped.
const SAFE_HOST_VARS: &[&str] = &[
    "ALLUSERSPROFILE",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "COMSPEC",
    "DRIVERDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PSMODULEPATH",
    "PUBLIC",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "WINDIR",
];

/// Builds the `CREATE_UNICODE_ENVIRONMENT` block for a sandboxed process:
/// `NAME=value` entries sorted case-insensitively by name, each
/// NUL-terminated, with a final extra NUL.
///
/// `host_vars` is the broker's own environment, `user_profile` the calling
/// user's real profile folder, and `box_temp_dir` the box's scratch directory.
pub fn build_sandbox_environment(
    host_vars: impl IntoIterator<Item = (String, String)>,
    username: &str,
    user_profile: &str,
    box_temp_dir: &str,
) -> Vec<u16> {
    build_sandbox_environment_with_extra(host_vars, username, user_profile, box_temp_dir, &[])
}

/// Same as [`build_sandbox_environment`], plus optional extra key-value pairs
/// (such as `HOLT_SHIM_SCM=1` during `holt install --shim`).
pub fn build_sandbox_environment_with_extra(
    host_vars: impl IntoIterator<Item = (String, String)>,
    username: &str,
    user_profile: &str,
    box_temp_dir: &str,
    extra: &[(&str, &str)],
) -> Vec<u16> {
    // Keyed by upper-cased name: Windows treats names case-insensitively and
    // expects the block sorted that way.
    let mut entries: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (name, value) in host_vars {
        let upper = name.to_ascii_uppercase();
        if SAFE_HOST_VARS.contains(&upper.as_str()) {
            entries.insert(upper, (name, value));
        }
    }

    let profile = user_profile.trim_end_matches('\\');
    let mut overrides = vec![
        ("USERNAME", username.to_string()),
        ("USERPROFILE", profile.to_string()),
        ("APPDATA", format!(r"{profile}\AppData\Roaming")),
        ("LOCALAPPDATA", format!(r"{profile}\AppData\Local")),
        ("TEMP", box_temp_dir.to_string()),
        ("TMP", box_temp_dir.to_string()),
        // Sandboxed processes run under a Low-IL restricted token and can never
        // elevate via UAC; RunAsInvoker lets CreateProcess launch child
        // installers/helpers with requireAdministrator manifests directly in
        // the same sandbox instead of failing with ERROR_ELEVATION_REQUIRED.
        ("__COMPAT_LAYER", "RunAsInvoker".to_string()),
    ];
    if let Some((drive, path)) = split_drive(profile) {
        overrides.push(("HOMEDRIVE", drive.to_string()));
        overrides.push(("HOMEPATH", path.to_string()));
    }
    for (name, value) in overrides {
        entries.insert(name.to_string(), (name.to_string(), value));
    }
    for &(name, value) in extra {
        entries.insert(
            name.to_ascii_uppercase(),
            (name.to_string(), value.to_string()),
        );
    }

    let mut block = Vec::with_capacity(2048);
    for (name, value) in entries.into_values() {
        // An embedded NUL would end the entry (or the block) early.
        block.extend(
            format!("{name}={value}")
                .encode_utf16()
                .filter(|&unit| unit != 0),
        );
        block.push(0);
    }
    block.push(0);
    block
}

/// Splits `C:\Users\Alice` into `("C:", r"\Users\Alice")`.
fn split_drive(path: &str) -> Option<(&str, &str)> {
    let bytes = path.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\' {
        Some(path.split_at(2))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(block: &[u16]) -> Vec<String> {
        assert!(block.ends_with(&[0, 0]), "block must end with a double NUL");
        block[..block.len() - 2]
            .split(|&unit| unit == 0)
            .map(String::from_utf16_lossy)
            .collect()
    }

    fn host() -> Vec<(String, String)> {
        [
            ("windir", r"C:\WINDOWS"),
            ("Path", r"C:\WINDOWS\system32;C:\WINDOWS"),
            ("SystemRoot", r"C:\WINDOWS"),
            ("USERPROFILE", r"C:\WINDOWS\system32\config\systemprofile"),
            (
                "APPDATA",
                r"C:\WINDOWS\system32\config\systemprofile\AppData\Roaming",
            ),
            ("TEMP", r"C:\WINDOWS\TEMP"),
            ("USERNAME", "SYSTEM"),
            ("HOLT_SECRET", "broker-only"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }

    #[test]
    fn replaces_the_brokers_profile_with_the_callers() {
        let block = build_sandbox_environment(
            host(),
            "Alice",
            r"C:\Users\alice.CORP\",
            r"C:\HoltBoxes\00ff\Temp",
        );
        let got = entries(&block);

        for expected in [
            r"APPDATA=C:\Users\alice.CORP\AppData\Roaming",
            r"LOCALAPPDATA=C:\Users\alice.CORP\AppData\Local",
            "HOMEDRIVE=C:",
            r"HOMEPATH=\Users\alice.CORP",
            r"TEMP=C:\HoltBoxes\00ff\Temp",
            r"TMP=C:\HoltBoxes\00ff\Temp",
            "__COMPAT_LAYER=RunAsInvoker",
            "USERNAME=Alice",
            r"USERPROFILE=C:\Users\alice.CORP",
            // Machine-wide variables keep the broker's value and spelling.
            r"Path=C:\WINDOWS\system32;C:\WINDOWS",
            r"SystemRoot=C:\WINDOWS",
            r"windir=C:\WINDOWS",
        ] {
            assert!(got.iter().any(|e| e == expected), "missing {expected}");
        }
        assert!(
            !got.iter().any(|e| e.contains("systemprofile")),
            "LocalSystem's profile leaked: {got:?}"
        );
        assert!(!got.iter().any(|e| e.starts_with("HOLT_SECRET")));
    }

    #[test]
    fn block_is_sorted_case_insensitively_without_duplicates() {
        let block = build_sandbox_environment(host(), "Alice", r"D:\Profiles\Alice", r"C:\T");
        let names: Vec<String> = entries(&block)
            .iter()
            .map(|e| e.split('=').next().unwrap().to_ascii_uppercase())
            .collect();
        let mut sorted = names.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(names, sorted);
        assert!(
            entries(&block)
                .iter()
                .any(|e| e == r"HOMEPATH=\Profiles\Alice")
        );
    }

    #[test]
    fn empty_host_environment_still_yields_a_valid_block() {
        let block = build_sandbox_environment(Vec::new(), "Alice", r"C:\Users\Alice", r"C:\T");
        let got = entries(&block);
        assert!(got.iter().all(|e| e.contains('=') && !e.is_empty()));
        assert!(got.iter().any(|e| e == r"TEMP=C:\T"));

        // A profile path without a drive yields no HOMEDRIVE/HOMEPATH guess.
        let odd = build_sandbox_environment(Vec::new(), "Alice", r"\\server\profiles\Alice", "T");
        assert!(!entries(&odd).iter().any(|e| e.starts_with("HOME")));
    }

    #[test]
    fn embedded_nuls_cannot_split_an_entry() {
        let block = build_sandbox_environment(
            vec![("PATH".to_string(), "a\0EVIL=1".to_string())],
            "Alice",
            r"C:\Users\Alice",
            r"C:\T",
        );
        let got = entries(&block);
        assert!(got.iter().any(|e| e == "PATH=aEVIL=1"));
        assert!(!got.iter().any(|e| e.starts_with("EVIL")));
    }
}
