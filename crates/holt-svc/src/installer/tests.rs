use super::*;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};
use zip::write::SimpleFileOptions;

fn temp_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let p = std::env::temp_dir().join(format!("holt-installer-{tag}-{ns}"));
    fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn validates_app_names_and_rejects_traversal_and_reserved() {
    assert_eq!(validate_app_name("my_game-1").unwrap(), "my_game-1");
    assert!(validate_app_name("").is_err());
    assert!(validate_app_name("../evil").is_err());
    assert!(validate_app_name("CON").is_err());
    assert!(validate_app_name("foo/bar").is_err());
}

#[test]
fn unpacks_valid_zip_and_rejects_zip_slip() {
    let dir = temp_dir("zip");
    let good_zip = dir.join("app.zip");
    {
        let f = File::create(&good_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("bin/app.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"hello-holt").unwrap();
        zw.finish().unwrap();
    }
    let dest = dir.join("out");
    let count = extract_zip_safely(&good_zip, &dest).unwrap();
    assert_eq!(count, 1);
    assert_eq!(
        fs::read_to_string(dest.join("bin").join("app.txt")).unwrap(),
        "hello-holt"
    );

    let evil_zip = dir.join("evil.zip");
    {
        let f = File::create(&evil_zip).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.start_file("../escape.txt", SimpleFileOptions::default())
            .unwrap();
        zw.write_all(b"nope").unwrap();
        zw.finish().unwrap();
    }
    let err = extract_zip_safely(&evil_zip, &dir.join("out2")).unwrap_err();
    assert!(err.contains("traversal"));

    let profile = render_installed_profile("demo", r"C:\HoltApps\demo", r"C:\HoltSaves\demo");
    let parsed = holt_policy::Profile::from_toml(&profile).unwrap();
    assert_eq!(parsed.name, "demo");
    assert!(parsed.read_only_app_dir);
    assert_eq!(parsed.app_dir.as_deref(), Some(r"C:\HoltApps\demo"));
    assert_eq!(parsed.save_paths, vec![r"C:\HoltSaves\demo".to_string()]);

    let _ = fs::remove_dir_all(&dir);
}

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) {
    let f = File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(f);
    for (name, body) in entries {
        zw.start_file(*name, SimpleFileOptions::default()).unwrap();
        zw.write_all(body).unwrap();
    }
    zw.finish().unwrap();
}

fn leftover_siblings(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect()
}

fn existing_install(root: &Path) -> PathBuf {
    let install = root.join("app");
    fs::create_dir_all(install.join("bin")).unwrap();
    fs::write(install.join("bin").join("app.txt"), b"v1").unwrap();
    fs::write(install.join("old-only.txt"), b"old").unwrap();
    install
}

#[test]
fn failed_zip_update_leaves_existing_install_untouched() {
    let root = temp_dir("staged-fail");
    let install = existing_install(&root);
    let bad = root.join("bad.zip");
    write_zip(&bad, &[("bin/app.txt", b"v2"), ("../escape.txt", b"x")]);

    let err = install_zip_staged(&bad, &install, |_| Ok(()), |_| Ok(())).unwrap_err();
    assert!(err.contains("traversal"), "{err}");
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );
    assert_eq!(fs::read(install.join("old-only.txt")).unwrap(), b"old");
    assert!(leftover_siblings(&root).is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn failed_finalize_leaves_existing_install_untouched() {
    let root = temp_dir("staged-finalize");
    let install = existing_install(&root);
    let good = root.join("good.zip");
    write_zip(&good, &[("bin/app.txt", b"v2")]);

    let err =
        install_zip_staged(&good, &install, |_| Ok(()), |_| Err("acl".to_string())).unwrap_err();
    assert_eq!(err, "acl");
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );
    assert!(leftover_siblings(&root).is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn successful_zip_update_replaces_the_whole_tree() {
    let root = temp_dir("staged-ok");
    let install = existing_install(&root);
    let good = root.join("good.zip");
    write_zip(&good, &[("bin/app.txt", b"v2"), ("new.txt", b"new")]);

    let staged = install_zip_staged(&good, &install, |_| Ok(()), |_| Ok(())).unwrap();
    assert_eq!(staged.files, 2);
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v2"
    );
    assert_eq!(fs::read(install.join("new.txt")).unwrap(), b"new");
    assert!(!install.join("old-only.txt").exists());

    let previous = staged.previous.expect("existing install moved aside");
    assert_eq!(
        fs::read(previous.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );
    remove_previous_install(&previous, &install).unwrap();
    assert!(leftover_siblings(&root).is_empty());

    let fresh = root.join("fresh");
    let staged = install_zip_staged(&good, &fresh, |_| Ok(()), |_| Ok(())).unwrap();
    assert!(staged.previous.is_none());
    assert_eq!(fs::read(fresh.join("new.txt")).unwrap(), b"new");

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn empty_zip_never_replaces_an_existing_install() {
    let root = temp_dir("staged-empty");
    let install = existing_install(&root);
    let empty = root.join("empty.zip");
    write_zip(&empty, &[]);
    let dirs_only = root.join("dirs.zip");
    {
        let f = File::create(&dirs_only).unwrap();
        let mut zw = zip::ZipWriter::new(f);
        zw.add_directory("bin/", SimpleFileOptions::default())
            .unwrap();
        zw.finish().unwrap();
    }

    for archive in [&empty, &dirs_only] {
        let err = install_zip_staged(archive, &install, |_| Ok(()), |_| Ok(())).unwrap_err();
        assert!(err.contains("no files"), "{err}");
        assert_eq!(
            fs::read(install.join("bin").join("app.txt")).unwrap(),
            b"v1"
        );
        assert_eq!(fs::read(install.join("old-only.txt")).unwrap(), b"old");
        assert!(leftover_siblings(&root).is_empty());
    }

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn failed_in_place_install_restores_the_previous_tree() {
    let root = temp_dir("inplace-fail");
    let install = existing_install(&root);

    let err = install_in_place_with_rollback(
        &install,
        |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
        |dir| {
            fs::write(dir.join("partial.dll"), b"half").unwrap();
            Err("installer exited with code 1".to_string())
        },
        |_| Ok(()),
    )
    .unwrap_err();
    assert_eq!(err, "installer exited with code 1");
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );
    assert!(!install.join("partial.dll").exists());
    assert!(leftover_siblings(&root).is_empty());

    let err = install_in_place_with_rollback(
        &install,
        |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
        |_| Ok(()),
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(err.contains("no files"), "{err}");
    assert_eq!(fs::read(install.join("old-only.txt")).unwrap(), b"old");
    assert!(leftover_siblings(&root).is_empty());

    let fresh = root.join("fresh");
    install_in_place_with_rollback(
        &fresh,
        |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
        |dir| {
            fs::write(dir.join("partial.dll"), b"half").unwrap();
            Err("boom".to_string())
        },
        |_| Ok(()),
    )
    .unwrap_err();
    assert!(!fresh.exists());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn successful_in_place_install_replaces_the_tree() {
    let root = temp_dir("inplace-ok");
    let install = existing_install(&root);

    let staged = install_in_place_with_rollback(
        &install,
        |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
        |dir| {
            fs::create_dir_all(dir.join("bin")).unwrap();
            fs::write(dir.join("bin").join("app.exe"), b"new").unwrap();
            fs::write(dir.join("readme.txt"), b"hi").unwrap();
            Ok(())
        },
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(staged.files, 2);
    assert_eq!(
        fs::read(install.join("bin").join("app.exe")).unwrap(),
        b"new"
    );
    assert!(!install.join("old-only.txt").exists());
    let previous = staged.previous.unwrap();
    assert_eq!(fs::read(previous.join("old-only.txt")).unwrap(), b"old");
    remove_previous_install(&previous, &install).unwrap();
    assert!(leftover_siblings(&root).is_empty());

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn reboot_required_exit_codes_count_as_installed() {
    for code in [0, 3010, 1641] {
        assert!(installer_succeeded(code), "code {code}");
    }
    for code in [1, 1602, 1603, 1618, 3011] {
        assert!(!installer_succeeded(code), "code {code}");
    }
}

#[test]
fn classifies_zip_7z_msi_and_inno_installers() {
    let root = temp_dir("classify");
    let z = root.join("app.zip");
    fs::write(&z, b"PK\x03\x04").unwrap();
    assert_eq!(classify_installer_source(&z).unwrap(), InstallerKind::Zip);

    let sz = root.join("app.7z");
    fs::write(&sz, b"7z\xBC\xAF\x27\x1C").unwrap();
    assert_eq!(
        classify_installer_source(&sz).unwrap(),
        InstallerKind::SevenZip
    );

    let msi = root.join("setup.msi");
    fs::write(&msi, b"\xD0\xCF\x11\xE0").unwrap();
    assert_eq!(classify_installer_source(&msi).unwrap(), InstallerKind::Msi);

    let inno = root.join("setup.exe");
    let mut payload = vec![0u8; 4096];
    payload.extend_from_slice(b"Inno Setup Setup Data (6.2.0)");
    fs::write(&inno, &payload).unwrap();
    assert_eq!(
        classify_installer_source(&inno).unwrap(),
        InstallerKind::InnoSetupExe
    );

    let generic = root.join("other.exe");
    fs::write(&generic, b"MZ\x90\x00").unwrap();
    assert_eq!(
        classify_installer_source(&generic).unwrap(),
        InstallerKind::GenericExe
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn writes_and_roundtrips_install_manifest_with_run_once() {
    let root = temp_dir("manifest");
    let manifest = InstallManifest {
        app_name: "demo".to_string(),
        method: "sandbox-shim".to_string(),
        install_dir: r"C:\HoltApps\demo".to_string(),
        files_installed: 12,
        run_entries: vec![RunOnceEntry {
            registry_key: r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
                .to_string(),
            value_name: "PostSetup".to_string(),
            command: r"C:\HoltApps\demo\finish.exe /quiet".to_string(),
        }],
    };
    write_install_manifest(&root, &manifest).unwrap();
    let raw = fs::read_to_string(root.join(INSTALL_MANIFEST_FILE)).unwrap();
    let decoded: InstallManifest = serde_json::from_str(&raw).unwrap();
    assert_eq!(decoded, manifest);
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn try_install_staged_distinguishes_extract_failure_from_fatal_and_swapped() {
    let root = temp_dir("staged-attempt");
    let install = existing_install(&root);
    let src = root.join("setup.msi");
    fs::write(&src, b"msi").unwrap();

    // Extraction failure is retryable via fallback and leaves existing install intact.
    let attempt = try_install_staged(
        &src,
        &install,
        |s| fs::create_dir_all(s).map_err(|e| e.to_string()),
        |_| Err("msiexec /a unsupported".to_string()),
        |_| Ok(()),
    );
    assert!(matches!(attempt, StagedAttempt::ExtractFailed(_)));
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );

    // Pre-swap finalize error (e.g. reparse point / ACL refusal) is fatal, not retryable.
    let attempt = try_install_staged(
        &src,
        &install,
        |s| fs::create_dir_all(s).map_err(|e| e.to_string()),
        |s| {
            fs::write(s.join("app.exe"), b"v2").unwrap();
            Ok(1)
        },
        |_| Err("refusing to freeze reparse point".to_string()),
    );
    assert!(matches!(attempt, StagedAttempt::Fatal(_)));
    assert_eq!(
        fs::read(install.join("bin").join("app.txt")).unwrap(),
        b"v1"
    );

    // Once swapped, callers finalize directly without re-running installation on error.
    let attempt = try_install_staged(
        &src,
        &install,
        |s| fs::create_dir_all(s).map_err(|e| e.to_string()),
        |s| {
            fs::write(s.join("app.exe"), b"v2").unwrap();
            Ok(1)
        },
        |_| Ok(()),
    );
    match attempt {
        StagedAttempt::Swapped(staged) => {
            assert_eq!(staged.files, 1);
            assert_eq!(fs::read(install.join("app.exe")).unwrap(), b"v2");
            if let Some(prev) = staged.previous {
                remove_previous_install(&prev, &install).unwrap();
            }
        }
        other => panic!("expected Swapped, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&root);
}

fn install_v2_from_zip(root: &Path, install: &Path) -> Result<StagedInstall, String> {
    let good = root.join("v2.zip");
    write_zip(&good, &[("bin/app.txt", b"v2")]);
    install_zip_staged(&good, install, |_| Ok(()), |_| Ok(()))
}

fn install_v2_in_place(_root: &Path, install: &Path) -> Result<StagedInstall, String> {
    install_in_place_with_rollback(
        install,
        |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
        |dir| {
            fs::create_dir_all(dir.join("bin")).map_err(|e| e.to_string())?;
            fs::write(dir.join("bin").join("app.txt"), b"v2").map_err(|e| e.to_string())
        },
        |_| Ok(()),
    )
}

#[test]
fn failing_install_rollback_cannot_undo_a_concurrent_install() {
    type Installer = fn(&Path, &Path) -> Result<StagedInstall, String>;
    let concurrent_kinds: [(&str, Installer); 2] = [
        ("zip", install_v2_from_zip),
        ("in-place", install_v2_in_place),
    ];
    for (kind, install_v2) in concurrent_kinds {
        let root = temp_dir("concurrent");
        let install = existing_install(&root);

        // A sandboxed installer is running in `install` and will fail.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel::<()>();
        let failing = {
            let install = install.clone();
            std::thread::spawn(move || {
                install_in_place_with_rollback(
                    &install,
                    |dir| fs::create_dir_all(dir).map_err(|e| e.to_string()),
                    |dir| {
                        fs::write(dir.join("partial.dll"), b"half").unwrap();
                        started_tx.send(()).unwrap();
                        let _ = finish_rx.recv();
                        Err("installer exited with code 1603".to_string())
                    },
                    |_| Ok(()),
                )
            })
        };
        started_rx.recv().unwrap();

        let concurrent = install_v2(&root, &install);
        finish_tx.send(()).unwrap();
        let err = failing.join().unwrap().unwrap_err();
        assert!(err.contains("1603"), "{kind}: {err}");

        // A concurrent install that reported success must still be live
        // after the failing install rolled back.
        if concurrent.is_ok() {
            assert_eq!(
                fs::read(install.join("bin").join("app.txt")).unwrap(),
                b"v2",
                "{kind}: the failing install's rollback removed a successful concurrent install"
            );
        }
        let refused = concurrent.unwrap_err();
        assert!(refused.contains("already in progress"), "{kind}: {refused}");
        assert_eq!(
            fs::read(install.join("bin").join("app.txt")).unwrap(),
            b"v1"
        );
        assert!(!install.join("partial.dll").exists());
        assert!(leftover_siblings(&root).is_empty(), "{kind}");

        // Once the failing install has finished, the same install goes through.
        let staged = install_v2(&root, &install).unwrap();
        assert_eq!(
            fs::read(install.join("bin").join("app.txt")).unwrap(),
            b"v2"
        );
        remove_previous_install(&staged.previous.unwrap(), &install).unwrap();
        assert!(leftover_siblings(&root).is_empty(), "{kind}");

        let _ = fs::remove_dir_all(&root);
    }
}

#[test]
fn detects_primary_game_exe_and_renders_default_exe() {
    let root = temp_dir("detect-exe");
    fs::create_dir_all(root.join("_Redist")).unwrap();
    fs::create_dir_all(root.join("Binaries").join("Win64")).unwrap();
    fs::write(root.join("unins000.exe"), vec![0u8; 4096]).unwrap();
    fs::write(root.join("UnityCrashHandler64.exe"), vec![0u8; 4096]).unwrap();
    fs::write(
        root.join("_Redist").join("vcredist_x64.exe"),
        vec![0u8; 8192],
    )
    .unwrap();
    fs::write(
        root.join("Binaries")
            .join("Win64")
            .join("CyberGame-Win64-Shipping.exe"),
        vec![0u8; 3 * 1024 * 1024],
    )
    .unwrap();
    fs::write(root.join("Launcher.exe"), vec![0u8; 64 * 1024]).unwrap();

    let primary = detect_primary_exe(&root, "cybergame").unwrap();
    assert!(
        primary
            .file_name()
            .unwrap()
            .to_string_lossy()
            .eq_ignore_ascii_case("CyberGame-Win64-Shipping.exe"),
        "unexpected primary: {}",
        primary.display()
    );

    let cands = scan_candidate_exes(&root, "cybergame");
    assert_eq!(cands.len(), 2);

    // A tiny stub whose one-letter name happens to occur in the hint must not
    // outrank the real binary.
    fs::write(root.join("e.exe"), vec![0u8; 512]).unwrap();
    let primary = detect_primary_exe(&root, "cybergame").unwrap();
    assert!(
        primary.ends_with("CyberGame-Win64-Shipping.exe"),
        "unexpected primary: {}",
        primary.display()
    );

    let rendered = render_installed_profile_with_exe(
        "cybergame",
        r"C:\HoltApps\cybergame",
        r"C:\HoltSaves\cybergame",
        Some(r"C:\HoltApps\cybergame\Binaries\Win64\CyberGame-Win64-Shipping.exe"),
    );
    let parsed = holt_policy::Profile::from_toml(&rendered).unwrap();
    assert_eq!(
        parsed.default_exe.as_deref(),
        Some(r"C:\HoltApps\cybergame\Binaries\Win64\CyberGame-Win64-Shipping.exe")
    );

    let _ = fs::remove_dir_all(&root);
}
