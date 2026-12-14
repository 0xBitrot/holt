//! Fail-closed suspended-birth launcher: Low-IL Restricted Token or per-box
//! AppContainer, Job Object quotas & UI limits, mitigation policies, and
//! kernel `RegisterBox` handshake prior to `ResumeThread`.

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use holt_policy::{
    ExpansionContext, MitigationPolicy, MountRule, Profile, ProfileMountMode, ProfileTier,
    ResourceLimits, TokenModel, compile_profile, resolve_default_exe,
};
use windows_sys::Win32::Foundation::{CloseHandle, FILETIME, GetLastError, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::Security::SECURITY_CAPABILITIES;
use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation, SetInformationJobObject,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Memory::{MEM_COMMIT, MEM_RESERVE, PAGE_READWRITE, VirtualAllocEx};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CreateProcessAsUserW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetProcessTimes, InitializeProcThreadAttributeList,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, QueueUserAPC, ResumeThread,
    STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use crate::box_registry::{ActiveBox, BoxRegistry, TERMINATION_TIMEOUT};
use crate::driver::{DriverPort, to_wide_nul};
use crate::security::{HandleGuard, apply_protected_sddl, create_dir_with_sddl};
use crate::token::{
    AppContainerProfileGuard, create_low_il_restricted_token, duplicate_primary_user_token,
    lookup_token_profile_dir, open_caller_token_from_pipe, query_token_session_id,
};

const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: usize = 0x0002_0007;
const CREATE_UNICODE_ENVIRONMENT: u32 = 0x0000_0400;
const PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON: u64 = 1u64 << 24;
const PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON: u64 = 1u64 << 28;
const PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON: u64 = 1u64 << 36;
const PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON: u64 = 1u64 << 52;
const PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON: u64 = 1u64 << 56;

static BOX_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Launches `exe_path` inside a newly registered Ring 0 sandbox on behalf of the
/// connected named-pipe caller with zero user-mode DLL injection.
///
/// An empty `exe_path` launches the profile's `default_exe`. Without a `cwd`
/// the process starts in its executable's directory, as it would from
/// Explorer; the broker's own working directory (`System32`) is never used.
#[allow(clippy::too_many_arguments)]
pub(crate) fn launch_sandboxed(
    driver: &DriverPort,
    registry: &BoxRegistry,
    caller_pipe: HANDLE,
    caller_pid: u32,
    profile_toml: &str,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
) -> Result<ActiveBox, String> {
    launch_sandboxed_with_shim(
        driver,
        registry,
        caller_pipe,
        caller_pid,
        profile_toml,
        exe_path,
        args,
        cwd,
        None,
    )
}

/// Launches `exe_path` inside a newly registered Ring 0 sandbox, optionally
/// queueing the opt-in installer shim DLL on the suspended primary thread
/// (used exclusively by `holt install --shim`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn launch_sandboxed_with_shim(
    driver: &DriverPort,
    registry: &BoxRegistry,
    caller_pipe: HANDLE,
    caller_pid: u32,
    profile_toml: &str,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
    install_shim_dll: Option<&Path>,
) -> Result<ActiveBox, String> {
    let mut profile = Profile::from_toml(profile_toml).map_err(|e| e.to_string())?;
    profile
        .tier
        .ensure_launchable()
        .map_err(|e| e.to_string())?;
    profile
        .token
        .ensure_launchable()
        .map_err(|e| e.to_string())?;

    let (caller_token, username, owner_sid) = open_caller_token_from_pipe(caller_pipe)?;
    let _token_guard = HandleGuard(caller_token);

    let ctx = build_expansion_context(&username, lookup_token_profile_dir(caller_token))?;

    let default_exe;
    let exe_path = if exe_path.trim().is_empty() {
        default_exe = resolve_default_exe(
            profile.default_exe.as_deref(),
            profile.app_dir.as_deref(),
            &ctx,
        )
        .map_err(|e| e.to_string())?
        .ok_or_else(|| {
            "no executable was given and the profile does not set default_exe".to_string()
        })?;
        default_exe.as_str()
    } else {
        exe_path
    };
    crate::anticheat::check_kernel_anticheat(Path::new(exe_path))?;
    let cwd = cwd.or_else(|| win_parent_dir(exe_path));

    let box_id = generate_box_id(caller_pid);
    let box_id_hex = crate::rpc::format_box_id(&box_id);

    let mut pending = PendingLaunch::new(
        driver,
        registry,
        box_id,
        create_job_object(&profile.limits)?,
        owner_sid,
    );
    registry.watch_job(pending.job)?;

    let require_interactive = profile.tier == ProfileTier::SecureDesktop;
    let (launch_token, ac_sid_str) = match profile.token {
        TokenModel::RestrictedLow => (
            create_low_il_restricted_token(
                caller_token,
                &pending.owner_sid,
                &username,
                require_interactive,
            )?,
            None,
        ),
        TokenModel::Appcontainer => {
            let ac = AppContainerProfileGuard::create(&box_id_hex)?;
            let ac_sid = ac.sid_string()?;
            pending.appcontainer = Some(ac);
            let primary = duplicate_primary_user_token(
                caller_token,
                &pending.owner_sid,
                &username,
                require_interactive,
            )?;
            (primary, Some(ac_sid))
        }
    };
    let _launch_token_guard = HandleGuard(launch_token);

    pending.box_dir = Some(format!(r"C:\HoltBoxes\{box_id_hex}"));
    prepare_box_delta_dirs(&box_id_hex, &pending.owner_sid, ac_sid_str.as_deref())?;

    // Mount per-box host portal directories (`Portal\In` ReadOnly, `Portal\Out` DirectRw)
    // and isolated per-box `%TEMP%` scratch directory (`Temp` DirectRw).
    let box_temp_dir = format!(r"C:\HoltBoxes\{box_id_hex}\Temp");
    profile.mounts.push(MountRule {
        path: format!(r"C:\HoltBoxes\{box_id_hex}\Portal\In"),
        mode: ProfileMountMode::ReadOnly,
    });
    profile.mounts.push(MountRule {
        path: format!(r"C:\HoltBoxes\{box_id_hex}\Portal\Out"),
        mode: ProfileMountMode::DirectRw,
    });
    profile.mounts.push(MountRule {
        path: box_temp_dir.clone(),
        mode: ProfileMountMode::DirectRw,
    });
    let compiled = compile_profile(&profile, &ctx).map_err(|e| e.to_string())?;
    pending.name = compiled.name.clone();
    pending.allow_gamepads = compiled.allow_gamepads;
    // Recorded so a stopped box can still be listed under its profile's name.
    write_locked_box_file(
        &format!(r"C:\HoltBoxes\{box_id_hex}"),
        crate::box_store::BOX_NAME_FILE,
        &compiled.name,
    )?;

    // Declared after `pending` so a failed launch drops the hive root handle
    // before `pending` removes the box directory that holds the hive file.
    let hive_guard = crate::reg_hive::mount_box_hive(&box_id_hex)?;
    let hive_root_handle = hive_guard.0 as usize as u64;
    pending.hive_root = Some(hive_guard);
    let box_root_nt = format!(
        r"{}\HoltBoxes\{}",
        ctx.drive_map
            .get(&'C')
            .cloned()
            .unwrap_or_else(|| r"\Device\HarddiskVolume3".to_string()),
        box_id_hex
    );

    let launch_session = query_token_session_id(launch_token)?;
    pending.desktop = if profile.tier == ProfileTier::SecureDesktop {
        Some(crate::desktop::create_isolated_desktop(
            &box_id_hex,
            &pending.owner_sid,
            launch_session,
        )?)
    } else {
        None
    };
    let desktop_spec = match pending.desktop.as_ref() {
        Some(d) => Some(d.desktop_spec.as_str()),
        None if launch_session == 0 => None,
        None => Some(r"WinSta0\Default"),
    };

    let env_block = crate::env_block::build_sandbox_environment(
        std::env::vars(),
        &username,
        &ctx.user_profile,
        &box_temp_dir,
    );
    let ac_sid_ptr = pending.appcontainer.as_ref().map(|ac| ac.sid_ptr());
    let pi = spawn_suspended(
        launch_token,
        exe_path,
        args,
        cwd,
        desktop_spec,
        &env_block,
        &compiled.mitigations,
        ac_sid_ptr,
    )?;
    pending.process = pi.hProcess;
    pending.root_pid = pi.dwProcessId;
    let _thread_guard = HandleGuard(pi.hThread);

    // Assign to Job Object before applying session-bound UI restrictions or resuming.
    // SAFETY: `pending.job` and `pi.hProcess` are valid handles for the suspended process.
    if unsafe { AssignProcessToJobObject(pending.job, pi.hProcess) } == 0 {
        return Err(format!(
            "AssignProcessToJobObject failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    apply_job_ui_restrictions(pending.job)?;
    let creation_time = query_process_creation_time(pi.hProcess)?;

    // Register with `holt.sys` BEFORE resuming thread. Fail closed on any error.
    driver.register_box(
        box_id,
        pi.dwProcessId,
        pi.dwThreadId,
        creation_time,
        hive_root_handle,
        compiled.network,
        compiled.tier,
        &box_root_nt,
        compiled.policy_blob(),
    )?;
    pending.registered = true;

    // Push the verified gamepad HID allowlist (never keyboards, mice, or FIDO2)
    // before resuming the sandboxed process. A box registers with an empty
    // allowlist, so profiles without `allow_gamepads` never send one.
    if compiled.allow_gamepads {
        let allowed_hid = crate::hid::enumerate_allowed_gamepads();
        let _ = driver.update_hid_allowlist(box_id, &allowed_hid);
    }

    if let Some(shim_path) = install_shim_dll {
        queue_install_shim_apc(pi.hProcess, pi.hThread, shim_path)?;
    }

    // Resume suspended root process now that Ring 0 policy is active.
    // SAFETY: `pi.hThread` is the primary thread of the newly confined process.
    if unsafe { ResumeThread(pi.hThread) } == u32::MAX {
        return Err(format!("ResumeThread failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    Ok(pending.into_active_box())
}

/// Owns everything a launch creates until it is handed to an [`ActiveBox`].
/// Dropping it on any failure path terminates the root process; if the root
/// exits within [`TERMINATION_TIMEOUT`], it unregisters from `holt.sys` and
/// deletes all launch artifacts. If termination times out after registration,
/// it hands the box to [`BoxRegistry`] so the driver keeps valid references
/// until the reaper confirms the process tree has exited.
struct PendingLaunch<'a> {
    driver: &'a DriverPort,
    registry: &'a BoxRegistry,
    box_id: [u8; 16],
    name: String,
    owner_sid: String,
    root_pid: u32,
    allow_gamepads: bool,
    job: HANDLE,
    process: HANDLE,
    registered: bool,
    box_dir: Option<String>,
    desktop: Option<crate::desktop::IsolatedDesktop>,
    appcontainer: Option<AppContainerProfileGuard>,
    hive_root: Option<HandleGuard>,
}

impl<'a> PendingLaunch<'a> {
    fn new(
        driver: &'a DriverPort,
        registry: &'a BoxRegistry,
        box_id: [u8; 16],
        job: HANDLE,
        owner_sid: String,
    ) -> Self {
        Self {
            driver,
            registry,
            box_id,
            name: String::new(),
            owner_sid,
            root_pid: 0,
            allow_gamepads: false,
            job,
            process: null_mut(),
            registered: false,
            box_dir: None,
            desktop: None,
            appcontainer: None,
            hive_root: None,
        }
    }

    /// Moves all launch handles and guards into an [`ActiveBox`] and disarms cleanup.
    fn into_active_box(mut self) -> ActiveBox {
        let active = ActiveBox {
            box_id: self.box_id,
            name: std::mem::take(&mut self.name),
            owner_sid: std::mem::take(&mut self.owner_sid),
            root_pid: self.root_pid,
            allow_gamepads: self.allow_gamepads,
            job_handle: std::mem::replace(&mut self.job, null_mut()),
            process_handle: std::mem::replace(&mut self.process, null_mut()),
            _desktop: self.desktop.take(),
            _appcontainer: self.appcontainer.take(),
            _hive_root: self.hive_root.take(),
            reap_when_empty: false,
            releasing: false,
        };
        self.registered = false;
        self.box_dir = None;
        active
    }
}

impl Drop for PendingLaunch<'_> {
    fn drop(&mut self) {
        let mut root_gone = true;
        if !self.process.is_null() {
            // SAFETY: Owned handle to the root process.
            unsafe {
                TerminateProcess(self.process, 1);
                root_gone =
                    WaitForSingleObject(self.process, TERMINATION_TIMEOUT.as_millis() as u32)
                        == WAIT_OBJECT_0;
            }
        }
        if self.registered && !root_gone {
            // Hand the still-dying registered box to the reaper so `unregister_box`,
            // `hive_root`, `appcontainer`, `desktop`, and `box_dir` stay intact
            // until the kernel/OS confirms the process tree has exited.
            let active = ActiveBox {
                box_id: self.box_id,
                name: std::mem::take(&mut self.name),
                owner_sid: std::mem::take(&mut self.owner_sid),
                root_pid: self.root_pid,
                allow_gamepads: self.allow_gamepads,
                job_handle: std::mem::replace(&mut self.job, null_mut()),
                process_handle: std::mem::replace(&mut self.process, null_mut()),
                _desktop: self.desktop.take(),
                _appcontainer: self.appcontainer.take(),
                _hive_root: self.hive_root.take(),
                reap_when_empty: true,
                releasing: false,
            };
            self.registered = false;
            self.box_dir = None;
            self.registry.insert_detached(self.driver, active);
            return;
        }
        if !self.process.is_null() {
            // SAFETY: Owned Win32 process handle.
            unsafe { CloseHandle(self.process) };
        }
        if self.registered {
            let _ = self.driver.unregister_box(self.box_id);
        }
        if !self.job.is_null() {
            // SAFETY: Owned Job Object handle (`KILL_ON_JOB_CLOSE`).
            unsafe { CloseHandle(self.job) };
        }
        drop(self.desktop.take());
        drop(self.appcontainer.take());
        drop(self.hive_root.take());
        if let Some(dir) = self.box_dir.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

fn create_job_object(limits: &ResourceLimits) -> Result<HANDLE, String> {
    // SAFETY: Creates an unnamed local Job Object.
    let job = unsafe { CreateJobObjectW(null(), null()) };
    if job.is_null() {
        return Err(format!("CreateJobObjectW failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    let job_guard = HandleGuard(job);

    let mut ext: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    ext.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(mb) = limits.memory_limit_mb {
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
    }
    if let Some(max_procs) = limits.max_processes {
        ext.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.BasicLimitInformation.ActiveProcessLimit = max_procs;
    }

    // SAFETY: Valid Job Object handle and matching `JOBOBJECT_EXTENDED_LIMIT_INFORMATION`.
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&ext as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    } == 0
    {
        return Err(format!(
            "SetInformationJobObject(Extended) failed: {}",
            unsafe { GetLastError() }
        ));
    }

    if let Some(pct) = limits.cpu_rate_percent {
        let mut cpu: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION = unsafe { zeroed() };
        cpu.ControlFlags =
            JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        cpu.Anonymous.CpuRate = pct.clamp(1, 100) * 100;
        // SAFETY: Valid Job Object handle and matching `JOBOBJECT_CPU_RATE_CONTROL_INFORMATION`.
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectCpuRateControlInformation,
                (&cpu as *const JOBOBJECT_CPU_RATE_CONTROL_INFORMATION).cast(),
                size_of::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>() as u32,
            )
        } == 0
        {
            return Err(format!(
                "SetInformationJobObject(CpuRateControl) failed: {}",
                unsafe { GetLastError() }
            ));
        }
    }

    std::mem::forget(job_guard);
    Ok(job)
}

fn apply_job_ui_restrictions(job: HANDLE) -> Result<(), String> {
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: JOB_OBJECT_UILIMIT_READCLIPBOARD
            | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
            | JOB_OBJECT_UILIMIT_GLOBALATOMS
            | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
            | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
            | JOB_OBJECT_UILIMIT_EXITWINDOWS
            | JOB_OBJECT_UILIMIT_HANDLES,
    };
    // SAFETY: Valid Job Object handle already bound to the target session.
    if unsafe {
        SetInformationJobObject(
            job,
            JobObjectBasicUIRestrictions,
            (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
            size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as u32,
        )
    } == 0
    {
        let err = unsafe { GetLastError() };
        return Err(format!("SetInformationJobObject(UI) failed: {err}"));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn spawn_suspended(
    token: HANDLE,
    exe_path: &str,
    args: &[String],
    cwd: Option<&str>,
    desktop_spec: Option<&str>,
    env_block: &[u16],
    mitigations: &MitigationPolicy,
    appcontainer_sid: Option<*mut c_void>,
) -> Result<PROCESS_INFORMATION, String> {
    let attr_count = if appcontainer_sid.is_some() { 2 } else { 1 };
    let mut attr_size: usize = 0;
    // SAFETY: Queries required byte size for 1 or 2 thread attributes.
    unsafe { InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut attr_size) };
    let mut attr_buf = vec![0u8; attr_size.max(128)];
    let attr_list = attr_buf.as_mut_ptr().cast();

    // SAFETY: Initializes attribute list inside properly sized `attr_buf`.
    if unsafe { InitializeProcThreadAttributeList(attr_list, attr_count, 0, &mut attr_size) } == 0 {
        return Err("InitializeProcThreadAttributeList failed".to_string());
    }

    let mut mitigation_policy: u64 =
        PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON
            | PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON;
    if !mitigations.allow_low_label_image_loads {
        mitigation_policy |= PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;
    }
    if mitigations.disable_win32k_syscalls {
        mitigation_policy |=
            PROCESS_CREATION_MITIGATION_POLICY_WIN32K_SYSTEM_CALL_DISABLE_ALWAYS_ON;
    }
    if mitigations.disallow_dynamic_code {
        mitigation_policy |= PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON;
    }

    // SAFETY: `mitigation_policy` remains live on the stack until after `CreateProcessAsUserW`.
    if unsafe {
        UpdateProcThreadAttribute(
            attr_list,
            0,
            PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
            (&mut mitigation_policy as *mut u64).cast(),
            size_of::<u64>(),
            null_mut(),
            null_mut(),
        )
    } == 0
    {
        unsafe { DeleteProcThreadAttributeList(attr_list) };
        return Err("UpdateProcThreadAttribute(MITIGATION_POLICY) failed".to_string());
    }

    let mut sec_caps = appcontainer_sid.map(|sid| SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: null_mut(),
        CapabilityCount: 0,
        Reserved: 0,
    });
    if let Some(ref mut caps) = sec_caps {
        // SAFETY: `caps` and its `AppContainerSid` remain valid until after `CreateProcessAsUserW`.
        if unsafe {
            UpdateProcThreadAttribute(
                attr_list,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (caps as *mut SECURITY_CAPABILITIES).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null_mut(),
            )
        } == 0
        {
            let err = unsafe { GetLastError() };
            unsafe { DeleteProcThreadAttributeList(attr_list) };
            return Err(format!(
                "UpdateProcThreadAttribute(SECURITY_CAPABILITIES) failed: Win32 error {err}"
            ));
        }
    }

    let mut desktop = desktop_spec.map(to_wide_nul);
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.lpDesktop = desktop.as_mut().map_or(null_mut(), |v| v.as_mut_ptr());
    si.lpAttributeList = attr_list;

    let app_wide = to_wide_nul(exe_path);
    let mut cmdline = to_wide_nul(&crate::cmdline::build_command_line(exe_path, args));
    let cwd_wide = cwd.map(to_wide_nul);
    let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };

    // SAFETY: Valid primary token, NUL-terminated UTF-16 paths, and
    // initialized `STARTUPINFOEXW`. Process is created `CREATE_SUSPENDED`.
    let ok = unsafe {
        CreateProcessAsUserW(
            token,
            app_wide.as_ptr(),
            cmdline.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_SUSPENDED
                | CREATE_NO_WINDOW
                | CREATE_UNICODE_ENVIRONMENT
                | EXTENDED_STARTUPINFO_PRESENT,
            env_block.as_ptr().cast(),
            cwd_wide.as_ref().map_or(null(), |v| v.as_ptr()),
            &si.StartupInfo,
            &mut pi,
        )
    };
    let err = if ok == 0 {
        unsafe { GetLastError() }
    } else {
        0
    };
    // SAFETY: Attribute list is no longer needed after `CreateProcessAsUserW` returns.
    unsafe { DeleteProcThreadAttributeList(attr_list) };

    if ok == 0 {
        return Err(format!(
            "CreateProcessAsUserW({exe_path}) failed: Win32 error {err}"
        ));
    }
    Ok(pi)
}

fn query_process_creation_time(process: HANDLE) -> Result<u64, String> {
    let mut ctime: FILETIME = unsafe { zeroed() };
    let mut etime: FILETIME = unsafe { zeroed() };
    let mut ktime: FILETIME = unsafe { zeroed() };
    let mut utime: FILETIME = unsafe { zeroed() };
    // SAFETY: `process` is a valid process handle.
    if unsafe { GetProcessTimes(process, &mut ctime, &mut etime, &mut ktime, &mut utime) } == 0 {
        return Err(format!("GetProcessTimes failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(((ctime.dwHighDateTime as u64) << 32) | (ctime.dwLowDateTime as u64))
}

/// Returns the directory holding `exe_path`, or `None` for a bare file name.
fn win_parent_dir(exe_path: &str) -> Option<&str> {
    let idx = exe_path.rfind('\\')?;
    let parent = &exe_path[..idx];
    match parent.len() {
        0 => None,
        // `C:` alone names the drive's current directory, not its root.
        2 if parent.ends_with(':') => Some(&exe_path[..idx + 1]),
        _ => Some(parent),
    }
}

/// Builds the caller's path-expansion context: the live DOS drive map plus
/// the caller's real profile folder when Windows reports one, falling back to
/// `C:\Users\<username>` otherwise.
fn build_expansion_context(
    username: &str,
    profile_dir: Option<String>,
) -> Result<ExpansionContext, String> {
    let mut drive_map = BTreeMap::new();
    for letter in 'A'..='Z' {
        let dos = to_wide_nul(&format!("{letter}:"));
        let mut target = [0u16; 512];
        // SAFETY: Valid NUL-terminated DOS drive name and UTF-16 output buffer.
        let len =
            unsafe { QueryDosDeviceW(dos.as_ptr(), target.as_mut_ptr(), target.len() as u32) };
        if len > 0 {
            let first_nul = target.iter().position(|&c| c == 0).unwrap_or(len as usize);
            let nt_dev = String::from_utf16_lossy(&target[..first_nul]);
            if nt_dev.starts_with(r"\Device\") {
                drive_map.insert(letter, nt_dev);
            }
        }
    }
    let c_vol = drive_map
        .get(&'C')
        .cloned()
        .ok_or_else(|| "could not resolve C: to an NT device path".to_string())?;
    let mut ctx = ExpansionContext::standard_windows(username, &c_vol);
    ctx.drive_map = drive_map;
    if let Some(dir) = profile_dir {
        ctx.set_user_profile(&dir);
    }
    Ok(ctx)
}

fn prepare_box_delta_dirs(
    box_id_hex: &str,
    owner_sid: &str,
    extra_sid: Option<&str>,
) -> Result<(), String> {
    // Parent `C:\HoltBoxes` allows traverse for authenticated users (`RX`); per-box
    // directories are scoped strictly to `SYSTEM`, `Administrators`, `owner_sid`,
    // and (for AppContainer boxes) that specific box's AppContainer SID.
    create_dir_with_sddl(
        r"C:\HoltBoxes",
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;;GRGX;;;AU)",
    )?;
    let box_dir = format!(r"C:\HoltBoxes\{box_id_hex}");
    let extra_rw = extra_sid
        .map(|s| format!("(A;OICI;GA;;;{s})"))
        .unwrap_or_default();
    let extra_ro = extra_sid
        .map(|s| format!("(A;OICI;GRGX;;;{s})"))
        .unwrap_or_default();
    let owner_low_rw_sddl = format!(
        "D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GA;;;{owner_sid}){extra_rw}S:(ML;OICI;NW;;;LW)"
    );
    let owner_ro_sddl =
        format!("D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)(A;OICI;GRGX;;;{owner_sid}){extra_ro}");
    create_dir_with_sddl(&box_dir, &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\FS"), &owner_low_rw_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal"), &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal\In"), &owner_ro_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Portal\Out"), &owner_low_rw_sddl)?;
    create_dir_with_sddl(&format!(r"{box_dir}\Temp"), &owner_low_rw_sddl)?;
    write_locked_box_file(&box_dir, crate::box_store::OWNER_SID_FILE, owner_sid)?;
    Ok(())
}

/// Writes a broker-owned metadata file (`owner.sid`, `box.name`) into the box
/// directory under a `SYSTEM`/`Administrators`-only DACL, so neither the
/// sandbox nor another unprivileged user can spoof what the broker recorded.
fn write_locked_box_file(box_dir: &str, file_name: &str, contents: &str) -> Result<(), String> {
    let path = format!(r"{box_dir}\{file_name}");
    std::fs::write(&path, contents).map_err(|e| format!("failed writing {path}: {e}"))?;
    apply_protected_sddl(Path::new(&path), "D:P(A;;GA;;;SY)(A;;GA;;;BA)", false)
}

fn queue_install_shim_apc(
    process_handle: HANDLE,
    thread_handle: HANDLE,
    shim_dll_path: &Path,
) -> Result<(), String> {
    let dll_wide = to_wide_nul(&shim_dll_path.to_string_lossy());
    let byte_len = dll_wide.len() * size_of::<u16>();

    // SAFETY: Allocates RW-only (non-executable) memory in the suspended installer
    // process to hold the NUL-terminated UTF-16 path to `holt-shim.dll`.
    let remote = unsafe {
        VirtualAllocEx(
            process_handle,
            null_mut(),
            byte_len,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_READWRITE,
        )
    };
    if remote.is_null() {
        return Err(format!("VirtualAllocEx failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    let mut written = 0usize;
    // SAFETY: Writes exact `byte_len` UTF-16 path into the remote RW allocation.
    let ok = unsafe {
        WriteProcessMemory(
            process_handle,
            remote,
            dll_wide.as_ptr().cast(),
            byte_len,
            &mut written,
        )
    };
    if ok == 0 || written != byte_len {
        return Err(format!(
            "WriteProcessMemory failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }

    let k32 = to_wide_nul("kernel32.dll");
    // SAFETY: `kernel32.dll` is mapped at identical base across x64 processes in a boot session.
    let hmod = unsafe { GetModuleHandleW(k32.as_ptr()) };
    if hmod.is_null() {
        return Err("GetModuleHandleW(kernel32.dll) failed".to_string());
    }
    // SAFETY: Resolves `LoadLibraryW` entrypoint in `kernel32.dll`.
    let load_lib = unsafe { GetProcAddress(hmod, c"LoadLibraryW".as_ptr().cast::<u8>()) };
    let Some(load_lib_fn) = load_lib else {
        return Err("GetProcAddress(LoadLibraryW) failed".to_string());
    };

    // SAFETY: `LoadLibraryW` takes one `LPCWSTR` argument, matching `PAPCFUNC(ULONG_PTR)`;
    // the APC executes inside `LdrInitializeThunk` before the installer entrypoint runs.
    let apc: unsafe extern "system" fn(usize) = unsafe { core::mem::transmute(load_lib_fn) };
    let queued = unsafe { QueueUserAPC(Some(apc), thread_handle, remote as usize) };
    if queued == 0 {
        return Err(format!("QueueUserAPC failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(())
}

fn generate_box_id(caller_pid: u32) -> [u8; 16] {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = BOX_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut id = [0u8; 16];
    id[0..8].copy_from_slice(&nanos.to_le_bytes());
    id[8..12].copy_from_slice(&caller_pid.to_le_bytes());
    id[12..16].copy_from_slice(&(seq as u32).to_le_bytes());
    id
}
