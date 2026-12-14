//! Active sandbox registry, Job Object reaper, and teardown synchronization.

use std::collections::BTreeMap;
use std::mem::{size_of, zeroed};
use std::ptr::null_mut;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::System::IO::{
    CreateIoCompletionPort, GetQueuedCompletionStatus, OVERLAPPED,
};
use windows_sys::Win32::System::JobObjects::{
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    JobObjectAssociateCompletionPortInformation, JobObjectBasicAccountingInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetExitCodeProcess, INFINITE, WaitForSingleObject,
};

use crate::driver::DriverPort;
use crate::rpc::BoxStats;
use crate::security::HandleGuard;

/// How long teardown waits for every process in a box's Job Object to exit
/// before giving up and leaving the box's Ring 0 policy registered.
pub const TERMINATION_TIMEOUT: Duration = Duration::from_secs(10);
const TERMINATION_POLL: Duration = Duration::from_millis(20);
/// How often the reaper rechecks detached boxes even without a completion
/// message; Job Object notifications are not guaranteed to be delivered.
const REAP_SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Owned active sandbox handles (closing `job_handle` terminates the entire tree).
pub struct ActiveBox {
    pub box_id: [u8; 16],
    pub name: String,
    pub owner_sid: String,
    pub root_pid: u32,
    pub allow_gamepads: bool,
    pub job_handle: HANDLE,
    pub process_handle: HANDLE,
    pub _desktop: Option<crate::desktop::IsolatedDesktop>,
    pub _appcontainer: Option<crate::token::AppContainerProfileGuard>,
    pub _hive_root: Option<HandleGuard>,
    /// Released by the registry's reaper once its job has no processes left.
    /// Waited boxes are released by their waiting thread instead.
    pub(crate) reap_when_empty: bool,
    /// Set while one thread is terminating the box; the box stays in the
    /// registry (and counts as active) until its policy is unregistered.
    pub(crate) releasing: bool,
}

/// How a call to [`BoxRegistry::release`] ended.
enum Release {
    Released,
    /// The registry no longer holds the box; another caller released it.
    NotHeld,
    /// Another thread is already terminating the box.
    InProgress,
}

// SAFETY: Windows kernel handles are process-global values safe to transfer across threads.
unsafe impl Send for ActiveBox {}

impl Drop for ActiveBox {
    fn drop(&mut self) {
        if !self.process_handle.is_null() && self.process_handle != INVALID_HANDLE_VALUE {
            // SAFETY: Owned Win32 handle.
            unsafe { CloseHandle(self.process_handle) };
        }
        if !self.job_handle.is_null() && self.job_handle != INVALID_HANDLE_VALUE {
            // SAFETY: Closing Job Object with `KILL_ON_JOB_CLOSE` tears down all members.
            unsafe { CloseHandle(self.job_handle) };
        }
        // Dropping `_hive_root` closes the `REG_APP_HIVE` root handle and unloads it.
        drop(self._hive_root.take());
    }
}

/// Running boxes owned by the broker, keyed by box id. Every box whose
/// processes may still be alive stays in the map so `Kill` can reach it.
/// Each box's Job Object reports to `exit_port`, so detached boxes are torn
/// down as soon as their last process exits.
pub struct BoxRegistry {
    boxes: Mutex<BTreeMap<[u8; 16], ActiveBox>>,
    exit_port: HANDLE,
}

// SAFETY: `exit_port` is a process-global completion port handle; the map is
// guarded by its mutex.
unsafe impl Send for BoxRegistry {}
// SAFETY: See `Send`; completion port handles are safe to use concurrently.
unsafe impl Sync for BoxRegistry {}

impl BoxRegistry {
    pub fn new() -> Result<Self, String> {
        // SAFETY: Creates a fresh completion port not bound to any file.
        let port = unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) };
        if port.is_null() {
            return Err(format!(
                "CreateIoCompletionPort failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(Self {
            boxes: Mutex::new(BTreeMap::new()),
            exit_port: port,
        })
    }

    pub fn lock(&self) -> MutexGuard<'_, BTreeMap<[u8; 16], ActiveBox>> {
        self.boxes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tracks a box that runs without a waiting caller; it is released once
    /// its whole process tree has exited.
    pub fn insert_detached(&self, driver: &DriverPort, mut active: ActiveBox) {
        active.reap_when_empty = true;
        self.lock().insert(active.box_id, active);
        // The tree may already have exited, in which case the zero-process
        // message arrived while the box was not yet in the registry.
        self.sweep(driver);
    }

    /// Returns all active (non-releasing) box IDs with `allow_gamepads == true`.
    pub(crate) fn active_gamepad_box_ids(&self) -> Vec<[u8; 16]> {
        self.lock()
            .values()
            .filter(|b| b.allow_gamepads && !b.releasing)
            .map(|b| b.box_id)
            .collect()
    }

    /// Duplicates an active box's `REG_APP_HIVE` root handle so callers can
    /// inspect the hive without holding the `BoxRegistry` mutex.
    pub(crate) fn duplicate_hive_root(
        &self,
        box_id: &[u8; 16],
    ) -> Result<Option<HandleGuard>, String> {
        let boxes = self.lock();
        let Some(active) = boxes.get(box_id) else {
            return Ok(None);
        };
        let Some(hive) = active._hive_root.as_ref() else {
            return Ok(None);
        };
        duplicate_handle(hive.0).map(Some)
    }

    /// Releases detached boxes whose Job Objects report zero processes.
    /// Runs for the lifetime of the broker.
    pub fn run_reaper(&self, driver: &DriverPort) {
        loop {
            let mut message = 0u32;
            let mut key = 0usize;
            let mut overlapped: *mut OVERLAPPED = null_mut();
            // SAFETY: Valid completion port; all out-pointers reference locals.
            // Messages only speed reaping up; the sweep below decides.
            unsafe {
                GetQueuedCompletionStatus(
                    self.exit_port,
                    &mut message,
                    &mut key,
                    &mut overlapped,
                    REAP_SWEEP_INTERVAL.as_millis() as u32,
                )
            };
            self.sweep(driver);
        }
    }

    fn sweep(&self, driver: &DriverPort) {
        let empty: Vec<[u8; 16]> = self
            .lock()
            .values()
            .filter(|b| b.reap_when_empty && !b.releasing)
            .filter(|b| job_active_processes(b.job_handle) == Ok(0))
            .map(|b| b.box_id)
            .collect();
        for box_id in empty {
            if let Err(e) = self.release(driver, box_id) {
                eprintln!("[holt-svc] failed releasing exited box: {e}");
            }
        }
    }

    /// Kills every process in the box's Job Object and unregisters it from
    /// `holt.sys` only after the job reports zero live processes. The box stays
    /// in the registry throughout, so it counts as active until its policy is
    /// gone. Hive unmounting and handle closure run after releasing the mutex
    /// so concurrent RPC calls never stall behind unmount retries.
    fn release(&self, driver: &DriverPort, box_id: [u8; 16]) -> Result<Release, String> {
        let job = {
            let mut boxes = self.lock();
            let Some(active) = boxes.get_mut(&box_id) else {
                return Ok(Release::NotHeld);
            };
            if active.releasing {
                return Ok(Release::InProgress);
            }
            active.releasing = true;
            active.job_handle
        };
        // `job` stays valid: the box cannot leave the registry while `releasing`.
        if let Err(e) = terminate_job_and_wait(job) {
            if let Some(active) = self.lock().get_mut(&box_id) {
                active.releasing = false;
                active.reap_when_empty = true;
            }
            return Err(format!(
                "box '{}' is still running, confinement kept: {e}",
                crate::rpc::format_box_id(&box_id)
            ));
        }
        if let Err(e) = driver.unregister_box(box_id) {
            if let Some(active) = self.lock().get_mut(&box_id) {
                active.releasing = false;
                active.reap_when_empty = true;
            }
            return Err(e);
        }
        let removed = { self.lock().remove(&box_id) };
        drop(removed);
        reclaim_box_temp(box_id);
        Ok(Release::Released)
    }

    /// Routes the job's notifications to the exit port, which wakes the reaper.
    pub(crate) fn watch_job(&self, job: HANDLE) -> Result<(), String> {
        let assoc = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
            CompletionKey: null_mut(),
            CompletionPort: self.exit_port,
        };
        // SAFETY: Valid Job Object and completion port handles; matching struct size.
        if unsafe {
            SetInformationJobObject(
                job,
                JobObjectAssociateCompletionPortInformation,
                (&assoc as *const JOBOBJECT_ASSOCIATE_COMPLETION_PORT).cast(),
                size_of::<JOBOBJECT_ASSOCIATE_COMPLETION_PORT>() as u32,
            )
        } == 0
        {
            return Err(format!(
                "SetInformationJobObject(AssociateCompletionPort) failed: Win32 error {}",
                unsafe { GetLastError() }
            ));
        }
        Ok(())
    }
}

/// Result of running a box until its root process exits.
pub struct ExitedBox {
    pub exit_code: u32,
    pub stats: Option<BoxStats>,
}

/// Inserts `active` into `boxes`, waits for its root process to exit, then
/// terminates the rest of the tree and releases the box.
pub fn wait_registered(
    driver: &DriverPort,
    boxes: &BoxRegistry,
    active: ActiveBox,
) -> Result<ExitedBox, String> {
    let box_id = active.box_id;
    // The registry owns `active`, and `Kill` may close its handles at any
    // time, so the wait uses an independent handle to the root process.
    let root = duplicate_handle(active.process_handle);
    boxes.lock().insert(box_id, active);
    let root = match root {
        Ok(h) => h,
        Err(e) => {
            return match boxes.release(driver, box_id) {
                Ok(_) => Err(e),
                Err(release_err) => Err(format!("{e}; {release_err}")),
            };
        }
    };

    // SAFETY: `root` is a valid process handle owned by this thread.
    unsafe { WaitForSingleObject(root.0, INFINITE) };
    let mut exit_code: u32 = 0;
    // SAFETY: The process has exited; querying its exit code.
    unsafe { GetExitCodeProcess(root.0, &mut exit_code) };

    let stats = driver.query_stats(box_id).ok().map(|s| BoxStats {
        active_processes: s.active_processes,
        denied_opens: s.denied_opens,
        cow_promotions: s.cow_promotions,
        tombstone_count: s.tombstone_count,
        blocked_hid_opens: s.blocked_hid_opens,
        blocked_net_flows: s.blocked_net_flows,
    });

    // `Kill` may already be tearing the box down, or be done with it.
    boxes.release(driver, box_id)?;
    Ok(ExitedBox { exit_code, stats })
}

/// Terminates the box `box_id` and releases its Ring 0 policy once every
/// process in it has exited. Boxes this broker does not hold are only
/// unregistered when the driver reports no live processes for them.
pub fn kill_box(driver: &DriverPort, boxes: &BoxRegistry, box_id: [u8; 16]) -> Result<(), String> {
    let hex = crate::rpc::format_box_id(&box_id);
    match boxes.release(driver, box_id)? {
        Release::Released => return Ok(()),
        Release::InProgress => return Err(format!("box '{hex}' is already being stopped")),
        Release::NotHeld => {}
    }
    let stats = driver
        .query_stats(box_id)
        .map_err(|e| format!("box '{hex}' is not running: {e}"))?;
    if stats.active_processes != 0 {
        return Err(format!(
            "box '{hex}' has {} live processes but no broker-owned Job Object; refusing to drop its confinement",
            stats.active_processes
        ));
    }
    driver.unregister_box(box_id)
}

/// Deletes the released box's scratch `%TEMP%` on a background thread, so a
/// large temp tree never delays the reaper or a caller waiting on the box.
fn reclaim_box_temp(box_id: [u8; 16]) {
    let hex = crate::rpc::format_box_id(&box_id);
    std::thread::spawn(move || {
        let root = std::path::Path::new(crate::box_store::HOLT_BOXES_ROOT);
        if let Err(e) = crate::box_store::remove_box_temp_in(root, &hex) {
            eprintln!("[holt-svc] {e}");
        }
    });
}

fn terminate_job_and_wait(job: HANDLE) -> Result<(), String> {
    // SAFETY: `job` is a valid Job Object handle owned by an `ActiveBox`.
    if unsafe { TerminateJobObject(job, 1) } == 0 {
        return Err(format!(
            "TerminateJobObject failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    let deadline = Instant::now() + TERMINATION_TIMEOUT;
    loop {
        let active = job_active_processes(job)?;
        if active == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{active} processes still alive {}s after TerminateJobObject",
                TERMINATION_TIMEOUT.as_secs()
            ));
        }
        std::thread::sleep(TERMINATION_POLL);
    }
}

fn job_active_processes(job: HANDLE) -> Result<u32, String> {
    let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { zeroed() };
    // SAFETY: Valid Job Object handle and matching accounting structure size.
    if unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicAccountingInformation,
            (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
            size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
            null_mut(),
        )
    } == 0
    {
        return Err(format!(
            "QueryInformationJobObject(BasicAccounting) failed: Win32 error {}",
            unsafe { GetLastError() }
        ));
    }
    Ok(info.ActiveProcesses)
}

fn duplicate_handle(handle: HANDLE) -> Result<HandleGuard, String> {
    let mut dup: HANDLE = null_mut();
    // SAFETY: Duplicates a valid handle within the current process with identical access.
    let ok = unsafe {
        DuplicateHandle(
            GetCurrentProcess(),
            handle,
            GetCurrentProcess(),
            &mut dup,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
    };
    if ok == 0 || dup.is_null() {
        return Err(format!("DuplicateHandle failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }
    Ok(HandleGuard(dup))
}
