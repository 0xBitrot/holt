//! Fallible non-paged pool primitives: [`PoolArc`], [`KernelPushLock`],
//! kernel hive-root handles, and raw boxed completion contexts.

use alloc::alloc::{alloc, dealloc};
use alloc::vec::Vec;
use core::alloc::Layout;
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering, fence};

use super::super::ffi::{
    FltAcquirePushLockExclusive, FltDeletePushLock, FltInitializePushLock, FltReleasePushLock,
    KeEnterCriticalRegion, KeLeaveCriticalRegion, ZwClose,
};

#[repr(C)]
struct PoolArcInner<T> {
    refs: AtomicUsize,
    value: T,
}

/// Fallible non-paged reference-counted pointer returning `None` on pool exhaustion.
pub struct PoolArc<T> {
    ptr: NonNull<PoolArcInner<T>>,
}

// SAFETY: `PoolArc<T>` enforces synchronized sharing via `T: Send + Sync`.
unsafe impl<T: Send + Sync> Send for PoolArc<T> {}
// SAFETY: Atomic reference count allows shared access across threads.
unsafe impl<T: Send + Sync> Sync for PoolArc<T> {}

impl<T> PoolArc<T> {
    /// Allocates `PoolArcInner<T>` at its pinned heap address and runs `init`
    /// in place (required for self-referential kernel sync objects like `EX_PUSH_LOCK`).
    pub fn try_new_init(value: T, init: impl FnOnce(&T)) -> Option<Self> {
        // SAFETY: `PoolArcInner<T>` is non-zero-sized; global allocator returns null on OOM.
        let raw = unsafe { alloc(Layout::new::<PoolArcInner<T>>()) }.cast::<PoolArcInner<T>>();
        let ptr = NonNull::new(raw)?;
        // SAFETY: `ptr` is uniquely owned and aligned for `PoolArcInner<T>`.
        unsafe {
            ptr.as_ptr().write(PoolArcInner {
                refs: AtomicUsize::new(1),
                value,
            });
            init(&ptr.as_ref().value);
        }
        Some(Self { ptr })
    }

    pub fn into_raw(self) -> *mut core::ffi::c_void {
        let raw = self.ptr.as_ptr().cast();
        core::mem::forget(self);
        raw
    }

    /// # Safety
    /// `raw` must originate from [`PoolArc::into_raw`] and be reclaimed once.
    pub unsafe fn from_raw(raw: *mut core::ffi::c_void) -> Self {
        Self {
            // SAFETY: Caller guarantees `raw` is a non-null pointer from `into_raw`.
            ptr: unsafe { NonNull::new_unchecked(raw.cast()) },
        }
    }
}

impl<T> Clone for PoolArc<T> {
    fn clone(&self) -> Self {
        // SAFETY: Live `PoolArcInner<T>` while `self` holds a reference.
        unsafe { self.ptr.as_ref() }
            .refs
            .fetch_add(1, Ordering::Relaxed);
        Self { ptr: self.ptr }
    }
}

impl<T> core::ops::Deref for PoolArc<T> {
    type Target = T;

    fn deref(&self) -> &T {
        // SAFETY: Valid initialized `value` for the lifetime of `self`.
        unsafe { &self.ptr.as_ref().value }
    }
}

impl<T> Drop for PoolArc<T> {
    fn drop(&mut self) {
        // SAFETY: Live `PoolArcInner<T>` until refcount transitions `1 -> 0`.
        if unsafe { self.ptr.as_ref() }
            .refs
            .fetch_sub(1, Ordering::Release)
            == 1
        {
            fence(Ordering::Acquire);
            // SAFETY: Last owner drops `T` then releases the exact pool layout.
            unsafe {
                core::ptr::drop_in_place(self.ptr.as_ptr());
                dealloc(self.ptr.as_ptr().cast(), Layout::new::<PoolArcInner<T>>());
            }
        }
    }
}

/// `PASSIVE_LEVEL` push lock keeping IRQL at `PASSIVE_LEVEL` across kernel I/O.
pub struct KernelPushLock {
    raw: UnsafeCell<usize>,
    initialized: AtomicBool,
}

// SAFETY: `EX_PUSH_LOCK` coordinates cross-thread synchronization internally.
unsafe impl Sync for KernelPushLock {}

impl KernelPushLock {
    /// Creates an uninitialized lock slot that MUST be initialized in place at
    /// its final pinned address via [`KernelPushLock::init_in_place`].
    pub const fn uninit() -> Self {
        Self {
            raw: UnsafeCell::new(0),
            initialized: AtomicBool::new(false),
        }
    }

    /// Initializes the underlying `EX_PUSH_LOCK` at its permanent memory address
    /// (preventing Driver Verifier Deadlock Detection violations on moved locks).
    ///
    /// # Safety
    /// Must be called once at `PASSIVE_LEVEL` after `self` is pinned in place.
    pub unsafe fn init_in_place(&self) {
        // SAFETY: `self.raw` is pinned in non-paged pool and initialized once before use.
        unsafe { FltInitializePushLock(self.raw.get()) };
        self.initialized.store(true, Ordering::Release);
    }

    pub fn lock_exclusive(&self) -> PushLockGuard<'_> {
        // SAFETY: Enters APC-safe critical region then acquires push lock exclusively.
        unsafe {
            KeEnterCriticalRegion();
            FltAcquirePushLockExclusive(self.raw.get());
        }
        PushLockGuard(self)
    }
}

impl Drop for KernelPushLock {
    fn drop(&mut self) {
        if *self.initialized.get_mut() {
            // SAFETY: No waiters remain when owning structure drops and lock was initialized.
            unsafe { FltDeletePushLock(self.raw.get()) };
        }
    }
}

pub struct PushLockGuard<'a>(&'a KernelPushLock);

impl Drop for PushLockGuard<'_> {
    fn drop(&mut self) {
        // SAFETY: Releases the exact push lock acquired in `lock_exclusive` and leaves region.
        unsafe {
            FltReleasePushLock(self.0.raw.get());
            KeLeaveCriticalRegion();
        }
    }
}

/// Kernel-mode (`OBJ_KERNEL_HANDLE`) root handle to a box's `\REGISTRY\A\HOLT_<hex>`
/// app hive so kernel registry calls can open subkeys via `RootDirectory`.
pub struct KernelHiveRoot(pub *mut core::ffi::c_void);

// SAFETY: `OBJ_KERNEL_HANDLE` entries live in the System process handle table.
unsafe impl Send for KernelHiveRoot {}
// SAFETY: Handle value is immutable; Configuration Manager synchronizes concurrent opens.
unsafe impl Sync for KernelHiveRoot {}

impl Drop for KernelHiveRoot {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: Closes owned `OBJ_KERNEL_HANDLE` at `PASSIVE_LEVEL` outside spinlocks.
            unsafe { ZwClose(self.0) };
        }
    }
}

pub(crate) fn try_clone_u16(src: &[u16]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    out.try_reserve_exact(src.len()).ok()?;
    out.extend_from_slice(src);
    Some(out)
}

/// Moves `value` into a fresh non-paged pool allocation, returning `Err(value)` on OOM.
pub(crate) fn try_box_raw<T>(value: T) -> Result<*mut core::ffi::c_void, T> {
    // SAFETY: `T` is non-zero-sized; global allocator returns null on pool exhaustion.
    let ptr = unsafe { alloc(Layout::new::<T>()) }.cast::<T>();
    if ptr.is_null() {
        return Err(value);
    }
    // SAFETY: `ptr` is uniquely owned and aligned for `T`.
    unsafe { ptr.write(value) };
    Ok(ptr.cast())
}

/// Reclaims a non-paged pool allocation previously created with [`try_box_raw`].
///
/// # Safety
/// `raw` must originate from `try_box_raw::<T>` and be reclaimed exactly once.
pub(crate) unsafe fn reclaim_raw<T>(raw: *mut core::ffi::c_void) -> T {
    let ptr = raw.cast::<T>();
    // SAFETY: Caller guarantees `ptr` holds an initialized `T` from `try_box_raw::<T>`.
    let value = unsafe { ptr.read() };
    // SAFETY: Matches `Layout::new::<T>()` allocated by `try_box_raw::<T>`.
    unsafe { dealloc(ptr.cast(), Layout::new::<T>()) };
    value
}
