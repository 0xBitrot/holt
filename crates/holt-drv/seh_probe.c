#include <ntddk.h>

NTSTATUS holt_probe_and_lock_pages_seh(PMDL mdl) {
    __try {
        MmProbeAndLockPages(mdl, UserMode, IoWriteAccess);
        return STATUS_SUCCESS;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }
}
