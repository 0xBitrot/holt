/* Compile-time verification that holt-drv's Rust FFI structs and constants
 * match the exact WDK fltKernel.h definitions for x64 Windows 11. */
#include <fltKernel.h>
#include <stddef.h>

C_ASSERT(sizeof(FLT_REGISTRATION) == 112);
C_ASSERT(offsetof(FLT_REGISTRATION, Size) == 0);
C_ASSERT(offsetof(FLT_REGISTRATION, Version) == 2);
C_ASSERT(offsetof(FLT_REGISTRATION, Flags) == 4);
C_ASSERT(offsetof(FLT_REGISTRATION, FilterUnloadCallback) == 24);
C_ASSERT(offsetof(FLT_REGISTRATION, SectionNotificationCallback) == 104);
C_ASSERT(FLT_REGISTRATION_VERSION == 0x0203);
C_ASSERT(POOL_FLAG_NON_PAGED == 0x0000000000000040UI64);
