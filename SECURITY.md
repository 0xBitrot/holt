# Security Policy

Holt runs a Windows 11 (`x86_64`) Ring 0 minifilter driver (`holt.sys`) and a
`LocalSystem` broker service (`holt-svc.exe`). Please report security issues
privately instead of opening a public issue.

## Supported versions

| Version | Platform | Supported |
| :--- | :--- | :--- |
| `0.1.x` / `main` | Windows 11 `x86_64` (22H2+) | Yes |
| Other Windows versions / architectures | Windows 10, x86, ARM64 | No |

## Reporting a vulnerability

Send reports to `bitrot@alnholt.com` with:

- What broke and what impact it has (sandbox escape, privilege escalation,
  kernel crash, cross-user broker bypass, etc.).
- Steps to reproduce or a minimal PoC.
- Windows 11 build number (`winver`) and the git commit hash tested.
- For bugchecks, the stop code and `!analyze -v` output (or a minidump if you
  can share it).

Please give reasonable time to investigate and ship a fix before disclosing
publicly.

## Threat model and scope

In scope:

- Sandbox escapes from a confined process across filesystem filtering (`FltMgr`
  `Deny`/`ReadOnly`/`OverlayCoW`, reparse points, hardlinks, sparse CoW,
  directory listings), registry redirection (`CmRegisterCallbackEx`, private
  app hives, merged enumeration, blocked host keys), named pipes/mailslots, HID
  filtering, WFP network kill-switches, and `ObRegisterCallbacks`/desktop
  isolation.
- Kernel memory corruption, BSODs, or privilege escalation reachable from an
  unprivileged or sandboxed process (including bad user buffers, OOM handling,
  and IRQL/locking bugs).
- `holt-svc` boundary bugs: cross-user SID bypasses, impersonation mistakes,
  portal TOCTOU/reparse escapes, installer staging/rollback escapes, or
  `LocalSystem` privilege escalation.
- Parser/decoder panics, OOB accesses, or DoS bugs in `holt-abi`,
  `holt-vfs-core`, `holt-hid`, or `holt-policy`.

Out of scope:

- Attacks that already require `LocalSystem` or host Administrator privileges
  (`\HoltControlPort` only accepts `LocalSystem`, and Holt does not try to
  confine host administrators, `SYSTEM`, or `PPL` processes).
- Physical, firmware, or DMA attacks against the host.
- Kernel-mode anti-cheat compatibility.
- Running unsigned test builds in Windows Test Signing mode.
