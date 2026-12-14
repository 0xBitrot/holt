# Holt

Holt is a Windows 11 (`x86_64`) application sandbox written in Rust. It isolates untrusted Win32 programs, installers, dev tools, and games directly on the host without a virtual machine and without injecting hooking DLLs into runtime processes.

Sandboxed programs run under a restricted token inside a Job Object while a `#![no_std]` kernel driver (`holt.sys`) redirects their filesystem and registry writes into a per-box folder (`C:\HoltBoxes\<id>`). When a program exits, you can inspect what it changed with `holt diff`, copy out files you want through a portal, and remove the rest with `holt wipe`.

Unlike user-mode sandboxes that hook `ntdll.dll` inside the target process, Holt enforces file, registry, named-pipe, mailslot, HID, handle, and network rules in Ring 0. Direct syscalls do not bypass policy, target processes run unmodified, and DirectX 12 / Vulkan applications keep native GPU performance on both Windows 11 Home and Pro.

## Architecture

```mermaid
flowchart TD
    CLI["holt CLI / external clients"] -->|"\\.\pipe\holt-broker (JSON RPC, caller SID checked)"| SVC["holt-svc (LocalSystem broker)"]
    SVC -->|"FltSendMessage (\HoltControlPort, SYSTEM-only)"| DRV["holt.sys (kernel minifilter)"]
    SVC -->|"CREATE_SUSPENDED + Low-IL / AppContainer + Job Object"| APP["Sandboxed process tree"]

    subgraph Kernel ["holt.sys"]
        PROC["Process lineage"]
        VFS["FltMgr (files, pipes, mailslots, HID)"]
        REG["CmRegisterCallbackEx (overlay hive)"]
        OB["ObRegisterCallbacks (handle & desktop guard)"]
        WFP["WFP callouts (network filter)"]
    end

    APP -->|"Win32 / NT syscalls"| Kernel
```

Each sandbox starts suspended (`CREATE_SUSPENDED`), joins a `KILL_ON_JOB_CLOSE` Job Object with a Low-Integrity or AppContainer token, and registers with `holt.sys` before `ResumeThread` runs. Child processes inherit the sandbox inside `PsSetCreateProcessNotifyRoutineEx`.

Only `LocalSystem` can connect to `\HoltControlPort`. The driver never attaches to already-running host processes, never confines `SYSTEM` or Protected Processes, and only strips handles outbound from sandboxed callers so host antivirus/EDR scanners continue to work normally.

### Enforcement layers

| Subsystem | Behavior |
| :--- | :--- |
| Filesystem (`FltMgr`) | Evaluates canonical NT paths against a compiled `$UpCase` radix trie (`Deny`, `ReadOnly`, `DirectRw`, `OverlayCoW`). Copy-on-write uses ReFS block cloning when available or sparse 64 KiB NTFS CoW for files over 16 MiB. Deletions and opaque directories persist in `META.LOG` and are filtered out of merged directory listings. |
| Registry (`CmRegisterCallbackEx`) | Redirects writes under `HKCU` and `HKLM\SOFTWARE` into a private per-box app hive (`\Registry\A\HOLT_<ID>`) and merges reads with host keys. Blocks host secrets and persistence keys (`SAM`, `SECURITY`, `Run`/`RunOnce`, `Winlogon`, `IFEO`, browser/SSH/chat credential stores). |
| Named pipes & mailslots | Blocks host agent and broker pipes (`openssh-ssh-agent`, `discord-ipc-*`, `holt-broker`, password managers) and namespaces intra-box pipes to `\Device\NamedPipe\HOLT.<box_id>.<name>`. |
| Network (`WFP`) | `offline` drops all IPv4/IPv6 traffic including `127.0.0.1` and `::1`. `wan-only` allows internet egress while blocking RFC1918 LAN, link-local metadata (`169.254.169.254`), and loopback. |
| HID (`holt-hid`) | Parses USB/Bluetooth HID report descriptors and Windows `HidP_*` capability collections so gamepads and joysticks (including hot-plugged devices) can be allowed while keyboards, mice, system power controls, composite spoofs, and FIDO2 keys stay blocked. |
| Portals & isolated desktop | Every box gets `Portal\In` (`ReadOnly`) and `Portal\Out` (`DirectRw`) for explicit host-brokered file copies and one-shot clipboard paste. `tier = "secure-desktop"` runs the box on its own `WinSta0\HoltDesk_<id>` desktop with `Ctrl+Alt+Home` to return to the default desktop. |

## CLI usage

```powershell
# Check driver and broker status
holt ping

# Install an archive (.zip / .7z) or installer (.msi / Inno / .exe) into
# C:\HoltApps\<name>, freeze it read-only, and write C:\HoltProfiles\<name>.toml
holt install --name demo C:\Downloads\demo.zip
holt install --name legacy --shim C:\Downloads\setup.exe -- /SILENT

# Launch a binary inside a sandbox (no injected DLLs)
holt run --profile C:\HoltProfiles\demo.toml -- C:\HoltApps\demo\app.exe
# ...or let the profile's default_exe decide what starts
holt run --profile C:\HoltProfiles\demo.toml

# Inspect running/stored boxes, kernel counters, and filesystem/registry diffs
holt ps
holt boxes
holt stats <box-id>
holt diff <box-id>

# Move files or clipboard text across portals
holt portal import <box-id> C:\Users\You\input.txt
holt portal paste  <box-id> "one-shot clipboard text"
holt portal export <box-id> result.txt C:\Users\You\result.txt

# Terminate a box or delete a stopped box's delta state
holt kill <box-id>
holt wipe <box-id>

# Validate a profile and store it as C:\HoltProfiles\<name>.toml (elevated)
holt save-profile --name demo C:\Users\You\draft.toml
```

Without `--cwd`, a sandboxed process starts in its executable's directory.

`holt_shim.dll` (`holt install --shim`) is opt-in and only loaded during installation so installers that try to register a user-mode Windows service do not fail (kernel and filesystem driver registrations are still rejected). It is never injected during `holt run`.

## Profiles

Policies are TOML files (typically in `C:\HoltProfiles\<name>.toml`). Unknown fields, `..` traversals, UNC paths, alternate data streams, and broad host directories (`%USERPROFILE%`, `%APPDATA%`, browser/SSH stores) in `save_paths` are rejected before launch.

```toml
name = "example-app"
tier = "native"          # "native" | "secure-desktop"
network = "offline"      # "offline" | "wan-only"
token = "restricted-low" # "restricted-low" | "appcontainer"
read_only_app_dir = true
app_dir = "C:\\HoltApps\\example-app"
default_exe = "%APP_DIR%\\bin\\app.exe" # started when `holt run` names no executable
save_paths = ["C:\\HoltSaves\\example-app"]

[hid]
allow_gamepads = true

[limits]
memory_limit_mb = 4096
max_processes = 64
cpu_rate_percent = 80

[mitigations]
disable_win32k_syscalls = false
disallow_dynamic_code = true
allow_low_label_image_loads = false # set for apps that load DLLs they unpack at runtime
```

Path fields accept `%APP_DIR%`, `%USERPROFILE%`, `%APPDATA%`, `%LOCALAPPDATA%`, `%DOCUMENTS%`, `%SAVEDGAMES%`, `%PROGRAMDATA%`, `%PUBLIC%` and `%WINDIR%`; the per-user ones expand against the calling user's real profile folder. Each box gets a private `%TEMP%` (`C:\HoltBoxes\<id>\Temp`) that is deleted when the box stops, and stored boxes remember the profile name they ran under (`holt boxes`).

## Broker RPC protocol

Holt ships the engine, broker service, and CLI without bundling a desktop GUI. External frontends or scripts can connect to `\\.\pipe\holt-broker` using 4-byte little-endian length-prefixed UTF-8 JSON frames (`BrokerRequest` and `BrokerResponse` in `crates/holt-svc/src/rpc.rs`) to manage boxes, stats, paged diffs, portals, installs, and profiles (`list-profiles`, `save-profile`).

## Workspace layout

| Crate | Role |
| :--- | :--- |
| `crates/holt-abi` | `#![no_std]`, `#![forbid(unsafe_code)]` wire protocol and binary mount-trie format |
| `crates/holt-vfs-core` | `#![no_std]`, `#![forbid(unsafe_code)]` NT path normalization, `$UpCase` radix trie, CoW/tombstone index, `META.LOG`, sparse bitmap, and directory/registry merge logic |
| `crates/holt-hid` | `#![no_std]`, `#![forbid(unsafe_code)]` HID report descriptor parser and classifier |
| `crates/holt-policy` | `#![forbid(unsafe_code)]` TOML profile parser, validator, and trie compiler |
| `crates/holt-drv` | `#![no_std]` Windows 11 `x86_64` Ring 0 minifilter driver (`holt.sys`) |
| `crates/holt-svc` | Windows `LocalSystem` broker service (`holt-svc.exe`) |
| `crates/holt-cli` | `#![forbid(unsafe_code)]` CLI client (`holt.exe`) |
| `crates/holt-shim` | Opt-in install-only SCM compatibility DLL (`holt_shim.dll`) |
| `crates/holt-torture` | In-sandbox containment probe suite |
| `fuzz/` | `cargo-fuzz` targets for `holt-vfs-core`, `holt-hid`, and `holt-abi` |

## Building and testing

Run the unit and property tests:

```powershell
cargo test
```

Build the Windows user-mode binaries on Windows:

```powershell
cargo build --release -p holt-svc -p holt-cli -p holt-shim -p holt-torture
```

Cross-compile from Linux using `xwin`, the Windows 11 WDK, and LLVM (`clang`, `lld-link`, `llvm-readobj`):

```bash
# User-mode binaries
./scripts/build-windows.sh

# Kernel driver (checks WDK ABI layouts, runs PE import/section audit, optional dev test-sign)
./scripts/build-driver.sh --sign

# CAB package for Microsoft Partner Center Attestation Signing
./scripts/package-cab.sh
```

Linking `holt.sys` requires Windows 11 WDK kernel import libraries (`ntoskrnl.lib`, `fltMgr.lib`, `fwpkclnt.lib`, `netio.lib`, `wdmsec.lib`, `BufferOverflowFastFailK.lib`) with HVCI-compliant flags (`/DRIVER`, `/SUBSYSTEM:NATIVE`, `/INTEGRITYCHECK`, `/NXCOMPAT`, `/ENTRY:GsDriverEntry`).

## Limitations

- Windows 11 `x86_64` (22H2+) only. Windows 10, 32-bit Windows, and ARM64 are not supported.
- Games requiring kernel-mode anti-cheat drivers (Easy Anti-Cheat, BattlEye, Riot Vanguard) cannot run inside an unprivileged sandbox; Holt detects them before launch and refuses to start them.
- Running `holt.sys` with Secure Boot and HVCI enabled requires Microsoft Partner Center Attestation Signing and an officially allocated Microsoft minifilter altitude (`135420` in `crates/holt-drv/holt.inf` is an unallocated development placeholder in the `FSFilter Virtualization` range). Development builds require Windows Test Signing mode.
- For vulnerability reports and threat-model scope, see [SECURITY.md](SECURITY.md).

## License

Holt is dual-licensed:

- Noncommercial use is governed by the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`), permitting personal use, security research, study, and noncommercial organizations.
- Commercial use (including internal company deployment, embedding Holt into commercial products, or operating a paid service) requires a separate commercial license. Contact `bitrot@alnholt.com`.

External contributions require a Contributor License Agreement (CLA) so dual-licensing can be maintained.

Required Notice: Copyright (c) 2026 Holt
