# Holt

Holt is a Windows 11 (`x86_64`) application sandbox written in Rust. It isolates untrusted Win32 programs, installers, dev tools, and games directly on the host without a virtual machine and without injecting hooking DLLs into runtime processes.

Sandboxed programs run under a restricted Low-Integrity token inside a Job Object while a `#![no_std]` kernel driver (`holt.sys`) redirects their filesystem and registry writes into a per-box folder (`C:\HoltBoxes\<id>`). When a program exits, you can inspect what it changed with `holt diff`, copy out files you want through a portal, and remove the rest with `holt wipe`.

## Architecture

```mermaid
flowchart TD
    CLI["holt CLI / external clients"] -->|"\\.\pipe\holt-broker (JSON RPC, caller SID checked)"| SVC["holt-svc (LocalSystem broker)"]
    SVC -->|"FltSendMessage (\HoltControlPort, SYSTEM-only)"| DRV["holt.sys (kernel minifilter)"]
    SVC -->|"CREATE_SUSPENDED + Low-IL Token + Job Object"| APP["Sandboxed process tree"]

    subgraph Kernel ["holt.sys"]
        PROC["Process lineage"]
        VFS["FltMgr (files, pipes, HID)"]
        REG["CmRegisterCallbackEx (overlay hive)"]
        OB["ObRegisterCallbacks (handle guard)"]
        WFP["WFP callouts (network filter)"]
    end

    APP -->|"Win32 / NT syscalls"| Kernel
```

Each sandbox starts suspended (`CREATE_SUSPENDED`), joins a `KILL_ON_JOB_CLOSE` Job Object with a Low-Integrity restricted token, and registers with `holt.sys` before `ResumeThread` runs. Child processes inherit the sandbox inside `PsSetCreateProcessNotifyRoutineEx`.

Only `LocalSystem` can connect to `\HoltControlPort`. The driver never attaches to already-running host processes, never confines `SYSTEM` or Protected Processes, and only strips handles outbound from sandboxed callers so host antivirus/EDR scanners continue to work normally.

## CLI usage

```powershell
holt ping
holt install --name demo C:\Downloads\demo.zip
holt run --profile C:\HoltProfiles\demo.toml -- C:\HoltApps\demo\app.exe
holt ps
holt boxes
holt stats <box-id>
holt diff <box-id>
holt portal import <box-id> C:\Users\You\input.txt
holt portal paste  <box-id> "one-shot clipboard text"
holt portal export <box-id> result.txt C:\Users\You\result.txt
holt kill <box-id>
holt wipe <box-id>
```

## Building and testing

```powershell
cargo test
cargo build --release -p holt-svc -p holt-cli -p holt-shim -p holt-torture
```

## License

Holt is dual-licensed:

- Noncommercial use is governed by the [PolyForm Noncommercial License 1.0.0](LICENSE) (`PolyForm-Noncommercial-1.0.0`), permitting personal use, security research, study, and noncommercial organizations.
- Commercial use (including internal company deployment, embedding Holt into commercial products, or operating a paid service) requires a separate commercial license. Contact `bitrot@alnholt.com`.

External contributions require a Contributor License Agreement (CLA) so dual-licensing can be maintained.

Required Notice: Copyright (c) 2026 Holt
