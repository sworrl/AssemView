# Security Policy

## Scope and Windows Privileges

AssemView inspects live running processes on Windows using standard Win32 debugging, memory reading, and Event Tracing for Windows (ETW) APIs:

- **Live Sample mode** uses `OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)` and `GetThreadContext`. Windows enforces user/integrity boundaries by default.
- **Single-Step mode** uses the Win32 Debug API (`DebugActiveProcess` or `CreateProcessW` with `DEBUG_ONLY_THIS_PROCESS`). Detaching from an attached process calls `DebugActiveProcessStop` with `DebugSetProcessKillOnExit(0)` so the target is not terminated.
- **All-Cores ETW mode** (`--system`) requires an elevated Administrator token to start the `AssemViewCpuSampler` ETW `SampledProfile` trace session.
- **Safety Exclusions:** `assemview.exe`, its parent terminal/console chain, and critical Windows processes (`System`, `csrss.exe`, `dwm.exe`, `winlogon.exe`, `wininit.exe`, `smss.exe`, `services.exe`, `lsass.exe`) are excluded from auto-selection and process attachment to avoid desktop or session lockups.

## Reporting a Vulnerability

If you find a security issue or crash bug (for example, malformed PE header handling in target memory or an ETW session cleanup leak), please open a private security advisory on GitHub at https://github.com/sworrl/AssemView/security/advisories/new instead of posting public exploit steps.
