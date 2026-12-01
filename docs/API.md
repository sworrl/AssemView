# Internal HTTP & Streaming API

AssemView exposes a local HTTP/1.1 JSON and NDJSON streaming API on `127.0.0.1:17890` whenever the GUI, TUI, or `--headless` engine runs. Both external developer tools and scripts can query live CPU state, inspect virtual memory maps, walk pointer chains, patch bytes, capture frozen L1-L7 full-stack snapshots, and subscribe to real-time instruction frames over loopback TCP.

Change the bind port with `--api-port <PORT>`, disable the listener with `--no-api`, or run without a window using:

```powershell
assemview --pid 1234 --headless --api-port 17890
```

Every endpoint returns JSON with `Access-Control-Allow-Origin: *` except `/api/v1/stream`, which streams `application/x-ndjson`.

## Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Engine status, attached PID, process name, freeze state, sample count |
| `GET` | `/api/v1/snapshot` | Current `CpuSnapshot` (mode, registers, diffed prev registers, disasm, stack, hex dump) |
| `GET` | `/api/v1/full-snapshot` | Latest frozen L1-L7 `FullSnapshot` (captures one if none cached yet) |
| `POST` | `/api/v1/snapshot/capture` | Freeze target, capture fresh L1-L7 snapshot + UI PNG + `.asvsnap.json`, and resume |
| `POST` | `/api/v1/freeze` | Suspend all threads in the active target process |
| `POST` | `/api/v1/thaw` | Resume suspended threads in the active target process |
| `GET` | `/api/v1/registers` | Live and previous register states plus active PID/TID |
| `GET` | `/api/v1/disasm` | Active disassembly window and resolved symbol |
| `GET` | `/api/v1/processes` | Enumerated process list (PID, PPID, arch, CPU%, working-set KB, threads) |
| `GET` | `/api/v1/modules` | Loaded DLLs and executable images (`name`, `base`, `size`) |
| `GET` | `/api/v1/breakpoints` | Active `bpx` breakpoints and `bpm` hardware watchpoints |
| `GET` | `/api/v1/memory/map` | Virtual memory regions from `VirtualQueryEx` (`base`, `size`, `protect`, `module`); optional `?pid=` |
| `GET` | `/api/v1/memory/read` | Read live bytes (`?addr=0x...&len=256&pid=...`); returns `hex`, `ascii`, and byte array |
| `POST` | `/api/v1/memory/write` | Patch bytes with `VirtualProtectEx` + `FlushInstructionCache` (`{"addr":"0x...","hex":"90 90"}`) |
| `POST` | `/api/v1/memory/dump` | Save raw `.bin` + `.bin.json` sidecar under `%USERPROFILE%\Documents\AssemView\dumps\` |
| `POST` | `/api/v1/memory/search` | Scan committed memory (`{"mode":"ascii"\|"utf16"\|"hex","pattern":"...","max_hits":64}`) |
| `POST` | `/api/v1/memory/chain` | Walk a 64-bit pointer chain (`{"base":"0x...","offsets":[0,16],"read_len":32}`) |
| `POST` | `/api/v1/command` | Queue any SoftICE console command (`{"cmd":"u kernel32!CreateFileW"}`) |
| `POST` | `/api/v1/attach` | Attach to a target process (`{"pid":1234,"mode":"sample"\|"step"}`) |
| `GET` | `/api/v1/stream` | Long-lived NDJSON stream pushing one serialized `CpuSnapshot` per frame change |

Safety exclusions still apply: reads, writes, attaches, and snapshots targeting protected system pseudo-processes or AssemView's host console return HTTP `403`.

## Examples

### PowerShell (`Invoke-RestMethod`)

```powershell
# Check attached target
Invoke-RestMethod http://127.0.0.1:17890/api/v1/health

# Read 64 bytes at RIP
$regs = (Invoke-RestMethod http://127.0.0.1:17890/api/v1/registers).regs
$ripHex = "0x{0:X}" -f $regs.rip
Invoke-RestMethod "http://127.0.0.1:17890/api/v1/memory/read?addr=$ripHex&len=64"

# Capture an atomic frozen L1-L7 full-stack snapshot
Invoke-RestMethod -Method Post http://127.0.0.1:17890/api/v1/snapshot/capture |
    Select-Object pid, process_name, total_committed_kb, ui_screenshot_path, saved_json_path
```

### curl

```bash
curl -s http://127.0.0.1:17890/api/v1/memory/map | head -c 600

curl -s -X POST http://127.0.0.1:17890/api/v1/memory/search \
  -H "Content-Type: application/json" \
  -d '{"mode":"ascii","pattern":"HTTP/1.1","max_hits":16}'

curl -s -X POST http://127.0.0.1:17890/api/v1/memory/chain \
  -H "Content-Type: application/json" \
  -d '{"base":"0x7FF600001000","offsets":[8,32],"read_len":64}'
```

### Python (`urllib.request`)

```python
import json
import urllib.request

with urllib.request.urlopen("http://127.0.0.1:17890/api/v1/stream") as resp:
    for line in resp:
        snap = json.loads(line)
        regs = snap.get("regs") or {}
        print(f"{snap['process_name']} RIP=0x{regs.get('rip', 0):016X} sym={snap.get('current_symbol')}")
```
