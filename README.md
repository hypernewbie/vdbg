# vdbg

Headless crash analysis for Windows. No console required.

---

## The Problem

On Windows, `cdb.exe` and `ntsd.exe` write output to a Windows Console handle. In headless
environments — SSH sessions, CI runners, AI agents, anything running under Session 0 — that
handle is null. The debugger launches, attaches, and finishes. The log is zero bytes. The
process already died, and by the time you look for output, there is none.

The crash happened. You just didn't feel it yet.

`vdbg` bypasses the console subsystem entirely. It hosts `dbghelp.dll` directly inside the
Python process, reads the dump with `minidump-skelsec`, and writes everything to stdout —
which goes wherever you point it.

---

## How It Works

**1. Capture**

`vdbg` wraps your target executable under [ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump)
(Sysinternals). If the process throws an unhandled exception, ProcDump catches it and writes
a full memory dump (`.dmp`) before the process exits. If ProcDump isn't on `PATH`, `vdbg`
downloads and caches it automatically.

**2. Parse**

The `.dmp` file is parsed via `minidump-skelsec`. No OS debugger involved. The exception
context record is read directly from the dump at the x64 `CONTEXT` offsets, recovering all
general-purpose registers at the moment of the fault.

**3. Symbolicate**

`dbghelp.dll` is loaded via `ctypes`. Symbol paths are assembled from:
- Local directories relative to the target executable and the repo
- The Microsoft public symbol server (`https://msdl.microsoft.com/download/symbols`)
- Any paths passed via `--symbol-path` or `_NT_SYMBOL_PATH`

`RIP` (the crashing instruction pointer) is resolved to a function name and `file:line` number
using `SymFromAddr` and `SymGetLineFromAddr64`. Module bases are loaded from the dump's module
list so that symbols resolve against the exact binaries that were running.

**4. Stack Reconstruction**

Because there is no live process and no frame pointer chain to follow, the stack walker uses a
reconstructive approach: it scans the raw memory of the stack segment (up to 16 KB from `RSP`)
for values that fall within the address range of any loaded module. Each candidate is treated
as a potential return address and resolved through the symbol engine. The result is an ordered
list of plausible call sites, labeled where symbols are available and expressed as raw addresses
where they are not.

**5. Local Variables** *(optional)*

With `--locals`, `vdbg` calls `SymSetContext` and `SymEnumSymbols` to enumerate local variables
and parameters for the crashing frame. For each symbol, it resolves the storage location
(register-relative or absolute), reads the raw bytes from the dump's memory segments, and
formats the value against the PDB type index. Structs surface their fields. Integers and floats
are printed with both decimal and hex representations.

---

## Installation

```
pip install minidump
```

`dbghelp.dll` ships with Windows. `vdbg` loads it from `System32` automatically.

ProcDump is downloaded on first use if not present. To supply your own:

```powershell
python vdbg.py crash_test.exe --procdump C:\tools\procdump64.exe
```

---

## Usage

**Run a target and analyze the crash:**

```powershell
python vdbg.py crash_test.exe
python vdbg.py crash_test.exe --extra-spicey
python vdbg.py crash_test.exe --extra-spicey --locals
```

**Analyze an existing dump:**

```powershell
python vdbg.py --analyze-dump path\to\crash.dmp
python vdbg.py --analyze-dump path\to\crash.dmp --locals
```

**Capture a dump without analyzing:**

```powershell
python vdbg.py crash_test.exe --dump-only
```

---

## Output

```
[*] Deep Analyzing vdbg_temp\dumps\crash_test_20250611_142301.dmp...

[!] CRASH DETECTED: deep_crash [crash.cpp:14]
    RIP: 0x00007ff6a1b31042
    RSP: 0x000000c8f3dfef10

--- STACK TRACE (RECONSTRUCTED) ---
  0x00007ff6a1b31042: deep_crash [crash.cpp:14]
  0x00007ff6a1b31089: deep_crash [crash.cpp:17]
  0x00007ff6a1b31089: deep_crash [crash.cpp:17]
  0x00007ff6a1b310f4: main [crash.cpp:32]

--- LOCALS ---
  payload.id = 7 (0x7) [int] @ rsp+0x10
  payload.scale = 17.5 [double] @ rsp+0x18
  mirrored_id = 14 (0xe) [int] @ rsp+0x20
  summary = 21 (0x15) [int] @ rsp+0x28
```

---

## CLI Reference

| Flag | Description |
|------|-------------|
| `exe [args...]` | Executable to run under ProcDump, with optional arguments |
| `--analyze-dump PATH` | Analyze an existing `.dmp` file instead of launching a target |
| `--dump-only` | Capture a dump and exit without analyzing |
| `--locals` | Enumerate local variables for the crashing frame |
| `--procdump PATH` | Explicit path to a ProcDump executable |
| `--symbol-path PATHS` | Additional semicolon-separated symbol path entries |
| `--symbol-cache DIR` | Override the symbol download cache directory |
| `--no-symbol-server` | Disable Microsoft public symbol server |
| `--work-dir DIR` | Workspace root for dumps, logs, and tool cache (default: `vdbg_temp/`) |
| `--keep-temp` | Preserve all workspace artifacts rather than pruning old ones |
| `--verbose` | Print symbol path, workspace diagnostics, and resolution warnings |

---

## Build Requirements

Compile with debug information and optimizations disabled so that PDB files contain accurate
line numbers and `SymEnumSymbols` can recover locals. With MSVC:

```cmake
target_compile_options(crash_test PRIVATE /Zi /Od)
set_target_properties(crash_test PROPERTIES LINK_FLAGS "/DEBUG")
```

The symbol engine expects PDB files to be co-located with the executables, or accessible via
the configured symbol path. `vdbg` searches `build/Debug/` and `build/RelWithDebInfo/`
automatically.

---

## Workspace Layout

```
vdbg_temp/
  dumps/      # .dmp files from ProcDump (pruned to 25 most recent)
  logs/       # ProcDump stdout/stderr per run
  symbols/    # Downloaded symbol cache (survives between runs)
  tools/      # Cached ProcDump binary
```

---

## Limitations

- **x64 only.** The context record parsing targets the x64 `CONTEXT` structure. 32-bit targets
  are not supported.
- **Stack reconstruction is heuristic.** The walker identifies candidate return addresses by
  range-checking against loaded modules, not by unwinding frame pointers. Inlined functions and
  tail-call-optimized code will not appear, and some false candidates may surface. Compiling
  with `/Od` eliminates most of these cases.
- **Local variable recovery requires PDB type info.** Release builds or stripped binaries will
  return empty locals even with `--locals` set. This is expected behavior, not an error.
- **Windows only.** `dbghelp.dll` is a Windows component. The tool will refuse to run on other
  platforms.

---

## Dependencies

- Python 3.10+
- [`minidump`](https://github.com/skelsec/minidump) — `pip install minidump`
- `dbghelp.dll` — included with Windows
- [ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump) — downloaded automatically on first use
