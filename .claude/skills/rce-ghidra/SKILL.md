---
name: rce-ghidra
description: Automated reverse code engineering using Ghidra headless analyzer. Performs phased binary analysis - identification, packing detection, function/string/class/structure scanning, and decompilation - with structured JSON output from custom PyGhidra scripts. Includes .NET assembly detection with automatic handoff to ilspycmd.
metadata:
  version: 1.0.0
  domains: [reverse-engineering, security, binary-analysis, decompilation]
  inputs: [exe, dll, so, elf, macho, bin, sys, apk, dex, firmware, obj, lib, ko]
  outputs: [triage-report, scan-report, decompilation, packing-assessment, structure-map]
allowed-tools: [Bash, Read, Write, Glob, Grep]
---

# rce-ghidra: Automated Reverse Code Engineering with Ghidra

Analyze binaries using Ghidra's headless analyzer (CLI-only). All analysis runs via PyGhidra (Python 3) with custom scripts that extract data as JSON for structured parsing. Ghidra provides superior decompilation, data type recovery, and cross-reference analysis compared to lightweight disassemblers.

**Important:** Ghidra 12.0.2 replaced Jython (Python 2) with PyGhidra (Python 3). All scripts use PyGhidra and must be launched via `python -m pyghidra.ghidra_launch`.

---

## Prerequisites

Ghidra 12.0.2 installed at:
```
E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
```

**PyGhidra Requirement:**

Ghidra 12.0.2 ships with PyGhidra wheels in `Ghidra/Features/PyGhidra/pypkg/dist/`. Install once:
```bash
pip install --no-index -f "E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2\Ghidra\Features\PyGhidra\pypkg\dist" pyghidra
```

This installs `pyghidra` and `jpype1` into the active Python 3 environment. Verify: `python -c "import pyghidra; print(pyghidra.__version__)"`

**Headless Launch Command (use this, NOT `analyzeHeadless.bat` directly):**

On Windows, paths with spaces require a batch wrapper. Create a `.bat` file for each Ghidra command:
```batch
@echo off
set GHIDRA=E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless <args>
```

**Custom PyGhidra scripts (bundled with this skill in `references/`):**
```
.claude/skills/rce-ghidra/references/GhidraTriage.py    # Phase 1: Binary ID + packing
.claude/skills/rce-ghidra/references/GhidraScan.py      # Phase 2: Functions, strings, classes, structures
.claude/skills/rce-ghidra/references/GhidraDecompile.py  # On-demand: Decompile specific functions
```

At runtime, these scripts are copied to the RCE project's `__ccg.Files/GhidraScripts/` directory and referenced via `-scriptPath`.

**.NET CLI Decompiler (optional, auto-installed when needed):**
```bash
dotnet tool install ilspycmd -g
```

Used for .NET/CIL assemblies where Ghidra cannot perform meaningful analysis.

**Windows Notes:**
- Use `2>NUL` (not `2>/dev/null`) to suppress stderr on Windows
- Use `^` for line continuation in batch commands
- Quote paths containing spaces with double quotes
- Ghidra requires Java (bundled with Ghidra 12.0.2)
- Always use batch (.bat) wrappers for Ghidra commands (spaces in install path break direct invocation)
- Ensure `%TEMP%\<project_dir>` exists before Ghidra runs (Ghidra won't create parent dirs)

---

## Activation Triggers

- "analyze with ghidra"
- "ghidra scan"
- "ghidra triage"
- "decompile this binary"
- "decompile function [name]"
- "what does this binary do" (when ghidra is preferred)
- "deep analysis with ghidra"
- "identify this binary with ghidra"
- "scan for structures/classes"
- "map out this binary"

---

## Quick Start

When the user provides a binary path (or binaries exist in CWD), run the full pipeline:

```
User: "analyze C:\path\to\target.exe with ghidra"
  -> Step 0: Create folder structure (__ccg.Files, __docs, __research)
  -> Phase 1: Initial Analysis (triage + packing detection)
  -> Present Phase 1 report
  -> If packed: attempt unpacking chain
  -> Phase 2: Binary Scan (functions, strings, classes, structures)
  -> Present Phase 2 report
  -> Phase 3: Ask user for direction
```

---

## Folder Setup

**ALWAYS create these folders before any analysis.** They live alongside the target binaries in the RCE project's working directory (not in the skill definition repo).

```bash
mkdir -p "__ccg.Files/GhidraScripts"
mkdir -p "__docs"
mkdir -p "__research"
```

Then copy the Ghidra PyGhidra scripts from the skill's `references/` directory into the project:

```bash
cp ".claude/skills/rce-ghidra/references/GhidraTriage.py" "__ccg.Files/GhidraScripts/"
cp ".claude/skills/rce-ghidra/references/GhidraScan.py" "__ccg.Files/GhidraScripts/"
cp ".claude/skills/rce-ghidra/references/GhidraDecompile.py" "__ccg.Files/GhidraScripts/"
```

| Folder | Purpose | Contents |
|--------|---------|----------|
| `__ccg.Files/` | Generated scripts, tools, modified binaries | Nested by tool/language. Ghidra scripts in `GhidraScripts/` |
| `__ccg.Files/GhidraScripts/` | Ghidra PyGhidra scripts (copied from skill references) | Used by `-scriptPath` in analyzeHeadless |
| `__ccg.Files/<ToolName>/` | External tools (from GitHub, etc.) | Python tools get a venv. Node tools get node_modules. |
| `__docs/` | User's conversation sessions | User-managed, do not write here |
| `__research/` | Analysis findings, notes, summaries | Markdown files only. Your digital knowledge garden. |

**Script placement:** The Ghidra PyGhidra scripts must be accessible via `-scriptPath`. Always point to the project's `__ccg.Files/GhidraScripts` directory (not the skill references directory).

---

## Phase 1: INITIAL ANALYSIS

Phase 1 answers: **What is this binary, is it packed/protected, and can we proceed with deeper analysis?**

### Step 1: Verify Folder Structure

Before any analysis, ensure the runtime folder structure exists and scripts are deployed:

```bash
mkdir -p "__ccg.Files/GhidraScripts" "__docs" "__research"
```

Copy scripts from the skill's references directory if not already present:

```bash
cp ".claude/skills/rce-ghidra/references/GhidraTriage.py" "__ccg.Files/GhidraScripts/"
cp ".claude/skills/rce-ghidra/references/GhidraScan.py" "__ccg.Files/GhidraScripts/"
cp ".claude/skills/rce-ghidra/references/GhidraDecompile.py" "__ccg.Files/GhidraScripts/"
```

Verify the scripts are present in `__ccg.Files/GhidraScripts/`:
- `GhidraTriage.py`
- `GhidraScan.py`
- `GhidraDecompile.py`

### Step 2: Locate Target Binaries

If the user provides a path, use that directly. Otherwise, scan CWD for common binary extensions:

```bash
# Look for binaries in CWD
ls *.exe *.dll *.so *.elf *.bin *.sys *.apk *.dex 2>NUL
```

Supported formats (Ghidra auto-detects):
- **Windows**: PE32, PE32+, PE64 (.exe, .dll, .sys, .ocx, .drv)
- **Linux**: ELF32, ELF64 (.so, no extension, .ko)
- **macOS**: Mach-O, Universal Binary (.dylib, no extension)
- **Mobile**: DEX, APK, IPA
- **Firmware**: Raw binary, Intel HEX, Motorola S-Record
- **Other**: COFF, NE, LE, COM, MZ

### Step 3: Binary Identification (Ghidra Triage)

Run the GhidraTriage.py script via PyGhidra headless. Create a batch wrapper:

```batch
@echo off
set GHIDRA=E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
set SCRIPTS=<absolute_path_to>\__ccg.Files\GhidraScripts
set TARGET=<absolute_path_to_binary>
set OUTPUT=<absolute_path_to>\__research\<binary_name>_triage.json

if not exist "%TEMP%\ghidra_triage" mkdir "%TEMP%\ghidra_triage"

python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%TEMP%\ghidra_triage" "triage_proj" -import "%TARGET%" -postScript GhidraTriage.py "%OUTPUT%" -scriptPath "%SCRIPTS%" -deleteProject -analysisTimeoutPerFile 120
```

Save as `__ccg.Files/run_triage.bat` and execute.

**What this does:**
1. Creates a temporary Ghidra project in `%TEMP%`
2. Imports the binary and runs full auto-analysis
3. Executes GhidraTriage.py which extracts:
   - Binary info (arch, format, endianness, language, compiler)
   - Memory blocks with permissions
   - Per-section entropy (calculated from raw bytes)
   - Entry points
   - Import table (libraries + functions)
   - Export table
   - Packing assessment (heuristic scoring)
4. Writes JSON output to `__research/<name>_triage.json`
5. Deletes the temporary project

**After the command completes**, read the JSON output:

```bash
cat "__research/<binary_name>_triage.json"
```

Parse the JSON and present the triage report (see Triage Output Format below).

### Step 4: Packing Assessment

The GhidraTriage.py script includes automated packing detection using heuristics consistent with the rce-radare2 skill's scoring system.

**Heuristic 1: Section Entropy Analysis**

| Entropy Range | Interpretation |
|---------------|---------------|
| 0.0 - 1.0 | Very low - sparse data, padding, or empty |
| 1.0 - 4.0 | Low - structured data, code with many NOPs |
| 4.0 - 6.0 | Normal - typical uncompressed code |
| 6.0 - 6.9 | Moderate-high - dense code or compressed resources |
| 7.0 - 7.5 | High - likely compressed data |
| 7.5 - 8.0 | Very high - encrypted or compressed (near random) |

**Heuristic 2: Section Anomalies**

| Check | Condition | Score |
|-------|-----------|-------|
| RWX section | Any section with read+write+execute | +3 CRITICAL |
| Known packer names | UPX0, UPX1, .aspack, .vmp0, .themida, .mpress, etc. | +3 CRITICAL |
| Known DRM names | .bind (Steam CEG), .sforce, .denuvo, .arxan | +3 CRITICAL |

**Heuristic 3: Import Analysis**

| Check | Condition | Score |
|-------|-----------|-------|
| Very few imports | < 10 imports and binary > 50KB | +2 HIGH |
| Minimal import set | < 5 unique imports | +1 |
| Dynamic resolution combo | LoadLibrary + GetProcAddress + VirtualAlloc/Protect | +2 HIGH |

**Heuristic 4: Overall Entropy**

| Check | Condition | Score |
|-------|-----------|-------|
| Total entropy > 7.5 | Near-random overall | +2 |
| Total entropy > 7.0 | Elevated overall | +1 |

**Scoring and Verdict**

| Total Score | Verdict | Action |
|-------------|---------|--------|
| 0 | **NOT PACKED** | Proceed to Phase 2 |
| 1-2 | **UNLIKELY PACKED** | Minor anomalies, proceed normally |
| 3-4 | **POSSIBLY PACKED** | Warn user, proceed with caution |
| 5-6 | **LIKELY PACKED** | Alert user, attempt unpacking (Step 5) |
| 7+ | **PACKED / PROTECTED** | Alert user, must unpack before Phase 2 |

**Known Protection Profiles**

| Pattern | Protection | Notes |
|---------|-----------|-------|
| UPX0 + UPX1 sections | **UPX** | `upx -d file.exe` to unpack |
| .vmp0/.vmp1 sections | **VMProtect** | Code virtualization, extremely difficult |
| .themida section | **Themida/WinLicense** | Code virtualization + anti-debug |
| .aspack/.adata sections | **ASPack** | Compression packer |
| .mpress section | **MPRESS** | Compression packer similar to UPX |
| .bind section | **Steam CEG** | Game DRM, encrypts .text only |
| .enigma section | **Enigma Protector** | Packer with VM + anti-debug |

### Step 4b: .NET Assembly Detection

**CRITICAL: Check for .NET before interpreting packing scores.**

.NET assemblies trigger false-positive packing scores because they have only 1 import (`_CorDllMain` from `MSCOREE.DLL`). Ghidra also misinterprets CIL bytecode as x86, producing garbage functions.

**Detection heuristic (check triage JSON):**
1. `imports.count == 1`
2. `imports.functions[0].name == "_CorDllMain"`
3. `imports.libraries[0]` contains `MSCOREE.DLL` (case-insensitive)

If all three match: **This is a .NET managed assembly.** Ghidra cannot meaningfully analyze it.

**Recommended action for .NET assemblies:**

1. **Radare2 format confirmation** (optional): Use `rce-radare2` skill with `r2 -q -c "iI" "<TARGET>"`. Radare2 correctly detects `lang: cil` and can parse CLR metadata headers (`iH`), enumerating the 5 metadata streams (#~, #Strings, #US, #GUID, #Blob). However, r2 also cannot enumerate classes/methods.

2. **Decompile with ilspycmd** (recommended):
   ```bash
   # Install if not already present
   dotnet tool install ilspycmd -g

   # Decompile to C# source
   ilspycmd -p --nested-directories -o "__ccg.Files/Decompiled" "<TARGET>"
   ```
   This produces full C# source files with proper types, classes, methods, enums, and Unity patterns. The output is dramatically superior to anything Ghidra or radare2 can produce for .NET.

3. **Present findings**: Report the .NET detection, ilspycmd decompilation results (file count, key classes found), and offer to explore specific decompiled source files.

4. **Skip Phases 2 and 3**: Ghidra's function scan and decompilation are useless on .NET/CIL. Use the decompiled C# source directly.

**Unity game binaries**: If the target is in a `<Game>_Data/Managed/` directory, it's likely a Unity game. `Assembly-CSharp.dll` contains the game logic. Other DLLs in `Managed/` are Unity framework assemblies.

### Step 5: Unpack/Decrypt Attempts (if packing score >= 5)

When packing is detected, follow this escalation chain:

**Level 1: Ghidra Auto-Detection**

Ghidra may auto-detect certain packed formats during import. Check the triage JSON's `binary_info.format` field - if Ghidra reports the format correctly despite packing indicators, its auto-analysis may have handled basic unpacking.

**Level 2: Known Packer Tools**

For identified packers, use the appropriate tool:

| Packer | Tool | Command |
|--------|------|---------|
| UPX | `upx` | `upx -d "<TARGET>" -o "<OUTPUT>"` |
| .NET obfuscation | `de4dot` | Download from GitHub, run with `de4dot "<TARGET>"` |

If the tool needs to be downloaded:
1. Create `__ccg.Files/<ToolName>/` directory
2. Download the tool (prefer GitHub releases)
3. For Python tools: create venv first
   ```bash
   cd "__ccg.Files/<ToolName>"
   python -m venv .venv
   .venv\Scripts\activate
   pip install <tool>
   ```
4. For Node tools:
   ```bash
   cd "__ccg.Files/<ToolName>"
   npm init -y
   npm install <tool>
   ```

**Level 3: Radare2 Fallback**

If Ghidra cannot handle the packing, pass to the `rce-radare2` skill:

```
Use the rce-radare2 skill to attempt unpacking of <TARGET>.
The binary was identified as packed by Ghidra with score N/10.
Identified packer: <name or Unknown>.
```

Radare2 can attempt:
- ESIL emulation for simple unpacking stubs
- Manual OEP (Original Entry Point) detection
- Memory dump after unpacking

**Level 4: Web Search for CLI Tools**

If both Ghidra and radare2 fail:

1. Search the web for: `"<packer_name>" unpack CLI tool github`
2. Prefer tools that are:
   - CLI-based (no GUI required)
   - Open source (GitHub preferred)
   - Recently maintained
   - Python or standalone executables
3. Download to `__ccg.Files/<ToolName>/`
4. Create venv for Python tools (always)
5. Document findings in `__research/unpacking_<binary_name>.md`

**Level 5: Manual Collaboration**

If all automated approaches fail:
1. Document everything tried in `__research/unpacking_<binary_name>.md`
2. Present findings to user
3. Suggest approaches:
   - Dynamic analysis (run and dump from memory)
   - x64dbg + ScyllaHide for anti-debug bypass
   - Custom unpacking script based on packer behavior
4. Work hand-in-hand with user to develop a solution

**After successful unpacking:**
1. Save unpacked binary to `__ccg.Files/<binary_name>_unpacked.<ext>`
2. Re-run Phase 1 triage on the unpacked binary
3. Verify packing score is now < 3
4. Proceed to Phase 2 with the clean binary

---

### Triage Output Format

After collecting all data from GhidraTriage.py, present findings as a structured report:

```markdown
## Binary Triage Report: <filename>

### Identity
| Property | Value |
|----------|-------|
| File | `<filename>` |
| Format | PE32+ / ELF64 / Mach-O / ... |
| Architecture | x86-64 / ARM / MIPS / ... |
| Endianness | Little / Big |
| Address Size | 32-bit / 64-bit |
| Language ID | x86:LE:64:default |
| Compiler Spec | windows / gcc / ... |
| Image Base | 0x... |
| Functions (auto-detected) | N |
| Symbols | N |

### Memory Layout
| Block | Start | End | Size | Permissions | Entropy | Status |
|-------|-------|-----|------|-------------|---------|--------|
| .text | 0x... | 0x... | ... | r-x | 6.23 | normal |
| .rdata | 0x... | 0x... | ... | r-- | 4.81 | normal |
| .data | 0x... | 0x... | ... | rw- | 3.12 | low/sparse |
| .rsrc | 0x... | 0x... | ... | r-- | 7.21 | packed/encrypted |
| **Total** | | | | | **5.87** | |

### Entry Points
| Address | Name |
|---------|------|
| 0x... | entry |
| 0x... | main |

### Packing Assessment
**Verdict**: [NOT PACKED / UNLIKELY PACKED / POSSIBLY PACKED / LIKELY PACKED / PACKED]
**Score**: N/10
**Confidence**: [LOW / MEDIUM / HIGH]
**Identified Packer**: [name or "None detected"]

[If score >= 3:]
Indicators:
- [list each triggered heuristic with its score]

Impact on analysis:
- [describe impact based on packing level]

Recommended approach:
- [specific unpacking recommendation]

### Import Summary
- **Total imports**: N from M libraries
- **Key libraries**: [list with one-line purpose each]

### Capability Assessment
Based on imports, this binary can:
- [bullet list of capabilities by category]

| Category | APIs Found | Risk Level |
|----------|-----------|------------|
| File I/O | CreateFile, ReadFile, WriteFile | LOW |
| Network | connect, send, recv | HIGH |
| Process | CreateProcess, OpenProcess | HIGH |
| Memory | VirtualAlloc, VirtualProtect | MEDIUM |
| Crypto | CryptEncrypt, CryptDecrypt | MEDIUM |
| Registry | RegOpenKey, RegSetValue | LOW |
| Anti-Debug | IsDebuggerPresent | HIGH |

### Export Summary
- **Total exports**: N
- [List notable exports if DLL]

### Anomalies / Red Flags
- [List anything suspicious]
- [If nothing: "No obvious anomalies detected"]

### Recommended Next Steps
- [ ] Phase 2: Full binary scan (functions, strings, classes, structures)
- [ ] Decompile main entry function
- [ ] Investigate [specific function/import/string]
```

---

## Phase 2: BINARY SCAN

Phase 2 answers: **What are the key components of this binary - its functions, strings, classes, structures, and how do they relate?**

Phase 2 runs only after Phase 1 is complete and the binary is confirmed clean (not packed, or successfully unpacked).

> **Performance note:** Ghidra's full analysis can take 5-60+ seconds depending on binary size. For binaries > 5MB, warn the user. The `-analysisTimeoutPerFile` flag prevents hangs.

### Step 1: Run GhidraScan

For Phase 2, we keep the Ghidra project (no `-deleteProject`) to enable Phase 3 decompilation without re-analysis.

Create batch wrapper `__ccg.Files/run_scan.bat`:

```batch
@echo off
set GHIDRA=E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
set SCRIPTS=<absolute_path_to>\__ccg.Files\GhidraScripts
set TARGET=<absolute_path_to_binary>
set PROJ_DIR=<absolute_path_to>\__ccg.Files\ghidra_project
set OUTPUT=<absolute_path_to>\__research\<binary_name>_scan.json

if not exist "%PROJ_DIR%" mkdir "%PROJ_DIR%"

python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "analysis_proj" -import "%TARGET%" -postScript GhidraScan.py "%OUTPUT%" 500 1000 -scriptPath "%SCRIPTS%" -analysisTimeoutPerFile 300
```

**Script arguments:**
- `$OUTPUT` - Path to write scan JSON
- `500` - Max strings to extract (increase for string-heavy binaries)
- `1000` - Max functions to detail (increase for large binaries)

**After the command completes**, read the JSON output:

```bash
cat "__research/<binary_name>_scan.json"
```

### Step 2: String Analysis

Parse the `strings` section of the scan JSON. Categorize by the auto-detected categories:

| Category | Priority | Examples |
|----------|----------|---------|
| `url` | HIGH | `http://`, `https://`, `ftp://` |
| `file_path` | HIGH | `C:\Users\...`, `/tmp/...`, `\\\\server\share` |
| `file_reference` | HIGH | `.dll`, `.exe`, `.sys`, `.bat`, `.ps1` |
| `registry` | HIGH | `HKEY_LOCAL_MACHINE`, `SOFTWARE\\` |
| `credential_related` | HIGH | `password`, `token`, `key`, `secret` |
| `command_execution` | HIGH | `cmd.exe`, `powershell`, `bash` |
| `network_indicator` | HIGH | IP addresses, hostnames |
| `error_message` | MEDIUM | Error text, exception messages |
| `format_string` | LOW | `%s`, `%d`, `{0}` |
| `general` | LOW | Everything else |

**String report format:**

Present top strings by category (HIGH priority first), with their referencing functions. This bridges Phase 1 triage with Phase 2 code analysis.

### Step 3: Function Analysis

Parse the `functions` section. Present metrics:

**Function Summary:**

| Metric | Count |
|--------|-------|
| Total functions | N |
| Named functions | N |
| Unnamed (auto-detected) | N |
| Thunks/wrappers | N |
| External/imported | N |

**Size Distribution:**

| Size Range | Count | Description |
|------------|-------|-------------|
| 0-50 bytes | N | Tiny (stubs, wrappers) |
| 51-200 bytes | N | Small (simple functions) |
| 201-1000 bytes | N | Medium (standard functions) |
| 1001-5000 bytes | N | Large (complex logic) |
| 5001+ bytes | N | Very large (dispatch tables, state machines) |

**Notable Functions:**
- Top 10 by caller count (most referenced)
- Top 10 by callee count (hub/dispatcher functions)
- Functions with suspicious names (crypt, socket, inject, hook, etc.)
- Functions referencing HIGH-priority strings

### Step 4: Class/Namespace Analysis

Parse the `namespaces` section. Present class hierarchy:

```markdown
### Classes and Namespaces
| Namespace | Type | Parent | Functions |
|-----------|------|--------|-----------|
| CMainApp | class | Global | 12 (Init, Run, Shutdown, ...) |
| CNetwork | class | Global | 8 (Connect, Send, Recv, ...) |
| Crypto | namespace | Global | 5 (Encrypt, Decrypt, ...) |
```

If no classes/namespaces found: "No class or namespace structures detected. Binary may be C (not C++), stripped, or statically compiled."

### Step 5: Structure/Data Type Analysis

Parse the `data_types` section. Present key structures:

```markdown
### Key Structures
| Name | Size | Fields | Category |
|------|------|--------|----------|
| CONFIG_DATA | 128 bytes | 8 | Application config |
| NETWORK_PACKET | 64 bytes | 6 | Network protocol |
| FILE_HEADER | 32 bytes | 4 | File format |

### Enumerations
| Name | Values | Usage |
|------|--------|-------|
| ERROR_CODES | 15 | Error handling |
| COMMAND_IDS | 8 | Command dispatch |
```

### Step 6: Cross-Reference Summary

Parse the `xref_summary` section. Identify:

- **Most referenced functions**: These are critical infrastructure (utilities, error handlers, core logic)
- **Hub functions**: Functions calling 10+ others are dispatchers, init routines, or main loops
- **Isolated functions**: Zero callers AND callees may be dead code, callbacks, or jump-table targets

### Step 7: Radare2 Blindspot Check

If Ghidra's scan has gaps (e.g., stripped binary with few named functions, or unusual architecture), supplement with radare2:

```
Use the rce-radare2 skill to perform Phase 2 static analysis on <TARGET>.
Focus on: [specific areas where Ghidra had limited results]
```

Common Ghidra blindspots that radare2 can help with:
- **Entropy per-section**: radare2's `iSj entropy` is more reliable for PE sections
- **Import categorization**: radare2 provides more granular import analysis
- **Function complexity metrics**: radare2's `aflj` includes cyclomatic complexity
- **Binary diffing**: radare2's `radiff2` for comparison (if multiple versions exist)

---

### Scan Output Format

```markdown
## Binary Scan Report: <filename>

### Scan Parameters
| Parameter | Value |
|-----------|-------|
| Binary | <filename> |
| Total functions | N |
| Strings extracted | N / N total |
| Namespaces/Classes | N |
| Structures | N |
| Enumerations | N |

### Function Overview
[Tables from Step 3]

### String Intelligence
[Categorized strings from Step 2, HIGH priority first]

### Class/Namespace Map
[Hierarchy from Step 4]

### Data Structures
[Key structures from Step 5]

### Cross-Reference Highlights
[Summary from Step 6]

### Recommended Phase 3 Targets
| Priority | Function | Address | Why |
|----------|----------|---------|-----|
| 1 | [name] | 0x... | [Most referenced + suspicious name] |
| 2 | [name] | 0x... | [Hub function, dispatches to N callees] |
| 3 | [name] | 0x... | [References credential-related strings] |

### Ready for Phase 3
The binary has been mapped. What direction would you like to take?
- [ ] Decompile specific function(s)
- [ ] Trace specific string/import to code
- [ ] Deep dive into a class/namespace
- [ ] Compare with another binary version
- [ ] Export analysis to file
- [ ] Other: [describe]
```

---

## Phase 3: LET'S GET TO HACKING

Phase 3 is **interactive and user-directed**. After Phases 1 and 2 are complete, present the findings and ask the user what direction they want to take.

**Always ask the user before proceeding with Phase 3.** Present the Phase 2 summary and recommended targets, then let the user choose.

### Available Phase 3 Operations

#### Decompile Function

Use the persistent Ghidra project from Phase 2:

Create batch wrapper `__ccg.Files/run_decompile.bat`:

```batch
@echo off
set GHIDRA=E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
set SCRIPTS=<absolute_path_to>\__ccg.Files\GhidraScripts
set PROJ_DIR=<absolute_path_to>\__ccg.Files\ghidra_project
set OUTPUT=<absolute_path_to>\__research\<binary_name>_decompile_<func_name>.json

python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "analysis_proj" -process "<binary_name>" -postScript GhidraDecompile.py "%OUTPUT%" "<function_name_or_address>" 60 -scriptPath "%SCRIPTS%" -noanalysis
```

**Function identifier formats:**
- By name: `main`, `FUN_00401000`, `CMainApp::Init`
- By address: `0x00401000`, `00401000`
- Partial match: `Init` (matches first function containing "Init")

**Present decompiled output as:**

```markdown
### Decompiled: <function_name> @ <address>

**Signature:** `<decompiler_signature>`
**Size:** N bytes | **Parameters:** N | **Variables:** N
**Called by:** [list callers]
**Calls:** [list callees with categories]

```c
// Ghidra decompiled pseudo-C
<decompiled_code>
```

**Behavioral Assessment:**
- Purpose: [one-sentence hypothesis]
- Capabilities: [from import calls]
- Risk: [if applicable]
```

#### Trace Import to Code

Find which functions call a specific import:

1. Get the import's address from the Phase 1 triage JSON
2. Look through Phase 2 scan JSON for functions that reference this import
3. Decompile the most interesting callers

#### Trace String to Code

Find which functions reference a specific string:

1. Get the string's address from the Phase 2 scan JSON
2. The `referenced_by` field shows which functions use it
3. Decompile those functions for context

#### Deep Dive into Class/Namespace

For C++ binaries with class structures:

1. List all functions in the target namespace from Phase 2 scan
2. Decompile key methods (constructor, destructor, main logic)
3. Map the class hierarchy and virtual function tables

#### Export Analysis Results

Save comprehensive analysis to `__research/`:

```bash
# All research outputs are already in __research/ as JSON
# Create a human-readable summary markdown:
```

Write a summary markdown to `__research/<binary_name>_analysis_summary.md` combining:
- Phase 1 triage findings
- Phase 2 scan overview
- Phase 3 deep dive results
- Key findings and conclusions

---

## Ghidra Project Management

### Temporary Projects (Phase 1)

For quick triage, use `-deleteProject` to auto-cleanup. All commands use batch wrappers (see Phase 1/2/3 sections above for full examples).

Key pattern:
```batch
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%TEMP%\ghidra_triage" "triage_proj" -import "%TARGET%" -postScript GhidraTriage.py "%OUTPUT%" -scriptPath "%SCRIPTS%" -deleteProject
```

### Persistent Projects (Phase 2+)

For multi-phase analysis, keep the project for reuse:

```batch
:: Phase 2: Create project (no -deleteProject)
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "analysis_proj" -import "%TARGET%" -postScript GhidraScan.py "%OUTPUT%" -scriptPath "%SCRIPTS%"

:: Phase 3: Reuse project (no re-analysis with -noanalysis)
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "analysis_proj" -process "<binary_name>" -postScript GhidraDecompile.py "%OUTPUT%" "main" -scriptPath "%SCRIPTS%" -noanalysis
```

### Cleanup

When analysis is complete and the user no longer needs the project:

```bash
rm -rf "__ccg.Files/ghidra_project"
```

The JSON outputs in `__research/` are preserved and self-contained.

### Multiple Binaries

For analyzing multiple related binaries, use a single project:

```batch
:: Import first binary
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "multi_proj" -import "binary1.exe" -postScript GhidraTriage.py "__research\binary1_triage.json" -scriptPath "%SCRIPTS%"

:: Import second binary (use -overwrite if name conflicts)
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless "%PROJ_DIR%" "multi_proj" -import "binary2.exe" -postScript GhidraTriage.py "__research\binary2_triage.json" -scriptPath "%SCRIPTS%"
```

---

## Analysis Timeout Guidelines

| Binary Size | Recommended Timeout | Notes |
|-------------|-------------------|-------|
| < 1MB | 60 seconds | Quick analysis |
| 1-5MB | 120 seconds | Standard |
| 5-20MB | 300 seconds | Warn user about wait time |
| 20-100MB | 600 seconds | May need increased MAXMEM |
| > 100MB | 900+ seconds | Consider targeted analysis of specific modules |

To increase Ghidra's heap memory (for very large binaries), edit `analyzeHeadless.bat` and change:
```
set MAXMEM=2G
```
to a higher value (e.g., `4G`, `8G`).

---

## Anti-Patterns

| Avoid | Why | Instead |
|-------|-----|---------|
| Running without `2>NUL` | Ghidra's analysis produces verbose stdout/stderr noise | Always redirect stderr |
| Using `-deleteProject` in Phase 2 | Lose analysis results, must re-analyze for Phase 3 | Only use `-deleteProject` for Phase 1 triage |
| Skipping Phase 1 triage | Phase 2 on packed binary produces garbage | Always triage first to check packing |
| Extracting all strings (no limit) | Can produce 50MB+ JSON, floods context | Use max_strings argument (default 500) |
| Extracting all functions (no limit) | Large binaries have 10,000+ functions | Use max_functions argument (default 1000) |
| Re-running analysis on `-process` | Wastes time re-analyzing an already analyzed project | Use `-noanalysis` with `-process` |
| Running Ghidra while GUI is open | Project lock conflict | Close Ghidra GUI before headless analysis |
| Decompiling all functions | Each decompilation takes seconds, 1000 functions = 30+ minutes | Decompile targeted functions from Phase 2 priorities |
| Ignoring script log output | Errors and warnings may indicate issues | Check `-scriptlog` output after each run |
| Hardcoding temp project paths | Conflicts between concurrent runs | Use unique project names or `%TEMP%/ghidra_<binary>` |
| Not creating `__research` folder | JSON output has no destination | Always create folder structure first (Step 1) |
| Using `analyzeHeadless.bat` directly | Fails with PyGhidra scripts on Windows (path spaces, Python version issues) | Always use `python -m pyghidra.ghidra_launch` via batch wrapper |
| Running Phase 2 on .NET assemblies | Ghidra misinterprets CIL as x86, produces garbage | Check for `_CorDllMain`/`MSCOREE.DLL` in triage, use ilspycmd instead |
| Trusting packing score on .NET | Single CLR import triggers false positive (score 3) | Apply .NET detection heuristic before interpreting packing results |

---

## Integration with RCE Pipeline

This skill integrates with the existing RCE tool pipeline:

```
Step 1: rce-exeinfope (Detect It Easy)
  -> Quick binary identification
  -> Packer/protector detection
  -> Entry point signature matching

Step 2: rce-ghidra (THIS SKILL)
  -> Phase 1: Deep binary identification + packing assessment
  -> Phase 2: Full binary scan (functions, strings, classes, structures)
  -> Phase 3: Interactive decompilation and deep dive
  -> Superior decompilation quality vs radare2

Step 3: rce-radare2 (radare2)
  -> Supplementary analysis for Ghidra blindspots
  -> Per-section entropy (more reliable for PE)
  -> Cyclomatic complexity metrics
  -> Binary diffing (radiff2)
  -> Batch command scripting
  -> Dynamic analysis capabilities (r2 -d)
```

**When to prefer Ghidra over radare2:**
- Decompilation quality (Ghidra's decompiler is far superior)
- Data type / structure recovery
- Class hierarchy analysis (C++, Java, ObjC)
- Large binary analysis (Ghidra handles scale better)
- Cross-reference tracking

**When to prefer radare2 over Ghidra:**
- Quick one-shot queries (no project setup needed)
- Per-section entropy analysis
- Cyclomatic complexity metrics
- Binary diffing / comparison
- Dynamic/debug analysis
- Scripted batch operations

**Cross-validation:** For critical binaries, run both tools and compare:
- Packing scores should be consistent (same heuristic system)
- Function counts may differ (different analysis engines)
- Import tables should match
- Strings should largely overlap

---

## Reference Documents

- [Ghidra Headless Command Reference](references/ghidra-headless-commands.md) - Full command and API reference

---

## Extension Points (future enhancements)

- YARA rule integration via Ghidra's built-in `RunYARAFromGhidra.py` script
- BSim (Binary Similarity) for malware family clustering
- Version tracking for patch analysis across binary versions
- PDB symbol loading for Microsoft binaries
- Custom Ghidra analyzers for specific binary formats
- GhidraTriage.py .NET auto-detection: add CLR metadata stream enumeration directly in triage script
- Ghidra script for automated vulnerability pattern detection
- Integration with VirusTotal/threat intel for hash lookups
