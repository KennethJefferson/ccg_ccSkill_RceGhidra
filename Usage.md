# Usage Guide

## Prerequisites

### 1. Install Ghidra 12.0.2

Download from [ghidra-sre.org](https://ghidra-sre.org/) and extract. Note the install path.

Default path used by this skill:
```
E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
```

If your path differs, update it in:
- `.claude/CLAUDE.md` (line 7)
- `.claude/skills/rce-ghidra/SKILL.md` (Prerequisites section)

### 2. Install PyGhidra

Ghidra 12.0.2 bundles PyGhidra wheels. Install from the bundled distribution:

```bash
pip install --no-index -f "<GHIDRA_PATH>\Ghidra\Features\PyGhidra\pypkg\dist" pyghidra
```

This installs both `pyghidra` and `jpype1`. Verify:

```bash
python -c "import pyghidra; print(pyghidra.__version__)"
```

### 3. Install ilspycmd (optional, for .NET)

```bash
dotnet tool install ilspycmd -g
```

### 4. Install radare2 (optional, supplementary analysis)

Download from [radare.org](https://www.radare.org/n/). Required only if using the `rce-radare2` skill alongside this one.

## Activation

The skill activates when you say any of these to Claude Code:

- "analyze `<path>` with ghidra"
- "ghidra triage `<path>`"
- "ghidra scan `<path>`"
- "decompile this binary"
- "decompile function `<name>`"
- "what does this binary do"
- "deep analysis with ghidra"
- "scan for structures/classes"

## Phase 1: Triage

Triage answers: *What is this binary, is it packed, and can we proceed?*

```
> analyze C:\path\to\target.exe with ghidra
```

Claude will:
1. Create runtime folders (`__ccg.Files/`, `__research/`, `__docs/`)
2. Copy PyGhidra scripts to `__ccg.Files/GhidraScripts/`
3. Run `GhidraTriage.py` via headless Ghidra
4. Present a structured triage report with:
   - Binary identity (format, architecture, compiler)
   - Section entropy analysis
   - Import/export tables
   - Packing assessment with confidence score

### .NET Auto-Detection

If the binary is a .NET assembly (sole import: `_CorDllMain` from `MSCOREE.DLL`), Claude will:
1. Flag the binary as .NET/CIL
2. Offer to decompile with `ilspycmd` (produces full C# source)
3. Skip Ghidra Phases 2 and 3 (they produce garbage on .NET)

## Phase 2: Scan

Scan answers: *What are the key components -- functions, strings, classes, structures?*

After Phase 1 confirms the binary is clean (not packed), Claude runs `GhidraScan.py`:

- Function enumeration with size distribution and cross-reference counts
- String extraction categorized by type (URLs, file paths, credentials, etc.)
- Class/namespace hierarchy
- Data structure and enumeration recovery
- Recommended decompilation targets

## Phase 3: Decompile

Phase 3 is interactive. After Phase 2, Claude presents recommended targets and you choose:

- **Decompile function**: By name (`main`, `CryptoInit`) or address (`0x00401000`)
- **Trace import**: Find which functions call a specific API
- **Trace string**: Find which functions reference a specific string
- **Deep dive class**: Decompile all methods in a namespace

Output includes pseudo-C source, variable types, call graphs, and behavioral assessment.

## Runtime Folder Structure

These folders are created alongside the target binary during analysis:

```
target_project/
  __ccg.Files/
    GhidraScripts/          # Copied PyGhidra scripts
    ghidra_project/          # Persistent Ghidra project (Phase 2+)
    Decompiled/              # ilspycmd C# output (.NET only)
    run_triage.bat           # Generated batch wrappers
    run_scan.bat
    run_decompile.bat
  __research/
    target_triage.json       # Phase 1 output
    target_scan.json         # Phase 2 output
    target_decompile_*.json  # Phase 3 output(s)
    *.md                     # Analysis notes
  __docs/
    (user conversation logs)
```

## Examples

### Native PE Binary

```
> analyze C:\samples\malware.exe with ghidra

Phase 1: PE32+ x86-64, not packed, 847 functions detected
Phase 2: 12 suspicious strings (URLs, registry keys), 3 crypto imports
Phase 3: Decompile CryptoInit -> AES key derivation from hardcoded seed
```

### .NET Assembly (Unity Game)

```
> analyze "Geometry Survivor_Data\Managed\Assembly-CSharp.dll" with ghidra

Phase 1: .NET assembly detected (CIL bytecode, _CorDllMain import)
Auto-redirect: ilspycmd decompiles to 444 C# source files
Browse: PlayerProfile.cs, GameBoot.cs, WeaponManager.cs...
```

### Packed Binary

```
> analyze packed_sample.exe with ghidra

Phase 1: Packing score 7/10 (UPX detected), .text entropy 7.8
Unpacking: upx -d packed_sample.exe -> packed_sample_unpacked.exe
Re-triage: Score 0, proceed to Phase 2
```

## Troubleshooting

| Problem | Cause | Fix |
|---------|-------|-----|
| "Python is not available" | PyGhidra not installed | `pip install --no-index -f <wheels_dir> pyghidra` |
| "Do you wish to install PyGhidra?" (EOFError) | `pyghidraRun.bat` found wrong Python | Use `python -m pyghidra.ghidra_launch` directly |
| Directory not found | Ghidra needs parent dir to exist | Add `mkdir "%TEMP%\<dir>"` to batch wrapper |
| Garbage decompilation on .dll | .NET assembly misidentified as native | Check for `_CorDllMain` import, use ilspycmd |
| Packing score 3 on .NET | False positive from single import | Normal for .NET, ignore and check Step 4b |
| Script timeout | Binary too large | Increase `-analysisTimeoutPerFile` value |
