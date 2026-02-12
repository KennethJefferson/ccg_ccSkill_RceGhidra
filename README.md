# ccg_ccSkill_RceGhidra

A Claude Code skill for automated reverse code engineering using Ghidra's headless analyzer. Performs phased binary analysis -- identification, packing detection, function/string/class/structure scanning, and on-demand decompilation -- with structured JSON output from custom PyGhidra (Python 3) scripts. Includes .NET assembly detection with automatic handoff to `ilspycmd`.

## What It Does

This skill gives Claude Code the ability to reverse engineer compiled binaries through a 3-phase pipeline:

| Phase | Purpose | Output |
|-------|---------|--------|
| **Phase 1: Triage** | Binary identification, format detection, entropy analysis, packing assessment | `_triage.json` |
| **Phase 2: Scan** | Function enumeration, string extraction, class/namespace mapping, cross-references | `_scan.json` |
| **Phase 3: Decompile** | On-demand function decompilation to pseudo-C with variable recovery and call graphs | `_decompile_<func>.json` |

For .NET/CIL assemblies (detected automatically), the skill bypasses Ghidra and decompiles directly to C# source using `ilspycmd`.

## Architecture

```
.claude/
  CLAUDE.md                              # Project conventions and config
  skills/
    rce-ghidra/
      SKILL.md                           # Full skill definition (~900 lines)
      references/
        GhidraTriage.py                  # Phase 1 PyGhidra script
        GhidraScan.py                    # Phase 2 PyGhidra script
        GhidraDecompile.py               # Phase 3 PyGhidra script
        ghidra-headless-commands.md      # Ghidra headless API reference
```

At runtime, scripts are copied to the target project's `__ccg.Files/GhidraScripts/` directory.

## Requirements

- **Ghidra 12.0.2** (with bundled Java)
- **Python 3.10+** with `pyghidra` and `jpype1` installed
- **Claude Code** (CLI) with skill support
- **ilspycmd** (optional, for .NET assemblies): `dotnet tool install ilspycmd -g`
- **radare2** (optional, for supplementary analysis via `rce-radare2` skill)

## Quick Start

1. Clone this repo into your Claude Code skills workspace
2. Install PyGhidra from Ghidra's bundled wheels:
   ```bash
   pip install --no-index -f "<GHIDRA_PATH>\Ghidra\Features\PyGhidra\pypkg\dist" pyghidra
   ```
3. Update the Ghidra install path in `.claude/CLAUDE.md` and `.claude/skills/rce-ghidra/SKILL.md`
4. Point Claude Code at a binary:
   ```
   analyze C:\path\to\target.exe with ghidra
   ```

See [Usage.md](Usage.md) for detailed instructions.

## Supported Binary Formats

| Platform | Formats |
|----------|---------|
| Windows | PE32, PE32+, PE64 (.exe, .dll, .sys, .ocx, .drv) |
| Linux | ELF32, ELF64 (.so, .ko, no extension) |
| macOS | Mach-O, Universal Binary (.dylib, no extension) |
| Mobile | DEX, APK, IPA |
| .NET | CIL assemblies (.dll, .exe) -- auto-detected, decompiled to C# |
| Firmware | Raw binary, Intel HEX, Motorola S-Record |

## Integration

Works alongside other RCE skills in the pipeline:

```
rce-exeinfope  -->  rce-ghidra  -->  rce-radare2
(quick ID)          (deep analysis)   (supplementary)
```

## License

MIT
