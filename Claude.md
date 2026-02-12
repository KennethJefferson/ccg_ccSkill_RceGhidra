# Claude.md -- AI Assistant Guide

This file provides context for AI assistants (Claude, etc.) working with this repository.

## Project Identity

- **Type**: Claude Code Skill (`.claude/skills/rce-ghidra/`)
- **Domain**: Reverse code engineering, binary analysis, decompilation
- **Runtime**: Ghidra 12.0.2 headless via PyGhidra (Python 3)
- **Platform**: Windows (primary), adaptable to Linux/macOS

## Key Files

| File | Purpose | Edit Frequency |
|------|---------|----------------|
| `.claude/skills/rce-ghidra/SKILL.md` | Main skill definition, activation triggers, full pipeline | Rarely |
| `.claude/CLAUDE.md` | Project conventions, paths, quick reference | Occasionally |
| `.claude/skills/rce-ghidra/references/GhidraTriage.py` | Phase 1 script | Rarely |
| `.claude/skills/rce-ghidra/references/GhidraScan.py` | Phase 2 script | Rarely |
| `.claude/skills/rce-ghidra/references/GhidraDecompile.py` | Phase 3 script | Rarely |

## Critical Technical Details

### PyGhidra (NOT Jython)

Ghidra 12.0.2 replaced Jython with PyGhidra. The correct headless launch command is:

```batch
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless <args>
```

Do NOT use `analyzeHeadless.bat` directly -- it fails to initialize PyGhidra properly for script execution.

### Windows Path Handling

Ghidra's install path contains spaces. Always wrap commands in `.bat` files with `set` variables:

```batch
@echo off
set GHIDRA=E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ...
```

### .NET Detection

If triage JSON shows `imports.count == 1` and the sole import is `_CorDllMain` from `MSCOREE.DLL`, this is a .NET assembly. Skip Ghidra Phases 2/3 and use `ilspycmd` instead.

### Runtime Folder Convention

When analyzing a binary, these folders are created alongside it (not in the skill repo):

- `__ccg.Files/` -- Generated scripts, batch wrappers, Ghidra projects, decompiled output
- `__research/` -- JSON analysis output and markdown notes
- `__docs/` -- User's conversation logs (do not write here)

## Common Pitfalls

1. Forgetting `mkdir "%TEMP%\<dir>"` before Ghidra runs (it won't create parent dirs)
2. .NET assemblies produce false-positive packing scores (single import triggers heuristic)
3. `pyghidraRun.bat` may find wrong Python version -- bypass it, call `pyghidra.ghidra_launch` directly
4. Java byte arrays in PyGhidra use `jpype.JArray(jpype.JByte)(size)`, not Jython's `jarray.zeros()`

## Contribution Notes

- All PyGhidra scripts must be Python 3 compatible
- Scripts write JSON to files (not stdout) for reliable parsing
- Packing heuristic scoring must stay consistent with `rce-radare2` skill
- Test any script changes against both native PE binaries and .NET assemblies
