# rce-ghidra Project

Automated reverse code engineering skill using Ghidra headless analyzer.

## Ghidra Installation

Path: `E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2`
Version: 12.0.2

## PyGhidra (CRITICAL)

Ghidra 12.0.2 uses **PyGhidra (Python 3)**, NOT Jython. All scripts are Python 3.

**Launch command** (do NOT use `analyzeHeadless.bat` directly):
```batch
python -m pyghidra.ghidra_launch --install-dir "%GHIDRA%" ghidra.app.util.headless.AnalyzeHeadless <args>
```

Always wrap in a `.bat` file due to spaces in Ghidra's install path.

**Installation** (one-time):
```bash
pip install --no-index -f "<GHIDRA>\Ghidra\Features\PyGhidra\pypkg\dist" pyghidra
```

## Skill Location

`.claude/skills/rce-ghidra/SKILL.md`

## Ghidra PyGhidra Scripts (bundled with skill)

`.claude/skills/rce-ghidra/references/` contains the source-of-truth scripts:
- `GhidraTriage.py` - Phase 1: Binary identification + packing detection
- `GhidraScan.py` - Phase 2: Functions, strings, classes, structures
- `GhidraDecompile.py` - Phase 3: On-demand function decompilation

At runtime these get copied to the RCE project's `__ccg.Files/GhidraScripts/` directory.

## .NET Assembly Handling

Ghidra cannot meaningfully analyze .NET/CIL assemblies. Detect via triage JSON:
- Single import: `_CorDllMain` from `MSCOREE.DLL` = .NET assembly
- Use `ilspycmd` (`dotnet tool install ilspycmd -g`) to decompile to C# source
- Skip Ghidra Phases 2 and 3 for .NET binaries

## Runtime Folder Structure (created per-project, alongside binaries)

| Folder | Purpose |
|--------|---------|
| `__ccg.Files/` | Generated scripts, tools, modified binaries |
| `__ccg.Files/GhidraScripts/` | Copied Ghidra PyGhidra scripts (runtime) |
| `__ccg.Files/ghidra_project/` | Persistent Ghidra project (Phase 2+) |
| `__ccg.Files/Decompiled/` | ilspycmd output for .NET assemblies |
| `__ccg.Files/<ToolName>/` | External tools (unpacking, etc.) |
| `__docs/` | User's conversation sessions (user-managed) |
| `__research/` | Analysis findings (markdown + JSON only) |

## Key Conventions

- All Ghidra headless commands use `python -m pyghidra.ghidra_launch` via batch wrappers
- Scripts output JSON to files in `__research/` (not stdout) for reliable parsing
- Phase 1 uses temporary projects (`-deleteProject`)
- Phase 2+ keeps persistent project in `__ccg.Files/ghidra_project/`
- Subsequent scripts use `-process` with `-noanalysis` to avoid re-analyzing
- Packing heuristic scoring is consistent with the rce-radare2 skill
- Never execute/debug a binary without explicit user consent
- Always create folder structure (`__ccg.Files`, `__docs`, `__research`) before any analysis
- Claude parses JSON output directly from files - no need for external tools
- Phase 1 triage runs first on every new binary before deeper analysis
- Check for .NET assemblies after Phase 1 before proceeding to Phase 2
- Ensure `%TEMP%\<dir>` exists before Ghidra headless runs (Ghidra won't create parent dirs)
