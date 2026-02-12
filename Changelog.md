# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-02-12

### Changed
- Migrated all scripts from Jython (Python 2) to PyGhidra (Python 3) for Ghidra 12.0.2 compatibility
- Replaced `analyzeHeadless.bat` invocation with `python -m pyghidra.ghidra_launch` via batch wrappers
- Replaced `jarray.zeros(size, 'b')` with `jpype.JArray(jpype.JByte)(size)` in GhidraTriage.py
- Fixed Python 2 ternary `and/or` patterns to proper `if/else` in GhidraTriage.py
- Updated SKILL.md with PyGhidra launch patterns, batch wrapper examples, and .NET detection workflow
- Updated CLAUDE.md with PyGhidra requirements and conventions

### Added
- .NET assembly auto-detection (Step 4b in Phase 1): detects `_CorDllMain`/`MSCOREE.DLL` single-import pattern
- `ilspycmd` integration for .NET/CIL decompilation to full C# source
- Unity game binary recognition (`Assembly-CSharp.dll` in `<Game>_Data/Managed/`)
- Three new anti-patterns in SKILL.md (direct analyzeHeadless, .NET Phase 2, false positive packing)
- Windows-specific notes: batch wrappers for paths with spaces, `%TEMP%` directory pre-creation
- README.md, Claude.md, Usage.md, Changelog.md documentation

### Fixed
- GhidraDecompile.py: corrected typo `depiledFunction()` to `decompileCompleted()` (would have caused runtime crash)

## [1.0.0] - 2026-02-12

### Added
- Initial skill definition (SKILL.md) with 3-phase analysis pipeline
- GhidraTriage.py: Phase 1 binary identification with entropy analysis and packing heuristics
- GhidraScan.py: Phase 2 function/string/class/structure enumeration with categorized output
- GhidraDecompile.py: Phase 3 on-demand function decompilation with variable and call graph recovery
- ghidra-headless-commands.md: Ghidra headless analyzer CLI reference
- CLAUDE.md: Project conventions and path configuration
- Packing assessment scoring system consistent with rce-radare2 skill
- Integration points with rce-exeinfope and rce-radare2 skills
- Support for PE, ELF, Mach-O, DEX, APK, firmware, and raw binary formats
