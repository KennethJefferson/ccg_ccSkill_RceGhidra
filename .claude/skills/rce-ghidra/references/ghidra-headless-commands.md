# Ghidra Headless Analyzer Command Reference

Quick reference for all Ghidra headless commands used by this skill. All commands are designed for non-interactive (CLI/batch) use.

## Environment

```bash
GHIDRA="E:\Portable Apps.Hacking.Rce.Disassembler - Ghidra V12.0.2"
SCRIPTS="__ccg.Files\GhidraScripts"
```

All commands suppress stderr with `2>NUL` (Windows) to get clean output.

---

## analyzeHeadless - Core Invocation

### Basic Syntax

```bash
"$GHIDRA\support\analyzeHeadless.bat" <project_location> <project_name> [options]
```

### Import Mode (new binary analysis)

```bash
"$GHIDRA\support\analyzeHeadless.bat" "<project_dir>" "ghidra_proj" ^
    -import "<TARGET>" ^
    -postScript <ScriptName.py> <arg1> <arg2> ^
    -scriptPath "<script_dir>" ^
    -scriptlog "<log_path>" ^
    -deleteProject ^
    2>NUL
```

| Flag | Description |
|------|-------------|
| `-import <file>` | Import and analyze a binary (creates project if needed) |
| `-postScript <script> [args]` | Run script after analysis. Args accessed via `getScriptArgs()` |
| `-preScript <script> [args]` | Run script before analysis |
| `-scriptPath "<path>"` | Additional search path for scripts |
| `-scriptlog <path>` | Script output log location (println/printerr go here) |
| `-log <path>` | Analysis engine log location |
| `-deleteProject` | Delete project after processing (temp analysis) |
| `-overwrite` | Overwrite existing project file on re-import |
| `-noanalysis` | Skip auto-analysis (just import) |
| `-readOnly` | Don't save imported file to project |
| `-recursive [depth]` | Recurse into directories/containers |

### Process Mode (existing project)

```bash
"$GHIDRA\support\analyzeHeadless.bat" "<project_dir>" "ghidra_proj" ^
    -process "<binary_name>" ^
    -postScript <ScriptName.py> <arg1> ^
    -scriptPath "<script_dir>" ^
    -noanalysis ^
    -scriptlog "<log_path>" ^
    2>NUL
```

| Flag | Description |
|------|-------------|
| `-process [file]` | Process existing file in project (omit file for all) |
| `-noanalysis` | Skip re-analysis (use existing analysis) |

### Advanced Flags

| Flag | Description |
|------|-------------|
| `-processor <languageID>` | Force processor (e.g., `x86:LE:32:default`, `x86:LE:64:default`) |
| `-cspec <compilerSpecID>` | Force compiler spec (e.g., `windows`, `gcc`) |
| `-analysisTimeoutPerFile <secs>` | Analysis timeout per file |
| `-max-cpu <cores>` | Limit CPU cores for parallel processing |
| `-loader <name>` | Force specific loader (PeLoader, ElfLoader, MachoLoader, BinaryLoader) |
| `-loader-baseAddr <addr>` | Override base address (BinaryLoader) |

---

## Common Invocation Patterns

### Phase 1: Quick Triage (temp project, auto-delete)

```bash
"$GHIDRA\support\analyzeHeadless.bat" "%TEMP%\ghidra_temp" "triage_proj" ^
    -import "<TARGET>" ^
    -postScript GhidraTriage.py "<output_json_path>" ^
    -scriptPath "$SCRIPTS" ^
    -deleteProject ^
    -analysisTimeoutPerFile 120 ^
    2>NUL
```

### Phase 2: Deep Scan (persistent project for reuse)

```bash
:: First import (if not already imported)
"$GHIDRA\support\analyzeHeadless.bat" "<project_dir>" "ghidra_proj" ^
    -import "<TARGET>" ^
    -postScript GhidraScan.py "<output_json_path>" 500 1000 ^
    -scriptPath "$SCRIPTS" ^
    -analysisTimeoutPerFile 300 ^
    2>NUL

:: Subsequent scripts on same project (no re-analysis)
"$GHIDRA\support\analyzeHeadless.bat" "<project_dir>" "ghidra_proj" ^
    -process "<binary_name>" ^
    -postScript GhidraDecompile.py "<output_path>" "main" 60 ^
    -scriptPath "$SCRIPTS" ^
    -noanalysis ^
    2>NUL
```

### Batch: Scan Directory of Binaries

```bash
"$GHIDRA\support\analyzeHeadless.bat" "<project_dir>" "batch_proj" ^
    -import "<directory>" ^
    -recursive ^
    -postScript GhidraTriage.py "<output_dir>\batch_triage.json" ^
    -scriptPath "$SCRIPTS" ^
    -deleteProject ^
    2>NUL
```

---

## Custom Script Arguments

Scripts receive arguments via `getScriptArgs()` which returns a String array.

### GhidraTriage.py

```bash
-postScript GhidraTriage.py <output_json_path>
```

| Arg | Required | Description |
|-----|----------|-------------|
| `output_json_path` | Yes | Path to write triage JSON output |

### GhidraScan.py

```bash
-postScript GhidraScan.py <output_json_path> [max_strings] [max_functions]
```

| Arg | Required | Default | Description |
|-----|----------|---------|-------------|
| `output_json_path` | Yes | - | Path to write scan JSON output |
| `max_strings` | No | 500 | Maximum strings to extract |
| `max_functions` | No | 1000 | Maximum functions to detail |

### GhidraDecompile.py

```bash
-postScript GhidraDecompile.py <output_json_path> <function_id> [timeout_secs]
```

| Arg | Required | Default | Description |
|-----|----------|---------|-------------|
| `output_json_path` | Yes | - | Path to write decompilation JSON |
| `function_id` | Yes | - | Function name or hex address (e.g., `main`, `0x00401000`) |
| `timeout_secs` | No | 60 | Decompiler timeout in seconds |

---

## Ghidra Jython API Quick Reference

### Program Access

```python
currentProgram                          # Current program being analyzed
currentProgram.getName()                # Binary filename
currentProgram.getExecutableFormat()    # PE, ELF, Mach-O, Raw
currentProgram.getExecutablePath()      # Original file path
currentProgram.getImageBase()           # Load address
currentProgram.getMinAddress()          # Lowest address
currentProgram.getMaxAddress()          # Highest address
currentProgram.getLanguage()            # Processor language
currentProgram.getCompilerSpec()        # Compiler specification
```

### Memory

```python
memory = currentProgram.getMemory()
memory.getBlocks()                      # All memory blocks
block.getName()                         # Block name (.text, .data, etc.)
block.getStart()                        # Start address
block.getEnd()                          # End address
block.getSize()                         # Size in bytes
block.isRead()                          # Read permission
block.isWrite()                         # Write permission
block.isExecute()                       # Execute permission
block.isInitialized()                   # Has actual data
block.getBytes(start, byteArray)        # Read raw bytes
```

### Functions

```python
fm = currentProgram.getFunctionManager()
fm.getFunctionCount()                   # Total function count
fm.getFunctions(True)                   # Iterator: all functions (forward)
fm.getFunctionAt(address)               # Function at exact address
fm.getFunctionContaining(address)       # Function containing address

func.getName()                          # Function name
func.getEntryPoint()                    # Entry address
func.getBody()                          # AddressSetView (body range)
func.getBody().getNumAddresses()        # Size in bytes
func.getParameters()                    # Parameter list
func.getParameterCount()                # Parameter count
func.getReturnType()                    # Return data type
func.getCallingConventionName()         # Calling convention
func.isThunk()                          # Is thunk/wrapper
func.isExternal()                       # Is external/imported
func.getCalledFunctions(monitor)        # Set of called functions
func.getCallingFunctions(monitor)       # Set of calling functions
func.getParentNamespace()               # Containing namespace/class
```

### Symbols

```python
st = currentProgram.getSymbolTable()
st.getAllSymbols(False)                  # All symbols (non-dynamic)
st.getNumSymbols()                      # Total symbol count
st.getPrimarySymbol(address)            # Primary symbol at address
st.getExternalEntryPointIterator()      # Export/entry symbols

symbol.getName()                        # Symbol name
symbol.getAddress()                     # Symbol address
symbol.getSymbolType()                  # Type: FUNCTION, LABEL, etc.
symbol.isExternal()                     # Is external
symbol.getParentNamespace()             # Parent namespace
```

### External Manager (Imports)

```python
em = currentProgram.getExternalManager()
em.getExternalLibraryNames()            # List of imported DLLs
em.getExternalLocations(libName)        # Functions from a library
loc.getLabel()                          # Import function name
loc.getExternalSpaceAddress()           # Address in external space
```

### Listing (Code Units, Data)

```python
listing = currentProgram.getListing()
listing.getDefinedData(True)            # All defined data (strings, etc.)
listing.getCodeUnitAt(address)          # Code unit at address
listing.getInstructions(True)           # All instructions

data.hasStringValue()                   # Is this a string?
data.getValue()                         # Get string/data value
data.getDataType()                      # Data type object
data.getAddress()                       # Data address
data.getLength()                        # Data length
```

### References

```python
ref_mgr = currentProgram.getReferenceManager()
ref_mgr.getReferencesFrom(address)      # Outgoing references
ref_mgr.getReferencesTo(address)        # Incoming references

ref.getFromAddress()                    # Source address
ref.getToAddress()                      # Destination address
ref.getReferenceType()                  # Type: CALL, DATA, etc.
```

### Data Types

```python
dtm = currentProgram.getDataTypeManager()
dtm.getAllDataTypes()                   # Iterator: all types
dtm.getDataTypeCount(False)            # Total count

# Structures
dt.getName()                            # Type name
dt.getLength()                          # Size in bytes
dt.getComponents()                      # Fields (for Structure)
comp.getFieldName()                     # Field name
comp.getDataType()                      # Field type
comp.getOffset()                        # Field offset
comp.getLength()                        # Field size
```

### Decompiler

```python
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.util.task import ConsoleTaskMonitor

decomp = DecompInterface()
decomp.setOptions(DecompileOptions())
decomp.openProgram(currentProgram)

result = decomp.decompileFunction(func, timeout_secs, ConsoleTaskMonitor())
result.depiledFunction()                # DecompiledFunction object
result.getHighFunction()                # HighFunction (SSA form)
result.getErrorMessage()                # Error if failed

df = result.getDecompiledFunction()
df.getC()                               # Pseudo-C source code
df.getSignature()                       # Function signature

hf = result.getHighFunction()
hf.getLocalSymbolMap()                  # Variables and params
sym.getName()                           # Variable name
sym.getDataType()                       # Variable type
sym.getSize()                           # Variable size
sym.isParameter()                       # Is parameter (vs local)
sym.getStorage()                        # Storage location

decomp.dispose()                        # Always dispose when done
```

### Script Utilities

```python
# Arguments
args = getScriptArgs()                  # String array from command line

# Output
println("message")                      # Print to script log
printerr("error")                       # Print error to script log

# Monitor
monitor = ConsoleTaskMonitor()          # For headless task monitoring
monitor.isCancelled()                   # Check if cancelled

# Addresses
af = currentProgram.getAddressFactory()
space = af.getDefaultAddressSpace()
addr = space.getAddress("0x00401000")   # Parse hex address
```

---

## Output Size Management

| Data Type | Typical Size | Strategy |
|-----------|-------------|----------|
| Binary info (triage) | 2-10KB JSON | Always safe |
| Memory blocks | 1-5KB JSON | Always safe |
| Imports | 5-200KB JSON | Safe; summarize if > 500 imports |
| Strings | 10KB-50MB JSON | ALWAYS limit via max_strings arg |
| Functions | 10KB-10MB JSON | Limit via max_functions arg |
| Structures | 5KB-5MB JSON | Fields capped at 50 per struct |
| Decompiled C | 1KB-500KB text | One function at a time |
| Full scan | 50KB-20MB JSON | Use default limits (500 strings, 1000 functions) |

---

## Project Lifecycle

```
Phase 1 (Triage):
  analyzeHeadless ... -import <binary> -deleteProject
  -> Creates temp project, imports, analyzes, runs script, deletes project

Phase 2 (Scan, needs persistence):
  analyzeHeadless ... -import <binary>
  -> Creates project, imports, analyzes, runs script, KEEPS project

Phase 2+ (Additional scripts):
  analyzeHeadless ... -process <binary_name> -noanalysis
  -> Uses existing project, skips re-analysis, runs script

Cleanup:
  Delete project directory manually when done
```

---

## Processor Language IDs (Common)

| Language ID | Description |
|-------------|-------------|
| `x86:LE:32:default` | x86 32-bit (default) |
| `x86:LE:64:default` | x86-64 / AMD64 |
| `ARM:LE:32:v7` | ARM 32-bit v7 |
| `ARM:LE:32:v8` | ARM 32-bit v8 |
| `AARCH64:LE:64:v8A` | ARM64 / AArch64 |
| `MIPS:BE:32:default` | MIPS 32-bit Big Endian |
| `MIPS:LE:32:default` | MIPS 32-bit Little Endian |
| `PowerPC:BE:32:default` | PowerPC 32-bit |
| `sparc:BE:32:default` | SPARC 32-bit |

---

## Compiler Spec IDs (Common)

| Spec ID | Description |
|---------|-------------|
| `windows` | Microsoft Visual Studio |
| `gcc` | GCC (GNU Compiler Collection) |
| `borlandcpp` | Borland C++ |
| `clangwindows` | Clang (Windows target) |
| `default` | Default for processor |

---

## Error Handling

| Error | Cause | Fix |
|-------|-------|-----|
| `Project already open` | Ghidra GUI has project open | Close Ghidra GUI or use different project name |
| `Unable to import` | Unsupported format or corrupt file | Try `-loader BinaryLoader` with `-processor` flag |
| `Analysis timeout` | Binary too large/complex | Increase `-analysisTimeoutPerFile` value |
| `Script not found` | Wrong script name or missing `-scriptPath` | Verify script path and name (include .py extension) |
| `OutOfMemoryError` | Binary too large for 2GB heap | Edit analyzeHeadless.bat, increase MAXMEM |
| `No program context` | Script runs without `-import` or `-process` | Add `-import` or `-process` flag |
