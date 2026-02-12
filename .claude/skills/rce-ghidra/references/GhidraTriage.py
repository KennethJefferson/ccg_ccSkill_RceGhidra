# GhidraTriage.py - Phase 1: Binary Identification & Packing Detection
# PyGhidra Script (Python 3, Ghidra 12+)
#
# Usage: pyghidraRun.bat -H <project_dir> <project_name> -import <binary>
#        -postScript GhidraTriage.py <output_json_path>
#        -scriptPath <this_script_dir>
#
# Output: JSON file with binary info, sections, entropy, imports, exports,
#         entry points, and packing indicators.
#
# @category RCE
# @author Claude Code (rce-ghidra skill)

import json
import math
import os
from ghidra.program.model.listing import CodeUnit
from ghidra.program.model.symbol import SymbolType, SourceType
from ghidra.program.model.mem import MemoryAccessException
from ghidra.util.task import TaskMonitor


def get_script_args():
    """Get script arguments passed via command line."""
    args = getScriptArgs()
    if not args or len(args) < 1:
        printerr("ERROR: Output path argument required. Usage: -postScript GhidraTriage.py <output_path>")
        return None
    return args[0]


def get_binary_info():
    """Extract basic binary information."""
    program = currentProgram
    lang = program.getLanguage()
    compiler_spec = program.getCompilerSpec()
    exe_format = program.getExecutableFormat()
    exe_path = program.getExecutablePath()

    info = {
        "name": program.getName(),
        "path": exe_path if exe_path else "",
        "format": exe_format if exe_format else "Unknown",
        "language_id": str(lang.getLanguageID()),
        "architecture": str(lang.getProcessor()),
        "endianness": "Big" if lang.isBigEndian() else "Little",
        "address_size": lang.getLanguageDescription().getSize(),
        "compiler_spec": str(compiler_spec.getCompilerSpecID()),
        "image_base": str(program.getImageBase()),
        "min_address": str(program.getMinAddress()) if program.getMinAddress() else "",
        "max_address": str(program.getMaxAddress()) if program.getMaxAddress() else "",
        "num_functions": program.getFunctionManager().getFunctionCount(),
        "num_symbols": program.getSymbolTable().getNumSymbols(),
        "creation_date": str(program.getCreationDate()) if program.getCreationDate() else "",
    }

    # Try to get additional metadata
    options = program.getOptions("Program Information")
    if options:
        for prop_name in ["Executable Format", "Executable MD5", "Executable SHA256",
                          "Compiler ID", "PDB File", "PDB GUID", "PDB Age",
                          "PE Property[ASLR]", "PE Property[DEP]", "PE Property[CFG]",
                          "PE Property[High Entropy VA]", "PE Property[Force Integrity]",
                          "PE Property[NX]", "PE Property[No Isolation]", "PE Property[No SEH]",
                          "PE Property[Terminal Server Aware]"]:
            try:
                val = options.getString(prop_name, None)
                if val:
                    info[prop_name] = val
            except:
                try:
                    val = options.getBoolean(prop_name, False)
                    info[prop_name] = val
                except:
                    pass

    return info


def get_memory_blocks():
    """Extract memory block information with permissions."""
    memory = currentProgram.getMemory()
    blocks = []
    for block in memory.getBlocks():
        block_info = {
            "name": block.getName(),
            "start": str(block.getStart()),
            "end": str(block.getEnd()),
            "size": block.getSize(),
            "permissions": {
                "read": block.isRead(),
                "write": block.isWrite(),
                "execute": block.isExecute()
            },
            "initialized": block.isInitialized(),
            "volatile": block.isVolatile(),
            "type": str(block.getType()),
            "source_name": block.getSourceName() if block.getSourceName() else "",
            "comment": block.getComment() if block.getComment() else ""
        }

        # Permission string (e.g., "r-x", "rw-", "rwx")
        perm_str = ""
        perm_str += "r" if block.isRead() else "-"
        perm_str += "w" if block.isWrite() else "-"
        perm_str += "x" if block.isExecute() else "-"
        block_info["permission_string"] = perm_str

        blocks.append(block_info)
    return blocks


def calculate_entropy(block):
    """Calculate Shannon entropy of a memory block's bytes."""
    if not block.isInitialized():
        return -1.0

    block_size = block.getSize()
    if block_size == 0:
        return 0.0

    # For very large blocks, sample instead of reading all bytes
    max_sample = 65536  # 64KB sample
    sample_size = min(block_size, max_sample)

    try:
        import jpype
        byte_array = jpype.JArray(jpype.JByte)(sample_size)
        block.getBytes(block.getStart(), byte_array)

        # Count byte frequencies
        freq = [0] * 256
        for b in byte_array:
            freq[b & 0xFF] += 1

        # Calculate Shannon entropy
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = float(count) / float(sample_size)
                entropy -= p * math.log(p, 2)

        return round(entropy, 4)
    except MemoryAccessException:
        return -1.0
    except:
        return -1.0


def get_entropy_data(blocks_info):
    """Calculate entropy for each memory block."""
    import jpype
    memory = currentProgram.getMemory()
    entropy_data = []
    total_bytes = 0
    total_freq = [0] * 256

    for block in memory.getBlocks():
        block_size = block.getSize()
        ent = calculate_entropy(block)

        entry = {
            "name": block.getName(),
            "entropy": ent,
            "size": block_size,
            "status": "N/A"
        }

        if ent >= 0:
            if ent >= 7.0:
                entry["status"] = "packed/encrypted"
            elif ent >= 6.5:
                entry["status"] = "suspicious"
            elif ent >= 4.0:
                entry["status"] = "normal"
            elif ent >= 0:
                entry["status"] = "low/sparse"

        # Accumulate for total entropy
        if block.isInitialized() and block_size > 0:
            try:
                sample_size = min(block_size, 65536)
                byte_array = jpype.JArray(jpype.JByte)(sample_size)
                block.getBytes(block.getStart(), byte_array)
                for b in byte_array:
                    total_freq[b & 0xFF] += 1
                total_bytes += sample_size
            except:
                pass

        entropy_data.append(entry)

    # Total file entropy
    total_entropy = 0.0
    if total_bytes > 0:
        for count in total_freq:
            if count > 0:
                p = float(count) / float(total_bytes)
                total_entropy -= p * math.log(p, 2)

    return entropy_data, round(total_entropy, 4)


def get_entry_points():
    """Extract program entry points."""
    entries = []
    symbol_table = currentProgram.getSymbolTable()

    # Get entry point symbols
    for symbol in symbol_table.getExternalEntryPointIterator():
        entries.append({
            "address": str(symbol),
            "name": "entry"
        })

    # Also check for named entry functions
    fm = currentProgram.getFunctionManager()
    for func in fm.getFunctions(True):
        name = func.getName()
        if name.lower() in ["entry", "main", "wmain", "winmain", "wwinmain",
                            "_start", "__start", "_main", "dllmain",
                            "driverentry", "entrypoint"]:
            entries.append({
                "address": str(func.getEntryPoint()),
                "name": name
            })

    return entries


def get_imports():
    """Extract import table."""
    imports = []
    symbol_table = currentProgram.getSymbolTable()
    ext_manager = currentProgram.getExternalManager()

    # Get all external library names
    libraries = []
    for lib_name in ext_manager.getExternalLibraryNames():
        libraries.append(lib_name)

    # Get import symbols
    for symbol in symbol_table.getAllSymbols(False):
        if symbol.isExternalEntryPoint():
            continue
        if symbol.getSymbolType() == SymbolType.FUNCTION and symbol.isExternal():
            parent = symbol.getParentNamespace()
            lib_name = ""
            if parent and parent != currentProgram.getGlobalNamespace():
                lib_name = parent.getName()
            imports.append({
                "name": symbol.getName(),
                "library": lib_name,
                "address": str(symbol.getAddress())
            })

    # Also iterate through external references
    if not imports:
        for lib_name in ext_manager.getExternalLibraryNames():
            for ext_loc in ext_manager.getExternalLocations(lib_name):
                imports.append({
                    "name": ext_loc.getLabel() if ext_loc.getLabel() else "unknown",
                    "library": lib_name,
                    "address": str(ext_loc.getExternalSpaceAddress()) if ext_loc.getExternalSpaceAddress() else ""
                })

    return imports, libraries


def get_exports():
    """Extract export table."""
    exports = []
    symbol_table = currentProgram.getSymbolTable()

    for symbol in symbol_table.getExternalEntryPointIterator():
        func = currentProgram.getFunctionManager().getFunctionAt(symbol)
        export_entry = {
            "address": str(symbol),
            "name": "",
            "ordinal": -1
        }
        if func:
            export_entry["name"] = func.getName()
        else:
            sym = symbol_table.getPrimarySymbol(symbol)
            if sym:
                export_entry["name"] = sym.getName()
        exports.append(export_entry)

    return exports


def assess_packing(binary_info, blocks_info, entropy_data, total_entropy, imports, libraries):
    """Assess packing status using heuristic scoring (mirrors rce-radare2 approach)."""
    score = 0
    indicators = []

    # Heuristic 1: Section Entropy Analysis
    for section in entropy_data:
        name = section["name"].lower()
        ent = section["entropy"]
        if ent < 0:
            continue

        # .text section checks
        if name in [".text", ".code", "code"]:
            if ent > 7.5:
                score += 3
                indicators.append({"check": ".text encrypted", "entropy": ent, "score": 3})
            elif ent > 7.2:
                score += 2
                indicators.append({"check": ".text likely packed", "entropy": ent, "score": 2})
            elif ent > 6.8:
                score += 1
                indicators.append({"check": ".text suspicious", "entropy": ent, "score": 1})

        # .rdata checks (exclude .rsrc)
        elif name in [".rdata", ".rodata"]:
            if ent > 7.0:
                score += 1
                indicators.append({"check": ".rdata suspicious", "entropy": ent, "score": 1})

        # Non-resource high entropy
        elif name not in [".rsrc", ".reloc"]:
            if ent > 7.5:
                score += 3
                indicators.append({"check": "Non-resource high entropy: " + name, "entropy": ent, "score": 3})

    # Heuristic 2: Section Anomalies
    known_packer_names = ["upx0", "upx1", ".aspack", ".adata", ".nsp0", ".nsp1",
                          ".themida", ".vmp0", ".vmp1", ".enigma", ".perplex",
                          ".petite", ".shrink", ".mpress"]
    known_drm_names = [".bind", ".sforce", ".denuvo", ".arxan"]
    standard_names = [".text", ".code", ".data", ".bss", ".rdata", ".rodata",
                      ".rsrc", ".reloc", ".pdata", ".tls", ".idata", ".edata",
                      ".crt", ".debug", ".didat", ".gfids", ".giats", ".voltbl",
                      "fothk", "code", "data"]

    for block in blocks_info:
        name = block["name"].lower()
        perms = block["permissions"]

        # RWX section
        if perms["read"] and perms["write"] and perms["execute"]:
            score += 3
            indicators.append({"check": "RWX section: " + block["name"], "score": 3, "critical": True})

        # Known packer names
        if name in known_packer_names:
            score += 3
            indicators.append({"check": "Known packer section: " + block["name"], "score": 3, "critical": True})

        # Known DRM names
        if name in known_drm_names:
            score += 3
            indicators.append({"check": "Known DRM section: " + block["name"], "score": 3, "critical": True})

        # Non-standard names
        if name not in standard_names and not name.startswith("."):
            # Only flag if truly unusual
            pass  # Ghidra may create additional blocks; be conservative

    # Heuristic 3: Import Analysis
    import_count = len(imports)
    binary_has_data = any(b["size"] > 50000 for b in blocks_info)

    if import_count < 10 and binary_has_data:
        score += 2
        indicators.append({"check": "Very few imports (%d) for binary size" % import_count, "score": 2})

    if import_count < 5 and binary_has_data:
        score += 1  # Additional point
        indicators.append({"check": "Minimal import set (%d)" % import_count, "score": 1})

    # Check for dynamic resolution combo
    import_names = [i["name"].lower() for i in imports]
    has_loadlib = any("loadlibrary" in n for n in import_names)
    has_getproc = any("getprocaddress" in n for n in import_names)
    has_virt = any("virtualalloc" in n or "virtualprotect" in n for n in import_names)

    if has_loadlib and has_getproc and has_virt:
        score += 2
        indicators.append({"check": "Dynamic resolution combo (LoadLibrary+GetProcAddress+VirtualAlloc/Protect)", "score": 2})

    # Heuristic 4: Total entropy
    if total_entropy > 7.5:
        score += 2
        indicators.append({"check": "Total entropy very high: %.4f" % total_entropy, "score": 2})
    elif total_entropy > 7.0:
        score += 1
        indicators.append({"check": "Total entropy high: %.4f" % total_entropy, "score": 1})

    # Verdict
    if score == 0:
        verdict = "NOT PACKED"
    elif score <= 2:
        verdict = "UNLIKELY PACKED"
    elif score <= 4:
        verdict = "POSSIBLY PACKED"
    elif score <= 6:
        verdict = "LIKELY PACKED"
    else:
        verdict = "PACKED / PROTECTED"

    # Try to identify specific packer
    identified_packer = "Unknown"
    for block in blocks_info:
        name = block["name"].lower()
        if name in ["upx0", "upx1"]:
            identified_packer = "UPX"
            break
        elif name in [".vmp0", ".vmp1"]:
            identified_packer = "VMProtect"
            break
        elif name == ".themida":
            identified_packer = "Themida/WinLicense"
            break
        elif name in [".aspack", ".adata"]:
            identified_packer = "ASPack"
            break
        elif name == ".mpress":
            identified_packer = "MPRESS"
            break
        elif name == ".bind":
            identified_packer = "Steam CEG"
            break
        elif name == ".sforce":
            identified_packer = "StarForce"
            break
        elif name == ".enigma":
            identified_packer = "Enigma Protector"
            break

    return {
        "score": score,
        "verdict": verdict,
        "confidence": "HIGH" if score >= 7 or score == 0 else ("MEDIUM" if score >= 3 else "LOW"),
        "identified_packer": identified_packer,
        "indicators": indicators
    }


def main():
    output_path = get_script_args()
    if not output_path:
        return

    println("GhidraTriage: Starting binary triage analysis...")

    # Collect all data
    println("  [1/7] Extracting binary info...")
    binary_info = get_binary_info()

    println("  [2/7] Analyzing memory blocks...")
    blocks_info = get_memory_blocks()

    println("  [3/7] Calculating entropy...")
    entropy_data, total_entropy = get_entropy_data(blocks_info)

    println("  [4/7] Extracting entry points...")
    entry_points = get_entry_points()

    println("  [5/7] Extracting imports...")
    imports, libraries = get_imports()

    println("  [6/7] Extracting exports...")
    exports = get_exports()

    println("  [7/7] Assessing packing status...")
    packing = assess_packing(binary_info, blocks_info, entropy_data, total_entropy, imports, libraries)

    # Assemble final report
    report = {
        "script": "GhidraTriage",
        "version": "1.0.0",
        "binary_info": binary_info,
        "memory_blocks": blocks_info,
        "entropy": {
            "sections": entropy_data,
            "total": total_entropy
        },
        "entry_points": entry_points,
        "imports": {
            "count": len(imports),
            "libraries": libraries,
            "functions": imports
        },
        "exports": {
            "count": len(exports),
            "functions": exports
        },
        "packing_assessment": packing
    }

    # Write JSON output
    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    println("GhidraTriage: Analysis complete. Output written to: " + output_path)
    println("  Binary: %s (%s %s-bit %s)" % (
        binary_info["name"],
        binary_info["architecture"],
        binary_info["address_size"],
        binary_info["endianness"]
    ))
    println("  Format: %s" % binary_info["format"])
    println("  Imports: %d from %d libraries" % (len(imports), len(libraries)))
    println("  Exports: %d" % len(exports))
    println("  Packing: %s (score: %d)" % (packing["verdict"], packing["score"]))


# Entry point
main()
