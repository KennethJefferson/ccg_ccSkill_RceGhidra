# GhidraScan.py - Phase 2: Binary Scan (Functions, Strings, Classes, Structures)
# PyGhidra Script (Python 3, Ghidra 12+)
#
# Usage: pyghidraRun.bat -H <project_dir> <project_name>
#        -process <binary_name>
#        -postScript GhidraScan.py <output_json_path> [max_strings] [max_functions]
#        -scriptPath <this_script_dir> -noanalysis
#
# Or for fresh import:
#        -import <binary>
#        -postScript GhidraScan.py <output_json_path> [max_strings] [max_functions]
#
# Arguments:
#   output_json_path  - Required. Path to write JSON output.
#   max_strings       - Optional. Max strings to extract (default: 500).
#   max_functions     - Optional. Max functions to detail (default: 1000).
#
# Output: JSON file with functions, strings, classes/namespaces, structures,
#         data types, and cross-reference summary.
#
# @category RCE
# @author Claude Code (rce-ghidra skill)

import json
import os
from ghidra.program.model.listing import CodeUnit, Function
from ghidra.program.model.symbol import SymbolType, Namespace
from ghidra.program.model.data import DataType, Structure, Union, Enum, TypeDef, Pointer
from ghidra.program.model.data import CategoryPath
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import TaskMonitor


def get_script_args():
    """Parse script arguments."""
    args = getScriptArgs()
    if not args or len(args) < 1:
        printerr("ERROR: Output path argument required.")
        printerr("Usage: -postScript GhidraScan.py <output_path> [max_strings] [max_functions]")
        return None, 500, 1000

    output_path = args[0]
    max_strings = int(args[1]) if len(args) > 1 else 500
    max_functions = int(args[2]) if len(args) > 2 else 1000

    return output_path, max_strings, max_functions


def get_functions(max_functions):
    """Extract function information."""
    fm = currentProgram.getFunctionManager()
    ref_mgr = currentProgram.getReferenceManager()
    functions = []
    count = 0

    # Summary stats
    stats = {
        "total": fm.getFunctionCount(),
        "named": 0,
        "unnamed": 0,
        "thunks": 0,
        "external": 0,
        "by_size": {"tiny_0_50": 0, "small_51_200": 0, "medium_201_1000": 0,
                    "large_1001_5000": 0, "very_large_5001_plus": 0}
    }

    for func in fm.getFunctions(True):
        if count >= max_functions:
            break

        name = func.getName()
        entry = str(func.getEntryPoint())
        body = func.getBody()
        size = body.getNumAddresses() if body else 0
        is_thunk = func.isThunk()
        is_external = func.isExternal()

        # Categorize
        if is_thunk:
            stats["thunks"] += 1
        elif is_external:
            stats["external"] += 1
        elif name.startswith("FUN_") or name.startswith("fcn."):
            stats["unnamed"] += 1
        else:
            stats["named"] += 1

        # Size distribution
        if size <= 50:
            stats["by_size"]["tiny_0_50"] += 1
        elif size <= 200:
            stats["by_size"]["small_51_200"] += 1
        elif size <= 1000:
            stats["by_size"]["medium_201_1000"] += 1
        elif size <= 5000:
            stats["by_size"]["large_1001_5000"] += 1
        else:
            stats["by_size"]["very_large_5001_plus"] += 1

        # Get parameters
        params = []
        for param in func.getParameters():
            params.append({
                "name": param.getName(),
                "type": str(param.getDataType()),
                "ordinal": param.getOrdinal()
            })

        # Get calling convention
        cc = func.getCallingConventionName() if func.getCallingConventionName() else ""

        # Get return type
        ret_type = str(func.getReturnType()) if func.getReturnType() else "void"

        # Count callers and callees
        caller_count = len(func.getCallingFunctions(monitor))
        callee_count = len(func.getCalledFunctions(monitor))

        # Get referenced strings in this function (up to 10)
        ref_strings = []
        if body and not is_thunk and not is_external:
            try:
                addr_iter = body.getAddresses(True)
                str_count = 0
                while addr_iter.hasNext() and str_count < 10:
                    addr = addr_iter.next()
                    refs = ref_mgr.getReferencesFrom(addr)
                    for ref in refs:
                        to_addr = ref.getToAddress()
                        data = currentProgram.getListing().getDataAt(to_addr)
                        if data and data.hasStringValue():
                            try:
                                val = data.getValue()
                                if val and len(str(val)) > 2:
                                    ref_strings.append(str(val)[:200])
                                    str_count += 1
                            except:
                                pass
            except:
                pass

        func_info = {
            "name": name,
            "address": entry,
            "size": size,
            "is_thunk": is_thunk,
            "is_external": is_external,
            "parameters": params,
            "parameter_count": len(params),
            "return_type": ret_type,
            "calling_convention": cc,
            "caller_count": caller_count,
            "callee_count": callee_count,
            "referenced_strings": ref_strings,
            "parent_namespace": func.getParentNamespace().getName() if func.getParentNamespace() != currentProgram.getGlobalNamespace() else ""
        }

        functions.append(func_info)
        count += 1

    # If we hit the limit, still count remaining for stats
    if count >= max_functions:
        remaining = fm.getFunctionCount() - count
        if remaining > 0:
            stats["truncated"] = True
            stats["truncated_count"] = remaining

    return functions, stats


def get_strings(max_strings):
    """Extract defined strings from the binary."""
    listing = currentProgram.getListing()
    strings = []
    count = 0

    stats = {
        "total": 0,
        "ascii": 0,
        "unicode": 0,
        "by_section": {}
    }

    for data in listing.getDefinedData(True):
        if data.hasStringValue():
            stats["total"] += 1

            if count >= max_strings:
                continue

            try:
                value = str(data.getValue())
                if not value or len(value) < 2:
                    continue
            except:
                continue

            addr = str(data.getAddress())
            dt = str(data.getDataType())
            length = data.getLength()

            # Determine string type
            is_unicode = "unicode" in dt.lower() or "utf" in dt.lower() or "wchar" in dt.lower()
            if is_unicode:
                stats["unicode"] += 1
            else:
                stats["ascii"] += 1

            # Track by memory block
            block = currentProgram.getMemory().getBlock(data.getAddress())
            block_name = block.getName() if block else "unknown"
            if block_name not in stats["by_section"]:
                stats["by_section"][block_name] = 0
            stats["by_section"][block_name] += 1

            # Categorize string content
            category = categorize_string(value)

            # Get referencing functions
            refs_from = []
            ref_mgr = currentProgram.getReferenceManager()
            ref_iter = ref_mgr.getReferencesTo(data.getAddress())
            ref_count = 0
            while ref_iter.hasNext() and ref_count < 5:
                ref = ref_iter.next()
                from_addr = ref.getFromAddress()
                func = currentProgram.getFunctionManager().getFunctionContaining(from_addr)
                if func:
                    refs_from.append({
                        "function": func.getName(),
                        "address": str(from_addr)
                    })
                    ref_count += 1

            strings.append({
                "value": value[:500],  # Truncate very long strings
                "address": addr,
                "length": length,
                "type": "unicode" if is_unicode else "ascii",
                "section": block_name,
                "category": category,
                "referenced_by": refs_from
            })
            count += 1

    if stats["total"] > max_strings:
        stats["truncated"] = True
        stats["shown"] = max_strings

    return strings, stats


def categorize_string(value):
    """Categorize a string by its content pattern."""
    v = value.lower()

    if v.startswith("http://") or v.startswith("https://") or v.startswith("ftp://"):
        return "url"
    if "\\\\" in value or "C:\\" in value or "c:\\" in value or "/tmp/" in v or "/usr/" in v:
        return "file_path"
    if any(ext in v for ext in [".dll", ".exe", ".sys", ".bat", ".ps1", ".cmd", ".vbs"]):
        return "file_reference"
    if "hkey_" in v or "software\\" in v:
        return "registry"
    if any(kw in v for kw in ["password", "token", "key", "secret", "cred", "auth"]):
        return "credential_related"
    if any(kw in v for kw in ["cmd.exe", "powershell", "wscript", "cscript", "bash"]):
        return "command_execution"
    if any(c in value for c in ["%s", "%d", "%x", "{0}", "{1}"]):
        return "format_string"
    if "error" in v or "fail" in v or "exception" in v or "warning" in v:
        return "error_message"
    if any(ip_pattern(value)):
        return "network_indicator"
    return "general"


def ip_pattern(value):
    """Check if string contains IP-like pattern."""
    parts = value.split(".")
    if len(parts) == 4:
        try:
            return all(0 <= int(p) <= 255 for p in parts)
        except ValueError:
            pass
    return [False]


def get_namespaces_and_classes():
    """Extract class and namespace hierarchy."""
    symbol_table = currentProgram.getSymbolTable()
    fm = currentProgram.getFunctionManager()
    namespaces = []
    seen = set()

    for symbol in symbol_table.getAllSymbols(False):
        ns = symbol.getParentNamespace()
        if ns and ns != currentProgram.getGlobalNamespace():
            ns_name = ns.getName()
            if ns_name not in seen:
                seen.add(ns_name)

                # Get parent chain
                parent_chain = []
                parent = ns.getParentNamespace()
                while parent and parent != currentProgram.getGlobalNamespace():
                    parent_chain.append(parent.getName())
                    parent = parent.getParentNamespace()

                # Count functions in this namespace
                func_count = 0
                func_names = []
                for func in fm.getFunctions(True):
                    if func.getParentNamespace() == ns:
                        func_count += 1
                        if func_count <= 20:
                            func_names.append(func.getName())

                ns_type = "class"
                try:
                    if hasattr(ns, 'getSymbol'):
                        sym = ns.getSymbol()
                        if sym:
                            ns_type = str(sym.getSymbolType()).lower()
                except:
                    pass

                namespaces.append({
                    "name": ns_name,
                    "type": ns_type,
                    "parent_chain": parent_chain,
                    "function_count": func_count,
                    "functions": func_names
                })

    return namespaces


def get_data_types():
    """Extract defined structures, enums, typedefs."""
    dtm = currentProgram.getDataTypeManager()
    structures = []
    enums = []
    typedefs = []

    # Iterate through all categories
    for dt in dtm.getAllDataTypes():
        # Skip built-in types
        cat = dt.getCategoryPath()
        cat_str = str(cat)
        if cat_str.startswith("/") and len(cat_str) <= 1:
            continue  # Root category built-ins

        if isinstance(dt, Structure):
            fields = []
            for comp in dt.getComponents():
                fields.append({
                    "name": comp.getFieldName() if comp.getFieldName() else "",
                    "type": str(comp.getDataType()),
                    "offset": comp.getOffset(),
                    "size": comp.getLength(),
                    "comment": comp.getComment() if comp.getComment() else ""
                })

            structures.append({
                "name": dt.getName(),
                "category": cat_str,
                "size": dt.getLength(),
                "field_count": dt.getNumComponents(),
                "fields": fields[:50],  # Limit fields for very large structs
                "description": dt.getDescription() if dt.getDescription() else ""
            })

        elif isinstance(dt, Enum):
            values = {}
            for name in dt.getNames():
                values[name] = dt.getValue(name)

            enums.append({
                "name": dt.getName(),
                "category": cat_str,
                "size": dt.getLength(),
                "value_count": len(values),
                "values": dict(list(values.items())[:50])  # Limit
            })

        elif isinstance(dt, TypeDef):
            typedefs.append({
                "name": dt.getName(),
                "category": cat_str,
                "base_type": str(dt.getBaseDataType()),
                "size": dt.getLength()
            })

    return {
        "structures": structures,
        "enums": enums,
        "typedefs": typedefs,
        "stats": {
            "structure_count": len(structures),
            "enum_count": len(enums),
            "typedef_count": len(typedefs),
            "total_data_types": dtm.getDataTypeCount(False)
        }
    }


def get_xref_summary():
    """Get cross-reference summary: most referenced functions and isolated functions."""
    fm = currentProgram.getFunctionManager()

    most_called = []
    isolated = []
    hub_functions = []

    for func in fm.getFunctions(True):
        if func.isThunk() or func.isExternal():
            continue

        callers = func.getCallingFunctions(monitor)
        callees = func.getCalledFunctions(monitor)
        caller_count = len(callers)
        callee_count = len(callees)

        entry = {
            "name": func.getName(),
            "address": str(func.getEntryPoint()),
            "caller_count": caller_count,
            "callee_count": callee_count
        }

        if caller_count == 0 and callee_count == 0:
            isolated.append(entry)

        most_called.append(entry)

        if callee_count > 10:
            hub_functions.append(entry)

    # Sort and limit
    most_called.sort(key=lambda x: x["caller_count"], reverse=True)
    hub_functions.sort(key=lambda x: x["callee_count"], reverse=True)

    return {
        "most_referenced": most_called[:20],
        "hub_functions": hub_functions[:20],
        "isolated_functions": isolated[:50],
        "isolated_count": len(isolated)
    }


def main():
    output_path, max_strings, max_functions = get_script_args()
    if not output_path:
        return

    println("GhidraScan: Starting binary scan...")

    println("  [1/5] Enumerating functions...")
    functions, func_stats = get_functions(max_functions)

    println("  [2/5] Extracting strings...")
    strings, string_stats = get_strings(max_strings)

    println("  [3/5] Mapping namespaces and classes...")
    namespaces = get_namespaces_and_classes()

    println("  [4/5] Extracting data types and structures...")
    data_types = get_data_types()

    println("  [5/5] Building cross-reference summary...")
    xref_summary = get_xref_summary()

    # Assemble report
    report = {
        "script": "GhidraScan",
        "version": "1.0.0",
        "binary_name": currentProgram.getName(),
        "functions": {
            "stats": func_stats,
            "list": functions
        },
        "strings": {
            "stats": string_stats,
            "list": strings
        },
        "namespaces": namespaces,
        "data_types": data_types,
        "xref_summary": xref_summary
    }

    # Write JSON output
    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    println("GhidraScan: Scan complete. Output written to: " + output_path)
    println("  Functions: %d (named: %d, unnamed: %d, thunks: %d)" % (
        func_stats["total"], func_stats["named"],
        func_stats["unnamed"], func_stats["thunks"]
    ))
    println("  Strings: %d total (%d shown)" % (
        string_stats["total"], min(string_stats["total"], max_strings)
    ))
    println("  Namespaces/Classes: %d" % len(namespaces))
    println("  Structures: %d, Enums: %d" % (
        data_types["stats"]["structure_count"],
        data_types["stats"]["enum_count"]
    ))


# Entry point
main()
