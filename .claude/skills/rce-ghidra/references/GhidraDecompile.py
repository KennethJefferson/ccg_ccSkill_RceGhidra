# GhidraDecompile.py - On-demand Function Decompilation
# PyGhidra Script (Python 3, Ghidra 12+)
#
# Usage: pyghidraRun.bat -H <project_dir> <project_name>
#        -process <binary_name>
#        -postScript GhidraDecompile.py <output_json_path> <function_identifier> [timeout_secs]
#        -scriptPath <this_script_dir> -noanalysis
#
# Arguments:
#   output_json_path    - Required. Path to write JSON output.
#   function_identifier - Required. Function name (e.g., "main", "FUN_00401000")
#                         or address (e.g., "0x00401000", "00401000").
#   timeout_secs        - Optional. Decompiler timeout in seconds (default: 60).
#
# Output: JSON file with decompiled pseudo-C, function metadata, variables,
#         called functions, and cross-references.
#
# @category RCE
# @author Claude Code (rce-ghidra skill)

import json
import os
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.program.model.listing import Function
from ghidra.program.model.address import AddressFactory
from ghidra.util.task import ConsoleTaskMonitor


def get_script_args():
    """Parse script arguments."""
    args = getScriptArgs()
    if not args or len(args) < 2:
        printerr("ERROR: Requires output path and function identifier.")
        printerr("Usage: -postScript GhidraDecompile.py <output_path> <func_name_or_addr> [timeout_secs]")
        return None, None, 60

    output_path = args[0]
    func_id = args[1]
    timeout = int(args[2]) if len(args) > 2 else 60

    return output_path, func_id, timeout


def find_function(func_id):
    """Find a function by name or address."""
    fm = currentProgram.getFunctionManager()

    # Try by name first
    for func in fm.getFunctions(True):
        if func.getName() == func_id:
            return func

    # Try by address
    addr_str = func_id
    if addr_str.startswith("0x") or addr_str.startswith("0X"):
        addr_str = addr_str[2:]

    try:
        addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(addr_str)
        func = fm.getFunctionAt(addr)
        if func:
            return func

        # Try containing function
        func = fm.getFunctionContaining(addr)
        if func:
            println("  Note: Address is inside function '%s', decompiling that." % func.getName())
            return func
    except:
        pass

    # Try partial name match
    matches = []
    for func in fm.getFunctions(True):
        if func_id.lower() in func.getName().lower():
            matches.append(func)

    if len(matches) == 1:
        println("  Partial match: '%s' -> '%s'" % (func_id, matches[0].getName()))
        return matches[0]
    elif len(matches) > 1:
        println("  Multiple partial matches for '%s':" % func_id)
        for m in matches[:10]:
            println("    - %s @ %s" % (m.getName(), m.getEntryPoint()))
        println("  Using first match: %s" % matches[0].getName())
        return matches[0]

    return None


def decompile_function(func, timeout_secs):
    """Decompile a function and return the result."""
    decomp = DecompInterface()

    # Configure decompiler options
    options = DecompileOptions()
    decomp.setOptions(options)

    if not decomp.openProgram(currentProgram):
        return None, "Failed to open program in decompiler"

    try:
        mon = ConsoleTaskMonitor()
        result = decomp.decompileFunction(func, timeout_secs, mon)

        if result is None:
            return None, "Decompilation returned null"

        if not result.decompileCompleted():
            error_msg = result.getErrorMessage() if result.getErrorMessage() else "Unknown error"
            return None, "Decompilation failed: " + error_msg

        return result, None
    except Exception as e:
        return None, "Decompilation exception: " + str(e)
    finally:
        decomp.dispose()


def extract_decompiled_data(func, decomp_result):
    """Extract structured data from decompilation result."""
    decomp_func = decomp_result.getDecompiledFunction()
    high_func = decomp_result.getHighFunction()

    # Get pseudo-C
    c_code = decomp_func.getC() if decomp_func else ""

    # Get function signature from decompiler
    signature = decomp_func.getSignature() if decomp_func else ""

    # Extract variables from high function
    variables = []
    if high_func:
        local_sym_map = high_func.getLocalSymbolMap()
        if local_sym_map:
            for sym in local_sym_map.getSymbols():
                var_info = {
                    "name": sym.getName(),
                    "type": str(sym.getDataType()) if sym.getDataType() else "undefined",
                    "size": sym.getSize(),
                    "is_parameter": sym.isParameter(),
                    "storage": str(sym.getStorage()) if sym.getStorage() else ""
                }
                variables.append(var_info)

    # Get called functions
    called_functions = []
    for called in func.getCalledFunctions(monitor):
        called_functions.append({
            "name": called.getName(),
            "address": str(called.getEntryPoint()),
            "is_external": called.isExternal(),
            "is_thunk": called.isThunk()
        })

    # Get calling functions
    calling_functions = []
    for caller in func.getCallingFunctions(monitor):
        calling_functions.append({
            "name": caller.getName(),
            "address": str(caller.getEntryPoint())
        })

    # Function metadata
    body = func.getBody()
    metadata = {
        "name": func.getName(),
        "address": str(func.getEntryPoint()),
        "size": body.getNumAddresses() if body else 0,
        "parameter_count": func.getParameterCount(),
        "return_type": str(func.getReturnType()),
        "calling_convention": func.getCallingConventionName() if func.getCallingConventionName() else "",
        "is_thunk": func.isThunk(),
        "is_external": func.isExternal(),
        "decompiler_signature": signature,
        "parent_namespace": func.getParentNamespace().getName() if func.getParentNamespace() != currentProgram.getGlobalNamespace() else ""
    }

    # Get parameters with decompiler types
    params = []
    for param in func.getParameters():
        params.append({
            "name": param.getName(),
            "type": str(param.getDataType()),
            "ordinal": param.getOrdinal(),
            "storage": str(param.getVariableStorage()) if param.getVariableStorage() else ""
        })

    return {
        "metadata": metadata,
        "decompiled_c": c_code,
        "signature": signature,
        "parameters": params,
        "variables": variables,
        "called_functions": called_functions,
        "calling_functions": calling_functions
    }


def main():
    output_path, func_id, timeout = get_script_args()
    if not output_path or not func_id:
        return

    println("GhidraDecompile: Starting decompilation...")
    println("  Target: %s" % func_id)
    println("  Timeout: %d seconds" % timeout)

    # Find the function
    println("  [1/3] Locating function...")
    func = find_function(func_id)
    if not func:
        error_report = {
            "script": "GhidraDecompile",
            "version": "1.0.0",
            "error": "Function not found: %s" % func_id,
            "binary_name": currentProgram.getName(),
            "suggestion": "Try using the exact function name from GhidraScan output, or a hex address like 0x00401000"
        }
        with open(output_path, "w") as f:
            json.dump(error_report, f, indent=2)
        printerr("ERROR: Function '%s' not found." % func_id)
        return

    println("  Found: %s @ %s (size: %d bytes)" % (
        func.getName(), func.getEntryPoint(),
        func.getBody().getNumAddresses() if func.getBody() else 0
    ))

    # Decompile
    println("  [2/3] Decompiling...")
    decomp_result, error = decompile_function(func, timeout)

    if error:
        error_report = {
            "script": "GhidraDecompile",
            "version": "1.0.0",
            "error": error,
            "function": func.getName(),
            "address": str(func.getEntryPoint()),
            "binary_name": currentProgram.getName()
        }
        with open(output_path, "w") as f:
            json.dump(error_report, f, indent=2)
        printerr("ERROR: " + error)
        return

    # Extract structured data
    println("  [3/3] Extracting analysis data...")
    data = extract_decompiled_data(func, decomp_result)

    # Assemble report
    report = {
        "script": "GhidraDecompile",
        "version": "1.0.0",
        "binary_name": currentProgram.getName(),
        "function": data
    }

    # Write output
    output_dir = os.path.dirname(output_path)
    if output_dir and not os.path.exists(output_dir):
        os.makedirs(output_dir)

    with open(output_path, "w") as f:
        json.dump(report, f, indent=2)

    println("GhidraDecompile: Complete. Output written to: " + output_path)
    println("  Function: %s" % data["metadata"]["name"])
    println("  Size: %d bytes" % data["metadata"]["size"])
    println("  Variables: %d" % len(data["variables"]))
    println("  Calls: %d functions" % len(data["called_functions"]))
    println("  Called by: %d functions" % len(data["calling_functions"]))
    println("  Decompiled C: %d characters" % len(data["decompiled_c"]))


# Entry point
main()
