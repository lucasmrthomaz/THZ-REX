# Ghidra Headless script executed by analyzeHeadless when Ghidra is installed.
# Exports decompiled C code for a target function or entry point as JSON.
# @category THZ-REX

import json
import os
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor


def main():
    args = getScriptArgs()
    target = args[0] if len(args) > 0 else "entry"
    out_path = args[1] if len(args) > 1 else os.path.join(os.getcwd(), "ghidra_out.json")

    ifc = DecompInterface()
    ifc.openProgram(currentProgram)
    monitor = ConsoleTaskMonitor()
    fm = currentProgram.getFunctionManager()

    chosen = None
    for fn in fm.getFunctions(True):
        addr_str = "0x" + fn.getEntryPoint().toString()
        if target in (fn.getName(), addr_str, fn.getEntryPoint().toString()):
            chosen = fn
            break
    if chosen is None:
        funcs = list(fm.getFunctions(True))
        if funcs:
            chosen = funcs[0]

    result = {"program": currentProgram.getName(), "functions_count": fm.getFunctionCount()}
    if chosen is not None:
        res = ifc.decompileFunction(chosen, 60, monitor)
        result["function"] = chosen.getName()
        result["address"] = "0x" + chosen.getEntryPoint().toString()
        result["signature"] = str(chosen.getSignature())
        result["code"] = res.getDecompiledFunction().getC() if res and res.decompileCompleted() else ""
    with open(out_path, "w") as fh:
        json.dump(result, fh)


main()
