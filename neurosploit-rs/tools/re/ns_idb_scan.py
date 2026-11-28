"""NeuroSploit IDA script: callers of unsafe functions, strings of interest, segment permissions.

Headless:  idat64 -A -S"ns_idb_scan.py <out.jsonl>" <binary>
idalib:    exec this file inside an idalib session (it reads ns_out from the environment).

Read-only. One JSON object per line:
  {"kind":"sink","sink":..., "caller":..., "call_site":..., "decompiled":...}
  {"kind":"segment","name":..., "perm":..., "flag":"rwx"}   only for writable+executable segments
  {"kind":"string","value":..., "ea":...}                   strings that look like secrets or endpoints
"""
import json
import os
import re
import sys

import idaapi
import idautils
import idc

try:
    import ida_hexrays
    HAVE_HEXRAYS = ida_hexrays.init_hexrays_plugin()
except Exception:
    HAVE_HEXRAYS = False

SINKS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf", "memcpy", "memmove",
    "strncpy", "strncat", "alloca", "read", "recv", "recvfrom", "fread",
    "system", "popen", "execl", "execv", "execve", "execvp", "dlopen",
    "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
    "LoadLibraryA", "LoadLibraryW", "printf", "fprintf", "syslog", "tmpnam", "tempnam", "mktemp",
}
SECRET_RE = re.compile(rb"(AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{35}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|"
                       rb"(?:api[_-]?key|secret|passw(?:or)?d|token)\s*[:=]\s*['\"][^'\"]{4,}|https?://[A-Za-z0-9._~:/?#@!$&()*+,;=%-]{6,})",
                       re.IGNORECASE)

out_path = (idc.ARGV[1] if len(getattr(idc, "ARGV", [])) > 1 else os.environ.get("ns_out", "ns_idb_scan.jsonl"))


def bare(name):
    n = name.lstrip("_.")
    return n.split("@")[0].replace("imp_", "")


def decompile(ea):
    if not HAVE_HEXRAYS:
        return ""
    try:
        f = idaapi.get_func(ea)
        if not f:
            return ""
        text = str(ida_hexrays.decompile(f.start_ea))
        lines = text.splitlines()
        return "\n".join(lines[:80]) + (f"\n/* ... {len(lines) - 80} more lines */" if len(lines) > 80 else "")
    except Exception:
        return ""


def main():
    idaapi.auto_wait()
    seen = set()
    rows = []
    for ea, name in idautils.Names():
        if bare(name) not in SINKS:
            continue
        for xref in idautils.XrefsTo(ea):
            fn = idaapi.get_func(xref.frm)
            if not fn:
                continue
            key = (bare(name), fn.start_ea)
            if key in seen:
                continue
            seen.add(key)
            rows.append({"kind": "sink", "sink": bare(name), "caller": idc.get_func_name(fn.start_ea),
                         "caller_entry": hex(fn.start_ea), "call_site": hex(xref.frm), "decompiled": decompile(fn.start_ea)})
    for seg_ea in idautils.Segments():
        seg = idaapi.getseg(seg_ea)
        if seg and (seg.perm & idaapi.SEGPERM_WRITE) and (seg.perm & idaapi.SEGPERM_EXEC):
            rows.append({"kind": "segment", "name": idc.get_segm_name(seg_ea), "perm": seg.perm, "flag": "rwx"})
    for s in idautils.Strings():
        raw = idc.get_bytes(s.ea, s.length) or b""
        if SECRET_RE.search(raw):
            rows.append({"kind": "string", "value": raw[:160].decode("utf-8", "replace"), "ea": hex(s.ea)})
    with open(out_path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    print("[NeuroSploit] ns_idb_scan: %d row(s) -> %s" % (len(rows), out_path))


main()
if len(getattr(idc, "ARGV", [])) > 1:
    idc.qexit(0)
