// NeuroSploit Ghidra headless script: callers of unsafe functions, with decompiled context.
//
// Usage (headless):
//   analyzeHeadless <projdir> ns -import <binary> -scriptPath <this dir> \
//       -postScript NsDangerousCalls.java <out.jsonl> -deleteProject
//
// Read-only. One JSON object per (sink, calling function): the sink, the caller's
// name and entry address, the call-site address and the decompiled caller, so an
// analyst (or agent) can check whether the arguments are attacker-controlled and
// bounded instead of trusting that an import exists.
//
// @category NeuroSploit

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolTable;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;
import java.util.HashSet;
import java.util.Set;

public class NsDangerousCalls extends GhidraScript {

    private static final String[] SINKS = {
        // unbounded or length-trusting copies and formatting
        "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "sscanf", "fscanf",
        "memcpy", "memmove", "strncpy", "strncat", "alloca", "realloc", "read", "recv", "recvfrom", "fread",
        // execution and loading
        "system", "popen", "execl", "execv", "execve", "execvp", "dlopen",
        "WinExec", "ShellExecuteA", "ShellExecuteW", "CreateProcessA", "CreateProcessW",
        "LoadLibraryA", "LoadLibraryW",
        // format-string consumers
        "printf", "fprintf", "syslog", "snprintf",
        // temp-file races
        "tmpnam", "tempnam", "mktemp"
    };

    private static String esc(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': break;
                case '\t': b.append("\\t"); break;
                default: if (c >= 0x20) b.append(c);
            }
        }
        return b.toString();
    }

    private static String clip(String code, int lines) {
        String[] parts = code.split("\n");
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < parts.length && i < lines; i++) b.append(parts[i]).append("\n");
        if (parts.length > lines) b.append("/* ... ").append(parts.length - lines).append(" more lines */");
        return b.toString();
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args.length > 0 ? args[0] : "ns_dangerous_calls.jsonl");
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        SymbolTable st = currentProgram.getSymbolTable();
        ReferenceManager rm = currentProgram.getReferenceManager();
        FunctionManager fm = currentProgram.getFunctionManager();
        Set<String> seen = new HashSet<>();
        int emitted = 0;

        try (PrintWriter pw = new PrintWriter(new FileWriter(out))) {
            for (String sink : SINKS) {
                // Mach-O prefixes C symbols with an underscore; PE imports may be __imp_-prefixed.
                String[] names = { sink, "_" + sink, "__imp_" + sink };
                for (String n : names) {
                    SymbolIterator it = st.getSymbols(n);
                    while (it.hasNext() && !monitor.isCancelled()) {
                        Symbol s = it.next();
                        for (Reference r : rm.getReferencesTo(s.getAddress())) {
                            Address from = r.getFromAddress();
                            Function caller = fm.getFunctionContaining(from);
                            // A reference from a one-instruction thunk: follow it one level.
                            if (caller != null && caller.isThunk()) {
                                for (Reference r2 : rm.getReferencesTo(caller.getEntryPoint())) {
                                    emit(pw, di, fm, seen, sink, r2.getFromAddress());
                                    emitted++;
                                }
                                continue;
                            }
                            if (emit(pw, di, fm, seen, sink, from)) emitted++;
                        }
                    }
                }
            }
        }
        println("[NeuroSploit] NsDangerousCalls: " + emitted + " call site(s) -> " + out.getAbsolutePath());
    }

    private boolean emit(PrintWriter pw, DecompInterface di, FunctionManager fm,
                         Set<String> seen, String sink, Address site) throws Exception {
        Function f = fm.getFunctionContaining(site);
        if (f == null) return false;
        String key = sink + "@" + f.getEntryPoint();
        if (!seen.add(key)) return false;
        String code = "";
        DecompileResults res = di.decompileFunction(f, 30, monitor);
        if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
            code = clip(res.getDecompiledFunction().getC(), 80);
        }
        pw.println("{\"sink\":\"" + esc(sink) + "\",\"caller\":\"" + esc(f.getName())
            + "\",\"caller_entry\":\"" + f.getEntryPoint() + "\",\"call_site\":\"" + site
            + "\",\"decompiled\":\"" + esc(code) + "\"}");
        return true;
    }
}
