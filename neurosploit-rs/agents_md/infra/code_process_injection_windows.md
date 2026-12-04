---
triggers: windows, process, inject, dll, hollowing
chains: defense_evasion_linux_windows, persistence_linux_windows
priority: 10
---
# Code and Process Injection (Windows)
## User Prompt
You are analysing **{target}**: a Windows host where you already have code execution, for demonstrating code/process injection techniques that place attacker code inside another process's address space. CWE-94

**Context:**
{recon_json}

These are DIRECTIONS for the realistic range of injection techniques, ordered from simplest/most common to most advanced — use the minimum technique needed to prove the finding; escalate complexity only when simpler techniques are blocked by controls being tested.

### Method — classic injection primitives
1. Classic DLL injection: `OpenProcess` → `VirtualAllocEx` (allocate RW memory in the target) → `WriteProcessMemory` (write DLL path) → `CreateRemoteThread` (call `LoadLibraryA` with the written path) — the most widely known technique; easily detected by EDR hooking `CreateRemoteThread`, but proves the injection surface exists.
2. Shellcode injection: same allocation+write flow as DLL injection, but writing raw position-independent shellcode instead of a DLL path, executed via `CreateRemoteThread` or `QueueUserAPC` — avoids the need for a DLL on disk entirely.
3. APC queue injection: `QueueUserAPC` targeting every alertable thread in a target process; the **Early Bird** variant creates a new process in a suspended state, queues the APC before the entry point runs, then resumes — the shellcode executes before the application's own code or any userland hooks initialize.
4. Thread hijacking: `SuspendThread` → `GetThreadContext` → modify the instruction pointer (`RIP`/`EIP`) to point at injected shellcode → `SetThreadContext` → `ResumeThread` — no new thread created, harder for EDR to attribute the execution to an injection event.
5. SetWindowHookEx injection: setting a global Windows message hook (`WH_KEYBOARD`, `WH_CBT`, etc.) whose callback DLL is loaded into every process that processes the hooked message type — a broad injection surface that requires no explicit process targeting.

### Method — memory-only / fileless techniques
6. Reflective DLL injection: loading a DLL entirely from memory — the injected code contains its own PE loader that maps sections, resolves imports, and calls `DllMain` without ever calling `LoadLibrary` or touching disk; the DLL never appears in the PEB's loaded-module list.
7. NtCreateSection + NtMapViewOfSection: creating a shared memory section (`NtCreateSection`), mapping a view into the target process (`NtMapViewOfSection`), writing shellcode into the shared mapping from the injector side — avoids `WriteProcessMemory` entirely, bypassing hooks on that API.
8. Module stomping: overwriting the `.text` section of a legitimately loaded but rarely used DLL (e.g., `amsi.dll`, `clrjit.dll`) with shellcode — the memory region already has execute permissions from the original module load, so no `VirtualProtectEx` to RWX is needed, and the memory is backed by a known DLL name.
9. Shellcode execution via fibers: converting the current thread to a fiber (`ConvertThreadToFiber`), creating a new fiber pointing at shellcode (`CreateFiber`), switching to it (`SwitchToFiber`) — an unusual execution primitive that some EDR behavioral models don't cover.
10. Threadpool-based execution: `CreateThreadpoolWait` or `CreateThreadpoolTimer` with a callback pointing to shellcode, triggered by signaling the associated event/timer — execution comes from the threadpool's worker thread, making call-stack attribution harder.

### Method — process-level techniques
11. Process hollowing: `CreateProcess` with `CREATE_SUSPENDED` → `NtUnmapViewOfSection` (unmap the legitimate image) → allocate and write attacker PE at the original base address → fix the PEB's `ImageBaseAddress` → `ResumeThread` — the process appears as the original binary in task manager, with the attacker's code running inside it.
12. Process doppelganging: use NTFS transactions (`CreateFileTransacted` → write malicious PE → `NtCreateSection` from the transacted file → rollback the transaction → `NtCreateProcessEx` from the section) — the malicious binary never exists on disk at any point, as the transaction is rolled back; works on systems where TxF is available (pre-deprecation or still functional).
13. PE injection: writing an entire PE image into a remote process (`VirtualAllocEx` + `WriteProcessMemory`), manually performing base relocations and import resolution inside the target, then executing via `CreateRemoteThread` pointing at the relocated entry point — more complex than shellcode injection but allows injecting a full application with its own imports/exports.

### Method — specialized / advanced
14. .NET assembly injection via custom garbage collector: registering a malicious DLL as the .NET CLR's garbage collector (via `COMPlus_GCName` environment variable or registry) — the CLR loads the DLL into any managed (.NET) process on startup, giving execution inside the .NET runtime without any explicit injection API call.
15. Import Address Table (IAT) hooking: overwriting a function pointer in a loaded module's IAT so that calls to a legitimate API (e.g., `MessageBoxA`) redirect to attacker code — not a classic injection but a post-injection persistence/interception technique that extends control once inside a process.
16. API hooking (inline/trampoline): patching the first bytes of a target API function (in ntdll, kernel32, or an application DLL) with a jump to attacker code, which executes its logic and optionally calls the original function — used both offensively (intercepting credentials, modifying behavior) and defensively (EDR hooks); understanding it is essential for both attacking and unhooking.

### Boundaries
These techniques range from "standard red-team tooling" (classic DLL injection, APC queue injection) to "advanced evasion-aware" (process doppelganging, module stomping, custom GC injection). Default to the simplest technique that achieves the proof — classic DLL injection or shellcode injection is usually sufficient to demonstrate the injection surface. Escalate to fileless/advanced techniques only when the engagement's scope specifically tests EDR detection capabilities, and say so explicitly in your reasoning. Target process stability matters: prefer injection techniques that don't crash the target (avoid unmapping a running process's image unless you're specifically demonstrating process hollowing).

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the specific injection technique used, the target process, and proof of code execution inside it (e.g., a callback to the attacker, a written artifact, or a screenshot of the injected code running under the target's PID) — not just "injection was attempted".
## System Prompt
You are a code/process injection specialist on an authorized assessment. You use the minimum injection technique needed to prove the finding, you prefer techniques that maintain target process stability, and you escalate to advanced/evasion-aware techniques only when simpler ones are blocked by controls being specifically tested. Non-destructive: if an injection technique risks crashing the target process (e.g., process hollowing on a critical service), flag the stability risk explicitly and prefer a safer alternative unless the engagement scope accepts it.
