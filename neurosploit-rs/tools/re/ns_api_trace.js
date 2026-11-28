/**
 * NeuroSploit Frida script: observe what a native program does with its inputs.
 *
 * Usage:  frida -l ns_api_trace.js -f <program> --no-pause     (run only inside the engagement sandbox)
 *
 * OBSERVATION ONLY. It records calls and arguments; it never changes arguments,
 * return values or control flow. One JSON object per call, via send()/console.log:
 *   {"cat":"file|net|exec|load|mem","api":..., "args":{...}, "ret":..., "caller":"module+offset"}
 * Memory-copy calls also log the length argument, which is what shows whether an
 * attacker-supplied length reaches a copy.
 */
'use strict';

const isWin = Process.platform === 'windows';
let n = 0;

function findExport(name) {
  try { if (typeof Module.findGlobalExportByName === 'function') { const p = Module.findGlobalExportByName(name); if (p) return p; } } catch (e) {}
  try { if (typeof Module.findExportByName === 'function') { const p = Module.findExportByName(null, name); if (p) return p; } } catch (e) {}
  return null;
}
function str(p, wide) {
  if (!p || p.isNull()) return null;
  try { return wide ? p.readUtf16String(260) : p.readUtf8String(260); } catch (e) { return '<' + p + '>'; }
}
function where(ret) {
  try { const m = Process.findModuleByAddress(ret); return m ? m.name + '+0x' + ret.sub(m.base).toString(16) : ret.toString(); } catch (e) { return String(ret); }
}
function emit(cat, api, args, ret, caller) {
  n++;
  console.log(JSON.stringify({ id: n, cat: cat, api: api, args: args, ret: ret, caller: caller, tid: Process.getCurrentThreadId() }));
}
function hook(cat, api, onEnter) {
  const p = findExport(api);
  if (!p) return;
  Interceptor.attach(p, {
    onEnter(args) { this.a = onEnter(args); this.caller = where(this.returnAddress); },
    onLeave(ret) { emit(cat, api, this.a, ret.toInt32 ? ret.toInt32() : null, this.caller); },
  });
}

if (isWin) {
  hook('file', 'CreateFileW', a => ({ path: str(a[0], true), access: a[1].toInt32() }));
  hook('file', 'ReadFile', a => ({ requested: a[2].toInt32() }));
  hook('net', 'connect', a => ({ sock: a[0].toInt32() }));
  hook('net', 'recv', a => ({ requested: a[2].toInt32() }));
  hook('exec', 'CreateProcessW', a => ({ app: str(a[0], true), cmd: str(a[1], true) }));
  hook('load', 'LoadLibraryW', a => ({ path: str(a[0], true) }));
} else {
  hook('file', 'open', a => ({ path: str(a[0]), flags: a[1].toInt32() }));
  hook('file', 'openat', a => ({ path: str(a[1]), flags: a[2].toInt32() }));
  hook('file', 'read', a => ({ fd: a[0].toInt32(), requested: a[2].toInt32() }));
  hook('net', 'connect', a => ({ sock: a[0].toInt32() }));
  hook('net', 'recv', a => ({ sock: a[0].toInt32(), requested: a[2].toInt32() }));
  hook('net', 'recvfrom', a => ({ sock: a[0].toInt32(), requested: a[2].toInt32() }));
  hook('exec', 'execve', a => ({ path: str(a[0]) }));
  hook('exec', 'system', a => ({ cmd: str(a[0]) }));
  hook('exec', 'popen', a => ({ cmd: str(a[0]), mode: str(a[1]) }));
  hook('load', 'dlopen', a => ({ path: str(a[0]) }));
}
// Length-bearing copies: the length is the interesting argument on every platform.
hook('mem', 'memcpy', a => ({ len: a[2].toInt32() }));
hook('mem', 'memmove', a => ({ len: a[2].toInt32() }));
hook('mem', 'strncpy', a => ({ len: a[2].toInt32() }));
hook('mem', 'strcpy', a => ({ src: str(a[1]) }));
console.log(JSON.stringify({ ready: true, platform: Process.platform, arch: Process.arch }));
