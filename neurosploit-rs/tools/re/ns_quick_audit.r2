# NeuroSploit radare2 triage: one fast, repeatable pass over a native binary.
# Usage: r2 -q -i ns_quick_audit.r2 <binary>      (analysis is run below)
# Read-only. Prints labelled sections so the output can be quoted as evidence.

e scr.color=0
e scr.interactive=false
?e == NS-AUDIT: identity
iI
?e == NS-AUDIT: sections (look for rwx / writable+executable)
iS
?e == NS-AUDIT: entrypoints
ie
?e == NS-AUDIT: linked libraries
il
?e == NS-AUDIT: imports in security-relevant groups
?e -- memory and string handling
ii~strcpy,strcat,sprintf,vsprintf,gets,scanf,memcpy,memmove,strncpy,strncat,alloca,realloc
?e -- command execution and loading
ii~system,popen,exec,CreateProcess,ShellExecute,WinExec,dlopen,LoadLibrary
?e -- network and IPC
ii~socket,connect,bind,listen,accept,recv,send,CreateNamedPipe,xpc_,mach_
?e -- crypto and randomness
ii~EVP_,AES,DES,RC4,MD5,SHA1,rand,srand,CCCrypt,BCrypt
?e == NS-AUDIT: strings of interest (urls, paths, credentials, formats)
iz~http://,https://,passw,secret,token,api_key,apikey,BEGIN ,%s%s,%n
aa
?e == NS-AUDIT: callers of unsafe imports (address, caller)
axt sym.imp.strcpy
axt sym.imp.strcat
axt sym.imp.sprintf
axt sym.imp.gets
axt sym.imp.system
axt sym.imp.popen
axt sym.imp.memcpy
?e == NS-AUDIT: done
