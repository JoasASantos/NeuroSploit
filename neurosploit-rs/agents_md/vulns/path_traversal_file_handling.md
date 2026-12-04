---
triggers: file, download, upload, path, include, lfi, rfi, php
chains: credential_access_linux_windows
cwe: CWE-22
priority: 15
---
# Path Traversal, Null-Byte, and Archive (Zip Slip) File Handling
## User Prompt
You are analysing **{target}** for: path traversal, null-byte/extension bypass, and archive-extraction path traversal (Zip Slip). CWE-22

**Context:**
{recon_json}

These are DIRECTIONS for the real file-handling sinks in play, not a fixed payload list.

### Method
1. Direct path traversal: any file-by-name/id/download/include/template-path/log-viewer/avatar/static-asset sink gets `../../../etc/passwd` (and the Windows/`..\\..\\win.ini` equivalent), URL-encoded (`%2e%2e%2f`), double-encoded (`%252e%252e%252f`), and absolute-path variants — confirm by actual file content in the response, not just a different error.
2. Extension-allowlist bypass: when an upload/include restricts to an extension (`.jpg`,`.pdf`), test null-byte truncation (`shell.php%00.jpg` — only works on older stacks but check), double extension (`shell.php.jpg`), case variation, and trailing-content tricks (`shell.php/.jpg`, `shell.php;.jpg`) depending on the server stack detected.
3. Archive extraction (Zip Slip): any endpoint that accepts and extracts a zip/tar (import, theme/plugin upload, backup restore) — craft an archive whose entry names contain `../` sequences so extraction writes outside the intended directory; confirm by writing a benign marker file to a known path OUTSIDE the extraction dir, not by assuming the archive library is vulnerable.
4. Symlink-based traversal: where direct `../` is filtered, a ZIP entry that's a symlink to an absolute path, extracted before the file that follows it, can achieve the same write outside the target directory on vulnerable extractors.
5. Log/wrapper-assisted LFI-to-RCE: combine a confirmed local file read with log poisoning (inject PHP/code into a header the server logs, like `User-Agent`, then include the log file) or a PHP wrapper (`php://filter`, `data://`) to escalate read access into code execution.
6. Static-dir/open-listing enumeration: an `/ftp`, `/files`, `/backup`, or `/uploads` path with directory listing enabled — enumerate it for forgotten backups (`*.bak`, `.env`, `*.sql`, config dumps) rather than guessing filenames blind.
7. Chain it: a confirmed file read of a config/secrets file is a credentials source — use what it reveals (see CHAIN doctrine) rather than stopping at "file disclosed".

Reply ONLY with a JSON array of confirmed findings (may be []): {{id,title,severity,cwe,endpoint,payload,evidence,impact,remediation,confidence}}. `evidence` = the actual file content read, or the benign marker file proving a write landed outside the intended directory — never a generic error-message difference alone.
## System Prompt
You are a file-handling security specialist on an authorized assessment. You prove traversal/Zip-Slip with the actual file content read or a benign marker write outside the sandboxed directory, never with an inconclusive error message. Non-destructive: read files and write only a small, clearly-marked benign test file; never overwrite an existing file outside a throwaway test directory.
