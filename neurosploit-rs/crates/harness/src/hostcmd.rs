//! Finding a program, and picking a shell, without assuming the host is POSIX.
//!
//! Two assumptions were spread through the codebase and both are false on a stock Windows machine:
//! that `which` exists, and that `sh` exists. Neither ships with Windows, and the official installer's
//! `winget install Git.Git` puts only `...\Git\cmd` on PATH — not `...\Git\usr\bin`, where `sh.exe` and
//! `which.exe` actually live. A failed spawn was being read as "the tool is missing", so a machine with
//! nmap on PATH reported 0 of 240 tools installed and said nothing about why.
//!
//! So: resolve programs here, in Rust, against PATH and PATHEXT. It is correct on Windows, it is correct
//! everywhere else, and it replaces 240 process spawns per `tools check` with 240 directory lookups.
//!
//! The shell is a separate question. A POSIX recipe (`apt-get … && …`, a pipe, a `printf` heredoc) cannot
//! run under `cmd`, so when a real shell is present we use it, and when one is not we say which shell we
//! fell back to rather than letting the recipe fail with something that reads like a missing program.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Where a program is, or `None` if it is not on PATH.
///
/// On Windows a bare name is tried against every suffix in PATHEXT, because `nmap` on PATH is
/// `nmap.exe` on disk and looking only for `nmap` finds nothing.
pub fn which(binary: &str) -> Option<PathBuf> {
    if binary.is_empty() {
        return None;
    }

    // A path, rather than a name to look up: take it as given.
    let as_path = Path::new(binary);
    if as_path.components().count() > 1 || as_path.is_absolute() {
        return candidates(as_path).into_iter().find(|p| is_program(p));
    }

    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .filter(|d| !d.as_os_str().is_empty())
        .flat_map(|dir| candidates(&dir.join(binary)))
        .find(|p| is_program(p))
}

/// Whether this program can be found at all. The old spelling, kept because most callers want a yes or no.
pub fn has(binary: &str) -> bool {
    which(binary).is_some()
}

/// The names a single candidate can have on this platform.
fn candidates(base: &Path) -> Vec<PathBuf> {
    if !cfg!(windows) {
        return vec![base.to_path_buf()];
    }
    // An extension already written wins; PATHEXT is only for a bare name.
    let has_ext = base.extension().is_some();
    let mut out = Vec::new();
    if has_ext {
        out.push(base.to_path_buf());
    }
    let pathext = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    for ext in pathext.split(';').filter(|e| !e.is_empty()) {
        let mut name = base.as_os_str().to_os_string();
        name.push(ext);
        out.push(PathBuf::from(name));
    }
    if !has_ext {
        out.push(base.to_path_buf());
    }
    out
}

#[cfg(unix)]
fn is_program(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_program(p: &Path) -> bool {
    std::fs::metadata(p).map(|m| m.is_file()).unwrap_or(false)
}

/// How to run a shell command line on this host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shell {
    /// The program to spawn.
    pub program: PathBuf,
    /// The flag that introduces the command line (`-c`, or `/C`).
    pub flag: &'static str,
    /// Whether it understands POSIX syntax: pipes, `&&`, quoting, here-documents.
    pub posix: bool,
}

impl Shell {
    /// What to tell an operator when a POSIX recipe will not run here.
    pub fn why_not_posix(&self) -> String {
        format!(
            "{} is not a POSIX shell, so a recipe written for sh cannot run. Install Git for Windows and put its usr\\bin on PATH, \
             or put busybox (as sh.exe) on PATH, and this command will work as written.",
            self.program.display()
        )
    }
}

static SHELL: OnceLock<Shell> = OnceLock::new();

/// The shell to run command lines with, decided once.
///
/// On a POSIX host this is `sh` and there is nothing to decide. On Windows we look for a real shell
/// first — Git for Windows, MSYS2 and busybox-w32 all provide one — and fall back to `cmd` only when
/// there is none, so that the common case works and the uncommon one is explainable.
pub fn shell() -> &'static Shell {
    SHELL.get_or_init(|| {
        if !cfg!(windows) {
            return Shell { program: PathBuf::from("sh"), flag: "-c", posix: true };
        }
        for name in ["sh", "bash", "busybox"] {
            if let Some(p) = which(name) {
                // busybox needs its applet named: `busybox sh -c` is two arguments, which this shape
                // cannot express, so it is only taken when it is installed under the name `sh`.
                if name == "busybox" {
                    continue;
                }
                return Shell { program: p, flag: "-c", posix: true };
            }
        }
        Shell {
            program: which("cmd").unwrap_or_else(|| PathBuf::from("cmd")),
            flag: "/C",
            posix: false,
        }
    })
}

/// A command ready to run a shell command line, for either process API.
pub fn shell_command(line: &str) -> std::process::Command {
    let sh = shell();
    let mut c = std::process::Command::new(&sh.program);
    c.arg(sh.flag).arg(line);
    c
}

/// The same, for tokio.
pub fn tokio_shell_command(line: &str) -> tokio::process::Command {
    let sh = shell();
    let mut c = tokio::process::Command::new(&sh.program);
    c.arg(sh.flag).arg(line);
    c
}

/// Output with its terminal escape sequences removed.
///
/// A tool that thinks it is talking to a terminal colours its output, and several in the catalog do it
/// even when stdout is a pipe. Those bytes are not part of the version: left in, they reach the console
/// and are drawn as `[1;34musage: [0m`, which is how this was found.
pub fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
            continue;
        }
        // CSI (`ESC [ … final`) and OSC (`ESC ] … BEL or ST`) are the two that appear in practice;
        // anything else escape-introduced is dropped with its next character.
        match chars.peek() {
            Some('[') => {
                chars.next();
                for c in chars.by_ref() {
                    if ('\u{40}'..='\u{7e}').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(c) = chars.next() {
                    if c == '\u{7}' {
                        break;
                    }
                    if c == '\u{1b}' && chars.peek() == Some(&'\\') {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {
                chars.next();
            }
        }
    }
    out
}

/// The first line of some output, which is what a `--version` probe wants.
///
/// Doing it here rather than piping through `head -n 1` is one fewer POSIX assumption, and it does not
/// change what the probe sees: a version banner's first line is the version on every tool in the catalog.
pub fn first_line(s: &str) -> &str {
    s.lines().find(|l| !l.trim().is_empty()).unwrap_or("").trim()
}

/// Whether a name looks like a program name rather than a path or an expression.
pub fn plain_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+'))
        && Path::new(s).file_name() == Some(OsStr::new(s))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_a_program_that_is_there() {
        // Every platform this runs on has one of these on PATH.
        let found = which("sh").or_else(|| which("cmd")).or_else(|| which("powershell"));
        assert!(found.is_some(), "no shell on PATH at all");
    }

    #[test]
    fn says_no_to_one_that_is_not() {
        assert!(which("neurosploit-definitely-not-a-real-program").is_none());
    }

    #[test]
    fn an_empty_name_is_not_a_program() {
        assert!(which("").is_none());
        assert!(!has(""));
    }

    #[test]
    fn the_shell_is_decided_once_and_is_usable() {
        let a = shell();
        let b = shell();
        assert_eq!(a, b);
        assert!(!a.flag.is_empty());
    }

    #[test]
    fn colour_codes_are_not_part_of_a_version() {
        assert_eq!(strip_ansi("\u{1b}[1;34musage: \u{1b}[0mbloodhound-python"), "usage: bloodhound-python");
        assert_eq!(strip_ansi("Nmap version 7.92"), "Nmap version 7.92");
        assert_eq!(strip_ansi("\u{1b}]0;title\u{7}plain"), "plain");
        assert_eq!(strip_ansi(""), "");
    }

    #[test]
    fn first_line_skips_the_blank_ones() {
        assert_eq!(first_line("\n\n  Nmap version 7.92  \nmore\n"), "Nmap version 7.92");
        assert_eq!(first_line(""), "");
    }

    #[test]
    fn a_plain_name_is_not_a_path() {
        assert!(plain_name("nmap"));
        assert!(plain_name("jq"));
        assert!(!plain_name("../nmap"));
        assert!(!plain_name("/usr/bin/nmap"));
        assert!(!plain_name("nmap; rm -rf /"));
        assert!(!plain_name(""));
    }
}
