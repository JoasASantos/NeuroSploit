# A real terminal for Synapse's Terminal tab, without a native Node module.
# Runs the shell in a pseudo-terminal and relays: stdin -> shell, shell -> stdout.
# File descriptor 3 takes "<cols> <rows>\n" lines to resize the terminal.
import fcntl
import os
import pty
import select
import signal
import struct
import sys
import termios

shell = sys.argv[1] if len(sys.argv) > 1 else '/bin/sh'
cols, rows = (int(sys.argv[2]), int(sys.argv[3])) if len(sys.argv) > 3 else (100, 30)

pid, fd = pty.fork()
if pid == 0:
    os.execvp(shell, [shell, '-l'])

CTL = 3


def resize(c, r):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack('HHHH', r, c, 0, 0))
    try:
        os.kill(pid, signal.SIGWINCH)
    except ProcessLookupError:
        pass


def write_all(target, data):
    while data:
        n = os.write(target, data)
        data = data[n:]


resize(cols, rows)
watch = [fd, 0, CTL]
pending = b''
while True:
    try:
        ready, _, _ = select.select(watch, [], [])
    except InterruptedError:
        continue
    if fd in ready:
        try:
            out = os.read(fd, 65536)
        except OSError:
            break  # the shell exited
        if not out:
            break
        write_all(1, out)
    if 0 in ready:
        data = os.read(0, 65536)
        if not data:
            break  # Synapse closed the terminal
        write_all(fd, data)
    if CTL in ready:
        data = os.read(CTL, 1024)
        if not data:
            watch.remove(CTL)
            continue
        pending += data
        while b'\n' in pending:
            line, pending = pending.split(b'\n', 1)
            try:
                c, r = (int(x) for x in line.split())
                if 0 < c < 1000 and 0 < r < 1000:
                    resize(c, r)
            except ValueError:
                pass

try:
    os.killpg(os.getpgid(pid), signal.SIGHUP)
except (ProcessLookupError, PermissionError):
    pass
try:
    os.waitpid(pid, 0)
except ChildProcessError:
    pass
