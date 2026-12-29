"""Direct a signal to the Linux fixture thread blocked in recvfrom."""

import ctypes
import os
import signal
import sys

libc = ctypes.CDLL(None, use_errno=True)
libc.tgkill.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int]
libc.tgkill.restype = ctypes.c_int
pid, tid = map(int, sys.argv[1:])
print("ready", flush=True)
for command in sys.stdin:
    if command.strip() == "stop":
        break
    assert command.strip() == "signal"
    if libc.tgkill(pid, tid, signal.SIGUSR2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))
    print("sent", flush=True)
