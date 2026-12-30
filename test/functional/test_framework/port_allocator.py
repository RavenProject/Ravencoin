# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Cooperative TCP port leases for independent functional test processes."""

import errno
import os
import socket
import stat
import tempfile
import threading

# Keep a single descriptor open for the process lifetime. POSIX record locks
# may be released when any descriptor for this file is closed by the process.
_fd = None
_pid = None
_ports = {}
_guard = threading.Lock()


def _lock_file():
    """Open a per-user lock file without truncating or removing it."""
    global _fd, _pid
    pid = os.getpid()
    if _pid != pid:
        if _fd is not None:
            os.close(_fd)
        _fd = None
        _ports.clear()
        _pid = pid
    if _fd is None:
        uid = os.getuid() if hasattr(os, "getuid") else None
        name = "ravencoin-regtest-ports"
        if uid is not None:
            name += "-{}".format(uid)
        path = os.path.join(tempfile.gettempdir(), name + ".lock")
        flags = os.O_RDWR | os.O_CREAT
        flags |= getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError("Regtest port lock path is not a regular file")
            if uid is not None and (info.st_uid != uid or info.st_mode & 0o077):
                raise RuntimeError("Regtest port lock file must be private to the current user")
            os.set_inheritable(fd, False)
        except Exception:
            os.close(fd)
            raise
        _fd = fd
    return _fd


def _try_lock(port):
    """Try to reserve one byte indexed by port; do not wait for other tests."""
    fd = _lock_file()
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, port, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 1, port, os.SEEK_SET)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            return False
        raise
    return True


def leased_port(kind, index):
    """Select a currently free port and retain its cooperative lease until exit.

    Other test processes sharing the lock file cannot select this port even
    before a daemon binds it, or while a node is stopped for restart. Unrelated
    programs do not honor the lease; this is not an OS socket reservation.
    """
    with _guard:
        _lock_file()
        key = (kind, index)
        if key in _ports:
            return _ports[key]
        for _ in range(1000):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                if os.name == "nt":
                    probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                probe.bind(("", 0))
                port = probe.getsockname()[1]
                if port in _ports.values() or not _try_lock(port):
                    continue
                _ports[key] = port
                return port
        raise RuntimeError("Could not acquire a regtest TCP port lease")
