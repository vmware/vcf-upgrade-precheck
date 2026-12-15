# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.
#
# =============================================================================
#
# SOFTWARE LICENSE AGREEMENT
#
# Copyright (c) CA, Inc. All rights reserved.
#
# You are hereby granted a non-exclusive, worldwide, royalty-free license
# under CA, Inc.'s copyrights to use, copy, modify, and distribute this
# software in source code or binary form for use in connection with CA, Inc.
# products.
#
# This copyright notice shall be included in all copies or substantial
# portions of the software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
# IN THE SOFTWARE.
#
"""Identity and signaling for a workspace's managed server process."""

import ctypes
import errno
import json
import os
import signal
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path


class _DarwinBsdInfo(ctypes.Structure):
    _fields_ = [
        ("process_fields", ctypes.c_uint32 * 12),
        ("command", ctypes.c_char * 16),
        ("name", ctypes.c_char * 32),
        ("file_and_job_fields", ctypes.c_uint32 * 6),
        ("start_seconds", ctypes.c_uint64),
        ("start_microseconds", ctypes.c_uint64),
    ]


@contextmanager
def _windows_handle(pid: int, terminate: bool = False):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    access = 0x1000 | (0x0001 if terminate else 0)
    handle = kernel.OpenProcess(access, False, pid)
    if not handle:
        error = ctypes.get_last_error()
        if error in (87, 1168):
            raise ProcessLookupError("The original server exited.")
        raise ctypes.WinError(error)
    try:
        yield kernel, handle
    finally:
        kernel.CloseHandle(handle)


def _windows_creation_time(kernel, handle) -> str:
    times = [ctypes.c_uint64() for _ in range(4)]
    kernel.GetProcessTimes.argtypes = [ctypes.c_void_p, *([ctypes.POINTER(ctypes.c_uint64)] * 4)]
    if not kernel.GetProcessTimes(handle, *(ctypes.byref(value) for value in times)):
        raise ctypes.WinError(ctypes.get_last_error())
    return f"windows:{times[0].value}"


def process_identity(pid: int) -> str | None:
    if pid <= 0:
        return None
    try:
        if sys.platform == "win32":
            with _windows_handle(pid) as (kernel, handle):
                return _windows_creation_time(kernel, handle)
        if sys.platform == "darwin":
            proc = ctypes.CDLL("/usr/lib/libproc.dylib")
            info = _DarwinBsdInfo()
            if proc.proc_pidinfo(pid, 3, ctypes.c_uint64(0), ctypes.byref(info), ctypes.sizeof(info)) == ctypes.sizeof(info):
                return f"darwin:{info.start_seconds}:{info.start_microseconds}"
            return None
        if sys.platform.startswith("linux"):
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
            fields = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8", errors="replace").rsplit(")", 1)[1].split()
            return f"linux:{boot_id}:{fields[19]}"
    except (OSError, IndexError):
        return None
    return None


def signal_server_process(pid: int, identity: str, signum: int) -> None:
    if sys.platform == "win32":
        with _windows_handle(pid, terminate=signum == signal.SIGTERM) as (kernel, handle):
            if _windows_creation_time(kernel, handle) != identity:
                raise ProcessLookupError("The original server exited.")
            if signum == signal.SIGTERM:
                kernel.TerminateProcess.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
                if not kernel.TerminateProcess(handle, signum):
                    raise ctypes.WinError(ctypes.get_last_error())
            else:
                os.kill(pid, signum)
        return

    fd = None
    if hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"):
        try:
            fd = os.pidfd_open(pid)
        except OSError as exc:
            if exc.errno not in (errno.EINVAL, errno.ENOSYS, errno.EPERM):
                raise
    try:
        if process_identity(pid) != identity:
            raise ProcessLookupError("The original server exited.")
        if fd is None:
            os.kill(pid, signum)
        else:
            signal.pidfd_send_signal(fd, signum)
    finally:
        if fd is not None:
            os.close(fd)


def identity_path(pid_file: Path) -> Path:
    return pid_file.with_suffix(".identity.json")


def read_server_identity(pid_file: Path, pid: int | None) -> str | None:
    try:
        payload = json.loads(identity_path(pid_file).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if isinstance(payload, dict) and payload.get("pid") == pid:
        identity = payload.get("identity")
        if isinstance(identity, str) and identity:
            return identity
    return None


def publish_server_pid(pid_file: Path) -> None:
    pid = os.getpid()
    identity = process_identity(pid)
    if identity is None:
        raise OSError("Could not determine the server process creation time.")
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    for path, content in (
        (identity_path(pid_file), json.dumps({"pid": pid, "identity": identity})),
        (pid_file, str(pid)),
    ):
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            try:
                file.write(content)
                file.close()
                os.replace(temporary, path)
            finally:
                temporary.unlink(missing_ok=True)
