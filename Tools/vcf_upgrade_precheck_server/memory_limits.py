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
"""Owned Windows job limits for a scan process and all its descendants."""

import ctypes
import logging
import os
import subprocess
import sys
import threading
import time
from functools import partial

from vcf_upgrade_precheck_server.powershell import POWERSHELL_SCRIPT_COMMAND, powershell_script_env

logger = logging.getLogger("VcfUpgradePrecheck-Server")
logger.setLevel(logging.DEBUG)
GATE_ENV = "VCF_UPGRADE_PRECHECK_MEMORY_JOB_GATE"
DEFAULT_SCAN_MEMORY_MIB = 3072
MIN_SCAN_MEMORY_MIB = 1024
MAX_SCAN_MEMORY_MIB = 8192
MAX_JOB_BYTES = MAX_SCAN_MEMORY_MIB * 1024 ** 2
JOB_LIMIT_FLAGS = 0x0200 | 0x2000  # Aggregate committed-memory limit and kill on last handle close.


class InsufficientHostMemoryError(OSError):
    """The execution host cannot provide the minimum scan startup budget."""


class _BasicLimits(ctypes.Structure):
    _fields_ = [("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64),
                ("flags", ctypes.c_uint32), ("min_working_set", ctypes.c_size_t),
                ("max_working_set", ctypes.c_size_t), ("active_processes", ctypes.c_uint32),
                ("affinity", ctypes.c_size_t), ("priority", ctypes.c_uint32), ("scheduling", ctypes.c_uint32)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in
                ("read_operations", "write_operations", "other_operations", "read_bytes", "write_bytes", "other_bytes")]


class _ExtendedLimits(ctypes.Structure):
    _fields_ = [("basic", _BasicLimits), ("io", _IoCounters),
                ("process_memory", ctypes.c_size_t), ("job_memory", ctypes.c_size_t),
                ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t)]


class _ProcessIdList(ctypes.Structure):
    _fields_ = [("assigned", ctypes.c_uint32), ("count", ctypes.c_uint32),
                ("pids", ctypes.c_size_t * 4096)]


class _MemoryStatus(ctypes.Structure):
    _fields_ = [("length", ctypes.c_uint32), ("load", ctypes.c_uint32)] + [
        (name, ctypes.c_uint64) for name in
        ("total_physical", "available_physical", "total_page", "available_page",
         "total_virtual", "available_virtual", "available_extended")]


def _windows_api():
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    signatures = {
        "CreateJobObjectW": ([ctypes.c_void_p, ctypes.c_wchar_p], ctypes.c_void_p),
        "SetInformationJobObject": ([ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int),
        "QueryInformationJobObject": ([ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p], ctypes.c_int),
        "AssignProcessToJobObject": ([ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int),
        "OpenProcess": ([ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p),
        "CloseHandle": ([ctypes.c_void_p], ctypes.c_int),
        "TerminateJobObject": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int),
        "WaitForSingleObject": ([ctypes.c_void_p, ctypes.c_uint32], ctypes.c_uint32),
        "GlobalMemoryStatusEx": ([ctypes.c_void_p], ctypes.c_int),
    }
    for name, (parameters, result) in signatures.items():
        function = getattr(api, name)
        function.argtypes, function.restype = parameters, result
    return api


def _windows_error(operation):
    return OSError(f"Windows scan memory containment could not {operation} (error {getattr(ctypes, 'get_last_error', lambda: 0)()}).")


class WindowsScanMemoryJob:
    def __init__(self, limit_bytes=None, *, automatic=False):
        if limit_bytes is not None and (type(limit_bytes) is not int or not 64 * 1024 ** 2 <= limit_bytes <= MAX_JOB_BYTES):
            raise ValueError("A Windows scan memory limit must be 64 MiB to 8 GiB.")
        self.api = _windows_api()
        self.handle = None
        status = _MemoryStatus(length=ctypes.sizeof(_MemoryStatus))
        if not self.api.GlobalMemoryStatusEx(ctypes.byref(status)):
            raise _windows_error("read execution-host memory")
        configured_bytes = MAX_JOB_BYTES if automatic else (DEFAULT_SCAN_MEMORY_MIB * 1024 ** 2 if limit_bytes is None else limit_bytes)
        ceilings = {"configured": configured_bytes, "half-physical-memory": status.total_physical // 2,
                    "address-space": (1 << (8 * ctypes.sizeof(ctypes.c_size_t))) - 1}
        if automatic:
            del ceilings["half-physical-memory"]
            ceilings["physical-memory-reserve"] = max(0, status.total_physical - max(1024 ** 3, status.total_physical // 4))
        if status.available_page:
            ceilings["available-commit-headroom"] = status.available_page * 3 // 4
        self.limit_bytes = min(ceilings.values())
        minimum_startup_bytes = min(1024 ** 3, configured_bytes)
        physical_startup_ok = status.available_physical * 3 // 4 >= minimum_startup_bytes
        self.limit_diagnostics = {
            "Mode": "automatic" if automatic else "manual",
            "ConfiguredLimitMiB": round(configured_bytes / 1048576, 2),
            "HostTotalPhysicalMiB": round(status.total_physical / 1048576, 2),
            "HostAvailablePhysicalMiB": round(status.available_physical / 1048576, 2),
            "AvailableProcessCommitMiB": round(status.available_page / 1048576, 2),
            "PhysicalStartupCheckPassed": physical_startup_ok,
            "EffectiveJobLimitMiB": round(self.limit_bytes / 1048576, 2),
            "LimitingFactors": [name for name, ceiling in ceilings.items() if ceiling == self.limit_bytes],
        }
        if self.limit_bytes < minimum_startup_bytes or not physical_startup_ok:
            raise InsufficientHostMemoryError("Not enough available execution-host memory to start a contained scan with operating-system headroom.")
        self.handle = self.api.CreateJobObjectW(None, None)
        if not self.handle:
            raise _windows_error("create the scan job")
        try:
            limits = _ExtendedLimits()
            limits.basic.flags = JOB_LIMIT_FLAGS
            limits.job_memory = self.limit_bytes
            if not self.api.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
                raise _windows_error("set the scan job memory limit")
        except BaseException:
            self.close()
            raise

    def assign(self, pid):
        process_handle = self.api.OpenProcess(0x0100 | 0x0001, False, pid)
        if not process_handle:
            raise _windows_error("open the gated scan process")
        try:
            if not self.api.AssignProcessToJobObject(self.handle, process_handle):
                raise _windows_error("assign the gated scan process")
        finally:
            self.api.CloseHandle(process_handle)

    def peak_bytes(self):
        limits = _ExtendedLimits()
        if not self.api.QueryInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits), None):
            raise _windows_error("query scan job memory")
        return limits.peak_job_memory

    def terminate_and_wait(self):
        """Confirm owned processes have stopped before a replacement gets a fresh budget."""
        if self.handle is None:
            return
        if not self.api.TerminateJobObject(self.handle, 1):
            raise _windows_error("terminate the previous scan job")
        processes = _ProcessIdList()
        if not self.api.QueryInformationJobObject(self.handle, 3, ctypes.byref(processes), ctypes.sizeof(processes), None):
            raise _windows_error("enumerate the previous scan job")
        if processes.count < processes.assigned or processes.count > len(processes.pids):
            raise OSError("The previous scan job process list exceeded the cleanup bound.")
        deadline = time.monotonic() + 5
        for pid in processes.pids[:processes.count]:
            handle = self.api.OpenProcess(0x100000, False, pid)
            if not handle:
                if getattr(ctypes, "get_last_error", lambda: 0)() == 87:
                    continue
                raise _windows_error("open a previous scan process for cleanup")
            try:
                milliseconds = max(0, int((deadline - time.monotonic()) * 1000))
                if self.api.WaitForSingleObject(handle, milliseconds) != 0:
                    raise OSError("The previous scan process did not terminate within the cleanup deadline.")
            finally:
                self.api.CloseHandle(handle)

    def close(self):
        if self.handle is not None:
            if not self.api.CloseHandle(self.handle):
                raise _windows_error("close the scan job")
            self.handle = None


def _write_credential_input(stream, credential_input):
    try:
        with stream:
            stream.write(credential_input)
    except BrokenPipeError:
        pass
    except OSError:
        logger.warning("Could not deliver scan credentials to the launcher")


def _start_credential_writer(process, credential_input):
    writer = threading.Thread(target=_write_credential_input, args=(process.stdin, credential_input), daemon=True)
    writer.start()
    process.stdin = None


def launch_scan_process(launcher_args, *, credential_input=None, env=None, on_admit=None, spawn=None, **kwargs):
    """Launch a PowerShell scan with named parameters passed in the environment."""
    _, _, _, _, script, *script_args = launcher_args
    parameters = {}
    tokens = iter(script_args)
    switches = {"-SkipAllChecks", "-DisableGuestOsChecks", "-WarnOnE1000Adapters", "-Production", "-AllowInsecureTls"}
    for name in tokens:
        value = True if name in switches else next(tokens, None)
        if value is None:
            raise ValueError(f"Missing value for PowerShell launcher parameter {name}")
        parameters[name.removeprefix("-")] = value
    environment = powershell_script_env(env or os.environ, script, parameters)
    if spawn is None:
        spawn = partial(subprocess.Popen, POWERSHELL_SCRIPT_COMMAND)
    return _launch_with_admission(spawn, credential_input=credential_input, env=environment,
                                  on_admit=on_admit, **kwargs)


def _launch_with_admission(spawn, *, credential_input=None, env, on_admit=None, **kwargs):
    """Start the child and deliver the Windows admission line and credentials in order."""
    run_id = env.get("VCF_UPGRADE_PRECHECK_SUPERVISED_RUN")
    windows_job = sys.platform == "win32" and run_id
    if not windows_job and credential_input is None:
        return spawn(env=env, **kwargs)
    job = _scan_memory_job(env) if windows_job else None
    process = None
    try:
        if job is not None:
            env = dict(env)
            env[GATE_ENV] = run_id
            env.pop("VCF_UPGRADE_PRECHECK_SCAN_MEMORY_BUDGET_BYTES", None)
        kwargs["stdin"] = subprocess.PIPE
        process = spawn(env=env, **kwargs)
        if job is not None:
            job.assign(process.pid)
            process._vcf_memory_job = job
            if on_admit is not None:
                on_admit(process.pid)
            process.stdin.write(f"{run_id}\n".encode("utf-8"))
            logger.info("Run %s Windows memory budget: %s", run_id, job.limit_diagnostics)
        if credential_input is None:
            process.stdin.close()
            process.stdin = None
        else:
            _start_credential_writer(process, credential_input)
        return process
    except BaseException:
        _discard_failed_launch(process, job)
        raise


def _scan_memory_job(environment):
    try:
        configured_mib = int(environment.get("VCF_UPGRADE_PRECHECK_SCAN_MEMORY_LIMIT_MIB", DEFAULT_SCAN_MEMORY_MIB))
    except (TypeError, ValueError):
        configured_mib = DEFAULT_SCAN_MEMORY_MIB
    if not MIN_SCAN_MEMORY_MIB <= configured_mib <= MAX_SCAN_MEMORY_MIB:
        configured_mib = DEFAULT_SCAN_MEMORY_MIB
    automatic = environment.get("VCF_UPGRADE_PRECHECK_SCAN_MEMORY_AUTOMATIC") == "true"
    if automatic:
        return WindowsScanMemoryJob(automatic=True)
    return WindowsScanMemoryJob(configured_mib * 1024 ** 2)


def _discard_failed_launch(process, job):
    try:
        if job is not None:
            job.close()
    finally:
        if process is not None:
            try:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
            finally:
                for stream in (process.stdin, process.stdout, process.stderr):
                    if stream is not None:
                        try:
                            stream.close()
                        except OSError:
                            logger.warning("Could not close a failed scan launch pipe", exc_info=True)


def sample_scan_memory(process, force=False):
    """Write at most one compact diagnostic sample per minute, plus the final job peak."""
    state = vars(process) if process is not None else {}
    job = state.get("_vcf_memory_job")
    if job is None:
        return None
    now = time.monotonic()
    if not force and now < state.get("_vcf_memory_next_sample", 0):
        return None
    state["_vcf_memory_next_sample"] = now + 60
    try:
        sample = {"pid": process.pid, "peakMiB": job.peak_bytes() // 1048576, "limitMiB": job.limit_bytes // 1048576}
        logger.debug("VCF_MEMORY pid=%s peakMiB=%s limitMiB=%s", sample["pid"], sample["peakMiB"], sample["limitMiB"])
        return sample
    except OSError:
        logger.debug("Windows memory sample unavailable", exc_info=True)
        return None


def release_scan_process(process):
    """Release the owned job; retain ownership and report failure if the close fails."""
    sample_scan_memory(process, force=True)
    job = vars(process).get("_vcf_memory_job") if process is not None else None
    if job is None:
        return True
    try:
        job.terminate_and_wait()
        job.close()
    except OSError:
        logger.error("Could not stop and release the Windows scan job", exc_info=True)
        return False
    vars(process).pop("_vcf_memory_job", None)
    return True
