#!/usr/bin/env python3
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
# =============================================================================
#
# Manage-VcfUpgradePrecheckServer.py
# Cross-platform background process manager for Start-VcfUpgradePrecheckServer.py.
#
# Usage:
#   python Manage-VcfUpgradePrecheckServer.py start [--port=8766] [--no-browser]
#   python Manage-VcfUpgradePrecheckServer.py stop
#   python Manage-VcfUpgradePrecheckServer.py status
#   python Manage-VcfUpgradePrecheckServer.py restart [--port=8766] [--no-browser]
#
# Requires the VcfUpgradePrecheckBaseDirectory environment variable to be set.
# The server writes its PID file to <base>/Run/vcf-upgrade-precheck-server.pid once initialized.

import json
import os
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

from vcf_upgrade_precheck_server.workspace_lock import exclusive_file_lock, server_workspace_lock
from vcf_upgrade_precheck_server.server_process import identity_path, process_identity, read_server_identity, signal_server_process

_ENV_VAR_BASE_DIR  = "VcfUpgradePrecheckBaseDirectory"
_SERVER_SCRIPT     = Path(__file__).parent / "Start-VcfUpgradePrecheckServer.py"
_PID_FILENAME      = "vcf-upgrade-precheck-server.pid"
_STOP_TIMEOUT_SECS = 10   # Seconds to wait for graceful process termination
_START_WAIT_SECS   = 120  # Includes workspace permission repair before binding
_START_PROGRESS_SECS = 5
_LISTEN_WAIT_SECS  = 5    # Port-probe window after the PID file confirms startup
_LOG_TAIL_LINES    = 30


def _get_base_dir() -> Path:
    """Validate and return the base directory path from environment variables."""
    val = os.environ.get(_ENV_VAR_BASE_DIR, "").strip()
    if not val:
        print(
            f"[ERROR] {_ENV_VAR_BASE_DIR} is not set.\n"
            "  Run Invoke-VcfUpgradePrecheckInitialize in PowerShell to create the required\n"
            "  directory structure, then try again.\n",
            file=sys.stderr,
        )
        sys.exit(1)
    p = Path(val)
    if not p.is_dir():
        print(
            f"[ERROR] {_ENV_VAR_BASE_DIR} is set to '{val}' but that path does not exist.\n"
            "  Re-run Invoke-VcfUpgradePrecheckInitialize to recreate the directory, then try again.\n",
            file=sys.stderr,
        )
        sys.exit(1)
    return p


def get_pid_file(base_dir: Path) -> Path:
    """Return the expected PID file path for the given base directory."""
    return base_dir / "Run" / _PID_FILENAME


def read_pid(pid_file: Path) -> "int | None":
    """Read and return the integer PID from pid_file, or None if reading fails."""
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
        return pid if pid > 0 else None
    except (OSError, ValueError):
        return None


def _remove_stale_pid_file(base_directory: Path, pid_file: Path, expected_pid, expected_identity=None) -> None:
    try:
        with server_workspace_lock(base_directory):
            if read_pid(pid_file) == expected_pid and read_server_identity(pid_file, expected_pid) == expected_identity:
                pid_file.unlink(missing_ok=True)
                identity_path(pid_file).unlink(missing_ok=True)
    except BlockingIOError:
        pass


def is_running(pid: int) -> bool:
    """Return True if a process with the specified PID exists, without signaling or terminating it.

    Uses Win32 OpenProcess and GetExitCodeProcess API calls on Windows to avoid process termination,
    and signal 0 probe via os.kill() on POSIX platforms.
    """
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        STILL_ACTIVE = 259

        kernel = ctypes.windll.kernel32
        kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel.OpenProcess.restype = wintypes.HANDLE
        kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        handle = kernel.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        try:
            exit_code = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                return False
            return exit_code.value == STILL_ACTIVE
        finally:
            kernel.CloseHandle(handle)

    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True   # Process exists; insufficient permissions to signal
    except OSError:
        return False


def _start_background(port: int, no_browser: bool, pid_file: Path, log_file: Path, base_dir: Path) -> subprocess.Popen:
    """Launch Start-VcfUpgradePrecheckServer.py as a detached background process.

    Appends stdout and stderr output streams to log_file.
    """
    pid_file.parent.mkdir(parents=True, exist_ok=True)
    log_file.parent.mkdir(parents=True, exist_ok=True)

    args = [
        sys.executable,
        str(_SERVER_SCRIPT),
        f"--base-directory={base_dir.resolve()}",
        f"--port={port}",
        f"--pid-file={pid_file}",
    ]

    out = open(log_file, "a", encoding="utf-8")

    kwargs = {
        "stdout": out,
        "stderr": out,
        "stdin":  subprocess.DEVNULL,
        "env": {**os.environ, "VCF_UPGRADE_PRECHECK_SERVER_SPAWNED_AT": repr(time.time())},
    }

    if sys.platform == "win32":
        # DETACHED_PROCESS prevents console window creation; CREATE_NEW_PROCESS_GROUP allows process signaling
        DETACHED_PROCESS         = 0x00000008
        CREATE_NEW_PROCESS_GROUP = 0x00000200
        kwargs["creationflags"] = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    else:
        # Create new process session (setsid) to detach from the parent terminal
        kwargs["start_new_session"] = True

    proc = subprocess.Popen(args, **kwargs)
    out.close()
    return proc


def _wait_for_listener(port: int) -> bool:
    """Return True once 127.0.0.1:port accepts a TCP connection within _LISTEN_WAIT_SECS."""
    deadline = time.monotonic() + _LISTEN_WAIT_SECS
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.settimeout(0.5)
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)


def _log_tail(log_file: Path) -> str:
    """Return the last _LOG_TAIL_LINES lines of log_file, or a note when it cannot be read."""
    try:
        lines = log_file.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        return f"(could not read {log_file}: {exc})"
    return "\n".join(lines[-_LOG_TAIL_LINES:]) or "(log file is empty)"


def cmd_start(port: int, no_browser: bool) -> None:
    """Start the background server process if not already running."""
    base_dir = _get_base_dir()
    pid_file = get_pid_file(base_dir)

    if pid_file.exists():
        existing_pid = read_pid(pid_file)
        identity = read_server_identity(pid_file, existing_pid)
        if existing_pid and identity and identity == process_identity(existing_pid) and is_running(existing_pid):
            print(
                f"[ERROR] This workspace already has a running server (PID {existing_pid}). "
                "Stop it before starting another instance.",
                file=sys.stderr,
            )
            sys.exit(1)
        _remove_stale_pid_file(base_dir, pid_file, existing_pid, identity)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as _probe:
        _probe.settimeout(0.5)
        if _probe.connect_ex(("127.0.0.1", port)) == 0:
            print(
                f"[ERROR] Port {port} is already in use by another process.\n"
                "  A previous server instance may be running without a PID file.\n"
                "  Run 'Stop-VcfUpgradePrecheckServer' to stop it, or locate and kill\n"
                "  the process manually, then try again.",
                file=sys.stderr,
            )
            sys.exit(1)

    log_filename = datetime.now().strftime("VcfUpgradePrecheckServer-%Y-%m-%d.log")
    log_file = base_dir / "Logs" / log_filename
    proc = _start_background(port, no_browser, pid_file, log_file, base_dir)

    token_path = base_dir / "Run" / "server.token"
    started = time.monotonic()
    deadline = started + _START_WAIT_SECS
    next_progress = started + _START_PROGRESS_SECS
    while time.monotonic() < deadline:
        if pid_file.exists():
            actual_pid = read_pid(pid_file)
            if actual_pid == proc.pid and proc.poll() is None:
                if not _wait_for_listener(port):
                    print(
                        f"[ERROR] Server process {actual_pid} is alive but nothing is listening on "
                        f"127.0.0.1:{port}.\n  Last {_LOG_TAIL_LINES} lines of {log_file}:\n"
                        f"{_log_tail(log_file)}",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                try:
                    has_token = bool(token_path.read_text(encoding="utf-8").strip())
                except (OSError, UnicodeError):
                    has_token = False
                if not has_token:
                    print(
                        f"[ERROR] Server startup could not be verified: no readable, nonempty "
                        f"session token at {token_path}.\n  Check startup log: {log_file}",
                        file=sys.stderr,
                    )
                    sys.exit(1)
                print(f"Server started (PID {actual_pid}) at http://127.0.0.1:{port}")
                print(f"Startup log: {log_file}")
                return
        if proc.poll() is not None:
            print(
                f"[ERROR] Server exited immediately (exit code {proc.returncode}).\n"
                f"  Last {_LOG_TAIL_LINES} lines of {log_file}:\n{_log_tail(log_file)}",
                file=sys.stderr,
            )
            sys.exit(1)
        now = time.monotonic()
        if now >= next_progress:
            print(
                f"Waiting for server startup ({int(now - started)}s elapsed; "
                "workspace permissions are verified before listening)...",
                flush=True,
            )
            next_progress = now + _START_PROGRESS_SECS
        time.sleep(0.1)

    print(
        f"[ERROR] Server startup was not confirmed within {_START_WAIT_SECS}s.\n"
        f"  The process may still be starting. Check http://localhost:{port}\n"
        f"  and {log_file} for details.",
        file=sys.stderr,
    )
    sys.exit(1)


def _find_orphaned_runs(base_dir: Path) -> "list[tuple[str, int, str]]":
    """Scan active run lockfiles to detect active launcher processes after server exit."""
    findings_dir = base_dir / "Findings"
    if not findings_dir.is_dir():
        return []
    orphans = []
    for lock_path in findings_dir.glob("*/.active-run.json"):
        try:
            payload = json.loads(lock_path.read_text(encoding="utf-8"))
            pid = int(payload["pid"])
            run_id = payload.get("runId", "")
        except (OSError, ValueError, KeyError, TypeError):
            continue
        if is_running(pid):
            orphans.append((lock_path.parent.name, pid, run_id))
    return orphans


def _report_orphaned_runs(base_dir: Path) -> None:
    """Report active background runs that remain running after server shutdown."""
    for environment_slug, pid, run_id in _find_orphaned_runs(base_dir):
        print(
            f"[WARNING] Environment '{environment_slug}' still has an active run (PID {pid}, "
            f"run {run_id}) that was NOT stopped - stopping the server does not stop in-progress "
            "checks. It will keep running, and its run lock will keep blocking new runs against "
            "this environment, until it finishes on its own or you run "
            f"'Stop-Process -Id {pid}' yourself.",
            file=sys.stderr,
        )


def cmd_stop() -> None:
    """Stop the running background server process gracefully."""
    base_dir = _get_base_dir()
    pid_file = get_pid_file(base_dir)

    pid = read_pid(pid_file)
    if pid is None:
        print("Server is not running (no PID file found).")
        _report_orphaned_runs(base_dir)
        return

    identity = read_server_identity(pid_file, pid)
    if not identity or identity != process_identity(pid) or not is_running(pid):
        print(f"No verified server process for PID {pid}. Removing the stale PID record if the workspace is free.")
        _remove_stale_pid_file(base_dir, pid_file, pid, identity)
        _report_orphaned_runs(base_dir)
        return

    _stop_owned_server(base_dir, pid_file, pid, identity)


def _stop_owned_server(base_dir: Path, pid_file: Path, pid: int, identity: str) -> None:
    print(f"Stopping server (PID {pid})...")
    graceful_signal_sent = True
    expected_signal_failure = None
    try:
        if sys.platform == "win32":
            # os.kill(pid, signal.SIGTERM) on Windows calls TerminateProcess() directly -
            # the target process never gets a chance to run its SIGTERM handler, so its
            # finally block (which kills an in-progress check's pwsh launcher) never runs
            # and that launcher is orphaned. CTRL_BREAK_EVENT reaches a real Python signal
            # handler (registered for SIGBREAK), but only because the server was started
            # with CREATE_NEW_PROCESS_GROUP (see _start_background above).
            signal_server_process(pid, identity, signal.CTRL_BREAK_EVENT)
        else:
            signal_server_process(pid, identity, signal.SIGTERM)
    except ProcessLookupError:
        _remove_stale_pid_file(base_dir, pid_file, pid, identity)
        _report_orphaned_runs(base_dir)
        return
    except OSError as exc:
        # GenerateConsoleCtrlEvent (behind CTRL_BREAK_EVENT) fails with WinError 87 whenever
        # the target pid isn't a signalable console process group - e.g. a stale/untracked
        # pid, or one that predates this manager always launching with
        # CREATE_NEW_PROCESS_GROUP. Fall through to the same forceful-termination path used
        # below when the graceful signal times out, rather than giving up: the server not
        # exiting is exactly what leaves the port and lock files stuck for the next run.
        if sys.platform == "win32" and getattr(exc, "winerror", None) == 87:
            expected_signal_failure = exc
        else:
            print(f"[WARNING] Graceful signal to PID {pid} failed: {exc}", file=sys.stderr)
        graceful_signal_sent = False

    if not graceful_signal_sent:
        print(f"Forcing termination of PID {pid}...")
        try:
            if sys.platform == "win32":
                signal_server_process(pid, identity, signal.SIGTERM)
            else:
                signal_server_process(pid, identity, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError as exc:
            if expected_signal_failure is not None:
                print(f"[WARNING] Graceful signal to PID {pid} failed: {expected_signal_failure}", file=sys.stderr)
            print(f"[ERROR] Could not force-terminate PID {pid}: {exc}", file=sys.stderr)
            sys.exit(1)
        time.sleep(1.0)
        if process_identity(pid) == identity and is_running(pid):
            if expected_signal_failure is not None:
                print(f"[WARNING] Graceful signal to PID {pid} failed: {expected_signal_failure}", file=sys.stderr)
            print(f"[ERROR] PID {pid} is still running after forced termination. Try Stop-VcfUpgradePrecheckServer again.", file=sys.stderr)
            sys.exit(1)
        _remove_stale_pid_file(base_dir, pid_file, pid, identity)
        print("Server force-stopped.")
        _report_orphaned_runs(base_dir)
        return

    deadline = time.monotonic() + _STOP_TIMEOUT_SECS
    while time.monotonic() < deadline:
        if process_identity(pid) != identity or not is_running(pid):
            _remove_stale_pid_file(base_dir, pid_file, pid, identity)
            if sys.platform == "win32":
                # Pause briefly on Windows to allow OS socket cleanup after process exit
                time.sleep(0.5)
            print("Server stopped.")
            _report_orphaned_runs(base_dir)
            return
        time.sleep(0.2)

    print(f"[WARNING] Server did not exit within {_STOP_TIMEOUT_SECS}s. Forcing termination...")
    try:
        if sys.platform == "win32":
            signal_server_process(pid, identity, signal.SIGTERM)
        else:
            signal_server_process(pid, identity, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError as exc:
        print(f"[ERROR] Could not force-terminate PID {pid}: {exc}", file=sys.stderr)
        sys.exit(1)
    time.sleep(1.0)
    if process_identity(pid) == identity and is_running(pid):
        print(f"[ERROR] PID {pid} is still running after forced termination.", file=sys.stderr)
        sys.exit(1)
    _remove_stale_pid_file(base_dir, pid_file, pid, identity)
    print("Server force-stopped.")
    _report_orphaned_runs(base_dir)


def cmd_status() -> None:
    """Report the execution status and PID of the server process."""
    base_dir = _get_base_dir()
    pid_file = get_pid_file(base_dir)

    pid = read_pid(pid_file)
    if pid is None:
        print(json.dumps({"running": False, "pid": None, "port": 8766}))
        return

    identity = read_server_identity(pid_file, pid)
    running = bool(identity and identity == process_identity(pid) and is_running(pid))
    if not running:
        _remove_stale_pid_file(base_dir, pid_file, pid, identity)

    print(json.dumps({"running": running, "pid": pid, "port": 8766}))


def _usage() -> None:
    """Display command line usage instructions."""
    print(
        "Usage: python Manage-VcfUpgradePrecheckServer.py <command> [options]\n"
        "\n"
        "Commands:\n"
        "  start   [--port=8766] [--no-browser]   Start the server as a background process\n"
        "  stop                                    Stop the running server gracefully\n"
        "  status                                  Report whether the server is running\n"
        "  restart [--port=8766] [--no-browser]   Stop then start the server\n"
        "\n"
        "Options:\n"
        "  --port=N       Port number (default: 8766)\n"
        "  --no-browser   Do not open a browser tab on start\n"
        "\n"
        "The VcfUpgradePrecheckBaseDirectory environment variable must be set.\n"
        "Run Invoke-VcfUpgradePrecheckInitialize in PowerShell to configure it.\n"
    )


def main() -> None:
    """Parse command line arguments and execute requested manager action."""
    args = sys.argv[1:]
    if not args:
        _usage()
        sys.exit(1)

    cmd  = args[0].lower()
    port = 8766
    no_browser = False

    for arg in args[1:]:
        if arg.startswith("--port="):
            raw = arg.split("=", 1)[1]
            try:
                port = int(raw)
            except ValueError:
                print(f"[ERROR] Invalid port value: '{raw}'", file=sys.stderr)
                sys.exit(1)
            if not (1 <= port <= 65535):
                print(f"[ERROR] Port {port} out of range (1–65535).", file=sys.stderr)
                sys.exit(1)
        elif arg == "--no-browser":
            no_browser = True
        else:
            print(f"[ERROR] Unknown option: '{arg}'", file=sys.stderr)
            _usage()
            sys.exit(1)

    if cmd not in {"start", "stop", "status", "restart"}:
        print(f"[ERROR] Unknown command: '{cmd}'", file=sys.stderr)
        _usage()
        sys.exit(1)
    if cmd == "status":
        cmd_status()
        return

    base_directory = _get_base_dir()
    try:
        with exclusive_file_lock(base_directory / "Run" / ".server-manager.lock", timeout=_START_WAIT_SECS):
            if cmd in {"stop", "restart"}:
                cmd_stop()
            if cmd in {"start", "restart"}:
                cmd_start(port, no_browser)
    except BlockingIOError:
        print("[ERROR] Another server lifecycle command is still in progress.", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
