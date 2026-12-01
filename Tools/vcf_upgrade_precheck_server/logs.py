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
"""Log file path/tailing helpers for Start-VcfUpgradePrecheckServer.py.

_tail_launcher_log stays in Start-VcfUpgradePrecheckServer.py itself rather than here - it reads the
current run id off _run_queue (the RunQueue instance), which still lives in the main module
until the B2 round of the modularization plan extracts it into run_queue.py; moving it here
now would create a circular import.
"""

import json
import logging
import os
import threading
from collections import OrderedDict
from datetime import datetime, timedelta
from pathlib import Path

from .permissions import private_file

LOG_TAIL_MAX_BYTES = 256 * 1024
LOG_MARKER_SEARCH_BYTES = 64 * 1024
_MARKER_CACHE_LIMIT = 32
_MARKER_CACHE = OrderedDict()
_MARKER_CACHE_LOCK = threading.Lock()


class DailyServerLogHandler(logging.FileHandler):
    """Append to each entry's local calendar date without renaming open log files."""

    def __init__(self, logs_directory: Path):
        self.logs_directory = logs_directory.absolute()
        path = self._dated_path(datetime.now())
        if not path.exists():
            private_file(path)
        super().__init__(path, encoding="utf-8")

    def _dated_path(self, day: datetime) -> Path:
        return self.logs_directory / f"VcfUpgradePrecheckServer-{day:%Y-%m-%d}.log"

    def emit(self, record: logging.LogRecord) -> None:
        try:
            path = self._dated_path(datetime.fromtimestamp(record.created))
            if str(path) != self.baseFilename:
                if not path.exists():
                    private_file(path)
                stream = path.open(self.mode, encoding=self.encoding, errors=self.errors)
                previous = self.stream
                self.stream = stream
                self.baseFilename = str(path)
                if previous is not None:
                    previous.close()
            super().emit(record)
        except Exception:
            self.handleError(record)


def _last_marker_offset(handle, size: int, marker: bytes) -> int | None:
    metadata = os.fstat(handle.fileno())
    version = (metadata.st_dev, metadata.st_ino, size, metadata.st_mtime_ns, metadata.st_ctime_ns)
    key = (os.path.abspath(handle.name), marker)
    with _MARKER_CACHE_LOCK:
        cached = _MARKER_CACHE.get(key)
        if cached is not None:
            _MARKER_CACHE.move_to_end(key)
    if cached is not None and cached[0] == version:
        return cached[1]
    minimum = 0
    previous = None
    if cached is not None and cached[0][:2] == version[:2] and size > cached[0][2]:
        old_size = cached[0][2]
        handle.seek(max(0, old_size - len(cached[2])))
        continuous = handle.read(len(cached[2])) == cached[2]
        if continuous and cached[1] is not None:
            handle.seek(cached[1])
            continuous = handle.read(len(marker)) == marker
        if continuous:
            minimum = max(0, old_size - len(marker) + 1)
            previous = cached[1]
    offset = _search_last_marker(handle, size, marker, minimum)
    if offset is None:
        offset = previous
    handle.seek(max(0, size - len(marker)))
    tail = handle.read(min(size, len(marker)))
    with _MARKER_CACHE_LOCK:
        _MARKER_CACHE[key] = (version, offset, tail)
        _MARKER_CACHE.move_to_end(key)
        while len(_MARKER_CACHE) > _MARKER_CACHE_LIMIT:
            _MARKER_CACHE.popitem(last=False)
    return offset


def _search_last_marker(handle, size: int, marker: bytes, minimum: int = 0) -> int | None:
    position = size
    suffix = b""
    while position > minimum:
        start = max(minimum, position - LOG_MARKER_SEARCH_BYTES)
        handle.seek(start)
        block = handle.read(position - start)
        index = (block + suffix).rfind(marker)
        if 0 <= index < len(block):
            return start + index
        suffix = block[:max(len(marker) - 1, 0)]
        position = start
    return None


def _engine_log_path(base_directory: Path) -> Path:
    """The dated log file Initialize-VcfUpgradePrecheckLogging (Private/Logging.ps1) writes to - shared
    by Invoke-VcfUpgradePrecheck's own run and Invoke-VcfUpgradePrecheckValidateCredentials.ps1's credential
    checks, both of which call it. Tailed by /api/validate-credentials/log for the browser's
    Live Log panel."""
    return base_directory / "Logs" / f"VcfUpgradePrecheckEngine-{datetime.now().strftime('%Y-%m-%d')}.log"


def _run_start_marker(run_id: str) -> bytes:
    """The line Invoke-VcfUpgradePrecheck writes to the engine log when a run begins; the Live Log scopes
    itself to everything after it."""
    return f"===== Run {run_id} started".encode("utf-8")


def _find_run_engine_log(base_directory: Path, run_id: str) -> Path | None:
    """The engine log file that holds the given run's start marker. The engine process keeps
    writing to the file named for the day it started, so a run that crosses midnight is still in
    the previous day's file; both days are checked, newest first. None until the engine has
    logged the marker."""
    marker = _run_start_marker(run_id)
    today = datetime.now()
    for day in (today, today - timedelta(days=1)):
        candidate = base_directory / "Logs" / f"VcfUpgradePrecheckEngine-{day.strftime('%Y-%m-%d')}.log"
        if not candidate.is_file():
            continue
        with candidate.open("rb") as handle:
            if _last_marker_offset(handle, candidate.stat().st_size, marker) is not None:
                return candidate
    return None


def _list_log_files(base_directory: Path) -> list:
    """Every dated *.log file under Logs/ (VcfUpgradePrecheckServer and VcfUpgradePrecheckEngine logs, plus
    any older dated files from previous days) - the whole logs directory is bundled rather than just
    today's file."""
    logs_dir = base_directory / "Logs"
    if not logs_dir.is_dir():
        return []
    return sorted(logs_dir.glob("*.log"), key=lambda p: p.stat().st_mtime)


def _tail_log_file(log_path: Path, since: int, marker: bytes | None = None) -> dict:
    """Shared byte-offset tailing logic for both /api/run/log and /api/validate-credentials/log -
    previously duplicated verbatim (minus the marker step) between _tail_launcher_log and
    _tail_credential_log. Returns {"text": ..., "offset": ...} - callers pass the returned offset
    back as `since` on their next poll so only newly appended bytes are re-sent.

    `marker`, when given and `since<=0`, rewinds `start` to the last occurrence of that byte
    string in the file instead of the very beginning - used by _tail_launcher_log to scope a
    freshly opened live-log panel to the current run's own header line rather than the whole
    day's file. `_tail_credential_log` has no such marker (a credential check has no run id to
    anchor on); the browser primes that case itself by passing an out-of-range `since`, clamped
    to the file's current size below, so it starts from "now" instead.
    """
    if not log_path.is_file():
        return {"text": "", "offset": 0}

    size = log_path.stat().st_size
    start = min(max(since, 0), size)

    with log_path.open("rb") as handle:
        if marker is not None and since <= 0:
            marker_index = _last_marker_offset(handle, size, marker)
            if marker_index is not None:
                start = marker_index
        original_start = start
        if since <= 0:
            start = max(start, size - LOG_TAIL_MAX_BYTES)
        handle.seek(start)
        chunk = handle.read(LOG_TAIL_MAX_BYTES)
        if start > original_start and b"\n" in chunk:
            first_line_end = chunk.index(b"\n") + 1
            start += first_line_end
            chunk = chunk[first_line_end:]
        if start + len(chunk) < size and b"\n" in chunk:
            chunk = chunk[:chunk.rfind(b"\n") + 1]

    return {"text": chunk.decode("utf-8", errors="replace"), "offset": start + len(chunk)}


def _tail_credential_log(base_directory: Path, since: int) -> dict:
    """Tails today's engine log (_engine_log_path) from a byte offset - no marker-scoping like
    _tail_launcher_log, since a credential check has no run id to anchor on."""
    return _tail_log_file(_engine_log_path(base_directory), since)


def _credential_progress_path(base_directory: Path) -> Path:
    """The per-phase progress file Invoke-VcfUpgradePrecheckValidateCredentials.ps1 (Write-CredentialCheckProgress)
    overwrites as each phase completes, mirroring progress.json/Write-VcfUpgradePrecheckSubProgress for the main
    run. Polled by /api/validate-credentials/progress so the browser's phase checklist can flip icons
    mid-run instead of waiting for the whole subprocess to exit."""
    return base_directory / "validate-credentials-progress.json"


def _reset_credential_progress(base_directory: Path, attempt_id: str = "") -> None:
    """Clears the progress file before a new credential check subprocess is spawned, so a poll
    that lands before the subprocess reaches its own first Write-CredentialCheckProgress call
    reads an empty phase list instead of the previous run's stale "pass" entries."""
    progress_path = _credential_progress_path(base_directory)
    try:
        progress_path.write_text(json.dumps({"phases": [], "attemptId": attempt_id}), encoding="utf-8")
    except OSError:
        pass


def _read_credential_progress(base_directory: Path) -> dict:
    """Best-effort read of the credential-check progress file - absent or unparsable (e.g. read
    mid-write) just means no partial phases are known yet, not an error worth surfacing."""
    progress_path = _credential_progress_path(base_directory)
    if not progress_path.is_file():
        return {"phases": []}
    try:
        data = json.loads(progress_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"phases": []}
    phases = data.get("phases") if isinstance(data, dict) else None
    return {"phases": phases if isinstance(phases, list) else [], "attemptId": data.get("attemptId", "") if isinstance(data, dict) else ""}
