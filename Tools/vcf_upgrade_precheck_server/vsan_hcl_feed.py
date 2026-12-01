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
"""vSAN HCL feed freshness probe, download, side-load and replace for Start-VcfUpgradePrecheckServer.py.

Every network call here is opt-in: callers must check the VsanHclAutoCheckForUpdates setting
first. The downloaded or side-loaded feed is written to Config/VsanHcl/VsanHclFeed.json under
the base directory, which the PowerShell loader prefers over the shipped snapshot. Side-load
makes no network call and does not depend on that setting."""

import http.client
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

logger = logging.getLogger("VcfUpgradePrecheck-Server")

VSAN_HCL_FEED_URL = "https://vvs.broadcom.com/service/vsan/all.json"
VSAN_HCL_PROBE_BYTES = 512
VSAN_HCL_REQUEST_HEADERS = {"Accept": "application/json", "User-Agent": "VcfUpgradePrecheck"}
VSAN_HCL_REACHABILITY_TIMEOUT_SECONDS = 3
VSAN_HCL_PROBE_TIMEOUT_SECONDS = 10
VSAN_HCL_DOWNLOAD_TIMEOUT_SECONDS = 120
VSAN_HCL_REQUIRED_CATEGORIES = ("controller", "nic", "ssd", "hdd")
VSAN_HCL_FEED_MAX_BYTES = 64 * 1024 * 1024
VSAN_HCL_SIDE_LOAD_MAX_BYTES = VSAN_HCL_FEED_MAX_BYTES

_UPDATED_TIME_PATTERN = re.compile(rb'"jsonUpdatedTime"\s*:\s*"([^"]+)"')
_TOTAL_COUNT_PATTERN = re.compile(rb'"totalCount"\s*:\s*(\d+)')

_state_lock = threading.Lock()
_update_state = {
    "status": "notChecked",
    "remoteUpdatedTime": None,
    "localUpdatedTime": None,
    "localSource": None,
    "checkedAt": None,
    "detail": None,
}


def _vsan_hcl_user_feed_path(base_directory: Path) -> Path:
    return base_directory / "Config" / "VsanHcl" / "VsanHclFeed.json"


def _vsan_hcl_shipped_feed_path(module_directory: Path) -> Path:
    return module_directory / "Data" / "VsanHcl" / "VsanHclFeed.json"


def _parse_feed_prefix(prefix: bytes):
    """Return (jsonUpdatedTime, totalCount) read from the leading bytes of a feed, with None for
    any field the prefix does not contain."""
    updated_match = _UPDATED_TIME_PATTERN.search(prefix)
    count_match = _TOTAL_COUNT_PATTERN.search(prefix)
    return (
        updated_match.group(1).decode("utf-8", errors="replace") if updated_match else None,
        int(count_match.group(1)) if count_match else None,
    )


def _read_local_feed_updated_time(path: Path):
    try:
        with path.open("rb") as handle:
            return _parse_feed_prefix(handle.read(VSAN_HCL_PROBE_BYTES))[0]
    except OSError:
        return None


def _parse_feed_updated_time(value):
    """Best-effort parse of the feed's human-formatted jsonUpdatedTime (for example
    "September 29, 2026, 9:08 AM UTC"). Used only to choose between two local copies, never to
    decide whether to download; returns None when the value does not match."""
    if not value:
        return None
    try:
        return datetime.strptime(value.strip(), "%B %d, %Y, %I:%M %p UTC").replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _validate_feed_structure(feed):
    """Return None when the parsed feed has the structure the PowerShell loader requires,
    otherwise a short reason. Mirrors Test-VcfUpgradePrecheckVsanHclFeedStructure."""
    if not isinstance(feed, dict):
        return "the feed is not a JSON object"
    for name in ("jsonUpdatedTime", "totalCount", "data"):
        if name not in feed:
            return f'the feed is missing the top-level "{name}" property'
    data = feed["data"]
    if not isinstance(data, dict):
        return 'the feed "data" property is not an object'
    missing = [name for name in VSAN_HCL_REQUIRED_CATEGORIES if not isinstance(data.get(name), list)]
    if missing:
        return f"the feed is missing data categories: {', '.join(missing)}"
    actual_count = sum(len(value) for value in data.values() if isinstance(value, list))
    if feed["totalCount"] != actual_count:
        return f"totalCount {feed['totalCount']} does not match the {actual_count} entries present"
    return None


def _validate_feed_file_in_process(path: Path):
    try:
        with path.open("r", encoding="utf-8") as handle:
            feed = json.load(handle)
    except (OSError, ValueError) as exc:
        return f"the file could not be parsed: {exc}"
    return _validate_feed_structure(feed)


def _validate_feed_file(path: Path):
    options = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform == "win32" else {}
    try:
        result = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--validate-feed", str(path)],
            capture_output=True, text=True, timeout=VSAN_HCL_DOWNLOAD_TIMEOUT_SECONDS, **options,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"the file could not be parsed: {exc}"
    if result.returncode:
        return result.stdout.strip() or "the file could not be parsed by the validation process"
    return None


def _select_local_feed(base_directory: Path, module_directory: Path):
    """Return (path, source) of the feed the PowerShell loader will use: the downloaded copy
    unless the shipped snapshot is verifiably newer. Mirrors Get-VcfUpgradePrecheckVsanHclFeedPath."""
    user_path = _vsan_hcl_user_feed_path(base_directory)
    shipped_path = _vsan_hcl_shipped_feed_path(module_directory)
    if not user_path.is_file():
        return shipped_path, "shipped"
    user_time = _parse_feed_updated_time(_read_local_feed_updated_time(user_path))
    shipped_time = _parse_feed_updated_time(_read_local_feed_updated_time(shipped_path))
    if user_time is not None and shipped_time is not None and shipped_time > user_time:
        return shipped_path, "shipped"
    return user_path, "downloaded"


def _feed_host_reachable(url: str = VSAN_HCL_FEED_URL) -> bool:
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((parsed.hostname, port), timeout=VSAN_HCL_REACHABILITY_TIMEOUT_SECONDS):
            return True
    except OSError:
        return False


def _read_remote_feed_prefix(url: str):
    """Read the first VSAN_HCL_PROBE_BYTES of the feed without downloading the rest."""
    request = urllib.request.Request(url, headers=VSAN_HCL_REQUEST_HEADERS)
    with urllib.request.urlopen(request, timeout=VSAN_HCL_PROBE_TIMEOUT_SECONDS) as response:
        return response.read(VSAN_HCL_PROBE_BYTES)


def _set_update_state(**fields):
    with _state_lock:
        _update_state.update(fields)
        return dict(_update_state)


def _get_update_state(base_directory: Path = None, module_directory: Path = None):
    """Return the update state. With both directories, a state that has not recorded a local copy yet
    (no probe has run) reports the installed feed's date and source."""
    with _state_lock:
        state = {**_update_state, "feedUrl": VSAN_HCL_FEED_URL}
    if state["localUpdatedTime"] is None and base_directory is not None and module_directory is not None:
        local_path, state["localSource"] = _select_local_feed(base_directory, module_directory)
        state["localUpdatedTime"] = _read_local_feed_updated_time(local_path)
    return state


def _linux_distribution_ids():
    """Return the ID and ID_LIKE values from /etc/os-release, lower-cased, or an empty set."""
    try:
        text = Path("/etc/os-release").read_text(encoding="utf-8")
    except OSError:
        return set()
    ids = set()
    for line in text.splitlines():
        key, _, value = line.partition("=")
        if key in ("ID", "ID_LIKE"):
            ids.update(value.strip().strip('"').lower().split())
    return ids


def _linux_certificate_fix_instructions(restart: str):
    ids = _linux_distribution_ids()
    bundle = "export SSL_CERT_FILE=/path/to/ca-bundle.pem"
    if ids & {"debian", "ubuntu"}:
        install = (
            "Linux (Debian/Ubuntu): copy your organization's root certificate (PEM) to "
            "/usr/local/share/ca-certificates/ as a .crt file and run: sudo update-ca-certificates"
        )
    elif ids & {"rhel", "fedora", "centos", "rocky", "almalinux", "amzn"}:
        install = (
            "Linux (RHEL/Fedora): copy your organization's root certificate (PEM) to "
            "/etc/pki/ca-trust/source/anchors/ and run: sudo update-ca-trust"
        )
    elif ids & {"suse", "opensuse", "sles"}:
        install = (
            "Linux (SUSE): copy your organization's root certificate (PEM) to "
            "/etc/pki/trust/anchors/ and run: sudo update-ca-certificates"
        )
    else:
        return (
            "Linux: add your organization's root certificate to the system trust store using your "
            f"distribution's tooling, or run: {bundle}. Then {restart.replace('then ', '')}."
        )
    return f"{install}. {restart.replace('then ', '').capitalize()}; alternatively run: {bundle}."


def _certificate_fix_instructions():
    restart = "then restart the server"
    if sys.platform == "darwin":
        if "Python.framework" in sys.executable:
            version = f"{sys.version_info[0]}.{sys.version_info[1]}"
            return (
                f'macOS: run "/Applications/Python {version}/Install Certificates.command" in a terminal, {restart}. '
                "If the error persists, a TLS-inspecting proxy is re-signing traffic: set SSL_CERT_FILE to a CA bundle "
                "that includes your organization's root certificate."
            )
        return (
            "macOS: set SSL_CERT_FILE to a CA bundle that includes your organization's root certificate "
            f"(for example: export SSL_CERT_FILE=/path/to/ca-bundle.pem), {restart}."
        )
    if sys.platform.startswith("win"):
        return (
            "Windows: install your organization's root certificate in the Windows 'Trusted Root Certification "
            "Authorities' store, or in PowerShell run: $env:SSL_CERT_FILE = 'C:\\path\\to\\ca-bundle.pem' "
            f"before starting the server. Then {restart.replace('then ', '')}."
        )
    return _linux_certificate_fix_instructions(restart)


def _describe_feed_failure(exc: Exception):
    """Return a user-facing reason for a failed feed request. The full exception goes to the log."""
    reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
    if isinstance(reason, ssl.SSLCertVerificationError):
        return (
            f"The TLS certificate of the feed could not be verified by the Python running this server ({sys.executable}). "
            f"A TLS-inspecting proxy or a Python install without root certificates causes this. {_certificate_fix_instructions()}"
        )
    if isinstance(exc, urllib.error.HTTPError):
        return f"The feed server rejected the request (HTTP {exc.code})."
    if isinstance(reason, (TimeoutError, socket.timeout)):
        return "The feed server did not respond in time."
    return "The feed returned an unexpected response." if isinstance(exc, ValueError) else "The feed could not be read."


def _check_vsan_hcl_feed_for_update(base_directory: Path, module_directory: Path, url: str = VSAN_HCL_FEED_URL):
    """Probe the feed and record whether it is newer than the local copy.

    Status is one of unreachable, unknown, upToDate or updateAvailable. A feed prefix with no
    jsonUpdatedTime is "unknown", never "upToDate". A local copy with no recorded time counts as
    different from any remote time and reports updateAvailable."""
    local_path, local_source = _select_local_feed(base_directory, module_directory)
    local_updated_time = _read_local_feed_updated_time(local_path)
    checked_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    common = {"localUpdatedTime": local_updated_time, "localSource": local_source, "checkedAt": checked_at}
    host = urlparse(url).hostname

    if not _feed_host_reachable(url):
        logger.info("vSAN HCL update check skipped: %s is not reachable.", host)
        return _set_update_state(
            status="unreachable", remoteUpdatedTime=None,
            detail=f"Could not reach the vSAN HCL update source ({host}).", **common,
        )

    try:
        remote_updated_time, _ = _parse_feed_prefix(_read_remote_feed_prefix(url))
    except (OSError, ValueError, http.client.HTTPException) as exc:
        logger.warning("vSAN HCL update check failed: %s", exc)
        return _set_update_state(
            status="unreachable", remoteUpdatedTime=None,
            detail=f"Could not check the vSAN HCL update source ({host}). {_describe_feed_failure(exc)}", **common,
        )

    if remote_updated_time is None:
        logger.warning("vSAN HCL update check: no jsonUpdatedTime in the first %d bytes of the feed.", VSAN_HCL_PROBE_BYTES)
        return _set_update_state(
            status="unknown", remoteUpdatedTime=None,
            detail="The feed did not report an update time.", **common,
        )

    if remote_updated_time == local_updated_time:
        logger.info("vSAN HCL feed is up to date (%s).", remote_updated_time)
        return _set_update_state(status="upToDate", remoteUpdatedTime=remote_updated_time, detail=None, **common)

    logger.info("vSAN HCL update available: feed %s, local %s (%s).", remote_updated_time, local_updated_time, local_source)
    return _set_update_state(status="updateAvailable", remoteUpdatedTime=remote_updated_time, detail=None, **common)


def _download_vsan_hcl_feed(base_directory: Path, module_directory: Path, url: str = VSAN_HCL_FEED_URL):
    """Download the feed, validate it, and replace the downloaded copy. Returns (ok, message).

    A file that fails validation never replaces the existing copy."""
    destination = _vsan_hcl_user_feed_path(base_directory)
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary_name = tempfile.mkstemp(suffix=".json", prefix="VsanHclFeed-", dir=destination.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(handle, "wb") as output:
            request = urllib.request.Request(url, headers=VSAN_HCL_REQUEST_HEADERS)
            with urllib.request.urlopen(request, timeout=VSAN_HCL_DOWNLOAD_TIMEOUT_SECONDS) as response:
                downloaded_bytes = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    downloaded_bytes += len(chunk)
                    if downloaded_bytes > VSAN_HCL_FEED_MAX_BYTES:
                        return False, "The vSAN HCL feed exceeds the 64 MB limit; the existing data was not changed."
                    output.write(chunk)
        problem = _validate_feed_file(temporary_path)
        if problem is not None:
            logger.warning("Downloaded vSAN HCL feed rejected: %s", problem)
            return False, f"The downloaded feed failed validation ({problem}); the existing data was not changed."
        os.replace(temporary_path, destination)
    except (OSError, http.client.HTTPException) as exc:
        logger.warning("vSAN HCL feed download failed: %s", exc)
        return False, f"The vSAN HCL feed could not be downloaded. {_describe_feed_failure(exc)} The existing data was not changed."
    finally:
        temporary_path.unlink(missing_ok=True)

    updated_time = _read_local_feed_updated_time(destination)
    logger.info("vSAN HCL feed updated to %s (%s).", updated_time, destination)
    _set_update_state(
        status="upToDate", remoteUpdatedTime=updated_time, localUpdatedTime=updated_time,
        localSource="downloaded", detail=None,
    )
    return True, f"vSAN HCL data updated to the feed dated {updated_time}."


def _store_side_loaded_vsan_hcl_feed(base_directory: Path, module_directory: Path, source, content_length: int):
    """Copy content_length bytes from the file-like source into a temporary file, validate it and
    replace the downloaded copy. Returns (ok, message).

    A file that fails validation, or whose jsonUpdatedTime is verifiably older than the shipped
    snapshot (which the loader would prefer anyway), never replaces the existing copy."""
    if content_length > VSAN_HCL_SIDE_LOAD_MAX_BYTES:
        return False, "The file exceeds the 64 MB limit; the existing data was not changed."
    destination = _vsan_hcl_user_feed_path(base_directory)
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary_name = tempfile.mkstemp(suffix=".json", prefix="VsanHclFeed-", dir=destination.parent)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(handle, "wb") as output:
            remaining = content_length
            while remaining > 0:
                chunk = source.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                output.write(chunk)
                remaining -= len(chunk)
        if remaining > 0:
            return False, "The upload was incomplete; the existing data was not changed."
        problem = _validate_feed_file(temporary_path)
        if problem is not None:
            logger.warning("Side-loaded vSAN HCL feed rejected: %s", problem)
            return False, f"The file failed validation ({problem}); the existing data was not changed."
        updated_time = _read_local_feed_updated_time(temporary_path)
        uploaded = _parse_feed_updated_time(updated_time)
        shipped_time = _read_local_feed_updated_time(_vsan_hcl_shipped_feed_path(module_directory))
        shipped = _parse_feed_updated_time(shipped_time)
        if uploaded is not None and shipped is not None and uploaded < shipped:
            logger.warning("Side-loaded vSAN HCL feed (%s) is older than the shipped data (%s); ignored.", updated_time, shipped_time)
            return False, (
                f"The file is dated {updated_time}, older than the data shipped with this install "
                f"({shipped_time}); the newer shipped data was kept."
            )
        os.replace(temporary_path, destination)
    except OSError as exc:
        logger.warning("vSAN HCL side-load failed: %s", exc)
        return False, "The file could not be saved; the existing data was not changed."
    finally:
        temporary_path.unlink(missing_ok=True)

    logger.info("vSAN HCL feed side-loaded: %s (%s).", updated_time, destination)
    fields = {"localUpdatedTime": updated_time, "localSource": "downloaded"}
    if _get_update_state()["remoteUpdatedTime"] == updated_time:
        fields["status"] = "upToDate"
    _set_update_state(**fields)
    return True, f"vSAN HCL data loaded from the file dated {updated_time}."


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--validate-feed":
        sys.exit(2)
    validation_problem = _validate_feed_file_in_process(Path(sys.argv[2]))
    if validation_problem:
        print(validation_problem)
        sys.exit(1)
