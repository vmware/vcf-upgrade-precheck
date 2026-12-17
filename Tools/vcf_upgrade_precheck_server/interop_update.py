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
"""Interop data bundle update client for Start-VcfUpgradePrecheckServer.py.

A bundle is one zip (manifest.json plus datasets/<Name>/<File>.json) published per channel behind a
stable latest.json. The installed bundle lives in Config/InteropData/current with the one previous
bundle in Config/InteropData/previous, which the PowerShell loader prefers over the shipped data.
Probe, download and revoke handling make network calls and are opt-in: callers must check the
VsanHclAutoCheckForUpdates setting first. Side-load makes no network call and does not depend on it.
The client validates the archive and applies its local data contract to recognized files."""

import hashlib
import http.client
import io
import json
import logging
import os
import re
import shutil
import threading
import urllib.error
import urllib.request
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, urlunparse

from vcf_upgrade_precheck_server.interop_contract import bundle_content_problems, load_interop_contract
from vcf_upgrade_precheck_server.workspace_lock import exclusive_file_lock

logger = logging.getLogger("VcfUpgradePrecheck-Server")

INTEROP_DEFAULT_BASE_URL = "https://raw.githubusercontent.com/vmware/vcf-upgrade-precheck/main/updates/interop/"
INTEROP_UPDATES_PAGE_URL = "https://github.com/vmware/vcf-upgrade-precheck/tree/main/updates/interop"
INTEROP_BASE_URL_ENV = "VCF_UPGRADE_PRECHECK_UPDATE_BASE_URL"
INTEROP_TOKEN_ENV = "VCF_UPGRADE_PRECHECK_UPDATE_TOKEN"
INTEROP_SUPPORTED_SCHEMA = 1
INTEROP_MAX_ENTRIES = 200
INTEROP_MAX_ENTRY_BYTES = 32 * 1024 * 1024
INTEROP_MAX_ZIP_BYTES = 64 * 1024 * 1024
INTEROP_MAX_MANIFEST_BYTES = 1024 * 1024
INTEROP_MAX_LATEST_BYTES = 1024 * 1024
INTEROP_PROBE_TIMEOUT_SECONDS = 10
INTEROP_DOWNLOAD_TIMEOUT_SECONDS = 120
INTEROP_CHUNK_BYTES = 1024 * 1024

_ENTRY_NAME_PATTERN = re.compile(r"^(manifest\.json|datasets/[A-Za-z0-9_-]+/[A-Za-z0-9_-][A-Za-z0-9_.-]*\.json)$")
_BUNDLE_VERSION_PATTERN = re.compile(r"^\d{4}\.\d{2}\.\d{2}-\d{6}$")
_SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")

_state_lock = threading.Lock()
_bundle_lock = threading.RLock()
_update_state = {
    "stateRevision": 0,
    "installedRevision": uuid.uuid4().hex,
    "status": "notChecked",
    "remoteVersion": None,
    "channelPublishedAt": None,
    "installedVersion": None,
    "checkedAt": None,
    "detail": None,
    "customSource": False,
    "customSourceUrl": None,
    "customSourceOrigin": None,
}


class BundleError(Exception):
    """A bundle, channel document or download that must not be installed."""


class BundleChangedError(BundleError):
    """The current bundle changed before a requested revert could run."""


class _SameHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuses redirects to another origin so a bearer token never leaves the configured host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if _origin(newurl) != _origin(req.full_url):
            raise BundleError("The update server redirected to a different host.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _origin(url: str):
    parsed = urlparse(url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    return (parsed.scheme, (parsed.hostname or "").lower(), port)


def _interop_root(base_directory: Path) -> Path:
    return base_directory / "Config" / "InteropData"


def _set_update_state(**fields):
    with _state_lock:
        _update_state.update(fields)
        _update_state["stateRevision"] += 1
        return dict(_update_state)


def get_interop_update_state():
    with _state_lock:
        return dict(_update_state)

def interop_read_transaction():
    """Keep the installed paths stable for a server-side snapshot read."""
    return _bundle_lock


def interop_status_snapshot(base_directory: Path) -> dict:
    with _bundle_lock:
        return {**get_interop_update_state(), "installedVersion": installed_version(base_directory)}


def _version_tuple(version: str):
    try:
        return tuple(int(part) for part in str(version).split("."))
    except ValueError:
        return None


def resolve_base_url(environment=None, setting_value=None):
    """Return (base_url, is_override). The environment variable wins over the hidden setting; an
    override must be https, or http to localhost, and raises BundleError otherwise."""
    environment = os.environ if environment is None else environment
    override = (environment.get(INTEROP_BASE_URL_ENV) or setting_value or "").strip()
    if not override:
        return INTEROP_DEFAULT_BASE_URL, False
    parsed = urlparse(override)
    secure = parsed.scheme == "https" or (parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1"))
    if not secure or not parsed.hostname:
        raise BundleError("The update source must be an https URL, or an http URL on localhost.")
    path = parsed.path if parsed.path.endswith("/") else parsed.path + "/"
    return urlunparse(parsed._replace(path=path)), True


def describe_override(base_url: str, environment=None):
    """Return (display_url, origin) for an active override: the URL without embedded credentials and the
    place it was configured, either the environment variable or the hidden setting."""
    environment = os.environ if environment is None else environment
    parsed = urlparse(base_url)
    host = parsed.hostname or ""
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port:
        netloc += f":{parsed.port}"
    display = urlunparse(parsed._replace(netloc=netloc))
    origin = "environment" if (environment.get(INTEROP_BASE_URL_ENV) or "").strip() else "settings"
    return display, origin


def updates_page_url(environment=None, setting_value=None):
    """Return the browsable page listing interop bundles, or None when an override source is configured
    (an override host can be internal, so it is never shown)."""
    environment = os.environ if environment is None else environment
    override = (environment.get(INTEROP_BASE_URL_ENV) or setting_value or "").strip()
    return None if override else INTEROP_UPDATES_PAGE_URL


def _channel_url(base_url: str, relative: str) -> str:
    """Join a channel-relative path onto the base URL, keeping any query string (for example the
    ?ref= of a GitHub Enterprise contents API base). An absolute URL is returned unchanged."""
    if urlparse(relative).netloc:
        return relative
    if ".." in relative.split("/"):
        raise BundleError("The channel path must not contain '..'.")
    parsed = urlparse(base_url)
    return urlunparse(parsed._replace(path=parsed.path + relative.lstrip("/")))


def _is_github_contents_api(url: str) -> bool:
    path = urlparse(url).path
    return "/api/v3/repos/" in path and "/contents/" in path


def _open_url(url: str, token, timeout: int, extra_headers=None):
    accept = "application/vnd.github.raw" if _is_github_contents_api(url) else "*/*"
    headers = {"User-Agent": "VcfUpgradePrecheck", "Accept": accept, **(extra_headers or {})}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    opener = urllib.request.build_opener(_SameHostRedirectHandler)
    return opener.open(urllib.request.Request(url, headers=headers), timeout=timeout)


def _read_capped(response, limit: int) -> bytes:
    buffer = io.BytesIO()
    while True:
        chunk = response.read(INTEROP_CHUNK_BYTES)
        if not chunk:
            return buffer.getvalue()
        buffer.write(chunk)
        if buffer.tell() > limit:
            raise BundleError("The update server sent more data than the allowed limit.")


def parse_latest(document):
    """Validate a parsed latest.json and return it, or raise BundleError."""
    if not isinstance(document, dict) or document.get("schemaVersion") != INTEROP_SUPPORTED_SCHEMA:
        raise BundleError("The update channel uses an unsupported schema.")
    bundle = document.get("bundle")
    revoked = document.get("revoked", [])
    if not isinstance(revoked, list) or not all(isinstance(r, dict) and isinstance(r.get("version"), str) for r in revoked):
        raise BundleError("The update channel revocation list is malformed.")
    if bundle is None:
        return document
    if not isinstance(bundle, dict):
        raise BundleError("The update channel bundle entry is malformed.")
    if not _BUNDLE_VERSION_PATTERN.match(str(bundle.get("version", ""))):
        raise BundleError("The update channel bundle version is malformed.")
    if not _SHA256_PATTERN.match(str(bundle.get("sha256", ""))):
        raise BundleError("The update channel bundle hash is malformed.")
    size = bundle.get("sizeBytes")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= INTEROP_MAX_ZIP_BYTES:
        raise BundleError("The update channel bundle size is missing or over the limit.")
    if not isinstance(bundle.get("zipUrl"), str) or _version_tuple(bundle.get("minAppVersion", "")) is None:
        raise BundleError("The update channel bundle entry is incomplete.")
    return document


def _fetch_latest(base_url: str, token, etag):
    """Return (document, etag). A 304 response returns (None, etag)."""
    conditional = {"If-None-Match": etag} if etag else None
    try:
        with _open_url(_channel_url(base_url, "latest.json"), token, INTEROP_PROBE_TIMEOUT_SECONDS, conditional) as response:
            body = _read_capped(response, INTEROP_MAX_LATEST_BYTES)
            new_etag = response.headers.get("ETag")
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return None, etag
        raise
    try:
        return parse_latest(json.loads(body.decode("utf-8"))), new_etag
    except ValueError as exc:
        raise BundleError("The update channel document is not valid JSON.") from exc


def _read_json_file(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def _read_bounded(archive: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    if info.file_size > limit:
        raise BundleError(f"Entry '{info.filename}' exceeds the size limit.")
    with archive.open(info) as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise BundleError(f"Entry '{info.filename}' exceeds the size limit.")
    return data


def _check_entry_names(infos):
    if len(infos) > INTEROP_MAX_ENTRIES:
        raise BundleError(f"Bundle has more than {INTEROP_MAX_ENTRIES} entries.")
    seen = set()
    for info in infos:
        name = info.filename
        if not _ENTRY_NAME_PATTERN.match(name) or ".." in name:
            raise BundleError(f"Archive entry '{name}' is not an allowed bundle path.")
        if name.lower() in seen:
            raise BundleError(f"Archive contains duplicate entry '{name}'.")
        seen.add(name.lower())


def _check_manifest_fields(manifest):
    if not isinstance(manifest, dict) or not _BUNDLE_VERSION_PATTERN.match(str(manifest.get("version", ""))):
        raise BundleError("Manifest version is not in yyyy.MM.dd-HHmmss form.")
    schema = manifest.get("schemaVersion")
    if not isinstance(schema, int) or isinstance(schema, bool):
        raise BundleError("Manifest schemaVersion must be an integer.")
    if _version_tuple(manifest.get("minAppVersion", "")) is None:
        raise BundleError("Manifest minAppVersion is not a valid version.")
    files = manifest.get("files")
    if not isinstance(files, list) or not files or not all(isinstance(f, dict) for f in files):
        raise BundleError("Manifest lists no files.")
    seen_paths = set()
    for entry in files:
        path = entry.get("path")
        if not isinstance(path, str) or not path.strip() or path in seen_paths:
            raise BundleError("Manifest contains a missing or duplicate dataset path.")
        seen_paths.add(path)


def _load_verified_files(read_entry, manifest, listed_names):
    """Return {path: bytes} after checking every listed file's size, SHA-256 and UTF-8 JSON, and that
    no data file is unlisted. read_entry(path) returns bytes or None when the file is absent."""
    contents = {}
    for file in manifest["files"]:
        path = str(file.get("path", ""))
        data = read_entry(path)
        if data is None:
            raise BundleError(f"Manifest file '{path}' is missing from the archive.")
        if hashlib.sha256(data).hexdigest() != file.get("sha256") or len(data) != file.get("size"):
            raise BundleError(f"Manifest hash or size mismatch for '{path}'.")
        try:
            json.loads(data.decode("utf-8"))
        except ValueError as exc:
            raise BundleError(f"File '{path}' is not valid UTF-8 JSON.") from exc
        contents[path] = data
    unlisted = sorted(name for name in listed_names if name != "manifest.json" and name not in contents)
    if unlisted:
        raise BundleError(f"Archive contains files the manifest does not list: {', '.join(unlisted)}.")
    return contents


def _interop_contract():
    contract = load_interop_contract()
    if contract is None:
        raise BundleError("The interop data contract is not available, so the bundle cannot be checked.")
    return contract


def _check_contract(contents):
    problems = bundle_content_problems(contents, _interop_contract(), allow_unknown_files=True)
    if problems:
        shown = "; ".join(problems[:3])
        extra = f" (and {len(problems) - 3} more)" if len(problems) > 3 else ""
        raise BundleError(f"The bundle data is not well formed: {shown}{extra}")


def validate_bundle_zip(zip_path: Path, expected_sha256=None):
    """Validate a bundle zip and return (manifest, {path: bytes}). Raises BundleError on any problem."""
    try:
        if zip_path.stat().st_size > INTEROP_MAX_ZIP_BYTES:
            raise BundleError("Bundle exceeds the 64 MB limit.")
        zip_bytes = zip_path.read_bytes()
    except OSError as exc:
        raise BundleError("The bundle could not be read.") from exc
    if expected_sha256 and hashlib.sha256(zip_bytes).hexdigest() != expected_sha256.strip().lower():
        raise BundleError("Bundle SHA-256 does not match the expected value.")
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
            infos = archive.infolist()
            _check_entry_names(infos)
            by_name = {info.filename: info for info in infos}
            if "manifest.json" not in by_name:
                raise BundleError("Bundle has no manifest.json.")
            try:
                manifest = json.loads(_read_bounded(archive, by_name["manifest.json"], INTEROP_MAX_MANIFEST_BYTES).decode("utf-8"))
            except ValueError as exc:
                raise BundleError("Bundle manifest.json is not valid JSON.") from exc
            _check_manifest_fields(manifest)

            def read_entry(path):
                return _read_bounded(archive, by_name[path], INTEROP_MAX_ENTRY_BYTES) if path in by_name else None

            contents = _load_verified_files(read_entry, manifest, by_name.keys())
            _check_contract(contents)
            return manifest, contents
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise BundleError("The file is not a valid zip archive.") from exc


def validate_installed_directory(directory: Path):
    """Return the manifest of an installed bundle directory, re-verifying every file, or raise BundleError."""
    manifest = _read_json_file(directory / "manifest.json")
    _check_manifest_fields(manifest)

    def read_entry(path):
        if not _ENTRY_NAME_PATTERN.match(path) or ".." in path:
            raise BundleError(f"Manifest path '{path}' is not an allowed bundle path.")
        try:
            return (directory / path).read_bytes()
        except OSError:
            return None

    present = {
        path.relative_to(directory).as_posix() for path in directory.rglob("*") if path.is_file()
    }
    _check_contract(_load_verified_files(read_entry, manifest, present))
    return manifest


def installed_version(base_directory: Path):
    """Version of the bundle in Config/InteropData/current, or None when absent or unreadable."""
    with _bundle_lock:
        manifest = _read_json_file(_interop_root(base_directory) / "current" / "manifest.json")
    version = manifest.get("version") if isinstance(manifest, dict) else None
    return version if isinstance(version, str) and _BUNDLE_VERSION_PATTERN.match(version) else None


def resolve_interop_data_file(base_directory: Path, dataset: str, file_name: str, shipped_path: Path, app_version: str, shipped_version=None) -> Path:
    """Path of one dataset file to read: the installed copy when the installed bundle is supported, newer
    than the shipped data and the file matches its manifest size and SHA-256, otherwise shipped_path.
    Mirrors Resolve-VcfUpgradePrecheckInteropDataPath on the PowerShell side and never raises."""
    entry_name = f"datasets/{dataset}/{file_name}"
    if not _ENTRY_NAME_PATTERN.match(entry_name) or ".." in entry_name:
        return shipped_path
    current = _interop_root(base_directory) / "current"
    try:
        manifest = _read_json_file(current / "manifest.json")
        _check_manifest_fields(manifest)
        _check_installable(manifest, app_version, None, shipped_version)
        if file_name not in _interop_contract()["datasets"].get(dataset, {}):
            return shipped_path
        entry = next((f for f in manifest["files"] if f.get("path") == entry_name), None)
        if entry is None:
            return shipped_path
        data = (current / entry_name).read_bytes()
        if hashlib.sha256(data).hexdigest() != entry.get("sha256") or len(data) != entry.get("size"):
            logger.warning("Ignoring downloaded interop data file %s: it does not match its manifest.", entry_name)
            return shipped_path
        return current / entry_name
    except (BundleError, OSError, KeyError, TypeError, ValueError):
        return shipped_path


def _rejected_versions(base_directory: Path):
    state = _read_json_file(_interop_root(base_directory) / "state.json")
    return set(state.get("rejectedVersions", [])) if isinstance(state, dict) else set()


def _reject_version(base_directory: Path, version):
    if not version:
        return
    root = _interop_root(base_directory)
    root.mkdir(parents=True, exist_ok=True)
    rejected = sorted(_rejected_versions(base_directory) | {version})
    temporary = root / f"state.{uuid.uuid4().hex}.tmp"
    temporary.write_text(json.dumps({"rejectedVersions": rejected}), encoding="utf-8")
    os.replace(temporary, root / "state.json")


def _clear_rejection(base_directory: Path, version):
    rejected = _rejected_versions(base_directory) - {version}
    root = _interop_root(base_directory)
    temporary = root / f"state.{uuid.uuid4().hex}.tmp"
    temporary.write_text(json.dumps({"rejectedVersions": sorted(rejected)}), encoding="utf-8")
    os.replace(temporary, root / "state.json")


def _check_installable(manifest, app_version, installed, shipped):
    if manifest["schemaVersion"] != INTEROP_SUPPORTED_SCHEMA:
        raise BundleError("The bundle uses an unsupported schema.")
    required, running = _version_tuple(manifest["minAppVersion"]), _version_tuple(app_version)
    if running is None or required > running:
        raise BundleError(f"The bundle requires VCF Upgrade PreCheck {manifest['minAppVersion']} or later.")
    for label, existing in (("installed", installed), ("shipped", shipped)):
        if existing and manifest["version"] <= existing:
            raise BundleError(f"The bundle is not newer than the {label} data ({existing}).")


def _write_bundle_directory(directory: Path, manifest, contents):
    directory.mkdir(parents=True)
    (directory / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    for path, data in contents.items():
        target = directory / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def _swap_in(root: Path, staging: Path):
    current, previous = root / "current", root / "previous"
    saved_previous = root / f"previous-{uuid.uuid4().hex}"
    had_current = current.exists()
    if previous.exists():
        os.replace(previous, saved_previous)
    try:
        if had_current:
            os.replace(current, previous)
        try:
            os.replace(staging, current)
        except OSError:
            if had_current:
                os.replace(previous, current)
            raise
    except OSError:
        if saved_previous.exists() and not previous.exists():
            os.replace(saved_previous, previous)
        raise
    shutil.rmtree(saved_previous, ignore_errors=True)


def install_bundle_zip(base_directory: Path, zip_path: Path, app_version: str, shipped_version=None, expected_sha256=None, rejected_check=True):
    """Validate a bundle zip and atomically make it the current bundle, keeping the old one as
    previous. Returns the installed version; raises BundleError and leaves existing data untouched
    on any failure."""
    manifest, contents = validate_bundle_zip(zip_path, expected_sha256)
    root = _interop_root(base_directory)
    root.mkdir(parents=True, exist_ok=True)
    staging = root / f"staging-{uuid.uuid4().hex}"
    try:
        _write_bundle_directory(staging, manifest, contents)
        validate_installed_directory(staging)
        with _bundle_lock, exclusive_file_lock(root / "current.lock", timeout=15):
            if rejected_check and manifest["version"] in _rejected_versions(base_directory):
                raise BundleError("This bundle version was reverted or revoked and will not be installed again.")
            _check_installable(manifest, app_version, installed_version(base_directory), shipped_version)
            _swap_in(root, staging)
            _set_update_state(installedVersion=manifest["version"], installedRevision=uuid.uuid4().hex)
    except OSError as exc:
        raise BundleError("The bundle could not be saved; the existing data was not changed.") from exc
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return manifest["version"]


def _remove_current(root: Path):
    current = root / "current"
    if current.exists():
        trash = root / f"removed-{uuid.uuid4().hex}"
        os.replace(current, trash)
        shutil.rmtree(trash, ignore_errors=True)


def revert_to_previous(
    base_directory: Path, revoked_versions=(), *, expected_version: str | None = None, expected_revision: str | None = None
):
    """Make previous the current bundle and block the version that was replaced from reinstalling.
    Falls back to the shipped data when previous is absent, invalid or revoked. Returns the
    version now in use, or None for shipped data."""
    with _bundle_lock, exclusive_file_lock(_interop_root(base_directory) / "current.lock", timeout=15):
        installed = installed_version(base_directory)
        state = get_interop_update_state()
        if (expected_version is not None and installed != expected_version) or (
            expected_revision is not None and state.get("installedRevision") != expected_revision
        ):
            raise BundleChangedError("The installed interoperability data changed. Review the current version before reverting.")
        restored = _revert_locked(base_directory, revoked_versions)
        fields = {"installedVersion": restored, "installedRevision": uuid.uuid4().hex}
        if installed and state["remoteVersion"] == installed:
            fields.update(status="reverted", detail=None)
        _set_update_state(**fields)
        return restored


def _revert_locked(base_directory: Path, revoked_versions):
    root = _interop_root(base_directory)
    _reject_version(base_directory, installed_version(base_directory))
    _remove_current(root)
    previous = root / "previous"
    if not previous.exists():
        return None
    try:
        manifest = validate_installed_directory(previous)
        if manifest["version"] in set(revoked_versions):
            raise BundleError("The previous bundle was revoked.")
        os.replace(previous, root / "current")
        return manifest["version"]
    except (BundleError, OSError) as exc:
        logger.warning("Previous interop bundle not usable: %s", exc)
        shutil.rmtree(previous, ignore_errors=True)
        return None


def repair_installed_bundle(base_directory: Path, revoked_versions=()):
    """Auto-rollback: when current fails validation or is revoked, revert to previous, then to the
    shipped data. Returns True when a rollback happened."""
    root = _interop_root(base_directory)
    if not root.is_dir():
        return False
    with _bundle_lock, exclusive_file_lock(root / "current.lock", timeout=15):
        repaired = _repair_locked(base_directory, revoked_versions)
        if repaired:
            _set_update_state(installedVersion=installed_version(base_directory), installedRevision=uuid.uuid4().hex)
        return repaired


def _repair_locked(base_directory: Path, revoked_versions):
    current = _interop_root(base_directory) / "current"
    if not current.exists():
        return False
    try:
        manifest = validate_installed_directory(current)
        problem = "revoked" if manifest["version"] in set(revoked_versions) else None
    except (BundleError, OSError) as exc:
        problem = str(exc)
    if problem is None:
        return False
    logger.warning("Installed interop bundle rolled back: %s", problem)
    _revert_locked(base_directory, revoked_versions)
    return True


def _download_bundle(url: str, token, destination: Path, expected_size: int):
    try:
        with _open_url(url, token, INTEROP_DOWNLOAD_TIMEOUT_SECONDS) as response, destination.open("wb") as output:
            total = 0
            while True:
                chunk = response.read(INTEROP_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > min(expected_size, INTEROP_MAX_ZIP_BYTES):
                    raise BundleError("The bundle is larger than the channel declared.")
                output.write(chunk)
    except (urllib.error.URLError, OSError, http.client.HTTPException) as exc:
        raise BundleError("The bundle could not be downloaded.") from exc
    if total != expected_size:
        raise BundleError("The bundle download was incomplete.")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def check_and_update_interop_data(base_directory: Path, app_version: str, shipped_version=None, apply=True,
                                  environment=None, setting_value=None, etag=None):
    """Probe the channel, apply revocations and, when apply is true, install a newer bundle.

    Status is one of unreachable, upToDate, updateAvailable, reverted, updated or error. A version the user
    reverted is reported as reverted and is reinstalled only when apply is true. Returns the state
    dict plus an "etag" key for the next conditional probe."""
    try:
        base_url, custom = resolve_base_url(environment, setting_value)
    except BundleError as exc:
        return _set_update_state(status="error", channelPublishedAt=None, detail=str(exc), checkedAt=_now())
    token = (environment if environment is not None else os.environ).get(INTEROP_TOKEN_ENV) if custom else None
    source_url, source_origin = describe_override(base_url, environment) if custom else (None, None)
    common = {"checkedAt": _now(), "customSource": custom, "customSourceUrl": source_url,
              "customSourceOrigin": source_origin}
    try:
        latest, new_etag = _fetch_latest(base_url, token, etag)
    except BundleError as exc:
        logger.warning("Interop update probe failed: %s", exc)
        return _set_update_state(status="error", remoteVersion=None, channelPublishedAt=None, detail=str(exc), **common)
    except (OSError, http.client.HTTPException) as exc:
        logger.warning("Interop update probe failed: %s", exc)
        host = urlparse(base_url).hostname
        detail = f"Could not check the interoperability update source ({host})."
        if isinstance(exc, urllib.error.HTTPError):
            detail += f" The server rejected the request (HTTP {exc.code})."
        return _set_update_state(status="unreachable", remoteVersion=None, channelPublishedAt=None, detail=detail, **common)
    if latest is None:
        return {**_set_update_state(status="upToDate", detail=None, **common), "etag": new_etag}
    revoked = [r["version"] for r in latest.get("revoked", [])]
    repair_installed_bundle(base_directory, revoked)
    installed = installed_version(base_directory)
    state = _install_if_newer(base_directory, base_url, token, latest, revoked, installed, shipped_version, app_version, apply)
    published_at = latest.get("publishedAt")
    with _bundle_lock:
        current = installed_version(base_directory)
        remote = state.get("remoteVersion")
        if remote and current != installed and state["status"] != "error":
            if remote <= max(filter(None, (current, shipped_version, "")), default=""):
                state["status"] = "updated" if current == remote and state["status"] == "updated" else "upToDate"
            else:
                state["status"] = "reverted" if remote in _rejected_versions(base_directory) else "updateAvailable"
        return {
            **_set_update_state(installedVersion=current, channelPublishedAt=published_at if isinstance(published_at, str) else None,
                                **common, **state),
            "etag": new_etag,
        }


def _install_if_newer(base_directory, base_url, token, latest, revoked, installed, shipped_version, app_version, apply):
    bundle = latest.get("bundle")
    if bundle is None or bundle["version"] in revoked:
        return {"status": "upToDate", "remoteVersion": None, "detail": None}
    remote = bundle["version"]
    if remote <= max(filter(None, (installed, shipped_version, "")), default=""):
        return {"status": "upToDate", "remoteVersion": remote, "detail": None}
    was_reverted = remote in _rejected_versions(base_directory)
    if not apply:
        return {"status": "reverted" if was_reverted else "updateAvailable", "remoteVersion": remote, "detail": None}
    try:
        zip_url = _channel_url(base_url, bundle["zipUrl"])
        if _origin(zip_url) != _origin(base_url):
            raise BundleError("The bundle is hosted on a different host than the channel.")
        staging_zip = _interop_root(base_directory) / f"download-{uuid.uuid4().hex}.zip"
        staging_zip.parent.mkdir(parents=True, exist_ok=True)
        try:
            _download_bundle(zip_url, token, staging_zip, bundle["sizeBytes"])
            with _bundle_lock:
                install_bundle_zip(base_directory, staging_zip, app_version, shipped_version, bundle["sha256"],
                                   rejected_check=not was_reverted)
                if was_reverted:
                    _clear_rejection(base_directory, remote)
        finally:
            staging_zip.unlink(missing_ok=True)
    except BundleError as exc:
        logger.warning("Interop bundle %s not installed: %s", remote, exc)
        return {"status": "error", "remoteVersion": remote, "detail": f"The update was not installed: {exc}"}
    return {"status": "updated", "remoteVersion": remote, "detail": None}


def side_load_interop_bundle(
    base_directory: Path, source, content_length: int, app_version: str, shipped_version=None, *, expected_sha256=""
):
    """Install a bundle zip read from a file-like source. No network call. Returns (ok, message)."""
    if content_length > INTEROP_MAX_ZIP_BYTES:
        return False, "The file exceeds the 64 MB limit; the existing data was not changed."
    expected_sha256 = expected_sha256.strip().lower()
    if not _SHA256_PATTERN.fullmatch(expected_sha256):
        return False, "Enter the published 64-character SHA-256 checksum. The existing data was not changed."
    root = _interop_root(base_directory)
    root.mkdir(parents=True, exist_ok=True)
    temporary = root / f"sideload-{uuid.uuid4().hex}.zip"
    try:
        remaining = content_length
        with temporary.open("wb") as output:
            while remaining > 0:
                chunk = source.read(min(INTEROP_CHUNK_BYTES, remaining))
                if not chunk:
                    break
                output.write(chunk)
                remaining -= len(chunk)
        if remaining > 0:
            return False, "The upload was incomplete; the existing data was not changed."
        version = install_bundle_zip(
            base_directory, temporary, app_version, shipped_version, expected_sha256=expected_sha256, rejected_check=False
        )
    except BundleError as exc:
        logger.warning("Interop side-load rejected: %s", exc)
        return False, f"The file was not installed: {exc} The existing data was not changed."
    except OSError:
        return False, "The file could not be saved; the existing data was not changed."
    finally:
        temporary.unlink(missing_ok=True)
    return True, f"Interop data loaded from the bundle dated {version}."
