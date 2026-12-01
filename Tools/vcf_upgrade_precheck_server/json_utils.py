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
"""JSON file/text loading helpers for Start-VcfUpgradePrecheckServer.py."""

import json
import io
import os
import re
import stat
import time
import uuid
from pathlib import Path

from vcf_upgrade_precheck_server.scale_io import JsonLimitError, ResourceLimitError, load_json, open_shared_binary, snapshot_text


MAX_REPORT_BYTES = 128 * 1024 * 1024
DOMAIN_REPORT_PUBLICATION = ".domain-report-publication.json"


class ReportSizeLimitError(ResourceLimitError):
    pass


def _domain_report_snapshot(path, journal):
    if path.name != "latest.json":
        return None
    marker = path.with_name(DOMAIN_REPORT_PUBLICATION)
    try:
        marker_stat = marker.lstat()
        if (not stat.S_ISREG(marker_stat.st_mode) or marker_stat.st_size > 256
                or getattr(marker_stat, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
            return None
        with open_shared_binary(marker) as stream:
            payload = json.loads(stream.read(257))
        if not isinstance(payload, dict):
            return None
        latest_write = -1
        for checkpoint in (path, journal):
            try:
                latest_write = max(latest_write, checkpoint.stat().st_mtime_ns)
            except FileNotFoundError:
                continue
        for run_id in (payload.get("runId"), payload.get("previousRunId")):
            if not isinstance(run_id, str) or re.fullmatch(r"[A-Za-z0-9_-]{1,100}", run_id) is None:
                continue
            snapshot = path.with_name(f"run-{run_id}.json")
            try:
                metadata = snapshot.lstat()
            except FileNotFoundError:
                continue
            if (stat.S_ISREG(metadata.st_mode) and metadata.st_size > 0 and metadata.st_mtime_ns >= latest_write
                    and not getattr(metadata, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
                return snapshot
    except (OSError, ValueError):
        pass
    return None


def _report_file_version(path: Path) -> str | None:
    journal = path.with_name(f"{path.name}.journal")
    snapshot = _domain_report_snapshot(path, journal)
    sources = (path, journal) if snapshot is None else (path, journal, snapshot)
    versions = []
    present = False
    for index, source in enumerate(sources):
        try:
            stat = source.stat()
        except FileNotFoundError:
            versions.append(f"{index}:missing")
        except OSError:
            versions.append(f"{index}:unavailable")
        else:
            present = True
            versions.append(f"{index}:{stat.st_dev}:{stat.st_ino}:{stat.st_mtime_ns}:{stat.st_ctime_ns}:{stat.st_size}")
    return "|".join(versions) if present else None


def _load_json_file(path: Path):
    if not path.is_file():
        return None
    with snapshot_text(path, errors="strict") as handle:
        if handle.buffer.raw.remaining > MAX_REPORT_BYTES:
            raise ReportSizeLimitError("JSON file exceeds the 128 MiB limit")
        try:
            return load_json(handle)
        except JsonLimitError as exc:
            raise ReportSizeLimitError(str(exc)) from exc
        except ValueError as exc:
            # Reraised with the file path in the message - the bare JSONDecodeError text alone
            # (e.g. "Expecting ',' delimiter: line 286 column 5") gives no hint which of the
            # several JSON files this server reads on demand is the broken one, and _run_safely's
            # catch-all below is what a browser request ultimately sees.
            raise ValueError(f"{path} is not valid JSON: {exc}") from exc


def _report_json_bytes(value):
    size = 0
    for chunk in json.JSONEncoder(ensure_ascii=False, separators=(",", ":")).iterencode(value):
        size += len(chunk.encode("utf-8"))
        if size > MAX_REPORT_BYTES:
            raise ReportSizeLimitError("Recovered report exceeds the 128 MiB limit")
    return size


def _load_report_journal(path: Path):
    """Stream records up to the opening file size; an unterminated tail is uncommitted."""
    payload = None
    results = []
    result_sizes = []
    result_bytes = 0
    sequence = 0
    run_id = None
    with open_shared_binary(path) as handle:
        remaining = os.fstat(handle.fileno()).st_size
        while remaining:
            line = handle.readline(min(remaining, MAX_REPORT_BYTES + 1))
            if len(line) > MAX_REPORT_BYTES:
                raise ReportSizeLimitError("Report journal record exceeds the 128 MiB limit")
            if not line:
                break
            remaining -= len(line)
            if not line.endswith(b"\n"):
                break
            record = load_json(io.StringIO(line.decode("utf-8")))
            if (not isinstance(record, dict) or type(record.get("version")) is not int or record["version"] != 1
                    or type(record.get("sequence")) is not int or record["sequence"] != sequence
                    or type(record.get("replaceFrom")) is not int
                    or not 0 <= record["replaceFrom"] <= len(results)
                    or not isinstance(record.get("results"), list)
                    or not isinstance(record.get("report"), dict)):
                raise ValueError("Invalid report journal update")
            metadata = record["report"]
            current_run_id = metadata.get("runId")
            if not isinstance(current_run_id, str) or not current_run_id or (run_id and current_run_id != run_id):
                raise ValueError("Mixed or missing run identity in report journal")
            run_id = current_run_id
            replace_from = record["replaceFrom"]
            incoming_sizes = [_report_json_bytes(result) for result in record["results"]]
            result_bytes += sum(incoming_sizes) - sum(result_sizes[replace_from:])
            result_count = replace_from + len(incoming_sizes)
            metadata_bytes = _report_json_bytes({**metadata, "results": []})
            if metadata_bytes + result_bytes + max(0, result_count - 1) > MAX_REPORT_BYTES:
                raise ReportSizeLimitError("Recovered report exceeds the 128 MiB limit")
            results[replace_from:] = record["results"]
            result_sizes[replace_from:] = incoming_sizes
            summary = metadata.get("summary")
            if not isinstance(summary, dict) or type(summary.get("total")) is not int or summary["total"] != len(results):
                raise ValueError("Report journal result count does not match its summary")
            payload = {**metadata, "results": results}
            sequence += 1
    return payload


def _load_latest_findings_json(path: Path):
    """Load a report checkpoint and recover committed updates after a writer interruption.

    Progress files and older reports keep their existing transient-lock/partial-write behavior.
    Journal records are newline-committed and validated in order, including run identity.
    """
    try:
        journal = path.with_name(f"{path.name}.journal")
        snapshot = _domain_report_snapshot(path, journal)
        if snapshot is not None:
            payload = _load_json_file(snapshot)
            if isinstance(payload, dict) and snapshot.name == f"run-{payload.get('runId')}.json":
                return payload
        recovered = _load_report_journal(journal) if journal.is_file() else None
        if recovered is not None:
            try:
                if not path.is_file() or path.stat().st_mtime_ns <= journal.stat().st_mtime_ns:
                    return recovered
            except OSError:
                pass
        payload = None
        try:
            payload = _load_json_file(path)
        except ReportSizeLimitError:
            raise
        except (ValueError, OSError):
            pass
        if recovered is None:
            return payload
        if isinstance(payload, dict) and payload.get("runId") != recovered["runId"]:
            return payload
        return recovered
    except ReportSizeLimitError:
        raise
    except JsonLimitError as exc:
        raise ReportSizeLimitError(str(exc)) from exc
    except (ValueError, OSError, UnicodeError):
        return None



def _finalize_report_journal(path: Path, run_id: str):
    """Consolidate an exited writer's committed records before releasing its run lock."""
    journal = path.with_name(f"{path.name}.journal")
    if not journal.is_file():
        return
    payload = _load_report_journal(journal)
    if payload is None or payload["runId"] != run_id:
        return
    temporary = path.with_name(f"vcf-upgrade-precheck-report-{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("x", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(5):
            try:
                temporary.replace(path)
                break
            except OSError:
                if attempt == 4:
                    raise
                time.sleep(0.2 * (attempt + 1))
        journal.unlink()
    finally:
        temporary.unlink(missing_ok=True)


def _extract_json_object(text: str, required_key: str):
    """Return the last line of `text` that parses as JSON and contains `required_key`.

    Invoke-VcfUpgradePrecheckValidateCredentials.ps1 (and any similar script) writes exactly one
    ConvertTo-Json -Compress line, but Write-LogMessage's own console output (plain Write-Host,
    not affected by $InformationPreference - confirmed empirically, not assumed) can appear
    before AND after it on the same stdout stream. Scanning every line for one that both parses
    and has the expected shape is robust to that interleaving without needing to touch the
    shared logging code just to get a clean single-purpose stdout.
    """
    result = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict) and required_key in candidate:
            result = candidate
    return result
