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

import errno
import hashlib
import io
import itertools
import json
import os
import re
import stat
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from vcf_upgrade_precheck_server.report_evidence import result_verdict
from vcf_upgrade_precheck_server.scale_io import CHUNK_BYTES, JsonLimitError, ResourceLimitError, load_json, open_shared_binary, snapshot_text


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


def _is_regular_file(path: Path) -> bool:
    """Distinguish missing files from metadata errors that affect report recovery."""
    try:
        return stat.S_ISREG(path.stat().st_mode)
    except OSError as exc:
        if exc.errno not in (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP):
            raise
        return False
    except ValueError:
        return False


def _load_json_file(path: Path):
    if not _is_regular_file(path):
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


def _retained_json_size(value, limit):
    """Conservatively count JSON objects, including repeated references, without copying them."""
    size = 0
    stack = [iter((value,))]
    while stack:
        try:
            value = next(stack[-1])
        except StopIteration:
            stack.pop()
            continue
        size += sys.getsizeof(value)
        if size > limit:
            return size
        if isinstance(value, dict):
            stack.append(itertools.chain(value.keys(), value.values()))
        elif isinstance(value, list):
            stack.append(iter(value))
    return size


@dataclass
class _JournalReplay:
    payload: dict | None = None
    result_sizes: list = field(default_factory=list)
    retained_sizes: list = field(default_factory=list)
    valid_verdicts: bytearray = field(default_factory=bytearray)
    result_bytes: int = 0
    valid_verdict_count: int = 0
    retained_bytes: int = 0
    metadata_bytes: int = 0
    sequence: int = 0
    offset: int = 0

    def apply(self, record, results, retain_limit):
        if (not isinstance(record, dict) or type(record.get("version")) is not int or record["version"] != 1
                or type(record.get("sequence")) is not int or record["sequence"] != self.sequence
                or type(record.get("replaceFrom")) is not int
                or not 0 <= record["replaceFrom"] <= len(results)
                or not isinstance(record.get("results"), list)
                or not isinstance(record.get("report"), dict)):
            raise ValueError("Invalid report journal update")
        metadata = record["report"]
        run_id = metadata.get("runId")
        if not isinstance(run_id, str) or not run_id or (self.payload and run_id != self.payload["runId"]):
            raise ValueError("Mixed or missing run identity in report journal")
        replace_from = record["replaceFrom"]
        incoming = record["results"]
        incoming_sizes = [_report_json_bytes(result) for result in incoming]
        self.result_bytes += sum(incoming_sizes) - sum(self.result_sizes[replace_from:])
        result_count = replace_from + len(incoming)
        metadata_bytes = _report_json_bytes({**metadata, "results": []})
        if metadata_bytes + self.result_bytes + max(0, result_count - 1) > MAX_REPORT_BYTES:
            raise ReportSizeLimitError("Recovered report exceeds the 128 MiB limit")
        summary = metadata.get("summary")
        total = summary.get("total") if isinstance(summary, dict) else None
        if type(total) is not int or not 0 <= total <= result_count:
            raise ValueError("Report journal result count does not match its summary")
        incoming_verdicts = bytearray(result_verdict(row) is not None for row in incoming)
        self.valid_verdict_count += sum(incoming_verdicts) - sum(self.valid_verdicts[replace_from:])
        if total != result_count and total != self.valid_verdict_count:
            raise ValueError("Report journal result count does not match its summary")
        if retain_limit:
            self.retained_bytes -= sum(self.retained_sizes[replace_from:])
            new_sizes = []
            for result in incoming:
                available = max(0, retain_limit - self.retained_bytes)
                size = _retained_json_size(result, available)
                # Over-budget rows remain ineligible until replaced by a later journal record.
                self.retained_bytes += size if size <= available else retain_limit + 1
                new_sizes.append(size if size <= available else retain_limit + 1)
            self.retained_sizes[replace_from:] = new_sizes
            self.metadata_bytes = _retained_json_size(metadata, retain_limit)
        results[replace_from:] = incoming
        self.result_sizes[replace_from:] = incoming_sizes
        self.valid_verdicts[replace_from:] = incoming_verdicts
        self.payload = {**metadata, "results": results}
        self.sequence += 1

    def copy_for_append(self):
        return _JournalReplay(
            self.payload, self.result_sizes.copy(), self.retained_sizes.copy(), self.valid_verdicts.copy(),
            self.result_bytes, self.valid_verdict_count, self.retained_bytes, self.metadata_bytes,
            self.sequence, self.offset,
        )

    def fits(self, limit):
        if self.payload is None:
            return False
        overhead = sum(map(sys.getsizeof, (self.result_sizes, self.retained_sizes, self.valid_verdicts,
                                          self.payload["results"])))
        return self.retained_bytes + self.metadata_bytes + overhead + 2 * sys.getsizeof(0) * len(self.result_sizes) <= limit


class _JournalRecordStream(io.RawIOBase):
    """Borrow the journal handle while exposing only one committed UTF-8 record."""

    def __init__(self, handle, length, digest):
        self.handle = handle
        self.remaining = length
        self.digest = digest

    def readable(self):
        return True

    def readinto(self, buffer):
        if not self.remaining or not buffer:
            return 0
        block = self.handle.readline(min(len(buffer), self.remaining, CHUNK_BYTES))
        count = len(block)
        if not count or block.endswith(b"\n") != (count == self.remaining):
            raise ValueError("Report journal record changed during replay")
        buffer[:count] = block
        if self.digest is not None:
            self.digest.update(block)
        self.remaining -= count
        return count


def _read_committed_journal_record(handle, offset, remaining, digest):
    limit = min(remaining, MAX_REPORT_BYTES + 1)
    first = handle.readline(min(limit, CHUNK_BYTES))
    block = first
    length = len(block)
    while block and not block.endswith(b"\n") and length < limit:
        block = handle.readline(min(limit - length, CHUNK_BYTES))
        length += len(block)
    if length > MAX_REPORT_BYTES:
        raise ReportSizeLimitError("Report journal record exceeds the 128 MiB limit")
    if not block.endswith(b"\n"):
        return None, 0
    if length == len(first):
        if digest is not None:
            digest.update(first)
        return load_json(io.StringIO(first.decode("utf-8"))), length

    # Parse only after finding the commit newline so a torn or invalid UTF-8 tail stays invisible.
    handle.seek(offset)
    source = _JournalRecordStream(handle, length, digest)
    with io.TextIOWrapper(io.BufferedReader(source), encoding="utf-8", newline="\n") as text:
        return load_json(text), length


def _replay_report_journal(handle, size, *, replay=None, digest=None, retain_limit=0):
    """Stream complete records up to the opening file size."""
    if replay is None:
        replay = _JournalReplay()
    results = [] if replay.payload is None else replay.payload["results"].copy()
    remaining = size - replay.offset
    while remaining:
        record, length = _read_committed_journal_record(handle, replay.offset, remaining, digest)
        if not length:
            break
        replay.apply(record, results, retain_limit)
        replay.offset += length
        remaining -= length
    return replay


def _load_report_journal(path: Path):
    with open_shared_binary(path) as handle:
        return _replay_report_journal(handle, os.fstat(handle.fileno()).st_size).payload


def _journal_version(metadata):
    return (metadata.st_dev, metadata.st_ino, metadata.st_size, metadata.st_mtime_ns, metadata.st_ctime_ns)


def _journal_prefix_digest(handle, size):
    digest = hashlib.sha256()
    while size:
        chunk = handle.read(min(size, 1024 * 1024))
        if not chunk:
            return None
        digest.update(chunk)
        size -= len(chunk)
    return digest


class ReportJournalCache:
    """Share one bounded, read-only journal replay across active report readers."""

    def __init__(self, max_bytes=32 * 1024**2):
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        self._entry = None

    def load(self, path):
        if self.max_bytes <= 0:
            return _load_report_journal(path)
        with self._lock, open_shared_binary(path) as handle:
            version = _journal_version(os.fstat(handle.fileno()))
            size = version[2]
            entry, self._entry = self._entry, None
            replay = None
            digest = None
            if entry is not None and entry[0] == path:
                _, old_version, prior, prior_digest = entry
                if prior is not None and old_version == version:
                    self._entry = entry
                    return prior.payload
                if prior is not None and old_version[:2] == version[:2] and size >= prior.offset:
                    # A writer retry can replace an uncommitted tail. Verify the committed prefix before resuming.
                    digest = _journal_prefix_digest(handle, prior.offset)
                    if digest is not None and digest.digest() == prior_digest:
                        replay = prior.copy_for_append()
            if replay is None:
                handle.seek(0)
                digest = hashlib.sha256()
            replay = _replay_report_journal(handle, size, replay=replay, digest=digest, retain_limit=self.max_bytes)
            if replay.fits(self.max_bytes) and version == _journal_version(os.fstat(handle.fileno())):
                self._entry = (path, version, replay, digest.digest())
            return replay.payload


def _load_latest_findings_json(path: Path, *, journal_cache=None):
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
        read_journal = _load_report_journal if journal_cache is None else journal_cache.load
        recovered = read_journal(journal) if _is_regular_file(journal) else None
        if recovered is not None:
            try:
                if not _is_regular_file(path) or path.stat().st_mtime_ns <= journal.stat().st_mtime_ns:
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
