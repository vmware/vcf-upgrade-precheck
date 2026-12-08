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
"""Bounded text parsing and disk-backed export storage."""

import ctypes
import functools
import json
import io
import os
import re
import string
import sys
import tempfile
import threading
import time
import uuid
import zipfile

try:
    import msvcrt
except ImportError:
    msvcrt = None

CHUNK_BYTES = 65536
MAX_SCALAR_CHARS = 1024 * 1024
MAX_DEPTH = 64
MAX_EXPORT_BYTES = 2 * 1024 * 1024 * 1024
MAX_ENTRY_BYTES = 128 * 1024 * 1024
MAX_EXPORT_FILES = 3000
_EXPORT_NAME_CHARACTERS = frozenset(string.ascii_letters + string.digits + "_-")
_EXPORT_EXTENSIONS = frozenset(("json", "csv", "html"))
EXPORT_TTL_SECONDS = 600
SECRET_FIELDS = frozenset(("password", "pwd", "token", "secret", "apikey", "api_key", "accesstoken",
                           "refreshtoken", "clientsecret", "authorization", "cookie", "set-cookie",
                           "x-api-key", "x-auth-token", "access-token"))
FINDING_FIELDS = frozenset(("CheckId", "Area", "TargetComponent", "TargetType"))
_JSON_WHITESPACE = re.compile(r"\s+")
_JSON_STRUCTURE = re.compile(r'"(?:[^"\\]*\\.)*[^"\\]*"|[{}\[\]"]')


class ResourceLimitError(ValueError):
    pass


class JsonLimitError(ResourceLimitError):
    pass


@functools.cache
def _windows_file_api():
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                               ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    api.CreateFileW.restype = ctypes.c_void_p
    api.CloseHandle.argtypes = [ctypes.c_void_p]
    api.CloseHandle.restype = ctypes.c_int
    return api


def _windows_shared_opener(path, flags):
    """Transfer a read-only, rename-compatible Windows handle to Python's file owner."""
    if flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND):
        raise ValueError("Shared report readers must be read-only")
    api = _windows_file_api()
    handle = api.CreateFileW(os.fspath(path), 0x80000000, 0x7, None, 3, 0x08000000, None)
    if handle is None or handle == ctypes.c_void_p(-1).value:
        error = ctypes.WinError(ctypes.get_last_error())
        error.filename = os.fspath(path)
        raise error
    try:
        return msvcrt.open_osfhandle(handle, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    except BaseException:
        api.CloseHandle(handle)
        raise


def open_shared_binary(path):
    """Let atomic report publication replace a file while its prior contents are read."""
    if sys.platform == "win32":
        return open(path, "rb", opener=_windows_shared_opener)
    return path.open("rb")


class SnapshotFile(io.RawIOBase):
    def __init__(self, path):
        self.source = open_shared_binary(path)
        self.remaining = os.fstat(self.source.fileno()).st_size

    def readable(self):
        return True

    def readinto(self, buffer):
        count = self.source.readinto(memoryview(buffer)[:min(len(buffer), self.remaining)])
        self.remaining -= count
        return count

    def close(self):
        source = getattr(self, "source", None)
        if source is not None:
            source.close()
        super().close()


def snapshot_text(path, errors="replace"):
    return io.TextIOWrapper(io.BufferedReader(SnapshotFile(path)), encoding="utf-8", errors=errors)


def json_tokens(source, prefix=""):
    decoder = json.JSONDecoder()
    buffer, position, ended = prefix, 0, False
    indented = ("\n " in prefix or "\n\t" in prefix) if prefix else None
    while True:
        if position == len(buffer) and ended:
            return
        if position == len(buffer):
            buffer, position = "", 0
        if not buffer or position >= CHUNK_BYTES:
            buffer, position = buffer[position:], 0
            chunk = source.read(CHUNK_BYTES)
            ended = not chunk
            buffer += chunk
            if indented is None:
                indented = "\n " in buffer or "\n\t" in buffer
            if not buffer:
                return
        character = buffer[position]
        if character in "{}[],:":
            yield character, None
            position += 1
            continue
        if character.isspace():
            position = _JSON_WHITESPACE.match(buffer, position).end() if indented else position + 1
            continue
        try:
            value, end = decoder.raw_decode(buffer, position)
            complete = end < len(buffer) or ended
            if end < len(buffer) and buffer[end] not in " \r\n\t,]}:" and not ended:
                complete = False
        except json.JSONDecodeError:
            if ended:
                raise ValueError("Invalid JSON in streamed document") from None
            complete = False
        if not complete:
            if len(buffer) - position > MAX_SCALAR_CHARS:
                raise JsonLimitError(f"JSON scalar exceeds the {MAX_SCALAR_CHARS}-character text limit")
            chunk = source.read(CHUNK_BYTES)
            ended = not chunk
            buffer, position = buffer[position:] + chunk, 0
            continue
        if end - position > MAX_SCALAR_CHARS:
            raise JsonLimitError(f"JSON scalar exceeds the {MAX_SCALAR_CHARS}-character text limit")
        if end < len(buffer) and buffer[end] not in " \r\n\t,]}:":
            raise ValueError("Invalid JSON scalar in streamed document")
        yield buffer[position:end], value
        position = end


def json_events(source, prefix="", *, materialize=False):
    """Yield export events, or one decoded root using the same bounded grammar validation."""
    stack = []
    root_complete = False
    root = None
    key_cache = {}
    for raw, value in json_tokens(source, prefix):
        frame = stack[-1] if stack else None
        state = frame["state"] if frame else "value"
        key = frame.get("key") if frame else None
        properties = None
        is_key = False
        if raw in ("}", "]"):
            if not frame or frame["close"] != raw or state not in ("empty", "comma"):
                raise ValueError("Invalid JSON container in streamed document")
            properties = frame["properties"]
            stack.pop()
        elif raw == ":":
            if state != "colon":
                raise ValueError("Invalid JSON property in streamed document")
            frame["state"] = "value"
        elif raw == ",":
            if state != "comma":
                raise ValueError("Invalid JSON separator in streamed document")
            frame["state"] = "key" if frame["close"] == "}" else "value"
        elif frame and frame["close"] == "}" and state in ("empty", "key"):
            if not isinstance(value, str):
                raise ValueError("Invalid JSON property name in streamed document")
            if materialize and len(key_cache) < 10000:
                value = key_cache.setdefault(value, value)
            frame["key"], frame["state"] = value, "colon"
            is_key = True
        else:
            if state not in ("empty", "value") or (not stack and root_complete):
                raise ValueError("Invalid JSON value in streamed document")
            if frame:
                frame["state"] = "comma"
                if not materialize and key in FINDING_FIELDS:
                    frame["properties"][key] = value
            else:
                root_complete = True
            container = raw in ("{", "[")
            if materialize:
                if container:
                    value = {} if raw == "{" else []
                if not frame:
                    root = value
                elif frame["close"] == "]":
                    frame["container"].append(value)
                else:
                    frame["container"][key] = value
            if container:
                if len(stack) >= MAX_DEPTH:
                    raise JsonLimitError(f"JSON nesting exceeds the {MAX_DEPTH}-level limit")
                stack.append({"close": "}" if raw == "{" else "]", "state": "empty", "properties": {}, "key": None})
                if materialize:
                    stack[-1]["container"] = value
        if not materialize:
            yield raw, value, key, is_key, properties
    if stack or not root_complete:
        raise ValueError("Incomplete JSON in streamed document")
    if materialize:
        yield root


def load_json(source):
    """Use the native decoder only when the whole input fits within one scalar limit."""
    limit = min(CHUNK_BYTES, MAX_SCALAR_CHARS)
    parts, size = [], 0
    while size <= limit:
        chunk = source.read(min(CHUNK_BYTES, limit + 1 - size))
        if not chunk:
            text = "".join(parts)
            depth = 0
            for match in _JSON_STRUCTURE.finditer(text):
                token = match.group(0)
                if token == '"':
                    raise ValueError("Invalid JSON string")
                elif token in ("{", "["):
                    depth += 1
                    if depth > MAX_DEPTH:
                        raise JsonLimitError(f"JSON nesting exceeds the {MAX_DEPTH}-level limit")
                elif token in ("}", "]"):
                    depth -= 1
            return json.loads(text)
        parts.append(chunk)
        size += len(chunk)
    return _load_streamed_json(source, "".join(parts))


def _load_streamed_json(source, prefix):
    return next(json_events(source, prefix, materialize=True))


def text_records(source):
    """Keep log lines intact and redact multi-line PEM blocks without buffering them."""
    in_pem = False
    pending = ""
    credential_prefix = re.compile(r'(?i)(?:"(?:password|pwd|token|secret|apikey|api_key|accesstoken|refreshtoken|clientsecret)"\s*:|(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|access-token)\s*:)\s*$')
    begin = re.compile(r"-----BEGIN [A-Z ]+-----")
    end = re.compile(r"-----END [A-Z ]+-----")
    while True:
        line = source.readline(MAX_SCALAR_CHARS + 1)
        if not line:
            if in_pem or pending:
                raise ValueError("Unterminated PEM or credential record in support export")
            return
        line = pending + line
        pending = ""
        if len(line) > MAX_SCALAR_CHARS:
            raise ResourceLimitError("Log record exceeds the support export limit")
        if not in_pem and credential_prefix.search(line):
            pending = line
            continue
        while line:
            match = end.search(line) if in_pem else begin.search(line)
            if not match:
                if not in_pem:
                    yield line
                break
            if in_pem:
                in_pem = False
                line = line[match.end():]
            else:
                if line[:match.start()]:
                    yield line[:match.start()]
                yield "-----BEGIN REDACTED-----\n-----END REDACTED-----"
                in_pem = True
                line = line[match.end():]


def text_batches(source):
    parts, size = [], 0
    for record in text_records(source):
        parts.append(record)
        size += len(record)
        if size >= CHUNK_BYTES:
            yield "".join(parts)
            parts, size = [], 0
    if parts:
        yield "".join(parts)


def _valid_export_filename(name):
    stem, _, extension = name.rpartition(".")
    parts = stem.split("/")
    return extension in _EXPORT_EXTENSIONS and len(parts) <= 2 and all(
        part and _EXPORT_NAME_CHARACTERS.issuperset(part) for part in parts
    )


class ExportStore:
    def __init__(self):
        self.lock = threading.RLock()
        self.entries = {}

    def _discard(self, token):
        entry = self.entries.pop(token, None)
        if entry:
            try:
                entry["zip"].close()
            finally:
                entry["file"].close()

    def start(self, workspace):
        with self.lock:
            for token, entry in list(self.entries.items()):
                if time.monotonic() - entry["updated"] > EXPORT_TTL_SECONDS and not entry["busy"]:
                    self._discard(token)
            if len(self.entries) >= 2:
                raise ValueError("Two report exports are already active; finish or retry later")
            token = uuid.uuid4().hex
            target = tempfile.TemporaryFile()
            try:
                archive = zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, allowZip64=True)
            except BaseException:
                target.close()
                raise
            self.entries[token] = {"workspace": str(workspace), "file": target,
                                   "zip": archive,
                                   "names": set(), "bytes": 0, "updated": time.monotonic(), "busy": False}
            return token

    def claim(self, token, workspace):
        with self.lock:
            entry = self.entries.get(token)
            if not entry or entry["workspace"] != str(workspace):
                raise ValueError("Report export is unavailable or expired")
            if not entry["busy"] and time.monotonic() - entry["updated"] > EXPORT_TTL_SECONDS:
                self._discard(token)
                raise ValueError("Report export is unavailable or expired")
            if entry["busy"]:
                raise ValueError("Report export is busy")
            entry["busy"] = True
            entry["updated"] = time.monotonic()
            return entry

    def append(self, token, workspace, name, source, length):
        entry = self.claim(token, workspace)
        try:
            if len(name) > 512 or not _valid_export_filename(name):
                raise ValueError("Invalid report export filename")
            if name in entry["names"] or len(entry["names"]) >= MAX_EXPORT_FILES:
                raise ValueError("Duplicate filename or too many report export files")
            if not 0 <= length <= MAX_ENTRY_BYTES or entry["bytes"] + length > MAX_EXPORT_BYTES:
                raise ValueError("Report export exceeds its size limit")
            with entry["zip"].open(name, "w", force_zip64=True) as target:
                remaining = length
                while remaining:
                    chunk = source.read(min(CHUNK_BYTES, remaining))
                    if not chunk:
                        raise ValueError("Incomplete report export upload")
                    target.write(chunk)
                    remaining -= len(chunk)
            entry["names"].add(name)
            entry["bytes"] += length
        except BaseException:
            with self.lock:
                self._discard(token)
            raise
        finally:
            entry["busy"] = False

    def finish(self, token, workspace):
        entry = self.claim(token, workspace)
        try:
            if not entry["names"]:
                raise ValueError("Report export has no files")
            entry["zip"].close()
            entry["file"].seek(0)
            return entry["file"]
        except BaseException:
            self.cancel(token, workspace, claimed=True)
            raise

    def cancel(self, token, workspace, claimed=False):
        with self.lock:
            if not claimed:
                self.claim(token, workspace)
            self._discard(token)

