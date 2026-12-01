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
"""Local operating-account events and single-use support disclosure approvals.

These records are owner-mutable. They are not an independent audit sink or
individual caller authentication; see InternalDocs/reference/SecurityOperations.md.
"""
import ctypes
import json
import os
import platform
import secrets
import threading
import time
from datetime import datetime, timezone

from .permissions import private_directory, private_file

_LOCK = threading.RLock()
_INSTANCE = secrets.token_hex(16)
_SECURED_EVENT_LOGS = set()
MAX_EVENT_LOG_BYTES = 8 * 1024 * 1024
EVENT_LOG_BACKUPS = 3
MAX_EVENT_RECORD_BYTES = 64 * 1024


def _rotate_events(path, incoming):
    if path.stat().st_size + incoming <= MAX_EVENT_LOG_BYTES:
        return
    for index in range(EVENT_LOG_BACKUPS, 0, -1):
        source = path if index == 1 else path.with_name(f"{path.name}.{index - 1}")
        destination = path.with_name(f"{path.name}.{index}")
        if source.exists():
            if source.is_symlink() or destination.is_symlink():
                raise OSError("Security event rotation refuses symbolic links")
            os.replace(source, destination)
    private_file(path)


def operating_account():
    if os.name == "nt":
        name = ctypes.create_unicode_buffer(257)
        length = ctypes.c_ulong(len(name))
        if not ctypes.windll.advapi32.GetUserNameW(name, ctypes.byref(length)):
            raise OSError("Cannot identify the Windows operating account")
        return {"account": name.value, "host": platform.node(), "kind": "process-account"}
    import pwd
    uid = os.getuid()
    return {"account": pwd.getpwuid(uid).pw_name, "uid": uid,
            "host": platform.node(), "kind": "process-account"}


def record_event(base, action, target, outcome, request_id, **details):
    event = {"schemaVersion": 1, "eventId": secrets.token_hex(16),
             "utc": datetime.now(timezone.utc).isoformat(),
             "actor": operating_account(), "callerIdentity": "not-authenticated",
             "instanceId": _INSTANCE, "pid": os.getpid(), "requestId": request_id,
             "action": action, "target": target, "outcome": outcome, **details}
    encoded = json.dumps(event, ensure_ascii=True) + "\n"
    size = len(encoded.encode("utf-8"))
    if size > min(MAX_EVENT_RECORD_BYTES, MAX_EVENT_LOG_BYTES):
        raise OSError("Security event exceeds the record size limit")
    with _LOCK:
        directory = base / "Config"
        path = directory / "security-events.jsonl"
        if path not in _SECURED_EVENT_LOGS:
            private_directory(directory)
            private_file(path)
            _SECURED_EVENT_LOGS.add(path)
        _rotate_events(path, size)
        with path.open("a", encoding="utf-8") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
    return event["eventId"]


class DisclosureApprovals:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.pending = {}
        self.lock = threading.Lock()

    def approve(self, base, body, request_id):
        if not isinstance(body, dict) or type(body.get("proceeded")) is not bool:
            raise ValueError("proceeded must be a boolean")
        if not body["proceeded"]:
            record_event(base, "support-export", "workspace", "cancelled", request_id)
            return {"ok": True}
        scrub = body.get("scrub", True)
        if type(scrub) is not bool:
            raise ValueError("scrub must be a boolean")
        environment = body.get("environmentId") or None
        if environment is not None and (not isinstance(environment, str) or len(environment) != 12 or any(c not in "0123456789abcdef" for c in environment)):
            raise ValueError("Invalid environment id")
        with self.lock:
            now = self.clock()
            self.pending = {key: value for key, value in self.pending.items() if value[0] > now}
            if len(self.pending) >= 32:
                raise ValueError("Too many outstanding approvals; wait five minutes")
            event_id = record_event(base, "support-export", environment or "workspace", "approved-declaration", request_id,
                                    scrub=scrub, sharedLogs=True)
            token = secrets.token_hex(32)
            self.pending[token] = (now + 300, str(base.resolve()), environment, scrub, event_id)
        return {"ok": True, "approvalToken": token, "disclosureId": event_id, "expiresInSeconds": 300}

    def consume(self, base, token, environment, scrub):
        with self.lock:
            entry = self.pending.pop(token, None)
        if entry is None or entry[0] <= self.clock() or entry[1:4] != (str(base.resolve()), environment, scrub):
            raise ValueError("A matching, unused support-export approval is required (expires after five minutes)")
        return entry[4]
