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
"""Launch a server-selected PowerShell script with parameters passed as data."""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from subprocess import Popen as _spawn_credential_process

_SCRIPT_PATH_ENV = "VCF_UPGRADE_PRECHECK_SCRIPT_PATH"
_SCRIPT_PARAMETERS_ENV = "VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS"
POWERSHELL_SCRIPT_COMMAND = ("pwsh", "-NoProfile", "-NonInteractive", "-Command", """
$scriptPath = $env:VCF_UPGRADE_PRECHECK_SCRIPT_PATH
$parameters = ConvertFrom-Json -InputObject $env:VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS -AsHashtable -ErrorAction Stop
$env:VCF_UPGRADE_PRECHECK_SCRIPT_PATH = $null
$env:VCF_UPGRADE_PRECHECK_SCRIPT_PARAMETERS = $null
& $scriptPath @parameters
if ($?) { exit 0 }
if ($LASTEXITCODE) { exit $LASTEXITCODE }
exit 1
""")


def powershell_script_env(environment, script, parameters):
    return {
        **environment,
        _SCRIPT_PATH_ENV: str(script),
        _SCRIPT_PARAMETERS_ENV: json.dumps(parameters),
    }


CREDENTIAL_ATTEMPT_ID = re.compile(r"[A-Za-z0-9_-]{1,80}")
_ATTEMPT_RETENTION_SECONDS = 120
_MAX_RETAINED_ATTEMPTS = 128
_credential_archive_lock = threading.Lock()
logger = logging.getLogger("VcfUpgradePrecheck-Server")


class CredentialCheckCancelled(Exception):
    pass


class _CredentialAttempt:
    def __init__(self, output=None, *, cancelled=False, expires=None):
        self.output = output
        self.cancelled = cancelled
        self.expires = expires
        self.process = None


class CredentialAttempts:
    def __init__(self):
        self._lock = threading.Lock()
        self._attempts = {}
        self._closing = set()

    def _prune_locked(self):
        retained = sorted((attempt.expires, key) for key, attempt in self._attempts.items() if attempt.expires is not None)
        now = time.monotonic()
        for index, (expires, key) in enumerate(retained):
            if expires > now and len(retained) - index < _MAX_RETAINED_ATTEMPTS:
                break
            attempt = self._attempts.pop(key)
            if attempt.output is not None:
                attempt.output.cleanup()

    def output_directory(self, base_directory, attempt_id):
        with self._lock:
            attempt = self._attempts.get((base_directory.resolve(), attempt_id))
            return Path(attempt.output.name) if attempt and attempt.output else None

    def cancel(self, base_directory, attempt_id):
        key = (base_directory.resolve(), attempt_id)
        with self._lock:
            self._prune_locked()
            attempt = self._attempts.get(key)
            if attempt is None:
                self._attempts[key] = _CredentialAttempt(cancelled=True, expires=time.monotonic() + _ATTEMPT_RETENTION_SECONDS)
                return
            attempt.cancelled = True
            if attempt.process is not None:
                attempt.process.kill()

    def close(self, base_directory):
        base = base_directory.resolve()
        with self._lock:
            self._closing.add(base)
            for (workspace, _), attempt in self._attempts.items():
                if workspace == base and attempt.expires is None:
                    attempt.cancelled = True
                    if attempt.process is not None:
                        attempt.process.kill()

    def run(self, base_directory, attempt_id, command, *, env, input, timeout, **kwargs):
        key = (base_directory.resolve(), attempt_id)
        with self._lock:
            self._prune_locked()
            previous = self._attempts.get(key)
            if key[0] in self._closing or (previous is not None and previous.cancelled):
                raise CredentialCheckCancelled
            if previous is not None:
                raise OSError("This Credential Check attempt ID is already in use.")
            run_directory = key[0] / "Run"
            run_directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            output = tempfile.TemporaryDirectory(prefix="credential-check-", dir=run_directory, ignore_cleanup_errors=True)
            attempt = self._attempts[key] = _CredentialAttempt(output)

        env = {**env, "VCF_UPGRADE_PRECHECK_CREDENTIAL_OUTPUT_DIRECTORY": output.name}
        try:
            with _spawn_credential_process(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                           stderr=subprocess.PIPE, text=True, **kwargs) as process:
                with self._lock:
                    attempt.process = process
                    cancelled = attempt.cancelled
                if cancelled:
                    process.kill()
                    process.communicate()
                    raise CredentialCheckCancelled
                try:
                    stdout, stderr = process.communicate(input=input, timeout=timeout)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    raise
                with self._lock:
                    if attempt.cancelled:
                        raise CredentialCheckCancelled
                return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        finally:
            _archive_credential_log(key[0], Path(output.name))
            with self._lock:
                attempt.process = None
                attempt.expires = time.monotonic() + _ATTEMPT_RETENTION_SECONDS


def _archive_credential_log(base, output):
    try:
        source = next(output.glob("VcfUpgradePrecheckEngine-*.log"), None)
        if source is None:
            return
        logs = base / "Logs"
        logs.mkdir(mode=0o700, parents=True, exist_ok=True)
        destination = logs / source.name.replace("Engine-", "Credential-", 1)
        flags = os.O_APPEND | os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with _credential_archive_lock, source.open("rb") as stream:
            with os.fdopen(os.open(destination, flags, 0o600), "ab") as archive:
                shutil.copyfileobj(stream, archive)
    except OSError:
        logger.warning("Could not retain the Credential Check log in the workspace.")
