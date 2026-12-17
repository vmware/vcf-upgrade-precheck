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
"""Transport for the PowerShell partner extension validator."""

import json
import logging
import os
import subprocess
from pathlib import Path

from vcf_upgrade_precheck_server.log_scrub import redact_credentials
from vcf_upgrade_precheck_server.paths import _MODULE_PSD1, _NO_WINDOW_KWARGS

logger = logging.getLogger("VcfUpgradePrecheck-Server")
_STDERR_LOG_LIMIT = 2000


class ExtensionValidatorError(RuntimeError):
    """The validator process failed independently of any package."""


def validate_extensions(base_directory: Path, operation: str, **fields) -> dict:
    """Send one versioned request and require one complete JSON response."""
    script = _MODULE_PSD1.parent / "Tools" / "Invoke-VcfUpgradePrecheckExtensionValidator.ps1"
    request = {"contractVersion": 1, "operation": operation, **fields}
    environment = os.environ.copy()
    environment["VcfUpgradePrecheckBaseDirectory"] = str(base_directory)
    try:
        completed = subprocess.run(
            ["pwsh", "-NoLogo", "-NoProfile", "-NonInteractive", "-File", str(script)],
            input=json.dumps(request),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=45,
            env=environment,
            **_NO_WINDOW_KWARGS,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        detail = redact_credentials(str(exc))[:_STDERR_LOG_LIMIT]
        logger.error("Partner extension validator could not start or complete (%s). Details: %r", type(exc).__name__, detail)
        raise ExtensionValidatorError("Partner extension validator could not start or complete. Check the server log for details.") from exc
    if completed.returncode != 0:
        detail = redact_credentials(completed.stderr or "").strip()[:_STDERR_LOG_LIMIT] or "no stderr output"
        logger.error("Partner extension validator exited with code %s. stderr: %r", completed.returncode, detail)
        raise ExtensionValidatorError("Partner extension validator failed; check the server log.")
    try:
        response = json.loads(completed.stdout)
    except (TypeError, ValueError) as exc:
        raise ExtensionValidatorError("Partner extension validator returned invalid JSON.") from exc
    if not isinstance(response, dict) or response.get("contractVersion") != 1:
        raise ExtensionValidatorError("Partner extension validator returned an unsupported response.")
    if not isinstance(response.get("settings"), dict) or not isinstance(response.get("validPackages"), list) or not isinstance(response.get("diagnostics"), list):
        raise ExtensionValidatorError("Partner extension validator returned an incomplete response.")
    return response
