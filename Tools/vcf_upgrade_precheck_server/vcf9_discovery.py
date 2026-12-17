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
"""Bounded, cancellable VCF 9 discovery subprocesses for the environment editor."""

import json
import logging
import os
import re
import subprocess
import threading
import time
from pathlib import Path

from vcf_upgrade_precheck_server.json_utils import _extract_json_object
from vcf_upgrade_precheck_server.log_scrub import redact_credentials
from vcf_upgrade_precheck_server.powershell import POWERSHELL_SCRIPT_COMMAND, powershell_script_env

logger = logging.getLogger("VcfUpgradePrecheck-Server")

DISCOVERY_SCRIPT = Path(__file__).resolve().parents[1] / "Invoke-VcfUpgradePrecheckVcf9Discovery.ps1"
FQDN_PATTERN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
TLS_ERROR_PATTERN = re.compile(r"certificate|\bssl\b|\btls\b")
AUTH_ERROR_PATTERN = re.compile(r"\b40[13]\b|unauthorized|authentication failed|invalid credentials")
CONNECTION_ERROR_TERMS = (
    "nodename nor servname", "name or service not known", "no such host", "could not resolve",
    "name resolution", "connection refused", "actively refused", "timed out", "timeout",
    "no route to host", "network is unreachable", "host is down", "unable to connect",
    "connection reset", "connection was closed",
)
REQUEST_ID_PATTERN = re.compile(r"^[0-9a-f]{32}$")
DISCOVERY_TIMEOUT_SECONDS = 120
_STDERR_LOG_LIMIT = 2000
MAX_EARLY_CANCELLATIONS = 2048
CHILD_ENV_NAMES = ("PATH", "PATHEXT", "PSModulePath", "HOME", "USERPROFILE", "USERNAME", "USERDOMAIN",
                   "APPDATA", "LOCALAPPDATA", "ProgramData", "TEMP", "TMP", "TMPDIR", "SystemRoot",
                   "windir", "ComSpec", "LANG", "LC_ALL")


def validate_discovery_request(stage: str, body: dict) -> str:
    if not isinstance(body, dict):
        return "Discovery request must be a JSON object."
    fqdn = body.get("fqdn")
    username = body.get("username")
    environment_type = body.get("environmentType", "VCF9")
    if environment_type not in ("VCF9", "VCF9.1"):
        return "Select VCF 9.0 or VCF 9.1 discovery."
    if not isinstance(fqdn, str) or not FQDN_PATTERN.fullmatch(fqdn) or ".." in fqdn:
        return "Enter a valid appliance FQDN."
    if stage == "Operations" and (not isinstance(username, str) or not username.strip()
                                  or username.startswith(("-", "/"))):
        return "Enter a valid VCF Operations username."
    if stage == "Fleet" and environment_type == "VCF9.1" and (
            not isinstance(username, str) or not username.strip() or username.strip().startswith(("-", "/"))):
        return "Enter a valid management VSP username."
    if stage == "Fleet" and environment_type == "VCF9" and username not in (None, "", "admin@local"):
        return "Fleet Manager username is fixed at admin@local."
    if not isinstance(body.get("password"), str) or not body["password"]:
        return "Enter the appliance password."
    if not isinstance(body.get("requestId"), str) or not REQUEST_ID_PATTERN.fullmatch(body["requestId"]):
        return "Invalid discovery request ID."
    return ""


def _public_discovery_error(stage: str, fqdn: str, detail: str, password: str = "",
                            environment_type: str = "VCF9") -> str:
    normalized = detail.casefold()
    product = "VCF Operations" if stage == "Operations" else "VCF Fleet Manager"
    if stage == "Fleet" and environment_type == "VCF9.1":
        product = "VCF Fleet Lifecycle"
    logged_detail = detail.replace(password, "<redacted>") if password else detail
    logger.error("%s discovery failed for %s: %s", product, fqdn, logged_detail)
    if "required powercli command 'connect-vcfopsserver' is unavailable" in normalized:
        return ("Required PowerCLI command 'Connect-VcfOpsServer' is unavailable. "
                "Repair the VMware.Sdk.Vcf.Ops module in the VCF.PowerCLI installation, "
                "then restart VCF Upgrade PreCheck. See the server log for import and repair steps.")
    if TLS_ERROR_PATTERN.search(normalized):
        return f"Could not verify the certificate for {product} at {fqdn}. Check the trusted CA or lab TLS setting."
    if AUTH_ERROR_PATTERN.search(normalized):
        return f"{product} did not accept the supplied credentials. Check them and try again."
    if stage == "Operations" and "no registered sddc manager endpoints" in normalized:
        return "No SDDC Managers are registered with this VCF Operations instance."
    if stage == "Operations" and "9.1.x is not supported" in normalized:
        return "Select the VCF 9.1 environment type for this VCF Operations instance."
    if stage == "Operations" and "this discovery stage supports 9.0" in normalized:
        return "This discovery flow supports VCF Operations 9.0 only."
    if stage == "Operations" and "this discovery stage supports 9.1" in normalized:
        return "Select a VCF Operations 9.1.x instance for post-upgrade health checks."
    if any(term in normalized for term in CONNECTION_ERROR_TERMS):
        return f"Could not connect to {product} at {fqdn}. Check the FQDN and network connection, then try again."
    return f"{product} at {fqdn} returned an unexpected error. See the server log for details."


class Vcf9DiscoveryProcesses:
    def __init__(self):
        self._lock = threading.Lock()
        self._processes = {}
        self._early_cancellations = {}

    def cancel(self, request_id: str) -> bool:
        with self._lock:
            if request_id not in self._early_cancellations and len(self._early_cancellations) >= MAX_EARLY_CANCELLATIONS:
                self._early_cancellations.pop(next(iter(self._early_cancellations)))
            self._early_cancellations[request_id] = time.monotonic() + DISCOVERY_TIMEOUT_SECONDS
            if request_id not in self._processes:
                return True
            process = self._processes[request_id]
            self._processes[request_id] = False
        if process:
            try:
                process.terminate()
            except ProcessLookupError:
                pass
        return True

    def discover(self, stage: str, body: dict, module_path: Path, allow_insecure_tls: bool,
                 base_directory: Path = None) -> dict:
        password = body["password"]
        child_env = {name: os.environ[name] for name in CHILD_ENV_NAMES if name in os.environ}
        child_env.update({
            "VCF_UPGRADE_PRECHECK_CREDENTIAL_STDIN": "1",
            "VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS": "true" if allow_insecure_tls else "false",
            "VCF_UPGRADE_PRECHECK_MODULE_PSD1": str(module_path),
        })
        if base_directory is not None:
            child_env["VcfUpgradePrecheckBaseDirectory"] = str(base_directory)
        parameters = {"Stage": stage, "Fqdn": body["fqdn"]}
        environment_type = body.get("environmentType", "VCF9")
        if environment_type == "VCF9.1":
            parameters["EnvironmentType"] = environment_type
        if stage == "Operations" or environment_type == "VCF9.1":
            parameters["Username"] = body["username"].strip()
        child_env = powershell_script_env(child_env, DISCOVERY_SCRIPT, parameters)
        with self._lock:
            if body["requestId"] in self._processes:
                raise ValueError("Discovery request ID is already active.")
            cancelled_until = self._early_cancellations.get(body["requestId"], 0)
            if cancelled_until > time.monotonic():
                return {"success": False, "error": "Discovery cancelled."}
            self._early_cancellations.pop(body["requestId"], None)
            self._processes[body["requestId"]] = None
        try:
            process = subprocess.Popen(POWERSHELL_SCRIPT_COMMAND, env=child_env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       text=True, **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}))
        except (OSError, ValueError):
            with self._lock:
                self._processes.pop(body["requestId"], None)
            raise
        with self._lock:
            was_cancelled = self._processes[body["requestId"]] is False
            if not was_cancelled:
                self._processes[body["requestId"]] = process
        timed_out = False
        try:
            if was_cancelled:
                process.terminate()
                process.communicate()
                return {"success": False, "error": "Discovery cancelled."}
            credential_input = json.dumps({"VCF_UPGRADE_PRECHECK_DISCOVERY_PASSWORD": password}, ensure_ascii=True) + "\n"
            stdout, stderr = process.communicate(input=credential_input, timeout=DISCOVERY_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            timed_out = True
        finally:
            with self._lock:
                was_cancelled = self._processes.pop(body["requestId"], None) is False
        if was_cancelled:
            return {"success": False, "error": "Discovery cancelled."}
        if timed_out:
            return {"success": False, "error": "Discovery timed out after 120 seconds."}
        result = _extract_json_object(stdout, "success")
        if not isinstance(result, dict) or not isinstance(result.get("success"), bool):
            detail = stderr.replace(password, "<redacted>") if password else stderr
            detail = redact_credentials(detail).strip()[:_STDERR_LOG_LIMIT]
            logger.warning("%s discovery for %s returned no usable result (PowerShell exit code %s). stderr: %r",
                           stage, body["fqdn"], process.returncode, detail or "no stderr output")
            return {"success": False, "error": "Discovery did not return a usable result. Check the server log for details."}
        if not result.get("success"):
            return {"success": False, "error": _public_discovery_error(
                stage, body["fqdn"], str(result.get("error") or ""), password, environment_type)}
        if process.returncode != 0:
            status = f"exit code {process.returncode}" if process.returncode is not None else "no exit status"
            logger.error("%s discovery process did not complete successfully (%s).", stage, status)
            return {"success": False, "error": f"Discovery did not complete successfully (pwsh {status}). Check the server log for details."}
        payload = result.get("result")
        if not isinstance(payload, dict):
            return {"success": False, "error": "Discovery returned an invalid result."}
        if stage == "Operations" and (not isinstance(payload.get("SddcManagers"), list) or
                                      not payload["SddcManagers"]):
            return {"success": False, "error": "Operations discovery returned no SDDC Managers."}
        if stage == "Fleet" and not isinstance(payload.get("ManagementEndpoints"), list):
            return {"success": False, "error": "Fleet discovery returned an invalid product inventory."}
        if stage == "Operations" and isinstance(payload.get("Warnings"), list):
            payload["Warnings"] = [
                "VCF Operations did not identify a Fleet Manager. Check its inventory, then try again."
                if isinstance(warning, str) and warning.startswith("Fleet Manager discovery from VCF Operations failed:")
                else warning for warning in payload["Warnings"]
            ]
        return {"success": True, "result": payload}
