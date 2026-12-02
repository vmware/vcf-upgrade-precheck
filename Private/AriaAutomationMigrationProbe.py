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
"""Read-only guest probes for the native vRA 8.x to Automation 9.1 predicates."""

import hashlib
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
from urllib.parse import urlsplit


class ProbeUnavailable(Exception):
    def __init__(self, reason, source_version=None):
        super().__init__(reason)
        self.source_version = source_version


def run_command(command, timeout=30):
    result = subprocess.run(command, capture_output=True, text=True, check=True,
                            timeout=timeout, env=dict(os.environ, LC_ALL="C"))
    return result.stdout


def source_version():
    output = run_command(["/usr/local/bin/vracli", "version"])
    version = re.search(r"^Version - ((\d+)\.(\d+)\.(\d+)(?:\.\d+)?)(?:\s|$)", output, re.M)
    if "VMware Aria Automation" not in output or version is None:
        raise ProbeUnavailable("source_identity")
    numbers = tuple(int(part) for part in version.groups()[1:])
    if numbers[0] != 8 or numbers < (8, 18, 1):
        raise ProbeUnavailable("source_version", source_version=version.group(1))


def import_sizing():
    document = json.loads(run_command(["kubectl", "get", "nodes", "-o", "json"]))
    items = document.get("items")
    if not isinstance(items, list) or not items or document.get("metadata", {}).get("continue"):
        raise ProbeUnavailable("source_nodes")
    names = [item["metadata"]["name"] for item in items]
    if any(not isinstance(name, str) or not name.strip() for name in names) or len(set(names)) != len(names):
        raise ProbeUnavailable("source_nodes")
    count = len(items)
    if count not in (1, 3):
        return {"nodeCount": count, "memTotalKiB": None}
    with open("/proc/meminfo", encoding="ascii") as stream:
        output = stream.read(65537)
    matches = re.findall(r"^MemTotal:[ \t]*([0-9]+)[ \t]+kB[ \t]*$", output, re.M)
    if len(output) > 65536 or len(matches) != 1 or int(matches[0]) <= 0:
        raise ProbeUnavailable("source_memory")
    return {"nodeCount": count, "memTotalKiB": int(matches[0])}


def postgres_pod():
    document = json.loads(run_command(["kubectl", "-n", "prelude", "get", "pods",
                                      "-l", "app=postgres", "-o", "json"]))
    items = document.get("items")
    if not isinstance(items, list) or not items:
        raise ProbeUnavailable("database_inventory")
    name = items[0]["metadata"]["name"]
    if not isinstance(name, str) or re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,252}", name) is None:
        raise ProbeUnavailable("database_inventory")
    return name


def primary_count(output):
    rows = []
    for line in output.splitlines():
        fields = [field.strip() for field in line.split("|")]
        if fields and re.fullmatch(r"[0-9]+", fields[0]):
            if len(fields) < 4 or fields[2] not in ("primary", "standby", "witness"):
                raise ProbeUnavailable("database_roles")
            rows.append((fields[0], fields[2]))
    if not rows or len({row[0] for row in rows}) != len(rows):
        raise ProbeUnavailable("database_roles")
    return sum(role == "primary" for _, role in rows)


def database_health():
    pod = postgres_pod()
    command = ["kubectl", "-n", "prelude", "exec", pod, "--", "chpst", "-u", "postgres"]
    count = primary_count(run_command(command + ["repmgr", "cluster", "show"]))
    if count != 1:
        return {"primaryCount": count, "auditRowCount": None}
    try:
        audit = run_command(command + ["psql", "-U", "postgres", "-d", "ebs-db", "-At",
                                       "-v", "ON_ERROR_STOP=1", "-c", "SELECT COUNT(*) FROM ebs_audit_log;"])
        if re.fullmatch(r"[0-9]+", audit.strip()) is None:
            raise ProbeUnavailable("database_audit")
        return {"primaryCount": count, "auditRowCount": int(audit.strip())}
    except (subprocess.SubprocessError, ProbeUnavailable, OSError):
        return {"primaryCount": count, "auditRowCount": None}



def directory_size_mb(path):
    output = run_command(["du", "-sm", path], timeout=120)
    fields = output.split()
    if len(fields) != 2 or re.fullmatch(r"[0-9]+", fields[0]) is None or fields[1] != path:
        raise ProbeUnavailable("export_space")
    return int(fields[0])


def export_capacity():
    output = run_command(["df", "-Pm", "/data"])
    lines = output.splitlines()
    fields = lines[-1].split() if len(lines) == 2 else []
    if len(fields) != 6 or fields[-1] != "/data" or re.fullmatch(r"[0-9]+", fields[3]) is None:
        raise ProbeUnavailable("export_space")
    live = directory_size_mb("/data/db/live")
    missing_backup = False
    try:
        os.stat("/data/db/backup")
    except FileNotFoundError:
        missing_backup = True
    backup = 0 if missing_backup else directory_size_mb("/data/db/backup")
    return {"freeMB": int(fields[3]), "backupMB": backup, "liveMB": live,
            "backupMissing": missing_backup}


def stored_vidm_config():
    document = json.loads(run_command(["kubectl", "-n", "prelude", "get",
                                      "vaconfigs.prelude.vmware.com", "prelude-vaconfig", "-o", "json"]))
    config = document["spec"]["vidm"]
    url, certificate = config.get("url"), config.get("cert")
    if not isinstance(url, str) or not isinstance(certificate, str) or not certificate.strip():
        raise ProbeUnavailable("vidm_config")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None or
            parsed.password is not None or parsed.query or parsed.fragment):
        raise ProbeUnavailable("vidm_config")
    return parsed, certificate


def vidm_tls_context(certificate):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import ExtensionOID

    cert = x509.load_pem_x509_certificate(certificate.encode("utf-8"))
    try:
        is_ca = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value.ca
    except x509.ExtensionNotFound:
        is_ca = False
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if is_ca:
        context.load_verify_locations(cadata=certificate)
        return context, None
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context, cert.fingerprint(hashes.SHA256())


def vidm_connectivity():
    parsed, certificate = stored_vidm_config()
    context, fingerprint = vidm_tls_context(certificate)
    connection = http.client.HTTPSConnection(parsed.hostname, port=parsed.port, timeout=15, context=context)
    try:
        connection.connect()
        if fingerprint is not None:
            presented = connection.sock.getpeercert(binary_form=True)
            if hashlib.sha256(presented).digest() != fingerprint:
                raise ProbeUnavailable("vidm_certificate")
        path = parsed.path.rstrip("/") + "/SAAS/API/1.0/REST/system/health"
        connection.request("GET", path, headers={"Accept": "application/json"})
        status = connection.getresponse().status
        return {"httpStatus": status, "trustMode": "fingerprint" if fingerprint is not None else "ca"}
    finally:
        connection.close()


def collect(kind):
    response = {"schemaVersion": 1, "kind": kind, "ok": False}
    reason = "source_identity"
    try:
        source_version()
        probes = {"DatabaseHealth": database_health, "ExportCapacity": export_capacity,
                  "VidmConnectivity": vidm_connectivity, "ImportSizing": import_sizing}
        reasons = {"DatabaseHealth": "database_evidence", "ExportCapacity": "export_space",
                   "VidmConnectivity": "vidm_connection", "ImportSizing": "source_sizing"}
        reason = reasons[kind]
        response["data"] = probes[kind]()
        response["ok"] = True
    except ProbeUnavailable as failure:
        response["reason"] = str(failure)
        if str(failure) == "source_version" and failure.source_version is not None:
            response["sourceVersion"] = failure.source_version
    except ImportError:
        response["reason"] = "dependency"
    except subprocess.TimeoutExpired:
        response["reason"] = "timeout"
    except Exception:
        response["reason"] = reason
    return response


if __name__ == "__main__":
    selected_kind = sys.argv[1] if len(sys.argv) == 2 else "invalid"
    if selected_kind not in ("DatabaseHealth", "ExportCapacity", "VidmConnectivity", "ImportSizing"):
        print(json.dumps({"schemaVersion": 1, "kind": "invalid", "ok": False, "reason": "probe_kind"}))
    else:
        print(json.dumps(collect(selected_kind)))
