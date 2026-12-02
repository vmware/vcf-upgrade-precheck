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
"""Read native commonsvcs trust-store and known-hosts health without mutations."""
import datetime
import http.client
import json
import socket

ENDPOINTS = (
    ("trust_store", "/appliancemanager/trustStore/health"),
    ("known_hosts", "/appliancemanager/ssh/knownHosts/health"),
)
MAX_RESPONSE_BYTES = 65536
REQUEST_TIMEOUT_SECONDS = 10


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("DUPLICATE_FIELD")
        result[key] = value
    return result


def read_health(identifier, path):
    finding = {"Id": identifier, "NativeStatus": "", "FailureFiles": [], "CollectionErrorCode": ""}
    connection = http.client.HTTPConnection("localhost", 7100, timeout=REQUEST_TIMEOUT_SECONDS)
    try:
        connection.request("GET", path, headers={"Accept": "application/json"})
        response = connection.getresponse()
        if response.status != 200:
            finding["CollectionErrorCode"] = "HTTP_STATUS_{}".format(response.status)
            return finding
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("OVERSIZED_RESPONSE")
        health = json.loads(body, object_pairs_hook=unique_object)
        if not isinstance(health, dict) or not isinstance(health.get("status"), str):
            raise ValueError("INVALID_HEALTH_RESPONSE")
        failures = health.get("failures")
        if not isinstance(failures, list) or any(not isinstance(item, str) or not item.strip() for item in failures):
            raise ValueError("INVALID_FAILURE_LIST")
        finding["NativeStatus"] = health["status"]
        finding["FailureFiles"] = failures
    except (OSError, http.client.HTTPException):
        finding["CollectionErrorCode"] = "REQUEST_FAILED"
    except (ValueError, TypeError, UnicodeError):
        finding["CollectionErrorCode"] = "INVALID_RESPONSE"
    finally:
        connection.close()
    return finding


def collect():
    return {
        "SchemaVersion": 1,
        "ApplianceName": socket.gethostname(),
        "ObservedUtc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "Findings": [read_health(identifier, path) for identifier, path in ENDPOINTS],
    }


if __name__ == "__main__":
    print(json.dumps(collect(), separators=(",", ":")))
