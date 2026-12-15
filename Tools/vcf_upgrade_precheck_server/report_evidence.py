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
"""Shared validation rules for serialized check findings."""

RESULT_VERDICTS = ("pass", "warning", "fail", "error", "skipped")
DIAGNOSTIC_CHECK_IDS = frozenset({
    "domain_scope_validation", "sddc_manager_connection", "sddc_manager_root_validation", "scan_execution",
})


def result_verdict(row):
    """Return the canonical verdict for a recognized top-level finding."""
    value = row.get("Status") if isinstance(row, dict) else None
    if isinstance(value, str):
        verdict = value.casefold()
        if verdict in RESULT_VERDICTS:
            return verdict
    return None


def result_check_id(row):
    value = row.get("CheckId") if isinstance(row, dict) else None
    return value if isinstance(value, str) and value.strip() else None


def is_valid_result(row):
    return result_check_id(row) is not None and result_verdict(row) is not None


def result_matches_plan(row, planned):
    check_id = result_check_id(row)
    verdict = result_verdict(row)
    return verdict is not None and (check_id in planned or
                                   (check_id in DIAGNOSTIC_CHECK_IDS and verdict == "error"))


def scope_exclusions(scope):
    """Return validated exclusions, or None when the scope is malformed."""
    if not isinstance(scope, dict):
        return None
    exclusions = scope.get("excludedAreas", [])
    if not isinstance(exclusions, list):
        return None
    for exclusion in exclusions:
        if not isinstance(exclusion, dict):
            return None
        area, count = exclusion.get("area"), exclusion.get("checkCount", 0)
        if not isinstance(area, str) or not area.strip() or type(count) is not int or count < 0:
            return None
    return exclusions


def is_blocking_failure(row):
    """Recognize Boolean and historical string flags consistently across reports."""
    if result_verdict(row) != "fail":
        return False
    flag = row.get("Blocking")
    return flag is True or (isinstance(flag, str) and flag.casefold() == "true")
