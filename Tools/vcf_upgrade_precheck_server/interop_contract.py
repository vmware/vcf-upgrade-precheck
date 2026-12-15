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
"""Shape rules for interop dataset files, driven by Data/InteropDataContract.json.

Mirrors Private/InteropDataContract.ps1: the same contract file and the same rules, so a bundle that
passes at build time and at install time also passes in the PowerShell loader. Each function returns a
list of problem messages (empty when the data is acceptable) and never raises on bad data."""

import datetime
import json
import re
from pathlib import Path

CONTRACT_PATH = Path(__file__).resolve().parent.parent.parent / "Data" / "InteropDataContract.json"
MAX_PROBLEMS = 20
_MAX_INTEGER = 2 ** 63 - 1
_VERSION_MARKER = re.compile(r"\d{4}\.\d{2}\.\d{2}-\d{6}")
_ALIAS_VERSION = re.compile(r"[0-9]+(\.[0-9]+){2,3}")
_ALIAS_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")


def load_interop_contract(path=None):
    """Return the parsed contract, or None when the file is missing or is not a valid contract."""
    try:
        contract = json.loads(Path(path or CONTRACT_PATH).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(contract, dict) or contract.get("contractVersion") != 1 or not isinstance(contract.get("datasets"), dict):
        return None
    return contract


def _is_integer(value):
    return isinstance(value, int) and not isinstance(value, bool) and abs(value) <= _MAX_INTEGER


def _is_text(value):
    return isinstance(value, str) and value.strip() != ""


def _release_problems(release, location):
    if not isinstance(release, dict):
        return [f"{location} is not an object."]
    problems = []
    if not _is_text(release.get("version")):
        problems.append(f"{location} has no version text.")
    if not _is_integer(release.get("id")):
        problems.append(f"{location} has an id that is not a whole number.")
    if not _is_integer(release.get("gaDate")) or release["gaDate"] < 0:
        problems.append(f"{location} has a gaDate that is not a non-negative whole number.")
    status = release.get("status")
    if status is not None and (not _is_integer(status) or status not in (1, 2, 3)):
        problems.append(f"{location} has a status of '{status}'; only null, 1, 2 and 3 are understood.")
    if release.get("footnotes") is not None and not isinstance(release["footnotes"], str):
        problems.append(f"{location} has footnotes that are not text.")
    return problems


def _upgrade_product_problems(row, location):
    if not isinstance(row, dict):
        return [f"{location} is not an object."]
    problems = []
    if not _is_text(row.get("version")):
        problems.append(f"{location} has no version text.")
    if not _is_integer(row.get("id")):
        problems.append(f"{location} has an id that is not a whole number.")
    if not _is_integer(row.get("gaDate")):
        problems.append(f"{location} has a gaDate that is not a whole number.")
    for flag in ("genGuided", "techGuided"):
        if row.get(flag) is not None and not isinstance(row[flag], bool):
            problems.append(f"{location} has a {flag} value that is not true or false.")
    if not isinstance(row.get("releases"), list):
        problems.append(f"{location} has no releases list.")
        return problems
    for index, release in enumerate(row["releases"]):
        problems.extend(_release_problems(release, f"{location} release {index}"))
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _product_matrix_problems(data, rule):
    if not isinstance(data, dict):
        return ["The file is not a JSON object."]
    problems = []
    if not isinstance(data.get("id"), str) or data["id"] != rule["productId"]:
        problems.append(f"The product id is '{data.get('id')}', expected '{rule['productId']}'.")
    if not _is_text(data.get("name")):
        problems.append("The product name is missing.")
    rows = data.get("upgradeProducts")
    if not isinstance(rows, list):
        problems.append("There is no upgradeProducts list.")
        return problems
    if len(rows) < rule["minUpgradeProducts"]:
        problems.append(f"upgradeProducts has {len(rows)} rows; at least {rule['minUpgradeProducts']} are required.")
    seen = set()
    for index, row in enumerate(rows):
        problems.extend(_upgrade_product_problems(row, f"upgradeProducts[{index}]"))
        version = row.get("version") if isinstance(row, dict) else None
        if rule.get("uniqueUpgradeProductVersions") and isinstance(version, str):
            if version in seen:
                problems.append(f"upgradeProducts[{index}] repeats the version '{version}'.")
            seen.add(version)
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _valid_date(text):
    if not isinstance(text, str) or not _ALIAS_DATE.fullmatch(text):
        return False
    try:
        datetime.date.fromisoformat(text)
    except ValueError:
        return False
    return True


def _alias_map_problems(data, rule):
    if not isinstance(data, dict):
        return ["The file is not a JSON object."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for name, value in data.items():
        if not isinstance(value, dict):
            problems.append(f"'{name}' is not an object.")
        elif not isinstance(value.get("Version"), str) or not _ALIAS_VERSION.fullmatch(value["Version"]):
            problems.append(f"'{name}' has a Version that is not a dotted number.")
        elif value.get("ReleaseDate") is not None and not _valid_date(value["ReleaseDate"]):
            problems.append(f"'{name}' has a ReleaseDate that is neither empty nor yyyy-MM-dd.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


_CPU_ESX_VERSION = re.compile(r"[0-9]+\.[0-9]+")


def _blank(value):
    return not isinstance(value, str) or not value.strip()


def _cpu_series_problems(data, rule):
    if not isinstance(data, list):
        return ["The file is not a JSON array."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for index, entry in enumerate(data, start=1):
        patterns = entry.get("NumberPatterns") if isinstance(entry, dict) else None
        versions = entry.get("SupportedEsx") if isinstance(entry, dict) else None
        if not isinstance(entry, dict):
            problems.append(f"Entry {index} is not an object.")
        elif _blank(entry.get("Series")):
            problems.append(f"Entry {index} has no Series name.")
        elif _blank(entry.get("Vendor")):
            problems.append(f"'{entry['Series']}' has no Vendor.")
        elif not isinstance(patterns, list) or not patterns or any(_blank(item) for item in patterns):
            problems.append(f"'{entry['Series']}' has NumberPatterns that are not a non-empty list of text.")
        elif not isinstance(versions, list) or not versions or any(
            not isinstance(item, str) or not _CPU_ESX_VERSION.fullmatch(item) for item in versions
        ):
            problems.append(f"'{entry['Series']}' has SupportedEsx that is not a non-empty list of major.minor versions.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _cpu_deprecation_problems(data, rule):
    if not isinstance(data, list):
        return ["The file is not a JSON array."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for index, entry in enumerate(data, start=1):
        patterns = entry.get("NumberPatterns") if isinstance(entry, dict) else None
        if not isinstance(entry, dict):
            problems.append(f"Entry {index} is not an object.")
        elif _blank(entry.get("Series")):
            problems.append(f"Entry {index} has no Series name.")
        elif _blank(entry.get("Vendor")):
            problems.append(f"'{entry['Series']}' has no Vendor.")
        elif entry.get("Status") not in ("Deprecated", "Discontinued"):
            problems.append(f"'{entry['Series']}' has a Status that is neither Deprecated nor Discontinued.")
        elif not isinstance(patterns, list) or not patterns or any(_blank(item) for item in patterns):
            problems.append(f"'{entry['Series']}' has NumberPatterns that are not a non-empty list of text.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _esx_release_list_problems(value):
    return not isinstance(value, list) or not value or any(
        not isinstance(item, str) or not _CPU_ESX_VERSION.fullmatch(item) for item in value
    )


def _text_list_problem(value):
    return not isinstance(value, list) or any(not isinstance(item, str) for item in value)


def _esx_io_problems(data, rule):
    if not isinstance(data, list):
        return ["The file is not a JSON array."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for index, entry in enumerate(data, start=1):
        if not isinstance(entry, dict):
            problems.append(f"Entry {index} is not an object.")
        elif _blank(entry.get("Uuid")):
            problems.append(f"Entry {index} has no Uuid.")
        elif _blank(entry.get("Model")):
            problems.append(f"'{entry['Uuid']}' has no Model.")
        elif _esx_release_list_problems(entry.get("SupportedEsx")):
            problems.append(f"'{entry['Uuid']}' has SupportedEsx that is not a non-empty list of major.minor versions.")
        elif not isinstance(entry.get("Releases"), dict):
            problems.append(f"'{entry['Uuid']}' has Releases that is not an object.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _esx_memory_tier_problems(data, rule):
    problems = _esx_io_problems(data, rule)
    if problems:
        return problems
    for entry in data:
        for field in ("Vid", "Did", "Svid", "Ssid"):
            if not isinstance(entry.get(field), str) or not re.fullmatch(r"[0-9a-f]{4}", entry[field]):
                problems.append(f"'{entry['Uuid']}' has invalid {field}.")
        for field in ("ProductId", "Capacity", "Restricted", "RefreshSignature"):
            if not isinstance(entry.get(field), str):
                problems.append(f"'{entry['Uuid']}' has invalid {field}.")
        for release, rows in entry["Releases"].items():
            if not re.fullmatch(r"[0-9]+\.[0-9]+", release) or not isinstance(rows, list) or not rows:
                problems.append(f"'{entry['Uuid']}' has invalid release rows.")
                continue
            for row in rows:
                if not isinstance(row, dict):
                    problems.append(f"'{entry['Uuid']}' has a non-object certification row.")
                    continue
                for field in ("Driver", "Version", "MinimumFirmware", "Notes", "DriverType"):
                    if not isinstance(row.get(field), str):
                        problems.append(f"'{entry['Uuid']}' has invalid row {field}.")
                if _text_list_problem(row.get("Firmware")):
                    problems.append(f"'{entry['Uuid']}' has invalid row Firmware.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _esx_server_problems(data, rule):
    if not isinstance(data, list):
        return ["The file is not a JSON array."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for index, entry in enumerate(data, start=1):
        if not isinstance(entry, dict):
            problems.append(f"Entry {index} is not an object.")
        elif _blank(entry.get("Uuid")):
            problems.append(f"Entry {index} has no Uuid.")
        elif _blank(entry.get("Vendor")):
            problems.append(f"'{entry['Uuid']}' has no Vendor.")
        elif _blank(entry.get("Model")):
            problems.append(f"'{entry['Uuid']}' has no Model.")
        elif _esx_release_list_problems(entry.get("SupportedEsx")):
            problems.append(f"'{entry['Uuid']}' has SupportedEsx that is not a non-empty list of major.minor versions.")
        elif _text_list_problem(entry.get("CpuSeries")):
            problems.append(f"'{entry['Uuid']}' has CpuSeries that is not a list of text.")
        elif _text_list_problem(entry.get("Bios")):
            problems.append(f"'{entry['Uuid']}' has Bios that is not a list of text.")
        elif "BiosByRelease" in entry:
            listings = entry["BiosByRelease"]
            if not isinstance(listings, dict):
                problems.append(f"'{entry['Uuid']}' has BiosByRelease that is not an object.")
            else:
                for release, revisions in listings.items():
                    if (not re.fullmatch(r"[0-9]+\.[0-9]+(?: U[1-9][0-9]*)?", release)
                            or not isinstance(revisions, list)
                            or any(_blank(revision) for revision in revisions)):
                        problems.append(f"'{entry['Uuid']}' has an invalid BiosByRelease listing for '{release}'.")
                        break
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _vendor_alias_problems(data, rule):
    if not isinstance(data, dict):
        return ["The file is not a JSON object."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for name, value in data.items():
        if _blank(value):
            problems.append(f"'{name}' does not map to a partner name.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _snapshot_dates_problems(data, rule):
    if not isinstance(data, dict):
        return ["The file is not a JSON object."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    for name, value in data.items():
        if not _valid_date(value):
            problems.append(f"'{name}' is not a yyyy-MM-dd date.")
        if len(problems) >= MAX_PROBLEMS:
            break
    return problems


def _version_marker_problems(data, rule):
    if isinstance(data, dict) and isinstance(data.get("version"), str) and _VERSION_MARKER.fullmatch(data["version"]):
        return []
    return ["The version marker is not yyyy.MM.dd-HHmmss."]


def _esx_io_lifecycle_problems(data, rule):
    if not isinstance(data, list):
        return ["The file is not a JSON array."]
    problems = []
    if len(data) < rule["minEntries"]:
        problems.append(f"The file has {len(data)} entries; at least {rule['minEntries']} are required.")
    counts = {status: 0 for status in rule["minStatusEntries"]}
    attachments = {"Restricted": "ESX_9.0-Restricted_Devices.xlsx", "EndOfLife": "ESX_9.0_End_of_Life_Devices.xlsx"}
    dispositions = ("Restricted", "Removed", "Disabled", "DeviceNotClaimed", "StillClaimsDevice", "Unspecified")
    seen = set()
    for entry in data:
        if not isinstance(entry, dict):
            problems.append("Lifecycle entry is not an object.")
        else:
            status = entry.get("Status")
            if not isinstance(status, str) or status not in attachments:
                problems.append("Lifecycle entry has invalid Status.")
            else:
                counts[status] += 1
            for field in ("Driver", "Scope", "Status", "DriverDisposition", "Vendor", "Model", "DeviceType", "ProductId", "Vid", "Did", "Svid", "Ssid"):
                if not isinstance(entry.get(field), str):
                    problems.append(f"Lifecycle entry has invalid {field}.")
            if entry.get("AffectedEsx") != ["9.0"]:
                problems.append("Lifecycle entry has invalid AffectedEsx; only documented ESX 9.0 scope is allowed.")
            if not isinstance(entry.get("Driver"), str) or not re.fullmatch(r"[a-z][a-z0-9_]*", entry["Driver"]):
                problems.append("Lifecycle entry has invalid Driver.")
            disposition = entry.get("DriverDisposition")
            if disposition not in dispositions or (status == "Restricted") != (disposition == "Restricted"):
                problems.append("Lifecycle entry has invalid DriverDisposition.")
            identity = [entry.get(field) for field in ("Vid", "Did", "Svid", "Ssid")]
            complete = all(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{4}", value) for value in identity)
            empty = all(value == "" for value in identity)
            if not complete and not (empty and disposition in ("Removed", "Disabled")):
                problems.append("Lifecycle entry has invalid PCI identity.")
            scope = entry.get("Scope")
            if scope not in ("Device", "Driver") or (scope == "Driver" and (not empty or disposition not in ("Removed", "Disabled"))):
                problems.append("Lifecycle entry has invalid Scope.")
            if scope == "Device" and (not _is_text(entry.get("Vendor")) or (not _is_text(entry.get("Model")) and not complete)):
                problems.append("Lifecycle device has no Vendor or Model.")
            source = entry.get("Source")
            if not isinstance(source, dict):
                problems.append("Lifecycle entry has invalid Source.")
            else:
                if source.get("ArticleUrl") != "https://knowledge.broadcom.com/external/article/391170/deprecated-devices-in-esxi-90-and-implic.html":
                    problems.append("Lifecycle Source has invalid ArticleUrl.")
                expected = attachments.get(status) if isinstance(status, str) else None
                if expected is None or source.get("Attachment") != expected:
                    problems.append("Lifecycle Source has invalid Attachment.")
                for field, pattern in (("AttachmentId", r"[0-9]+"), ("Sha256", r"[0-9a-f]{64}")):
                    if not isinstance(source.get(field), str) or not re.fullmatch(pattern, source[field]):
                        problems.append(f"Lifecycle Source has invalid {field}.")
                if not _is_text(source.get("Sheet")) or not isinstance(source.get("Note"), str) or not _is_integer(source.get("Row")) or source["Row"] < 1:
                    problems.append("Lifecycle Source has invalid Sheet, Row or Note.")
                if not _valid_date(source.get("RetrievedDate")):
                    problems.append("Lifecycle Source has invalid RetrievedDate.")
                if all(isinstance(source.get(field), str) for field in ("Attachment", "Sheet")) and _is_integer(source.get("Row")) and isinstance(scope, str):
                    key = (source["Attachment"], source["Sheet"], source["Row"], scope)
                    if key in seen:
                        problems.append("Lifecycle entry has duplicate source location.")
                    seen.add(key)
        if len(problems) >= MAX_PROBLEMS:
            break
    for status, minimum in rule["minStatusEntries"].items():
        if counts[status] < minimum:
            problems.append(f"Lifecycle {status} has fewer than {minimum} entries.")
    return problems


def _vmware_tools_matrix_problems(data, rule):
    if (
        not isinstance(data, dict)
        or not _is_integer(data.get("toolsProductId"))
        or data["toolsProductId"] != 139
        or not isinstance(data.get("targets"), dict)
    ):
        return ["Expected a VMware Tools matrix with toolsProductId 139 and a targets object."]
    for target, minimum in rule["minTargetReleases"].items():
        releases = data["targets"].get(target)
        if not isinstance(releases, list) or len(releases) < minimum:
            return [f"{target} must contain at least {minimum} target releases."]
        target_ids = set()
        for release in releases:
            if (
                not isinstance(release, dict)
                or not _is_integer(release.get("id"))
                or release["id"] <= 0
                or release["id"] in target_ids
                or not _is_text(release.get("version"))
            ):
                return [f"{target} contains an invalid or duplicate target release."]
            release_id = release["id"]
            target_ids.add(release_id)
            tools = release.get("tools")
            minimum_tools = rule["minToolsReleases"]
            if not isinstance(tools, list) or len(tools) < minimum_tools:
                return [f"{target} release {release_id} must contain at least {minimum_tools} Tools releases."]
            tools_ids = set()
            for cell in tools:
                if (
                    not isinstance(cell, dict)
                    or not _is_integer(cell.get("id"))
                    or cell["id"] <= 0
                    or cell["id"] in tools_ids
                    or not _is_text(cell.get("version"))
                    or not _is_integer(cell.get("status"))
                    or cell["status"] not in (1, 2, 3, 4)
                    or "footnotes" not in cell
                    or (cell["footnotes"] is not None and not isinstance(cell["footnotes"], str))
                ):
                    return [f"{target} release {release_id} contains an invalid or duplicate Tools release."]
                tools_ids.add(cell["id"])
    return []


_KIND_CHECKS = {
    "productMatrix": _product_matrix_problems,
    "vmwareToolsMatrix": _vmware_tools_matrix_problems,
    "aliasMap": _alias_map_problems,
    "cpuSeriesList": _cpu_series_problems,
    "cpuDeprecationList": _cpu_deprecation_problems,
    "esxIoList": _esx_io_problems,
    "esxIoLifecycleList": _esx_io_lifecycle_problems,
    "esxMemoryTierList": _esx_memory_tier_problems,
    "esxServerList": _esx_server_problems,
    "vendorAliasMap": _vendor_alias_problems,
    "snapshotDates": _snapshot_dates_problems,
    "versionMarker": _version_marker_problems,
}


def _reject_constant(name):
    raise ValueError(f"{name} is not valid JSON")


def dataset_problems(dataset, file_name, content, contract):
    """Return the problems found in one dataset file (bytes or text) against the contract."""
    rule = (contract["datasets"].get(dataset) or {}).get(file_name)
    if not isinstance(rule, dict):
        return [f"{dataset}/{file_name} is not described by the interop data contract."]
    try:
        text = content.decode("utf-8") if isinstance(content, (bytes, bytearray)) else content
        data = json.loads(text, parse_constant=_reject_constant)
    except (ValueError, RecursionError):
        return [f"{dataset}/{file_name} is not valid JSON."]
    check = _KIND_CHECKS.get(rule.get("kind"))
    found = check(data, rule) if check else [f"The contract kind '{rule.get('kind')}' is not supported."]
    return [f"{dataset}/{file_name}: {problem}" for problem in found]


def bundle_content_problems(files, contract, *, allow_unknown_files=False):
    """Return the problems found in a whole bundle: files maps 'datasets/<Dataset>/<File>' to content.

    Required files must be present and known files must be valid. Publishers also reject unknown files."""
    problems = []
    expected = set()
    for dataset, rules in contract["datasets"].items():
        for file_name, rule in rules.items():
            path = f"datasets/{dataset}/{file_name}"
            expected.add(path)
            if path not in files:
                if rule.get("optional") is not True:
                    problems.append(f"{path} is required by the contract but is not in the bundle.")
            else:
                problems.extend(dataset_problems(dataset, file_name, files[path], contract))
    if not allow_unknown_files:
        problems.extend(f"{path} is not described by the interop data contract." for path in sorted(set(files) - expected))
    return problems
