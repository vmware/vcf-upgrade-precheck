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
"""Validation of user-supplied partner check parameter values."""

import re

_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")
_MAX_STRING_LENGTH = 256


def _value_error(definition: dict, value) -> str | None:
    name = definition["name"]
    kind = definition["type"]
    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            return f"{name} must be a whole number."
        if value < definition["minimum"]:
            return f"{name} must be at least {definition['minimum']}."
        if value > definition["maximum"]:
            return f"{name} must be at most {definition['maximum']}."
        return None
    if kind == "boolean":
        return None if isinstance(value, bool) else f"{name} must be true or false."
    if not isinstance(value, str):
        return f"{name} must be text."
    if len(value) > _MAX_STRING_LENGTH or _CONTROL_CHARACTERS.search(value):
        return f"{name} must be at most {_MAX_STRING_LENGTH} characters without control characters."
    return None


def validate_parameter_values(definitions: list[dict], values) -> tuple[dict, list[str]]:
    """Returns the values that differ from their defaults and any errors."""
    if not isinstance(values, dict):
        return {}, ["values must be a JSON object."]
    by_name = {definition["name"]: definition for definition in definitions}
    errors = [f"{name} is not a declared parameter." for name in values if name not in by_name]
    overrides = {}
    for name, value in values.items():
        if name not in by_name:
            continue
        error = _value_error(by_name[name], value)
        if error:
            errors.append(error)
        elif value != by_name[name]["default"] or type(value) is not type(by_name[name]["default"]):
            overrides[name] = value
    return overrides, errors


def has_only_invalid_parameter_overrides(diagnostics: list, check_id: str) -> bool:
    """True when the package is invalid solely because of its saved parameter overrides."""
    prefix = f"parameterValues.{check_id}."
    issues = [
        issue
        for entry in diagnostics
        if entry.get("id") == check_id and entry.get("state") == "InvalidPackage"
        for issue in entry.get("issues", [])
    ]
    return bool(issues) and all(
        issue.get("sourceFile") == "extensions.json" and str(issue.get("propertyPath", "")).startswith(prefix)
        for issue in issues
    )
