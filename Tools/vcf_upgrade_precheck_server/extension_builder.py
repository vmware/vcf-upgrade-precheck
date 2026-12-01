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
"""Create a validated partner package without replacing existing files."""

import json
import os
from pathlib import Path

from vcf_upgrade_precheck_server.paths import _MODULE_PSD1


class ExtensionPackageConflict(Exception):
    """The requested package directory already exists."""


class ExtensionPackageConfigurationError(Exception):
    """The configured extension root cannot be used for package creation."""


def extension_root(base_directory: Path) -> Path:
    """Resolve the validated customer extension root for writes."""
    settings_path = base_directory / "Config" / "extensions.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8")) if settings_path.is_file() else {}
    root = Path(settings.get("extensionRoot", base_directory / "Extensions")).resolve()
    module_root = _MODULE_PSD1.parent.resolve()
    if root == module_root or module_root in root.parents:
        raise ExtensionPackageConfigurationError("The extension root must be outside the installed VCF Upgrade PreCheck module.")
    return root


_EXPORT_TEXT_SUFFIXES = frozenset({".ps1", ".psm1", ".psd1", ".json", ".md", ".txt", ".csv"})
_EXPORT_MAX_FILE_BYTES = 5 * 1024 * 1024


def list_extension_export_files(base_directory: Path) -> list:
    """Text files under the configured extension root (default Extensions/, or the extensionRoot
    override in Config/extensions.json) for the log bundle. Symlinks, oversized files and
    non-text suffixes are skipped; an unresolvable root yields no files."""
    try:
        root = extension_root(base_directory)
    except (ExtensionPackageConfigurationError, OSError, ValueError):
        return []
    if not root.is_dir():
        return []
    files = []
    for path in root.rglob("*"):
        if path.is_symlink() or not path.is_file() or path.suffix.lower() not in _EXPORT_TEXT_SUFFIXES:
            continue
        try:
            if path.stat().st_size > _EXPORT_MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        files.append(path)
    return sorted(files)


def create_extension_package(base_directory: Path, manifest: dict, package_id: str) -> Path:
    """Create one package directory exclusively with a Skipped starter check."""
    root = extension_root(base_directory)
    root.mkdir(parents=True, exist_ok=True)
    directory = root / package_id
    try:
        directory.mkdir()
    except FileExistsError as exc:
        raise ExtensionPackageConflict("A package with this ID already exists.") from exc
    manifest_path = directory / "manifest.json"
    script_path = directory / "check.ps1"
    starter_path = Path(__file__).with_name("extension_starter.ps1")
    try:
        with manifest_path.open("x", encoding="utf-8") as manifest_file:
            json.dump(manifest, manifest_file, indent=2, ensure_ascii=False)
            manifest_file.write("\n")
        with script_path.open("x", encoding="utf-8") as script_file:
            script_file.write(starter_path.read_text(encoding="utf-8"))
    except Exception:
        for path in (manifest_path, script_path):
            if path.is_file():
                path.unlink()
        os.rmdir(directory)
        raise
    return directory
