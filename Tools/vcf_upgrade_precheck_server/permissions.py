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
"""Owner-only workspace permissions, shared by standalone startup and persistence."""

import json
import os
import stat
import subprocess
import sys
from pathlib import Path

from vcf_upgrade_precheck_server.paths import _MODULE_PSD1, _NO_WINDOW_KWARGS

_PERMISSION_BATCH_SIZE = 128
WORKSPACE_DIRECTORIES = ('Config', 'Data', 'Docs', 'Findings', 'Logs', 'Run', 'Tools', 'Extensions', 'LogBundleMappings')
_WINDOWS_PERMISSIONS_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$request = [Console]::In.ReadToEnd() | ConvertFrom-Json
$settings = Join-Path -Path (Split-Path -Parent $request.module) -ChildPath 'Private/Settings.ps1'
. $settings
if ($request.workspace) {
    $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $request.workspace -Force
    $pending = [Collections.Generic.Stack[String]]::new()
    foreach ($name in $request.directories) {
        $directory = Join-Path -Path $request.workspace -ChildPath $name
        $null = New-VcfUpgradePrecheckOwnerOnlyDirectory -Path $directory -Force
        $pending.Push($directory)
    }
    if ($request.tokenFileName) {
        $tokenPath = Join-Path -Path $request.workspace -ChildPath ('Run/' + $request.tokenFileName)
        if (-not [IO.File]::Exists($tokenPath)) {
            [IO.File]::Open($tokenPath, [IO.FileMode]::CreateNew).Dispose()
        }
    }
    $batchSize = 128
    while ($pending.Count -gt 0) {
        $directory = $pending.Pop()
        $batch = [Collections.Generic.List[String]]::new()
        Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop | ForEach-Object {
            $batch.Add($_.FullName)
            if ($_.PSIsContainer) { $pending.Push($_.FullName) }
            if ($batch.Count -eq $batchSize) {
                Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $batch.ToArray()
                $batch.Clear()
            }
        }
        if ($batch.Count -gt 0) { Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $batch.ToArray() }
    }
} else {
    Set-VcfUpgradePrecheckOwnerOnlyAccess -Path $request.paths
}
"""


def _windows_permissions(request) -> None:
    """Run only the permission helpers, without loading checks or PowerCLI."""
    result = subprocess.run(
        ['pwsh', '-NoLogo', '-NoProfile', '-NonInteractive', '-Command', _WINDOWS_PERMISSIONS_SCRIPT],
        input=json.dumps({'module': str(_MODULE_PSD1), **request}),
        text=True, encoding='utf-8', capture_output=True, timeout=120, **_NO_WINDOW_KWARGS,
    )
    if result.returncode:
        details = (result.stderr or result.stdout or 'No PowerShell error output was captured.').strip()[:2000]
        raise OSError(f'Could not enforce owner-only workspace ACLs (PowerShell exit code {result.returncode}): {details}')


def protect_paths(paths) -> None:
    """Repair existing paths, reject links and stop if permissions cannot be verified."""
    paths = list(paths)
    for path in paths:
        attributes = path.lstat()
        if stat.S_ISLNK(attributes.st_mode) or getattr(attributes, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise OSError(f'Workspace path must not be a symbolic link or reparse point: {path}')
        if not stat.S_ISDIR(attributes.st_mode) and not stat.S_ISREG(attributes.st_mode):
            raise OSError(f'Unsupported workspace file type: {path}')
        if sys.platform != 'win32':
            mode = 0o700 if stat.S_ISDIR(attributes.st_mode) or attributes.st_mode & stat.S_IXUSR else 0o600
            if stat.S_IMODE(attributes.st_mode) != mode:
                os.chmod(path, mode)
                if stat.S_IMODE(path.stat().st_mode) != mode:
                    raise OSError(f'Could not verify owner-only permissions: {path}')
    if sys.platform == 'darwin' and paths:
        for offset in range(0, len(paths), _PERMISSION_BATCH_SIZE):
            batch = paths[offset:offset + _PERMISSION_BATCH_SIZE]
            subprocess.run(['chmod', '-N', *(str(path.absolute()) for path in batch)],
                           check=True, capture_output=True)
    if sys.platform == 'win32' and paths:
        for offset in range(0, len(paths), _PERMISSION_BATCH_SIZE):
            _windows_permissions({'paths': [str(path) for path in paths[offset:offset + _PERMISSION_BATCH_SIZE]]})


def private_directories(paths) -> list[Path]:
    """Create sibling directories, repairing existing and newly created paths once each."""
    paths = list(dict.fromkeys(paths))
    existing = [path for path in paths if path.exists() or path.is_symlink()]
    existing_set = set(existing)
    protect_paths(existing)
    for path in paths:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    protect_paths([path for path in paths if path not in existing_set])
    return paths


def private_directory(path: Path) -> Path:
    """Create or repair one directory without changing its ancestors."""
    return private_directories([path])[0]


def secure_workspace(base_directory: Path, *, token_file_name: str | None = None) -> None:
    """Repair application directories and existing contents before serving requests."""
    if sys.platform == 'win32':
        request = {'workspace': str(base_directory), 'directories': WORKSPACE_DIRECTORIES}
        if token_file_name:
            request['tokenFileName'] = token_file_name
        _windows_permissions(request)
        return
    private_directory(base_directory)
    workspace_directories = private_directories(base_directory / name for name in WORKSPACE_DIRECTORIES)
    for directory in workspace_directories:
        for parent, directories, files in os.walk(directory, followlinks=False, onerror=_walk_error):
            protect_paths([Path(parent) / name for name in directories + files])


def _walk_error(error) -> None:
    """Keep directory-enumeration failures from silently skipping private artifacts."""
    raise error


def private_file(path: Path) -> None:
    """Create an empty private file or repair an existing file before writing."""
    if path.exists() or path.is_symlink():
        protect_paths([path])
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    os.close(descriptor)
    protect_paths([path])
