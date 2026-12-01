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
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
# DEALINGS IN THE SOFTWARE.
#
# =============================================================================

#Requires -Version 7.4

<#
.SYNOPSIS
    Manually installs the VcfUpgradePrecheck PowerShell module cross-platform.

.DESCRIPTION
    Copies VcfUpgradePrecheck.psd1, VcfUpgradePrecheck.psm1, this installer script, Config, Data, PublicDocs,
    Examples, Private, and Tools into the first path in $env:PSModulePath for the current
    platform (Windows, Linux, or macOS).
    The installed Private and Tools directories are deleted before copying so files removed
    in a newer release cannot linger and override current functions.
    Validates the installed manifest before completing. Python __pycache__ directories
    are excluded from the copy.

    If the module is currently loaded in the session it is removed before the files
    are overwritten and reloaded afterward, so the in-memory version matches what was
    just installed.

    Once installed to $env:PSModulePath, PowerShell auto-imports the module the first time
    any of its commands is used in a session. No $PROFILE changes are needed - do not add
    'Import-Module VcfUpgradePrecheck' to $PROFILE, since eagerly loading ~80 check files on every
    shell startup is noticeably slower than PowerShell's built-in auto-import on first use.

    Prerequisites:
      - PowerShell 7.4 or newer (enforced by #Requires).
      - VCF.PowerCLI 9.0 or newer must already be installed.
      - Python 3.13 or newer, for the bundled web interface.

.PARAMETER SourcePath
    Path to the directory containing the module source files. Defaults to the
    directory containing this script ($PSScriptRoot), which is correct both when
    running directly from a cloned repository and when running from an expanded
    release ZIP.

.EXAMPLE
    .\Install-VcfUpgradePrecheckModule.ps1

    Installs from the script's own directory.

.EXAMPLE
    .\Install-VcfUpgradePrecheckModule.ps1 -SourcePath "~/Downloads/VcfUpgradePrecheck"

    Installs from a custom source directory.

.NOTES
    After installation, run 'Initialize-VcfUpgradePrecheck' once, then 'Start-VcfUpgradePrecheckServer' to
    launch the web interface. PowerShell auto-imports the module on first use - no
    profile line needed.
#>
[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$SourcePath = $PSScriptRoot
)

$itemsToCopy = @("VcfUpgradePrecheck.psd1", "VcfUpgradePrecheck.psm1", "Install-VcfUpgradePrecheckModule.ps1", "Config", "Data", "PublicDocs", "Examples", "Private", "Tools")
$directoriesToReplace = @("Private", "Tools")

try {
    if (-not (Test-Path -Path $SourcePath -PathType Container)) {
        throw [System.IO.DirectoryNotFoundException]::new("Source directory not found at '$SourcePath'.")
    }

    $pathSeparator = [System.IO.Path]::PathSeparator
    $basePath = ($env:PSModulePath -split $pathSeparator)[0]
    $installPath = Join-Path -Path $basePath -ChildPath "VcfUpgradePrecheck"

    Write-Host 'Installing VCF Upgrade PreCheck...'
    Write-Verbose "Source directory: $SourcePath"
    Write-Verbose "Install directory: $installPath"

    # Unload the module if it is currently in the session so the files can be
    # overwritten and the reloaded copy is consistent with what was just installed.
    $loadedModule = Get-Module -Name "VcfUpgradePrecheck" -ErrorAction SilentlyContinue
    if ($null -ne $loadedModule) {
        Write-Verbose "Unloading currently loaded module (version $($loadedModule.Version))..."
        Remove-Module -Name "VcfUpgradePrecheck" -Force -ErrorAction Stop
    }

    if (-not (Test-Path -Path $installPath)) {
        Write-Verbose "Creating module directory..."
        New-Item -Path $installPath -ItemType Directory -Force | Out-Null
    }

    foreach ($item in $itemsToCopy) {
        $itemSource = Join-Path -Path $SourcePath -ChildPath $item

        if (-not (Test-Path -Path $itemSource)) {
            Write-Host "  [SKIP] $item - not found at source." -ForegroundColor Yellow
            continue
        }

        if ($item -in $directoriesToReplace) {
            $installedItem = Join-Path -Path $installPath -ChildPath $item
            if (Test-Path -Path $installedItem) {
                Remove-Item -Path $installedItem -Recurse -Force -ErrorAction Stop
            }
        }

        Write-Verbose "  Copying $item..."
        # Exclude Python bytecode cache directories that may exist in a development checkout.
        Copy-Item -Path $itemSource -Destination $installPath -Recurse -Force -Exclude "__pycache__"
        # Copy-Item -Exclude does not recurse into subdirectories; remove any copied __pycache__ explicitly.
        Get-ChildItem -Path (Join-Path -Path $installPath -ChildPath $item) -Filter "__pycache__" -Recurse -Directory -ErrorAction SilentlyContinue |
            Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
    }

    # Unblock all copied files on Windows so execution policy does not block the module
    # after installation when the source was downloaded from the internet (ZIP or clone).
    # Unblock-File throws on macOS/Linux (unsupported cmdlet), so only run it on Windows.
    if ($IsWindows) {
        Write-Verbose "Unblocking installed module files (Windows execution policy)..."
        Get-ChildItem -Path $installPath -Recurse -File -ErrorAction SilentlyContinue |
            ForEach-Object { Unblock-File -Path $_.FullName -ErrorAction SilentlyContinue }
    }

    Write-Verbose "Validating module manifest..."
    $manifestPath = Join-Path -Path $installPath -ChildPath "VcfUpgradePrecheck.psd1"
    $installedModule = Test-ModuleManifest -Path $manifestPath -ErrorAction Stop

    # Reload the module into the current session so the caller can use it immediately
    # without opening a new shell. Import errors are non-fatal - the files are on disk
    # and the user can reload manually if a dependency like VCF.PowerCLI is absent.
    Write-Verbose "Importing module into current session..."
    try {
        Import-Module -Name $manifestPath -Force -ErrorAction Stop
        Write-Verbose "Loaded VcfUpgradePrecheck $($installedModule.Version)."
    } catch {
        Write-Host "  Import skipped: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "  Run 'Import-Module VcfUpgradePrecheck' manually once all prerequisites are met." -ForegroundColor Yellow
    }

    Write-Host "Installation complete. Installed VCF Upgrade PreCheck $($installedModule.Version) to $installPath." -ForegroundColor Green
    Write-Host 'Setup requires VCF.PowerCLI 9.0 or newer and Python 3.13 or newer.'
    Write-Verbose 'PowerCLI installation guide: https://developer.broadcom.com/powercli/installation-guide'
    Write-Verbose 'Python downloads: https://www.python.org/downloads/'
    Write-Host '1. Run Initialize-VcfUpgradePrecheck to check prerequisites and set up the workspace.'
    Write-Host '2. After setup succeeds, run Start-VcfUpgradePrecheckServer to open the web interface.'
}
catch {
    Write-Host ""
    Write-Host "Installation failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
