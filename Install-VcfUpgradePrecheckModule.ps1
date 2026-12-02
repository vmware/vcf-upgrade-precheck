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
    Installs the module into VcfUpgradePrecheck/<version> under the first
    directory in PSModulePath. The version comes from the source manifest.
    Older version directories remain available for rollback.

    Moves files from a legacy flat installation to a backup beside the module
    directory. Validates the new copy before replacing any installed files.
    Python bytecode caches are omitted.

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

$moduleName = 'VcfUpgradePrecheck'
$manifestName = "$moduleName.psd1"
$legacyItems = @($manifestName, "$moduleName.psm1", "Install-VcfUpgradePrecheckModule.ps1", 'Config', 'Data', 'PublicDocs', 'Examples', 'Private', 'Tools')
$stagingPath = $null

try {
    $sourceManifestPath = Join-Path -Path $SourcePath -ChildPath $manifestName
    $sourceManifest = Import-PowerShellDataFile -LiteralPath $sourceManifestPath -ErrorAction Stop
    $version = [Version]$sourceManifest.ModuleVersion
    if ($null -eq $version) {
        throw [System.InvalidOperationException]::new("ModuleVersion is required in '$sourceManifestPath'.")
    }

    $basePath = ($env:PSModulePath -split [IO.Path]::PathSeparator)[0]
    $modulePath = Join-Path -Path $basePath -ChildPath $moduleName
    if ((Test-Path -LiteralPath $basePath -PathType Container) -and -not (Test-Path -LiteralPath $modulePath)) {
        $existingModulePaths = @(Get-ChildItem -LiteralPath $basePath -Directory -ErrorAction Stop | Where-Object Name -EQ $moduleName)
        if ($existingModulePaths.Count -gt 1) {
            throw [System.InvalidOperationException]::new("Multiple directories for $moduleName exist under '$basePath'. Resolve the duplicate module directories before installing.")
        }
        if ($existingModulePaths.Count -eq 1) {
            $modulePath = $existingModulePaths[0].FullName
        }
    }
    $installPath = Join-Path -Path $modulePath -ChildPath $version.ToString()
    $manifestPath = Join-Path -Path $installPath -ChildPath $manifestName
    $legacyManifestPath = Join-Path -Path $modulePath -ChildPath $manifestName
    $hasLegacyInstall = Test-Path -LiteralPath $legacyManifestPath -PathType Leaf

    $galleryMetadataPath = Join-Path -Path $installPath -ChildPath 'PSGetModuleInfo.xml'
    if (Test-Path -LiteralPath $galleryMetadataPath) {
        throw [System.InvalidOperationException]::new("PowerShell Gallery manages $moduleName $version at '$installPath'. Use your Gallery package manager to update or uninstall this version.")
    }

    Write-Host 'Installing VCF Upgrade PreCheck...'
    Write-Verbose "Source directory: $SourcePath"
    Write-Verbose "Install directory: $installPath"

    $transactionId = [Guid]::NewGuid().ToString('N')
    $stagingPath = Join-Path -Path $basePath -ChildPath ".$moduleName-staging-$transactionId"
    $replacementBackupPath = Join-Path -Path $basePath -ChildPath ".$moduleName-replaced-$transactionId"
    $legacyBackupPath = Join-Path -Path $basePath -ChildPath "$moduleName-legacy-$transactionId"
    New-Item -Path $stagingPath -ItemType Directory -Force -ErrorAction Stop | Out-Null

    $filesToCopy = @($manifestName, $sourceManifest.RootModule) + $sourceManifest.FileList |
        Select-Object -Unique
    $destinationDirectories = [System.Collections.Generic.HashSet[String]]::new()
    foreach ($relativePath in $filesToCopy) {
        $itemSource = Join-Path -Path $SourcePath -ChildPath $relativePath
        $destination = Join-Path -Path $stagingPath -ChildPath $relativePath
        $parentPath = Split-Path -LiteralPath $destination
        if ($destinationDirectories.Add($parentPath)) {
            New-Item -Path $parentPath -ItemType Directory -Force -ErrorAction Stop | Out-Null
        }
        Copy-Item -LiteralPath $itemSource -Destination $destination -ErrorAction Stop
        if ($IsWindows) {
            Unblock-File -LiteralPath $destination -ErrorAction Stop
        }
    }

    Write-Verbose 'Validating module manifest...'
    $stagedManifestPath = Join-Path -Path $stagingPath -ChildPath $manifestName
    $installedModule = Test-ModuleManifest -Path $stagedManifestPath -ErrorAction Stop

    $loadedModule = Get-Module -Name $moduleName
    if ($null -ne $loadedModule) {
        Remove-Module -Name $moduleName -Force -ErrorAction Stop
    }

    New-Item -Path $modulePath -ItemType Directory -Force -ErrorAction Stop | Out-Null
    $backedUpLegacyItems = [System.Collections.Generic.List[String]]::new()
    $hasReplacementBackup = $false
    try {
        if ($hasLegacyInstall) {
            New-Item -Path $legacyBackupPath -ItemType Directory -ErrorAction Stop | Out-Null
            foreach ($item in $legacyItems) {
                $legacyItemPath = Join-Path -Path $modulePath -ChildPath $item
                if (Test-Path -LiteralPath $legacyItemPath) {
                    Move-Item -LiteralPath $legacyItemPath -Destination $legacyBackupPath -ErrorAction Stop
                    $backedUpLegacyItems.Add($item)
                }
            }
        }

        if (Test-Path -LiteralPath $installPath) {
            [IO.Directory]::Move($installPath, $replacementBackupPath)
            $hasReplacementBackup = $true
        }
        [IO.Directory]::Move($stagingPath, $installPath)
    } catch {
        if ($hasReplacementBackup) {
            [IO.Directory]::Move($replacementBackupPath, $installPath)
        }
        foreach ($item in $backedUpLegacyItems) {
            Move-Item -LiteralPath (Join-Path -Path $legacyBackupPath -ChildPath $item) -Destination $modulePath -ErrorAction Stop
        }
        throw
    }

    if ($hasReplacementBackup) {
        Remove-Item -LiteralPath $replacementBackupPath -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($hasLegacyInstall) {
        Write-Host "Legacy installation backed up to '$legacyBackupPath'."
    }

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
finally {
    if ($stagingPath -and (Test-Path -LiteralPath $stagingPath)) {
        Remove-Item -LiteralPath $stagingPath -Recurse -Force -ErrorAction SilentlyContinue
    }
}
