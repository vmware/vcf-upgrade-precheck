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
#Requires -Version 7.4

<#
    .SYNOPSIS
    Moves conflicting VMware PowerCLI 13.3 module folders out of the PowerShell module search path.
    .DESCRIPTION
    Run in a fresh PowerShell 7 window after closing VCF Upgrade PreCheck and other PowerCLI sessions.
    The script summarizes moves by module search directory and asks before moving folders.
    Each backup is placed beside its original module search directory on the same drive.
    Folders that contain multiple versions or use filesystem links require manual review.
    .PARAMETER Details
    Shows the full source and backup paths and the reason each folder was skipped.
    .EXAMPLE
    ./Backup-VcfPowerCliConflict.ps1
#>

[CmdletBinding()]
Param (
    [Parameter(Mandatory = $false)] [Switch]$Details
)

$moduleRoots = @($env:PSModulePath -split [IO.Path]::PathSeparator |
    Where-Object { $_ } | ForEach-Object { [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($_)) })
$runId = [Guid]::NewGuid().ToString('N')
$pathComparer = [StringComparer]::Ordinal
$pathComparison = [StringComparison]::Ordinal
if ($IsWindows) {
    $pathComparer = [StringComparer]::OrdinalIgnoreCase
    $pathComparison = [StringComparison]::OrdinalIgnoreCase
}
$moduleRootSet = [Collections.Generic.HashSet[String]]::new([String[]]$moduleRoots, $pathComparer)
$moduleRootPrefixes = @($moduleRoots | ForEach-Object {
    if ([IO.Path]::EndsInDirectorySeparator($_)) { $_ } else { $_ + [IO.Path]::DirectorySeparatorChar }
})

$getConflicts = {
    # PowerShell's default inventory hides an unversioned manifest if a versioned sibling exists.
    Get-Module -ListAvailable -All -Name 'VMware.*' -Refresh -ErrorAction Stop |
        Where-Object { $_.Version.Major -eq 13 -and $_.Version.Minor -eq 3 } |
        ForEach-Object {
            $folder = [IO.DirectoryInfo]::new($_.ModuleBase)
            $moduleFolder = $folder
            if ($folder.Name -eq $_.Version.ToString()) { $moduleFolder = $folder.Parent }
            if ($moduleFolder.Name -eq $_.Name -and $moduleRootSet.Contains($moduleFolder.Parent.FullName)) {
                [PSCustomObject]@{
                    Manifest = $_.Path
                    Version = $_.Version
                    Folder = $folder
                    ModuleFolder = $moduleFolder
                }
            }
        } | Sort-Object -Property Manifest -Unique -CaseSensitive:(-not $IsWindows)
}

$getMovePlan = {
    Param ([Object[]]$Conflicts, [Collections.Generic.List[String]]$Skipped)

    foreach ($conflict in $Conflicts) {
        $folder = $conflict.Folder
        $moduleFolder = $conflict.ModuleFolder
        $root = $moduleFolder.Parent.FullName
        if (($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($moduleFolder.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            ($moduleFolder.Parent.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            $Skipped.Add("Linked module folder at '$($conflict.Manifest)'.")
            continue
        }
        if ($folder.FullName -eq $moduleFolder.FullName -and
            (Get-ChildItem -LiteralPath $folder.FullName -Directory -Force -ErrorAction Stop | Where-Object { $_.Name -as [Version] } | Select-Object -First 1)) {
            $Skipped.Add("Unversioned 13.3 copy at '$($conflict.Manifest)'. Keep the versioned subfolders.")
            continue
        }

        $backupRoot = "${root}.PowerCLI-13.3-backup-$runId"
        $containingRoots = @($moduleRootPrefixes | Where-Object { $backupRoot.StartsWith($_, $pathComparison) })
        if ($moduleRootSet.Contains($backupRoot) -or $containingRoots.Count -gt 0) {
            $Skipped.Add("The backup for '$($conflict.Manifest)' would still be on the module search path.")
            continue
        }

        [PSCustomObject]@{
            Manifest = $conflict.Manifest
            Version = $conflict.Version
            Source = $folder.FullName
            Root = $root
            BackupRoot = $backupRoot
            Destination = Join-Path -Path $backupRoot -ChildPath ([IO.Path]::GetRelativePath($root, $folder.FullName))
        }
    }
}

$assertModulesUnloaded = {
    Param ([Object[]]$Plan)

    $sourcePaths = [Collections.Generic.HashSet[String]]::new([String[]]$Plan.Source, $pathComparer)
    $loadedConflicts = @(foreach ($module in Get-Module -All) {
        if (-not $module.ModuleBase) { continue }
        $folder = [IO.DirectoryInfo]::new($module.ModuleBase)
        while ($folder) {
            if ($sourcePaths.Contains($folder.FullName)) {
                "$($module.Name) $($module.Version) at '$($module.ModuleBase)'"
                break
            }
            $folder = $folder.Parent
        }
    })
    if ($loadedConflicts.Count -gt 0) {
        $quotedScript = $PSCommandPath -replace "['\u2018\u2019\u201A\u201B]", '$0$0'
        Write-Host 'Close VCF Upgrade PreCheck and all PowerCLI windows. In a new PowerShell 7 window, run the command below. On Windows, use Run as administrator for system-wide modules.'
        Write-Host "pwsh -NoProfile -File '$quotedScript'"
        $message = @(
            'This PowerShell session has already loaded modules from folders that need to be backed up.'
            $loadedConflicts
        ) -join [Environment]::NewLine
        throw [System.InvalidOperationException]::new($message)
    }
}

$conflicts = @(& $getConflicts)
if ($conflicts.Count -eq 0) {
    Write-Host 'No VMware PowerCLI 13.3 conflicts were found.'
    return
}
$skipped = [Collections.Generic.List[String]]::new()
$movePlan = @(& $getMovePlan $conflicts $skipped | Sort-Object -Property Source -Unique -CaseSensitive:(-not $IsWindows))

Write-Host "VMware PowerCLI 13.3 recovery"
Write-Host "Folders ready to back up: $($movePlan.Count)"
foreach ($group in $movePlan | Group-Object -Property Root -CaseSensitive:(-not $IsWindows)) {
    Write-Host "  $($group.Count) from $($group.Name)"
    Write-Host "    Backup folder: $($group.Group[0].BackupRoot)"
}
if ($Details) {
    foreach ($move in $movePlan) {
        Write-Host "  $($move.Source)`n    -> $($move.Destination)"
    }
}
if ($skipped.Count -gt 0) {
    Write-Host "Copies left in place for manual review: $($skipped.Count). Keep any versioned subfolders."
    if ($Details) { $skipped | ForEach-Object { Write-Host "  $_" } }
}
if (-not $Details) {
    Write-Host 'To see every path and why any copies were skipped, rerun the script with -Details.'
}
if ($movePlan.Count -eq 0) { return }
& $assertModulesUnloaded $movePlan
if ((Read-Host 'Type BACKUP to continue, or press Enter to cancel') -cne 'BACKUP') {
    Write-Host 'No folders were moved.'
    return
}

$currentConflicts = @(& $getConflicts)
$currentPlan = @(& $getMovePlan $currentConflicts ([Collections.Generic.List[String]]::new()) |
    Sort-Object -Property Source -Unique -CaseSensitive:(-not $IsWindows))
if ($currentPlan.Count -ne $movePlan.Count -or
    (Compare-Object -ReferenceObject $movePlan -DifferenceObject $currentPlan -Property Source, Manifest, Version -CaseSensitive:(-not $IsWindows))) {
    throw [System.InvalidOperationException]::new('The folders eligible for backup changed after the preview. Run the script again to review the current folders.')
}

& $assertModulesUnloaded $currentPlan
foreach ($parent in $movePlan.Destination | Split-Path -Parent | Sort-Object -Unique -CaseSensitive) {
    $null = [IO.Directory]::CreateDirectory($parent)
}
foreach ($move in $movePlan) {
    try {
        [IO.Directory]::Move($move.Source, $move.Destination)
        Write-Verbose "Backed up '$($move.Source)'."
    } catch {
        throw [System.IO.IOException]::new("Stopped at '$($move.Source)' while moving it to '$($move.Destination)'. Any folders already moved remain at the backup paths shown above. $($_.Exception.Message)", $_.Exception)
    }
}

Write-Host "Backup complete. Folders moved: $($movePlan.Count)."
$remaining = @(& $getConflicts)
if ($remaining.Count -gt 0) {
    Write-Warning "VMware PowerCLI 13.3 copies still need manual review: $($remaining.Count)."
    Write-Host 'Run the script again with -Details to review the remaining copies.'
} else {
    Write-Host 'The VMware PowerCLI 13.3 conflicts are cleared. Resolve any other prerequisite warnings, then rerun Initialize-VcfUpgradePrecheck in a fresh PowerShell 7 window.'
}
