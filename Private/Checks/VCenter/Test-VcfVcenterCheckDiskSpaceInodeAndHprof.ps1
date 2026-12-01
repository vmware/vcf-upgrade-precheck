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
function Get-VcfUpgradePrecheckFilesystemUsageAssessment {
    <#
        .SYNOPSIS
        Assesses one filesystem using independently collected capacity and inode measurements.
        .DESCRIPTION
        Missing capacity or missing or invalid inode usage fails verification. A non-root filesystem
        that reports zero total inodes and no usage percentage is assessed on capacity alone.
        The /storage/archive partition is exempt from the space warning because it is designed to
        fill; its inode usage is still assessed.
        .PARAMETER Data
        Parsed capacity and inode measurements for this mount point.
        .PARAMETER MountPoint
        Filesystem mount point reported by the appliance.
        .OUTPUTS
        [PSCustomObject] Report row and an optional finding for the check detail.
        .EXAMPLE
        Get-VcfUpgradePrecheckFilesystemUsageAssessment -Data @{ SpacePercent = 45; FreePercent = 55; InodePercent = 10 } -MountPoint '/'
        .NOTES
        Capacity measurements come from the validated byte counts in the guest-command parser.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNull()] [Hashtable]$Data,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$MountPoint
    )

    $spacePercent = $null; $freePercent = $null; $inodePercent = $null
    $hasSpace = $Data.ContainsKey('SpacePercent') -and $Data.ContainsKey('FreePercent')
    $hasInodes = $null -ne $Data.InodePercent -and $Data.InodePercent -ge 0 -and $Data.InodePercent -le 100
    $hasInodeAccounting = $MountPoint -eq '/' -or -not $Data.InodesNotApplicable
    if ($hasSpace) { $spacePercent = $Data.SpacePercent; $freePercent = $Data.FreePercent }
    if ($hasInodes) { $inodePercent = $Data.InodePercent }
    $status = 'Pass'
    if ($MountPoint -eq '/' -and $hasSpace) {
        if ($freePercent -lt 15) { $status = 'Fail' }
        elseif ($freePercent -lt 20) { $status = 'Warning' }
    } elseif ($hasSpace -and $MountPoint -ne '/storage/archive' -and $spacePercent -ge 80) { $status = 'Warning' }
    if ($hasInodes -and $inodePercent -ge 80 -and $status -eq 'Pass') { $status = 'Warning' }
    $finding = ''
    $missingInodes = $hasInodeAccounting -and -not $hasInodes
    if (-not $hasSpace -or $missingInodes) {
        $status = 'Fail'
        $missing = @()
        if (-not $hasSpace) { $missing += 'capacity' }
        if ($missingInodes) { $missing += 'inode usage' }
        $finding = "${MountPoint}: Could not verify filesystem $($missing -join ' and ') [Fail]"
    } elseif ($status -ne 'Pass' -and $hasInodes) {
        $finding = "$MountPoint (space): $freePercent% free, inode: $inodePercent% used [$status]"
    } elseif ($status -ne 'Pass') {
        $finding = "$MountPoint (space): $freePercent% free [$status]"
    }
    $row = [PSCustomObject]@{ MountedOn = $MountPoint; SpaceUsedPercent = $spacePercent; SpaceFreePercent = $freePercent; InodeUsedPercent = $inodePercent; Status = $status }
    return [PSCustomObject]@{ Row = $row; Finding = $finding }
}
function Get-VcfUpgradePrecheckDiskSpaceInodeAndHprofResult {

    <#
        .SYNOPSIS
        Runs and evaluates the disk space/inode/hprof guest command for a single vCenter appliance.

        .DESCRIPTION
        Shared body for Test-VcfVcenterCheckDiskSpaceInodeAndHprof, called once per vCenter FQDN
        with -Server set to the management vCenter (SDDC-Manager-managed appliances) or the
        appliance's own FQDN (self-managed, e.g. an Aria-only vCenter). Runs byte-based `df`, an inode query, and a
        `.hprof` scan via
        Invoke-VcfApplianceCommand against -Server, using -Credential, and flags any filesystem at
        or above 80% inode utilization or any leftover heap dump file. Root free space passes at 20% or more, warns at 15% to below 20%, and fails below 15%; other filesystems except /storage/archive warn at 80% space usage. Incomplete filesystem measurements fail verification.

        .PARAMETER VmName
        Short VM name of the vCenter appliance (its FQDN's hostname label).

        .PARAMETER Server
        FQDN of the vCenter to run the guest operation through - the management vCenter for an
        SDDC-Manager-managed appliance, or the appliance's own FQDN when it is a self-managed
        Aria-only vCenter.

        .PARAMETER Fqdn
        Optional appliance FQDN enabling the VM lookup fallbacks when -VmName is not in inventory.

        .PARAMETER Credential
        GuestOS root credential for the target appliance.

        .OUTPUTS
        [PSCustomObject] with Status ('Pass'/'Warning'/'Fail'/'Skipped'), Detail, Rows, and
        (only on Skipped) SkipReasonTag properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckDiskSpaceInodeAndHprofResult -VmName 'vc01' -Server 'vc01.example.com' -Credential (Get-Credential -UserName 'root')

        .NOTES
        Capacity collection reports mount target, total bytes, and available bytes; inode collection
        reports the mount target, utilization percentage, and total inode count.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Fqdn = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $Server -Fqdn $Fqdn -Credential $Credential `
        -ScriptText 'df -B1 --output=target,size,avail || exit $?; echo "---INODES---"; df --output=target,ipcent,itotal || exit $?; echo "---HPROF---"; find / -xdev -name "*.hprof" 2>/dev/null'

    if (-not $commandResult.Success) {
        if ($commandResult.ErrorCategory -eq 'ToolsNotRunning') {
            $detail = "This check cannot run without VMware Tools running on the target appliance - skipped for now. $($commandResult.ErrorMessage)"
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = $detail; SkipReasonTag = 'VMware Tools not running'; Rows = @() }
        }
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $commandResult.ErrorMessage; Rows = @() }
    }

    $sections = $commandResult.ScriptOutput -split '---INODES---|---HPROF---'
    if ($sections.Count -ne 3) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Filesystem command output is incomplete.'; Rows = @() }
    }
    $filesystemData = @{}
    $flagged = [System.Collections.Generic.List[String]]::new()

    foreach ($line in ($sections[0] -split "`n")) {
        $line = $line.Trim()
        if (-not $line) { continue }
        $parts = $line -split '\s+'
        if ($parts.Count -lt 3) { continue }
        $mountPoint = $parts[0]
        $capacity = 0L
        $available = 0L
        if ([Int64]::TryParse($parts[1], [Ref]$capacity) -and [Int64]::TryParse($parts[2], [Ref]$available) -and
            $capacity -gt 0 -and $available -ge 0 -and $available -le $capacity) {
            $freePercent = [Math]::Round(100.0 * $available / $capacity, 2, [MidpointRounding]::AwayFromZero)
            $filesystemData[$mountPoint] = @{ SpacePercent = [Math]::Round(100 - $freePercent, 2); FreePercent = $freePercent }
        }
    }

    foreach ($line in ($sections[1] -split "`n")) {
        $line = $line.Trim()
        if (-not $line) { continue }
        $parts = $line -split '\s+'
        if ($parts.Count -ne 3) { continue }
        $mountPoint = $parts[0]
        $totalInodes = 0L
        if (-not [Int64]::TryParse($parts[2], [Ref]$totalInodes) -or $totalInodes -lt 0) { continue }
        if (-not $filesystemData[$mountPoint]) { $filesystemData[$mountPoint] = @{} }
        if ($totalInodes -eq 0 -and $parts[1] -eq '-') {
            $filesystemData[$mountPoint]['InodesNotApplicable'] = $true
            continue
        }
        $percent = 0
        if ($totalInodes -gt 0 -and $parts[1].EndsWith('%') -and [Int32]::TryParse($parts[1].TrimEnd('%'), [Ref]$percent)) {
            $filesystemData[$mountPoint]['InodePercent'] = $percent
        }
    }

    if (-not $filesystemData.ContainsKey('/') -or -not $filesystemData['/'].ContainsKey('FreePercent')) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Root filesystem capacity and available space could not be read.'; Rows = @() }
    }

    $hprofFiles = @($sections[2] -split "`n" | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() })

    $rows = @($filesystemData.Keys | ForEach-Object {
        $assessment = Get-VcfUpgradePrecheckFilesystemUsageAssessment -Data $filesystemData[$_] -MountPoint $_
        if ($assessment.Finding) { $flagged.Add($assessment.Finding) }
        $assessment.Row
    })

    $detailParts = [System.Collections.Generic.List[String]]::new()
    if ($flagged.Count -gt 0) {
        $detailParts.Add("Filesystem readiness findings: $($flagged -join '; ')")
    }
    if ($hprofFiles.Count -gt 0) {
        $detailParts.Add("Found $($hprofFiles.Count) heap dump file(s): $($hprofFiles -join '; ')")
    }

    if ($detailParts.Count -gt 0) {
        $status = if ('Fail' -in $rows.Status) { 'Fail' } else { 'Warning' }
        return [PSCustomObject]@{ Status = $status; Detail = ($detailParts -join ' '); Rows = $rows }
    }

    return [PSCustomObject]@{ Status = 'Pass'; Detail = 'Root free space is at least 20%. Other filesystem usage and measured inode usage are below 80%. No heap dumps were found.'; Rows = $rows }
}
function Test-VcfVcenterCheckDiskSpaceInodeAndHprof {

    <#
        .SYNOPSIS
        Checks disk space and inode utilization on the vCenter appliance's filesystems, and scans
        for leftover Java heap-dump (.hprof) files.

        .DESCRIPTION
        Executes guest commands via Invoke-VcfApplianceCommand on every vCenter appliance VM known
        to VcfUpgradePrecheck - both vCenters SDDC Manager manages and vCenters SDDC Manager does not manage
        but that an Aria component references (Context.AriaOnlyVCenterFqdns) - to inspect
        filesystem capacity, inode utilization, and leftover Java heap dump (.hprof) files in a
        single appliance execution per vCenter.

        Disk Space and Inode Evaluation:
        - Reads filesystem capacity, available bytes, and inode usage using GNU `df --output`.
        - Root free space passes at 20% or more, warns at 15% to below 20%, and fails below 15%.
        - Other filesystems warn at 80% disk utilization, except /storage/archive, which is designed to fill; all filesystems warn at 80% inode utilization.

        Heap Dump Scanning:
        - Executes `find / -xdev -name '*.hprof' 2>/dev/null` to identify leftover heap dumps from prior
          service crashes.
        - Any detected .hprof files raise a Warning status and list the file paths in the result detail.

        Target Addressing:
        - A vCenter managed by SDDC Manager has its appliance VM on management domain compute, so
          the guest command is run through the management vCenter (Get-VcfUpgradePrecheckPrimaryVCenterFqdn).
        - A vCenter in Context.AriaOnlyVCenterFqdns is self-managed (its appliance VM runs on its
          own compute), so the guest command is run through the appliance's own FQDN instead, and
          its root credential is resolved via Get-VcfUpgradePrecheckComponentCredential's Aria-aware branch
          (Get-VcfUpgradePrecheckAriaVCenterRootCredential) rather than the SDDC Manager credentials API.
        - Evaluates each vCenter and delegates per-domain result aggregation to
          Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_disk_space_inode_and_hprof_check'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $managementVCenterFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $catalogEntry.validationCriteria -Remediation (Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode) -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId $checkId -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        $isAriaOnly = $Context.AriaOnlyVCenterFqdns.ContainsKey($VCenterFqdn)
        $server = if ($isAriaOnly) { $VCenterFqdn } else { $managementVCenterFqdn }
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
        $rootCredential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username 'root'
        $vmName = ($VCenterFqdn -split '\.')[0]
        return Get-VcfUpgradePrecheckDiskSpaceInodeAndHprofResult -VmName $vmName -Server $server -Fqdn $VCenterFqdn -Credential $rootCredential
    }
}
