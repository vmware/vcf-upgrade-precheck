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
#region AriaDiskHelpers
function ConvertTo-VcfUpgradePrecheckAriaDiskNodeDetail {
    <#
        .SYNOPSIS
        Maps one Aria node's `df -h` outcome to a report host detail.
        .DESCRIPTION
        Preserves unavailable VMware Tools as Skipped, collection failures as Warning and full
        mounts as Fail. Other outcomes keep their evaluated status and parsed disk rows.
        .PARAMETER HostName
        Appliance name shown in the report.
        .PARAMETER Outcome
        Result of Test-VcfUpgradePrecheckAriaNodeDiskSpace.
        .PARAMETER Product
        Friendly product name for the report.
        .OUTPUTS
        [PSCustomObject] with HostName, Product, Status, Detail and, when evaluated, DiskUsage.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAriaDiskNodeDetail -HostName 'ops01' -Outcome $outcome -Product 'Aria Operations'
        .NOTES
        Performs no guest operations.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [PSObject]$Outcome,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product
    )

    if ($Outcome.CommandResult) {
        if ($Outcome.CommandResult.ErrorCategory -eq 'ToolsNotRunning') {
            $nodeStatus = 'Skipped'
            $nodeDetail = "This check cannot run without VMware Tools running on the target appliance, so the check skipped this node. $($Outcome.CommandResult.ErrorMessage)"
        } else {
            $nodeStatus = 'Warning'
            $nodeDetail = $Outcome.CommandResult.ErrorMessage
        }
        return [PSCustomObject]@{ HostName = $HostName; Product = $Product; Status = $nodeStatus; Detail = $nodeDetail }
    }

    $nodeStatus = switch ($Outcome.Status) {
        'Full'  { 'Fail' }
        'Error' { 'Warning' }
        default { $Outcome.Status }
    }
    return [PSCustomObject]@{
        HostName  = $HostName
        Product   = $Product
        Status    = $nodeStatus
        Detail    = $Outcome.Detail
        DiskUsage = $Outcome.Rows
    }
}
function Get-VcfUpgradePrecheckAriaDiskMountThreshold {
    <#
        .SYNOPSIS
        Returns the monitored mounts and utilization thresholds for an Aria appliance profile.
        .DESCRIPTION
        Standard covers /, /storage/db, /storage/core and /storage/log. Operations warns above 80%
        on every reported file system, per Broadcom KB 318408. Logs allows /storage/core up to 97%
        (by design, Broadcom KB 395747) and warns above 90% on every other file system. Vidm warns above 90% on every
        reported file system and fails at 100%. Networks requires 12 GB available on /
        and flags a separate /boot mount at legacy capacity (Broadcom KBs 409323 and 372215).
        .PARAMETER Profile
        Standard, Operations (any file system at 80%), Logs (/storage/core at 97%, others at 90%), Vidm (any file system at 90%), or Networks.
        .OUTPUTS
        [System.Collections.Specialized.OrderedDictionary] keyed by mount path with WarnPercent and FailPercent.
        .EXAMPLE
        $thresholds = Get-VcfUpgradePrecheckAriaDiskMountThreshold -Profile Standard
        .NOTES
        Mounts absent from an appliance are skipped by the node evaluator. A '*' key applies its
        thresholds to every mount without its own entry.
    #>

    [CmdletBinding()]
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Standard', 'Operations', 'Logs', 'Networks', 'Vidm')] [String]$Profile
    )

    $thresholds = [ordered]@{ '/' = @{ WarnPercent = 90; FailPercent = 100 } }
    if ($Profile -eq 'Operations') {
        return [ordered]@{ '*' = @{ WarnPercent = 80; FailPercent = 100 } }
    }
    if ($Profile -eq 'Logs') {
        return [ordered]@{
            '/storage/core' = @{ WarnPercent = 97; FailPercent = 100 }
            '*'             = @{ WarnPercent = 90; FailPercent = 100 }
        }
    }
    if ($Profile -eq 'Vidm') {
        return [ordered]@{ '*' = @{ WarnPercent = 90; FailPercent = 100 } }
    }
    if ($Profile -eq 'Networks') {
        $thresholds['/'].MinFreeGB = 12
        $thresholds['/'].Required = $true
        $thresholds['/boot'] = @{ WarnPercent = 90; FailPercent = 100; LegacyCapacityBytes = 256MB }
    } else {
        $thresholds['/storage/db'] = @{ WarnPercent = 80; FailPercent = 100 }
        $thresholds['/storage/core'] = @{ WarnPercent = 97; FailPercent = 100 }
        $thresholds['/storage/log'] = @{ WarnPercent = 90; FailPercent = 100 }
    }
    return $thresholds
}
function Test-VcfUpgradePrecheckAriaGuestOsNodeDiskSpace {
    <#
        .SYNOPSIS
        Evaluates `df -h` on one configured Aria appliance VM and projects the report host detail.
        .DESCRIPTION
        Node evaluator for Invoke-VcfUpgradePrecheckAriaGuestOsNode. Runs Test-VcfUpgradePrecheckAriaNodeDiskSpace
        against the VM name and maps the outcome with ConvertTo-VcfUpgradePrecheckAriaDiskNodeDetail.
        .PARAMETER Credential
        Appliance guest credential.
        .PARAMETER MountThresholds
        Ordered mount thresholds from Get-VcfUpgradePrecheckAriaDiskMountThreshold.
        .PARAMETER Product
        Friendly product name for the report.
        .PARAMETER VCenterFqdn
        Connected vCenter that manages the appliance VM.
        .PARAMETER VmName
        Appliance VM name in vCenter.
        .OUTPUTS
        [PSCustomObject] host detail for the node.
        .EXAMPLE
        Test-VcfUpgradePrecheckAriaGuestOsNodeDiskSpace -Credential $credential -MountThresholds $thresholds -Product 'Aria Operations' -VCenterFqdn 'vc.example.com' -VmName 'ops01'
        .NOTES
        Reads current utilization only.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [System.Collections.Specialized.OrderedDictionary]$MountThresholds,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $outcome = Test-VcfUpgradePrecheckAriaNodeDiskSpace -VCenterFqdn $VCenterFqdn -Fqdn $VmName -VmName $VmName `
        -Product $Product -Credential $Credential -MountThresholds $MountThresholds
    return ConvertTo-VcfUpgradePrecheckAriaDiskNodeDetail -HostName $VmName -Outcome $outcome -Product $Product
}
function Invoke-VcfUpgradePrecheckAriaDiskSpace {
    <#
        .SYNOPSIS
        Checks `df -h` utilization across the configured nodes of each Aria target.
        .DESCRIPTION
        Produces one VcfUpgradePrecheck.Result per target and one HostDetails row per configured VM. A target
        without a vCenter or VM name is skipped before resolving guest credentials.
        .PARAMETER CheckId
        Catalog check ID.
        .PARAMETER Component
        Product display name.
        .PARAMETER Context
        Current VcfUpgradePrecheck context.
        .PARAMETER DisplayName
        Optional friendly result name.
        .PARAMETER Endpoints
        Product endpoints from the context.
        .PARAMETER Profile
        Standard, Operations or Logs root-account check, or Networks support-account check.
        .PARAMETER TargetCommand
        Product target helper that connects to and returns the known targets; not called on VCF 9.
        .OUTPUTS
        [Object[]] of VcfUpgradePrecheck.Result objects.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckAriaDiskSpace -CheckId 'aria_ops_disk_space' -Component 'Aria Operations' -Context $context -DisplayName '' -Endpoints $context.AriaOpsEndpoints -Profile Standard -TargetCommand 'Get-VcfUpgradePrecheckAriaOpsTarget'
        .NOTES
        Keeps product connection handling in each product's target helper.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Component,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Endpoints,
        [Parameter(Mandatory = $true)] [ValidateSet('Standard', 'Operations', 'Logs', 'Networks', 'Vidm')] [String]$Profile,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$TargetCommand
    )

    $startedAt = Get-Date
    if ($Context.Mode -eq 'VCF9') {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped -Component $Component -DisplayName $DisplayName `
            -Detail 'Legacy appliance disk data does not establish VCF 9.0 source and target runtime capacity.' `
            -SkipReasonTag 'Not applicable to VCF 9.0' -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    $targets = @(& $TargetCommand -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Skipped `
            -Detail "$Component is not deployed in this environment." -SkipReasonTag "$Component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $Component
    }

    $severityByStatus = @{ Fail = 4; Warning = 3; Pass = 2; Skipped = 1 }
    $credentialUsername = if ($Profile -eq 'Networks') { 'support' } else { 'root' }
    $nodeParameters = @{ MountThresholds = (Get-VcfUpgradePrecheckAriaDiskMountThreshold -Profile $Profile); Product = $Component }
    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance disk space checks' `
            -CheckId $CheckId -Component $Component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints $Endpoints -StartedAt $startedAt -Target $target -Username $credentialUsername
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $Component -Context $Context `
            -Credential $prepared.Credential -Endpoint $prepared.Endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaGuestOsNodeDiskSpace' `
            -NodeNames @($prepared.NodeNames) -NodeParameters $nodeParameters)

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $CheckId -Component $Component `
            -DetailPrefix 'Checked disk space on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }
    return @($results)
}
function Test-VcfUpgradePrecheckAriaNodeDiskSpace {

    <#
        .SYNOPSIS
        Runs and evaluates `df -h` for a single Aria appliance node's guest OS credential.

        .DESCRIPTION
        Resolves the appliance's short VM name from
        -Fqdn, runs `df -h` via Invoke-VcfApplianceCommand (guest operations through vCenter, not
        a direct SSH session), and parses the result with ConvertFrom-VcfUpgradePrecheckDfOutput.
        `tmpfs`/`shm`/`overlay` filesystem rows are dropped before evaluation and before being
        returned in Rows - these are container-managed in-memory or per-container overlay
        mounts on the appliance, not disk space a reader can act on.

        Evaluates used-space percentage on each of /, /storage/db, /storage/core, and /storage/log
        against -MountThresholds. A mount not present on the appliance (e.g. products without a
        separate /storage/db volume) is skipped. If none of the monitored mounts is present,
        the result warns because no disk utilization could be evaluated.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Fqdn
        Appliance FQDN as registered in SDDC Manager, or the VM name when -VmName is supplied. Its hostname
        label is used as the vCenter VM name unless -VmName is supplied.

        .PARAMETER VmName
        Optional vCenter inventory VM name. When omitted, the hostname label of -Fqdn is used.

        .PARAMETER Product
        Friendly product name for diagnostic logging.

        .PARAMETER Credential
        Guest OS credential (e.g. root) to authenticate the guest operation.

        .PARAMETER MountThresholds
        Ordered hashtable keyed by mount path, each value a hashtable with WarnPercent (used% at
        which to report Warning) and FailPercent (used% at which to report Full/blocking failure).
        A mount may also carry MinFreeGB; Available below that many GB reports Full. A '*' key
        applies its thresholds to every reported mount that has no entry of its own.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaNodeDiskSpace -Credential $credential -Fqdn 'ops.example.com' -MountThresholds $thresholds -Product 'Aria Operations' -VCenterFqdn 'vc.example.com'
        .NOTES
        Malformed utilization remains Warning; proven full mounts retain precedence.

        .OUTPUTS
        [PSCustomObject] with Fqdn, Status ('Pass'/'Warning'/'Full'/'Error'), Detail, and Rows
        (parsed df output, empty on failure) properties. Each Rows entry carries its own Status
        ('Pass'/'Warning'/'Fail') for monitored mounts, 'N/A' for mounts outside -MountThresholds.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [System.Collections.Specialized.OrderedDictionary]$MountThresholds,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Product,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $false)] [String]$VmName = ''
    )

    $vmName = if ($VmName) { $VmName } else { ($Fqdn -split '\.')[0] }
    $commandResult = Invoke-VcfApplianceCommand -VmName $vmName -Server $VCenterFqdn -Fqdn $Fqdn `
        -Credential $Credential -ScriptText 'df -h'

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            Fqdn          = $Fqdn
            Status        = 'Error'
            Detail        = "Could not retrieve disk space data. $($commandResult.ErrorMessage)"
            CommandResult = $commandResult
            Rows          = @()
        }
    }

    $diskRows = @(ConvertFrom-VcfUpgradePrecheckDfOutput -ScriptOutput $commandResult.ScriptOutput |
        Where-Object { $_.Filesystem -notin @('tmpfs', 'shm', 'overlay') })
    if ($diskRows.Count -eq 0) {
        return [PSCustomObject]@{
            Fqdn          = $Fqdn
            Status        = 'Error'
            Detail        = '"df -h" returned no parseable output.'
            CommandResult = $null
            Rows          = @()
        }
    }

    $rows = @($diskRows | ForEach-Object {
        [PSCustomObject]@{
            Filesystem  = $_.Filesystem
            Size        = $_.Size
            Used        = $_.Used
            Available   = $_.Available
            UsedPercent = $_.UsedPercent
            MountedOn   = $_.MountedOn
            Status      = 'N/A'
        }
    })

    $monitorAll = $MountThresholds.Contains('*')
    $monitoredMounts = @($diskRows | Where-Object { $monitorAll -or $MountThresholds.Contains($_.MountedOn) })
    if ($monitoredMounts.Count -eq 0) {
        return [PSCustomObject]@{
            Fqdn          = $Fqdn
            Status        = 'Warning'
            Detail        = "Could not evaluate disk utilization. None of the monitored mount points appeared in the output (`"$($MountThresholds.Keys -join '", "')`")."
            CommandResult = $null
            Rows          = $rows
        }
    }

    $mountDetails = [System.Collections.Generic.List[String]]::new()
    $worstStatus = 'Pass'
    foreach ($path in $MountThresholds.Keys) {
        if ($MountThresholds[$path].Required -and $path -notin $monitoredMounts.MountedOn) {
            $worstStatus = 'Warning'
            $mountDetails.Add("Could not verify free space on $path because the mount was absent from the disk report.")
        }
    }
    $statusRank = @{ Pass = 0; Warning = 1; Full = 2 }
    foreach ($mount in $monitoredMounts) {
        $usedPercent = 0
        if ($mount.UsedPercent -isnot [String] -or $mount.UsedPercent -cnotmatch '^[0-9]+%$' -or
            -not [Int]::TryParse($mount.UsedPercent.TrimEnd('%'), [Ref]$usedPercent)) {
            Write-LogMessage -Type WARNING -Message "Could not parse a nonnegative integer used-space percentage for `"$($mount.MountedOn)`" on $Product (`"$Fqdn`")."
            $mountDetails.Add("Could not determine utilization for $($mount.MountedOn). The reported value was `"$($mount.UsedPercent)`".")
            if ($statusRank['Warning'] -gt $statusRank[$worstStatus]) {
                $worstStatus = 'Warning'
            }
            foreach ($row in @($rows | Where-Object { $_.MountedOn -eq $mount.MountedOn })) {
                $row.Status = 'Warning'
            }
            continue
        }
        $thresholds = if ($MountThresholds.Contains($mount.MountedOn)) { $MountThresholds[$mount.MountedOn] } else { $MountThresholds['*'] }
        if ($usedPercent -ge $thresholds.FailPercent) {
            $mountStatus = 'Full'
            $mountDetails.Add("$($mount.MountedOn) is at $usedPercent% utilization (full).")
        } elseif ($usedPercent -gt $thresholds.WarnPercent) {
            $mountStatus = 'Warning'
            $mountDetails.Add("$($mount.MountedOn) is at $usedPercent% utilization, above the recommended maximum of $($thresholds.WarnPercent)%.")
        } else {
            $mountStatus = 'Pass'
            $mountDetails.Add("$($mount.MountedOn) is at $usedPercent% utilization.")
        }
        if ($thresholds.ContainsKey('MinFreeGB')) {
            $freeGB = [Math]::Round((ConvertTo-VcfUpgradePrecheckByte -Size ([String]$mount.Available)) / 1GB, 2)
            if ($freeGB -lt $thresholds.MinFreeGB) {
                $mountStatus = 'Full'
                $mountDetails.Add("$($mount.MountedOn) has only $freeGB GB available. At least $($thresholds.MinFreeGB) GB is required.")
            }
        }
        if ($thresholds.ContainsKey('LegacyCapacityBytes')) {
            $capacity = ConvertTo-VcfUpgradePrecheckByte -Size ([String]$mount.Size)
            if ($capacity -eq 0) {
                if ($mountStatus -eq 'Pass') { $mountStatus = 'Warning' }
                $mountDetails.Add("Could not verify the capacity of $($mount.MountedOn).")
            } elseif ($capacity -le $thresholds.LegacyCapacityBytes) {
                if ($mountStatus -eq 'Pass') { $mountStatus = 'Warning' }
                $mountDetails.Add("$($mount.MountedOn) has legacy capacity ($($mount.Size)). Contact Broadcom Support for boot partition expansion before upgrading (KB 372215).")
            }
        }
        if ($statusRank[$mountStatus] -gt $statusRank[$worstStatus]) {
            $worstStatus = $mountStatus
        }
        $rowStatus = if ($mountStatus -eq 'Full') { 'Fail' } else { $mountStatus }
        foreach ($row in @($rows | Where-Object { $_.MountedOn -eq $mount.MountedOn })) {
            $row.Status = $rowStatus
        }
    }

    return [PSCustomObject]@{
        Fqdn          = $Fqdn
        Status        = $worstStatus
        Detail        = ($mountDetails -join ' ')
        CommandResult = $null
        Rows          = $rows
    }
}
#endregion
