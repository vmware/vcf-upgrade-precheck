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
function Format-VcfUpgradePrecheckVsanWitnessBuildNumber {
    <#
        .SYNOPSIS
        Formats a host's version and build as a single build number.
        .DESCRIPTION
        Joins the dotted version and the build, such as 9.0.0.25148086. Returns the build alone when no dotted version is available, and an empty string when the build is missing.
        .PARAMETER VMHost
        Optional host inventory object.
        .OUTPUTS
        [String] Display build number.
        .EXAMPLE
        Format-VcfUpgradePrecheckVsanWitnessBuildNumber -VMHost $vmHost
        .NOTES
        Display only. Build parity compares the Build property.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$VMHost
    )

    $build = [String]$VMHost.Build
    if ([String]::IsNullOrWhiteSpace($build)) { return '' }
    $version = [String]$VMHost.Version
    if ($version -match '^[0-9]+(\.[0-9]+){1,2}$') { return "$version.$build" }
    return $build
}
function New-VcfUpgradePrecheckVsanWitnessVersionRow {
    <#
        .SYNOPSIS
        Creates scalar witness build evidence for one host or one cluster.
        .DESCRIPTION
        Host rows carry both build numbers and a Pass or Fail match verdict. Cluster rows leave the host columns empty.
        .PARAMETER Cluster
        Owning cluster inventory object.
        .PARAMETER Detail
        Evidence or collection limitation.
        .PARAMETER Matched
        Pass or Fail build match for a host row. Omit for cluster rows.
        .PARAMETER Status
        Row verdict.
        .PARAMETER VMHost
        Optional data host inventory object.
        .PARAMETER Witness
        Optional configured witness host.
        .OUTPUTS
        [PSCustomObject] Scalar evidence row.
        .EXAMPLE
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Detail 'NotStretched' -Status Skipped
        .NOTES
        SDK objects are never included in report rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Cluster,
        [Parameter(Mandatory = $true)] [String]$Detail,
        [Parameter()] [ValidateSet('', 'Pass', 'Fail')] [String]$Matched = '',
        [Parameter(Mandatory = $true)] [ValidateSet('Pass', 'Warning', 'Fail', 'Skipped')] [String]$Status,
        [Parameter()] [AllowNull()] [PSObject]$VMHost,
        [Parameter()] [AllowNull()] [PSObject]$Witness
    )

    return [PSCustomObject]@{
        ClusterName = [String]$Cluster.Name
        HostName = [String]$VMHost.Name
        HostBuildNumber = Format-VcfUpgradePrecheckVsanWitnessBuildNumber -VMHost $VMHost
        WitnessName = [String]$Witness.Name
        WitnessBuildNumber = Format-VcfUpgradePrecheckVsanWitnessBuildNumber -VMHost $Witness
        Matched = $Matched
        Status = $Status
        Detail = $Detail
    }
}
function Get-VcfUpgradePrecheckVsanWitnessClusterRow {
    <#
        .SYNOPSIS
        Compares one configured witness with exact cluster members.
        .DESCRIPTION
        Uses endpoint-scoped inventory IDs and checks witness ownership. Emits one row per data host, plus cluster rows for topology problems. A stretched cluster with no witness assignment warns.
        .PARAMETER Config
        Native vSAN cluster configuration with an explicit enabled stretched state.
        .PARAMETER Hosts
        Host inventory from the same vCenter.
        .PARAMETER Server
        Explicit owning vCenter.
        .OUTPUTS
        [Object[]] Scalar data-host and cluster rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanWitnessClusterRow -Config $config -Hosts $hosts -Server 'vc.example.com'
        .NOTES
        Build parity describes current inventory, not selected-target compatibility.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Config,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Hosts,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $cluster = $Config.Cluster
    $witness = $Config.WitnessHost
    if ($null -eq $witness) {
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Status Warning `
            -Detail "vCenter reports $($cluster.Name) as stretched but returned no witness host. Verify the witness assignment for this cluster in $Server, then rerun the check."
        return
    }
    $owner = Get-VcfUpgradePrecheckVMHostVCenterFqdn -VMHost $witness
    if ([String]$witness.Id -notmatch '^HostSystem-.+$' -or $owner.TrimEnd('.') -ine $Server.TrimEnd('.')) {
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Witness $witness -Status Fail -Detail "vCenter doesn't report a valid inventory ID or owner for witness $($witness.Name)."
        return
    }
    $buildPattern = '^[1-9][0-9]*$'
    $witnessKnown = [String]$witness.Build -match $buildPattern -and [String]$witness.ConnectionState -ieq 'Connected'
    if (-not $witnessKnown) {
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Witness $witness -Status Fail -Detail "Witness $($witness.Name) is disconnected or reports no build number."
    }
    if (@($Hosts | Where-Object { -not $_.Id -or -not $_.Parent.Id }).Count -gt 0) {
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Witness $witness -Status Fail -Detail 'vCenter inventory has hosts without an ID or parent cluster, so cluster membership is incomplete.'
    }
    $dataHosts = @($Hosts | Where-Object { $_.Parent.Id -ceq $cluster.Id -and $_.Id -cne $witness.Id })
    if ($dataHosts.Count -eq 0) {
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Witness $witness -Status Fail -Detail 'vCenter inventory lists no data hosts for this cluster.'
    }
    foreach ($dataHost in @($dataHosts | Sort-Object -Property Name)) {
        $status = 'Fail'
        $detail = "Host $($dataHost.Name) is disconnected, duplicated, or reports no build number."
        $uniqueHost = [String]$dataHost.Id -match '^HostSystem-.+$' -and @($Hosts | Where-Object { $_.Id -ceq $dataHost.Id }).Count -eq 1
        if ($uniqueHost -and $witnessKnown -and [String]$dataHost.Build -match $buildPattern -and [String]$dataHost.ConnectionState -ieq 'Connected') {
            if ([String]$dataHost.Build -ceq [String]$witness.Build) {
                $status = 'Pass'
                $detail = "Host build $($dataHost.Build) matches witness build $($witness.Build)."
            } else {
                $detail = "Host build $($dataHost.Build) differs from witness build $($witness.Build)."
            }
        } elseif (-not $witnessKnown) {
            $detail = "Witness $($witness.Name) is disconnected or reports no build number, so host $($dataHost.Name) can't be compared."
        }
        New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -VMHost $dataHost -Witness $witness -Matched $status -Status $status -Detail $detail
    }
}
function Get-VcfUpgradePrecheckVsanWitnessVersionOutcome {
    <#
        .SYNOPSIS
        Validates cluster topology before comparing witness builds.
        .DESCRIPTION
        Joins native configurations and cluster membership by exact inventory IDs. Clusters without a witness are skipped as NotStretched. Missing, duplicate and unknown evidence fails, and the check skips only when no cluster is stretched.
        .PARAMETER Server
        Selected owning vCenter.
        .OUTPUTS
        [PSCustomObject] Per-vCenter verdict and scalar rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanWitnessVersionOutcome -Server 'vc.example.com'
        .NOTES
        Uses bulk read-only inventories rather than one API request per host.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $clusters = @(Get-VcfUpgradePrecheckClusterInventory -Server $Server)
    $configs = @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server)
    $rows = [System.Collections.Generic.List[Object]]::new()
    $hosts = @()
    if ($configs | Where-Object { $_.StretchedClusterEnabled -is [Bool] -and $_.StretchedClusterEnabled -and $null -ne $_.WitnessHost } | Select-Object -First 1) {
        $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -IncludeWitness -Server $Server)
    }
    foreach ($cluster in $clusters) {
        $matchingConfigs = @($configs | Where-Object { $_.Cluster.Id -ceq $cluster.Id })
        if ([String]$cluster.Id -notmatch '^ClusterComputeResource-.+$' -or @($clusters | Where-Object { $_.Id -ceq $cluster.Id }).Count -ne 1 -or $matchingConfigs.Count -ne 1) {
            $rows.Add((New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Status Fail -Detail "vCenter reports a missing or duplicated vSAN configuration for cluster $($cluster.Name)."))
            continue
        }
        $config = $matchingConfigs[0]
        if ($config.StretchedClusterEnabled -isnot [Bool]) {
            $rows.Add((New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Status Fail -Detail "vCenter doesn't report whether cluster $($cluster.Name) is stretched."))
        } elseif (-not $config.StretchedClusterEnabled -and $null -ne $config.WitnessHost) {
            $rows.Add((New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Status Fail -Detail "Cluster $($cluster.Name) reports a witness host but also reports that it isn't stretched."))
        } elseif (-not $config.StretchedClusterEnabled) {
            $rows.Add((New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster $cluster -Status Skipped -Detail 'NotStretched'))
        } else {
            foreach ($row in @(Get-VcfUpgradePrecheckVsanWitnessClusterRow -Config $config -Hosts $hosts -Server $Server)) { $rows.Add($row) }
        }
    }
    foreach ($config in $configs) {
        if (-not $config.Cluster.Id -or @($clusters | Where-Object { $_.Id -ceq $config.Cluster.Id }).Count -ne 1) {
            $rows.Add((New-VcfUpgradePrecheckVsanWitnessVersionRow -Cluster ([PSCustomObject]@{Name=[String]$config.Cluster.Name;Id=[String]$config.Cluster.Id}) -Status Fail -Detail "vSAN configuration for cluster $($config.Cluster.Name) doesn't match exactly one cluster in vCenter inventory."))
        }
    }
    $status = 'Skipped'
    $states = @($rows | ForEach-Object Status)
    if ('Fail' -in $states) { $status = 'Fail' }
    elseif ('Warning' -in $states) { $status = 'Warning' }
    elseif ('Pass' -in $states) { $status = 'Pass' }
    $hostRows = @($rows | Where-Object { $_.HostName })
    $matchedCount = @($hostRows | Where-Object { $_.Matched -eq 'Pass' }).Count
    $outcome = [PSCustomObject]@{Status=$status;Detail="$matchedCount of $($hostRows.Count) hosts run the same build as their cluster's witness. This check compares current builds only, not upgrade targets.";Rows=$rows.ToArray()}
    if ('Warning' -in $states) {
        $outcome.Detail += ' Verify the witness assignments for the clusters with warnings before comparing builds.'
    }
    if ($status -eq 'Warning') {
        $outcome | Add-Member -NotePropertyName Remediation -NotePropertyValue 'Verify the witness assignment for each affected stretched cluster in the owning vCenter, then rerun the check.'
    }
    if ($status -eq 'Skipped') {
        $outcome.Detail = 'No cluster in this vCenter is stretched.'
        $outcome | Add-Member -NotePropertyName SkipReasonTag -NotePropertyValue 'No vSAN Witness detected'
    }
    return $outcome
}
function Test-VcfVsanWitnessnodeVersion {
    <#
        .SYNOPSIS
        Compares current witness and data-host ESX builds across selected vCenter domains.
        .DESCRIPTION
        Requires complete native cluster configuration with explicit Boolean topology state, exact cluster and host identities, and connected hosts with valid builds. A stretched cluster without a witness warns. Mismatched or unverifiable builds fail, and the check skips only when no cluster is stretched.
        .PARAMETER Context
        Current run context and selected-domain scope.
        .PARAMETER DisplayName
        Optional friendly display name override.
        .OUTPUTS
        [PSObject[]] Per-vCenter check results.
        .EXAMPLE
        Test-VcfVsanWitnessnodeVersion -Context $context
        .NOTES
        Uses bulk inventory and does not modify witness configuration or upgrade hosts.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_witnessnode_version' -Area vSAN -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckVsanWitnessVersionOutcome -Server $VCenterFqdn
    }
}
