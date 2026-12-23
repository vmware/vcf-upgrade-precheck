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

#region ReportingHostFindings

# Static HTML ports of the cluster/host grouped renderers in Tools/ui/common.js
# (renderDiskFormat, renderWitnessVersion and their shared networkStatus/networkCounts helpers),
# used so the saved report lays out the vSAN disk-format and witness-version checks like the
# downloaded one.

function Get-VcfUpgradePrecheckHtmlTargetStatus {

    <#
        .SYNOPSIS
        Collapses a target's row statuses into one status.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.networkStatus: Fail, then Error, then Warning if any row has it; Error
        for unknown statuses. Informational evidence counts as compatible, as does Pass.
        Targets with only Skipped rows remain Skipped. Explicitly unverified networking evidence displays as Error without changing the stored result status.

        .PARAMETER Rows
        The target's rows.

        .OUTPUTS
        [String] Pass, Fail, Error, Warning or Skipped.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $hostRows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $statuses = @($Rows | Where-Object { $null -ne $_ } | ForEach-Object { if ($_.Assessment -eq 'Could not verify') { 'Error' } else { [String]$_.Status } })
    foreach ($status in @('Fail', 'Error', 'Warning')) {
        if ($statuses -contains $status) { return $status }
    }
    if (@($statuses | Where-Object { $_ -notin @('Pass', 'Skipped', 'Informational') }).Count -gt 0) { return 'Error' }
    if ($statuses -contains 'Pass' -or $statuses -contains 'Informational') { return 'Pass' }
    return 'Skipped'
}
function Format-VcfUpgradePrecheckHtmlTargetCount {

    <#
        .SYNOPSIS
        Renders the Total, Compatible and per-status count badges for a list of targets.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.networkCounts. Each target is reduced to one status with
        Get-VcfUpgradePrecheckHtmlTargetStatus.

        .PARAMETER Targets
        Objects with a Rows property holding that target's rows.

        .PARAMETER Requirements
        Uses readiness labels for distributed-networking counts.

        .PARAMETER Noun
        Plural noun such as "Hosts" or "Clusters"; singularized when a count is 1.

        .OUTPUTS
        [String] the badge markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlTargetCount -Targets $targets -Noun 'Hosts'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Noun,
        [Parameter()] [Switch]$Requirements,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Targets = @()
    )

    $targetList = @($Targets | Where-Object { $null -ne $_ })
    $statuses = @($targetList | ForEach-Object { Get-VcfUpgradePrecheckHtmlTargetStatus -Rows @($_.Rows) })
    $nounFor = { param ($count) if ($count -eq 1) { $Noun -replace 's$', '' } else { $Noun } }

    $compatible = @($statuses | Where-Object { $_ -eq 'Pass' }).Count
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($targetList.Count) $(& $nounFor $targetList.Count) Total" -Status 'Skipped'))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$compatible $(& $nounFor $compatible) Compatible" -Status 'Pass'))
    foreach ($status in @('Fail', 'Error', 'Warning', 'Skipped')) {
        $count = @($statuses | Where-Object { $_ -eq $status }).Count
        if ($count -eq 0) { continue }
        $label = if ($Requirements -and $status -eq 'Fail') { if ($count -eq 1) { 'Requires changes' } else { 'Require changes' } } elseif ($Requirements -and $status -eq 'Error') { 'Could not verify' } elseif ($status -eq 'Skipped') { 'Unverified' } else { $status }
        $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$count $(& $nounFor $count) $label" -Status $status))
    }
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlDiskFormatRow {

    <#
        .SYNOPSIS
        Turns one vSAN disk-format row into its Finding / Next step / Details / Status summary.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.compactDiskFormatRows for a single row. Details is a collapsible
        "View evidence" cell listing populated evidence relevant to that row.

        .PARAMETER Row
        A vsan_diskformat_version_check row.

        .OUTPUTS
        [PSCustomObject] with Finding, Next step, Details and Status properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlDiskFormatRow -Row $result.Rows[0]
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $fields = [Ordered]@{
        Detail = 'Finding'; Architecture = 'Storage architecture'; DiskFormatVersion = 'Disk format'
        InstalledCompatibility = 'Installed support'; TargetCompatibility = 'Target support'
        Device = 'Device'; DiskGroupUuid = 'Disk group UUID'
        InstalledMaximumFormat = 'Installed maximum format'; UpdateSupported = 'Format update supported'
        RequestedDestination = 'Selected destination'; TargetEsxRelease = 'Target ESX release'
        TargetMaximumFormat = 'Target maximum format'; BelowMinimumVersion = 'Minimum format check'
        UpgradeTiming = 'Upgrade timing'
        UpgradeRequirement = 'Upgrade requirement'
        Impact = 'Conversion impact'
        EvidenceScope = 'Evidence scope'
        ObservedAt = 'Observed at'
        ConversionTargetFormat = 'Native conversion target format'
        ConversionReadiness = 'Native conversion readiness'
        ConversionIssues = 'Conversion issues'
        DataMovementRequired = 'Data movement required'
        ExistingResyncBytes = 'Existing resync bytes'
        ExistingResyncETASeconds = 'Existing resync ETA (seconds)'
        TotalConversionSeconds = 'Total conversion duration (seconds)'
    }
    $evacuationFields = [Ordered]@{
        CapacityStatus = 'Evacuation capacity status'
        CapacityObservedAt = 'Capacity observed at'
        PredictedMovementBytes = 'Predicted movement bytes'
        AdditionalRequiredCapacityBytes = 'Additional capacity required (bytes)'
        PostOperationCapacityBytes = 'Post-operation physical capacity (bytes)'
        PostOperationUsedBytes = 'Post-operation used capacity (bytes)'
        PostOperationFreeBytes = 'Post-operation free capacity (bytes)'
        PostOperationUsedPercent = 'Post-operation used percent'
        InaccessibleObjects = 'Predicted inaccessible objects'
        NoncompliantObjects = 'Predicted noncompliant objects'
        CapacityMessages = 'Capacity messages'
        MovementSecondsMinimum = 'Estimated movement minimum (seconds)'
        MovementSecondsMaximum = 'Estimated movement maximum (seconds)'
        ThroughputMinimumMiBPerSecond = 'Assumed throughput minimum (MiB/s)'
        ThroughputMaximumMiBPerSecond = 'Assumed throughput maximum (MiB/s)'
    }
    if ($Row.Architecture -eq 'Capacity' -or ($Row.Architecture -eq 'Planning' -and [String]$Row.DataMovementRequired -ne 'False')) {
        $fields += $evacuationFields
    }
    $groups = @(foreach ($name in $fields.Keys) {
        $value = $Row.$name
        if ($null -ne $value -and "$value" -ne '') { [PSCustomObject]@{ label = $fields[$name]; items = @("$value") } }
    })

    $finding = if ($Row.Detail) { [String]$Row.Detail } else { 'Compatibility could not be verified.' }
    $action = 'Restore missing or inconsistent vSAN inventory, then rerun this check.'
    if ($Row.Status -eq 'Pass') {
        $finding = if ($Row.Architecture -eq 'Native') { 'Native format update supported.' } else { "$($Row.Architecture) format $($Row.DiskFormatVersion) compatible." }
        $action = 'None'
    } elseif ($Row.Status -eq 'Fail') {
        $action = 'Review the supported host/witness upgrade sequence in KB 327034 and KB 381160 before changing disk format.'
        if ($Row.BelowMinimumVersion -eq 'Warn') {
            $finding = "$($Row.Architecture) format $($Row.DiskFormatVersion) is below the minimum (3)."
        } elseif ($Row.InstalledCompatibility -eq 'Unsupported' -or $Row.TargetCompatibility -eq 'Unsupported') {
            $limits = @()
            if ($Row.InstalledCompatibility -eq 'Unsupported') { $limits += "installed maximum $($Row.InstalledMaximumFormat)" }
            if ($Row.TargetCompatibility -eq 'Unsupported') { $limits += "target maximum $($Row.TargetMaximumFormat)" }
            $finding = "$($Row.Architecture) format $($Row.DiskFormatVersion) exceeds $($limits -join ' and ')."
        } elseif ($Row.Architecture -eq 'Native') {
            $action = "Resolve the cluster's disk-format update issues in vCenter, then rerun this check."
        }
    }

    if ($Row.Recommendation) { $action = [String]$Row.Recommendation }
    if ($Row.Architecture -in @('Planning','Capacity')) { $finding = [String]$Row.Detail }
    if ($Row.Architecture -eq 'Planning' -and $Row.Detail -eq 'Conversion planning is separate from format compatibility.') {
        $resyncBytes = 0L
        if ($Row.Status -eq 'Warning' -and [Int64]::TryParse([String]$Row.ExistingResyncBytes, [Ref]$resyncBytes) -and $resyncBytes -gt 0) {
            $finding = 'vSAN resynchronization is in progress.'
        } elseif ($Row.ConversionReadiness -eq 'Ready' -and [String]$Row.DataMovementRequired -eq 'False') {
            $finding = 'vSAN predicts no data movement for conversion on the installed hosts.'
        }
    }
    if ($Row.Architecture -eq 'Capacity' -and $Row.HostName) { $finding = "$($Row.HostName) $([Char]0x00B7) $finding" }

    return [PSCustomObject][Ordered]@{
        Finding     = $finding
        'Next step' = $action
        Details     = [PSCustomObject]@{ kind = 'details'; open = $false; summary = 'View evidence'; groups = $groups }
        Status      = $Row.Status
    }
}
function Format-VcfUpgradePrecheckHtmlDiskFormat {

    <#
        .SYNOPSIS
        Renders vsan_diskformat_version_check rows as a cluster, then host, layout.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderDiskFormat: a Hosts summary bar, then one collapsible block per
        cluster (alphabetical) holding that cluster's own findings table followed by a collapsible
        card per host.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlDiskFormat -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $hosts = [Ordered]@{}
    $clusterFindings = @{}
    $clusterNames = [System.Collections.Generic.List[String]]::new()
    foreach ($row in $rowList) {
        $clusterName = if ($row.ClusterName) { [String]$row.ClusterName } else { 'No cluster recorded' }
        if (-not $clusterNames.Contains($clusterName)) { $clusterNames.Add($clusterName) }
        $planning = $row.Architecture -in @('Planning', 'Capacity')
        $entry = [PSCustomObject]@{ Status = $row.Status; Row = (Get-VcfUpgradePrecheckHtmlDiskFormatRow -Row $row); Planning = $planning }
        if (-not $row.HostName -or $planning) {
            if (-not $clusterFindings.ContainsKey($clusterName)) { $clusterFindings[$clusterName] = [System.Collections.Generic.List[Object]]::new() }
            $clusterFindings[$clusterName].Add($entry)
            continue
        }
        $key = "$clusterName`0$($row.HostName)"
        if (-not $hosts.Contains($key)) { $hosts[$key] = [PSCustomObject]@{ HostName = [String]$row.HostName; ClusterName = $clusterName; Rows = [System.Collections.Generic.List[Object]]::new() } }
        $hosts[$key].Rows.Add($entry)
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="disk-format-results">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Host disk format' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets @($hosts.Values) -Noun 'Hosts')))
    $findingLabels = @('Cluster checks', 'Conversion planning')
    foreach ($clusterName in @($clusterNames | Sort-Object)) {
        $clusterHosts = @($hosts.Values | Where-Object { $_.ClusterName -eq $clusterName } | Sort-Object -Property HostName)
        $findings = if ($clusterFindings.ContainsKey($clusterName)) { @($clusterFindings[$clusterName]) } else { @() }
        $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $clusterName))
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlTargetCount -Targets $clusterHosts -Noun 'Hosts'))
        foreach ($planning in @($false, $true)) {
            $scopedFindings = @($findings | Where-Object Planning -EQ $planning)
            if ($scopedFindings.Count -eq 0) { continue }
            $status = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $scopedFindings
            $statusLabel = switch ($status) { 'Skipped' { 'Not assessed' } default { $status } }
            $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($findingLabels[[Int]$planning]): $statusLabel" -Status $status))
        }
        $null = $sb.Append('</summary><div class="host-cluster-body">')
        if ($findings.Count -gt 0) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($findings.Row) -PreserveColumnOrder -ChipColumn 'Status')) }
        foreach ($hostEntry in $clusterHosts) {
            $hostStatus = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows @($hostEntry.Rows)
            $hostLabel = switch ($hostStatus) { 'Pass' { 'Compatible' } 'Skipped' { 'Not assessed' } default { $hostStatus } }
            $null = $sb.Append('<details class="host-details"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $hostEntry.HostName))
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label $hostLabel -Status $hostStatus)).Append('</summary><div class="host-details-body">')
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($hostEntry.Rows.Row) -PreserveColumnOrder)).Append('</div></details>')
        }
        $null = $sb.Append('</div></details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlWitnessVersion {

    <#
        .SYNOPSIS
        Renders vsan_witnessnode_version rows as one block per cluster.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderWitnessVersion: a Hosts summary bar, then per cluster a heading
        with host counts and a cluster-level finding badge (or a Skipped badge for a cluster that
        is not stretched), a findings table, and a host table. The Detail column only appears when
        some host row is not Pass.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlWitnessVersion -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $clusters = [Ordered]@{}
    foreach ($row in $rowList) {
        $name = if ($row.ClusterName) { [String]$row.ClusterName } else { 'No cluster recorded' }
        if (-not $clusters.Contains($name)) { $clusters[$name] = @{ Hosts = [System.Collections.Generic.List[Object]]::new(); Findings = [System.Collections.Generic.List[Object]]::new() } }
        if ($row.HostName) { $clusters[$name].Hosts.Add($row) } else { $clusters[$name].Findings.Add($row) }
    }
    $assessed = @(foreach ($name in $clusters.Keys) { foreach ($hostRow in $clusters[$name].Hosts) { [PSCustomObject]@{ Rows = @($hostRow) } } })

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="witness-version-results">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets $assessed -Noun 'Hosts')))
    foreach ($name in @($clusters.Keys | Sort-Object)) {
        $clusterHosts = @($clusters[$name].Hosts)
        $findings = @($clusters[$name].Findings)
        $notStretched = $clusterHosts.Count -eq 0 -and $findings.Count -gt 0 -and @($findings | Where-Object { $_.Status -ne 'Skipped' }).Count -eq 0
        $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $name))
        if ($clusterHosts.Count -gt 0) {
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlTargetCount -Targets @($clusterHosts | ForEach-Object { [PSCustomObject]@{ Rows = @($_) } }) -Noun 'Hosts'))
        }
        if ($notStretched) {
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "Skipped $([Char]0x00B7) $($findings[0].Detail)" -Status 'Skipped'))
        } elseif ($findings.Count -gt 0) {
            $findingStatus = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $findings
            $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "Cluster: $findingStatus" -Status $findingStatus))
        }
        $null = $sb.Append('</summary>')

        $bodyHtml = ''
        if ($findings.Count -gt 0 -and -not $notStretched) {
            $bodyHtml += Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($findings | ForEach-Object { [PSCustomObject][Ordered]@{ Detail = $_.Detail; Status = $_.Status } }) -PreserveColumnOrder -ChipColumn 'Status'
        }
        if ($clusterHosts.Count -gt 0) {
            $showDetail = @($clusterHosts | Where-Object { $_.Status -ne 'Pass' }).Count -gt 0
            $hostRows = @($clusterHosts | Sort-Object -Property HostName | ForEach-Object {
                $compact = [Ordered]@{
                    Host = $_.HostName; HostBuildNumber = $_.HostBuildNumber; WitnessName = $_.WitnessName
                    WitnessBuildNumber = $_.WitnessBuildNumber; Matched = $_.Matched
                }
                if ($showDetail) { $compact['Detail'] = $_.Detail }
                $compact['Status'] = $_.Status
                [PSCustomObject]$compact
            })
            $bodyHtml += Format-VcfUpgradePrecheckHtmlRowsTable -Rows $hostRows -PreserveColumnOrder -ChipColumn 'Status'
        }
        if ($bodyHtml) { $null = $sb.Append('<div class="host-cluster-body">').Append($bodyHtml).Append('</div>') }
        $null = $sb.Append('</details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlClusterRule {

    <#
        .SYNOPSIS
        Renders rows that carry a Cluster property as one collapsible block per cluster.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderClusterRules: a Findings summary bar, then per cluster a heading
        with finding counts and a table of that cluster's rows without the Cluster column. A
        cluster with any row other than Pass starts open.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlClusterRule -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $clusters = [Ordered]@{}
    foreach ($row in $rowList) {
        $name = if ($row.PSObject.Properties['Cluster'] -and $row.Cluster) { [String]$row.Cluster } else { 'No cluster recorded' }
        if (-not $clusters.Contains($name)) { $clusters[$name] = [System.Collections.Generic.List[Object]]::new() }
        $clusters[$name].Add($row)
    }
    $asTargets = { param($Items) @($Items | ForEach-Object { [PSCustomObject]@{ Rows = @($_) } }) }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="cluster-rules-results">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets (& $asTargets $rowList) -Noun 'Findings')))
    foreach ($name in @($clusters.Keys | Sort-Object)) {
        $clusterRows = @($clusters[$name])
        $openAttribute = if ((Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $clusterRows) -ne 'Pass') { ' open' } else { '' }
        $null = $sb.Append('<details class="host-cluster-group"').Append($openAttribute).Append('><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $name))
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlTargetCount -Targets (& $asTargets $clusterRows) -Noun 'Findings')).Append('</summary>')
        $compactRows = @($clusterRows | ForEach-Object {
            $compact = [Ordered]@{}
            foreach ($property in $_.PSObject.Properties) { if ($property.Name -ne 'Cluster') { $compact[$property.Name] = $property.Value } }
            [PSCustomObject]$compact
        })
        $null = $sb.Append('<div class="host-cluster-body">').Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows $compactRows -PreserveColumnOrder -ChipColumn 'Status')).Append('</div></details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlClusterGroup {

    <#
        .SYNOPSIS
        Groups targets by cluster name, clusters and targets both alphabetical.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.groupHostDetailsByCluster. A target with no cluster name lands in a
        group named "Summary", as in the browser.

        .PARAMETER Targets
        Objects with ClusterName and HostName properties.

        .OUTPUTS
        [Object[]] objects with ClusterName and Targets properties.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlClusterGroup -Targets $targets
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Targets = @()
    )

    $clusterOf = { if ([String]::IsNullOrWhiteSpace([String]$_.ClusterName)) { 'Summary' } else { [String]$_.ClusterName } }
    $groups = @($Targets | Where-Object { $null -ne $_ } | Group-Object -Property $clusterOf | Sort-Object -Property Name)
    return @($groups | ForEach-Object {
        [PSCustomObject]@{ ClusterName = $_.Name; Targets = @($_.Group | Sort-Object -Property { [String]$_.HostName }) }
    })
}
function Format-VcfUpgradePrecheckHtmlNetworkEvidence {
    <#
        .SYNOPSIS
        Formats compact network interface evidence.
        .DESCRIPTION
        Omits repeated shared switch names and passing explanations while retaining status and remediation.
        .PARAMETER Rows
        Interface evidence to display.
        .PARAMETER SharedSwitch
        Verified vDS name already displayed above the tables, or an empty string.
        .OUTPUTS
        [String] Encoded evidence table markup.
        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlNetworkEvidence -Rows $rows -SharedSwitch 'vds01'
        .NOTES
        Raw report evidence is preserved independently of display compaction.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Rows = @(),
        [Parameter()] [AllowEmptyString()] [String]$SharedSwitch = ''
    )

    $dash = [String][Char]0x2014
    $tableRows = @($Rows | ForEach-Object {
        $item = [Ordered]@{
            Interface = $(if ($_.Interface) { $_.Interface } else { $dash })
            'Traffic Type' = $_.TrafficType
            'Switch Type' = $(if ($_.SwitchType) { $_.SwitchType } else { $dash })
        }
        if (-not $SharedSwitch) { $item.Switch = $(if ($_.Switch) { $_.Switch } else { $dash }) }
        $item['Port Group'] = $(if ($_.PortGroup) { $_.PortGroup } else { $dash })
        $item.Detail = $(if ($_.Status -eq 'Pass') { $dash } else { $_.Detail })
        $item.Remediation = $(if ($_.Remediation -and $_.Remediation -ne 'N/A') { $_.Remediation } else { $dash })
        $item.Status = $_.Status
        [PSCustomObject]$item
    })
    return Format-VcfUpgradePrecheckHtmlRowsTable -Rows $tableRows
}
function Format-VcfUpgradePrecheckHtmlNetworkTarget {

    <#
        .SYNOPSIS
        Renders one host or witness VM's distributed-networking rows as a collapsible card.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderNetworkHost: the summary line carries one badge per traffic type
        (with its interfaces and, when not Pass, its status), and the body is the target's rows.

        .PARAMETER Target
        Object with HostName, Kind ('host' or 'witness') and Rows properties.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlNetworkTarget -Target $target
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Target
    )

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="host-details" data-network-kind="').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Target.Kind)).Append('"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Target.HostName))
    if ($Target.Kind -eq 'witness') { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label 'Witness VM' -Status 'Skipped')) }
    $traffic = [Ordered]@{}
    foreach ($row in $Target.Rows) {
        $name = if ($row.TrafficType) { [String]$row.TrafficType } else { 'Inventory' }
        $trafficKey = "$name`0$(Get-VcfUpgradePrecheckHtmlTargetStatus -Rows @($row))"
        if (-not $traffic.Contains($trafficKey)) { $traffic[$trafficKey] = [System.Collections.Generic.List[Object]]::new() }
        $traffic[$trafficKey].Add($row)
    }
    foreach ($name in $traffic.Keys) {
        $status = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $traffic[$name].ToArray()
        $interfaces = @($traffic[$name] | ForEach-Object { $_.Interface } | Where-Object { $_ } | Select-Object -Unique)
        $label = 'Inventory'
        if ($traffic[$name][0].TrafficType) { $label = [String]$traffic[$name][0].TrafficType }
        if ($interfaces.Count -gt 0) { $label = "${label}: $($interfaces -join ', ')" }
        if ($status -ne 'Pass') {
            $assessment = $status
            if ($status -eq 'Fail') { $assessment = 'Requires changes' }
            elseif ($status -eq 'Error') { $assessment = 'Could not verify' }
            elseif ($status -eq 'Skipped') {
                $assessment = 'Could not verify'
                if (@($traffic[$name] | Where-Object { $_.Assessment -ne 'Not applicable' }).Count -eq 0) { $assessment = 'Not applicable' }
            }
            $label = "$label $([Char]0x00B7) $assessment"
        }
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label $label -Status $status))
        $down = @($traffic[$name] | Where-Object Status -EQ 'Informational' | ForEach-Object Interface)
        if ($down.Count -gt 0) {
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "Link down: $($down -join ', ') $([Char]0x00B7) Informational" -Status 'Skipped'))
        }
    }
    $applicable = @($Target.Rows | Where-Object Status -NE 'Skipped')
    $sharedSwitch = ''
    if ($applicable.Count -gt 0 -and $applicable[0].Switch -and @($applicable | Where-Object { $_.SwitchType -ne 'vDS' -or $_.Switch -cne $applicable[0].Switch }).Count -eq 0) { $sharedSwitch = [String]$applicable[0].Switch }
    $null = $sb.Append('</summary><div class="host-details-body">')
    if ($sharedSwitch) { $null = $sb.Append('<p class="network-shared-switch">vDS: ').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $sharedSwitch)).Append('</p>') }
    $rank = @{ Fail = 0; Error = 1; Warning = 2; Informational = 3; Skipped = 4 }
    $findings = @($Target.Rows | Where-Object Status -NE 'Pass' | Sort-Object { if ($rank.ContainsKey([String]$_.Status)) { $rank[[String]$_.Status] } else { 1 } })
    $passing = @($Target.Rows | Where-Object Status -EQ 'Pass')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlNetworkEvidence -Rows $findings -SharedSwitch $sharedSwitch))
    if ($passing.Count -gt 0) {
        $null = $sb.Append('<details class="network-passing"><summary>Show passing interfaces (').Append($passing.Count).Append(')</summary>')
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlNetworkEvidence -Rows $passing -SharedSwitch $sharedSwitch)).Append('</details>')
    }
    $null = $sb.Append('</div></details>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlDistributedNetworking {

    <#
        .SYNOPSIS
        Renders esx_distributed_networking rows as cluster blocks of host and witness VM cards.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderDistributedNetworking. Rows for witness discovery, or collection
        rows without a cluster, are shown in a separate coverage table after the cluster blocks.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlDistributedNetworking -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $targets = [Ordered]@{}
    $coverage = [System.Collections.Generic.List[Object]]::new()
    foreach ($row in $rowList) {
        if ($row.TargetType -eq 'Witness discovery' -or ($row.TargetType -eq 'Collection' -and -not $row.Cluster)) {
            $coverage.Add($row)
            continue
        }
        $kind = if ($row.TargetType -eq 'Witness VM adapter') { 'witness' } else { 'host' }
        $key = "$($row.Cluster)`0$($row.Host)`0$kind"
        if (-not $targets.Contains($key)) {
            $targets[$key] = [PSCustomObject]@{ HostName = $row.Host; ClusterName = $row.Cluster; Kind = $kind; Rows = [System.Collections.Generic.List[Object]]::new() }
        }
        $targets[$key].Rows.Add($row)
    }
    $allTargets = @($targets.Values)

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="distributed-networking">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets @($allTargets | Where-Object { $_.Kind -eq 'host' }) -Noun 'Hosts' -Requirements)))
    foreach ($group in (Get-VcfUpgradePrecheckHtmlClusterGroup -Targets $allTargets)) {
        $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $group.ClusterName))
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlTargetCount -Targets @($group.Targets | Where-Object { $_.Kind -eq 'host' }) -Noun 'Hosts' -Requirements))
        $witnesses = @($group.Targets | Where-Object { $_.Kind -eq 'witness' })
        if ($witnesses.Count -gt 0) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlTargetCount -Targets $witnesses -Noun 'Witness VMs' -Requirements)) }
        $null = $sb.Append('</summary><div class="host-cluster-body">')
        foreach ($target in $group.Targets) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlNetworkTarget -Target $target)) }
        $null = $sb.Append('</div></details>')
    }
    if ($coverage.Count -gt 0) {
        $coverageRows = @($coverage | ForEach-Object {
            [PSCustomObject][Ordered]@{ Target = $_.Host; Finding = $_.TrafficType; Detail = $_.Detail; Remediation = $_.Remediation; Status = $_.Status }
        })
        $null = $sb.Append('<div class="host-summary-label">Collection and witness coverage</div>').Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows $coverageRows))
    }
    if (@($rowList | Where-Object { $_.Status -in @('Fail', 'Error') -or $_.Assessment -eq 'Could not verify' }).Count -gt 0) {
        $null = $sb.Append('<details class="network-status-help"><summary>What these statuses mean</summary>')
        $null = $sb.Append('<p>Requires changes: The check found a configuration issue. Follow the remediation for each affected interface, then rerun this check.</p>')
        $null = $sb.Append('<p>Could not verify: The check could not collect enough evidence to confirm compatibility. Resolve the reported collection issue, then rerun this check.</p></details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlCredentialCount {

    <#
        .SYNOPSIS
        Renders the Total and per-status badges for stored-credential host targets.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.credentialCounts: a Total badge, then Valid, Failed, Error, Warning and
        Skipped badges for each status that has at least one host.

        .PARAMETER Targets
        Objects with a Rows property holding that host's rows.

        .OUTPUTS
        [String] the badge markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlCredentialCount -Targets $hosts
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Targets = @()
    )

    $targetList = @($Targets | Where-Object { $null -ne $_ })
    $statuses = @($targetList | ForEach-Object { Get-VcfUpgradePrecheckHtmlTargetStatus -Rows @($_.Rows) })
    $nounFor = { param ($count) if ($count -eq 1) { 'Host' } else { 'Hosts' } }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($targetList.Count) $(& $nounFor $targetList.Count) Total" -Status 'Skipped'))
    $labels = [Ordered]@{ Pass = 'Valid'; Fail = 'Failed'; Error = 'Error'; Warning = 'Warning'; Skipped = 'Skipped' }
    foreach ($status in $labels.Keys) {
        $count = @($statuses | Where-Object { $_ -eq $status }).Count
        if ($count -gt 0) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$count $(& $nounFor $count) $($labels[$status])" -Status $status)) }
    }
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlStoredCredentialValidity {

    <#
        .SYNOPSIS
        Renders esx_stored_credential_validity rows as cluster blocks of per-host credential cards.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderStoredCredentialValidity. Each host card carries a credential
        status badge and a session-cleanup badge (closed, not closed, or unverified).

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlStoredCredentialValidity -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $targets = [Ordered]@{}
    foreach ($row in $rowList) {
        $identity = if ($row.HostId) { "id:$($row.HostId)" } else { "name:$($row.Host)" }
        $key = "$($row.Cluster)`0$identity"
        if (-not $targets.Contains($key)) {
            $hostName = if ($row.Host) { [String]$row.Host } else { 'Unknown host' }
            $targets[$key] = [PSCustomObject]@{ HostName = $hostName; ClusterName = $row.Cluster; Rows = [System.Collections.Generic.List[Object]]::new() }
        }
        $targets[$key].Rows.Add($row)
    }

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="stored-credential-validity">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlCredentialCount -Targets @($targets.Values))))
    foreach ($group in (Get-VcfUpgradePrecheckHtmlClusterGroup -Targets @($targets.Values))) {
        $null = $sb.Append('<details class="host-cluster-group"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $group.ClusterName))
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlCredentialCount -Targets $group.Targets)).Append('</summary><div class="host-cluster-body">')
        foreach ($target in $group.Targets) {
            $hostRows = $target.Rows.ToArray()
            $status = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $hostRows
            $statusLabel = if ($status -eq 'Pass') { 'Root credential valid' } else { "Credential check: $status" }
            $credentialStatus = $status
            if (@($hostRows | Where-Object { $_.Authentication -eq 'Rejected' }).Count -gt 0) {
                $statusLabel = 'Root credential rejected'
            } elseif (@($hostRows | Where-Object { $_.Authentication -eq 'Unknown' }).Count -gt 0) {
                $statusLabel = 'Credential validity unknown'; $credentialStatus = 'Skipped'
            } elseif (@($hostRows | Where-Object { $_.Authentication -ne 'Authenticated' }).Count -eq 0) {
                $statusLabel = 'Root credential valid'; $credentialStatus = 'Pass'
            }
            $closed = @($hostRows | Where-Object { $_.SessionClosed -ne $true }).Count -eq 0
            $unclosed = @($hostRows | Where-Object { $_.SessionClosed -eq $false }).Count -gt 0
            $sessionLabel = if ($closed) { 'Session closed' } elseif ($unclosed) { 'Session not closed' } else { 'Session cleanup unverified' }
            $sessionStatus = if ($closed) { 'Pass' } elseif ($unclosed) { 'Error' } else { 'Skipped' }
            $tableRows = @($hostRows | ForEach-Object {
                $sessionText = if ($_.SessionClosed -eq $true) { 'Yes' } elseif ($_.SessionClosed -eq $false) { 'No' } else { 'Unverified' }
                [PSCustomObject]@{ Account = $_.Account; 'Session Closed' = $sessionText; Detail = $_.Detail; Status = $_.Status }
            })
            $null = $sb.Append('<details class="host-details"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $target.HostName))
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label $statusLabel -Status $credentialStatus))
            $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label $sessionLabel -Status $sessionStatus))
            $null = $sb.Append('</summary><div class="host-details-body">').Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows $tableRows)).Append('</div></details>')
        }
        $null = $sb.Append('</div></details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlVsanHealthTestRow {

    <#
        .SYNOPSIS
        Projects native health, identity, applicability and scope into executive findings.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.vsanHealthTestRow. Preserves native identities, applicability
        and assessment scope for every verdict. The Detail column is omitted for passing tests.

        .PARAMETER Row
        A vsan_health_check row.

        .PARAMETER IncludeDetail
        Adds the Detail column.

        .OUTPUTS
        [PSCustomObject] with native evidence, assessment scope, optional Detail and Status.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlVsanHealthTestRow -Row $row -IncludeDetail
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row,
        [Parameter(Mandatory = $false)] [Switch]$IncludeDetail
    )

    $scope = ''
    if ($Row.ReferenceProfile -or $Row.TargetRelease) {
        $target = if ($Row.TargetRelease) { $Row.TargetRelease } else { 'Not specified' }
        $profile = if ($Row.ReferenceProfile) { $Row.ReferenceProfile } else { 'Unknown' }
        $scope = "Target selection: $target; reference profile: $profile. Target readiness not assessed."
    }
    $compact = [Ordered]@{
        Test = $Row.Assessment; 'Native group ID' = [String]$Row.GroupId; 'Native test ID' = [String]$Row.TestId
        Reported = $Row.ReportedHealth; Expected = $Row.AcceptedHealth
        'Assessment scope' = $scope; Applicability = [String]$Row.ApplicabilityRationale
    }
    if ($Row.EvidenceSource -or $Row.NativeEvidence) {
        $compact['Evidence source'] = [String]$Row.EvidenceSource
        $compact['Snapshot timestamp'] = if ($Row.SnapshotTimestamp) { $Row.SnapshotTimestamp } else { 'Unknown' }
        $compact['Health evidence'] = [String]$Row.NativeEvidence
    }
    if ($IncludeDetail) { $compact['Detail'] = if ($Row.Detail) { $Row.Detail } else { '' } }
    $compact['Status'] = $Row.Status
    return [PSCustomObject]$compact
}
function Format-VcfUpgradePrecheckHtmlVsanHealthDisclosure {

    <#
        .SYNOPSIS
        Renders a collapsible block holding a table of vSAN health test rows.

        .PARAMETER Title
        Summary text for the block.

        .PARAMETER Rows
        Compact test rows from Get-VcfUpgradePrecheckHtmlVsanHealthTestRow.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlVsanHealthDisclosure -Title 'Passing tests (3)' -Rows $rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Title,
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    return '<details class="host-details"><summary>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Title) +
        '</summary><div class="host-details-body">' + (Format-VcfUpgradePrecheckHtmlRowsTable -Rows $Rows -PreserveColumnOrder) + '</div></details>'
}
function Format-VcfUpgradePrecheckHtmlVsanHealthCluster {

    <#
        .SYNOPSIS
        Renders one cluster's vSAN health block.

        .DESCRIPTION
        Port of the per-cluster block in VcfUpgradePrecheckUI.renderVsanHealth: heading badges for the
        cluster status, Skyline overall health and test counts, then the overall detail, failing
        sub-tasks, a table of tests needing attention, and collapsible passing and not-assessed
        test tables. Blocks for clusters that are not Pass start open.

        .PARAMETER Target
        Object with HostName, Status, Overall (the "Overall/category health" row or null) and
        Tests (every other row, sorted by Assessment).

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlVsanHealthCluster -Target $target
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Target
    )

    $tests = @($Target.Tests)
    $overall = $Target.Overall
    $attention = @($tests | Where-Object { $_.Status -ne 'Pass' -and $_.Status -ne 'Skipped' })
    $notAssessed = @($tests | Where-Object { $_.Status -eq 'Skipped' })
    $passing = @($tests | Where-Object { $_.Status -eq 'Pass' })
    $assessedCount = $tests.Count - $notAssessed.Count
    $assessedLabel = { param ($status) if ($status -eq 'Skipped') { 'Not assessed' } else { $status } }

    $open = if ($Target.Status -ne 'Pass') { ' open' } else { '' }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append("<details class=`"host-cluster-group`"$open><summary>").Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Target.HostName))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "Cluster: $(& $assessedLabel $Target.Status)" -Status $Target.Status))
    if ($overall) {
        $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "Skyline overall: $(if ($overall.Detail -eq 'Skyline overall: Unavailable') { 'Unavailable' } else { & $assessedLabel $overall.Status })" -Status $overall.Status))
    }
    if ($tests.Count -gt 0) {
        if ($attention.Count -gt 0) {
            $attentionStatus = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $attention
            $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($attention.Count) of $assessedCount assessed tests need attention" -Status $attentionStatus))
        } else {
            $passStatus = if ($assessedCount -gt 0) { 'Pass' } else { 'Skipped' }
            $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$assessedCount tests passing" -Status $passStatus))
        }
    }
    if ($notAssessed.Count -gt 0) {
        $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($notAssessed.Count) not applicable or not assessed" -Status 'Skipped'))
    }
    $null = $sb.Append('</summary><div class="host-cluster-body">')

    $subTaskText = if ($overall) { (@($overall.SubTasks) | Where-Object { $_ }) -join '; ' } else { '' }
    if ($overall -and $overall.Detail -and ($overall.Status -ne 'Pass' -or $tests.Count -eq 0)) {
        $skylineDetail = $overall.Detail
        if ($overall.Status -eq 'Pass' -and $skylineDetail -ceq 'Online vSAN health issue') { $skylineDetail = 'Skyline Health reports a passing overall status.' }
        $null = $sb.Append('<div class="rows-caption">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $skylineDetail)).Append('</div>')
    }
    if ($subTaskText -and $subTaskText -ne 'N/A') {
        $null = $sb.Append('<div class="rows-caption">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "Failing sub-tasks: $subTaskText")).Append('</div>')
    }
    if ($Target.SkylineTests.Count) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlVsanHealthDisclosure -Title "Skyline Health tests ($($Target.SkylineTests.Count))" -Rows $Target.SkylineTests))
    }
    if ($attention.Count -gt 0) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($attention | ForEach-Object { Get-VcfUpgradePrecheckHtmlVsanHealthTestRow -Row $_ -IncludeDetail }) -PreserveColumnOrder))
    }
    if ($passing.Count -gt 0) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlVsanHealthDisclosure -Title "Passing tests ($($passing.Count))" -Rows @($passing | ForEach-Object { Get-VcfUpgradePrecheckHtmlVsanHealthTestRow -Row $_ })))
    }
    if ($notAssessed.Count -gt 0) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlVsanHealthDisclosure -Title "Not applicable or not assessed ($($notAssessed.Count))" -Rows @($notAssessed | ForEach-Object { Get-VcfUpgradePrecheckHtmlVsanHealthTestRow -Row $_ -IncludeDetail })))
    }
    $null = $sb.Append('</div></details>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlVsanHealth {

    <#
        .SYNOPSIS
        Renders vsan_health_check rows as one block per cluster.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderVsanHealth: a Clusters summary bar, one caption per
        "Supplemental coverage" or collection-error row, then cluster blocks ordered Fail, Error, Warning, Skipped,
        Pass and alphabetically within a status.

        .PARAMETER Rows
        The result's rows.

        .PARAMETER SkylineDetails
        Skyline Health test details for the same clusters.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlVsanHealth -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$SkylineDetails = @()
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0 -and -not $SkylineDetails.Count) { return '' }

    $collectionRows = @($rowList | Where-Object { $_.Assessment -eq 'Overall/category collection' })
    $coverageRows = @($rowList | Where-Object { $_.Assessment -eq 'Supplemental coverage' })
    $clusters = [Ordered]@{}
    foreach ($resultRow in @($rowList | Where-Object { $_.Assessment -notin @('Supplemental coverage', 'Overall/category collection') })) {
        $row = $resultRow
        if (-not $row.Assessment -and $row.PSObject.Properties['OverallHealthStatus']) {
            $row = [PSCustomObject]@{
                ClusterName = $resultRow.ClusterName; Assessment = 'Overall/category health'
                Status = ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel -Status $resultRow.OverallHealthStatus
                Detail = $resultRow.OverallHealthDescription; SubTasks = $resultRow.SubTasks
            }
        }
        $name = if ($row.ClusterName) { [String]$row.ClusterName } else { 'Not tied to a cluster' }
        if (-not $clusters.Contains($name)) {
            $clusters[$name] = [PSCustomObject]@{ HostName = $name; Rows = [System.Collections.Generic.List[Object]]::new(); Overall = $null; Tests = [System.Collections.Generic.List[Object]]::new(); Status = ''; SkylineTests = @() }
        }
        $clusters[$name].Rows.Add($row)
        if ($row.Assessment -eq 'Overall/category health') { $clusters[$name].Overall = $row } else { $clusters[$name].Tests.Add($row) }
    }
    foreach ($row in $collectionRows) {
        if ($row.ClusterName -and -not $clusters.Contains([String]$row.ClusterName)) {
            $clusters[[String]$row.ClusterName] = [PSCustomObject]@{ HostName = [String]$row.ClusterName; Rows = [System.Collections.Generic.List[Object]]::new(); Overall = $null; Tests = [System.Collections.Generic.List[Object]]::new(); Status = ''; SkylineTests = @() }
        }
    }
    foreach ($detail in $SkylineDetails) {
        $name = if ($detail.HostName) { [String]$detail.HostName } else { 'Not tied to a cluster' }
        if (-not $clusters.Contains($name)) {
            $clusters[$name] = [PSCustomObject]@{ HostName = $name; Rows = [System.Collections.Generic.List[Object]]::new(); Overall = $null; Tests = [System.Collections.Generic.List[Object]]::new(); Status = ''; SkylineTests = @() }
        }
        $target = $clusters[$name]
        $target.SkylineTests = @($detail.SubTests | Where-Object { $null -ne $_ })
        if (-not $target.Overall) {
            $target.Overall = [PSCustomObject]@{ Status = $detail.Status; Detail = $detail.OverallHealthDescription; SubTasks = @() }
            $target.Rows.Add($target.Overall)
        }
    }
    $severity = @{ Fail = 0; Error = 1; Warning = 2; Skipped = 3; Pass = 4 }
    $targets = @($clusters.Values)
    foreach ($target in $targets) {
        if ($collectionRows.Count -gt 0 -and -not $target.Overall) {
            $collectionFailed = @($collectionRows | Where-Object { -not $_.ClusterName -or $_.ClusterName -eq $target.HostName }).Count -gt 0
            $overallStatus = if ($collectionFailed) { 'Error' } else { 'Skipped' }
            $overallDetail = if ($collectionFailed) { 'Skyline overall: Unavailable' } else { 'Skyline overall: Not assessed; overall collection stopped before a result was available. Independent native tests are shown below.' }
            $target.Rows.Add([PSCustomObject]@{ Status = $overallStatus })
            $target.Overall = [PSCustomObject]@{ Status = $overallStatus; Detail = $overallDetail; SubTasks = @() }
        }
        $target.Status = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $target.Rows.ToArray()
        if ($collectionRows.Count -gt 0 -and $target.Overall.Status -eq 'Skipped' -and $target.Status -eq 'Pass') { $target.Status = 'Skipped' }
        $target.Rows = @([PSCustomObject]@{ Status = $target.Status })
        $target.Tests = @($target.Tests | Sort-Object -Property { [String]$_.Assessment })
    }
    $targets = @($targets | Sort-Object -Property @{ Expression = { $severity[$_.Status] } }, @{ Expression = { $_.HostName } })

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<div class="vsan-health-results">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets $targets -Noun 'Clusters')))
    foreach ($row in $coverageRows) {
        $null = $sb.Append('<div class="rows-caption">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "Supplemental coverage ($($row.Status)): $($row.Detail)")).Append('</div>')
    }
    foreach ($row in $collectionRows) {
        $scope = if ($row.ClusterName) { " — $($row.ClusterName)" } else { '' }
        $null = $sb.Append('<div class="rows-caption vsan-collection-error">').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "Overall/category collection ($($row.Status))${scope}: $($row.Detail)")).Append('</div>')
    }
    foreach ($target in $targets) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlVsanHealthCluster -Target $target)) }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlVsanResyncHeadroom {

    <#
        .SYNOPSIS
        Groups rebuild planning evidence by cluster and host.

        .DESCRIPTION
        Reuses ESX host cards and status counts, retaining every planning field.
        Cluster collection failures remain separate from assessed host counts.

        .PARAMETER Rows
        Resync headroom rows. Null or empty input produces no markup.

        .OUTPUTS
        [String] HTML containing expandable cluster and host evidence.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlVsanResyncHeadroom -Rows $result.Rows

        .NOTES
        Matches the live and downloaded report's resync headroom hierarchy.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    if (-not $Rows -or $Rows.Count -eq 0) { return '' }
    $hosts = [System.Collections.Generic.List[Object]]::new()
    $evidence = [System.Collections.Generic.List[Object]]::new()
    foreach ($row in $Rows) {
        if ($row.Topology -ceq 'Flat') {
            $row = $row | Select-Object -Property *
            $row.Topology = 'Standard vSAN cluster (Flat)'
        }
        if (-not $row.HostName -or $row.HostName -eq '(cluster)') {
            $evidence.Add($row)
            continue
        }
        $fields = [ordered]@{ ClusterName = $row.Cluster }
        foreach ($property in $row.PSObject.Properties) {
            if ($property.Name -eq 'Cluster') { continue }
            $fields[$property.Name] = $property.Value
        }
        if ($fields.DataToSyncGB -is [ValueType]) {
            $fields.DataToSyncGB = [String]::Format([Globalization.CultureInfo]::InvariantCulture, '{0:#,0.#}', $fields.DataToSyncGB)
        }
        $hosts.Add([PSCustomObject]$fields)
    }
    $sb = [System.Text.StringBuilder]::new('<div class="vsan-resync-headroom">')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlHostDetailCard -HostDetails $hosts.ToArray() -HostDetailsLabel 'Hosts'))
    foreach ($group in @($evidence | Group-Object -Property Cluster | Sort-Object -Property Name)) {
        $name = if ($group.Name) { $group.Name } else { 'No cluster recorded' }
        $status = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $group.Group
        $badge = Format-VcfUpgradePrecheckHtmlFindingBadge -Label $status -Status $status
        $title = ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "$name · Cluster evidence"
        $null = $sb.Append("<details class=`"host-cluster-group`"><summary>$title$badge</summary><div class=`"host-cluster-body`">")
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows $group.Group)).Append('</div></details>')
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}

#endregion ReportingHostFindings
