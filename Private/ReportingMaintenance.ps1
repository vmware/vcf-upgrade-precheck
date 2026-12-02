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


#region ReportingMaintenance

# Static HTML port of the esx_maintenance_readiness renderers in Tools/ui/common.js
# (renderMaintenanceReadiness and its lane, summary, issue and methodology helpers). The saved
# report does not render the interactive report's VM filter box.

function Get-VcfUpgradePrecheckHtmlMaintenanceLane {

    <#
        .SYNOPSIS
        Maps a maintenance-readiness row to its assessment category (lane).

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.maintenanceLane. Host-configuration fault types have their own lane;
        rows without a vSAN mode are compute evacuation evidence; vSAN rows are split by
        evacuation mode, taken from Mode or from the "<host> / vSAN <mode>" Object text.

        .PARAMETER Row
        A maintenance-readiness row.

        .OUTPUTS
        [String] the lane name.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlMaintenanceLane -Row $row
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $faultLanes = @{
        PendingReboot = 'Pending reboot'; EamInitialization = 'EAM initialization'; EamAgentVms = 'EAM agent VMs'
        VpxaService = 'vpxa management agent'; NtpService = 'NTP service'; PasswordAgingPolicy = 'Password aging policy'
        HostnameSyntax = 'Hostname syntax'; ManagerDnsResolution = 'Manager DNS resolution'
    }
    $faultType = [String]$Row.FaultType
    if ($faultLanes.ContainsKey($faultType)) { return $faultLanes[$faultType] }
    if ($faultType -ne 'VsanCapacitySimulation' -and -not $Row.Mode) { return 'Compute evacuation' }
    $mode = if ($Row.Mode) { [String]$Row.Mode } else { @(([String]$Row.Object) -split ' / vSAN ')[1] }
    if ($mode -eq 'Full') { return 'vSAN full data migration' }
    if ($mode -eq 'EnsureAccessibility') { return 'vSAN workload availability' }
    return 'vSAN evidence'
}
function Test-VcfUpgradePrecheckHtmlMaintenanceGroup {

    <#
        .SYNOPSIS
        Tests whether a result is an esx_maintenance_readiness result with grouped rows.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.hasMaintenanceGroups: the check id matches and every row carries Host,
        Cluster and Object properties.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .OUTPUTS
        [Bool] true when the grouped maintenance layout applies.

        .EXAMPLE
        Test-VcfUpgradePrecheckHtmlMaintenanceGroup -Result $result
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    if ($Result.CheckId -ne 'esx_maintenance_readiness') { return $false }
    $rows = @($Result.Rows | Where-Object { $null -ne $_ })
    if ($rows.Count -eq 0) { return $false }
    foreach ($row in $rows) {
        foreach ($name in @('Host', 'Cluster', 'Object')) {
            if (-not $row.PSObject.Properties[$name]) { return $false }
        }
    }
    return $true
}
function Format-VcfUpgradePrecheckHtmlMaintenanceMethodology {

    <#
        .SYNOPSIS
        Renders the collapsible "How this check works" block for the maintenance-readiness check.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.maintenanceMethodology. Remediation is left out when the result's
        Fail/Warning/Error remediation is already shown above the results.

        .PARAMETER Result
        The VcfUpgradePrecheck.Result object.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlMaintenanceMethodology -Result $result
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $remediationShownAbove = $Result.Status -in @('Fail', 'Warning', 'Error')
    $pairs = [Ordered]@{
        'Information'         = $Result.Information
        'Validation Criteria' = $Result.ValidationCriteria
        'Remediation'         = if ($remediationShownAbove) { $null } else { $Result.Remediation }
    }
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="maintenance-methodology"><summary>How this check works</summary><dl>')
    foreach ($name in $pairs.Keys) {
        if ([String]::IsNullOrWhiteSpace([String]$pairs[$name])) { continue }
        $null = $sb.Append('<dt>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $name)).Append('</dt><dd>')
        $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -Value $pairs[$name])).Append('</dd>')
    }
    return $sb.Append('</dl></details>').ToString()
}
function Get-VcfUpgradePrecheckHtmlMaintenanceSummary {

    <#
        .SYNOPSIS
        Builds a cluster heading's category counts and per-category exception chips.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.maintenanceSummary. Compute evacuation and the two vSAN migration
        lanes always count; the other lanes count only when they have evidence. Exception chips
        list every category that is not Pass, worst first, with the number of affected hosts.

        .PARAMETER Rows
        One cluster's rows.

        .OUTPUTS
        [PSCustomObject] with Counts (placed inside the heading) and Findings (placed after it).

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlMaintenanceSummary -Rows $clusterRows
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $lanes = @('Compute evacuation', 'vSAN full data migration', 'vSAN workload availability', 'vSAN evidence', 'vpxa management agent', 'NTP service', 'Password aging policy', 'Hostname syntax', 'Manager DNS resolution', 'EAM initialization', 'EAM agent VMs', 'Pending reboot')
    $rowLanes = @($Rows | ForEach-Object { Get-VcfUpgradePrecheckHtmlMaintenanceLane -Row $_ })
    $assessments = @(for ($index = 0; $index -lt $lanes.Count; $index++) {
        $evidence = @(for ($rowIndex = 0; $rowIndex -lt $Rows.Count; $rowIndex++) { if ($rowLanes[$rowIndex] -eq $lanes[$index]) { $Rows[$rowIndex] } })
        if ($evidence.Count -eq 0 -and $index -gt 2) { continue }
        $affected = @($evidence | Where-Object { $_.Status -ne 'Pass' -and $_.Status -ne 'Skipped' } | ForEach-Object { [String]$_.Host } | Select-Object -Unique).Count
        $status = if ($evidence.Count -gt 0) { Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $evidence } else { 'Skipped' }
        [PSCustomObject]@{ Lane = $lanes[$index]; Status = $status; Assessed = $evidence.Count -gt 0; Affected = $affected }
    })

    $countWords = [Ordered]@{ Fail = 'failed'; Error = 'error'; Warning = 'warning'; Skipped = 'not assessed'; Pass = 'passed' }
    $countParts = @(foreach ($status in $countWords.Keys) {
        $count = @($assessments | Where-Object { $_.Status -eq $status }).Count
        if ($count -eq 0) { continue }
        $plural = if ($count -gt 1 -and $status -in @('Error', 'Warning')) { 's' } else { '' }
        "<span class=`"maintenance-count $status`">$count $($countWords[$status])$plural</span>"
    })
    $counts = '<span class="maintenance-counts" aria-label="Assessment categories">Categories: ' + ($countParts -join ' &middot; ') + '</span>'

    $rank = @{ Fail = 0; Error = 1; Warning = 2; Skipped = 3; Pass = 4 }
    $icons = @{ Warning = [String][char]0x26A0; Skipped = [String][char]0x25CB }
    $sb = [System.Text.StringBuilder]::new('<span class="maintenance-exceptions">')
    foreach ($assessment in @($assessments | Sort-Object -Property { $rank[$_.Status] } -Stable)) {
        if ($assessment.Status -eq 'Pass') { continue }
        $icon = if ($icons.ContainsKey($assessment.Status)) { $icons[$assessment.Status] } else { [String][char]0x2715 }
        $label = "$($assessment.Lane): $(if ($assessment.Assessed) { $assessment.Status } else { 'Not assessed' })"
        if ($assessment.Affected -gt 0) { $label += " $([char]0x00B7) $($assessment.Affected) host$(if ($assessment.Affected -eq 1) { '' } else { 's' })" }
        $null = $sb.Append("<span class=`"maintenance-exception $($assessment.Status)`"><span class=`"maintenance-status-icon`" aria-hidden=`"true`">$icon</span>")
        $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label)).Append('</span>')
    }
    $null = $sb.Append('</span>')
    return [PSCustomObject]@{ Counts = $counts; Findings = $sb.ToString() }
}
function Format-VcfUpgradePrecheckHtmlMaintenanceVmList {

    <#
        .SYNOPSIS
        Renders the VM and affected-host table for DRS-disabled findings.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderMaintenanceVmList without the interactive filter box.

        .PARAMETER Rows
        The issue group's rows.

        .OUTPUTS
        [String] the markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlMaintenanceVmList -Rows $issueRows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $targets = @{}
    foreach ($row in $Rows) {
        $name = if ($row.Object) { [String]$row.Object } else { 'Unknown VM/object' }
        if (-not $targets.ContainsKey($name)) { $targets[$name] = [System.Collections.Generic.HashSet[String]]::new() }
        $null = $targets[$name].Add($(if ($row.Host) { [String]$row.Host } else { 'Unknown host' }))
    }
    $names = [String[]]@($targets.Keys)
    [Array]::Sort($names, [StringComparer]::Ordinal)
    $tableRows = @(foreach ($name in $names) {
        $hostNames = [String[]]@($targets[$name])
        [Array]::Sort($hostNames, [StringComparer]::Ordinal)
        [PSCustomObject][Ordered]@{ 'VM' = $name; 'Affected host simulations' = ($hostNames -join ', ') }
    })
    return '<div class="maintenance-vm-list">' + (Format-VcfUpgradePrecheckHtmlRowsTable -Rows $tableRows -PreserveColumnOrder) + '</div>'
}
function Format-VcfUpgradePrecheckHtmlMaintenanceIssue {

    <#
        .SYNOPSIS
        Renders one group of identical maintenance findings as a collapsible issue card.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderMaintenanceIssue. DRS-disabled groups show the description, a
        fixed remediation sentence and a VM list; every other group shows a Host/Detail table.
        A "Simulation metadata" (or "Simulation evidence" for DRS) block holds the raw rows.

        .PARAMETER Rows
        The issue group's rows; all share lane, fault type, status and detail.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlMaintenanceIssue -Rows $issueRows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $first = $Rows[0]
    $lane = Get-VcfUpgradePrecheckHtmlMaintenanceLane -Row $first
    $isCompute = $lane -eq 'Compute evacuation'
    $isDrs = $isCompute -and $first.FaultType -eq 'DrsDisabledOnVm'
    $objectCount = @($Rows | ForEach-Object { [String]$_.Object } | Select-Object -Unique).Count
    $hostCount = @($Rows | ForEach-Object { [String]$_.Host } | Select-Object -Unique).Count
    $label = if ($first.Status -eq 'Pass') { 'Passed findings' }
        elseif ($isDrs) { 'DRS disabled (DrsDisabledOnVm)' }
        elseif ($isCompute) { if ($first.FaultType) { [String]$first.FaultType } else { 'Compute evacuation evidence' } }
        else { $lane }
    if ($isDrs) { $label += " $([char]0x00B7) $objectCount VM entries" }
    $label += " $([char]0x00B7) $hostCount host$(if ($hostCount -eq 1) { '' } else { 's' })"

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="host-details maintenance-issue"><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label $first.Status -Status $first.Status)).Append('</summary><div class="host-details-body">')
    if ($isDrs) {
        if ($first.Detail) {
            $null = $sb.Append('<p><strong>Description: </strong>').Append((ConvertTo-VcfUpgradePrecheckHtmlRemediationEncoded -Value $first.Detail)).Append('</p>')
        }
        $null = $sb.Append('<p><strong>Remediation: </strong>Enable DRS participation for these VMs, or plan manual evacuation if the override is intentional.</p>')
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlMaintenanceVmList -Rows $Rows))
        $evidenceRows = $Rows
    } else {
        if ($first.FaultType -eq 'VsanCapacitySimulation' -and $lane -eq 'vSAN workload availability' -and $first.Status -eq 'Warning') {
            $null = $sb.Append('<p class="maintenance-recommendation">After you resolve blocking findings, choose <strong>Ensure Accessibility</strong> in the vSphere Client when entering maintenance mode if your plan allows temporary storage policy noncompliance. Take one host into maintenance at a time. Wait for vSAN to finish resynchronizing before starting the next host.</p>')
        }
        $findingRows = @($Rows | ForEach-Object {
            $finding = [Ordered]@{ Host = $_.Host }
            if ($first.Status -eq 'Pass') { $finding['Assessment'] = Get-VcfUpgradePrecheckHtmlMaintenanceLane -Row $_ }
            elseif ($isCompute) { $finding['Object'] = $_.Object }
            $finding['Detail'] = $_.Detail
            $finding['Status'] = $_.Status
            [PSCustomObject]$finding
        })
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows $findingRows -PreserveColumnOrder))
        $evidenceRows = @($Rows | Select-Object -Property * -ExcludeProperty Detail)
    }
    $evidenceTitle = if ($isDrs) { 'Simulation evidence' } else { 'Simulation metadata' }
    $null = $sb.Append('<details class="maintenance-source-evidence"><summary>').Append($evidenceTitle).Append('</summary>')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($evidenceRows))).Append('</details></div></details>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlMaintenanceCluster {

    <#
        .SYNOPSIS
        Renders one cluster's maintenance-readiness block.

        .DESCRIPTION
        Port of the per-cluster block in VcfUpgradePrecheckUI.renderMaintenanceReadiness. Passing rows
        collapse into one "Passed findings" issue; other rows group by lane, fault type, status
        and detail (vSAN capacity simulations ignore detail), worst status first.

        .PARAMETER Name
        The cluster name.

        .PARAMETER Rows
        The cluster's rows.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlMaintenanceCluster -Name 'cl01' -Rows $clusterRows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $hostCount = @($Rows | ForEach-Object { [String]$_.Host } | Select-Object -Unique).Count
    $summary = Get-VcfUpgradePrecheckHtmlMaintenanceSummary -Rows $Rows
    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="host-cluster-group maintenance-cluster"><summary><span class="maintenance-cluster-heading"><span class="maintenance-cluster-name">')
    $null = $sb.Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value "$Name $([char]0x00B7) $hostCount host$(if ($hostCount -eq 1) { '' } else { 's' })"))
    $null = $sb.Append('</span>').Append($summary.Counts).Append('</span>').Append($summary.Findings).Append('</summary><div class="host-cluster-body">')

    $rank = @{ Fail = 0; Error = 1; Warning = 2; Skipped = 3; Pass = 4 }
    $issues = [Ordered]@{}
    foreach ($row in $Rows) {
        $detailKey = if ($row.FaultType -eq 'VsanCapacitySimulation') { '' } else { [String]$row.Detail }
        $groupKey = if ($row.Status -eq 'Pass') { 'Passed findings' } else { (Get-VcfUpgradePrecheckHtmlMaintenanceLane -Row $row), $row.FaultType, $row.Status, $detailKey -join "`0" }
        if (-not $issues.Contains($groupKey)) { $issues[$groupKey] = [System.Collections.Generic.List[Object]]::new() }
        $issues[$groupKey].Add($row)
    }
    $ordered = @($issues.Keys | Sort-Object -Property @{ Expression = { [Int]$rank[[String]$issues[$_][0].Status] } }, @{ Expression = { $_ } })
    foreach ($key in $ordered) { $null = $sb.Append((Format-VcfUpgradePrecheckHtmlMaintenanceIssue -Rows $issues[$key].ToArray())) }
    return $sb.Append('</div></details>').ToString()
}
function Format-VcfUpgradePrecheckHtmlMaintenanceReadiness {

    <#
        .SYNOPSIS
        Renders esx_maintenance_readiness rows as one block per cluster.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderMaintenanceReadiness: an instruction line, a Summary bar counting
        clusters by status, then cluster blocks
        ordered Fail, Error, Warning, Skipped, Pass and alphabetically within a status.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [String] the markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlMaintenanceReadiness -Rows $result.Rows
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
        $name = if ($row.Cluster) { [String]$row.Cluster } else { 'No cluster recorded' }
        if (-not $clusters.Contains($name)) { $clusters[$name] = [System.Collections.Generic.List[Object]]::new() }
        $clusters[$name].Add($row)
    }
    $rank = @{ Fail = 0; Error = 1; Warning = 2; Skipped = 3; Pass = 4 }
    $statusOf = @{}
    foreach ($name in $clusters.Keys) { $statusOf[$name] = Get-VcfUpgradePrecheckHtmlTargetStatus -Rows $clusters[$name].ToArray() }

    $clusterTargets = @(foreach ($name in $clusters.Keys) { [PSCustomObject]@{ Rows = $clusters[$name].ToArray() } })
    $sb = [System.Text.StringBuilder]::new('<div class="maintenance-readiness"><p>Expand a cluster, then a category, to see affected VMs, hosts, and simulation results.</p>')
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml (Format-VcfUpgradePrecheckHtmlTargetCount -Targets $clusterTargets -Noun 'Clusters')))
    foreach ($name in @($clusters.Keys | Sort-Object -Property @{ Expression = { $rank[$statusOf[$_]] } }, @{ Expression = { $_ } })) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlMaintenanceCluster -Name $name -Rows $clusters[$name].ToArray()))
    }
    return $sb.Append('</div>').ToString()
}

#endregion ReportingMaintenance
