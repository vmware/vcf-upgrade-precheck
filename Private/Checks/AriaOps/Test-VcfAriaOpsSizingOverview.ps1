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
#region AriaOps
function Get-VcfUpgradePrecheckAriaOpsSizingStatIndex {
    <#
        .SYNOPSIS
        Indexes current sizing metrics and records conflicting resource or metric evidence.
        .PARAMETER Values
        Per-resource records returned by the current statistics query.
        .PARAMETER KeyPattern
        Pattern identifying sizing-related metrics.
        .OUTPUTS
        [Hashtable] Statistics evidence keyed by resource ID.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [String]$KeyPattern,
        [Parameter()] [AllowNull()] [Object[]]$Values
    )

    $index = @{}
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $numericStyle = [Globalization.NumberStyles]::Float
    foreach ($resourceStats in $Values) {
        $id = [Guid]::Empty
        if (-not [Guid]::TryParse([String]$resourceStats.ResourceId, [Ref]$id) -or $id -eq [Guid]::Empty) { continue }
        if ($index.ContainsKey($id)) {
            $index[$id] = [PSCustomObject]@{ Metrics = @(); Issue = 'Multiple statistics records were returned for this resource.' }
            continue
        }
        $issue = ''
        $metrics = @(foreach ($metric in @($resourceStats.StatList.Stat) | Where-Object { $_.StatKey.Key -match $KeyPattern } | Group-Object -Property { $_.StatKey.Key } | Sort-Object Name) {
            $data = @($metric.Group[0].Data)
            $value = 'N/A'
            $number = [Double]0
            if ($metric.Count -gt 1 -or $data.Count -gt 1) {
                $issue = 'One or more sizing metrics have multiple current values.'
            } elseif ($data.Count -eq 1 -and [Double]::TryParse([String]$data[0], $numericStyle, $culture, [Ref]$number) -and [Double]::IsFinite($number)) {
                $value = $number
            }
            [PSCustomObject]@{ Key = $metric.Name; Value = $value }
        })
        $index[$id] = [PSCustomObject]@{ Metrics = $metrics; Issue = $issue }
    }
    return $index
}
function Test-VcfAriaOpsSizingOverview {

    <#
        .SYNOPSIS
        Reports Aria Operations' own self-monitored CPU/memory/disk/network/object-count metrics
        for reviewer visibility.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsTarget to connect to every Aria Operations instance declared on the
        environment (see Private/AriaOpsHelpers.ps1), resolves the instance's self-monitoring adapter kind key via
        Get-VcfUpgradePrecheckAriaOpsSelfMonitoringAdapterKind (discovered from the instance's own adapter
        inventory rather than a hardcoded key - a hardcoded 'VCOPS_VCOPS_ADAPTER' guess was
        confirmed live to return zero resources, see ARIA_OPS_CONNECTOR_PLAN.md), enumerates that
        adapter's resources via Get-VcfUpgradePrecheckAriaOpsSelfMonitoringResource (the cluster and
        node(s) Aria Operations' own dashboards chart), and pulls their latest stats via
        Get-VcfUpgradePrecheckAriaOpsResourceStat.

        This is an inventory check with no numeric pass/fail threshold: the exact StatKey names
        Aria Operations reports for CPU/memory/disk/network/object-count metrics have not been
        confirmed live against a real instance (see ARIA_OPS_CONNECTOR_PLAN.md), so no numeric
        threshold is evaluated. Instead, every returned StatKey whose name matches a
        sizing-related keyword (cpu, mem, disk, network/net, storage, object, latency, capacity)
        is attributed to its resource for reviewer interpretation - a deliberately broad,
        name-based filter rather than a hardcoded key list, so it degrades gracefully if key
        names differ across versions.

        Outcome behavior:
        - Skipped: Returns 'Skipped' if no Aria Operations instance is known at all. A
          per-resource kind that never publishes sizing metrics (Watchdog, Admin UI, Adapter,
          Collector, Controller, ManagementPackGroup - see $noSizingMetricsResourceKindPattern)
          also reports its own row as Skipped rather than Warning, with a Detail explaining why,
          since it reporting zero sizing metrics is expected, not a sign of a stale/disconnected
          resource.
        - Warning: Returns 'Warning' if any self-monitoring resource of a kind that normally
          does publish sizing metrics reported zero of them (a stale or disconnected
          self-monitoring resource), or the resource inventory is incomplete.
        - Pass: Returns 'Pass' when every self-monitoring resource that can report sizing
          metrics reported at least one.
        - Fail: Returns 'Fail' for a target if connecting or querying it fails, no
          self-monitoring adapter instance is found, or the API returns no self-monitoring
          resource data.

        Builds a per-resource breakdown ('HostDetails') with each resource's Status
        (Pass/Warning/Skipped) and the sizing-related metrics it reported, rendered as one
        collapsible card per resource with an alphabetized key/value table of its metrics -
        matching Test-VcfAriaApplianceDiskSpace's per-node card pattern. A metric whose
        latest data point is missing still appears in that table, with its value shown as
        'N/A' rather than being silently omitted.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_sizing_overview'
    $component = 'Aria Operations'

    $sizingKeyPattern = '(?i)cpu|mem|disk|network|net_|net\||storage|object|latency|capacity'
    $noSizingMetricsResourceKindPattern = '(?i)watchdog|admin ui|adapter|collector|controller|managementpackgroup'

    $targets = Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn -Remediation "Verify network access and the configured Operations credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $adapterKindKey = Get-VcfUpgradePrecheckAriaOpsSelfMonitoringAdapterKind -Connection $target.Connection
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read Operations self-monitoring data on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to resolve $component' self-monitoring adapter kind: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        if (-not $adapterKindKey) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read Operations self-monitoring data on $($target.Fqdn), then rerun the check." `
                -Exception "No self-monitoring adapter instance was found on $component." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $resourceResponse = Get-VcfUpgradePrecheckAriaOpsSelfMonitoringResource -Connection $target.Connection -AdapterKindKey $adapterKindKey
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read Operations self-monitoring data on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for self-monitoring resources: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $resources = [Collections.Generic.List[Object]]::new()
        $resourceIds = [Collections.Generic.HashSet[Guid]]::new()
        $incomplete = $false
        if ($resourceResponse.ResourceList -is [Collections.IList]) {
            foreach ($resource in $resourceResponse.ResourceList) {
                $id = [Guid]::Empty
                if (-not [Guid]::TryParse([String]$resource.Identifier, [Ref]$id) -or $id -eq [Guid]::Empty -or -not $resourceIds.Add($id)) {
                    $incomplete = $true
                    continue
                }
                $resources.Add($resource)
            }
        }
        if ($resources.Count -eq 0) {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read Operations self-monitoring data on $($target.Fqdn), then rerun the check." `
                -Exception "No self-monitoring resource data returned from the $component API." `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        try {
            $statsResponse = Get-VcfUpgradePrecheckAriaOpsResourceStat -Connection $target.Connection -ResourceId ([Guid[]]@($resourceIds))
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
                -TargetComponent $target.Fqdn `
                -Remediation "Verify that the scan account can read Operations self-monitoring data on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for self-monitoring stats: $($_.Exception.Message)" `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
            continue
        }

        $statsByResourceId = Get-VcfUpgradePrecheckAriaOpsSizingStatIndex -Values $statsResponse.Values -KeyPattern $sizingKeyPattern

        $hostDetails = [System.Collections.Generic.List[PSObject]]::new()
        foreach ($resource in $resources) {
            $evidence = $statsByResourceId[[Guid]$resource.Identifier]
            $metrics = @($evidence.Metrics | Where-Object { $_ })
            $rowStatus = if ($evidence.Issue) {
                'Warning'
            } elseif (@($metrics | Where-Object { $_.Value -is [Double] }).Count -gt 0) {
                'Pass'
            } elseif ($metrics.Count -eq 0 -and $resource.ResourceKey.Name -match $noSizingMetricsResourceKindPattern) {
                'Skipped'
            } else {
                'Warning'
            }
            $rowDetail = if ($evidence.Issue) {
                $evidence.Issue
            } elseif ($rowStatus -eq 'Skipped') {
                'This resource kind does not publish sizing-related metrics - skipped, not a sign of a stale or disconnected resource.'
            } elseif ($rowStatus -eq 'Warning') {
                'No usable sizing metrics were reported.'
            } else {
                $null
            }
            $hostDetails.Add([PSCustomObject]@{
                HostName = $resource.ResourceKey.Name
                Status   = $rowStatus
                Detail   = $rowDetail
                Metrics  = $metrics
            })
        }

        $warningCount = @($hostDetails | Where-Object { $_.Status -eq 'Warning' }).Count
        $skippedCount = @($hostDetails | Where-Object { $_.Status -eq 'Skipped' }).Count
        $detail = if ($warningCount -gt 0) {
            "$($resources.Count) $component self-monitoring resource(s) found; sizing metrics could not be verified for $warningCount resource(s)."
        } elseif ($skippedCount -gt 0) {
            "$($resources.Count) $component self-monitoring resource(s) found; $skippedCount are resource kinds that do not publish sizing-related metrics."
        } else {
            "$($resources.Count) $component self-monitoring resource(s) found, all reporting sizing-related metrics."
        }
        if ($incomplete) {
            $detail = "$($resources.Count) Aria Operations self-monitoring resource(s) could be assessed. Resource inventory contains missing, invalid, or repeated identifiers."
            if ($warningCount -gt 0) { $detail += " Sizing metrics could not be verified for $warningCount assessed resource(s)." }
        }
        $overallStatus = if ($incomplete -or $warningCount -gt 0) { 'Warning' } else { 'Pass' }

        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $overallStatus `
            -TargetComponent $target.Fqdn -Detail $detail -HostDetails $hostDetails.ToArray() `
            -HostDetailsLabel 'Resources' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resultDisplayName -Component $component
    }

    return @($results)
}
#endregion
