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
function Get-VcfUpgradePrecheckEsxHostConnectivityDetail {
    <#
        .SYNOPSIS
        Projects one connectivity detail object per ESX host.
        .DESCRIPTION
        Connected and Maintenance hosts pass. Other connection states or remembered inventory
        unavailability fail. Reports the observed state without probing host or NSX connectivity.
        .PARAMETER VMHost
        Host inventory objects for one vCenter.
        .PARAMETER Context
        Optional run context retaining confirmed host reachability failures.
        .PARAMETER Server
        Owning vCenter endpoint.
        .OUTPUTS
        [Object[]] Per-host observations with stable host and cluster IDs when available.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostConnectivityDetail -VMHost $hosts
        .NOTES
        Retains shared host-unavailability tracking and failure deduplication for dependent checks.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $reportedFailures = $Context.UnavailableEsxHostFailures
    $hostDetails = foreach ($hostItem in $VMHost) {
        $responding = Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -Server $Server -VMHost $hostItem
        $connectionState = [String]$hostItem.ConnectionState
        $detail = ''
        $status = 'Pass'
        if (-not $responding) {
            $status = 'Fail'
            $detail = "vCenter reports connection state '$connectionState'. Restore host connectivity before proceeding with the upgrade."
            if ([String]::IsNullOrWhiteSpace($connectionState)) { $detail = 'vCenter did not provide a host connection state. Verify host connectivity and rerun this check.' }
            if ($connectionState -in @('Connected', 'Maintenance')) { $detail = "Host was unavailable earlier in this run; current inventory reports '$connectionState'. Rerun this check to reassess connectivity." }
            $key = Get-VcfUpgradePrecheckHostInventoryKey -Server $Server -VMHost $hostItem
            if ($key -and $null -ne $reportedFailures -and -not $reportedFailures.TryAdd($key, $true)) {
                $status = 'Skipped'
                $detail = "Host unavailability was already reported by an earlier check; current inventory connection state is '$connectionState'."
            }
        }
        [PSCustomObject]@{
            ClusterName = [String]$hostItem.Parent.Name; ClusterId = [String]$hostItem.Parent.Id
            HostName = [String]$hostItem.Name; HostId = [String]$hostItem.Id; ConnectionState = $connectionState
            Status = $status; Detail = $detail
        }
    }
    return @($hostDetails | Sort-Object -Property ClusterName, HostName)
}
function Get-VcfUpgradePrecheckEsxLastConnectionTime {
    <#
        .SYNOPSIS
        Reads the latest retained successful connection event for each unavailable ESX host.
        .DESCRIPTION
        Uses vCenter event history as evidence of reachability. A connection event can predate the last heartbeat.
        .PARAMETER HostDetails
        Host observations from one vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .OUTPUTS
        [Hashtable] UTC timestamps keyed by PowerCLI host ID.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxLastConnectionTime -HostDetails $hostDetails -Server 'vc.example.com'
        .NOTES
        Event history is optional evidence. If a query fails, retain timestamps already collected.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$HostDetails,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $connectionTimes = @{}
    $hostIds = @($HostDetails | Where-Object {
        $_.ConnectionState -notin 'Connected', 'Maintenance' -and $_.HostId -match '^HostSystem-host-\d+$'
    } | Select-Object -ExpandProperty HostId -Unique)
    if ($hostIds.Count -eq 0) { return $connectionTimes }

    try {
        $service = Get-View -Id ServiceInstance -Property Content.EventManager -Server $Server -ErrorAction Stop
        $eventManager = Get-View -Id $service.Content.EventManager -Server $Server -ErrorAction Stop
        $filter = [VMware.Vim.EventFilterSpec]::new()
        $filter.EventTypeId = @('HostConnectedEvent')
        $filter.MaxCount = 1
        $filter.DisableFullMessage = $true
        $filter.Entity = [VMware.Vim.EventFilterSpecByEntity]::new()
        $filter.Entity.Recursion = 'self'
        $view = [VMware.Vim.EventManagerViewByStartId]::new()
        $view.StartEventId = 2147480000
        $view.IsForward = $false

        # EventFilterSpec supports a single entity. Scoping each query keeps busy hosts from crowding out older events for other hosts.
        foreach ($hostId in $hostIds) {
            $hostRef = [VMware.Vim.ManagedObjectReference]::new()
            $hostRef.Type = 'HostSystem'
            $hostRef.Value = $hostId.Substring('HostSystem-'.Length)
            $filter.Entity.Entity = $hostRef
            $connectionEvent = $eventManager.QueryEvents($filter, $view) | Select-Object -First 1
            if ($connectionEvent.CreatedTime -is [DateTime] -and $connectionEvent.CreatedTime -ne [DateTime]::MinValue) {
                $connectionTimes[$hostId] = $connectionEvent.CreatedTime.ToUniversalTime().ToString(
                    "yyyy-MM-dd HH:mm:ss 'UTC'", [Globalization.CultureInfo]::InvariantCulture)
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read ESX connection event history from ${Server}. $($_.Exception.Message)"
    }
    return $connectionTimes
}
function Test-VcfEsxHostConnectivity {
    <#
        .SYNOPSIS
        Fails when vCenter reports an ESX host as disconnected or not responding.
        .DESCRIPTION
        Owns the unreachable-host failure so other host checks can report such hosts as not assessed
        instead of repeating the same failure. Reads vCenter inventory and connection events without contacting hosts.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object for the active environment.
        .PARAMETER DisplayName
        Optional friendly name for the check.
        .OUTPUTS
        [PSObject[]] Per-domain results from New-VcfUpgradePrecheckPerDomainResult.
        .EXAMPLE
        Test-VcfEsxHostConnectivity -Context $context
        .NOTES
        Retrieves live inventory once per vCenter. The summary names up to ten failed hosts;
        HostDetails retains every host for filtering and remediation.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_host_connectivity'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $failureSampleLimit = 10
    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $vcenterFqdn)
            if ($hosts.Count -eq 0) { throw [System.InvalidOperationException]::new('No ESX hosts were returned for this vCenter.') }
            $hostDetails = @(Get-VcfUpgradePrecheckEsxHostConnectivityDetail -Context $Context -Server $vcenterFqdn -VMHost $hosts)
            $connectionTimes = Get-VcfUpgradePrecheckEsxLastConnectionTime -HostDetails $hostDetails -Server $vcenterFqdn
            $failedCount = 0
            $skippedCount = 0
            $failureSample = [System.Collections.Generic.List[String]]::new($failureSampleLimit)
            foreach ($hostDetail in $hostDetails) {
                if ($hostDetail.ConnectionState -notin 'Connected', 'Maintenance') {
                    $lastReachable = $connectionTimes[$hostDetail.HostId] ?? 'Unavailable'
                    $hostDetail | Add-Member -NotePropertyName 'Last Known Reachable' -NotePropertyValue $lastReachable
                }
                if ($hostDetail.Status -eq 'Skipped') { $skippedCount++ }
                if ($hostDetail.Status -eq 'Fail') {
                    $failedCount++
                    if ($failureSample.Count -lt $failureSampleLimit) {
                        $sampleState = [String]$hostDetail.ConnectionState
                        if ([String]::IsNullOrWhiteSpace($sampleState)) { $sampleState = 'Unknown' }
                        $failureSample.Add("$($hostDetail.HostName) ($sampleState)")
                    }
                }
            }
            $status = 'Pass'
            $detail = "vCenter reports all $($hostDetails.Count) ESX hosts as Connected or in Maintenance Mode."
            if ($skippedCount -gt 0) { $detail = "vCenter inventory reviewed for $($hostDetails.Count) ESX hosts; $skippedCount unavailable host(s) were already reported by an earlier check." }
            if ($skippedCount -eq $hostDetails.Count) { $status = 'Skipped' }
            if ($failedCount -gt 0) {
                $status = 'Fail'
                $detail = "This check flagged $failedCount of $($hostDetails.Count) ESX hosts for connection issues. Review $($failureSample -join ', ') in vCenter."
                if ($failedCount -gt $failureSample.Count) { $detail += " See Hosts for all $failedCount failures." }
                if ($skippedCount -gt 0) { $detail += " Another $skippedCount unavailable host(s) were already reported by an earlier check." }
            }
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $status; Detail = $detail; HostDetails = $hostDetails }
        } catch {
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Error'; Detail = $_.Exception.Message; HostDetails = @() }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -Remediation $remediation -StartedAt $startedAt
}
