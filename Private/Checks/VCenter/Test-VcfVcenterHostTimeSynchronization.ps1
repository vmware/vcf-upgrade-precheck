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
#region ESX host time synchronization
function Get-VcfVcenterHostTimeInfo {

    <#
        .SYNOPSIS
        Reads host time service information in one vCenter inventory request.

        .DESCRIPTION
        Retrieves HostSystem views with managed-object identities and HostDateTimeInfo.

        .PARAMETER Server
        vCenter FQDN.

        .OUTPUTS
        [PSObject[]] HostSystem views with date and time information.

        .EXAMPLE
        Get-VcfVcenterHostTimeInfo -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    return @(Get-View -ViewType HostSystem -Property 'Name', 'Config.DateTimeInfo', 'ConfigManager.DateTimeSystem' -Server $Server -ErrorAction Stop)
}
function Get-VcfVcenterHostTimeVerification {
    <#
        .SYNOPSIS
        Verifies time services through bounded native host diagnostics.
        .DESCRIPTION
        Resolves unique date-time systems in batches and runs TestTimeService sequentially. A host diagnostic failure is recorded for that host. A failed batch lookup, vCenter connection failure, or pending worker cleanup stops further requests.
        A collection failure stops further requests; remaining hosts retain unknown evidence.
        The diagnostic does not change host time configuration and requires Host.Config.DateTime.
        .PARAMETER Reference
        HostDateTimeSystem references for hosts needing verification.
        .PARAMETER Server
        Owning vCenter FQDN.
        .OUTPUTS
        [Hashtable] Diagnostic evidence keyed by date-time system reference value.
        .EXAMPLE
        Get-VcfVcenterHostTimeVerification -Reference $references -Server 'vc.example.com'
        .NOTES
        TestTimeService is available starting with vSphere API 7.0 Update 3.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Reference,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $results = @{}
    $unique = @($Reference | Where-Object { $null -ne $_ -and -not [String]::IsNullOrWhiteSpace($_.Value) } | Sort-Object -Property Value -Unique)
    foreach ($item in $unique) {
        $results[[String]$item.Value] = [PSCustomObject]@{ WorkingNormally = $null; Report = ''; Error = 'Live verification was not run after an earlier collection failure.' }
    }
    $batchSize = 32
    $failed = $false
    for ($offset = 0; $offset -lt $unique.Count -and -not $failed; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $unique.Count) - 1
        $batch = @($unique[$offset..$last])
        $views = @{}
        try {
            foreach ($view in @(Get-View -Id $batch -Property DateTimeInfo -Server $Server -ErrorAction Stop)) { $views[[String]$view.MoRef.Value] = $view }
        } catch {
            foreach ($item in $batch) {
                $results[[String]$item.Value].Error = "Live verification unavailable: $($_.Exception.Message)"
            }
            break
        }
        foreach ($item in $batch) {
            $key = [String]$item.Value
            try {
                $view = $views[$key]
                if ($null -eq $view) { throw [System.InvalidOperationException]::new('Host date-time system view was not returned.') }
                $response = @(Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds 30 -OperationName 'HostDateTimeSystem.TestTimeService' -ArgumentList @($view) -ScriptBlock {
                    Param ($View)
                    $View.TestTimeService()
                })
                if ($response.Count -ne 1 -or $response[0].WorkingNormally -isnot [Bool]) {
                    throw [System.FormatException]::new('Host time diagnostic returned no unique Boolean result.')
                }
                $results[$key] = [PSCustomObject]@{ WorkingNormally = $response[0].WorkingNormally; Report = (@($response[0].Report) -join '; '); Error = '' }
            } catch {
                $results[$key].Error = "Live verification unavailable: $($_.Exception.Message)"
                $collection = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_
                $cleanupPending = $_.Exception -is [TimeoutException] -and $_.Exception.Message.StartsWith('A previous host worker batch is still stopping', [StringComparison]::Ordinal)
                if ($cleanupPending -or $collection.Status -eq 'Fail' -or (Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_) -ne 'Unknown') {
                    $failed = $true
                    break
                }
            }
        }
    }
    return $results
}
function Test-VcfVcenterHostTimeSynchronization {

    <#
        .SYNOPSIS
        Checks whether every ESX host is synchronized to its configured time source.

        .DESCRIPTION
        Reads HostDateTimeInfo.serviceSync for all real hosts in each vCenter. False or unknown
        inventory states are verified with the native host time diagnostic. Unverified states
        remain Fail; a diagnostic reporting problems or disagreeing with inventory is Warning.
        Per-host actions distinguish service repair from monitoring reconciliation.
        HostDetails are grouped by cluster in the report.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional display name for the check result.

        .OUTPUTS
        [PSObject[]] One check result per vCenter.

        .EXAMPLE
        Test-VcfVcenterHostTimeSynchronization -Context (New-VcfUpgradePrecheckContext)
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_host_time_synchronization' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $VCenterFqdn)
        if ($hosts.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No ESX hosts were found in vCenter.'; HostDetails = @() }
        }

        $hostEvidence = foreach ($vmhost in $hosts) {
            $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $vmhost
            $id = $identity.HostId -creplace '^HostSystem-', ''
            [PSCustomObject]@{ HostObject = $vmhost; HostId = $id; ClusterId = $identity.ClusterId
                UnavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $VCenterFqdn -VMHost $vmhost }
        }
        $timeInfoById = @{}
        if ($hostEvidence | Where-Object { -not $_.UnavailableReason } | Select-Object -First 1) {
            foreach ($group in (Get-VcfVcenterHostTimeInfo -Server $VCenterFqdn | Group-Object -Property { [String]$_.MoRef.Value })) {
                if ($group.Name -and $group.Count -eq 1) { $timeInfoById[$group.Name] = $group.Group[0] }
            }
        }

        $references = @($hostEvidence | ForEach-Object {
            if (-not $_.UnavailableReason) {
                $view = $timeInfoById[$_.HostId]
                $sync = $view.Config.DateTimeInfo.ServiceSync
                if (($sync -isnot [Bool] -or -not $sync) -and $null -ne $view.ConfigManager.DateTimeSystem) { $view.ConfigManager.DateTimeSystem }
            }
        })
        $verification = Get-VcfVcenterHostTimeVerification -Reference $references -Server $VCenterFqdn
        $hostDetails = foreach ($evidence in $hostEvidence) {
            $vmhost = $evidence.HostObject
            $unavailableReason = $evidence.UnavailableReason
            if ($unavailableReason) {
                [PSCustomObject]@{ ClusterName = $vmhost.Parent.Name; ClusterId = $evidence.ClusterId; HostName = $vmhost.Name; HostId = $evidence.HostId; Synchronized = $null; TimeProtocol = $null; Status = 'Skipped'; Detail = $unavailableReason }
                continue
            }
            $view = $timeInfoById[$evidence.HostId]
            $timeInfo = $view.Config.DateTimeInfo
            $inventorySync = $timeInfo.ServiceSync
            $sync = $inventorySync
            $source = 'vCenter inventory'
            $detail = 'vCenter inventory reports synchronization with the configured time source; clock offset was not measured.'
            $live = $null
            $action = ''
            $monitoringEnabled = $null
            if ($timeInfo.DisableEvents -is [Bool]) { $monitoringEnabled = -not $timeInfo.DisableEvents }
            if ($inventorySync -isnot [Bool] -or -not $inventorySync) {
                $sync = $null
                $source = 'Unverified'
                $detail = 'Synchronization could not be verified; host date-time system reference is unavailable.'
                $action = 'Run Configure > System > Time Configuration > Test Services for this host. Check host connectivity, vSphere API support (7.0 Update 3 or later), and Host.Config.DateTime permission, then rerun the check.'
                $reference = $view.ConfigManager.DateTimeSystem
                if ($null -ne $reference) { $live = $verification[[String]$reference.Value] }
                if ($null -ne $live -and $live.WorkingNormally -is [Bool]) {
                    $sync = $live.WorkingNormally
                    $source = 'HostDateTimeSystem.TestTimeService'
                    $detail = 'Live host time diagnostic reports a problem with the configured time service.'
                    $action = 'Run Configure > System > Time Configuration > Test Services and review the diagnostic report. For NTP, verify the configured server, DNS, UDP 123 reachability, and ntpq -pn on the ESX host. Correct the reported issue; if ntpd remains stalled after correction, restart only the NTP service through the host Time Configuration page. Allow synchronization to settle, then retest and rerun the check.'
                    if ($sync) {
                        $detail = 'Live host time diagnostic is healthy, but vCenter inventory synchronization is false or unknown. Monitoring state requires reconciliation; clock offset was not measured.'
                        $action = 'On this host, open Configure > System > Time Configuration, run Test Services, and click Refresh. Verify the configured NTP/PTP protocol and Enable monitoring events setting. If monitoring is disabled, enable it under the customer time-service policy. Allow several minutes, then rerun the check. If the discrepancy persists, collect hostd.log, vpxa.log, and vCenter vpxd.log with the diagnostic result for Broadcom Support; do not restart vCenter services based on this flag alone.'
                    }
                } elseif ($null -ne $live) { $detail = $live.Error }
            }
            $status = if ($sync -isnot [Bool]) { 'Fail' } elseif ($sync -and $source -eq 'vCenter inventory') { 'Pass' } else { 'Warning' }
            [PSCustomObject]@{
                ClusterName  = $vmhost.Parent.Name
                ClusterId    = $evidence.ClusterId
                HostName     = $vmhost.Name
                HostId       = $evidence.HostId
                Synchronized = $sync
                InventorySynchronized = $inventorySync
                MonitoringEnabled = $monitoringEnabled
                EvidenceSource = $source
                DiagnosticReport = if ($null -ne $live) { $live.Report } else { '' }
                Detail = $detail
                Action = $action
                TimeProtocol = if ($null -ne $timeInfo) { $timeInfo.SystemClockProtocol } else { $null }
                Status       = $status
            }
        }
        $hostDetails = @($hostDetails | Sort-Object -Property ClusterName, HostName)
        $counts = @{ Pass = 0; Warning = 0; Fail = 0; Skipped = 0 }
        foreach ($hostDetail in $hostDetails) { $counts[$hostDetail.Status]++ }
        $status = if ($counts.Fail -gt 0) { 'Fail' } elseif ($counts.Warning -gt 0) { 'Warning' } elseif ($counts.Skipped -eq $hostDetails.Count) { 'Skipped' } else { 'Pass' }
        $mismatches = @($hostDetails | Where-Object { $_.Status -eq 'Warning' -and $_.Synchronized -eq $true }).Count
        $healthy = $counts.Pass + $mismatches
        $problems = $counts.Warning - $mismatches
        $hostNoun = if ($hosts.Count -eq 1) { 'host' } else { 'hosts' }
        $coverage = "$($hosts.Count) $hostNoun checked."
        if ($counts.Skipped -gt 0) { $coverage = "$($hosts.Count - $counts.Skipped) of $($hosts.Count) $hostNoun checked." }
        $detail = "$coverage $healthy synchronized or verified healthy, $problems with time-service problems, $($counts.Fail) unverified. $mismatches inventory synchronization discrepancy(s); follow the per-host Action to reconcile monitoring."
        if ($counts.Skipped -gt 0) {
            $hostNames = ($hostDetails | Where-Object Status -eq 'Skipped' | ForEach-Object HostName | Sort-Object) -join ', '
            $detail += " Time synchronization could not be assessed on $hostNames due to host connectivity. See ESX Host Connectivity."
        }
        return [PSCustomObject]@{ Status = $status; Detail = $detail; HostDetails = $hostDetails }
    }
}
#endregion
