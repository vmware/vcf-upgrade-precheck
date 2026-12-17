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
#region Cross-component time skew
function Get-VcfUpgradePrecheckCurrentManagerClockSample {
    <#
        .SYNOPSIS
        Refreshes the domain's manager clock reference before it expires.
        .DESCRIPTION
        Shares one reference across component comparisons and refreshes after four minutes.
        Failed reads replace the reference with safe failure evidence and defer another attempt
        for four minutes. Comparison still validates both samples against the five-minute limit.
        .PARAMETER ClockState
        Domain-local Sample, NextRefreshMs, and manager sample Parameters, including the shared stopwatch.
        .PARAMETER NowMs
        Shared stopwatch reading after the component request completes.
        .EXAMPLE
        Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $clockState -NowMs $watch.Elapsed.TotalMilliseconds
        .NOTES
        No state is shared across managers, domains, or scans.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$ClockState,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Double]::MaxValue)] [Double]$NowMs
    )

    if ($NowMs -ge $ClockState.NextRefreshMs) {
        $parameters = $ClockState.Parameters
        try {
            $ClockState.Sample = Get-VcfUpgradePrecheckSddcComponentClockSample @parameters
        } catch {
            $ClockState.Sample = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_
        }
        $ClockState.NextRefreshMs = [Math]::Max($NowMs, $parameters.Stopwatch.Elapsed.TotalMilliseconds) + 240000
    }
    return $ClockState.Sample
}
function Get-VcfUpgradePrecheckDomainNsxClockRow {
    <#
        .SYNOPSIS
        Compares each domain NSX Manager node with the SDDC Manager clock.
        .DESCRIPTION
        Uses domain inventory and paginated cluster-node discovery with no management-cluster
        fallback. Controller-only roles are excluded; unknown roles, missing inventory and unreadable
        manager nodes retain their individual results.
        .PARAMETER ClockState
        Optional shared manager reference and refresh parameters for long domain scans.
        .PARAMETER Context
        Current SDDC Manager and domain inventory.
        .PARAMETER Server
        Selected domain vCenter used to resolve the NSX cluster.
        .PARAMETER Reference
        Manager clock sample shared with this domain's other comparisons.
        .PARAMETER Stopwatch
        Shared running monotonic clock.
        .EXAMPLE
        Get-VcfUpgradePrecheckDomainNsxClockRow -Context $context -Server 'vc.example.com' -Reference $reference -Stopwatch $watch
        .NOTES
        NSX uses our 45-second equality-pass policy; a native NSX boundary is not established.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Hashtable]$ClockState,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Reference,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Diagnostics.Stopwatch]$Stopwatch
    )

    $manager = [String]$Context.SddcManagerFqdn
    $cluster = $Server
    try {
        $domainName = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $Server
        $domain = $Context.DomainsByName[$domainName]
        if (-not $domain) {
            $domainMatches = @(Get-VcfUpgradePrecheckDomain | Where-Object { $Server -in @($_.VCenters | ForEach-Object Fqdn) })
            if ($domainMatches.Count -ne 1) { throw [System.InvalidOperationException]::new('No unique domain mapping exists.') }
            $domain = $domainMatches[0]
        }
        $vip = $domain.NsxtCluster.VipFqdn
        if ($vip -isnot [String] -or [String]::IsNullOrWhiteSpace($vip) -or [Uri]::CheckHostName($vip) -eq [UriHostNameType]::Unknown) {
            throw [System.FormatException]::new('The domain NSX endpoint is missing or invalid.')
        }
        $cluster = $vip
        $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $cluster -Path '/api/v1/cluster/nodes' -MaximumPages 10)
        $nodes = @($nodes | Where-Object {
            $null -ne $_.manager_role -or
                ($_.controller_role -isnot [PSCustomObject] -and $_.controller_role -isnot [System.Collections.IDictionary])
        })
        if ($nodes.Count -eq 0) { throw [System.InvalidOperationException]::new('No NSX Manager nodes were returned.') }
    } catch {
        $failure = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_
        if ($ClockState) { $Reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $ClockState -NowMs $Stopwatch.Elapsed.TotalMilliseconds }
        return New-VcfUpgradePrecheckComponentClockComparisonRow -Manager $manager -NowMs $Stopwatch.Elapsed.TotalMilliseconds -Reference $Reference -Sample $failure -Target $cluster -TargetType 'NSX inventory' -Cluster $cluster
    }
    $nodeCounts = @{}
    foreach ($node in $nodes) { $nodeCounts[[String]$node.id]++ }
    foreach ($node in $nodes) {
        $nodeId = [String]$node.id
        $target = "$cluster/$nodeId"
        $sample = $null
        try {
            if ([String]::IsNullOrWhiteSpace($nodeId) -or $nodeCounts[$nodeId] -ne 1 -or
                ($node.manager_role -isnot [PSCustomObject] -and $node.manager_role -isnot [System.Collections.IDictionary])) {
                throw [System.FormatException]::new('NSX manager role or node identity is absent, invalid or duplicated.')
            }
            $sample = Get-VcfUpgradePrecheckNsxComponentClockSample -Context $Context -Server $cluster -NodeId $nodeId -Stopwatch $Stopwatch
        } catch { $sample = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_ }
        if ($ClockState) { $Reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $ClockState -NowMs $Stopwatch.Elapsed.TotalMilliseconds }
        $row = New-VcfUpgradePrecheckComponentClockComparisonRow -Manager $manager -NowMs $Stopwatch.Elapsed.TotalMilliseconds -Reference $Reference -Sample $sample -Target $target -TargetType 'NSX Manager' -Cluster $cluster
        $nodeName = @($node.fqdn, $node.display_name | Where-Object { $_ -is [String] -and -not [String]::IsNullOrWhiteSpace($_) })[0]
        if ($nodeName) { $row.Component = $nodeName }
        $row | Add-Member -NotePropertyName NodeId -NotePropertyValue $nodeId
        $row.Detail += ' NSX has no native limit, so this check applies 45 seconds.'
        $row
    }
}
function Get-VcfUpgradePrecheckDomainComponentClockRow {
    <#
        .SYNOPSIS
        Collects manager-to-vCenter, host, and NSX clock comparisons for one domain.
        .DESCRIPTION
        Uses a shared stopwatch per vCenter and refreshes the manager reference during long scans.
        Checks each ESX host's vCenter connection state before reading its clock. Unavailable hosts are skipped.
        Collection failures remain explicit, and other readings are retained, including NSX nodes.
        .PARAMETER Context
        Current manager and selected domains.
        .PARAMETER Credential
        Existing manager root credential.
        .PARAMETER ManagementServer
        vCenter hosting this manager VM.
        .PARAMETER Server
        Selected domain vCenter, already connected.
        .EXAMPLE
        Get-VcfUpgradePrecheckDomainComponentClockRow -Context $context -Credential $credential -ManagementServer 'mgmt.example.com' -Server 'vc.example.com'
        .NOTES
        Samples are not cached between managers, domains, or scans.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$ManagementServer,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $clockState = @{
        Sample = $null; NextRefreshMs = 0
        Parameters = @{ Context = $Context; Credential = $Credential; Server = $ManagementServer; Stopwatch = $watch }
    }
    $manager = [String]$Context.SddcManagerFqdn
    try {
        $reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $clockState -NowMs $watch.Elapsed.TotalMilliseconds
        $sample = $null
        try { $sample = Get-VcfUpgradePrecheckVsphereComponentClockSample -Server $Server -Stopwatch $watch } catch { $sample = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_ }
        $reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $clockState -NowMs $watch.Elapsed.TotalMilliseconds
        $rows.Add((New-VcfUpgradePrecheckComponentClockComparisonRow -Manager $manager -NowMs $watch.Elapsed.TotalMilliseconds -EqualityFails:($Context.Mode -eq 'VCF9') -Reference $reference -Sample $sample -Target $Server -TargetType 'vCenter'))
        $hosts = @()
        $inventoryFailure = [PSCustomObject]@{ CollectionError = 'Host inventory returned no hosts.' }
        try { $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $Server -ErrorAction Stop) }
        catch { $inventoryFailure = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_ }
        if ($hosts.Count -eq 0) {
            $reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $clockState -NowMs $watch.Elapsed.TotalMilliseconds
            $rows.Add((New-VcfUpgradePrecheckComponentClockComparisonRow -Manager $manager -NowMs $watch.Elapsed.TotalMilliseconds -Reference $reference -Sample $inventoryFailure -Target $Server -TargetType 'ESX inventory' -EqualityFails))
        }
        Get-VcfUpgradePrecheckVsphereHostClockView -Context $Context -Server $Server -VMHost $hosts | ForEach-Object {
            $vmHost = $_.VMHost
            $target = [String]$vmHost.Name
            $sample = $null
            try {
                if ([String]::IsNullOrWhiteSpace($target) -or $_.Ambiguous) { throw [System.InvalidOperationException]::new('Host identity is missing or duplicated.') }
                if (-not (Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -VMHost $vmHost)) {
                    $rows.Add([PSCustomObject]@{
                        Manager = $manager; Component = $target; Type = 'ESX'; Cluster = [String]$vmHost.Parent.Name
                        Status = 'Skipped'; SignedOffsetSeconds = $null
                        Detail = Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -VMHost $vmHost
                    })
                    return
                }
                $clockParameters = @{}
                if ($vmHost.Id) { $clockParameters.HostClockView = $_.View }
                $sample = Get-VcfUpgradePrecheckVsphereComponentClockSample -Server $Server -VMHost $vmHost -Stopwatch $watch @clockParameters
            } catch { $sample = New-VcfUpgradePrecheckComponentClockCollectionFailure -ErrorRecord $_ }
            if ([String]::IsNullOrWhiteSpace($target)) { $target = 'Unknown host' }
            $reference = Get-VcfUpgradePrecheckCurrentManagerClockSample -ClockState $clockState -NowMs $watch.Elapsed.TotalMilliseconds
            $rows.Add((New-VcfUpgradePrecheckComponentClockComparisonRow -Manager $manager -NowMs $watch.Elapsed.TotalMilliseconds -Reference $reference -Sample $sample -Target $target -TargetType 'ESX' -Cluster ([String]$vmHost.Parent.Name) -EqualityFails))
        }
        foreach ($row in @(Get-VcfUpgradePrecheckDomainNsxClockRow -ClockState $clockState -Context $Context -Server $Server -Reference $reference -Stopwatch $watch)) { $rows.Add($row) }
    } finally { $watch.Stop() }
    return $rows.ToArray()
}
function Test-VcfCrossComponentTimeSkew {
    <#
        .SYNOPSIS
        Compares SDDC Manager with selected vCenter, ESX, and NSX Manager clocks.
        .DESCRIPTION
        Requires vCenter skew below 45 seconds for VCF 9 and allows equality for VCF 5.
        ESX requires skew below 45 seconds. NSX uses an inclusive 45-second scan limit.
        Request uncertainty, missing readings, and stale evidence cannot produce a false Pass.
        .PARAMETER Context
        Current manager, management vCenter, root credential flow, and selected domains.
        .PARAMETER DisplayName
        Optional friendly display name.
        .EXAMPLE
        Test-VcfCrossComponentTimeSkew -Context $context
        .NOTES
        VCF 5.x and VCF 9. Separate from NTP synchronization, peer offset, and Operations node skew.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $checkId = 'cross_component_time_skew'
    $startedAt = Get-Date
    try {
        $servers = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context | Where-Object { -not $Context.AriaOnlyVCenterFqdns.ContainsKey($_) })
        if ($servers.Count -eq 0) {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName `
                -Detail 'No managed vCenters match the selected scope. Select a managed domain, then rerun the check.'
        }
        $managementServer = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $managementServer
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
    } catch {
        $status = if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) { 'Warning' } else { 'Error' }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName `
            -Detail 'Could not establish the selected manager/domain scope or manager guest access for clock comparison.'
    }
    $outcomes = foreach ($server in $servers) {
        $iterationStartedAt = Get-Date
        $rows = @()
        $status = 'Error'
        $detail = 'Could not connect or collect clock evidence for this domain.'
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            $rows = @(Get-VcfUpgradePrecheckDomainComponentClockRow -Context $Context -Credential $credential -ManagementServer $managementServer -Server $server)
            $states = @($rows | ForEach-Object Status)
            if ('Pass' -in $states -and 'Error' -notin $states) { $status = 'Pass' }
            if ('Fail' -in $states) { $status = 'Fail' }
            $vcenterLimit = 'at most 45 seconds'
            if ($Context.Mode -eq 'VCF9') { $vcenterLimit = 'less than 45 seconds' }
            $detail = "Compared domain clocks with SDDC Manager. vCenter must differ by $vcenterLimit and ESX by less than 45 seconds. The NSX scan allows up to 45 seconds. Inconclusive or unavailable readings leave readiness unverified."
            if ('Skipped' -in $states) {
                $skippedCount = @($states -eq 'Skipped').Count
                $detail += " ESX hosts not assessed due to connection state: $skippedCount. See ESX Host Connectivity."
            }
        } catch {
            if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) { $status = 'Warning' }
            $detail = 'Clock evidence could not be evaluated for this domain. Verify vCenter access, host connectivity, and manager guest operations.'
        }
        [PSCustomObject]@{
            VCenterFqdn = $server; Status = $status; HostDetails = @(ConvertTo-VcfUpgradePrecheckComponentClockHostDetail -Row $rows); HostDetailsLabel = 'Hosts'; Detail = $detail
            StartedAt = $iterationStartedAt; CompletedAt = Get-Date
        }
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $checkId -Area 'vCenter' -StartedAt $startedAt -DisplayName $DisplayName
}
#endregion
