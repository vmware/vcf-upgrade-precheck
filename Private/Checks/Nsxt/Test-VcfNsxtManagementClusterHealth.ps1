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
#region NsxtManagementClusterHealth
function New-VcfNsxtClusterEvidenceRow {
    <#
        .SYNOPSIS
        Creates a scalar cluster health evidence row.
        .DESCRIPTION
        Uses identical columns for cluster, upgrade and service evidence.
        .PARAMETER Plane
        Evidence category or component.
        .PARAMETER State
        Observed state, or Unknown for unreadable evidence.
        .PARAMETER Status
        Evaluated finding severity.
        .PARAMETER Node
        Node identity or coordinator address.
        .PARAMETER Service
        Service name.
        .PARAMETER UpgradePhase
        Observed overall upgrade phase.
        .PARAMETER Detail
        Native diagnostic text or evidence collection error.
        .EXAMPLE
        New-VcfNsxtClusterEvidenceRow -Plane Control -State STABLE -Status Pass
        .NOTES
        Rows contain only scalar report values.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [String]$Detail = '',
        [Parameter()] [String]$Node = '',
        [Parameter(Mandatory = $true)] [String]$Plane,
        [Parameter()] [String]$Service = '',
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [ValidateNotNull()] [String]$State,
        [Parameter(Mandatory = $true)] [ValidateSet('Pass', 'Warning', 'Fail')] [String]$Status,
        [Parameter()] [String]$UpgradePhase = ''
    )

    return [PSCustomObject]@{ Plane = $Plane; State = $State; Status = $Status; Node = $Node; Service = $Service; UpgradePhase = $UpgradePhase; Detail = $Detail }
}
function Get-VcfNsxtUpgradeEvidenceRow {
    <#
        .SYNOPSIS
        Evaluates native upgrade phase evidence.
        .DESCRIPTION
        Active or paused workflows block a new upgrade; idle and successful phases pass.
        .PARAMETER Phase
        Native phase value.
        .PARAMETER Plane
        Overall or component label.
        .PARAMETER Detail
        Native upgrade diagnostic text.
        .PARAMETER UpgradePhase
        Overall upgrade phase for correlation.
        .EXAMPLE
        Get-VcfNsxtUpgradeEvidenceRow -Phase NOT_STARTED -Plane Upgrade
        .NOTES
        Unknown phase values cannot establish readiness.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [String]$Detail = '',
        [Parameter()] [AllowNull()] [Object]$Phase,
        [Parameter(Mandatory = $true)] [String]$Plane,
        [Parameter()] [String]$UpgradePhase = ''
    )

    $state = 'Unknown'
    $status = 'Fail'
    if ($Phase -is [String] -and -not [String]::IsNullOrWhiteSpace($Phase)) {
        $state = $Phase.Trim().ToUpperInvariant()
        if ($state -in @('SUCCESS', 'NOT_STARTED')) { $status = 'Pass' }
    }
    return New-VcfNsxtClusterEvidenceRow -Plane $Plane -State $state -Status $status -Detail $Detail -UpgradePhase $UpgradePhase
}
function Get-VcfNsxtServiceEvidenceRow {
    <#
        .SYNOPSIS
        Reads a required service on a specific cluster node.
        .DESCRIPTION
        Requires a running service and rejects degraded or malformed optional health evidence.
        API failures propagate so subsequent requests stop.
        Uses the appliance FQDN or controller endpoint when there is no distinct display name.
        .PARAMETER ClusterNames
        Appliance FQDNs indexed by cluster node UUID.
        .PARAMETER Context
        Current NSX connection context.
        .PARAMETER Node
        Native node configuration with an id.
        .PARAMETER Server
        Owning NSX Manager endpoint.
        .PARAMETER Service
        Required node service.
        .PARAMETER UpgradePhase
        Overall upgrade phase for correlation.
        .EXAMPLE
        Get-VcfNsxtServiceEvidenceRow -Context $context -Node $node -Server nsx.example.com -Service manager -UpgradePhase NOT_STARTED
        .NOTES
        Calls only documented read endpoints through the owning cluster.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Hashtable]$ClusterNames = @{},
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Node,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateSet('manager', 'controller', 'install-upgrade')] [String]$Service,
        [Parameter(Mandatory = $true)] [String]$UpgradePhase
    )

    $nodeId = [Uri]::EscapeDataString($Node.id)
    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path "/api/v1/cluster/$nodeId/node/services/$Service/status" -ErrorAction Stop
    $state = 'Unknown'
    $status = 'Fail'
    $detail = ''
    if ($response -isnot [Array]) {
        if ($response.runtime_state -is [String]) { $state = $response.runtime_state.Trim().ToLowerInvariant() }
        if ($state -eq 'running') { $status = 'Pass' }
        if ($null -ne $response.health) {
            if ($response.health -isnot [String] -or $response.health -ine 'STABLE') { $status = 'Fail' }
            $detail = "Health: $($response.health)"
        }
        if ($response.reason -is [String]) { $detail = "$detail $($response.reason)".Trim() }
    }
    $name = ''
    if ($Node.display_name -is [String]) { $name = $Node.display_name.Trim() }
    if ($name -ieq $Node.id -or $name -ieq $Node.external_id) { $name = '' }
    if (-not $name -and $Service -eq 'controller') {
        $name = $ClusterNames[$Node.id]
        if (-not $name) { $name = $ClusterNames[[String]$Node.external_id] }
    }
    if (-not $name -and $Service -eq 'controller') {
        $controller = $Node.controller_role
        :controllerEndpoints foreach ($endpoint in @($controller.control_plane_listen_addr, $controller.control_cluster_listen_addr)) {
            foreach ($address in @($endpoint.fqdn, $endpoint.ipv6_fqdn, $endpoint.ip_address, $endpoint.ipv6_address)) {
                if ($address -isnot [String]) { continue }
                $address = $address.Trim()
                if ([Uri]::CheckHostName($address) -eq [UriHostNameType]::Unknown -or $address -ieq $Node.id) { continue }
                $ip = $null
                if ([System.Net.IPAddress]::TryParse($address, [Ref]$ip) -and
                    ($ip.Equals([System.Net.IPAddress]::Any) -or $ip.Equals([System.Net.IPAddress]::IPv6Any))) { continue }
                $name = $address
                break controllerEndpoints
            }
        }
    }
    $nodeLabel = $Node.id
    if ($name) { $nodeLabel = "$name ($($Node.id))" }
    return New-VcfNsxtClusterEvidenceRow -Plane 'Node service' -Node $nodeLabel -Service $Service -State $state -Status $status -Detail $detail -UpgradePhase $UpgradePhase
}
function Get-VcfNsxtClusterCorrelationRow {
    <#
        .SYNOPSIS
        Correlates upgrade phase and required node services with cluster health.
        .DESCRIPTION
        Preserves collected evidence and stops further reads after required collection fails.
        Install/upgrade runtime is required only on the configured coordinator.
        .PARAMETER Context
        Current NSX connection context.
        .PARAMETER Server
        Owning NSX Manager endpoint.
        .EXAMPLE
        Get-VcfNsxtClusterCorrelationRow -Context $context -Server nsx.example.com
        .NOTES
        Service APIs are node-specific; no bulk runtime endpoint covers these services.
        Requests are sequential with no additional retries or concurrency.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $phase = 'Unknown'
    $stage = 'Upgrade'
    try {
        $upgrade = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/upgrade/status-summary' -ErrorAction Stop
        if ($upgrade -is [Array]) { throw [System.FormatException]::new('Upgrade response is not an object.') }
        $overallRow = Get-VcfNsxtUpgradeEvidenceRow -Plane Upgrade -Phase $upgrade.overall_upgrade_status
        $phase = $overallRow.State
        $overallRow.UpgradePhase = $phase
        $rows.Add($overallRow)
        if ($upgrade.component_status -isnot [Array]) { throw [System.FormatException]::new('Upgrade component status array is missing or malformed.') }
        foreach ($component in $upgrade.component_status) {
            if ($component.component_type -isnot [String] -or [String]::IsNullOrWhiteSpace($component.component_type) -or $component -is [Array]) {
                throw [System.FormatException]::new('Upgrade component identity is missing or malformed.')
            }
            $detail = ''
            if ($component.details -is [String]) { $detail = $component.details }
            $rows.Add((Get-VcfNsxtUpgradeEvidenceRow -Plane "Upgrade $($component.component_type)" -Phase $component.status -Detail $detail -UpgradePhase $phase))
        }
        $stage = 'Coordinator'
        $config = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/node/services/install-upgrade' -ErrorAction Stop
        $coordinatorAddress = Get-VcfUpgradePrecheckNsxCoordinatorAddress -Configuration $config
        $rows.Add((New-VcfNsxtClusterEvidenceRow -Plane Coordinator -State Enabled -Status Pass -Node $coordinatorAddress.ToString() -UpgradePhase $phase))
        $stage = 'Node inventory'
        $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Server -Path '/api/v1/cluster/nodes' -ReuseTopology)
        if ($nodes.Count -eq 0) { throw [System.FormatException]::new('Cluster node inventory is empty; services are unverified.') }
        $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        $coordinators = [System.Collections.Generic.List[Object]]::new()
        $roleMap = @{ manager = 'manager_role'; controller = 'controller_role' }
        $clusterNames = @{}
        $clusterNameLookupAttempted = $false
        foreach ($node in $nodes) {
            if ($node.id -isnot [String] -or [String]::IsNullOrWhiteSpace($node.id) -or -not $seen.Add($node.id)) {
                throw [System.FormatException]::new('Cluster node identity is missing, malformed or duplicated.')
            }
            $services = [System.Collections.Generic.List[String]]::new()
            foreach ($service in @('manager', 'controller')) {
                $role = $node.($roleMap[$service])
                if ($null -eq $role) { continue }
                if ($role -isnot [PSCustomObject] -and $role -isnot [System.Collections.IDictionary]) { throw [System.FormatException]::new('Cluster node role is malformed.') }
                $services.Add($service)
            }
            if ($services.Count -eq 0) { throw [System.FormatException]::new('Cluster node has no verified manager or controller role.') }
            $addresses = @($node.appliance_mgmt_listen_addr, $node.appliance_mgmt_ipv6_listen_addr, $node.manager_role.api_listen_addr.ip_address, $node.manager_role.appliance_connection_info.ip_address)
            foreach ($address in $addresses) {
                $parsedAddress = $null
                $endpoint = $null
                if ($address -isnot [String]) { continue }
                if (-not [System.Net.IPAddress]::TryParse($address, [Ref]$parsedAddress) -and [Uri]::TryCreate("https://$address", [UriKind]::Absolute, [Ref]$endpoint)) {
                    [Void][System.Net.IPAddress]::TryParse($endpoint.DnsSafeHost, [Ref]$parsedAddress)
                }
                if ($null -ne $parsedAddress -and $parsedAddress.Equals($coordinatorAddress) -and $services.Contains('manager')) { $coordinators.Add($node); break }
            }
            foreach ($service in $services) {
                $stage = "Node $($node.id) service $service"
                if ($service -eq 'controller' -and -not $clusterNameLookupAttempted) {
                    $displayName = $node.display_name
                    if ($displayName -isnot [String] -or [String]::IsNullOrWhiteSpace($displayName) -or $displayName.Trim() -iin @($node.id, $node.external_id)) {
                        $clusterNameLookupAttempted = $true
                        try {
                            $clusterNames = Get-VcfUpgradePrecheckNsxClusterNodeNameMap -Context $Context -Fqdn $Server
                        } catch {
                            Write-LogMessage -Type DEBUG -Message 'NSX cluster configuration is unavailable; controller labels will use inventory addresses or node IDs.'
                        }
                    }
                }
                $rows.Add((Get-VcfNsxtServiceEvidenceRow -ClusterNames $clusterNames -Context $Context -Node $node -Server $Server -Service $service -UpgradePhase $phase))
            }
        }
        $stage = 'Coordinator runtime'
        if ($coordinators.Count -ne 1) { throw [System.FormatException]::new('Coordinator address does not resolve to exactly one manager node; runtime is unverified.') }
        $rows.Add((Get-VcfNsxtServiceEvidenceRow -Context $Context -Node $coordinators[0] -Server $Server -Service install-upgrade -UpgradePhase $phase))
    } catch {
        $rows.Add((New-VcfNsxtClusterEvidenceRow -Plane $stage -State Unknown -Status Fail -Detail "Evidence unverified; remaining reads stopped: $($_.Exception.Message)" -UpgradePhase $phase))
    }
    return $rows.ToArray()
}
function Test-VcfNsxtManagementClusterHealth {
    <#
        .SYNOPSIS
        Correlates NSX cluster health, upgrade phase and required node services.
        .DESCRIPTION
        Reads cluster status once, including nested overall evidence when the top-level
        overall state is absent. Each plane must be STABLE. Recognized unhealthy states
        fail; missing, malformed or unknown evidence reports Fail. Reads upgrade phase,
        coordinator ownership and role-specific node service runtime without changing NSX.
        .PARAMETER Context
        The current NSX environment and credentials.
        .PARAMETER DisplayName
        Optional result display name.
        .NOTES
        Correlated observations explain symptoms and do not establish causality.
        .OUTPUTS
        [PSObject] NSX management cluster health result.
        .EXAMPLE
        Test-VcfNsxtManagementClusterHealth -Context (New-VcfUpgradePrecheckContext)
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_management_cluster_health' -DisplayName $DisplayName -Body {
        Param ($Context, $NsxFqdn)
        $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $NsxFqdn -Path '/api/v1/cluster/status'
        if ($response -is [Array]) { $response = $null }
        $control = $response.control_cluster_status
        $management = $response.mgmt_cluster_status
        $overall = $response.overall_status
        $detailed = $response.detailed_cluster_status
        if ($control -is [Array]) { $control = $null }
        if ($management -is [Array]) { $management = $null }
        if ($null -eq $overall -and $detailed -isnot [Array]) { $overall = $detailed.overall_status }
        $planes = @(
            @{ Name = 'Control'; Value = $control.status }
            @{ Name = 'Management'; Value = $management.status }
            @{ Name = 'Overall'; Value = $overall }
        )
        $rows = @(foreach ($plane in $planes) {
            $state = 'Unknown'
            $status = 'Fail'
            if ($plane.Value -is [String]) {
                $state = $plane.Value.Trim().ToUpperInvariant()
                if ($state -eq 'STABLE') { $status = 'Pass' }
            }
            New-VcfNsxtClusterEvidenceRow -Plane $plane.Name -State $state -Status $status
        })
        $correlation = @(Get-VcfNsxtClusterCorrelationRow -Context $Context -Server $NsxFqdn)
        $phase = $correlation[0].UpgradePhase
        foreach ($row in $rows) { $row.UpgradePhase = $phase }
        $rows = @($rows) + @($correlation)
        $status = 'Pass'
        if (@($rows | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
        $detail = ($rows | ForEach-Object { "$($_.Plane) $($_.Node) $($_.Service): $($_.Status) ($($_.State)) $($_.Detail)".Trim() }) -join '; '
        return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
    }
}
function Test-VcfNsxtManagerSizingConsistency {
    <#
        .SYNOPSIS
        Compares live NSX Manager form factors for a VCF 9.1.2 upgrade.
        .PARAMETER Context
        Current NSX environment and credentials.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER VcfDestinationRelease
        Selected upgrade release or latest.
        .EXAMPLE
        Test-VcfNsxtManagerSizingConsistency -Context $Context -VcfDestinationRelease '9.1.2'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $checkId = 'nsxt_manager_sizing_consistency'
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component NSX -Family 'latest'
    }
    if ($destination -notmatch '^9\.1\.2(?:\.\d+){0,2}(?:-\d+)?$') {
        $common = @{ CheckId = $checkId; DisplayName = $DisplayName; TargetComponent = [String]$Context.NsxManagerFqdn }
        if ($destination -notmatch '^\d+\.\d+\.\d+(?:\.\d+){0,2}(?:-\d+)?$') {
            return New-VcfUpgradePrecheckResult @common -Status Warning -Detail 'Could not resolve the NSX upgrade destination. Select an explicit destination and rerun the check.'
        }
        return New-VcfUpgradePrecheckResult @common -Status Skipped -SkipReasonTag 'Only for NSX 9.1.2 upgrades' -Detail 'This advisory applies to upgrades targeting NSX 9.1.2.'
    }

    $targets = @($null)
    if ($Context.Mode -eq 'VCF9' -and $Context.SelectedDomains -and -not $Context.NsxManagerFqdn) {
        try {
            $targets = @(Get-VcfUpgradePrecheckSelectedNsxDomain -Context $Context)
        } catch {
            return New-VcfUpgradePrecheckResult -CheckId $checkId -DisplayName $DisplayName -Status Warning `
                -Detail 'Could not verify the selected domains and their NSX Manager VIPs. Check SDDC Manager inventory and rerun.'
        }
    }
    $body = {
        Param ($Context, $NsxFqdn)

        $unknownAction = 'In NSX Manager, open System > Appliances. Verify the current vCPU and memory on each Manager node and rerun the check.'
        $members = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $NsxFqdn -ManagerOnly)
        $nodeIds = [Collections.Generic.HashSet[Guid]]::new()
        $nodeId = [Guid]::Empty
        if ($members.Count -notin 1, 3 -or @($members | Where-Object {
                    -not [Guid]::TryParseExact([String]$_.Id, 'D', [Ref]$nodeId) -or $nodeId -eq [Guid]::Empty -or -not $nodeIds.Add($nodeId)
                }).Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify the NSX Manager node identities.'; Remediation = $unknownAction }
        }
        if ($members.Count -eq 1) {
            return [PSCustomObject]@{ Status = 'Skipped'; SkipReasonTag = 'Single Manager node'; Detail = 'This NSX cluster has one Manager node.' }
        }
        $supportedSizes = @('EXTRA_SMALL', 'SMALL', 'MEDIUM', 'LARGE', 'EXTRA_LARGE')
        $rows = [Collections.Generic.List[PSCustomObject]]::new()
        foreach ($member in $members) {
            $formFactor = 'Unverified'
            $stopReading = $false
            try {
                $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $NsxFqdn -Path "/api/v1/cluster/$($member.Id)/node/status"
                if ($response.form_factor -is [String] -and $response.form_factor -cin $supportedSizes) { $formFactor = $response.form_factor }
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not read NSX Manager sizing ($($_.Exception.GetType().Name))."
                $stopReading = $true
            }
            $nodeName = $member.Fqdn
            if (-not $nodeName) { $nodeName = $member.Id }
            $rows.Add([PSCustomObject]@{ Node = $nodeName; NodeId = $member.Id; FormFactor = $formFactor })
            if ($stopReading) { break }
        }
        $sizes = @($rows.FormFactor | Where-Object { $_ -cne 'Unverified' } | Select-Object -Unique)
        if ($sizes.Count -gt 1) {
            $detail = "NSX Manager nodes report different form factors ($($sizes -join ', ')). Review the node rows before upgrading."
            return [PSCustomObject]@{
                Status = 'Warning'; Detail = $detail; Rows = $rows.ToArray()
                Remediation = 'In NSX Manager, open System > Appliances. Compare node vCPU and memory. Contact Broadcom Support for the supported resize procedure. Verify cluster stability and clear memory alarms before retrying the upgrade. [Open a Broadcom Support case and reference KB 464674](https://knowledge.broadcom.com/external/article/142884)'
            }
        }
        if ($rows.Count -ne $members.Count -or $rows.FormFactor -contains 'Unverified') {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = 'Could not verify the current form factor of every NSX Manager node.'; Rows = $rows.ToArray(); Remediation = $unknownAction }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "All three NSX Manager nodes report the $($sizes[0]) form factor."; Rows = $rows.ToArray() }
    }
    foreach ($target in $targets) {
        $result = Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId $checkId -DisplayName $DisplayName -TargetFqdn ([String]$target.Fqdn) -Body $body
        if ($target) {
            $result.Domain = $target.Name
            $result.DomainType = $target.Type
        }
        $result
    }
}
#endregion
