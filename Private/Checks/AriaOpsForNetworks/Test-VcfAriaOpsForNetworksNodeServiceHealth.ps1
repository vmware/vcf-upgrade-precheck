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
#region Networks Appliance Health
function Get-VcfUpgradePrecheckNetworksNodeHealthRow {
    <#
        .SYNOPSIS
        Evaluates the product's node and service observations for one node.
        .DESCRIPTION
        Reports unhealthy observations and missing evidence without inferring a service state.
        Labels each node by its inventory name or IP address, with the node ID available for unidentified nodes.
        .PARAMETER Node
        Node from the public or management inventory.
        .PARAMETER StatusMap
        Management API status map keyed by node ID.
        .OUTPUTS
        [PSCustomObject] Health evidence and verdict for one node.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksNodeHealthRow -Node $node -StatusMap $statusMap
        .NOTES
        Each registered node requires its own service report.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Node,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$StatusMap
    )

    $nodeState = 'Unknown'
    if ($Node.health.health_status -is [String] -and -not [String]::IsNullOrWhiteSpace($Node.health.health_status)) {
        $nodeState = $Node.health.health_status
    }
    $nodeReport = $null
    if ($StatusMap -is [Collections.IDictionary]) { $nodeReport = $StatusMap[$Node.node_id] }
    elseif ($null -ne $StatusMap) { $nodeReport = $StatusMap.PSObject.Properties[$Node.node_id].Value }
    $services = $nodeReport.servicesStatus.serviceStatus
    $hasServiceEvidence = $services -is [Collections.IList] -and $services.Count -gt 0
    $serviceState = 'Unknown'
    $faults = [Collections.Generic.List[String]]::new()
    if ($hasServiceEvidence) {
        foreach ($service in $services) {
            if ($service.serviceName -isnot [String] -or [String]::IsNullOrWhiteSpace($service.serviceName) -or
                $service.healthy -isnot [Bool]) {
                $hasServiceEvidence = $false
                continue
            }
            if (-not $service.healthy) { $faults.Add($service.serviceName) }
        }
        if ($hasServiceEvidence) { $serviceState = 'Healthy' }
        if ($faults.Count -gt 0) { $serviceState = 'Unhealthy' }
    }
    $status = 'Pass'
    if (($nodeState -ne 'Unknown' -and $nodeState -ne 'HEALTHY') -or $faults.Count -gt 0) { $status = 'Fail' }
    elseif ($nodeState -eq 'Unknown' -or -not $hasServiceEvidence) { $status = 'Error' }
    $nodeName = ([String]$Node.name).Trim()
    $collectorAddress = $null
    if ($Node.node_type -eq 'PROXY_VM' -and $nodeName -match '^Collector_(.+)$') {
        $collectorAddress = $Matches[1] -as [IPAddress]
        if ($collectorAddress) { $nodeName = '' }
    }
    $unidentifiedNodeId = $null
    if (-not $nodeName -or $nodeName -eq $Node.node_id) {
        $nodeName = ''
        $unspecifiedAddresses = @([IPAddress]::Any, [IPAddress]::IPv6Any)
        foreach ($candidate in @($Node.ip_address, $Node.ipv6_address, $collectorAddress)) {
            $address = $candidate -as [IPAddress]
            if ($address -and $address -notin $unspecifiedAddresses) {
                $nodeName = $address.ToString()
                break
            }
        }
        if (-not $nodeName) {
            $nodeName = 'Unknown node'
            $unidentifiedNodeId = $Node.node_id
        }
    }

    return [PSCustomObject]@{
        Node = $nodeName; Role = $Node.node_type
        Version = [String]$Node.version; NodeHealth = $nodeState; ServiceHealth = $serviceState
        UnhealthyServices = $faults -join ', '; ServiceEvidenceComplete = $hasServiceEvidence; 'Node ID' = $unidentifiedNodeId; Status = $status
    }
}
function Test-VcfAriaOpsForNetworksNodeServiceHealth {
    <#
        .SYNOPSIS
        Checks platform and collector node and service health.
        .DESCRIPTION
        Joins inventory to the appliance's service observations by node ID. Uses the
        management inventory when the expanded public inventory omits the platform.
        .PARAMETER Context
        Current PreCheck context.
        .PARAMETER DisplayName
        Optional check title.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination. For 9.1, also requires matching node builds.
        .OUTPUTS
        [Object[]] Findings for configured Networks endpoints.
        .EXAMPLE
        Test-VcfAriaOpsForNetworksNodeServiceHealth -Context $context
        .NOTES
        Uses HTTPS on the source appliance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $resultParameters = @{
        CheckId = 'aria_ops_for_networks_node_service_health'
        Component = 'Aria Operations for Networks'; DisplayName = $DisplayName; StartedAt = Get-Date
    }
    $targets = @(Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Skipped -SkipReasonTag 'Aria Networks not deployed' -CompletedAt (Get-Date)
    }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family 'latest'
    }
    foreach ($target in $targets) {
        $resultParameters.TargetComponent = $target.Fqdn
        if ($targets.Count -gt 1 -and $DisplayName) { $resultParameters.DisplayName = "$DisplayName ($($target.Name))" }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Error -Exception $target.ConnectError -CompletedAt (Get-Date)
            continue
        }
        try {
            $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $target.Session -AllowMissingPlatform)
        } catch {
            New-VcfUpgradePrecheckResult @resultParameters -Status Error -Exception $_.Exception.Message -CompletedAt (Get-Date)
            continue
        }

        $needsPlatform = 'PLATFORM_VM' -notin $nodes.node_type
        $evidenceError = $null
        $statusMap = $null
        try {
            $credential = $Context.AriaOpsForNetworksEndpointCredentials[$target.Fqdn]
            $evidence = Get-VcfUpgradePrecheckNetworksManagementEvidence -Credential $credential -Session $target.Session -IncludeInventory:$needsPlatform
            $statusMap = $evidence.StatusMap
            if ($needsPlatform) {
                $evidenceError = $evidence.InventoryError
                if (-not $evidenceError) {
                    $nodes = @(ConvertTo-VcfUpgradePrecheckNetworksManagementInventory -Response $evidence.Inventory -PublicCollectors $nodes)
                    $needsPlatform = $false
                }
            }
        } catch {
            if ($null -eq $statusMap) {
                $evidenceError = 'Could not collect per-node service health from the Networks management API.'
            } else {
                $evidenceError = $_.Exception.Message
            }
        }

        $rows = @(foreach ($node in $nodes) { Get-VcfUpgradePrecheckNetworksNodeHealthRow -Node $node -StatusMap $statusMap })
        if (-not ($rows.'Node ID' | Where-Object { $_ })) {
            foreach ($row in $rows) { $row.PSObject.Properties.Remove('Node ID') }
        }
        $status = 'Pass'
        if ($rows.Status -contains 'Fail') { $status = 'Fail' }
        elseif ($needsPlatform -or $rows.Status -contains 'Error') { $status = 'Error' }
        $detail = 'All inventoried nodes and their reported services are healthy.'
        if ($status -ne 'Pass') { $detail = 'Review the node and service observations for unhealthy or unverified entries.' }
        if ($destination -match '^9\.1(?:\.|$)') {
            $knownVersions = @($rows.Version | Where-Object { $_ -match '^\d+\.\d+\.\d+(?:\.\d+)?(?:[-.]\d+)?$' })
            $builds = @($knownVersions | Sort-Object -Unique)
            if ($builds.Count -gt 1) {
                $status = 'Fail'
                $detail = 'Networks nodes report different software versions. Review all platform and collector builds before upgrading.'
            } elseif ($knownVersions.Count -ne $rows.Count -and $status -ne 'Fail') {
                $status = 'Error'
                $detail = 'Could not verify a software version for every Networks node.'
            }
        }
        New-VcfUpgradePrecheckResult @resultParameters -Status $status -Detail $detail -Exception $evidenceError -Rows $rows -CompletedAt (Get-Date)
    }
}
#endregion
