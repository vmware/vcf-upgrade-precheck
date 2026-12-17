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
function Get-VcfNetworksJournalNodeAction {
    <#
        .SYNOPSIS
        Returns the scoped remediation for a reported JournalNode failure.
        .PARAMETER Services
        Comma-separated names of unhealthy services.
        .PARAMETER Version
        Installed Networks version reported by the node.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [String]$Services,
        [Parameter()] [String]$Version
    )

    if ($Version -match '^6\.14\.0(?:$|[.-])' -and $Services -match '(?i)(?:^|,\s*)Journal\s*Node(?:,|$)') {
        return 'For a failed upgrade to 6.14.2, check the affected platform for inter-node SSH errors. If ssh reports Bad configuration option, replace /etc/ssh/ssh_config with the contents from a healthy platform peer. Verify JournalNode is healthy on every platform before retrying (KB 436725).'
    }
}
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
        Current VCF Upgrade PreCheck context.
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
            New-VcfUpgradePrecheckResult @resultParameters -Status Warning -Remediation "Verify network access and the configured Networks credentials for $($target.Fqdn), then rerun the check." `
                -Detail 'Could not connect to Networks to verify node and service health.' -CompletedAt (Get-Date)
            continue
        }
        try {
            $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $target.Session -AllowMissingPlatform)
        } catch {
            New-VcfUpgradePrecheckResult @resultParameters -Status Error -Remediation "Verify that the scan account can read the Networks node inventory on $($target.Fqdn), then rerun the check." `
                -Exception $_.Exception.Message -CompletedAt (Get-Date)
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
            } elseif ($knownVersions.Count -ne $rows.Count -and $status -in 'Pass', 'Warning') {
                $status = 'Warning'
                $detail = 'Could not verify a software version for every Networks node.'
            }
        }
        $result = New-VcfUpgradePrecheckResult @resultParameters -Status $status -Detail $detail -Exception $evidenceError -Rows $rows -CompletedAt (Get-Date)
        $journalNodeActions = @($rows | Where-Object Role -eq 'PLATFORM_VM' | ForEach-Object {
                Get-VcfNetworksJournalNodeAction -Services $_.UnhealthyServices -Version $_.Version
            } | Select-Object -Unique)
        if ($journalNodeActions.Count -gt 0) {
            $result.Remediation += " $($journalNodeActions -join ' ') [Resolve the documented JournalNode failure (KB 436725)](https://knowledge.broadcom.com/external/article/436725/upgrade-to-vcf-operations-for-networks-6.html)"
        }
        $result
    }
}
function Test-VcfAriaOpsForNetworksDataSourceHealth {
    <#
        .SYNOPSIS
        Checks collection for enabled Aria Operations for Networks data sources.
        .PARAMETER Context
        Scan context with configured Networks endpoints and credentials.
        .PARAMETER DisplayName
        Check title supplied by the catalog.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    $parameters = @{
        CheckId = 'aria_ops_for_networks_data_source_health'; Component = 'Aria Operations for Networks'
        DisplayName = $DisplayName; StartedAt = Get-Date
    }
    $targets = @(Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @parameters -Status Skipped -SkipReasonTag 'Aria Networks not deployed' -CompletedAt (Get-Date)
    }
    foreach ($target in $targets) {
        $parameters.TargetComponent = $target.Fqdn
        if ($targets.Count -gt 1 -and $DisplayName) { $parameters.DisplayName = "$DisplayName ($($target.Name))" }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @parameters -Status Warning -Detail 'Could not connect to Networks to verify data source health.' `
                -Remediation "Verify network access and the configured Networks credentials for $($target.Fqdn), then rerun the check." -CompletedAt (Get-Date)
            continue
        }
        try {
            $rows = @(Test-VcfNetworksDataSourceHealth -Session $target.Session)
        } catch {
            New-VcfUpgradePrecheckResult @parameters -Status Error -CompletedAt (Get-Date) `
                -Exception 'Could not verify data source collection health. Verify Networks API access and open Settings > Accounts and Data Sources.'
            continue
        }
        if ($rows.Status -contains 'Fail') { $status = 'Fail' }
        elseif ($rows.Status -contains 'Warning') { $status = 'Warning' }
        elseif ($rows.Status -contains 'Pass') { $status = 'Pass' }
        else {
            New-VcfUpgradePrecheckResult @parameters -Status Skipped -SkipReasonTag 'No enabled data sources' -Rows $rows -CompletedAt (Get-Date)
            continue
        }
        New-VcfUpgradePrecheckResult @parameters -Status $status -Rows $rows -CompletedAt (Get-Date)
    }
}
#endregion
