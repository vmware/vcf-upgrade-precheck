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
#region NsxDiskSpace
function Get-VcfUpgradePrecheckNsxFilesystemAssessment {
    <#
        .SYNOPSIS
        Evaluates NSX filesystem utilization and required mount evidence.
        .DESCRIPTION
        Uses kilobyte telemetry and advisory utilization thresholds. Missing, duplicate or
        invalid required mounts fail evidence validation. No target upgrade minimum is inferred.
        .PARAMETER FileSystems
        Filesystem telemetry from the public node status API.
        .PARAMETER NodeName
        Report identity of the node.
        .PARAMETER RequiredMounts
        Mounts that must each appear exactly once.
        .PARAMETER Role
        Node role displayed with the evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxFilesystemAssessment -FileSystems $filesystems -NodeName 'manager-1' -Role Manager -RequiredMounts '/image', '/config', '/tmp'
        .NOTES
        Invalid measurements remain visible without fabricated capacity values.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$FileSystems,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$NodeName,
        [Parameter()] [String[]]$RequiredMounts = @(),
        [Parameter(Mandatory = $true)] [ValidateSet('Manager', 'Transport')] [String]$Role
    )

    $alerts = [System.Collections.Generic.List[String]]::new()
    $rows = [System.Collections.Generic.List[Object]]::new()
    $nodeStatus = 'Pass'
    foreach ($filesystem in @($FileSystems)) {
        $total = 0.0
        $used = 0.0
        $valid = $null -ne $filesystem -and -not [String]::IsNullOrWhiteSpace([String]$filesystem.file_system) -and
            [Double]::TryParse([String]$filesystem.total, [Ref]$total) -and [Double]::TryParse([String]$filesystem.used, [Ref]$used) -and
            -not [Double]::IsNaN($total) -and -not [Double]::IsInfinity($total) -and
            -not [Double]::IsNaN($used) -and -not [Double]::IsInfinity($used) -and $total -gt 0 -and $used -ge 0 -and $used -le $total
        if (-not $valid) {
            $nodeStatus = 'Fail'
            $rows.Add([PSCustomObject]@{ Filesystem = $filesystem.file_system; Mount = $filesystem.mount; Type = $filesystem.type; Size = 'N/A'; Used = 'N/A'; Available = 'N/A'; AvailableKB = $null; UsedPercent = 'N/A'; Status = 'Fail'; Detail = 'Invalid filesystem measurement.' })
            continue
        }
        $threshold = if ($filesystem.file_system -eq 'vsantraces') { 0.95 } else { 0.75 }
        $ratio = $used / $total
        $rowStatus = 'Pass'
        if ($ratio -gt $threshold) {
            $rowStatus = 'Warning'
            if ($nodeStatus -ne 'Fail') { $nodeStatus = 'Warning' }
            $alerts.Add("$($NodeName)/$($filesystem.file_system): $([Math]::Round($ratio * 100, 1))% (threshold $([Math]::Round($threshold * 100))%)")
        }
        $rows.Add([PSCustomObject]@{
            Filesystem = $filesystem.file_system
            Mount = $filesystem.mount
            Type = $filesystem.type
            Size = ConvertTo-VcfUpgradePrecheckHumanReadableKb -Kb $total
            Used = ConvertTo-VcfUpgradePrecheckHumanReadableKb -Kb $used
            AvailableKB = $total - $used
            Available = ConvertTo-VcfUpgradePrecheckHumanReadableKb -Kb ($total - $used)
            UsedPercent = "$([Math]::Round($ratio * 100, 1))%"
            Status = $rowStatus
            Detail = ''
        })
    }
    foreach ($mount in $RequiredMounts) {
        if (@($FileSystems | Where-Object { $_.mount -ceq $mount }).Count -ne 1) {
            $nodeStatus = 'Fail'
            $rows.Add([PSCustomObject]@{ Filesystem = 'Unknown'; Mount = $mount; Type = 'Unknown'; Size = 'N/A'; Used = 'N/A'; Available = 'N/A'; AvailableKB = $null; UsedPercent = 'N/A'; Status = 'Fail'; Detail = 'Required mount is missing or duplicated.' })
        }
    }
    if ($rows.Count -eq 0) { $nodeStatus = 'Fail' }
    return [PSCustomObject]@{
        HostDetails = [PSCustomObject]@{ HostName = $NodeName; Role = $Role; Status = $nodeStatus; DiskUsage = $rows.ToArray() }
        Alerts = $alerts.ToArray()
    }
}
function Get-VcfUpgradePrecheckNsxDiskManagerName {
    <#
        .SYNOPSIS
        Resolves a Manager appliance name when cluster inventory has no usable name.
        .DESCRIPTION
        Reads node properties through the owning Manager only when cluster and inventory names
        are unavailable. Failed lookups retain the existing management address or node ID.
        .PARAMETER Context
        Connected NSX context.
        .PARAMETER Fqdn
        Owning NSX Manager endpoint.
        .PARAMETER Node
        Cluster inventory record.
        .PARAMETER ClusterName
        Name matched from cluster configuration.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxDiskManagerName -Context $context -Fqdn 'nsx.example.com' -Node $node -ClusterName ''
        .NOTES
        Node properties have no bulk read endpoint; unresolved nodes are read sequentially once.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyString()] [String]$ClusterName = '',
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [Object]$Node
    )

    foreach ($candidate in @($ClusterName, $Node.display_name)) {
        if ($candidate -is [String] -and -not [String]::IsNullOrWhiteSpace($candidate) -and
            $candidate -ne $Node.id -and $candidate -ne $Node.external_id) { return $candidate }
    }
    try {
        $id = [Uri]::EscapeDataString($Node.id)
        $properties = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Fqdn -Path "/api/v1/cluster/$id/node" -ErrorAction Stop
        foreach ($candidate in @($properties.fully_qualified_domain_name, $properties.hostname)) {
            if ($candidate -is [String] -and -not [String]::IsNullOrWhiteSpace($candidate) -and
                $candidate -ne $Node.id -and $candidate -ne $Node.external_id) { return $candidate }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'NSX Manager node properties are unavailable; disk evidence will retain the management address or node ID.'
    }
    foreach ($candidate in @($Node.appliance_mgmt_listen_addr, $Node.appliance_mgmt_ipv6_listen_addr)) {
        if ($candidate -is [String] -and -not [String]::IsNullOrWhiteSpace($candidate)) { return $candidate }
    }
    return $Node.id
}
function Get-VcfUpgradePrecheckNsxDiskEvidence {
    <#
        .SYNOPSIS
        Collects disk evidence for one NSX node inventory.
        .DESCRIPTION
        Reads paginated inventory once, validates identities and deduplicates nodes before
        reading each node. Inventory failure stops that inventory's status requests. Individual
        status failures retain healthy peers and produce sanitized failed evidence.
        Resolves Manager names from cluster configuration by node UUID, then appliance
        node properties, before falling back to management addresses.
        .PARAMETER Context
        Connected NSX context.
        .PARAMETER Fqdn
        Owning NSX Manager endpoint.
        .PARAMETER Role
        Manager appliances or transport nodes to collect.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxDiskEvidence -Context $context -Fqdn 'nsx.example.com' -Role Manager
        .NOTES
        The supported node status endpoints are per-node. Requests remain sequential with no
        additional retries or concurrency; Manager and transport inventories are independent.
        Aggregate cluster health does not expose these per-appliance filesystem measurements.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateSet('Manager', 'Transport')] [String]$Role
    )

    $inventoryPath = '/api/v1/transport-nodes'
    $requiredMounts = @()
    if ($Role -eq 'Manager') { $inventoryPath = '/api/v1/cluster/nodes'; $requiredMounts = @('/image', '/config', '/tmp') }
    $uniqueNodes = [System.Collections.Generic.List[Object]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    try {
        $nodes = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $Fqdn -Path $inventoryPath -ReuseTopology)
        if ($Role -eq 'Manager' -and $nodes.Count -eq 0) { throw [IO.InvalidDataException]::new('Manager node inventory is empty.') }
        foreach ($node in $nodes) {
            if ($node.id -isnot [String] -or [String]::IsNullOrWhiteSpace($node.id)) { throw [IO.InvalidDataException]::new('Node identity is missing or malformed.') }
            if ($seen.Add($node.id)) { $uniqueNodes.Add($node) }
        }
    } catch {
        return [PSCustomObject]@{
            HostDetails = [PSCustomObject]@{ HostName = "$Role inventory"; Role = $Role; Status = 'Fail'; DiskUsage = @(); Detail = 'Node inventory could not be verified; no status requests were sent for this inventory.' }
            Alerts = @()
        }
    }
    $managerNames = @{}
    if ($Role -eq 'Manager' -and $uniqueNodes.Count -gt 0) {
        try {
            $managerNames = Get-VcfUpgradePrecheckNsxClusterNodeNameMap -Context $Context -Fqdn $Fqdn
        } catch {
            Write-LogMessage -Type DEBUG -Message 'NSX cluster configuration is unavailable; Manager disk evidence will use inventory names or management addresses.'
        }
    }
    foreach ($node in $uniqueNodes) {
        $name = $node.id
        if ($node.display_name -is [String] -and -not [String]::IsNullOrWhiteSpace($node.display_name)) { $name = $node.display_name }
        if ($Role -eq 'Manager') {
            $clusterName = $managerNames[$node.id]
            if (-not $clusterName) { $clusterName = $managerNames[[String]$node.external_id] }
            $name = Get-VcfUpgradePrecheckNsxDiskManagerName -ClusterName $clusterName -Context $Context -Fqdn $Fqdn -Node $node
        }
        $id = [Uri]::EscapeDataString($node.id)
        $path = "/api/v1/transport-nodes/$id/status"
        if ($Role -eq 'Manager') { $path = "/api/v1/cluster/$id/node/status" }
        try {
            $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Fqdn -Path $path -ErrorAction Stop
            $filesystems = @($response.node_status.system_status.file_systems)
            if ($Role -eq 'Manager') {
                if ($response -is [Array] -or $response.file_systems -isnot [Array]) { throw [IO.InvalidDataException]::new('Manager filesystem telemetry is not an array.') }
                $filesystems = @($response.file_systems)
            }
            $assessment = Get-VcfUpgradePrecheckNsxFilesystemAssessment -FileSystems $filesystems -NodeName $name -Role $Role -RequiredMounts $requiredMounts
        } catch {
            $assessment = [PSCustomObject]@{
                HostDetails = [PSCustomObject]@{ HostName = $name; Role = $Role; Status = 'Fail'; DiskUsage = @(); Detail = 'Filesystem status could not be collected; available space is unverified.' }
                Alerts = @()
            }
        }
        $assessment.HostDetails | Add-Member -NotePropertyName NodeId -NotePropertyValue $node.id
        $assessment
    }
}
function Test-VcfNsxtDiskSpace {
    <#
        .SYNOPSIS
        Checks filesystem utilization on NSX Manager and transport nodes.
        .DESCRIPTION
        Reads each Manager appliance and transport node through its owning Manager API.
        Manager /image, /config and /tmp mounts must have complete, unique measurements.
        Usage above 75% warns, except vsantraces above 95%. These are health advisories;
        available space is reported but destination bundle capacity is not validated.
        Invalid or missing telemetry fails while preserving healthy nodes and inventories.
        .PARAMETER Context
        Connected environment containing the owning NSX Manager.
        .PARAMETER DisplayName
        Optional result display name.
        .EXAMPLE
        Test-VcfNsxtDiskSpace -Context $context
        .NOTES
        No SSH, cleanup, native precheck execution or appliance changes are performed.
        .OUTPUTS
        [PSObject] One result with disk evidence for both node roles.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_disk_space'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $nsxFqdn = ''
    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $assessments = @(foreach ($role in @('Manager', 'Transport')) {
        Get-VcfUpgradePrecheckNsxDiskEvidence -Context $Context -Fqdn $nsxFqdn -Role $role
    })
    $details = @($assessments | ForEach-Object { $_.HostDetails } | Sort-Object -Property HostName, Role)
    $unreadable = @($details | Where-Object Status -eq 'Fail' | ForEach-Object { "$($_.Role): $($_.HostName)" })
    $alerts = @($assessments | ForEach-Object { $_.Alerts })
    $status = 'Pass'
    $detail = "Checked $($details.Count) NSX node(s); every reported filesystem is at or below its utilization threshold."
    if ($alerts.Count -gt 0) { $status = 'Warning'; $detail = "Filesystem(s) above threshold: $($alerts -join '; ')" }
    if ($unreadable.Count -gt 0) { $status = 'Fail'; $detail = "Filesystem data was incomplete or invalid for node(s): $($unreadable -join ', ')." }
    if ($details.Count -eq 0) { $status = 'Fail'; $detail = 'No NSX node filesystem evidence was collected.' }
    $detail = "$detail Target-specific upgrade capacity remains unverified; run the native prechecks for the selected bundle."
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $nsxFqdn -Detail $detail `
        -ValidationCriteria $catalogEntry.validationCriteria -Remediation (Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode) `
        -HostDetails $details -HostDetailsLabel 'NSX Nodes' -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
#endregion
