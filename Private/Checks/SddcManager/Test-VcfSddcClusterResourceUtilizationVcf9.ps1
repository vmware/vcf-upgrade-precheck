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
#region VCF 9 cluster capacity

function Get-VcfUpgradePrecheckVcf9SddcInventoryElement {
    <#
        .SYNOPSIS
        Reads complete VCF9 cluster or domain inventory from its current manager context.
        .DESCRIPTION
        The source-verified9.0 controllers return complete unpaginated lists. Uses the shared
        completeness validator instead of treating SDK compatibility parameters as paging proof.
        .PARAMETER Kind
        Inventory type to read.
        .OUTPUTS
        [Object[]] Complete inventory elements.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9SddcInventoryElement -Kind Cluster
        .NOTES
        Host inventory has a separate one-based API and its own shared reader.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Cluster', 'Domain')] [String]$Kind
    )

    $response = $null
    if ($Kind -eq 'Cluster') { $response = Invoke-VcfGetClusters -ErrorAction Stop }
    else { $response = Invoke-VcfGetDomains -ErrorAction Stop }
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $response -AllowEmpty
    return @($response.Elements)
}
function ConvertTo-VcfUpgradePrecheckVcf9CapacityPercent {
    <#
        .SYNOPSIS
        Converts a VCF 9 used and total capacity pair to a percentage.
        .DESCRIPTION
        Normalizes compatible CPU or storage units and parses invariant API numbers. Missing,
        non-finite or unrepresentable measurements return null rather than a healthy percentage.
        .PARAMETER Used
        Used capacity value and unit.
        .PARAMETER Total
        Total capacity value and unit.
        .PARAMETER Resource
        Resource type used to validate capacity units.
        .OUTPUTS
        [Double] Percentage, or null when the pair cannot be evaluated.

        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVcf9CapacityPercent -Resource Memory -Used ([PSCustomObject]@{ Value = 512; Unit = 'GB' }) -Total ([PSCustomObject]@{ Value = 1; Unit = 'TB' })

        .NOTES
        This measurement does not establish licensing utilization.
    #>

    [CmdletBinding()]
    [OutputType([Double])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Cpu', 'Memory', 'Storage')] [String]$Resource,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Total,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Used
    )

    if ($null -eq $Used -or $null -eq $Total) { return $null }
    $factors = @{ B = 9.31322574615479e-10; KB = 9.5367431640625e-7; MB = 0.0009765625; GB = 1; TB = 1024; PB = 1048576 }
    if ($Resource -eq 'Cpu') { $factors = @{ Hz = 1e-9; KHz = 1e-6; MHz = 0.001; GHz = 1; THz = 1000 } }
    $usedUnit = [String]$Used.Unit
    $totalUnit = [String]$Total.Unit
    if (-not $factors.ContainsKey($usedUnit) -or -not $factors.ContainsKey($totalUnit)) { return $null }
    $usedValue = 0.0
    $totalValue = 0.0
    $style = [Globalization.NumberStyles]::Float
    $culture = [Globalization.CultureInfo]::InvariantCulture
    if (-not [Double]::TryParse([String]$Used.Value, $style, $culture, [Ref]$usedValue) -or
        -not [Double]::TryParse([String]$Total.Value, $style, $culture, [Ref]$totalValue) -or
        -not [Double]::IsFinite($usedValue) -or -not [Double]::IsFinite($totalValue) -or
        $totalValue -le 0 -or $usedValue -lt 0) { return $null }
    $normalizedUsed = $usedValue * $factors[$usedUnit]
    $normalizedTotal = $totalValue * $factors[$totalUnit]
    if (-not [Double]::IsFinite($normalizedUsed) -or -not [Double]::IsFinite($normalizedTotal) -or $normalizedTotal -le 0) { return $null }
    $percent = $normalizedUsed / $normalizedTotal * 100
    if (-not [Double]::IsFinite($percent)) { return $null }
    return [Math]::Round($percent, 1)
}
function Get-VcfUpgradePrecheckVcf9VCenterClusterCapacity {
    <#
        .SYNOPSIS
        Reads a cluster's CPU, memory and storage usage from its vCenter.
        .DESCRIPTION
        SDDC Manager returns null cluster capacity, so totals come from vCenter. CPU and memory
        are summed across every ESX host in the cluster. Storage is summed across the datastores
        mounted by those hosts, so a datastore shared with another cluster counts for each.
        Returns the Used/Total metric shape ConvertTo-VcfUpgradePrecheckVcf9CapacityPercent consumes.
        .PARAMETER Context
        Connected VCF 9 SDDC Manager context.
        .PARAMETER Server
        FQDN of the vCenter that manages the cluster.
        .PARAMETER ClusterName
        Name of the cluster as shown in SDDC Manager and vCenter.
        .OUTPUTS
        [PSCustomObject] Cpu, Memory and Storage metrics; a resource without data is null.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9VCenterClusterCapacity -Context $Context -Server 'vc.example.com' -ClusterName 'cl01'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$ClusterName
    )

    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Server
    $cluster = @(Get-VcfUpgradePrecheckClusterInventory -Server $Server | Where-Object { $_.Name -eq $ClusterName })
    if ($cluster.Count -ne 1) {
        throw [System.InvalidOperationException]::new("Expected one cluster named '$ClusterName' on $Server; found $($cluster.Count).")
    }
    $hosts = @(Get-VcfUpgradePrecheckClusterVMHostInventory -Server $Server -Cluster $cluster[0])
    if ($hosts.Count -eq 0) {
        throw [System.InvalidOperationException]::new("Cluster '$ClusterName' has no hosts.")
    }
    $datastores = @(Get-VcfUpgradePrecheckClusterDatastoreInventory -Server $Server -VMHost $hosts)
    $storageTotalGB = ($datastores | Measure-Object -Property CapacityGB -Sum).Sum
    $storageFreeGB = ($datastores | Measure-Object -Property FreeSpaceGB -Sum).Sum
    $storage = $null
    if ($datastores.Count -gt 0) {
        $storage = [PSCustomObject]@{
            Used = [PSCustomObject]@{ Value = $storageTotalGB - $storageFreeGB; Unit = 'GB' }
            Total = [PSCustomObject]@{ Value = $storageTotalGB; Unit = 'GB' }
        }
    }
    return [PSCustomObject]@{
        Cpu = [PSCustomObject]@{
            Used = [PSCustomObject]@{ Value = ($hosts | Measure-Object -Property CpuUsageMhz -Sum).Sum; Unit = 'MHz' }
            Total = [PSCustomObject]@{ Value = ($hosts | Measure-Object -Property CpuTotalMhz -Sum).Sum; Unit = 'MHz' }
        }
        Memory = [PSCustomObject]@{
            Used = [PSCustomObject]@{ Value = ($hosts | Measure-Object -Property MemoryUsageGB -Sum).Sum; Unit = 'GB' }
            Total = [PSCustomObject]@{ Value = ($hosts | Measure-Object -Property MemoryTotalGB -Sum).Sum; Unit = 'GB' }
        }
        Storage = $storage
    }
}
function Test-VcfSddcClusterResourceUtilizationVcf9 {
    <#
        .SYNOPSIS
        Checks VCF 9 cluster CPU, memory, and storage utilization.
        .DESCRIPTION
        Reads every cluster from the connected SDDC Manager and its usage from the owning domain's
        vCenter, because SDDC Manager returns null cluster capacity. CPU and memory warn at 75%;
        storage warns at 65%. Missing capacity is reported separately and does not silently pass.
        .PARAMETER Context
        Connected VCF 9 SDDC Manager context.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for all clusters on this SDDC Manager.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $startedAt = Get-Date
    $resultArgs = @{
        CheckId = 'sddc_cluster_resource_utilization_v9'; TargetComponent = [String]$Context.SddcManagerFqdn
        TargetType = 'SDDC Manager'; Component = 'SDDC Manager'; EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    try {
        $clusters = @(Get-VcfUpgradePrecheckVcf9SddcInventoryElement -Kind Cluster)
        $domains = @(Get-VcfUpgradePrecheckVcf9SddcInventoryElement -Kind Domain)
    } catch {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read SDDC Manager cluster capacity. Check its connection and permissions.'
    }
    if ($clusters.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'SDDC Manager returned no clusters to evaluate.'
    }
    $domainById = @{}
    foreach ($domain in $domains) {
        $domainId = [String]$domain.Id
        if ([String]::IsNullOrWhiteSpace($domainId)) { continue }
        if ($domainById.ContainsKey($domainId)) { $domainById[$domainId] = $null }
        else { $domainById[$domainId] = $domain }
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $warningCount = 0
    $missingCount = 0
    foreach ($cluster in $clusters) {
        $domainId = [String]$cluster.Domain.Id
        $domain = $domainById[$domainId]
        $domainName = if ($domain.Name) { [String]$domain.Name } else { $domainId }
        $clusterCapacity = $null
        try {
            $vcenters = @($domain.VCenters | Where-Object { $null -ne $_ })
            if ($vcenters.Count -ne 1 -or [String]::IsNullOrWhiteSpace([String]$vcenters[0].Fqdn)) {
                throw [System.InvalidOperationException]::new("Could not verify a unique vCenter FQDN for domain '$domainName'.")
            }
            $clusterCapacity = Get-VcfUpgradePrecheckVcf9VCenterClusterCapacity -Context $Context -Server $vcenters[0].Fqdn -ClusterName ([String]$cluster.Name)
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read vCenter capacity for cluster '$($cluster.Name)': $($_.Exception.Message)"
        }
        foreach ($resource in @('Cpu', 'Memory', 'Storage')) {
            $capacity = $clusterCapacity.$resource
            $percent = ConvertTo-VcfUpgradePrecheckVcf9CapacityPercent -Used $capacity.Used -Total $capacity.Total -Resource $resource
            $threshold = if ($resource -eq 'Storage') { 65 } else { 75 }
            if ($null -eq $percent) { $missingCount++ }
            elseif ($percent -ge $threshold) { $warningCount++ }
            $rows.Add([PSCustomObject]@{
                Domain = $domainName; Cluster = [String]$cluster.Name; Resource = $resource
                UsedPercent = $percent; WarningThreshold = $threshold
            })
        }
    }
    $status = if ($missingCount -gt 0) { 'Fail' } elseif ($warningCount -gt 0) { 'Warning' } else { 'Pass' }
    $detail = "Evaluated $($clusters.Count) cluster(s); $warningCount resource(s) at or above threshold; $missingCount resource(s) unavailable."
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows.ToArray() -Detail $detail -CompletedAt (Get-Date)
}

#endregion VCF 9 cluster capacity
