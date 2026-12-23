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
#region VCF Operations license utilization

function Get-VcfOpsCurrentLicenseAllocation {
    <#
        .SYNOPSIS
        Reads current licensing allocations through the Operations entitlement search.
        .DESCRIPTION
        Uses the read-only search operation, paging all allocations and projecting current
        usage, capacity and assigned vCenter contributions. Historical reported totals are excluded.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit appliance certificate exception.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER MaxPages
        Maximum number of pages to request before failing incomplete collection.
        .PARAMETER PageSize
        Number of allocations requested per page.
        .PARAMETER RetainDuplicateIds
        Preserves conflicting records so the utilization check can flag the affected allocations.
        .OUTPUTS
        [Object[]] Current allocations without license keys.
        .EXAMPLE
        $allocations = @(Get-VcfOpsCurrentLicenseAllocation -Connection $connection)
        .NOTES
        The search requires subscriptions.licensing.read; it does not assign or refresh licenses.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$MaxPages = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$PageSize = 1000,
        [Parameter()] [Switch]$RetainDuplicateIds
    )

    $baseUri = [Uri]::new([Uri]$Connection.ServiceUri, '/suite-api/internal/extension/vcf-entitlement/entitlements/query')
    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-Ops-API-use-unsupported'] = 'true'
    $request = @{ Headers = $headers; Method = 'Post'; Body = '{}'; ContentType = 'application/json'
        SkipCertificateCheck = $AllowInsecureTls.IsPresent; TimeoutSec = 60; ErrorAction = 'Stop' }
    $allocations = [System.Collections.Generic.List[Object]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $expectedTotal = -1
    for ($page = 0; $page -lt $MaxPages; $page++) {
        $request.Uri = "$baseUri`?page=$page&pageSize=$PageSize"
        $response = Invoke-RestMethod @request
        $total = 0
        if ($null -eq $response.entitlementWithVcentersDetails -or $null -eq $response.pageInfo.totalCount -or
            -not [Int]::TryParse([String]$response.pageInfo.totalCount, [Ref]$total) -or $total -lt 0) {
            throw [System.IO.InvalidDataException]::new('Operations returned an incomplete current allocation page.')
        }
        if ($expectedTotal -ge 0 -and $total -ne $expectedTotal) {
            throw [System.IO.InvalidDataException]::new('Operations allocation inventory changed during pagination.')
        }
        $expectedTotal = $total
        $items = @($response.entitlementWithVcentersDetails)
        if ($items.Count -gt $PageSize -or ($items.Count -eq 0 -and $allocations.Count -lt $total)) {
            throw [System.IO.InvalidDataException]::new('Operations allocation pagination stopped before completion.')
        }
        foreach ($item in $items) {
            $info = $item.entitlementInfo
            $id = $info.id
            if ($id -isnot [String] -or [String]::IsNullOrWhiteSpace($id) -or
                (-not $seen.Add($id) -and -not $RetainDuplicateIds)) {
                throw [System.IO.InvalidDataException]::new('Operations returned a missing or repeated allocation identity.')
            }
            $allocations.Add([PSCustomObject]@{
                licenseAllocationId = $id; unitOfMeasure = $info.unitOfMeasure; costUnitId = $info.costUnitId
                Name = [String]$info.name; ProductDisplayName = [String]$info.productDisplayName
                ExpirationTimestamp = $info.expirationTimestamp
                usage = $info.usage; capacity = $info.capacity
                AssignedVcenters = @($item.assignedVcenters | ForEach-Object {
                    [PSCustomObject]@{ Host = [String]$_.vcenterInfo.host; LicensedUsage = $_.licensedUsage }
                })
            })
        }
        if ($allocations.Count -gt $total) { throw [System.IO.InvalidDataException]::new('Operations returned more allocations than declared.') }
        if ($allocations.Count -eq $total) { return $allocations.ToArray() }
    }
    throw [System.IO.InvalidDataException]::new('Operations allocation inventory exceeded the pagination limit.')
}
function Get-VcfOpsLicenseUtilizationData {
    <#
        .SYNOPSIS
        Reads vCenter license usage and allocations from VCF Operations.
        .DESCRIPTION
        Uses the Operations SDK session token with the explicitly unsupported internal API.
        Pages through vCenter usage records and current allocation search results.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit appliance certificate exception.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .OUTPUTS
        [PSCustomObject] Usage and allocation collections.
        .EXAMPLE
        $data = Get-VcfOpsLicenseUtilizationData -Connection $connection
        .NOTES
        The internal contract may change between VCF Operations releases.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $baseUri = [Uri]::new([Uri]$Connection.ServiceUri, 'suite-api/internal/licenses')
    $headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
    $headers['X-Ops-API-use-unsupported'] = 'true'
    $request = @{ Headers = $headers; Method = 'Get'; SkipCertificateCheck = $AllowInsecureTls.IsPresent; ErrorAction = 'Stop' }
    $usages = [System.Collections.Generic.List[Object]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $expectedTotal = $null
    $pageSize = 1000
    for ($page = 0; $page -lt 1000; $page++) {
        $request.Uri = "$baseUri/vcenter-usages?page=$page&pageSize=$pageSize"
        $response = Invoke-RestMethod @request
        $totalCount = 0
        if ($response.content -isnot [Collections.IList] -or $response.content.Count -gt $pageSize -or
            -not [Int]::TryParse([String]$response.pageInfo.totalCount, [Ref]$totalCount) -or $totalCount -lt 0) {
            throw [System.InvalidOperationException]::new('VCF Operations returned an invalid vCenter licensing response.')
        }
        if ($null -ne $expectedTotal -and $totalCount -ne $expectedTotal) {
            throw [System.InvalidOperationException]::new('VCF Operations licensing inventory changed during pagination.')
        }
        $expectedTotal = $totalCount
        foreach ($item in $response.content) {
            $vCenterId = $item.vcId
            if ($null -eq $vCenterId -or ($vCenterId -is [String] -and [String]::IsNullOrWhiteSpace($vCenterId))) { $vCenterId = $item.vcHost }
            $identity = "$vCenterId|$($item.productFamily)|$($item.productFamilyVersion)|$($item.componentProductFamily)|$($item.componentProductFamilyVersion)"
            if ($vCenterId -isnot [String] -or [String]::IsNullOrWhiteSpace($vCenterId) -or -not $seen.Add($identity)) {
                throw [System.InvalidOperationException]::new('VCF Operations returned a missing or repeated vCenter licensing record identity.')
            }
            $usages.Add($item)
        }
        if ($usages.Count -gt $totalCount) {
            throw [System.InvalidOperationException]::new('VCF Operations returned more vCenter licensing records than declared.')
        }
        if ($usages.Count -eq $totalCount) { break }
        if ($response.content.Count -eq 0) {
            throw [System.InvalidOperationException]::new('VCF Operations licensing pagination stopped before all records were returned.')
        }
    }
    if ($expectedTotal -gt $usages.Count) {
        throw [System.InvalidOperationException]::new('VCF Operations licensing response exceeded the pagination limit.')
    }
    $allocations = @(Get-VcfOpsCurrentLicenseAllocation -Connection $Connection -AllowInsecureTls:$AllowInsecureTls.IsPresent -RetainDuplicateIds)
    return [PSCustomObject]@{ Usages = $usages.ToArray(); Allocations = $allocations }
}
function Get-VcfOpsLicenseUtilizationRow {
    <#
        .SYNOPSIS
        Converts one Operations vCenter usage record into a license utilization row.
        .DESCRIPTION
        Uses the licensed cost unit when present and the reported raw unit otherwise.
        Allocation utilization uses the allocation's global usage, since allocations may be shared.
        .PARAMETER Allocation
        Matching Operations license allocation, if assigned.
        .PARAMETER AllocationIssue
        Evidence state when a referenced allocation is missing or ambiguous.
        .PARAMETER CriticalPercent
        Allocation utilization percentage that fails the check.
        .PARAMETER Usage
        One vCenter product-family usage record.
        .PARAMETER WarningPercent
        Allocation utilization percentage that warns.
        .OUTPUTS
        [PSCustomObject] One report row or null for unrelated product families.
        .EXAMPLE
        Get-VcfOpsLicenseUtilizationRow -Usage $usage -Allocation $allocation -WarningPercent 85 -CriticalPercent 95
        .NOTES
        The report does not include allocation IDs, license keys, or tokens.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Allocation = $null,
        [Parameter()] [ValidateSet('Allocation missing from inventory', 'Ambiguous allocation')] [String]$AllocationIssue,
        [Parameter(Mandatory = $true)] [ValidateRange(2, 100)] [Int]$CriticalPercent,
        [Parameter(Mandatory = $true)] [PSObject]$Usage,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 99)] [Int]$WarningPercent
    )

    $family = [String]$Usage.productFamily
    if ($family -ieq 'vSphere') {
        $metric = 'ESX cores'; $unit = 'cores'; $allocationUnit = 'CORE'
        $rawUnit = @($Usage.rawUsage | Where-Object { $_.costUnitId -match '^cpuCore(s)?:16core(s)?$' })
    } elseif ($family -ieq 'vSAN') {
        $metric = 'vSAN capacity'; $unit = 'TiB'; $allocationUnit = 'TIB'
        $rawUnit = @($Usage.rawUsage | Where-Object { $_.costUnitId -ieq 'TiB' })
    } else {
        return $null
    }
    $reported = $Usage.licensedUsage
    $assigned = @($Allocation.AssignedVcenters | Where-Object { $_.Host -ieq [String]$Usage.vcHost })
    if ($assigned.Count -eq 1 -and $null -ne $assigned[0].LicensedUsage) {
        $reported = [PSCustomObject]@{ costUnitId = $Allocation.costUnitId; usage = $assigned[0].LicensedUsage }
    }
    if ($null -eq $reported -or $null -eq $reported.usage) {
        $reported = if ($rawUnit.Count -eq 1) { $rawUnit[0] } else { $null }
    }
    if ([String]::IsNullOrWhiteSpace([String]$Usage.vcHost) -or $null -eq $reported -or
        $null -eq $reported.usage -or -not [Double]::IsFinite([Double]$reported.usage) -or [Double]$reported.usage -lt 0) {
        throw [System.InvalidOperationException]::new('VCF Operations returned incomplete vCenter licensing usage.')
    }
    $used = [Double]$reported.usage
    $capacity = 'Not assigned'; $allocationUsed = 'Not available'; $percent = 'Not available'; $state = 'Not assigned'
    $reportedCapacity = $Allocation.capacity
    $reportedAllocationUsed = $Allocation.usage
    if ($null -ne $Allocation) { $capacity = 'Not available'; $state = 'Current usage unavailable' }
    if ($AllocationIssue) { $capacity = 'Not available'; $state = $AllocationIssue }
    if ($null -ne $Allocation -and [String]$Allocation.unitOfMeasure -ieq $allocationUnit -and
        $null -ne $reportedCapacity -and [Double]::IsFinite([Double]$reportedCapacity) -and [Double]$reportedCapacity -gt 0 -and
        $null -ne $reportedAllocationUsed -and [Double]::IsFinite([Double]$reportedAllocationUsed) -and [Double]$reportedAllocationUsed -ge 0) {
        $capacity = [Double]$reportedCapacity
        $allocationUsed = [Double]$reportedAllocationUsed
        $exactPercent = 100 * $allocationUsed / $capacity
        $percent = [Math]::Round($exactPercent, 1)
        if ($exactPercent -ge $CriticalPercent) { $state = 'Critical' }
        elseif ($exactPercent -ge $WarningPercent) { $state = 'Warning' }
        else { $state = 'Pass' }
        if ($allocationUsed -lt $used) { $percent = 'Not available'; $state = 'Inconsistent usage' }
    }
    return [PSCustomObject]@{
        'vCenter' = [String]$Usage.vcHost; 'Metric' = $metric; 'vCenter Usage' = $used; 'Unit' = $unit
        'Shared Allocation Used' = $allocationUsed; 'Shared Allocation Capacity' = $capacity
        'Allocation Utilization (%)' = $percent; 'State' = $state
    }
}
function Test-VcfOpsLicenseUtilization {
    <#
        .SYNOPSIS
        Reports VCF 9 ESX core and vSAN TiB license usage per vCenter.
        .DESCRIPTION
        Reads VCF Operations internal licensing data and alarms on utilization of each shared
        allocation. Missing allocations remain visible without a fabricated percentage.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit appliance certificate exception.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER CriticalPercent
        Allocation utilization percentage that fails the check, default 95.
        .PARAMETER Fqdn
        VCF Operations endpoint used as the report target.
        .PARAMETER WarningPercent
        Allocation utilization percentage that warns, default 85.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result with one row per vCenter and licensed metric.
        .EXAMPLE
        Test-VcfOpsLicenseUtilization -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        Utilization thresholds apply to the whole allocation, including when vCenters share it.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$CriticalPercent = 95,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$WarningPercent = 85
    )

    $resultArgs = @{
        CheckId = 'ops_license_utilization'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    if ($WarningPercent -ge $CriticalPercent) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -CompletedAt (Get-Date) `
            -Exception 'License utilization warning threshold must be lower than the critical threshold.'
    }
    try {
        $data = Get-VcfOpsLicenseUtilizationData -Connection $Connection -AllowInsecureTls:$AllowInsecureTls.IsPresent
        $allocationById = @{}
        foreach ($allocation in $data.Allocations) {
            $id = [String]$allocation.licenseAllocationId
            if ([String]::IsNullOrWhiteSpace($id)) { continue }
            if ($allocationById.ContainsKey($id)) { $allocationById[$id] = $null }
            else { $allocationById[$id] = $allocation }
        }
        $rows = [System.Collections.Generic.List[Object]]::new()
        foreach ($usage in $data.Usages) {
            $id = [String]$usage.licenseAllocationId
            $legacyId = [String]$usage.allocationId
            if ([String]::IsNullOrWhiteSpace($id)) { $id = $legacyId }
            $rowParameters = @{ Usage = $usage; WarningPercent = $WarningPercent; CriticalPercent = $CriticalPercent }
            if (-not [String]::IsNullOrWhiteSpace($id)) {
                if (-not [String]::IsNullOrWhiteSpace($legacyId) -and $legacyId -ine $id) { $rowParameters.AllocationIssue = 'Ambiguous allocation' }
                elseif (-not $allocationById.ContainsKey($id)) { $rowParameters.AllocationIssue = 'Allocation missing from inventory' }
                elseif ($null -eq $allocationById[$id]) { $rowParameters.AllocationIssue = 'Ambiguous allocation' }
                else { $rowParameters.Allocation = $allocationById[$id] }
            }
            $row = Get-VcfOpsLicenseUtilizationRow @rowParameters
            if ($null -ne $row) { $rows.Add($row) }
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Fqdn -Evidence 'Operations license utilization'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'Could not read VCF Operations license utilization. Check API access and response compatibility.'
    }
    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Exception 'VCF Operations did not report ESX core or vSAN TiB usage for any vCenter.'
    }
    $states = @($rows | ForEach-Object { $_.State })
    $status = if ('Critical' -in $states) { 'Fail' } elseif (@($states | Where-Object { $_ -ne 'Pass' }).Count -gt 0) { 'Warning' } else { 'Pass' }
    $detail = "VCF Operations reported $($rows.Count) vCenter license usage row(s). Allocation utilization is shared across vCenters; warning at $WarningPercent%, critical at $CriticalPercent%."
    if ('Not assigned' -in $states) { $detail += ' An allocation was not reported for one or more rows, so their utilization cannot be calculated.' }
    if ('Allocation missing from inventory' -in $states) { $detail += ' One or more referenced allocations were missing from the inventory. Utilization for those allocations is unverified.' }
    if ('Ambiguous allocation' -in $states) { $detail += ' One or more allocation references or inventory records conflict. Utilization for those allocations is unverified.' }
    if ('Current usage unavailable' -in $states) { $detail += ' Current allocation usage or capacity was not reported; historical consumption is not used for utilization.' }
    if ('Inconsistent usage' -in $states) { $detail += ' Operations reported less allocation usage than a vCenter contribution; affected percentages were withheld.' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows.ToArray() -Detail $detail -CompletedAt (Get-Date)
}

#endregion VCF Operations license utilization
