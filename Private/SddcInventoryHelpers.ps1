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
#region SDDC Manager inventory
function Get-VcfUpgradePrecheckSddcTaskPage {
    <#
        .SYNOPSIS
        Reads one task page from SDDC Manager.
        .DESCRIPTION
        Enforces the native one-based page number before sending the request.
        .PARAMETER Connection
        Explicit owning SDDC Manager connection. When omitted, the SDK uses its default connection.
        .PARAMETER PageNumber
        One-based SDDC Manager task page number.
        .PARAMETER PageSize
        Number of records requested, up to the endpoint's limit of 100.
        .PARAMETER TaskName
        Optional server-side task name filter.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcTaskPage -PageNumber 1 -PageSize 100 -TaskName 'backup'
        .NOTES
        Page zero aliases page one on SDDC Manager, which can duplicate the first page and hide later records.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [ValidateNotNull()] [PSObject]$Connection,
        [Parameter(Mandatory)] [ValidateRange(1, [Int]::MaxValue)] [Int]$PageNumber,
        [Parameter(Mandatory)] [ValidateRange(1, 100)] [Int]$PageSize,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$TaskName
    )

    $request = @{ PageNumber = $PageNumber; PageSize = $PageSize; ErrorAction = 'Stop' }
    if ($PSBoundParameters.ContainsKey('Connection')) { $request.Server = $Connection }
    if ($PSBoundParameters.ContainsKey('TaskName')) { $request.TaskName = $TaskName }
    return Invoke-VcfGetTasks @request
}
function Assert-VcfUpgradePrecheckSddcInventoryPage {
    <#
        .SYNOPSIS
        Verifies complete bounded inventory from an unpaginated manager endpoint.
        .DESCRIPTION
        Manager, cluster, domain and vCenter9.0 list controllers can omit metadata.
        Conflicting totals are rejected; host lists use their separate paginated reader.
        .PARAMETER AllowEmpty
        Accepts a complete empty list; callers decide whether that inventory is applicable.
        .PARAMETER Page
        Public inventory response.
        .EXAMPLE
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $response
        .NOTES
        Existing BOM consumers require nonempty inventory by default.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [Switch]$AllowEmpty,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Page
    )

    if ($Page.Elements -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Component inventory is unavailable or malformed.') }
    $items = @($Page.Elements)
    if (($items.Count -eq 0 -and -not $AllowEmpty) -or $items.Count -gt 1000 -or @($items | Where-Object { $null -eq $_ }).Count -gt 0) {
        throw [IO.InvalidDataException]::new('Component inventory is empty, incomplete or exceeds the work budget.')
    }
    $metadata = $Page.PageMetadata
    $minimumPages = 1
    if ($items.Count -eq 0) { $minimumPages = 0 }
    if ($null -ne $metadata -and (($metadata.TotalElements -isnot [Int] -and $metadata.TotalElements -isnot [Long]) -or
        $metadata.TotalElements -ne $items.Count -or ($metadata.TotalPages -isnot [Int] -and $metadata.TotalPages -isnot [Long]) -or
        $metadata.TotalPages -gt 1 -or $metadata.TotalPages -lt $minimumPages)) {
        throw [IO.InvalidDataException]::new('Component inventory pagination is incomplete or inconsistent.')
    }
}
function Get-VcfUpgradePrecheckSddcHostInventory {
    <#
        .SYNOPSIS
        Reads complete host inventory through bounded SDDC Manager9.0 pages.
        .DESCRIPTION
        Uses the source-verified one-based page and size parameters. Verifies every page number,
        size, total and host identity before returning any records. Does not authenticate again.
        Omitting DomainId reads all hosts; a supplied domain must be nonempty. An optional
        explicit owning SDK connection prevents dependence on the default connection.
        .PARAMETER Connection
        Optional single owning SDDC Manager SDK connection.
        .PARAMETER DomainId
        Optional exact domain identifier; omit for manager-wide inventory.
        .PARAMETER PageSize
        Requested hosts per page, default200 and maximum200 under the native9.0 controller.
        .PARAMETER MaximumPages
        Query budget, default10pages. Inventory exceeding the budget is unavailable, not partial.
        .OUTPUTS
        [Object[]] Complete SDK host inventory for internal consumers.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcHostInventory -DomainId $domain.Id
        .NOTES
        Never returns a partial host collection when paging or identity validation fails.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Connection = $null,
        [Parameter()] [AllowEmptyString()] [String]$DomainId = '',
        [Parameter()] [ValidateRange(1, 20)] [Int]$MaximumPages = 10,
        [Parameter()] [ValidateRange(1, 200)] [Int]$PageSize = 200
    )

    $all = [Collections.Generic.List[Object]]::new()
    $names = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $fields = @('PageNumber', 'PageSize', 'TotalElements', 'TotalPages')
    $request = @{}
    if ($PSBoundParameters.ContainsKey('Connection')) {
        $owners = @($Connection)
        if ($owners.Count -ne 1 -or $null -eq $owners[0]) { throw [ArgumentException]::new('Host inventory requires one owning manager connection.') }
        $request.Server = $owners
    }
    if ($PSBoundParameters.ContainsKey('DomainId')) {
        if ([String]::IsNullOrWhiteSpace($DomainId)) { throw [ArgumentException]::new('A supplied host inventory domain must be nonempty.') }
        $request.DomainId = $DomainId
    }
    $expectedTotal = -1
    $expectedPages = 1
    for ($number = 1; $number -le $expectedPages; $number++) {
        $page = Invoke-VcfGetHosts @request -Page $number -Size $PageSize -ErrorAction Stop
        if ($null -eq $page -or $page.Elements -isnot [Collections.IList] -or $null -eq $page.PageMetadata) {
            throw [IO.InvalidDataException]::new('Host inventory pagination evidence is unavailable.')
        }
        $meta = $page.PageMetadata
        foreach ($field in $fields) {
            if ($meta.$field -isnot [Int] -and $meta.$field -isnot [Long]) { throw [IO.InvalidDataException]::new('Host inventory pagination values are invalid.') }
        }
        $items = @($page.Elements)
        if ($meta.PageNumber -ne $number -or $meta.PageSize -ne $PageSize -or $meta.TotalElements -lt 0 -or
            $meta.TotalElements -gt $PageSize * $MaximumPages -or $meta.TotalPages -gt $MaximumPages) {
            throw [IO.InvalidDataException]::new('Host inventory pagination is inconsistent or exceeds the work budget.')
        }
        if ($number -eq 1) { $expectedTotal = $meta.TotalElements; $expectedPages = $meta.TotalPages }
        if ($meta.TotalElements -ne $expectedTotal -or $meta.TotalPages -ne $expectedPages) {
            throw [IO.InvalidDataException]::new('Host inventory changed during pagination.')
        }
        if ($expectedTotal -eq 0) {
            if ($items.Count -ne 0 -or $expectedPages -notin @(0, 1)) { throw [IO.InvalidDataException]::new('Empty host inventory pagination is inconsistent.') }
            return @()
        }
        $expectedCount = [Math]::Min($PageSize, $expectedTotal - (($number - 1) * $PageSize))
        if ($expectedPages -ne [Math]::Ceiling($expectedTotal / [Double]$PageSize) -or $items.Count -ne $expectedCount) {
            throw [IO.InvalidDataException]::new('Host inventory page is incomplete.')
        }
        foreach ($item in $items) {
            if ($null -eq $item -or $item.Fqdn -isnot [String] -or [String]::IsNullOrWhiteSpace($item.Fqdn) -or
                $item.Fqdn -cne $item.Fqdn.Trim() -or -not $names.Add($item.Fqdn.TrimEnd('.'))) {
                throw [IO.InvalidDataException]::new('Host inventory identities are missing or duplicated.')
            }
            $all.Add($item)
        }
    }
    return $all.ToArray()
}
function Get-VcfUpgradePrecheckCredentialInventoryRecord {

    <#
        .SYNOPSIS
        Returns credential records after verifying inventory completeness and account identity.
        .DESCRIPTION
        Rejects incomplete totals, multiple pages, missing or duplicate identities and oversized
        inventories. Does not log or project credential fields; callers must keep secrets private.
        .PARAMETER MaximumRecords
        Maximum accepted account records in one resource-type response.
        .PARAMETER Page
        SDK credential inventory response, including optional completeness metadata.
        .PARAMETER RequireMetadata
        Requires authoritative totals for VCF 9 inventory reads.
        .OUTPUTS
        [Object[]] Validated private credential records, including any source secrets.
        .EXAMPLE
        $records = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response -RequireMetadata)
        .NOTES
        An explicit zero total can establish an empty list. This validates inventory, not login.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [ValidateRange(1, 10000)] [Int]$MaximumRecords = 5000,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Page,
        [Parameter()] [Switch]$RequireMetadata
    )

    if ($null -eq $Page) { throw [IO.InvalidDataException]::new('Credential inventory is unavailable.') }
    $metadata = $Page.PageMetadata
    if ($RequireMetadata -and $null -eq $metadata) { throw [IO.InvalidDataException]::new('Credential inventory has no completeness metadata.') }
    $elements = @()
    if ($Page.Elements -is [Collections.IList]) { $elements = @($Page.Elements) }
    elseif ($null -ne $Page.Elements -or $null -eq $metadata -or $metadata.TotalElements -ne 0) {
        throw [IO.InvalidDataException]::new('Credential inventory has no complete elements list.')
    }
    if ($elements.Count -gt $MaximumRecords) { throw [IO.InvalidDataException]::new('Credential inventory exceeds the record budget.') }
    if ($null -ne $metadata) {
        $total = $metadata.TotalElements
        if (($total -isnot [Int] -and $total -isnot [Int64]) -or $total -lt 0 -or $total -ne $elements.Count) { throw [IO.InvalidDataException]::new('Credential inventory is incomplete or inconsistent.') }
        $pages = $metadata.TotalPages
        if ($null -ne $pages -and (($pages -isnot [Int] -and $pages -isnot [Int64]) -or $pages -lt 0 -or $pages -gt 1)) { throw [IO.InvalidDataException]::new('Credential inventory contains unresolved pages.') }
    }
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    foreach ($entry in $elements) {
        if ($null -eq $entry -or $entry.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Id) -or -not $seen.Add($entry.Id) -or $entry.Username -isnot [String] -or [String]::IsNullOrWhiteSpace($entry.Username)) {
            throw [IO.InvalidDataException]::new('Credential inventory has missing or duplicate account identities.')
        }
    }
    return $elements
}
#endregion
