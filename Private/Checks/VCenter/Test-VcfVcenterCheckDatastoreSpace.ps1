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
function ConvertFrom-VcfUpgradePrecheckDatastoreCapacityProperty {
    <#
        .SYNOPSIS
        Projects one datastore property record into plain capacity evidence.
        .DESCRIPTION
        Rejects failed property reads and invalid identities. Missing or malformed capacity and
        accessibility remain unverified for the capacity evaluator; no SDK objects are retained.
        .PARAMETER Record
        PropertyCollector ObjectContent for one datastore.
        .OUTPUTS
        [PSCustomObject] Datastore identity, capacity and accessibility evidence.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckDatastoreCapacityProperty -Record $record
        .NOTES
        Native capacity bytes are converted to the GB units used by the existing evaluator.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Record
    )

    if ($Record.Obj.Type -cne 'Datastore' -or [String]::IsNullOrWhiteSpace([String]$Record.Obj.Value)) {
        throw [IO.InvalidDataException]::new('Datastore identity is missing or invalid in the capacity inventory page.')
    }
    $evidence = Get-VcfUpgradePrecheckInventoryPropertyEvidence -Record $Record
    $properties = $evidence.Properties
    $capacity = $properties['summary.capacity']
    $freeSpace = $properties['summary.freeSpace']
    if ($null -ne $capacity -and $capacity -isnot [Bool]) { $capacity = [Double]$capacity / 1GB }
    if ($null -ne $freeSpace -and $freeSpace -isnot [Bool]) { $freeSpace = [Double]$freeSpace / 1GB }
    return [PSCustomObject]@{
        Id = "Datastore-$($Record.Obj.Value)"; Name = $properties['name']; Type = $properties['summary.type']
        CapacityGB = $capacity; FreeSpaceGB = $freeSpace; MissingPaths = $evidence.MissingPaths
        ExtensionData = [PSCustomObject]@{ Summary = [PSCustomObject]@{
            Accessible = $properties['summary.accessible']; MaintenanceMode = $properties['summary.maintenanceMode']
        } }
    }
}
function Close-VcfUpgradePrecheckDatastoreCapacityInventory {
    <#
        .SYNOPSIS
        Releases a datastore capacity inventory cursor, private collector, and container view.
        .DESCRIPTION
        Attempts every cleanup even if an earlier cleanup fails. Logs cleanup failures.
        .PARAMETER Collector
        Private PropertyCollector view, when created.
        .PARAMETER Container
        ContainerView, when created.
        .PARAMETER Token
        Outstanding retrieval token, if collection stopped before the last page.
        .EXAMPLE
        Close-VcfUpgradePrecheckDatastoreCapacityInventory -Collector $collector -Container $container -Token $token
        .NOTES
        The connection's shared PropertyCollector is never destroyed.
    #>

    [CmdletBinding()]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Collector,
        [Parameter()] [AllowNull()] [PSObject]$Container,
        [Parameter()] [AllowEmptyString()] [String]$Token = ''
    )

    if ($null -ne $Collector) {
        if (-not [String]::IsNullOrEmpty($Token)) {
            try { $Collector.CancelRetrievePropertiesEx($Token) }
            catch { Write-LogMessage -Type WARNING -Message "Could not cancel datastore capacity inventory retrieval: $($_.Exception.Message)" }
        }
        try { $Collector.DestroyPropertyCollector() }
        catch { Write-LogMessage -Type WARNING -Message "Could not release datastore capacity inventory collector: $($_.Exception.Message)" }
    }
    if ($null -ne $Container) {
        try { $Container.DestroyView() }
        catch { Write-LogMessage -Type WARNING -Message "Could not release datastore capacity inventory view: $($_.Exception.Message)" }
    }
}
function Get-VcfUpgradePrecheckDatastoreCapacityInventory {
    <#
        .SYNOPSIS
        Streams datastore capacity records in bounded PropertyCollector pages.
        .DESCRIPTION
        Reads only datastore identity and capacity fields. Uses one private collector and container
        view per vCenter and releases both on success, failure, or downstream cancellation.
        .PARAMETER Coverage
        Receives PageError if a continuation fails or returns malformed evidence.
        .PARAMETER PageSize
        Maximum datastore records requested per response. Requests are sequential.
        .PARAMETER Server
        Owning connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckDatastoreCapacityInventory -Server 'vc.example.com' -PageSize 100
        .NOTES
        Page size bounds object count, not response bytes or vCenter request latency.
        An absent initial result is accepted only after the container view confirms there are no visible datastores.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$Coverage,
        [Parameter()] [ValidateRange(1, 1000)] [Int]$PageSize = 100,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $collector = $null
    $container = $null
    $token = ''
    $pageCoverage = $null
    $seenToken = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    try {
        $service = Get-View -Id ServiceInstance -Server $Server -Property Content.PropertyCollector, Content.ViewManager, Content.RootFolder -ErrorAction Stop
        $sharedCollector = Get-View -Id $service.Content.PropertyCollector -Server $Server -ErrorAction Stop
        $collector = Get-View -Id ($sharedCollector.CreatePropertyCollector()) -Server $Server -ErrorAction Stop
        $manager = Get-View -Id $service.Content.ViewManager -Server $Server -ErrorAction Stop
        $container = Get-View -Id ($manager.CreateContainerView($service.Content.RootFolder, @('Datastore'), $true)) -Server $Server -Property Container -ErrorAction Stop
        $traversal = [VMware.Vim.TraversalSpec]::new()
        $traversal.Type = 'ContainerView'
        $traversal.Path = 'view'
        $traversal.Skip = $false
        $object = [VMware.Vim.ObjectSpec]::new()
        $object.Obj = $container.MoRef
        $object.Skip = $true
        $object.SelectSet = @($traversal)
        $property = [VMware.Vim.PropertySpec]::new()
        $property.Type = 'Datastore'
        $property.All = $false
        $property.PathSet = @('name', 'summary.type', 'summary.capacity', 'summary.freeSpace', 'summary.accessible', 'summary.maintenanceMode')
        $filter = [VMware.Vim.PropertyFilterSpec]::new()
        $filter.ObjectSet = @($object)
        $filter.PropSet = @($property)
        $options = [VMware.Vim.RetrieveOptions]::new()
        $options.MaxObjects = $PageSize
        $page = $collector.RetrievePropertiesEx(@($filter), $options)
        if ($null -eq $page -or ($null -eq $page.Objects -and [String]::IsNullOrEmpty($page.Token))) {
            if (-not (Test-VcfUpgradePrecheckEmptyInventoryView -Collector $collector -Container $container)) {
                throw [System.InvalidOperationException]::new('Datastore capacity inventory returned no retrieval result, and the datastore view did not confirm an empty inventory.')
            }
            return
        }
        while ($null -ne $page) {
            if ($page.Token -is [String] -and $page.Token) { $token = $page.Token }
            if (-not (Test-VcfUpgradePrecheckInventoryPage -Page $page -PageSize $PageSize -Coverage $pageCoverage -SeenToken $seenToken)) { break }
            $token = [String]$page.Token
            foreach ($record in $page.Objects) { ConvertFrom-VcfUpgradePrecheckDatastoreCapacityProperty -Record $record }
            $page = $null
            if ([String]::IsNullOrEmpty($token)) { break }
            $pageCoverage = $Coverage
            $page = Get-VcfUpgradePrecheckNextInventoryPage -Collector $collector -Coverage $Coverage -Token $token
        }
    } finally {
        Close-VcfUpgradePrecheckDatastoreCapacityInventory -Collector $collector -Container $container -Token $token
    }
}
function ConvertTo-VcfUpgradePrecheckDatastoreCapacityRow {
    <#
        .SYNOPSIS
        Evaluates one datastore's capacity evidence against configured policy thresholds.
        .DESCRIPTION
        Requires finite coherent capacity/free-space values and Boolean accessibility.
        Compares the original percentage before rounding display values.
        .PARAMETER Datastore
        Datastore inventory object.
        .PARAMETER NonVsanThreshold
        Configured minimum free percentage for non-vSAN datastores.
        .PARAMETER VsanThreshold
        Configured minimum free percentage for vSAN datastores.
        .OUTPUTS
        [PSCustomObject] Whitelisted capacity finding.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckDatastoreCapacityRow -Datastore $datastore -NonVsanThreshold 10 -VsanThreshold 20
        .NOTES
        A policy threshold does not certify target image placement or vSAN reserve adequacy.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Datastore,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 100)] [Int]$NonVsanThreshold,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 100)] [Int]$VsanThreshold
    )

    $notes = [System.Collections.Generic.List[String]]::new()
    $name = [String]$Datastore.Name
    $type = [String]$Datastore.Type
    $isVsan = $type -match 'vsan'
    $storageType = if ($isVsan) { 'VSAN' } elseif ($type -match 'nfs') { 'NFS' } elseif ($type -match 'vmfs') { 'VMFS' } else { $type }
    $threshold = $NonVsanThreshold
    if ($isVsan) { $threshold = $VsanThreshold }
    $row = [PSCustomObject]@{ Datastore = $name; 'Storage Type' = $storageType
        'Free (GB)' = $null; 'Total (GB)' = $null; 'Free %' = $null; Status = 'Fail'; Detail = '' }
    $total = [Double]0
    $free = [Double]0
    $validCapacity = $Datastore.CapacityGB -isnot [Bool] -and $Datastore.FreeSpaceGB -isnot [Bool] -and
        [Double]::TryParse([String]$Datastore.CapacityGB, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [Ref]$total) -and
        [Double]::TryParse([String]$Datastore.FreeSpaceGB, [Globalization.NumberStyles]::Float, [Globalization.CultureInfo]::InvariantCulture, [Ref]$free) -and
        [Double]::IsFinite($total) -and [Double]::IsFinite($free) -and $total -gt 0 -and $free -ge 0 -and $free -le $total
    if (-not $validCapacity) { $notes.Add('Capacity is zero, unavailable, or inconsistent; free space cannot be verified') }
    if ([String]::IsNullOrWhiteSpace($name) -or [String]::IsNullOrWhiteSpace($type)) { $notes.Add('Datastore identity or storage type is unavailable') }
    $accessible = $Datastore.ExtensionData.Summary.Accessible
    if ($accessible -isnot [Bool]) { $notes.Add('Datastore accessibility is unavailable or malformed') }
    if ($validCapacity) {
        $percent = ($free / $total) * 100
        $row.'Free (GB)' = [Math]::Round($free, 2)
        $row.'Total (GB)' = [Math]::Round($total, 2)
        $row.'Free %' = [Math]::Round($percent, 4)
    }
    if ($notes.Count -eq 0) {
        $row.Status = 'Pass'
        if ($Datastore.ExtensionData.Summary.MaintenanceMode -eq 'inMaintenance') { $notes.Add('Maintenance mode') }
        else {
            if (-not $accessible) { $notes.Add('Inaccessible - see https://knowledge.broadcom.com/external/article/313878'); $row.Status = 'Warning' }
            if ($percent -lt $threshold) {
                $row.Status = 'Warning'
                if ($isVsan) { $notes.Add("Below $threshold% configured free-space minimum (over $(100 - $threshold)% full). Review vSAN reserved capacity and disk health; OSA capacity troubleshooting: https://knowledge.broadcom.com/external/article/372112") }
                else { $notes.Add("Below $threshold% configured free-space minimum (over $(100 - $threshold)% full). Storage DRS is unavailable during the vCenter upgrade; rebalance VMs onto other datastores or increase storage capacity before upgrading vCenter") }
            }
        }
    }
    if ($Datastore.MissingPaths) {
        $row.Status = 'Fail'
        if ([String]::IsNullOrWhiteSpace($row.Datastore)) { $row.Datastore = $Datastore.Id }
        $notes.Add("Could not read datastore properties: $($Datastore.MissingPaths -join ', '). Verify vCenter inventory permissions")
    }
    $row.Detail = $notes -join '; '
    return $row
}
function Test-VcfVcenterCheckDatastoreSpace {

    <#
        .SYNOPSIS
        Reports free space on every datastore visible to every vCenter attached to SDDC Manager,
        warning on datastores that are inaccessible or exceed utilization thresholds.

        .DESCRIPTION
        Queries datastore inventory across all vCenters associated with SDDC Manager and reports
        capacity, free space, and accessibility status per domain.

        Datastores shared across clusters are deduplicated by MoRef ID (falling back to Name if ID is
        unavailable). Conflicting duplicate records or duplicate names without IDs report Fail.
        The 'Storage Type' column normalizes underlying datastore types (e.g., VMFS, NFS, VSAN).

        Evaluates status per datastore:
        - Warning: Inaccessible datastores or datastores exceeding utilization thresholds:
            - vSAN datastores: Warns below the configured free-space minimum (default 20%).
            - Non-vSAN datastores: Warns below the configured free-space minimum (default 10%).
        - Pass: Datastores with verifiable capacity that are accessible and within thresholds.
        - Fail: Incomplete identity/accessibility, or invalid capacity/free-space evidence.
        - Error: Inventory lookup fails or returns no datastores, leaving capacity unverified.

        Datastores actively in maintenance mode (MaintenanceMode = 'inMaintenance') are exempt from
        utilization and accessibility warnings.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER DatastoreFreeThresholdPercent
        Minimum free percentage for non-vSAN datastores (default 10).

        .PARAMETER VsanDatastoreFreeThresholdPercent
        Minimum free percentage for vSAN datastores (default 20).

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
        .EXAMPLE
        Test-VcfVcenterCheckDatastoreSpace -Context $context
        .NOTES
        Inventory collection is read-only and scoped to each owning vCenter connection.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20
    )

    $results = @(Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_check_datastore_space' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        $coverage = @{}
        $datastores = @(Get-VcfUpgradePrecheckDatastoreCapacityInventory -Server $VCenterFqdn -Coverage $coverage)

        if ($datastores.Count -eq 0 -and -not $coverage.PageError) {
            return [PSCustomObject]@{
                Status = 'Warning'; Rows = @()
                Detail = "Datastore capacity could not be verified: vCenter '$VCenterFqdn' returned no visible datastores. Verify the scan account's datastore inventory permissions and vCenter session, then rerun this check. No free-space or accessibility verdict was established."
                Remediation = 'Verify the scan account can list datastores in the owning vCenter, then rerun the check.'
            }
        }

        $groups = @($datastores | Group-Object -CaseSensitive -Property { if ($_.Id) { $_.Id } else { $_.Name } })
        $rows = @($groups | ForEach-Object {
            $first = $_.Group[0]
            $conflict = $_.Count -gt 1 -and [String]::IsNullOrWhiteSpace([String]$first.Id)
            foreach ($entry in $_.Group) {
                if ($entry.Name -cne $first.Name -or $entry.Type -cne $first.Type -or
                    -not [Object]::Equals($entry.CapacityGB, $first.CapacityGB) -or
                    -not [Object]::Equals($entry.FreeSpaceGB, $first.FreeSpaceGB) -or
                    ($entry.MissingPaths -join ',') -cne ($first.MissingPaths -join ',') -or
                    -not [Object]::Equals($entry.ExtensionData.Summary.Accessible, $first.ExtensionData.Summary.Accessible) -or
                    -not [Object]::Equals($entry.ExtensionData.Summary.MaintenanceMode, $first.ExtensionData.Summary.MaintenanceMode)) { $conflict = $true }
            }
            $row = ConvertTo-VcfUpgradePrecheckDatastoreCapacityRow -Datastore $first -NonVsanThreshold $DatastoreFreeThresholdPercent -VsanThreshold $VsanDatastoreFreeThresholdPercent
            if ($conflict) {
                $row.Status = 'Fail'
                $row.Detail = 'Duplicate datastore records disagree, or share a name without a stable ID. Refresh inventory and verify datastore identity and capacity evidence.'
            }
            $row
        } | Sort-Object -Property Datastore)
        $attention = @($rows | Where-Object Status -ne 'Pass')
        if ($coverage.PageError) {
            $detail = "Datastore inventory was incomplete after a page request failed. $($coverage.PageError) Findings for the $($rows.Count) collected datastore(s) are shown."
            return [PSCustomObject]@{ Status = 'Error'; Detail = $detail; Rows = $rows }
        }
        if ($attention.Count -gt 0) {
            $status = 'Warning'
            if (@($attention | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
            $details = @($attention | ForEach-Object { "$($_.Datastore) ($($_.Detail))" })
            return [PSCustomObject]@{ Status = $status; Detail = "Datastore(s) requiring attention: $($details -join '; ')."; Rows = @($rows | Select-Object -Property * -ExcludeProperty Detail) }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = $null; Rows = @($rows | Select-Object -Property * -ExcludeProperty Detail) }
    })
    foreach ($resultItem in $results) {
        if ($resultItem.Status -eq 'Error' -and @($resultItem.Rows).Count -eq 0) {
            $resultItem.Remediation = 'Verify the scan account can list datastores in the owning vCenter and that its vCenter session is valid. Review the collection error and rerun this check before assessing free space or datastore accessibility.'
        }
    }
    if ($DatastoreFreeThresholdPercent -ne 10 -or $VsanDatastoreFreeThresholdPercent -ne 20) {
        $note = "Custom datastore free-space thresholds applied: non-vSAN $DatastoreFreeThresholdPercent% (default 10%), vSAN $VsanDatastoreFreeThresholdPercent% (default 20%), set under Advanced Settings."
        foreach ($resultItem in $results) {
            if ($resultItem.Status -in @('Skipped', 'Error')) { continue }
            $resultItem.Detail = if ([String]::IsNullOrWhiteSpace($resultItem.Detail)) { $note } else { "$($resultItem.Detail) $note" }
        }
    }
    return $results
}
