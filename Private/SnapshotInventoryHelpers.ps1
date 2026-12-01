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
#region SnapshotInventoryHelpers

function ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty {
    <#
        .SYNOPSIS
        Projects one VM property record into plain appliance identity evidence.
        .DESCRIPTION
        Rejects incomplete property reads and retains only names, addresses, and stable identity.
        .PARAMETER IncludeRuntimeHost
        Projects only the VM name, guest hostname, and runtime host reference for cluster placement.
        .PARAMETER Record
        PropertyCollector ObjectContent for one VM.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty -Record $record
        .NOTES
        No live SDK objects are retained in the returned identity projection.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$IncludeRuntimeHost,
        [Parameter(Mandatory = $true)] [PSObject]$Record
    )

    if (@($Record.MissingSet).Count -gt 0 -and $null -ne $Record.MissingSet) {
        throw [System.InvalidOperationException]::new('VM identity properties could not be read completely for snapshot coverage.')
    }
    if ($Record.Obj.Type -cne 'VirtualMachine' -or [String]::IsNullOrWhiteSpace([String]$Record.Obj.Value)) {
        throw [System.InvalidOperationException]::new('VM identity is missing from the snapshot inventory page.')
    }
    $properties = @{}
    foreach ($property in $Record.PropSet) { $properties[$property.Name] = $property.Val }
    if ([String]::IsNullOrWhiteSpace([String]$properties['name'])) {
        throw [System.InvalidOperationException]::new('VM name could not be read for snapshot coverage.')
    }
    if ($IncludeRuntimeHost) {
        return [PSCustomObject]@{
            Name = [String]$properties['name']
            Guest = [PSCustomObject]@{ HostName = [String]$properties['guest.hostName'] }
            Runtime = [PSCustomObject]@{ Host = [PSCustomObject]@{ Value = [String]$properties['runtime.host'].Value } }
        }
    }
    $networks = @(foreach ($network in $properties['guest.net']) {
        [PSCustomObject]@{ IpAddress = @($network.IpAddress | ForEach-Object { [String]$_ }) }
    })
    return [PSCustomObject]@{
        Id = "VirtualMachine-$($Record.Obj.Value)"
        Name = [String]$properties['name']
        ExtensionData = [PSCustomObject]@{
            Guest = [PSCustomObject]@{ HostName = [String]$properties['guest.hostName']; IpAddress = [String]$properties['guest.ipAddress']; Net = $networks }
            Summary = [PSCustomObject]@{ Guest = [PSCustomObject]@{
                HostName = [String]$properties['summary.guest.hostName']; IpAddress = [String]$properties['summary.guest.ipAddress']
            } }
        }
    }
}
function Close-VcfUpgradePrecheckSnapshotInventory {
    <#
        .SYNOPSIS
        Releases a snapshot inventory cursor, private collector, and container view.
        .DESCRIPTION
        Attempts every cleanup even if an earlier cleanup fails. Logs cleanup failures.
        .PARAMETER Collector
        Private PropertyCollector view, when created.
        .PARAMETER Container
        ContainerView, when created.
        .PARAMETER Token
        Outstanding retrieval token, if collection stopped before the last page.
        .EXAMPLE
        Close-VcfUpgradePrecheckSnapshotInventory -Collector $collector -Container $container -Token $token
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
            catch { Write-LogMessage -Type WARNING -Message "Could not cancel snapshot inventory retrieval: $($_.Exception.Message)" }
        }
        try { $Collector.DestroyPropertyCollector() }
        catch { Write-LogMessage -Type WARNING -Message "Could not release snapshot inventory collector: $($_.Exception.Message)" }
    }
    if ($null -ne $Container) {
        try { $Container.DestroyView() }
        catch { Write-LogMessage -Type WARNING -Message "Could not release snapshot inventory view: $($_.Exception.Message)" }
    }
}
function Get-VcfUpgradePrecheckSnapshotVmInventory {
    <#
        .SYNOPSIS
        Streams minimal VM identity records in bounded PropertyCollector pages.
        .DESCRIPTION
        Reads only the fields needed by the caller. Uses one private collector and container
        view per vCenter and releases both on success, failure, or downstream cancellation.
        Includes direct guest IP evidence; placement readers omit summary fields.
        .PARAMETER IncludeGuestIpAddress
        Uses placement identity properties, including guest.ipAddress, without substituting summary data.
        .PARAMETER IncludeRuntimeHost
        Uses the name, direct guest hostname, and runtime host reference for cluster placement.
        .PARAMETER PageSize
        Maximum VM records requested per response. Requests are sequential.
        .PARAMETER Server
        Owning connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server 'vc.example.com' -PageSize 100
        .NOTES
        Page size bounds object count, not response bytes or vCenter request latency.
    #>

    [CmdletBinding(DefaultParameterSetName = 'Snapshot')]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(ParameterSetName = 'Snapshot')] [Switch]$IncludeGuestIpAddress,
        [Parameter(ParameterSetName = 'ClusterPlacement', Mandatory = $true)] [Switch]$IncludeRuntimeHost,
        [Parameter()] [ValidateRange(1, 1000)] [Int]$PageSize = 100,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $collector = $null
    $container = $null
    $token = ''
    try {
        $service = Get-View -Id ServiceInstance -Server $Server -Property Content.PropertyCollector, Content.ViewManager, Content.RootFolder -ErrorAction Stop
        $sharedCollector = Get-View -Id $service.Content.PropertyCollector -Server $Server -ErrorAction Stop
        $collector = Get-View -Id ($sharedCollector.CreatePropertyCollector()) -Server $Server -ErrorAction Stop
        $manager = Get-View -Id $service.Content.ViewManager -Server $Server -ErrorAction Stop
        $container = Get-View -Id ($manager.CreateContainerView($service.Content.RootFolder, @('VirtualMachine'), $true)) -Server $Server -Property Container -ErrorAction Stop
        $traversal = [VMware.Vim.TraversalSpec]::new()
        $traversal.Type = 'ContainerView'
        $traversal.Path = 'view'
        $traversal.Skip = $false
        $object = [VMware.Vim.ObjectSpec]::new()
        $object.Obj = $container.MoRef
        $object.Skip = $true
        $object.SelectSet = @($traversal)
        $property = [VMware.Vim.PropertySpec]::new()
        $property.Type = 'VirtualMachine'
        $property.All = $false
        $property.PathSet = @('name', 'guest.hostName', 'guest.ipAddress', 'guest.net', 'summary.guest.hostName', 'summary.guest.ipAddress')
        if ($IncludeGuestIpAddress) { $property.PathSet = @('name', 'guest.hostName', 'guest.ipAddress', 'guest.net') }
        if ($IncludeRuntimeHost) { $property.PathSet = @('name', 'guest.hostName', 'runtime.host') }
        $filter = [VMware.Vim.PropertyFilterSpec]::new()
        $filter.ObjectSet = @($object)
        $filter.PropSet = @($property)
        $options = [VMware.Vim.RetrieveOptions]::new()
        $options.MaxObjects = $PageSize
        $page = $collector.RetrievePropertiesEx(@($filter), $options)
        while ($true) {
            if ($null -eq $page) { throw [System.InvalidOperationException]::new('Snapshot VM inventory returned no retrieval result.') }
            $token = [String]$page.Token
            foreach ($record in $page.Objects) {
                ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty -Record $record -IncludeRuntimeHost:$IncludeRuntimeHost.IsPresent
            }
            $page = $null
            if ([String]::IsNullOrEmpty($token)) { break }
            $page = $collector.ContinueRetrievePropertiesEx($token)
        }
    } finally {
        Close-VcfUpgradePrecheckSnapshotInventory -Collector $collector -Container $container -Token $token
    }
}
function Get-VcfUpgradePrecheckSnapshotManagementInventory {
    <#
        .SYNOPSIS
        Retains appliance identities while streaming the vCenter VM inventory.
        .DESCRIPTION
        Keeps only stable VM IDs for ownership verification and matched appliance identity records.
        Workload VM records are discarded after matching.
        .PARAMETER Context
        Owning run context.
        .PARAMETER IdentityState
        Shared VCF 9 appliance identity state.
        .PARAMETER Lookup
        Legacy appliance identity lookups.
        .PARAMETER Server
        Owning connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotManagementInventory -Context $context -Server $server -Lookup $lookup
        .NOTES
        Memory scales with one inventory page, stable ID strings, and matched appliances.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowNull()] [PSObject]$IdentityState,
        [Parameter()] [AllowNull()] [PSObject]$Lookup,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $knownVmIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $managementVms = [System.Collections.Generic.List[Object]]::new()
    $types = @{}
    $ariaTypes = @{}
    $isVcf9 = $Context.Mode -eq 'VCF9'
    if (-not $isVcf9) { $ariaTypes = Get-VcfUpgradePrecheckAriaVmTypesForVCenter -Context $Context -VCenterFqdn $Server }
    Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server | ForEach-Object {
        $vm = $_
        if (-not [String]::IsNullOrWhiteSpace([String]$vm.Id) -and -not $knownVmIds.Add([String]$vm.Id)) {
            throw [System.InvalidOperationException]::new('Snapshot VM inventory contains duplicate stable identities.')
        }
        $type = $null
        if ($isVcf9) {
            $vmTypes = Get-VcfUpgradePrecheckSnapshotVmType -State $IdentityState -VM @($vm) -Server $Server
            $type = $vmTypes[$vm.Id]
        } elseif ($ariaTypes.ContainsKey($vm.Name)) {
            $type = $ariaTypes[$vm.Name]
        } elseif ($vm.ExtensionData.Summary.Guest.IpAddress -and $Lookup.IpTypes.ContainsKey($vm.ExtensionData.Summary.Guest.IpAddress)) {
            $type = $Lookup.IpTypes[$vm.ExtensionData.Summary.Guest.IpAddress]
        } elseif ($Lookup.HostnameTypes.ContainsKey($vm.Name)) {
            $type = $Lookup.HostnameTypes[$vm.Name]
        }
        if ($type) {
            $managementVms.Add($vm)
            if ($isVcf9) { $types[$vm.Id] = $type } else { $types[$vm.Name] = $type }
        }
    }
    if ($isVcf9) {
        if ($null -eq $IdentityState.ScannedVcenters) {
            $IdentityState | Add-Member -NotePropertyName ScannedVcenters -NotePropertyValue ([Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase))
        }
        $null = $IdentityState.ScannedVcenters.Add($Server.TrimEnd('.'))
    }
    return [PSCustomObject]@{ VM = $managementVms.ToArray(); Types = $types; KnownVmIds = $knownVmIds }
}
#endregion
