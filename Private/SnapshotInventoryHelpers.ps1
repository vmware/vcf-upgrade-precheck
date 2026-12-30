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

function Get-VcfUpgradePrecheckInventoryPropertyEvidence {
    <#
        .SYNOPSIS
        Reads the values and explicit property faults in one inventory record.
        .DESCRIPTION
        Removes faulted values while preserving the property path for the caller's verdict.
        .PARAMETER Record
        PropertyCollector ObjectContent.
        .EXAMPLE
        Get-VcfUpgradePrecheckInventoryPropertyEvidence -Record $record
        .NOTES
        A successful property page can contain partial records.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Record
    )

    $properties = @{}
    foreach ($property in $Record.PropSet) { $properties[$property.Name] = $property.Val }
    $missingPaths = @(foreach ($fault in $Record.MissingSet) {
        $path = if ($fault -is [String]) { $fault } else { [String]$fault.Path }
        if ([String]::IsNullOrWhiteSpace($path)) {
            throw [System.InvalidOperationException]::new('Inventory returned a property fault without a property path.')
        }
        $properties.Remove($path)
        $path
    })
    return [PSCustomObject]@{ Properties = $properties; MissingPaths = $missingPaths }
}
function ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty {
    <#
        .SYNOPSIS
        Projects per-VM hardware, adapter, or VMware Tools evidence.
        .DESCRIPTION
        Retains partial records and excludes confirmed templates.
        .PARAMETER Evidence
        Requested property values and fault paths.
        .PARAMETER Id
        Stable VM inventory ID.
        .PARAMETER Mode
        Assessment that requested this inventory.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id 'vm-1' -Mode Hardware
        .NOTES
        If the template flag is unverified, the caller reports incomplete VM scope.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Id,
        [Parameter(Mandatory = $true)] [ValidateSet('Adapters', 'Hardware', 'Tools')] [String]$Mode
    )

    $properties = $Evidence.Properties
    $template = $properties['config.template']
    if ($template -is [Bool] -and $template) { return }
    $missingPaths = @($Evidence.MissingPaths)
    if ($template -isnot [Bool] -and 'config.template' -notin $missingPaths) { $missingPaths += 'config.template' }
    $name = [String]$properties['name']
    if ([String]::IsNullOrWhiteSpace($name)) {
        if ('name' -notin $missingPaths) { $missingPaths += 'name' }
        $name = $Id
    }
    $result = [Ordered]@{ Id = $Id; Name = $name }
    if ($Mode -eq 'Adapters') {
        $result.HostId = [String]$properties['runtime.host'].Value
        $result.Devices = $properties['config.hardware.device']
        if ($null -eq $result.Devices -and 'config.hardware.device' -notin $missingPaths) { $missingPaths += 'config.hardware.device' }
    } else {
        $result.HostId = [String]$properties['runtime.host'].Value
        $result.PowerState = [String]$properties['runtime.powerState']
        if ($Mode -eq 'Hardware') {
            $result.HardwareVersion = [String]$properties['config.version']
            $managedBy = $properties['config.managedBy']
            $result.IsVcls = ($managedBy.ExtensionKey -eq 'VirtualCenter' -and $managedBy.Type -eq 'vcls-entity') -or
                ($managedBy.ExtensionKey -eq 'com.vmware.vim.eam' -and $managedBy.Type -eq 'cluster-agent')
        } else {
            $result.PoolId = [String]$properties['resourcePool'].Value
            $result.ToolsVersion = [String]$properties['guest.toolsVersion']
            $result.ToolsVersionStatus = [String]$properties['guest.toolsVersionStatus2']
            $result.ToolsRunningStatus = [String]$properties['guest.toolsRunningStatus']
        }
    }
    $result.MissingPaths = $missingPaths
    return [PSCustomObject]$result
}
function ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty {
    <#
        .SYNOPSIS
        Projects one VM property record into plain appliance identity evidence.
        .DESCRIPTION
        Retains partial records with explicit fault paths and requires a stable identity.
        .PARAMETER ForAppliancePlacement
        Projects the guest hostname, template status, and VM reference for targeted placement reads.
        .PARAMETER ForDatastoreTransfer
        Projects the VM name and file metadata for datastore transfer exposure.
        .PARAMETER ForNetworksStorage
        Projects direct guest addresses, the VM reference, and template status for disk lookup.
        .PARAMETER ForVmCompatibility
        Projects both VMware Tools and virtual hardware evidence from the same VM.
        .PARAMETER ForVmHardware
        Includes the VM hardware version, runtime placement, and vCLS identity, excluding templates.
        .PARAMETER ForVmNetworkAdapters
        Projects the VM name, ID, and virtual hardware for adapter assessment.
        .PARAMETER ForVmwareTools
        Projects the VM's placement, power state, and reported VMware Tools evidence.
        .PARAMETER ForWitnessDiscovery
        Projects the VM name, BIOS UUID, and witness OVF metadata.
        .PARAMETER IncludeRuntimeHost
        Projects only the VM name, guest hostname, and runtime host reference for cluster placement.
        .PARAMETER Record
        PropertyCollector ObjectContent for one VM.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty -Record $record
        .NOTES
        Networks storage retains only the managed object reference for targeted hardware reads.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$ForAppliancePlacement,
        [Parameter()] [Switch]$ForDatastoreTransfer,
        [Parameter()] [Switch]$ForNetworksStorage,
        [Parameter()] [Switch]$ForVmCompatibility,
        [Parameter()] [Switch]$ForVmHardware,
        [Parameter()] [Switch]$ForVmNetworkAdapters,
        [Parameter()] [Switch]$ForVmwareTools,
        [Parameter()] [Switch]$ForWitnessDiscovery,
        [Parameter()] [Switch]$IncludeRuntimeHost,
        [Parameter(Mandatory = $true)] [PSObject]$Record
    )

    $id = [String]$Record.Obj.Value
    if ($Record.Obj.Type -cne 'VirtualMachine' -or [String]::IsNullOrWhiteSpace($id)) {
        throw [System.InvalidOperationException]::new('VM identity is missing from the snapshot inventory page.')
    }
    $evidence = Get-VcfUpgradePrecheckInventoryPropertyEvidence -Record $Record
    if ($ForWitnessDiscovery) {
        return [PSCustomObject]@{
            Id = $id; Name = [String]$evidence.Properties['name']; BiosUuid = [String]$evidence.Properties['config.uuid']
            OvfProperties = $evidence.Properties['config.vAppConfig.property']
            OvfProducts = $evidence.Properties['config.vAppConfig.product']
            MissingPaths = $evidence.MissingPaths
        }
    }
    if ($ForDatastoreTransfer) {
        return [PSCustomObject]@{
            Name = [String]$evidence.Properties['name']
            Files = $evidence.Properties['layoutEx.file']
            MissingPaths = $evidence.MissingPaths
        }
    }
    if ($ForVmCompatibility) {
        if ($evidence.Properties['config.template'] -is [Bool] -and $evidence.Properties['config.template']) { return }
        if ($evidence.MissingPaths.Count -eq 0) {
            return [PSCustomObject]@{
                Hardware = ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id $id -Mode Hardware
                Tools = ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id $id -Mode Tools
            }
        }
        $hardwareEvidence = [PSCustomObject]@{
            Properties = $evidence.Properties
            MissingPaths = @($evidence.MissingPaths | Where-Object {
                $_ -notin 'resourcePool', 'guest.toolsVersion', 'guest.toolsVersionStatus2', 'guest.toolsRunningStatus'
            })
        }
        $toolsEvidence = [PSCustomObject]@{
            Properties = $evidence.Properties
            MissingPaths = @($evidence.MissingPaths | Where-Object { $_ -notin 'config.version', 'config.managedBy' })
        }
        return [PSCustomObject]@{
            Hardware = ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $hardwareEvidence -Id $id -Mode Hardware
            Tools = ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $toolsEvidence -Id $id -Mode Tools
        }
    }
    if ($ForVmHardware) { return ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id $id -Mode Hardware }
    if ($ForVmNetworkAdapters) { return ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id $id -Mode Adapters }
    if ($ForVmwareTools) { return ConvertFrom-VcfUpgradePrecheckVmAssessmentProperty -Evidence $evidence -Id $id -Mode Tools }

    $properties = $evidence.Properties
    $missingPaths = @($evidence.MissingPaths)
    $template = $null
    if ($ForAppliancePlacement -or $ForNetworksStorage) {
        if ($properties['config.template'] -is [Bool]) {
            $template = $properties['config.template']
        } elseif ('config.template' -notin $missingPaths) {
            $missingPaths += 'config.template'
        }
    } elseif ([String]::IsNullOrWhiteSpace([String]$properties['name']) -and 'name' -notin $missingPaths) {
        $missingPaths += 'name'
    }
    if ($ForAppliancePlacement) {
        return [PSCustomObject]@{
            MoRef = $Record.Obj
            Guest = [PSCustomObject]@{ HostName = [String]$properties['guest.hostName'] }
            Config = [PSCustomObject]@{ Template = $template }
            MissingPaths = $missingPaths
        }
    }
    if ($IncludeRuntimeHost) {
        return [PSCustomObject]@{
            Name = [String]$properties['name']
            Guest = [PSCustomObject]@{ HostName = [String]$properties['guest.hostName'] }
            Runtime = [PSCustomObject]@{ Host = [PSCustomObject]@{ Value = [String]$properties['runtime.host'].Value } }
            MissingPaths = $missingPaths
        }
    }
    $networks = @(foreach ($network in $properties['guest.net']) {
        [PSCustomObject]@{ IpAddress = @($network.IpAddress | ForEach-Object { [String]$_ }) }
    })
    $guest = [PSCustomObject]@{ HostName = [String]$properties['guest.hostName']; IpAddress = [String]$properties['guest.ipAddress']; Net = $networks }
    if ($ForNetworksStorage) {
        return [PSCustomObject]@{
            MoRef = $Record.Obj
            Guest = $guest
            Config = [PSCustomObject]@{ Template = $template }
            MissingPaths = $missingPaths
        }
    }
    return [PSCustomObject]@{
        Id = "VirtualMachine-$($Record.Obj.Value)"
        Name = [String]$properties['name']
        MissingPaths = $missingPaths
        ExtensionData = [PSCustomObject]@{
            Guest = $guest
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
function Test-VcfUpgradePrecheckEmptyInventoryView {
    <#
        .SYNOPSIS
        Confirms that an inventory container view has no visible objects.
        .DESCRIPTION
        Reads the view directly through the private collector after an absent initial retrieval result.
        .PARAMETER Collector
        Private property collector from the same vCenter session as the inventory view.
        .PARAMETER Container
        Inventory container view created for the current retrieval.
        .OUTPUTS
        [Bool] Whether the returned view confirms an empty inventory.
        .EXAMPLE
        Test-VcfUpgradePrecheckEmptyInventoryView -Collector $collector -Container $container
        .NOTES
        PowerCLI Get-View can throw while materializing an empty membership list. The container
        property confirms that the view was read even when vCenter omits the optional view property.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$Collector,
        [Parameter(Mandatory = $true)] [PSObject]$Container
    )

    $reference = $Container.MoRef
    $object = [VMware.Vim.ObjectSpec]::new()
    $object.Obj = $reference
    $object.Skip = $false
    $property = [VMware.Vim.PropertySpec]::new()
    $property.Type = $reference.Type
    $property.All = $false
    $property.PathSet = @('container', 'view')
    $filter = [VMware.Vim.PropertyFilterSpec]::new()
    $filter.ObjectSet = @($object)
    $filter.PropSet = @($property)
    $options = [VMware.Vim.RetrieveOptions]::new()
    $options.MaxObjects = 1

    $page = $Collector.RetrievePropertiesEx(@($filter), $options)
    if ($null -eq $page -or $page.Token -or $page.Objects.Count -ne 1) { return $false }
    $record = $page.Objects[0]
    if ($record.Obj.Type -cne $reference.Type -or $record.Obj.Value -cne $reference.Value -or $record.MissingSet.Count -gt 0) {
        return $false
    }
    $evidence = Get-VcfUpgradePrecheckInventoryPropertyEvidence -Record $record
    $root = $evidence.Properties['container']
    if ($root -isnot [VMware.Vim.ManagedObjectReference] -or [String]::IsNullOrWhiteSpace($root.Value)) { return $false }
    $members = $evidence.Properties['view']
    return ($null -eq $members -or ($members -is [Collections.IList] -and $members.Count -eq 0))
}
function Get-VcfUpgradePrecheckNextInventoryPage {
    <#
        .SYNOPSIS
        Requests the next page of an inventory stream.
        .DESCRIPTION
        Records a continuation failure for callers that can report partial results.
        .PARAMETER Collector
        Private vCenter property collector.
        .PARAMETER Coverage
        Receives PageError on failure. Omit it to propagate the error.
        .PARAMETER Token
        Continuation token from the last successful page.
        .EXAMPLE
        Get-VcfUpgradePrecheckNextInventoryPage -Collector $collector -Coverage $coverage -Token $token
        .NOTES
        The caller releases the cursor and collector after an unsuccessful continuation.
    #>

    [CmdletBinding()]
    [OutputType([Object])]
    Param (
        [Parameter(Mandatory = $true)] [Object]$Collector,
        [Parameter()] [AllowNull()] [Hashtable]$Coverage,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Token
    )

    try {
        $page = $Collector.ContinueRetrievePropertiesEx($Token)
        if ($null -eq $page) { throw [System.InvalidOperationException]::new('Inventory returned no retrieval result for a continuation page.') }
        return $page
    } catch {
        if ($null -eq $Coverage) { throw }
        $Coverage.PageError = $_.Exception.Message
        return $null
    }
}
function Test-VcfUpgradePrecheckInventoryPage {
    <#
        .SYNOPSIS
        Validates an inventory page before its records are published.
        .PARAMETER Coverage
        Optional state receiving a page error.
        .PARAMETER Page
        PropertyCollector retrieval result.
        .PARAMETER PageSize
        Maximum objects requested per page.
        .PARAMETER SeenIdentity
        Optional set of VM identities already encountered.
        .PARAMETER SeenToken
        Continuation tokens previously returned by this retrieval.
        .OUTPUTS
        [Bool] Whether the page is valid.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$Coverage,
        [Parameter(Mandatory)] [PSObject]$Page,
        [Parameter(Mandatory)] [Int]$PageSize,
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [Collections.Generic.HashSet[String]]$SeenIdentity,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Collections.Generic.HashSet[String]]$SeenToken
    )

    $message = ''
    if ($null -ne $Page.Token -and $Page.Token -isnot [String]) {
        $message = 'Inventory returned a malformed continuation token.'
    } elseif ($Page.Token -and -not $SeenToken.Add($Page.Token)) {
        $message = 'Inventory returned a repeated continuation token.'
    } elseif ($Page.Objects -isnot [Collections.IList] -or $Page.Objects -contains $null) {
        $message = 'Inventory returned a missing or malformed Objects collection.'
    } elseif ($Page.Objects.Count -gt $PageSize) {
        $message = 'Inventory exceeded the requested page size.'
    } elseif ($null -ne $SeenIdentity) {
        foreach ($record in $Page.Objects) {
            $id = $record.Obj.Value
            if ($record.Obj.Type -cne 'VirtualMachine' -or [String]::IsNullOrWhiteSpace($id) -or -not $SeenIdentity.Add($id)) {
                $message = 'Inventory returned a missing or repeated VM identity.'
                break
            }
        }
    }
    if (-not $message) { return $true }
    if ($null -eq $Coverage) { throw [IO.InvalidDataException]::new($message) }
    $Coverage.PageError = $message
    return $false
}
function Get-VcfUpgradePrecheckSnapshotVmInventory {
    <#
        .SYNOPSIS
        Streams minimal VM identity records in bounded PropertyCollector pages.
        .DESCRIPTION
        Reads only the fields needed by the caller. Uses one private collector and container
        view per vCenter and releases both on success, failure, or downstream cancellation.
        Includes direct guest IP evidence; placement readers omit summary fields.
        .PARAMETER ForAppliancePlacement
        Reads guest hostname and template status for appliance identity matching.
        .PARAMETER ForDatastoreTransfer
        Reads VM names and file metadata without downloading file contents.
        .PARAMETER ForNetworksStorage
        Reads direct guest addresses and template status for targeted virtual disk reads.
        .PARAMETER ForVmCompatibility
        Projects both VMware Tools and virtual hardware evidence from the same VM.
        .PARAMETER ForVmHardware
        Includes the VM hardware version, runtime placement, and vCLS identity, excluding templates.
        .PARAMETER ForVmNetworkAdapters
        Reads virtual hardware for all VMs and excludes templates.
        .PARAMETER ForVmwareTools
        Reads only fields needed for VMware Tools assessment and excludes templates.
        .PARAMETER ForWitnessDiscovery
        Reads VM names, BIOS UUIDs, and OVF properties and products for vSAN witness discovery.
        .PARAMETER IncludeGuestIpAddress
        Uses placement identity properties, including guest.ipAddress, without substituting summary data.
        .PARAMETER IncludeRuntimeHost
        Uses the name, direct guest hostname, and runtime host reference for cluster placement.
        .PARAMETER Coverage
        Receives PageError if a continuation fails or returns malformed evidence.
        .PARAMETER PageSize
        Maximum VM records requested per response. Requests are sequential.
        .PARAMETER Server
        Owning vCenter connection or connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server 'vc.example.com' -PageSize 100
        .NOTES
        Page size bounds object count, not response bytes or vCenter request latency.
        An absent initial result is accepted only after the container view confirms there are no visible VMs.
    #>

    [CmdletBinding(DefaultParameterSetName = 'Snapshot')]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$Coverage,
        [Parameter(ParameterSetName = 'AppliancePlacement', Mandatory = $true)] [Switch]$ForAppliancePlacement,
        [Parameter(ParameterSetName = 'DatastoreTransfer', Mandatory = $true)] [Switch]$ForDatastoreTransfer,
        [Parameter(ParameterSetName = 'NetworksStorage', Mandatory = $true)] [Switch]$ForNetworksStorage,
        [Parameter(ParameterSetName = 'VmCompatibility', Mandatory = $true)] [Switch]$ForVmCompatibility,
        [Parameter(ParameterSetName = 'VmHardware', Mandatory = $true)] [Switch]$ForVmHardware,
        [Parameter(ParameterSetName = 'VmNetworkAdapters', Mandatory = $true)] [Switch]$ForVmNetworkAdapters,
        [Parameter(ParameterSetName = 'VmwareTools', Mandatory = $true)] [Switch]$ForVmwareTools,
        [Parameter(ParameterSetName = 'WitnessDiscovery', Mandatory = $true)] [Switch]$ForWitnessDiscovery,
        [Parameter(ParameterSetName = 'Snapshot')] [Switch]$IncludeGuestIpAddress,
        [Parameter(ParameterSetName = 'ClusterPlacement', Mandatory = $true)] [Switch]$IncludeRuntimeHost,
        [Parameter()] [ValidateRange(1, 1000)] [Int]$PageSize = 100,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object]$Server
    )

    $collector = $null
    $container = $null
    $token = ''
    $pageCoverage = $null
    $seenToken = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $seenIdentity = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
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
        if ($ForNetworksStorage) { $property.PathSet = @('guest.hostName', 'guest.ipAddress', 'guest.net', 'config.template') }
        if ($ForDatastoreTransfer) { $property.PathSet = @('name', 'layoutEx.file') }
        if ($ForAppliancePlacement) { $property.PathSet = @('guest.hostName', 'config.template') }
        if ($ForWitnessDiscovery) { $property.PathSet = @('name', 'config.uuid', 'config.vAppConfig.property', 'config.vAppConfig.product') }
        if ($ForVmHardware) { $property.PathSet = @('name', 'config.template', 'config.version', 'config.managedBy', 'runtime.host', 'runtime.powerState') }
        if ($ForVmNetworkAdapters) { $property.PathSet = @('name', 'config.template', 'config.hardware.device', 'runtime.host') }
        if ($ForVmwareTools -or $ForVmCompatibility) {
            $property.PathSet = @('name', 'config.template', 'runtime.host', 'resourcePool', 'runtime.powerState',
                'guest.toolsVersion', 'guest.toolsVersionStatus2', 'guest.toolsRunningStatus')
        }
        if ($ForVmCompatibility) { $property.PathSet += 'config.version', 'config.managedBy' }
        $filter = [VMware.Vim.PropertyFilterSpec]::new()
        $filter.ObjectSet = @($object)
        $filter.PropSet = @($property)
        $options = [VMware.Vim.RetrieveOptions]::new()
        $options.MaxObjects = $PageSize
        $page = $collector.RetrievePropertiesEx(@($filter), $options)
        if ($null -eq $page -or ($null -eq $page.Objects -and [String]::IsNullOrEmpty($page.Token))) {
            if (-not (Test-VcfUpgradePrecheckEmptyInventoryView -Collector $collector -Container $container)) {
                throw [System.InvalidOperationException]::new('Snapshot VM inventory returned no retrieval result, and the VM view did not confirm an empty inventory.')
            }
            return
        }
        while ($null -ne $page) {
            if ($page.Token -is [String] -and $page.Token) { $token = $page.Token }
            if (-not (Test-VcfUpgradePrecheckInventoryPage -Page $page -PageSize $PageSize -Coverage $pageCoverage -SeenToken $seenToken -SeenIdentity $seenIdentity)) { break }
            $token = [String]$page.Token
            foreach ($record in $page.Objects) {
                ConvertFrom-VcfUpgradePrecheckSnapshotVmProperty -Record $record -ForAppliancePlacement:$ForAppliancePlacement.IsPresent -ForDatastoreTransfer:$ForDatastoreTransfer.IsPresent -ForNetworksStorage:$ForNetworksStorage.IsPresent -ForVmCompatibility:$ForVmCompatibility.IsPresent -ForVmHardware:$ForVmHardware.IsPresent -ForVmNetworkAdapters:$ForVmNetworkAdapters.IsPresent -ForVmwareTools:$ForVmwareTools.IsPresent -ForWitnessDiscovery:$ForWitnessDiscovery.IsPresent -IncludeRuntimeHost:$IncludeRuntimeHost.IsPresent
            }
            $page = $null
            if ([String]::IsNullOrEmpty($token)) { break }
            $pageCoverage = $Coverage
            $page = Get-VcfUpgradePrecheckNextInventoryPage -Collector $collector -Coverage $Coverage -Token $token
        }
    } finally {
        Close-VcfUpgradePrecheckSnapshotInventory -Collector $collector -Container $container -Token $token
    }
}
function Get-VcfUpgradePrecheckVmClusterPlacement {
    <#
        .SYNOPSIS
        Indexes VM report placement from vCenter cluster inventory.
        .DESCRIPTION
        Leaves conflicting cluster IDs and host ownership unverified.
        .PARAMETER Server
        Connected vCenter.
        .OUTPUTS
        [PSCustomObject] Cluster and host placement indexes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory)] [PSObject]$Server)

    $clusterById = @{}
    $clusterIdByHost = @{}
    $clusters = Get-View -ViewType ([VMware.Vim.ClusterComputeResource]) -Server $Server -Property Name, Host -ErrorAction Stop
    foreach ($group in ($clusters | Group-Object -Property Name)) {
        $distinctIds = @($group.Group.MoRef.Value | Sort-Object -Unique)
        foreach ($cluster in $group.Group) {
            $clusterId = [String]$cluster.MoRef.Value
            if (-not $clusterId) { continue }
            $label = if ($distinctIds.Count -gt 1) { "$($cluster.Name) ($clusterId)" } else { $cluster.Name }
            if (-not $clusterById.ContainsKey($clusterId)) { $clusterById[$clusterId] = $label }
            elseif ($clusterById[$clusterId] -cne $label) { $clusterById[$clusterId] = $null }
            foreach ($reference in $cluster.Host) {
                $hostId = [String]$reference.Value
                if (-not $hostId) { continue }
                if (-not $clusterIdByHost.ContainsKey($hostId)) { $clusterIdByHost[$hostId] = $clusterId }
                elseif ($clusterIdByHost[$hostId] -cne $clusterId) { $clusterIdByHost[$hostId] = $null }
            }
        }
    }
    $clusterByHost = @{}
    foreach ($hostId in $clusterIdByHost.Keys) {
        $clusterByHost[$hostId] = if ($clusterIdByHost[$hostId]) { $clusterById[$clusterIdByHost[$hostId]] }
    }
    return [PSCustomObject]@{ ById = $clusterById; ByHost = $clusterByHost; IdByHost = $clusterIdByHost }
}
function Get-VcfUpgradePrecheckVmCompatibilityInventory {

    <#
        .SYNOPSIS
        Streams VM evidence for the requested compatibility check.
        .DESCRIPTION
        When both checks are selected, the first streams a joint inventory and retains a bounded
        scalar projection in arrays for its companion. An incomplete or oversized inventory is read
        separately by the companion.
        .PARAMETER Context
        Current scan and selected check IDs.
        .PARAMETER Coverage
        Receives any failure that makes the inventory incomplete.
        .PARAMETER Mode
        Compatibility projection required by this check.
        .PARAMETER Server
        Owning vCenter connection or connected FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmCompatibilityInventory -Context $context -Coverage @{} -Mode Tools -Server $viServer
        .NOTES
        Retained records are released when consumed or on scope teardown.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$Coverage,
        [Parameter(Mandatory = $true)] [ValidateSet('Hardware', 'Tools')] [String]$Mode,
        [Parameter(Mandatory = $true)] [Object]$Server
    )

    $cache = $Context.VmCompatibilityInventory
    $selected = $Context.RunCheckIds
    $singleMode = @{ ForVmHardware = $true }
    if ($Mode -eq 'Tools') { $singleMode = @{ ForVmwareTools = $true } }
    if ($null -eq $cache -or 'vcenter_vm_hardware_compatibility' -notin $selected -or 'vcenter_vmware_tools_compatibility' -notin $selected) {
        return Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $Coverage @singleMode
    }
    $serverName = if ($Server -is [String]) { $Server } else { [String]$Server.Name }
    $sessions = @($Global:DefaultVIServers | Where-Object { $_.Name -ieq $serverName -and $_.IsConnected })
    if ($sessions.Count -ne 1 -or ($Server -isnot [String] -and -not [Object]::ReferenceEquals($sessions[0], $Server))) {
        return Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $Coverage @singleMode
    }
    $session = $sessions[0]
    $entry = $null
    if ($cache.TryRemove($serverName, [Ref]$entry) -and $entry.Mode -eq $Mode -and [Object]::ReferenceEquals($entry.Session, $session)) {
        if ($null -ne $entry.Rows) {
            for ($index = 0; $index -lt $entry.Rows.Count; $index++) {
                $values = $entry.Rows[$index]
                $entry.Rows[$index] = $null
                $projection = [Ordered]@{ Id = $values[0]; Name = $values[1]; HostId = $values[2]; PowerState = $values[3] }
                if ($Mode -eq 'Hardware') {
                    $projection.HardwareVersion = $values[4]
                    $projection.IsVcls = $values[5]
                } else {
                    $projection.PoolId = $values[4]
                    $projection.ToolsVersion = $values[5]
                    $projection.ToolsVersionStatus = $values[6]
                    $projection.ToolsRunningStatus = $values[7]
                }
                $projection.MissingPaths = $values[-1]
                [PSCustomObject]$projection
            }
            return
        }
        return Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $Coverage @singleMode
    }
    $maximumCachedVCenters = 4
    if ($cache.Count -ge $maximumCachedVCenters) {
        return Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $Coverage @singleMode
    }

    $companion = if ($Mode -eq 'Tools') { 'Hardware' } else { 'Tools' }
    $maximumCachedRows = 20000
    $pending = [Collections.Generic.List[Object[]]]::new()
    $retention = @{ Rows = $pending }
    try {
        Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $Coverage -ForVmCompatibility | ForEach-Object {
            if ($null -ne $retention.Rows) {
                if ($pending.Count -lt $maximumCachedRows) {
                    $row = $_.$companion
                    if ($companion -eq 'Hardware') {
                        $pending.Add(@($row.Id, $row.Name, $row.HostId, $row.PowerState, $row.HardwareVersion, $row.IsVcls, $row.MissingPaths))
                    } else {
                        $pending.Add(@($row.Id, $row.Name, $row.HostId, $row.PowerState, $row.PoolId,
                                $row.ToolsVersion, $row.ToolsVersionStatus, $row.ToolsRunningStatus, $row.MissingPaths))
                    }
                } else {
                    $pending.Clear()
                    $retention.Rows = $null
                }
            }
            $_.$Mode
        }
        if ($Coverage.PageError) { $retention.Rows = $null }
    } catch {
        $retention.Rows = $null
        throw
    } finally {
        $null = $cache.TryAdd($serverName, @{ Mode = $companion; Rows = $retention.Rows; Session = $session })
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
    $nameCandidates = [Ordered]@{}
    $ipCandidates = @{}
    $unverifiedNames = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $isVcf9 = $Context.Mode -eq 'VCF9'
    $coverage = @{ PartialRecords = 0; IncompleteNames = $false }
    $identityPaths = @('name', 'summary.guest.ipAddress')
    if ($isVcf9) { $identityPaths = @('guest.hostName', 'guest.ipAddress', 'guest.net', 'summary.guest.hostName', 'summary.guest.ipAddress') }
    if (-not $isVcf9) { $ariaTypes = Get-VcfUpgradePrecheckAriaVmTypesForVCenter -Context $Context -VCenterFqdn $Server }
    Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -Coverage $coverage | ForEach-Object {
        $vm = $_
        if ($vm.MissingPaths -and @($vm.MissingPaths | Where-Object { $_ -in $identityPaths }).Count) { $coverage.PartialRecords++ }
        if (-not [String]::IsNullOrWhiteSpace([String]$vm.Id) -and -not $knownVmIds.Add([String]$vm.Id)) {
            throw [System.InvalidOperationException]::new('Snapshot VM inventory contains duplicate stable identities.')
        }
        $type = $null
        if ($isVcf9) {
            if ([String]::IsNullOrWhiteSpace([String]$vm.Name)) { $vm.Name = $vm.Id }
            $vmTypes = Get-VcfUpgradePrecheckSnapshotVmType -State $IdentityState -VM @($vm) -Server $Server
            $type = $vmTypes[$vm.Id]
        } else {
            $name = [String]$vm.Name
            $ip = [String]$vm.ExtensionData.Summary.Guest.IpAddress
            if ('name' -in $vm.MissingPaths) { $coverage.IncompleteNames = $true }
            if ($ip -and $Lookup.IpTypes.ContainsKey($ip)) {
                if ($ipCandidates.ContainsKey($ip) -or -not $Lookup.IpTypes[$ip] -or -not $vm.Id) {
                    $ipCandidates[$ip] = $null
                } else {
                    $ipCandidates[$ip] = $vm
                }
            }
            $hasKnownIp = $ip -and $Lookup.IpTypes[$ip]
            if ($name -and ($ariaTypes.ContainsKey($name) -or $Lookup.HostnameTypes.ContainsKey($name))) {
                if (-not $nameCandidates.Contains($name)) {
                    $nameCandidates[$name] = [PSCustomObject]@{ VM = $vm; HasKnownIp = [Bool]$hasKnownIp }
                } else {
                    $first = $nameCandidates[$name]
                    if (-not $hasKnownIp -or ($first -and -not $first.HasKnownIp)) { $null = $unverifiedNames.Add($name) }
                    $nameCandidates[$name] = $null
                }
            }
        }
        if ($type) {
            $managementVms.Add($vm)
            $types[[String]$vm.Id] = $type
        }
    }
    $coverage.UnverifiedAddresses = @(foreach ($ip in $ipCandidates.Keys | Sort-Object) {
        $vm = $ipCandidates[$ip]
        if ($null -eq $vm) {
            $ip
            continue
        }
        if ([String]::IsNullOrWhiteSpace([String]$vm.Name)) { $vm.Name = $vm.Id }
        $types[[String]$vm.Id] = $Lookup.IpTypes[$ip]
        $managementVms.Add($vm)
    })
    foreach ($name in $nameCandidates.Keys) {
        $candidate = $nameCandidates[$name]
        if ($null -eq $candidate) { continue }
        $vm = $candidate.VM
        $hasIpMatch = $types.ContainsKey([String]$vm.Id)
        if ($coverage.IncompleteNames -or $coverage.PageError -or -not $vm.Id) {
            if (-not $hasIpMatch) { $null = $unverifiedNames.Add([String]$name) }
            continue
        }
        if ($ariaTypes.ContainsKey($name)) {
            if ($ariaTypes[$name]) { $types[[String]$vm.Id] = $ariaTypes[$name] }
            elseif (-not $hasIpMatch) { $null = $unverifiedNames.Add([String]$name); continue }
        } elseif (-not $hasIpMatch) {
            if (-not $Lookup.HostnameTypes[$name]) { $null = $unverifiedNames.Add([String]$name); continue }
            $types[[String]$vm.Id] = $Lookup.HostnameTypes[$name]
        }
        if (-not $hasIpMatch) { $managementVms.Add($vm) }
    }
    $coverage.UnverifiedNames = @($unverifiedNames | Sort-Object)
    if ($isVcf9) {
        if ($null -eq $IdentityState.ScannedVcenters) {
            $IdentityState | Add-Member -NotePropertyName ScannedVcenters -NotePropertyValue ([Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase))
        }
        if ($coverage.PartialRecords -or $coverage.PageError) {
            if ($null -eq $IdentityState.IncompleteVcenters) {
                $IdentityState | Add-Member -NotePropertyName IncompleteVcenters -NotePropertyValue ([Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase))
            }
            $null = $IdentityState.IncompleteVcenters.Add($Server.TrimEnd('.'))
            $IdentityState.Problems.Add("Could not verify complete VM identity coverage in $Server.")
        } else {
            $null = $IdentityState.ScannedVcenters.Add($Server.TrimEnd('.'))
        }
    }
    return [PSCustomObject]@{ VM = $managementVms.ToArray(); Types = $types; KnownVmIds = $knownVmIds; Coverage = $coverage }
}
#endregion
