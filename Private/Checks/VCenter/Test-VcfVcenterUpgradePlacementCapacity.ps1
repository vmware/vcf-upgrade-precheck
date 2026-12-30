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
#region VcenterUpgradePlacementCapacity
function Get-VcfUpgradePrecheckVcenterOvfDiskBytes {

    <#
        .SYNOPSIS
        Sums allocated capacity of disks referenced by the selected OVF hardware items.
        .DESCRIPTION
        Resolves each disk once using its declared capacity and allocation units. Dynamic,
        duplicate or unsupported capacities cannot establish a storage minimum.
        .PARAMETER Document
        Parsed descriptor with external resolution disabled.
        .PARAMETER Items
        Hardware items applicable to the selected deployment option.
        .PARAMETER Namespaces
        OVF and RASD namespace bindings.
        .OUTPUTS
        [Int64] Declared disk bytes, or zero for a diskless descriptor.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterOvfDiskBytes -Document $document -Items $items -Namespaces $namespaces
        .NOTES
        This is a disk subtotal; VM metadata overhead and installer data growth are not included.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Bytes is a unit, not a plural collection.')]
    [CmdletBinding()]
    [OutputType([Int64])]
    Param (
        [Parameter(Mandatory = $true)] [Xml.XmlDocument]$Document,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Items,
        [Parameter(Mandatory = $true)] [Xml.XmlNamespaceManager]$Namespaces
    )

    $units=@{ ''=1L; 'byte'=1L; 'byte * 2^10'=1KB; 'byte * 2^20'=1MB; 'byte * 2^30'=1GB; 'byte * 2^40'=1TB }
    $seen=[Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $total=0L
    $ovf='http://schemas.dmtf.org/ovf/envelope/1'
    foreach($item in @($Items | Where-Object { $_.SelectSingleNode('r:ResourceType',$Namespaces).InnerText -ceq '17' })) {
        $resources=@($item.SelectNodes('r:HostResource',$Namespaces))
        if($resources.Count -ne 1 -or $resources[0].InnerText -notmatch '^ovf:/disk/[^/]+$') { throw [ArgumentException]::new('The selected OVF disk reference is unsupported.') }
        $id=$resources[0].InnerText.Substring(10)
        $disks=@($Document.SelectNodes('/o:Envelope/o:DiskSection/o:Disk',$Namespaces) | Where-Object { $_.GetAttribute('diskId',$ovf) -ceq $id })
        if($disks.Count -ne 1 -or ($disks[0].GetAttribute('fileRef',$ovf) -and -not $seen.Add($id))) { throw [ArgumentException]::new('The selected OVF disk is missing, duplicated or shared ambiguously.') }
        $capacity=$disks[0].GetAttribute('capacity',$ovf)
        $allocation=$disks[0].GetAttribute('capacityAllocationUnits',$ovf)
        if($capacity -notmatch '^[1-9]\d{0,14}$' -or -not $units.ContainsKey($allocation)) { throw [ArgumentException]::new('The selected OVF disk capacity or units are unsupported.') }
        $bytes=[Decimal]$capacity * $units[$allocation]
        if($bytes -gt 1048576L*1GB -or [Decimal]$total+$bytes -gt 1048576L*1GB) { throw [ArgumentException]::new('The target OVF storage exceeds supported limits.') }
        $total += [Int64]$bytes
    }
    return $total
}
function Read-VcfUpgradePrecheckVcenterTargetOvf {

    <#
        .SYNOPSIS
        Reads one local target OVF descriptor and its selected deployment resources.
        .DESCRIPTION
        Requires a single vCenter virtual system, matching target version and unambiguous
        deployment option. Reads once, hashes the bytes and prohibits external XML entities.
        .PARAMETER DeploymentOption
        Explicit OVF option ID, or the descriptor's unique default.
        .PARAMETER Path
        Extracted local OVF descriptor file, up to eight MiB.
        .PARAMETER TargetVersion
        Numeric target release or release/build prefix declared by the descriptor.
        .OUTPUTS
        [PSCustomObject] In-memory descriptor, digest, version, hardware and compute requirements.
        .EXAMPLE
        Read-VcfUpgradePrecheckVcenterTargetOvf -Path './vcsa.ovf' -TargetVersion '9.1.0' -DeploymentOption 'small'
        .NOTES
        Does not download images, read VMDKs or certify package signatures/checksums.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DeploymentOption = '',
        [Parameter(Mandatory = $true)] [String]$Path,
        [Parameter(Mandatory = $true)] [String]$TargetVersion
    )

    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer -or $file.Extension -ine '.ovf' -or $file.Length -le 0 -or $file.Length -gt 8MB) { throw [ArgumentException]::new('Supply one extracted OVF descriptor no larger than eight MiB.') }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    if ($bytes.Length -gt 8MB) { throw [ArgumentException]::new('The target OVF exceeds the descriptor size limit.') }
    $settings = [Xml.XmlReaderSettings]::new()
    $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
    $settings.XmlResolver = $null
    $settings.MaxCharactersInDocument = 8MB
    $stream = [IO.MemoryStream]::new($bytes, $false)
    $reader = [Xml.XmlReader]::Create($stream, $settings)
    $document = [Xml.XmlDocument]::new()
    $document.XmlResolver = $null
    try { $document.Load($reader) } catch { throw [ArgumentException]::new('The target OVF is not a supported XML descriptor.') }
    finally { $reader.Dispose(); $stream.Dispose() }
    $ovf = 'http://schemas.dmtf.org/ovf/envelope/1'
    $namespaces = [Xml.XmlNamespaceManager]::new($document.NameTable)
    $namespaces.AddNamespace('o', $ovf)
    $namespaces.AddNamespace('r', 'http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_ResourceAllocationSettingData')
    $namespaces.AddNamespace('v', 'http://schemas.dmtf.org/wbem/wscim/1/cim-schema/2/CIM_VirtualSystemSettingData')
    $systems = @($document.SelectNodes('/o:Envelope/o:VirtualSystem', $namespaces))
    $products = @($document.SelectNodes('/o:Envelope/o:VirtualSystem/o:ProductSection[not(@o:class)]', $namespaces))
    if ($systems.Count -ne 1 -or $products.Count -ne 1 -or $document.SelectNodes('//o:VirtualSystemCollection', $namespaces).Count -gt 0) { throw [ArgumentException]::new('A single-appliance vCenter OVF is required.') }
    $product = $products[0]
    if ($product.SelectSingleNode('o:Product', $namespaces).InnerText -notmatch '(?i)\bvCenter\b') { throw [ArgumentException]::new('The descriptor does not identify a vCenter appliance.') }
    $declared = $product.SelectSingleNode('o:FullVersion', $namespaces).InnerText
    if ([String]::IsNullOrWhiteSpace($declared)) { $declared = $product.SelectSingleNode('o:Version', $namespaces).InnerText }
    $expected = $TargetVersion.Replace('-', '.')
    $actual = ([String]$declared).Replace('-', '.') -replace '^(\d+(?:\.\d+)+) build (\d+)$', '$1.$2'
    $versionMatches = $expected -match '^\d+(?:\.\d+){2,5}$' -and $actual -match '^\d+(?:\.\d+){2,5}$' -and
        ($actual -ceq $expected -or $actual.StartsWith("$expected.", [StringComparison]::Ordinal))
    $builtTarget = [Regex]::Match($TargetVersion, '^(?<release>\d+\.\d+\.\d+)(?:\.\d+){0,2}-(?<build>[1-9]\d*)$')
    if ($builtTarget.Success -and $actual -match '^\d+(?:\.\d+){4,5}$') {
        $parts = $actual -split '\.'
        $versionMatches = ($parts[0..2] -join '.') -ceq $builtTarget.Groups['release'].Value -and $parts[-1] -ceq $builtTarget.Groups['build'].Value
    }
    if (-not $versionMatches) { throw [ArgumentException]::new('The OVF version does not match the selected target release/build prefix.') }
    $options = @($document.SelectNodes('/o:Envelope/o:DeploymentOptionSection/o:Configuration', $namespaces))
    if (-not $DeploymentOption -and $options.Count -gt 0) {
        $defaults = @($options | Where-Object { $_.GetAttribute('default', $ovf) -in @('true','1') })
        if ($defaults.Count -eq 1) { $DeploymentOption = $defaults[0].GetAttribute('id', $ovf) }
        elseif ($options.Count -eq 1) { $DeploymentOption = $options[0].GetAttribute('id', $ovf) }
        else { throw [ArgumentException]::new('Select an explicit target OVF deployment option.') }
    }
    if (($options.Count -gt 0 -and @($options | Where-Object { $_.GetAttribute('id', $ovf) -ceq $DeploymentOption }).Count -ne 1) -or ($options.Count -eq 0 -and $DeploymentOption)) { throw [ArgumentException]::new('The target OVF deployment option is absent or ambiguous.') }
    $items = @($systems[0].SelectNodes('o:VirtualHardwareSection/o:Item', $namespaces) | Where-Object {
        $itemOptions = $_.GetAttribute('configuration', $ovf) + $_.GetAttribute('configuration')
        $sectionOptions = $_.ParentNode.GetAttribute('configuration', $ovf) + $_.ParentNode.GetAttribute('configuration')
        (-not $itemOptions -or $DeploymentOption -cin ($itemOptions -split '\s+')) -and (-not $sectionOptions -or $DeploymentOption -cin ($sectionOptions -split '\s+'))
    })
    $cpus = @($items | Where-Object { $_.SelectSingleNode('r:ResourceType', $namespaces).InnerText -ceq '3' })
    $memory = @($items | Where-Object { $_.SelectSingleNode('r:ResourceType', $namespaces).InnerText -ceq '4' })
    $hardware = @($systems[0].SelectNodes('o:VirtualHardwareSection/o:System/v:VirtualSystemType', $namespaces) | ForEach-Object InnerText | Select-Object -Unique)
    if ($cpus.Count -ne 1 -or $memory.Count -ne 1 -or $hardware.Count -ne 1 -or $hardware[0] -notmatch '^vmx-\d+$') { throw [ArgumentException]::new('Target OVF hardware/compute metadata is incomplete or unsupported.') }
    $cpuValue = $cpus[0].SelectSingleNode('r:VirtualQuantity', $namespaces).InnerText
    $memoryValue = $memory[0].SelectSingleNode('r:VirtualQuantity', $namespaces).InnerText
    $units = $memory[0].SelectSingleNode('r:AllocationUnits', $namespaces).InnerText
    $unitFactors = @{ 'byte * 2^20' = 1; 'byte * 2^30' = 1024; 'byte' = 1.0/1MB }
    if ($cpuValue -notmatch '^[1-9]\d{0,8}$' -or $memoryValue -notmatch '^[1-9]\d{0,14}$' -or -not $unitFactors.ContainsKey($units)) { throw [ArgumentException]::new('Target OVF CPU, memory quantity or units are unsupported.') }
    $memoryMb = [Math]::Ceiling([Double]$memoryValue * $unitFactors[$units])
    if ($memoryMb -le 0 -or $memoryMb -gt [Int]::MaxValue) { throw [ArgumentException]::new('Target OVF memory is outside supported limits.') }
    $diskBytes=Get-VcfUpgradePrecheckVcenterOvfDiskBytes -Document $document -Items $items -Namespaces $namespaces
    return [PSCustomObject]@{ DeclaredDiskBytes=$diskBytes;Descriptor=$document.OuterXml; Sha256=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)); DeclaredVersion=$declared; DeploymentOption=$DeploymentOption; HardwareVersion=$hardware[0]; CpuCount=[Int]$cpuValue; MemoryMb=[Int64]$memoryMb }
}
function Get-VcfUpgradePrecheckManagerDestinationRelease {

    <#
        .SYNOPSIS
        Finds the selected VCF release in the owning manager's release catalog.
        .DESCRIPTION
        Requires a complete catalog and a unique VCF release/BOM entry. Families and latest
        select the newest matching manager catalog release.
        .PARAMETER Context
        One owning SDDC Manager SDK connection.
        .PARAMETER Destination
        VCF release, three-part family or latest.
        .OUTPUTS
        [PSObject] The selected VCF release with its component BOM.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagerDestinationRelease -Context $context -Destination '5.2.2.0'
        .NOTES
        Callers comparing multiple components can reuse this release record.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) { throw [InvalidOperationException]::new('VCF destination mapping requires one owning manager connection.') }
    if ($Destination -cne 'latest' -and $Destination -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}(?:\.\d{1,5})?$') { throw [ArgumentException]::new('Select a numeric VCF release/family or latest.') }
    try { $page=Invoke-VcfGetReleases -Server @($Context.SddcManagerConnection) -ErrorAction Stop }
    catch { throw [InvalidOperationException]::new('The owning manager release BOM could not be read.') }
    $elements=@($page.Elements)
    if ($null -eq $page.Elements -or ($null -ne $page.PageMetadata.TotalElements -and $page.PageMetadata.TotalElements -ne $elements.Count) -or $page.PageMetadata.TotalPages -gt 1) { throw [InvalidOperationException]::new('VCF destination mapping requires a complete release catalog.') }
    $family=($Destination -split '\.').Count -eq 3
    $candidates=foreach($release in @($elements | Where-Object Product -CEQ 'VCF')) {
        if ($release.Version -isnot [String] -or $release.Version -notmatch '^\d{1,5}\.\d{1,5}\.\d{1,5}\.\d{1,5}$') { throw [InvalidOperationException]::new('The manager catalog contains unsupported VCF release metadata.') }
        if ($Destination -eq 'latest' -or $release.Version -ceq $Destination -or ($family -and $release.Version.StartsWith("$Destination.",[StringComparison]::Ordinal))) { $release }
    }
    $ordered=@($candidates | Sort-Object { [Version]$_.Version } -Descending)
    if ($ordered.Count -eq 0) {
        $missingRelease = [InvalidOperationException]::new('The selected VCF release is absent or ambiguous in the manager catalog.')
        $missingRelease.Data['VcfUpgradePrecheckMissingManagerRelease'] = $true
        throw $missingRelease
    }
    if (@($ordered | Where-Object Version -CEQ $ordered[0].Version).Count -ne 1) { throw [InvalidOperationException]::new('The selected VCF release is absent or ambiguous in the manager catalog.') }
    return $ordered[0]
}
function Resolve-VcfUpgradePrecheckManagerComponentRelease {
    <#
        .SYNOPSIS
        Resolves the ESX or vCenter release in an owning manager's BOM.
        .DESCRIPTION
        Accepts a release already resolved from the manager catalog or selects one from the
        requested destination. Requires one matching component entry.
        .PARAMETER Component
        VCENTER or ESX component in the selected release BOM.
        .PARAMETER Context
        One owning SDDC Manager SDK connection.
        .PARAMETER Destination
        VCF release, three-part family or latest.
        .PARAMETER Release
        Previously resolved VCF release record from the owning manager.
        .OUTPUTS
        [String] Manager-published component target version.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckManagerComponentRelease -Component VCENTER -Context $context -Destination '5.2.2.0'
        .NOTES
        The component target retains its published build information.
    #>

    [CmdletBinding(DefaultParameterSetName = 'Manager')]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('VCENTER', 'ESX')] [String]$Component,
        [Parameter(Mandatory = $true, ParameterSetName = 'Manager')] [PSObject]$Context,
        [Parameter(Mandatory = $true, ParameterSetName = 'Manager')] [String]$Destination,
        [Parameter(Mandatory = $true, ParameterSetName = 'Release')] [PSObject]$Release
    )

    if ($PSCmdlet.ParameterSetName -eq 'Manager') {
        $Release = Get-VcfUpgradePrecheckManagerDestinationRelease -Context $Context -Destination $Destination
    }
    $componentNames = @($Component)
    if ($Component -eq 'ESX') { $componentNames = @('HOST', 'ESX_HOST', 'ESX') }
    $bom=@($Release.Bom | Where-Object { $_.Name -cin $componentNames })
    $componentLabel = $Component
    if ($Component -eq 'VCENTER') { $componentLabel = 'vCenter' }
    if ($bom.Count -ne 1 -or $bom[0].Version -isnot [String] -or $bom[0].Version -notmatch '^\d+(?:\.\d+){2,5}(?:-\d+)?$') { throw [InvalidOperationException]::new("The selected VCF release has no unique supported $componentLabel BOM target.") }
    return $bom[0].Version
}
function Resolve-VcfUpgradePrecheckVcenterPlacementRelease {
    <#
        .SYNOPSIS
        Resolves the selected VCF release to its owning manager's vCenter BOM target.
        .DESCRIPTION
        Preserves the placement resolver contract through the shared component release reader.
        .PARAMETER Context
        Owning manager SDK connection.
        .PARAMETER Destination
        VCF release, three-part family or latest.
        .OUTPUTS
        [String] Manager-published vCenter version.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcenterPlacementRelease -Context $context -Destination '5.2.2.0'
        .NOTES
        The shared reader also supplies ESX target versions to disk-format assessment.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination
    )

    return Resolve-VcfUpgradePrecheckManagerComponentRelease -Component VCENTER -Context $Context -Destination $Destination
}
function Get-VcfUpgradePrecheckVcenterManagerSizing {

    <#
        .SYNOPSIS
        Reads the manager's recommended target sizing for the exact owning domain.
        .DESCRIPTION
        Binds both reads to one manager, matches the source vCenter and requires a unique typed
        recommendation. Native sizing requires manager 9.1 or later; older managers and unsupported
        sizing endpoints permit reference/OVF fallback.
        .PARAMETER Context
        Owning manager connection.
        .PARAMETER HostCount
        Measured source managed-host count.
        .PARAMETER TargetVersion
        Explicit vCenter target version supplied to the native sizing query.
        .PARAMETER VCenterFqdn
        Source appliance/domain identity.
        .PARAMETER VmCount
        Measured managed-VM count.
        .OUTPUTS
        [PSCustomObject] Recommended sizing, or null for an unsupported endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterManagerSizing -Context $context -HostCount 10 -VmCount 100 -TargetVersion '9.1.0' -VCenterFqdn 'vc.example.com'
        .NOTES
        Does not change domain targets or upgrade mechanisms. API GB is reserved as GiB conservatively.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$HostCount,
        [Parameter(Mandatory = $true)] [String]$TargetVersion,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmCount
    )

    if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) { throw [InvalidOperationException]::new('Target sizing requires one owning SDDC Manager connection.') }
    $managerVersion = [Regex]::Match([String]$Context.VcfVersion, '^(?<release>\d{1,5}\.\d{1,5}\.\d{1,5}(?:\.\d{1,5})?)(?:[.-]\d{1,10})?$')
    if (-not $managerVersion.Success) { throw [InvalidOperationException]::new('Native target sizing requires a verified owning manager version.') }
    if ([Version]$managerVersion.Groups['release'].Value -lt [Version]'9.1') { return $null }
    try { $response = Invoke-VcfGetDomains -Server @($Context.SddcManagerConnection) -ErrorAction Stop }
    catch { throw [InvalidOperationException]::new('The manager domain inventory could not be read for target sizing.') }
    $elements = @($response.Elements)
    if ($null -eq $response.Elements -or ($null -ne $response.PageMetadata.TotalElements -and $response.PageMetadata.TotalElements -ne $elements.Count) -or $response.PageMetadata.TotalPages -gt 1) { throw [InvalidOperationException]::new('Target sizing requires complete manager domain inventory.') }
    $domains = @($elements | Where-Object { @($_.VCenters | Where-Object { $_.Fqdn -is [String] -and $_.Fqdn.TrimEnd('.') -ieq $VCenterFqdn.TrimEnd('.') }).Count -gt 0 })
    if ($domains.Count -ne 1 -or [String]::IsNullOrWhiteSpace($domains[0].Id)) { throw [InvalidOperationException]::new('The source vCenter has no unique owning manager domain.') }
    try { $sizes = @(Invoke-VcfGetVcenterSizingInfos -Server @($Context.SddcManagerConnection) -DomainId $domains[0].Id -TargetVersion $TargetVersion -ErrorAction Stop) }
    catch {
        $errorSource = $_.Exception
        $code = $null
        for ($depth = 0; $null -ne $errorSource -and $depth -lt 4 -and $null -eq $code; $depth++) {
            $code = $errorSource.Response.StatusCode
            if ($null -eq $code) { $code = $errorSource.StatusCode }
            if ($null -eq $code) { $code = $errorSource.ErrorCode }
            $errorSource = $errorSource.InnerException
        }
        if ($code -in @(404,405,501)) { return $null }
        throw [InvalidOperationException]::new('Native target sizing could not be read; verify API support, permissions and connectivity.')
    }
    if ($sizes.Count -eq 0 -or @($sizes | Where-Object { $_.IsRecommended -isnot [Bool] }).Count -gt 0) { throw [InvalidOperationException]::new('Native target sizing recommendation flags are missing or malformed.') }
    $recommended = @($sizes | Where-Object IsRecommended)
    if ($recommended.Count -ne 1) { throw [InvalidOperationException]::new('Native target sizing is absent or ambiguous.') }
    $size = $recommended[0]
    foreach ($property in @('RequiredCpu','RequiredMemory','RequiredStorage','HostCount','VmCount')) {
        if (($size.$property -isnot [Int64] -and $size.$property -isnot [Int]) -or $size.$property -lt 0) { throw [InvalidOperationException]::new('Native target sizing contains missing or invalid dimensions.') }
    }
    if ($size.RequiredCpu -le 0 -or $size.RequiredCpu -gt [Int]::MaxValue -or $size.RequiredMemory -le 0 -or $size.RequiredMemory -gt [Int]::MaxValue -or
        $size.RequiredStorage -le 0 -or $size.RequiredStorage -gt 1048576 -or $size.HostCount -lt $HostCount -or $size.VmCount -lt $VmCount -or
        $size.ApplianceSize -cnotin @('TINY','SMALL','MEDIUM','LARGE','XLARGE') -or $size.StorageSize -cnotin @('REGULAR','LARGE','XLARGE')) { throw [InvalidOperationException]::new('Native target sizing cannot cover the measured inventory or has unsupported units/profile dimensions.') }
    return [PSCustomObject]@{ Tier=$size.ApplianceSize; StorageProfile=$size.StorageSize; CpuCount=$size.RequiredCpu; MemoryMb=$size.RequiredMemory; RequiredStorageGiB=$size.RequiredStorage }
}
function Invoke-VcfUpgradePrecheckVcenterOvfHostValidation {

    <#
        .SYNOPSIS
        Validates a supplied OVF against one host without importing it.
        .DESCRIPTION
        Uses the owning vCenter OvfManager.ValidateHost with a bounded read. Projects only
        scalar evidence; native fault messages and descriptor contents are not reported.
        .PARAMETER Metadata
        Parsed local OVF descriptor and chosen deployment option.
        .PARAMETER Server
        Appliance hosting vCenter.
        .PARAMETER VMHost
        Candidate host reference.
        .OUTPUTS
        [PSCustomObject] Hardware verdict and native flat deployment capacity.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcenterOvfHostValidation -Metadata $metadata -Server 'vc.example.com' -VMHost $hostReference
        .NOTES
        Never calls ImportVApp, CreateVM, reconfiguration or disk upload operations.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Metadata,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $row = [PSCustomObject]@{HostName=[String]$VMHost.Value;Status='Fail';RequiredStorageGiB=$null;StorageBasis='';Detail='Target OVF validation could not complete for this host.'}
    try {
        $service = Get-View -Id ServiceInstance -Server $Server -Property Content.OvfManager -ErrorAction Stop
        $manager = Get-View -Id $service.Content.OvfManager -Server $Server -ErrorAction Stop
        $parameters = [VMware.Vim.OvfValidateHostParams]::new()
        $parameters.Locale = 'en_US'
        $parameters.DeploymentOption = [String]$Metadata.DeploymentOption
        $result = Invoke-VcfUpgradePrecheckWithTimeout -TimeoutSeconds 60 -ArgumentList @($manager,$Metadata.Descriptor,$VMHost,$parameters) -ScriptBlock {
            Param ($OvfManager,$Descriptor,$HostReference,$Options)
            $ErrorActionPreference = 'Stop'
            $OvfManager.ValidateHost($Descriptor,$HostReference,$Options)
        }
        if ($null -eq $result -or $null -eq $result.PSObject.Properties['Error'] -or $null -eq $result.PSObject.Properties['Warning']) { return $row }
        $errors = @($result.Error | Where-Object { $null -ne $_ })
        $warnings = @($result.Warning | Where-Object { $null -ne $_ })
        if ($errors.Count -gt 0) {
            $types=@($errors | Where-Object { $null -ne $_.Fault } | ForEach-Object { $_.Fault.GetType().Name } | Where-Object { $_ -match '^[A-Za-z][A-Za-z0-9_]{0,80}$' } | Select-Object -Unique)
            $row.Status='Fail';$row.Detail="Native OVF hardware/device validation returned $($errors.Count) error(s). Fault types: $($types -join ', '). Review the descriptor with the supported installer."
            return $row
        }
        $capacity = $result.FlatDeploymentSize
        $subtotal = $false
        if ($null -eq $capacity -and $Metadata.DeclaredDiskBytes -is [Int64] -and $Metadata.DeclaredDiskBytes -gt 0) { $capacity=$Metadata.DeclaredDiskBytes;$subtotal=$true }
        if ($capacity -isnot [Int64] -or $capacity -le 0 -or $capacity -gt 1048576L*1GB -or $capacity -lt $Metadata.DeclaredDiskBytes) { $row.Detail='Native OVF validation returned no supported flat deployment capacity.'; return $row }
        $row.RequiredStorageGiB = [Int64][Math]::Ceiling([Decimal]$capacity / 1GB)
        $row.Status = 'Pass'
        $row.StorageBasis = 'Native flat deployment size'
        $row.Detail = 'Native OVF hardware/device validation succeeded. Flat deployment capacity is reserved; VMDK contents, signatures and network mappings are not verified.'
        if ($subtotal) { $row.Status='Warning';$row.StorageBasis='OVF declared disk subtotal';$row.Detail='Native OVF hardware/device validation succeeded but omitted total size. Declared disk capacity is checked; VM metadata overhead and installer data growth remain unverified.' }
        if ($warnings.Count -gt 0) { $row.Status='Warning';$row.Detail += " Native validation reported $($warnings.Count) warning(s); review with the supported installer." }
    } catch { Write-LogMessage -Type DEBUG -Message "Native OVF validation did not complete: $($_.Exception.Message)" }
    return $row
}
function Get-VcfUpgradePrecheckVcenterOvfCandidate {

    <#
        .SYNOPSIS
        Restricts placement to candidate hosts validated against the target OVF.
        .DESCRIPTION
        Unknown or incompatible hosts are excluded. At least one validated host is required;
        incomplete/excluded candidates warn when placement can still use a verified host.
        .PARAMETER Hosts
        Connected host references in the appliance hosting cluster.
        .PARAMETER Metadata
        Target OVF evidence.
        .PARAMETER Server
        Owning vCenter.
        .OUTPUTS
        [PSCustomObject] Status, compatible references, required capacity and scalar host findings.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterOvfCandidate -Hosts $hosts -Metadata $metadata -Server 'vc.example.com'
        .NOTES
        Tests compatibility only; placement must still recommend one of these same hosts.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Hosts,
        [Parameter(Mandatory = $true)] [PSObject]$Metadata,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $rows = @($Hosts | ForEach-Object { Invoke-VcfUpgradePrecheckVcenterOvfHostValidation -Metadata $Metadata -Server $Server -VMHost $_ })
    $eligible = @($rows | Where-Object { $_.Status -in @('Pass','Warning') })
    $status = 'Pass'
    $required = 0L
    if ($eligible.Count -eq 0) {
        $status = 'Fail'
        if ($rows.Count -eq 0 -or 'Fail' -in $rows.Status) { $status='Fail' }
    } else {
        $required = [Int64]($eligible | Measure-Object RequiredStorageGiB -Maximum).Maximum
        if ($eligible.Count -ne $Hosts.Count -or 'Warning' -in $eligible.Status) { $status='Warning' }
    }
    return [PSCustomObject]@{Status=$status;Hosts=@($Hosts | Where-Object { $_.Value -in $eligible.HostName });RequiredStorageGiB=$required;HostDetails=$rows;Detail="Target OVF validated on $($eligible.Count) of $($Hosts.Count) candidate host(s)."}
}
function Get-VcfUpgradePrecheckVcenterPlacementMetadata {

    <#
        .SYNOPSIS
        Combines target sizing and optional OVF evidence without inventing missing requirements.
        .DESCRIPTION
        Auto reads native sizing on manager 9.1 or later, otherwise uses a supplied OVF or the
        verified 9.1.1 reference. Manager errors do not silently fall back except unsupported routes.
        .PARAMETER Context
        Owning manager context.
        .PARAMETER HostCount
        Source managed-host count.
        .PARAMETER Ovf
        Optional parsed target OVF metadata.
        .PARAMETER SizingSource
        Auto, Manager, Reference or Ovf.
        .PARAMETER TargetVersion
        Explicit target release.
        .PARAMETER VCenterFqdn
        Source appliance identity.
        .PARAMETER VM
        Source appliance resources.
        .PARAMETER VmCount
        Source VM inventory count.
        .OUTPUTS
        [PSCustomObject] Target requirements with source provenance.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPlacementMetadata -Context $context -HostCount 10 -VmCount 100 -TargetVersion '9.1.0' -VCenterFqdn 'vc.example.com' -VM $vm -SizingSource Auto
        .NOTES
        Preserves source CPU and memory plus 2048 MB; full memory is reserved.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Metadata is a mass noun.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$HostCount,
        [Parameter(Mandatory = $false)] [PSObject]$Ovf,
        [Parameter(Mandatory = $true)] [ValidateSet('Auto','Manager','Reference','Ovf')] [String]$SizingSource,
        [Parameter(Mandatory = $true)] [String]$TargetVersion,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSObject]$VM,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmCount
    )

    $native = $null
    if ($SizingSource -eq 'Manager' -or ($SizingSource -eq 'Auto' -and $Context.Mode -in @('VCF5','VCF9') -and $null -ne $Context.SddcManagerConnection)) {
        $native = Get-VcfUpgradePrecheckVcenterManagerSizing -Context $Context -HostCount $HostCount -VmCount $VmCount -TargetVersion $TargetVersion -VCenterFqdn $VCenterFqdn
        if ($null -eq $native -and $SizingSource -eq 'Manager') { throw [InvalidOperationException]::new('This manager does not expose target sizing; no reference fallback was requested.') }
    }
    if ($SizingSource -eq 'Ovf' -and $null -eq $Ovf) { throw [ArgumentException]::new('OVF sizing requires an extracted TargetOvfPath descriptor.') }
    $hardware = $VM.ExtensionData.Config.Hardware
    if (($hardware.NumCPU -isnot [Int] -and $hardware.NumCPU -isnot [Int64]) -or $hardware.NumCPU -le 0 -or $hardware.NumCPU -gt [Int]::MaxValue -or
        ($hardware.MemoryMB -isnot [Int] -and $hardware.MemoryMB -isnot [Int64]) -or $hardware.MemoryMB -le 0 -or $hardware.MemoryMB -gt [Int]::MaxValue) { throw [InvalidOperationException]::new('Source appliance resource evidence is incomplete or unsupported.') }
    $cpu = [Int]$hardware.NumCPU
    $memory = [Int64]$hardware.MemoryMB + 2048
    $tier = ''
    $source = ''
    $requiredStorage = 0L
    $storageProfile = ''
    if ($SizingSource -eq 'Reference' -or ($null -eq $native -and $null -eq $Ovf)) {
        $reference = Get-VcfUpgradePrecheckVcenterUpgradeRequirement -CpuCount $cpu -MemoryMb $hardware.MemoryMB -HostCount $HostCount -VmCount $VmCount -TargetVersion $TargetVersion
        $cpu=$reference.CpuCount;$memory=$reference.MemoryMb;$tier=$reference.Tier;$source=$reference.Source
    }
    if ($null -ne $native) { $cpu=[Math]::Max($cpu,$native.CpuCount);$memory=[Math]::Max($memory,$native.MemoryMb);$tier=$native.Tier;$requiredStorage=$native.RequiredStorageGiB;$source='Manager API';$storageProfile=$native.StorageProfile }
    if ($null -ne $Ovf) {
        $cpu=[Math]::Max($cpu,$Ovf.CpuCount);$memory=[Math]::Max($memory,$Ovf.MemoryMb)
        if (-not $tier) { $tier=$Ovf.DeploymentOption }
        $source = ($source + ' OVF descriptor').Trim()
    }
    if ($cpu -le 0 -or $memory -le 0 -or $memory -gt [Int]::MaxValue) { throw [InvalidOperationException]::new('Target/source CPU or memory is outside supported limits.') }
    return [PSCustomObject]@{TargetVersion=$TargetVersion;Tier=$tier;CpuCount=$cpu;MemoryMb=$memory;ReservationMb=$memory;RequiredStorageGiB=$requiredStorage;Source=$source;StorageProfile=$storageProfile}
}
function Test-VcfUpgradePrecheckVcenterTargetAtLeast91 {
    <#
        .SYNOPSIS
        Tests whether a vCenter target release is 9.1.x or later.
        .DESCRIPTION
        Compares only the leading major.minor segments, so any 9.1 patch build and any later release qualifies.
        .PARAMETER TargetVersion
        Target vCenter release string.
        .OUTPUTS
        [Boolean] True when the target is 9.1 or later.
        .EXAMPLE
        Test-VcfUpgradePrecheckVcenterTargetAtLeast91 -TargetVersion '9.1.0.0100'
        .NOTES
        Unparseable values return false.
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$TargetVersion
    )

    $parts = [Regex]::Match($TargetVersion, '^(?<major>\d+)\.(?<minor>\d+)')
    if (-not $parts.Success) { return $false }
    $major = [Int]$parts.Groups['major'].Value
    return ($major -gt 9 -or ($major -eq 9 -and [Int]$parts.Groups['minor'].Value -ge 1))
}
function Get-VcfUpgradePrecheckVcenterUpgradeRequirement {
    <#
        .SYNOPSIS
        Derives a named target's CPU and memory placement requirements.
        .DESCRIPTION
        Uses verified 8.0, 9.0.0 through 9.0.2, or 9.1.x-or-later compute tier limits and preserves larger source allocations. Memory is at least
        the source allocation plus VCF's 2048 MB upgrade headroom and is fully reserved.
        .PARAMETER CpuCount
        Measured source appliance vCPU count.
        .PARAMETER HostCount
        Hosts managed by the vCenter being upgraded.
        .PARAMETER MemoryMb
        Measured source appliance memory allocation in MB.
        .PARAMETER TargetVersion
        Explicit 8.0.0 through 8.0.3 or 9.0.0 through 9.0.2 release/build, or any 9.1.x or later release.
        .PARAMETER VmCount
        VMs managed by the vCenter being upgraded.
        .OUTPUTS
        [PSCustomObject] TargetVersion, Tier, CpuCount, MemoryMb, ReservationMb, and Source.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterUpgradeRequirement -CpuCount 4 -HostCount 50 -MemoryMb 19456 -TargetVersion '9.1.1' -VmCount 500
        .NOTES
        The 8.0 Installation and Setup hardware table matches the shipped compute tiers.
        https://www.vmware.com/docs/vsphere-vcenter-802-installation-guide
        CPU/memory requirements do not establish replacement-appliance storage capacity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$CpuCount,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$HostCount,
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$MemoryMb,
        [Parameter(Mandatory = $true)] [String]$TargetVersion,
        [Parameter(Mandatory = $true)] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmCount
    )

    $source = 'Shipped 9.1.1 reference'
    if ($TargetVersion -match '^8\.0\.[0-3](?:\.\d+)?(?:-[1-9]\d*)?$') {
        $source = 'Shipped 8.0 reference'
    } elseif ($TargetVersion -match '^9\.0\.[0-2](?:\.\d+){0,2}(?:-[1-9]\d*)?$') {
        $source = 'Shipped 9.0 reference'
    } elseif (-not (Test-VcfUpgradePrecheckVcenterTargetAtLeast91 -TargetVersion $TargetVersion)) {
        $unsupported = [System.InvalidOperationException]::new("No verified placement sizing is available for target '$TargetVersion'; use a matching TargetOvfPath descriptor or supported manager sizing. Shipped references cover 8.0.0 through 8.0.3, 9.0.0 through 9.0.2, and 9.1.x or later.")
        $unsupported.Data['VcfUpgradePrecheckUnsupportedTarget'] = $true
        throw $unsupported
    }
    $data = Get-VcfUpgradePrecheckBrownfieldTreatmentData
    $tiers = @($data.vcenterSizeThresholds.tiers | Where-Object { $_.maxHosts -ge $HostCount -and $_.maxVirtualMachines -ge $VmCount } | Sort-Object cpuCores, memoryGb)
    if ($tiers.Count -eq 0) { throw [System.InvalidOperationException]::new('Managed inventory exceeds the verified vCenter sizing tiers.') }
    $tier = $tiers[0]
    if ($tier.cpuCores -le 0 -or $tier.memoryGb -le 0) { throw [System.InvalidOperationException]::new('Target sizing lacks valid CPU or memory requirements.') }
    $targetCpu = [Math]::Max($CpuCount, [Int]$tier.cpuCores)
    $targetMemory = [Math]::Max([Int64]$MemoryMb + 2048, [Int64]$tier.memoryGb * 1024)
    return [PSCustomObject]@{ TargetVersion = $TargetVersion; Tier = $tier.size; CpuCount = $targetCpu; MemoryMb = $targetMemory; ReservationMb = $targetMemory; Source = $source }
}
function Get-VcfUpgradePrecheckVcenterPlacementInventory {
    <#
        .SYNOPSIS
        Builds a plain identity index and VM count from bounded inventory pages.
        .DESCRIPTION
        Retains stable VM IDs under exact guest hostnames and canonical IP addresses.
        SDK records are released as pages advance; incomplete inventories are never cached.
        .PARAMETER Server
        Connected owning vCenter FQDN.
        .OUTPUTS
        [PSCustomObject] VmCount and Identities, without VM SDK objects.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPlacementInventory -Server 'vc.example.com'
        .NOTES
        Memory retained across appliance lookups scales with identity strings rather than SDK graphs.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $identities = @{}
    $seenIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $incomplete = @{ Hostname = $false; Address = $false }
    Get-VcfUpgradePrecheckSnapshotVmInventory -Server $Server -IncludeGuestIpAddress -Coverage $incomplete | ForEach-Object {
        $vmId = [String]$_.Id
        if ([String]::IsNullOrWhiteSpace($vmId) -or -not $seenIds.Add($vmId)) {
            throw [InvalidOperationException]::new('Placement VM inventory contains missing or duplicate stable identities.')
        }
        if ('guest.hostName' -in $_.MissingPaths) { $incomplete.Hostname = $true }
        if ('guest.ipAddress' -in $_.MissingPaths -or 'guest.net' -in $_.MissingPaths) { $incomplete.Address = $true }
        $keys = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        $hostname = ([String]$_.ExtensionData.Guest.HostName).TrimEnd('.')
        if ($hostname) { $null = $keys.Add("host:$hostname") }
        $addresses = @($_.ExtensionData.Guest.IpAddress) + @($_.ExtensionData.Guest.Net | ForEach-Object IpAddress)
        foreach ($address in $addresses) {
            $parsedAddress = $null
            if ([Net.IPAddress]::TryParse([String]$address, [Ref]$parsedAddress)) {
                $null = $keys.Add("ip:$parsedAddress")
            }
        }
        foreach ($key in $keys) {
            if (-not $identities.ContainsKey($key)) { $identities[$key] = [Collections.Generic.List[String]]::new() }
            $identities[$key].Add($vmId)
        }
    }
    return [PSCustomObject]@{ VmCount = $seenIds.Count; Identities = $identities; Incomplete = $incomplete }
}
function Get-VcfUpgradePrecheckVcenterPlacementAppliance {
    <#
        .SYNOPSIS
        Identifies one appliance and its owning inventory server.
        .DESCRIPTION
        Requires an exact guest FQDN or literal management IP match across all candidate inventories.
        Duplicate identities and failed inventory queries cannot establish a unique appliance.
        .PARAMETER Context
        Current environment and connections.
        .PARAMETER InventoryCache
        Check-local plain identity indexes and VM counts keyed by server.
        .PARAMETER RequireGuestIpAddress
        Requires the literal IP to match a VMware Tools address. Ignores guest hostname matches.
        .PARAMETER Servers
        Owning-vCenter candidates, including the management vCenter for non-colocated appliances.
        .PARAMETER VCenterFqdn
        The appliance identity being evaluated.
        .OUTPUTS
        [PSCustomObject] Server and VM properties.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPlacementAppliance -Context $context -InventoryCache @{} -Servers @('vc.example.com') -VCenterFqdn 'vc.example.com'
        .NOTES
        Inventory names alone do not prove appliance identity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$InventoryCache,
        [Parameter()] [Switch]$RequireGuestIpAddress,
        [Parameter(Mandatory = $true)] [String[]]$Servers,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    $identity = $VCenterFqdn.Trim().TrimEnd('.').Trim([Char[]]'[]')
    $parsedAddress = $null
    $keys = [Collections.Generic.List[String]]::new()
    if (-not $RequireGuestIpAddress) { $keys.Add("host:$identity") }
    if ([Net.IPAddress]::TryParse($identity, [Ref]$parsedAddress)) { $keys.Add("ip:$parsedAddress") }
    if ($keys.Count -eq 0) { throw [ArgumentException]::new('A literal appliance IP address is required.') }
    $matchedItem = [System.Collections.Generic.List[Object]]::new()
    $incompleteServers = [Collections.Generic.List[String]]::new()
    foreach ($server in @($Servers | Select-Object -Unique)) {
        if (-not $InventoryCache.ContainsKey($server)) {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            $InventoryCache[$server] = Get-VcfUpgradePrecheckVcenterPlacementInventory -Server $server
        }
        $inventory = $InventoryCache[$server]
        if ($inventory.Incomplete.PageError -or (-not $RequireGuestIpAddress -and $inventory.Incomplete.Hostname) -or
            ($parsedAddress -and $inventory.Incomplete.Address)) { $incompleteServers.Add($server) }
        $matchedIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($key in $keys) {
            foreach ($vmId in $InventoryCache[$server].Identities[$key]) { $null = $matchedIds.Add($vmId) }
        }
        foreach ($vmId in $matchedIds) { $matchedItem.Add([PSCustomObject]@{ Server = $server; Id = $vmId }) }
    }
    if ($matchedItem.Count -lt 2 -and $incompleteServers.Count) {
        throw [System.InvalidOperationException]::new("Could not verify a unique appliance identity for $VCenterFqdn. VM guest identity inventory was incomplete on $($incompleteServers -join ', ').")
    }
    if ($matchedItem.Count -ne 1) {
        throw [System.InvalidOperationException]::new("Expected one appliance for $VCenterFqdn; found $($matchedItem.Count). Verify guest identity and hosting inventory access.")
    }
    $match = $matchedItem[0]
    $resolved = @(Get-VM -Id $match.Id -Server $match.Server -ErrorAction Stop)
    if ($resolved.Count -ne 1 -or [String]$resolved[0].Id -cne $match.Id) {
        throw [InvalidOperationException]::new('The placement appliance could not be resolved uniquely on its owning vCenter.')
    }
    if ($RequireGuestIpAddress) {
        $guest = $resolved[0].ExtensionData.Guest
        $addresses = @($guest.IpAddress) + @($guest.Net | ForEach-Object IpAddress)
        $stillMatches = $false
        foreach ($address in $addresses) {
            $currentAddress = $null
            if ([Net.IPAddress]::TryParse([String]$address, [Ref]$currentAddress) -and $parsedAddress.Equals($currentAddress)) {
                $stillMatches = $true
                break
            }
        }
        if (-not $stillMatches) {
            throw [InvalidOperationException]::new('The resolved VM no longer reports the registered appliance IP address.')
        }
    }
    return [PSCustomObject]@{ Server = $match.Server; VM = $resolved[0] }
}
function New-VcfUpgradePrecheckVcenterPlacementSpecification {
    <#
        .SYNOPSIS
        Builds a diskless additional-appliance compute placement request.
        .DESCRIPTION
        Omits the existing VM reference so source resources remain allocated. Fully reserves the
        target memory and constrains recommendations to connected hosts in the hosting cluster.
        .PARAMETER Hosts
        HostSystem references for connected candidate hosts.
        .PARAMETER Requirements
        Verified CPU/memory sizing and reservation.
        .PARAMETER VM
        Uniquely identified source appliance and its resource pool/datastore evidence.
        .OUTPUTS
        [Hashtable] PlacementSpec suitable for the REST PlaceVm query.
        .EXAMPLE
        New-VcfUpgradePrecheckVcenterPlacementSpecification -Hosts $hosts -Requirements $requirements -VM $vm
        .NOTES
        Diskless simulation intentionally cannot establish storage capacity or target-image compatibility.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Hosts,
        [Parameter(Mandatory = $true)] [PSObject]$Requirements,
        [Parameter(Mandatory = $true)] [PSObject]$VM
    )

    if ($Requirements.CpuCount -le 0 -or $Requirements.MemoryMb -le 0 -or $Requirements.ReservationMb -ne $Requirements.MemoryMb) {
        throw [System.InvalidOperationException]::new('Placement requires positive target CPU/memory and a full memory reservation.')
    }
    $config = $VM.ExtensionData.Config
    $pool = $VM.ExtensionData.ResourcePool
    $datastores = @($VM.ExtensionData.Datastore | Where-Object { $_.Type -eq 'Datastore' -and $_.Value })
    if (-not $config.Version -or $pool.Type -ne 'ResourcePool' -or -not $pool.Value -or $datastores.Count -eq 0 -or $Hosts.Count -eq 0) {
        throw [System.InvalidOperationException]::new('Appliance hardware version, resource pool, datastore, or candidate host evidence is incomplete.')
    }
    $datastoreId = $datastores[0].Value
    return @{
        _typeName = 'PlacementSpec'
        placementType = 'relocate'
        configSpec = @{
            _typeName = 'VirtualMachineConfigSpec'
            name = 'VCF Upgrade PreCheck replacement vCenter simulation'; version = $config.Version
            numCPUs = $Requirements.CpuCount; memoryMB = $Requirements.MemoryMb
            cpuAllocation = @{ _typeName = 'ResourceAllocationInfo'; reservation = 0; limit = -1; shares = @{ _typeName = 'SharesInfo'; level = 'normal'; shares = 1000 } }
            memoryAllocation = @{ _typeName = 'ResourceAllocationInfo'; reservation = $Requirements.ReservationMb; limit = -1; shares = @{ _typeName = 'SharesInfo'; level = 'normal'; shares = 1000 } }
            deviceChange = @()
        }
        relocateSpec = @{ _typeName = 'VirtualMachineRelocateSpec'; pool = @{ type = 'ResourcePool'; value = $pool.Value }; datastore = @{ type = 'Datastore'; value = $datastoreId } }
        hosts = @($Hosts | ForEach-Object { @{ type = 'HostSystem'; value = $_.Value } })
        datastores = @($datastores | ForEach-Object { @{ type = 'Datastore'; value = $_.Value } })
        disallowPrerequisiteMoves = $true
    }
}
function Invoke-VcfUpgradePrecheckVcenterPlacementSimulation {
    <#
        .SYNOPSIS
        Requests placement recommendations through the vCenter REST/JSON API.
        .DESCRIPTION
        Uses the owning vCenter PowerCLI VIM session and TLS policy. The query never applies recommendations.
        .PARAMETER ClusterId
        The owning ClusterComputeResource ID.
        .PARAMETER Context
        Current check context.
        .PARAMETER Server
        The vCenter managing the appliance VM.
        .PARAMETER Specification
        Diskless additional-appliance placement specification.
        .OUTPUTS
        [PSObject] PlacementResult JSON.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcenterPlacementSimulation -ClusterId 'domain-c1' -Context $context -Server 'vc.example.com' -Specification $specification
        .NOTES
        Requires vCenter 8.0 Update 1 or later. Performs no deployment, migration, or reconfiguration.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$ClusterId,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Hashtable]$Specification
    )

    $session = @{ Token = '' }
    $clusterPath = [Uri]::EscapeDataString($ClusterId)
    $uri = "https://$Server/sdk/vim25/8.0.1.0/ClusterComputeResource/$clusterPath/PlaceVm"
    $body = @{ placementSpec = $Specification } | ConvertTo-Json -Depth 12 -Compress
    try {
        return Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $Server -Request {
            $session.Token = Get-VcfUpgradePrecheckVcenterVimSessionToken -Context $Context -Fqdn $Server
            Invoke-RestMethod -Uri $uri -Method Post -Headers @{ 'vmware-api-session-id' = $session.Token } `
                -Body $body -ContentType 'application/json' -MaximumRedirection 0 -TimeoutSec 120 -SkipCertificateCheck:$Context.AllowInsecureTls -ErrorAction Stop
        }
    } catch {
        $diagnostic = "vCenter placement request failed on '$Server', cluster '$ClusterId', HTTP $($_.Exception.Response.StatusCode): $($_.Exception.GetType().FullName): $($_.Exception.Message). Response: $($_.ErrorDetails.Message)"
        if ($session.Token) { $diagnostic = $diagnostic.Replace($session.Token, '[REDACTED]') }
        $diagnostic = Protect-VcfUpgradePrecheckLogMessage -Message $diagnostic
        if ($diagnostic.Length -gt 2048) { $diagnostic = $diagnostic.Substring(0, 2048) }
        Write-LogMessage -Type ERROR -Message $diagnostic
        $message = Get-VcfUpgradePrecheckTlsTrustErrorMessage -ComponentName 'vCenter' -Fqdn $Server -ErrorMessage $_.Exception.Message
        if (-not $message) { $message = 'Placement query failed. Verify vCenter JSON API support, DRS configuration, permissions, and connectivity.' }
        throw [System.InvalidOperationException]::new($message, $_.Exception)
    }
}
function Get-VcfUpgradePrecheckVcenterPlacementVerdict {
    <#
        .SYNOPSIS
        Evaluates a compute placement response without implying storage readiness.
        .DESCRIPTION
        DRS faults fail. Pass requires a recommendation targeting one of the submitted hosts.
        Unknown, empty, or unrelated recommendations report Fail. Recommendation warnings warn.
        .PARAMETER HostIds
        Submitted candidate host IDs.
        .PARAMETER Response
        PlacementResult JSON, or null when no evidence was returned.
        .OUTPUTS
        [PSCustomObject] Status and Detail.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPlacementVerdict -HostIds @('host-1') -Response $response
        .NOTES
        A successful HTTP response alone does not prove placement capacity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$HostIds,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Response
    )

    if ($null -ne $Response.drsFault) {
        $messages = [System.Collections.Generic.List[String]]::new()
        if ($Response.drsFault.reason) { $messages.Add([String]$Response.drsFault.reason) }
        foreach ($group in @($Response.drsFault.faultsByVm)) {
            foreach ($fault in @($group.fault)) {
                if ($null -eq $fault) { continue }
                $message = [String]$fault.localizedMessage
                if (-not $message) { $message = [String]$fault._typeName }
                if ($message) { $messages.Add($message) }
            }
        }
        if ($messages.Count -eq 0) { $messages.Add('vCenter returned a DRS placement fault without a description.') }
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $messages -join '; ' }
    }
    $recommendations = @($Response.recommendations | Where-Object {
        $targets = @($_.target) + @($_.action | ForEach-Object { $_.target; $_.targetHost })
        @($targets | Where-Object { $_.type -eq 'HostSystem' -and $_.value -in $HostIds }).Count -gt 0
    })
    if ($recommendations.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No placement recommendation for a submitted candidate host was returned.' }
    }
    $warnings = @($recommendations | ForEach-Object warningText | Where-Object { $_ })
    if ($warnings.Count -gt 0) { return [PSCustomObject]@{ Status = 'Warning'; Detail = $warnings -join '; ' } }
    return [PSCustomObject]@{ Status = 'Pass'; Detail = 'vCenter recommends compute placement of the additional appliance; storage capacity and target-image compatibility are not established.' }
}
function Get-VcfUpgradePrecheckVcenterTargetStorage {
    <#
        .SYNOPSIS
        Verifies explicit target storage capacity and writable candidate-host access.
        .DESCRIPTION
        Uses exact datastore identity, native byte capacity, and host mount evidence. Source VM
        capacity is already consumed and never added back. Unknown evidence reports Fail.
        .PARAMETER Server
        Appliance hosting vCenter.
        .PARAMETER HostIds
        Connected candidate hosts in the hosting cluster.
        .PARAMETER DatastoreId
        Explicit destination datastore managed object ID.
        .PARAMETER RequiredGiB
        Installer-derived target requirement for the additional appliance.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterTargetStorage -Server 'vc.example.com' -HostIds @('host-1') -DatastoreId 'datastore-1' -RequiredGiB 734
        .NOTES
        A capacity check does not infer target storage profile or full appliance-image compatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$DatastoreId,
        [Parameter(Mandatory = $true)] [String[]]$HostIds,
        [Parameter(Mandatory = $true)] [ValidateRange(1,1048576)] [Int64]$RequiredGiB,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $row=[PSCustomObject]@{Status='Fail';Detail='Target datastore capacity or host access is unavailable.';HostIds=@();DatastoreId=$DatastoreId;DatastoreName='';RequiredGiB=$RequiredGiB;FreeGiB=$null}
    $datastores=@(Get-VcfUpgradePrecheckDatastoreInventory -Server $Server | Where-Object {$_.ExtensionData.MoRef.Value -ceq $DatastoreId})
    if ($datastores.Count -ne 1) { return $row }
    $datastore=$datastores[0]
    $summary=$datastore.ExtensionData.Summary
    if ($summary.Accessible -isnot [Bool] -or $summary.FreeSpace -isnot [Int64] -or $summary.FreeSpace -lt 0 -or $summary.MaintenanceMode -notin @('normal','enteringMaintenance','inMaintenance') -or [String]::IsNullOrWhiteSpace($datastore.Name)) { return $row }
    $row.DatastoreName=$datastore.Name
    $row.FreeGiB=[Double]$summary.FreeSpace/1GB
    if (-not $summary.Accessible -or $summary.MaintenanceMode -cne 'normal' -or $summary.FreeSpace -lt $RequiredGiB*1GB) {
        $row.Status='Fail';$row.Detail="Target datastore '$($datastore.Name)' cannot provide $RequiredGiB GiB of additional accessible capacity. Observed free: $($row.FreeGiB) GiB."
        return $row
    }
    $mounts=@($datastore.ExtensionData.Host | Where-Object {$_.Key.Value -in $HostIds})
    if ($mounts.Count -eq 0) { return $row }
    $eligible=[Collections.Generic.List[String]]::new()
    $unknown=$false
    foreach ($mount in $mounts) {
        if ($mount.MountInfo.Mounted -isnot [Bool] -or $mount.MountInfo.Accessible -isnot [Bool] -or $mount.MountInfo.AccessMode -notin @('readWrite','readOnly')) { $unknown=$true;continue }
        if ($mount.MountInfo.Mounted -and $mount.MountInfo.Accessible -and $mount.MountInfo.AccessMode -ceq 'readWrite') { $eligible.Add([String]$mount.Key.Value) }
    }
    if ($eligible.Count -eq 0) {
        if (-not $unknown) { $row.Status='Fail';$row.Detail='No connected candidate host has mounted writable access to the target datastore.' }
        return $row
    }
    $row.Status='Pass';$row.HostIds=$eligible.ToArray();$row.Detail="Target datastore '$($row.DatastoreName)' has $($row.FreeGiB) GiB free for the explicit $RequiredGiB GiB requirement and writable candidate-host access."
    return $row
}
function Add-VcfUpgradePrecheckVcenterPlacementTargetDisk {
    <#
        .SYNOPSIS
        Constrains a placement query to verified target storage and writable hosts.
        .DESCRIPTION
        Adds a fully allocated capacity-surrogate disk to the additional-VM specification.
        This query never creates a VM or disk. The surrogate does not replace target OVF validation.
        .PARAMETER Specification
        Additional-appliance placement specification.
        .PARAMETER Storage
        Verified target storage and eligible host evidence.
        .EXAMPLE
        Add-VcfUpgradePrecheckVcenterPlacementTargetDisk -Specification $spec -Storage $storage
        .NOTES
        Represents aggregate required capacity on one explicitly chosen datastore.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Specification,
        [Parameter(Mandatory = $true)] [PSObject]$Storage
    )

    $reference=@{type='Datastore';value=$Storage.DatastoreId}
    $Specification.relocateSpec.datastore=$reference
    $Specification.datastores=@($reference)
    $Specification.hosts=@($Storage.HostIds | ForEach-Object {@{type='HostSystem';value=$_}})
    $Specification.configSpec.files=@{_typeName='VirtualMachineFileInfo';vmPathName="[$($Storage.DatastoreName)] VcfUpgradePrecheck-replacement/VcfUpgradePrecheck-replacement.vmx"}
    $Specification.configSpec.swapPlacement='vmDirectory'
    $Specification.configSpec.deviceChange=@(
        @{_typeName='VirtualDeviceConfigSpec';operation='add';device=@{_typeName='VirtualLsiLogicController';key=1000;busNumber=0;sharedBus='noSharing'}}
        @{_typeName='VirtualDeviceConfigSpec';operation='add';fileOperation='create';device=@{_typeName='VirtualDisk';key=2000;controllerKey=1000;unitNumber=0;capacityInKB=[Int64]$Storage.RequiredGiB*1MB;
            backing=@{_typeName='VirtualDiskFlatVer2BackingInfo';fileName="[$($Storage.DatastoreName)] VcfUpgradePrecheck-replacement/VcfUpgradePrecheck-replacement.vmdk";datastore=$reference;diskMode='persistent';thinProvisioned=$false;eagerlyScrub=$false}}}
    )
}
function Get-VcfUpgradePrecheckVcenterPlacementOutcome {
    <#
        .SYNOPSIS
        Resolves and simulates one vCenter replacement appliance in its current hosting cluster.
        .DESCRIPTION
        Uses managed inventory counts for target sizing and the actual owning vCenter for placement.
        .PARAMETER Context
        Current environment and credentials.
        .PARAMETER InventoryCache
        Check-local per-server identity indexes and VM counts.
        .PARAMETER TargetSizingSource
        Auto prefers native manager sizing; Manager requires it, Reference uses verified 8.0, 9.0.0 through 9.0.2, or 9.1.x-or-later data, and Ovf requires a descriptor.
        .PARAMETER TargetOvfPath
        Optional extracted local target OVF descriptor for native host compatibility and storage sizing.
        .PARAMETER TargetOvfDeploymentOption
        Optional explicit OVF deployment option; otherwise requires a unique descriptor default.
        .PARAMETER TargetStorageGiB
        Optional increased capacity; zero derives native target storage when metadata is available.
        .PARAMETER TargetDatastoreId
        Optional destination datastore ID; defaults to the source appliance first datastore.
        .PARAMETER TargetVersion
        Explicit sizing target.
        .PARAMETER VCenterFqdn
        The source vCenter being evaluated.
        .OUTPUTS
        [PSCustomObject] Status, Detail, and evidence Rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPlacementOutcome -Context $context -InventoryCache @{} -TargetVersion '9.1.1' -VCenterFqdn 'vc.example.com'
        .NOTES
        The destination defaults to the current hosting cluster and resource pool.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Hashtable]$InventoryCache,
        [Parameter(Mandatory = $false)] [String]$TargetDatastoreId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$TargetOvfDeploymentOption = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$TargetOvfPath = '',
        [Parameter(Mandatory = $false)] [ValidateSet('Auto','Manager','Reference','Ovf')] [String]$TargetSizingSource = 'Auto',
        [Parameter(Mandatory = $false)] [ValidateRange(0,1048576)] [Int64]$TargetStorageGiB = 0,
        [Parameter(Mandatory = $true)] [String]$TargetVersion,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    $servers = @($VCenterFqdn)
    if ($Context.Mode -ne 'vSphere') { $servers += Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context }
    $appliance = Get-VcfUpgradePrecheckVcenterPlacementAppliance -Context $Context -InventoryCache $InventoryCache -Servers $servers -VCenterFqdn $VCenterFqdn
    $vm = $appliance.VM
    $cluster = $vm.VMHost.Parent.ExtensionData
    if ($cluster.MoRef.Type -ne 'ClusterComputeResource' -or -not $cluster.MoRef.Value) {
        throw [System.InvalidOperationException]::new('The appliance hosting cluster cannot be established; standalone hosts are not supported.')
    }
    $managedHosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $VCenterFqdn)
    $ovf = $null
    if ($TargetOvfPath) { $ovf=Read-VcfUpgradePrecheckVcenterTargetOvf -Path $TargetOvfPath -DeploymentOption $TargetOvfDeploymentOption -TargetVersion $TargetVersion }
    elseif ($TargetOvfDeploymentOption) { throw [ArgumentException]::new('A target deployment option requires TargetOvfPath.') }
    $requirements = Get-VcfUpgradePrecheckVcenterPlacementMetadata -Context $Context -HostCount $managedHosts.Count -Ovf $ovf -SizingSource $TargetSizingSource `
        -VmCount $InventoryCache[$VCenterFqdn].VmCount -TargetVersion $TargetVersion -VCenterFqdn $VCenterFqdn -VM $vm
    $hostingHosts = $managedHosts
    if ($appliance.Server -ine $VCenterFqdn) { $hostingHosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $appliance.Server) }
    $unavailable = [System.Collections.Generic.List[String]]::new()
    $candidates = @(foreach ($hostingHost in $hostingHosts) {
        if ($hostingHost.ExtensionData.Parent.Value -ne $cluster.MoRef.Value) { continue }
        if (Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $appliance.Server -VMHost $hostingHost) {
            $unavailable.Add([String]$hostingHost.Name)
            continue
        }
        $reference = $hostingHost.ExtensionData.MoRef
        if ($hostingHost.ConnectionState -eq 'Connected' -and $reference.Type -eq 'HostSystem' -and $reference.Value) { $reference }
    })
    $coverage = ''
    if ($unavailable.Count -gt 0) {
        $hostNames = ($unavailable | Sort-Object) -join ', '
        $coverage = " Placement could not be assessed on $hostNames due to host connectivity. See ESX Host Connectivity."
    }
    if ($candidates.Count -eq 0) { throw [System.InvalidOperationException]::new("No connected candidate hosts in the appliance hosting cluster could be established.$coverage") }
    $image = $null
    if ($null -ne $ovf) {
        $image=Get-VcfUpgradePrecheckVcenterOvfCandidate -Hosts $candidates -Metadata $ovf -Server $appliance.Server
        if ($image.Status -eq 'Fail') { return [PSCustomObject]@{Status=$image.Status;Detail="$($image.Detail)$coverage";Rows=@();HostDetails=$image.HostDetails;HostDetailsLabel='OVF validation hosts'} }
        $candidates=$image.Hosts
        $requirements.RequiredStorageGiB=[Math]::Max($requirements.RequiredStorageGiB,$image.RequiredStorageGiB)
    }
    $minimumStorage=$requirements.RequiredStorageGiB
    if ($minimumStorage -gt 0 -and $TargetStorageGiB -eq 0) { $TargetStorageGiB=$minimumStorage }
    if ($TargetStorageGiB -gt 0 -and $minimumStorage -gt 0 -and $TargetStorageGiB -lt $minimumStorage) { throw [ArgumentException]::new('TargetStorageGiB is below the verified target metadata minimum.') }
    $specification = New-VcfUpgradePrecheckVcenterPlacementSpecification -Hosts $candidates -Requirements $requirements -VM $vm
    if ($null -ne $ovf) { $specification.configSpec.version=$ovf.HardwareVersion }
    $storage=$null
    if ($TargetStorageGiB -gt 0) {
        if ($minimumStorage -eq 0) {
            $reference=Get-VcfUpgradePrecheckSizingReferenceData
            $tierProfile=([String]$requirements.Tier).ToLowerInvariant()+'Default'
            $storageKey = 'storageGb'
            if ($requirements.Source -eq 'Shipped 8.0 reference') { $storageKey = 'storageGbLegacy80' }
            $minimum=$reference['vcenter'][$storageKey][$tierProfile]
            if ($null -eq $minimum -or $minimum -le 0 -or $TargetStorageGiB -lt $minimum) { throw [ArgumentException]::new('TargetStorageGiB is below the verified target tier minimum or target storage sizing is unavailable.') }
        }
        $destination=$TargetDatastoreId
        if ([String]::IsNullOrWhiteSpace($destination)) { $destination=[String]$specification.relocateSpec.datastore.value }
        $storage=Get-VcfUpgradePrecheckVcenterTargetStorage -Server $appliance.Server -HostIds @($candidates | ForEach-Object Value) -DatastoreId $destination -RequiredGiB $TargetStorageGiB
        if ($storage.Status -ne 'Pass') {
            return [PSCustomObject]@{Status=$storage.Status;Detail="$($storage.Detail)$coverage";HostDetails=@($image.HostDetails | Where-Object { $null -ne $_ });HostDetailsLabel='OVF validation hosts';Rows=@([PSCustomObject]@{VCenter=$VCenterFqdn;HostingVCenter=$appliance.Server;Cluster=$vm.VMHost.Parent.Name;TargetVersion=$TargetVersion;SizingSource=$requirements.Source;TargetHardwareVersion=$specification.configSpec.version;TargetDatastore=$destination;RequiredStorageGiB=$TargetStorageGiB;FreeStorageGiB=$storage.FreeGiB;StorageReadiness=$storage.Status;Status=$storage.Status;Detail=$storage.Detail})}
        }
        $TargetDatastoreId=$destination
        Add-VcfUpgradePrecheckVcenterPlacementTargetDisk -Specification $specification -Storage $storage
    } elseif (-not [String]::IsNullOrWhiteSpace($TargetDatastoreId)) { throw [ArgumentException]::new('A destination datastore requires an explicit TargetStorageGiB value.') }
    $response = Invoke-VcfUpgradePrecheckVcenterPlacementSimulation -ClusterId $cluster.MoRef.Value -Context $Context -Server $appliance.Server -Specification $specification
    $verdict = Get-VcfUpgradePrecheckVcenterPlacementVerdict -HostIds @($specification.hosts | ForEach-Object value) -Response $response
    $imageState='Not evaluated'
    $imageHash=''
    $imageOption=''
    $hostDetails=@()
    if ($null -ne $image) {
        $imageState=$image.Status;$imageHash=$ovf.Sha256;$imageOption=$ovf.DeploymentOption;$hostDetails=$image.HostDetails
        if ($verdict.Status -eq 'Pass' -and $image.Status -eq 'Warning') { $verdict.Status='Warning' }
        $verdict.Detail += ' '+$image.Detail+' Descriptor validation does not verify VMDK contents/signatures, network mappings or installation/migration feasibility.'
    }
    if ($requirements.Source -match '^Manager API') { $verdict.Detail += ' Manager storage GB was conservatively reserved as GiB.' }
    $storageState='Not evaluated'
    $freeGiB=$null
    if ($null -ne $storage) { $verdict.Detail=$verdict.Detail.Replace('storage capacity and target-image compatibility are not established.','target storage capacity has been checked; image validation scope is reported separately.');$storageState=$storage.Status;$freeGiB=$storage.FreeGiB;$verdict.Detail += ' '+$storage.Detail+' Aggregate storage capacity was simulated.'; if ($null -eq $ovf) { $verdict.Detail += ' No target OVF was supplied; image compatibility remains unverified.' } }
    $verdict.Detail = "$($verdict.Detail)$coverage"
    $rows = @([PSCustomObject]@{
        VCenter = $VCenterFqdn; HostingVCenter = $appliance.Server; Cluster = $vm.VMHost.Parent.Name; Appliance = $vm.Name
        TargetVersion = $requirements.TargetVersion; SizingTier = $requirements.Tier; SizingSource=$requirements.Source;TargetStorageProfile=$requirements.StorageProfile
        OvfHardwareReadiness=$imageState;TargetHardwareVersion=$specification.configSpec.version;TargetDescriptorSha256=$imageHash;TargetDeploymentOption=$imageOption
        CpuCount = $requirements.CpuCount; MemoryMb = $requirements.MemoryMb; ReservationMb = $requirements.ReservationMb
        StorageReadiness = $storageState; RequiredStorageGiB=$TargetStorageGiB;FreeStorageGiB=$freeGiB;TargetDatastore=$TargetDatastoreId; Status = $verdict.Status; Detail = $verdict.Detail
    })
    return [PSCustomObject]@{ Status = $verdict.Status; Detail = $verdict.Detail; Rows = $rows; HostDetails=$hostDetails; HostDetailsLabel='OVF validation hosts' }
}
function Resolve-VcfUpgradePrecheckVcenterPlacementTarget {
    <#
        .SYNOPSIS
        Resolves placement target and sizing provenance for the selected VCF destination.
        .DESCRIPTION
        Prefers the owning manager BOM. A missing three-part family permits reference or OVF
        assessment using the interoperability snapshot, with a warning about lifecycle metadata.
        Unreadable, incomplete, ambiguous catalogs and explicit Manager sizing never fall back.
        .PARAMETER Context
        Current environment and owning manager connection.
        .PARAMETER Destination
        Selected VCF release family, exact release, or latest.
        .PARAMETER OvfPath
        Optional target OVF descriptor path.
        .PARAMETER SizingSource
        Requested sizing evidence source.
        .OUTPUTS
        [PSCustomObject] TargetVersion, SizingSource, and advisory Detail.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcenterPlacementTarget -Context $context -Destination '9.1.1' -OvfPath '' -SizingSource Auto
        .NOTES
        Snapshot component versions do not establish availability in the manager catalog.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$OvfPath,
        [Parameter(Mandatory = $true)] [ValidateSet('Auto','Manager','Reference','Ovf')] [String]$SizingSource
    )

    $detail = ''
    if ($Context.Mode -in @('VCF5', 'VCF9') -and $null -ne $Context.SddcManagerConnection) {
        if ($Destination -ceq 'latest') {
            $latest = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family latest
            if ($latest -notmatch '^(\d+\.\d+\.\d+)(?:\.|$)') { throw [InvalidOperationException]::new('The selected destination has no verified vCenter release mapping.') }
            $Destination = $Matches[1]
        }
        try {
            $version = Resolve-VcfUpgradePrecheckVcenterPlacementRelease -Context $Context -Destination $Destination
            return [PSCustomObject]@{ TargetVersion = $version; SizingSource = $SizingSource; Detail = '' }
        } catch {
            if (-not $_.Exception.Data['VcfUpgradePrecheckMissingManagerRelease'] -or $SizingSource -eq 'Manager' -or $Destination -notmatch '^\d+\.\d+\.\d+$') { throw }
        }
        if ($SizingSource -eq 'Auto') {
            $SizingSource = 'Reference'
            if ($OvfPath) { $SizingSource = 'Ovf' }
        }
        $detail = "VCF target '$Destination' is missing from the owning manager release catalog. Placement uses the interoperability snapshot and $SizingSource sizing; update the manager lifecycle metadata before upgrading. Upgrade availability is unverified."
    }
    $resolved = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $Destination
    if ([String]::IsNullOrWhiteSpace($resolved) -or $resolved -notmatch '^\d+\.\d+\.\d+(?:\.\d+)*$') { throw [InvalidOperationException]::new('The selected destination has no verified vCenter release mapping.') }
    if (-not $OvfPath -and $SizingSource -ne 'Manager') { $resolved = ($resolved -split '\.')[0..2] -join '.' }
    return [PSCustomObject]@{ TargetVersion = $resolved; SizingSource = $SizingSource; Detail = $detail }
}
function Test-VcfVcenterUpgradePlacementCapacity {
    <#
        .SYNOPSIS
        Simulates additional vCenter appliance compute placement for the named upgrade target.
        .DESCRIPTION
        Evaluates selected domains using the public REST PlaceVm API without modifying VMs.
        Uses native manager target sizing or optional OVF metadata; the reference fallback covers 8.0.0 through 8.0.3, 9.0.0 through 9.0.2, and 9.1.x or later.
        .PARAMETER Context
        Current environment, credentials, and selected domains.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER VcfDestinationRelease
        Optional VCF destination resolved through the owning manager BOM. Missing families use the
        interoperability snapshot with reference/OVF sizing and a lifecycle metadata warning.
        .PARAMETER TargetSizingSource
        Auto prefers native manager sizing; Manager requires it, Reference uses verified 8.0, 9.0.0 through 9.0.2, or 9.1.x-or-later data, and Ovf requires a descriptor.
        .PARAMETER TargetOvfPath
        Optional extracted local target OVF descriptor for native host compatibility and storage sizing.
        .PARAMETER TargetOvfDeploymentOption
        Optional explicit OVF deployment option; otherwise requires a unique descriptor default.
        .PARAMETER TargetStorageGiB
        Optional increased target capacity; zero derives capacity from native manager/OVF evidence when available.
        .PARAMETER TargetDatastoreId
        Optional explicit datastore ID; otherwise uses the source appliance first datastore.
        .PARAMETER TargetVersion
        Explicit target version. Defaults to 9.1.1; 8.0.0 through 8.0.3 and 9.0.0 through 9.0.2 also have reference sizing; any 9.1.x or later target uses the shipped 9.1 reference. Other targets require native sizing or a matching OVF.
        .OUTPUTS
        [PSObject[]] Per-domain compute-placement results.
        .EXAMPLE
        Test-VcfVcenterUpgradePlacementCapacity -Context (New-VcfUpgradePrecheckContext) -TargetVersion '9.1.1'
        .NOTES
        A Pass covers reported placement/storage/descriptor evidence only; binary authenticity, networks, data growth and migration remain unverified.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [String]$TargetDatastoreId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$TargetOvfDeploymentOption = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$TargetOvfPath = '',
        [Parameter(Mandatory = $false)] [ValidateSet('Auto','Manager','Reference','Ovf')] [String]$TargetSizingSource = 'Auto',
        [Parameter(Mandatory = $false)] [ValidateRange(0,1048576)] [Int64]$TargetStorageGiB = 0,
        [Parameter(Mandatory = $false)] [String]$TargetVersion = '9.1.1',
        [Parameter(Mandatory = $false)] [String]$VcfDestinationRelease = ''
    )

    $checkId = 'vcenter_upgrade_placement_capacity'
    $startedAt = Get-Date
    $inventoryCache = @{}
    $targetDetail = ''
    try {
        if (-not [String]::IsNullOrWhiteSpace($VcfDestinationRelease)) {
            $target = Resolve-VcfUpgradePrecheckVcenterPlacementTarget -Context $Context -Destination $VcfDestinationRelease -OvfPath $TargetOvfPath -SizingSource $TargetSizingSource
            $TargetVersion = $target.TargetVersion
            $TargetSizingSource = $target.SizingSource
            $targetDetail = $target.Detail
        }
        $vcenters = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        if ($vcenters.Count -eq 0) { throw [System.InvalidOperationException]::new('No vCenters match the selected scope.') }
    } catch {
        $setupErrors = @(
            'VCF destination mapping requires one owning manager connection.'
            'Select a numeric VCF release/family or latest.'
            'The owning manager release BOM could not be read.'
            'VCF destination mapping requires a complete release catalog.'
            'The manager catalog contains unsupported VCF release metadata.'
            'The selected VCF release is absent or ambiguous in the manager catalog.'
            'The selected VCF release has no unique supported vCenter BOM target.'
            'The selected destination has no verified vCenter release mapping.'
            'No vCenters match the selected scope.'
        )
        $detail = 'Placement setup could not complete. Verify the owning manager release catalog and selected vCenter scope.'
        if ($setupErrors -ccontains $_.Exception.Message) { $detail = $_.Exception.Message }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Detail $detail -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $outcomes = foreach ($vcenter in $vcenters) {
        $iterationStartedAt = Get-Date
        try {
            $outcome = Get-VcfUpgradePrecheckVcenterPlacementOutcome -Context $Context -InventoryCache $inventoryCache -TargetVersion $TargetVersion -VCenterFqdn $vcenter -TargetStorageGiB $TargetStorageGiB -TargetDatastoreId $TargetDatastoreId `
                -TargetSizingSource $TargetSizingSource -TargetOvfPath $TargetOvfPath -TargetOvfDeploymentOption $TargetOvfDeploymentOption
        } catch {
            $outcome = [PSCustomObject]@{ Status = 'Error'; Detail = $_.Exception.Message; Rows = @() }
            if ($_.Exception.Data['VcfUpgradePrecheckUnsupportedTarget']) {
                $outcome = [PSCustomObject]@{ Status = 'Skipped'; Detail = $_.Exception.Message; Rows = @(); SkipReasonTag = 'target release has no verified sizing' }
            }
        }
        if ($targetDetail) {
            $outcome.Detail = "$($outcome.Detail) $targetDetail"
            if ($outcome.Status -eq 'Pass') { $outcome.Status = 'Warning' }
        }
        $outcome | Add-Member -NotePropertyName VCenterFqdn -NotePropertyValue $vcenter -Force
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $checkId -Area vCenter -StartedAt $startedAt -DisplayName $DisplayName
}
#endregion
