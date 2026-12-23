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
#region VsphereComponentUpgradePath
function Get-VcfUpgradePrecheckVsphereVCenterUpgradePathRecord {
    <#
        .SYNOPSIS
        Builds the vCenter component record for the upgrade-path check.
        .DESCRIPTION
        Reads the appliance system version and can use the connected vCenter 8 build for a matrix lookup. An unreadable release leaves Version empty.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereVCenterUpgradePathRecord -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server)

    $version = Get-VcfUpgradePrecheckObservedVCenterVersion -Server $Server -AllowBuildBasedRelease
    return [PSCustomObject]@{
        Component = 'VCENTER'; Id = $Server; Domain = $Server; Cluster = ''; Target = $Server
        Version = $version; Valid = $true; InvalidReason = ''
    }
}
function Get-VcfUpgradePrecheckVsphereEsxUpgradePathRecord {
    <#
        .SYNOPSIS
        Builds one ESX component record per host managed by the vCenter.
        .DESCRIPTION
        Reads each host's product from one bulk view request. Confirmed unreachable hosts are skipped. A missing product for any other host remains an assessment error. HCX Mobility Agent hosts and vSAN witness appliances are outside the inventory scope.
        .PARAMETER Context
        Current run context, used to reuse the host inventory snapshot.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereEsxUpgradePathRecord -Context $context -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $Server)
    $views = @{}
    if ($hosts.Count -gt 0) {
        try {
            foreach ($view in @(Get-View -ViewType HostSystem -Property @('Name', 'Summary.Config.Product', 'Runtime.ConnectionState') -Server $Server -ErrorAction Stop)) { $views[[String]$view.MoRef.Value] = $view }
        } catch { Write-LogMessage -Type DEBUG -Message "ESX host products could not be read from '$Server'." }
    }
    $records = [Collections.Generic.List[PSCustomObject]]::new()
    foreach ($vmHost in $hosts) {
        $view = $views[([String]$vmHost.Id -replace '\AHostSystem-', '')]
        $state = [String]$view.Runtime.ConnectionState
        if (-not $state) { $state = [String]$vmHost.ConnectionState }
        $unavailable = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $Server -VMHost ([PSCustomObject]@{ Name = $vmHost.Name; ConnectionState = $state })
        $version = ''
        if (-not $unavailable -and [String]$view.Runtime.ConnectionState -ieq 'connected') {
            $version = Get-VcfUpgradePrecheckObservedProductVersion -Component ESX -Product $view.Summary.Config.Product
        }
        $clusterName = ''
        if ([String]$vmHost.ParentId -like 'ClusterComputeResource-*') { $clusterName = [String]$vmHost.Parent.Name }
        $records.Add([PSCustomObject]@{
            Component = 'ESX'; Id = [String]$vmHost.Id; Domain = $Server; Cluster = $clusterName; Target = [String]$vmHost.Name
            Version = $version; Valid = $true; InvalidReason = ''; UnavailableHostDetail = $unavailable
        })
    }
    return $records.ToArray()
}
function Get-VcfUpgradePrecheckVsphereNsxUpgradePathRecord {
    <#
        .SYNOPSIS
        Builds the NSX Manager component record when an NSX Manager was supplied.
        .DESCRIPTION
        Returns nothing when the run has no NSX Manager. An unreadable release leaves Version empty so the row fails with that reason.
        .PARAMETER Context
        Current run context with the NSX Manager FQDN and credential.
        .PARAMETER Server
        vCenter FQDN that owns the result.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereNsxUpgradePathRecord -Context $context -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $fqdn = [String]$Context.NsxManagerFqdn
    if ([String]::IsNullOrWhiteSpace($fqdn)) { return @() }
    $version = ''
    try {
        $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $fqdn -Path '/api/v1/node/version' -ErrorAction Stop
        if ($response -isnot [Array] -and $response.product_version -is [String]) { $version = $response.product_version }
    } catch { Write-LogMessage -Type DEBUG -Message "The NSX Manager release could not be read from '$fqdn'." }
    return @([PSCustomObject]@{
        Component = 'NSX'; Role = 'NSX Manager'; Id = 'manager'; Domain = $Server; Cluster = ''; Target = $fqdn
        Version = $version; Valid = $true; InvalidReason = ''
    })
}
function Get-VcfUpgradePrecheckVsphereUpgradePathOutcome {
    <#
        .SYNOPSIS
        Evaluates every vCenter, ESX and NSX Manager release against its resolved target for one vCenter.
        .DESCRIPTION
        Reports Warning when only unreachable hosts remain unverified. A target release that cannot be resolved reports Error.
        .PARAMETER Context
        Current run context.
        .PARAMETER Server
        Connected vCenter FQDN.
        .PARAMETER VcfDestinationRelease
        Release family (for example '9.1.1'), full release, or 'latest'.
        .OUTPUTS
        [PSCustomObject] Status, Detail and the per-component HostDetails.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsphereUpgradePathOutcome -Context $context -Server 'vc01.example.com' -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease
    )

    try { $destination = Resolve-VcfUpgradePrecheckUpgradePathDestination -VcfDestinationRelease $VcfDestinationRelease }
    catch {
        return [PSCustomObject]@{
            Status = 'Error'; HostDetails = @(); HostDetailsLabel = 'Components'
            Detail = 'Could not resolve a target release for each component. Check the selected destination release, then rerun.'
        }
    }
    $records = @(Get-VcfUpgradePrecheckVsphereVCenterUpgradePathRecord -Server $Server) + @(Get-VcfUpgradePrecheckVsphereEsxUpgradePathRecord -Context $Context -Server $Server) + @(Get-VcfUpgradePrecheckVsphereNsxUpgradePathRecord -Context $Context -Server $Server)
    $actual = @{}
    foreach ($record in $records) { $actual["$($record.Component)/$($record.Id)"] = $record.Version }
    $entries = @(Get-VcfUpgradePrecheckUpgradePathEntry -Actual $actual -Destination $destination -Record $records)
    $status = 'Pass'
    if ('Fail' -in $entries.Status) { $status = 'Fail' }
    elseif ('Error' -in $entries.Status) { $status = 'Error' }
    elseif ('Skipped' -in $entries.Status) { $status = 'Warning' }
    $scope = 'Assessed vCenter, ESX and NSX Manager releases were compared with their resolved targets in the shipped matrix. NSX Manager is included only when one was supplied. Package capacity, hardware compatibility and cross-product interoperability need separate validation.'
    return [PSCustomObject]@{
        Status = $status; HostDetails = $entries; HostDetailsLabel = 'Components'
        Detail = Get-VcfUpgradePrecheckUpgradePathDetail -Entry $entries -Scope $scope -VcfDestinationRelease $VcfDestinationRelease
    }
}
function Test-VcfVsphereComponentUpgradePath {
    <#
        .SYNOPSIS
        Validates the vCenter, ESX and NSX Manager source-to-target paths of a vSphere environment against the shipped Broadcom matrix.
        .DESCRIPTION
        Reads the installed release of the vCenter, each ESX host and, when supplied, the NSX Manager. Resolves the target release to each component's newest shipped release and requires an explicit compatible pair. Unknown paths report Error. Failed entries name the minimum compatible release. ESX hosts list under their cluster. Read-only; does not validate packages, hardware or cross-product interoperability.
        .PARAMETER Context
        Current run context.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER VcfDestinationRelease
        Release family (for example '9.1.1') or 'latest'.
        .OUTPUTS
        [PSObject[]] One upgrade-path finding per vCenter.
        .EXAMPLE
        Test-VcfVsphereComponentUpgradePath -Context $context -VcfDestinationRelease '9.1.1'
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $results = Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsphere_component_upgrade_path' -Area 'vCenter' -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckVsphereUpgradePathOutcome -Context $Context -Server $VCenterFqdn -VcfDestinationRelease $VcfDestinationRelease
    }
    foreach ($result in $results) {
        if ($result.Blocking -and $result.Status -eq 'Fail') {
            $result.BlockedUpgradeSteps = @($result.HostDetails | Where-Object Status -eq 'Fail' | Select-Object -ExpandProperty Component -Unique | ForEach-Object { "$_ upgrade" })
        }
        $result
    }
}
#endregion
