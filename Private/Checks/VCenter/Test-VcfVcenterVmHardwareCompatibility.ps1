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
#region VmHardwareCompatibility
function Get-VcfUpgradePrecheckVmHardwareDetail {
    <#
        .SYNOPSIS
        Classifies one VM against its recorded host and the requested hardware level.
        .DESCRIPTION
        Preserves verified incompatibilities and identifies uncertainty in the collected evidence.
        .PARAMETER Baseline
        Lowest hardware version supported by the destination ESX release.
        .PARAMETER KnownVersions
        Hardware versions listed in the bundled compatibility catalog.
        .PARAMETER MinimumVersion
        Requested minimum hardware version.
        .PARAMETER Placement
        ESX release, catalog limit, and cluster for the VM's recorded host.
        .PARAMETER RequiredRelease
        Earliest ESX release that supports the selected hardware version.
        .PARAMETER VM
        Virtual machine inventory evidence.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmHardwareDetail -Baseline 4 -KnownVersions @(4, 21, 22) -MinimumVersion 22 -Placement $placement -RequiredRelease '9.0.0' -VM $vm
        .NOTES
        The host limit applies to the recorded placement at scan time.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$Baseline,
        [Parameter(Mandatory = $true)] [Int[]]$KnownVersions,
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$MinimumVersion,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Placement,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RequiredRelease,
        [Parameter(Mandatory = $true)] [PSObject]$VM
    )

    $maximum = $Placement.Maximum
    $effective = if ($maximum) { [Math]::Min($MinimumVersion, $maximum) } elseif ($Placement.BeyondCatalog) { $MinimumVersion } elseif ($MinimumVersion -eq $Baseline) { $Baseline }
    $version = if ($VM.HardwareVersion -match '^vmx-(\d{1,9})$') { [Int]$Matches[1] }
    $minimumLabel = if ($maximum -and $effective -lt $MinimumVersion) {
        'the host-adjusted minimum'
    } elseif ($MinimumVersion -eq $Baseline) {
        'the default minimum'
    } else {
        'your minimum override'
    }

    $status = 'Warning'
    if ('config.template' -in $VM.MissingPaths) {
        $detail = 'VM template status could not be verified.'
    } elseif ($null -eq $version) {
        $detail = 'vCenter did not report a recognized virtual hardware version for this VM.'
    } elseif ($version -lt $Baseline) {
        $status = 'Fail'
        $detail = "Below the ESX 9.1 minimum of vmx-$Baseline."
    } elseif ($Placement.Ambiguous) {
        $detail = 'vCenter returned conflicting records for this VM''s recorded ESX host. Its hardware limit is unverified.'
    } elseif ($maximum -and $version -gt $maximum) {
        $status = 'Fail'
        $detail = "The VM reports vmx-$version, above the vmx-$maximum limit for its recorded host on ESX $($Placement.Release). Verify the VM's placement and hardware version."
    } elseif ($Placement.BeyondCatalog) {
        $detail = if ($version -lt $effective) {
            "vmx-$version is below $minimumLabel of vmx-$effective."
        } else {
            "vmx-$version meets $minimumLabel of vmx-$effective."
        }
        if ($version -notin $KnownVersions) { $detail = "$detail The catalog does not list vmx-$version." }
        $detail = "$detail The recorded host runs ESX $($Placement.Release), beyond the catalog's verified release range. Its hardware limit is unverified."
    } elseif ($version -notin $KnownVersions) {
        $detail = "The catalog does not list vmx-$version. Verify this hardware version before relying on the check."
    } elseif (-not $maximum) {
        $detail = "The ESX release for this VM could not be verified. The check could not confirm the host limit for vmx-$MinimumVersion."
    } elseif ($version -lt $effective) {
        $detail = "vmx-$version is below $minimumLabel of vmx-$effective."
    } else {
        $status = 'Pass'
        $detail = "vmx-$version meets $minimumLabel of vmx-$effective."
    }
    if ($VM.MissingPaths) {
        if ($status -eq 'Pass') { $status = 'Warning' }
        $detail = "$detail vCenter could not verify these VM properties: $($VM.MissingPaths -join ', ')."
    }
    if ($maximum -and $effective -lt $MinimumVersion) {
        $detail = "$detail The minimum override of vmx-$MinimumVersion requires ESX $RequiredRelease or later. The recorded host runs ESX $($Placement.Release) and supports up to vmx-$maximum."
    }
    return [PSCustomObject]@{
        HostName = $VM.Name
        ClusterId = $Placement.ClusterId
        ClusterName = $Placement.Cluster ?? 'VMs outside known clusters'
        Status = $status
        'VM ID' = $VM.Id
        'Power State' = $VM.PowerState
        'Virtual Hardware' = $VM.HardwareVersion
        'Recorded ESX Host' = $Placement.Name
        'ESX Release' = $Placement.Release
        'Host Maximum' = $(if ($maximum) { "vmx-$maximum" } else { 'Unverified' })
        'Requested Minimum' = "vmx-$MinimumVersion"
        'Effective Minimum' = $(if ($effective) { "vmx-$effective" } else { 'Unverified' })
        Detail = $detail
    }
}
function Get-VcfUpgradePrecheckVmHardwareDomainOutcome {
    <#
        .SYNOPSIS
        Assesses VM compatibility levels for one vCenter.
        .DESCRIPTION
        Excludes vCLS VMs and compares each in-scope VM with a threshold capped at its host's maximum.
        .PARAMETER Compatibility
        Bundled compatibility levels and their minimum ESX releases.
        .PARAMETER MinimumVersion
        Requested minimum virtual hardware version.
        .PARAMETER Context
        Optional scan context for sharing a successful VM inventory with the companion check.
        .PARAMETER Server
        Connected vCenter FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckVmHardwareDomainOutcome -Compatibility $catalog -MinimumVersion 22 -Server 'vc.example.com'
        .NOTES
        Uses the current host placement recorded by vCenter, including for powered-off VMs.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Compatibility,
        [Parameter()] [AllowNull()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$MinimumVersion,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $scanFloor = [Version]$Compatibility.minimumScanEsx
    $verifiedFamily = [Version]$Compatibility.maximumVerifiedEsxFamily
    $baseline = $Compatibility.defaultVersion
    $levels = @($Compatibility.versions | Sort-Object -Property version -Descending)
    $knownVersions = [Int[]]$levels.version
    $requiredRelease = ($levels | Where-Object { $_.version -eq $MinimumVersion }).minimumEsx
    $clusterById = @{}
    $clusters = Get-View -ViewType ClusterComputeResource -Server $Server -Property Name -ErrorAction Stop
    foreach ($group in ($clusters | Group-Object -Property Name)) {
        foreach ($cluster in $group.Group) {
            $id = $cluster.MoRef.Value
            $clusterById[$id] = if ($group.Count -gt 1) { "$($cluster.Name) ($id)" } else { $cluster.Name }
        }
    }
    $hostById = @{}
    $maximumByRelease = @{}
    Get-View -ViewType HostSystem -Server $Server -Property Name, Parent, Summary.Config.Product.Version -ErrorAction Stop | ForEach-Object {
        $hostId = [String]$_.MoRef.Value
        if (-not $hostId) { return }
        $hostVersion = $null
        $release = [String]$_.Summary.Config.Product.Version
        if ($release -match '^\d+\.\d+$') { $release = "$release.0" }
        $parentId = [String]$_.Parent.Value
        if ($hostById.ContainsKey($hostId)) {
            $existing = $hostById[$hostId]
            if ($existing.Name -cne $_.Name -or $existing.Release -cne $release -or $existing.ParentId -cne $parentId) {
                $hostById[$hostId] = [PSCustomObject]@{ Ambiguous = $true }
            }
            return
        }
        $maximum = $null
        $parsed = [Version]::TryParse($release, [Ref]$hostVersion)
        $beyondCatalog = $parsed -and ([Version]::new($hostVersion.Major, $hostVersion.Minor) -gt $verifiedFamily)
        if ($parsed -and -not $beyondCatalog -and $hostVersion -ge $scanFloor) {
            if (-not $maximumByRelease.ContainsKey($release)) {
                $maximumByRelease[$release] = ($levels | Where-Object { [Version]$_.minimumEsx -le $hostVersion } | Select-Object -First 1).version
            }
            $maximum = $maximumByRelease[$release]
        }
        $hostById[$hostId] = [PSCustomObject]@{
            Name = $_.Name
            ParentId = $parentId
            Release = $release
            Maximum = $maximum
            ClusterId = $(if ($clusterById.ContainsKey($parentId)) { $parentId })
            Cluster = $clusterById[$parentId]
            BeyondCatalog = $beyondCatalog
            OutsideScope = ($null -ne $hostVersion -and $hostVersion -lt $scanFloor)
        }
    }

    $counts = @{ Fail = 0; Warning = 0; Capped = 0; OutsideScope = 0; Vcls = 0 }
    $details = [Collections.Generic.List[PSObject]]::new()
    $coverage = @{}
    Get-VcfUpgradePrecheckVmCompatibilityInventory -Context $Context -Coverage $coverage -Mode Hardware -Server $Server | ForEach-Object {
        $vm = $_
        if ($vm.IsVcls) {
            $counts.Vcls++
            return
        }
        $placement = $hostById[[String]$vm.HostId]
        if ($placement.OutsideScope) {
            $counts.OutsideScope++
            return
        }
        $row = Get-VcfUpgradePrecheckVmHardwareDetail -Baseline $baseline -KnownVersions $knownVersions -MinimumVersion $MinimumVersion -Placement $placement -RequiredRelease $requiredRelease -VM $vm
        if ($row.Status -ne 'Pass') { $counts[$row.Status]++ }
        if ($placement.Maximum -and $placement.Maximum -lt $MinimumVersion) { $counts.Capped++ }
        $details.Add($row)
    }
    $skipReasonTag = ''
    $summary = if ($details.Count -eq 1) { 'Assessed 1 VM.' } else { "Assessed $($details.Count) VMs." }
    $status = if ($counts.Fail) { 'Fail' } elseif ($counts.Warning -or $counts.Capped) { 'Warning' } else { 'Pass' }
    if (-not $details.Count) {
        $status = 'Skipped'
        $skipReasonTag = 'No visible VMs'
        $summary = 'vCenter returned no visible VMs other than templates.'
        if ($counts.OutsideScope) {
            $skipReasonTag = 'VM hosts outside scan scope'
            $summary = "All remaining VMs were on hosts older than ESX $scanFloor."
        } elseif ($counts.Vcls) {
            $skipReasonTag = 'Only vCLS VMs'
            $summary = 'vCenter returned only vCLS VMs after excluding templates.'
        }
    }
    if ($counts.Capped) { $summary = "$summary Host limits lowered the check minimum for $($counts.Capped) VMs." }
    if ($counts.OutsideScope -and $details.Count) { $summary = "$summary Excluded $($counts.OutsideScope) VMs on hosts older than ESX $scanFloor." }
    if ($coverage.PageError) {
        $status = 'Error'
        $summary = "VM inventory was incomplete after a page request failed. $($coverage.PageError) Findings for the $($details.Count) collected VM(s) are shown."
    }
    if ($status -eq 'Pass') { $summary = "$summary The check found no VM hardware issues." }
    $scanMinimum = if ($MinimumVersion -eq $baseline) {
        "The default minimum is vmx-$baseline."
    } else {
        "Your minimum override is vmx-$MinimumVersion (default vmx-$baseline)."
    }
    return [PSCustomObject]@{
        Status = $status
        Detail = "$scanMinimum $summary"
        HostDetails = $details.ToArray()
        HostDetailsLabel = 'VMs'
        SkipReasonTag = $skipReasonTag
    }
}
function Test-VcfVcenterVmHardwareCompatibility {
    <#
        .SYNOPSIS
        Checks virtual hardware compatibility for each selected workload domain.
        .DESCRIPTION
        Defaults to the ESX 9.1 baseline and uses the bundled compatibility catalog for host limits.
        .PARAMETER Context
        Scan context with the selected vCenters.
        .PARAMETER DisplayName
        Optional report name override.
        .PARAMETER MinimumVersion
        Requested minimum hardware version. Zero uses the bundled default.
        .EXAMPLE
        Test-VcfVcenterVmHardwareCompatibility -Context $context -MinimumVersion 22
        .NOTES
        This check reads inventory through vCenter.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$MinimumVersion = 0
    )

    $catalogPath = Join-Path -Path $PSScriptRoot -ChildPath '../../../Data/VirtualHardwareCompatibility.json'
    $compatibility = Get-Content -LiteralPath $catalogPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if (-not $MinimumVersion) { $MinimumVersion = $compatibility.defaultVersion }
    if ($MinimumVersion -notin $compatibility.versions.version) {
        throw [System.ArgumentOutOfRangeException]::new('MinimumVersion', $MinimumVersion, 'Select a virtual hardware version from the bundled compatibility catalog.')
    }
    Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_vm_hardware_compatibility' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        Get-VcfUpgradePrecheckVmHardwareDomainOutcome -Context $Context -Compatibility $compatibility -MinimumVersion $MinimumVersion -Server $VCenterFqdn
    }
}
#endregion
