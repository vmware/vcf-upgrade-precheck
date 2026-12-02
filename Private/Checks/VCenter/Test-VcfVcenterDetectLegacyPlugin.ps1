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
function Get-VcfRecoveryPluginVersionGuidance {
    <#
        .SYNOPSIS
        Provides release-aware review guidance without inferring target compatibility.
        .DESCRIPTION
        Uses documented SRM service-version families and vendor release references. Plugin versions are not assumed to be appliance or splitter builds.
        .PARAMETER Product
        Identified recovery product family.
        .PARAMETER Version
        Parsed registered extension version.
        .EXAMPLE
        Get-VcfRecoveryPluginVersionGuidance -Product 'SRM / Live Site Recovery' -Version ([Version]'9.0.4.0')
        .NOTES
        No installed/target pair is certified and no extension removal is prescribed.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SRM / Live Site Recovery','Dell RecoverPoint for VMs')] [String]$Product,
        [Parameter(Mandatory = $true)] [Version]$Version
    )

    if ($Product -eq 'Dell RecoverPoint for VMs') { return 'Review this exact registered plugin version against Dell release notes and its interoperability matrix. Confirm appliance and ESX splitter releases separately; registration alone does not establish their versions or require removal.' }
    if ($Version.Major -eq 9 -and $Version.Minor -eq 0 -and $Version.Build -eq 3) { return 'The 9.0.3 service-version family is associated with a withdrawn Live Recovery release. Verify the appliance build and supported replacement path in KB313905 and KB383767 before upgrading; registration alone does not establish target compatibility.' }
    if ($Version.Major -eq 9 -and $Version.Minor -eq 0 -and $Version.Build -in @(4,5)) { return 'KB313905 maps these service-version families to unified Live Recovery appliance releases. Confirm the exact appliance build and target vCenter pair in the interoperability matrix; the SRM registration name does not establish end of life.' }
    return 'Map the exact registered service version to its appliance release/build using KB313905, then review the supported upgrade path, target vCenter pair, replication and storage-adapter dependencies using KB383767 and the interoperability matrix.'
}
function Get-VcfRecoveryPluginRegistrationRow {
    <#
        .SYNOPSIS
        Identifies one recovery registration using documented keys and bounded label evidence.
        .DESCRIPTION
        Recognizes the default SRM key, documented hyphen-suffixed custom keys and the exact RecoverPoint key. Exact product labels on other keys remain unverified candidates, not silently ignored or treated as proven identities.
        .PARAMETER Extension
        One native Extension record.
        .PARAMETER Index
        Position in the observed inventory.
        .EXAMPLE
        Get-VcfRecoveryPluginRegistrationRow -Extension $extension -Index 1
        .NOTES
        Returns only scalar evidence; HCX and unrelated substring matches are excluded.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Extension,
        [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$Index
    )

    $key=[String]$Extension.Key
    $label='';$versionText=''
    if ($Extension.Description.Label -is [String]) { $label=$Extension.Description.Label }
    if ($Extension.Version -is [String]) { $versionText=$Extension.Version }
    $product='';$identity=''
    if ($key -ceq 'com.vmware.vcDr') { $product='SRM / Live Site Recovery';$identity='Default SRM key' }
    elseif ($key -cmatch '^com\.vmware\.vcDr-[A-Za-z0-9][A-Za-z0-9._-]*$') { $product='SRM / Live Site Recovery';$identity='Documented custom SRM key family' }
    elseif ($key -ceq 'com.emc.recoverpoint.vwc') { $product='Dell RecoverPoint for VMs';$identity='Exact RecoverPoint key' }
    elseif ($label.Trim() -in @('Site Recovery Manager','VMware vCenter Site Recovery Manager','VMware Site Recovery Manager','VMware Live Site Recovery','VMware Live Recovery','VCF Protection and Recovery','RecoverPoint','RecoverPoint for VMs','Dell RecoverPoint for VMs','RecoverPoint for Virtual Machines','Dell EMC RecoverPoint for VMs','Dell RecoverPoint for Virtual Machines') -or $key -ieq 'com.vmware.vcDr' -or $key -ieq 'com.emc.recoverpoint.vwc') { $product='Unverified recovery registration';$identity='Product label or noncanonical key requires confirmation' }
    else { return $null }
    $row=[PSCustomObject]@{RegistrationIndex=$Index;Plugin=$product;Key=$key;Description=$label;Version=$versionText;IdentityEvidence=$identity;Compatibility='Not assessed';Status='Fail';Guidance='Confirm this extension identity against its vendor registration before assessing compatibility.'}
    if ($product -eq 'Unverified recovery registration') { return $row }
    $version=$null
    $family=($versionText -split '\.' | Select-Object -First 3) -join '.'
    if ([String]::IsNullOrWhiteSpace($label) -or $versionText -notmatch '^\d+(?:\.\d+)+$' -or -not [Version]::TryParse($family,[Ref]$version)) { $row.Guidance='Registered product identity is recognized, but description or a usable dot-separated version is missing. Restore complete registration metadata before reviewing compatibility.'; return $row }
    $row.Status='Warning'
    $row.Guidance=Get-VcfRecoveryPluginVersionGuidance -Product $product -Version $version
    return $row
}
function Get-VcfRecoveryPluginInventoryOutcome {
    <#
        .SYNOPSIS
        Preserves every relevant extension and reports incomplete inventory independently.
        .DESCRIPTION
        Rejects empty or malformed inventory as uncertain evidence. Duplicate case-sensitive keys cannot identify distinct instances; known registrations remain visible beside collection errors.
        .PARAMETER Extensions
        Complete observed ExtensionManager snapshot.
        .EXAMPLE
        Get-VcfRecoveryPluginInventoryOutcome -Extensions $extensions
        .NOTES
        An absence result describes registered extensions only, not deployed recovery appliances or recoverability.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowNull()] [Object[]]$Extensions
    )

    $counts=[Collections.Generic.Dictionary[String,Int]]::new([StringComparer]::Ordinal)
    foreach ($extension in $Extensions) {
        if ($null -ne $extension -and $extension.Key -is [String] -and -not [String]::IsNullOrWhiteSpace($extension.Key)) {
            if (-not $counts.ContainsKey($extension.Key)) { $counts[$extension.Key]=0 }
            $counts[$extension.Key]++
        }
    }
    $rows=[Collections.Generic.List[Object]]::new()
    $index=0
    foreach ($extension in $Extensions) {
        $index++
        if ($null -eq $extension -or $extension.Key -isnot [String] -or [String]::IsNullOrWhiteSpace($extension.Key) -or $extension.Key -cmatch '[\x00-\x1f\x7f-\uffff,/\\#+><=;"]') {
            $rows.Add([PSCustomObject]@{RegistrationIndex=$index;Plugin='Inventory coverage';Key='';Description='';Version='';IdentityEvidence='Unavailable';Compatibility='Not assessed';Status='Fail';Guidance='An extension record has no usable identity; relevant registrations cannot be excluded.'});continue
        }
        $row=Get-VcfRecoveryPluginRegistrationRow -Extension $extension -Index $index
        $incomplete=$extension.Description.Label -isnot [String] -or [String]::IsNullOrWhiteSpace($extension.Description.Label) -or $extension.Version -isnot [String] -or [String]::IsNullOrWhiteSpace($extension.Version)
        if ($counts[$extension.Key] -gt 1 -or $incomplete) {
            if ($null -eq $row) { $row=[PSCustomObject]@{RegistrationIndex=$index;Plugin='Inventory coverage';Key=[String]$extension.Key;Description='';Version='';IdentityEvidence='Incomplete';Compatibility='Not assessed';Status='Fail';Guidance=''} }
            $row.Status='Fail';$row.Guidance='Inventory contains duplicate extension identities or missing required description/version metadata; review the native registration snapshot.'
        }
        if ($null -ne $row) { $rows.Add($row) }
    }
    if ($index -eq 0) { return [PSCustomObject]@{Status='Fail';Detail='No readable extension inventory was returned; an empty response does not establish recovery-plugin absence.';Rows=@()} }
    if ($rows.Count -eq 0) { return [PSCustomObject]@{Status='Skipped';Detail='No recognized or label-identified recovery registrations were observed. This is not proof that recovery appliances are absent.';SkipReasonTag='No relevant legacy plugins registered';Rows=@()} }
    $status='Warning'
    if (@($rows | Where-Object Status -EQ Fail).Count) { $status='Fail' }
    return [PSCustomObject]@{Status=$status;Detail="Retained $($rows.Count) recovery-registration/coverage rows. Verify exact-version compatibility before changes; registration alone does not justify removal or establish end of life. Unknown evidence retains advisories.";Rows=$rows.ToArray()}
}
function Test-VcfVcenterDetectLegacyPlugin {
    <#
        .SYNOPSIS
        Inventories recovery extensions for version-specific compatibility review.
        .DESCRIPTION
        Reuses the owning vCenter's ExtensionManager snapshot, retains every relevant registration and distinguishes missing evidence from an advisory. No product-removal or target-support verdict is inferred from presence alone.
        .PARAMETER Context
        Current owning-manager context and selected-domain scope.
        .PARAMETER DisplayName
        Optional display name override.
        .EXAMPLE
        Test-VcfVcenterDetectLegacyPlugin -Context $context
        .NOTES
        Read-only registration inventory; existing HCX detection remains separate. Does not unregister extensions or inspect recovery plans, pairing, replication or backups.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_detect_legacy_plugin' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context,$VCenterFqdn)
        try {
            $extensions=@(Get-VcfUpgradePrecheckVCenterExtension -Context $Context -Server $VCenterFqdn)
            Get-VcfRecoveryPluginInventoryOutcome -Extensions $extensions
        } catch { [PSCustomObject]@{Status='Fail';Detail='Could not read complete recovery-extension evidence from the selected vCenter; verify connection and ExtensionManager read permissions.';Rows=@()} }
    }
}
