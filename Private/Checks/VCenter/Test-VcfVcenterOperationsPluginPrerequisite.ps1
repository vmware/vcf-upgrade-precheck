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
#region Operations extension prerequisite
function Get-VcfUpgradePrecheckOperationsPluginApplicability {
    <#
        .SYNOPSIS
        Evaluates native Operations extension validator applicability.
        .DESCRIPTION
        Uses an independently verified complete extraArgs projection. Preserves Java ordinal string comparison and exact disabled spelling; absent runtime configuration remains unknown.
        .PARAMETER NativeExtraArgs
        Verified native upgradeComponent, upgradeVersion and optional disabled entries.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPluginApplicability -NativeExtraArgs @{upgradeComponent='VCENTER';upgradeVersion='9.0.0.0'}
        .NOTES
        Installed component versions do not establish the selected upgrade target.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$NativeExtraArgs
    )

    $result=[PSCustomObject]@{Status='Fail';Component='';Version='';Detail='Verified native validator extraArgs are unavailable; supply the complete deployed configuration and selected upgrade target.'}
    if ($null -eq $NativeExtraArgs) { return $result }
    if ($NativeExtraArgs.ContainsKey('disabled') -and @($NativeExtraArgs.Keys) -cnotcontains 'disabled') { $result.Detail='Native disabled key casing is invalid.';return $result }
    if ($NativeExtraArgs.ContainsKey('disabled')) {
        if ($NativeExtraArgs.disabled -isnot [String]) { $result.Detail='Native disabled evidence must be a string from the verified configuration.';return $result }
        if ($NativeExtraArgs.disabled -ceq 'true') { $result.Status='Skipped';$result.Detail='Native Operations extension validator is explicitly disabled.';return $result }
    }
    $minimums=@{SDDC_MANAGER='9.0.0.0';VCENTER='9.0.0.0';HOST='9.0.0';NSX_T_MANAGER='9.0.0.0.0'}
    $component=$NativeExtraArgs.upgradeComponent
    $version=$NativeExtraArgs.upgradeVersion
    if (@($NativeExtraArgs.Keys) -cnotcontains 'upgradeComponent' -or @($NativeExtraArgs.Keys) -cnotcontains 'upgradeVersion' -or $component -isnot [String] -or $component -cnotin @('SDDC_MANAGER','VCENTER','HOST','NSX_T_MANAGER') -or $version -isnot [String] -or $version -notmatch '^\d+\.\d+\.\d+(?:\.\d+){0,3}$') {
        $result.Detail='A supported exact native upgradeComponent and numeric upgradeVersion are required.';return $result
    }
    $result.Component=$component;$result.Version=$version
    $comparison=[String]::CompareOrdinal($version,$minimums[$component])
    $result.Status='Pass';$result.Detail='Selected target requires the management vCenter Operations extension prerequisite.'
    if ($comparison -lt 0 -or ($component -ceq 'SDDC_MANAGER' -and $comparison -eq 0)) {
        $result.Status='Skipped';$result.Detail='Selected target is outside the native Operations extension validator gate (ordinal string comparison).'
    }
    return $result
}
function Get-VcfUpgradePrecheckOperationsPluginManagementTarget {
    <#
        .SYNOPSIS
        Resolves one management vCenter from its owning manager.
        .DESCRIPTION
        Uses one bounded complete domain list with an explicit owner connection. Rejects duplicate management domains, multiple vCenters and cached identity disagreement.
        .PARAMETER Context
        Connected owning-manager context.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPluginManagementTarget -Context $context
        .NOTES
        Workload-domain selection does not replace the management dependency target.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $connection=$Context.SddcManagerConnection
    $uri=$null
    if ($null -eq $connection -or @($connection).Count -ne 1 -or -not [Uri]::TryCreate([String]$connection.ServiceUri,[UriKind]::Absolute,[Ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host.TrimEnd('.') -ine ([String]$Context.SddcManagerFqdn).TrimEnd('.')) {
        throw [IO.InvalidDataException]::new('A unique HTTPS owning-manager connection is required.')
    }
    $page=Invoke-VcfGetDomains -Server $connection -ErrorAction Stop
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
    $domains=@($page.Elements | Where-Object { $_.Type -ceq 'MANAGEMENT' })
    if ($domains.Count -ne 1 -or @($domains[0].VCenters).Count -ne 1) { throw [IO.InvalidDataException]::new('A unique management domain and vCenter are required.') }
    $fqdn=$domains[0].VCenters[0].Fqdn
    if ($fqdn -isnot [String] -or $fqdn -notmatch '^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$' -or $fqdn -notmatch '\.') { throw [IO.InvalidDataException]::new('The management vCenter identity is unavailable.') }
    if ($Context.ManagementVCenterFqdn -and ([String]$Context.ManagementVCenterFqdn).TrimEnd('.') -ine $fqdn.TrimEnd('.')) { throw [IO.InvalidDataException]::new('Cached management vCenter identity conflicts with owning-manager inventory.') }
    return $fqdn
}
function Get-VcfUpgradePrecheckOperationsPluginInventoryOutcome {
    <#
        .SYNOPSIS
        Evaluates Operations registrations in a shared management vCenter snapshot.
        .DESCRIPTION
        Uses the native pre-8.0.1 alternative local keys or modern remote key. Preserves ordinal version comparison, duplicate rows and independent inventory uncertainty.
        .PARAMETER Extensions
        Complete ExtensionManager snapshot.
        .PARAMETER VcenterVersion
        Actual management vCenter version.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsPluginInventoryOutcome -Extensions $extensions -VcenterVersion '8.0.3.0'
        .NOTES
        Unknown evidence is Fail, deliberately more conservative than the native Warning.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Extensions,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$VcenterVersion
    )

    $rows=[Collections.Generic.List[Object]]::new()
    $outcome=[PSCustomObject]@{Status='Fail';Detail='Complete management vCenter extension and version evidence is required.';Rows=@()}
    if ($VcenterVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+){0,3}$' -or $Extensions.Count -eq 0 -or $Extensions.Count -gt 1000) { return $outcome }
    $keys=@('com.vmware.vrops.ui')
    if ([String]::CompareOrdinal($VcenterVersion,'8.0.1') -lt 0) { $keys=@('com.vmware.vrops','com.vmware.vcops') }
    $uncertain=$false
    $counts=[Collections.Generic.Dictionary[String,Int]]::new([StringComparer]::Ordinal)
    foreach ($extension in $Extensions) {
        if ($null -eq $extension -or $extension.Key -isnot [String] -or [String]::IsNullOrWhiteSpace($extension.Key) -or $extension.Key -cmatch '[\s\x00-\x1f\x7f-\uffff,/\\#+><=;"]') { $uncertain=$true;continue }
        if (-not $counts.ContainsKey($extension.Key)) { $counts[$extension.Key]=0 }
        $counts[$extension.Key]++
        if ($extension.Key -cnotin $keys) { continue }
        $version='';$status='Fail';$detail='Registered extension version is unavailable or malformed.'
        if ($extension.Version -is [String]) { $version=$extension.Version }
        if ($version -match '^\d+\.\d+\.\d+(?:\.\d+){0,3}$') {
            $status='Warning';$detail='Registered extension is below the native 9.0.0 minimum (ordinal string comparison).'
            if ([String]::CompareOrdinal($version,'9.0.0') -ge 0) { $status='Pass';$detail='Registered extension satisfies the native 9.0.0 minimum (ordinal string comparison).' }
        }
        $rows.Add([PSCustomObject]@{Key=$extension.Key;Version=$version;MinimumVersion='9.0.0';Status=$status;Detail=$detail})
    }
    foreach ($row in $rows) {
        if ($counts[$row.Key] -gt 1) { $row.Status='Fail';$row.Detail='Duplicate extension key prevents a unique registered-version decision.' }
    }
    foreach ($count in $counts.Values) { if ($count -gt 1) { $uncertain=$true } }
    if ($rows.Count -eq 0) {
        $missingStatus='Warning';$missingDetail='No applicable Operations extension is registered in the complete snapshot.'
        if ($uncertain) { $missingStatus='Fail';$missingDetail='Incomplete extension identities prevent proving whether an applicable registration exists.' }
        $rows.Add([PSCustomObject]@{Key=($keys -join ' OR ');Version='';MinimumVersion='9.0.0';Status=$missingStatus;Detail=$missingDetail})
    }
    if ($uncertain) { $rows.Add([PSCustomObject]@{Key='Inventory coverage';Version='';MinimumVersion='9.0.0';Status='Fail';Detail='Malformed or duplicate extension identities prevent a complete inventory decision.'}) }
    $outcome.Status='Warning'
    if (@($rows | Where-Object Status -EQ Pass).Count) { $outcome.Status='Pass' }
    if (@($rows | Where-Object Status -EQ Fail).Count) { $outcome.Status='Fail' }
    $outcome.Detail='Management vCenter Operations extension prerequisite; legacy local keys are alternatives. Registration version is distinct from Operations appliance version. Unknown evidence remains Fail.'
    $outcome.Rows=$rows.ToArray()
    return $outcome
}
function Test-VcfVcenterOperationsPluginPrerequisite {
    <#
        .SYNOPSIS
        Checks the management vCenter Operations extension upgrade prerequisite.
        .DESCRIPTION
        Reuses the shared extension snapshot after verifying owning-manager scope and native target applicability. Missing or old registrations warn; uncertain evidence reports Fail.
        .PARAMETER Context
        Connected owning-manager context.
        .PARAMETER DisplayName
        Optional report title.
        .PARAMETER NativeExtraArgs
        Independently verified complete deployed native extraArgs, including selected upgradeComponent and upgradeVersion. Omitted disabled means absent in that verified configuration; exact string true skips. When omitted, the selected vCenter upgrade target resolved from VcfDestinationRelease is used with the validator enabled.
        .PARAMETER VcfDestinationRelease
        Selected modern vCenter family (for example 9.1.0), concrete version or latest.
        .EXAMPLE
        Test-VcfVcenterOperationsPluginPrerequisite -Context $context -NativeExtraArgs @{upgradeComponent='VCENTER';upgradeVersion='9.0.0.0'}
        .NOTES
        Read-only. Does not discover deployed extraArgs or infer registration from appliance inventory. Java string comparisons are retained, including multi-digit-major behavior.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName='',
        [Parameter()] [AllowNull()] [Hashtable]$NativeExtraArgs,
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $started=Get-Date
    $checkId='vcenter_operations_plugin_prerequisite'
    $catalog=(Get-VcfUpgradePrecheckCatalog)[$checkId]
    if (-not $DisplayName) { $DisplayName=$catalog.displayName }
    if ($null -eq $NativeExtraArgs -and $Context.Mode -ceq 'VCF9') {
        $target=$VcfDestinationRelease
        if ($target -ceq 'latest' -or $target -match '^\d+\.\d+\.\d+$') { $target=Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $target }
        if ($target -is [String]) { $NativeExtraArgs=@{upgradeComponent='VCENTER';upgradeVersion=$target} }
    }
    $gate=Get-VcfUpgradePrecheckOperationsPluginApplicability -NativeExtraArgs $NativeExtraArgs
    $status=$gate.Status;$detail=$gate.Detail;$rows=@();$fqdn='';$vcVersion=''
    if ($Context.Mode -cne 'VCF9') { $status='Skipped';$detail='This prerequisite applies to VCF 9 environments only.' }
    elseif ($status -eq 'Pass') {
        try {
            $fqdn=Get-VcfUpgradePrecheckOperationsPluginManagementTarget -Context $Context
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $fqdn
            $product=@(Invoke-GetSystemVersion -Server $fqdn -ErrorAction Stop)
            if ($product.Count -ne 1 -or $product[0].Version -isnot [String]) { throw [IO.InvalidDataException]::new('Management vCenter version is unavailable.') }
            $vcVersion=$product[0].Version
            if ($vcVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+){0,3}$') { throw [IO.InvalidDataException]::new('Management vCenter version is malformed.') }
            $extensions=@(Get-VcfUpgradePrecheckVCenterExtension -Context $Context -Server $fqdn)
            $outcome=Get-VcfUpgradePrecheckOperationsPluginInventoryOutcome -Extensions $extensions -VcenterVersion $vcVersion
            $status=$outcome.Status;$detail=$outcome.Detail;$rows=@($outcome.Rows)
        } catch { $status='Fail';$detail='Could not verify owning management vCenter identity, version or complete ExtensionManager inventory. Verify the owning connection and read permissions; no registration changes were performed.' }
    }
    if ($rows.Count -eq 0) { $rows=@([PSCustomObject]@{Key='Applicability or inventory coverage';Version='';MinimumVersion='9.0.0';Status=$status;Detail=$detail}) }
    foreach ($row in $rows) {
        $row | Add-Member -NotePropertyName ManagementVcenter -NotePropertyValue $fqdn
        $row | Add-Member -NotePropertyName VcenterVersion -NotePropertyValue $vcVersion
        $row | Add-Member -NotePropertyName UpgradeComponent -NotePropertyValue $gate.Component
        $row | Add-Member -NotePropertyName UpgradeVersion -NotePropertyValue $gate.Version
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -DisplayName $DisplayName -Status $status -Blocking:$false -TargetComponent $fqdn -TargetType vCenter `
        -Detail $detail -Rows $rows -SkipReasonTag 'Validator not applicable' -ValidationCriteria $catalog.validationCriteria -Remediation $catalog.remediation -StartedAt $started -CompletedAt (Get-Date)
}
#endregion
