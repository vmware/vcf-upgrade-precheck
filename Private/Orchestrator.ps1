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
#region Orchestrator

function Get-VcfUpgradePrecheckAreaOrderedCheck {

    <#
        .SYNOPSIS
        Sorts checks by area in a defined order (Aria Suite, ESX, NSX, SDDC Manager, vCenter, vSAN, then others).

        .DESCRIPTION
        Takes an array of check objects and returns them sorted by area, with a predefined
        area order. Checks are grouped by component area and run sequentially, improving
        readability and making it easier to identify which component is having issues.

        .PARAMETER Checks
        Array of check objects (from Resolve-VcfUpgradePrecheckCheckList).

        .OUTPUTS
        [Object[]] sorted checks.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Checks
    )

    $areaOrder = @('Aria Suite', 'ESX', 'NSX', 'SDDC Manager', 'vCenter', 'vSAN')
    $areaIndex = @{}
    for ($i = 0; $i -lt $areaOrder.Count; $i++) {
        $areaIndex[$areaOrder[$i]] = $i
    }

    return $Checks | Sort-Object {
        $index = $areaIndex[$_.Area]
        if ($null -eq $index) { [Int]::MaxValue } else { $index }
    }
}
function Get-VcfUpgradePrecheckAreaDisplayName {

    <#
        .SYNOPSIS
        Returns the display name for a check area.

        .PARAMETER Area
        The technical area name from a check object.

        .OUTPUTS
        [String] the friendly display name for the area.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Area
    )

    $displayNames = @{
        'Aria Suite'      = 'Aria Suite'
        'ESX'             = 'ESX'
        'NSX'             = 'NSX'
        'SDDC Manager'    = 'SDDC Manager'
        'vCenter'         = 'vCenter'
        'vSAN'            = 'vSAN'
        'Sample'          = 'Sample'
    }

    return $displayNames[$Area] ?? $Area
}
function Resolve-VcfUpgradePrecheckWarningThresholdOverride {

    <#
        .SYNOPSIS
        Returns the advanced-setting expiration warning threshold that applies to a check, if any.

        .DESCRIPTION
        Maps a check ID to its expiration category (Password, Certificate, or License) and returns
        the matching override when it differs from the category default: 30 days for passwords,
        45 for certificates, and 90 for licenses. Returns $null for a check outside those
        categories or when no override applies, so the check keeps its own default.

        .PARAMETER CheckId
        The check ID from the catalog.

        .PARAMETER PasswordWarningThresholdDays
        Override for every password expiration check. 0 means no override.

        .PARAMETER CertificateWarningThresholdDays
        Override for every certificate expiration check, from 31 to 365 days. 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.

        .PARAMETER LicenseWarningThresholdDays
        Override for every license expiration check, from 90 to 365 days. 0 keeps the default of 90.

        .OUTPUTS
        [PSCustomObject] with Category, Days, and DefaultDays properties, or $null.

        .EXAMPLE
        Resolve-VcfUpgradePrecheckWarningThresholdOverride -CheckId 'sddc_check_license_key' -LicenseWarningThresholdDays 120

        .NOTES
        Zero selects the category default; explicit certificate and license overrides cannot reduce it.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $false)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0
    )

    $categoryByCheckId = @{
        'vcenter_root_credentials_validity'        = 'Password'
        'vcenter_password_policy_expiry'           = 'Password'
        'nsxt_password_expiration'                 = 'Password'
        'sddc_root_password_expiration'            = 'Password'
        'vrslcm_root_password_expiration'          = 'Password'
        'aria_ops_root_password_expiration'        = 'Password'
        'aria_ops_for_logs_root_password_expiration' = 'Password'
        'aria_automation_root_password_expiration' = 'Password'
        'sddc_certificate_expiration'              = 'Certificate'
        'vcf_management_https_certificate'        = 'Certificate'
        'fleet91_certificate_inventory'           = 'Certificate'
        'vcf_automation_certificate_expiration'    = 'Certificate'
        'nsxt_certificate_expiration'               = 'Certificate'
        'vcenter_verify_certificate_expirationdate' = 'Certificate'
        'aria_ops_certificate_expiration'          = 'Certificate'
        'aria_ops_for_logs_certificate_expiration' = 'Certificate'
        'aria_automation_certificate_expiration'   = 'Certificate'
        'aria_ops_for_networks_certificate_expiration' = 'Certificate'
        'sddc_check_license_key'                   = 'License'
        'ops_certificate_expiration'              = 'Certificate'
        'ops_license_manager'                     = 'License'
        'aria_ops_license'                         = 'License'
        'aria_ops_for_logs_license'                = 'License'
        'aria_ops_for_networks_password_expiration' = 'Password'
        'vidm_account_password_expiration'         = 'Password'
        'vidm_root_password_expiration'            = 'Password'
        'vidm_https_certificate_expiration'        = 'Certificate'
        'aria_ops_for_networks_license'            = 'License'
        'aria_automation_licensing'                = 'License'
    }
    $category = $categoryByCheckId[$CheckId]
    if (-not $category) {
        return $null
    }

    $defaultDays = switch ($category) {
        'Password' { 30 }
        'Certificate' { 45 }
        'License' { 90 }
    }
    $days = switch ($category) {
        'Password'    { $PasswordWarningThresholdDays }
        'Certificate' { $CertificateWarningThresholdDays }
        'License'     { $LicenseWarningThresholdDays }
    }
    if ($days -le 0 -or $days -eq $defaultDays) {
        return $null
    }

    return [PSCustomObject]@{ Category = $category; Days = $days; DefaultDays = $defaultDays }
}
function Add-VcfUpgradePrecheckWarningThresholdNote {

    <#
        .SYNOPSIS
        Appends a note to each completed result stating that a custom warning threshold applied.

        .DESCRIPTION
        Skipped and Error results are left unchanged, since they did not evaluate the threshold.

        .PARAMETER Result
        The check result objects to annotate.

        .PARAMETER Override
        The override returned by Resolve-VcfUpgradePrecheckWarningThresholdOverride.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Result,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Override
    )

    $categoryText = $Override.Category.ToLowerInvariant()
    $note = "Custom $categoryText expiration warning threshold of $($Override.Days) day(s) applied (default $($Override.DefaultDays)), set under Advanced Settings."
    foreach ($resultItem in $Result) {
        if ($resultItem.Status -in @('Skipped', 'Error')) {
            continue
        }
        $resultItem.Detail = if ([String]::IsNullOrWhiteSpace($resultItem.Detail)) { $note } else { "$($resultItem.Detail) $note" }
    }
}
function Resolve-VcfUpgradePrecheckMemoryThresholdOverride {

    <#
        .SYNOPSIS
        Returns the advanced-setting memory utilization thresholds that apply to a check, if any.

        .DESCRIPTION
        Applies only to the ESX Host Memory Utilization check. A value of 0 for either percentage
        means that threshold is not overridden and keeps its built-in default (80 warning, 95
        critical). Returns $null when the check is not the memory check, when both effective values
        equal the defaults, or when the effective warning is not lower than the critical threshold
        (logged, and the check keeps its defaults).

        .PARAMETER CheckId
        The check ID from the catalog.

        .PARAMETER MemoryWarningThresholdPercent
        Override for the YELLOW memory utilization percentage. 0 means no override.

        .PARAMETER MemoryCriticalThresholdPercent
        Override for the RED memory utilization percentage. 0 means no override.

        .OUTPUTS
        [PSCustomObject] with WarningPercent, CriticalPercent, DefaultWarningPercent, and
        DefaultCriticalPercent properties, or $null.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $false)] [Int]$MemoryWarningThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [Int]$MemoryCriticalThresholdPercent = 0
    )

    if ($CheckId -ne 'vcenter_check_hosts_memory_usage') {
        return $null
    }

    $defaultWarningPercent = 80
    $defaultCriticalPercent = 95
    $warningPercent = if ($MemoryWarningThresholdPercent -gt 0) { $MemoryWarningThresholdPercent } else { $defaultWarningPercent }
    $criticalPercent = if ($MemoryCriticalThresholdPercent -gt 0) { $MemoryCriticalThresholdPercent } else { $defaultCriticalPercent }
    if ($warningPercent -eq $defaultWarningPercent -and $criticalPercent -eq $defaultCriticalPercent) {
        return $null
    }
    if ($warningPercent -ge $criticalPercent) {
        Write-LogMessage -Type WARNING -Message "${CheckId}: ignoring memory threshold override (warning $warningPercent% must be lower than critical $criticalPercent%); using defaults of $defaultWarningPercent% and $defaultCriticalPercent%."
        return $null
    }

    return [PSCustomObject]@{
        WarningPercent         = $warningPercent
        CriticalPercent        = $criticalPercent
        DefaultWarningPercent  = $defaultWarningPercent
        DefaultCriticalPercent = $defaultCriticalPercent
    }
}
function Add-VcfUpgradePrecheckMemoryThresholdNote {

    <#
        .SYNOPSIS
        Appends a note to each completed result stating that custom memory thresholds applied.

        .DESCRIPTION
        Skipped and Error results are left unchanged, since they did not evaluate the thresholds.

        .PARAMETER Result
        The check result objects to annotate.

        .PARAMETER Override
        The override returned by Resolve-VcfUpgradePrecheckMemoryThresholdOverride.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Result,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Override
    )

    $note = "Custom memory utilization thresholds applied: warning at $($Override.WarningPercent)% (default $($Override.DefaultWarningPercent)%), critical at $($Override.CriticalPercent)% (default $($Override.DefaultCriticalPercent)%), set under Advanced Settings."
    foreach ($resultItem in $Result) {
        if ($resultItem.Status -in @('Skipped', 'Error')) {
            continue
        }
        $resultItem.Detail = if ([String]::IsNullOrWhiteSpace($resultItem.Detail)) { $note } else { "$($resultItem.Detail) $note" }
    }
}
function Initialize-VcfUpgradePrecheckVSphereRun {

    <#
        .SYNOPSIS
        Validates the vSphere run parameters and seeds the run context for a directly connected vCenter.

        .DESCRIPTION
        Builds the vCenter SSO, vCenter root and optional NSX Manager credentials from the supplied
        user names and SecureStrings and hands them to Initialize-VcfUpgradePrecheckVSphereContext. Throws
        when a required value is missing, so a misconfigured vSphere run fails before any check starts.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object to seed.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter to check.

        .PARAMETER VCenterUser
        vCenter SSO user name.

        .PARAMETER VCenterPassword
        Password for VCenterUser.

        .PARAMETER VCenterRootPassword
        Optional vCenter appliance root password for Guest OS checks.

        .PARAMETER SsoDomain
        SSO domain names to query for password expiry.

        .PARAMETER NsxManagerFqdn
        Optional NSX Manager FQDN.

        .PARAMETER NsxManagerUser
        NSX Manager user name, required with NsxManagerFqdn.

        .PARAMETER NsxManagerPassword
        NSX Manager password, required with NsxManagerFqdn.

        .OUTPUTS
        None. Mutates the supplied context.

        .EXAMPLE
        Initialize-VcfUpgradePrecheckVSphereRun -Context $context -VCenterFqdn 'vc01.example.com' -VCenterUser 'administrator@vsphere.local' -VCenterPassword $sso -VCenterRootPassword $root
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$VCenterPassword = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$VCenterRootPassword = $null,
        [Parameter(Mandatory = $false)] [String[]]$SsoDomain = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$NsxManagerPassword = $null
    )

    if ([String]::IsNullOrWhiteSpace($VCenterFqdn) -or [String]::IsNullOrWhiteSpace($VCenterUser) -or -not $VCenterPassword) {
        throw [System.ArgumentException]::new('A vSphere run requires VCenterFqdn, VCenterUser and VCenterPassword.')
    }

    $seedParams = @{
        Context               = $Context
        VCenterFqdn           = $VCenterFqdn
        VCenterCredential     = [PSCredential]::new($VCenterUser, $VCenterPassword)
        SsoDomain             = $SsoDomain
    }
    if ($VCenterRootPassword) {
        $seedParams['VCenterRootCredential'] = [PSCredential]::new('root', $VCenterRootPassword)
    }
    if (-not [String]::IsNullOrWhiteSpace($NsxManagerFqdn)) {
        if ([String]::IsNullOrWhiteSpace($NsxManagerUser) -or -not $NsxManagerPassword) {
            throw [System.ArgumentException]::new('NsxManagerUser and NsxManagerPassword are required when NsxManagerFqdn is supplied.')
        }
        $seedParams['NsxManagerFqdn'] = $NsxManagerFqdn
        $seedParams['NsxManagerCredential'] = [PSCredential]::new($NsxManagerUser, $NsxManagerPassword)
    }
    Initialize-VcfUpgradePrecheckVSphereContext @seedParams
}
function Test-VcfUpgradePrecheckVSphereCredential {

    <#
        .SYNOPSIS
        Verifies vSphere credentials before any check starts.

        .DESCRIPTION
        Logs in to vCenter with the SSO credential, probes the appliance through guest operations
        when a root credential is supplied, and logs in to NSX Manager when one is supplied.
        A rejected credential is reported as a failure. A root probe that cannot run for a reason
        unrelated to the password (VM not found, VMware Tools not running) is logged as a warning
        and not treated as a failure.

        When -OnPhase is supplied it is invoked as (Name, Status, ErrorMessage) once per verification
        up front with Status 'pending' and again as each one finishes with 'pass', 'fail' or 'skipped'.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object seeded by Initialize-VcfUpgradePrecheckVSphereContext.

        .PARAMETER OnPhase
        Optional script block receiving per-verification progress.

        .OUTPUTS
        [String[]] one message per failed verification; empty when all credentials are accepted.

        .EXAMPLE
        $failures = Test-VcfUpgradePrecheckVSphereCredential -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnPhase
    )

    $failures = [System.Collections.Generic.List[String]]::new()
    $vcenterFqdn = $Context.ManagementVCenterFqdn
    $vcenterPhase = "vCenter Authentication ($vcenterFqdn)"
    $rootPhase = "vCenter Root Authentication ($vcenterFqdn)"
    $nsxPhase = "NSX Manager Authentication ($($Context.NsxManagerFqdn))"
    $reportPhase = {
        Param ([String]$Name, [String]$Status, [String]$ErrorMessage)
        if ($OnPhase) { & $OnPhase $Name $Status $ErrorMessage }
    }

    & $reportPhase $vcenterPhase 'pending' $null
    if ($Context.VCenterRootCredential) { & $reportPhase $rootPhase 'pending' $null }
    if ($Context.NsxManagerFqdn) { & $reportPhase $nsxPhase 'pending' $null }

    $vcenterConnected = $false
    try {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
        $versionFailure = Get-VcfUpgradePrecheckVCenterMinimumVersionFailure -Fqdn $vcenterFqdn
        if ($versionFailure) { throw [System.InvalidOperationException]::new($versionFailure) }
        $vcenterConnected = $true
        Write-LogMessage -Type INFO -Message "vCenter SSO credential verified against `"$vcenterFqdn`"."
        & $reportPhase $vcenterPhase 'pass' $null
    } catch {
        $failures.Add("vCenter `"$vcenterFqdn`": $($_.Exception.Message)")
        & $reportPhase $vcenterPhase 'fail' $_.Exception.Message
    }

    if ($vcenterConnected -and $Context.VCenterRootCredential) {
        $vmName = ($vcenterFqdn -split '\.')[0]
        $rootProbe = Test-VcfUpgradePrecheckApplianceGuestOsCredential -VmName $vmName -VCenterFqdn $vcenterFqdn -Credential $Context.VCenterRootCredential
        if ($rootProbe.Success) {
            Write-LogMessage -Type INFO -Message $rootProbe.Detail
            & $reportPhase $rootPhase 'pass' $null
        } elseif ($rootProbe.ErrorCategory -eq 'GuestAuthenticationFailed') {
            $failures.Add("vCenter `"$vcenterFqdn`": the root password was rejected by the appliance. Correct `"Password for root (shell)`" under `"Enter the passwords for vCenter`".")
            & $reportPhase $rootPhase 'fail' 'The root password was rejected by the appliance. Correct "Password for root (shell)".'
        } else {
            Write-LogMessage -Type WARNING -Message "Could not verify the vCenter root password for `"$vmName`" - [$($rootProbe.ErrorCategory)] $($rootProbe.ErrorMessage)"
            & $reportPhase $rootPhase 'skipped' "Could not be verified ($($rootProbe.ErrorCategory)); the scan will attempt it."
        }
    } elseif ($Context.VCenterRootCredential) {
        & $reportPhase $rootPhase 'skipped' 'Not checked because the vCenter login failed.'
    }

    if ($Context.NsxManagerFqdn) {
        try {
            Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $Context.NsxManagerFqdn
            & $reportPhase $nsxPhase 'pass' $null
        } catch {
            $failures.Add($_.Exception.Message)
            & $reportPhase $nsxPhase 'fail' $_.Exception.Message
        }
    }

    return $failures.ToArray()
}
function ConvertFrom-VcfUpgradePrecheckCredentialJson {

    <#
        .SYNOPSIS
        Parses a browser-supplied credential JSON array, returning an empty array when it is blank or malformed.

        .DESCRIPTION
        The credential check scripts receive per-endpoint credentials as JSON environment variables.
        A malformed value is logged as a warning and treated as no credentials rather than aborting
        the whole check. The result is always an array; wrap the call in @() so an empty result
        stays an array at the call site.

        .PARAMETER Json
        The raw JSON text. Blank or null yields an empty array.

        .PARAMETER SourceName
        Name of the environment variable the JSON came from, used in the warning message.

        .OUTPUTS
        [Object[]]

        .EXAMPLE
        $entries = @(ConvertFrom-VcfUpgradePrecheckCredentialJson -Json $env:VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON -SourceName 'VCF_UPGRADE_PRECHECK_ARIAOPS_CREDENTIALS_JSON')
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [AllowEmptyString()] [String]$Json = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$SourceName
    )

    if ([String]::IsNullOrEmpty($Json)) {
        return @()
    }
    try {
        return @(ConvertFrom-Json -InputObject $Json -ErrorAction Stop)
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not parse ${SourceName}: $($_.Exception.Message)"
        return @()
    }
}
function Invoke-VcfUpgradePrecheckAriaEndpointProbe {

    <#
        .SYNOPSIS
        Connects to one Aria endpoint with the supplied credential and reports whether it was accepted.

        .DESCRIPTION
        Dispatches to the Connect-VcfUpgradePrecheck*Endpoint helper for the endpoint type, then reads the
        component version on a best-effort basis. A connection failure is returned in
        ErrorMessage rather than thrown.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER EndpointType
        One of AriaOperations, AriaAutomation, AriaOpsForLogs, AriaOpsForNetworks or Vidm.

        .PARAMETER Entry
        Object with Fqdn, Username and a plain-text Password.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check.

        .OUTPUTS
        [PSCustomObject] with Fqdn, Username, Success, Version, VersionError and ErrorMessage.

        .EXAMPLE
        $probe = Invoke-VcfUpgradePrecheckAriaEndpointProbe -Context $Context -EndpointType AriaOperations -Entry $entry -ConnectivityTimeoutSeconds 15
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('AriaOperations', 'AriaAutomation', 'AriaOpsForLogs', 'AriaOpsForNetworks', 'Vidm')] [String]$EndpointType,
        [Parameter(Mandatory = $true)] [PSObject]$Entry,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15
    )

    $probe = [PSCustomObject]@{ Fqdn = $Entry.Fqdn; Username = $Entry.Username; Success = $false; Version = $null; VersionError = $null; ErrorMessage = $null }
    try {
        $credential = [PSCredential]::new($Entry.Username, (ConvertTo-SecureStringForCredential -PlainText $Entry.Password))
        $connectParams = @{ Context = $Context; Fqdn = $Entry.Fqdn; Credential = $credential; ConnectivityTimeoutSeconds = $ConnectivityTimeoutSeconds }
        switch ($EndpointType) {
            'AriaOperations' {
                $connection = Connect-VcfUpgradePrecheckAriaOpsEndpoint @connectParams
                $readVersion = { Get-VcfUpgradePrecheckAriaOpsVersion -Connection $connection }
            }
            'AriaAutomation' {
                $connection = Connect-VcfUpgradePrecheckAriaAutomationEndpoint @connectParams
                $readVersion = { Get-VcfUpgradePrecheckAriaAutomationVersion -CredentialInfo $connection }
            }
            'AriaOpsForLogs' {
                $connection = Connect-VcfUpgradePrecheckAriaOpsForLogsEndpoint @connectParams
                $readVersion = { Get-VcfUpgradePrecheckAriaOpsForLogsVersion -Session $connection }
            }
            'AriaOpsForNetworks' {
                $connection = Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint @connectParams
                $readVersion = { Get-VcfUpgradePrecheckAriaOpsForNetworksVersion -Session $connection }
            }
            'Vidm' {
                $connection = Connect-VcfUpgradePrecheckVidmEndpoint @connectParams
                $readVersion = { Get-VcfUpgradePrecheckVidmVersion -Session $connection }
            }
        }
        $probe.Success = $true
        try { $probe.Version = & $readVersion } catch { $probe.VersionError = $_.Exception.Message }
    } catch {
        $probe.ErrorMessage = $_.Exception.Message
    }
    return $probe
}
function Test-VcfUpgradePrecheckAriaEndpointCredential {

    <#
        .SYNOPSIS
        Verifies reachability and login for every endpoint of one Aria component type and reports per-phase results.

        .DESCRIPTION
        For each entry reports "<Component> Network Reachability (<fqdn>)" and "<Component>
        Authentication (<fqdn>)". All phases are reported 'pending' up front, then 'pass' or 'fail'
        as each endpoint is probed. A failure to reach the endpoint fails the reachability phase and
        skips authentication; any other failure is reported as a rejected credential.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER EndpointType
        One of AriaOperations, AriaAutomation, AriaOpsForLogs, AriaOpsForNetworks or Vidm.

        .PARAMETER Entries
        Objects with Fqdn, Username and a plain-text Password.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each endpoint's TCP reachability pre-flight check.

        .PARAMETER OnPhase
        Optional script block receiving (Name, Status, ErrorMessage).

        .OUTPUTS
        [String[]] one message per failed endpoint; empty when every credential is accepted.

        .EXAMPLE
        $failures = @(Test-VcfUpgradePrecheckAriaEndpointCredential -Context $Context -EndpointType AriaOperations -Entries $entries)
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateSet('AriaOperations', 'AriaAutomation', 'AriaOpsForLogs', 'AriaOpsForNetworks', 'Vidm')] [String]$EndpointType,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Entries,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnPhase
    )

    $typeInfo = @{
        AriaOperations     = @{ DisplayName = 'Aria Operations'; Port = 443 }
        AriaAutomation     = @{ DisplayName = 'Aria Automation'; Port = 443 }
        AriaOpsForLogs     = @{ DisplayName = 'Aria Operations for Logs'; Port = 9543 }
        AriaOpsForNetworks = @{ DisplayName = 'Aria Operations for Networks'; Port = 443 }
        Vidm               = @{ DisplayName = 'VMware Identity Manager (vIDM)'; Port = '443 or 8443' }
    }[$EndpointType]
    $displayName = $typeInfo.DisplayName
    $reportPhase = {
        Param ([String]$Name, [String]$Status, [String]$ErrorMessage)
        if ($OnPhase) { & $OnPhase $Name $Status $ErrorMessage }
    }
    $failures = [System.Collections.Generic.List[String]]::new()

    foreach ($entry in $Entries) {
        & $reportPhase "$displayName Network Reachability ($($entry.Fqdn))" 'pending' $null
        & $reportPhase "$displayName Authentication ($($entry.Fqdn))" 'pending' $null
    }

    foreach ($entry in $Entries) {
        $label = $entry.Fqdn
        $reachabilityPhase = "$displayName Network Reachability ($label)"
        $authenticationPhase = "$displayName Authentication ($label)"
        $probe = Invoke-VcfUpgradePrecheckAriaEndpointProbe -Context $Context -EndpointType $EndpointType -Entry $entry -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
        if ($probe.Success) {
            Write-LogMessage -Type INFO -Message "Authentication successful: $displayName `"$label`" as `"$($entry.Username)`"."
            if ($probe.Version) {
                Write-LogMessage -Type INFO -Message "$displayName `"$label`" version: $($probe.Version)."
            } elseif ($probe.VersionError) {
                Write-LogMessage -Type WARNING -Message "Could not retrieve $displayName version for `"$label`": $($probe.VersionError)"
            }
            & $reportPhase $reachabilityPhase 'pass' $null
            & $reportPhase $authenticationPhase 'pass' $null
            continue
        }

        if ($EndpointType -eq 'AriaAutomation') {
            $connectionError = $null
            if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $probe.ErrorMessage) -eq 'ServiceUnavailable') {
                $connectionError = $probe.ErrorMessage
            } elseif ($probe.ErrorMessage -match '^Failed to connect to Aria Automation ') {
                $connectionError = "Could not connect to Aria Automation at $label. Check network connectivity and the engine log."
            }
            if ($connectionError) {
                Write-LogMessage -Type WARNING -Message $connectionError
                $failures.Add($connectionError)
                & $reportPhase $reachabilityPhase 'pass' $null
                & $reportPhase $authenticationPhase 'fail' $connectionError
                continue
            }
        }
        Write-LogMessage -Type WARNING -Message "Authentication failed: $displayName `"$label`" - $($probe.ErrorMessage)"
        if ($probe.ErrorMessage -match 'Could not reach.*on port \d+') {
            $reachabilityError = "$displayName (`"$label`") is not reachable on port $($typeInfo.Port). Check VPN/network connectivity, firewall rules, and DNS resolution."
            $failures.Add($reachabilityError)
            & $reportPhase $reachabilityPhase 'fail' $reachabilityError
            & $reportPhase $authenticationPhase 'skipped' 'Not checked because the endpoint is not reachable.'
        } else {
            $authenticationError = "Invalid username or password for $displayName (`"$label`"). Verify the credential entered for this endpoint."
            $failures.Add($authenticationError)
            & $reportPhase $reachabilityPhase 'pass' $null
            & $reportPhase $authenticationPhase 'fail' $authenticationError
        }
    }

    return $failures.ToArray()
}
function Get-VcfUpgradePrecheckAriaComponentByVmName {

    <#
        .SYNOPSIS
        Maps each Aria appliance VM name to the Aria component type it belongs to.

        .PARAMETER GuestOsEndpointEntries
        Objects with VmNames and, when known, Component (for example 'Aria Automation').

        .OUTPUTS
        [Hashtable] keyed by VM name, case-insensitive. VMs with conflicting component labels
        are omitted so messages use their inventory names.

        .EXAMPLE
        $componentByVmName = Get-VcfUpgradePrecheckAriaComponentByVmName -GuestOsEndpointEntries $endpoints
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$GuestOsEndpointEntries
    )

    $componentByVmName = [Hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $ambiguousNames = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $GuestOsEndpointEntries) {
        if (-not $entry.Component) { continue }
        foreach ($vmName in @($entry.VmNames | Where-Object { $_ })) {
            if ($ambiguousNames.Contains($vmName)) { continue }
            $component = [String]$entry.Component
            if ($componentByVmName.ContainsKey($vmName) -and $componentByVmName[$vmName] -ne $component) {
                $componentByVmName.Remove($vmName)
                $null = $ambiguousNames.Add($vmName)
            } else {
                $componentByVmName[$vmName] = $component
            }
        }
    }
    return $componentByVmName
}
function Get-VcfUpgradePrecheckAriaApplianceLabel {

    <#
        .SYNOPSIS
        Names an Aria appliance for messages, including its component type when known.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER ComponentByVmName
        Map from Get-VcfUpgradePrecheckAriaComponentByVmName.

        .OUTPUTS
        [String] 'Aria Automation (vm01)' when the component is known, otherwise 'Aria appliance VM "vm01"'.

        .EXAMPLE
        Get-VcfUpgradePrecheckAriaApplianceLabel -VmName 'vm01' -ComponentByVmName $componentByVmName
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$VmName,
        [Parameter(Mandatory = $false)] [AllowNull()] [Hashtable]$ComponentByVmName
    )

    if ($ComponentByVmName -and $ComponentByVmName.ContainsKey($VmName)) {
        return "$($ComponentByVmName[$VmName]) ($VmName)"
    }
    return "Aria appliance VM `"$VmName`""
}
function Get-VcfUpgradePrecheckAriaCredentialScopeError {
    <#
        .SYNOPSIS
        Checks vCenter login and appliance credential mappings for ambiguity.
        .DESCRIPTION
        A VM may appear more than once in the same credential entry. Different entries
        cannot both claim that VM on the same vCenter.
        .PARAMETER VCenterFqdn
        vCenter owning the credential mappings.
        .PARAMETER UserEntry
        vCenter login entries for that server.
        .PARAMETER RootEntry
        Guest credential entries for that server.
        .PARAMETER Inventory
        Configured appliances for the server, with VM names and any known component labels.
        .OUTPUTS
        [String] An actionable error, or an empty string for unambiguous mappings.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaCredentialScopeError -VCenterFqdn 'vc.example.com' -UserEntry $logins -RootEntry $roots
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Inventory,
        [Parameter(Mandatory)] [String]$VCenterFqdn,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$UserEntry,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$RootEntry
    )

    if ($UserEntry.Count -gt 1) {
        return "Multiple vCenter login entries reference `"$VCenterFqdn`". Configure one credential for this vCenter."
    }
    $mapped = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $sharedAccounts = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $accountsByVm = @{}
    foreach ($endpoint in $Inventory) {
        $account = switch ($endpoint.Component) {
            'Aria Operations for Networks' { 'support' }
            { $_ -in 'Aria Automation', 'Aria Operations', 'Aria Operations for Logs', 'VMware Identity Manager (vIDM)' } { 'root' }
        }
        foreach ($vmName in @($endpoint.VmNames | Where-Object { $_ })) {
            if ($account -and $accountsByVm[$vmName] -and $accountsByVm[$vmName] -ne $account) {
                return "Appliance `"$vmName`" on vCenter `"$VCenterFqdn`" has conflicting guest account requirements. Check its VM assignments."
            }
            if ($account -or -not $accountsByVm.ContainsKey($vmName)) { $accountsByVm[$vmName] = $account }
        }
    }
    foreach ($entry in $RootEntry) {
        $username = if ($entry.Username) { $entry.Username } else { 'root' }
        $vmNames = @($entry.VmNames | Where-Object { $_ } | Sort-Object -Unique)
        if ($vmNames.Count -eq 0) {
            if (-not $sharedAccounts.Add($username)) {
                return "Multiple shared shell credential entries reference account `"$username`" on vCenter `"$VCenterFqdn`". Supply one password for this account."
            }
        }
        foreach ($vmName in $vmNames) {
            if ($PSBoundParameters.ContainsKey('Inventory') -and -not $accountsByVm.ContainsKey($vmName)) {
                return "A shell credential references appliance `"$vmName`", which is not configured on vCenter `"$VCenterFqdn`". Check its VM assignment."
            }
            if ($accountsByVm[$vmName] -and $accountsByVm[$vmName] -ne $username) {
                return "The shell credential for appliance `"$vmName`" on vCenter `"$VCenterFqdn`" must use account `"$($accountsByVm[$vmName])`"."
            }
            if (-not $mapped.Add($vmName)) {
                return "Multiple shell credential entries reference appliance `"$vmName`" in vCenter `"$VCenterFqdn`". Correct the duplicate VM configuration."
            }
        }
    }
    return ''
}
function Get-VcfUpgradePrecheckAriaRootValidationPlan {

    <#
        .SYNOPSIS
        Groups the Aria appliance root credential validation work by Aria vCenter.

        .DESCRIPTION
        Combines the browser-supplied Aria vCenter credentials (CredentialType 'vCenterUser' and
        'vCenterRoot') with the Aria appliance VM names per vCenter. A vCenter is included only
        when it has credentials and VM names or an ambiguous credential mapping to report.

        .PARAMETER VCenterCredentialEntries
        Objects with Fqdn, Username, Password, CredentialType and, for roots, an optional VmNames list.

        .PARAMETER GuestOsEndpointEntries
        Objects with VCenterFqdn, VmNames and, when known, Component.

        .OUTPUTS
        [Object[]] of objects with VCenterFqdn, UserEntry, RootEntries, VmNames and ComponentByVmName.

        .EXAMPLE
        $plan = @(Get-VcfUpgradePrecheckAriaRootValidationPlan -VCenterCredentialEntries $creds -GuestOsEndpointEntries $endpoints)
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'VCenterCredentialEntries', Justification = 'Object[] of Fqdn/Username/Password/CredentialType entries parsed from browser-supplied JSON, not a password string itself.')]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VCenterCredentialEntries,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$GuestOsEndpointEntries
    )

    $plan = [System.Collections.Generic.List[Object]]::new()
    $vcenterFqdns = @($GuestOsEndpointEntries | ForEach-Object { ([String]$_.VCenterFqdn).TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Select-Object -Unique)
    foreach ($vcenterFqdn in $vcenterFqdns) {
        $serverEntries = @($VCenterCredentialEntries | Where-Object { ([String]$_.Fqdn).TrimEnd('.') -eq $vcenterFqdn })
        $userEntries = @($serverEntries | Where-Object CredentialType -eq 'vCenterUser')
        $rootEntries = @($serverEntries | Where-Object CredentialType -eq 'vCenterRoot')
        $inventory = @($GuestOsEndpointEntries | Where-Object { ([String]$_.VCenterFqdn).TrimEnd('.') -eq $vcenterFqdn })
        $scopeError = Get-VcfUpgradePrecheckAriaCredentialScopeError -Inventory $inventory -VCenterFqdn $vcenterFqdn -UserEntry $userEntries -RootEntry $rootEntries
        if ($scopeError) {
            $plan.Add([PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; ScopeError = $scopeError })
            continue
        }
        $vmNames = @($inventory | ForEach-Object { $_.VmNames } | Where-Object { $_ } | Select-Object -Unique)
        if ($userEntries.Count -eq 0 -or $rootEntries.Count -eq 0 -or $vmNames.Count -eq 0) {
            Write-LogMessage -Type DEBUG -Message "Skipping Aria appliance root credential validation for vCenter `"$vcenterFqdn`" - vCenter login, root password, or VM name(s) not supplied."
            continue
        }
        $componentByVmName = Get-VcfUpgradePrecheckAriaComponentByVmName -GuestOsEndpointEntries $inventory
        $plan.Add([PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; UserEntry = $userEntries[0]; RootEntries = $rootEntries; VmNames = $vmNames; ComponentByVmName = $componentByVmName })
    }

    return $plan.ToArray()
}
function Connect-VcfUpgradePrecheckAriaVCenterForValidation {

    <#
        .SYNOPSIS
        Connects to the vCenter hosting Aria appliances so their root credentials can be probed.

        .DESCRIPTION
        The directly connected vCenter of a vSphere run reuses the run's own session. Any other
        vCenter is reached with the vCenter login supplied for the Aria component and recorded in
        $Context.ConnectedVCenters so Disconnect-VcfUpgradePrecheckAll closes it.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object seeded by Initialize-VcfUpgradePrecheckVSphereContext.

        .PARAMETER Fqdn
        FQDN of the vCenter hosting the Aria appliances.

        .PARAMETER UserEntry
        Object with Username and a plain-text Password for that vCenter.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check.

        .OUTPUTS
        None. Throws when the vCenter cannot be reached or rejects the login.

        .EXAMPLE
        Connect-VcfUpgradePrecheckAriaVCenterForValidation -Context $Context -Fqdn 'aria-vc01.example.com' -UserEntry $entry
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [PSObject]$UserEntry,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15
    )

    if ($Fqdn -ieq $Context.ManagementVCenterFqdn) {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Fqdn -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
        return
    }
    if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Fqdn -Port 443 -TimeoutSeconds $ConnectivityTimeoutSeconds)) {
        throw [System.InvalidOperationException]::new("Could not reach vCenter `"$Fqdn`" on port 443 within $ConnectivityTimeoutSeconds second(s).")
    }
    $credential = [PSCredential]::new($UserEntry.Username, (ConvertTo-SecureStringForCredential -PlainText $UserEntry.Password))
    $null = Connect-VIServer -Server $Fqdn -Credential $credential -ErrorAction Stop
    $Context.ConnectedVCenters[$Fqdn] = $true
}
function Get-VcfUpgradePrecheckAriaGuestOsProbeFailureMessage {
    <#
        .SYNOPSIS
        Describes the failed state check for one Aria appliance guest OS probe.

        .DESCRIPTION
        Adds settings guidance when a shared shell password fails on one appliance but works on its component peers.

        .PARAMETER ComponentByVmName
        Optional map from Get-VcfUpgradePrecheckAriaComponentByVmName, used to name the Aria component type.

        .PARAMETER ProbeResult
        Failed result from Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe.

        .PARAMETER ProbeResults
        All probe results for this vCenter, used to confirm successful peer logins.

        .PARAMETER RootEntries
        VM-scoped shell credential entries for this vCenter, including the PerApplianceShell setting.

        .PARAMETER VCenterFqdn
        vCenter used for the VM lookup and guest operation.

        .OUTPUTS
        [String] actionable failure message for the credential phase.

        .EXAMPLE
        Get-VcfUpgradePrecheckAriaGuestOsProbeFailureMessage -ProbeResult $probe -VCenterFqdn 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Hashtable]$ComponentByVmName,
        [Parameter(Mandatory = $true)] [PSObject]$ProbeResult,
        [Parameter(Mandatory = $false)] [Object[]]$ProbeResults = @(),
        [Parameter(Mandatory = $false)] [Object[]]$RootEntries = @(),
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    $vmName = $ProbeResult.VmName
    $applianceLabel = Get-VcfUpgradePrecheckAriaApplianceLabel -VmName $vmName -ComponentByVmName $ComponentByVmName
    $detail = $ProbeResult.ErrorMessage
    $sharedPasswordGuidance = ''
    if ($ProbeResult.ErrorCategory -eq 'GuestAuthenticationFailed' -and $ComponentByVmName -and $ComponentByVmName.ContainsKey($vmName)) {
        $component = $ComponentByVmName[$vmName]
        foreach ($rootEntry in $RootEntries) {
            if ($rootEntry.PerApplianceShell -eq $true -or $vmName -notin $rootEntry.VmNames) { continue }
            $peerNames = @($rootEntry.VmNames | Where-Object { $_ -ne $vmName -and $ComponentByVmName[$_] -eq $component } | Select-Object -Unique)
            if ($peerNames.Count -eq 0) { continue }
            $allPeersAccepted = $true
            foreach ($peerName in $peerNames) {
                $peerResults = @($ProbeResults | Where-Object { $_.VmName -eq $peerName })
                if ($peerResults.Count -ne 1 -or -not $peerResults[0].Success) { $allPeersAccepted = $false; break }
            }
            if ($allPeersAccepted) {
                $sharedPasswordGuidance = " Other $component appliances accepted this password. If passwords differ, open Settings, edit $component, and select `"Appliances use different shell passwords`". Enter each appliance's password and retry."
                break
            }
        }
    }
    switch ($ProbeResult.ErrorCategory) {
        'VmNotFound' { return "$applianceLabel was not found in vCenter `"$VCenterFqdn`". Verify the appliance VM name in the Aria configuration and the vCenter that hosts it." }
        'VmAmbiguous' { return "Multiple VMs match $applianceLabel in vCenter `"$VCenterFqdn`". Configure a unique inventory name for the appliance." }
        'ToolsNotRunning' { return "VMware Tools is unavailable on $applianceLabel in vCenter `"$VCenterFqdn`". Check that the VM is powered on and VMware Tools is running. $detail".Trim() }
        'GuestAuthenticationFailed' { return "Guest OS login failed for $applianceLabel in vCenter `"$VCenterFqdn`". Check the `"$($ProbeResult.UserName)`" password for this appliance.$sharedPasswordGuidance" }
        'TlsConnectionFailed' { return "$applianceLabel (vCenter `"$VCenterFqdn`"): $(Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage -Detail $detail -ApplianceLabel $applianceLabel)" }
        'NonZeroExitCode' { return "The guest command failed on $applianceLabel in vCenter `"$VCenterFqdn`". $detail".Trim() }
        default { return "Could not verify the guest OS credential for $applianceLabel in vCenter `"$VCenterFqdn`" [$($ProbeResult.ErrorCategory)]. $detail".Trim() }
    }
}
function Test-VcfUpgradePrecheckAriaApplianceRootCredential {

    <#
        .SYNOPSIS
        Verifies the guest OS root password of every configured Aria appliance node and reports one phase per Aria vCenter.

        .DESCRIPTION
        For each vCenter in the validation plan reports "Aria Appliance Root Credential (<vCenter>)"
        'pending' up front, connects to that vCenter, then probes every appliance node through
        guest operations with the root password supplied for it. A root entry that names its own
        VM names is probed against only those nodes.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER Plan
        Output of Get-VcfUpgradePrecheckAriaRootValidationPlan.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each vCenter's TCP reachability pre-flight check.

        .PARAMETER OnPhase
        Optional script block receiving (Name, Status, ErrorMessage).

        .OUTPUTS
        [String[]] one message per failed vCenter; empty when every root password is accepted.

        .EXAMPLE
        $failures = @(Test-VcfUpgradePrecheckAriaApplianceRootCredential -Context $Context -Plan $plan)
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Plan,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnPhase
    )

    $failures = [System.Collections.Generic.List[String]]::new()
    $reportPhase = {
        Param ([String]$Name, [String]$Status, [String]$ErrorMessage)
        if ($OnPhase) { & $OnPhase $Name $Status $ErrorMessage }
    }

    foreach ($vcenterPlan in $Plan) {
        & $reportPhase "Aria Appliance Root Credential ($($vcenterPlan.VCenterFqdn))" 'pending' $null
    }

    foreach ($vcenterPlan in $Plan) {
        $vcenterFqdn = $vcenterPlan.VCenterFqdn
        $phaseName = "Aria Appliance Root Credential ($vcenterFqdn)"
        if ($vcenterPlan.ScopeError) {
            $failures.Add($vcenterPlan.ScopeError)
            & $reportPhase $phaseName 'fail' $vcenterPlan.ScopeError
            continue
        }
        try {
            Connect-VcfUpgradePrecheckAriaVCenterForValidation -Context $Context -Fqdn $vcenterFqdn -UserEntry $vcenterPlan.UserEntry -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not connect to Aria vCenter `"$vcenterFqdn`" for root credential validation: $($_.Exception.Message)"
            $connectError = "Could not connect to vCenter `"$vcenterFqdn`" to check $($vcenterPlan.VmNames -join ', '). Verify the vCenter FQDN and login."
            $failures.Add($connectError)
            & $reportPhase $phaseName 'fail' $connectError
            continue
        }

        Write-LogMessage -Type INFO -Message "Probing root credential on $($vcenterPlan.VmNames.Count) Aria appliance node(s) via vCenter `"$vcenterFqdn`"..."
        try {
            $probeResults = @()
            foreach ($rootEntry in $vcenterPlan.RootEntries) {
                $scopedVmNames = @($rootEntry.VmNames | Where-Object { $_ } | Sort-Object -Unique)
                if ($scopedVmNames.Count -eq 0) {
                    Write-LogMessage -Type DEBUG -Message "Skipping an Aria root credential entry for vCenter `"$vcenterFqdn`" because it names no appliance VMs."
                    continue
                }
                $guestUsername = if ($rootEntry.Username) { $rootEntry.Username } else { 'root' }
                $rootCredential = [PSCredential]::new($guestUsername, (ConvertTo-SecureStringForCredential -PlainText $rootEntry.Password))
                $probeResults += @(Invoke-VcfUpgradePrecheckApplianceGuestOsCredentialProbe -VmNames $scopedVmNames -VCenterFqdn $vcenterFqdn -Credential $rootCredential)
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Aria appliance root credential probe failed for vCenter `"$vcenterFqdn`": $($_.Exception.Message)"
            $probeError = "Could not probe appliance node(s) via `"$vcenterFqdn`". Check the live log for the probe error."
            $failures.Add($probeError)
            & $reportPhase $phaseName 'fail' $probeError
            continue
        }

        if ($probeResults.Count -eq 0) {
            Write-LogMessage -Type DEBUG -Message "No Aria root credential entry names appliance VMs for vCenter `"$vcenterFqdn`"; nothing was probed."
            continue
        }
        foreach ($probeResult in $probeResults) {
            if ($probeResult.Success) {
                Write-LogMessage -Type INFO -Message "Authentication successful: $(Get-VcfUpgradePrecheckAriaApplianceLabel -VmName $probeResult.VmName -ComponentByVmName $vcenterPlan.ComponentByVmName) as `"$($probeResult.UserName)`" via vCenter `"$vcenterFqdn`"."
            } else {
                $probeErrorText = $probeResult.ErrorMessage
                if ($probeResult.ErrorCategory -eq 'TlsConnectionFailed') { $probeErrorText = Get-VcfUpgradePrecheckGuestOpsTlsFailureMessage -Detail $probeResult.ErrorMessage }
                Write-LogMessage -Type WARNING -Message "GuestOS credential check failed for $(Get-VcfUpgradePrecheckAriaApplianceLabel -VmName $probeResult.VmName -ComponentByVmName $vcenterPlan.ComponentByVmName) via `"$vcenterFqdn`" (account `"$($probeResult.UserName)`") - [$($probeResult.ErrorCategory)] $probeErrorText"
            }
        }
        $failedProbes = @($probeResults | Where-Object { -not $_.Success })
        if ($failedProbes.Count -eq 0) {
            & $reportPhase $phaseName 'pass' $null
        } else {
            $rootError = (@($failedProbes | ForEach-Object { Get-VcfUpgradePrecheckAriaGuestOsProbeFailureMessage -ProbeResult $_ -VCenterFqdn $vcenterFqdn -ComponentByVmName $vcenterPlan.ComponentByVmName -ProbeResults $probeResults -RootEntries $vcenterPlan.RootEntries }) -join ' ')
            Write-LogMessage -Type WARNING -Message $rootError
            $failures.Add($rootError)
            & $reportPhase $phaseName 'fail' $rootError
        }
    }

    return $failures.ToArray()
}
function Test-VcfUpgradePrecheckAriaCredential {

    <#
        .SYNOPSIS
        Verifies the Aria component API logins and appliance root passwords supplied for a run.

        .DESCRIPTION
        Checks each Aria component type's endpoint logins in turn (Aria Operations, Aria Automation,
        Aria Operations for Logs, Aria Operations for Networks, VMware Identity Manager (vIDM)), then the guest OS root password of
        every configured Aria appliance node. Component types with no credentials are skipped.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER EndpointCredentials
        Hashtable keyed by AriaOperations, AriaAutomation, AriaOpsForLogs, AriaOpsForNetworks and Vidm,
        each holding objects with Fqdn, Username and a plain-text Password.

        .PARAMETER VCenterCredentialEntries
        Aria vCenter login and root entries; see Get-VcfUpgradePrecheckAriaRootValidationPlan.

        .PARAMETER GuestOsEndpointEntries
        Aria appliance VM names per vCenter; see Get-VcfUpgradePrecheckAriaRootValidationPlan.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each TCP reachability pre-flight check.

        .PARAMETER OnPhase
        Optional script block receiving (Name, Status, ErrorMessage).

        .OUTPUTS
        [String[]] one message per failed verification; empty when every credential is accepted.

        .EXAMPLE
        $failures = @(Test-VcfUpgradePrecheckAriaCredential -Context $Context -EndpointCredentials @{ AriaOperations = $opsEntries })
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'VCenterCredentialEntries', Justification = 'Object[] of Fqdn/Username/Password/CredentialType entries parsed from browser-supplied JSON, not a password string itself.')]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [Hashtable]$EndpointCredentials = @{},
        [Parameter(Mandatory = $false)] [Object[]]$VCenterCredentialEntries = @(),
        [Parameter(Mandatory = $false)] [Object[]]$GuestOsEndpointEntries = @(),
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnPhase
    )

    $failures = [System.Collections.Generic.List[String]]::new()
    foreach ($endpointType in @('AriaOperations', 'AriaAutomation', 'AriaOpsForLogs', 'AriaOpsForNetworks', 'Vidm')) {
        $entries = @($EndpointCredentials[$endpointType] | Where-Object { $_ })
        if ($entries.Count -eq 0) {
            continue
        }
        $failures.AddRange([String[]]@(Test-VcfUpgradePrecheckAriaEndpointCredential -Context $Context -EndpointType $endpointType -Entries $entries `
            -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds -OnPhase $OnPhase))
    }

    $plan = @(Get-VcfUpgradePrecheckAriaRootValidationPlan -VCenterCredentialEntries $VCenterCredentialEntries -GuestOsEndpointEntries $GuestOsEndpointEntries)
    if ($plan.Count -gt 0) {
        $failures.AddRange([String[]]@(Test-VcfUpgradePrecheckAriaApplianceRootCredential -Context $Context -Plan $plan `
            -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds -OnPhase $OnPhase))
    }

    return $failures.ToArray()
}
function Invoke-VcfUpgradePrecheckVSphereCredentialValidation {

    <#
        .SYNOPSIS
        Validates the credentials of one directly connected vCenter and reports per-phase results.

        .DESCRIPTION
        Seeds a run context from the supplied credentials, runs Test-VcfUpgradePrecheckVSphereCredential and
        returns the phase list plus the overall outcome, so the browser's credential stepper can
        show vCenter, root and NSX Manager outcomes the same way it does for an SDDC Manager.
        When supplied, the destination SDDC Manager credential is verified with an isolated sign-in.
        When Aria credentials are supplied, Test-VcfUpgradePrecheckAriaCredential then adds the Aria API
        login and appliance root password outcomes. Connections opened for the check are closed
        before returning.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter.

        .PARAMETER VCenterUser
        vCenter SSO user name.

        .PARAMETER VCenterPassword
        Password for VCenterUser.

        .PARAMETER VCenterRootPassword
        Optional vCenter appliance root password to verify.

        .PARAMETER NsxManagerFqdn
        Optional NSX Manager FQDN.

        .PARAMETER NsxManagerUser
        NSX Manager user name, required with NsxManagerFqdn.

        .PARAMETER NsxManagerPassword
        NSX Manager password, required with NsxManagerFqdn.

        .PARAMETER ImportSddcManagerFqdn
        Optional destination SDDC Manager FQDN for vSphere Import.

        .PARAMETER ImportSddcManagerCredential
        Destination SDDC Manager credential, required with ImportSddcManagerFqdn.

        .PARAMETER AriaEndpointCredentials
        Optional hashtable keyed by AriaOperations, AriaAutomation, AriaOpsForLogs and
        AriaOpsForNetworks, each holding objects with Fqdn, Username and a plain-text Password.

        .PARAMETER AriaVCenterCredentialEntries
        Optional Aria vCenter login and root entries (Fqdn, Username, Password, CredentialType, VmNames).

        .PARAMETER AriaGuestOsEndpointEntries
        Optional Aria appliance VM names per vCenter (VCenterFqdn, VmNames).

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for each destination or Aria TCP reachability check.

        .PARAMETER OnPhase
        Optional script block invoked as (Name, Status, ErrorMessage) whenever a phase changes.

        .OUTPUTS
        [PSCustomObject] with Success, Error and Phases (array of @{ name; status; error }).

        .EXAMPLE
        $outcome = Invoke-VcfUpgradePrecheckVSphereCredentialValidation -VCenterFqdn 'vc01.example.com' -VCenterUser 'administrator@vsphere.local' -VCenterPassword $sso -VCenterRootPassword $root
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaVCenterCredentialEntries', Justification = 'Object[] of Fqdn/Username/Password/CredentialType entries parsed from browser-supplied JSON, not a password string itself.')]
    Param (
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [String]$VCenterUser,
        [Parameter(Mandatory = $true)] [SecureString]$VCenterPassword,
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$VCenterRootPassword = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$NsxManagerPassword = $null,
        [Parameter(Mandatory = $false)] [String]$ImportSddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [PSCredential]$ImportSddcManagerCredential,
        [Parameter(Mandatory = $false)] [Hashtable]$AriaEndpointCredentials = @{},
        [Parameter(Mandatory = $false)] [Object[]]$AriaVCenterCredentialEntries = @(),
        [Parameter(Mandatory = $false)] [Object[]]$AriaGuestOsEndpointEntries = @(),
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 15,
        [Parameter(Mandatory = $false)] [ScriptBlock]$OnPhase
    )

    $phases = [System.Collections.Generic.List[Object]]::new()
    $notifyPhase = $OnPhase
    $recordPhase = {
        Param ([String]$Name, [String]$Status, [String]$ErrorMessage)
        $existingPhase = $phases | Where-Object { $_.name -eq $Name } | Select-Object -First 1
        if ($existingPhase) {
            $existingPhase.status = $Status
            $existingPhase.error = $ErrorMessage
        } else {
            $phases.Add(@{ name = $Name; status = $Status; error = $ErrorMessage })
        }
        if ($notifyPhase) { & $notifyPhase $Name $Status $ErrorMessage }
    }

    $context = New-VcfUpgradePrecheckContext
    $context.AllowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls
    try {
        Initialize-VcfUpgradePrecheckVSphereRun -Context $context -VCenterFqdn $VCenterFqdn -VCenterUser $VCenterUser -VCenterPassword $VCenterPassword `
            -VCenterRootPassword $VCenterRootPassword -NsxManagerFqdn $NsxManagerFqdn -NsxManagerUser $NsxManagerUser -NsxManagerPassword $NsxManagerPassword
        $failures = @(Test-VcfUpgradePrecheckVSphereCredential -Context $context -OnPhase $recordPhase)
        if ($ImportSddcManagerFqdn -or $ImportSddcManagerCredential) {
            if (-not $ImportSddcManagerFqdn -or -not $ImportSddcManagerCredential) {
                throw [System.ArgumentException]::new('The destination SDDC Manager FQDN and credential are required together.')
            }
            $phaseName = "Destination SDDC Manager Authentication ($ImportSddcManagerFqdn)"
            & $recordPhase $phaseName 'running' $null
            $connect = {
                $manager = Connect-VcfSddcManagerServer -Server $ImportSddcManagerFqdn -Credential $ImportSddcManagerCredential -NotDefault `
                    -IgnoreInvalidCertificate:($context.AllowInsecureTls -eq $true) -ErrorAction Stop
                if (-not $manager) {
                    throw [System.InvalidOperationException]::new('The destination SDDC Manager did not return a session.')
                }
                try {
                    Disconnect-VcfSddcManagerServer -Server $manager -Force -ErrorAction Stop
                } catch {
                    Write-LogMessage -Type WARNING -Message "Could not close the destination SDDC Manager session for `"$ImportSddcManagerFqdn`"."
                }
            }
            $probe = Invoke-VcfUpgradePrecheckEndpointCredentialProbe -Name 'Destination SDDC Manager' -Fqdn $ImportSddcManagerFqdn `
                -Connect $connect -TimeoutSeconds ([Math]::Min($ConnectivityTimeoutSeconds, 300))
            $message = Format-VcfUpgradePrecheckCredentialProbeMessage -Result $probe -Username $ImportSddcManagerCredential.UserName
            if ($probe.Status -eq 'success') {
                & $recordPhase $phaseName 'pass' $null
                Write-LogMessage -Type INFO -Message $message
            } else {
                if ($probe.Status -eq 'authentication failed') {
                    $message += ' Verify the username and password, then retry.'
                }
                & $recordPhase $phaseName 'fail' $message
                $failures += $message
            }
        }
        $failures += @(Test-VcfUpgradePrecheckAriaCredential -Context $context -EndpointCredentials $AriaEndpointCredentials `
            -VCenterCredentialEntries $AriaVCenterCredentialEntries -GuestOsEndpointEntries $AriaGuestOsEndpointEntries `
            -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds -OnPhase $recordPhase)
    } catch {
        Write-LogMessage -Type ERROR -Message "vSphere credential validation failed: $($_.Exception.Message)"
        return [PSCustomObject]@{ Success = $false; Error = $_.Exception.Message; Phases = $phases.ToArray() }
    } finally {
        Disconnect-VcfUpgradePrecheckAll -Context $context
    }

    foreach ($failure in $failures) {
        Write-LogMessage -Type ERROR -Message "Credential verification failed: $failure"
    }
    return [PSCustomObject]@{ Success = ($failures.Count -eq 0); Error = $null; Phases = $phases.ToArray() }
}
function Resolve-VcfUpgradePrecheckAriaManagementVCenterReference {
    <#
        .SYNOPSIS
        Resolves saved management vCenter references after SDDC Manager connects.

        .PARAMETER Context
        The run context containing Aria endpoints and credential caches.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $reference = '@management-vcenter'
    $endpoints = @($Context.AriaOpsEndpoints) + @($Context.AriaAutomationEndpoints) +
        @($Context.AriaOpsForLogsEndpoints) + @($Context.AriaOpsForNetworksEndpoints) + @($Context.VidmEndpoints)
    $referencingEndpoints = @($endpoints | Where-Object { $_ -and $_.VCenterFqdn -eq $reference })
    if ($referencingEndpoints.Count -eq 0) { return }

    $managementFqdn = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
    $cacheKey = $managementFqdn.TrimEnd('.').ToLowerInvariant()
    $aliasVmKeys = @($Context.AriaVmRootCredentials.Keys | Where-Object { $_.StartsWith("$reference|", [StringComparison]::OrdinalIgnoreCase) })
    foreach ($key in $aliasVmKeys) {
        $resolvedKey = $cacheKey + $key.Substring($reference.Length)
        if ($Context.AriaVmRootCredentials.ContainsKey($resolvedKey)) {
            throw [System.InvalidOperationException]::new("Multiple shell credential mappings target appliance `"$resolvedKey`". Correct the duplicate VM configuration.")
        }
    }
    $aliasSharedKeys = @($Context.AriaVCenterRootCredentials.Keys | Where-Object { $_ -eq $reference -or $_.StartsWith("$reference|", [StringComparison]::OrdinalIgnoreCase) })
    foreach ($key in $aliasSharedKeys) {
        $resolvedKey = $cacheKey + $key.Substring($reference.Length)
        $aliasCredential = $Context.AriaVCenterRootCredentials[$key]
        $existingCredential = $null
        if ($aliasCredential -is [PSCredential] -and $aliasCredential.UserName) {
            $existingCredential = Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $managementFqdn -Username $aliasCredential.UserName
        }
        if ($existingCredential -or $Context.AriaVCenterRootCredentials.ContainsKey($resolvedKey)) {
            throw [System.InvalidOperationException]::new("Multiple fallback shell credentials target vCenter `"$managementFqdn`" for the same account. Correct the duplicate vCenter configuration.")
        }
    }
    foreach ($endpoint in $referencingEndpoints) {
        $endpoint.VCenterFqdn = $managementFqdn
    }
    foreach ($key in @($Context.AriaOpsCollectorVmNames.Keys | Where-Object { $_ -and $_.StartsWith("$reference|", [StringComparison]::OrdinalIgnoreCase) })) {
        $Context.AriaOpsCollectorVmNames[$cacheKey + $key.Substring($reference.Length)] = $true
        $Context.AriaOpsCollectorVmNames.Remove($key)
    }
    if ($Context.AriaOnlyVCenterFqdns) {
        $Context.AriaOnlyVCenterFqdns.Remove($reference)
    }
    if ($Context.AllVCenterFqdns) {
        $Context.AllVCenterFqdns = $null
    }
    foreach ($key in $aliasSharedKeys) {
        $resolvedKey = $cacheKey + $key.Substring($reference.Length)
        $Context.AriaVCenterRootCredentials[$resolvedKey] = $Context.AriaVCenterRootCredentials[$key]
        $Context.AriaVCenterRootCredentials.Remove($key)
    }
    foreach ($key in $aliasVmKeys) {
        $resolvedKey = $cacheKey + $key.Substring($reference.Length)
        $Context.AriaVmRootCredentials[$resolvedKey] = $Context.AriaVmRootCredentials[$key]
        $Context.AriaVmRootCredentials.Remove($key)
    }
    if ($Context.AriaRequiredVmRootCredentials) {
        foreach ($key in @($Context.AriaRequiredVmRootCredentials.Keys | Where-Object { $_.StartsWith("$reference|", [StringComparison]::OrdinalIgnoreCase) })) {
            $resolvedKey = $cacheKey + $key.Substring($reference.Length)
            $Context.AriaRequiredVmRootCredentials[$resolvedKey] = $true
            $Context.AriaRequiredVmRootCredentials.Remove($key)
        }
    }
}
function Register-VcfUpgradePrecheckAriaVCenterCredential {
    <#
        .SYNOPSIS
        Pre-populates the Aria component vCenter credential caches from caller-supplied entries.

        .DESCRIPTION
        Fills the same caches that Get-VcfUpgradePrecheckAriaVCenterCredential and
        Get-VcfUpgradePrecheckAriaVCenterRootCredential read before falling back to Read-Host, so a
        headless, non-interactive run never reaches that prompt. Entries without an Fqdn or Password
        are skipped.

        .PARAMETER Context
        The run context whose Aria vCenter credential caches are populated.

        .PARAMETER Entry
        Entries with Fqdn, Username, Password, CredentialType, and optional VmNames properties.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$Entry = @()
    )

    foreach ($vCenterCredential in $Entry) {
        $scopedVmNames = @($vCenterCredential.VmNames | Where-Object { $_ } | Sort-Object -Unique)
        if ($vCenterCredential.PerApplianceShell -eq $true -and ($vCenterCredential.CredentialType -ne 'vCenterRoot' -or
            -not $vCenterCredential.Fqdn -or -not $vCenterCredential.Username -or -not $vCenterCredential.Password.Length -or $scopedVmNames.Count -eq 0)) {
            throw [InvalidOperationException]::new('A required Aria shell credential is incomplete. Supply its vCenter, VM name, guest account and password.')
        }
        if (-not $vCenterCredential.Fqdn -or -not $vCenterCredential.Password) {
            continue
        }
        $vCenterCacheKey = $vCenterCredential.Fqdn.TrimEnd('.').ToLowerInvariant()
        $resolvedVCenterCredential = [PSCredential]::new($vCenterCredential.Username, $vCenterCredential.Password)
        if ($vCenterCredential.CredentialType -ne 'vCenterRoot') {
            if ($Context.AriaVCenterEndpointCredentials.ContainsKey($vCenterCacheKey)) {
                throw [InvalidOperationException]::new("Multiple vCenter login entries reference `"$vCenterCacheKey`". Configure one credential for this vCenter.")
            }
            $Context.AriaVCenterEndpointCredentials[$vCenterCacheKey] = $resolvedVCenterCredential
            continue
        }
        if ($scopedVmNames.Count -eq 0) {
            $username = $resolvedVCenterCredential.UserName
            if ($username -and (Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $vCenterCacheKey -Username $username)) {
                throw [InvalidOperationException]::new("Multiple shared shell credential entries reference account `"$username`" on vCenter `"$vCenterCacheKey`". Supply one password for this account.")
            }
            $Context.AriaVCenterRootCredentials["$vCenterCacheKey|$($username.ToLowerInvariant())"] = $resolvedVCenterCredential
        }
        foreach ($scopedVmName in $scopedVmNames) {
            $vmCacheKey = "$vCenterCacheKey|$($scopedVmName.ToLowerInvariant())"
            if ($Context.AriaVmRootCredentials.ContainsKey($vmCacheKey)) {
                throw [System.InvalidOperationException]::new("Multiple shell credential mappings target appliance `"$scopedVmName`". Correct the duplicate VM configuration.")
            }
            $Context.AriaVmRootCredentials[$vmCacheKey] = $resolvedVCenterCredential
            if ($vCenterCredential.PerApplianceShell -eq $true) {
                $Context.AriaRequiredVmRootCredentials[$vmCacheKey] = $true
            }
        }
    }
}
function Initialize-VcfUpgradePrecheckEnvironmentEndpoint {
    <#
        .SYNOPSIS
        Loads the saved environment's migration path and standalone endpoints.

        .DESCRIPTION
        Standalone Aria Operations, Aria Automation, Aria Operations for Logs, Aria Operations for
        Networks, and vIDM endpoints belong to a saved environment rather than SDDC Manager, so they
        are resolved here by name. A blank or unmatched name leaves the context unchanged.

        .PARAMETER Context
        The run context that receives the endpoint lists and migration path.

        .PARAMETER EnvironmentName
        Name of the saved environment to load.

        .OUTPUTS
        [Bool] $true when the matched environment enables root credential (guest OS) checks.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = ''
    )

    if ([String]::IsNullOrWhiteSpace($EnvironmentName)) {
        return $false
    }
    $environments = @(Get-VcfUpgradePrecheckEnvironment | Where-Object { $_.Name -eq $EnvironmentName })
    if ($environments.Count -eq 0) { return $false }
    if ($environments.Count -gt 1) {
        throw [InvalidOperationException]::new("Multiple saved environments are named '$EnvironmentName'. Specify a unique environment name.")
    }
    $matchedEnvironment = $environments[0]

    $opsEndpoints = @(Get-VcfUpgradePrecheckEnvironmentAriaOpsEndpoint -Environment $matchedEnvironment)
    $otherEndpoints = [Ordered]@{
        AriaAutomationEndpoints = @(Get-VcfUpgradePrecheckEnvironmentAriaAutomationEndpoint -Environment $matchedEnvironment)
        AriaOpsForLogsEndpoints = @(Get-VcfUpgradePrecheckEnvironmentAriaOpsForLogsEndpoint -Environment $matchedEnvironment)
        AriaOpsForNetworksEndpoints = @(Get-VcfUpgradePrecheckEnvironmentAriaOpsForNetworksEndpoint -Environment $matchedEnvironment)
        VidmEndpoints = @(Get-VcfUpgradePrecheckEnvironmentVidmEndpoint -Environment $matchedEnvironment)
    }
    foreach ($list in $otherEndpoints.Values) {
        $duplicates = @($list | Where-Object Fqdn | Group-Object -Property { ([String]$_.Fqdn).TrimEnd('.') } | Where-Object Count -gt 1)
        if ($duplicates.Count) {
            throw [InvalidOperationException]::new("Multiple appliance configurations reference '$($duplicates.Name -join ', ')'. Correct the duplicate endpoint configuration.")
        }
    }
    $opsByFqdn = @{}
    foreach ($endpoint in $opsEndpoints) {
        if (-not $endpoint.Fqdn) { continue }
        $fqdnKey = $endpoint.Fqdn.TrimEnd('.')
        if ($opsByFqdn.ContainsKey($fqdnKey)) {
            throw [InvalidOperationException]::new("Multiple Aria Operations endpoints reference '$($endpoint.Fqdn)'. Correct the duplicate endpoint configuration.")
        }
        $opsByFqdn[$fqdnKey] = $endpoint
    }
    $Context.MigrationPath = [String]$matchedEnvironment.MigrationPath
    $Context.AriaOpsEndpoints = $opsEndpoints
    foreach ($integration in @($matchedEnvironment.Integrations | Where-Object { $_.Type -eq 'AriaOperations' })) {
        foreach ($configuredEndpoint in @($integration.Endpoints)) {
            if (-not $configuredEndpoint.Fqdn) { continue }
            $resolvedEndpoint = $opsByFqdn[$configuredEndpoint.Fqdn.TrimEnd('.')]
            if (-not $resolvedEndpoint.VCenterFqdn) { continue }
            foreach ($vmName in @($configuredEndpoint.VmNamesCloudProxies | Where-Object { $_ })) {
                $Context.AriaOpsCollectorVmNames["$($resolvedEndpoint.VCenterFqdn.TrimEnd('.').ToLowerInvariant())|$($vmName.ToLowerInvariant())"] = $true
            }
            foreach ($group in $resolvedEndpoint.ProxyVCenterGroups) {
                $vCenterKey = $group.VCenterFqdn.TrimEnd('.').ToLowerInvariant()
                foreach ($vmName in $group.VmNames) {
                    $Context.AriaOpsCollectorVmNames["$vCenterKey|$($vmName.ToLowerInvariant())"] = $true
                }
            }
        }
    }
    foreach ($property in $otherEndpoints.Keys) { $Context.$property = $otherEndpoints[$property] }
    return [Bool]$matchedEnvironment.EnableRootCredentialChecks
}
function Resolve-VcfUpgradePrecheckStandaloneEndpointCredential {
    <#
        .SYNOPSIS
        Resolves credentials for every standalone Aria/vIDM endpoint list on the run context.

        .DESCRIPTION
        A failure to resolve one product's credentials is logged as a WARNING and never aborts the
        run: each product's target helper reports an unresolved endpoint as a per-target
        ConnectError, so every other check still runs.

        .PARAMETER Context
        The run context holding the endpoint lists and credential caches.

        .PARAMETER PreSuppliedCredential
        Hashtable keyed by Context endpoint-list property name (for example AriaOpsEndpoints) whose
        values are the caller-supplied Fqdn/Username/Password entries for that product.
    #>
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [Hashtable]$PreSuppliedCredential = @{}
    )

    $products = @(
        @{ Property = 'AriaOpsEndpoints'; Resolver = 'Resolve-VcfUpgradePrecheckAriaOpsEndpointCredential'; Label = 'Aria Operations' }
        @{ Property = 'AriaAutomationEndpoints'; Resolver = 'Resolve-VcfUpgradePrecheckAriaAutomationEndpointCredential'; Label = 'Aria Automation' }
        @{ Property = 'AriaOpsForLogsEndpoints'; Resolver = 'Resolve-VcfUpgradePrecheckAriaOpsForLogsEndpointCredential'; Label = 'Aria Operations for Logs' }
        @{ Property = 'AriaOpsForNetworksEndpoints'; Resolver = 'Resolve-VcfUpgradePrecheckAriaOpsForNetworksEndpointCredential'; Label = 'Aria Operations for Networks' }
        @{ Property = 'VidmEndpoints'; Resolver = 'Resolve-VcfUpgradePrecheckVidmEndpointCredential'; Label = 'VMware Identity Manager (vIDM)' }
    )
    foreach ($product in $products) {
        $endpoints = @($Context.($product.Property))
        if ($endpoints.Count -eq 0) {
            continue
        }
        try {
            & $product.Resolver -Context $Context -Endpoints $endpoints -PreSuppliedCredentials @($PreSuppliedCredential[$product.Property])
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not resolve credentials for one or more standalone $($product.Label) endpoints: $($_.Exception.Message)"
        }
    }
}
function Resolve-VcfUpgradePrecheckRunResultScope {

    <#
        .SYNOPSIS
        Resolves check result domains and returns the full and in-scope result sets.
        .PARAMETER CheckId
        Catalog identifier used for backfill diagnostics.
        .PARAMETER Context
        Active scan context used to resolve a default domain.
        .PARAMETER Domain
        Domains selected for the scan.
        .PARAMETER NonDomainArea
        Areas whose results may remain environment-wide in a VCF scan.
        .PARAMETER Result
        Results returned by the first-party check.
        .PARAMETER SkipManagement
        Excludes management-scoped findings.
        .PARAMETER VSphereMode
        Resolves the directly connected vCenter as the default domain.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckRunResultScope -CheckId $check.Id -Context $context -Result $results
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$CheckId,
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [String[]]$Domain,
        [Parameter()] [String[]]$NonDomainArea,
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Result,
        [Parameter()] [Switch]$SkipManagement,
        [Parameter()] [Switch]$VSphereMode
    )

    $allResults = @()
    if ($null -ne $Result) { $allResults = @($Result) }
    foreach ($resultItem in $allResults) {
        if ([String]::IsNullOrWhiteSpace($resultItem.Domain) -and [String]::IsNullOrWhiteSpace($resultItem.Component) -and
            ($VSphereMode.IsPresent -or $resultItem.Area -notin $NonDomainArea)) {
            try {
                $defaultDomain = Get-VcfUpgradePrecheckDefaultResultDomain -Context $Context
                $resultItem.Domain = $defaultDomain.Domain
                $resultItem.DomainType = $defaultDomain.DomainType
            } catch {
                Write-LogMessage -Type DEBUG -Message "Could not backfill the Management domain onto check '$CheckId': $($_.Exception.Message)"
            }
        }
    }

    $keptResults = $allResults
    if ($Domain.Count -gt 0) {
        $keptResults = @($allResults | Where-Object {
            $_.Domain -in $Domain -or (
                [String]::IsNullOrWhiteSpace($_.Domain) -and (
                    -not [String]::IsNullOrWhiteSpace($_.Component) -or
                    (-not $VSphereMode.IsPresent -and $_.Area -in $NonDomainArea -and -not $SkipManagement.IsPresent)
                )
            )
        })
    }
    return [PSCustomObject]@{ AllResults = $allResults; KeptResults = $keptResults }
}
function Invoke-VcfUpgradePrecheck {

    <#
        .SYNOPSIS
        Runs a set of VCF upgrade-readiness prechecks and writes a JSON report.

        .DESCRIPTION
        Resolves credentials (settings.json > explicit params > interactive prompt), connects
        to SDDC Manager, resolves the ordered check list from the catalog (Data/CheckCatalog.json)
        and/or explicit check IDs, then runs each check sequentially. Each check is invoked inside
        its own try/catch so one check's exception becomes an Error-status result row rather than
        aborting the whole run. The report is flushed to disk after every check (partial) and
        once more at the end (final), so an interrupted run still yields a usable report. All
        connections and cached credentials are torn down from a top-level finally block
        regardless of how the run ends.

        .PARAMETER CheckId
        One or more explicit check IDs to run. Empty (default) runs every check in the catalog.

        .PARAMETER Domain
        One or more VCF domain names to scope this run to (e.g. 'm01', 'w01'). When
        non-empty: execution targets are selected before checks run. Complete topology remains
        available for required management hosting and shared SSO dependencies. Selections with
        no matching vCenter are reported as a blocking scope error before check execution.
        Management NSX checks are excluded when the management domain is not selected;
        component-scoped Aria integrations remain independent of domain selection.
        Empty (default) runs every domain.

        .PARAMETER SettingsPath
        Explicit path to settings.json. When omitted, resolved from $env:VcfUpgradePrecheckBaseDirectory.

        .PARAMETER SddcManagerFqdn
        Explicit SDDC Manager FQDN, overriding settings.json or interactive prompts.
        For a saved vSphere Import environment, supply the destination SDDC Manager FQDN.

        .PARAMETER SddcManagerUser
        Explicit SDDC Manager username, overriding settings.json or interactive prompts.
        For a vSphere Import destination, the account must be able to read the management domain PSC credential and cluster network inventory.

        .PARAMETER SddcManagerPassword
        Explicit SDDC Manager password as a SecureString. VCF 5 scans prompt when omitted.
        For a vSphere Import destination, provide the FQDN, username, and password together.

        .PARAMETER SddcManagerRootPassword
        Explicit SDDC Manager appliance root/OS password as a SecureString, for the checks that use
        Get-VcfUpgradePrecheckSddcManagerRootCredential (a credential not retrievable via the VCF
        credentials API, so normally resolved via an interactive Read-Host prompt). When supplied,
        it is cached on the run context up front so those checks run non-interactively instead of
        prompting. When omitted, those checks fall back to their normal interactive prompt - callers
        that cannot prompt (e.g. a non-interactive launcher) should instead exclude those check IDs
        from -CheckId rather than let them block on Read-Host.

        .PARAMETER EnvironmentType
        'VCF5' (default) runs through SDDC Manager. 'vSphere' runs against one directly connected
        vCenter: SDDC Manager is neither prompted for nor connected to, and the VCenter* parameters
        are required.

        .PARAMETER VCenterFqdn
        vSphere only. FQDN of the vCenter to check.

        .PARAMETER VCenterUser
        vSphere only. vCenter SSO user name (for example administrator@vsphere.local).

        .PARAMETER VCenterPassword
        vSphere only. Password for VCenterUser.

        .PARAMETER VCenterRootPassword
        vSphere only. vCenter appliance root password, used by the guest-OS checks.

        .PARAMETER SsoDomain
        vSphere only. SSO domain names to query for password expiry. When omitted, the domain part
        of VCenterUser is used.

        .PARAMETER NsxManagerFqdn
        vSphere only. Optional NSX Manager FQDN. Requires NsxManagerUser and NsxManagerPassword.

        .PARAMETER NsxManagerUser
        vSphere only. NSX Manager user name.

        .PARAMETER NsxManagerPassword
        vSphere only. Password for NsxManagerUser.

        .PARAMETER OutputPath
        Directory to write run-<id>.json / latest.json into. Defaults to
        $env:VcfUpgradePrecheckBaseDirectory\Findings.

        .PARAMETER RunId
        Explicit run ID to use in the report output. When omitted, a timestamp-based ID is
        generated (yyyyMMdd-HHmmss format). Intended for use by the launcher or caller to ensure
        the report ID matches the managed run state.

        .PARAMETER NoSummary
        Skip the human-readable pass/fail console summary printed after the run completes
        (Write-VcfUpgradePrecheckConsoleSummary). The JSON report is always written regardless.

        .PARAMETER ConnectivityTimeoutSeconds
        Maximum time to wait for the TCP reachability pre-flight check against SDDC Manager
        before failing fast with an actionable message, instead of waiting out whatever long
        default timeout the underlying PowerCLI connect cmdlet uses. Defaults to 30 seconds;
        raise it for a known-slow VPN/network path.

        .PARAMETER VcfDestinationRelease
        The VCF release to validate against - a full concrete release, a release family
        (major.minor.patch, e.g. '9.1.0'), or 'latest' - forwarded to Test-VcfSddcManifestTargetRelease's
        own -VcfDestinationRelease when that check runs as part
        of this invocation. Omitted (default) leaves each check on its own built-in default.

        .PARAMETER HealthSummaryMaxPollAttempts
        Forwarded to Test-VcfSddcCheckHealthSummary's own -MaxPollAttempts when
        'sddc_check_health_summary' runs as part of this invocation. 0 (default) leaves the
        check on its own built-in default.

        .PARAMETER PreUpgradeCheckSetMaxPollAttempts
        Forwarded to Test-VcfSddcCheckUi's own -MaxPollAttempts when 'sddc_pre_check_ui' runs as
        part of this invocation. 0 (default) leaves the check on its own built-in default.

        .PARAMETER VsanHclMaxConcurrentHosts
        Shared host concurrency for every ESX check, vSAN HCL, and vSAN disk-group checks.
        Forwarded as MaxConcurrentHosts when greater than zero. Zero leaves each check on
        its built-in default of 10; each check validates the 1 through 50 range.

        .PARAMETER PasswordWarningThresholdDays
        Days before expiry at which every password expiration check raises a Warning. 0 (default)
        leaves each check on its own built-in default of 30. Applies to the SDDC Manager root, vCenter root, vCenter
        SSO administrator, NSX Manager/Edge, and Aria Suite appliance root password checks.

        .PARAMETER CertificateWarningThresholdDays
        Certificate expiration warning window, from 31 to 365 days. 0 leaves the default of 45 days. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.

        .PARAMETER LicenseWarningThresholdDays
        License expiration warning window, from 90 to 365 days. 0 leaves the default of 90 days.

        .PARAMETER DatastoreFreeThresholdPercent
        Minimum free percentage for non-vSAN datastores (default 10).

        .PARAMETER VsanDatastoreFreeThresholdPercent
        Minimum free percentage for vSAN datastores (default 20).
        .PARAMETER VmfsMinimumVersion
        Minimum VMFS major version. Specify 6 to require VMFS6. The default is 5.

        .PARAMETER MemoryWarningThresholdPercent
        Memory utilization percentage at or above which the ESX Host Memory Utilization check flags
        a host as YELLOW. 0 (default) leaves the check on its built-in default of 80. Must be lower
        than the effective critical threshold, otherwise the override is ignored.

        .PARAMETER MemoryCriticalThresholdPercent
        Memory utilization percentage at or above which the ESX Host Memory Utilization check flags
        a host as RED. 0 (default) leaves the check on its built-in default of 95.

        .PARAMETER SnapshotSizeWarningGb
        Largest single-snapshot size warning limit in GB for management VMs (default 5).

        .PARAMETER SnapshotSizeCriticalGb
        Largest single-snapshot size critical limit in GB (default 50).

        .PARAMETER SnapshotCountWarning
        Per-VM snapshot count warning limit (default 3).

        .PARAMETER SnapshotCountCritical
        Per-VM snapshot count critical limit (default 10).

        .PARAMETER SnapshotAgeWarningHours
        Oldest snapshot age warning limit in hours (default 72).

        .PARAMETER SnapshotAgeCriticalHours
        Oldest snapshot age critical limit in hours (default 168).

        .PARAMETER VmwareToolsMinimumVersions
        Shared VMware Tools minimum versions keyed by major release family.
        .PARAMETER VmHardwareMinimumVersion
        Minimum virtual hardware version. Zero uses the bundled ESX 9.1 baseline.
        .PARAMETER WarnOnE1000Adapters
        Include E1000 and E1000e adapters in the VM network adapter performance review.

        .PARAMETER AriaOpsAlertLookbackDays
        Aria Operations Open Alerts only evaluates alerts that started within this many days, and
        NSX Manager Open Alarms only evaluates alarms last reported within this many days.
        Forwarded as AlertLookbackDays when greater than zero. Zero leaves the check on its
        built-in default of 30; the check validates the 1 through 365 range.

        .PARAMETER RerunIssues
        Runs only selected checks with Warning, Fail, or Error results in the previous
        findings report. A check with mixed outcomes reruns across the current selected scope.
        If no checks qualify, returns without connecting or replacing the previous findings.

        .PARAMETER PreviousReportPath
        Findings JSON used with RerunIssues. Defaults to latest.json under OutputPath.
        Supply the findings directory for the intended environment when using the default.

        .PARAMETER SkipAllChecks
        Skips every validation check for this run - no check runs and no results are produced.
        Intended only for connectivity/collection troubleshooting.

        .OUTPUTS
        [Object[]] the VcfUpgradePrecheck.Result objects produced by this run, or $null if -OutputPath
        was omitted and no base directory could be resolved (already logged, or the operator
        declined the offered setup - see Resolve-VcfUpgradePrecheckActiveBaseDirectory). A connection
        failure (network-unreachable, bad credentials, etc.) produces a single Blocking Error
        result (CheckId 'sddc_manager_connection') rather than a thrown exception - a failed run
        still yields a usable report and console summary, consistent with how a single check's
        exception is handled.

        .EXAMPLE
        Invoke-VcfUpgradePrecheck -CheckId sample -SddcManagerFqdn vcf01-sddcmgr01.example.com -SddcManagerUser administrator@vsphere.local
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingUsernameAndPasswordParams', '', Justification = 'Every password parameter is a SecureString; the user names are plain identifiers supplied alongside them.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaOpsEndpointCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaAutomationEndpointCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaOpsForLogsEndpointCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaOpsForNetworksEndpointCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'VidmEndpointCredentials', Justification = 'Object[] of Fqdn/Username/Password triplets, not a password itself - each element''s Password field is already a SecureString.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'AriaVCenterCredentials', Justification = 'Object[] of Fqdn/Username/Password/CredentialType entries, not a password itself - each element''s Password field is already a SecureString.')]
    Param (
        [Parameter(Mandatory = $false)] [String[]]$CheckId = @(),
        [Parameter(Mandatory = $false)] [String[]]$Domain = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SettingsPath = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SddcManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$SddcManagerPassword = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$SddcManagerRootPassword = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$OutputPath = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$RunId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter(Mandatory = $false)] [ValidateSet('VCF5', 'vSphere')] [String]$EnvironmentType = 'VCF5',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VCenterUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$VCenterPassword = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$VCenterRootPassword = $null,
        [Parameter(Mandatory = $false)] [String[]]$SsoDomain = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerFqdn = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$NsxManagerUser = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [SecureString]$NsxManagerPassword = $null,
        [Parameter(Mandatory = $false)] [Switch]$NoSummary,
        [Parameter(Mandatory = $false)] [Int]$ConnectivityTimeoutSeconds = 30,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VcfDestinationRelease = '',
        [Parameter(Mandatory = $false)] [Int]$HealthSummaryMaxPollAttempts = 0,
        [Parameter(Mandatory = $false)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 0,
        [Parameter(Mandatory = $false)] [Int]$VsanHclMaxConcurrentHosts = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
        [Parameter()] [ValidateRange(5, 6)] [Int]$VmfsMinimumVersion = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryWarningThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryCriticalThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$AriaOpsAlertLookbackDays = 0,
        [Parameter(Mandatory = $false)] [Switch]$RerunIssues,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$PreviousReportPath = '',
        [Parameter(Mandatory = $false)] [Switch]$SkipAllChecks,
        [Parameter(Mandatory = $false)] [Object[]]$AriaOpsEndpointCredentials = @(),
        [Parameter(Mandatory = $false)] [Object[]]$AriaAutomationEndpointCredentials = @(),
        [Parameter(Mandatory = $false)] [Object[]]$AriaOpsForLogsEndpointCredentials = @(),
        [Parameter(Mandatory = $false)] [Object[]]$AriaOpsForNetworksEndpointCredentials = @(),
        [Parameter(Mandatory = $false)] [Object[]]$VidmEndpointCredentials = @(),
        [Parameter(Mandatory = $false)] [Object[]]$AriaVCenterCredentials = @(),
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmHardwareMinimumVersion = 0,
        [Parameter()] [AllowNull()] [PSObject]$VmwareToolsMinimumVersions,
        [Parameter()] [Switch]$WarnOnE1000Adapters
    )

    # PowerCLI cmdlets (Invoke-VMScript in particular) render their own Write-Progress records as
    # raw "[percent complete: N]" console noise - confirmed live. Suppressed for the whole run;
    # Write-VcfUpgradePrecheckCheckProgress/Write-VcfUpgradePrecheckCheckOutcome are this module's own
    # intentional replacement, so a run is never silent between checks despite this.
    $ProgressPreference = 'SilentlyContinue'

    # PowerCLI 9 emits deprecation warnings when accessing properties on VMHost, Cluster, and
    # related SDK objects (State → ConnectionState, DrsMode → DrsAutomationLevel, etc.). These
    # are unavoidable when working with PowerCLI objects and not actionable in our code, so
    # suppress them to keep logs clean. Structured errors (from checks) still surface normally.
    $WarningPreference = 'SilentlyContinue'

    # Best-effort file logging (VcfUpgradePrecheckEngine-<date>.log under $env:VcfUpgradePrecheckBaseDirectory\Logs)
    # - never fatal, since a run with -OutputPath pointed elsewhere and no base directory set should
    # still work console-only. Initialize-VcfUpgradePrecheckLogging initializes logging for the run.
    if (-not [String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) {
        try {
            Initialize-VcfUpgradePrecheckLogging | Out-Null
            Write-VcfUpgradePrecheckRuntimeInfo
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not initialize file logging: $($_.Exception.Message)"
            Write-LogMessage -Type DEBUG -Message "VcfUpgradePrecheckBaseDirectory = '$env:VcfUpgradePrecheckBaseDirectory'"
            Write-LogMessage -Type DEBUG -Message "Exception: $($_ | Out-String)"
        }
    }

    $allowInsecureTls = Resolve-VcfUpgradePrecheckAllowInsecureTls

    $resolvedOutputPath = $OutputPath
    if ([String]::IsNullOrWhiteSpace($resolvedOutputPath)) {
        $baseDirectory = Resolve-VcfUpgradePrecheckActiveBaseDirectory
        if ([String]::IsNullOrWhiteSpace($baseDirectory)) {
            return $null
        }
        $resolvedOutputPath = Join-Path -Path $baseDirectory -ChildPath $Script:CHECK_FINDINGS_DIR_NAME
    }

    if (-not [String]::IsNullOrWhiteSpace($PreviousReportPath) -and -not $RerunIssues.IsPresent) {
        Write-LogMessage -Type ERROR -Message 'PreviousReportPath requires RerunIssues.'
        return $null
    }
    if ($RerunIssues.IsPresent) {
        $sourceReportPath = $PreviousReportPath
        if ([String]::IsNullOrWhiteSpace($sourceReportPath)) {
            $sourceReportPath = Join-Path -Path $resolvedOutputPath -ChildPath 'latest.json'
        }
        try {
            $CheckId = @(Get-VcfUpgradePrecheckIssueCheckId -Path $sourceReportPath -CheckId $CheckId)
        } catch {
            Write-LogMessage -Type ERROR -Message "Cannot select checks for rerun from `"$sourceReportPath`": $($_.Exception.Message)"
            return $null
        }
        if ($CheckId.Count -eq 0) {
            Write-LogMessage -Type INFO -Message 'No selected checks were Warning, Fail, or Error in the previous report. No checks will run.'
            return @()
        }
        Write-LogMessage -Type INFO -Message "Rerunning $($CheckId.Count) check(s) selected from `"$sourceReportPath`"."
    }

    # Get-VcfUpgradePrecheckSetting throws if settings.json exists but is missing SddcManagerFqdn/
    # SddcManagerUser - a real state for multi-environment configurations (settings.json there
    # only ever carries browser preferences like Theme/LogViewLevel, never those two keys) once
    # -SddcManagerFqdn/-SddcManagerUser are supplied explicitly, as every launcher-invoked run
    # does. $settings is only a fallback for either value below.
    $settings = $null
    try {
        $settings = Get-VcfUpgradePrecheckSetting -Path $SettingsPath
    } catch {
        if ($_.Exception.Message -notmatch 'missing required key') {
            Write-LogMessage -Type WARNING -Message "Could not read settings.json (falling back to explicit parameters/interactive prompts): $($_.Exception.Message)"
        }
    }
    $isVSphereRun = $EnvironmentType -eq 'vSphere'
    $nonDomainAreas = @(Get-VcfUpgradePrecheckNonDomainArea)
    $credential = if ($isVSphereRun) {
        [PSCustomObject]@{ Fqdn = ''; User = ''; Password = $null }
    } else {
        Get-VcfUpgradePrecheckCredential -Settings $settings -SddcManagerFqdn $SddcManagerFqdn -SddcManagerUser $SddcManagerUser -SddcManagerPassword $SddcManagerPassword
    }
    $Context = New-VcfUpgradePrecheckContext -Settings $settings
    $Context.VmwareToolsMinimumVersions = $VmwareToolsMinimumVersions
    $Context.AllowInsecureTls = $allowInsecureTls
    $Context.SelectedDomains = $Domain
    $Context.OutputPath = $resolvedOutputPath
    if (-not $isVSphereRun -and $credential.Password) {
        $Context.SddcManagerCredential = [PSCredential]::new($credential.User, $credential.Password)
    }
    if ($SddcManagerRootPassword) {
        $Context.SddcManagerRootCredential = [PSCredential]::new('root', $SddcManagerRootPassword)
    }
    if ($isVSphereRun) {
        Initialize-VcfUpgradePrecheckVSphereRun -Context $Context -VCenterFqdn $VCenterFqdn -VCenterUser $VCenterUser -VCenterPassword $VCenterPassword `
            -VCenterRootPassword $VCenterRootPassword -SsoDomain $SsoDomain -NsxManagerFqdn $NsxManagerFqdn -NsxManagerUser $NsxManagerUser -NsxManagerPassword $NsxManagerPassword
        $credentialFailures = @(Test-VcfUpgradePrecheckVSphereCredential -Context $Context)
        if ($credentialFailures.Count -gt 0) {
            foreach ($credentialFailure in $credentialFailures) {
                Write-LogMessage -Type ERROR -Message "Credential verification failed: $credentialFailure"
            }
            throw [System.InvalidOperationException]::new("Credential verification failed. $($credentialFailures -join ' ')")
        }
    }

    Register-VcfUpgradePrecheckAriaVCenterCredential -Context $Context -Entry $AriaVCenterCredentials
    $guestOsEnabled = Initialize-VcfUpgradePrecheckEnvironmentEndpoint -Context $Context -EnvironmentName $EnvironmentName
    if ($isVSphereRun -and $Context.MigrationPath -eq 'Import' -and $SddcManagerFqdn -and $SddcManagerUser -and $SddcManagerPassword) {
        $Context.ImportSddcManagerFqdn = $SddcManagerFqdn
        $Context.ImportSddcManagerCredential = [PSCredential]::new($SddcManagerUser, $SddcManagerPassword)
    }
    Resolve-VcfUpgradePrecheckStandaloneEndpointCredential -Context $Context -PreSuppliedCredential @{
        AriaOpsEndpoints            = $AriaOpsEndpointCredentials
        AriaAutomationEndpoints     = $AriaAutomationEndpointCredentials
        AriaOpsForLogsEndpoints     = $AriaOpsForLogsEndpointCredentials
        AriaOpsForNetworksEndpoints = $AriaOpsForNetworksEndpointCredentials
        VidmEndpoints               = $VidmEndpointCredentials
    }

    $runId = if ([String]::IsNullOrWhiteSpace($RunId)) { (Get-Date).ToString('yyyyMMdd-HHmmss') } else { $RunId }
    Write-LogMessage -Type INFO -FileOnly -Message "===== Run $runId started ====="
    $startedAt = Get-Date
    $results = [System.Collections.Generic.List[Object]]::new()
    $scopeObservations = [System.Collections.Generic.List[Object]]::new()
    $recoveredReport = Get-VcfUpgradePrecheckRecoveryReport -OutputPath $OutputPath -RunId $runId
    $reportCheckIds = @($CheckId)
    if ($null -ne $recoveredReport) {
        $results.AddRange([Object[]]$recoveredReport.results)
        $reportCheckIds = @($recoveredReport.checkIds)
        $startedAt = ([DateTime]$recoveredReport.startedAt).ToLocalTime()
        $scopeObservations.AddRange([Object[]]@($recoveredReport.scope.checkOutcomes | Where-Object { $null -ne $_ }))
    }
    $Context | Add-Member -NotePropertyName HardwareCheckIds -NotePropertyValue @($reportCheckIds) -Force
    $serializedResultCache = [System.Collections.Generic.List[Object]]::new()
    $publicationState = New-VcfUpgradePrecheckReportPublicationState
    $scopeExclusions = @()
    $scanInventory = $null
    $extensionDiagnostics = @()
    $vCenterVersion = ''

    try {
        $connectionFailed = $false
        try {
            if ($isVSphereRun) {
                Write-LogMessage -Type INFO -Message "vSphere run: checks connect directly to source vCenter `"$VCenterFqdn`"."
            } else {
                Connect-VcfUpgradePrecheckSddcManager -Context $Context -Fqdn $credential.Fqdn -User $credential.User -Password $credential.Password `
                    -IgnoreInvalidCertificate:$allowInsecureTls -ConnectivityTimeoutSeconds $ConnectivityTimeoutSeconds
                Resolve-VcfUpgradePrecheckAriaManagementVCenterReference -Context $Context
            }
        } catch {
            Write-LogMessage -Type ERROR -Message "Could not connect to SDDC Manager `"$($credential.Fqdn)`": $($_.Exception.Message)"
            $remediation = 'Verify network/VPN connectivity and DNS resolution to the SDDC Manager FQDN, that port 443 is reachable, and that the credentials are correct, then retry.'
            if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_.Exception.Message) -eq 'ServiceUnavailable') {
                $remediation = 'Check SDDC Manager service health, then retry.'
            }
            $results.Add((New-VcfUpgradePrecheckResult -CheckId 'sddc_manager_connection' -Area 'SDDC Manager' -DisplayName 'SDDC Manager Connection' -Status Error -Blocking `
                -TargetComponent $credential.Fqdn -Exception $_.Exception.Message `
                -ValidationCriteria 'A connection to SDDC Manager can be established before any checks run.' `
                -Remediation $remediation `
                -StartedAt $startedAt -CompletedAt (Get-Date)))
            $connectionFailed = $true
        }

        $vcfVersion = ''
        if (-not $connectionFailed) {
            if (-not $isVSphereRun) {
                try {
                    Write-LogMessage -Type INFO -Message "Resolving VCF version..."
                    $vcfVersion = Get-VcfUpgradePrecheckVcfVersion -Context $Context
                } catch {
                    Write-LogMessage -Type WARNING -Message "Could not resolve the VCF version for this run: $($_.Exception.Message)"
                }
            }

            Write-LogMessage -Type INFO -Message "Resolving the list of checks to run..."
            $extensionIds = @($CheckId | Where-Object { $_ -clike 'custom.*' })
            $firstPartyIds = @($CheckId | Where-Object { $_ -cnotlike 'custom.*' })
            $checks = @()
            if ($firstPartyIds.Count -gt 0 -or $extensionIds.Count -eq 0) {
                $checks = Resolve-VcfUpgradePrecheckCheckList -CheckId $firstPartyIds
            }

            if ($SkipAllChecks.IsPresent) {
                Write-LogMessage -Type WARNING -Message "SkipAllChecks is set - no validation checks will be run for this invocation."
                $checks = @()
                $extensionIds = @()
            }

            if ($Domain.Count -gt 0 -and ($checks.Count -gt 0 -or $extensionIds.Count -gt 0)) {
                try {
                    $null = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
                } catch {
                    $results.Add((New-VcfUpgradePrecheckResult -CheckId 'domain_scope_validation' -Area 'SDDC Manager' -DisplayName 'Domain Scope Validation' `
                        -Status Error -Blocking -Component 'Scope' -Exception $_.Exception.Message `
                        -Detail 'The selected domain scope could not be resolved. No checks were executed.' `
                        -StartedAt $startedAt -CompletedAt (Get-Date)))
                    $checks = @()
                    $extensionIds = @()
                }
            }

            $skipManagementChecks = $false
            $managementScopeReason = 'Requires the management domain, which is not selected. Include the management domain to run this check.'
            if (-not $isVSphereRun -and $Domain.Count -gt 0 -and ($extensionIds.Count -gt 0 -or @($checks | Where-Object { $_.Area -in @('SDDC Manager', 'NSX', 'Aria Suite') -and $_.Id -ne 'sddc_pre_check_ui' }).Count -gt 0)) {
                try {
                    $managementDomain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
                    $skipManagementChecks = -not [String]::IsNullOrWhiteSpace($managementDomain.Name) -and $managementDomain.Name -notin $Domain
                } catch {
                    Write-LogMessage -Type WARNING -Message "Could not determine management-domain scope before checks: $($_.Exception.Message)"
                }
            }

            $checksRequireRootCredential = @($checks | Where-Object {
                $_.RequiresSddcManagerRootCredential -and -not ($skipManagementChecks -and $_.Area -eq 'SDDC Manager' -and $_.Id -ne 'sddc_pre_check_ui')
            }).Count -gt 0
            if ($checksRequireRootCredential -and $Context.SddcManagerRootCredential) {
                Write-LogMessage -Type INFO -Message "Validating SDDC Manager root credential before checks begin..."
                $Script:VcfUpgradePrecheckCurrentCheckId = 'sddc_manager_root_validation'
                $credentialValidation = Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context -RootCredential $Context.SddcManagerRootCredential
                $Script:VcfUpgradePrecheckCurrentCheckId = $null
                if (-not $credentialValidation.Success) {
                    Write-LogMessage -Type ERROR -Message "SDDC Manager root credential validation failed: $($credentialValidation.ErrorMessage)"
                    $results.Add((New-VcfUpgradePrecheckResult -CheckId 'sddc_manager_root_validation' -Area 'SDDC Manager' -DisplayName 'SDDC Manager Root Credential Validation' -Status Error -Blocking `
                        -TargetComponent $credential.Fqdn -Exception $credentialValidation.ErrorMessage `
                        -ValidationCriteria 'The SDDC Manager appliance root credential must be valid before any checks run.' `
                        -Remediation 'Verify the SDDC Manager appliance root password is correct and that the appliance is accessible via VMware Tools guest operations, then retry.' `
                        -StartedAt $startedAt -CompletedAt (Get-Date)))
                    $checks = @()
                }
            }

            if ($checks.Count -gt 0) {
                $checks = Get-VcfUpgradePrecheckAreaOrderedCheck -Checks $checks
                Write-LogMessage -Type INFO -Message "Resolved $($checks.Count) check(s) to run. Checks will be organized by area: Aria Suite → ESX → NSX → SDDC Manager → vCenter → vSAN"
            } else {
                Write-LogMessage -Type INFO -Message "No checks to run."
            }

            $availableEndpointRoles = Get-VcfUpgradePrecheckAvailableEndpointRole -Context $Context
            $scopeCatalog = @(Resolve-VcfUpgradePrecheckCheckList)
            $scopeChecks = @($scopeCatalog | Where-Object { $reportCheckIds.Count -eq 0 -or $_.Id -in $reportCheckIds })
            $hasAriaEndpoint = @(@($Context.AriaOpsEndpoints) + @($Context.AriaAutomationEndpoints) + @($Context.AriaOpsForLogsEndpoints) + @($Context.AriaOpsForNetworksEndpoints) + @($Context.VidmEndpoints) | Where-Object { $_ }).Count -gt 0
            $preRunObservations = @(Get-VcfUpgradePrecheckPreRunScopeObservation -Check $checks -EnvironmentType $Context.Mode `
                -AvailableEndpointRole $availableEndpointRoles -HasAriaEndpoint:$hasAriaEndpoint)
            $preRunExclusions = @()
            if ($preRunObservations.Count -gt 0) {
                $knownObservations = @($scopeObservations.ToArray()) + $preRunObservations
                $allObservations = $knownObservations + @($scopeChecks | Where-Object { $_.Id -notin $knownObservations.CheckId } | ForEach-Object { [PSCustomObject]@{ Area = $_.Area; Outcome = 'ran' } })
                $preRunExclusions = @(Get-VcfUpgradePrecheckScopeExclusion -Observation $allObservations -EnvironmentType $Context.Mode)
                $preExcludedAreaNames = @($preRunExclusions | ForEach-Object { $_.area })
                $scopeObservations.AddRange(@($preRunObservations | Where-Object { $_.Area -in $preExcludedAreaNames }))
                $checks = @($checks | Where-Object { $_.Area -notin $preExcludedAreaNames })
            }
            $unselectedModeExclusions = @(Get-VcfUpgradePrecheckUnselectedModeExclusion -CatalogCheck $scopeCatalog -SelectedCheck $scopeChecks `
                -EnvironmentType $Context.Mode -AvailableEndpointRole $availableEndpointRoles | Where-Object { $_.area -notin $preRunExclusions.area })
            $preRunExclusions = @($preRunExclusions) + $unselectedModeExclusions
            $invocationSetting = @{
                VcfDestinationRelease = $VcfDestinationRelease; VsanHclMaxConcurrentHosts = $VsanHclMaxConcurrentHosts
                HealthSummaryMaxPollAttempts = $HealthSummaryMaxPollAttempts; PreUpgradeCheckSetMaxPollAttempts = $PreUpgradeCheckSetMaxPollAttempts
                PasswordWarningThresholdDays = $PasswordWarningThresholdDays; CertificateWarningThresholdDays = $CertificateWarningThresholdDays
                LicenseWarningThresholdDays = $LicenseWarningThresholdDays
                MemoryWarningThresholdPercent = $MemoryWarningThresholdPercent; MemoryCriticalThresholdPercent = $MemoryCriticalThresholdPercent
                DatastoreFreeThresholdPercent = $DatastoreFreeThresholdPercent; VsanDatastoreFreeThresholdPercent = $VsanDatastoreFreeThresholdPercent; VmfsMinimumVersion = $VmfsMinimumVersion
                SnapshotSizeWarningGb = $SnapshotSizeWarningGb; SnapshotSizeCriticalGb = $SnapshotSizeCriticalGb
                SnapshotCountWarning = $SnapshotCountWarning; SnapshotCountCritical = $SnapshotCountCritical
                SnapshotAgeWarningHours = $SnapshotAgeWarningHours; SnapshotAgeCriticalHours = $SnapshotAgeCriticalHours
                AriaOpsAlertLookbackDays = $AriaOpsAlertLookbackDays; VmHardwareMinimumVersion = $VmHardwareMinimumVersion; WarnOnE1000Adapters = $WarnOnE1000Adapters.IsPresent
            }
            if (-not $isVSphereRun -and -not $SkipAllChecks.IsPresent -and -not $skipManagementChecks -and $checks.Count -gt 0) {
                Initialize-VcfUpgradePrecheckDeferredHealthSummary -Context $Context -CheckId @($checks.Id) -RunId $runId -MaxPollAttempts $HealthSummaryMaxPollAttempts
            }
            if (-not $isVSphereRun -and -not $SkipAllChecks.IsPresent -and $checks.Count -gt 0) {
                Initialize-VcfUpgradePrecheckDeferredCheckUi -Context $Context -CheckId @($checks.Id) -RunId $runId -MaxPollAttempts $PreUpgradeCheckSetMaxPollAttempts
                $deferredIds = @('sddc_check_health_summary', 'sddc_pre_check_ui')
                $checks = @($checks | Where-Object { $_.Id -notin $deferredIds }) + @($checks | Where-Object { $_.Id -in $deferredIds })
            }
            $Context.RunCheckIds = @($checks.Id)
            $checkIndex = 0
            $currentArea = $null
            foreach ($check in $checks) {
                # Log when transitioning to a new area
                if ($check.Area -ne $currentArea) {
                    $currentArea = $check.Area
                    $areaDisplayName = Get-VcfUpgradePrecheckAreaDisplayName -Area $currentArea
                    Write-LogMessage -Type INFO -Message "Starting $areaDisplayName checks..."
                }
                $checkIndex++
                $functionInfo = Get-Command -Name $check.Function -ErrorAction SilentlyContinue
                $checkStartedAt = Get-Date
                # $check.DisplayName comes straight from the catalog (Resolve-VcfUpgradePrecheckCheckList) -
                # falls back to the raw ID only for a check ID the catalog doesn't know about.
                $checkDisplayName = if ($check.DisplayName) { $check.DisplayName } else { $check.Id }
                $Script:VcfUpgradePrecheckCurrentCheckId = $check.Id
                if (-not $NoSummary.IsPresent) {
                    Write-VcfUpgradePrecheckCheckProgress -Index $checkIndex -Total $checks.Count -CheckId $check.Id -DisplayName $checkDisplayName
                }

                $applicability = Get-VcfUpgradePrecheckNotApplicability -Check $check -EnvironmentType $Context.Mode -AvailableEndpointRole $availableEndpointRoles
                if ($applicability) {
                    $notApplicableReason = $applicability.Reason
                    $result = New-VcfUpgradePrecheckResult -CheckId $check.Id -Area $check.Area -DisplayName $checkDisplayName `
                        -Status Skipped -Blocking:$check.Blocking -Detail $notApplicableReason -SkipReasonTag $notApplicableReason `
                        -StartedAt $checkStartedAt -CompletedAt (Get-Date)
                    Write-LogMessage -Type INFO -Message "Skipping check `"$($check.Id)`": $notApplicableReason."
                } elseif ($skipManagementChecks -and $check.Area -eq 'NSX') {
                    $result = New-VcfUpgradePrecheckResult -CheckId $check.Id -Area $check.Area -DisplayName $checkDisplayName `
                        -Status Skipped -Detail $managementScopeReason -SkipReasonTag $managementScopeReason `
                        -Domain $managementDomain.Name -DomainType 'MANAGEMENT' -StartedAt $checkStartedAt -CompletedAt (Get-Date)
                } elseif ($skipManagementChecks -and $check.Area -eq 'SDDC Manager' -and $check.Id -ne 'sddc_pre_check_ui') {
                    $result = New-VcfUpgradePrecheckResult -CheckId $check.Id -Area $check.Area -DisplayName $checkDisplayName `
                        -Status Skipped -Blocking:$check.Blocking -Detail $managementScopeReason -SkipReasonTag $managementScopeReason `
                        -Component 'SDDC Manager' -StartedAt $checkStartedAt -CompletedAt (Get-Date)
                    Write-LogMessage -Type INFO -Message "Skipping check `"$($check.Id)`": $managementScopeReason"
                } elseif (-not $functionInfo) {
                    $result = New-VcfUpgradePrecheckResult -CheckId $check.Id -Area $check.Area -DisplayName $checkDisplayName `
                        -Status Error -Blocking:$check.Blocking -Exception "Check function `"$($check.Function)`" is not implemented." `
                        -StartedAt $checkStartedAt -CompletedAt (Get-Date)
                    Write-LogMessage -Type ERROR -Message "Check `"$($check.Id)`" has no implementation for function `"$($check.Function)`"."
                } else {
                    try {
                        $invocation = Resolve-VcfUpgradePrecheckInvocationArgument -CheckId $check.Id -Setting $invocationSetting
                        $checkArgs = $invocation.Argument
                        $result = & $check.Function -Context $Context -DisplayName $checkDisplayName @checkArgs
                        if ($invocation.WarningOverride) { Add-VcfUpgradePrecheckWarningThresholdNote -Result @($result) -Override $invocation.WarningOverride }
                        if ($invocation.MemoryOverride) { Add-VcfUpgradePrecheckMemoryThresholdNote -Result @($result) -Override $invocation.MemoryOverride }
                    } catch {
                        $result = New-VcfUpgradePrecheckResult -CheckId $check.Id -Area $check.Area -DisplayName $checkDisplayName `
                            -Status Error -Blocking:$check.Blocking -Exception $_.Exception.Message `
                            -StartedAt $checkStartedAt -CompletedAt (Get-Date)
                        Write-LogMessage -Type ERROR -Message "Check `"$($check.Id)`" threw: $($_.Exception.Message)"
                    }
                }

                $Script:VcfUpgradePrecheckCurrentCheckId = $null
                Clear-VcfUpgradePrecheckSubProgress -Context $Context

                $resultScope = Resolve-VcfUpgradePrecheckRunResultScope -CheckId $check.Id -Context $Context -Domain $Domain `
                    -NonDomainArea $nonDomainAreas -Result @($result) -SkipManagement:$skipManagementChecks -VSphereMode:$isVSphereRun
                $result = $resultScope.KeptResults
                $scopeObservations.Add([PSCustomObject]@{
                    CheckId = $check.Id
                    Area    = $check.Area
                    Outcome = Get-VcfUpgradePrecheckScopeOutcome -Check $check -Applicability $applicability -AllResult $resultScope.AllResults -KeptResult $resultScope.KeptResults
                })

                if (-not $NoSummary.IsPresent) {
                    foreach ($resultItem in @($result)) {
                        Write-VcfUpgradePrecheckCheckOutcome -Result $resultItem
                    }
                }

                $results.AddRange(@($result))

                $partialReport = ConvertTo-VcfUpgradePrecheckReportJson -RunId $runId -EnvironmentName $EnvironmentName -VcfDestinationRelease $VcfDestinationRelease -SddcManagerFqdn $credential.Fqdn -CheckId $reportCheckIds -Results $results.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) -VcfVersion $vcfVersion `
                    -EnvironmentType $Context.Mode -VCenterFqdn $(if ($isVSphereRun) { $VCenterFqdn } else { '' }) -SelectedDomain $Domain -ScopeExclusion $preRunExclusions -ScopeObservation $scopeObservations.ToArray() -ExtensionDiagnostics $extensionDiagnostics
                $null = Write-VcfUpgradePrecheckReport -Report $partialReport -OutputPath $resolvedOutputPath -EnvironmentName $EnvironmentName -SerializedResultCache $serializedResultCache -PublicationState $publicationState
                Assert-VcfUpgradePrecheckNoMemoryPressure
                if (-not $NoSummary.IsPresent) { Write-VcfUpgradePrecheckCheckCompletion -CheckId $check.Id }
            }

            if ($extensionIds.Count -gt 0) {
                $extensionAddress = $credential.Fqdn
                if ($isVSphereRun) { $extensionAddress = $VCenterFqdn }
                Invoke-VcfUpgradePrecheckSelectedExtension -SelectedIds $extensionIds -Context $Context -SddcManagerAddress $extensionAddress `
                    -GuestOsEnabled:$guestOsEnabled -SkipManagement:$skipManagementChecks -SkipReason $managementScopeReason -StreamPackageUpdates | ForEach-Object {
                    $packageUpdate = $_
                    $extensionDiagnostics = @($packageUpdate.Diagnostics)
                    $previousFindingCount = $results.Count
                    foreach ($extensionResult in @($packageUpdate.Results)) {
                        if ([String]::IsNullOrWhiteSpace($extensionResult.Domain) -and [String]::IsNullOrWhiteSpace($extensionResult.Component)) {
                            try {
                                $defaultDomain = Get-VcfUpgradePrecheckDefaultResultDomain -Context $Context
                                $extensionResult.Domain = $defaultDomain.Domain
                                $extensionResult.DomainType = $defaultDomain.DomainType
                            } catch {
                                Write-LogMessage -Type DEBUG -Message "Could not resolve the default domain for partner check '$($extensionResult.CheckId)'."
                            }
                        }
                        if ($Domain.Count -eq 0 -or $extensionResult.Domain -in $Domain -or (
                            [String]::IsNullOrWhiteSpace($extensionResult.Domain) -and
                            -not [String]::IsNullOrWhiteSpace($extensionResult.Component)
                        )) {
                            $results.Add($extensionResult)
                            if (-not $NoSummary.IsPresent) { Write-VcfUpgradePrecheckCheckOutcome -Result $extensionResult }
                        }
                    }
                    if ($packageUpdate.CheckId -and $packageUpdate.Results.Count -gt 0) {
                        $outcome = if ($results.Count -eq $previousFindingCount) { 'domain' } else { 'ran' }
                        $scopeObservations.Add([PSCustomObject]@{ CheckId = $packageUpdate.CheckId; Area = 'Custom'; Outcome = $outcome })
                    }
                    $partialReport = ConvertTo-VcfUpgradePrecheckReportJson -RunId $runId -EnvironmentName $EnvironmentName -VcfDestinationRelease $VcfDestinationRelease -SddcManagerFqdn $credential.Fqdn -CheckId $reportCheckIds -Results $results.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) -VcfVersion $vcfVersion `
                        -EnvironmentType $Context.Mode -VCenterFqdn $(if ($isVSphereRun) { $VCenterFqdn } else { '' }) -SelectedDomain $Domain -ScopeExclusion $preRunExclusions -ScopeObservation $scopeObservations.ToArray() -ExtensionDiagnostics $extensionDiagnostics
                    $null = Write-VcfUpgradePrecheckReport -Report $partialReport -OutputPath $resolvedOutputPath -EnvironmentName $EnvironmentName -SerializedResultCache $serializedResultCache -PublicationState $publicationState
                    Assert-VcfUpgradePrecheckNoMemoryPressure
                }
            }

            if (-not ($env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN -and $env:VCF_UPGRADE_PRECHECK_PROCESS_BATCH_FINAL -ceq 'false')) {
                $scanInventory = Get-VcfUpgradePrecheckScanInventoryCount -Context $Context
            }
            $pendingObservations = @($scopeChecks | Where-Object { $_.Id -notin $scopeObservations.CheckId } | ForEach-Object { [PSCustomObject]@{ Area = $_.Area; Outcome = 'ran' } })
            $scopeExclusions = @(Get-VcfUpgradePrecheckScopeExclusion -Observation @($scopeObservations.ToArray() + $pendingObservations) -EnvironmentType $Context.Mode)
            $scopeExclusions = @($scopeExclusions | Where-Object { $_.area -notin $unselectedModeExclusions.area }) + $unselectedModeExclusions
            if ($scopeExclusions.Count -gt 0) {
                $excludedAreaNames = @($scopeExclusions | ForEach-Object { $_.area })
                $keptResults = @($results | Where-Object { -not ($_.Status -eq 'Skipped' -and $_.Area -in $excludedAreaNames) })
                $results.Clear()
                $results.AddRange($keptResults)
                foreach ($exclusion in $scopeExclusions) {
                    Write-LogMessage -Type INFO -Message "Area `"$($exclusion.area)`" is out of scope for this run ($($exclusion.checkCount) check(s)): $($exclusion.reason)."
                }
            }
        }
    } catch {
        Complete-VcfUpgradePrecheckReportPublication -State $publicationState -SuppressFailure
        throw
    } finally {
        $Script:VcfUpgradePrecheckCurrentCheckId = $null
        if ($isVSphereRun) { $vCenterVersion = Get-VcfUpgradePrecheckVCenterRelease -Fqdn $VCenterFqdn }
        Disconnect-VcfUpgradePrecheckAll -Context $Context
    }

    $finalReport = ConvertTo-VcfUpgradePrecheckReportJson -RunId $runId -EnvironmentName $EnvironmentName -VcfDestinationRelease $VcfDestinationRelease -SddcManagerFqdn $credential.Fqdn -CheckId $reportCheckIds -Results $results.ToArray() -StartedAt $startedAt -CompletedAt (Get-Date) -VcfVersion $vcfVersion `
        -EnvironmentType $Context.Mode -VCenterFqdn $(if ($isVSphereRun) { $VCenterFqdn } else { '' }) -VCenterVersion $vCenterVersion -SelectedDomain $Domain -ScopeExclusion $scopeExclusions -ScopeObservation $scopeObservations.ToArray() -ScanInventory $scanInventory -ExtensionDiagnostics $extensionDiagnostics
    $reportPath = Write-VcfUpgradePrecheckReport -Report $finalReport -OutputPath $resolvedOutputPath -EnvironmentName $EnvironmentName -SerializedResultCache $serializedResultCache -PublicationState $publicationState -Final
    $runElapsed = (Get-Date) - $startedAt
    $runElapsedText = "{0}m {1}s" -f [Int][Math]::Floor($runElapsed.TotalMinutes), $runElapsed.Seconds
    $runToolErrorCount = $finalReport.summary.error
    $invalidVerdictCount = $finalReport.results.Count - $finalReport.summary.total
    $runStatusText = if ($invalidVerdictCount -gt 0) {
        "INCOMPLETE ($invalidVerdictCount result(s) with missing or unsupported verdicts)"
    } elseif ($runToolErrorCount -gt 0) {
        "COMPLETED with $runToolErrorCount check error$(if ($runToolErrorCount -ne 1) { 's' }) (see TOOL ERRORS)"
    } else { 'SUCCESS' }
    Write-LogMessage -Type INFO -Message "Run `"$runId`" complete in $runElapsedText. Status: $runStatusText. Report written to `"$reportPath`"."

    $reportPath = Publish-VcfUpgradePrecheckFinalReportFile -Report $finalReport -ReportPath $reportPath -RunId $runId

    if (-not $NoSummary.IsPresent) {
        Write-VcfUpgradePrecheckConsoleSummary -Results $results.ToArray()
    }

    return $results.ToArray()
}

#endregion Orchestrator
