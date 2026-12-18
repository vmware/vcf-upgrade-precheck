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
#region PasswordComplexity

function Get-VcfUpgradePrecheckPasswordComplexityPolicy {

    <#
        .SYNOPSIS
        Returns the VCF 9.1 default character requirements for an account group.

        .DESCRIPTION
        The defaults come from Broadcom's Default Password Requirements for VCF Components.
        History, lockout, and dictionary checks need product state or a product dictionary and
        are reported separately from character requirements.

        .PARAMETER PolicyKey
        Account group in the VCF 9.1 requirements table.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityPolicy -PolicyKey Nsx

        .NOTES
        This checks VCF 9.1 defaults, not a policy customized on a target appliance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SddcOs', 'SddcLocal', 'EsxRoot', 'EsxService', 'VcenterRoot', 'VcenterSso', 'Nsx', 'OpsRoot', 'OpsAdmin', 'CollectorRoot', 'Automation', 'Logs', 'Networks')] [String]$PolicyKey
    )

    $rules = @{
        SddcOs       = @{ Min = 12; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 2; Classes = 0; NoTriple = $false; Dictionary = $true }
        SddcLocal    = @{ Min = 15; Max = 127; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $true; Dictionary = $false }
        EsxRoot      = @{ Min = 7; Max = 40; Upper = 0; Lower = 0; Digit = 0; Special = 0; Alphabetic = 0; Classes = 3; NoTriple = $false; Dictionary = $true }
        EsxService   = @{ Min = 8; Max = 20; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        VcenterRoot  = @{ Min = 15; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $true; Distinct = 8 }
        VcenterSso   = @{ Min = 8; Max = 20; Upper = 0; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        Nsx          = @{ Min = 12; Max = 128; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        OpsRoot      = @{ Min = 15; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $true }
        OpsAdmin     = @{ Min = 8; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $true }
        CollectorRoot = @{ Min = 15; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        Automation   = @{ Min = 15; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        Logs         = @{ Min = 8; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
        Networks     = @{ Min = 8; Max = 0; Upper = 1; Lower = 1; Digit = 1; Special = 1; Alphabetic = 0; Classes = 0; NoTriple = $false; Dictionary = $false }
    }

    return [PSCustomObject]$rules[$PolicyKey]
}
function Test-VcfUpgradePrecheckPasswordComplexityValue {

    <#
        .SYNOPSIS
        Evaluates observable character requirements without returning the password.

        .DESCRIPTION
        Reports missing rules only. Dictionary matching and password history cannot be proven
        from one supplied password; a passing character check remains Warning when a dictionary
        rule applies.

        .PARAMETER Password
        Password held only for this evaluation.

        .PARAMETER Policy
        Rule object returned by Get-VcfUpgradePrecheckPasswordComplexityPolicy.

        .EXAMPLE
        $policy = Get-VcfUpgradePrecheckPasswordComplexityPolicy -PolicyKey Nsx
        Test-VcfUpgradePrecheckPasswordComplexityValue -Password 'Example123!Abc' -Policy $policy

        .NOTES
        The return value contains rule names and counts, never the supplied password.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'Validates a candidate value in memory; callers unwrap it from a SecureString and the result never echoes it.')]
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Policy,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Password
    )

    $missing = [System.Collections.Generic.List[String]]::new()
    $length = $Password.Length
    $upper = [Regex]::Matches($Password, '\p{Lu}').Count
    $lower = [Regex]::Matches($Password, '\p{Ll}').Count
    $digit = [Regex]::Matches($Password, '\p{Nd}').Count
    $special = [Regex]::Matches($Password, '[\p{P}\p{S}]').Count
    $alphabetic = [Regex]::Matches($Password, '\p{L}').Count
    $classCount = [Int]($upper -gt 0) + [Int]($lower -gt 0) + [Int]($digit -gt 0) + [Int]($special -gt 0)
    if ($length -lt $Policy.Min) { $missing.Add("at least $($Policy.Min) characters") }
    if ($Policy.Max -gt 0 -and $length -gt $Policy.Max) { $missing.Add("no more than $($Policy.Max) characters") }
    if ($upper -lt $Policy.Upper) { $missing.Add('an uppercase letter') }
    if ($lower -lt $Policy.Lower) { $missing.Add('a lowercase letter') }
    if ($digit -lt $Policy.Digit) { $missing.Add('a digit') }
    if ($special -lt $Policy.Special) { $missing.Add('a special character') }
    if ($alphabetic -lt $Policy.Alphabetic) { $missing.Add("at least $($Policy.Alphabetic) letters") }
    if ($classCount -lt $Policy.Classes) { $missing.Add("at least $($Policy.Classes) character classes") }
    if ($Policy.NoTriple -and $Password -cmatch '(.)\1\1') { $missing.Add('no three identical consecutive characters') }
    if ($Policy.Distinct -gt 0 -and @($Password.ToCharArray() | Select-Object -Unique).Count -lt $Policy.Distinct) { $missing.Add("at least $($Policy.Distinct) different characters") }

    $status = 'Pass'
    $detail = 'Character rules met.'
    if ($missing.Count -gt 0) {
        $status = 'Fail'
        $detail = "Password lacks: $($missing -join ', ')."
    } elseif ($Policy.Dictionary) {
        $status = 'Warning'
        $detail = Get-VcfUpgradePrecheckPasswordComplexityDictionaryDetail
    }
    return [PSCustomObject]@{ Status = $status; Detail = $detail }
}
function New-VcfUpgradePrecheckPasswordComplexityRow {

    <#
        .SYNOPSIS
        Builds a password safe account result row.

        .DESCRIPTION
        Evaluates a supplied value against one policy. Missing values distinguish expected
        skips, generated service accounts, and unexpected evidence gaps. The row has no password
        or password derived fingerprint.

        .PARAMETER Account
        Account name.

        .PARAMETER Component
        VCF 9.1 component name.

        .PARAMETER Password
        Supplied password, when available.

        .PARAMETER PolicyKey
        Group in the VCF 9.1 requirements table.

        .PARAMETER Source
        Credential source or reason it is unavailable.

        .PARAMETER StoredSecret
        Keeps stored service secrets unverified until current authentication is established.

        .PARAMETER Target
        Appliance or host name.

        .EXAMPLE
        New-VcfUpgradePrecheckPasswordComplexityRow -Account root -Component vCenter -Password 'Example123!Abcdef' -PolicyKey VcenterRoot -Source 'Entered' -Target 'vc01.example.com'

        .NOTES
        Do not write the Password parameter to a log, result, or report.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', 'Password', Justification = 'The value is evaluated in memory and never returned or logged.')]
    Param (
        [Parameter(Mandatory = $true)] [String]$Account,
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Password = $null,
        [Parameter(Mandatory = $true)] [String]$PolicyKey,
        [Parameter(Mandatory = $true)] [String]$Source,
        [Parameter()] [Switch]$StoredSecret,
        [Parameter(Mandatory = $true)] [String]$Target
    )

    if ($null -eq $Password) {
        $status = 'Unavailable'
        $detail = "Expected password evidence was not available. Source: $Source. Complexity was not evaluated."
        if ($Component -eq 'SDDC Manager') {
            $status = 'Skipped'
            $detail = 'SDDC Manager does not expose this appliance account password through the API. No matching credential was entered.'
        } elseif ($StoredSecret -and $Account -like 'svc-vcf-*') {
            $status = 'Informational'
            $detail = 'SDDC Manager generates this service account password. Complexity was not independently verified because the API did not return the password.'
        } elseif ($Source -eq 'SDDC Manager credential API' -or $StoredSecret) {
            $status = 'Skipped'
            $detail = 'The credential API returned the account without a password. Complexity was not evaluated.'
        } elseif ($Source -like 'Entered *' -or $Source -like '*no password source*' -or $Source -eq 'No vSphere credential API source') {
            $status = 'Skipped'
            $detail = 'No matching credential was entered and this mode has no API password source. Complexity was not evaluated.'
        }
        return [PSCustomObject]@{ Component = $Component; Target = $Target; Account = $Account; Source = $Source; Status = $status; Detail = $detail }
    }
    $policy = Get-VcfUpgradePrecheckPasswordComplexityPolicy -PolicyKey $PolicyKey
    $evaluation = Test-VcfUpgradePrecheckPasswordComplexityValue -Password $Password -Policy $policy
    if ($StoredSecret -and $evaluation.Status -eq 'Pass') {
        $evaluation.Status = 'Warning'
        $evaluation.Detail = 'The stored secret meets the character rules, but the password currently set on the host was not verified.'
    }
    return [PSCustomObject]@{ Component = $Component; Target = $Target; Account = $Account; Source = $Source; Status = $evaluation.Status; Detail = $evaluation.Detail }
}
function Get-VcfUpgradePrecheckPasswordComplexityApiRow {

    <#
        .SYNOPSIS
        Evaluates managed accounts returned by the SDDC Manager credential API.

        .DESCRIPTION
        Queries managed NSX, vCenter, SSO, and ESX resources. VCF 9 requires complete owner-bound
        inventory and native ESX account types; SERVICE accounts can use custom usernames.
        Failed lookups produce unavailable rows without asserting password noncompliance. No raw
        API response or secret enters the report.

        .PARAMETER Context
        Optional owning manager context; required with a single SDK connection for VCF 9.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityApiRow

        .NOTES
        The SDDC Manager appliance's own OS accounts are not included in this API.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [PSObject]$Context
    )

    $strict = $null -ne $Context -and $Context.Mode -eq 'VCF9'
    $requestParameters = @{}
    if ($null -ne $Context -and $null -ne $Context.SddcManagerConnection) { $requestParameters.Server = @($Context.SddcManagerConnection) }
    if ($strict) {
        if (-not $requestParameters.ContainsKey('Server') -or $requestParameters.Server.Count -ne 1) { throw [InvalidOperationException]::new('VCF 9 password evaluation requires one owning manager connection.') }
        $requestParameters.PageSize = 0
    }
    $specifications = @(
        [PSCustomObject]@{ ResourceType = 'NSXT_MANAGER'; Component = 'NSX Local Manager'; AccountPattern = '^(admin|audit|root)$'; PolicyKey = 'Nsx' }
        [PSCustomObject]@{ ResourceType = 'NSXT_EDGE'; Component = 'NSX Edge'; AccountPattern = '^(admin|audit|root)$'; PolicyKey = 'Nsx' }
        [PSCustomObject]@{ ResourceType = 'VCENTER'; Component = 'vCenter'; AccountPattern = '^root$'; PolicyKey = 'VcenterRoot' }
        [PSCustomObject]@{ ResourceType = 'PSC'; Component = 'vCenter'; AccountPattern = '^administrator@'; PolicyKey = 'VcenterSso' }
        [PSCustomObject]@{ ResourceType = 'ESXI'; Component = 'ESX'; AccountPattern = '^root$'; PolicyKey = 'EsxRoot' }
    )
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $accountTypes = @('USER', 'SYSTEM', 'SERVICE')
    foreach ($specification in $specifications) {
        try {
            $response = Invoke-VcfGetCredentials -ResourceType $specification.ResourceType @requestParameters -ErrorAction Stop
            $entries = @($response.Elements)
            if ($strict) {
                $entries = @(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response -RequireMetadata)
                if (@($entries | Where-Object { $_.Resource.ResourceType -cne $specification.ResourceType -or $_.Resource.ResourceName -isnot [String] -or [String]::IsNullOrWhiteSpace($_.Resource.ResourceName) }).Count -gt 0) { throw [IO.InvalidDataException]::new('Credential inventory resource ownership is inconsistent.') }
                if ($specification.ResourceType -eq 'ESXI' -and @($entries | Where-Object { $_.AccountType -isnot [String] -or $_.AccountType -cnotin $accountTypes }).Count -gt 0) { throw [IO.InvalidDataException]::new('ESX credential account types are missing or invalid.') }
            }
            $accountPattern = $specification.AccountPattern
            $accounts = @($entries | Where-Object { $_ -and ($_.Username -match $accountPattern -or ($strict -and $specification.ResourceType -eq 'ESXI' -and $_.AccountType -ceq 'SERVICE')) })
            foreach ($account in $accounts) {
                $target = [String]$account.Resource.ResourceName
                if ([String]::IsNullOrWhiteSpace($target)) { $target = [String]$account.Resource.Fqdn }
                if ([String]::IsNullOrWhiteSpace($target)) { $target = $specification.ResourceType }
                $policyKey = $specification.PolicyKey
                $source = 'SDDC Manager credential API'
                $isStoredSecret = $strict -and $specification.ResourceType -eq 'ESXI' -and $account.AccountType -ceq 'SERVICE'
                if ($isStoredSecret) { $policyKey = 'EsxService'; $source = 'SDDC Manager stored service secret via public API' }
                $passwordValue = $account.Password
                if ($strict -and [String]::IsNullOrEmpty([String]$passwordValue)) { $passwordValue = $null }
                $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $account.Username -Component $specification.Component -Password $passwordValue -PolicyKey $policyKey -Source $source -Target $target -StoredSecret:$isStoredSecret))
            }
            if ($accounts.Count -eq 0) {
                $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account 'managed account' -Component $specification.Component -PolicyKey $specification.PolicyKey -Source 'No matching credential returned' -Target $specification.ResourceType))
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not query $($specification.ResourceType) credentials for the password complexity check."
            $failure = New-VcfUpgradePrecheckPasswordComplexityRow -Account 'managed account' -Component $specification.Component -PolicyKey $specification.PolicyKey -Source 'Credential API lookup failed' -Target $specification.ResourceType
            $failure.Detail = 'Credential API lookup failed. Check the owning manager connection and credential-read permissions; account coverage and password compliance remain unverified.'
            if ($_.Exception -is [IO.InvalidDataException]) {
                $failure.Detail = 'The owning manager returned incomplete or inconsistent credential inventory. Account coverage and password compliance remain unverified.'
            } elseif ($_.Exception -is [UnauthorizedAccessException]) {
                $failure.Detail = 'Credential API access was denied. Check credential-read permissions; account coverage and password compliance remain unverified.'
            } elseif ($_.Exception -is [TimeoutException]) {
                $failure.Detail = 'Credential API lookup timed out. Retry the check; account coverage and password compliance remain unverified.'
            }
            $rows.Add($failure)
        } finally {
            Remove-Variable -Name response, entries, accounts, account, passwordValue -ErrorAction SilentlyContinue
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexityDirectRow {

    <#
        .SYNOPSIS
        Evaluates credentials entered for vSphere mode.

        .DESCRIPTION
        Uses the directly supplied vCenter root and SSO credentials and, when the configured
        NSX login is admin, that credential. Discovers NSX Edge nodes but marks their account
        passwords skipped in this mode.

        .PARAMETER Context
        Current scan context.

        .EXAMPLE
        $context = New-VcfUpgradePrecheckContext
        Get-VcfUpgradePrecheckPasswordComplexityDirectRow -Context $context

        .NOTES
        A username mismatch is never treated as the built in account's password.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $vcenter = [String]$Context.ManagementVCenterFqdn
    $root = $null
    if ($Context.VCenterRootCredential -and $Context.VCenterRootCredential.UserName -eq 'root') { $root = $Context.VCenterRootCredential.GetNetworkCredential().Password }
    $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account root -Component vCenter -Password $root -PolicyKey VcenterRoot -Source 'Entered vCenter root credential' -Target $vcenter))
    Remove-Variable -Name root -ErrorAction SilentlyContinue

    $sso = $null
    if ($Context.VCenterCredential -and $Context.VCenterCredential.UserName -match '^administrator@') { $sso = $Context.VCenterCredential.GetNetworkCredential().Password }
    $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account 'administrator@<SSO domain>' -Component 'vCenter' -Password $sso -PolicyKey VcenterSso -Source 'Entered vCenter API credential when administrator is used' -Target $vcenter))
    Remove-Variable -Name sso -ErrorAction SilentlyContinue

    if ($Context.NsxManagerFqdn) {
        $nsx = $null
        if ($Context.NsxManagerCredential -and $Context.NsxManagerCredential.UserName -eq 'admin') { $nsx = $Context.NsxManagerCredential.GetNetworkCredential().Password }
        $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account admin -Component 'NSX Local Manager' -Password $nsx -PolicyKey Nsx -Source 'Entered NSX API credential when admin is used' -Target $Context.NsxManagerFqdn))
        foreach ($account in @('root', 'audit')) {
            $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $account -Component 'NSX Local Manager' -PolicyKey Nsx -Source 'No vSphere credential API source' -Target $Context.NsxManagerFqdn))
        }
        Remove-Variable -Name nsx -ErrorAction SilentlyContinue
        try {
            $edgeNodes = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $Context.NsxManagerFqdn -ErrorAction Stop | Where-Object { $_.NodeType -eq 'Edge' })
            $edgeAccounts = @('admin', 'audit', 'root')
            foreach ($edgeNode in $edgeNodes) {
                $target = if ($edgeNode.Name) { [String]$edgeNode.Name } else { [String]$edgeNode.Id }
                if ([String]::IsNullOrWhiteSpace($target)) { continue }
                foreach ($account in $edgeAccounts) {
                    $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $account -Component 'NSX Edge' -PolicyKey Nsx -Source 'NSX Edge inventory; no password source in vSphere mode' -Target $target))
                }
            }
        } catch {
            Write-LogMessage -Type WARNING -Message "Could not discover NSX Edge nodes for password complexity on `"$($Context.NsxManagerFqdn)`"."
            $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account 'managed account' -Component 'NSX Edge' -PolicyKey Nsx -Source 'NSX Edge inventory lookup failed' -Target $Context.NsxManagerFqdn))
        }
    }
    $inventory = Get-VcfUpgradePrecheckPasswordComplexityEsxClusterMap -Context $Context
    $clusters = @($inventory.Hosts | Group-Object -Property ClusterKey)
    if ($clusters.Count -eq 0) {
        $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account root -Component ESX -PolicyKey EsxRoot -Source 'No vSphere credential API source' -Target $vcenter))
    } else {
        foreach ($cluster in $clusters) {
            $firstHost = $cluster.Group[0]
            $target = "$($firstHost.Cluster) ($($firstHost.VCenter))"
            $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account root -Component ESX -PolicyKey EsxRoot -Source 'No vSphere credential API source' -Target $target))
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexitySddcRow {

    <#
        .SYNOPSIS
        Evaluates available SDDC Manager appliance account passwords.

        .DESCRIPTION
        The appliance's own root, vcf, backup, and admin@local passwords are not supplied by
        the managed component credential API. Uses only a matching entered account credential.

        .PARAMETER Context
        Current scan context.

        .EXAMPLE
        $context = New-VcfUpgradePrecheckContext
        Get-VcfUpgradePrecheckPasswordComplexitySddcRow -Context $context

        .NOTES
        Skipped account passwords must not be inferred from a different SDDC Manager login.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $fqdn = [String]$Context.SddcManagerFqdn
    $root = $null
    if ($Context.SddcManagerRootCredential) { $root = $Context.SddcManagerRootCredential.GetNetworkCredential().Password }
    $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account root -Component 'SDDC Manager' -Password $root -PolicyKey SddcOs -Source 'Entered appliance root credential' -Target $fqdn))
    Remove-Variable -Name root -ErrorAction SilentlyContinue

    foreach ($account in @('vcf', 'backup', 'admin@local')) {
        $loginPassword = $null
        if ($Context.SddcManagerCredential -and $Context.SddcManagerCredential.UserName -eq $account) {
            $loginPassword = $Context.SddcManagerCredential.GetNetworkCredential().Password
        }
        $policyKey = if ($account -eq 'admin@local') { 'SddcLocal' } else { 'SddcOs' }
        $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $account -Component 'SDDC Manager' -Password $loginPassword -PolicyKey $policyKey -Source 'Entered SDDC Manager login when account matches' -Target $fqdn))
        Remove-Variable -Name loginPassword -ErrorAction SilentlyContinue
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexityEndpointRow {

    <#
        .SYNOPSIS
        Evaluates entered application credentials for declared Aria endpoints.

        .DESCRIPTION
        An account is evaluated only when the configured endpoint username matches the VCF
        account in the default requirements table.

        .PARAMETER Context
        Current scan context.

        .EXAMPLE
        $context = New-VcfUpgradePrecheckContext
        Get-VcfUpgradePrecheckPasswordComplexityEndpointRow -Context $context

        .NOTES
        Aria Automation configadmin is distinct from the Aria Automation admin UI account.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $specifications = @(
        [PSCustomObject]@{ Component = 'Aria Operations'; Account = 'admin'; PolicyKey = 'OpsAdmin'; Endpoints = @($Context.AriaOpsEndpoints); Credentials = $Context.AriaOpsEndpointCredentials }
        [PSCustomObject]@{ Component = 'Aria Automation'; Account = 'admin'; PolicyKey = 'Automation'; Endpoints = @($Context.AriaAutomationEndpoints); Credentials = $Context.AriaAutomationEndpointCredentials }
        [PSCustomObject]@{ Component = 'Aria Operations for Logs'; Account = 'admin'; PolicyKey = 'Logs'; Endpoints = @($Context.AriaOpsForLogsEndpoints); Credentials = $Context.AriaOpsForLogsEndpointCredentials }
        [PSCustomObject]@{ Component = 'Aria Operations for Networks'; Account = 'admin@local'; PolicyKey = 'Networks'; Endpoints = @($Context.AriaOpsForNetworksEndpoints); Credentials = $Context.AriaOpsForNetworksEndpointCredentials }
    )
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($specification in $specifications) {
        foreach ($endpoint in $specification.Endpoints) {
            if (-not $endpoint) { continue }
            $password = $null
            $credential = $specification.Credentials[$endpoint.Fqdn]
            if ($credential -and $credential.UserName -eq $specification.Account) {
                $password = $credential.GetNetworkCredential().Password
            }
            $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $specification.Account -Component $specification.Component -Password $password -PolicyKey $specification.PolicyKey -Source 'Entered endpoint login when account matches' -Target $endpoint.Fqdn))
            Remove-Variable -Name password, credential -ErrorAction SilentlyContinue
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexityGuestRow {

    <#
        .SYNOPSIS
        Evaluates supplied Aria appliance guest passwords.

        .DESCRIPTION
        Resolves each VM scoped credential from the scan context and distinguishes Aria
        Operations cloud proxies from cluster nodes using the configured proxy VM list.

        .PARAMETER Context
        Current scan context.

        .EXAMPLE
        $context = New-VcfUpgradePrecheckContext
        Get-VcfUpgradePrecheckPasswordComplexityGuestRow -Context $context

        .NOTES
        A missing required VM credential produces an unavailable row for that VM.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $specifications = @(
        [PSCustomObject]@{ Component = 'Aria Operations'; Account = 'root'; PolicyKey = 'OpsRoot'; Endpoints = @($Context.AriaOpsEndpoints) }
        [PSCustomObject]@{ Component = 'Aria Automation'; Account = 'root'; PolicyKey = 'Automation'; Endpoints = @($Context.AriaAutomationEndpoints) }
        [PSCustomObject]@{ Component = 'Aria Operations for Logs'; Account = 'root'; PolicyKey = 'Logs'; Endpoints = @($Context.AriaOpsForLogsEndpoints) }
        [PSCustomObject]@{ Component = 'Aria Operations for Networks'; Account = 'support'; PolicyKey = 'Networks'; Endpoints = @($Context.AriaOpsForNetworksEndpoints) }
    )
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($specification in $specifications) {
        foreach ($endpoint in $specification.Endpoints) {
            if (-not $endpoint) { continue }
            foreach ($group in Get-VcfUpgradePrecheckAriaGuestVmGroup -Endpoint $endpoint) {
                foreach ($vmName in $group.VmNames) {
                    $vcenterKey = [String]$group.VCenterFqdn
                    $vmKey = ''
                    $password = $null
                    $credential = $null
                    $source = 'Entered appliance guest credential'
                    if ($vcenterKey) {
                        $vcenterKey = $vcenterKey.TrimEnd('.').ToLowerInvariant()
                        $vmKey = "$vcenterKey|$($vmName.ToLowerInvariant())"
                        if ($Context.AriaVmRootCredentials.ContainsKey($vmKey)) {
                            $credential = $Context.AriaVmRootCredentials[$vmKey]
                            if ($credential.UserName -ne $specification.Account) { $source = 'Appliance shell credential for a different account' }
                        } elseif ($Context.AriaRequiredVmRootCredentials.ContainsKey($vmKey)) {
                            $source = 'Required appliance shell credential'
                        } else {
                            $credential = Get-VcfUpgradePrecheckAriaSharedGuestCredential -Context $Context -Fqdn $vcenterKey -Username $specification.Account
                        }
                    }
                    if ($credential -and $credential.UserName -eq $specification.Account) { $password = $credential.GetNetworkCredential().Password }
                    $component = $specification.Component
                    $policyKey = $specification.PolicyKey
                    if ($component -eq 'Aria Operations' -and $Context.AriaOpsCollectorVmNames.ContainsKey($vmKey)) {
                        $component = 'Aria Operations Collector'
                        $policyKey = 'CollectorRoot'
                    }
                    $target = $vmName
                    if ($endpoint.ProxyVCenterGroups) { $target = "$vmName ($($group.VCenterFqdn))" }
                    $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account $specification.Account -Component $component -Password $password -PolicyKey $policyKey -Source $source -Target $target))
                    Remove-Variable -Name password, credential -ErrorAction SilentlyContinue
                }
            }
        }
    }
    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexityServiceRow {

    <#
        .SYNOPSIS
        Evaluates ESX service secrets stored by SDDC Manager.

        .DESCRIPTION
        Uses one guest Python process to call the local service credential endpoint without child command-line secrets.
        A stored secret may differ from a password changed directly on the ESX host.

        .PARAMETER Context
        Current scan context with SDDC Manager login and root credentials.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityServiceRow -Context $context

        .NOTES
        The guest command suppresses failed API output so a secret cannot enter a failure log.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    if (-not $Context.SddcManagerRootCredential -or -not $Context.SddcManagerCredential) { return @() }
    $login = $Context.SddcManagerCredential.GetNetworkCredential()
    $payload = @{ username = $login.UserName; password = $login.Password } | ConvertTo-Json -Compress
    $encodedPayload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
    $scriptText = @"
set +x
python3 -B - <<'VCF_SERVICE_CREDENTIALS'
import base64, json, ssl, sys
from urllib.request import Request, build_opener, HTTPRedirectHandler, HTTPSHandler, ProxyHandler
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None
opener = build_opener(ProxyHandler({}), NoRedirect(), HTTPSHandler(context=ssl._create_unverified_context()))
limit = 8 * 1024 * 1024
try:
    payload = base64.b64decode('$encodedPayload')
    request = Request('http://127.0.0.1/v1/tokens', data=payload, headers={'Content-Type': 'application/json'})
    with opener.open(request, timeout=15) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('limit')
    token = json.loads(data).get('accessToken')
    if not isinstance(token, str) or not token:
        raise ValueError('token')
    request = Request('https://localhost/v1/system/credentials/service', headers={'Authorization': 'Bearer ' + token})
    with opener.open(request, timeout=20) as response:
        data = response.read(limit + 1)
    if len(data) > limit:
        raise ValueError('limit')
    result = json.loads(data)
    if not isinstance(result, list):
        raise ValueError('shape')
    print(json.dumps(result))
except Exception:
    sys.exit(1)
VCF_SERVICE_CREDENTIALS
"@
    try {
        $vcenter = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
        $vmName = $Context.SddcManagerFqdn.Split('.')[0]
        $result = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenter -Fqdn $Context.SddcManagerFqdn -Context $Context -Credential $Context.SddcManagerRootCredential -ScriptText $scriptText -SensitiveScript
        if (-not $result.Success -or [String]::IsNullOrWhiteSpace($result.ScriptOutput)) { return @() }
        $serviceCredentials = @(ConvertFrom-Json -InputObject $result.ScriptOutput)
        $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
        foreach ($serviceCredential in $serviceCredentials) {
            if ($serviceCredential.TargetType -ne 'ESXI' -or $serviceCredential.Username -notmatch '^svc-vcf-') { continue }
            $row = New-VcfUpgradePrecheckPasswordComplexityRow -Account $serviceCredential.Username -Component ESX `
                -Password $serviceCredential.Secret -PolicyKey EsxService -Source 'SDDC Manager stored service secret via guest API' -Target $serviceCredential.Username.Substring(8) -StoredSecret
            $rows.Add($row)
        }
        return $rows.ToArray()
    } catch {
        Write-LogMessage -Type WARNING -Message 'Could not evaluate SDDC Manager service credential secrets through guest operations.'
        return @()
    } finally {
        Remove-Variable -Name login, payload, encodedPayload, scriptText, result, serviceCredentials, serviceCredential -ErrorAction SilentlyContinue
    }
}
function New-VcfUpgradePrecheckPasswordComplexityInformationRow {

    <#
        .SYNOPSIS
        Records a known account whose password is not available to the check.

        .PARAMETER Account
        Account name in the VCF 9.1 requirements table.

        .PARAMETER Component
        Component containing the account.

        .PARAMETER Target
        Component target or resource type when its target is unknown.

        .PARAMETER Source
        Reason the password was not available.

        .EXAMPLE
        New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account audit -Component 'NSX Edge' -Target 'edge01' -Source 'No matching credential returned'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Account,
        [Parameter(Mandatory = $true)] [String]$Component,
        [Parameter(Mandatory = $true)] [String]$Target,
        [Parameter(Mandatory = $true)] [String]$Source
    )

    return [PSCustomObject]@{
        Component = $Component
        Target = $Target
        Account = $Account
        Source = $Source
        Status = 'Informational'
        Detail = 'No password was returned, so this account was not evaluated.'
    }
}
function Get-VcfUpgradePrecheckPasswordComplexityInformationRow {

    <#
        .SYNOPSIS
        Lists supported component accounts absent from the available credential rows.

        .PARAMETER Context
        Current scan context.

        .PARAMETER Rows
        Rows already evaluated or marked unavailable.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityInformationRow -Context $context -Rows $rows

        .NOTES
        Consoleuser, Fleet Management, and Protection and Recovery remain outside this check.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $information = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($group in @($Rows | Where-Object { $_.Component -in @('NSX Local Manager', 'NSX Edge') } | Group-Object -Property Component, Target)) {
        $component = $group.Group[0].Component
        $target = $group.Group[0].Target
        foreach ($account in @('root', 'admin', 'audit')) {
            if (@($group.Group | Where-Object { $_.Account -eq $account }).Count -gt 0) { continue }
            $information.Add((New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account $account -Component $component -Target $target -Source 'No account password returned by the credential source'))
        }
    }
    if ($Context.Mode -eq 'VCF9') { return $information.ToArray() }
    foreach ($row in @($Rows | Where-Object { $_.Component -eq 'Aria Operations' -and $_.Account -eq 'root' })) {
        $information.Add((New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account 'admin (OS)' -Component $row.Component -Target $row.Target -Source 'No appliance OS admin credential source'))
    }
    foreach ($row in @($Rows | Where-Object { $_.Component -eq 'Aria Operations for Networks' -and $_.Account -eq 'support' })) {
        $information.Add((New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account root -Component $row.Component -Target $row.Target -Source 'No Networks root credential source'))
    }
    foreach ($endpoint in @($Context.AriaAutomationEndpoints | Where-Object { $_ -and $_.Fqdn })) {
        $information.Add((New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account 'vmware-system-user' -Component 'Aria Automation' -Target $endpoint.Fqdn -Source 'No Automation service account credential source'))
    }
    return $information.ToArray()
}
function Get-VcfUpgradePrecheckPasswordComplexityEsxClusterMap {

    <#
        .SYNOPSIS
        Maps unique ESX host names and aliases to scoped inventory identities.

        .PARAMETER Context
        Current scan context.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityEsxClusterMap -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $byHost = @{}
    $clusterCounts = @{}
    $seenHosts = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $hostEntries = [System.Collections.Generic.List[PSCustomObject]]::new()
    try {
        if ($Context.Mode -eq 'vSphere') {
            $vcenters = @($Context.ManagementVCenterFqdn | Where-Object { $_ })
        } else {
            $vcenters = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        }
    } catch {
        Write-LogMessage -Type WARNING -Message 'Could not resolve vCenter inventory for ESX password result grouping.'
        return [PSCustomObject]@{ Complete = $false; ByHost = $byHost; ClusterCounts = $clusterCounts; Hosts = $hostEntries.ToArray() }
    }
    $complete = $vcenters.Count -gt 0
    foreach ($vcenter in $vcenters) {
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $vcenter)
            foreach ($hostItem in $hosts) {
                $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $hostItem
                $hostId = $identity.HostId
                if ($hostId -and $hostId -cnotlike 'HostSystem-*') { $hostId = "HostSystem-$hostId" }
                if ($hostId -and -not $seenHosts.Add("$vcenter|$hostId")) { continue }
                $hostName = ([String]$hostItem.Name).TrimEnd('.')
                if (-not $hostName) { $complete = $false; continue }
                $clusterName = [String]$hostItem.Parent.Name
                $clusterId = $identity.ClusterId
                if (-not $clusterId) { $clusterId = $clusterName }
                $clusterKey = if ($clusterId) { "$vcenter|$clusterId" } else { '' }
                $entry = [PSCustomObject]@{
                    Host = $hostName; HostId = $hostId; Cluster = $clusterName; VCenter = [String]$vcenter; ClusterKey = $clusterKey
                    UnavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -Server $vcenter -VMHost $hostItem
                }
                if ($clusterKey) {
                    $hostEntries.Add($entry)
                    if (-not $clusterCounts.ContainsKey($clusterKey)) { $clusterCounts[$clusterKey] = 0 }
                    $clusterCounts[$clusterKey]++
                }
                $hostNames = @($hostName, $hostName.Split('.')[0]) | Select-Object -Unique
                foreach ($name in $hostNames) {
                    if ($byHost.ContainsKey($name)) { $byHost[$name] = $null }
                    else { $byHost[$name] = $entry }
                }
            }
        } catch {
            $complete = $false
            Write-LogMessage -Type WARNING -Message "Could not read ESX host inventory from $vcenter for password result grouping."
        }
    }
    return [PSCustomObject]@{ Complete = $complete; ByHost = $byHost; ClusterCounts = $clusterCounts; Hosts = $hostEntries.ToArray() }
}
function Get-VcfUpgradePrecheckPasswordComplexityDictionaryDetail {

    <#
        .SYNOPSIS
        Returns the detail text for a password whose dictionary rule applies.

        .DESCRIPTION
        The default text asks the operator to confirm the password has no dictionary words. The
        Enforced text is used when the host's current password quality policy enforces the rule.

        .PARAMETER Enforced
        Returns the text for a host that currently enforces the dictionary rule.

        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityDictionaryDetail -Enforced
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter()] [Switch]$Enforced
    )

    if ($Enforced) {
        return 'Character rules met. ESX checks dictionary words through Security.PasswordQualityControl. The result shows the current setting, which may differ from the setting when the password was set.'
    }
    return 'Character rules met. This check cannot detect dictionary words, so confirm the password contains none.'
}
function Test-VcfUpgradePrecheckEsxPasswordQualityControl {

    <#
        .SYNOPSIS
        Tests whether an ESX password quality policy string enforces its dictionary rule.

        .DESCRIPTION
        The pam_passwdqc dictionary and word list checks have no switch of their own. They run
        whenever the policy enforces and the substring match length is not 0. An empty or
        unrecognized value, enforce=none, or match=0 is reported as not enforced so the result
        stays a Warning rather than a false Pass.

        .PARAMETER Value
        Value of the Security.PasswordQualityControl advanced setting.

        .EXAMPLE
        Test-VcfUpgradePrecheckEsxPasswordQualityControl -Value 'retry=3 min=disabled,disabled,disabled,7,7'
    #>

    [CmdletBinding()]
    [OutputType([Boolean])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$Value
    )

    if ([String]::IsNullOrWhiteSpace($Value)) { return $false }
    $options = @{}
    foreach ($token in @($Value.Trim() -split '\s+')) {
        $pair = $token -split '=', 2
        if ($pair.Count -eq 2) { $options[$pair[0]] = $pair[1] }
    }
    if (-not $options.ContainsKey('min')) { return $false }
    if ($options['enforce'] -eq 'none') { return $false }
    if ($options['match'] -eq '0') { return $false }
    return $true
}
function Get-VcfUpgradePrecheckPasswordComplexityEsxDictionaryEvidence {

    <#
        .SYNOPSIS
        Reads one host's password quality policy in its owning vCenter worker session.
        .DESCRIPTION
        Returns scalar enforcement evidence. An unreadable policy remains unverified without
        discarding successful evidence from other hosts. No account secret enters the worker queue.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER WorkItem
        Deduplicated host identity and progress label.
        .EXAMPLE
        Get-VcfUpgradePrecheckPasswordComplexityEsxDictionaryEvidence -Server 'vc.example.com' -WorkItem $item
        .NOTES
        Reads Security.PasswordQualityControl without changing host configuration.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $enforced = $false
    try {
        $value = Get-VcfUpgradePrecheckEsxPasswordQualityControl -Server $Server -HostId $WorkItem.HostId
        $enforced = Test-VcfUpgradePrecheckEsxPasswordQualityControl -Value $value
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not read the password quality policy from ESX host $($WorkItem.Host)."
    }
    return [PSCustomObject]@{ HostKey = $WorkItem.HostKey; Enforced = $enforced }
}
function Update-VcfUpgradePrecheckPasswordComplexityEsxDictionaryRow {

    <#
        .SYNOPSIS
        Promotes ESX root rows to Pass when the host enforces the dictionary rule.
        .DESCRIPTION
        Reads each eligible host once through bounded workers grouped by owning vCenter.
        Per-host reads retain failure isolation; an unreadable policy keeps its Warning.
        Known unavailable hosts are skipped without a request, and character failures remain.
        Rows are updated in place after collection.
        .PARAMETER Context
        Run context used to open worker-owned vCenter sessions.
        .PARAMETER Inventory
        ESX host and cluster map from Get-VcfUpgradePrecheckPasswordComplexityEsxClusterMap.
        .PARAMETER MaxConcurrentHosts
        Shared host scan parallelism, from 1 through 50. One runs in the caller's session.
        .PARAMETER Rows
        Account rows before ESX grouping; an empty set performs no requests.
        .EXAMPLE
        Update-VcfUpgradePrecheckPasswordComplexityEsxDictionaryRow -Context $context -Inventory $inventory -Rows $rows
        .NOTES
        Workers receive host identities rather than password rows. vCenters run sequentially.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Rows
    )

    $pendingDetail = Get-VcfUpgradePrecheckPasswordComplexityDictionaryDetail
    $enforcedDetail = Get-VcfUpgradePrecheckPasswordComplexityDictionaryDetail -Enforced
    $pendingHosts = @{}
    $pendingRows = [System.Collections.Generic.List[Object]]::new()
    foreach ($row in $Rows) {
        if ($row.Component -ne 'ESX' -or $row.Account -ne 'root' -or $row.Status -ne 'Warning' -or $row.Detail -ne $pendingDetail) { continue }
        $target = ([String]$row.Target).TrimEnd('.')
        $hostEntry = $Inventory.ByHost[$target]
        if ($Inventory.Complete -eq $false -or ($Inventory.ByHost.ContainsKey($target) -and -not $hostEntry)) {
            $row.Detail = "Could not verify a unique ESX host identity. $pendingDetail"
            continue
        }
        if (-not $hostEntry) { continue }
        if ($hostEntry.UnavailableReason) {
            $row.Status = 'Skipped'; $row.Detail = [String]$hostEntry.UnavailableReason
            continue
        }
        if (-not $hostEntry.HostId) {
            $row.Detail = "Could not verify the ESX host managed-object ID. $pendingDetail"
            continue
        }
        $hostKey = "$($hostEntry.VCenter)|$($hostEntry.HostId)"
        $pendingRows.Add([PSCustomObject]@{ Row = $row; HostKey = $hostKey })
        if (-not $pendingHosts.ContainsKey($hostKey)) {
            $pendingHosts[$hostKey] = [PSCustomObject]@{
                Host = $hostEntry.Host; HostId = $hostEntry.HostId; HostKey = $hostKey; VCenter = $hostEntry.VCenter
                VMHost = [PSCustomObject]@{ Name = $hostEntry.Host }
            }
        }
    }
    $enforcedByHost = @{}
    foreach ($group in @($pendingHosts.Values | Group-Object -Property VCenter | Sort-Object -Property Name)) {
        $items = @($group.Group | Sort-Object -Property Host)
        $evidence = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $group.Name -WorkItem $items `
            -CommandName 'Get-VcfUpgradePrecheckPasswordComplexityEsxDictionaryEvidence' -CommandParameters @{ Server = $group.Name } -MaxConcurrentHosts $MaxConcurrentHosts)
        foreach ($hostEvidence in @($evidence | Group-Object -Property HostKey)) {
            if ($hostEvidence.Count -eq 1 -and $pendingHosts.ContainsKey($hostEvidence.Name) -and
                $hostEvidence.Group[0].Enforced -is [Bool] -and $hostEvidence.Group[0].Enforced) {
                $enforcedByHost[$hostEvidence.Name] = $true
            }
        }
    }
    foreach ($pending in $pendingRows) {
        if ($enforcedByHost[$pending.HostKey]) {
            $pending.Row.Status = 'Pass'
            $pending.Row.Detail = $enforcedDetail
        }
    }
}
function Compress-VcfUpgradePrecheckPasswordComplexityEsxRow {

    <#
        .SYNOPSIS
        Collapses identical ESX account verdicts to one row per complete cluster.

        .DESCRIPTION
        Preserves actual registered VCF 9 service identities and uses a generic unavailable
        account when none is known. Legacy mode retains its default account-name convention.
        Only complete clusters with matching status evidence are collapsed.

        .PARAMETER Context
        Current scan context.

        .PARAMETER Rows
        Account rows before ESX grouping.

        .PARAMETER MaxConcurrentHosts
        Shared host scan parallelism for ESX dictionary policy reads, from 1 through 50.

        .EXAMPLE
        Compress-VcfUpgradePrecheckPasswordComplexityEsxRow -Context $context -Rows $rows
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory = $true)] [Object[]]$Rows
    )

    $inventory = Get-VcfUpgradePrecheckPasswordComplexityEsxClusterMap -Context $Context
    Update-VcfUpgradePrecheckPasswordComplexityEsxDictionaryRow -Context $Context -Inventory $inventory -Rows $Rows -MaxConcurrentHosts $MaxConcurrentHosts
    if ($inventory.ByHost.Count -eq 0 -or $inventory.Complete -eq $false) { return $Rows }
    $workingRows = [System.Collections.Generic.List[PSCustomObject]]::new([PSCustomObject[]]$Rows)
    $apiOnly = $Context.Mode -eq 'VCF9'
    foreach ($hostEntry in $inventory.Hosts) {
        if (-not $inventory.ByHost[$hostEntry.Host]) { continue }
        $shortName = $hostEntry.Host.Split('.')[0]
        $expectedAccounts = @('root', "svc-vcf-$shortName")
        if ($apiOnly) {
            $expectedAccounts = @('root')
            $serviceAccounts = @($workingRows | Where-Object { $_.Component -eq 'ESX' -and $_.Source -eq 'SDDC Manager stored service secret via public API' -and $_.Target -ieq $hostEntry.Host })
            if ($serviceAccounts.Count -gt 0) { $expectedAccounts += @($serviceAccounts.Account) }
            else { $expectedAccounts += 'managed service account' }
        }
        foreach ($account in $expectedAccounts) {
            $present = @($workingRows | Where-Object {
                $_.Component -eq 'ESX' -and $_.Account -eq $account -and $_.Target -in @($hostEntry.Host, $shortName)
            }).Count -gt 0
            if ($present) { continue }
            $workingRows.Add((New-VcfUpgradePrecheckPasswordComplexityInformationRow -Account $account -Component ESX -Target $hostEntry.Host -Source 'No credential returned for this inventoried host'))
        }
    }
    $mapped = [System.Collections.Generic.List[PSCustomObject]]::new()
    for ($i = 0; $i -lt $workingRows.Count; $i++) {
        $row = $workingRows[$i]
        if ($row.Component -ne 'ESX') { continue }
        $family = if ($row.Account -eq 'root') { 'root' } elseif ($row.Account -like 'svc-vcf-*') { 'svc-vcf-<host>' } else { '' }
        if (-not $family) { continue }
        $hostKey = ([String]$row.Target).TrimEnd('.')
        if (-not $inventory.ByHost.ContainsKey($hostKey)) { continue }
        $hostEntry = $inventory.ByHost[$hostKey]
        if (-not $hostEntry.ClusterKey) { continue }
        $mapped.Add([PSCustomObject]@{ Index = $i; Row = $row; Host = $hostEntry.Host; Cluster = $hostEntry.Cluster; VCenter = $hostEntry.VCenter; ClusterKey = $hostEntry.ClusterKey; Family = $family })
    }
    $replacements = @{}
    $suppressed = @{}
    foreach ($group in @($mapped | Group-Object -Property ClusterKey, Family)) {
        $members = @($group.Group)
        $clusterKey = $members[0].ClusterKey
        $hostCount = $inventory.ClusterCounts[$clusterKey]
        $uniqueHosts = @($members.Host | Select-Object -Unique)
        $statuses = @($members.Row.Status | Select-Object -Unique)
        if ($members.Count -ne $hostCount -or $uniqueHosts.Count -ne $hostCount -or $statuses.Count -ne 1) { continue }
        $evidence = @($members | ForEach-Object { "$($_.Row.Source)|$($_.Row.Detail)" } | Select-Object -Unique)
        $detail = if ($evidence.Count -eq 1) {
            $members[0].Row.Detail
        } else {
            "Hosts share status $($statuses[0]), with different details. $(($members | ForEach-Object { "$($_.Host): $($_.Row.Source); $($_.Row.Detail)" }) -join '; ')"
        }
        $first = $members[0].Index
        $replacements[$first] = [PSCustomObject]@{
            Component = 'ESX'; Target = "$($members[0].Cluster) ($($members[0].VCenter))"
            Account = $members[0].Family; Source = $members[0].Row.Source; 'Hosts covered' = $hostCount
            Status = $statuses[0]; Detail = $detail
        }
        foreach ($member in $members | Select-Object -Skip 1) { $suppressed[$member.Index] = $true }
    }
    $hostNote = ' This result covers this host only.'
    $compressed = for ($i = 0; $i -lt $workingRows.Count; $i++) {
        if ($replacements.ContainsKey($i)) { $replacements[$i] }
        elseif (-not $suppressed.ContainsKey($i)) {
            $row = $workingRows[$i]
            if ($row.Component -eq 'ESX' -and $row.Account -match '^(root|svc-vcf-)' -and $row.Status -in @('Pass', 'Warning', 'Fail')) { $row.Detail = "$($row.Detail)$hostNote" }
            $row
        }
    }
    return @($compressed)
}
function Test-VcfPasswordComplexity {

    <#
        .SYNOPSIS
        Checks available component passwords against VCF 9.1 default complexity rules.

        .DESCRIPTION
        Evaluates only accounts whose passwords are entered for this run or returned by the
        SDDC Manager credential API. Reports unavailable accounts explicitly. History and customized
        product policy rules cannot be verified from one password; the ESX dictionary rule is
        accepted when the host's current password quality policy enforces it, otherwise it
        remains a Warning. VCF 9 uses
        complete owner-bound public inventory for infrastructure and entered manager accounts;
        withheld secrets remain unverified and legacy Aria/guest collectors are omitted.

        .PARAMETER Context
        Current scan context.

        .PARAMETER DisplayName
        Optional catalog display name override.

        .PARAMETER MaxConcurrentHosts
        Shared host scan parallelism for ESX dictionary policy reads, from 1 through 50.

        .EXAMPLE
        $context = New-VcfUpgradePrecheckContext
        Test-VcfPasswordComplexity -Context $context

        .NOTES
        Never writes a password, password fragment, or fingerprint to a result or log.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $startedAt = Get-Date
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    if ($Context.Mode -eq 'vSphere') {
        $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexityDirectRow -Context $Context))
    } else {
        $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexityApiRow -Context $Context))
        $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexitySddcRow -Context $Context))
        $serviceRows = @()
        $missingServiceSource = 'Guest operations service credential lookup unavailable'
        if ($Context.Mode -eq 'VCF9') { $serviceRows = @($rows | Where-Object { $_.Component -eq 'ESX' -and $_.Source -eq 'SDDC Manager stored service secret via public API' }) }
        else {
            $serviceRows = @(Get-VcfUpgradePrecheckPasswordComplexityServiceRow -Context $Context)
            $rows.AddRange([PSCustomObject[]]$serviceRows)
        }
        if ($Context.Mode -eq 'VCF9') { $missingServiceSource = 'Public API service credential secret unavailable' }
        foreach ($esxRoot in @($rows | Where-Object { $_.Component -eq 'ESX' -and $_.Account -eq 'root' -and $_.Target -ne 'ESX' })) {
            $hostName = $esxRoot.Target.Split('.')[0]
            if ($Context.Mode -eq 'VCF9') {
                if ($serviceRows | Where-Object { $_.Target -ieq $esxRoot.Target }) { continue }
                $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account 'managed service account' -Component ESX -PolicyKey EsxService -Source $missingServiceSource -Target $esxRoot.Target))
                continue
            }
            if ($serviceRows | Where-Object { $_.Account -eq "svc-vcf-$hostName" }) { continue }
            $rows.Add((New-VcfUpgradePrecheckPasswordComplexityRow -Account "svc-vcf-$hostName" -Component ESX -PolicyKey EsxService -Source $missingServiceSource -Target $esxRoot.Target))
        }
    }
    if ($Context.Mode -ne 'VCF9') {
        $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexityEndpointRow -Context $Context))
        $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexityGuestRow -Context $Context))
    }
    $rows.AddRange([PSCustomObject[]]@(Get-VcfUpgradePrecheckPasswordComplexityInformationRow -Context $Context -Rows $rows.ToArray()))
    if ($Context.Mode -ne 'vSphere') {
        $rows = [System.Collections.Generic.List[PSCustomObject]]::new([PSCustomObject[]]@(Compress-VcfUpgradePrecheckPasswordComplexityEsxRow -Context $Context -Rows $rows.ToArray() -MaxConcurrentHosts $MaxConcurrentHosts))
    }
    foreach ($row in $rows) {
        if ($row.Component -eq 'ESX') { $row.Component = 'ESXi' }
        if ($row.Component -eq 'NSX Local Manager') { $row.Component = 'NSX Manager' }
    }
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new([PSCustomObject[]]@($rows | Sort-Object -Property Component, Account, Target))

    $status = 'Skipped'
    $detail = 'No account passwords were returned, so none were evaluated.'
    $failed = @($rows | Where-Object { $_.Status -eq 'Fail' }).Count
    $warning = @($rows | Where-Object { $_.Status -eq 'Warning' }).Count
    $unavailable = @($rows | Where-Object { $_.Status -eq 'Unavailable' }).Count
    $passed = @($rows | Where-Object { $_.Status -eq 'Pass' }).Count
    $informational = @($rows | Where-Object { $_.Status -eq 'Informational' }).Count
    $skipped = @($rows | Where-Object { $_.Status -eq 'Skipped' }).Count
    if ($failed -gt 0) {
        $status = 'Fail'
    } elseif ($warning -gt 0 -or $unavailable -gt 0) {
        $status = 'Warning'
    } elseif ($passed -gt 0) {
        $status = 'Pass'
    }
    if ($rows.Count -gt 0) {
        $detail = "Result entries: $failed confirmed failures; $warning need review; $unavailable unavailable; $passed passed; $skipped skipped; $informational informational. Skipped, informational, and unavailable entries are not verified compliant."
    }
    if ($Context.Mode -eq 'VCF9') { $detail += ' This check covers infrastructure accounts and the manager accounts you entered. It does not cover management-service accounts or passwords a manager withholds.' }
    return New-VcfUpgradePrecheckResult -CheckId password_complexity -Area vCenter -DisplayName $DisplayName -Status $status `
        -Component 'VCF 9.1 password readiness' -Detail $detail -Rows $rows.ToArray() `
        -RowsCaption 'Fail means a verified requirement violation. Unavailable means expected evidence could not be collected. Skipped and informational entries do not verify compliance. Counts are result entries; cluster entries show hosts covered. Pass applies only to the criteria evaluated. Results never include passwords.' `
        -StartedAt $startedAt -CompletedAt (Get-Date)
}

#endregion PasswordComplexity
