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
function Get-VcfUpgradePrecheckSddcCredentialRecord {

    <#
        .SYNOPSIS
        Reads SDDC Manager's managed credential inventory or connectivity cache.
        .DESCRIPTION
        Reads a single bulk response from the credential UI endpoint, which excludes passwords.
        Returns only account identity and cached connectivity fields.
        .PARAMETER CacheOnly
        Selects the cached connectivity records instead of the managed inventory.
        .PARAMETER Context
        The authenticated SDDC Manager connection and TLS policy.
        .OUTPUTS
        [Object[]] Credential identity and connectivity records.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcCredentialRecord -Context $context -CacheOnly
        .NOTES
        Connectivity is the value SDDC Manager last recorded, so it can lag a recent password change.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$CacheOnly,
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $connection = $Context.SddcManagerConnection
    if ($null -eq $connection -or [String]::IsNullOrWhiteSpace([String]$connection.SessionSecret)) {
        throw [System.InvalidOperationException]::new('An authenticated SDDC Manager connection is required to retrieve credential connectivity.')
    }
    $uri = "$($connection.ServiceUri.ToString().TrimEnd('/'))/v1/credentials/ui?pageSize=0"
    $source = 'managed credential inventory'
    if ($CacheOnly) {
        $uri += '&includeExpiryOnly=true'
        $source = 'credential connectivity cache'
    }
    $headers = @{ Authorization = "Bearer $($connection.SessionSecret)"; Accept = 'application/json' }
    $response = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers `
        -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 60 -ErrorAction Stop
    if ($null -eq $response -or $null -eq $response.Elements) {
        throw [System.InvalidOperationException]::new("SDDC Manager did not return the $source.")
    }
    $elements = @($response.Elements | Where-Object { $_ })
    if ($null -ne $response.PageMetadata -and $response.PageMetadata.TotalElements -gt $elements.Count) {
        throw [System.InvalidOperationException]::new("SDDC Manager returned an incomplete $source.")
    }
    return @($elements | ForEach-Object {
        [PSCustomObject]@{
            Id            = [String]$_.Id
            ResourceType = [String]$_.Resource.ResourceType
            ResourceName = [String]$_.Resource.ResourceName
            CredentialType = [String]$_.CredentialType
            Username     = [String]$_.Username
            Connectivity = [String]$_.Expiry.ConnectivityStatus
            LastChecked  = [String]$_.Expiry.LastCheckedDate
            ExpiryStatus = [String]$_.Expiry.Status
        }
    })
}
function Get-VcfUpgradePrecheckCredentialConnectivityCache {

    <#
        .SYNOPSIS
        Reads the sign-in status cached by SDDC Manager.
        .DESCRIPTION
        Returns the cached records for callers that only need positive evidence of connectivity
        or a sign-in failure.
        .PARAMETER Context
        The authenticated SDDC Manager connection and TLS policy.
        .OUTPUTS
        [Object[]] Credential identity and cached connectivity records.
        .EXAMPLE
        Get-VcfUpgradePrecheckCredentialConnectivityCache -Context $context
        .NOTES
        Cache membership does not establish inventory coverage.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    return @(Get-VcfUpgradePrecheckSddcCredentialRecord -Context $Context -CacheOnly)
}
function Get-VcfUpgradePrecheckManagedCredentialConnectivity {

    <#
        .SYNOPSIS
        Combines the managed account inventory with the cached sign-in evidence.
        .DESCRIPTION
        Matches records by credential ID. Inventory accounts without cached evidence remain
        unconfirmed. Cached service accounts omitted from the inventory view are also assessed.
        .PARAMETER Context
        The authenticated SDDC Manager connection and TLS policy.
        .OUTPUTS
        [Object[]] Managed credential records and cached records outside the inventory view.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagedCredentialConnectivity -Context $context
        .NOTES
        Separate bulk reads avoid the per-credential expiry lookups performed by includeExpiry.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $inventory = @(Get-VcfUpgradePrecheckSddcCredentialRecord -Context $Context)
    $inventoryIds = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($account in $inventory) {
        if ([String]::IsNullOrWhiteSpace($account.Id) -or -not $inventoryIds.Add($account.Id)) {
            throw [System.InvalidOperationException]::new('The SDDC Manager managed credential inventory contains a missing or duplicate credential ID.')
        }
    }

    $cacheById = @{}
    $cachedAccounts = @(Get-VcfUpgradePrecheckCredentialConnectivityCache -Context $Context)
    foreach ($cachedAccount in $cachedAccounts) {
        if ([String]::IsNullOrWhiteSpace($cachedAccount.Id) -or $cacheById.ContainsKey($cachedAccount.Id)) {
            throw [System.InvalidOperationException]::new('The SDDC Manager credential connectivity cache contains a missing or duplicate credential ID.')
        }
        $cacheById[$cachedAccount.Id] = $cachedAccount
    }

    foreach ($account in $inventory) {
        $cachedAccount = $cacheById[$account.Id]
        $account.Connectivity = $cachedAccount.Connectivity
        $account.LastChecked = $cachedAccount.LastChecked
        $account.ExpiryStatus = $cachedAccount.ExpiryStatus
        $account
    }
    foreach ($cachedAccount in $cachedAccounts) {
        if (-not $inventoryIds.Contains($cachedAccount.Id)) { $cachedAccount }
    }
}
function Get-VcfUpgradePrecheckDisconnectedAccountText {

    <#
        .SYNOPSIS
        Lists the stored accounts SDDC Manager reports as disconnected for a component.
        .DESCRIPTION
        Reads the cached credential inventory and returns a sentence naming each account whose
        connectivity is ERROR. Limits the list to the given component when it is a known FQDN.
        Returns an empty string when none are disconnected or the inventory cannot be read.
        .PARAMETER Context
        The authenticated SDDC Manager connection and TLS policy.
        .PARAMETER Component
        The component FQDN to filter on, or 'the component' to list every disconnected account.
        .OUTPUTS
        [String] The sentence, or an empty string.
        .EXAMPLE
        Get-VcfUpgradePrecheckDisconnectedAccountText -Context $context -Component 'nsx03.example.com'
        .NOTES
        Read-only and best effort: a failed read is logged at DEBUG and never changes the result.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Component
    )

    try {
        $disconnected = @(Get-VcfUpgradePrecheckCredentialConnectivityCache -Context $Context |
            Where-Object { $_.Connectivity -ceq 'ERROR' -and ($Component -eq 'the component' -or $_.ResourceName -eq $Component) })
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read credential connectivity: $($_.Exception.Message)"
        return ''
    }
    if ($disconnected.Count -eq 0) {
        return ''
    }
    $accounts = ($disconnected | ForEach-Object { "$($_.Username)@$($_.ResourceName)" }) -join ', '
    return "SDDC Manager reports $($disconnected.Count) disconnected account(s): $accounts."
}
function ConvertTo-VcfUpgradePrecheckCredentialConnectivityRow {

    <#
        .SYNOPSIS
        Classifies one credential's cached connectivity into a report row.
        .DESCRIPTION
        ACTIVE passes, ERROR fails, and any other or absent connectivity is a warning because
        sign-in could not be confirmed. Unconfirmed NSX-owned service accounts are reported as
        Not validated because SDDC Manager does not support validating them.
        .PARAMETER Account
        Projected cache record.
        .PARAMETER Context
        Optional run context retaining confirmed host unavailability.
        .OUTPUTS
        [PSCustomObject] Row with a Status of Pass, Fail, Warning, Not validated, or Skipped.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckCredentialConnectivityRow -Account $account
        .NOTES
        Projects explicit scalar properties only; no credential secrets. The NSX-owned account is
        recognized by its svc-<domain>-nsx<NN>- user name because the route returns no service type.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account,
        [Parameter()] [PSObject]$Context
    )

    $connectivity = [String]$Account.Connectivity
    $status = 'Warning'
    $detail = 'SDDC Manager has not confirmed sign-in for this account.'
    if (-not [String]::IsNullOrWhiteSpace([String]$Account.LastChecked)) {
        $detail = "SDDC Manager checked this account at $($Account.LastChecked) and could not confirm sign-in."
    } elseif ([String]::IsNullOrWhiteSpace($connectivity)) {
        $detail = 'SDDC Manager returned no cached connectivity status for this account.'
    }
    $unavailableReason = $null
    if ($Account.ResourceType -in @('ESXI', 'ESX', 'ESX_HOST')) {
        $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost ([PSCustomObject]@{ Name = $Account.ResourceName })
    }
    if ($unavailableReason) {
        $status = 'Skipped'; $detail = $unavailableReason
    } elseif ($connectivity -ceq 'ACTIVE') {
        $status = 'Pass'
        $detail = 'SDDC Manager signed in with the stored credential.'
    } elseif ($connectivity -ceq 'ERROR') {
        $status = 'Fail'
        $detail = 'SDDC Manager could not sign in with the stored credential.'
        if ([String]$Account.ExpiryStatus -ceq 'UNKNOWN') {
            $detail = 'SDDC Manager could not sign in with the stored credential, so the account is disconnected and its password expiry is unknown.'
        }
    } elseif ([String]$Account.Username -match '^svc-.+-nsx\d+-') {
        $status = 'Not validated'
        $detail = 'SDDC Manager does not validate service accounts owned by NSX, so sign-in is not confirmed.'
    }
    return [PSCustomObject]@{
        ResourceType = $Account.ResourceType
        ResourceName = $Account.ResourceName
        CredentialType = $Account.CredentialType
        Username     = $Account.Username
        Connectivity = if ([String]::IsNullOrEmpty($connectivity)) { 'Unknown' } else { $connectivity }
        Status       = $status
        Detail       = $detail
    }
}
function Test-VcfSddcCredentialConnectivity {

    <#
        .SYNOPSIS
        Reports whether SDDC Manager can sign in to the components it manages with its stored credentials.
        .DESCRIPTION
        Matches managed credentials to the sign-in status SDDC Manager last recorded. Fails when
        any assessed account reports ERROR and warns when sign-in evidence is missing or unconfirmed.
        Accounts on hosts already known unavailable are skipped.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.
        .PARAMETER DisplayName
        Optional friendly display name for the check result.
        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
        .EXAMPLE
        Test-VcfSddcCredentialConnectivity -Context $context
        .NOTES
        Read-only: no sign-in is attempted, so reruns cannot lock accounts. The status can lag a recent
        password change until SDDC Manager's next refresh.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_credential_connectivity'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria

    try {
        $accounts = @(Get-VcfUpgradePrecheckManagedCredentialConnectivity -Context $Context)
        if ($accounts.Count -eq 0) {
            throw [System.InvalidOperationException]::new('SDDC Manager returned no managed credentials.')
        }
        $rows = @($accounts | ForEach-Object { ConvertTo-VcfUpgradePrecheckCredentialConnectivityRow -Account $_ -Context $Context })
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Exception $_.Exception.Message `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $failedRows = @($rows | Where-Object { $_.Status -eq 'Fail' })
    $warningRows = @($rows | Where-Object { $_.Status -eq 'Warning' })
    $notValidatedRows = @($rows | Where-Object { $_.Status -eq 'Not validated' })
    $skippedRows = @($rows | Where-Object Status -EQ 'Skipped')
    $reportRows = @($rows | Where-Object { $_.Status -ne 'Pass' })
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    if ($failedRows.Count -gt 0) {
        $detail = "SDDC Manager cannot sign in with $($failedRows.Count) of $($rows.Count) stored credential(s): $(($failedRows | ForEach-Object { "$($_.Username)@$($_.ResourceName)" }) -join ', ')."
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Detail $detail -Remediation $remediation `
            -Rows $reportRows -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    if ($warningRows.Count -gt 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Detail "Sign-in is unconfirmed for $($warningRows.Count) of $($rows.Count) stored credential(s)." `
            -Remediation $remediation -Rows $reportRows -ValidationCriteria $validationCriteria `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    if ($skippedRows.Count -eq $rows.Count) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped -SkipReasonTag 'Hosts unavailable' -TargetComponent $Context.SddcManagerFqdn `
            -Detail 'Stored credential checks were skipped for unavailable hosts. See ESX Host Connectivity.' -Rows $reportRows `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    $passDetail = "SDDC Manager signed in with all $($rows.Count) stored credential(s)."
    if ($reportRows.Count -gt 0) {
        $passDetail = "SDDC Manager confirmed sign-in for $($rows.Count - $reportRows.Count) of $($rows.Count) stored credential(s)."
    }
    if ($notValidatedRows.Count -gt 0) { $passDetail += " SDDC Manager did not validate $($notValidatedRows.Count) NSX-owned service account(s)." }
    if ($skippedRows.Count -gt 0) { $passDetail += " Skipped $($skippedRows.Count) account(s) on unavailable hosts. See ESX Host Connectivity." }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass -Blocking `
        -TargetComponent $Context.SddcManagerFqdn -Detail $passDetail `
        -Rows $reportRows -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
}
