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
function Get-VcfSddcServiceAccountConnectivityCache {

    <#
        .SYNOPSIS
        Retrieves cached credential connectivity from SDDC Manager.
        .DESCRIPTION
        Reads the native expiry cache once, validates completeness, and indexes statuses
        by credential ID while retaining duplicate IDs as ambiguous evidence.
        .PARAMETER Context
        The authenticated SDDC Manager connection and TLS policy.
        .EXAMPLE
        Get-VcfSddcServiceAccountConnectivityCache -Context $context
        .NOTES
        SDDC Manager can manage and rotate a credential yet hold no connectivity record for it.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $byId = @{}
    $duplicates = @{}
    $connection = $Context.SddcManagerConnection
    if ($null -eq $connection -or [String]::IsNullOrWhiteSpace([String]$connection.SessionSecret)) {
        throw [System.InvalidOperationException]::new('An authenticated SDDC Manager connection is required to retrieve service-account connectivity.')
    }
    $uri = "$($connection.ServiceUri.ToString().TrimEnd('/'))/v1/credentials/ui?pageSize=0&includeExpiryOnly=true"
    $headers = @{ Authorization = "Bearer $($connection.SessionSecret)"; Accept = 'application/json' }
    $connectivityResponse = Invoke-RestMethod -Uri $uri -Method Get -Headers $headers `
        -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 60 -ErrorAction Stop
    if ($connectivityResponse.Elements -isnot [Collections.IList]) {
        throw [System.InvalidOperationException]::new('SDDC Manager did not return service-account connectivity inventory.')
    }
    $connectivityAccounts = $connectivityResponse.Elements
    $metadata = $connectivityResponse.PageMetadata
    if ($null -in $connectivityAccounts -or ($null -ne $metadata -and
        (($null -ne $metadata.TotalElements -and $metadata.TotalElements -ne $connectivityAccounts.Count) -or $metadata.TotalPages -gt 1))) {
        throw [System.InvalidOperationException]::new('SDDC Manager returned incomplete service-account connectivity inventory.')
    }
    $totalElements = if ($null -ne $connectivityResponse.PageMetadata) { $connectivityResponse.PageMetadata.TotalElements } else { 'n/a' }
    Write-LogMessage -Type DEBUG -Message "Connectivity cache response: $($connectivityAccounts.Count) element(s), TotalElements $totalElements."
    foreach ($account in $connectivityAccounts) {
        $id = [String]$account.Id
        if ([String]::IsNullOrWhiteSpace($id)) {
            Write-LogMessage -Type DEBUG -Message 'Connectivity cache element skipped: no credential ID.'
            continue
        }
        if ([String]::IsNullOrWhiteSpace([String]$account.Expiry.ConnectivityStatus)) {
            Write-LogMessage -Type DEBUG -Message "Connectivity cache element id '$id' has no connectivity status (Expiry present: $($null -ne $account.Expiry))."
        }
        if ($byId.ContainsKey($id)) {
            $byId[$id] = 'Unknown'
            $duplicates[$id] = $true
        } else {
            $byId[$id] = [String]$account.Expiry.ConnectivityStatus
        }
    }
    return [PSCustomObject]@{ ById = $byId; DuplicateIds = $duplicates }
}
function Get-VcfSddcNsxComputeManagerStatus {

    <#
        .SYNOPSIS
        Reads NSX compute-manager registration and connection health.
        .DESCRIPTION
        Queries the primary NSX Manager's compute managers and their statuses. Returns an
        empty array when NSX cannot be queried, has no compute managers, or any status is
        unavailable, so callers never act on partial evidence.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.
        .OUTPUTS
        [PSCustomObject[]] One record per compute manager with NsxFqdn, Server, Label, and Up.
        .EXAMPLE
        Get-VcfSddcNsxComputeManagerStatus -Context $context
        .NOTES
        Label is the lowercase first label of the compute manager's server FQDN.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $statuses = [System.Collections.Generic.List[Object]]::new()
    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
        $computeManagers = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $nsxFqdn -Path '/api/v1/fabric/compute-managers')
        foreach ($computeManager in $computeManagers) {
            $id = [Uri]::EscapeDataString([String]$computeManager.id)
            $status = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $nsxFqdn -Path "/api/v1/fabric/compute-managers/$id/status"
            $server = [String]$computeManager.server
            $statuses.Add([PSCustomObject]@{
                NsxFqdn = $nsxFqdn
                Server = $server
                Label = ($server -split '\.')[0].ToLowerInvariant()
                Up = (([String]$status.registration_status).Trim() -ieq 'registered' -and ([String]$status.connection_status).Trim() -ieq 'up')
            })
        }
    } catch {
        return @()
    }
    return $statuses.ToArray()
}
function Get-VcfSddcNsxComputeManagerNote {

    <#
        .SYNOPSIS
        Summarizes NSX compute-manager health as supporting context for unverified accounts.
        .PARAMETER Statuses
        Records returned by Get-VcfSddcNsxComputeManagerStatus.
        .OUTPUTS
        [String] A sentence for the check detail, or an empty string.
        .EXAMPLE
        Get-VcfSddcNsxComputeManagerNote -Statuses $statuses
        .NOTES
        The summary is not attributed to individual accounts.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Statuses
    )

    if ($Statuses.Count -eq 0) { return '' }
    $healthy = @($Statuses | Where-Object { $_.Up }).Count
    return " NSX Manager $($Statuses[0].NsxFqdn) reports $healthy of $($Statuses.Count) compute manager(s) registered and up."
}
function Set-VcfSddcUncachedAccountEvidence {

    <#
        .SYNOPSIS
        Replaces the status of uncached service accounts with NSX compute-manager evidence.
        .DESCRIPTION
        An account whose user name ends with the first label of a compute manager's vCenter
        FQDN is reported with that compute manager's status. Other accounts are reported as
        having no connectivity record.
        .PARAMETER Rows
        Result rows for accounts absent from the SDDC Manager connectivity cache.
        .PARAMETER Statuses
        Records returned by Get-VcfSddcNsxComputeManagerStatus.
        .EXAMPLE
        Set-VcfSddcUncachedAccountEvidence -Rows $rows -Statuses $statuses
        .NOTES
        The compute-manager status is inferred from the account name and is not a direct credential test.
    #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Statuses
    )

    foreach ($row in $Rows) {
        $name = ([String]$row.Username -split '@')[0].ToLowerInvariant()
        $match = @($Statuses | Where-Object { $_.Label -and $name.EndsWith("-$($_.Label)") }) | Select-Object -First 1
        if ($null -eq $match) {
            $row.ConnectivityStatus = 'No connectivity record'
            continue
        }
        $state = if ($match.Up) { 'up' } else { 'down' }
        $row.ConnectivityStatus = "NSX compute manager $state"
        $row.Detail = "SDDC Manager has no connectivity record for this account. NSX Manager $($match.NsxFqdn) reports compute manager $($match.Server) registered and $state; inferred from the account name, not a direct credential test."
    }
}
function Get-VcfSddcServiceAccountRow {

    <#
        .SYNOPSIS
        Builds the result row for one SDDC Manager service account.
        .DESCRIPTION
        Joins the account to its cached connectivity by credential ID and attaches the
        finding and the recommended action shown in the report.
        .PARAMETER Account
        A SERVICE credential returned by SDDC Manager.
        .PARAMETER ConnectivityById
        Cached connectivity statuses indexed by credential ID.
        .PARAMETER DuplicateIds
        Credential IDs that appeared more than once in the cache.
        .OUTPUTS
        [PSCustomObject] with CredentialType, Username, Action, Detail, and ConnectivityStatus.
        .EXAMPLE
        Get-VcfSddcServiceAccountRow -Account $account -ConnectivityById $byId -DuplicateIds $duplicates
        .NOTES
        ConnectivityStatus is last so the report shows the verdict after the guidance.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Account,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Hashtable]$ConnectivityById,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Hashtable]$DuplicateIds
    )

    $id = [String]$Account.Id
    $connectivity = [String]$ConnectivityById[$id]
    $detail = 'Cached connectivity status returned by SDDC Manager.'
    $action = 'None.'
    $verifyAction = 'Rerun this check. If the status persists, verify the account in SDDC Manager under Administration > Password Management.'
    if ([String]::IsNullOrWhiteSpace($id)) {
        $detail = 'Service-account inventory has no credential ID.'
        $action = $verifyAction
    } elseif ($DuplicateIds.ContainsKey($id)) {
        $detail = 'Multiple cached connectivity records have the same credential ID.'
        $action = $verifyAction
    } elseif (-not $ConnectivityById.ContainsKey($id)) {
        $detail = 'SDDC Manager manages this credential but returned no connectivity record for it, so connectivity is unverified.'
    } elseif ([String]::IsNullOrWhiteSpace($connectivity)) {
        $detail = 'The cached credential record has no connectivity status.'
        $action = $verifyAction
    } elseif ($connectivity -eq 'ERROR') {
        $detail = 'SDDC Manager reports this account as disconnected: it could not validate the stored password.'
        $action = 'Verify the stored credential (KB 327195), then remediate or update this account in SDDC Manager under Administration > Password Management and rerun this check.'
    } elseif ($connectivity -notin @('ACTIVE', 'CONNECTED')) {
        $detail = 'SDDC Manager returned an unknown or unsupported cached connectivity status.'
        $action = $verifyAction
    }
    if ([String]::IsNullOrWhiteSpace($connectivity)) { $connectivity = 'Unknown' }
    return [PSCustomObject]@{
        CredentialType = [String]$Account.CredentialType
        Username = [String]$Account.Username
        Action = $action
        Detail = $detail
        ConnectivityStatus = $connectivity
    }
}
function Test-VcfSddcDisconnectedServiceAccount {

    <#
        .SYNOPSIS
        Checks for disconnected SDDC Manager service accounts.

        .DESCRIPTION
        Queries SERVICE credentials through the VCF PowerCLI SDK and joins cached connectivity
        from the native expiry-cache endpoint by credential ID. Returns Pass when every
        service account is ACTIVE or CONNECTED, Fail when any is disconnected or when
        cached connectivity is ambiguous, unknown, or collection fails. Missing cache
        records report Warning because connectivity cannot be confirmed.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
        .EXAMPLE
        Test-VcfSddcDisconnectedServiceAccount -Context $context
        .NOTES
        Missing connectivity evidence cannot establish that an account is connected.
        Warning results append NSX compute-manager health when it is available.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'sddc_disconnected_service_account'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria

    try {
        $queryArgs = @{ AccountType = 'SERVICE'; PageSize = 0; ErrorAction = 'Stop' }
        if ($null -ne $Context.SddcManagerConnection) { $queryArgs.Server = $Context.SddcManagerConnection }
        $response = Invoke-VcfGetCredentials @queryArgs
        if ($response.Elements -isnot [Collections.IList]) {
            throw [System.InvalidOperationException]::new('SDDC Manager did not return service-account inventory.')
        }
        $accounts = @($response.Elements | Where-Object { $null -ne $_ })
        $metadata = $response.PageMetadata
        if ($accounts.Count -ne $response.Elements.Count -or ($null -ne $metadata -and
            (($null -ne $metadata.TotalElements -and $metadata.TotalElements -ne $accounts.Count) -or $metadata.TotalPages -gt 1))) {
            throw [System.InvalidOperationException]::new('SDDC Manager returned incomplete service-account inventory.')
        }
        $connectivityById = @{}
        $duplicateIds = @{}
        if ($accounts.Count -gt 0) {
            $cache = Get-VcfSddcServiceAccountConnectivityCache -Context $Context
            $connectivityById = $cache.ById
            $duplicateIds = $cache.DuplicateIds
        }
        $missingCacheRows = [System.Collections.Generic.List[Object]]::new()
        $accountRows = @($accounts | ForEach-Object {
            $row = Get-VcfSddcServiceAccountRow -Account $_ -ConnectivityById $connectivityById -DuplicateIds $duplicateIds
            $id = [String]$_.Id
            if (-not [String]::IsNullOrWhiteSpace($id) -and -not $connectivityById.ContainsKey($id)) {
                $row.ConnectivityStatus = 'No connectivity record'
                $row.Action = 'Confirm the stored credential signs in to the component by following KB 327195. Do not reset it only because the record is absent.'
                $missingCacheRows.Add($row)
            }
            Write-LogMessage -Type DEBUG -Message "Service account '$($row.Username)' ($($row.CredentialType)) id '$id': connectivity '$($row.ConnectivityStatus)'."
            $row
        })
        Write-LogMessage -Type DEBUG -Message "Service account connectivity: $($accounts.Count) account(s), $($connectivityById.Count) cached record(s), $($duplicateIds.Count) duplicate ID(s), $($missingCacheRows.Count) uncached."
        $disconnectedAccounts = @($accountRows | Where-Object { $_.ConnectivityStatus -eq 'ERROR' })
        $unknownAccounts = @($accountRows | Where-Object { $_.ConnectivityStatus -notin @('ACTIVE', 'CONNECTED', 'ERROR') -and -not $missingCacheRows.Contains($_) })
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Exception $_.Exception.Message `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName -Component 'SDDC Manager'
    }

    $rows = @(@($disconnectedAccounts) + @($unknownAccounts) + $missingCacheRows.ToArray())
    if ($disconnectedAccounts.Count -gt 0) {
        $names = ($disconnectedAccounts | ForEach-Object { $_.Username }) -join ', '
        $failDetail = "$($disconnectedAccounts.Count) service account(s) are disconnected from SDDC Manager: $names."
        if ($unknownAccounts.Count -gt 0) { $failDetail += " $($unknownAccounts.Count) more account(s) have unknown connectivity." }
        if ($missingCacheRows.Count -gt 0) { $failDetail += " $($missingCacheRows.Count) more account(s) have no SDDC Manager connectivity record and are unverified." }
        $failRemediation = 'Retrieve the stored credential for each account listed as ERROR and confirm it signs in to the component by following [KB 327195](https://knowledge.broadcom.com/external/article?articleId=327195). Then, in SDDC Manager under Administration > Password Management, remediate or update the account. Rerun this check to confirm the status returns to ACTIVE. Accounts shown with no connectivity record are unverified; confirm their sign-in the same way, but do not reset them only because the record is absent.'
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Detail $failDetail -Remediation $failRemediation `
            -Rows $rows -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName -Component 'SDDC Manager'
    }

    if ($unknownAccounts.Count -gt 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Detail "Could not determine connectivity for $($unknownAccounts.Count) service account(s); $($missingCacheRows.Count) additional account(s) have no cached evidence." `
            -Rows $rows -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName -Component 'SDDC Manager'
    }

    if ($missingCacheRows.Count -gt 0) {
        $nsxStatuses = @(Get-VcfSddcNsxComputeManagerStatus -Context $Context)
        Set-VcfSddcUncachedAccountEvidence -Rows $missingCacheRows.ToArray() -Statuses $nsxStatuses
        $nsxNote = Get-VcfSddcNsxComputeManagerNote -Statuses $nsxStatuses
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -Blocking `
            -TargetComponent $Context.SddcManagerFqdn -Detail "No cached connectivity evidence for $($missingCacheRows.Count) service account(s); connectivity is unverified.$nsxNote" `
            -Remediation 'Confirm each account signs in to the component that consumes it. SDDC Manager manages these accounts but holds no connectivity record for them. Do not reset credentials only because a record is absent. To retrieve a stored credential for testing, see [KB 327195](https://knowledge.broadcom.com/external/article?articleId=327195).' `
            -Rows $rows -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName -Component 'SDDC Manager'
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass -Blocking `
        -TargetComponent $Context.SddcManagerFqdn -Detail 'No disconnected service accounts were found.' `
        -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName -Component 'SDDC Manager'
}
