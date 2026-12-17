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
#region VCF 9.1 certificate inventory
function Get-VcfFleet91CertificateInventoryPage {
    <#
        .SYNOPSIS
        Reads and validates one page of the public Fleet certificate inventory.
        .DESCRIPTION
        POSTs an empty search object to the read-only query endpoint using the Operations session.
        .PARAMETER AllowInsecureTls
        Uses the scan's TLS exception for the Operations API.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER Page
        Zero-based page index.
        .PARAMETER PageSize
        Requested maximum records per page.
        .EXAMPLE
        Get-VcfFleet91CertificateInventoryPage -Connection $connection -Page 0 -PageSize 100
        .NOTES
        The public endpoint provides metadata for registered certificates.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateRange(0, 999)] [Int]$Page,
        [Parameter(Mandatory = $true)] [ValidateRange(1, 100)] [Int]$PageSize
    )

    $uri = [Uri]::new([Uri]$Connection.ServiceUri, "/suite-api/api/fleet-management/certificate-management/certificates/query?page=$Page&pageSize=$PageSize")
    $request = @{
        Uri = $uri; Method = 'Post'; Headers = Get-VcfUpgradePrecheckOperationsRequestHeader -Connection $Connection
        Body = '{}'; ContentType = 'application/json'; TimeoutSec = 30; MaximumRedirection = 0
        SkipCertificateCheck = $AllowInsecureTls.IsPresent; ErrorAction = 'Stop'
    }
    $response = Invoke-RestMethod @request
    $records = $response.vcfCertificateModels
    $pagination = $response.pageInfo
    if ($records -isnot [Array] -or $records.Count -gt $PageSize -or
        ($pagination.page -isnot [Int] -and $pagination.page -isnot [Long]) -or $pagination.page -ne $Page -or
        ($pagination.pageSize -isnot [Int] -and $pagination.pageSize -isnot [Long]) -or $pagination.pageSize -ne $PageSize -or
        ($pagination.totalCount -isnot [Int] -and $pagination.totalCount -isnot [Long]) -or
        $pagination.totalCount -gt 1000 * $PageSize -or
        $records.Where({ $_.certificateResourceKey -isnot [String] }).Count -gt 0) {
        throw [IO.InvalidDataException]::new('Fleet certificate inventory pagination or record identity is invalid.')
    }
    return $response
}
function ConvertTo-VcfFleet91CertificateInventoryRow {
    <#
        .SYNOPSIS
        Evaluates the expiry and renewal metadata Operations reports for a registered certificate.
        .DESCRIPTION
        Uses the reported day count and preserves a reported expired state or failed renewal.
        .PARAMETER Certificate
        Fleet certificate inventory record.
        .PARAMETER WarningThresholdDays
        Number of days before expiry at which the report warns.
        .EXAMPLE
        ConvertTo-VcfFleet91CertificateInventoryRow -Certificate $record -WarningThresholdDays 45
        .NOTES
        The query does not establish the certificate currently served or its trust chain.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Certificate,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $days = $Certificate.daysToExpire
    $hasDays = $days -is [Int] -or $days -is [Long]
    $endpoint = if ($Certificate.applianceFqdn) { $Certificate.applianceFqdn } else { $Certificate.vcfEndpoint }
    $renewal = if ($Certificate.autoRenewState) { $Certificate.autoRenewState } else { $Certificate.autoRenewInfo.autoRenewStatus }
    $row = [PSCustomObject]@{
        Component = [String]$Certificate.appliance; Endpoint = [String]$endpoint; IssuedTo = [String]$Certificate.issuedTo
        'Certificate Type' = [String]$Certificate.type; Evidence = 'Fleet certificate inventory'
        ExpiryDate = $null; DaysRemaining = $null; AutoRenewal = [String]$renewal; Finding = 'Fleet reported expiry outside the warning window.'; Status = 'Pass'; 'Next step' = ''
    }
    if ($hasDays) { $row.DaysRemaining = $days }
    if ($Certificate.status -eq 'EXPIRED' -or ($hasDays -and $days -lt 0)) {
        $row.Status = 'Fail'
        $row.Finding = 'Fleet reports that the certificate has expired.'
    } elseif (-not $hasDays) {
        $row.Status = 'Warning'
        $row.Finding = 'Fleet did not report a valid days-to-expiry value.'
        $row.'Next step' = 'Verify the certificate expiry in Fleet Management, then rerun the check.'
    } elseif ($days -le 30) {
        $row.Status = 'Fail'
        $row.Finding = 'Fleet reports 30 whole days or fewer remaining.'
    } elseif ($days -le $WarningThresholdDays) {
        $row.Status = 'Warning'
        $row.Finding = "Fleet reports expiry within $WarningThresholdDays days."
    }
    if ($renewal -eq 'FAILED' -or $Certificate.autoRenewInfo.autoRenewOperationStatus -eq 'FAILED') {
        if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
        $row.Finding += ' Fleet reports an unsuccessful renewal.'
    }
    return $row
}
function Get-VcfFleet91AutomationServedCertificateRow {
    <#
        .SYNOPSIS
        Verifies the active HTTPS certificate on a saved Automation endpoint.
        .DESCRIPTION
        Probes TCP 443 without Automation credentials and applies the shared X509 validity rules.
        .PARAMETER Endpoint
        Saved management endpoint identities.
        .PARAMETER Now
        UTC observation time.
        .PARAMETER WarningThresholdDays
        Configured certificate expiry warning window.
        .EXAMPLE
        Get-VcfFleet91AutomationServedCertificateRow -Endpoint $management -Now ([DateTime]::UtcNow) -WarningThresholdDays 45
        .NOTES
        Environments with no saved Automation endpoint have no live Automation row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Endpoint,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $targets = @($Endpoint.Where({ $_.Type -ceq 'VCF Automation' }))
    if ($targets.Count -eq 0) { return }
    $hostName = [String]$targets[0].Fqdn
    $row = [PSCustomObject]@{
        Component = 'VCF Automation'; Endpoint = $hostName; IssuedTo = ''; 'Certificate Type' = 'HTTPS'
        Evidence = 'Served HTTPS certificate'; ExpiryDate = $null; DaysRemaining = $null; AutoRenewal = ''
        Finding = 'Could not verify the saved Automation endpoint identity.'; Status = 'Error'
        'Next step' = 'Verify the configured Automation VIP in the environment settings. Save the intended DNS name and rerun the check.'
    }
    if ($targets.Count -ne 1 -or [Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns -or -not $hostName.TrimEnd('.').Contains('.')) { return $row }
    $leaf = $null
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $hostName
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $hostName -Now $Now -WarningThresholdDays $WarningThresholdDays
        $row.IssuedTo = $leaf.Subject
        foreach ($field in @('ExpiryDate', 'DaysRemaining', 'Finding', 'Status')) { $row.$field = $health.$field }
        $row.'Next step' = ''
        if ($health.Identity -eq 'Mismatch') {
            $row.'Next step' = "Verify the intended Automation VIP and the names on the certificate served by $hostName. Correct the VIP in the environment settings or install a certificate that covers the intended VIP. Rerun the check."
        }
    } catch {
        $row.Finding = 'Could not read the Automation HTTPS certificate. Verify the endpoint and TCP 443 reachability.'
        $row.Status = 'Fail'
        $row.'Next step' = 'Verify the Automation VIP and TCP 443 reachability. Restore access to the served certificate and rerun the check.'
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }
    }
    return $row
}
function Test-VcfFleet91CertificateInventory {
    <#
        .SYNOPSIS
        Checks VCF 9.1 Fleet certificate inventory and the active Automation HTTPS certificate.
        .DESCRIPTION
        Keeps validated Fleet pages and live Automation certificate evidence if inventory is incomplete.
        .PARAMETER AllowInsecureTls
        Uses the scan's TLS exception for the Operations API.
        .PARAMETER Connection
        Authenticated Operations SDK connection.
        .PARAMETER Endpoint
        Saved management endpoint identities, including the Automation VIP when configured.
        .PARAMETER Fqdn
        Operations endpoint named in the report.
        .PARAMETER WarningThresholdDays
        Expiration warning window, 45 days by default.
        .EXAMPLE
        Test-VcfFleet91CertificateInventory -Connection $connection -Endpoint $management -Fqdn 'ops.example.com'
        .NOTES
        Certificate collection makes no renewal or configuration changes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Endpoint = @(),
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $rows = [Collections.Generic.List[Object]]::new()
    $inventoryStatus = $null
    try {
        $reader = {
            Param ($Page, $Size, $OperationsSession, $InsecureTls)
            Get-VcfFleet91CertificateInventoryPage -Connection $OperationsSession -Page $Page -PageSize $Size -AllowInsecureTls:$InsecureTls
        }
        $paging = @{
            PageReader = $reader; PageArguments = @($Connection, $AllowInsecureTls.IsPresent)
            ItemsProperty = 'vcfCertificateModels'; IdentityProperty = 'certificateResourceKey'; PageSize = 100
        }
        $coverage = @{ Complete = $false }
        $records = @(Get-VcfUpgradePrecheckOperationsPagedItem @paging -Coverage $coverage)
        foreach ($record in $records) {
            $rows.Add((ConvertTo-VcfFleet91CertificateInventoryRow -Certificate $record -WarningThresholdDays $WarningThresholdDays))
        }
        if ($coverage.RemoteFailure -or ($coverage.Complete -and $records.Count -eq 0)) {
            $inventoryStatus = 'Warning'
        } elseif (-not $coverage.Complete) {
            $inventoryStatus = 'Error'
        }
    } catch {
        $inventoryStatus = if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) { 'Warning' } else { 'Error' }
    }
    if ($inventoryStatus) {
        $rows.Add([PSCustomObject]@{
            Component = 'VCF Management Services'; Endpoint = $Fqdn; IssuedTo = ''; 'Certificate Type' = ''
            Evidence = 'Fleet certificate inventory'; ExpiryDate = $null; DaysRemaining = $null; AutoRenewal = ''
            Finding = 'Fleet certificate inventory is empty or incomplete. The report retains findings from validated pages. Verify inventory registration, Operations permissions, and API access.'
            Status = $inventoryStatus; 'Next step' = ''
        })
    }
    $served = Get-VcfFleet91AutomationServedCertificateRow -Endpoint $Endpoint -Now $startedAt.ToUniversalTime() -WarningThresholdDays $WarningThresholdDays
    if ($null -ne $served) { $rows.Add($served) }
    $status = 'Pass'
    if ('Fail' -in $rows.Status) { $status = 'Fail' }
    elseif ('Error' -in $rows.Status) { $status = 'Error' }
    elseif ('Warning' -in $rows.Status) { $status = 'Warning' }
    $blocking = $served.Status -eq 'Fail'
    $blockedUpgradeSteps = @(if ($blocking) { "$($served.Component) ($($served.Endpoint))" })
    $result = @{
        CheckId = 'fleet91_certificate_inventory'; Component = 'VCF Management Services'; TargetComponent = $Fqdn
        TargetType = 'VCF Operations'; EnvironmentType = 'VCF9.1'; Status = $status; Rows = $rows.ToArray()
        Blocking = $blocking; BlockedUpgradeSteps = $blockedUpgradeSteps
        StartedAt = $startedAt; CompletedAt = Get-Date
    }
    return New-VcfUpgradePrecheckResult @result
}
#endregion
