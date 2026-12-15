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
#region SddcManager
function Test-VcfSddcCertificateExpiration {

    <#
        .SYNOPSIS
        Checks the installed SDDC Manager resource certificate for expiration.

        .DESCRIPTION
        Queries certificates for the management domain and evaluates entries whose resource type
        is SDDC_MANAGER using their notAfter timestamp. Returns Fail if the management domain,
        certificate, or usable expiration date cannot be obtained.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object with an established SDDC Manager connection.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER Operations
        Optional Operations9 identity for verified per-certificate renewal metadata.

        .PARAMETER WarningThresholdDays
        Days before expiration to report Warning. Default 45. Overrides accept 31-365 days; the 31-day floor keeps warnings ahead of the fixed critical expiry period of 30 whole days or fewer.

        .OUTPUTS
        [PSObject] A VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $checkId = 'sddc_certificate_expiration'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria
    $target = $Context.SddcManagerFqdn

    try {
        $requestParameters = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        $domainPage = Invoke-VcfGetDomains -Type MANAGEMENT @requestParameters
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage -AllowEmpty
        $domains = @($domainPage.Elements)
        if ($domains.Count -ne 1 -or [String]::IsNullOrWhiteSpace($domains[0].Id)) {
            throw [System.InvalidOperationException]::new('Expected one management domain with an ID.')
        }
        $certificatePage = Invoke-VcfGetCertificatesByDomain -id $domains[0].Id @requestParameters
        if ($certificatePage.Elements -isnot [Collections.IList]) { throw [IO.InvalidDataException]::new('Certificate inventory is unavailable.') }
        $certificates = @($certificatePage.Elements | Where-Object ResourceType -eq 'SDDC_MANAGER')
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $target `
            -Exception "Could not retrieve SDDC Manager certificates: $($_.Exception.Message)" `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    if ($certificates.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $target `
            -Exception 'The management domain certificate inventory contains no SDDC_MANAGER certificate.' `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $now = (Get-Date).ToUniversalTime()
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $findings = [System.Collections.Generic.List[String]]::new()
    $status = 'Pass'
    try {
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $certificatePage
    } catch {
        $status = 'Fail'
        $findings.Add('The management domain certificate inventory is incomplete.')
    }
    if (@($certificatePage.Elements | Where-Object { $null -ne $_ -and [String]::IsNullOrWhiteSpace([String]$_.ResourceType) }).Count -gt 0) {
        $status = 'Fail'
        $findings.Add('One or more certificate records omit the resource type.')
    }

    foreach ($certificate in $certificates) {
        $expiryDate = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value ([String]$certificate.NotAfter)
        $name = if ([String]::IsNullOrWhiteSpace($certificate.ResourceName)) { $target } else { $certificate.ResourceName }
        $daysRemaining = 'Unknown'
        $rowStatus = 'Pass'
        if ($null -eq $expiryDate) {
            $rowStatus = 'Fail'
            $findings.Add("${name}: missing or unparseable expiration date '$($certificate.NotAfter)'")
        } else {
            $daysRemaining = [Math]::Max(0, [Math]::Floor(($expiryDate - $now).TotalDays))
            if ($daysRemaining -le 30) {
                $rowStatus = 'Fail'
                $findings.Add("${name}: critical expiry (30 whole days or fewer), expires on $($expiryDate.ToString('yyyy-MM-dd HH:mm:ss')) UTC")
            } elseif ($expiryDate -le $now.AddDays($WarningThresholdDays)) {
                $rowStatus = 'Warning'
                $findings.Add("${name}: expires on $($expiryDate.ToString('yyyy-MM-dd HH:mm:ss')) UTC ($daysRemaining day(s) remaining)")
            }
        }
        $rows.Add([PSCustomObject]@{
                ResourceName = $name
                IssuedTo = $certificate.IssuedTo
                ExpiryDate = if ($null -eq $expiryDate) { $certificate.NotAfter } else { $expiryDate }
                DaysRemaining = $daysRemaining
                Status = $rowStatus
            })
        if ($rowStatus -eq 'Fail') { $status = 'Fail' }
        elseif ($rowStatus -eq 'Warning' -and $status -eq 'Pass') { $status = 'Warning' }
    }

    $detail = if ($findings.Count -gt 0) { $findings -join '; ' } else {
        "All $($certificates.Count) SDDC Manager certificate(s) expire more than $WarningThresholdDays day(s) from now."
    }
    if ($Context.Mode -eq 'VCF9') {
        $renewal = Get-VcfUpgradePrecheckInfrastructureCertificateRenewalEvidence -Context $Context -DomainId $domains[0].Id -Operations $Operations
        foreach ($row in $rows) {
            $rowEvidence = $null
            if ($rows.Count -eq 1) { $rowEvidence = $renewal }
            $before = $row.Status
            $null = Add-VcfUpgradePrecheckCertificateRenewalContext -Row $row -Evidence $rowEvidence
            if ($before -eq 'Pass' -and $row.Status -eq 'Warning' -and $status -eq 'Pass') {
                $status = 'Warning'
            }
        }
        $renewalSummary = Get-VcfUpgradePrecheckCertificateRenewalSummary -Row $rows
        if ($renewalSummary) { $detail = "$detail $renewalSummary" }
        $detail = "$detail Renewal metadata is shown only for a verified active certificate. Enabled renewal does not suppress expiration findings."
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $target `
        -Detail $detail -Rows ($rows.ToArray()) -ValidationCriteria $validationCriteria `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
}
#endregion
