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
#region AriaAutomation
function ConvertFrom-VcfUpgradePrecheckAriaAutomationCertificateOutput {

    <#
        .SYNOPSIS
        Converts OpenSSL certificate dates into one expiration result row.
        .DESCRIPTION
        Parses the notAfter line returned by openssl x509 and applies the configured warning period.
        .PARAMETER Certificate
        Certificate label shown in the report.
        .PARAMETER Endpoint
        VIP FQDN or appliance VM name where the certificate was read.
        .PARAMETER Now
        UTC evaluation time.
        .PARAMETER Output
        OpenSSL output, or a command error message.
        .PARAMETER WarningThresholdDays
        Number of days before expiry that raises a warning.
        .OUTPUTS
        [PSCustomObject] certificate result row.
        .EXAMPLE
        ConvertFrom-VcfUpgradePrecheckAriaAutomationCertificateOutput -Certificate 'VIP ingress' -Endpoint 'vra.example.com' -Now ([DateTime]::UtcNow) -Output 'notAfter=Nov 15 00:00:00 2026 GMT' -WarningThresholdDays 45
        .NOTES
        Unparseable or missing dates are Fail, never Pass.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Certificate,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Endpoint,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $dateMatch = [Regex]::Match($Output, '(?m)^notAfter=([^\r\n]+)')
    $expiryDate = $null
    if ($dateMatch.Success) {
        $expiryText = $dateMatch.Groups[1].Value.Trim() -replace '\s+', ' '
        $parsedDate = [DateTime]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        $format = "MMM d HH:mm:ss yyyy 'GMT'"
        if ([DateTime]::TryParseExact($expiryText, $format, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$parsedDate)) {
            $expiryDate = $parsedDate
        } else {
            $expiryDate = ConvertTo-VcfUpgradePrecheckParsedExpiryDate -Value $expiryText
        }
    }
    $subjectMatch = [Regex]::Match($Output, '(?m)^subject=(.*)$')
    $subject = if ($subjectMatch.Success) { $subjectMatch.Groups[1].Value.Trim() } else { '' }
    $row = [PSCustomObject]@{
        Endpoint      = $Endpoint
        Certificate   = $Certificate
        ExpiryDate    = $expiryDate
        DaysRemaining = 'Unknown'
        Subject       = $subject
        Status        = 'Fail'
        Detail        = ''
    }
    if ($null -eq $expiryDate) {
        $row.Detail = if ([String]::IsNullOrWhiteSpace($Output)) { 'No certificate data returned.' } else { "Certificate expiration could not be read: $($Output.Trim())" }
        return $row
    }

    $row.DaysRemaining = [Math]::Max(0, [Math]::Floor(($expiryDate - $Now).TotalDays))
    if ($row.DaysRemaining -le 30) {
        $row.Status = 'Critical Expiry'
    } elseif ($expiryDate -le $Now.AddDays($WarningThresholdDays)) {
        $row.Status = 'Expiring Soon'
    } else {
        $row.Status = 'Pass'
    }
    return $row
}
function Get-VcfUpgradePrecheckAriaAutomationCertificateRow {

    <#
        .SYNOPSIS
        Reads the certificate presented by the VIP from one appliance.
        .DESCRIPTION
        Uses vCenter guest operations to run OpenSSL without relying on an Aria API login.
        .PARAMETER Credential
        Appliance root credential.
        .PARAMETER Fqdn
        Configured service VIP FQDN.
        .PARAMETER Now
        UTC evaluation time.
        .PARAMETER VCenterFqdn
        Managing vCenter FQDN.
        .PARAMETER VmName
        Configured appliance VM name.
        .PARAMETER WarningThresholdDays
        Number of days before expiry that raises a warning.
        .OUTPUTS
        [PSCustomObject] one certificate result row.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaAutomationCertificateRow -Credential ([PSCredential]::new('root', (ConvertTo-SecureString -String 'example' -AsPlainText -Force))) -Fqdn 'vra.example.com' -Now ([DateTime]::UtcNow) -VCenterFqdn 'vc.example.com' -VmName 'vra01' -WarningThresholdDays 45
        .NOTES
        The VIP probe reads the certificate served to clients.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9.-]*\z')] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $vipCommand = "set -o pipefail; printf '' | timeout 15 openssl s_client -connect $($Fqdn):443 -servername $Fqdn -showcerts 2>/dev/null | openssl x509 -noout -enddate -subject"
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $vipCommand
    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            Endpoint      = $Fqdn
            Certificate   = 'VIP ingress'
            ExpiryDate    = $null
            DaysRemaining = 'Unknown'
            Subject       = ''
            Status        = 'Fail'
            Detail        = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
        }
    }
    return ConvertFrom-VcfUpgradePrecheckAriaAutomationCertificateOutput -Certificate 'VIP ingress' `
        -Endpoint $Fqdn -Now $Now -Output ([String]$commandResult.ScriptOutput) `
        -WarningThresholdDays $WarningThresholdDays
}
function Test-VcfAriaAutomationCertificateExpiration {

    <#
        .SYNOPSIS
        Checks the Aria Automation VIP ingress certificate expiration date.
        .DESCRIPTION
        Reads the certificate served by the configured VIP on port 443 through one appliance VM
        using vCenter guest operations. An unavailable Automation API does not prevent the check.
        A certificate expiring within 30 whole days or already expired fails; a certificate within the warning period warns; unreadable
        evidence reports Fail. Also probes the VIP and every cluster node listed in CertificateFqdns, one report row each, and fails when any presented certificate omits a node FQDN from its CN and SAN.
        .PARAMETER Context
        VCF Upgrade PreCheck context containing Aria Automation endpoints and guestOS settings.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER WarningThresholdDays
        Certificate warning threshold, default 45 days; overrides accept 31-365 days. The 31-day floor keeps warnings ahead of the fixed critical window of 30 whole days or fewer.
        .OUTPUTS
        [Object[]] one VcfUpgradePrecheck.Result per configured Aria Automation endpoint.
        .EXAMPLE
        Test-VcfAriaAutomationCertificateExpiration -Context (New-VcfUpgradePrecheckContext) -WarningThresholdDays 45
        .NOTES
        This check reports the certificate presented to clients at the configured VIP.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $checkId = 'aria_automation_certificate_expiration'
    $component = 'Aria Automation'
    $endpoints = @($Context.AriaAutomationEndpoints | Where-Object { $null -ne $_ })
    if ($endpoints.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $now = [DateTime]::UtcNow
    $results = foreach ($endpoint in $endpoints) {
        $resultDisplayName = if ($endpoints.Count -gt 1) { "$DisplayName ($($endpoint.Name))" } else { $DisplayName }
        $target = [PSCustomObject]@{ Name = $endpoint.Name; Fqdn = $endpoint.Fqdn; ConnectError = $null }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'the certificate expiration check' `
            -CheckId $checkId -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints $endpoints -SingleNode -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }

        $vmName = $prepared.NodeNames[0]
        try {
            $rows = @(Get-VcfUpgradePrecheckAriaAutomationCertificateRow -Credential $prepared.Credential `
                -Fqdn $endpoint.Fqdn -Now $now -VCenterFqdn $endpoint.VCenterFqdn -VmName $vmName `
                -WarningThresholdDays $WarningThresholdDays)
        } catch {
            New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $endpoint.Fqdn `
                -Exception $_.Exception.Message -StartedAt $startedAt -CompletedAt (Get-Date) `
                -DisplayName $resultDisplayName -Component $component
            continue
        }

        $expired = @($rows | Where-Object Status -eq 'Critical Expiry')
        $errors = @($rows | Where-Object Status -eq 'Fail')
        $expiring = @($rows | Where-Object Status -eq 'Expiring Soon')
        $status = 'Pass'
        if ($expired.Count -gt 0) {
            $status = 'Fail'
        } elseif ($errors.Count -gt 0) {
            $status = 'Fail'
        } elseif ($expiring.Count -gt 0) {
            $status = 'Warning'
        }
        $detail = "Checked VIP ingress certificate from `"$vmName`"; warning threshold: $WarningThresholdDays day(s)."
        if ($expired.Count -gt 0) { $detail = "$detail Critical expiry: $(($expired.Certificate) -join ', ')." }
        if ($expiring.Count -gt 0) { $detail = "$detail Expiring soon: $(($expiring.Certificate) -join ', ')." }
        if ($errors.Count -gt 0) { $detail = "$detail Could not check: $(($errors | ForEach-Object { "$($_.Certificate): $($_.Detail)" }) -join '; ')." }

        $nodeSet = Get-VcfUpgradePrecheckAriaCertificateNodeSet -Fqdn $endpoint.Fqdn -Endpoint $endpoint
        $outcome = Get-VcfUpgradePrecheckAriaEndpointCertificateOutcome -Component $component -Endpoint $endpoint -ProbeHost $nodeSet.ProbeHost -RequiredName $nodeSet.RequiredName -Status $status -Detail $detail -WarningThresholdDays $WarningThresholdDays
        $remediationParams = @{}
        if ($outcome.Remediation) { $remediationParams.Remediation = $outcome.Remediation }
        $expiryRows = @($rows | ForEach-Object {
            $certificateRow = $_
            $expiryStatus = switch ($certificateRow.Status) { 'Critical Expiry' { 'Fail' } 'Expiring Soon' { 'Warning' } default { $certificateRow.Status } }
            [PSCustomObject]@{ NodeName = $certificateRow.Endpoint; ExpiryDate = $certificateRow.ExpiryDate; DaysRemaining = $certificateRow.DaysRemaining; IssuedTo = $certificateRow.Subject; ExpiryStatus = $expiryStatus }
        })
        $reportRows = @(ConvertTo-VcfUpgradePrecheckAriaNodeCertificateReportRow -ExpiryRow $expiryRows -NameRow @($outcome.Rows) -VipHost $endpoint.Fqdn)
        if ('Unverified' -in $reportRows.ContainsNamesStatus) {
            if ($outcome.Status -eq 'Pass') { $outcome.Status = 'Warning' }
            $outcome.Detail += ' Expiry and name evidence could not be paired for one or more nodes with ambiguous names.'
        }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Status $outcome.Status -TargetComponent $endpoint.Fqdn `
            -Detail $outcome.Detail -Rows $reportRows -StartedAt $startedAt -CompletedAt (Get-Date) `
            -DisplayName $resultDisplayName -Component $component @remediationParams
    }
    return @($results)
}
#endregion
