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
#region VCF Automation certificate expiration
function Get-VcfUpgradePrecheckAutomationCertificateInventory {
    <#
        .SYNOPSIS
        Reads a complete, bounded Automation certificate collection.
        .DESCRIPTION
        Reads pages of at most 128 items sequentially and stops on any failed or incomplete page.
        Projects only certificate metadata and public PEM data; private keys are never retained.
        .PARAMETER Connection
        Authenticated Automation provider session.
        .PARAMETER Store
        Certificate library or trusted certificate collection.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomationCertificateInventory -Connection $connection -Store certificateLibrary
        .NOTES
        Requires the provider API on HTTPS port 443. Does not follow redirects or retry requests.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [ValidateSet('certificateLibrary', 'trustedCertificates')] [String]$Store
    )

    $hostName = [String]$Connection.Fqdn
    if ([Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns -or -not $hostName.Contains('.') -or
        [String]::IsNullOrWhiteSpace([String]$Connection.AccessToken)) {
        throw [ArgumentException]::new('A valid Automation provider session is required.')
    }
    $headers = @{ Accept = 'application/json;version=9.0.0'; Authorization = "Bearer $($Connection.AccessToken)" }
    $records = [Collections.Generic.List[Object]]::new()
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $total = -1
    for ($page = 1; $page -le 1000; $page++) {
        $uri = "https://$hostName/cloudapi/1.0.0/ssl/$Store`?page=$page&pageSize=128"
        try {
            $response = Invoke-WebRequest -Uri $uri -Method Get -Headers $headers -SkipCertificateCheck:$Connection.AllowInsecureTls `
                -MaximumRedirection 0 -MaximumRetryCount 0 -TimeoutSec 30 -ErrorAction Stop
            $data = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -ErrorAction Stop
        } catch {
            throw [IO.InvalidDataException]::new("Could not read Automation $Store. Verify provider permissions, connectivity and TLS trust; certificate coverage is incomplete.")
        }
        if ($response.StatusCode -ne 200 -or $data -isnot [Collections.IDictionary] -or
            $data.page -ne $page -or $data.values -isnot [Array] -or $data.values.Count -gt 128 -or
            $data.resultTotal -isnot [Long] -and $data.resultTotal -isnot [Int] -or
            $data.resultTotal -lt 0 -or $data.resultTotal -gt 128000) {
            throw [IO.InvalidDataException]::new("Automation $Store returned invalid pagination; certificate coverage is incomplete.")
        }
        if ($total -lt 0) { $total = $data.resultTotal }
        if ($total -ne $data.resultTotal -or ($data.values.Count -eq 0 -and $records.Count -lt $total)) {
            throw [IO.InvalidDataException]::new("Automation $Store changed or ended before collection completed. Rerun the check.")
        }
        foreach ($item in $data.values) {
            if ($item -isnot [Collections.IDictionary] -or $item.id -isnot [String] -or
                [String]::IsNullOrWhiteSpace($item.id) -or -not $seen.Add($item.id)) {
                throw [IO.InvalidDataException]::new("Automation $Store returned missing or duplicate certificate identities.")
            }
            $records.Add([PSCustomObject]@{ Id = $item.id; Alias = $item.alias; Certificate = $item.certificate; ConsumerCount = $item.consumerCount })
        }
        $data = $null; $response = $null
        if ($records.Count -eq $total) { return $records.ToArray() }
        if ($records.Count -gt $total) { break }
    }
    throw [IO.InvalidDataException]::new("Automation $Store exceeded its collection bounds; certificate coverage is incomplete.")
}
function ConvertTo-VcfUpgradePrecheckAutomationCertificateRow {
    <#
        .SYNOPSIS
        Evaluates every public certificate in an Automation PEM chain.
        .DESCRIPTION
        Fails invalid dates and expiry within 30 whole days; warns within the configured window.
        Date findings for explicitly unused library items are warnings. Unknown usage and unreadable
        certificates fail. Does not infer hostname identity or chain trust from a stored certificate.
        .PARAMETER Item
        Projected certificate record.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER Store
        Source certificate collection.
        .PARAMETER WarningThresholdDays
        Warning window in days, default 45.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAutomationCertificateRow -Item $item -Store trustedCertificates -Now ([DateTime]::UtcNow)
        .NOTES
        Returns scalar metadata only, without PEM data, private keys, or passphrases.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Item,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateSet('certificateLibrary', 'trustedCertificates')] [String]$Store,
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $usage = 'Trust store'
    $unused = $false
    $usageKnown = $true
    if ($Store -eq 'certificateLibrary') {
        $usageKnown = ($Item.ConsumerCount -is [Int] -or $Item.ConsumerCount -is [Long]) -and $Item.ConsumerCount -ge 0
        $usage = 'Unknown'
        if ($usageKnown) { $usage = "$($Item.ConsumerCount) consumer(s)"; $unused = $Item.ConsumerCount -eq 0 }
    }
    $base = @{ Store = $Store; Name = [String]$Item.Alias; CertificateId = [String]$Item.Id; Usage = $usage }
    $nowUtc = $Now.ToUniversalTime()
    $pattern = '-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----'
    $pem = [String]$Item.Certificate
    $blocks = [Regex]::Matches($pem, $pattern)
    if ($blocks.Count -eq 0 -or [Regex]::Replace($pem, $pattern, '').Trim() -ne '') {
        return [PSCustomObject](@{} + $base + @{ Subject = ''; Issuer = ''; Thumbprint = ''; ExpiryDate = $null; DaysRemaining = $null; Finding = 'Unreadable certificate data'; Status = 'Fail' })
    }
    foreach ($block in $blocks) {
        $certificate = $null
        $row = [PSCustomObject](@{} + $base + @{ Subject = ''; Issuer = ''; Thumbprint = ''; ExpiryDate = $null; DaysRemaining = $null; Finding = 'Unreadable certificate data'; Status = 'Fail' })
        try {
            $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($block.Value)
            $expiry = $certificate.NotAfter.ToUniversalTime()
            $validFrom = $certificate.NotBefore.ToUniversalTime()
            $row.Subject = $certificate.Subject; $row.Issuer = $certificate.Issuer
            $row.Thumbprint = $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
            $row.ExpiryDate = $expiry; $row.DaysRemaining = [Math]::Floor(($expiry - $nowUtc).TotalDays)
            $row.Status = 'Pass'; $row.Finding = 'Healthy'
            if ($expiry -le $validFrom) { $row.Status = 'Fail'; $row.Finding = 'Inconsistent validity dates' }
            elseif ($validFrom -gt $nowUtc) { $row.Status = 'Fail'; $row.Finding = 'Not yet valid' }
            elseif ($expiry -le $nowUtc) { $row.Status = 'Fail'; $row.Finding = 'Expired' }
            elseif ($row.DaysRemaining -le 30) { $row.Status = 'Fail'; $row.Finding = 'Critical expiry (30 whole days or fewer)' }
            elseif ($expiry -le $nowUtc.AddDays($WarningThresholdDays)) { $row.Status = 'Warning'; $row.Finding = "Expiring within $WarningThresholdDays days" }
            if ($unused -and $row.Status -ne 'Pass') { $row.Status = 'Warning'; $row.Finding = "$($row.Finding); unused library certificate" }
            if (-not $usageKnown) {
                $row.Status = 'Fail'
                if ($row.Finding -eq 'Healthy') { $row.Finding = 'Certificate usage could not be verified' }
                else { $row.Finding = "$($row.Finding); certificate usage could not be verified" }
            }
        } catch {
            $row.Status = 'Fail'; $row.Finding = 'Unreadable certificate data'
        } finally { if ($null -ne $certificate) { $certificate.Dispose() } }
        $row
    }
}
function Test-VcfAutomationCertificateExpiration {
    <#
        .SYNOPSIS
        Checks Automation certificate library and trust store expiration.
        .DESCRIPTION
        Collects both stores once per provider session. Preserves findings if the other store fails.
        Empty verified stores pass; inaccessible stores fail rather than implying healthy certificates.
        .PARAMETER Connection
        Authenticated Automation provider session.
        .PARAMETER EnvironmentType
        Installed VCF release family.
        .PARAMETER WarningThresholdDays
        Warning window in days, default 45, with critical expiry at 30 whole days or fewer.
        .EXAMPLE
        Test-VcfAutomationCertificateExpiration -Connection $connection
        .NOTES
        Stored certificate validity does not establish active HTTPS identity or chain trust.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $resultArgs = @{ CheckId = 'vcf_automation_certificate_expiration'; TargetComponent = [String]$Connection.Fqdn; TargetType = 'VCF Automation'; Component = 'VCF Automation'; EnvironmentType = $EnvironmentType; StartedAt = Get-Date }
    $rows = [Collections.Generic.List[Object]]::new()
    $now = [DateTime]::UtcNow
    foreach ($store in @('certificateLibrary', 'trustedCertificates')) {
        try {
            $items = @(Get-VcfUpgradePrecheckAutomationCertificateInventory -Connection $Connection -Store $store)
            foreach ($item in $items) {
                foreach ($row in @(ConvertTo-VcfUpgradePrecheckAutomationCertificateRow -Item $item -Store $store -Now $now -WarningThresholdDays $WarningThresholdDays)) { $rows.Add($row) }
            }
        } catch {
            $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence "Automation certificate store $store"
            $status = 'Fail'
            $finding = 'Certificate inventory unavailable or incomplete. Verify provider permissions, connectivity and TLS trust, then rerun.'
            if ($outage) {
                $status = $outage.Status
                $finding = "$($outage.Detail) $($outage.Remediation)"
            }
            $rows.Add([PSCustomObject]@{ Store = $store; Name = ''; CertificateId = ''; Usage = 'Unknown'; Subject = ''; Issuer = ''; Thumbprint = ''; ExpiryDate = $null; DaysRemaining = $null; Finding = $finding; Status = $status })
        }
    }
    $status = if ('Fail' -in $rows.Status) { 'Fail' } elseif ('Warning' -in $rows.Status) { 'Warning' } else { 'Pass' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail "Assessed both Automation certificate stores: $($rows.Count) certificate or coverage findings. Critical expiry is 30 whole days or fewer; warning window is $WarningThresholdDays days. Unused library date findings warn. Stored certificates do not establish active endpoint identity, chain trust or renewal status."
}
#endregion
