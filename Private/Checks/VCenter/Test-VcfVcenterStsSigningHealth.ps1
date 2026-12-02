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
#region vCenter STS signing certificate health
function ConvertTo-VcfUpgradePrecheckStsCertificate {
    <#
        .SYNOPSIS
        Parses one public certificate from the STS signing certificate API.
        .PARAMETER Pem
        One PEM-encoded X.509 certificate. The caller owns the parsed certificate.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckStsCertificate -Pem $certificatePem
    #>

    [CmdletBinding()]
    [OutputType([Security.Cryptography.X509Certificates.X509Certificate2])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Pem
    )

    if ($Pem -isnot [String] -or $Pem.Length -gt 32768 -or
        $Pem -cnotmatch '\A\s*-----BEGIN CERTIFICATE-----[\r\n]+[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\s*\z') {
        throw [FormatException]::new('STS returned an invalid certificate record.')
    }
    return [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($Pem)
}
function Get-VcfUpgradePrecheckStsChainEvidence {
    <#
        .SYNOPSIS
        Reads one ordered STS chain and optionally verifies its signatures and validity.
        .DESCRIPTION
        Trusts the supplied anchor only for offline chain construction. Reads no external
        issuer or revocation endpoint and does not use the result as a TLS trust decision.
        .PARAMETER Chain
        One certificate chain from the signing certificate API, leaf first.
        .PARAMETER Now
        Shared observation time.
        .PARAMETER VerifyActive
        Verifies the full path and records its earliest expiration.
        .EXAMPLE
        Get-VcfUpgradePrecheckStsChainEvidence -Chain $response.ActiveCertChain -Now ([DateTime]::UtcNow) -VerifyActive
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Chain,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter()] [Switch]$VerifyActive
    )

    $pemRecords = @($Chain.CertChain)
    if ($pemRecords.Count -lt 1 -or $pemRecords.Count -gt 16) {
        throw [FormatException]::new('STS returned a missing or oversized certificate chain.')
    }

    $certificates = [Collections.Generic.List[Security.Cryptography.X509Certificates.X509Certificate2]]::new()
    $fingerprints = [Collections.Generic.List[String]]::new()
    $path = $null
    try {
        foreach ($pem in $pemRecords) {
            $certificate = ConvertTo-VcfUpgradePrecheckStsCertificate -Pem $pem
            $certificates.Add($certificate)
            $fingerprints.Add($certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256))
        }

        $evidence = [PSCustomObject]@{ Identity = $fingerprints -join '/'; Valid = $null; EndDate = $null }
        if ($VerifyActive) {
            $evidence.EndDate = ($certificates | ForEach-Object { $_.NotAfter.ToUniversalTime() } |
                Sort-Object | Select-Object -First 1)
            $invalidDates = @($certificates | Where-Object { $_.NotBefore.ToUniversalTime() -gt $Now -or $_.NotAfter.ToUniversalTime() -le $Now })
            $evidence.Valid = $false
            if ($invalidDates.Count -eq 0) {
                $path = [Security.Cryptography.X509Certificates.X509Chain]::new()
                $path.ChainPolicy.TrustMode = [Security.Cryptography.X509Certificates.X509ChainTrustMode]::CustomRootTrust
                $path.ChainPolicy.DisableCertificateDownloads = $true
                $path.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
                $path.ChainPolicy.VerificationTime = $Now
                $null = $path.ChainPolicy.CustomTrustStore.Add($certificates[$certificates.Count - 1])
                foreach ($certificate in $certificates) { $null = $path.ChainPolicy.ExtraStore.Add($certificate) }
                if ($path.Build($certificates[0])) {
                    $builtIdentity = ($path.ChainElements | ForEach-Object {
                        $_.Certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
                    }) -join '/'
                    $evidence.Valid = $builtIdentity -ceq $evidence.Identity
                }
            }
        }
        return $evidence
    } finally {
        if ($null -ne $path) { $path.Dispose() }
        foreach ($certificate in $certificates) { $certificate.Dispose() }
    }
}
function Get-VcfUpgradePrecheckVcenterStsOutcome {
    <#
        .SYNOPSIS
        Assesses active STS certificate health and duplicate verifier chains.
        .PARAMETER Evidence
        One signing certificate API result.
        .PARAMETER Now
        Shared observation time.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterStsOutcome -Evidence $response -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    $row = [PSCustomObject]@{ Status = 'Fail'; EarliestExpiryUtc = $null; VerificationChains = $null; Detail = 'Could not verify the active STS signing certificate chain.' }
    try {
        $active = Get-VcfUpgradePrecheckStsChainEvidence -Chain $Evidence.ActiveCertChain -Now $Now -VerifyActive
        $row.EarliestExpiryUtc = $active.EndDate
        if (-not $active.Valid) {
            $row.Detail = 'The active STS chain has an invalid certificate date, signature, or chain order. Upgrade checks can fail to authenticate.'
            return $row
        }
        $verification = @($Evidence.SigningCertChains)
        if ($verification.Count -lt 1 -or $verification.Count -gt 32) {
            $row.Detail = 'Could not verify the STS token verification chains.'
            return $row
        }

        $identities = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        foreach ($chain in $verification) {
            $entry = Get-VcfUpgradePrecheckStsChainEvidence -Chain $chain -Now $Now
            $null = $identities.Add($entry.Identity)
        }
        $row.VerificationChains = $verification.Count
        if (-not $identities.Contains($active.Identity)) {
            $row.Detail = 'The active STS chain is missing from the token verification chains. Upgrade checks can fail to authenticate.'
        } elseif ($identities.Count -lt $verification.Count) {
            $row.Status = 'Warning'
            $row.Detail = 'STS returned identical verification chains more than once. Review the signing records with vCert.'
        } elseif ($active.EndDate -le $Now.AddDays(30)) {
            $row.Status = 'Warning'
            $row.Detail = 'A certificate in the active STS chain expires within 30 days. Check renewal before upgrading.'
        } else {
            $row.Status = 'Pass'
            $row.Detail = 'The active STS signing chain is valid and appears in the token verification chains.'
        }
    } catch {
        $row.Detail = 'Could not verify the STS signing certificate records. Check Certificate Management or view the signing chains with vCert.'
    }
    return $row
}
function Test-VcfVcenterStsSigningHealth {
    <#
        .SYNOPSIS
        Checks vCenter Security Token Service signing certificate health.
        .PARAMETER Context
        Active scan context and vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .EXAMPLE
        Test-VcfVcenterStsSigningHealth -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_sts_signing_health' -Area 'vCenter' -DisplayName $DisplayName -Body {
        Param($Context, $VCenterFqdn)
        $evidence = @()
        try { $evidence = @(Invoke-GetCertificateManagementSigningCertificate -Server $VCenterFqdn -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter STS signing certificate chains.' }
        $record = $null
        if ($evidence.Count -eq 1) { $record = $evidence[0] }
        $row = Get-VcfUpgradePrecheckVcenterStsOutcome -Evidence $record -Now ([DateTime]::UtcNow)
        return [PSCustomObject]@{ Status = $row.Status; Detail = $row.Detail; Rows = @($row) }
    }
}
#endregion
