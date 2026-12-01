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
#region Fleet certificate renewal evidence
function Get-VcfUpgradePrecheckFleetStoredCertificateIdentity {

    <#
        .SYNOPSIS
        Derives a stored leaf certificate's exact fingerprint without exporting its contents.
        .DESCRIPTION
        Parses one PEM certificate and projects its SHA256 identity and expiration. Missing,
        malformed or multiple certificates remain unknown. Parsing establishes stored identity,
        not trust, active deployment or successful renewal.
        .PARAMETER LeafCertificate
        Fleet locker leafCert value, kept in memory only.
        .OUTPUTS
        [PSCustomObject] IdentityStatus, FingerprintSha256 and ExpiryUtc.
        .EXAMPLE
        $identity = Get-VcfUpgradePrecheckFleetStoredCertificateIdentity -LeafCertificate $certificate.leafCert
        .NOTES
        Expired certificates retain their parsed identity and expiration for later assessment.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [Object]$LeafCertificate
    )

    $identity = [PSCustomObject]@{ IdentityStatus = 'Unknown'; FingerprintSha256 = ''; ExpiryUtc = $null }
    if ($LeafCertificate -isnot [String] -or [String]::IsNullOrWhiteSpace($LeafCertificate) -or
        [Regex]::Matches($LeafCertificate, '-----BEGIN CERTIFICATE-----').Count -ne 1 -or
        [Regex]::Matches($LeafCertificate, '-----END CERTIFICATE-----').Count -ne 1) { return $identity }
    $leaf = $null
    try {
        $leaf = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($LeafCertificate)
        $identity.FingerprintSha256 = $leaf.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256)
        $identity.ExpiryUtc = $leaf.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        $identity.IdentityStatus = 'Parsed'
    } catch {
        $identity.IdentityStatus = 'Unknown'
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }
    }
    return $identity
}
function ConvertTo-VcfUpgradePrecheckFleetCertificateRenewal {

    <#
        .SYNOPSIS
        Projects stored certificate renewal metadata without certificate contents or keys.
        .DESCRIPTION
        Preserves exact stored certificate and appliance reference identities. Unknown states
        remain unknown. A reference or successful renewal does not prove active deployment.
        .PARAMETER Certificate
        One record from the Fleet 9.0 locker certificate collection.
        .OUTPUTS
        [PSCustomObject] Whitelisted renewal states and component references.
        .EXAMPLE
        $renewal = ConvertTo-VcfUpgradePrecheckFleetCertificateRenewal -Certificate $certificate
        .NOTES
        Never match these records to active endpoints by alias or component type alone.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Certificate
    )

    if ($Certificate.vmid -isnot [String] -or [String]::IsNullOrWhiteSpace($Certificate.vmid)) {
        throw [System.InvalidOperationException]::new('Fleet certificate inventory contains a missing certificate identity.')
    }
    $renewalStatus = 'unknown'
    $operationStatus = 'unknown'
    if ($Certificate.autoRenew.status -is [String] -and $Certificate.autoRenew.status -cin @('enabled', 'disabled', 'not_supported')) {
        $renewalStatus = $Certificate.autoRenew.status
    }
    if ($Certificate.autoRenew.operationStatus -is [String] -and $Certificate.autoRenew.operationStatus -cin @('pending', 'failed', 'success')) {
        $operationStatus = $Certificate.autoRenew.operationStatus
    }
    $references = [System.Collections.Generic.List[Object]]::new()
    $referencesComplete = $Certificate.references.environments -is [System.Collections.IList]
    if ($referencesComplete) {
        foreach ($environment in $Certificate.references.environments) {
            if ($null -eq $environment -or $environment.appliances -isnot [System.Collections.IList]) {
                $referencesComplete = $false
                continue
            }
            if ($environment.envId -isnot [String] -or [String]::IsNullOrWhiteSpace($environment.envId)) { $referencesComplete = $false }
            foreach ($appliance in $environment.appliances) {
                if ($null -eq $appliance -or $appliance.hostName -isnot [String] -or
                    [String]::IsNullOrWhiteSpace($appliance.hostName) -or $appliance.type -isnot [String] -or
                    [String]::IsNullOrWhiteSpace($appliance.type)) {
                    $referencesComplete = $false
                    continue
                }
                $references.Add([PSCustomObject]@{
                    EnvironmentId = if ($environment.envId -is [String]) { $environment.envId } else { '' }
                    EnvironmentName = if ($environment.envName -is [String]) { $environment.envName } else { '' }
                    Type = $appliance.type
                    HostName = $appliance.hostName
                })
            }
        }
    }
    $identity = Get-VcfUpgradePrecheckFleetStoredCertificateIdentity -LeafCertificate $Certificate.leafCert
    return [PSCustomObject]@{
        StoredLeafIdentity = $identity.IdentityStatus
        StoredLeafSha256 = $identity.FingerprintSha256
        StoredLeafExpiryUtc = $identity.ExpiryUtc
        CertificateId = $Certificate.vmid
        Alias = [String]$Certificate.alias
        RenewalStatus = $renewalStatus
        OperationStatus = $operationStatus
        ReferencesComplete = $referencesComplete
        References = $references.ToArray()
    }
}
function Get-VcfUpgradePrecheckFleetCertificateRenewalInventory {

    <#
        .SYNOPSIS
        Reads a complete paged Fleet 9.0 certificate renewal inventory.
        .DESCRIPTION
        Reuses the Fleet connection and read-only request helper. Rejects truncated or
        inconsistent pages, duplicate certificate identities and repeated cursors. Returns
        only projected metadata after all pages are verified; no raw certificates escape.
        .PARAMETER Connection
        Existing authenticated Fleet Manager connection.
        .PARAMETER MaximumPages
        Bounded traversal limit; reaching it with remaining pages reports incomplete evidence.
        .OUTPUTS
        [Object[]] Stored certificate renewal metadata and component references.
        .EXAMPLE
        $inventory = @(Get-VcfUpgradePrecheckFleetCertificateRenewalInventory -Connection $connection)
        .NOTES
        Stored renewal status cannot establish active certificate identity or deployment.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 10000)] [Int]$MaximumPages = 1000
    )

    $certificates = [System.Collections.Generic.List[Object]]::new()
    $identities = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $cursors = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $cursor = ''
    $expectedTotal = $null
    for ($page = 0; $page -lt $MaximumPages; $page++) {
        $response = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/locker/api/v3/certificates' -Cursor $cursor -ErrorAction Stop
        if ($null -eq $response -or $response.certificates -isnot [System.Collections.IList]) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory has no valid certificate collection.')
        }
        $size = [Int64]0
        $total = [Int64]0
        if ($response.size -is [Bool] -or $response.totalCount -is [Bool] -or
            -not [Int64]::TryParse([String]$response.size, [Ref]$size) -or
            -not [Int64]::TryParse([String]$response.totalCount, [Ref]$total) -or
            $size -lt 0 -or $size -gt 20 -or $total -lt 0 -or $size -ne $response.certificates.Count) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory page counts are invalid or incomplete.')
        }
        if ($null -eq $expectedTotal) { $expectedTotal = $total }
        if ($total -ne $expectedTotal) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory changed during pagination; retry collection.')
        }
        foreach ($certificate in $response.certificates) {
            if ($null -eq $certificate) { throw [System.InvalidOperationException]::new('Fleet certificate inventory contains a null record.') }
            $projected = ConvertTo-VcfUpgradePrecheckFleetCertificateRenewal -Certificate $certificate
            if (-not $identities.Add($projected.CertificateId)) {
                throw [System.InvalidOperationException]::new('Fleet certificate inventory repeated a certificate identity.')
            }
            $certificates.Add($projected)
        }
        if ($certificates.Count -gt $expectedTotal) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory exceeds its declared total.')
        }
        if ($null -ne $response.nextCursor -and $response.nextCursor -isnot [String]) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory has an invalid pagination cursor.')
        }
        $cursor = [String]$response.nextCursor
        if ([String]::IsNullOrEmpty($cursor)) {
            if ($certificates.Count -ne $expectedTotal) {
                throw [System.InvalidOperationException]::new('Fleet certificate inventory ended before its declared total.')
            }
            return $certificates.ToArray()
        }
        if ($size -eq 0 -or $certificates.Count -eq $expectedTotal -or -not $cursors.Add($cursor)) {
            throw [System.InvalidOperationException]::new('Fleet certificate inventory pagination made no valid progress.')
        }
    }
    throw [System.InvalidOperationException]::new('Fleet certificate inventory exceeded its page limit; evidence is incomplete.')
}
function Resolve-VcfUpgradePrecheckFleetCertificateRenewal {

    <#
        .SYNOPSIS
        Matches a presented certificate to one exact Fleet leaf and component reference.
        .DESCRIPTION
        Requires a complete parsed inventory, one exact SHA256 match, and a complete reference
        envelope naming the configured endpoint. A short reference may resolve only through the same environment ID and product ID
        in qualified Fleet inventory. Aliases, display names and component type alone never establish identity. Unmatched or ambiguous evidence retains unknown renewal state.
        .PARAMETER FingerprintSha256
        SHA256 of the certificate actually presented by the configured HTTPS endpoint.
        .PARAMETER HostName
        Configured endpoint FQDN whose exact reference must appear in Fleet.
        .PARAMETER Inventory
        Complete projected Fleet certificate renewal inventory.
        .PARAMETER ManagementComponent
        Optional normalized Fleet products with exact environment ID, product ID and qualified FQDN.
        .OUTPUTS
        [PSCustomObject] Binding state and matched renewal metadata, without an expiry verdict.
        .EXAMPLE
        $renewal = Resolve-VcfUpgradePrecheckFleetCertificateRenewal -FingerprintSha256 $fingerprint -HostName 'ops.example.com' -Inventory $inventory
        .NOTES
        Matched or enabled renewal does not prove future renewal or alter expiration severity.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$FingerprintSha256,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Inventory,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ManagementComponent = @()
    )

    $result = [PSCustomObject]@{ BindingStatus = 'Unmatched'; RenewalStatus = 'unknown'; OperationStatus = 'unknown'; CertificateId = ''; ReferenceSource = 'Unverified' }
    if ($FingerprintSha256 -cnotmatch '^[A-Fa-f0-9]{64}$') { $result.BindingStatus = 'Unverified fingerprint'; return $result }
    if (@($Inventory | Where-Object { $null -eq $_ -or $_.StoredLeafIdentity -cne 'Parsed' -or
            $_.StoredLeafSha256 -isnot [String] -or $_.StoredLeafSha256 -cnotmatch '^[A-Fa-f0-9]{64}$' }).Count -gt 0) {
        $result.BindingStatus = 'Unverified inventory'
        return $result
    }
    $matchedItem = @($Inventory | Where-Object { [String]::Equals($_.StoredLeafSha256, $FingerprintSha256, [StringComparison]::OrdinalIgnoreCase) })
    if ($matchedItem.Count -eq 0) { return $result }
    if ($matchedItem.Count -ne 1) { $result.BindingStatus = 'Ambiguous'; return $result }
    $certificate = $matchedItem[0]
    $qualifiedHost = $HostName.TrimEnd('.')
    $referenceMatches = @($certificate.References | Where-Object {
        $_.HostName -is [String] -and [String]::Equals($_.HostName.TrimEnd('.'), $qualifiedHost, [StringComparison]::OrdinalIgnoreCase)
    })
    $referenceSource = 'Exact hostname'
    if ($referenceMatches.Count -eq 0) {
        $products = @($ManagementComponent | Where-Object {
            $_.Fqdn -is [String] -and [String]::Equals($_.Fqdn.TrimEnd('.'), $qualifiedHost, [StringComparison]::OrdinalIgnoreCase)
        })
        if ($products.Count -gt 1) { $result.BindingStatus = 'Ambiguous'; return $result }
        if ($products.Count -eq 1 -and $products[0].EnvironmentId -is [String] -and
            -not [String]::IsNullOrWhiteSpace($products[0].EnvironmentId) -and $products[0].Id -is [String] -and
            -not [String]::IsNullOrWhiteSpace($products[0].Id)) {
            $product = $products[0]
            $referenceMatches = @($certificate.References | Where-Object {
                $_.EnvironmentId -is [String] -and $_.Type -is [String] -and
                [String]::Equals($_.EnvironmentId, $product.EnvironmentId, [StringComparison]::Ordinal) -and
                [String]::Equals($_.Type, $product.Id, [StringComparison]::Ordinal)
            })
            $referenceSource = 'Environment and product identity'
        }
    }
    if ($certificate.ReferencesComplete -isnot [Bool] -or -not $certificate.ReferencesComplete -or
        $referenceMatches.Count -eq 0 -or -not $qualifiedHost.Contains('.') -or
        [Uri]::CheckHostName($qualifiedHost) -ne [UriHostNameType]::Dns) {
        $result.BindingStatus = 'Unverified reference'
        return $result
    }
    if ($certificate.CertificateId -isnot [String] -or [String]::IsNullOrWhiteSpace($certificate.CertificateId)) {
        $result.BindingStatus = 'Unverified inventory'
        return $result
    }
    $result.BindingStatus = 'Matched'
    $result.ReferenceSource = $referenceSource
    $result.CertificateId = $certificate.CertificateId
    if ($certificate.RenewalStatus -is [String] -and $certificate.RenewalStatus -cin @('enabled', 'disabled', 'not_supported')) {
        $result.RenewalStatus = $certificate.RenewalStatus
    }
    if ($certificate.OperationStatus -is [String] -and $certificate.OperationStatus -cin @('pending', 'failed', 'success')) {
        $result.OperationStatus = $certificate.OperationStatus
    }
    return $result
}
#endregion
