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
#region NsxtCertificateExpiration
function Test-VcfUpgradePrecheckNsx91CertificateTarget {
    <#
        .SYNOPSIS
        Selects SAN identity validation for a 9.1 upgrade destination.
        .DESCRIPTION
        Resolves latest through the NSX release snapshot. Explicit destinations use their
        major and minor version; an unresolved destination cannot select an identity rule.
        .PARAMETER VcfDestinationRelease
        Selected upgrade release or latest.
        .EXAMPLE
        Test-VcfUpgradePrecheckNsx91CertificateTarget -VcfDestinationRelease '9.1.0'
        .NOTES
        Installed source versions do not select the destination certificate policy.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease
    )

    $destination = $VcfDestinationRelease.Trim()
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component NSX -Family 'latest'
    }
    $version = $null
    if ($destination -notmatch '^\d+\.\d+(?:\.\d+){0,2}$' -or -not [Version]::TryParse($destination, [ref]$version)) {
        throw [System.InvalidOperationException]::new('Could not resolve the NSX certificate upgrade destination. Select an explicit destination release and rerun.')
    }
    return ($version.Major -eq 9 -and $version.Minor -eq 1)
}
function Test-VcfUpgradePrecheckNsxCertificateSanName {
    <#
        .SYNOPSIS
        Matches a literal endpoint identity against the corresponding SAN type.
        .DESCRIPTION
        DNS endpoints require DNS SANs; IP endpoints require IP SANs. CN and wildcard
        substitution do not establish the explicit endpoint identities required here.
        .PARAMETER Identity
        Parsed leaf certificate identity.
        .PARAMETER Name
        Endpoint name to validate.
        .EXAMPLE
        Test-VcfUpgradePrecheckNsxCertificateSanName -Identity $identity -Name 'nsx.example.com'
        .NOTES
        DNS matching ignores case and a terminal DNS dot.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Identity,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    $normalized = $Name.Trim().TrimEnd('.')
    $address = $null
    if ([Net.IPAddress]::TryParse($normalized, [ref]$address)) {
        foreach ($candidate in @($Identity.IpAddresses)) {
            $sanAddress = $null
            if ([Net.IPAddress]::TryParse([String]$candidate, [ref]$sanAddress) -and $address.Equals($sanAddress)) { return $true }
        }
        return $false
    }
    foreach ($candidate in @($Identity.DnsNames)) {
        if (([String]$candidate).TrimEnd('.') -ieq $normalized) { return $true }
    }
    return $false
}
function Get-VcfUpgradePrecheckNsxPresentedCertificateAssessment {
    <#
        .SYNOPSIS
        Assesses the active owning NSX endpoint leaf without sending credentials.
        .DESCRIPTION
        Reuses bounded TLS inspection and shared date evaluation with literal native CN/DNS-SAN
        matching, or SAN-only identity for a 9.1 destination. Does not establish chain trust or revocation.
        .PARAMETER HostName
        Owning management NSX endpoint from verified inventory.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER WarningThresholdDays
        Expiration warning window, default45days.
        .PARAMETER ExpectedName
        Additional required endpoint names; RequireSanIdentity selects SAN-only matching.
        .PARAMETER RequireSanIdentity
        Requires literal SAN identity for a 9.1 destination, without CN fallback.
        .PARAMETER ComponentType
        Row entity type identifying which certificate is assessed.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxPresentedCertificateAssessment -HostName 'nsx.example.com' -Now ([DateTime]::UtcNow)
        .NOTES
        The returned report contains no certificate contents or raw transport exceptions.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [ValidateSet('NSX Manager VIP', 'NSX Manager node')] [String]$ComponentType = 'NSX Manager VIP',
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$ExpectedName = @(),
        [Parameter(Mandatory = $false)] [Switch]$RequireSanIdentity,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $row = [PSCustomObject]@{ EntityName = $HostName; EntityType = $ComponentType; ExpiryDate = $null; DaysRemaining = 'Unknown'; IssuedTo = $HostName; ExpiryResult = 'Fail'; ContainsNamesStatus = 'Fail'; Status = 'Fail' }
    $assessment = [PSCustomObject]@{ Row = $row; Finding = 'Could not verify the active NSX HTTPS leaf. Check endpoint reachability and rerun.'; FingerprintSha256 = ''; LeafIdentity = $null; NameMissing = @() }
    $leaf = $null
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $HostName
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $HostName -Now $Now -WarningThresholdDays $WarningThresholdDays -LiteralSubjectIdentity
        foreach ($field in @('ExpiryDate', 'DaysRemaining')) { $row.$field = $health.$field }
        $row.ExpiryResult = $health.ExpiryStatus
        $assessment.FingerprintSha256 = ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
        $assessment.LeafIdentity = [PSCustomObject]@{ HostName = $HostName; FingerprintSha256 = $assessment.FingerprintSha256; ExpiryUtc = $leaf.NotAfter.ToUniversalTime() }
        $assessment.Finding = ''
        if ($health.Status -ne 'Pass') { $assessment.Finding = $health.Detail }
        $identity = Get-VcfUpgradePrecheckCertificateIdentityName -Certificate $leaf
        $sanNames = @(@($identity.DnsNames) + @($identity.IpAddresses) | Where-Object { $_ })
        $row.IssuedTo = "CN=$($identity.CommonName); SAN=$($sanNames -join ', ')"
        $assessment.NameMissing = @(@($ExpectedName) | Where-Object { $_ -and -not (Test-VcfUpgradePrecheckCertificateCoversName -Identity $identity -Name $_) })
        if ($RequireSanIdentity) {
            $requiredNames = @(@($HostName) + @($ExpectedName) | Where-Object { $_ } | Select-Object -Unique)
            $assessment.NameMissing = @($requiredNames | Where-Object { -not (Test-VcfUpgradePrecheckNsxCertificateSanName -Identity $identity -Name $_) })
        }
        $row.ContainsNamesStatus = 'Fail'
        if ($health.Identity -eq 'Match') { $row.ContainsNamesStatus = 'Pass' }
        elseif ($health.Identity -eq 'Mismatch') { $row.ContainsNamesStatus = 'Warning' }
        if ($RequireSanIdentity -and $assessment.NameMissing.Count -eq 0) { $row.ContainsNamesStatus = 'Pass' }
        if ($assessment.NameMissing.Count -gt 0) {
            $row.ContainsNamesStatus = 'Fail'
            $subject = 'The active NSX certificate'
            if ($ComponentType -eq 'NSX Manager node') { $subject = "The NSX Manager node $HostName certificate" }
            $nameFinding = "$subject is missing a Subject Alternative Name (SAN) for $($assessment.NameMissing -join ', ')."
            $assessment.Finding = (@($assessment.Finding, $nameFinding) | Where-Object { $_ }) -join '; '
        }
        $row.Status = 'Pass'
        if (@($row.ExpiryResult, $row.ContainsNamesStatus) -contains 'Fail') { $row.Status = 'Fail' }
        elseif (@($row.ExpiryResult, $row.ContainsNamesStatus) -contains 'Warning') { $row.Status = 'Warning' }
    } catch { Write-LogMessage -Type DEBUG -Message 'The active NSX HTTPS certificate could not be inspected.' }
    finally { if ($null -ne $leaf) { $leaf.Dispose() } }
    return $assessment
}
function Get-VcfUpgradePrecheckNsxCertificateExpectedName {
    <#
        .SYNOPSIS
        Lists the VIP certificate name and discovers NSX Manager nodes.
        .DESCRIPTION
        Returns the cluster VIP FQDN for the VIP certificate and nodes for individual assessment. A node that reports no FQDN, or
        an inventory failure, is reported in Error rather than guessed from another identifier.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.
        .PARAMETER Server
        The NSX Manager cluster VIP FQDN.
        .OUTPUTS
        [PSCustomObject] with Name (VIP FQDN), Error (empty when complete) and Node (NSX Manager nodes).
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCertificateExpectedName -Context $Context -Server 'nsx.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $vipName = $Server.Trim().TrimEnd('.')
    $nodeError = ''
    $nodeList = @()
    try {
        $nodeList = @(Get-VcfUpgradePrecheckNsxNode -Context $Context -Server $Server -ManagerOnly)
        foreach ($node in $nodeList) {
            if ([String]::IsNullOrWhiteSpace([String]$node.Fqdn)) {
                $nodeError = "The active NSX certificate has no Subject Alternative Name (SAN) matching NSX Manager node $($node.Name), because the node reports no fully qualified domain name (FQDN) to match."
            }
        }
    } catch { $nodeError = 'Could not retrieve NSX Manager node names to verify the certificate names. Check API access and permissions, then rerun.' }
    return [PSCustomObject]@{ Name = @($vipName); Error = $nodeError; Node = @($nodeList) }
}
function Get-VcfUpgradePrecheckNsxNodeCertificateAssessment {
    <#
        .SYNOPSIS
        Assesses the HTTPS certificate presented by each NSX Manager node.
        .DESCRIPTION
        Connects to each node FQDN other than the cluster VIP and requires its certificate to list
        its own FQDN and the VIP FQDN under legacy rules. For a 9.1 destination, requires only
        its own FQDN in SAN. Nodes without an FQDN are skipped because the caller
        already reports them.
        .PARAMETER RequireSanIdentity
        Selects SAN-only endpoint identity for a 9.1 destination.
        .PARAMETER Node
        NSX Manager nodes from Get-VcfUpgradePrecheckNsxNode.
        .PARAMETER VipFqdn
        Cluster VIP FQDN, already assessed separately.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER WarningThresholdDays
        Expiration warning window.
        .OUTPUTS
        [PSCustomObject[]] Assessments from Get-VcfUpgradePrecheckNsxPresentedCertificateAssessment.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxNodeCertificateAssessment -Node $nodes -VipFqdn 'nsx.example.com' -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject[]]$Node = @(),
        [Parameter(Mandatory = $false)] [Switch]$RequireSanIdentity,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VipFqdn,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $vip = $VipFqdn.Trim().TrimEnd('.')
    $results = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($item in @($Node)) {
        $fqdn = ([String]$item.Fqdn).Trim().TrimEnd('.')
        if ([String]::IsNullOrWhiteSpace($fqdn) -or $fqdn -ieq $vip) { continue }
        $nodeExpected = @($fqdn, $vip)
        if ($RequireSanIdentity) { $nodeExpected = @($fqdn) }
        $results.Add((Get-VcfUpgradePrecheckNsxPresentedCertificateAssessment -HostName $fqdn -Now $Now -WarningThresholdDays $WarningThresholdDays -ExpectedName $nodeExpected -ComponentType 'NSX Manager node' -RequireSanIdentity:$RequireSanIdentity))
    }
    return $results.ToArray()
}
function Get-VcfUpgradePrecheckNsxCorfuCertificateIndex {
    <#
        .SYNOPSIS
        Indexes CBM_CORFU certificate bindings by native Manager node ID.
        .DESCRIPTION
        Uses service_types and node_id from certificate used_by entries. Unclassifiable
        bindings remain explicit issues; certificate display names never establish usage.
        .PARAMETER Certificate
        Complete paginated certificate inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCorfuCertificateIndex -Certificate $certificates
        .NOTES
        Performs no API requests and returns certificate contents only to its caller.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Certificate = @())

    $byNode = @{}
    $certificateIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $ambiguousIds = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $issues = [Collections.Generic.List[String]]::new()
    foreach ($record in @($Certificate)) {
        if ($null -eq $record -or $record.used_by -isnot [Array]) {
            $issues.Add('Certificate usage metadata is missing or malformed; CBM_CORFU coverage is unverified.')
            continue
        }
        if ($record.id -is [String] -and -not $certificateIds.Add($record.id)) { $null = $ambiguousIds.Add($record.id) }
        foreach ($binding in $record.used_by) {
            if ($null -eq $binding -or $binding.service_types -isnot [Array] -or
                @($binding.service_types | Where-Object { $_ -isnot [String] -or [String]::IsNullOrWhiteSpace($_) }).Count -gt 0) {
                $issues.Add('Certificate service bindings are malformed; CBM_CORFU coverage is unverified.')
                continue
            }
            if ($binding.service_types -notcontains 'CBM_CORFU') { continue }
            if ($binding.node_id -isnot [String] -or [String]::IsNullOrWhiteSpace($binding.node_id) -or
                $record.id -isnot [String] -or $record.id -notmatch '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,254}$') {
                $issues.Add('A CBM_CORFU binding has no verified node or certificate ID.')
                continue
            }
            if (-not $byNode.ContainsKey($binding.node_id)) { $byNode[$binding.node_id] = [Collections.Generic.List[Object]]::new() }
            $byNode[$binding.node_id].Add($record)
        }
    }
    return [PSCustomObject]@{ ByNode = $byNode; AmbiguousIds = $ambiguousIds; Issues = @($issues | Select-Object -Unique) }
}
function Get-VcfUpgradePrecheckNsxCorfuCertificateEvidence {
    <#
        .SYNOPSIS
        Evaluates the bound CBM_CORFU leaf's dates and authentication EKUs.
        .DESCRIPTION
        Parses the public leaf, checks a reported SHA256 identity when available, and
        evaluates clientAuth and serverAuth by OID. Absent EKU or anyExtendedKeyUsage is
        unrestricted, matching Bouncy Castle's purpose handling. Does not validate trust.
        .PARAMETER Certificate
        One certificate record with pem_encoded and optional leaf thumbprint.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER WarningThresholdDays
        Existing certificate warning window.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCorfuCertificateEvidence -Certificate $record -Now ([DateTime]::UtcNow)
        .NOTES
        Certificate contents and exception text never enter returned evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Certificate,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $evidence = [PSCustomObject]@{ ExpiryDate = $null; DaysRemaining = 'Unknown'; ExpiryResult = 'Unknown'; ClientAuthentication = 'Unknown'; ServerAuthentication = 'Unknown'; AuthenticationPurposesStatus = 'Unknown'; Status = 'Fail'; Finding = 'CBM_CORFU certificate evidence could not be verified.' }
    $leaf = $null
    try {
        if ($Certificate.pem_encoded -isnot [String] -or $Certificate.pem_encoded -match '-----BEGIN (?:[A-Z ]*PRIVATE KEY)-----') {
            throw [IO.InvalidDataException]::new('Public certificate evidence is unavailable.')
        }
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($Certificate.pem_encoded)
        $constraints = @($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })
        foreach ($extension in $constraints) {
            $basic = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new()
            $basic.CopyFrom($extension)
            if ($basic.CertificateAuthority) { throw [IO.InvalidDataException]::new('The first certificate is a CA, not the bound leaf.') }
        }
        $reportedHash = $Certificate.leaf_certificate_sha_256_thumbprint
        if ($null -ne $reportedHash -and $reportedHash -ne '') {
            $hash = ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $reportedHash
            if (-not $hash -or $hash -cne $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)) {
                throw [IO.InvalidDataException]::new('Leaf identity disagrees with inventory.')
            }
        }
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName 'cbm-corfu.invalid' -Now $Now -WarningThresholdDays $WarningThresholdDays
        $evidence.ExpiryDate = $health.ExpiryDate; $evidence.DaysRemaining = $health.DaysRemaining; $evidence.ExpiryResult = $health.ExpiryStatus
        $extensions = @($leaf.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
        if ($extensions.Count -gt 1) { throw [IO.InvalidDataException]::new('EKU extensions are ambiguous.') }
        $purposes = @()
        if ($extensions.Count -eq 1) {
            $reader = [System.Formats.Asn1.AsnReader]::new([ReadOnlyMemory[Byte]]::new($extensions[0].RawData), [System.Formats.Asn1.AsnEncodingRules]::DER)
            $sequence = $reader.ReadSequence()
            $purposes = @(while ($sequence.HasData) { $sequence.ReadObjectIdentifier() })
            $reader.ThrowIfNotEmpty()
            if ($purposes.Count -eq 0) { throw [IO.InvalidDataException]::new('EKU extension is empty.') }
        }
        $unrestricted = $extensions.Count -eq 0 -or $purposes -contains '2.5.29.37.0'
        $evidence.ClientAuthentication = 'Not allowed'; $evidence.ServerAuthentication = 'Not allowed'
        if ($unrestricted -or $purposes -contains '1.3.6.1.5.5.7.3.2') { $evidence.ClientAuthentication = 'Allowed' }
        if ($unrestricted -or $purposes -contains '1.3.6.1.5.5.7.3.1') { $evidence.ServerAuthentication = 'Allowed' }
        $evidence.AuthenticationPurposesStatus = 'Pass'
        if (@($evidence.ClientAuthentication, $evidence.ServerAuthentication) -contains 'Not allowed') { $evidence.AuthenticationPurposesStatus = 'Fail' }
        $evidence.Status = $evidence.ExpiryResult
        if ($evidence.AuthenticationPurposesStatus -eq 'Fail') { $evidence.Status = 'Fail' }
        $evidence.Finding = 'CBM_CORFU permits both client and server authentication; chain trust and live service presentation are not assessed.'
        if ($unrestricted) { $evidence.Finding = "EKU is unrestricted. $($evidence.Finding)" }
        if ($evidence.AuthenticationPurposesStatus -eq 'Fail') { $evidence.Finding = 'CBM_CORFU must permit both clientAuth and serverAuth before a 9.1 upgrade.' }
        if ($evidence.ExpiryResult -ne 'Pass') { $evidence.Finding += ' Certificate validity dates require attention.' }
    } catch {
        $evidence.Status = 'Fail'
        $evidence.Finding = 'CBM_CORFU leaf identity, certificate parsing or authentication purposes could not be verified.'
    } finally { if ($null -ne $leaf) { $leaf.Dispose() } }
    return $evidence
}
function New-VcfUpgradePrecheckNsxCorfuCertificateRow {
    <#
        .SYNOPSIS
        Creates a scalar report row for one Manager's CBM_CORFU certificate.
        .DESCRIPTION
        Keeps unknown binding evidence distinct from a verified disallowed purpose.
        .PARAMETER Name
        Manager name or inventory scope label.
        .PARAMETER NodeId
        Verified native Manager ID, when available.
        .PARAMETER CertificateId
        Verified bound certificate ID, when available.
        .PARAMETER Evidence
        Parsed public certificate assessment, when binding is unique.
        .PARAMETER Finding
        Sanitized reason binding could not be established.
        .EXAMPLE
        New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name 'nsx-a.example.com'
        .NOTES
        No PEM data is included in rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter()] [String]$NodeId = '',
        [Parameter()] [String]$CertificateId = '',
        [Parameter()] [AllowNull()] [PSObject]$Evidence = $null,
        [Parameter()] [String]$Finding = 'A unique CBM_CORFU certificate binding could not be verified.'
    )

    $row = [PSCustomObject]@{ EntityName = $Name; EntityType = 'NSX Manager CBM_CORFU'; ExpiryDate = $null; DaysRemaining = 'Unknown'; IssuedTo = 'Not assessed'; ExpiryResult = 'Unknown'; ContainsNamesStatus = 'Not assessed'; Status = 'Fail'; AuthenticationPurposesStatus = 'Unknown'; ClientAuthentication = 'Unknown'; ServerAuthentication = 'Unknown'; NodeId = $NodeId; CertificateId = $CertificateId; Finding = $Finding }
    if ($null -ne $Evidence) {
        foreach ($field in @('ExpiryDate', 'DaysRemaining', 'ExpiryResult', 'Status', 'AuthenticationPurposesStatus', 'ClientAuthentication', 'ServerAuthentication', 'Finding')) { $row.$field = $Evidence.$field }
    }
    return $row
}
function Get-VcfUpgradePrecheckNsxCorfuCertificateRow {
    <#
        .SYNOPSIS
        Validates CBM_CORFU certificate coverage for every discovered Manager.
        .DESCRIPTION
        Reads one paginated cluster-wide certificate inventory, matches native service/node
        bindings, and parses each distinct bound certificate once. Missing, duplicate or
        malformed evidence fails while verified peer assessments remain visible.
        .PARAMETER Context
        Current owning NSX connection context.
        .PARAMETER Server
        Owning NSX Manager endpoint.
        .PARAMETER Node
        Already discovered Manager nodes.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER WarningThresholdDays
        Existing certificate warning window.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxCorfuCertificateRow -Context $context -Server 'nsx.example.com' -Node $nodes -Now ([DateTime]::UtcNow)
        .NOTES
        No requests are made to modify certificates or service assignments.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [AllowNull()] [Object[]]$Node = @(),
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    if (@($Node).Count -eq 0) { return New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $Server -Finding 'No Manager inventory is available to verify CBM_CORFU coverage.' }
    try {
        $certificates = @(Get-VcfUpgradePrecheckNsxCertificate -Context $Context -Server $Server)
        $index = Get-VcfUpgradePrecheckNsxCorfuCertificateIndex -Certificate $certificates
    } catch {
        return New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $Server -Finding 'CBM_CORFU certificate inventory could not be read completely. Verify API access and rerun.'
    }
    $parsed = @{}
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in @($Node)) {
        $name = [String]$item.Fqdn
        if ([String]::IsNullOrWhiteSpace($name)) { $name = $Server }
        if ($item.Id -isnot [String] -or [String]::IsNullOrWhiteSpace($item.Id) -or -not $seen.Add($item.Id)) {
            New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $name -Finding 'Manager node identity is missing or duplicated; CBM_CORFU coverage is unverified.'
            continue
        }
        $bindings = @()
        if ($index.ByNode.ContainsKey($item.Id)) { $bindings = @($index.ByNode[$item.Id].ToArray()) }
        if ($bindings.Count -ne 1 -or $index.AmbiguousIds.Contains([String]$bindings[0].id)) {
            New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $name -NodeId $item.Id
            continue
        }
        $certificate = $bindings[0]
        if (-not $parsed.ContainsKey($certificate.id)) { $parsed[$certificate.id] = Get-VcfUpgradePrecheckNsxCorfuCertificateEvidence -Certificate $certificate -Now $Now -WarningThresholdDays $WarningThresholdDays }
        New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $name -NodeId $item.Id -CertificateId $certificate.id -Evidence $parsed[$certificate.id]
    }
    foreach ($issue in $index.Issues) { New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $Server -Finding $issue }
    if (@($index.ByNode.Keys | Where-Object { -not $seen.Contains($_) }).Count -gt 0) {
        New-VcfUpgradePrecheckNsxCorfuCertificateRow -Name $Server -Finding 'CBM_CORFU bindings reference nodes outside the verified Manager inventory.'
    }
}
function Get-VcfUpgradePrecheckNsxSddcTrust {
    <#
        .SYNOPSIS
        Reads the owning SDDC Manager's trust decision for its registered NSX VIP.
        .PARAMETER Domain
        Verified domain ID, NSX VIP and scoped request parameters.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxSddcTrust -Domain $domain
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Domain
    )

    $row = [PSCustomObject]@{
        EntityName = $Domain.Fqdn; EntityType = 'SDDC Manager certificate trust'; Status = 'Warning'; Trust = 'Unverified'; Domain = $Domain.Name
        Detail = "Could not verify trust for $($Domain.Fqdn) from its owning SDDC Manager."
        Action = "In SDDC Manager, open Inventory > Workload Domains. Select $($Domain.Name) and review the NSX Manager certificate on the Certificates tab."
    }
    $vip = $Domain.Fqdn
    try {
        $request = $Domain.Request.Clone()
        $request.Remove('Type')
        $certificatePage = Invoke-VcfGetCertificatesByDomain -id $Domain.Id @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $certificatePage -AllowEmpty
        $matchesForVip = @($certificatePage.Elements | Where-Object {
            $_.ResourceType -eq 'NSXT_MANAGER' -and ([String]$_.ResourceName).TrimEnd('.') -ieq $vip
        })
        if ($matchesForVip.Count -ne 1) { return $row }
        $certificate = $matchesForVip[0]
        if (($certificate.DomainId -and $certificate.DomainId -ne $Domain.Id) -or $certificate.IsInstalled -isnot [Bool]) { return $row }
        if (-not $certificate.IsInstalled -and $certificate.GetCertificateError -is [String] -and
            $certificate.GetCertificateError -cmatch '^Status\s*:\s*NOT_TRUSTED\s*,') {
            $row.Trust = 'Not trusted'
            $row.Detail = "SDDC Manager reports that it does not trust the certificate chain for $($Domain.Fqdn)."
            $row.Action = "$($row.Action) Verify and trust the active chain, then retry the upgrade precheck. [Restore NSX Manager certificate trust (KB 442766)](https://knowledge.broadcom.com/external/article/442766)"
        } elseif ($certificate.IsInstalled -and [String]::IsNullOrWhiteSpace($certificate.GetCertificateError)) {
            $row.Status = 'Pass'
            $row.Trust = 'Trusted'
            $row.Detail = "SDDC Manager reports that it trusts the certificate for $($Domain.Fqdn)."
            $row.Action = ''
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read the owning SDDC Manager's NSX certificate status ($($_.Exception.GetType().Name))."
    }
    return $row
}
function Get-VcfUpgradePrecheckNsxSddcTrustRow {
    <#
        .SYNOPSIS
        Returns certificate trust rows for the selected NSX VIPs.
        .PARAMETER Context
        Current scan with a scoped SDDC Manager connection.
        .PARAMETER Target
        Fallback VIP label when SDDC Manager inventory cannot be verified.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxSddcTrustRow -Context $Context -Target $target
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Target
    )

    try {
        $domains = @(Get-VcfUpgradePrecheckSelectedNsxDomain -Context $Context)
    } catch {
        return [PSCustomObject]@{
            EntityName = $Target; EntityType = 'SDDC Manager certificate trust'; Status = 'Warning'; Trust = 'Unverified'
            Detail = 'Could not verify the selected SDDC Manager domains and their NSX VIP certificates.'
            Action = 'In SDDC Manager, verify the selected domains and open the Certificates tab to review each NSX Manager VIP certificate.'
        }
    }
    foreach ($domain in $domains) {
        Get-VcfUpgradePrecheckNsxSddcTrust -Domain $domain
    }
}
function Test-VcfNsxtCertificateExpiration {
    <#
        .SYNOPSIS
        Checks NSX Manager certificate dates, endpoint names and 9.1 Corfu authentication purposes.

        .DESCRIPTION
        Reads the active owning HTTPS leaf and each NSX Manager node's HTTPS leaf for validity dates and native literal CN/DNS-SAN
        identity. For a 9.1 destination, requires each endpoint's own SAN; other targets retain
        legacy CN/SAN rules. Reports expiry and IssuedTo as separate results
        with an overall status. For 9.1, verifies each Manager CBM_CORFU binding and authentication
        purposes and reports the owning SDDC Manager's trust decision for the VIP when available.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object with an NSX Manager connection.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER VcfDestinationRelease
        Upgrade destination; only 9.1 destinations select SAN-only identity validation.

        .PARAMETER Operations
        Optional Operations9 identity for exact active NSX VIP certificate renewal metadata.

        .PARAMETER WarningThresholdDays
        Days before expiration to report Warning. Default 45. Overrides accept 31-365 days; the 31-day floor keeps warnings ahead of the fixed critical expiry period of 30 whole days or fewer.

        .OUTPUTS
        [PSObject] A VcfUpgradePrecheck.Result.

        .EXAMPLE
        Test-VcfNsxtCertificateExpiration -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_certificate_expiration'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria
    $target = $Context.NsxManagerFqdn
    try {
        $target = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $target `
            -Exception 'Could not identify the owning NSX Manager endpoint. Check inventory access and rerun.' `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    try {
        $requireSanIdentity = Test-VcfUpgradePrecheckNsx91CertificateTarget -VcfDestinationRelease $VcfDestinationRelease
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -TargetComponent $target `
            -Exception 'Could not resolve the NSX certificate upgrade destination. Select an explicit destination release and rerun.' `
            -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }
    $now = (Get-Date).ToUniversalTime()
    $expected = Get-VcfUpgradePrecheckNsxCertificateExpectedName -Context $Context -Server $target
    $presented = Get-VcfUpgradePrecheckNsxPresentedCertificateAssessment -HostName $target -Now $now -WarningThresholdDays $WarningThresholdDays -ExpectedName $expected.Name -RequireSanIdentity:$requireSanIdentity
    $row = $presented.Row
    $nodeRows = @(Get-VcfUpgradePrecheckNsxNodeCertificateAssessment -Node $expected.Node -VipFqdn $target -Now $now -WarningThresholdDays $WarningThresholdDays -RequireSanIdentity:$requireSanIdentity)
    if ($expected.Error -ne '') {
        $row.ContainsNamesStatus = 'Fail'
        $row.Status = 'Fail'
    }
    if ($Context.Mode -eq 'VCF9') {
        $renewal = $null
        if ($null -ne $Operations) {
            try {
                $domain = Get-VcfUpgradePrecheckManagementDomain -Context $Context
                if ($domain.NsxtCluster.VipFqdn -is [String] -and $domain.NsxtCluster.VipFqdn.TrimEnd('.') -ieq $target.TrimEnd('.') -and
                    -not [String]::IsNullOrWhiteSpace([String]$domain.Id)) {
                    $renewal = Get-VcfUpgradePrecheckInfrastructureCertificateRenewalEvidence -Context $Context -DomainId $domain.Id `
                        -ApplianceType NSXT_MANAGER -TargetFqdn $target -Operations $Operations -ActiveLeafIdentity $presented.LeafIdentity
                }
            } catch { Write-LogMessage -Type DEBUG -Message 'NSX owning-domain renewal context could not be verified.' }
        }
        $rowEvidence = $null
        if ($null -ne $renewal -and $presented.FingerprintSha256 -ne '' -and $presented.FingerprintSha256 -ceq $renewal.FingerprintSha256) { $rowEvidence = $renewal }
        $null = Add-VcfUpgradePrecheckCertificateRenewalContext -Row $row -Evidence $rowEvidence
    }
    $httpsRows = @($row) + @($nodeRows | ForEach-Object { $_.Row })
    $corfuRows = @()
    if ($requireSanIdentity) { $corfuRows = @(Get-VcfUpgradePrecheckNsxCorfuCertificateRow -Context $Context -Server $target -Node $expected.Node -Now $now -WarningThresholdDays $WarningThresholdDays) }
    $allRows = @($httpsRows) + @($corfuRows)
    $status = 'Pass'
    if (@($allRows.Status) -contains 'Fail') { $status = 'Fail' }
    elseif (@($allRows.Status) -contains 'Warning') { $status = 'Warning' }

    $sanIssue = @($httpsRows | Where-Object { $_.ContainsNamesStatus -ne 'Pass' } | ForEach-Object { $_.EntityName })
    $expiryIssue = @($allRows | Where-Object { $_.ExpiryResult -ne 'Pass' } | ForEach-Object { $_.EntityName })
    $detail = "The active HTTPS endpoint certificate expires more than $WarningThresholdDays day(s) from now and each certificate lists its required endpoint names."
    if ($sanIssue.Count -gt 0 -or $expiryIssue.Count -gt 0 -or $expected.Error -ne '') {
        $parts = [System.Collections.Generic.List[String]]::new()
        if ($sanIssue.Count -gt 0) { $parts.Add("SAN issue (missing or mismatched name): $($sanIssue -join ', ').") }
        if ($expiryIssue.Count -gt 0) { $parts.Add("Expiry issue (expired, expiring soon or unverifiable): $($expiryIssue -join ', ').") }
        if ($expected.Error -ne '') { $parts.Add($expected.Error) }
        $detail = $parts -join ' '
    }
    if ($requireSanIdentity) { $detail = "9.1 destination: each endpoint requires its own SAN identity; CN alone is insufficient. $detail" }
    if ($Context.Mode -eq 'VCF9') {
        $detail = "$detail Renewal metadata requires exact active VIP leaf identity and expiry agreement. Enabled renewal never suppresses expiration findings."
        $renewalSummary = Get-VcfUpgradePrecheckCertificateRenewalSummary -Row @($row)
        if ($renewalSummary) { $detail = "$detail $renewalSummary" }
    }
    $remediationArgs = @{}
    $nodeNameMissing = @($nodeRows | Where-Object { $_.NameMissing.Count -gt 0 }).Count -gt 0
    if (-not $requireSanIdentity -and ($presented.NameMissing.Count -gt 0 -or $nodeNameMissing -or $expected.Error -ne '')) {
        $detail = "$detail The VIP certificate must list the cluster VIP FQDN. Each node certificate must list its own FQDN and the cluster VIP FQDN."
        $remediationArgs.Remediation = 'Replace affected NSX Manager certificates so the VIP certificate covers the cluster VIP fully qualified domain name (FQDN), and each node certificate covers its own FQDN and the cluster VIP FQDN in the CN or SAN names. If a node reports a short name, redeploy it with its FQDN. See [Broadcom KB 446413](https://knowledge.broadcom.com/external/article/446413/import-a-vcenter-precheck-fails-with-nsx.html) and [Broadcom KB 450146](https://knowledge.broadcom.com/external/article/450146/certificate-tasks-fail-in-vmware-cloud-f.html).'
    }
    if ($requireSanIdentity -and ($sanIssue.Count -gt 0 -or $expected.Error -ne '')) {
        $detail = "$detail Each node certificate must list its own FQDN in SAN; the VIP certificate must list the VIP FQDN in SAN."
        $remediationArgs.Remediation = 'For a 9.1 upgrade destination, include each Manager node FQDN in that node API certificate DNS SAN and the VIP FQDN in the VIP certificate DNS SAN. A shared certificate must include all Manager node FQDNs and the VIP FQDN in SAN. CN alone is insufficient. See [Broadcom KB 443348](https://knowledge.broadcom.com/external/article/443348/workload-domain-import-into-vcf-operatio.html).'
    }
    if ($requireSanIdentity) {
        $detail += " Assessed $($corfuRows.Count) CBM_CORFU certificate row(s) for client and server authentication."
        if (@($corfuRows | Where-Object Status -ne 'Pass').Count -gt 0) {
            $detail += ' CBM_CORFU certificate evidence requires attention; review the per-Manager rows.'
            $remediationArgs.Remediation = "$($remediationArgs.Remediation) Verify each Manager CBM_CORFU binding and certificate. Replace certificates that disallow clientAuth or serverAuth before upgrading. See [Broadcom KB 440244](https://knowledge.broadcom.com/external/article/440244).".Trim()
        }
    }
    if ($requireSanIdentity -and $Context.Mode -eq 'VCF9') {
        $trustRows = @(Get-VcfUpgradePrecheckNsxSddcTrustRow -Context $Context -Target $target)
        $allRows += $trustRows
        $detail = "$detail $($trustRows.Detail -join ' ')"
        if ($trustRows.Status -contains 'Warning' -and $status -eq 'Pass') { $status = 'Warning' }
        $trustActions = ($trustRows.Action | Where-Object { $_ } | Select-Object -Unique) -join ' '
        if ($trustActions) { $remediationArgs.Remediation = "$($remediationArgs.Remediation) $trustActions".Trim() }
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $target `
        -Detail $detail -Rows $allRows -ValidationCriteria $validationCriteria `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName @remediationArgs
}
#endregion
