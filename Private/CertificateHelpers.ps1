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
#region Presented HTTPS certificate inspection
function Resolve-VcfUpgradePrecheckCertificateComponent {

    <#
        .SYNOPSIS
        Names the VCF component that owns a certificate by exact endpoint FQDN match.
        .DESCRIPTION
        Reads the subject Common Name from an issuer-style distinguished name and compares it,
        ignoring case and a trailing dot, with each known endpoint FQDN. Returns Not identified
        when nothing matches or when more than one component type claims the same name.
        .PARAMETER DistinguishedName
        Certificate subject, such as "CN=vc01.example.com, O=VMware".
        .PARAMETER KnownEndpoint
        Objects with Type and Fqdn properties for endpoints the scan already knows.
        .OUTPUTS
        [String] Component type, or Not identified.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckCertificateComponent -DistinguishedName 'CN=vc01.example.com' -KnownEndpoint $endpoints
        .NOTES
        A Common Name proves ownership only when it equals a known FQDN; partial or pattern matches are not used.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$DistinguishedName,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$KnownEndpoint = @()
    )

    $commonName = [Regex]::Match($DistinguishedName, '(?:^|,\s*)CN=([^,]+)')
    if (-not $commonName.Success) { return 'Not identified' }
    $name = $commonName.Groups[1].Value.Trim().TrimEnd('.')
    $types = @($KnownEndpoint | Where-Object {
        $null -ne $_ -and -not [String]::IsNullOrWhiteSpace([String]$_.Fqdn) -and [String]$_.Fqdn.TrimEnd('.') -ieq $name
    } | ForEach-Object { [String]$_.Type } | Sort-Object -Unique)
    if ($types.Count -ne 1) { return 'Not identified' }
    return $types[0]
}
function ConvertTo-VcfUpgradePrecheckSha256Fingerprint {
    <#
        .SYNOPSIS
        Normalizes a SHA256 fingerprint without accepting another digest or identifier.
        .PARAMETER Value
        A 64-digit hexadecimal digest or 32 colon-separated hexadecimal bytes.
        .OUTPUTS
        [String] Uppercase hexadecimal digest, or an empty string for invalid evidence.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $certificate.thumbPrint
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [Object]$Value
    )

    if ($Value -isnot [String] -or $Value -notmatch '\A(?:[0-9A-Fa-f]{64}|(?:[0-9A-Fa-f]{2}:){31}[0-9A-Fa-f]{2})\z') { return '' }
    return $Value.Replace(':', '').ToUpperInvariant()
}
function Get-VcfUpgradePrecheckX509CertificateHealth {
    <#
        .SYNOPSIS
        Evaluates a caller-owned leaf certificate's validity, expiry and hostname identity.
        .DESCRIPTION
        Shares 30-whole-day critical expiry and configured warning behavior across ESX and
        management endpoints. Does not establish chain trust, revocation or renewal success.
        .PARAMETER Certificate
        Caller-owned active X509 leaf; this function does not dispose it.
        .PARAMETER HostName
        Expected endpoint identity from configuration or verified inventory.
        .PARAMETER LiteralSubjectIdentity
        Matches literal CN or DNS SAN values using the native SDDC Manager rule, without
        wildcard expansion or SAN precedence. Default callers retain standard hostname matching.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER VcfEsxUpgradeReadiness
        Requires a literal identity match and warns below 30 whole days for ESX upgrade readiness.
        .PARAMETER WarningThresholdDays
        Expiration warning window, 45 days by default under the assessment policy.
        .EXAMPLE
        Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName 'component.example.com' -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNull()] [Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter()] [Switch]$LiteralSubjectIdentity,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter()] [Switch]$VcfEsxUpgradeReadiness,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $row = [PSCustomObject]@{ ExpiryDate = $null; DaysRemaining = $null; ExpiryStatus = 'Fail'; Identity = 'Not assessed'; Finding = ''; Detail = ''; Status = 'Fail' }
    try {
        $nowUtc = $Now.ToUniversalTime()
        $expiry = $Certificate.NotAfter.ToUniversalTime()
        $validFrom = $Certificate.NotBefore.ToUniversalTime()
        if ($expiry -le $validFrom) { throw [IO.InvalidDataException]::new('Certificate validity interval is inconsistent.') }
        $row.ExpiryDate = $expiry
        $row.DaysRemaining = [Math]::Floor(($expiry - $nowUtc).TotalDays)
        $row.Identity = 'Mismatch'
        if ($LiteralSubjectIdentity -or $VcfEsxUpgradeReadiness) {
            $commonNames = @($Certificate.SubjectName.EnumerateRelativeDistinguishedNames() | Where-Object { $_.GetSingleElementType().Value -eq '2.5.4.3' } | ForEach-Object { $_.GetSingleElementValue() })
            if ($commonNames.Count -gt 1) { throw [IO.InvalidDataException]::new('Certificate common name is ambiguous.') }
            $dnsNames = @()
            $extensions = @($Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' })
            if ($extensions.Count -gt 1) { throw [IO.InvalidDataException]::new('Certificate alternative name extensions are ambiguous.') }
            if ($extensions.Count -eq 1) {
                $san = [Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new()
                $san.CopyFrom($extensions[0])
                $dnsNames = @($san.EnumerateDnsNames())
            }
            if ($HostName -iin @($commonNames + $dnsNames)) { $row.Identity = 'Match' }
        } elseif ($Certificate.MatchesHostname($HostName.TrimEnd('.'), $true, $true)) { $row.Identity = 'Match' }
        $issues = [Collections.Generic.List[String]]::new()
        $row.ExpiryStatus = 'Pass'
        if ($validFrom -gt $nowUtc) { $issues.Add('Not yet valid'); $row.ExpiryStatus = 'Fail' }
        if ($expiry -lt $nowUtc) { $issues.Add('Expired'); $row.ExpiryStatus = 'Fail' }
        elseif ($VcfEsxUpgradeReadiness) {
            if ($row.DaysRemaining -lt 30) {
                $issues.Add('Fewer than 30 days remaining')
                if ($row.ExpiryStatus -eq 'Pass') { $row.ExpiryStatus = 'Warning' }
            }
        } elseif ($row.DaysRemaining -le 30) {
            $issues.Add('Critical Expiry')
            $row.ExpiryStatus = 'Fail'
        } elseif ($expiry -le $nowUtc.AddDays($WarningThresholdDays)) {
            $issues.Add("Expiring Within $WarningThresholdDays Day(s)")
            if ($row.ExpiryStatus -eq 'Pass') { $row.ExpiryStatus = 'Warning' }
        }
        $row.Status = $row.ExpiryStatus
        if ($row.Identity -eq 'Mismatch') {
            $issues.Add('Host name mismatch')
            if ($VcfEsxUpgradeReadiness) { $row.Status = 'Fail' }
            elseif ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
        }
        $row.Finding = $issues -join '; '
        if ($issues.Count -eq 0) { $row.Finding = 'Healthy' }
        $row.Detail = "$HostName`: $($row.Finding). Identity: $($row.Identity). Chain trust not assessed."
        if ($validFrom -gt $nowUtc) { $row.Detail += " Valid from: $($validFrom.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))." }
    } catch {
        $row.Status = 'Fail'; $row.Finding = 'Incomplete certificate evidence'
        $row.Detail = "Could not evaluate certificate evidence for $HostName. Verify the returned entity and certificate data."
        if ($null -ne $row.ExpiryDate -and ($row.ExpiryDate -lt $nowUtc -or $validFrom -gt $nowUtc -or (-not $VcfEsxUpgradeReadiness -and $row.DaysRemaining -le 30))) {
            $row.Status = 'Fail'; $row.Finding = 'Critical certificate dates; incomplete identity evidence'
            $row.Detail = "$HostName has critical certificate dates and incomplete identity evidence. Review the active certificate before upgrading."
        }
    }
    return $row
}
function Copy-VcfUpgradePrecheckPresentedCertificate {

    <#
        .SYNOPSIS
        Copies a presented certificate into a caller-owned leaf.
        .DESCRIPTION
        Keeps the leaf usable after the TLS stream is disposed and reports an absent certificate with its endpoint.
        .PARAMETER Certificate
        Certificate held by the TLS stream, or null when none was presented.
        .PARAMETER HostName
        Endpoint that presented the certificate.
        .EXAMPLE
        Copy-VcfUpgradePrecheckPresentedCertificate -Certificate $stream.RemoteCertificate -HostName 'ops.example.com'
        .NOTES
        The caller disposes the returned certificate.
    #>

    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [System.Security.Cryptography.X509Certificates.X509Certificate]$Certificate,
        [Parameter(Mandatory = $true)] [String]$HostName
    )

    if ($null -eq $Certificate) {
        throw [System.InvalidOperationException]::new("No HTTPS certificate was presented by $HostName.")
    }
    return [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($Certificate)
}
function Get-VcfUpgradePrecheckPresentedHttpsCertificate {

    <#
        .SYNOPSIS
        Reads a remote HTTPS leaf certificate without sending application credentials.
        .DESCRIPTION
        Connects to the HTTPS port with bounded connection and socket timeouts. Returns the presented
        leaf even when expired or self-signed so the caller can inspect its identity and dates.
        .PARAMETER HostName
        Configured endpoint hostname or IP address.
        .PARAMETER TimeoutSeconds
        Connection and socket timeout in seconds; default 5.
        .PARAMETER Port
        TCP port to read the certificate from; default 443.
        .OUTPUTS
        [System.Security.Cryptography.X509Certificates.X509Certificate2] Caller-owned leaf certificate.
        .EXAMPLE
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName 'ops.example.com'
        try { $expiry = $leaf.NotAfter.ToUniversalTime() } finally { $leaf.Dispose() }
        .NOTES
        This inspection does not establish TLS trust or authorize authenticated requests. The
        caller must dispose the returned certificate. No credentials or HTTP requests are sent.
    #>

    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 65535)] [Int]$Port = 443
    )

    if ([Uri]::CheckHostName($HostName) -eq [UriHostNameType]::Unknown) {
        throw [System.ArgumentException]::new('A certificate endpoint must be a hostname or IP address.')
    }
    $timeoutMilliseconds = $TimeoutSeconds * 1000
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        if (-not $client.ConnectAsync($HostName, $Port).Wait($timeoutMilliseconds)) {
            throw [System.TimeoutException]::new("Timed out connecting to $HostName on port $Port.")
        }
        $client.ReceiveTimeout = $timeoutMilliseconds
        $client.SendTimeout = $timeoutMilliseconds
        $stream = [System.Net.Security.SslStream]::new($client.GetStream(), $false, { $true })
        try {
            $stream.AuthenticateAsClient($HostName)
            return Copy-VcfUpgradePrecheckPresentedCertificate -Certificate $stream.RemoteCertificate -HostName $HostName
        } finally {
            $stream.Dispose()
        }
    } finally {
        $client.Dispose()
    }
}
function Get-VcfUpgradePrecheckOperationsServedCertificateRow {

    <#
        .SYNOPSIS
        Builds a certificate row from the certificate an Operations endpoint presents on port 443.
        .DESCRIPTION
        Reads the presented leaf, applies the shared 30-whole-day critical and warning-window rules,
        and requires every required name as a DNS SAN entry. VCF Operations verifies hostnames against
        DNS SAN entries only, so a Common Name or IP SAN match does not count. An unreachable or
        unreadable endpoint returns a Fail row naming the endpoint.
        .PARAMETER HostName
        Operations node or load balancer hostname or IP address.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER RequiredName
        Node and load balancer names the certificate must list as DNS SAN entries.
        .PARAMETER WarningThresholdDays
        Expiration warning window, 45 days by default.
        .OUTPUTS
        [PSCustomObject] Component, Endpoint, IssuedTo, ExpiryDate, DaysRemaining, Finding and Status.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsServedCertificateRow -HostName 'ops.example.com' -Now ([DateTime]::UtcNow) -RequiredName 'ops.example.com'
        .NOTES
        This inspection does not establish TLS trust and sends no credentials.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$RequiredName = @(),
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $row = [PSCustomObject]@{
        Component = 'VCF Operations'; Endpoint = $HostName; IssuedTo = 'Not reported'; ExpiryDate = 'Unknown'
        DaysRemaining = 'Unknown'; Finding = 'Certificate could not be read'; Status = 'Fail'
    }
    $leaf = $null
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $HostName
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $HostName -Now $Now -WarningThresholdDays $WarningThresholdDays
        $row.IssuedTo = $leaf.Subject
        if ($null -ne $health.ExpiryDate) {
            $row.ExpiryDate = $health.ExpiryDate.ToString('yyyy-MM-dd HH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
            $row.DaysRemaining = $health.DaysRemaining
        }
        $row.Status = [String]$health.Status
        $row.Finding = [String]$health.Finding
        $identity = Get-VcfUpgradePrecheckCertificateIdentityName -Certificate $leaf
        $dnsOnly = [PSCustomObject]@{ CommonName = ''; DnsNames = $identity.DnsNames; IpAddresses = @() }
        $missing = @($RequiredName | Where-Object { -not (Test-VcfUpgradePrecheckCertificateCoversName -Identity $dnsOnly -Name $_) })
        if ($missing.Count -gt 0) {
            $row.Status = 'Fail'
            $row.Finding = "Missing DNS SAN: $($missing -join ', ')"
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "The certificate presented by $HostName could not be read."
    } finally { if ($null -ne $leaf) { $leaf.Dispose() } }
    return $row
}
function Get-VcfUpgradePrecheckInfrastructureCertificateRenewalSnapshot {
    <#
        .SYNOPSIS
        Reads bounded infrastructure renewal identities through one Operations session.
        .DESCRIPTION
        Requires complete owning-domain inventory and every requested identity detail. Returns no
        partial records after failure. Does not store credentials or sessions in Context or workers.
        .PARAMETER Context
        Owning manager and explicit TLS policy.
        .PARAMETER DomainId
        Exact owning-domain UUID.
        .PARAMETER ApplianceType
        Native appliance type to collect.
        .PARAMETER Operations
        Optional call-local Operations identity.
        .PARAMETER MaxCertificates
        Maximum detail reads, default256. Exceeding the budget leaves the snapshot incomplete.
        .EXAMPLE
        Get-VcfUpgradePrecheckInfrastructureCertificateRenewalSnapshot -Context $context -DomainId $domain.Id -ApplianceType ESXI -Operations $operations
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'NSXT_MANAGER', 'ESXI')] [String]$ApplianceType,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DomainId,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 1000)] [Int]$MaxCertificates = 256,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null
    )

    $unavailable = [PSCustomObject]@{ Complete = $false; Records = @() }
    if ($Context.Mode -ne 'VCF9' -or $null -eq $Operations -or $Operations.Password -isnot [SecureString]) { return $unavailable }
    $connection = $null
    try {
        $credential = [PSCredential]::new([String]$Operations.Username, $Operations.Password)
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Operations.Fqdn -Credential $credential -AllowInsecureTls:$Context.AllowInsecureTls
        $scope = @{ Connection = $connection; ComponentType = 'SDDC'; ManagerFqdn = $Context.SddcManagerFqdn; DomainId = $DomainId; AllowInsecureTls = $Context.AllowInsecureTls }
        $inventory = @(Get-VcfUpgradePrecheckOperationsManagedCertificate @scope)
        $candidates = @($inventory | Where-Object { $_.ApplianceType -eq $ApplianceType -and $_.Category -eq 'TLS_CERT' })
        if ($candidates.Count -gt $MaxCertificates) { return $unavailable }
        $records = @($candidates | ForEach-Object { Get-VcfUpgradePrecheckOperationsManagedCertificateIdentity @scope -CertificateKey $_.CertificateKey })
        return [PSCustomObject]@{ Complete = $true; Records = $records }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Infrastructure certificate renewal snapshot could not be verified.'
        return $unavailable
    } finally {
        if ($null -ne $connection) {
            try { Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection }
            catch { Write-LogMessage -Type WARNING -Message 'Operations disconnect did not complete after reading certificate metadata.' }
        }
    }
}
function Get-VcfUpgradePrecheckInfrastructureCertificateRenewalEvidence {
    <#
        .SYNOPSIS
        Binds Operations9 renewal metadata to an active infrastructure HTTPS leaf.
        .DESCRIPTION
        Uses optional configured Operations credentials without storing them in a manager context.
        Requires complete owning-domain inventory and a unique active leaf match. NSX may have
        several node/VIP TLS records; SDDC Manager and vCenter require one TLS record. Requires
        an exact SHA256 match. Unavailable or ambiguous evidence stays UNKNOWN and never changes expiry.
        .PARAMETER Context
        Owning manager context with its explicit TLS policy.
        .PARAMETER ActiveLeafIdentity
        Optional previously inspected HostName, FingerprintSha256 and ExpiryUtc. Explicit
        incomplete or mismatched evidence stays Unknown without another TLS read.
        .PARAMETER DomainId
        Exact owning-domain UUID returned by that manager.
        .PARAMETER ApplianceType
        Native infrastructure type; SDDC_MANAGER by default.
        .PARAMETER TargetFqdn
        Exact configured HTTPS endpoint. Defaults to the owning manager for SDDC_MANAGER only.
        .PARAMETER Operations
        Optional Operations identity with a SecureString password, kept only in this call.
        .EXAMPLE
        Get-VcfUpgradePrecheckInfrastructureCertificateRenewalEvidence -Context $context -DomainId $domain.Id -Operations $operations
        .NOTES
        Performs no certificate collection, renewal, replacement or settings operation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$ActiveLeafIdentity = $null,
        [Parameter(Mandatory = $false)] [ValidateSet('SDDC_MANAGER', 'VCENTER', 'NSXT_MANAGER')] [String]$ApplianceType = 'SDDC_MANAGER',
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$DomainId,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$TargetFqdn = ''
    )

    $evidence = [PSCustomObject]@{ BindingStatus = 'Unknown'; RenewalSetting = 'UNKNOWN'; RenewalState = 'UNKNOWN'; OperationStatus = 'UNKNOWN'; ExpiryUtc = $null; FingerprintSha256 = $null }
    if ($Context.Mode -ne 'VCF9' -or $null -eq $Operations) { return $evidence }
    if ([String]::IsNullOrWhiteSpace($TargetFqdn)) {
        if ($ApplianceType -ne 'SDDC_MANAGER') { return $evidence }
        $TargetFqdn = $Context.SddcManagerFqdn
    }
    $leaf = $null
    $hasActiveIdentity = $PSBoundParameters.ContainsKey('ActiveLeafIdentity')
    $activeHash = ''; $activeExpiry = $null
    if ($hasActiveIdentity) {
        if ($null -eq $ActiveLeafIdentity -or $ActiveLeafIdentity.HostName -isnot [String] -or
            $ActiveLeafIdentity.HostName.TrimEnd('.') -ine $TargetFqdn.TrimEnd('.') -or $ActiveLeafIdentity.ExpiryUtc -isnot [DateTime]) { return $evidence }
        $activeHash = ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $ActiveLeafIdentity.FingerprintSha256
        if ($activeHash -eq '') { return $evidence }
        $activeExpiry = $ActiveLeafIdentity.ExpiryUtc.ToUniversalTime()
    }
    try {
        $limit = 1
        if ($ApplianceType -eq 'NSXT_MANAGER') { $limit = 16 }
        $snapshot = Get-VcfUpgradePrecheckInfrastructureCertificateRenewalSnapshot -Context $Context -DomainId $DomainId `
            -ApplianceType $ApplianceType -Operations $Operations -MaxCertificates $limit
        if (-not $snapshot.Complete -or $snapshot.Records.Count -eq 0) { return $evidence }
        if (-not $hasActiveIdentity) {
            $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $TargetFqdn
            $activeHash = $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)
            $activeExpiry = $leaf.NotAfter.ToUniversalTime()
        }
        $fingerprintMatches = @($snapshot.Records | Where-Object { $_.FingerprintSha256 -ceq $activeHash })
        if ($fingerprintMatches.Count -ne 1) { return $evidence }
        $identity = $fingerprintMatches[0]
        $evidence.BindingStatus = 'Matched'
        $evidence.RenewalSetting = $identity.RenewalSetting
        $evidence.RenewalState = $identity.RenewalState
        $evidence.OperationStatus = $identity.OperationStatus
        $evidence.ExpiryUtc = $activeExpiry
        $evidence.FingerprintSha256 = $activeHash
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Infrastructure certificate renewal metadata could not be verified.'
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }

    }
    return $evidence
}
function Add-VcfUpgradePrecheckCertificateRenewalContext {
    <#
        .SYNOPSIS
        Adds verified renewal context without suppressing expiration findings.
        .DESCRIPTION
        Requires active-leaf identity binding and exact expiration agreement. Unknown evidence
        stays explicit. Failed enabled renewal warns only when the certificate otherwise passes.
        .PARAMETER Row
        Evaluated certificate row with ExpiryDate and Status properties.
        .PARAMETER Evidence
        Optional active-leaf binding from Operations.
        .EXAMPLE
        Add-VcfUpgradePrecheckCertificateRenewalContext -Row $row -Evidence $evidence
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Evidence = $null,
        [Parameter(Mandatory = $true)] [PSObject]$Row
    )

    $setting = 'Unknown'; $state = 'Unknown'; $outcome = 'Not reported'
    if ($null -ne $Evidence -and $Evidence.BindingStatus -eq 'Matched' -and
        $Row.ExpiryDate -is [DateTime] -and $Row.ExpiryDate.ToUniversalTime() -eq $Evidence.ExpiryUtc) {
        switch ($Evidence.RenewalSetting) { 'ENABLED' { $setting = 'Enabled' }; 'DISABLED' { $setting = 'Not enabled' }; 'NOT_SUPPORTED' { $setting = 'Not supported' } }
        switch ($Evidence.RenewalState) { 'ENABLED' { $state = 'Enabled' }; 'DISABLED' { $state = 'Not enabled' }; 'FAILED' { $state = 'Failed' }; 'NOT_SUPPORTED' { $state = 'Not supported' } }
        switch ($Evidence.OperationStatus) { 'SUCCESS' { $outcome = 'Succeeded' }; 'PASS' { $outcome = 'Succeeded' }; 'FAILED' { $outcome = 'Failed' }; 'PENDING' { $outcome = 'Pending' } }
        if ($Evidence.RenewalSetting -eq 'ENABLED' -and ($state -eq 'Failed' -or $outcome -eq 'Failed') -and $Row.Status -eq 'Pass') {
            $Row.Status = 'Warning'
            if ($Row.PSObject.Properties['Finding']) { $Row.Finding = 'Automatic renewal failed' }
            if ($Row.PSObject.Properties['Detail']) { $Row.Detail = "$($Row.Detail) Review the certificate renewal task." }
        }
    }
    $Row | Add-Member -MemberType NoteProperty -Name AutoRenewal -Value $setting -Force
    $Row | Add-Member -MemberType NoteProperty -Name RenewalState -Value $state -Force
    $Row | Add-Member -MemberType NoteProperty -Name RenewalOutcome -Value $outcome -Force
    return $Row
}
function Get-VcfUpgradePrecheckCertificateRenewalSummary {
    <#
        .SYNOPSIS
        Builds the check-level sentences describing certificate renewal state.
        .DESCRIPTION
        Reports verified automatic-renewal failures and rows where automatic renewal is not
        enabled, which means the certificate must be renewed manually. Returns an empty
        string when neither applies. Never changes row status.
        .PARAMETER Row
        Certificate rows already processed by Add-VcfUpgradePrecheckCertificateRenewalContext.
        .EXAMPLE
        Get-VcfUpgradePrecheckCertificateRenewalSummary -Row $rows
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$Row = @()
    )

    $sentences = @()
    $failed = @($Row | Where-Object {
            $_.AutoRenewal -eq 'Enabled' -and
            ('Failed' -in @($_.PSObject.Properties.Match('RenewalState').Value) -or $_.RenewalOutcome -eq 'Failed')
        })
    if ($failed.Count -gt 0) {
        $sentences += 'Automatic renewal reports a failure; review the certificate in VCF Operations.'
    }
    $manual = @($Row | Where-Object { $_.AutoRenewal -eq 'Not enabled' })
    if ($manual.Count -gt 0) {
        $sentences += "Automatic renewal is not enabled for $($manual.Count) certificate(s); certificate renewal is manual, so renew each one before it expires."
    }
    return ($sentences -join ' ')
}
#endregion
