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
#region Aria certificate name validation
function Get-VcfUpgradePrecheckCertificateIdentityName {

    <#
        .SYNOPSIS
        Lists the Common Name and Subject Alternative Names of a certificate.
        .DESCRIPTION
        Returns the subject CN plus every DNS and IP address Subject Alternative Name, lowercased.
        .PARAMETER Certificate
        The certificate to read.
        .OUTPUTS
        [PSCustomObject] with CommonName, DnsNames, and IpAddresses.
        .EXAMPLE
        Get-VcfUpgradePrecheckCertificateIdentityName -Certificate $certificate
        .NOTES
        The SAN text format differs between platforms; both "DNS Name=" and "DNS:" forms are parsed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate
    )

    $commonName = ''
    $cnMatch = [Regex]::Match($Certificate.Subject, '(?:^|,\s*)CN=([^,]+)')
    if ($cnMatch.Success) { $commonName = $cnMatch.Groups[1].Value.Trim().ToLowerInvariant() }
    $dnsNames = [System.Collections.Generic.List[String]]::new()
    $ipAddresses = [System.Collections.Generic.List[String]]::new()
    $sanExtension = $Certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.17' } | Select-Object -First 1
    if ($sanExtension) {
        foreach ($entry in [Regex]::Matches($sanExtension.Format($false), '(DNS Name|DNS|IP Address)\s*[=:]\s*([^,]+)')) {
            $value = $entry.Groups[2].Value.Trim().ToLowerInvariant()
            if ($entry.Groups[1].Value -eq 'IP Address') { $ipAddresses.Add($value) } else { $dnsNames.Add($value) }
        }
    }
    return [PSCustomObject]@{ CommonName = $commonName; DnsNames = $dnsNames.ToArray(); IpAddresses = $ipAddresses.ToArray() }
}
function Test-VcfUpgradePrecheckCertificateCoversName {

    <#
        .SYNOPSIS
        Tests whether a certificate's CN or SAN entries include a hostname or IP address.
        .DESCRIPTION
        IP addresses match IP SAN entries or a CN equal to the address. Hostnames match DNS SAN entries or the CN,
        with a leading wildcard label covering exactly one label.
        .PARAMETER Identity
        Names returned by Get-VcfUpgradePrecheckCertificateIdentityName.
        .PARAMETER Name
        The FQDN or IP address to find.
        .OUTPUTS
        [Bool] True when the name is covered.
        .EXAMPLE
        Test-VcfUpgradePrecheckCertificateCoversName -Identity $identity -Name 'ops.example.com'
        .NOTES
        Comparison is case-insensitive.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Identity,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name
    )

    $target = $Name.Trim().TrimEnd('.').ToLowerInvariant()
    $parsedAddress = $null
    if ([System.Net.IPAddress]::TryParse($target, [Ref]$parsedAddress)) {
        $candidates = @($Identity.IpAddresses) + @($Identity.CommonName)
        foreach ($candidate in $candidates) {
            $candidateAddress = $null
            if ([System.Net.IPAddress]::TryParse([String]$candidate, [Ref]$candidateAddress) -and $candidateAddress.Equals($parsedAddress)) { return $true }
        }
        return $false
    }
    $targetLabels = $target.Split('.')
    foreach ($candidate in (@($Identity.DnsNames) + @($Identity.CommonName))) {
        if ([String]::IsNullOrWhiteSpace([String]$candidate)) { continue }
        $pattern = ([String]$candidate).TrimEnd('.')
        if ($pattern -eq $target) { return $true }
        if ($pattern.StartsWith('*.') -and $targetLabels.Count -gt 2 -and $pattern.Substring(2) -eq ($targetLabels[1..($targetLabels.Count - 1)] -join '.')) { return $true }
    }
    return $false
}
function Get-VcfUpgradePrecheckAriaCertificateNameGuideUrl {

    <#
        .SYNOPSIS
        Returns the Broadcom guidance URL for certificate names on an Aria component.
        .PARAMETER Component
        Aria Operations, Aria Automation, or Aria Operations for Networks.
        .OUTPUTS
        [String] HTTPS URL.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaCertificateNameGuideUrl -Component 'Aria Operations'
        .NOTES
        These match the links shown beside the certificate FQDN fields in the environment editor.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Aria Operations', 'Aria Automation', 'Aria Operations for Networks')] [String]$Component
    )

    switch ($Component) {
        'Aria Operations' { return 'https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/fleet-management/certificate-management-9-0.html' }
        'Aria Automation' { return 'https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/deployment/upgrading-cloud-foundation/upgrade-backup-and-restore.html' }
        'Aria Operations for Networks' { return 'https://knowledge.broadcom.com/external/article/440459' }
    }
}
function Get-VcfUpgradePrecheckAriaCertificateNameResult {

    <#
        .SYNOPSIS
        Verifies that the certificate presented by each configured name covers every configured name.
        .DESCRIPTION
        Connects to each configured FQDN or IP on port 443 and requires its presented certificate to list all configured
        names in the Common Name or Subject Alternative Names. Returns one report row per host with separate expiry and
        IssuedTo results. With PresentedBy, only that host is probed and the certificate it presents must cover every name.
        .PARAMETER Name
        Configured FQDNs and IPs.
        .PARAMETER PresentedBy
        Optional host to probe instead of every configured name, such as a load balancer VIP.
        .PARAMETER ProbeHost
        Optional hosts to probe instead of every configured name, such as one address per node. Takes precedence over PresentedBy.
        .PARAMETER Now
        Observation time for the expiry result.
        .PARAMETER WarningThresholdDays
        Expiration warning window in days.
        .OUTPUTS
        [PSCustomObject] with Configured, Passed, Missing (Host and Names), Unreadable (Host and Message),
        Expiring (Host, Result, ExpiryDate and DaysRemaining), and Rows with the probed host and any name validation failure.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaCertificateNameResult -Name 'ops.example.com', 'ops-1.example.com'
        .NOTES
        An empty Name list returns Configured = $false and never fails.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$Name,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$PresentedBy = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$ProbeHost,
        [Parameter(Mandatory = $false)] [DateTime]$Now = [DateTime]::UtcNow,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $names = @($Name | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    $missing = [System.Collections.Generic.List[PSCustomObject]]::new()
    $unreadable = [System.Collections.Generic.List[PSCustomObject]]::new()
    $expiring = [System.Collections.Generic.List[PSCustomObject]]::new()
    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $probeHosts = $names
    $explicitHosts = @($ProbeHost | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | ForEach-Object { $_.Trim() } | Select-Object -Unique)
    if ($names.Count -gt 0 -and $explicitHosts.Count -gt 0) { $probeHosts = $explicitHosts }
    elseif (-not [String]::IsNullOrWhiteSpace($PresentedBy) -and $names.Count -gt 0) { $probeHosts = @($PresentedBy.Trim()) }
    foreach ($hostName in $probeHosts) {
        $certificate = $null
        $label = "Presented by $hostName"
        try {
            $certificate = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $hostName
            $identity = Get-VcfUpgradePrecheckCertificateIdentityName -Certificate $certificate
            $sanNames = @($identity.DnsNames) + @($identity.IpAddresses)
            $issuedTo = "$($certificate.Subject); SAN: $(if ($sanNames.Count -gt 0) { $sanNames -join ', ' } else { 'none' })"
            $notCovered = @($names | Where-Object { -not (Test-VcfUpgradePrecheckCertificateCoversName -Identity $identity -Name $_) })
            $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $certificate -HostName $hostName -Now $Now -WarningThresholdDays $WarningThresholdDays
            $nameResult = 'Pass'
            $nameDetail = ''
            if ($notCovered.Count -gt 0) {
                $nameResult = 'Fail'
                $missingEntry = [PSCustomObject]@{ Host = $hostName; Names = $notCovered }
                $missing.Add($missingEntry)
                $nameDetail = "HTTPS certificate does not cover $(Get-VcfUpgradePrecheckAriaMissingNameText -Entry $missingEntry)."
            }
            if ($health.ExpiryStatus -ne 'Pass') {
                $expiring.Add([PSCustomObject]@{ Host = $hostName; Result = $health.ExpiryStatus; ExpiryDate = $health.ExpiryDate; DaysRemaining = $health.DaysRemaining })
            }
            $overall = 'Pass'
            if (@($health.ExpiryStatus, $nameResult) -contains 'Fail') { $overall = 'Fail' }
            elseif (@($health.ExpiryStatus, $nameResult) -contains 'Warning') { $overall = 'Warning' }
            $rows.Add([PSCustomObject]@{ NodeName = $hostName; Certificate = $label; ExpiryDate = $health.ExpiryDate; DaysRemaining = $health.DaysRemaining; ExpiryResult = $health.ExpiryStatus; IssuedTo = $issuedTo; ContainsNamesStatus = $nameResult; NameDetail = $nameDetail; Status = $overall; IssuedBy = $certificate.Issuer; Thumbprint = $certificate.GetCertHashString([System.Security.Cryptography.HashAlgorithmName]::SHA256) })
        } catch {
            $unreadable.Add([PSCustomObject]@{ Host = $hostName; Message = $_.Exception.Message })
            $rows.Add([PSCustomObject]@{ NodeName = $hostName; Certificate = $label; ExpiryDate = $null; DaysRemaining = 'Unknown'; ExpiryResult = 'Fail'; IssuedTo = ''; ContainsNamesStatus = 'Fail'; NameDetail = "Could not read the HTTPS certificate: $($_.Exception.Message)"; Status = 'Fail'; IssuedBy = '' })
        } finally {
            if ($null -ne $certificate) { $certificate.Dispose() }
        }
    }
    return [PSCustomObject]@{
        Configured = $names.Count -gt 0
        Passed = $names.Count -gt 0 -and $missing.Count -eq 0 -and $unreadable.Count -eq 0
        Missing = $missing.ToArray()
        Unreadable = $unreadable.ToArray()
        Expiring = $expiring.ToArray()
        Rows = $rows.ToArray()
    }
}
function Get-VcfUpgradePrecheckAriaMissingNameText {

    <#
        .SYNOPSIS
        Describes which FQDNs and IP addresses a certificate has no SAN for.
        .PARAMETER Entry
        A Missing entry from Get-VcfUpgradePrecheckAriaCertificateNameResult.
        .OUTPUTS
        [String] For example "FQDN ops-2.example.com and IP 192.0.2.12".
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaMissingNameText -Entry $nameResult.Missing[0]
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Entry
    )

    $parts = [System.Collections.Generic.List[String]]::new()
    $parsed = $null
    $addresses = @($Entry.Names | Where-Object { [System.Net.IPAddress]::TryParse($_, [Ref]$parsed) })
    $fqdns = @($Entry.Names | Where-Object { $addresses -notcontains $_ })
    if ($fqdns.Count -gt 0) { $parts.Add("$(if ($fqdns.Count -gt 1) { 'FQDNs' } else { 'FQDN' }) $($fqdns -join ', ')") }
    if ($addresses.Count -gt 0) { $parts.Add("$(if ($addresses.Count -gt 1) { 'IPs' } else { 'IP' }) $($addresses -join ', ')") }
    if ($parts.Count -eq 0) { return @($Entry.Names) -join ', ' }
    return $parts -join ' and '
}
function Merge-VcfUpgradePrecheckAriaCertificateNameResult {

    <#
        .SYNOPSIS
        Combines an expiration result with the certificate name validation outcome.
        .DESCRIPTION
        Returns the expiration status and detail unchanged when no names are configured or every presented certificate is
        healthy. A missing name or unreadable certificate fails with a message naming each missing FQDN and IP and a
        remediation linking the Broadcom guidance. An expiring presented certificate raises the status to its expiry result.
        .PARAMETER Component
        Aria component display name.
        .PARAMETER Detail
        Expiration detail text.
        .PARAMETER NameResult
        Output of Get-VcfUpgradePrecheckAriaCertificateNameResult.
        .PARAMETER Status
        Expiration status.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, Remediation (null when unchanged), and Rows (one per presented certificate).
        .EXAMPLE
        Merge-VcfUpgradePrecheckAriaCertificateNameResult -Component 'Aria Operations' -Status Pass -Detail 'ok' -NameResult $nameResult
        .NOTES
        Unreadable certificates fail without a replacement instruction. When a name mismatch
        supplies remediation, the action also covers other affected endpoints.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Aria Operations', 'Aria Automation', 'Aria Operations for Networks')] [String]$Component,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Detail,
        [Parameter(Mandatory = $true)] [PSObject]$NameResult,
        [Parameter(Mandatory = $true)] [String]$Status
    )

    $rows = @()
    if ($NameResult.PSObject.Properties['Rows']) { $rows = @($NameResult.Rows) }
    $expiring = @()
    if ($NameResult.PSObject.Properties['Expiring']) { $expiring = @($NameResult.Expiring) }
    if (-not $NameResult.Configured -or ($NameResult.Passed -and $expiring.Count -eq 0)) {
        return [PSCustomObject]@{ Status = $Status; Detail = $Detail; Remediation = $null; Rows = $rows }
    }
    $combinedStatus = $Status
    $additions = [System.Collections.Generic.List[String]]::new()
    $actions = [System.Collections.Generic.List[String]]::new()
    if (-not $NameResult.Passed) {
        $problems = [System.Collections.Generic.List[String]]::new()
        foreach ($entry in $NameResult.Missing) {
            $problems.Add("The certificate presented by $($entry.Host) is missing a Subject Alternative Name (SAN) for $(Get-VcfUpgradePrecheckAriaMissingNameText -Entry $entry)")
        }
        foreach ($entry in $NameResult.Unreadable) {
            $problems.Add("Could not read the certificate from $($entry.Host): $($entry.Message)")
        }
        $nameDetail = "Certificate name validation failed. $($problems -join '. ')."
        if ($NameResult.Missing.Count -gt 0) {
            $url = Get-VcfUpgradePrecheckAriaCertificateNameGuideUrl -Component $Component
            if ($Component -eq 'Aria Operations for Networks') {
                $actions.Add("Before upgrading, install a replacement HTTPS certificate on each affected platform appliance in Results. Include the configured hostnames and IP addresses as SANs. See [Platform certificate requirements]($url).")
            } else {
                $hostsWithMissingNames = ($NameResult.Missing.Host | Select-Object -Unique) -join ', '
                $actions.Add("For $hostsWithMissingNames, install a certificate with every configured FQDN in the CN and SAN fields before the upgrade. See [Certificate names for $Component]($url).")
            }
            if ($NameResult.Unreadable.Count -gt 0) {
                $unreadableHosts = ($NameResult.Unreadable.Host | Select-Object -Unique) -join ', '
                $actions.Add("Verify HTTPS reachability and inspect the certificates served by $unreadableHosts. Rerun the check when the certificates can be read.")
            }
        }
        $additions.Add($nameDetail)
        $combinedStatus = 'Fail'
    }
    foreach ($entry in $expiring) {
        $expiryText = "The certificate presented by $($entry.Host) has an expiry problem"
        if ($null -ne $entry.ExpiryDate) { $expiryText = "The certificate presented by $($entry.Host) expires on $(([DateTime]$entry.ExpiryDate).ToString('yyyy-MM-dd')) UTC ($($entry.DaysRemaining) day(s) remaining)" }
        $additions.Add("$expiryText.")
        if ($entry.Result -eq 'Fail') { $combinedStatus = 'Fail' }
        elseif ($combinedStatus -eq 'Pass') { $combinedStatus = 'Warning' }
    }
    $combinedDetail = (@($Detail) + $additions | Where-Object { -not [String]::IsNullOrWhiteSpace($_) }) -join ' '
    $remediation = $null
    if ($actions.Count -gt 0) {
        $criticalHosts = (@($expiring | Where-Object Result -eq 'Fail').Host | Select-Object -Unique) -join ', '
        $warningHosts = (@($expiring | Where-Object Result -eq 'Warning').Host | Select-Object -Unique) -join ', '
        if ($criticalHosts) {
            $actions.Add("Check certificate validity dates and endpoint clocks on $criticalHosts. Renew or replace invalid or critically expiring certificates before upgrading. Verify the certificates those endpoints serve.")
        }
        if ($warningHosts) { $actions.Add("Compare certificate expiry on $warningHosts with the upgrade and rollback window. Renew before the upgrade if expiry falls within that window.") }
        $remediation = $actions -join ' '
    }
    return [PSCustomObject]@{ Status = $combinedStatus; Detail = $combinedDetail; Remediation = $remediation; Rows = $rows }
}
function ConvertTo-VcfUpgradePrecheckAriaCertificateReportRow {

    <#
        .SYNOPSIS
        Builds the certificate report rows with separate expiry, name, and overall statuses.
        .DESCRIPTION
        A single expiry row is merged with the name validation of the certificate the endpoint presents.
        Several expiry rows keep their own rows with ContainsNamesStatus Not applicable, followed by one row for the presented certificate.
        OverallStatus is Pass only when both statuses pass.
        .PARAMETER ExpiryRow
        Rows with ExpiryDate, DaysRemaining, IssuedTo, and ExpiryStatus.

        .PARAMETER NameRow
        Rows from Get-VcfUpgradePrecheckAriaCertificateNameResult; empty when no certificate names are configured.
        .OUTPUTS
        [PSCustomObject[]] rows with ExpiryDate, DaysRemaining, IssuedTo, ExpiryStatus, ContainsNamesStatus, and OverallStatus.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAriaCertificateReportRow -ExpiryRow $expiryRows -NameRow @()
        .NOTES
        ContainsNamesStatus is Not applicable when no names are configured.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$ExpiryRow,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$NameRow
    )

    $nameEntry = $NameRow | Select-Object -First 1
    $merge = $nameEntry -and @($ExpiryRow).Count -eq 1 -and @($NameRow).Count -eq 1
    $reportRows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($row in $ExpiryRow) {
        $issuedTo = $row.IssuedTo
        $namesStatus = 'Not applicable'
        if ($merge) {
            $issuedTo = $nameEntry.IssuedTo
            $namesStatus = $nameEntry.ContainsNamesStatus
        }
        $overall = 'Pass'
        if (@($row.ExpiryStatus, $namesStatus) -contains 'Fail') { $overall = 'Fail' }
        elseif (@($row.ExpiryStatus, $namesStatus) -contains 'Warning') { $overall = 'Warning' }
        $reportRows.Add([PSCustomObject]@{ ExpiryDate = $row.ExpiryDate; DaysRemaining = $row.DaysRemaining; IssuedTo = $issuedTo; ExpiryStatus = $row.ExpiryStatus; ContainsNamesStatus = $namesStatus; OverallStatus = $overall })
    }
    if ($nameEntry -and -not $merge) {
        foreach ($entry in @($NameRow)) {
            $overall = 'Pass'
            if (@($entry.ExpiryResult, $entry.ContainsNamesStatus) -contains 'Fail') { $overall = 'Fail' }
            elseif (@($entry.ExpiryResult, $entry.ContainsNamesStatus) -contains 'Warning') { $overall = 'Warning' }
            $reportRows.Add([PSCustomObject]@{ ExpiryDate = $entry.ExpiryDate; DaysRemaining = $entry.DaysRemaining; IssuedTo = $entry.IssuedTo; ExpiryStatus = $entry.ExpiryResult; ContainsNamesStatus = $entry.ContainsNamesStatus; OverallStatus = $overall })
        }
    }
    return $reportRows.ToArray()
}
function Get-VcfUpgradePrecheckAriaCertificateNodeSet {

    <#
        .SYNOPSIS
        Lists the hosts to probe and the names every presented certificate must cover.
        .DESCRIPTION
        Probe hosts are the endpoint FQDN followed by each non-IP CertificateFqdns entry. Required names are those hosts. With
        IncludeIpAddress they also include any IP entries in CertificateFqdns and the IPv4 addresses each host resolves to; a DNS failure
        logs a WARNING and skips the IP for that host.
        .PARAMETER Endpoint
        Configured endpoint, or null when none matched.
        .PARAMETER Fqdn
        The endpoint FQDN.
        .PARAMETER IncludeIpAddress
        Also require the node IP addresses in the certificate SAN.
        .OUTPUTS
        [PSCustomObject] with ProbeHost and RequiredName.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaCertificateNodeSet -Fqdn 'ops.example.com' -Endpoint $endpoint
        .NOTES
        The first probe host is always the endpoint FQDN.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [Switch]$IncludeIpAddress
    )

    $configured = @()
    if ($Endpoint -and $Endpoint.PSObject.Properties['CertificateFqdns']) { $configured = @($Endpoint.CertificateFqdns) }
    $entries = @(@($Fqdn) + $configured | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) } | ForEach-Object { ([String]$_).Trim() } | Select-Object -Unique)
    $probeHosts = @($entries | Where-Object { -not ($_ -as [System.Net.IPAddress]) })
    $requiredNames = [System.Collections.Generic.List[String]]::new()
    $requiredEntries = $probeHosts
    $addressHosts = @()
    if ($IncludeIpAddress) { $requiredEntries = $entries; $addressHosts = $probeHosts }
    foreach ($entry in $requiredEntries) { $requiredNames.Add($entry) }
    foreach ($probeHost in $addressHosts) {
        try { foreach ($address in @(Get-VcfApplianceHostAddress -Fqdn $probeHost)) { $requiredNames.Add($address) } } catch { Write-LogMessage -Type WARNING -Message "Could not resolve an IP address for $probeHost; the certificate IP SAN is not verified for it: $($_.Exception.Message)" }
    }
    return [PSCustomObject]@{ ProbeHost = $probeHosts; RequiredName = @($requiredNames | Select-Object -Unique) }
}
function Get-VcfUpgradePrecheckAriaCertificateEntityLabel {

    <#
        .SYNOPSIS
        Classifies a probed host as the virtual IP or a cluster node.
        .PARAMETER HostName
        The probed host.
        .PARAMETER VipHost
        The load balancer FQDN.
        .OUTPUTS
        [String] Virtual IP or Cluster Node.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaCertificateEntityLabel -HostName 'ops1.example.com' -VipHost 'ops.example.com'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$HostName,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$VipHost
    )

    if ($HostName.Trim() -eq $VipHost.Trim()) { return 'Virtual IP' }
    return 'Cluster Node'
}
function Set-VcfUpgradePrecheckAriaCertificateReportRowLayout {

    <#
        .SYNOPSIS
        Finalizes the column layout of one certificate report row.
        .PARAMETER Row
        Ordered row with EntityName and EntityType first.
        .PARAMETER VipHost
        Load balancer FQDN; EntityType is dropped when empty.
        .PARAMETER EntityTypeFirst
        Places EntityType before EntityName.
        .OUTPUTS
        [PSCustomObject] the report row.
        .EXAMPLE
        Set-VcfUpgradePrecheckAriaCertificateReportRowLayout -Row ([Ordered]@{ EntityName = 'a'; EntityType = 'Cluster Node' }) -VipHost 'vip.example.com' -EntityTypeFirst
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.Specialized.OrderedDictionary]$Row,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$VipHost,
        [Parameter(Mandatory = $false)] [Switch]$EntityTypeFirst
    )

    if (-not $VipHost) { $Row.Remove('EntityType') }
    elseif ($EntityTypeFirst) {
        $layout = [Ordered]@{ EntityType = $Row['EntityType']; EntityName = $Row['EntityName'] }
        foreach ($key in $Row.Keys) { if (-not $layout.Contains($key)) { $layout[$key] = $Row[$key] } }
        return [PSCustomObject]$layout
    }
    return [PSCustomObject]$Row
}
function ConvertTo-VcfUpgradePrecheckAriaNodeCertificateReportRow {

    <#
        .SYNOPSIS
        Builds one certificate report row per node with a leading EntityName column.
        .DESCRIPTION
        Pairs each expiry row with a unique exact name or short DNS label. Exact name matches take precedence.
        Ambiguous expiry rows keep their own names and report unverified name evidence.
        .PARAMETER ExpiryRow
        Rows with NodeName, ExpiryDate, DaysRemaining, and ExpiryStatus.
        .PARAMETER NameRow
        Rows from Get-VcfUpgradePrecheckAriaCertificateNameResult.
        .PARAMETER VipHost
        Load balancer FQDN. When set, an EntityType column after EntityName labels the row for this host Virtual IP, and other node rows Cluster Node.
        .PARAMETER EntityTypeFirst
        Places EntityType before EntityName.
        .OUTPUTS
        [PSCustomObject[]] rows with EntityName, EntityType when VipHost is set, ExpiryDate, DaysRemaining, IssuedTo, ExpiryStatus, ContainsNamesStatus, and OverallStatus.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAriaNodeCertificateReportRow -ExpiryRow $expiryRows -NameRow $nameRows -VipHost 'vip.example.com'
        .NOTES
        Name rows without an expiry row report their own presented-certificate expiry.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$ExpiryRow,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$NameRow,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$VipHost = '',
        [Parameter(Mandatory = $false)] [Switch]$EntityTypeFirst
    )

    $remainingNames = [System.Collections.Generic.List[PSObject]]::new()
    foreach ($entry in @($NameRow)) { if ($entry) { $remainingNames.Add($entry) } }
    $expiryByName = (@($ExpiryRow) | Group-Object -Property { ([String]$_.NodeName).Trim().TrimEnd('.') } -AsHashTable -AsString) ?? @{}
    $namesByName = ($remainingNames | Group-Object -Property { ([String]$_.NodeName).Trim().TrimEnd('.') } -AsHashTable -AsString) ?? @{}
    $namesByLabel = ($remainingNames | Group-Object -Property { ([String]$_.NodeName).Trim().Split('.')[0] } -AsHashTable -AsString) ?? @{}
    $reportRows = [System.Collections.Generic.List[PSCustomObject]]::new()
    foreach ($row in @($ExpiryRow)) {
        $nodeKey = ([String]$row.NodeName).Trim().TrimEnd('.')
        $candidates = @($namesByName[$nodeKey] | Where-Object { $_ })
        $ambiguous = $false
        if ($nodeKey -and $candidates.Count -eq 0 -and $nodeKey -notlike '*.*') {
            $candidates = @($namesByLabel[$nodeKey] | Where-Object { $_ })
            if ($candidates.Count -eq 1 -and $expiryByName.ContainsKey(([String]$candidates[0].NodeName).Trim().TrimEnd('.'))) {
                $candidates = @()
                $ambiguous = $true
            }
        }
        $match = $null
        if ($nodeKey -and $candidates.Count -gt 0) {
            if ($candidates.Count -eq 1 -and $expiryByName[$nodeKey].Count -eq 1) { $match = $candidates[0] }
            else { $ambiguous = $true }
        }
        $nodeName = $row.NodeName
        $issuedTo = $row.IssuedTo
        $namesStatus = 'Not applicable'
        if ($match) {
            [void]$remainingNames.Remove($match)
            $nodeName = $match.NodeName
            $issuedTo = $match.IssuedTo
            $namesStatus = $match.ContainsNamesStatus
        }
        $entity = Get-VcfUpgradePrecheckAriaCertificateEntityLabel -HostName $nodeName -VipHost $VipHost
        if ($ambiguous) { $namesStatus = 'Unverified' }
        $overall = 'Pass'
        if (@($row.ExpiryStatus, $namesStatus) -contains 'Fail') { $overall = 'Fail' }
        elseif ($ambiguous -or @($row.ExpiryStatus, $namesStatus) -contains 'Warning') { $overall = 'Warning' }
        $reportRow = [Ordered]@{ EntityName = $nodeName; EntityType = $entity; ExpiryDate = $row.ExpiryDate; DaysRemaining = $row.DaysRemaining; IssuedTo = $issuedTo; ExpiryStatus = $row.ExpiryStatus; ContainsNamesStatus = $namesStatus; OverallStatus = $overall }
        $reportRows.Add((Set-VcfUpgradePrecheckAriaCertificateReportRowLayout -Row $reportRow -VipHost $VipHost -EntityTypeFirst:$EntityTypeFirst))
    }
    foreach ($entry in $remainingNames) {
        $overall = 'Pass'
        if (@($entry.ExpiryResult, $entry.ContainsNamesStatus) -contains 'Fail') { $overall = 'Fail' }
        elseif (@($entry.ExpiryResult, $entry.ContainsNamesStatus) -contains 'Warning') { $overall = 'Warning' }
        $reportRow = [Ordered]@{ EntityName = $entry.NodeName; EntityType = Get-VcfUpgradePrecheckAriaCertificateEntityLabel -HostName $entry.NodeName -VipHost $VipHost; ExpiryDate = $entry.ExpiryDate; DaysRemaining = $entry.DaysRemaining; IssuedTo = $entry.IssuedTo; ExpiryStatus = $entry.ExpiryResult; ContainsNamesStatus = $entry.ContainsNamesStatus; OverallStatus = $overall }
        $reportRows.Add((Set-VcfUpgradePrecheckAriaCertificateReportRowLayout -Row $reportRow -VipHost $VipHost -EntityTypeFirst:$EntityTypeFirst))
    }
    return $reportRows.ToArray()
}
function Get-VcfUpgradePrecheckAriaEndpointCertificateOutcome {

    <#
        .SYNOPSIS
        Applies certificate name validation to an Aria endpoint's expiration result.
        .DESCRIPTION
        Reads the endpoint's CertificateFqdns, validates the certificates presented by those names, and merges the
        outcome into the expiration status and detail. Returns one row per presented certificate.
        .PARAMETER Component
        Aria component display name.
        .PARAMETER Detail
        Expiration detail text.
        .PARAMETER Endpoint
        Configured endpoint, or null when none matched.
        .PARAMETER PresentedBy
        Optional host whose presented certificate must cover every configured name.
        .PARAMETER ProbeHost
        Optional hosts whose presented certificates must each cover every configured name, one per node.
        .PARAMETER RequiredName
        Names the certificate must cover in addition to the endpoint's CertificateFqdns.
        .PARAMETER IncludeIpAddress
        Keep IP address names in the required set; otherwise only FQDNs are required.
        .PARAMETER Status
        Expiration status.
        .PARAMETER WarningThresholdDays
        Expiration warning window in days.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, Remediation (null when unchanged), and Rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaEndpointCertificateOutcome -Component 'Aria Operations' -Endpoint $endpoint -PresentedBy 'ops.example.com' -Status Pass -Detail 'ok'
        .NOTES
        Endpoints without CertificateFqdns keep the expiration result unchanged.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Aria Operations', 'Aria Automation', 'Aria Operations for Networks')] [String]$Component,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Detail,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Endpoint,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$PresentedBy = '',
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$ProbeHost = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [String[]]$RequiredName = @(),
        [Parameter(Mandatory = $true)] [String]$Status,
        [Parameter(Mandatory = $false)] [Switch]$IncludeIpAddress,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $names = @($RequiredName)
    if ($Endpoint -and $Endpoint.PSObject.Properties['CertificateFqdns']) { $names += @($Endpoint.CertificateFqdns) }
    if (-not $IncludeIpAddress) { $names = @($names | Where-Object { -not ([String]$_ -as [System.Net.IPAddress]) }) }
    $names = @($names | Select-Object -Unique)
    $nameResult = Get-VcfUpgradePrecheckAriaCertificateNameResult -Name $names -PresentedBy $PresentedBy -ProbeHost $ProbeHost -WarningThresholdDays $WarningThresholdDays
    return Merge-VcfUpgradePrecheckAriaCertificateNameResult -Component $Component -Status $Status -Detail $Detail -NameResult $nameResult
}
#endregion
