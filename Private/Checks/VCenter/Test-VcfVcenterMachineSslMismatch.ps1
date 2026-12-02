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
function ConvertFrom-VcfLookupServiceCertificate {
    <#
        .SYNOPSIS
        Parses real X.509 certificate data into identity fingerprints.
        .DESCRIPTION
        Accepts registered base64 DER or presented PEM chains. Invalid or incomplete certificate data remains unknown rather than a mismatch.
        .PARAMETER Data
        Base64 DER or OpenSSL output.
        .PARAMETER Pem
        Extract presented PEM blocks from OpenSSL output.
        .OUTPUTS
        [PSCustomObject] SHA256 identities, CA state and completeness.
        .EXAMPLE
        ConvertFrom-VcfLookupServiceCertificate -Data $opensslOutput -Pem
        .NOTES
        This inspects certificate identity, not expiry, hostname validation or general PKI trust.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Data,
        [Parameter()] [Switch]$Pem
    )

    $values = @($Data)
    $invalid = 0
    if ($Pem) {
        $blocks = [Regex]::Matches($Data,'(?s)-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----')
        $values = @($blocks | ForEach-Object { $_.Groups[1].Value })
        if ($blocks.Count -eq 0 -or $blocks.Count -ne [Regex]::Matches($Data,'-----BEGIN CERTIFICATE-----').Count -or $blocks.Count -ne [Regex]::Matches($Data,'-----END CERTIFICATE-----').Count) { $invalid++ }
    }
    $fingerprints = [System.Collections.Generic.List[String]]::new()
    $hasCa = $false
    foreach ($value in $values) {
        $certificate = $null
        try {
            $bytes = [Convert]::FromBase64String($value)
            if ([Security.Cryptography.X509Certificates.X509Certificate2]::GetCertContentType($bytes) -ne [Security.Cryptography.X509Certificates.X509ContentType]::Cert) { throw [FormatException]::new('Certificate data is not X.509 DER.') }
            $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($bytes)
            $fingerprints.Add($certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256))
            foreach ($extension in @($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.19' })) {
                $constraint = [Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($extension,$extension.Critical)
                if ($constraint.CertificateAuthority) { $hasCa = $true }
            }
        } catch { $invalid++ }
        finally { if ($null -ne $certificate) { $certificate.Dispose() } }
    }
    return [PSCustomObject]@{Fingerprints=@($fingerprints | Sort-Object -Unique);HasCa=$hasCa;Complete=($invalid -eq 0 -and $fingerprints.Count -gt 0)}
}
function New-VcfLookupServiceRegistration {
    <#
        .SYNOPSIS
        Projects one Lookup Service endpoint registration into safe identity evidence.
        .DESCRIPTION
        Keeps each service and endpoint ordinal distinct, validates all trust values and excludes URL credentials, query strings and fragments from reporting.
        .PARAMETER Index
        Endpoint ordinal within the service.
        .PARAMETER ServiceId
        Native service registration identity.
        .PARAMETER Trust
        Registered DER certificate values.
        .PARAMETER Url
        Native endpoint URL.
        .OUTPUTS
        [PSCustomObject] Relevant port443 registration, or no output for other ports.
        .EXAMPLE
        New-VcfLookupServiceRegistration -Index 1 -ServiceId 'service-1' -Trust @($certificate) -Url 'https://vc.example.com/sdk'
        .NOTES
        Trust alternatives within one registration are evaluated together; separate registrations are never collapsed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateRange(1,[Int]::MaxValue)] [Int]$Index,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ServiceId,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [AllowEmptyString()] [String[]]$Trust,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Url
    )

    $uri = $null
    $row = [PSCustomObject]@{ServiceId=$ServiceId;Index=$Index;Url='Unverifiable URL';Endpoint='';Fingerprints=@();HasCa=$false;NoTrust=($Trust.Count -eq 0);Error='';DifferingTrust='No'}
    if (-not [Uri]::TryCreate($Url,[UriKind]::Absolute,[Ref]$uri)) { $row.Error='Registered endpoint URL could not be parsed.';return $row }
    if ($uri.Port -ne 443) { return }
    $hostName = $uri.IdnHost.TrimEnd('.').ToLowerInvariant()
    if ($hostName.Contains(':') -and -not $hostName.StartsWith('[')) { $hostName="[$hostName]" }
    $row.Endpoint = "$hostName`:443"
    $row.Url = "$($uri.Scheme)://$($row.Endpoint)$($uri.AbsolutePath)"
    if ($uri.Scheme -cne 'https' -or $uri.UserInfo -or [Uri]::CheckHostName($uri.DnsSafeHost.Trim('[',']')) -eq [UriHostNameType]::Unknown) { $row.Error='Port443 endpoint scheme or host identity is unsupported.' }
    if ([String]::IsNullOrWhiteSpace($ServiceId)) { $row.Error='Native service registration identity is missing.' }
    $fingerprints = [System.Collections.Generic.List[String]]::new()
    foreach ($value in $Trust) {
        $parsed = ConvertFrom-VcfLookupServiceCertificate -Data $value
        if (-not $parsed.Complete) { $row.Error='Registered SSL trust certificate data is missing or malformed.' }
        foreach ($fingerprint in $parsed.Fingerprints) { $fingerprints.Add($fingerprint) }
        if ($parsed.HasCa) { $row.HasCa = $true }
    }
    $row.Fingerprints = @($fingerprints | Sort-Object -Unique)
    return $row
}
function Get-VcfLookupServiceTrustByUrl {
    <#
        .SYNOPSIS
        Reads every relevant endpoint registration from complete lstool output.
        .DESCRIPTION
        Preserves service identities, endpoint ordinals, repeated URLs, trust alternatives and malformed records. Unique network authorities are derived only from verifiable registrations.
        .PARAMETER Output
        PNID-verified lstool output and collection completion marker.
        .OUTPUTS
        [PSCustomObject] Registration records, unique endpoints and collection errors.
        .EXAMPLE
        Get-VcfLookupServiceTrustByUrl -Output $lstoolOutput
        .NOTES
        A later registration sharing an authority cannot replace the first or hide conflicting trust.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $records = [System.Collections.Generic.List[Object]]::new()
    $errors = [System.Collections.Generic.List[String]]::new()
    $pending = $null
    $serviceId = ''
    $index = 0
    $attributeIndent = -1
    $lines = @($Output -split '\r?\n')
    if ([Regex]::Matches($Output,'(?m)^===VCF_LOOKUP_PNID_OK===\r?$').Count -ne 1 -or [Regex]::Matches($Output,'(?m)^===VCF_LOOKUP_LIST_COMPLETE===\r?$').Count -ne 1 -or -not $Output.TrimEnd().EndsWith('===VCF_LOOKUP_LIST_COMPLETE===')) { $errors.Add('Lookup Service collection or appliance identity proof is incomplete.') }
    foreach ($line in @($lines)+@('Service ID: __END__')) {
        $indent = $line.Length - $line.TrimStart().Length
        if ($attributeIndent -ge 0 -and $indent -gt $attributeIndent) { continue }
        $attributeIndent = -1
        if ($line -match '^\s*(?:Endpoint )?Attributes:') { $attributeIndent=$indent;continue }
        if ($line -match '^\s*(?:Service ID:|Name:|URL:|===VCF_LOOKUP_LIST_COMPLETE===)') {
            if ($null -ne $pending) {
                $record = New-VcfLookupServiceRegistration -Index $pending.Index -ServiceId $pending.ServiceId -Trust $pending.Trust.ToArray() -Url $pending.Url
                if ($null -ne $record) { $records.Add($record) }
                $pending = $null
            }
            if ($line -match '^\s*Service ID:\s*(.*)$') { $serviceId=$Matches[1].Trim();$index=0 }
            elseif ($line -match '^\s*Name:') { $serviceId='';$index=0 }
            elseif ($line -match '^\s*URL:\s*(.*)$') {
                $index++
                $pending = [PSCustomObject]@{ServiceId=$serviceId;Index=$index;Url=$Matches[1].Trim();Trust=[System.Collections.Generic.List[String]]::new()}
            }
            continue
        }
        if ($line -match '^\s*SSL trust:\s*(.*)$') {
            if ($null -eq $pending) { $errors.Add('SSL trust data has no attributable endpoint.') }
            else { $pending.Trust.Add($Matches[1].Trim()) }
        } elseif ($null -ne $pending -and $pending.Trust.Count -gt 0 -and $line -match '^\s+([A-Za-z0-9+/=]+)\s*$') {
            $last = $pending.Trust.Count - 1
            $pending.Trust[$last] = "$($pending.Trust[$last])$($Matches[1])"
        } elseif ($line -match '^\s*URL\b') { $errors.Add('An endpoint URL record is malformed.') }
    }
    foreach ($group in @($records | Group-Object Endpoint)) {
        $sets = @($group.Group | Where-Object { -not $_.Error -and -not $_.NoTrust } | ForEach-Object { $_.Fingerprints -join ',' } | Sort-Object -Unique)
        if ($sets.Count -gt 1) { foreach ($record in $group.Group) { $record.DifferingTrust='Yes' } }
    }
    foreach ($group in @($records | Group-Object ServiceId,Index | Where-Object Count -GT 1)) {
        foreach ($record in $group.Group) { $record.Error='Service and endpoint registration identity is duplicated.' }
    }
    return [PSCustomObject]@{Records=$records.ToArray();Endpoints=@($records | Where-Object { -not $_.Error -and -not $_.NoTrust } | ForEach-Object Endpoint | Sort-Object -Unique);Errors=$errors.ToArray()}
}
function Get-VcfLookupServiceOpenSslOutputByUrl {
    <#
        .SYNOPSIS
        Parses complete, indexed OpenSSL probe evidence per unique authority.
        .DESCRIPTION
        Retains missing, duplicate, failed and incomplete probe evidence as Fail. Real PEM parsing is required before a mismatch can be established.
        .PARAMETER Output
        Batched appliance probe output.
        .OUTPUTS
        [PSCustomObject] Probe map and collection completeness.
        .EXAMPLE
        Get-VcfLookupServiceOpenSslOutputByUrl -Output $batchOutput
        .NOTES
        A CONNECTED banner alone does not establish readable certificate evidence.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Output
    )

    $probes = @{}
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $malformed = $false
    foreach ($block in @($Output -split '(?m)^===URL:' | Select-Object -Skip 1)) {
        $header = [Regex]::Match($block,'^([^\r\n=]+)===')
        if (-not $header.Success) { $malformed=$true;continue }
        $endpoint = $header.Groups[1].Value.ToLowerInvariant()
        $probe = [PSCustomObject]@{Complete=$false;Fingerprints=@()}
        $match = [Regex]::Match($block,'(?s)^[^\r\n=]+===\r?\n(?<body>.*?)\r?\n===EXIT:(?<exit>\d{1,3})===\r?\n===END===')
        if ($match.Success -and $match.Groups['exit'].Value -ceq '0') {
            $parsed = ConvertFrom-VcfLookupServiceCertificate -Data $match.Groups['body'].Value -Pem
            $probe.Complete=$parsed.Complete;$probe.Fingerprints=$parsed.Fingerprints
        }
        if (-not $seen.Add($endpoint)) { $probe.Complete=$false }
        $probes[$endpoint] = $probe
    }
    $complete = -not $malformed -and [Regex]::Matches($Output,'(?m)^===VCF_LOOKUP_PNID_OK===\r?$').Count -eq 1 -and [Regex]::Matches($Output,'(?m)^===VCF_LOOKUP_BATCH_COMPLETE===\r?$').Count -eq 1 -and $Output.TrimEnd().EndsWith('===VCF_LOOKUP_BATCH_COMPLETE===')
    return [PSCustomObject]@{Probes=$probes;Complete=$complete}
}
function Get-VcfLookupServiceOpenSslScript {
    <#
        .SYNOPSIS
        Builds one credential-free TLS inspection batch for unique authorities.
        .DESCRIPTION
        Carries endpoint names as base64-encoded data, records each exit status and bounds each OpenSSL connection to ten seconds.
        .PARAMETER Urls
        Validated host:443 authorities.
        .OUTPUTS
        [String] Read-only shell probe.
        .EXAMPLE
        Get-VcfLookupServiceOpenSslScript -Urls @('vc.example.com:443')
        .NOTES
        No HTTP authentication or certificate-changing operation is performed.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$Urls
    )

    $encodedUrls = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Urls -join "`n")`n"))
    return "printf '%s' '$encodedUrls' | base64 -d | while IFS= read -r u; do if [ -z `"`$u`" ]; then continue; fi; echo `"===URL:`$u===`"; sni=`"`${u%:*}`"; sni=`"`${sni#[}`"; sni=`"`${sni%]}`"; echo | timeout 10 openssl s_client -showcerts -connect `"`$u`" -servername `"`$sni`" 2>&1; status=`$?; echo `"===EXIT:`$status===`"; echo `"===END===`"; done; echo '===VCF_LOOKUP_BATCH_COMPLETE==='; exit 0"
}
function Get-VcfLookupServiceIdentityScript {
    <#
        .SYNOPSIS
        Verifies appliance PNID before any registration or probe collection.
        .DESCRIPTION
        Compares the guest's native PNID with the intended owning-manager vCenter target and emits explicit identity proof only after equality.
        .PARAMETER Fqdn
        Intended vCenter identity.
        .OUTPUTS
        [String] Read-only shell identity guard.
        .EXAMPLE
        Get-VcfLookupServiceIdentityScript -Fqdn 'vc.example.com'
        .NOTES
        A short VM display name alone cannot establish the appliance identity.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Fqdn.TrimEnd('.').ToLowerInvariant()))
    return "expected=`$(printf '%s' '$encoded' | base64 -d); actual=`$(/usr/lib/vmware-vmafd/bin/vmafd-cli get-pnid --server-name localhost) || exit 11; actual=`$(printf '%s' `"`$actual`" | tr '[:upper:]' '[:lower:]'); actual=`"`${actual%.}`"; if [ `"`$actual`" != `"`$expected`" ]; then exit 12; fi; echo '===VCF_LOOKUP_PNID_OK==='; "
}
function Get-VcfLookupServiceTrustRow {
    <#
        .SYNOPSIS
        Compares every registration with one shared presented-chain observation.
        .DESCRIPTION
        Registered trust alternatives may match any presented chain certificate. Separate registrations with differing pins retain independent rows; unreadable evidence cannot become a mismatch.
        .PARAMETER Inventory
        Parsed registrations and collection errors.
        .PARAMETER Live
        Parsed per-authority TLS probes.
        .OUTPUTS
        [Object[]] Scalar registration and coverage findings.
        .EXAMPLE
        Get-VcfLookupServiceTrustRow -Inventory $inventory -Live $live
        .NOTES
        An absent CA anchor is unverified when the server omits it from its chain; this check does not perform PKI path building.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [PSObject]$Live
    )

    foreach ($record in $Inventory.Records) {
        $status = 'Fail'
        $message = $record.Error
        $probe = $Live.Probes[$record.Endpoint]
        $presented = @()
        if ($null -ne $probe) { $presented = @($probe.Fingerprints) }
        if (-not $message) {
            if ($record.NoTrust) { $status='Skipped';$message='No SSL trust pin is configured in this optional native field; registered-certificate identity comparison is not applicable.' }
            elseif ($null -eq $probe -or -not $probe.Complete) { $message='Could not verify the TLS connection and complete presented certificate chain; this is not a trust mismatch.' }
            elseif (@($record.Fingerprints | Where-Object { $_ -cin $presented }).Count -gt 0) { $status='Pass';$message='SSL trust matches a presented certificate identity.' }
            elseif ($record.HasCa) { $message='Registered CA trust is absent from the presented chain; certificate identity evidence cannot establish a mismatch without path validation.' }
            else { $status='Warning';$message='SSL trust MISMATCH: registered certificate identity is absent from the readable presented chain. Review KB320837 and KB412746 before any repair.' }
        }
        [PSCustomObject]@{ServiceId=[String]$record.ServiceId;EndpointOrdinal=$record.Index;URL=[String]$record.Url;Endpoint=[String]$record.Endpoint;TrustConfigured=(-not $record.NoTrust);RegisteredTrustCount=@($record.Fingerprints).Count;RegisteredSha256=($record.Fingerprints -join '; ');PresentedSha256=($presented -join '; ');DifferingTrustRecords=$record.DifferingTrust;Status=$status;Message=$message}
    }
    $coverage = @($Inventory.Errors)
    if (-not $Live.Complete -and $Inventory.Endpoints.Count -gt 0) { $coverage += 'TLS batch collection or appliance identity proof is incomplete.' }
    if (@($Live.Probes.Keys | Where-Object { $_ -notin $Inventory.Endpoints }).Count) { $coverage += 'TLS batch returned an unattributed endpoint.' }
    if ($Inventory.Records.Count -eq 0) { $coverage += 'No readable port443 Lookup Service registrations were collected.' }
    foreach ($errorDetail in $coverage) {
        [PSCustomObject]@{ServiceId='';EndpointOrdinal=0;URL='';Endpoint='';TrustConfigured=$false;RegisteredTrustCount=0;RegisteredSha256='';PresentedSha256='';DifferingTrustRecords='';Status='Fail';Message=$errorDetail}
    }
}
function Get-VcfLookupServiceTrustOutcome {
    <#
        .SYNOPSIS
        Collects and compares one vCenter's Lookup Service trust registrations.
        .DESCRIPTION
        Uses the owning manager's management-vCenter hosting route and existing root credential flow, verifies guest PNID before both reads, and probes each unique valid authority once.
        .PARAMETER Context
        Current environment and credential scope.
        .PARAMETER VCenterFqdn
        Exact selected vCenter identity.
        .OUTPUTS
        [PSCustomObject] Per-vCenter trust verdict and scalar rows.
        .EXAMPLE
        Get-VcfLookupServiceTrustOutcome -Context $context -VCenterFqdn 'vc.example.com'
        .NOTES
        Reads only lstool list and anonymous OpenSSL certificate observations; no lsdoctor or service mutation is invoked.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn
    )

    $management = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
    Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $management
    $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username root
    $vmName = ($VCenterFqdn -split '\.')[0]
    $guard = Get-VcfLookupServiceIdentityScript -Fqdn $VCenterFqdn
    $listScript = 'JAVA_BIN=$(command -v java 2>/dev/null); if [ -n "$JAVA_BIN" ]; then export VMWARE_JAVA_HOME=$(dirname $(dirname $(readlink -f "$JAVA_BIN"))); else export VMWARE_JAVA_HOME=/usr/java/default; fi; export VMWARE_CFG_DIR=/etc/vmware; timeout 120 /usr/lib/vmware-lookupsvc/tools/lstool.py list --url https://localhost/lookupservice/sdk --no-check-cert; status=$?; if [ "$status" -ne 0 ]; then exit "$status"; fi; echo "===VCF_LOOKUP_LIST_COMPLETE==="'
    $result = Invoke-VcfApplianceCommand -Context $Context -VmName $vmName -Fqdn $VCenterFqdn -Server $management -Credential $credential -ScriptText "$guard$listScript"
    if ($result.Success -isnot [Bool] -or -not $result.Success -or $result.ExitCode -ne 0) {
        if ($result.ErrorCategory -eq 'ToolsNotRunning') { return [PSCustomObject]@{Status='Skipped';Detail='VMware Tools is not running on the target appliance.';SkipReasonTag='VMware Tools not running';Rows=@()} }
        return [PSCustomObject]@{Status='Fail';Detail='Lookup Service registration read failed; verify appliance identity, root credentials, guest operations and Lookup Service health.';Rows=@()}
    }
    $inventory = Get-VcfLookupServiceTrustByUrl -Output ([String]$result.ScriptOutput)
    $live = [PSCustomObject]@{Probes=@{};Complete=$false}
    if ($inventory.Endpoints.Count -gt 0) {
        $batchScript = Get-VcfLookupServiceOpenSslScript -Urls $inventory.Endpoints
        try {
            $batch = Invoke-VcfApplianceCommand -Context $Context -VmName $vmName -Fqdn $VCenterFqdn -Server $management -Credential $credential -ScriptText "$guard$batchScript"
            if ($batch.Success -is [Bool] -and $batch.Success -and $batch.ExitCode -eq 0) { $live=Get-VcfLookupServiceOpenSslOutputByUrl -Output ([String]$batch.ScriptOutput) }
        } catch { $live.Complete=$false }
    }
    $rows = @(Get-VcfLookupServiceTrustRow -Inventory $inventory -Live $live)
    $status = 'Skipped'
    if ('Fail' -in $rows.Status) { $status='Fail' } elseif ('Warning' -in $rows.Status) { $status='Warning' } elseif ('Pass' -in $rows.Status) { $status='Pass' }
    $outcome = [PSCustomObject]@{Status=$status;Detail="Compared $($inventory.Records.Count) registrations using $($inventory.Endpoints.Count) TLS observations; unpinned endpoints skip. Per-endpoint mismatches and errors remain visible. Expiry, hostname and PKI trust require separate validation.";Rows=$rows}
    if ($status -eq 'Skipped') { $outcome | Add-Member -NotePropertyName SkipReasonTag -NotePropertyValue 'No registered SSL trust pins' }
    return $outcome
}
function Test-VcfVcenterMachineSslMismatch {
    <#
        .SYNOPSIS
        Checks every relevant Lookup Service registration against presented TLS certificate identities.
        .DESCRIPTION
        Keeps conflicting registrations visible while reusing one connection per unique authority. Verified identity mismatches warn; invalid, incomplete and unreachable evidence errors. Complete collection and appliance PNID proof are required.
        .PARAMETER Context
        Current run context and selected-domain scope.
        .PARAMETER DisplayName
        Optional display name override.
        .OUTPUTS
        [PSObject[]] Per-vCenter results with scalar registration evidence.
        .EXAMPLE
        Test-VcfVcenterMachineSslMismatch -Context $context
        .NOTES
        Uses existing appliance-root/GuestOS gating and performs no trust repair or certificate replacement.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_machine_ssl_mismatch' -Area vCenter -DisplayName $DisplayName -Body {
        Param ($Context,$VCenterFqdn)
        Get-VcfLookupServiceTrustOutcome -Context $Context -VCenterFqdn $VCenterFqdn
    }
}
