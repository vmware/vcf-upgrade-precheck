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
#region MachineCertificateHealth
function Get-VcfUpgradePrecheckMachineCertificateHealthRow {
    <#
        .SYNOPSIS
        Evaluates one machine certificate without changing its trust state.
        .DESCRIPTION
        Uses the ESX leaf certificate for validity and identity. Applies literal identity matching
        and the native upgrade expiry warning in VCF 9. Other environments retain the assessment
        policy. vCenter uses SDK validity dates when available and leaves identity unassessed.
        .PARAMETER CertificateInfo
        One Get-VIMachineCertificate result; null means missing evidence.
        .PARAMETER Cluster
        Cluster name for the report.
        .PARAMETER EntityName
        Expected inventory entity name, never a name taken from certificate subject data.
        .PARAMETER EntityType
        Expected SDK entity type.
        .PARAMETER Now
        Current UTC observation time.
        .PARAMETER VcfEsxUpgradeReadiness
        Applies VCF 9 ESX certificate identity and expiry rules.
        .PARAMETER WarningThresholdDays
        Expiration warning window, with a minimum of 31 days.
        .PARAMETER IncludeRenewalIdentity
        Returns an internal leaf fingerprint for the collector to extract before report publication.
        .EXAMPLE
        Get-VcfUpgradePrecheckMachineCertificateHealthRow -CertificateInfo $info -Cluster 'cluster-1' -EntityName 'esx.example.com' -EntityType EsxHost -Now ([DateTime]::UtcNow)
        .NOTES
        Does not establish chain trust, revocation status, or certificate algorithm compatibility.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$CertificateInfo,
        [Parameter(Mandatory = $true)] [String]$Cluster,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EntityName,
        [Parameter(Mandatory = $true)] [ValidateSet('VCenter', 'EsxHost')] [String]$EntityType,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45,
        [Parameter(Mandatory = $false)] [Switch]$IncludeRenewalIdentity,
        [Parameter()] [Switch]$VcfEsxUpgradeReadiness
    )

    $row = [PSCustomObject]@{
        Cluster = $Cluster; Entity = $EntityName; EntityType = $EntityType
        ExpiryDate = $null; DaysRemaining = $null
        Identity = 'Not assessed'; Finding = ''; Detail = ''; Status = 'Fail'
    }
    $ownedCertificate = $null
    $renewalFingerprint = ''
    try {
        if ($null -eq $CertificateInfo) { throw [IO.InvalidDataException]::new('The certificate query returned no records.') }
        if ([String]$CertificateInfo.EntityType -ne $EntityType) {
            throw [IO.InvalidDataException]::new('The certificate record has the wrong inventory entity type.')
        }
        if ($EntityType -eq 'EsxHost') {
            $returnedName = [String]$CertificateInfo.Entity.Name
            if ($returnedName.TrimEnd('.') -ne $EntityName.TrimEnd('.')) {
                throw [IO.InvalidDataException]::new('The certificate record belongs to a different inventory host.')
            }
            $leaf = $CertificateInfo.Certificate
            if ($leaf -isnot [System.Security.Cryptography.X509Certificates.X509Certificate2]) {
                if ([String]::IsNullOrWhiteSpace($CertificateInfo.CertificatePEM)) {
                    throw [IO.InvalidDataException]::new('The host certificate record contains no X.509 certificate or PEM data.')
                }
                try {
                    $ownedCertificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($CertificateInfo.CertificatePEM)
                } catch [System.Security.Cryptography.CryptographicException] {
                    throw [IO.InvalidDataException]::new('The host certificate record contains unreadable PEM data.', $_.Exception)
                }
                $leaf = $ownedCertificate
            }
            if ($IncludeRenewalIdentity) { $renewalFingerprint = $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) }
            $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $EntityName -Now $Now -VcfEsxUpgradeReadiness:$VcfEsxUpgradeReadiness -WarningThresholdDays $WarningThresholdDays
            foreach ($field in @('ExpiryDate', 'DaysRemaining', 'Identity', 'Finding', 'Detail', 'Status')) { $row.$field = $health.$field }
            if ($row.Finding -eq 'Incomplete certificate evidence') { $row.Status = 'Warning' }
        } else {
            $expiry = [DateTime]::MinValue
            $validFrom = [DateTime]::MinValue
            if ($CertificateInfo.NotValidAfter -is [DateTime]) {
                $expiry = $CertificateInfo.NotValidAfter
            } elseif (-not [DateTime]::TryParse([String]$CertificateInfo.NotValidAfter, [Globalization.CultureInfo]::InvariantCulture,
                    [Globalization.DateTimeStyles]::RoundtripKind, [Ref]$expiry)) {
                throw [IO.InvalidDataException]::new('The vCenter certificate expiration date is missing or malformed.')
            }
            $expiry = $expiry.ToUniversalTime()
            $startEvidence = $CertificateInfo.PSObject.Properties['NotValidBefore']?.Value
            if ($null -ne $startEvidence) {
                if ($startEvidence -is [DateTime]) {
                    $validFrom = $startEvidence
                } elseif (-not [DateTime]::TryParse([String]$startEvidence, [Globalization.CultureInfo]::InvariantCulture,
                        [Globalization.DateTimeStyles]::RoundtripKind, [Ref]$validFrom)) {
                    throw [IO.InvalidDataException]::new('The vCenter certificate start date is malformed.')
                }
                $validFrom = $validFrom.ToUniversalTime()
            }
            if ($expiry -le $validFrom) { throw [IO.InvalidDataException]::new('The certificate expiration date must be later than its start date.') }
            $nowUtc = $Now.ToUniversalTime()
            $row.ExpiryDate = $expiry
            $row.DaysRemaining = [Math]::Floor(($expiry - $nowUtc).TotalDays)
            $issues = [System.Collections.Generic.List[String]]::new()
            $row.Status = 'Pass'
            if ($validFrom -gt $nowUtc) { $issues.Add('Not yet valid'); $row.Status = 'Fail' }
            if ($expiry -lt $nowUtc) { $issues.Add('Expired'); $row.Status = 'Fail' }
            elseif ($row.DaysRemaining -le 30) { $issues.Add('Critical Expiry'); $row.Status = 'Fail' }
            elseif ($expiry -le $nowUtc.AddDays($WarningThresholdDays)) {
                $issues.Add("Expiring Within $WarningThresholdDays Day(s)")
                if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            }
            $row.Finding = $issues -join '; '
            if ($issues.Count -eq 0) { $row.Finding = 'Healthy' }
            $row.Detail = "$EntityName`: $($row.Finding). Identity: $($row.Identity). Chain trust not assessed."
            if ($validFrom -gt $nowUtc) {
                $row.Detail += " Valid from: $($validFrom.ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture))."
            }
        }
    } catch [IO.InvalidDataException] {
        $row.Status = 'Warning'; $row.Finding = 'Incomplete certificate evidence'
        $row.Detail = "Could not verify the certificate for $EntityName. $($_.Exception.Message)"
    } catch {
        $row.Status = 'Warning'; $row.Finding = 'Incomplete certificate evidence'
        $row.Detail = "Could not evaluate the certificate for $EntityName. Check the debug log for the error."
        Write-LogMessage -Type DEBUG -FileOnly -Message "Certificate evaluation failed for ${EntityName}: $($_.Exception.Message)"
    } finally {
        if ($null -ne $ownedCertificate) { $ownedCertificate.Dispose() }
    }
    if ($IncludeRenewalIdentity -and $EntityType -eq 'EsxHost') {
        $row | Add-Member -NotePropertyName _RenewalFingerprintSha256 -NotePropertyValue $renewalFingerprint
    }
    return $row
}
function Get-VcfUpgradePrecheckVCenterHostCertificateRow {

    <#
        .SYNOPSIS
        Builds the certificate health row for one ESX host.
        .DESCRIPTION
        Resolves the host's cluster and, when the host is responding, reads its machine certificate. A
        disconnected or not-responding host yields a Fail row without a certificate request. Runs in a
        per-host worker session opened by Invoke-VcfUpgradePrecheckPerHostParallel.
        .PARAMETER Context
        Optional run context sharing confirmed host unavailability.
        .PARAMETER VMHost
        Host inventory object.
        .PARAMETER Server
        Connected owning vCenter FQDN.
        .PARAMETER Now
        Current UTC observation time shared by all findings.
        .PARAMETER WarningThresholdDays
        Expiration warning window.
        .PARAMETER IncludeRenewalIdentity
        Keeps the internal leaf fingerprint property on the row for the caller to collect and remove.
        .OUTPUTS
        [PSObject] certificate health row.
        .EXAMPLE
        Get-VcfUpgradePrecheckVCenterHostCertificateRow -VMHost $vmHost -Server 'vc.example.com' -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45,
        [Parameter(Mandatory = $false)] [Bool]$IncludeRenewalIdentity = $false
    )

    $clusterName = 'N/A'
    try {
        $cluster = Get-VcfUpgradePrecheckClusterForVMHost -VMHost $VMHost -Server $Server
        if ($cluster.Name) { $clusterName = [String]$cluster.Name }
    } catch { Write-LogMessage -Type DEBUG -Message "Cluster name unavailable for $($VMHost.Name)." }
    $certificate = $null
    $isResponding = Test-VcfUpgradePrecheckVMHostIsResponding -Context $Context -VMHost $VMHost
    if ($isResponding) {
        try {
            $certificates = @(Get-VcfUpgradePrecheckMachineCertificate -Server $Server -VMHost @($VMHost))
            if ($certificates.Count -eq 1) { $certificate = $certificates[0] }
        } catch { Write-LogMessage -Type DEBUG -Message "Certificate retrieval failed for host $($VMHost.Name) on $Server." }
    }
    $row = Get-VcfUpgradePrecheckMachineCertificateHealthRow -Now $Now -WarningThresholdDays $WarningThresholdDays -CertificateInfo $certificate `
        -Cluster $clusterName -EntityName $VMHost.Name -EntityType EsxHost -IncludeRenewalIdentity:$IncludeRenewalIdentity -VcfEsxUpgradeReadiness:($Context.Mode -eq 'VCF9')
    if (-not $isResponding) {
        $row.Status = 'Skipped'
        $row.Finding = 'Host not connected'
        $row.Detail = Get-VcfUpgradePrecheckHostNotAssessedDetail -Context $Context -VMHost $VMHost
    }
    return $row
}
function Get-VcfUpgradePrecheckVCenterMachineCertificateRow {
    <#
        .SYNOPSIS
        Collects independent vCenter and ESX certificate findings from one connected vCenter.
        .DESCRIPTION
        Retrieves each responding host separately so a collection failure does not discard other
        evidence. Disconnected hosts remain visible as Skipped. No direct ESX credentials are used.
        .PARAMETER Context
        Environment and vCenter credentials used by host workers to open their own sessions.
        .PARAMETER Now
        Current UTC observation time shared by all findings.
        .PARAMETER Server
        Connected owning vCenter FQDN.
        .PARAMETER WarningThresholdDays
        Expiration warning window.
        .PARAMETER RenewalIdentity
        Optional call-local map populated with verified host leaf identities; report rows exclude it.
        .PARAMETER MaxConcurrentHosts
        Maximum number of ESX hosts whose certificates are read at the same time.
        .EXAMPLE
        Get-VcfUpgradePrecheckVCenterMachineCertificateRow -Context $context -Now ([DateTime]::UtcNow) -Server 'vc.example.com'
        .NOTES
        Read-only Get-VIMachineCertificate retrieval through the existing mockable wrapper.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45,
        [Parameter(Mandatory = $false)] [AllowNull()] [Hashtable]$RenewalIdentity = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $arguments = @{ Now = $Now; WarningThresholdDays = $WarningThresholdDays }
    $certificate = $null
    $retrievalDetail = ''
    try {
        $certificates = @(Get-VcfUpgradePrecheckMachineCertificate -Server $Server -VCenterOnly)
        if ($certificates.Count -eq 1) { $certificate = $certificates[0] }
        elseif ($certificates.Count -gt 1) { $retrievalDetail = "The machine SSL certificate query for $Server returned $($certificates.Count) records instead of one." }
    } catch {
        $retrievalDetail = "The machine SSL certificate query for $Server failed. Check the debug log for the error."
        Write-LogMessage -Type DEBUG -FileOnly -Message "Certificate retrieval failed for vCenter ${Server}: $($_.Exception.Message)"
    }
    $vCenterRow = Get-VcfUpgradePrecheckMachineCertificateHealthRow @arguments -CertificateInfo $certificate -Cluster 'N/A' -EntityName $Server -EntityType VCenter
    if ($retrievalDetail) { $vCenterRow.Detail = $retrievalDetail }
    $rows.Add($vCenterRow)
    try {
        $vmHosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $Server)
    } catch {
        $row = Get-VcfUpgradePrecheckMachineCertificateHealthRow @arguments -CertificateInfo $null -Cluster 'N/A' -EntityName $Server -EntityType EsxHost
        $row.Detail = 'Could not enumerate ESX host inventory; host certificate coverage is incomplete.'
        $rows.Add($row)
        return $rows.ToArray()
    }
    $hostRows = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $Server -WorkItem $vmHosts `
        -CommandName 'Get-VcfUpgradePrecheckVCenterHostCertificateRow' -WorkItemParameterName VMHost -MaxConcurrentHosts $MaxConcurrentHosts `
        -CommandParameters @{ Context = $Context; Server = $Server; Now = $Now; WarningThresholdDays = $WarningThresholdDays; IncludeRenewalIdentity = ($null -ne $RenewalIdentity) })
    foreach ($row in $hostRows) {
        $identityField = $row.PSObject.Properties['_RenewalFingerprintSha256']
        if ($null -ne $identityField) {
            if ($identityField.Value -ne '' -and $row.ExpiryDate -is [DateTime]) {
                if ($RenewalIdentity.ContainsKey($row.Entity)) { $RenewalIdentity[$row.Entity] = $null }
                else { $RenewalIdentity[$row.Entity] = [PSCustomObject]@{ FingerprintSha256 = $identityField.Value; ExpiryUtc = $row.ExpiryDate.ToUniversalTime() } }
            }
            $row.PSObject.Properties.Remove('_RenewalFingerprintSha256')
        }
        $rows.Add($row)
    }
    return @($rows.ToArray() | Sort-Object -Property Cluster, Entity)
}
function Test-VcfVcenterVerifyCertificateExpirationdate {
    <#
        .SYNOPSIS
        Checks vCenter certificate expiration and managed ESX certificate health.
        .DESCRIPTION
        Reports one result per selected vCenter domain. Checks ESX validity over time and host
        identity. VCF 9 fails a host identity mismatch and warns at fewer than 30 whole days.
        Other modes warn on identity mismatch and fail at 30 whole days or fewer. Unavailable or
        invalid evidence warns. Confirmed certificate failures identify their affected upgrade steps.
        .PARAMETER Context
        Environment, vCenter credentials, and selected domains.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER Operations
        Optional Operations9 identity for exact active vCenter certificate renewal metadata.
        .PARAMETER WarningThresholdDays
        Warning window, default 45 days. The 31-day floor precedes the product critical expiry period.
        .EXAMPLE
        Test-VcfVcenterVerifyCertificateExpirationdate -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        Uses installed VCF PowerCLI certificate retrieval. Does not assess chain trust or revocation.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $checkId = 'vcenter_verify_certificate_expirationdate'
    $startedAt = Get-Date
    $now = $startedAt.ToUniversalTime()
    try {
        $vcenters = @(Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context)
        if ($vcenters.Count -eq 0) { throw [System.InvalidOperationException]::new('No vCenters match the selected scope.') }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error -Exception 'Could not resolve vCenters in the selected scope.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $outcomes = foreach ($server in $vcenters) {
        $iterationStartedAt = Get-Date
        $rows = @()
        $collectionIncomplete = $false
        try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            $renewalIdentities = $null
            if ($Context.Mode -eq 'VCF9') { $renewalIdentities = @{} }
            $rows = @(Get-VcfUpgradePrecheckVCenterMachineCertificateRow -Context $Context -Now $now -Server $server -WarningThresholdDays $WarningThresholdDays -RenewalIdentity $renewalIdentities)
            if ($Context.Mode -eq 'VCF9') {
                $renewal = $null
                $hostSnapshot = $null
                $domainName = Get-VcfUpgradePrecheckVCenterDomainName -Context $Context -Fqdn $server
                $domain = $Context.DomainsByName[$domainName]
                $references = @($domain.VCenters | Where-Object { $_.Fqdn -eq $server })
                if ($references.Count -eq 1 -and -not [String]::IsNullOrWhiteSpace([String]$domain.Id)) {
                    $renewal = Get-VcfUpgradePrecheckInfrastructureCertificateRenewalEvidence -Context $Context -DomainId $domain.Id `
                        -ApplianceType VCENTER -TargetFqdn $server -Operations $Operations
                    if ($renewalIdentities.Count -gt 0) {
                        $hostSnapshot = Get-VcfUpgradePrecheckInfrastructureCertificateRenewalSnapshot -Context $Context -DomainId $domain.Id -ApplianceType ESXI -Operations $Operations
                    }
                }
                $duplicateHostHashes = @($renewalIdentities.Values | Where-Object { $null -ne $_ } |
                    Group-Object FingerprintSha256 | Where-Object Count -gt 1 | Select-Object -ExpandProperty Name)
                foreach ($row in $rows) {
                    $rowEvidence = $null
                    if ($row.EntityType -eq 'VCenter' -and $row.Entity -eq $server) { $rowEvidence = $renewal }
                    elseif ($row.EntityType -eq 'EsxHost' -and $null -ne $hostSnapshot -and $hostSnapshot.Complete -and
                        $null -ne $renewalIdentities[$row.Entity]) {
                        $expected = $renewalIdentities[$row.Entity]
                        $fingerprintMatches = @($hostSnapshot.Records | Where-Object { $_.FingerprintSha256 -ceq $expected.FingerprintSha256 })
                        if ($fingerprintMatches.Count -eq 1 -and $expected.FingerprintSha256 -notin $duplicateHostHashes) {
                            $rowEvidence = [PSCustomObject]@{ BindingStatus = 'Matched'; ExpiryUtc = $expected.ExpiryUtc; RenewalSetting = $fingerprintMatches[0].RenewalSetting; RenewalState = $fingerprintMatches[0].RenewalState; OperationStatus = $fingerprintMatches[0].OperationStatus }
                        }
                    }
                    $null = Add-VcfUpgradePrecheckCertificateRenewalContext -Row $row -Evidence $rowEvidence
                }
            }
            $verifiedCount = @($rows | Where-Object Finding -notin @('Incomplete certificate evidence', 'Host not connected')).Count
            $detail = "Evaluated $verifiedCount of $($rows.Count) certificate records."
            if ($Context.Mode -eq 'VCF9') {
                $detail = "$detail Renewal metadata requires exact active-leaf identity and expiration agreement; enabled renewal never suppresses expiration findings. Unmatched or unavailable renewal evidence remains Unknown."
                $renewalSummary = Get-VcfUpgradePrecheckCertificateRenewalSummary -Row $rows
                if ($renewalSummary) { $detail = "$detail $renewalSummary" }
            }
        } catch {
            $collectionIncomplete = $true
            $detail = 'Could not connect or collect certificate evidence from this vCenter.'
        }
        $states = @($rows | ForEach-Object Status)
        $status = if ('Fail' -in $states) { 'Fail' } elseif ($collectionIncomplete -or $rows.Count -eq 0 -or 'Warning' -in $states) { 'Warning' } else { 'Pass' }
        $failedEntityTypes = @($rows | Where-Object Status -EQ 'Fail' | Select-Object -ExpandProperty EntityType)
        $blockedSteps = @(
            if ('VCenter' -in $failedEntityTypes) { 'vCenter upgrade' }
            if ('EsxHost' -in $failedEntityTypes) { 'ESX upgrade' }
        )
        [PSCustomObject]@{
            VCenterFqdn = $server; Status = $status; Detail = $detail; Rows = $rows
            BlockedUpgradeSteps = $blockedSteps; StartedAt = $iterationStartedAt; CompletedAt = Get-Date
        }
    }
    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome @($outcomes) -CheckId $checkId -Area vCenter `
        -StartedAt $startedAt -DisplayName $DisplayName
}
#endregion
