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
#region Management HTTPS certificates
function Resolve-VcfUpgradePrecheckManagementCertificateEndpoint {
    <#
        .SYNOPSIS
        Resolves saved management HTTPS identities without replacing configured endpoints.
        .DESCRIPTION
        Requires one Operations and Fleet identity, with at most one Automation endpoint. The
        Fleet hostname must match the authenticated connection. Does not infer Operations from
        discovered product node names or turn short Automation names into qualified endpoints.
        .PARAMETER Endpoint
        Saved nonsecret Type/Fqdn records.
        .PARAMETER FleetFqdn
        Authenticated Fleet connection identity.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckManagementCertificateEndpoint -Endpoint $saved -FleetFqdn $connection.Fqdn
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Endpoint,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$FleetFqdn
    )

    $known = @('VCF Operations', 'VCF Fleet Manager', 'VCF Automation')
    $saved = @($Endpoint)
    if (@($saved | Where-Object Type -ceq 'VCF Fleet Manager').Count -eq 0) { $saved += [PSCustomObject]@{ Type = 'VCF Fleet Manager'; Fqdn = $FleetFqdn } }
    $roles = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $result = [Collections.Generic.List[Object]]::new()
    foreach ($item in $saved) {
        if ($null -eq $item -or $item.Type -cnotin $known -or -not $roles.Add($item.Type) -or
            $item.Fqdn -isnot [String] -or [String]::IsNullOrWhiteSpace($item.Fqdn) -or $item.Fqdn -cne $item.Fqdn.Trim()) {
            throw [IO.InvalidDataException]::new('Saved management endpoint roles or identities are missing, duplicated or invalid.')
        }
        $hostName = $item.Fqdn.TrimEnd('.')
        if (-not $hostName.Contains('.') -or [Uri]::CheckHostName($hostName) -ne [UriHostNameType]::Dns -or
            ($item.Type -ceq 'VCF Fleet Manager' -and $hostName -ine $FleetFqdn.TrimEnd('.'))) {
            throw [IO.InvalidDataException]::new('Saved management endpoints must be qualified DNS names and match the Fleet connection.')
        }
        $result.Add([PSCustomObject]@{ Type = $item.Type; Fqdn = $hostName })
    }
    if (-not $roles.Contains('VCF Operations') -or -not $roles.Contains('VCF Fleet Manager')) {
        throw [IO.InvalidDataException]::new('Saved Operations and Fleet endpoint identities are required.')
    }
    return @($result.ToArray() | Sort-Object Type, Fqdn)
}
function Get-VcfUpgradePrecheckManagementCertificateRow {
    <#
        .SYNOPSIS
        Assesses one active management HTTPS leaf and its verified Fleet renewal record.
        .DESCRIPTION
        Reuses common X509 validity assessment, exact Fleet identity matching and renewal
        presentation. Renewal metadata failures stay Unknown without suppressing expiry findings.
        .PARAMETER Endpoint
        Validated saved Type/Fqdn identity.
        .PARAMETER CertificateInventory
        Complete projected Fleet locker metadata; empty means unavailable.
        .PARAMETER ManagementComponent
        Normalized Fleet products for exact environment/product reference resolution.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER WarningThresholdDays
        Expiration warning window, 45 days by default.
        .EXAMPLE
        Get-VcfUpgradePrecheckManagementCertificateRow -Endpoint $endpoint -CertificateInventory $inventory -Now ([DateTime]::UtcNow)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$CertificateInventory,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$ManagementComponent = @(),
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $row = [PSCustomObject]@{ Component = $Endpoint.Type; Endpoint = $Endpoint.Fqdn; ExpiryDate = $null; DaysRemaining = $null; Finding = 'Certificate could not be read'; AutoRenewal = 'Unknown'; RenewalOutcome = 'Not reported'; Status = 'Fail' }
    $leaf = $null
    $health = $null
    $verifyEvidence = $false
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $Endpoint.Fqdn
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $Endpoint.Fqdn -Now $Now -WarningThresholdDays $WarningThresholdDays
        foreach ($field in @('ExpiryDate', 'DaysRemaining', 'Finding', 'Status')) { $row.$field = $health.$field }
        if ($row.Status -eq 'Error') { $row.Status = 'Fail' }
        $evidence = $null
        try {
            $renewal = Resolve-VcfUpgradePrecheckFleetCertificateRenewal -HostName $Endpoint.Fqdn -FingerprintSha256 $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) `
                -Inventory $CertificateInventory -ManagementComponent $ManagementComponent
            if ($renewal.BindingStatus -ne 'Matched') {
                Write-LogMessage -Type DEBUG -Message "Fleet renewal metadata for $($Endpoint.Fqdn) was not bound: $($renewal.BindingStatus)."
            }
            if ($renewal.BindingStatus -eq 'Matched') {
                $evidence = [PSCustomObject]@{ BindingStatus = 'Matched'; ExpiryUtc = $leaf.NotAfter.ToUniversalTime(); RenewalSetting = $renewal.RenewalStatus.ToUpperInvariant(); RenewalState = 'UNKNOWN'; OperationStatus = $renewal.OperationStatus.ToUpperInvariant() }
            }
        } catch { Write-LogMessage -Type DEBUG -Message 'Fleet renewal metadata could not be bound to this active endpoint.' }
        $null = Add-VcfUpgradePrecheckCertificateRenewalContext -Row $row -Evidence $evidence
        $row.PSObject.Properties.Remove('RenewalState')
    } catch {
        if ($row.Status -ne 'Fail') { $row.Status = 'Fail' }
        if ($row.Finding -eq 'Healthy') { $row.Finding = 'Certificate evidence is incomplete' }
        $verifyEvidence = $true
    } finally { if ($null -ne $leaf) { $leaf.Dispose() } }

    $actions = @(if ($health.Finding -like '*Not yet valid*') {
            'Verify the endpoint clock and certificate start date. Correct the clock or install a currently valid certificate before upgrading.'
        }
        if ($health.Finding -match 'Expired|Critical Expiry|Critical certificate dates') {
            'Resolve the critical certificate dates before upgrading. Verify that the endpoint serves a valid replacement and rerun.'
        } elseif ($health.ExpiryStatus -eq 'Warning') {
            'Compare the expiry date with the upgrade and rollback window. Renew before the upgrade if the certificate will not remain valid through that window.'
        }
        if ($health.Finding -like '*Host name mismatch*') {
            'Verify the intended endpoint hostname and the names on its served certificate. Correct the saved hostname or deploy a certificate that covers it, then rerun.'
        }
        if ($row.AutoRenewal -eq 'Enabled' -and $row.RenewalOutcome -eq 'Failed') {
            'Inspect the failed Fleet Manager renewal task. Correct the failure and verify that the endpoint serves the renewed certificate.'
        }
        if ($verifyEvidence -or $row.Finding -like '*incomplete*' -or ($row.Status -eq 'Fail' -and $null -eq $health)) {
            'Verify HTTPS reachability and inspect the certificate served by this endpoint. Restore readable certificate evidence and rerun before upgrading.'
        })
    $row | Add-Member -NotePropertyName 'Next step' -NotePropertyValue ($actions -join ' ')
    return $row
}
function Test-VcfManagementHttpsCertificate {
    <#
        .SYNOPSIS
        Checks configured VCF9 management HTTPS certificates and verified renewal metadata.
        .DESCRIPTION
        Runs once per environment using Fleet authentication for read-only locker metadata.
        Failed certificate rows identify the affected upgrade steps.
        Operations and Automation API credentials are unnecessary; only saved HTTPS endpoints
        are inspected. Does not assess Operations' registered trust-certificate inventory.
        .PARAMETER Connection
        Existing authenticated Fleet Manager connection.
        .PARAMETER Endpoint
        Saved nonsecret management Type/Fqdn identities.
        .PARAMETER WarningThresholdDays
        Expiration warning window, 45 days by default.
        .EXAMPLE
        Test-VcfManagementHttpsCertificate -Connection $connection -Endpoint $savedEndpoints
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [Object[]]$Endpoint = @(),
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $resultArgs = @{ CheckId = 'vcf_management_https_certificate'; Component = 'VCF Management Services'; TargetComponent = [String]$Connection.Fqdn; TargetType = 'VCF Management Services'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date) }
    try { $targets = @(Resolve-VcfUpgradePrecheckManagementCertificateEndpoint -Endpoint $Endpoint -FleetFqdn $Connection.Fqdn) }
    catch { return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Detail 'Could not verify saved Operations, Fleet Manager and optional Automation endpoint identities.' -Remediation 'Correct the saved endpoint identities in the environment configuration and rerun before upgrading.' -CompletedAt (Get-Date) }
    $certificates = @(); $products = @()
    try { $certificates = @(Get-VcfUpgradePrecheckFleetCertificateRenewalInventory -Connection $Connection) }
    catch { Write-LogMessage -Type DEBUG -Message 'Fleet certificate renewal inventory is unavailable.' }
    try { $products = @((Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection).Products | Where-Object { $null -ne $_ }) }
    catch { Write-LogMessage -Type DEBUG -Message 'Fleet product reference inventory is unavailable.' }
    $now = [DateTime]::UtcNow
    $rows = @($targets | ForEach-Object { Get-VcfUpgradePrecheckManagementCertificateRow -Endpoint $_ -CertificateInventory $certificates -ManagementComponent $products -Now $now -WarningThresholdDays $WarningThresholdDays })
    $status = if ('Fail' -in $rows.Status) { 'Fail' } elseif ('Warning' -in $rows.Status) { 'Warning' } else { 'Pass' }
    $detail = "Checked $($rows.Count) management HTTPS endpoints. Renewal requires exact leaf/component matches and never overrides expiry. Chain trust and node/transport endpoints require separate validation."
    $renewalSummary = Get-VcfUpgradePrecheckCertificateRenewalSummary -Row $rows
    if ($renewalSummary) { $detail = "$detail $renewalSummary" }
    $blockedSteps = @($rows | Where-Object Status -EQ 'Fail' | Select-Object -ExpandProperty Component -Unique | ForEach-Object { "$_ upgrade" })
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -BlockedUpgradeSteps $blockedSteps -CompletedAt (Get-Date) -Detail $detail
}
#endregion
