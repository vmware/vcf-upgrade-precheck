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
#region AriaOpsForNetworks
function ConvertFrom-VcfAriaOpsForNetworksCertificateDate {

    <#
        .SYNOPSIS
        Converts an Aria Operations for Networks certificate epoch date to UTC.
        .DESCRIPTION
        Accepts Unix seconds or milliseconds and returns null for missing, invalid, or out-of-range values.
        .PARAMETER Value
        The API valid_to value.
        .OUTPUTS
        [DateTime] UTC or null.
        .EXAMPLE
        ConvertFrom-VcfAriaOpsForNetworksCertificateDate -Value 1767225600000
        .NOTES
        The API schema does not state the epoch unit, so seconds and milliseconds are accepted.
    #>

    [CmdletBinding()]
    [OutputType([DateTime])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Value
    )

    $epoch = [Int64]0
    if (-not [Int64]::TryParse("$Value".Trim(), [Ref]$epoch) -or $epoch -le 0) {
        return $null
    }
    try {
        if ($epoch -lt 100000000000) {
            return [DateTimeOffset]::FromUnixTimeSeconds($epoch).UtcDateTime
        }
        return [DateTimeOffset]::FromUnixTimeMilliseconds($epoch).UtcDateTime
    } catch [System.ArgumentOutOfRangeException] {
        return $null
    }
}
function Get-VcfAriaOpsForNetworksCertificateResult {

    <#
        .SYNOPSIS
        Evaluates certificates presented by platform nodes.
        .DESCRIPTION
        Creates one row for each platform node HTTPS certificate. Proxy nodes are excluded.
        .PARAMETER Response
        Platform node certificate records gathered from HTTPS endpoints.
        .PARAMETER Now
        The current UTC time.
        .PARAMETER WarningThresholdDays
        Days before expiration that trigger a warning.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Rows.
        .EXAMPLE
        Get-VcfAriaOpsForNetworksCertificateResult -Response $response -Now ([DateTime]::UtcNow) -WarningThresholdDays 45
        .NOTES
        Each platform node has a separate result row.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Response,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $rows = [System.Collections.Generic.List[PSCustomObject]]::new()
    $flagged = [System.Collections.Generic.List[String]]::new()
    $nowUtc = $Now.ToUniversalTime()
    foreach ($certificate in @($Response.certificates)) {
        if (-not $certificate) { continue }
        $platformNodes = @($certificate.node_info) | Where-Object { $_ -and $_.node_type -eq 'PLATFORM_VM' }
        if ($platformNodes.Count -eq 0) { continue }
        $expiryDate = ConvertFrom-VcfAriaOpsForNetworksCertificateDate -Value $certificate.valid_to
        foreach ($node in $platformNodes) {
            $nodeName = if ($node.name) { "$($node.name)" } elseif ($node.ip_address) { "$($node.ip_address)" } else { "$($node.id)" }
            $certificateName = if ($certificate.name) { "$($certificate.name)" } else { "$($certificate.id)" }
            $status = 'Pass'
            $daysRemaining = $null
            $expiryLabel = "$($certificate.valid_to)"
            if ($null -eq $expiryDate) {
                $status = 'Fail'
                $flagged.Add("${nodeName}/${certificateName}: invalid expiration date `"$expiryLabel`"")
            } else {
                $expiryLabel = $expiryDate.ToString('yyyy-MM-dd')
                $daysRemaining = [Math]::Floor(($expiryDate - $nowUtc).TotalDays)
                if ($daysRemaining -le 30) {
                    $status = 'Fail'
                    $flagged.Add("${nodeName}/${certificateName}: critical expiry (30 whole days or fewer), expires on $expiryLabel")
                } elseif ($expiryDate -le $nowUtc.AddDays($WarningThresholdDays)) {
                    $status = 'Warning'
                    $flagged.Add("${nodeName}/${certificateName}: expires on $expiryLabel ($daysRemaining day(s) remaining)")
                }
            }
            $rows.Add([PSCustomObject]@{ Node = $nodeName; Certificate = $certificateName; Purpose = $certificate.purpose; ExpiryDate = $expiryLabel; DaysRemaining = $daysRemaining; Status = $status })
        }
    }
    if ($rows.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No platform node HTTPS certificates could be evaluated.'; Rows = @() }
    }
    $overallStatus = 'Pass'
    if (@($rows | Where-Object { $_.Status -eq 'Warning' }).Count -gt 0) { $overallStatus = 'Warning' }
    if (@($rows | Where-Object { $_.Status -eq 'Fail' }).Count -gt 0) { $overallStatus = 'Fail' }
    $detail = if ($overallStatus -eq 'Pass') { "All $($rows.Count) platform node certificate(s) expire more than $WarningThresholdDays day(s) from now." } else { $flagged.ToArray() -join '; ' }
    return [PSCustomObject]@{ Status = $overallStatus; Detail = $detail; Rows = $rows.ToArray() }
}
function Get-VcfAriaOpsForNetworksPresentedCertificate {

    <#
        .SYNOPSIS
        Reads the HTTPS certificate presented by an Aria Operations for Networks node.
        .DESCRIPTION
        Connects directly to a platform node and reads its leaf certificate even when it is expired or self-signed.
        .PARAMETER HostName
        The platform node IP address or hostname.
        .OUTPUTS
        [System.Security.Cryptography.X509Certificates.X509Certificate2] The presented leaf certificate.
        .EXAMPLE
        Get-VcfAriaOpsForNetworksPresentedCertificate -HostName '192.0.2.10'
        .NOTES
        Certificate validation is deliberately deferred to the caller's expiration check.
    #>

    [CmdletBinding()]
    [OutputType([System.Security.Cryptography.X509Certificates.X509Certificate2])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName
    )

    return Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $HostName

}
function Get-VcfAriaOpsForNetworksPresentedCertificateResult {

    <#
        .SYNOPSIS
        Evaluates HTTPS certificates presented by Aria Operations for Networks platform nodes.
        .DESCRIPTION
        Discovers platform nodes through the infrastructure API and inspects each node's presented HTTPS certificate.
        .PARAMETER InventoryResponse
        Previously read expanded-node API response.
        .PARAMETER Now
        The current UTC time.
        .PARAMETER Session
        The connected Aria Operations for Networks session.
        .PARAMETER WarningThresholdDays
        Days before expiration that trigger a warning.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Rows.
        .EXAMPLE
        Get-VcfAriaOpsForNetworksPresentedCertificateResult -Session $session -Now ([DateTime]::UtcNow) -WarningThresholdDays 45
        .NOTES
        The Aria Operations for Networks 6.x API does not expose installed certificate inventory.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$InventoryResponse,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [PSObject]$Session,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    if (-not $PSBoundParameters.ContainsKey('InventoryResponse')) {
        $InventoryResponse = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/infra/expanded-nodes'
    }
    $certificates = [System.Collections.Generic.List[PSCustomObject]]::new()
    $failedNodes = [System.Collections.Generic.List[String]]::new()
    foreach ($node in @($InventoryResponse.results)) {
        if (-not $node -or $node.node_type -ne 'PLATFORM_VM') { continue }
        $hostName = if ($node.ip_address) { "$($node.ip_address)" } else { "$($node.ipv6_address)" }
        $nodeName = if ($node.name) { "$($node.name)" } else { $hostName }
        if ([String]::IsNullOrWhiteSpace($hostName)) {
            $failedNodes.Add("${nodeName}: no IP address returned")
            continue
        }
        try {
            $certificate = Get-VcfAriaOpsForNetworksPresentedCertificate -HostName $hostName
            $certificates.Add([PSCustomObject]@{
                name = $certificate.Subject
                purpose = 'HTTPS'
                valid_to = ([DateTimeOffset]$certificate.NotAfter.ToUniversalTime()).ToUnixTimeMilliseconds()
                node_info = @([PSCustomObject]@{ node_type = 'PLATFORM_VM'; name = $nodeName })
            })
        } catch {
            $failedNodes.Add("${nodeName}: $($_.Exception.Message)")
        }
    }
    $evaluation = Get-VcfAriaOpsForNetworksCertificateResult -Response ([PSCustomObject]@{ certificates = $certificates.ToArray() }) -Now $Now -WarningThresholdDays $WarningThresholdDays
    if ($failedNodes.Count -gt 0) {
        $evaluation.Status = 'Fail'
        $readError = "Could not read platform HTTPS certificates from $($failedNodes -join ', ')."
        $evaluation | Add-Member -NotePropertyName ReadError -NotePropertyValue $readError
        $evaluation.Detail = "$readError $($evaluation.Detail)"
    }
    return $evaluation
}
function Get-VcfAriaOpsForNetworksGuestCertificateResult {

    <#
        .SYNOPSIS
        Checks installed platform appliance certificates through vCenter guest operations.
        .DESCRIPTION
        Reads the nginx certificate on each configured platform appliance VM with the support account.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.
        .PARAMETER Endpoint
        Configured Aria Operations for Networks endpoint.
        .PARAMETER Now
        Current UTC time.
        .PARAMETER WarningThresholdDays
        Days before expiration that trigger a warning.
        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Endpoint,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $vmNames = @($Endpoint.VmNamesPlatformAppliances | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) })
    if ($vmNames.Count -eq 0) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'No platform appliance VM names are configured for the GuestOS certificate check. Add the Platform VM names in the environment editor.'; Rows = @() }
    }
    if ([String]::IsNullOrWhiteSpace([String]$Endpoint.VCenterFqdn)) {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = 'A vCenter FQDN is required for the platform appliance GuestOS certificate check.'; Rows = @() }
    }
    try {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Endpoint.VCenterFqdn
    } catch {
        return [PSCustomObject]@{ Status = 'Fail'; Detail = "Cannot prepare platform appliance GuestOS certificate check: $($_.Exception.Message)"; Rows = @() }
    }
    $certificates = [System.Collections.Generic.List[PSCustomObject]]::new()
    $failedNodes = [System.Collections.Generic.List[String]]::new()
    $credentials = @{}
    $unmapped = [Collections.Generic.List[String]]::new()
    foreach ($vmName in $vmNames) {
        try {
            $scopedCredential = Get-VcfUpgradePrecheckAriaVmGuestCredential -Context $Context -Fqdn $Endpoint.VCenterFqdn -Username support -VmName $vmName
            if ($scopedCredential) { $credentials[$vmName] = $scopedCredential } else { $unmapped.Add($vmName) }
        } catch {
            $failedNodes.Add($_.Exception.Message)
        }
    }
    if ($unmapped.Count -gt 0) {
        try {
            $sharedCredential = Get-VcfUpgradePrecheckAriaVCenterRootCredential -Context $Context -Fqdn $Endpoint.VCenterFqdn -VmName $unmapped.ToArray() -Username support
            foreach ($vmName in $unmapped) { $credentials[$vmName] = $sharedCredential }
        } catch {
            $failedNodes.Add("$($unmapped -join ', '): $($_.Exception.Message)")
        }
    }
    $command = 'sudo openssl x509 -noout -enddate -subject -in /etc/nginx/ssl/vnera.com.crt'
    foreach ($vmName in $vmNames) {
        if (-not $credentials.ContainsKey($vmName)) { continue }
        $result = Invoke-VcfApplianceCommand -VmName $vmName -Server $Endpoint.VCenterFqdn -Credential $credentials[$vmName] -ScriptText $command
        if (-not $result.Success) {
            $failedNodes.Add("${vmName}: $($result.ErrorMessage)")
            continue
        }
        $dateMatch = [Regex]::Match([String]$result.ScriptOutput, '(?m)^notAfter=([^\r\n]+)')
        $date = [DateTime]::MinValue
        $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
        $dateText = $dateMatch.Groups[1].Value.Trim() -replace '\s+', ' '
        if (-not $dateMatch.Success -or -not [DateTime]::TryParseExact($dateText, "MMM d HH:mm:ss yyyy 'GMT'", [System.Globalization.CultureInfo]::InvariantCulture, $styles, [Ref]$date)) {
            $failedNodes.Add("${vmName}: invalid certificate expiration date `"$dateText`"")
            continue
        }
        $subjectMatch = [Regex]::Match([String]$result.ScriptOutput, '(?m)^subject=(.*)$')
        $certificateName = if ($subjectMatch.Success) { $subjectMatch.Groups[1].Value.Trim() } else { 'nginx HTTPS' }
        $certificates.Add([PSCustomObject]@{
            name = $certificateName
            purpose = 'Installed nginx HTTPS'
            valid_to = ([DateTimeOffset]$date).ToUnixTimeMilliseconds()
            node_info = @([PSCustomObject]@{ node_type = 'PLATFORM_VM'; name = $vmName })
        })
    }
    $evaluation = Get-VcfAriaOpsForNetworksCertificateResult -Response ([PSCustomObject]@{ certificates = $certificates.ToArray() }) -Now $Now -WarningThresholdDays $WarningThresholdDays
    if ($failedNodes.Count -gt 0) {
        $evaluation.Status = 'Fail'
        $readError = "Could not read installed platform certificates from $($failedNodes -join ', ')."
        $evaluation | Add-Member -NotePropertyName ReadError -NotePropertyValue $readError
        $evaluation.Detail = "$readError $($evaluation.Detail)"
    } else {
        $evaluation.Detail = "Installed nginx certificate: $($evaluation.Detail)"
    }
    return $evaluation
}
function Get-VcfAriaOpsForNetworksPlatformCertificateAssessment {

    <#
        .SYNOPSIS
        Evaluates expiration and configured endpoint identities for one Networks platform.
        .DESCRIPTION
        Reads the installed platform certificates through guest operations when configured.
        Otherwise reads the HTTPS certificates presented by platform nodes discovered via the API.
        .OUTPUTS
        [PSCustomObject] The platform certificate result.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [AllowNull()] [PSObject]$Endpoint,
        [Parameter()] [AllowNull()] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter(Mandatory = $true)] [PSObject]$Target,
        [Parameter(Mandatory = $true)] [Int]$WarningThresholdDays
    )

    $checkId = 'aria_ops_for_networks_certificate_expiration'
    $component = 'Aria Operations for Networks'
    $useGuestOs = $Endpoint -and -not [String]::IsNullOrWhiteSpace([String]$Endpoint.VCenterFqdn)
    if ($Target.ConnectError -and -not $useGuestOs) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $Target.Fqdn `
            -Exception $Target.ConnectError -StartedAt $StartedAt -CompletedAt (Get-Date) `
            -Remediation "Verify network access and the configured Networks credentials for $($Target.Fqdn), then rerun the certificate check." `
            -DisplayName $DisplayName -Component $component
    }
    try {
        if ($useGuestOs) {
            $evaluation = Get-VcfAriaOpsForNetworksGuestCertificateResult -Context $Context -Endpoint $Endpoint -Now $Now -WarningThresholdDays $WarningThresholdDays
        } else {
            $inventoryArgs = @{}
            if ($Inventory) {
                if ($Inventory.ReadError) { throw [System.InvalidOperationException]::new($Inventory.ReadError) }
                $inventoryArgs.InventoryResponse = $Inventory.Response
            }
            $evaluation = Get-VcfAriaOpsForNetworksPresentedCertificateResult -Session $Target.Session -Now $Now -WarningThresholdDays $WarningThresholdDays @inventoryArgs
        }
    } catch {
        $collectionAction = "Verify access to Networks node inventory on $($Target.Fqdn) and to HTTPS on the reported nodes. Rerun the certificate check."
        if ($useGuestOs) {
            $collectionAction = "Verify that the scan account can read the installed certificate on the Networks platform VM through $($Endpoint.VCenterFqdn). Rerun the certificate check."
        }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $Target.Fqdn `
            -Exception "Failed to query $component certificates: $($_.Exception.Message)" `
            -Remediation $collectionAction `
            -StartedAt $StartedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }
    $platformCertificateEndpoint = $Endpoint
    $collectorNames = @($Endpoint.VmNamesCollectorAppliances) + @($Endpoint.ProxyVCenterGroups | ForEach-Object { $_.VmNames })
    if ($collectorNames | Where-Object { $_ }) {
        $platformCertificateEndpoint = [PSCustomObject]@{
            CertificateFqdns = @(
                foreach ($name in $Endpoint.CertificateFqdns) {
                    $hostName = ([String]$name).Trim().TrimEnd('.')
                    $shortName = ($hostName -split '\.', 2)[0]
                    if ($hostName -notin $collectorNames -and $shortName -notin $collectorNames) {
                        $name
                    }
                }
            )
        }
    }
    $nodeSet = Get-VcfUpgradePrecheckAriaCertificateNodeSet -Fqdn $Target.Fqdn -Endpoint $platformCertificateEndpoint -IncludeIpAddress
    $outcome = Get-VcfUpgradePrecheckAriaEndpointCertificateOutcome -Component $component -Endpoint $platformCertificateEndpoint -ProbeHost $nodeSet.ProbeHost -RequiredName $nodeSet.RequiredName -Status $evaluation.Status -Detail $evaluation.Detail -IncludeIpAddress -WarningThresholdDays $WarningThresholdDays
    $remediationParams = @{}
    if ($outcome.Remediation) {
        $criticalNodes = (@($evaluation.Rows | Where-Object { $_.Status -eq 'Fail' -and $_.DaysRemaining -is [ValueType] }).Node | Select-Object -Unique) -join ', '
        $warningNodes = (@($evaluation.Rows | Where-Object Status -eq 'Warning').Node | Select-Object -Unique) -join ', '
        $actions = @(
            $outcome.Remediation
            if ($criticalNodes) { "Renew or replace the expired or critically expiring platform certificates on $criticalNodes before upgrading. Verify the certificates these nodes serve after replacement." }
            if ($warningNodes) { "Compare platform certificate expiry on $warningNodes with the upgrade and rollback window. Renew before upgrading if expiry falls within that window." }
            if ($evaluation.ReadError -or @($evaluation.Rows | Where-Object { $_.Status -eq 'Fail' -and $null -eq $_.DaysRemaining }).Count -gt 0) {
                'Verify the platform certificates on the nodes with missing expiry evidence and restore access to read their validity dates. Rerun the check.'
            }
        )
        $remediationParams.Remediation = $actions -join ' '
    }
    $expiryRows = @($evaluation.Rows | ForEach-Object {
        [PSCustomObject]@{ NodeName = $_.Node; ExpiryDate = $_.ExpiryDate; DaysRemaining = $_.DaysRemaining; IssuedTo = $_.Node; ExpiryStatus = $_.Status }
    })
    $reportRows = @(ConvertTo-VcfUpgradePrecheckAriaNodeCertificateReportRow -ExpiryRow $expiryRows -NameRow @($outcome.Rows))
    if ('Unverified' -in $reportRows.ContainsNamesStatus) {
        if ($outcome.Status -eq 'Pass') { $outcome.Status = 'Warning' }
        $outcome.Detail += ' Expiry and name evidence could not be paired for one or more nodes with ambiguous names.'
    }
    if ($Inventory) {
        $namesByHost = (@($outcome.Rows) | Group-Object -Property { ([String]$_.NodeName).Trim().TrimEnd('.') } -AsHashTable -AsString) ?? @{}
        foreach ($reportRow in $reportRows) {
            $nameRows = $namesByHost[([String]$reportRow.EntityName).Trim().TrimEnd('.')]
            if ($reportRow.ContainsNamesStatus -ne 'Unverified' -and $nameRows.Count -eq 1) {
                $reportRow | Add-Member -NotePropertyMembers @{ NameDetail = $nameRows[0].NameDetail; Thumbprint = $nameRows[0].Thumbprint }
            }
        }
        $collectionError = $evaluation.ReadError
        if (-not $collectionError -and $evaluation.Status -eq 'Fail' -and $expiryRows.Count -eq 0) {
            $collectionError = $evaluation.Detail
        }
        if ($collectionError) { $remediationParams.Exception = $collectionError }
    }
    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $outcome.Status -TargetComponent $Target.Fqdn `
        -Detail $outcome.Detail -Rows $reportRows -StartedAt $StartedAt -CompletedAt (Get-Date) `
        -DisplayName $DisplayName -Component $component @remediationParams
}
function ConvertTo-VcfAriaOpsForNetworksCertificateReportRow {

    <#
        .SYNOPSIS
        Combines platform and Fleet certificate evidence by node.
        .DESCRIPTION
        Matches an exact platform FQDN, inventory ID, or IP address. A short hostname also
        matches the first DNS label when it identifies exactly one inventoried platform.
        Combines matching findings for the same certificate presented by aliases of one platform.
        Retains unmatched evidence and distinct certificates per node.
        .OUTPUTS
        [PSCustomObject[]] Report rows with platform and Fleet validation statuses.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$FleetRow,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$PlatformRow
    )

    $fleetPlatforms = @($FleetRow | Where-Object Role -eq 'PLATFORM_VM')
    $matched = [System.Collections.Generic.HashSet[Object]]::new()
    $pairs = @(
        foreach ($row in $PlatformRow) {
            $name = ([String]$row.EntityName).Trim().TrimEnd('.')
            $candidateNodes = @($fleetPlatforms | Where-Object {
                $name -eq $_.Fqdn -or $name -eq $_.Node -or $name -in ($_.IPAddresses -split ', ')
            })
            if ($candidateNodes.Count -eq 0 -and $name -notmatch '\.') {
                $candidateNodes = @($fleetPlatforms | Where-Object { $name -eq ($_.Fqdn -split '\.', 2)[0] })
            }
            $node = $null
            if ($candidateNodes.Count -eq 1) {
                $node = $candidateNodes[0]
                $null = $matched.Add($node)
            }
            [PSCustomObject]@{ Platform = $row; Fleet = $node }
        }
        foreach ($node in $FleetRow) {
            if (-not $matched.Contains($node)) { [PSCustomObject]@{ Platform = $null; Fleet = $node } }
        }
    )
    $reportedCertificates = @{}
    foreach ($pair in $pairs) {
        $platform = $pair.Platform
        $fleet = $pair.Fleet
        if ($fleet -and $platform.Thumbprint) {
            $expiryDay = $platform.ExpiryDate
            if ($expiryDay -is [DateTime]) { $expiryDay = $expiryDay.ToUniversalTime().ToString('yyyy-MM-dd') }
            if (-not $reportedCertificates.ContainsKey($fleet)) {
                $reportedCertificates[$fleet] = [System.Collections.Generic.HashSet[String]]::new()
            }
            $finding = @($platform.Thumbprint, $expiryDay, $platform.DaysRemaining, $platform.ExpiryStatus, $platform.ContainsNamesStatus, $platform.NameDetail) -join "`n"
            if (-not $reportedCertificates[$fleet].Add($finding)) { continue }
        }
        $status = if ($fleet.Status -eq 'Fail' -or $platform.OverallStatus -eq 'Fail') { 'Fail' }
        elseif ($platform.OverallStatus -eq 'Warning') { 'Warning' }
        elseif ($fleet.Status -eq 'Not assessed') { 'Not assessed' }
        else { 'Pass' }
        [PSCustomObject]@{
            Node = if ($fleet.Fqdn) { $fleet.Fqdn } elseif ($fleet) { $fleet.Node } else { $platform.EntityName }
            Role = if ($fleet) { $fleet.Role } else { 'PLATFORM_VM' }
            IPAddresses = $fleet.IPAddresses
            ExpiryDate = $platform.ExpiryDate
            DaysRemaining = $platform.DaysRemaining
            IssuedTo = $platform.IssuedTo
            ExpiryStatus = $platform.ExpiryStatus
            'Platform certificate names' = $platform.ContainsNamesStatus
            'Fleet SAN' = $fleet.Status
            HttpsDetail = $fleet.HttpsDetail
            Detail = (@($platform.NameDetail, $fleet.Detail) | Where-Object { $_ }) -join ' '
            Status = $status
        }
    }
}
function Test-VcfAriaOpsForNetworksCertificateExpiration {

    <#
        .SYNOPSIS
        Checks Networks platform certificate readiness and VCF 9.1 Fleet registration SANs.
        .DESCRIPTION
        Checks platform HTTPS certificate expiration and configured endpoint identities.
        For VCF 9.1, also verifies DNS and IP SANs. Collectors whose HTTPS connections
        time out or refuse the connection remain unassessed.
        .PARAMETER VcfDestinationRelease
        Upgrade target. A 9.1 target or latest enables Fleet registration SAN validation.
        .PARAMETER WarningThresholdDays
        Platform certificate expiration warning window in days.
        .OUTPUTS
        [PSCustomObject[]] One result per Networks endpoint.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $startedAt = Get-Date
    $now = [DateTime]::UtcNow
    $checkId = 'aria_ops_for_networks_certificate_expiration'
    $component = 'Aria Operations for Networks'
    $includeFleet = $VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^9\.1(?:\.|$)'
    $targets = @(Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context -SkipConnectionForGuestOs:(-not $includeFleet))
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Component $component -Status Skipped -DisplayName $DisplayName `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" -StartedAt $startedAt -CompletedAt (Get-Date)
    }

    foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $endpoint = $Context.AriaOpsForNetworksEndpoints | Where-Object Fqdn -eq $target.Fqdn | Select-Object -First 1
        $fleet = $null
        if ($includeFleet) {
            $fleet = Get-VcfAriaOpsForNetworksFleetCertificateAssessment -Context $Context -Endpoint $endpoint -Target $target
        }
        $platform = Get-VcfAriaOpsForNetworksPlatformCertificateAssessment -Context $Context -DisplayName $resultDisplayName `
            -Endpoint $endpoint -Inventory $fleet.Inventory -Now $now -StartedAt $startedAt -Target $target -WarningThresholdDays $WarningThresholdDays
        if (-not $includeFleet) {
            $platform
            continue
        }

        $rows = @(ConvertTo-VcfAriaOpsForNetworksCertificateReportRow -FleetRow @($fleet.Rows) -PlatformRow @($platform.Rows))
        $status = if ($fleet.Status -eq 'Fail') { 'Fail' }
        elseif ($fleet.Status -eq 'Warning' -and $platform.Status -eq 'Pass') { 'Warning' }
        else { $platform.Status }
        $platformFindings = @(
            if ($platform.Exception) { 'Could not verify all platform certificates.' }
            if (@($platform.Rows | Where-Object { $_.ExpiryStatus -in 'Fail', 'Warning' -and ($_.ExpiryDate -or $_.DaysRemaining -is [ValueType]) }).Count -gt 0) {
                'Platform certificate expiry needs attention.'
            }
            if ($platform.Rows.ContainsNamesStatus -contains 'Fail') { 'Platform certificate names failed validation.' }
        )
        if ($platformFindings.Count -eq 0 -and $platform.Status -ne 'Pass') {
            $platformFindings = @($platform.Detail)
        }
        $findings = @(
            $platformFindings
            if ($fleet.Status -eq 'Fail') {
                if ($fleet.Rows.Count -gt 0) {
                    $failed = @($fleet.Rows | Where-Object Status -eq 'Fail').Count
                    "Could not verify Fleet SANs on $failed of $($fleet.Rows.Count) nodes."
                } else {
                    'Could not verify Fleet registration SANs.'
                }
            }
            if ('Not assessed' -in $fleet.Rows.Status) { 'Collector SANs remain unassessed where HTTPS is unavailable.' }
        )
        $detail = if ($findings.Count -gt 0) { $findings -join ' ' } else { 'Platform certificate and Fleet SAN checks passed.' }
        $exception = $platform.Exception
        if ($fleet.Exception -and $fleet.Exception -ne $fleet.Inventory.ReadError) {
            $exception = (@($exception, $fleet.Exception) | Where-Object { $_ } | Select-Object -Unique) -join ' '
        } elseif ($fleet.Exception -and -not $exception) {
            $exception = $fleet.Exception
        }
        $remediationParams = @{}
        if ($fleet.Status -eq 'Fail' -and $fleet.Rows.Count -eq 0 -and $fleet.Exception) {
            $remediationParams.Remediation = 'Resolve access or inventory errors first, then rerun the check to verify platform and collector certificate SANs.'
            if ($platform.Status -ne 'Pass' -and $platform.Rows.Count -gt 0 -and $platform.Remediation) {
                $remediationParams.Remediation = "$($remediationParams.Remediation) $($platform.Remediation)"
            }
        } elseif ($fleet.Status -eq 'Warning' -and $platform.Status -eq 'Pass') {
            $remediationParams.Remediation = 'If the collector serves HTTPS, verify access from the scan host and rerun the check.'
        } elseif ($platform.Status -ne 'Pass' -and $platform.Remediation) {
            if ($fleet.Status -eq 'Fail') {
                $fleetRemediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry (Get-VcfUpgradePrecheckCatalog)[$checkId] -EnvironmentType $Context.Mode
                $remediationParams.Remediation = (@($platform.Remediation, $fleetRemediation) | Select-Object -Unique) -join ' '
            } else {
                $remediationParams.Remediation = $platform.Remediation
            }
        }
        New-VcfUpgradePrecheckResult -CheckId $checkId -Component $component -TargetComponent $target.Fqdn -DisplayName $resultDisplayName `
            -Status $status -Detail $detail -Exception $exception -Rows $rows -StartedAt $startedAt -CompletedAt (Get-Date) @remediationParams
    }
}
#endregion
