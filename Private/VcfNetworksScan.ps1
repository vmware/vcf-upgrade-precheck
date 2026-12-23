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
#region VCF Operations for Networks health
function Get-VcfUpgradePrecheckNetworksHealthFinding {
    <#
        .SYNOPSIS
        Translates Networks health evidence into a check verdict and finding.
        .DESCRIPTION
        Keeps missing status distinct from reported warnings and failures.
        .PARAMETER Health
        Health object from a node or data source.
        .PARAMETER Subject
        Name of the evidence type for the finding.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksHealthFinding -Health $node.health -Subject 'Node'
        .NOTES
        Both public endpoints use the same Health schema.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Health,
        [Parameter(Mandatory = $true)] [String]$Subject
    )

    $evidence = switch -CaseSensitive ($Health.health_status) {
        'HEALTHY' { @{ Status = 'Pass'; Finding = "$Subject reports healthy." } }
        'HEALTHY_WITH_WARNINGS' { @{ Status = 'Warning'; Finding = "$Subject reports health warnings." } }
        'UNHEALTHY' { @{ Status = 'Fail'; Finding = "$Subject reports unhealthy." } }
        default { @{ Status = 'Warning'; Finding = "$Subject health could not be verified." } }
    }
    $messages = @($Health.health_details | Where-Object { $_.message -and $_.code -ne '0' } | ForEach-Object {
            if ($_.code) { "$($_.message) (code $($_.code))" } else { [String]$_.message }
        })
    if ($messages.Count -gt 0) {
        $evidence.Finding = $messages -join ' | '
    }
    return [PSCustomObject]$evidence
}
function Get-VcfNetworksCertificateRow {
    <#
        .SYNOPSIS
        Evaluates the leaf certificate presented by a Networks node.
        .DESCRIPTION
        Uses the shared HTTPS certificate assessment. A refused collector connection
        skips the live probe. Other transport failures warn and leave coverage unverified.
        .PARAMETER Address
        Endpoint to probe on TCP 443.
        .PARAMETER Node
        Display name from the appliance inventory.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER Role
        Platform or Collector.
        .PARAMETER UpgradeEndpoint
        The configured platform API endpoint used for upgrade readiness.
        .PARAMETER WarningThresholdDays
        Configured certificate expiration warning window.
        .EXAMPLE
        Get-VcfNetworksCertificateRow -Address '192.0.2.20' -Node 'collector-1' -Now ([DateTime]::UtcNow) -Role Collector -WarningThresholdDays 45
        .NOTES
        The certificate probe sends no application credentials.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Address,
        [Parameter(Mandatory = $true)] [String]$Node,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [ValidateSet('Platform', 'Collector')] [String]$Role,
        [Parameter()] [Switch]$UpgradeEndpoint,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    $row = [PSCustomObject]@{
        Node = $Node; Role = $Role; Address = $Address; Evidence = ''; ExpiryDate = $null; DaysRemaining = $null
        Finding = 'The inventory did not report a usable node IP address.'; Status = 'Warning'
    }
    if (-not $Address) { return $row }

    $leaf = $null
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $Address
        $row.Evidence = 'Served HTTPS certificate'
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $Address -Now $Now -WarningThresholdDays $WarningThresholdDays
        foreach ($field in @('ExpiryDate', 'DaysRemaining', 'Finding', 'Status')) { $row.$field = $health.$field }
        if ($UpgradeEndpoint -and $Role -eq 'Platform' -and $leaf.NotBefore -lt $leaf.NotAfter -and
            ($Now -gt $leaf.NotAfter.ToUniversalTime() -or $Now -lt $leaf.NotBefore.ToUniversalTime())) {
            $row.PSTypeNames.Insert(0, 'VcfUpgradePrecheck.NetworksUpgradeCertificateOutsideValidity')
        }
    } catch {
        $transportError = $_.Exception.GetBaseException()
        $isTransportError = $transportError -is [Net.Sockets.SocketException] -or
            $transportError -is [TimeoutException] -or $transportError -is [IO.IOException] -or
            $transportError -is [Security.Authentication.AuthenticationException] -or $transportError -is [InvalidOperationException]
        if ($null -ne $leaf -or -not $isTransportError) {
            $row.Finding = 'VCF Upgrade PreCheck encountered an unexpected error while inspecting the HTTPS certificate.'
            $row.Status = 'Error'
        } elseif ($Role -eq 'Collector' -and $transportError -is [Net.Sockets.SocketException] -and
            $transportError.SocketErrorCode -eq [Net.Sockets.SocketError]::ConnectionRefused) {
            $row.Finding = 'TCP 443 refused the connection. The collector HTTPS listener depends on webhook configuration.'
            $row.Status = 'Skipped'
        } elseif ($Role -eq 'Platform') {
            $row.Finding = 'Could not read the HTTPS certificate. Verify the service and TCP 443 reachability.'
            $row.Status = 'Fail'
        } else {
            $row.Finding = 'VCF Upgrade PreCheck could not read the collector HTTPS certificate. Collector HTTPS is off by default. If you use the webhook, verify that the collector responds to HTTPS on port 443.'
        }
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }
    }
    return $row
}
function Set-VcfNetworksInstalledCertificateFinding {
    <#
        .SYNOPSIS
        Assesses a collector's installed HTTPS certificate when the live probe cannot read it.
        .DESCRIPTION
        Requires a single certificate record for the node and HTTPS purpose. Verifies the
        supplied fingerprint against the public PEM before assessing the certificate.
        .PARAMETER Inventory
        Installed certificate API response or null when collection failed.
        .PARAMETER Node
        Collector record from the expanded node inventory.
        .PARAMETER Now
        Shared UTC observation time.
        .PARAMETER Row
        Collector certificate row to update.
        .PARAMETER WarningThresholdDays
        Configured warning window.
        .EXAMPLE
        Set-VcfNetworksInstalledCertificateFinding -Inventory $inventory -Node $node -Now ([DateTime]::UtcNow) -Row $row -WarningThresholdDays 45
        .NOTES
        Installed evidence does not establish which certificate an HTTPS listener serves.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [PSObject]$Node,
        [Parameter(Mandatory = $true)] [DateTime]$Now,
        [Parameter(Mandatory = $true)] [PSObject]$Row,
        [Parameter(Mandatory = $true)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays
    )

    if ($Inventory.certificates -isnot [Collections.IList]) {
        $Row.Finding += ' Could not read the installed certificate inventory.'
        return
    }
    $matchingCertificates = @(foreach ($record in $Inventory.certificates) {
            if ($record.purpose -ne 'HTTPS' -and $record.name -ne 'vnera.com.crt') { continue }
            foreach ($association in @($record.node_info)) {
                if ($association.node_type -ne 'PROXY_VM') { continue }
                $matchesNode = $association.node_id -ceq $Node.node_id
                if (-not $association.node_id -and $Node.id) { $matchesNode = $association.id -ceq $Node.id }
                if ($matchesNode -and (-not $association.id -or -not $Node.id -or $association.id -ceq $Node.id)) {
                    $record
                    break
                }
            }
        })
    if ($matchingCertificates.Count -eq 0) {
        $Row.Finding += ' The installed certificate inventory has no matching HTTPS certificate for this collector.'
        return
    }
    if ($matchingCertificates.Count -ne 1) {
        $Row.Status = 'Warning'
        $Row.Finding += ' More than one installed HTTPS certificate matched this collector.'
        return
    }

    $leaf = $null
    try {
        $record = $matchingCertificates[0]
        if ($record.certificate -isnot [String]) { throw [IO.InvalidDataException]::new('Installed certificate PEM is missing.') }
        $leaf = [Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPem($record.certificate)
        if ($record.fingerprint -and (ConvertTo-VcfUpgradePrecheckSha256Fingerprint -Value $record.fingerprint) -cne
            $leaf.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256)) {
            throw [IO.InvalidDataException]::new('Installed certificate fingerprint does not match.')
        }
        $health = Get-VcfUpgradePrecheckX509CertificateHealth -Certificate $leaf -HostName $Row.Address -Now $Now -WarningThresholdDays $WarningThresholdDays
        $Row.Evidence = 'Installed HTTPS certificate'
        foreach ($field in @('ExpiryDate', 'DaysRemaining', 'Finding', 'Status')) { $Row.$field = $health.$field }
    } catch [IO.InvalidDataException], [Security.Cryptography.CryptographicException] {
        $Row.Status = 'Warning'
        $Row.Finding += ' The installed HTTPS certificate or its fingerprint could not be verified.'
    } finally {
        if ($null -ne $leaf) { $leaf.Dispose() }
    }
}
function Test-VcfNetworksCertificateExpiration {
    <#
        .SYNOPSIS
        Checks the active HTTPS certificates of Networks platforms and collectors.
        .DESCRIPTION
        Probes the configured platform endpoint for upgrade readiness and reads node
        inventory once for per-node certificate findings.
        .PARAMETER Fqdn
        Configured Networks platform endpoint.
        .PARAMETER Session
        Authenticated Networks API session, or null if sign-in failed.
        .PARAMETER WarningThresholdDays
        Certificate warning window in days, default 45.
        .EXAMPLE
        Test-VcfNetworksCertificateExpiration -Fqdn 'networks.example.com' -Session $session
        .NOTES
        If collector HTTPS cannot be inspected, reads the installed certificate inventory once for the deployment.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Session,
        [Parameter()] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $nodes = @()
    try {
        if ($null -eq $Session) { throw [InvalidOperationException]::new('Networks API sign-in failed.') }
        $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $Session -AllowMissingPlatform)
    } catch [InvalidOperationException], [IO.InvalidDataException], [IO.IOException] {
        [PSCustomObject]@{
            Node = $Fqdn; Role = 'Inventory'; Address = $null; Evidence = ''; ExpiryDate = $null; DaysRemaining = $null
            Finding = 'Could not verify the node inventory. Verify Networks API access to assess individual platform and collector nodes.'
            Status = 'Warning'
        }
    }
    $probe = @{ Now = [DateTime]::UtcNow; WarningThresholdDays = $WarningThresholdDays }
    Get-VcfNetworksCertificateRow @probe -Address $Fqdn -Node $Fqdn -Role Platform -UpgradeEndpoint
    $configuredAddress = $null
    [void][IPAddress]::TryParse($Fqdn, [Ref]$configuredAddress)
    $seenAddresses = [Collections.Generic.HashSet[IPAddress]]::new()
    $installedInventory = $null
    $installedInventoryRequested = $false
    foreach ($node in $nodes) {
        $role = if ($node.node_type -eq 'PLATFORM_VM') { 'Platform' } else { 'Collector' }
        $nodeName = if ($node.name) { [String]$node.name } else { [String]$node.node_id }
        $address = $null
        foreach ($value in @($node.ip_address, $node.ipv6_address)) {
            if ([IPAddress]::TryParse([String]$value, [Ref]$address) -and
                $address -notin @([IPAddress]::Any, [IPAddress]::IPv6Any)) { break }
            $address = $null
        }
        if ($null -ne $address -and -not $seenAddresses.Add($address)) {
            [PSCustomObject]@{
                Node = $nodeName; Role = $role; Address = $address.ToString(); Evidence = ''; ExpiryDate = $null; DaysRemaining = $null
                Finding = 'The node shares an inventory address with another node. Verify its HTTPS endpoint.'
                Status = 'Warning'
            }
            continue
        }
        if ($role -eq 'Platform' -and $configuredAddress -and $configuredAddress.Equals($address)) { continue }
        $row = Get-VcfNetworksCertificateRow @probe -Address ([String]$address) -Node $nodeName -Role $role
        if ($role -eq 'Collector' -and $row.Address -and -not $row.Evidence -and $row.Status -in @('Skipped', 'Warning')) {
            if (-not $installedInventoryRequested) {
                $installedInventoryRequested = $true
                try { $installedInventory = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/settings/certificates' }
                catch [InvalidOperationException], [IO.IOException] {
                    Write-LogMessage -Type DEBUG -FileOnly -Message 'Could not read installed Networks certificates.'
                }
            }
            Set-VcfNetworksInstalledCertificateFinding @probe -Inventory $installedInventory -Node $node -Row $row
        }
        $row
    }
}
function Test-VcfNetworksRecentBackup {
    <#
        .SYNOPSIS
        Checks the backup schedule and last configuration backup job.
        .DESCRIPTION
        Evaluates age before rounding and retains job and schedule findings independently.
        .PARAMETER EnvironmentType
        Installed VCF release family. On VCF 9.1, an unconfigured appliance with no
        recorded job warns. Verify image-based backups through the backup product.
        .PARAMETER Session
        Authenticated Networks API session.
        .EXAMPLE
        Test-VcfNetworksRecentBackup -Session $session
        .NOTES
        Job status does not verify that a backup can be restored.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $row = [PSCustomObject]@{
        'Backup Schedule' = 'Unknown'; 'Last Backup Status' = 'Unknown'; 'Last Backup Update (UTC)' = $null
        'Age (Hours)' = $null; 'Latest Backup Verified' = $false; 'Failed Components' = ''; Finding = ''; Status = 'Pass'
    }
    $findings = [Collections.Generic.List[String]]::new()
    try {
        $config = Get-VcfUpgradePrecheckAriaOpsForNetworksBackupConfig -Session $Session
        $enabled = $config.backup_schedule.enable
        if ($null -eq $config.backup_schedule -or ($enabled -is [Bool] -and -not $enabled)) {
            $row.'Backup Schedule' = if ($null -eq $config.backup_schedule) { 'Not configured' } else { 'Disabled' }
            $row.Status = 'Warning'
            $findings.Add('Configure and enable scheduled Networks configuration backups.')
        } elseif ($enabled -is [Bool]) {
            $row.'Backup Schedule' = 'Enabled'
        } else {
            $row.Status = 'Warning'
            $findings.Add('Could not verify whether scheduled backups are enabled.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Session.Fqdn -Evidence 'Networks backup configuration'
        if ($outage) {
            $row.Status = $outage.Status
            $findings.Add("$($outage.Detail) $($outage.Remediation)")
        } else {
            $row.Status = 'Error'
            $findings.Add('Could not read the backup configuration.')
        }
    }
    try {
        $backup = Get-VcfUpgradePrecheckAriaOpsForNetworksBackupStatus -Session $Session
        $job = ([String]$backup.status).Trim().ToUpperInvariant()
        $row.'Last Backup Status' = if ($job) { Protect-VcfUpgradePrecheckLogMessage -Message $job } else { 'No job reported' }
        $failed = @($backup.failed_components | Where-Object { $_ -is [String] -and $_.Trim() })
        $row.'Failed Components' = Protect-VcfUpgradePrecheckLogMessage -Message ($failed -join ', ')
        if ($job -eq 'IN_PROGRESS') {
            if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
            $findings.Add('A backup is running. Rerun the check after it finishes.')
        } elseif ($EnvironmentType -eq 'VCF9.1' -and -not $job -and $failed.Count -eq 0 -and
            $row.'Backup Schedule' -eq 'Not configured') {
            $findings.Add('No appliance configuration backup job was reported. Verify image-based backups separately.')
        } elseif ($job -notin @('SUCCESS', 'COMPLETED') -or $failed.Count -gt 0) {
            $row.Status = 'Fail'
            $findings.Add('No successful latest backup was reported. Review the backup job and run a new backup.')
        } else {
            if ($null -ne $backup.failed_components -and ($backup.failed_components -isnot [Collections.IList] -or
                $backup.failed_components.Count -ne $failed.Count)) {
                throw [IO.InvalidDataException]::new('The latest backup component status is malformed.')
            }
            $updatedAt = ConvertFrom-VcfUpgradePrecheckAriaOpsForNetworksTimestamp -Value $backup.status_updated_timestamp
            $now = [DateTime]::UtcNow
            if ($null -eq $updatedAt -or $updatedAt.ToUniversalTime() -gt $now) {
                throw [IO.InvalidDataException]::new('The latest backup timestamp is missing or invalid.')
            }
            $ageHours = ($now - $updatedAt.ToUniversalTime()).TotalHours
            $row.'Last Backup Update (UTC)' = $updatedAt.ToUniversalTime().ToString('u')
            $row.'Age (Hours)' = [Math]::Round($ageHours, 1)
            if ($ageHours -gt 24) {
                $row.Status = 'Fail'
                $findings.Add('The last successful backup is older than 24 hours. Run a new backup.')
            } else {
                $row.'Latest Backup Verified' = $true
            }
        }
    } catch [IO.InvalidDataException] {
        if ($row.Status -ne 'Error') { $row.Status = 'Warning' }
        $findings.Add('Could not verify the latest backup job or its timestamp.')
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Session.Fqdn -Evidence 'Networks latest backup job'
        if ($outage) {
            if ($row.Status -ne 'Error') { $row.Status = $outage.Status }
            $findings.Add("$($outage.Detail) $($outage.Remediation)")
        } else {
            $row.Status = 'Error'
            $findings.Add('Could not verify the latest backup job or its timestamp.')
        }
    }
    if ($findings.Count -eq 0) { $findings.Add('Scheduled backups are enabled and the last backup succeeded within 24 hours.') }
    $row.Finding = $findings -join ' '
    return $row
}
function Get-VcfNetworksUpgradeActivity {
    <#
        .SYNOPSIS
        Evaluates the current Networks 9.1 upgrade state.
        .PARAMETER Report
        Read-only upgrade status response.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Report
    )

    $state = [String]$Report.data.system.overallStatus
    $row = [PSCustomObject]@{
        Role = 'Upgrade'; UpgradeState = $state; Status = 'Warning'
        Finding = 'Current upgrade activity could not be verified. Review the current task in Fleet Lifecycle.'
    }
    if ($Report.status -cne $true -or $Report.status -isnot [Bool]) { return $row }
    switch -CaseSensitive ($state) {
        'IN_PROGRESS' {
            $row.Status = 'Fail'
            $row.Finding = 'Let the active Networks upgrade finish before retrying. For a stalled 409 Conflict, open a Broadcom Support case with the task ID and stage (KB 452631).'
        }
        { $_ -cin @('NOT_STARTED', 'SUCCESS') } {
            $row.Status = 'Pass'
            $row.Finding = 'Networks reports no upgrade in progress.'
        }
        'FAILURE' {
            $row.Finding = 'The last Networks upgrade failed. Review the failed stage in Fleet Lifecycle and resolve it before retrying.'
        }
    }
    return $row
}
function Test-VcfNetworksNodeHealth {
    <#
        .SYNOPSIS
        Reads health for the platform and collector nodes.
        .DESCRIPTION
        Reads the expanded inventory once. Requests node details only when the expanded record lacks its health status.
        .PARAMETER Credential
        Local administrator credential for the per-node management evidence.
        .PARAMETER IncludeUpgradeStatus
        Adds current VCF Operations for Networks 9.1 upgrade activity.
        .PARAMETER Session
        Authenticated Networks API session.
        .EXAMPLE
        Test-VcfNetworksNodeHealth -Session $session
        .NOTES
        Warns when the inventory omits a platform or collector.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [PSCredential]$Credential,
        [Parameter()] [Switch]$IncludeUpgradeStatus,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $nodes = @(Get-VcfUpgradePrecheckAriaOpsForNetworksNodeInventory -Session $Session -AllowMissingPlatform)
    $management = $null
    $managementNodes = @()
    if ($Credential) {
        try {
            $management = Get-VcfUpgradePrecheckNetworksManagementEvidence -Credential $Credential -Session $Session -IncludeInventory -IncludeUpgradeStatus:$IncludeUpgradeStatus
            $managementNodes = @(ConvertTo-VcfUpgradePrecheckNetworksManagementInventory -Response $management.Inventory -PublicCollectors @($nodes.Where({ $_.node_type -eq 'PROXY_VM' })))
        } catch {
            Write-LogMessage -Type DEBUG -FileOnly -Message "Could not verify Networks management inventory or service health at $($Session.Fqdn)."
        }
    }
    $managementById = @{}
    foreach ($node in $managementNodes) { $managementById[$node.node_id] = $node }
    if ($nodes.Where({ $managementById[$_.node_id].node_type -ne $_.node_type }, 'First').Count -gt 0) {
        $managementNodes = @()
        $managementById.Clear()
    }
    $builds = @($managementNodes.version | Where-Object { $_ } | Sort-Object -Unique)
    $reportedNodes = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($node in $nodes) { $null = $reportedNodes.Add($node.node_id) }
    $nodes += @($managementNodes.Where({ $reportedNodes.Add($_.node_id) }))
    $canReadNodeDetails = $true
    foreach ($node in $nodes) {
        $health = $node.health
        if (-not $health.health_status) { $health = $managementById[$node.node_id].health }
        if ($canReadNodeDetails -and -not $health.health_status -and $node.id -is [String] -and $node.id -match '\A[0-9]+:[0-9]+:[0-9]+\z') {
            try {
                $details = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path "/api/ni/infra/nodes/$([Uri]::EscapeDataString($node.id))"
                if ($details.id -ceq $node.id -and $details.node_id -ceq $node.node_id) { $health = $details.health }
            } catch {
                $canReadNodeDetails = $false
                Write-LogMessage -Type DEBUG -FileOnly -Message "Could not read individual Networks node health at $($Session.Fqdn)."
            }
        }
        $evidence = Get-VcfUpgradePrecheckNetworksHealthFinding -Health $health -Subject 'Node'
        $target = $node.name
        if (-not $target) { $target = $node.ip_address }
        if (-not $target) { $target = $node.node_id }
        $role = if ($node.node_type -eq 'PLATFORM_VM') { 'Platform' } else { 'Collector' }
        $row = [PSCustomObject]@{
            Node = $target; Role = $role; Address = $node.ip_address; Version = $node.version
            Finding = $evidence.Finding; Status = $evidence.Status
        }
        if ($Credential) {
            $service = Get-VcfUpgradePrecheckNetworksNodeHealthRow -Node $node -StatusMap $management.StatusMap
            $row | Add-Member -NotePropertyMembers @{ ServiceHealth = $service.ServiceHealth; UnhealthyServices = $service.UnhealthyServices }
            if ($managementById[$node.node_id].version) { $row.Version = $managementById[$node.node_id].version }
            if ($service.ServiceHealth -eq 'Unhealthy') {
                $row.Status = 'Fail'
                $row.Finding += " Unhealthy services: $($service.UnhealthyServices). Review this node in Settings > Infrastructure and Support."
                if ($role -eq 'Platform') {
                    $action = Get-VcfNetworksJournalNodeAction -Version $row.Version -Services $service.UnhealthyServices
                    if ($action) { $row.Finding += " $action" }
                }
            } elseif (-not $service.ServiceEvidenceComplete) {
                if ($row.Status -eq 'Pass') { $row.Status = 'Warning' }
                $row.Finding += ' Per-service health could not be verified.'
            }
        }
        $row
    }
    if ('PLATFORM_VM' -notin $nodes.node_type) {
        [PSCustomObject]@{
            PSTypeName = 'VcfUpgradePrecheck.NetworksMissingNode'
            Node = $Session.Fqdn; Role = 'Platform'; Address = $null; Version = $null
            Finding = 'The Networks API did not report a platform node. If no platform node is deployed, add one. VCF Operations for Networks requires at least one platform node.'
            Status = 'Warning'
        }
    }
    if ('PROXY_VM' -notin $nodes.node_type) {
        [PSCustomObject]@{
            PSTypeName = 'VcfUpgradePrecheck.NetworksMissingNode'
            Node = $Session.Fqdn; Role = 'Collector'; Address = $null; Version = $null
            Finding = 'The Networks API did not report a collector node. If no collector node is deployed, add one. If a collector exists, verify that it is registered.'
            Status = 'Warning'
        }
    }
    if ($Credential -and $builds.Count -gt 1) {
        [PSCustomObject]@{
            Role = 'Build consistency'; Version = $builds -join ', '; Status = 'Fail'
            Finding = 'Resolve the build mismatch before upgrading. If a newer 9.1 collector was added, migrate its data sources to a compatible collector and follow KB 453095.'
        }
    } elseif ($Credential -and ($managementNodes.Count -ne $nodes.Count -or '' -in $managementNodes.version)) {
        [PSCustomObject]@{ Role = 'Build consistency'; Status = 'Warning'; Finding = 'The management inventory could not verify a full build for every node.' }
    }
    if ($IncludeUpgradeStatus) { Get-VcfNetworksUpgradeActivity -Report $management.UpgradeStatus }
}
function Test-VcfNetworksDataSourceHealth {
    <#
        .SYNOPSIS
        Reads collection health for configured Networks data sources.
        .DESCRIPTION
        Reports enabled sources with collection errors, warnings, or missing status.
        .PARAMETER Session
        Authenticated Networks API session.
        .EXAMPLE
        Test-VcfNetworksDataSourceHealth -Session $session
        .NOTES
        Disabled sources are displayed as skipped.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $response = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path '/api/ni/data-sources/health'
    $sources = $response.results
    $total = $response.total_count
    if ($sources -isnot [Collections.IList] -or
        ($null -ne $total -and (($total -isnot [Int] -and $total -isnot [Long]) -or $total -ne $sources.Count))) {
        throw [IO.InvalidDataException]::new('The Networks API did not return complete data source health evidence.')
    }
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($source in $sources) {
        if ($source.entity_id -isnot [String] -or -not $source.entity_id.Trim() -or -not $seen.Add($source.entity_id)) {
            throw [IO.InvalidDataException]::new('The Networks API returned a missing or duplicate data source identity.')
        }
    }
    foreach ($source in $sources) {
        $target = $source.nickname
        if (-not $target) { $target = $source.ip }
        if (-not $target) { $target = $source.entity_id }
        $evidence = Get-VcfUpgradePrecheckNetworksHealthFinding -Health $source.health -Subject 'Data collection'
        if ($source.enabled -isnot [Bool]) {
            $evidence = @{ Status = 'Warning'; Finding = 'The enabled state of this data source could not be verified.' }
        } elseif (-not $source.enabled) {
            $evidence = @{ Status = 'Skipped'; Finding = 'Data source is disabled.' }
        }
        $lastActivity = $null
        if (($source.last_activity_timestamp -is [Long] -or $source.last_activity_timestamp -is [Int]) -and
            $source.last_activity_timestamp -gt 0 -and $source.last_activity_timestamp -le 253402300799999) {
            $lastActivity = [DateTimeOffset]::FromUnixTimeMilliseconds($source.last_activity_timestamp).ToString('u')
        }
        [PSCustomObject]@{
            'Data source' = $target; 'Source type' = $source.entity_type; Address = $source.ip; 'Collector ID' = $source.proxy_id
            'Last activity (UTC)' = $lastActivity; Finding = $evidence.Finding; Status = $evidence.Status
        }
    }
}
function Get-VcfUpgradePrecheckNetworksOpenProblem {
    <#
        .SYNOPSIS
        Reads open Networks problem events and their details.
        .DESCRIPTION
        Follows the API cursor and fetches each page's details in one request.
        .PARAMETER Session
        Authenticated Networks API session.
        .EXAMPLE
        Get-VcfUpgradePrecheckNetworksOpenProblem -Session $session
        .NOTES
        Returns evidence only after the entire list has been read.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $pageSize = 100
    $pageLimit = 50
    $listPath = "/api/ni/entities/problems?event_status=open&size=$pageSize"
    $detailPath = '/api/ni/entities/problems/fetch'
    $nextPath = $listPath
    $seenCursors = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $seenProblems = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $problems = [Collections.Generic.List[Object]]::new()
    $expectedTotal = $null
    for ($page = 1; $page -le $pageLimit; $page++) {
        $response = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Path $nextPath
        if ($response.results -isnot [Collections.IList] -or $response.results.Count -gt $pageSize -or
            ($null -ne $response.cursor -and $response.cursor -isnot [String])) {
            throw [IO.InvalidDataException]::new('The Networks problem list returned an invalid page.')
        }
        if ($page -eq 1) { $expectedTotal = $response.total_count }
        $cursor = [String]$response.cursor
        $listedCount = $problems.Count + $response.results.Count
        if ($null -ne $expectedTotal -and (
            ($expectedTotal -isnot [Int] -and $expectedTotal -isnot [Long]) -or
            $listedCount -gt $expectedTotal -or (-not $cursor -and $listedCount -ne $expectedTotal) -or
            ($cursor -and $listedCount -eq $expectedTotal))) {
            throw [IO.InvalidDataException]::new('The Networks problem list did not match its reported total.')
        }
        if ($cursor -and ($response.results.Count -eq 0 -or -not $seenCursors.Add($cursor) -or $page -eq $pageLimit)) {
            throw [IO.InvalidDataException]::new('The Networks problem list did not finish paging.')
        }
        $pending = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
        $references = @(foreach ($reference in $response.results) {
                if ($reference.entity_id -isnot [String] -or -not $reference.entity_id.Trim() -or
                    $reference.entity_type -isnot [String] -or -not $reference.entity_type.Trim() -or
                    -not $seenProblems.Add($reference.entity_id)) {
                    throw [IO.InvalidDataException]::new('The Networks problem list returned a missing or repeated identity.')
                }
                $null = $pending.Add($reference.entity_id)
                $request = @{ entity_id = $reference.entity_id; entity_type = $reference.entity_type }
                if ($reference.time -is [Int] -or $reference.time -is [Long]) { $request.time = $reference.time }
                $request
            })
        if ($references.Count -gt 0) {
            $body = ConvertTo-Json -InputObject @{ entity_ids = $references } -Depth 4 -Compress
            $details = Invoke-VcfUpgradePrecheckAriaOpsForNetworksApi -Session $Session -Method POST -Path $detailPath -Body $body
            if ($details.results -isnot [Collections.IList] -or $details.results.Count -ne $references.Count) {
                throw [IO.InvalidDataException]::new('The Networks API returned incomplete problem details.')
            }
            foreach ($detail in $details.results) {
                if ($null -eq $detail.entity -or $detail.entity_id -isnot [String] -or -not $pending.Remove($detail.entity_id) -or
                    $detail.entity.entity_id -cne $detail.entity_id) {
                    throw [IO.InvalidDataException]::new('The Networks problem details did not match the requested identities.')
                }
                $problems.Add($detail.entity)
            }
        }
        if (-not $cursor) { break }
        $nextPath = "$listPath&cursor=$([Uri]::EscapeDataString($cursor))"
    }
    return $problems.ToArray()
}
function Test-VcfNetworksResourceAlert {
    <#
        .SYNOPSIS
        Reports open CPU, memory, and storage alerts for Networks appliances.
        .DESCRIPTION
        Recognizes Networks appliance event IDs and resource conditions tied to Networks nodes.
        .PARAMETER Session
        Authenticated Networks API session.
        .EXAMPLE
        Test-VcfNetworksResourceAlert -Session $session
        .NOTES
        Severity comes from the reported alert.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    $nativeResources = @{
        HIGH_DISK_UTILIZATION_EVENT = 'Disk'
        DISK_ALLOCATION_INSUFFICIENT_EVENT = 'Disk'
        ANALYTICS_MEMORY_LIMITS_EXCEEDED_EVENT = 'Memory'
    }
    $resourceActions = @{
        CPU = 'Review CPU usage on the affected node. Identify the processes consuming CPU and compare the node sizing with workload requirements.'
        Memory = 'Review memory usage on the affected node. Identify the services consuming memory and compare the node sizing with workload requirements.'
        Disk = 'Review disk usage on the affected node. Identify the filesystem under pressure and follow the linked storage guidance.'
    }
    $condition = '\b(?:high|low|insufficient|pressure|exceed\w*|breach\w*|full|threshold|exhaust\w*)\b'
    $matchCount = 0
    foreach ($problem in @(Get-VcfUpgradePrecheckNetworksOpenProblem -Session $Session)) {
        if ($problem.archived -eq $true) { continue }
        $resource = $nativeResources[[String]$problem.event_type]
        if (-not $resource) { $resource = $nativeResources[[String]$problem.name] }
        $anchors = @($problem.anchor_entities | Where-Object { $_.entity_type -eq 'Node' })
        if (-not $resource -and $anchors.Count -gt 0) {
            $alertText = "$($problem.event_type) $($problem.name) $($problem.message)" -creplace '([A-Z])([A-Z][a-z])', '$1 $2' -creplace '([a-z0-9])([A-Z])', '$1 $2' -replace '_', ' '
            if ($alertText -match $condition) {
                $resource = switch -Regex ($alertText) {
                    '\b(?:disk|filesystem|file system|storage)\b' { 'Disk'; break }
                    '\b(?:memory|ram|swap)\b' { 'Memory'; break }
                    '\b(?:CPU|processor)\b' { 'CPU'; break }
                }
            }
        }
        if (-not $resource) { continue }
        $matchCount++
        $nodes = @($anchors | ForEach-Object {
                if ($_.entity_name) { $_.entity_name } else { $_.entity_id }
            } | Where-Object { $_ } | Select-Object -Unique)
        $alertId = [String]$problem.entity_id
        $action = $resourceActions[$resource]
        if ($nodes.Count -eq 0) {
            $identifyNode = 'Open the alert by its reported event name and identify the affected node.'
            if (-not [String]::IsNullOrWhiteSpace($alertId)) {
                $identifyNode = 'Use the reported alert ID to locate the alert in Networks and identify the affected node.'
            }
            $action = "$identifyNode $action"
        }
        $severity = if ($problem.severity) { [String]$problem.severity } else { 'Unknown' }
        $status = if ($severity -eq 'Critical') { 'Fail' } else { 'Warning' }
        $finding = if ($problem.message) { [String]$problem.message } else { [String]$problem.name }
        if (-not $finding) { $finding = [String]$problem.event_type }
        $started = $null
        $timestamp = $problem.event_time_epoch_ms
        if (($timestamp -is [Long] -or $timestamp -is [Int]) -and $timestamp -gt 0 -and $timestamp -le 253402300799999) {
            $started = [DateTimeOffset]::FromUnixTimeMilliseconds($timestamp).ToString('u')
        }
        [PSCustomObject]@{
            Resource = $resource; Node = $nodes -join ', '; Severity = $severity; 'Started (UTC)' = $started
            Finding = Protect-VcfUpgradePrecheckLogMessage -Message $finding; 'Alert ID' = $alertId; Status = $status; Action = $action
        }
    }
    if ($matchCount -eq 0) {
        [PSCustomObject]@{ Finding = 'The Networks API returned no open appliance resource alerts.'; Status = 'Pass' }
    }
}
function Invoke-VcfUpgradePrecheckVcf9NetworksCheck {
    <#
        .SYNOPSIS
        Runs selected health checks for VCF Operations for Networks endpoints.
        .DESCRIPTION
        Reuses one run-scoped authenticated session per platform.
        .PARAMETER AllowInsecureTls
        Allows untrusted appliance certificates when selected for the run.
        .PARAMETER CertificateWarningThresholdDays
        Certificate warning override; zero selects the default.
        .PARAMETER Check
        Resolved Networks catalog descriptors.
        .PARAMETER DiscoveredFqdn
        Platform identities reported by Fleet or saved with the environment.
        .PARAMETER Endpoint
        Configured endpoint identities and their session-only passwords.
        .PARAMETER EnvironmentType
        Installed VCF release family.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9NetworksCheck -Check $checks -Endpoint $networks -EnvironmentType VCF9.1
        .NOTES
        An endpoint failure leaves other Networks endpoints available.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter()] [AllowEmptyCollection()] [String[]]$DiscoveredFqdn = @(),
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Endpoint = @(),
        [Parameter(Mandatory = $true)] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType
    )

    $context = [PSCustomObject]@{
        AllowInsecureTls = $AllowInsecureTls.IsPresent
        AriaOpsForNetworksEndpointConnections = @{}
        UnreachableAriaOpsForNetworksEndpoints = @{}
    }
    $component = 'VCF Operations for Networks'
    $configured = @($Endpoint | ForEach-Object { ([String]$_.Fqdn).TrimEnd('.') })
    $unassessed = @($DiscoveredFqdn | ForEach-Object { $_.TrimEnd('.') } |
        Where-Object { $_ -and $_ -notin $configured } | Sort-Object -Unique)
    $warningDays = if ($CertificateWarningThresholdDays -eq 0) { 45 } else { $CertificateWarningThresholdDays }
    try {
        foreach ($descriptor in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $descriptor
            $parameters = @{
                CheckId = $descriptor.Id; Component = $component; TargetType = $component
                EnvironmentType = $EnvironmentType; StartedAt = Get-Date
            }
            foreach ($fqdn in $unassessed) {
                New-VcfUpgradePrecheckResult @parameters -TargetComponent $fqdn -Status Warning -CompletedAt (Get-Date) `
                    -Detail 'This platform was identified but no Networks sign-in was supplied for this scan. The check could not assess it.' `
                    -Remediation 'Configure the platform endpoint and supply its Networks credentials, then rerun this check.'
            }
            if ($Endpoint.Count -eq 0 -and $unassessed.Count -eq 0) {
                New-VcfUpgradePrecheckResult @parameters -Status Skipped -SkipReasonTag 'No Networks endpoint supplied' -CompletedAt (Get-Date) `
                    -Detail 'No VCF Operations for Networks endpoint was supplied for this scan.'
            }
            foreach ($appliance in $Endpoint) {
                $parameters.TargetComponent = [String]$appliance.Fqdn
                $session = $null
                try {
                    $credential = [PSCredential]::new([String]$appliance.Username, $appliance.Password)
                    $session = Connect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Context $context -Fqdn $appliance.Fqdn -Credential $credential
                } catch {
                    if ($descriptor.Id -ne 'vcf_networks_certificate_expiration') {
                        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $appliance.Fqdn -Evidence 'Networks login'
                        if ($outage) {
                            New-VcfUpgradePrecheckResult @parameters @outage -CompletedAt (Get-Date)
                            continue
                        }
                        $finding = Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name $component -Fqdn $appliance.Fqdn -Detail $_.Exception.Message
                        $action = "Verify network access and the configured Networks credentials for $($appliance.Fqdn), then rerun the check."
                        if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) {
                            New-VcfUpgradePrecheckResult @parameters -Status Warning -Detail $finding -Remediation $action -CompletedAt (Get-Date)
                        } else {
                            New-VcfUpgradePrecheckResult @parameters -Status Error -Exception $finding -Remediation $action -CompletedAt (Get-Date)
                        }
                        continue
                    }
                }
                try {
                    $rows = @(switch ($descriptor.Id) {
                            'vcf_networks_node_health' {
                                Test-VcfNetworksNodeHealth -Session $session -Credential $credential -IncludeUpgradeStatus:($EnvironmentType -eq 'VCF9.1')
                            }
                            'vcf_networks_certificate_expiration' { Test-VcfNetworksCertificateExpiration -Fqdn $appliance.Fqdn -Session $session -WarningThresholdDays $warningDays }
                            'vcf_networks_recent_backup' { Test-VcfNetworksRecentBackup -EnvironmentType $EnvironmentType -Session $session }
                            'vcf_networks_data_source_health' { Test-VcfNetworksDataSourceHealth -Session $session }
                            'vcf_networks_resource_alert' { Test-VcfNetworksResourceAlert -Session $session }
                        })
                } catch {
                    $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $appliance.Fqdn -Evidence $descriptor.DisplayName
                    if ($outage) {
                        New-VcfUpgradePrecheckResult @parameters @outage -CompletedAt (Get-Date)
                        continue
                    }
                    $finding = "Could not read $($descriptor.DisplayName) from $($appliance.Fqdn). Verify API access and review the appliance health in VCF Operations for Networks."
                    New-VcfUpgradePrecheckResult @parameters -Status Error -Exception $finding -CompletedAt (Get-Date) `
                        -Remediation "Verify that the scan account can read the data for $($descriptor.DisplayName) on $($appliance.Fqdn), then rerun the check."
                    continue
                }
                $status = 'Pass'
                if ($rows.Status -contains 'Fail') { $status = 'Fail' }
                elseif ($rows.Status -contains 'Error') { $status = 'Error' }
                elseif ($rows.Status -contains 'Warning') { $status = 'Warning' }
                elseif ($rows.Count -eq 0 -or @($rows | Where-Object Status -ne 'Skipped').Count -eq 0) { $status = 'Skipped' }
                if ($status -eq 'Skipped') { $parameters.SkipReasonTag = 'No enabled data sources' }
                $certificateImpact = @{}
                if ($descriptor.Id -eq 'vcf_networks_certificate_expiration') {
                    $certificateImpact.Blocking = $rows.Where({ $_.PSTypeNames[0] -eq 'VcfUpgradePrecheck.NetworksUpgradeCertificateOutsideValidity' }).Count -gt 0
                    if ($certificateImpact.Blocking) { $certificateImpact.BlockedUpgradeSteps = @("$component ($($appliance.Fqdn))") }
                }
                $result = New-VcfUpgradePrecheckResult @parameters @certificateImpact -Status $status -Rows $rows -CompletedAt (Get-Date)
                if ($descriptor.Id -eq 'vcf_networks_node_health') {
                    $missingNodes = @($rows.Where({ $_.PSTypeNames[0] -eq 'VcfUpgradePrecheck.NetworksMissingNode' }))
                    if ($missingNodes.Count -gt 0) {
                        $remediation = "Verify the node inventory in Settings > Infrastructure and Support or in VCF Operations Fleet Lifecycle. $($missingNodes.Finding -join ' ')"
                        if ($rows.Where({ $_.Role -in @('Platform', 'Collector') -and $_.Status -in @('Warning', 'Fail') }).Count -gt $missingNodes.Count) {
                            $remediation += " $($result.Remediation)"
                        }
                        $result.Remediation = "$remediation Rerun the check."
                    }
                }
                $result
                $parameters.Remove('SkipReasonTag')
            }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $descriptor.Id
        }
    } finally {
        foreach ($session in $context.AriaOpsForNetworksEndpointConnections.Values) {
            Disconnect-VcfUpgradePrecheckAriaOpsForNetworksEndpoint -Session $session
        }
    }
}
#endregion
