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
#region Upgrade sequence
function Get-VcfUpgradePrecheckOperationsSequenceEvidence {

    <#
        .SYNOPSIS
        Reads the Operations release and records why it is unavailable.
        .DESCRIPTION
        Uses the configured Aria Operations integration for VCF 5 and the VCF 9 run
        identity or explicit Operations connection for VCF 9.
        .PARAMETER Context
        Connected SDDC Manager scan context.
        .PARAMETER Operations
        Configured Operations endpoint and session credential, when supplied.
        .OUTPUTS
        [PSCustomObject] with the endpoint, observed release, parsed version, and finding.
        .EXAMPLE
        Get-VcfUpgradePrecheckOperationsSequenceEvidence -Context $context -Operations $operations
        .NOTES
        Multiple Aria Operations endpoints require an explicit association with the management domain.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [AllowNull()] [PSObject]$Operations
    )

    $evidence = [PSCustomObject]@{ Endpoint = ''; Release = 'Unverified'; Version = $null; Status = 'Error'; Detail = '' }
    try {
        $opsVersion = ''
        if ($Context.Mode -eq 'VCF5') {
            $targets = @(Get-VcfUpgradePrecheckAriaOpsTarget -Context $Context)
            if ($targets.Count -eq 0) {
                $evidence.Status = 'Skipped'
                $evidence.Detail = 'No Aria Operations integration was configured for this scan. Confirm deployment in Aria Suite Lifecycle, if available, or in your environment inventory.'
                return $evidence
            }
            if ($targets.Count -gt 1) {
                $evidence.Status = 'Warning'
                $evidence.Detail = "$($targets.Count) Aria Operations integrations were configured. The check could not determine which one serves the management domain."
                return $evidence
            }
            $evidence.Endpoint = $targets[0].Fqdn
            if ($targets[0].ConnectError) {
                $evidence.Status = 'Warning'
                $evidence.Detail = 'Could not connect to the configured Aria Operations integration. Check connectivity and the scan credentials.'
                return $evidence
            }
            $opsVersion = Get-VcfUpgradePrecheckAriaOpsVersion -Connection $targets[0].Connection
        } else {
            $identity = Get-VcfUpgradePrecheckVcf9RunIdentity
            $evidence.Endpoint = $identity.OperationsFqdn
            $opsVersion = $identity.OperationsVersion
        }
        if (-not $opsVersion -and $Operations.Fqdn) {
            $evidence.Endpoint = $Operations.Fqdn
            if ($Operations.Password -isnot [SecureString]) {
                $evidence.Detail = 'Operations credentials were unavailable for this scan.'
                return $evidence
            }
            $credential = [PSCredential]::new($Operations.Username, $Operations.Password)
            $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $Operations.Fqdn -Credential $credential -AllowInsecureTls:$Context.AllowInsecureTls
            try {
                $opsVersion = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $connection
                Set-VcfUpgradePrecheckVcf9RunIdentity -Product Operations -Fqdn $Operations.Fqdn -Version $opsVersion
            } finally {
                Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection
            }
        }
        if (-not $opsVersion) {
            $evidence.Detail = 'No Operations release was available. Verify the Operations connection for this scan.'
            return $evidence
        }
        $version = $null
        if ($opsVersion -notmatch '^(?:VCF Operations )?(?<version>\d+\.\d+(?:\.\d+){0,2})(?:[\s.-]|$)' -or
            -not [Version]::TryParse($Matches.version, [Ref]$version)) {
            $evidence.Detail = 'Operations returned an unrecognized release.'
            return $evidence
        }
        $evidence.Release = $opsVersion
        $evidence.Version = $version
        $evidence.Status = 'Pass'
        $evidence.Detail = 'Verified'
    } catch {
        $evidence.Detail = 'Could not read the Operations release. Check connectivity and the scan credentials.'
    }
    return $evidence
}
function Get-VcfUpgradePrecheckSequenceCoreInventory {

    <#
        .SYNOPSIS
        Reports available core component versions from the owning SDDC Manager.
        .DESCRIPTION
        Uses the manager's bulk inventory and verified ownership mappings. Manager
        records provide rollout context and can lag the installed product release.
        .PARAMETER Context
        Connected SDDC Manager scan context.
        .PARAMETER LiveVcenter
        Management vCenter whose release was read directly, when available.
        .OUTPUTS
        [PSCustomObject] with the management domain name and component rows.
        .EXAMPLE
        Get-VcfUpgradePrecheckSequenceCoreInventory -Context $context -LiveVcenter 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$LiveVcenter = ''
    )

    try {
        $snapshot = Get-VcfUpgradePrecheckVersionDriftInventory -Context $Context -ErrorAction Stop
        $records = @(Get-VcfUpgradePrecheckVersionDriftRecord -Snapshot $snapshot -ErrorAction Stop)
    } catch {
        Write-LogMessage -Type DEBUG -Message 'SDDC Manager core inventory is unavailable for the upgrade sequence check.'
        return [PSCustomObject]@{
            ManagementDomain = 'Management'
            Rows = @([PSCustomObject]@{
                Domain = ''; Component = 'Core inventory'; Cluster = ''; Endpoint = ''
                Release = 'Unverified'; Evidence = 'Could not read the owning SDDC Manager inventory. Check API access and rerun the scan.'
            })
        }
    }

    $managementDomain = 'Management'
    $management = @($snapshot.AllDomains | Where-Object Type -EQ 'MANAGEMENT')
    if ($management.Count -eq 1) { $managementDomain = "$($management[0].Name) (Management)" }
    $domains = @{}
    foreach ($domain in $snapshot.Domains) {
        $domains[$domain.Id] = if ($domain.Type -eq 'MANAGEMENT') { "$($domain.Name) (Management)" } else { "$($domain.Name) (Workload)" }
    }
    $components = [Ordered]@{ VCENTER = 'vCenter'; NSX = 'NSX Manager'; ESX = 'ESX' }
    $rows = @(
        foreach ($group in @($records | Where-Object { $_.DomainId -in $domains.Keys } | Group-Object DomainId)) {
            foreach ($record in @($group.Group | Sort-Object Component, Cluster, Target)) {
                if (-not $components.Contains($record.Component)) { continue }
                if ($record.Component -eq 'VCENTER' -and $record.Valid -and $LiveVcenter -and $domains[$record.DomainId] -eq $managementDomain -and
                    ([String]$record.Target).TrimEnd('.') -ieq $LiveVcenter.TrimEnd('.')) { continue }
                $valid = $record.Valid
                if ($record.Component -eq 'ESX') { $valid = $record.ManagerIdentityValid }
                [PSCustomObject]@{
                    Domain = $domains[$record.DomainId]; Component = $components[$record.Component]; Cluster = $record.Cluster
                    Endpoint = $record.Target; Release = if ($valid -and $record.Version) { $record.Version } else { 'Unverified' }
                    Evidence = if (-not $valid) { 'SDDC Manager could not establish component ownership.' }
                        elseif (-not $record.Version) { 'SDDC Manager returned no release.' } else { 'SDDC Manager inventory' }
                }
            }
        }
        foreach ($inventoryError in @($snapshot.Errors.Keys | Sort-Object)) {
            [PSCustomObject]@{
                Domain = ''; Component = 'Core inventory'; Cluster = ''; Endpoint = ''
                Release = 'Unverified'; Evidence = "$($inventoryError) inventory: $($snapshot.Errors[$inventoryError])"
            }
        }
    )
    return [PSCustomObject]@{ ManagementDomain = $managementDomain; Rows = $rows }
}
function Get-VcfUpgradePrecheckVcf912PatchOrderGuidance {

    <#
        .SYNOPSIS
        Describes the patch order for a selected VCF 9.1.2 component destination.
        .PARAMETER SourceVersion
        Installed release of a component selected for patching.
        .OUTPUTS
        [String] Patch-order guidance for 9.1.0.x and 9.1.1.x sources.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf912PatchOrderGuidance -SourceVersion '9.1.0.0300'
        .NOTES
        The caller verifies that the component destination is in the 9.1.2 family.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$SourceVersion
    )

    if ($SourceVersion -notmatch '^9\.1\.[01](?:\.\d+)?(?:-\d+)?$') { return '' }

    $guidance = 'For the VCF 9.1.2 patch, update Fleet Lifecycle to 9.1.2 before other components. Use Upgrade All only after meeting the patch prerequisites. If patching VCF Operations, complete that patch with no other lifecycle operations in progress. A software depot patch blocks other patches until it completes.'
    if ($SourceVersion -match '^9\.1\.0(?:[.-]|$)') {
        $guidance = "$guidance For components on 9.1.0.x, patch the hosting VCF Management Services runtime before Identity Broker or Salt RaaS. Patch VCF Automation before the Migration Service Engine."
    }
    return $guidance
}
function Get-VcfUpgradePrecheckVcf912SequenceGuidance {

    <#
        .SYNOPSIS
        Adds release-specific upgrade or patch guidance for the selected destination.
        .PARAMETER Destination
        SDDC Manager destination after resolving latest or accepting an explicit release.
        .PARAMETER ManagerVersion
        Installed release of the owning SDDC Manager.
        .PARAMETER VcfDestinationRelease
        Destination selection used to resolve individual component releases.
        .OUTPUTS
        [String] Planning guidance when the SDDC Manager destination is verified as 9.1.2.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf912SequenceGuidance -Destination '9.1.2.0' -ManagerVersion '9.0.2.0' -VcfDestinationRelease '9.1.2'
        .NOTES
        Guidance leaves the verdict based on live releases.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Destination,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$ManagerVersion,
        [Parameter(Mandatory = $true)] [String]$VcfDestinationRelease
    )

    if ($Destination -notmatch '^9\.1\.2(?:\.\d+)?$') { return '' }
    if ($Destination -eq '9.1.2' -and $VcfDestinationRelease -ne 'latest') {
        $resolvedManager = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family $Destination
        if ($resolvedManager -notmatch '^9\.1\.2(?:\.\d+)?$') { return '' }
    }
    if ($ManagerVersion -match '^(?:5\.2|9\.0)\.\d+(?:\.\d+)?(?:-\d+)?$') {
        $operationsFamily = '9.1.2'
        if ($VcfDestinationRelease -eq 'latest') { $operationsFamily = 'latest' }
        $operationsTarget = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family $operationsFamily
        if ($operationsTarget -match '^9\.1\.2(?:\.\d+)?$') {
            return "For the VCF 9.1.2 upgrade, bring VCF Operations to its resolved destination $operationsTarget before upgrading SDDC Manager."
        }
        return 'Verify the VCF Operations destination for this plan. The VCF 9.1.2 upgrade requires VCF Operations 9.1.2 before SDDC Manager.'
    }
    return Get-VcfUpgradePrecheckVcf912PatchOrderGuidance -SourceVersion $ManagerVersion
}
function Test-VcfSddcOperationsUpgradeSequence {

    <#
        .SYNOPSIS
        Checks the Operations and management-domain upgrade order for VCF 9.1.
        .DESCRIPTION
        Uses direct Operations, SDDC Manager, and management vCenter releases to
        assess ordering. Adds the owning manager's domain inventory for rollout planning.
        Includes planning guidance for a resolved VCF 9.1.2 destination.
        .PARAMETER Context
        Connected SDDC Manager scan context.
        .PARAMETER DisplayName
        Optional result title.
        .PARAMETER Operations
        Configured Operations endpoint and session credential.
        .PARAMETER VcfDestinationRelease
        Selected VCF release or latest.
        .EXAMPLE
        Test-VcfSddcOperationsUpgradeSequence -Context $context -Operations $operations -VcfDestinationRelease '9.1.0'
        .OUTPUTS
        [PSCustomObject] Upgrade sequence finding.
        .NOTES
        Version skew can occur even when the Operations UI shows a completed upgrade.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [AllowNull()] [PSObject]$Operations,
        [Parameter()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'sddc_operations_upgrade_sequence'; TargetComponent = $Context.SddcManagerFqdn
        DisplayName = $DisplayName; Component = 'SDDC Manager'; StartedAt = Get-Date
    }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family 'latest'
    }
    if ($destination -notmatch '^9\.1(?:\.|$)') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF 9.1 target required'
    }
    $managerVersion = ''
    try {
        $managerVersion = Get-VcfUpgradePrecheckVcfVersion -Context $Context
    } catch {
        Write-LogMessage -Type DEBUG -Message 'SDDC Manager did not provide release evidence for the upgrade sequence check.'
    }
    if ($managerVersion -and $managerVersion -notmatch '^(?:5\.2|9\.[01])\.') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'Upgrade source outside scope'
    }
    $operationsEvidence = Get-VcfUpgradePrecheckOperationsSequenceEvidence -Context $Context -Operations $Operations
    $vcenter = ''
    $vcenterVersion = ''
    $vcenterRelease = $null
    $vcenterEvidence = 'Could not identify management vCenter.'
    try {
        $vcenter = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        $vcenterEvidence = 'Could not read the management vCenter release. Check the vCenter connection.'
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
        $service = Get-View -Id 'ServiceInstance' -Server $vcenter -Property Content.About.Version -ErrorAction Stop
        $vcenterVersion = [String]$service.Content.About.Version
        if ($vcenterVersion -and ($vcenterVersion -notmatch '^\d+\.\d+\.\d+(?:\.\d+)?$' -or
                -not [Version]::TryParse($vcenterVersion, [Ref]$vcenterRelease))) {
            $vcenterEvidence = 'Management vCenter returned an unrecognized release.'
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message $vcenterEvidence
    }
    $liveVcenter = if ($vcenterRelease) { $vcenter } else { '' }
    $inventory = Get-VcfUpgradePrecheckSequenceCoreInventory -Context $Context -LiveVcenter $liveVcenter
    $rows = @(
        [PSCustomObject]@{
            Domain = ''; Component = 'VCF Operations'; Cluster = ''; Endpoint = $operationsEvidence.Endpoint
            Release = $operationsEvidence.Release; Evidence = $operationsEvidence.Detail
        }
        [PSCustomObject]@{
            Domain = ''; Component = 'SDDC Manager'; Cluster = ''; Endpoint = $Context.SddcManagerFqdn
            Release = if ($managerVersion) { $managerVersion } else { 'Unverified' }
            Evidence = if ($managerVersion) { 'Verified' } else { 'Could not read the SDDC Manager release. Check the SDDC Manager connection.' }
        }
        [PSCustomObject]@{
            Domain = $inventory.ManagementDomain; Component = 'Management vCenter'; Cluster = ''; Endpoint = $vcenter
            Release = if ($vcenterRelease) { $vcenterVersion } else { 'Unverified' }
            Evidence = if ($vcenterRelease) { 'Verified' } else { $vcenterEvidence }
        }
        $inventory.Rows
    )
    $minimum = [Version]'9.1'
    $managerAtTarget = $managerVersion -match '^9\.1\.'
    $vcenterAtTarget = $vcenterRelease -ge $minimum
    $skipReasonTag = ''
    $blockedUpgradeSteps = @()
    if ($operationsEvidence.Version -and $operationsEvidence.Version -lt $minimum -and ($managerAtTarget -or $vcenterAtTarget)) {
        $status = 'Fail'
        $blockedUpgradeSteps = @('SDDC Manager upgrade')
        if ($managerVersion -and -not $managerAtTarget -and $vcenterAtTarget) {
            $blockedUpgradeSteps += 'management vCenter upgrade'
        }
        $detail = 'VCF Operations is still below 9.1 after SDDC Manager or management vCenter reached 9.1.'
    } elseif ($managerVersion -and -not $managerAtTarget -and $vcenterAtTarget) {
        $status = 'Fail'
        $blockedUpgradeSteps = @('management vCenter upgrade')
        $detail = 'Management vCenter is on 9.1 or later but SDDC Manager is still on an earlier release.'
    } elseif (-not $managerVersion -or -not $vcenterRelease) {
        $status = 'Error'
        $detail = "Verify the missing live releases listed below before proceeding to VCF $destination."
    } elseif ($operationsEvidence.Status -eq 'Skipped') {
        $status = 'Warning'
        if ($managerVersion -match '^5\.2\.' -and -not $vcenterAtTarget) {
            $status = 'Skipped'
            $skipReasonTag = 'Confirm Operations deployment'
        }
        $detail = 'Confirm whether Aria Operations is deployed. If present, configure its scan integration and verify its upgrade path to VCF Operations 9.1. If absent, plan to deploy VCF Operations 9.1 before proceeding with the SDDC lifecycle workflow. Without Aria Suite Lifecycle inventory, confirm other Aria components separately.'
    } elseif (-not $operationsEvidence.Version) {
        $status = $operationsEvidence.Status
        $detail = 'Verify which Operations instance serves this environment and confirm its release before proceeding with the SDDC lifecycle workflow. See the Operations evidence below.'
    } elseif ($operationsEvidence.Version -lt $minimum) {
        $status = 'Warning'
        $detail = 'Operations is below 9.1. Upgrade the existing Operations instance to VCF Operations 9.1 before SDDC Manager.'
    } elseif (-not $managerAtTarget) {
        $status = 'Pass'
        $detail = 'Operations has reached 9.1. Confirm the supported SDDC Manager upgrade path and continue in the VCF lifecycle workflow.'
    } else {
        $status = 'Pass'
        $detail = 'The verified releases are consistent with the Operations, SDDC Manager, and management vCenter prerequisites. Review the domain inventory and lifecycle plan before continuing.'
    }
    $guidance = Get-VcfUpgradePrecheckVcf912SequenceGuidance -Destination $destination -ManagerVersion $managerVersion -VcfDestinationRelease $VcfDestinationRelease
    if ($guidance) { $detail = "$detail $guidance" }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -BlockedUpgradeSteps $blockedUpgradeSteps -SkipReasonTag $skipReasonTag -Rows $rows -CompletedAt (Get-Date) -Detail $detail `
        -RowsCaption 'SDDC Manager inventory can lag installed releases.'
}
#endregion Upgrade sequence
