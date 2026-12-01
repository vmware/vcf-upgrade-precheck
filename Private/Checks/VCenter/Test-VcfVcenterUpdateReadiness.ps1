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
#region vCenter update and migration readiness
function Get-VcfUpgradePrecheckVcenterMigrationStatus {
    <#
        .SYNOPSIS
        Reads the current migration upgrade status for the selected vCenter.
        .DESCRIPTION
        Uses the lifecycle endpoint on 8.0 Update 3 and the Automation API on 9.x.
        .PARAMETER Context
        Active scan context and TLS policy.
        .PARAMETER Server
        Connected owning vCenter.
        .PARAMETER SourceVersion
        Current vCenter version observation.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterMigrationStatus -Context $context -Server 'vc.example.com' -SourceVersion '8.0.3'
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$SourceVersion
    )

    if ($SourceVersion -match '^9\.\d+\.\d+(?:[.\-]|$)') {
        return Invoke-VcenterLcmDeploymentMigrationUpgradeStatusGet -Server $Server -ErrorAction Stop
    }
    if ($SourceVersion -notmatch '^8\.0\.3(?:[.\-]|$)') {
        throw [NotSupportedException]::new('Could not identify an applicable vCenter migration status endpoint.')
    }

    $credential = $null
    if ($Server -ieq $Context.ManagementVCenterFqdn) { $credential = $Context.VCenterRootCredential }
    if ($null -eq $credential) {
        $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Server
    }

    $endpoint = [UriBuilder]::new('https', $Server, 443, '/lcm/rest/vcenter/lcm/deployment/migration-upgrade/status').Uri
    $result = Invoke-RestMethod -Uri $endpoint -Method Get -Credential $credential -Authentication Basic -MaximumRedirection 0 `
        -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
    if ($null -ne $result.PSObject.Properties['value']) { $result = $result.value }
    return [PSCustomObject]@{ Status = $result.status; CurrentState = $result.current_state; DesiredState = $result.desired_state }
}
function Get-VcfUpgradePrecheckVcenterUpdateStateRow {
    <#
        .SYNOPSIS
        Classifies the appliance update or migration observation.
        .PARAMETER Evidence
        One update status response.
        .PARAMETER Operation
        Appliance patching or migration upgrade.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $status -Operation Migration
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateSet('Appliance', 'Migration')] [String]$Operation
    )

    $row = [PSCustomObject]@{ Operation = 'Appliance update'; State = 'Unknown'; Status = 'Fail'; Detail = 'Could not verify the appliance update state. Review update status in the vCenter appliance management interface.' }
    if ($Operation -eq 'Appliance') {
        $state = [String]$Evidence.State
        if ($state -ceq 'UP_TO_DATE') {
            $row.State = $state
            $row.Status = 'Pass'
            $row.Detail = 'The appliance reports no update in progress.'
        } elseif ($state -cin @('STAGE_IN_PROGRESS', 'INSTALL_IN_PROGRESS', 'ROLLBACK_IN_PROGRESS', 'INSTALL_FAILED', 'UPDATES_PENDING', 'ROLLBACK_FAILED', 'ROLLBACK_SUCCEEDED')) {
            $row.State = $state
            $row.Detail = 'The appliance update is active or has an unresolved update state. Finish or resolve the existing operation before starting a migration upgrade.'
        }
        return $row
    }

    $row.Operation = 'Reduced Downtime Upgrade'
    $row.Detail = 'Could not verify the migration status. Check lifecycle permissions for the connected account and review the existing upgrade in vCenter.'
    $state = [String]$Evidence.Status
    $phase = [String]$Evidence.CurrentState
    $knownPhases = @('', 'CANCELED', 'CANCELING', 'INITIALIZED', 'INITIALIZING', 'PREPARED', 'PREPARING', 'STAGED', 'STAGING', 'SWITCHOVER', 'UPGRADED')
    if ($state -cnotin @('PENDING', 'RUNNING', 'BLOCKED', 'SUCCEEDED', 'FAILED', 'CANCELED') -or $phase -cnotin $knownPhases) { return $row }

    $row.State = $state
    if ($state -cin @('RUNNING', 'BLOCKED') -or
        ($state -ceq 'FAILED' -and $Evidence.DesiredState -ceq 'CANCELED') -or
        ($state -cin @('PENDING', 'SUCCEEDED') -and $phase -cnotin @('', 'CANCELED', 'UPGRADED'))) {
        $row.Detail = 'An existing migration can block the next upgrade. Review its status and resolve the current operation before retrying.'
    } elseif ($state -ceq 'FAILED') {
        $row.Status = 'Warning'
        $row.Detail = 'The previous migration failed. Review its failure before retrying.'
    } else {
        $row.Status = 'Pass'
        $row.Detail = 'vCenter reports no active migration upgrade.'
    }
    return $row
}
function Get-VcfUpgradePrecheckVcenterPatcherVersionFinding {
    <#
        .SYNOPSIS
        Compares the source vCenter lifecycle component with the selected migration destination.
        .PARAMETER Context
        Current connection and TLS policy.
        .PARAMETER Server
        Owning vCenter.
        .PARAMETER Target
        Resolved target vCenter release.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterPatcherVersionFinding -Context $context -Server 'vc.example.com' -Target '9.1.0.0100'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$Target
    )

    $row = [PSCustomObject]@{ Operation = 'Migration lifecycle component'; State = 'Not verified'; Status = 'Warning'; Detail = 'Confirm the installed vCenter lifecycle component version and exact target build before retrying Reduced Downtime Upgrade.' }
    try {
        $credential = $null
        if ($Server -ieq $Context.ManagementVCenterFqdn) { $credential = $Context.VCenterRootCredential }
        if ($null -eq $credential) {
            $credential = Get-VcfUpgradePrecheckVCenterCollectionCredential -Context $Context -Fqdn $Server
        }
        $endpoint = [UriBuilder]::new('https', $Server, 443, '/lcm/rest/vcenter/lcm/patcher/version').Uri
        $reply = Invoke-RestMethod -Uri $endpoint -Method Get -Credential $credential -Authentication Basic -MaximumRedirection 0 `
            -SkipCertificateCheck:$Context.AllowInsecureTls -TimeoutSec 30 -ErrorAction Stop
        $installed = $null
        $targetVersion = $null
        if (-not [Version]::TryParse([String]$reply.version, [Ref]$installed) -or
            -not [Version]::TryParse($Target, [Ref]$targetVersion)) { return $row }

        $row.State = $installed.ToString()
        if ([String]$reply.build_number -match '^[0-9]+$') { $row.State += " (build $($reply.build_number))" }
        if ($installed -lt [Version]'9.1') {
            $row.Status = 'Pass'
            $row.Detail = 'The installed lifecycle component is below 9.1.'
        } elseif ($installed -ne $targetVersion) {
            $row.Detail = "The lifecycle component is already on $installed and the resolved target is $Target. Verify the exact bundle version before retrying Reduced Downtime Upgrade."
        } else {
            $row.Detail = "The lifecycle component reports release $installed. Confirm its build matches the selected upgrade bundle."
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Could not read the installed vCenter lifecycle component version.'
    }
    return $row
}
function Test-VcfVcenterUpdateReadiness {
    <#
        .SYNOPSIS
        Checks for vCenter operations that can conflict with an upgrade.
        .PARAMETER Context
        Active scan context and vCenter scope.
        .PARAMETER DisplayName
        Optional report label.
        .PARAMETER VcfDestinationRelease
        Selected VCF destination release.
        .EXAMPLE
        Test-VcfVcenterUpdateReadiness -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $target = ''
    if ($Context.Mode -in 'VCF5', 'VCF9' -and ($VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^9\.1(?:\.|$)')) {
        $target = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VCENTER -Family $VcfDestinationRelease
    }
    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_update_readiness' -Area 'vCenter' -DisplayName $DisplayName -Body {
        Param($Context, $VCenterFqdn)
        $update = @()
        try { $update = @(Invoke-GetUpdate -Server $VCenterFqdn -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter appliance update state.' }

        $version = @()
        try { $version = @(Invoke-GetSystemVersion -Server $VCenterFqdn -ErrorAction Stop) }
        catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter source version for migration status.' }

        $migration = @()
        if ($version.Count -eq 1) {
            try {
                $migration = @(Get-VcfUpgradePrecheckVcenterMigrationStatus -Context $Context -Server $VCenterFqdn -SourceVersion ([String]$version[0].Version))
            } catch { Write-LogMessage -Type DEBUG -Message 'Could not read the vCenter migration upgrade state.' }
        }

        $rows = @(
            Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $(if ($update.Count -eq 1) { $update[0] }) -Operation Appliance
            Get-VcfUpgradePrecheckVcenterUpdateStateRow -Evidence $(if ($migration.Count -eq 1) { $migration[0] }) -Operation Migration
            if ($target -match '^9\.1(?:\.|$)' -and $version.Count -eq 1 -and $version[0].Version -match '^(8\.0\.3|9\.0\.\d+)(?:[.-]|$)') {
                Get-VcfUpgradePrecheckVcenterPatcherVersionFinding -Context $Context -Server $VCenterFqdn -Target $target
            }
        )
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        elseif ('Warning' -in $rows.Status) { $status = 'Warning' }
        return [PSCustomObject]@{ Status = $status; Detail = 'Review the appliance update and migration status before starting another upgrade.'; Rows = $rows }
    }
}
#endregion
