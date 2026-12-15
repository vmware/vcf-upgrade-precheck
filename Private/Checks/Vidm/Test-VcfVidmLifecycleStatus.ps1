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
#region Vidm
function Test-VcfVidmLifecycleStatus {
    <#
        .SYNOPSIS
        Reports the required data migration from vIDM to VCF Identity Broker (VIDB).
        .DESCRIPTION
        Reads each configured vIDM instance's installed version and reports the migration action.
        Resolves the release-aligned VIDB destination from its shipped JSON snapshot.
        Unavailable source or target evidence leaves migration readiness unverified.
        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.
        .PARAMETER DisplayName
        Optional friendly display name for the check result.
        .PARAMETER VcfDestinationRelease
        Exact destination release, release family, or latest.
        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per configured vIDM instance.
        .EXAMPLE
        Test-VcfVidmLifecycleStatus -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease '9.1.0'
        .NOTES
        Skipped when vIDM is absent. This read-only check does not perform a migration.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $component = 'VMware Identity Manager (vIDM)'
    $resultArgs = @{ CheckId = 'vidm_lifecycle_status'; Component = $component; StartedAt = (Get-Date) }
    $targets = @(Get-VcfUpgradePrecheckVidmTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -DisplayName $DisplayName `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" -CompletedAt (Get-Date)
    }

    $destinationVersion = $null
    try {
        if ($VcfDestinationRelease -eq 'latest' -or $VcfDestinationRelease -match '^\d+\.\d+\.\d+$') {
            $destinationVersion = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VIDB -Family $VcfDestinationRelease -ErrorAction Stop
        } elseif (Test-VcfUpgradePrecheckInteropMatrixVersionPublished -ProductId 1956 -Version $VcfDestinationRelease -ErrorAction Stop) {
            $destinationVersion = $VcfDestinationRelease
        }
    } catch {
        Write-LogMessage -Type WARNING -Message "Could not resolve the VIDB migration target for ${VcfDestinationRelease}: $($_.Exception.Message)"
    }
    $detail = 'There is no direct data upgrade path from VMware Identity Manager (vIDM) to VCF Identity Broker (VIDB).'
    $status = 'Error'
    $phase = 'Identity migration'
    if ($destinationVersion -match '^9\.1\.' -and $Context.Mode -eq 'VCF5') {
        $phase = 'Day 2 for the supported Aria Automation in-place upgrade route'
    }
    if ($destinationVersion) {
        $detail = "$detail Plan the data migration to release-aligned VIDB $destinationVersion for destination $VcfDestinationRelease. Phase: $phase. Verify source eligibility against the native migration requirements."
        $status = 'Warning'
    } else {
        $detail = "$detail Perform a data migration to the release-aligned VIDB version. Could not resolve the VIDB target for destination $VcfDestinationRelease from the shipped JSON; refresh interoperability data and confirm the target before migration."
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = $DisplayName
        if ($targets.Count -gt 1) { $resultDisplayName = "$DisplayName ($($target.Name))" }
        $targetArgs = @{ TargetComponent = $target.Fqdn; DisplayName = $resultDisplayName }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @resultArgs @targetArgs -Status Error -Detail $detail -Remediation "Verify network access and the configured VMware Identity Manager credentials for $($target.Fqdn), then rerun the check." `
                -Exception $target.ConnectError -CompletedAt (Get-Date)
            continue
        }
        try {
            $installedVersion = Get-VcfUpgradePrecheckVidmVersion -Session $target.Session -ErrorAction Stop
            if ([String]::IsNullOrWhiteSpace($installedVersion)) {
                throw [System.InvalidOperationException]::new('VMware Identity Manager did not report its installed release.')
            }
        } catch {
            New-VcfUpgradePrecheckResult @resultArgs @targetArgs -Status Error -Detail $detail `
                -Remediation "Verify that the scan account can read the installed VMware Identity Manager version on $($target.Fqdn), then rerun the check." `
                -Exception "Failed to query $component for its version: $($_.Exception.Message)" -CompletedAt (Get-Date)
            continue
        }
        $row = [PSCustomObject]@{
            Component = $component; Target = $target.Fqdn; InstalledVersion = $installedVersion
            MigrationTargetComponent = 'VCF Identity Broker (VIDB)'; MigrationTargetVersion = $destinationVersion
            MigrationPhase = $phase; ReadyforUpgrade = $false; FailureReason = $detail
        }
        New-VcfUpgradePrecheckResult @resultArgs @targetArgs -Status $status -Detail $detail -Rows @($row) -CompletedAt (Get-Date)
    }
    return @($results)
}
#endregion
