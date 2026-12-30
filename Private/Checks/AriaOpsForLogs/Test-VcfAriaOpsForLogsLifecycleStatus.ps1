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
#region AriaOpsForLogs
function Test-VcfAriaOpsForLogsLifecycleStatus {

    <#
        .SYNOPSIS
        Identifies the migration or upgrade path for each configured Aria Operations for Logs source.
        .DESCRIPTION
        Reports the documented migration action for legacy Logs moving to VCF 9.0 or 9.1.
        For other appliance upgrade paths, requires a verdict for the exact release pair.
        Warns when version evidence or an exact upgrade path is unavailable.
        .PARAMETER Context
        The VcfUpgradePrecheck context containing the Logs endpoints.
        .PARAMETER DisplayName
        Optional friendly name for the check result.
        .PARAMETER VcfDestinationRelease
        The target VCF release, release family, or latest as shown in the VCF target selector.
        .EXAMPLE
        Test-VcfAriaOpsForLogsLifecycleStatus -Context (New-VcfUpgradePrecheckContext) -VcfDestinationRelease '9.1.1'
        .NOTES
        A documented migration route identifies the next action. Transfer eligibility and target readiness require separate verification.
        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per configured source, or one Skipped result.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $checkId = 'aria_ops_for_logs_lifecycle_status'
    $component = 'Aria Operations for Logs'
    $startedAt = Get-Date
    $targets = @(Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context)
    $resultParameters = @{ CheckId = $checkId; Component = $component; StartedAt = $startedAt; DisplayName = $DisplayName }
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultParameters -Status Skipped -Detail 'No Logs source endpoint is configured.' `
            -SkipReasonTag "$component not deployed" -CompletedAt (Get-Date)
    }

    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family latest
    }
    $destinationVersion = $null
    $null = [Version]::TryParse($destination, [Ref]$destinationVersion)
    $hasDestination = $destinationVersion -and $destinationVersion.Build -ge 0
    $matrixDestination = $null
    if ($hasDestination -and ($destinationVersion.Major -lt 9 -or ($destinationVersion.Major -eq 9 -and $destinationVersion.Minor -eq 0))) {
        $matrixDestination = $destination
        if ($VcfDestinationRelease -eq 'latest' -or $destinationVersion.Revision -lt 0) {
            $matrixDestination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VRLI -Family ($destinationVersion.ToString(3))
        }
    }

    if ($targets.Count -gt 1 -and [String]::IsNullOrWhiteSpace($DisplayName)) {
        $DisplayName = (Get-VcfUpgradePrecheckCatalog)[$checkId].displayName
    }
    foreach ($target in $targets) {
        $resultParameters.DisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $resultParameters.TargetComponent = $target.Fqdn
        if (-not $hasDestination) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Warning -Detail "Could not resolve VCF target '$VcfDestinationRelease'. Select an explicit supported VCF release and rerun the check." -CompletedAt (Get-Date)
            continue
        }
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Warning -Detail 'Could not connect to the Logs source to read its version.' -Remediation "Verify network access and the configured Logs credentials for $($target.Fqdn), then rerun the check." `
                -CompletedAt (Get-Date)
            continue
        }

        try {
            $installed = Get-VcfUpgradePrecheckAriaOpsForLogsVersion -Session $target.Session -ErrorAction Stop
        } catch {
            New-VcfUpgradePrecheckResult @resultParameters -Status Error -Detail 'Could not read the Logs source version.' -Remediation "Verify that the scan account can read the installed Logs version on $($target.Fqdn), then rerun the check." `
                -Exception $_.Exception.Message -CompletedAt (Get-Date)
            continue
        }
        $sourceVersion = $null
        if (-not [Version]::TryParse(($installed -replace '-[0-9]+$', ''), [Ref]$sourceVersion) -or $sourceVersion.Build -lt 0) {
            New-VcfUpgradePrecheckResult @resultParameters -Status Warning -Remediation "Verify that the scan account can read the installed Logs version on $($target.Fqdn), then rerun the check." `
                -Detail 'The Logs source returned an empty or invalid version. Verify the installed release and rerun the check.' -CompletedAt (Get-Date)
            continue
        }

        $status = 'Warning'
        $migrationSteps = ''
        $criteriaParameters = @{}
        $action = "VCF Upgrade PreCheck could not verify an upgrade or migration path from Aria Operations for Logs $installed to VCF $destination. Check Broadcom's guidance for the installed and target releases."
        if ($sourceVersion.Major -eq 8 -and $destinationVersion.Major -eq 9 -and $destinationVersion.Minor -eq 1) {
            $action = "Moving to VCF $destination requires a log transfer."
            $migrationSteps = 'Enable Log Management in VCF Operations, transfer the logs, and verify the cutover before decommissioning the source.'
        } elseif ($sourceVersion.Major -eq 8 -and $sourceVersion.Minor -eq 18 -and $destinationVersion.Major -eq 9 -and $destinationVersion.Minor -eq 0) {
            $action = "Moving to VCF $destination requires a new Logs deployment."
            $migrationSteps = 'Deploy VCF Operations for Logs 9.0, keep the source available for historical logs, move integrations, and transfer the logs.'
        } elseif ($matrixDestination) {
            $criteriaParameters.ValidationCriteria = Format-VcfUpgradePrecheckAriaUpgradeCriteria -Component $component -InteropComponent VRLI `
                -InstalledVersion $installed -DestinationVersion $matrixDestination
            try {
                $verdict = Get-VcfUpgradePrecheckInteropMatrixCompatibilityVerdict -Component VRLI -InstalledVersion $installed -DestinationVersion $matrixDestination -ErrorAction Stop
            } catch {
                $verdict = $null
                $status = 'Error'
                Write-LogMessage -Type WARNING -Message "Could not read the Logs Interoperability Matrix for ${installed} to ${matrixDestination}: $($_.Exception.Message)"
            }
            if ($verdict -eq 'Compatible') {
                $status = 'Pass'
                $action = "You can upgrade directly from Aria Operations for Logs $installed to $matrixDestination."
            } elseif ($verdict -eq 'Incompatible') {
                $status = 'Fail'
                $action = "The direct upgrade from Aria Operations for Logs $installed to $matrixDestination is unsupported. Check the Broadcom Product Interoperability Matrix for a supported path."
            }
        }

        $row = [PSCustomObject]@{ InstalledVersion = $installed; DestinationVersion = $destination; Status = $status; Action = $action }
        $result = New-VcfUpgradePrecheckResult @resultParameters @criteriaParameters -Status $status -Detail $action -Rows @($row) -CompletedAt (Get-Date)
        if ($status -ne 'Pass') {
            $result.Remediation = Get-VcfUpgradePrecheckAriaUpgradeRemediation -DestinationVersion ($matrixDestination ?? $destination) `
                -UpgradeSteps $migrationSteps -References $result.Remediation
        }
        $result
    }
}
#endregion
