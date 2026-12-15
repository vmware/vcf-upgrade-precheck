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
function Test-VcfVcenterDetectHcxplugin {

    <#
        .SYNOPSIS
        Detects whether the HCX plugin is registered as a vCenter extension.

        .DESCRIPTION
        Discovers whether the HCX plugin is registered as a vCenter extension using the
        Get-VcfUpgradePrecheckVCenterExtension wrapper (see Private/InventoryHelpers.ps1). Matches
        extensions whose Key or Description contains "hcx" (case-insensitive substring, not a
        hardcoded exact key). Reports Skipped (not Fail) when absent, since HCX not being present
        is a normal, valid environment state.

        When present, the registered extension's Version is parsed and compared against 9.1:
        Pass (no action needed) when already at or above 9.1, Warning when below 9.1 (HCX must be
        reviewed before upgrading to VCF 9.1), and Warning with a "verify manually"
        remediation when the version string cannot be parsed as a [Version] - erring toward
        surfacing the requirement rather than silently passing an unrecognized version string.
        Remediation distinguishes supported on-premises upgrades from VMware Cloud on AWS
        pairing constraints. Extension registration does not prove Service Mesh readiness.

        New-VcfUpgradePrecheckResult (via New-VcfUpgradePrecheckPerDomainResult) falls back to the catalog's
        remediation text whenever a result's Remediation isn't explicitly set, regardless of that
        result's own Status - so relying on that fallback here would leak the HCX-9.1 remediation
        onto Skipped/Pass outcomes too. Remediation is therefore set explicitly per outcome after
        New-VcfUpgradePrecheckPerDomainResult returns, populated only for outcomes that actually need it.

        Iterates selected vCenters attached to SDDC Manager (Get-VcfUpgradePrecheckExecutionVCenterFqdn) and
        turns the per-vCenter outcomes into one result per vCenter domain via
        New-VcfUpgradePrecheckPerDomainResult.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'vcenter_detect_hcxplugin'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $blocking = Get-VcfUpgradePrecheckBlockingStatusFromCatalog -CheckId $checkId
    $validationCriteria = $catalogEntry.validationCriteria
    $remediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $Context.Mode
    $minimumSupportedVersion = [Version]'9.1'

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vCenter -Status Error `
            -Remediation 'Review the target discovery error and verify the selected vCenter targets in the scan setup. Rerun the check.' `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $extensions = Get-VcfUpgradePrecheckVCenterExtension -Context $Context -Server $vcenterFqdn
            $hcxExtension = $extensions | Where-Object {
                $_.Key -match 'hcx' -or $_.Description.Label -match 'HCX'
            } | Select-Object -First 1

            if (-not $hcxExtension) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Skipped'; Detail = 'HCX plugin is not registered as a vCenter extension.'; SkipReasonTag = 'HCX not installed'; Blocking = $blocking; Rows = @(); Remediation = $null }
            } else {
                $rows = @([PSCustomObject]@{
                    Key = $hcxExtension.Key
                    Description = $hcxExtension.Description.Label
                    Version = $hcxExtension.Version
                })
                $parsedVersion = $null
                $versionParsed = [Version]::TryParse($hcxExtension.Version, [Ref]$parsedVersion)

                if ($versionParsed -and $parsedVersion -ge $minimumSupportedVersion) {
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Pass'; Detail = "HCX plugin detected: extension key `"$($hcxExtension.Key)`", version $($hcxExtension.Version) (meets the HCX 9.1 minimum required for VCF 9.1)."; Blocking = $blocking; Rows = $rows; Remediation = $null }
                } elseif ($versionParsed) {
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Warning'; Detail = "HCX plugin detected: extension key `"$($hcxExtension.Key)`", version $($hcxExtension.Version) (below the HCX 9.1 minimum required for VCF 9.1)."; Blocking = $blocking; Rows = $rows; Remediation = $remediation }
                } else {
                    $versionAction = 'In HCX Manager, verify the installed release against the HCX 9.1 minimum and check that its pairing supports the target vCenter release. Verify the registered extension version, then rerun the check.'
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Warning'; Detail = "HCX extension `"$($hcxExtension.Key)`" reports unrecognized version `"$($hcxExtension.Version)`"."; Blocking = $blocking; Rows = $rows; Remediation = $versionAction }
                }
            }
        } catch {
            $collectionAction = "Review the collection error for $vcenterFqdn. Verify the vCenter connection and read access to its extension inventory, then rerun the check."
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Error'; Detail = $_.Exception.Message; Blocking = $blocking; Rows = @(); Remediation = $collectionAction }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    $results = New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId -Area vCenter `
        -ValidationCriteria $validationCriteria -StartedAt $startedAt -DisplayName $displayName

    foreach ($result in $results) {
        $outcomeRemediation = ($outcomes | Where-Object { $_.VCenterFqdn -eq $result.TargetComponent } | Select-Object -First 1).Remediation
        $result.Remediation = $outcomeRemediation
    }

    return $results
}
