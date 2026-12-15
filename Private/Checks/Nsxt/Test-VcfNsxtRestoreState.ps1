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
#region NsxtRestoreState
function Test-VcfNsxtRestoreState {
    <#
        .SYNOPSIS
        Checks that no NSX cluster restore is active.
        .DESCRIPTION
        Reads GET /api/v1/cluster/restore/status. Running and suspended states fail, matching VCF.
        INITIAL, SUCCESS, FAILED, and ABORTED are known inactive states. This check evaluates active
        restore activity, not backup recoverability or the success of a previous restore.
        Missing or unknown status reports Fail. No restore action is performed.
        .PARAMETER Context
        The current NSX environment and credentials.
        .PARAMETER DisplayName
        Optional result display name.
        .OUTPUTS
        [PSObject] NSX restore readiness result.
        .EXAMPLE
        Test-VcfNsxtRestoreState -Context (New-VcfUpgradePrecheckContext)
        .NOTES
        Uses the Manager API GlobalRestoreStatus enum and the pinned VCF active-state list.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_restore_state' -DisplayName $DisplayName -Body {
        Param ($Context, $NsxFqdn)
        $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $NsxFqdn -Path '/api/v1/cluster/restore/status'
        $state = ([String]$response.status.value).Trim().ToUpperInvariant()
        $activeStates = @('RUNNING', 'SUSPENDED', 'SUSPENDED_BY_USER', 'SUSPENDED_FOR_USER_ACTION')
        $inactiveStates = @('INITIAL', 'SUCCESS', 'FAILED', 'ABORTED')
        $status = 'Fail'
        $detail = "NSX restore state is missing or unknown: '$state'."
        if ($state -in $activeStates) {
            $detail = "An NSX restore is active ($state). Complete or resolve it before upgrading."
        } elseif ($state -in $inactiveStates) {
            $status = 'Pass'
            $detail = "No active NSX restore is reported (state: $state). Backup recoverability is evaluated by NSX Manager Backup History."
        }
        $rows = @([PSCustomObject]@{ RestoreState = $state; Status = $status })
        $outcome = [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = $rows }
        if ($state -notin ($activeStates + $inactiveStates)) {
            $outcome | Add-Member -NotePropertyName Remediation -NotePropertyValue 'Verify restore status in NSX Manager. Restore API access to the restore status and rerun the check before upgrading.'
        }
        return $outcome
    }
}
#endregion
