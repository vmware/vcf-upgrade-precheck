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
function Test-VcfNsxtComputeManagerStatus {

    <#
        .SYNOPSIS
        Checks that every NSX Manager compute manager (vCenter registration) is registered and connected.

        .DESCRIPTION
        Queries GET /api/v1/fabric/compute-managers to list compute managers, then per-manager GET
        /api/v1/fabric/compute-managers/{id}/status (NSX Manager fabric API) to evaluate health.
        Passes only if every compute manager's registration_status is "registered" (case-insensitive)
        AND connection_status is "up" (case-insensitive); known nonready states fail. Unknown states report Fail.
        Follows every inventory page. Missing identities or status evidence report Fail.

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
    $checkId = 'nsxt_compute_manager_status'

    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $computeManagers = @(Get-VcfUpgradePrecheckNsxManagerPagedResult -Context $Context -Server $nsxFqdn -Path '/api/v1/fabric/compute-managers' -ReuseTopology)
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if ($computeManagers.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -TargetComponent $nsxFqdn -Detail 'No compute managers are registered with NSX Manager.' -SkipReasonTag 'no compute managers' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $notHealthy = [System.Collections.Generic.List[String]]::new()
    $unavailable = [System.Collections.Generic.List[String]]::new()
    $rows = [System.Collections.Generic.List[Object]]::new()
    $registrationStates = @('REGISTERED', 'UNREGISTERED', 'REGISTERING', 'REGISTERED_WITH_ERRORS')
    $connectionStates = @('UP', 'DOWN', 'CONNECTING')
    foreach ($cm in $computeManagers) {
        $identity = [String]$cm.display_name
        if ([String]::IsNullOrWhiteSpace($identity)) { $identity = [String]$cm.id }
        try {
            if ([String]::IsNullOrWhiteSpace([String]$cm.id)) { throw [System.InvalidOperationException]::new('Compute manager identity is missing.') }
            $id = [Uri]::EscapeDataString([String]$cm.id)
            $status = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $nsxFqdn -Path "/api/v1/fabric/compute-managers/$id/status"
            $registrationStatus = ([String]$status.registration_status).Trim()
            $connectionStatus = ([String]$status.connection_status).Trim()
            if ($registrationStatus -notin $registrationStates -or $connectionStatus -notin $connectionStates) {
                throw [System.InvalidOperationException]::new('Compute manager registration or connection state is unavailable.')
            }
            $state = 'Pass'
            if ($registrationStatus -ine 'registered' -or $connectionStatus -ine 'up') {
                $state = 'Fail'
                $notHealthy.Add("${identity}: registration=$registrationStatus, connection=$connectionStatus")
            }
            $rows.Add([PSCustomObject]@{ ComputeManager = $identity; Registration = $registrationStatus; Connection = $connectionStatus; Status = $state })
        } catch {
            $unavailable.Add($identity)
            $rows.Add([PSCustomObject]@{ ComputeManager = $identity; Registration = ''; Connection = ''; Status = 'Fail' })
        }
    }

    if ($notHealthy.Count -gt 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $nsxFqdn -Detail "Compute manager(s) not healthy: $($notHealthy -join '; ')" -Rows $rows.ToArray() `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if ($unavailable.Count -gt 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $nsxFqdn `
            -Detail 'Compute manager identity or status could not be verified; review the Fail rows.' -Rows $rows.ToArray() `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
        -TargetComponent $nsxFqdn -Detail "Checked $($computeManagers.Count) compute manager(s); all are registered and connected." -Rows $rows.ToArray() `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
