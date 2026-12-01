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
#region Aria

function Get-VcfUpgradePrecheckVrslcmServiceRow {

    <#
        .SYNOPSIS
        Converts the Aria Suite Lifecycle health status response into one row per service.

        .PARAMETER Health
        The object returned by GET /lcm/health/api/v2/status. Each property is a service name whose
        value is its state; only 'UP' is healthy.

        .OUTPUTS
        [Object[]] Rows with Service, State, and Status ('Pass'/'Fail') properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Health
    )

    if (-not $Health) { return @() }

    return @($Health.PSObject.Properties | ForEach-Object {
        [PSCustomObject]@{
            Service = $_.Name
            State   = [String]$_.Value
            Status  = if ([String]$_.Value -eq 'UP') { 'Pass' } else { 'Fail' }
        }
    })
}
function Test-VcfVrslcmApplianceHealth {

    <#
        .SYNOPSIS
        Checks the Aria Suite Lifecycle (vRSLCM) appliance service health.

        .DESCRIPTION
        Calls Invoke-VcfUpgradePrecheckVrslcmApi against '/lcm/health/api/v2/status' using the
        connection from Get-VcfUpgradePrecheckVrslcmConnection. The call is read-only.

        Outcome behavior:
        - Skipped: Aria Suite Lifecycle is not deployed in the environment.
        - Fail: The connection or the API call fails, the health response lists no services, or any
          reported service state is not 'UP'.
        - Pass: All services are 'UP'.

        Rows list each service and its state.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject] A single VcfUpgradePrecheck.Result object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'vrslcm_appliance_health'

    try {
        $connection = Get-VcfUpgradePrecheckVrslcmConnection -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    if (-not $connection) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail 'Aria Suite Lifecycle is not deployed in this environment.' -SkipReasonTag 'vRSLCM not deployed' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $health = Invoke-VcfUpgradePrecheckVrslcmApi -Connection $connection -Path '/lcm/health/api/v2/status'
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $connection.Fqdn `
            -Exception (ConvertTo-VcfUpgradePrecheckFriendlyVrslcmError -Fqdn $connection.Fqdn -ErrorMessage $_.Exception.Message) `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $serviceRows = @(Get-VcfUpgradePrecheckVrslcmServiceRow -Health $health)
    if ($serviceRows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $connection.Fqdn `
            -Exception 'The health API returned no service states.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $downServices = @($serviceRows | Where-Object { $_.Status -eq 'Fail' })

    if ($downServices.Count -gt 0) {
        $status = 'Fail'
        $detail = "Aria Suite Lifecycle service(s) not UP: $(($downServices | ForEach-Object { "$($_.Service) ($($_.State))" }) -join ', ')."
    } else {
        $status = 'Pass'
        $detail = "All $($serviceRows.Count) Aria Suite Lifecycle services are UP."
    }

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status $status -TargetComponent $connection.Fqdn `
        -Detail $detail -Rows $serviceRows `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
#endregion
