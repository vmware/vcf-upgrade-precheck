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
function Test-VcfNsxtCheckNodeInstallUpgrade {

    <#
        .SYNOPSIS
        Checks that the node install/upgrade service is enabled and identifies its coordinator.

        .DESCRIPTION
        Queries GET /api/v1/node/services/install-upgrade (NSX Manager node-service API)
        via Invoke-VcfUpgradePrecheckNsxManagerApi, inspecting service_properties.enabled and
        service_properties.enabled_on. Pass condition requires the service to be enabled AND
        enabled_on to identify a literal IPv4/IPv6 address, as required by the native API.
        This does not test coordinator connectivity.
        Missing or non-boolean enablement state reports Fail.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional result display name.

        .EXAMPLE
        Test-VcfNsxtCheckNodeInstallUpgrade -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        Reads service identity without changing coordinator configuration.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [ValidateNotNull()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_check_node_install_upgrade'

    try {
        $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Error `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $nsxFqdn -Path '/api/v1/node/services/install-upgrade'
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    $properties = $response.service_properties
    if (-not $properties) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail `
            -TargetComponent $nsxFqdn -Detail 'service_properties missing from the API response.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }

    try {
        $address = Get-VcfUpgradePrecheckNsxCoordinatorAddress -Configuration $response
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $nsxFqdn -Detail $_.Exception.Message `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
    }
    $enabledOn = $address.ToString()

    return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Pass `
        -TargetComponent $nsxFqdn -Detail "Service is enabled and bound to $enabledOn." `
        -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName
}
