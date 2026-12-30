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
function Test-VcfNsxtManagerToPolicyReadiness {

    <#
        .SYNOPSIS
        Checks for NSX Manager objects pending promotion before an upgrade to VCF 9.
        .DESCRIPTION
        Reads current pre-promotion counts from NSX 4.x without changing the migration coordinator.
        .PARAMETER Context
        Connected SDDC Manager and NSX inventory scope.
        .PARAMETER DisplayName
        Optional result display name.
        .PARAMETER VcfDestinationRelease
        Selected VCF release.
        .EXAMPLE
        Test-VcfNsxtManagerToPolicyReadiness -Context $context -VcfDestinationRelease '9.1.0'
        .NOTES
        Native NSX validation determines upgrade eligibility.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $result = @{ CheckId = 'nsxt_manager_to_policy_readiness'; DisplayName = $DisplayName; StartedAt = Get-Date }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family $destination
    }
    if ($destination -notmatch '^9(?:\.\d+){1,4}(?:-\d+)?$') {
        return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside affected destination' -Detail 'Select a VCF 9 destination to check NSX Manager-to-Policy promotion readiness.' -CompletedAt (Get-Date)
    }

    $unverified = 'Could not verify current NSX promotion counts. Check the Manager Objects Promotion page and review the native NSX upgrade validation.'
    try {
        $target = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
        $result.TargetComponent = $target
        $version = Get-VcfUpgradePrecheckNsxManagerVersion -Context $Context -Server $target
        if (-not $version) {
            return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
        }
        if ($version.Major -ne 4) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside affected source' -Detail 'This promotion readiness check applies to NSX 4.x sources.' -CompletedAt (Get-Date)
        }
        $stats = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $target -Path '/api/v1/migration/mp-to-policy/stats?pre_promotion=true' -ErrorAction Stop
    } catch {
        return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
    }

    $total = 0
    if ($stats.current_resource_type_in_promotion -ne 'NONE' -or $stats.migration_stats -isnot [Collections.IList] -or
        -not [Int]::TryParse([String]$stats.total_count, [Ref]$total) -or $total -lt 0) {
        return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
    }
    $types = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $observedTotal = 0L
    $rows = [Collections.Generic.List[Object]]::new()
    foreach ($entry in $stats.migration_stats) {
        $count = 0
        $promoted = 0
        $resourceType = [String]$entry.resource_type
        if ($resourceType -cnotmatch '^[A-Z][A-Z0-9_]{0,79}$' -or -not $types.Add($resourceType) -or
            $entry.promotion_status -notin 'NOT_STARTED', 'DONE' -or
            -not [Int]::TryParse([String]$entry.total_count, [Ref]$count) -or $count -lt 0 -or
            -not [Int]::TryParse([String]$entry.promoted_objects_count, [Ref]$promoted) -or $promoted -lt 0 -or $promoted -gt $count) {
            return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
        }
        $pending = $count - $promoted
        $failed = 0
        if ($null -ne $entry.failed_objects_count -and
            (-not [Int]::TryParse([String]$entry.failed_objects_count, [Ref]$failed) -or $failed -lt 0 -or $failed -gt $pending)) {
            return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
        }
        $observedTotal += $count
        if ($pending -gt 0) { $rows.Add([PSCustomObject]@{ ResourceType = $resourceType; PendingObjects = $pending }) }
    }
    if ($observedTotal -ne $total) {
        return New-VcfUpgradePrecheckResult @result -Status Warning -Detail $unverified -CompletedAt (Get-Date)
    }
    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @result -Status Pass -Detail 'NSX reports no pending objects in its current pre-promotion inventory.' -CompletedAt (Get-Date)
    }
    $action = 'Review the reported object types in NSX Manager. Promote the objects that still require migration, then validate the selected upgrade in NSX. [Promote Manager objects to Policy (KB 396253)](https://knowledge.broadcom.com/external/article/396253/runbook-to-promote-manager-objects-to-po.html)'
    if ('IPPOOL_ALLOCATION' -in $rows.ResourceType) {
        $action = "Verify IP pool allocation entries before promoting them. [Verify IP pool allocation counts (KB 459420)](https://knowledge.broadcom.com/external/article/459420) $action"
    }
    return New-VcfUpgradePrecheckResult @result -Status Warning -Detail 'The NSX pre-promotion inventory lists Manager objects to review.' -Rows $rows.ToArray() -Remediation $action -CompletedAt (Get-Date)
}
