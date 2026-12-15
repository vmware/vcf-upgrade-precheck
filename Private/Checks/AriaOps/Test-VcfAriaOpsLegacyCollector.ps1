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
#region Aria Operations legacy collectors
function Test-VcfAriaOpsLegacyCollector {
    <#
        .SYNOPSIS
        Checks the native legacy Remote Collector restriction for VCF Operations 9.0 targets.
        .PARAMETER Context
        The current scan context.
        .PARAMETER DisplayName
        Optional result name.
        .PARAMETER VcfDestinationRelease
        The target release, release family, or latest.
        .OUTPUTS
        [Object[]] One result per configured Aria Operations instance when applicable.
        .EXAMPLE
        Test-VcfAriaOpsLegacyCollector -Context $context -VcfDestinationRelease '9.0.2.0'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{ CheckId = 'aria_ops_legacy_collector'; Component = 'Aria Operations'; DisplayName = $DisplayName; StartedAt = (Get-Date) }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family 'latest'
    }
    if (-not $destination -and $VcfDestinationRelease -eq 'latest') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'Target release unresolved' -Detail 'The Operations target release could not be resolved.' -CompletedAt (Get-Date)
    }
    if ($destination -notmatch '^9\.0\.') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'Target release not applicable' -Detail 'The legacy Remote Collector restriction applies to the VCF Operations 9.0 installer.' -CompletedAt (Get-Date)
    }

    $targets = @(Get-VcfUpgradePrecheckAriaOpsReadinessTarget -Context $Context)
    return Invoke-VcfUpgradePrecheckPerTargetCheck @resultArgs -Target $targets -QueryDescription 'legacy Remote Collector roles' -Query {
        Param ($Target)
        $response = Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn $Target.Fqdn -Credential $Target.CredentialInfo.Credential `
            -AllowInsecureTls:$Context.AllowInsecureTls -Path '/casa/saas/v1/cloudproxies'
        if ($response.cloudproxies -isnot [System.Collections.IDictionary] -and $response.cloudproxies -isnot [PSCustomObject]) {
            throw [IO.InvalidDataException]::new('CASA did not return a Cloud Proxy role inventory.')
        }
        $proxies = $response.cloudproxies
        $keys = @(if ($proxies -is [System.Collections.IDictionary]) { $proxies.Keys } else { $proxies.PSObject.Properties.Name })
        $verifyRoleAction = 'Verify the role of this collector in the source Operations inventory. Restore access to the collector role data, then rerun the check.'
        foreach ($key in $keys) {
            $proxy = if ($proxies -is [System.Collections.IDictionary]) { $proxies[$key] } else { $proxies.PSObject.Properties[$key].Value }
            $role = ''
            if ($proxy.role -is [String]) { $role = $proxy.role.Trim() }
            $status = 'Pass'
            $action = ''
            if ($role -in @('', 'UNKNOWN', 'UNVERIFIED')) {
                $role = 'Unverified'
                $status = 'Fail'
                $action = $verifyRoleAction
            } elseif ($role -eq 'REMOTE_COLLECTOR') {
                $status = 'Fail'
                $action = 'Move the adapters from this collector to supported Cloud Proxies. Verify that collection resumes, then remove this collector.'
            }
            [PSCustomObject]@{ Collector = $key; Role = $role; Status = $status; Action = $action }
        }
    } -Evaluate {
        Param ($Target, $QueryResult, $ResultParameters)
        $rows = @($QueryResult | Where-Object { $null -ne $_ })
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        if ('Unverified' -in $rows.Role -and 'REMOTE_COLLECTOR' -notin $rows.Role) {
            $ResultParameters.Remediation = "Verify the roles of the flagged collectors on $($Target.Fqdn), then rerun the check."
        }
        New-VcfUpgradePrecheckResult @ResultParameters -Rows $rows -Status $status `
            -Detail 'Checked CASA collector roles for the 9.0 installer restriction. A legacy Remote Collector or an unverified role requires review.' -CompletedAt (Get-Date)
    }
}
#endregion
