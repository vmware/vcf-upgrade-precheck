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
#region Aria Operations upgrade health
function Test-VcfAriaOpsUpgradeHealth {
    <#
        .SYNOPSIS
        Checks Aria Operations cluster and node readiness using the native CASA and Suite API evidence.
        .PARAMETER Context
        The current scan context.
        .PARAMETER DisplayName
        Optional result name.
        .PARAMETER VcfDestinationRelease
        Selected target release, family, or latest.
        .OUTPUTS
        [Object[]] One upgrade health result per configured Aria Operations instance.
        .EXAMPLE
        Test-VcfAriaOpsUpgradeHealth -Context $context -VcfDestinationRelease '9.1.1.0'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{ CheckId = 'aria_ops_upgrade_health'; Component = 'Aria Operations'; DisplayName = $DisplayName; StartedAt = (Get-Date) }
    $targets = @(Get-VcfUpgradePrecheckAriaOpsReadinessTarget -Context $Context)
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'Aria Operations not deployed' -Detail 'Aria Operations is not deployed.'
    }

    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family 'latest'
    }
    foreach ($target in $targets) {
        $fqdn = $target.Fqdn
        if ($target.ConnectError) {
            New-VcfUpgradePrecheckResult @resultArgs -TargetComponent $fqdn -Status Fail -Exception $target.ConnectError -CompletedAt (Get-Date) `
                -Remediation "Verify network access and the configured Operations credentials for $fqdn, then rerun the check."
            continue
        }
        $credentialInfo = $target.CredentialInfo
        $casa = @{ Fqdn = $fqdn; Credential = $credentialInfo.Credential; AllowInsecureTls = $Context.AllowInsecureTls }
        $readiness = Test-VcfOpsClusterReadiness @casa
        $skew = Test-VcfOpsNodeTimeSkew @casa
        $nodes = @()
        $rows = @(
            foreach ($row in $readiness.Rows) {
                [PSCustomObject]@{ Node = $row.Node; Check = 'Deployment readiness'; State = $row.State; Status = $row.Status }
            }
            [PSCustomObject]@{ Node = 'Cluster'; Check = 'Clock skew'; State = $skew.Detail; Status = $skew.Status }
            Get-VcfUpgradePrecheckOperationsPakReadinessRow -CasaParameter $casa
            Get-VcfUpgradePrecheckOperationsClusterActivityRow -CasaParameter $casa
            Get-VcfUpgradePrecheckOperationsCloudProxyHealthRow -CasaParameter $casa
            try {
                $inventory = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @casa -Path '/casa/deployment/cluster/current')
                $nodes = @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)
                Get-VcfUpgradePrecheckOperationsNodeNetworkRow -CasaParameter $casa -Node $nodes
                foreach ($service in @(Get-VcfUpgradePrecheckOperationsNodeServiceEvidence -AllowInsecureTls:$Context.AllowInsecureTls -Node $nodes)) {
                    $health = [String]$service.Health
                    $name = [String]$service.Name
                    $status = 'Pass'
                    if ([String]::IsNullOrWhiteSpace($health) -or [String]::IsNullOrWhiteSpace($name)) { $health = 'Unverified' }
                    if ([String]::IsNullOrWhiteSpace($name)) { $name = 'Unnamed service' }
                    if ($health -ne 'OK') { $status = 'Warning' }
                    $action = ''
                    if ($health -eq 'Unverified') {
                        $action = 'Verify the service name and health on this node in Operations self-monitoring. Restore access to service health data, then rerun the check.'
                    } elseif ($status -eq 'Warning') {
                        $action = 'Check the alerts and logs for this service in Operations self-monitoring. Resolve the reported fault, then rerun the check.'
                    }
                    [PSCustomObject]@{ Node = $service.Node; Check = $name; State = $health; Status = $status; Action = $action }
                }
            } catch {
                [PSCustomObject]@{ Node = 'Cluster'; Check = 'Node network evidence'; State = 'Unverified'; Status = 'Fail'; Action = 'Verify the node inventory in Operations and restore read access to it, then rerun the check.' }
            }
            Get-VcfUpgradePrecheckOperationsPackageHealthRow -CasaParameter $casa -CredentialInfo $credentialInfo `
                -AllowInsecureTls:$Context.AllowInsecureTls -Node $nodes -IncludeSizing:($destination -match '^9\.1\.')
        )
        foreach ($row in $rows) {
            if (-not $row.PSObject.Properties['Action'] -and -not ($row -is [System.Collections.IDictionary] -and $row.Contains('Action'))) {
                $row | Add-Member -NotePropertyName Action -NotePropertyValue ''
            }
        }
        $status = if ('Fail' -in $rows.Status) { 'Fail' } elseif ('Warning' -in $rows.Status -or 'Skipped' -in $rows.Status) { 'Warning' } else { 'Pass' }
        New-VcfUpgradePrecheckResult @resultArgs -TargetComponent $fqdn -Rows $rows -Status $status -CompletedAt (Get-Date) `
            -Detail 'Checked whether the cluster can install an upgrade package and whether its nodes and Cloud Proxies are ready.'
    }
}
#endregion
