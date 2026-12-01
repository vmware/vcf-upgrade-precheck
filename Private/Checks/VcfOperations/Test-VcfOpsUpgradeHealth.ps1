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
#region VCF Operations upgrade health
function Test-VcfOpsUpgradeHealth {
    <#
        .SYNOPSIS
        Checks Operations cluster activity, NTP configuration, and upgrade health evidence.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER Connection
        Connected Operations SDK session.
        .PARAMETER Credential
        CASA credential.
        .PARAMETER Fqdn
        Configured Operations endpoint.
        .PARAMETER VcfDestinationRelease
        Selected target release, family, or latest.
        .OUTPUTS
        [PSCustomObject] Operations upgrade health result.
        .EXAMPLE
        Test-VcfOpsUpgradeHealth -Connection $connection -Credential $credential -Fqdn 'ops.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'ops_upgrade_health'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    $casa = @{ Fqdn = $Fqdn; Credential = $Credential; AllowInsecureTls = $AllowInsecureTls }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component VROPS -Family 'latest'
    }
    $nodes = @()
    $pak = Get-VcfUpgradePrecheckOperationsPakReadinessRow -CasaParameter $casa
    $rows = @(
        $pak
        Get-VcfUpgradePrecheckOperationsClusterActivityRow -CasaParameter $casa
        Get-VcfUpgradePrecheckOperationsCloudProxyHealthRow -CasaParameter $casa
        try {
            $inventory = @(Invoke-VcfUpgradePrecheckOperationsCasaGet @casa -Path '/casa/deployment/cluster/current')
            $nodes = @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)
            Get-VcfUpgradePrecheckOperationsNodeNetworkRow -CasaParameter $casa -Node $nodes
        } catch {
            [PSCustomObject]@{ Node = 'Cluster'; Check = 'Node network evidence'; State = 'Unverified'; Status = 'Fail' }
        }
        Get-VcfUpgradePrecheckOperationsPackageHealthRow -CasaParameter $casa -Connection $Connection `
            -AllowInsecureTls:$AllowInsecureTls -Node $nodes -IncludeSizing:($destination -match '^9\.1\.')
    )
    $status = if ('Fail' -in $rows.Status) { 'Fail' } elseif ('Warning' -in $rows.Status) { 'Warning' } else { 'Pass' }
    return New-VcfUpgradePrecheckResult @resultArgs -Rows $rows -Status $status -Blocking:($pak.Status -eq 'Fail') -CompletedAt (Get-Date) `
        -Detail 'Checked package installation readiness, cluster activity, node connectivity, and Cloud Proxy upgrade activity.'
}
#endregion
