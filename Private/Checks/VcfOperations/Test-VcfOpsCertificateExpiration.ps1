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
#region VCF Operations certificate readiness
function Test-VcfOpsCertificateExpiration {

    <#
        .SYNOPSIS
        Checks the certificates presented by VCF Operations nodes and the load balancer VIP.
        .DESCRIPTION
        Reads the certificate each Operations node and the VIP present on port 443. Expiry within 30 whole
        days fails; expiry within the warning window warns. Node addresses come from CASA when a credential
        is supplied; otherwise only the configured Operations FQDN is inspected. Every inspected certificate
        must list every node and the VIP as DNS SAN entries.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for the CASA node-inventory request.
        .PARAMETER Credential
        Optional session-only Operations credential used to list cluster nodes through CASA.
        .PARAMETER Fqdn
        Operations endpoint used as the result target.
        .PARAMETER LoadBalancerFqdn
        Optional load balancer VIP name. When absent, the configured FQDN is treated as the VIP if it is not a cluster node.
        .PARAMETER WarningThresholdDays
        Warning window from 31 to 365 days; default 45. The 31-day floor keeps warnings ahead of the fixed critical period of 30 whole days or fewer.
        .OUTPUTS
        [PSCustomObject] One environment-level certificate result.
        .EXAMPLE
        Test-VcfOpsCertificateExpiration -Fqdn 'ops.example.com'
        .NOTES
        Reports certificate metadata without certificate contents or session diagnostics.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $false)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$LoadBalancerFqdn = '',
        [Parameter(Mandatory = $false)] [ValidateRange(31, 365)] [Int]$WarningThresholdDays = 45
    )

    $resultArgs = @{
        CheckId = 'ops_certificate_expiration'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = (Get-Date)
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $now = (Get-Date).ToUniversalTime()
    $nodeAddresses = [System.Collections.Generic.List[String]]::new()
    $nodesKnown = $false
    if ($null -ne $Credential) {
        try {
            $inventory = @(Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn $Fqdn -Credential $Credential -Path '/casa/deployment/cluster/current' -AllowInsecureTls:$AllowInsecureTls)
            foreach ($node in @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)) { $nodeAddresses.Add([String]$node.slice_address) }
            $nodesKnown = $true
        } catch {
            $rows.Add([PSCustomObject]@{
                Component = 'VCF Operations'; Endpoint = $Fqdn; IssuedTo = 'Not reported'; ExpiryDate = 'Unknown'
                DaysRemaining = 'Unknown'; Finding = 'Cluster node inventory unavailable'; Status = 'Fail'
            })
        }
    }
    $vip = $LoadBalancerFqdn.Trim().TrimEnd('.')
    $configured = $Fqdn.TrimEnd('.')
    $isNode = $nodeAddresses | Where-Object { $_.TrimEnd('.') -ieq $configured }
    if ($vip -eq '' -and $nodesKnown -and -not $isNode) { $vip = $configured }
    $requiredNames = @($nodeAddresses) + @($vip)
    if (-not $nodesKnown) { $requiredNames += $configured }
    $requiredNames = @($requiredNames | Where-Object { $_ -ne '' } | Sort-Object -Unique)
    $endpoints = [System.Collections.Generic.List[String]]::new()
    foreach ($address in (@($Fqdn) + @($nodeAddresses) + @($vip))) {
        if ($address -ne '' -and -not ($endpoints | Where-Object { $_.TrimEnd('.') -ieq $address.TrimEnd('.') })) { $endpoints.Add($address) }
    }
    foreach ($address in $endpoints) {
        $rows.Add((Get-VcfUpgradePrecheckOperationsServedCertificateRow -HostName $address -Now $now -RequiredName $requiredNames -WarningThresholdDays $WarningThresholdDays))
    }
    $states = @($rows | ForEach-Object { $_.Status })
    $status = if ('Fail' -in $states) { 'Fail' } elseif ('Warning' -in $states) { 'Warning' } else { 'Pass' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail "Checked $($rows.Count) Operations certificate(s); critical expiry is 30 whole days or fewer and the warning window is $WarningThresholdDays days."
}
#endregion
