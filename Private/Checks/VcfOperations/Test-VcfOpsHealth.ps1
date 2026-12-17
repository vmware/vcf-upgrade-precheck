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
#region VCF Operations health

function Test-VcfOpsHealth {

    <#
        .SYNOPSIS
        Checks VCF Operations 9.0 node-service health.
        .DESCRIPTION
        Scans read the public service-health endpoint on each CASA inventory member. With no
        CASA credential, the SDK endpoint is used. Every returned service must report OK.
        .PARAMETER AllowInsecureTls
        Uses the scan's explicit certificate exception.
        .PARAMETER Credential
        CASA credential for enumerating every cluster node. When omitted, checks the SDK endpoint.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        VCF Operations endpoint used as the report target.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for VCF Operations.
        .EXAMPLE
        $credential = [PSCredential]::new('admin', (Read-Host -Prompt 'Password' -AsSecureString))
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn 'ops.example.com' -Credential $credential
        Test-VcfOpsHealth -Connection $connection -Fqdn 'ops.example.com'
        .NOTES
        The 9.0 API documents OK as healthy and can return HTTP 503 for unhealthy services.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $false)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $startedAt = Get-Date
    $checkId = 'ops_health'
    $resultArgs = @{
        CheckId = $checkId; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9'; StartedAt = $startedAt
    }
    $serviceEvidenceAction = "Verify that VCF Operations on $Fqdn returns a name and health state for each service. Restore read access to the service health data, then rerun the check."
    $services = @()
    if ($Credential) {
        try {
            $inventory = @(Invoke-VcfUpgradePrecheckOperationsCasaGet -Fqdn $Fqdn -Credential $Credential `
                -AllowInsecureTls:$AllowInsecureTls -Path '/casa/deployment/cluster/current')
            $nodes = @(Get-VcfUpgradePrecheckOperationsNodeIdentity -Inventory $inventory)
        } catch {
            $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Fqdn -Evidence 'Operations node inventory'
            if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
            return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
                -Remediation "Verify the Operations node inventory on $Fqdn and restore read access to it, then rerun the check." `
                -Exception 'Could not verify Operations node inventory for the service health check.'
        }
        $services = @(Get-VcfUpgradePrecheckOperationsNodeServiceEvidence -AllowInsecureTls:$AllowInsecureTls -Node $nodes)
    } else {
        try {
            $response = Get-VcfUpgradePrecheckVcfOperationsService -Connection $Connection
            $services = @($response.Service | Where-Object { $null -ne $_ })
        } catch {
            $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Fqdn -Evidence 'Operations service health'
            if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
            return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
                -Remediation "Verify the connection and read access to service health on $Fqdn, then rerun the check." `
                -Exception 'Could not read VCF Operations service health. Check its connection and credentials.'
        }
    }
    if ($services.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -CompletedAt (Get-Date) `
            -Remediation $serviceEvidenceAction `
            -Exception 'VCF Operations returned no service health data.'
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $missing = [System.Collections.Generic.List[String]]::new()
    $unhealthy = [System.Collections.Generic.List[String]]::new()
    foreach ($service in $services) {
        $name = [String]$service.Name
        $health = [String]$service.Health
        $label = $name
        if ($service.Node) { $label = "$($service.Node) / $name" }
        $action = ''
        if ([String]::IsNullOrWhiteSpace($name) -or [String]::IsNullOrWhiteSpace($health)) {
            $missing.Add($(if ([String]::IsNullOrWhiteSpace($name)) { 'Unnamed service' } else { $label }))
            $action = 'Verify the service name and state in Operations self-monitoring. Restore access to the missing data, then rerun the check.'
        } elseif ($health -ne 'OK') {
            $unhealthy.Add($label)
            $action = 'Check the alerts, service status, and node logs for this service in Operations self-monitoring. Resolve the reported fault, then rerun the check.'
        }
        if ($Credential) {
            $rows.Add([PSCustomObject]@{ Node = $service.Node; Service = $name; Health = $health; Action = $action })
        } else {
            $rows.Add([PSCustomObject]@{ Service = $name; Health = $health; Action = $action })
        }
    }
    if ($missing.Count -gt 0) {
        $remediation = $serviceEvidenceAction
        if ($unhealthy.Count -gt 0) {
            $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
            $serviceRemediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType 'VCF9'
            $remediation = "$remediation For services with a reported fault, use the action in the affected row. $serviceRemediation"
        }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Remediation $remediation `
            -Exception "VCF Operations omitted service health for: $($missing -join ', ')."
    }
    if ($unhealthy.Count -gt 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Rows $rows.ToArray() -CompletedAt (Get-Date) `
            -Detail "VCF Operations services require review: $($unhealthy -join ', ')."
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Rows $rows.ToArray() -CompletedAt (Get-Date) `
        -Detail "All $($services.Count) VCF Operations services report OK."
}

#endregion VCF Operations health
