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
#region NsxtDistributedLoadBalancerCompatibility
function Get-VcfUpgradePrecheckNsxLoadBalancerInventory {
    <#
        .SYNOPSIS
        Reads a complete load balancer inventory through the installed Policy SDK.
        .DESCRIPTION
        Follows bounded cursors, rejects malformed pages and repeated cursors, and returns
        no partial inventory on request failure. Uses a cluster-wide bulk list operation.
        .PARAMETER Server
        Connected NSX Manager endpoint.
        .PARAMETER Kind
        Services or VirtualServers in the default infra scope.
        .PARAMETER MaximumPages
        Maximum number of sequential pages accepted.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxLoadBalancerInventory -Server 'nsx.example.com' -Kind Services
        .NOTES
        Does not create or change load balancer configuration.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateSet('Services', 'VirtualServers')] [String]$Kind,
        [Parameter()] [ValidateRange(1, 1000)] [Int]$MaximumPages = 1000
    )

    $command = 'Invoke-ListLBServices'
    if ($Kind -eq 'VirtualServers') { $command = 'Invoke-ListLBVirtualServers' }
    $parameters = @{ Server = $Server; ErrorAction = 'Stop' }
    $items = [Collections.Generic.List[Object]]::new()
    $cursors = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $paths = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $page = 0
    $expectedTotal = $null
    do {
        if (++$page -gt $MaximumPages) { throw [IO.InvalidDataException]::new('Load balancer inventory exceeded its page limit.') }
        $response = & $command @parameters
        if ($null -eq $response -or $response -is [Array] -or $null -eq $response.Results -or $response.Results -is [String] -or
            $response.Results -is [Collections.IDictionary] -or $response.Results -isnot [Collections.IEnumerable]) {
            throw [IO.InvalidDataException]::new('Load balancer inventory results are missing or malformed.')
        }
        if ($page -eq 1 -and $null -ne $response.ResultCount) {
            $expectedTotal = $response.ResultCount
            if (($expectedTotal -isnot [Int] -and $expectedTotal -isnot [Long]) -or $expectedTotal -lt 0) {
                throw [IO.InvalidDataException]::new('Load balancer inventory result count is malformed.')
            }
        }
        foreach ($item in $response.Results) {
            if ($null -eq $item -or $item.Path -isnot [String] -or [String]::IsNullOrWhiteSpace($item.Path) -or -not $paths.Add($item.Path)) {
                throw [IO.InvalidDataException]::new('Load balancer inventory identity is missing or duplicated.')
            }
            $items.Add($item)
        }
        $cursor = $response.Cursor
        if ($null -ne $cursor -and $cursor -isnot [String]) { throw [IO.InvalidDataException]::new('Load balancer inventory cursor is malformed.') }
        if ($null -ne $expectedTotal -and ($items.Count -gt $expectedTotal -or
            ([String]::IsNullOrWhiteSpace($cursor) -ne ($items.Count -eq $expectedTotal)))) {
            throw [IO.InvalidDataException]::new('Load balancer inventory did not match its declared result count.')
        }
        if ([String]::IsNullOrWhiteSpace($cursor)) { break }
        if (-not $cursors.Add($cursor)) { throw [IO.InvalidDataException]::new('Load balancer inventory repeated a cursor.') }
        $parameters.Cursor = $cursor
    } while ($true)
    return $items.ToArray()
}
function Get-VcfUpgradePrecheckNsxDlbAssessmentError {
    <#
        .SYNOPSIS
        Classifies DLB collection errors without exposing API bodies or credentials.
        .DESCRIPTION
        Uses typed HTTP status and exception categories. Only known local validation messages
        are preserved verbatim; unknown exceptions expose their type, never their message.
        .PARAMETER ErrorRecord
        Caught error from DLB collection or evidence assessment.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxDlbAssessmentError -ErrorRecord $Error[0]
        .NOTES
        Does not log raw SDK messages, response bodies or exception data.
        .OUTPUTS
        [PSCustomObject] Safe reason and collection-specific remediation.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Management.Automation.ErrorRecord]$ErrorRecord
    )

    $detail = Get-VcfExceptionDetail -ErrorRecord $ErrorRecord
    $reason = "Unexpected exception ($($ErrorRecord.Exception.GetType().FullName))."
    $remediation = 'Rerun the check. If it repeats, collect the support bundle and provide the failed step and exception type to support.'
    $knownEvidenceErrors = @(
        'Load balancer inventory exceeded its page limit.', 'Load balancer inventory results are missing or malformed.',
        'Load balancer inventory identity is missing or duplicated.', 'Load balancer inventory cursor is malformed.',
        'Load balancer inventory result count is malformed.', 'Load balancer inventory did not match its declared result count.',
        'Load balancer inventory repeated a cursor.', 'Load balancer service type is unrecognized.',
        'Virtual server service association is malformed.', 'Service is not a verified DLB.',
        'Connectivity path is malformed.', 'Access log setting is malformed.', 'Persistence setting is malformed.',
        'Error log level is malformed.', 'DLB connectivity is not a supported infra group path.'
    )
    if ($detail.HttpStatusCode) {
        $reason = "NSX API request failed (HTTP $($detail.HttpStatusCode))."
        switch ($detail.HttpStatusCode) {
            401 { $remediation = 'Verify the NSX account credentials and reconnect, then rerun.' }
            403 { $remediation = 'Verify that the NSX account can read load balancer configuration, then rerun.' }
            404 { $remediation = 'Verify that the connected NSX Manager and installed PowerCLI SDK support the requested inventory API, then rerun.' }
            default { $remediation = 'Check NSX Manager API/service health and API compatibility, then rerun.' }
        }
    } elseif ($detail.ExceptionTypes -like '*System.Management.Automation.CommandNotFoundException*') {
        $reason = 'The required NSX Policy SDK command is unavailable.'
        $remediation = 'Install or load the VCF PowerCLI NSX Policy SDK that provides the command named in the failed step, then restart the tool and rerun.'
    } elseif ($detail.ExceptionTypes -like '*System.Management.Automation.ParameterBinding*') {
        $reason = 'The installed SDK command does not accept the expected inventory parameters.'
        $remediation = 'Verify the installed VCF PowerCLI NSX Policy SDK version and the command named in the failed step, then rerun.'
    } elseif ($detail.ExceptionTypes -like '*System.IO.InvalidDataException*') {
        $reason = 'NSX inventory or configuration evidence is missing or malformed.'
        if ($ErrorRecord.Exception.Message -cin $knownEvidenceErrors) { $reason = $ErrorRecord.Exception.Message }
        $remediation = 'Verify that the NSX API returns complete inventory and configuration records with the expected fields. Check SDK/API compatibility, then rerun. No configuration change is justified by this collection error.'
    } elseif ($detail.ExceptionTypes -like '*System.TimeoutException*' -or $detail.ExceptionTypes -like '*System.Threading.Tasks.TaskCanceledException*') {
        $reason = 'The request timed out or was cancelled before collection completed.'
        $remediation = 'Check NSX Manager reachability and API responsiveness, then rerun.'
    } elseif ($detail.ExceptionTypes -like '*System.Security.Authentication.AuthenticationException*') {
        $reason = 'TLS authentication with NSX Manager failed.'
        $remediation = 'Verify the NSX endpoint certificate and the configured TLS trust settings, then reconnect and rerun.'
    } elseif ($detail.ExceptionTypes -like '*System.Net.Sockets.SocketException*' -or $detail.ExceptionTypes -like '*System.Net.Http.HttpRequestException*') {
        $reason = 'A network request to NSX Manager failed.'
        $remediation = 'Verify DNS, connectivity and NSX Manager API availability, then rerun.'
    }
    return [PSCustomObject]@{ Reason = $reason; Remediation = $remediation }
}
function ConvertTo-VcfUpgradePrecheckNsxDlbCompatibilityRow {
    <#
        .SYNOPSIS
        Classifies one distributed load balancer for a selected 9.1 destination.
        .DESCRIPTION
        ALL connectivity fails. Configured unsupported logging or persistence features warn.
        Group attachment warns about potential connection resets without assuming live group
        membership. Empty attachment retains the native 9.1.0 advisory; later 9.1 patches
        without unsupported features pass. Unknown evidence returns Error separately from confirmed incompatibility.
        .PARAMETER Service
        Native Policy SDK LBService with Size DLB.
        .PARAMETER VirtualServer
        Virtual servers associated with this service by exact policy path.
        .PARAMETER Destination
        Resolved 9.1 destination version.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckNsxDlbCompatibilityRow -Service $service -Destination ([Version]'9.1.0')
        .NOTES
        Group membership and active traffic are not inspected; warnings describe potential impact.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Service,
        [Parameter()] [AllowNull()] [Object[]]$VirtualServer = @(),
        [Parameter(Mandatory = $true)] [Version]$Destination
    )

    $row = [PSCustomObject]@{ Service = $Service.Path; ConnectivityPath = 'Unknown'; UnsupportedFeatures = 'Unknown'; Status = 'Fail'; Finding = 'DLB compatibility evidence is missing or malformed.'; Remediation = '' }
    try {
        if ($Service.Size -ine 'DLB') { throw [IO.InvalidDataException]::new('Service is not a verified DLB.') }
        $connectivity = $Service.ConnectivityPath
        if ($null -ne $connectivity -and $connectivity -isnot [String]) { throw [IO.InvalidDataException]::new('Connectivity path is malformed.') }
        $row.ConnectivityPath = 'Not attached'
        if (-not [String]::IsNullOrWhiteSpace($connectivity)) { $row.ConnectivityPath = $connectivity }
        $features = [Collections.Generic.List[String]]::new()
        foreach ($item in @($Service) + @($VirtualServer)) {
            if ($null -ne $item.AccessLogEnabled -and $item.AccessLogEnabled -isnot [Bool]) { throw [IO.InvalidDataException]::new('Access log setting is malformed.') }
            if ($item.AccessLogEnabled -eq $true) { $features.Add('Access logging') }
            if ($null -ne $item.LbPersistenceProfilePath -and $item.LbPersistenceProfilePath -isnot [String]) { throw [IO.InvalidDataException]::new('Persistence setting is malformed.') }
            if (-not [String]::IsNullOrWhiteSpace($item.LbPersistenceProfilePath)) { $features.Add('Persistence profile') }
        }
        $level = $Service.ErrorLogLevel
        if ($null -ne $level -and (($level -isnot [String] -and $level -isnot [Enum]) -or [String]$level -notin @('DEBUG', 'INFO', 'WARNING', 'ERROR', 'CRITICAL', 'ALERT', 'EMERGENCY'))) {
            throw [IO.InvalidDataException]::new('Error log level is malformed.')
        }
        if ($level -and $level -ine 'INFO') { $features.Add('Custom error log level') }
        $row.UnsupportedFeatures = 'None configured'
        if ($features.Count -gt 0) { $row.UnsupportedFeatures = @($features | Select-Object -Unique) -join ', ' }
        if ($connectivity -ieq 'ALL') {
            $row.Finding = 'DLB connectivity ALL is unsupported in 9.1. Attach the service to a specific group and rerun.'
            return $row
        }
        if ($connectivity -and $connectivity -notmatch '^/infra/domains/[^/]+/groups/[^/]+$') {
            throw [IO.InvalidDataException]::new('DLB connectivity is not a supported infra group path.')
        }
        $row.Status = 'Pass'
        $row.Finding = 'No unsupported DLB features or group attachment detected.'
        if ($features.Count -gt 0 -or $connectivity -or $Destination.Build -le 0) {
            $row.Status = 'Warning'
            $row.Finding = 'Review the 9.1 DLB advisory before upgrading.'
            if ($features.Count -gt 0) { $row.Finding += ' Unsupported logging or persistence settings will be reset during upgrade.' }
            if ($connectivity) { $row.Finding += ' Host upgrades may interrupt DLB connections. Group membership and active traffic are not assessed.' }
        }
    } catch {
        $errorInfo = Get-VcfUpgradePrecheckNsxDlbAssessmentError -ErrorRecord $_
        $row.Status = 'Error'
        $row.Finding = "DLB compatibility not assessed. $($errorInfo.Reason)"
        $row.Remediation = $errorInfo.Remediation
    }
    return $row
}
function Test-VcfNsxtDistributedLoadBalancerCompatibility {
    <#
        .SYNOPSIS
        Checks distributed load balancer compatibility for a 9.1 upgrade destination.
        .DESCRIPTION
        Lists all infra LB services and, only when DLB exists, all virtual servers once.
        Matches virtual servers by exact service path. ALL connectivity blocks; feature
        reset and potential connection interruption findings warn according to KB 440901.
        Other destinations skip without NSX requests. Incomplete collection returns Error with safe diagnostics.
        .PARAMETER Context
        Current environment connection context.
        .PARAMETER DisplayName
        Optional report display name.
        .PARAMETER VcfDestinationRelease
        Selected upgrade destination or latest.
        .EXAMPLE
        Test-VcfNsxtDistributedLoadBalancerCompatibility -Context $Context -VcfDestinationRelease '9.1.0'
        .NOTES
        Read-only default infra scope; group membership, projects and active traffic are not assessed.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = '',
        [Parameter()] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $startedAt = Get-Date
    $checkId = 'nsxt_distributed_load_balancer_compatibility'
    $result = @{ CheckId = $checkId; DisplayName = $DisplayName; StartedAt = $startedAt; TargetComponent = $Context.NsxManagerFqdn }
    $step = 'Resolve upgrade destination'
    try {
        $destination = $VcfDestinationRelease.Trim()
        if ($destination -eq 'latest') { $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component NSX -Family latest }
        if (-not (Test-VcfUpgradePrecheckNsx91CertificateTarget -VcfDestinationRelease $destination)) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -Detail 'DLB compatibility validation applies only to selected 9.1 destinations.' -SkipReasonTag 'destination outside 9.1' -CompletedAt (Get-Date)
        }
        $step = 'Select NSX Manager'
        $target = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context
        $result.TargetComponent = $target
        $step = 'Connect to NSX Manager'
        Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $target
        $step = 'Read load balancer services (Invoke-ListLBServices)'
        $services = @(Get-VcfUpgradePrecheckNsxLoadBalancerInventory -Server $target -Kind Services)
        $step = 'Validate load balancer service types'
        if (@($services | Where-Object { $null -ne $_.Size -and (($_.Size -isnot [String] -and $_.Size -isnot [Enum]) -or [String]$_.Size -notin @('SMALL', 'MEDIUM', 'LARGE', 'XLARGE', 'DLB')) }).Count -gt 0) {
            throw [IO.InvalidDataException]::new('Load balancer service type is unrecognized.')
        }
        $dlb = @($services | Where-Object Size -eq 'DLB')
        if ($dlb.Count -eq 0) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -Detail 'No distributed load balancers were found in the default infra scope.' -SkipReasonTag 'no distributed load balancers' -CompletedAt (Get-Date)
        }
        $step = 'Read virtual servers (Invoke-ListLBVirtualServers)'
        $virtualServers = @(Get-VcfUpgradePrecheckNsxLoadBalancerInventory -Server $target -Kind VirtualServers)
        $step = 'Validate virtual server associations'
        $byService = [Collections.Generic.Dictionary[String,Object]]::new([StringComparer]::Ordinal)
        foreach ($virtualServer in $virtualServers) {
            $path = $virtualServer.LbServicePath
            if ($null -eq $path -or $path -ceq '') { continue }
            if ($path -isnot [String]) { throw [IO.InvalidDataException]::new('Virtual server service association is malformed.') }
            if (-not $byService.ContainsKey($path)) { $byService[$path] = [Collections.Generic.List[Object]]::new() }
            $byService[$path].Add($virtualServer)
        }
        $step = 'Assess DLB configuration'
        $rows = @(foreach ($service in $dlb) {
            $associated = @()
            if ($byService.ContainsKey($service.Path)) { $associated = @($byService[$service.Path].ToArray()) }
            ConvertTo-VcfUpgradePrecheckNsxDlbCompatibilityRow -Service $service -VirtualServer $associated -Destination ([Version]$destination)
        })
        $status = 'Pass'
        $hasErrors = @($rows.Status) -contains 'Error'
        $remediation = [Collections.Generic.List[String]]::new()
        $supportLink = '[Broadcom KB 440901](https://knowledge.broadcom.com/external/article/440901/nsx-upgrade-precheck-distributed-load-ba.html)'
        if (@($rows.Status) -contains 'Fail') {
            $status = 'Fail'
            $remediation.Add("For services with confirmed ALL connectivity, attach them to a specific group. See $supportLink, then rerun.")
        } elseif ($hasErrors) { $status = 'Error' }
        elseif (@($rows.Status) -contains 'Warning') { $status = 'Warning' }
        if (@($rows.Status) -contains 'Warning') { $remediation.Add("Review the per-service feature-reset and traffic-interruption advisories in $supportLink before upgrading.") }
        $detail = 'Assessed default-infra DLB configuration for the selected 9.1 destination. Review per-service findings; group membership and active traffic are not assessed.'
        if ($hasErrors) {
            $detail = 'DLB compatibility assessment is incomplete. Review the per-service errors and any confirmed configuration findings.'
            $remediation.Add('Resolve the evidence errors described in each service row and rerun. Compatibility remains unverified for those services.')
        }
        return New-VcfUpgradePrecheckResult @result -Status $status -Blocking:($status -eq 'Fail') -Rows $rows -CompletedAt (Get-Date) `
            -Detail $detail -Remediation ($remediation -join ' ')
    } catch {
        $errorInfo = Get-VcfUpgradePrecheckNsxDlbAssessmentError -ErrorRecord $_
        $detail = "DLB compatibility not assessed. Failed step: $step. Reason: $($errorInfo.Reason)"
        $row = [PSCustomObject]@{ Stage = $step; Status = 'Error'; Finding = $errorInfo.Reason }
        Write-LogMessage -Type ERROR -Message $detail
        return New-VcfUpgradePrecheckResult @result -Status Error -Blocking:$false -Rows @($row) -CompletedAt (Get-Date) `
            -Detail $detail -Remediation $errorInfo.Remediation
    }
}
#endregion
