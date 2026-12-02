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
function Get-VcfUpgradePrecheckVcenterHealthEndpointResult {

    <#
        .SYNOPSIS
        Evaluates one appliance health endpoint and its diagnostic message.
        .DESCRIPTION
        Distinguishes known health colors from missing or unrecognized health evidence.
        An unavailable optional message does not erase a reported health condition.
        .PARAMETER Item
        Appliance health category.
        .PARAMETER Server
        Connected vCenter FQDN.
        .PARAMETER RequireNativeHealth
        Reports gray or unavailable native upgrade health as Fail rather than Warning.
        .OUTPUTS
        [PSCustomObject] Report row and collection status.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterHealthEndpointResult -Item 'Mem' -Server 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Item,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $false)] [Switch]$RequireNativeHealth
    )

    $healthMessage = $null
    $isUnresponsive = $false
    try {
        $healthValue = [String](Get-VcfUpgradePrecheckApplianceHealth -Server $Server -Item $Item)
        $status = switch ($healthValue.ToLowerInvariant()) {
            'green' { 'Pass' }
            'red' { 'Fail' }
            { $_ -in @('yellow', 'orange', 'gray') } { 'Warning' }
            default { 'Fail' }
        }
        if ($RequireNativeHealth -and $healthValue -ieq 'gray') { $status = 'Fail' }
        if ($status -ne 'Pass') {
            try {
                $notifications = Get-VcfUpgradePrecheckApplianceHealthMessage -Server $Server -Item $Item
                $healthMessage = ($notifications | ForEach-Object {
                    $text = if ([String]::IsNullOrEmpty($_.Message.Localized)) { $_.Message.DefaultMessage } else { $_.Message.Localized }
                    $resolutionText = if ([String]::IsNullOrEmpty($_.Resolution.Localized)) { $_.Resolution.DefaultMessage } else { $_.Resolution.Localized }
                    if ($resolutionText) { $text = "$text $resolutionText" }
                    $text
                }) -join ' '
            } catch {
                $healthMessage = $null
            }
        }
    } catch {
        $status = 'Warning'
        if ($RequireNativeHealth) { $status = 'Fail' }
        $isUnresponsive = $true
    }
    return [PSCustomObject]@{
        Endpoint = "health/$Item"
        Status = $status
        Message = if ([String]::IsNullOrEmpty($healthMessage)) { 'N/A' } else { $healthMessage }
        IsUnresponsive = $isUnresponsive
    }
}
function Test-VcfVcenterOverallHealth {

    <#
        .SYNOPSIS
        Checks that every vCenter appliance health endpoint reports healthy and every status endpoint responds.

        .DESCRIPTION
        Queries appliance health endpoints (System, Mem, Storage, Swap, SoftwarePackages, Applmgmt), vCenter services,
        and system uptime across all vCenter appliances connected to SDDC Manager using Get-VcfUpgradePrecheckApplianceHealth,
        Get-VcfUpgradePrecheckVCenterService, and Get-VcfUpgradePrecheckApplianceUptime.

        Evaluates health states and endpoint responsiveness:
        - Pass: All health endpoints return 'green', and services and system uptime endpoints respond successfully.
        - Fail: One or more health endpoints return 'red'.
        - Warning: One or more health endpoints return 'yellow', 'orange', or 'gray', or an endpoint is unresponsive.
        - Fail: A response omits health, service inventory, or usable uptime evidence.
          VCF9 also reports Fail for gray or unavailable native system/memory/storage health.

        When a health item is not 'green', queries Get-VcfUpgradePrecheckApplianceHealthMessage to capture localized or default
        diagnostic messages and resolution guidance.

        Reads native memory-exhaustion alarm definitions and retained states from the owning
        vCenter root folder. Disabled/missing alarms and states within 30 whole days warn;
        incomplete alarm evidence reports Fail. Alarm-edit states within one epoch second
        are excluded. This does not audit an exhaustive event history.

        Populates a structured Rows table detailing Endpoint, Status, and Message.
        Delegates per-vCenter execution and per-domain outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_overall_health' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        $healthItems = @('System', 'Mem', 'Storage', 'Swap', 'SoftwarePackages', 'Applmgmt')
        $nativeHealthItems = @('System', 'Mem', 'Storage')
        $unresponsiveItems = [System.Collections.Generic.List[String]]::new()
        $unhealthyItems = [System.Collections.Generic.List[String]]::new()
        $hasRedHealth = $false
        $rows = @()

        foreach ($item in $healthItems) {
            $result = Get-VcfUpgradePrecheckVcenterHealthEndpointResult -Server $VCenterFqdn -Item $item `
                -RequireNativeHealth:($Context.Mode -eq 'VCF9' -and $item -in $nativeHealthItems)
            if ($result.IsUnresponsive) {
                $unresponsiveItems.Add($result.Endpoint)
            } elseif ($result.Status -ne 'Pass') {
                $suffix = if ($result.Message -eq 'N/A') { '' } else { " ($($result.Message))" }
                $unhealthyItems.Add("$($result.Endpoint)=$($result.Status)$suffix")
            }
            if ($result.Status -eq 'Fail') { $hasRedHealth = $true }
            $rows += [PSCustomObject]@{ Endpoint = $result.Endpoint; Status = $result.Status; Message = $result.Message }
        }

        $serviceStatus = 'Pass'
        try {
            $services = Get-VcfUpgradePrecheckVCenterService -Server $VCenterFqdn
            if ($null -eq $services -or @($services.Keys).Count -eq 0) {
                $serviceStatus = 'Fail'
                $unhealthyItems.Add('services=Fail (no service inventory)')
            }
        } catch {
            $unresponsiveItems.Add('services')
            $serviceStatus = 'Warning'
        }
        $rows += [PSCustomObject]@{
            Endpoint = 'services'
            Status = $serviceStatus
            Message = 'N/A'
        }

        $uptimeStatus = 'Pass'
        try {
            $uptime = Get-VcfUpgradePrecheckApplianceUptime -Server $VCenterFqdn
            $seconds = 0.0
            if ($null -eq $uptime -or -not [Double]::TryParse([String]$uptime, [Ref]$seconds) -or $seconds -lt 0 -or [Double]::IsNaN($seconds) -or [Double]::IsInfinity($seconds)) {
                $uptimeStatus = 'Fail'
                $unhealthyItems.Add('system/uptime=Fail (invalid uptime)')
            }
        } catch {
            $unresponsiveItems.Add('system/uptime')
            $uptimeStatus = 'Warning'
        }
        $rows += [PSCustomObject]@{
            Endpoint = 'system/uptime'
            Status = $uptimeStatus
            Message = 'N/A'
        }

        $memoryRows = @(Get-VcfUpgradePrecheckVcenterMemoryExhaustionRow -Server $VCenterFqdn)
        $rows += $memoryRows
        $rows = @($rows | ForEach-Object {
            [PSCustomObject]@{
                Endpoint = [String]$_.Endpoint; Status = [String]$_.Status
                Message = [String]$_.Message
            }
        })
        foreach ($row in @($memoryRows | Where-Object { $_.Status -in @('Warning', 'Fail') })) {
            $unhealthyItems.Add("$($row.Endpoint)=$($row.Status) ($($row.Message))")
        }

        $detailParts = @()
        if ($unhealthyItems.Count -gt 0) { $detailParts += "Unhealthy: $($unhealthyItems -join '; ')" }
        if ($unresponsiveItems.Count -gt 0) { $detailParts += "Unresponsive: $($unresponsiveItems -join '; ')" }

        if ($hasRedHealth) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = $detailParts -join ' | '; Rows = $rows }
        } elseif ('Fail' -in $rows.Status) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = $detailParts -join ' | '; Rows = $rows }
        } elseif ($detailParts.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = $detailParts -join ' | '; Rows = $rows }
        }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'All collected health/status and memory-alarm findings passed.'; Rows = $rows }
    }
}
