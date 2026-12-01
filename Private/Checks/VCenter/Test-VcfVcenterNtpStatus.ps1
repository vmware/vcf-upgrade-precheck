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
#region VCenter
function Get-VcfUpgradePrecheckVcenterNtpVerdict {

    <#
        .SYNOPSIS
        Evaluates the NTP peer table returned by a vCenter appliance.

        .DESCRIPTION
        Uses the selected peer's absolute offset in milliseconds. A missing selected peer or
        an offset of at least 1000 ms fails; an offset of at least 100 ms or an unreachable peer
        warns. The result holds one row for the appliance; the other peers are listed in its detail.

        .PARAMETER HostName
        Appliance name shown in the result row.

        .PARAMETER Peer
        Parsed peers from ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput.

        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterNtpVerdict -HostName 'vc' -Peer @([PSCustomObject]@{ Remote = '192.0.2.1'; Tally = '*'; IsSystemPeer = $true; Stratum = 2; Reach = '377'; Reachable = $true; OffsetMilliseconds = 2.5 })

        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$HostName,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Peer
    )

    if ($Peer.Count -eq 0) {
        $detail = 'ntpq returned no parseable NTP peers.'
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $detail; Rows = @([PSCustomObject]@{ HostName = $HostName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = $detail }) }
    }

    $selected = @($Peer | Where-Object { $_.IsSystemPeer })
    $unreachable = @($Peer | Where-Object { -not $_.Reachable })
    if ($selected.Count -eq 0) {
        $largestOffset = ($Peer | ForEach-Object { [Math]::Abs($_.OffsetMilliseconds) } | Measure-Object -Maximum).Maximum
        $detail = "No NTP peer is selected; $($unreachable.Count) of $($Peer.Count) peers are unreachable. Largest absolute peer offset $largestOffset ms."
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $detail; Rows = @([PSCustomObject]@{ HostName = $HostName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = $detail }) }
    }

    $systemPeer = $selected[0]
    $offset = [Math]::Abs($systemPeer.OffsetMilliseconds)
    $detail = "Selected NTP peer $($systemPeer.Remote) has offset $($systemPeer.OffsetMilliseconds) ms; $($unreachable.Count) of $($Peer.Count) peers are unreachable."
    $otherPeers = @($Peer | Where-Object { -not $_.IsSystemPeer } | ForEach-Object { "$($_.Remote) ($($_.OffsetMilliseconds) ms)" })
    if ($otherPeers.Count -gt 0) {
        $detail += " Other peers: $($otherPeers -join ', ')."
    }
    $status = 'Pass'
    $failureReasons = 'N/A'
    if ($systemPeer.Remote -match '^(127\.|::1$|LOCAL\b)' -or $systemPeer.Stratum -ge 16 -or -not $systemPeer.Reachable) {
        $status = 'Fail'
        $detail += ' The selected peer is not a reachable external time source.'
        $failureReasons = 'The selected peer is not a reachable external time source.'
    } elseif ($offset -ge 1000) {
        $status = 'Fail'
        $detail += ' Offset is at least 1000 ms.'
        $failureReasons = 'Offset is at least 1000 ms.'
    } elseif ($offset -ge 100 -or $unreachable.Count -gt 0) {
        $status = 'Warning'
        $detail += ' Offset is at least 100 ms or a peer is unreachable.'
        $failureReasons = if ($offset -ge 100) { 'Offset is at least 100 ms.' } else { "$($unreachable.Count) of $($Peer.Count) peers are unreachable." }
    }
    $row = [PSCustomObject]@{ HostName = $HostName; Status = $status; ActiveSource = $systemPeer.Remote; OffsetMilliseconds = $systemPeer.OffsetMilliseconds; FailureReasons = $failureReasons }
    return [PSCustomObject]@{ Status = $status; Detail = $detail; Rows = @($row) }
}
function Get-VcfUpgradePrecheckVcenterNtpResult {

    <#
        .SYNOPSIS
        Reads and evaluates the NTP peers of one vCenter appliance VM.

        .DESCRIPTION
        Runs ntpq -pn through vCenter guest operations and evaluates the selected peer's offset.

        .PARAMETER Credential
        Root guest credential for the vCenter appliance.

        .PARAMETER Fqdn
        Appliance FQDN used to find its VM by VMware Tools IP if the inventory name differs.

        .PARAMETER Server
        vCenter FQDN used for guest operations.

        .PARAMETER VmName
        Inventory name of the vCenter appliance VM.

        .EXAMPLE
        Get-VcfUpgradePrecheckVcenterNtpResult -Credential (Get-Credential) -Server 'vc.example.com' -VmName 'vc'

        .OUTPUTS
        [PSCustomObject] with Status, Detail, and Rows.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Fqdn = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $Server -Fqdn $Fqdn -Credential $Credential -ScriptText 'ntpq -pn'
    if (-not $commandResult.Success) {
        if ($commandResult.ErrorCategory -eq 'ToolsNotRunning') {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = "VMware Tools is not running on the vCenter appliance. $($commandResult.ErrorMessage)"; SkipReasonTag = 'VMware Tools not running'; Rows = @() }
        }
        return [PSCustomObject]@{ Status = 'Fail'; Detail = $commandResult.ErrorMessage; Rows = @() }
    }

    $peers = @(ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput -Text ([String]$commandResult.ScriptOutput))
    return Get-VcfUpgradePrecheckVcenterNtpVerdict -HostName $VmName -Peer $peers
}
function Test-VcfVcenterNtpStatus {

    <#
        .SYNOPSIS
        Checks vCenter appliance NTP synchronization and clock offset.

        .DESCRIPTION
        Runs ntpq -pn on every known vCenter appliance through VMware Tools. Uses the
        management vCenter for SDDC Manager appliances and the appliance's own vCenter for
        Aria-only vCenters. The selected peer's offset determines the clock-skew result.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional result display name.

        .EXAMPLE
        Test-VcfVcenterNtpStatus -Context (New-VcfUpgradePrecheckContext)

        .OUTPUTS
        [PSObject[]] Per-vCenter results.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vcenter_ntp_status' -Area vCenter -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)
        if ($Context.AriaOnlyVCenterFqdns.ContainsKey($VCenterFqdn)) {
            $server = $VCenterFqdn
        } else {
            $server = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        }
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
        $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $VCenterFqdn -Username 'root'
        $vmName = ($VCenterFqdn -split '\.')[0]
        return Get-VcfUpgradePrecheckVcenterNtpResult -Credential $credential -Fqdn $VCenterFqdn -Server $server -VmName $vmName
    }
}
#endregion VCenter
