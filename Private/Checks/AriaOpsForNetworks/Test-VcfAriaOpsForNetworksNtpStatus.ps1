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
#region AriaOpsForNetworks
function ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput {

    <#
        .SYNOPSIS
        Parses the peer table printed by `ntpq -pn` into one object per time server.

        .DESCRIPTION
        Reads the lines after the `====` separator. A peer whose address is too long for the first
        column (IPv6) is printed on its own line with the remaining columns on the next line, so
        those two lines are joined before matching. Also accepts the layout without a refid shown
        in KB 434419. Lines that do not match either peer layout (error text, headers) are ignored.
        `reach` is an octal bit register; a value of 0 means none of the last eight polls were answered.

        .PARAMETER Text
        Raw `ntpq -pn` output.

        .OUTPUTS
        [PSCustomObject[]] One entry per peer with Remote, Tally, IsSystemPeer, Stratum, Reach,
        Reachable, and OffsetMilliseconds properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Text
    )

    $lines = @($Text -split '\r?\n')
    $separatorIndex = [Array]::FindIndex($lines, [Predicate[String]] { Param ($line) $line -match '^={5,}' })
    if ($separatorIndex -lt 0) {
        return @()
    }

    $peerPattern = '^(?<tally>[ x.\-+#*o])?(?<remote>\S+)\s+\S+\s+(?<stratum>\d+)\s+\S\s+\S+\s+\d+\s+(?<reach>\d+)\s+[+-]?[\d.]+\s+(?<offset>[+-]?[\d.]+)\s+[+-]?[\d.]+\s*$'
    $peerWithoutRefidPattern = '^(?<tally>[ x.\-+#*o])?(?<remote>\S+)\s+(?<stratum>\d+)\s+\S\s+\S+\s+\d+\s+(?<reach>\d+)\s+[+-]?[\d.]+\s+(?<offset>[+-]?[\d.]+)\s+[+-]?[\d.]+\s*$'
    $remoteOnlyPattern = '^[ x.\-+#*o]?\S+\s*$'
    $peers = [System.Collections.Generic.List[PSCustomObject]]::new()
    $index = $separatorIndex + 1
    while ($index -lt $lines.Count) {
        $line = $lines[$index]
        if ($line -match $remoteOnlyPattern -and ($index + 1) -lt $lines.Count) {
            $index++
            $line = $line.TrimEnd() + ' ' + $lines[$index].Trim()
        }
        $index++

        $match = [Regex]::Match($line, $peerPattern)
        if (-not $match.Success) {
            $match = [Regex]::Match($line, $peerWithoutRefidPattern)
        }
        if (-not $match.Success) {
            continue
        }
        $tally = $match.Groups['tally'].Value
        $peers.Add([PSCustomObject]@{
                Remote             = $match.Groups['remote'].Value
                Tally              = $tally
                IsSystemPeer       = ($tally -eq '*' -or $tally -eq 'o')
                Stratum            = [Int]$match.Groups['stratum'].Value
                Reach              = $match.Groups['reach'].Value
                Reachable          = ([Convert]::ToInt32($match.Groups['reach'].Value, 8) -ne 0)
                OffsetMilliseconds = [Double]::Parse($match.Groups['offset'].Value, [System.Globalization.CultureInfo]::InvariantCulture)
            })
    }

    return @($peers)
}
function Get-VcfUpgradePrecheckNtpUnselectedReason {

    <#
        .SYNOPSIS
        Explains why ntpd selected none of the listed peers as its system peer.

        .DESCRIPTION
        Names each peer's `ntpq` tally state and offset. When peers that ntpd rejected as
        falsetickers (`x`) differ from each other by at least the fail threshold, the servers
        disagree about the time, so the message points at the time servers instead of the node.

        .PARAMETER Peer
        Peer objects from ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput.

        .PARAMETER OffsetFailMilliseconds
        Offset spread between peers at which the time servers are reported as disagreeing.

        .OUTPUTS
        [String] The explanation, appended to the not-synchronized failure reason.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Peer,
        [Parameter(Mandatory = $true)] [Double]$OffsetFailMilliseconds
    )

    $tallyDescriptions = @{ 'x' = 'rejected as a falseticker'; '.' = 'excluded as too distant'; '-' = 'discarded as an outlier'; '+' = 'a candidate'; '#' = 'a candidate not selected' }
    $descriptions = @($Peer | ForEach-Object {
            $state = if ($tallyDescriptions.ContainsKey($_.Tally)) { $tallyDescriptions[$_.Tally] } else { 'not selected' }
            "$($_.Remote) $state (offset $($_.OffsetMilliseconds) ms)"
        })
    $reason = $descriptions -join '; '
    $offsets = @($Peer | ForEach-Object { $_.OffsetMilliseconds })
    $spread = ($offsets | Measure-Object -Maximum).Maximum - ($offsets | Measure-Object -Minimum).Minimum
    if ($Peer.Count -gt 1 -and $spread -ge $OffsetFailMilliseconds) {
        $reason += ". The time servers disagree with each other by $([Math]::Round($spread, 1)) ms; verify that they are synchronized to the same source"
    }

    return $reason
}
function Get-VcfUpgradePrecheckAriaOpsForNetworksNtpVerdict {

    <#
        .SYNOPSIS
        Evaluates the NTP service state and peer table of one Aria Operations for Networks node.

        .DESCRIPTION
        Helper for Test-VcfUpgradePrecheckAriaOpsForNetworksNodeNtpStatus. A node is healthy when an NTP
        service unit is active, ntpd has selected a system peer (`*` or `o`), and that peer's
        offset is below the thresholds. Peers that answered none of the last eight polls raise a
        Warning while the node is otherwise synchronized.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER ServiceActive
        Whether any of the ntpsec, ntp, or ntpd units reported active.

        .PARAMETER Peer
        Peer objects from ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput.

        .PARAMETER OffsetWarningMilliseconds
        Absolute system-peer offset at which a Warning is raised.

        .PARAMETER OffsetFailMilliseconds
        Absolute system-peer offset at which a Fail is raised.

        .OUTPUTS
        [PSCustomObject] with HostName, Status ('Pass'/'Warning'/'Fail'), ActiveSource,
        OffsetMilliseconds, and FailureReasons properties.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [Bool]$ServiceActive,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Peer,
        [Parameter(Mandatory = $true)] [Double]$OffsetWarningMilliseconds,
        [Parameter(Mandatory = $true)] [Double]$OffsetFailMilliseconds
    )

    $systemPeer = $Peer | Where-Object { $_.IsSystemPeer } | Select-Object -First 1
    $reachablePeers = @($Peer | Where-Object { $_.Reachable }).Count
    $row = [ordered]@{
        HostName           = $VmName
        Status             = 'Pass'
        ActiveSource       = if ($systemPeer) { $systemPeer.Remote } else { 'None' }
        OffsetMilliseconds = if ($systemPeer) { $systemPeer.OffsetMilliseconds } else { 'N/A' }
        FailureReasons     = 'N/A'
    }

    if (-not $ServiceActive) {
        $row.Status = 'Fail'
        $row.FailureReasons = 'The NTP service is not active.'
    } elseif ($Peer.Count -eq 0) {
        $row.Status = 'Fail'
        $row.FailureReasons = 'ntpq returned no NTP peers; the output could not be parsed.'
    } elseif (-not $systemPeer) {
        $row.Status = 'Fail'
        $row.FailureReasons = "The NTP service is running but not synchronized to any server ($reachablePeers of $($Peer.Count) reachable): $(Get-VcfUpgradePrecheckNtpUnselectedReason -Peer $Peer -OffsetFailMilliseconds $OffsetFailMilliseconds)."
    } else {
        $absoluteOffset = [Math]::Abs($systemPeer.OffsetMilliseconds)
        if ($absoluteOffset -ge $OffsetFailMilliseconds) {
            $row.Status = 'Fail'
            $row.FailureReasons = "Offset exceeds $OffsetFailMilliseconds ms."
        } elseif ($absoluteOffset -ge $OffsetWarningMilliseconds) {
            $row.Status = 'Warning'
            $row.FailureReasons = "Offset exceeds $OffsetWarningMilliseconds ms."
        } elseif ($reachablePeers -lt $Peer.Count) {
            $row.Status = 'Warning'
            $row.FailureReasons = "$reachablePeers of $($Peer.Count) servers reachable."
        }
    }

    return [PSCustomObject]$row
}
function Test-VcfUpgradePrecheckAriaOpsForNetworksNodeNtpStatus {

    <#
        .SYNOPSIS
        Runs and evaluates `ntpq -pn` and the NTP service state on a single Aria Operations for
        Networks node.

        .DESCRIPTION
        Helper for Test-VcfAriaOpsForNetworksNtpStatus. The guest operation authenticates as the
        support account and runs `ntpq -pn`, which needs no sudo. The ntpsec, ntp, and ntpd units
        are queried in the same call; the appliance runs ntpsec, and the node counts as running
        NTP when any unit reports active.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS support credential to authenticate the guest operation.

        .PARAMETER OffsetWarningMilliseconds
        Absolute system-peer offset at which a Warning is raised. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute system-peer offset at which a Fail is raised. Default 1000.

        .OUTPUTS
        [PSCustomObject] as returned by Get-VcfUpgradePrecheckAriaOpsForNetworksNtpVerdict.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000
    )

    $ntpCommand = 'echo "NTP_SERVICE: $(systemctl is-active ntpsec ntp ntpd 2>&1 | tr "\n" " ")"; ntpq -pn 2>&1; true'
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $ntpCommand

    if (-not $commandResult.Success) {
        return [PSCustomObject]@{
            HostName           = $VmName
            Status             = 'Fail'
            ActiveSource       = 'None'
            OffsetMilliseconds = 'N/A'
            FailureReasons     = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)"
        }
    }

    $output = $commandResult.ScriptOutput | Out-String
    $serviceMatch = [Regex]::Match($output, 'NTP_SERVICE:[ \t]*(?<states>[^\r\n]*)')
    $serviceStates = if ($serviceMatch.Success) { @($serviceMatch.Groups['states'].Value -split '\s+' | Where-Object { $_ }) } else { @() }
    if ($serviceStates.Count -eq 0) {
        return [PSCustomObject]@{
            HostName           = $VmName
            Status             = 'Fail'
            ActiveSource       = 'None'
            OffsetMilliseconds = 'N/A'
            FailureReasons     = "systemctl on `"$VmName`" returned no NTP service state."
        }
    }

    $peers = @(ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput -Text $output)
    return Get-VcfUpgradePrecheckAriaOpsForNetworksNtpVerdict -VmName $VmName -ServiceActive ($serviceStates -contains 'active') -Peer $peers `
        -OffsetWarningMilliseconds $OffsetWarningMilliseconds -OffsetFailMilliseconds $OffsetFailMilliseconds
}
function Test-VcfAriaOpsForNetworksNtpStatus {

    <#
        .SYNOPSIS
        Checks that every Aria Operations for Networks node runs NTP and is synchronized to
        a time server within the offset thresholds.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for
        Networks instance, then for each target with guestOS checks enabled (a VCenterFqdn configured
        on its endpoint) runs Test-VcfUpgradePrecheckAriaOpsForNetworksNodeNtpStatus through vCenter guest
        operations on every VM name configured on the endpoint (Private/Environments.ps1's VmNames
        field). The guest operation authenticates as the support account since the appliance does not
        allow root logins. Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per node):
        - Skipped: Returns 'Skipped' if no Aria Operations for Networks instance is known at all,
          if a target has no VCenterFqdn configured (guestOS checks not enabled for that
          endpoint), or if no VM name is configured.
        - Fail: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a guestOS command failed or returned no parseable NTP data.
        - Fail: The NTP service is not active, no time server is selected, or the offset is at or
          above OffsetFailMilliseconds.
        - Warning: The offset is at or above OffsetWarningMilliseconds, or a configured time server
          is unreachable.
        - Pass: Every node is synchronized with all servers reachable and an offset below
          OffsetWarningMilliseconds.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER OffsetWarningMilliseconds
        Absolute system-peer offset at which a Warning is raised. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute system-peer offset at which a Fail is raised. Default 1000.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_networks_ntp_status'
    $component = 'Aria Operations for Networks'
    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }

    $targets = Get-VcfUpgradePrecheckAriaOpsForNetworksTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance NTP checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaOpsForNetworksEndpoints) -StartedAt $startedAt -Target $target -Username support
        if ($prepared.Result) {
            $prepared.Result
            continue
        }
        $endpoint = $prepared.Endpoint
        $supportCredential = $prepared.Credential
        $nodeNames = @($prepared.NodeNames)

        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $supportCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaOpsForNetworksNodeNtpStatus' `
            -NodeNames $nodeNames -NodeParameters @{ OffsetWarningMilliseconds = $OffsetWarningMilliseconds; OffsetFailMilliseconds = $OffsetFailMilliseconds })
        Remove-Variable -Name supportCredential -ErrorAction SilentlyContinue

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked NTP status on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
