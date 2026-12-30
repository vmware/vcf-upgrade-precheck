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
#region AriaOpsForLogs
function Get-VcfUpgradePrecheckAriaOpsForLogsHostTimeResult {
    <#
        .SYNOPSIS
        Evaluates vCenter time synchronization evidence for the host running a Logs node.
        .PARAMETER VCenterFqdn
        Connected vCenter that manages the appliance VM.
        .PARAMETER VmName
        Appliance VM name in vCenter.
        .OUTPUTS
        [PSCustomObject] Node time synchronization result.
        .EXAMPLE
        Get-VcfUpgradePrecheckAriaOpsForLogsHostTimeResult -VCenterFqdn 'vc.example.com' -VmName 'logs01'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [String]$VmName
    )

    $row = [PSCustomObject]@{
        HostName = $VmName; Status = 'Warning'; ActiveSource = 'ESXi host time (VMware Tools)'
        OffsetMilliseconds = 'N/A'; FailureReasons = 'Could not verify time synchronization on the backing ESX host.'
    }
    try {
        $vm = (Resolve-VcfUpgradePrecheckApplianceVm -Server $VCenterFqdn -VmName $VmName).Vm
        $hostReference = $vm.ExtensionData.Runtime.Host
        if (-not $hostReference) { return $row }
        $hostView = Get-View -Id $hostReference -Property Name, Runtime.ConnectionState, Config.DateTimeInfo -Server $VCenterFqdn -ErrorAction Stop
        $connectionState = [String]$hostView.Runtime.ConnectionState
        if ($connectionState -ne 'connected') {
            if ($hostView.Name) {
                $row.FailureReasons = "Could not verify time synchronization on the backing ESX host '$($hostView.Name)'."
                if ($connectionState) { $row.FailureReasons += " vCenter reports its connection state as '$connectionState'." }
            }
            return $row
        }
        $synchronized = $hostView.Config.DateTimeInfo.ServiceSync
        if ($synchronized -is [Bool]) {
            if ($synchronized) {
                $row.Status = 'Pass'
                $row.FailureReasons = 'N/A'
            } else {
                $row.Status = 'Fail'
                $row.FailureReasons = "vCenter reports that ESX host $($hostView.Name) is not synchronized to its configured time source."
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read backing ESX host time synchronization for $($VmName): $($_.Exception.Message)"
    }
    return $row
}
function Test-VcfUpgradePrecheckAriaOpsForLogsNodeNtpStatus {

    <#
        .SYNOPSIS
        Measures the selected NTP peer offset on one Aria Operations for Logs node.

        .DESCRIPTION
        Runs systemctl and ntpq through vCenter guest operations, then evaluates the selected
        peer and its offset with the shared NTP peer parser and verdict. Warns when fewer than
        two distinct time servers appear in the peer table. For Logs, when guest NTP is inactive
        and VMware Tools periodic time sync is enabled, verifies the backing ESX host in vCenter.

        .PARAMETER AllowHostTime
        Accepts verified host time as an alternative to guest NTP for Aria Operations for Logs.

        .PARAMETER VmName
        Appliance VM name in vCenter.

        .PARAMETER VCenterFqdn
        Connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        Appliance root credential for guest operations.

        .PARAMETER OffsetWarningMilliseconds
        Absolute selected-peer offset that raises a Warning. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute selected-peer offset that raises a Fail. Default 1000.

        .EXAMPLE
        Test-VcfUpgradePrecheckAriaOpsForLogsNodeNtpStatus -VmName 'logs01' -VCenterFqdn 'vc.example.com' -Credential (Get-Credential)

        .NOTES
        Broadcom documents ntpq and the ntpd service for Aria Operations for Logs 8.x.

        .OUTPUTS
        [PSCustomObject] with node status, selected peer, and offset.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowHostTime,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName
    )

    $ntpCommand = 'echo "NTP_SERVICE: $(systemctl is-active ntpd ntp 2>&1 | tr "\n" " ")"; ntpq -pn 2>&1; true'
    if ($AllowHostTime) {
        $toolsCommand = 'if tools_state=$(LC_ALL=C vmware-toolbox-cmd timesync status 2>/dev/null); then printf "\nTOOLS_TIME_SYNC: %s\n" "$tools_state"; fi'
        $ntpCommand = "$ntpCommand; $toolsCommand"
    }
    $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn -Credential $Credential -ScriptText $ntpCommand
    if (-not $commandResult.Success) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = "[$($commandResult.ErrorCategory)] $($commandResult.ErrorMessage)" }
    }

    $output = $commandResult.ScriptOutput | Out-String
    $serviceMatch = [Regex]::Match($output, 'NTP_SERVICE:[ \t]*(?<states>[^\r\n]*)')
    $serviceStates = if ($serviceMatch.Success) { @($serviceMatch.Groups['states'].Value -split '\s+' | Where-Object { $_ }) } else { @() }
    if ($serviceStates.Count -eq 0) {
        return [PSCustomObject]@{ HostName = $VmName; Status = 'Fail'; ActiveSource = 'None'; OffsetMilliseconds = 'N/A'; FailureReasons = "systemctl on `"$VmName`" returned no NTP service state." }
    }

    if ($AllowHostTime -and $serviceStates -contains 'inactive' -and $serviceStates -notcontains 'active' -and
        $output -match '(?m)^TOOLS_TIME_SYNC: Enabled[ \t]*\r?$') {
        return Get-VcfUpgradePrecheckAriaOpsForLogsHostTimeResult -VCenterFqdn $VCenterFqdn -VmName $VmName
    }

    $peers = @(ConvertFrom-VcfUpgradePrecheckNtpqPeerOutput -Text $output)
    $verdict = Get-VcfUpgradePrecheckAriaOpsForNetworksNtpVerdict -VmName $VmName -ServiceActive ($serviceStates -contains 'active') -Peer $peers `
        -OffsetWarningMilliseconds $OffsetWarningMilliseconds -OffsetFailMilliseconds $OffsetFailMilliseconds
    $serverCount = @($peers | Select-Object -ExpandProperty Remote -Unique).Count
    if ($serverCount -lt 2 -and $verdict.Status -in @('Pass', 'Warning')) {
        $verdict.Status = 'Warning'
        $serverReason = "Only $serverCount distinct NTP server(s) are reported; at least two are required."
        $verdict.FailureReasons = if ($verdict.FailureReasons -eq 'N/A') { $serverReason } else { "$($verdict.FailureReasons) $serverReason" }
    }
    return $verdict
}
function Test-VcfAriaOpsForLogsNtpStatus {

    <#
        .SYNOPSIS
        Checks NTP synchronization and selected-peer offset on every Logs appliance node.

        .DESCRIPTION
        Uses vCenter guest operations on every configured Aria Operations for Logs VM. Skips
        targets without GuestOS settings. Accepts VMware Tools periodic time synchronization when
        guest NTP is inactive and vCenter reports the backing ESX host is synchronized. For guest
        NTP, fails if the service is inactive, no peer is selected, or the
        selected-peer offset reaches 1000 ms; warns at 100 ms, when a peer is unreachable, or
        when fewer than two distinct time servers are reported. Command failures and
        unparseable output return Fail.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly check name.

        .PARAMETER OffsetWarningMilliseconds
        Absolute selected-peer offset that raises a Warning. Default 100.

        .PARAMETER OffsetFailMilliseconds
        Absolute selected-peer offset that raises a Fail. Default 1000.

        .EXAMPLE
        Test-VcfAriaOpsForLogsNtpStatus -Context (New-VcfUpgradePrecheckContext)

        .NOTES
        The selected-peer offset measures node-to-peer skew, not direct skew between cluster nodes.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result per known Aria Operations for Logs instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetFailMilliseconds = 1000,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 3600000)] [Double]$OffsetWarningMilliseconds = 100
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_logs_ntp_status'
    $component = 'Aria Operations for Logs'
    $severityByStatus = @{ Fail = 4; Warning = 2; Pass = 1 }
    $targets = Get-VcfUpgradePrecheckAriaOpsForLogsTarget -Context $Context
    if ($targets.Count -eq 0) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Skipped `
            -Detail "$component is not deployed in this environment." -SkipReasonTag "$component not deployed" `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $DisplayName -Component $component
    }

    $results = foreach ($target in $targets) {
        $resultDisplayName = if ($targets.Count -gt 1) { "$DisplayName ($($target.Name))" } else { $DisplayName }
        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance NTP synchronization checks' -CheckId $checkId `
            -Component $component -Context $Context -DisplayName $resultDisplayName `
            -Endpoints @($Context.AriaOpsForLogsEndpoints) -StartedAt $startedAt -Target $target
        if ($prepared.Result) {
            $prepared.Result
            continue
        }

        $hostDetails = @(Invoke-VcfUpgradePrecheckAriaGuestOsNode -Component $component -Context $Context `
            -Credential $prepared.Credential -Endpoint $prepared.Endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaOpsForLogsNodeNtpStatus' `
            -NodeNames @($prepared.NodeNames) -NodeParameters @{ AllowHostTime = $true; OffsetWarningMilliseconds = $OffsetWarningMilliseconds; OffsetFailMilliseconds = $OffsetFailMilliseconds })
        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked NTP synchronization on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Nodes' `
            -NodeCount $hostDetails.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
