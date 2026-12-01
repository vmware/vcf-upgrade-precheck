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
function Test-VcfUpgradePrecheckAriaOpsForNetworksNodePasswordExpiration {

    <#
        .SYNOPSIS
        Runs and evaluates `sudo chage -l` for each shell account on a single Aria Operations for Networks
        appliance node.

        .DESCRIPTION
        Helper for Test-VcfAriaOpsForNetworksPasswordExpiration. The guest operation authenticates as the
        support account, which cannot read /etc/shadow without sudo, so every `chage -l <user>` runs under
        sudo. Output is evaluated with Resolve-VcfUpgradePrecheckChageResult; sudo or chage errors in the output
        report Fail instead of a false Pass.

        .PARAMETER VmName
        The appliance node's vCenter inventory VM name.

        .PARAMETER VCenterFqdn
        FQDN of the already-connected vCenter that manages the appliance VM.

        .PARAMETER Credential
        GuestOS support credential to authenticate the guest operation.

        .PARAMETER Username
        Appliance accounts whose password expiration is checked. Default root, support, and consoleuser.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [PSCustomObject[]] One entry per account with HostName, Username, Status ('Pass'/'Warning'/'Fail'),
        Detail, ExpirationDate, and DaysRemaining properties.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VmName,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String[]]$Username = @('root', 'support', 'consoleuser'),
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $rows = foreach ($account in $Username) {
        $commandResult = Invoke-VcfApplianceCommand -VmName $VmName -Server $VCenterFqdn `
            -Credential $Credential -ScriptText "sudo chage -l $account 2>&1; true"
        $outcome = Resolve-VcfUpgradePrecheckChageResult -CommandResult $commandResult -Label $VmName `
            -Product "$component" -Username $account -WarningThresholdDays $WarningThresholdDays

        [PSCustomObject]@{
            HostName       = "$VmName ($account)"
            Username       = $account
            Status         = $outcome.Status
            Detail         = $outcome.Detail
            ExpirationDate = $outcome.ExpirationDate
            DaysRemaining  = $outcome.DaysRemaining
        }
    }

    return @($rows)
}
function Test-VcfAriaOpsForNetworksPasswordExpiration {

    <#
        .SYNOPSIS
        Checks root, support, and consoleuser password expiration on every Aria Operations for Networks
        appliance node.

        .DESCRIPTION
        Calls Get-VcfUpgradePrecheckAriaOpsForNetworksTarget to connect to every known Aria Operations for
        Networks instance, then for each target with guestOS checks enabled (a VCenterFqdn configured
        on its endpoint) runs `sudo chage -l <user>` for root, support, and consoleuser through vCenter
        guest operations on every VM name configured on the endpoint (Private/Environments.ps1's
        VmNames field). The guest operation authenticates as the support account since the appliance
        does not allow root logins. Reports per-node sub-progress via Write-VcfUpgradePrecheckSubProgress.

        Outcome behavior (per target, folded into one VcfUpgradePrecheck.Result with one HostDetails entry
        per appliance node and account):
        - Skipped: Returns 'Skipped' if no Aria Operations for Networks instance is known at all,
          if a target has no VCenterFqdn configured (guestOS checks not enabled for that
          endpoint), or if no VM name is configured.
        - Fail: A target's connection failed, the guestOS vCenter connection or credential
          could not be established, or a guestOS command failed or returned no parseable chage output.
        - Fail: An account's password has already expired.
        - Warning: An account's password is set to expire, or expires in fewer than WarningThresholdDays (default 30) days.
        - Pass: Every account's password is at least WarningThresholdDays (default 30) days from expiration or never expires.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .PARAMETER WarningThresholdDays
        Number of days before expiry at which a Warning is raised instead of a Pass. Default 30.

        .OUTPUTS
        [Object[]] One VcfUpgradePrecheck.Result object per known Aria Operations for Networks instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 365)] [Int]$WarningThresholdDays = 30
    )

    $startedAt = Get-Date
    $checkId = 'aria_ops_for_networks_password_expiration'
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

        $prepared = Get-VcfUpgradePrecheckAriaGuestOsTarget -CheckDescription 'appliance password expiration checks' -CheckId $checkId `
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
            -Credential $supportCredential -Endpoint $endpoint -NodeCommand 'Test-VcfUpgradePrecheckAriaOpsForNetworksNodePasswordExpiration' `
            -NodeNames $nodeNames -NodeParameters @{ WarningThresholdDays = $WarningThresholdDays })
        Remove-Variable -Name supportCredential -ErrorAction SilentlyContinue

        New-VcfUpgradePrecheckAriaGuestOsNodeResult -CheckId $checkId -Component $component `
            -DetailPrefix 'Checked password expiration for root, support, and consoleuser on' -DisplayName $resultDisplayName `
            -HostDetails $hostDetails -HostDetailsLabel 'Appliance Node Accounts' `
            -NodeCount $nodeNames.Count -SeverityByStatus $severityByStatus `
            -StartedAt $startedAt -TargetFqdn $target.Fqdn
    }

    return @($results)
}
#endregion
