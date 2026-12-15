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
#region vSAN service authentication
function Get-VcfUpgradePrecheckVsanServiceLockoutTime {

    <#
        .SYNOPSIS
        Finds a recent vSAN service-account lockout in the affected vCenter's appliance log.
        .DESCRIPTION
        Uses guest operations through the hosting vCenter. Only the latest matching timestamp
        from the bounded log sample is returned.
        .PARAMETER Context
        Run context with vCenter and optional appliance credential access.
        .PARAMETER ProbeStartedAt
        Start time of the vSAN configuration probe.
        .PARAMETER Server
        FQDN of the affected vCenter.
        .OUTPUTS
        [DateTimeOffset] Recent lockout timestamp, when available.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanServiceLockoutTime -Context $context -ProbeStartedAt $probeStartedAt -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([DateTimeOffset])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [DateTimeOffset]$ProbeStartedAt,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $scriptText = 'set -o pipefail; tail -n 2000 -- /var/log/vmware/vsan-health/vsanvcmgmtd.log | awk ''/sub="?StsUtil/ && /User account locked: [{]Name: vsansvc-/ { stamp=$1 } END { if (stamp != "") print stamp }'''
    try {
        $credential = Get-VcfUpgradePrecheckComponentCredential -Context $Context -ResourceType VCENTER -AccountType USER -Fqdn $Server -Username root
        $hostingServer = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $hostingServer
        $vmName = ($Server -split '\.', 2)[0]
        $result = Invoke-VcfApplianceCommand -Context $Context -Credential $credential -Fqdn $Server -ScriptText $scriptText -Server $hostingServer -VmName $vmName
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not inspect the vSAN management log on '$Server' through guest operations."
        return
    }
    if (-not $result.Success) { return }

    $timestampText = ([String]$result.ScriptOutput).Trim()
    if ($timestampText -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$') { return }
    $timestamp = [DateTimeOffset]::MinValue
    $parsed = [DateTimeOffset]::TryParse($timestampText, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$timestamp)
    if ($parsed -and $timestamp -ge $ProbeStartedAt.AddMinutes(-5) -and $timestamp -le [DateTimeOffset]::UtcNow) {
        return $timestamp.ToUniversalTime()
    }
}
function Test-VcfVsanServiceAuthentication {

    <#
        .SYNOPSIS
        Checks that the vSAN management API accepts an authenticated vCenter session.
        .DESCRIPTION
        Probes one vSAN-enabled cluster per vCenter. After a persistent authentication
        rejection, looks for a recent service-account lockout when appliance access is available.
        .PARAMETER Context
        Run context with vCenter connection information.
        .PARAMETER DisplayName
        Optional friendly name for the check result.
        .OUTPUTS
        [PSObject[]] One check result per vCenter.
        .EXAMPLE
        Test-VcfVsanServiceAuthentication -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Area vSAN -CheckId 'vsan_service_authentication' -Context $Context -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)

        $probeStartedAt = [DateTimeOffset]::UtcNow
        try {
            return Invoke-VcfUpgradePrecheckVCenterRead -Context $Context -Server $VCenterFqdn -Request {
                $cluster = Get-VcfUpgradePrecheckClusterInventory -Server $VCenterFqdn |
                    Where-Object -Property VsanEnabled -EQ -Value $true | Select-Object -First 1
                if ($null -eq $cluster) {
                    return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No vSAN-enabled clusters were found.'; SkipReasonTag = 'No vSAN clusters' }
                }
                try {
                    $configuration = @(Get-VsanClusterConfiguration -Cluster $cluster -Server $VCenterFqdn -ErrorAction Stop)
                } catch {
                    $_.Exception.Data['VcfVsanConfigurationRead'] = $true
                    throw
                }
                if ($configuration.Count -ne 1 -or $configuration[0].VsanEnabled -ne $true) {
                    return [PSCustomObject]@{ Status = 'Error'; Detail = "vCenter '$VCenterFqdn' did not return an enabled vSAN configuration for '$($cluster.Name)'." }
                }
                return [PSCustomObject]@{ Status = 'Pass'; Detail = "vCenter '$VCenterFqdn' returned vSAN configuration for '$($cluster.Name)'." }
            }
        } catch {
            if (-not $_.Exception.Data.Contains('VcfVsanConfigurationRead') -or -not $_.Exception.Data.Contains('VcfSessionRetried')) {
                $_.Exception.Data['VcfSessionRetried'] = $true
                throw
            }
            $lockoutTime = Get-VcfUpgradePrecheckVsanServiceLockoutTime -Context $Context -ProbeStartedAt $probeStartedAt -Server $VCenterFqdn
            $detail = "vCenter '$VCenterFqdn' returned inventory, but the vSAN API rejected the session after reconnecting. Check vsanvcmgmtd.log for a locked vsansvc account."
            if ($null -ne $lockoutTime) {
                $detail = "The vSAN API rejected the session on '$VCenterFqdn'. The appliance log records a locked vSAN service account at $($lockoutTime.ToString('yyyy-MM-dd HH:mm:ss')) UTC."
            }
            return [PSCustomObject]@{ Status = 'Fail'; Detail = $detail }
        }
    }
}
#endregion
