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
#region ESX native host configuration prerequisites
function Get-VcfUpgradePrecheckEsxManagerDnsState {
    <#
        .SYNOPSIS
        Checks whether the owning SDDC Manager can resolve ESX inventory names.
        .DESCRIPTION
        Uses the manager's system resolver through VMware Tools. Sends at most 32 distinct
        names per guest command and retains completed batches if a later request fails.
        .PARAMETER Context
        Current owning manager and session credentials.
        .PARAMETER VMHost
        Hosts in the current vCenter inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxManagerDnsState -Context $context -VMHost $hosts
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $result = @{}
    $names = @($VMHost | ForEach-Object { [String]$_.Name } |
        Where-Object { $_.Length -le 253 -and $_ -cmatch '\A[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+\z' } |
        Sort-Object -Unique)
    if ($names.Count -eq 0) { return $result }
    $manager = [String]$Context.SddcManagerFqdn
    if ([String]::IsNullOrWhiteSpace($manager)) { return $result }
    $managerShortName = ($manager -split '\.')[0]
    $acceptedIdentities = @($manager.TrimEnd('.'), $managerShortName)
    $batchSize = 32
    $guestResolver = @'
import base64, concurrent.futures, json, socket, sys

def resolve(name):
    try:
        return "Resolved" if socket.getaddrinfo(name, None, type=socket.SOCK_STREAM) else "Unknown"
    except socket.gaierror as error:
        return "Unresolved" if error.errno == socket.EAI_NONAME else "Unknown"

names = json.loads(base64.b64decode(sys.argv[1]))
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    print(json.dumps({"manager": socket.gethostname(), "hosts": dict(zip(names, pool.map(resolve, names)))}))
'@
    $guestResolver = $guestResolver.Replace("`r`n", "`n")
    try {
        $server = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
        for ($offset = 0; $offset -lt $names.Count; $offset += $batchSize) {
            $last = [Math]::Min($offset + $batchSize, $names.Count) - 1
            $batch = @($names[$offset..$last])
            $json = ConvertTo-Json -InputObject $batch -Compress
            $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $scriptText = "timeout 45 python3 -B - '$encoded' <<'VCF_ESX_DNS'`n$guestResolver`nVCF_ESX_DNS"
            $command = Invoke-VcfApplianceCommand -Context $Context -Credential $credential -Fqdn $manager -ScriptText $scriptText -Server $server -VmName $managerShortName
            if (-not $command.Success) { break }
            $evidence = ConvertFrom-Json -InputObject $command.ScriptOutput -AsHashtable -ErrorAction Stop
            if (([String]$evidence.manager).TrimEnd('.') -notin $acceptedIdentities -or
                $evidence.hosts -isnot [Collections.IDictionary] -or $evidence.hosts.Count -ne $batch.Count) { break }
            $invalidKeys = @($batch | Where-Object { $_ -cnotin $evidence.hosts.Keys -or $evidence.hosts[$_] -cnotin @('Resolved', 'Unresolved', 'Unknown') })
            if ($invalidKeys.Count -gt 0) { break }
            foreach ($name in $batch) { $result[$name] = $evidence.hosts[$name] }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message 'Could not complete ESX hostname resolution through SDDC Manager guest operations.'
    }
    return $result
}
function Get-VcfUpgradePrecheckEsxManagerDnsFinding {
    <#
        .SYNOPSIS
        Reports manager-side DNS readiness for an ESX host.
        .PARAMETER HostName
        Host inventory name.
        .PARAMETER State
        Host's result from the SDDC Manager system resolver.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxManagerDnsFinding -HostName 'esx01.example.com' -State Resolved
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$HostName,
        [Parameter()] [String]$State
    )

    $status = 'Fail'
    $detail = 'Could not verify name resolution from SDDC Manager. Check manager guest access and rerun the check.'
    if ($State -ceq 'Resolved') {
        $status = 'Pass'
        $detail = 'SDDC Manager resolved the ESX hostname.'
    } elseif ($State -ceq 'Unknown') {
        $detail = 'The SDDC Manager resolver did not return a conclusive result. Check its DNS servers and rerun the check.'
    } elseif ($State -ceq 'Unresolved') {
        $detail = 'SDDC Manager could not resolve the ESX hostname. Upgrade readiness requires this name to resolve. Correct the DNS records and rerun the check. [Resolve ESX hostname issues](https://knowledge.broadcom.com/external/article/447709).'
    }
    return [PSCustomObject]@{ Object = "$HostName / manager DNS"; Status = $status; FaultType = 'ManagerDns'; Detail = $detail }
}
function Test-VcfEsxManagerDnsReadiness {
    <#
        .SYNOPSIS
        Checks ESX hostname resolution from SDDC Manager.
        .DESCRIPTION
        Reads the owning vCenter's host names and resolves them on the manager appliance.
        A failed lookup or incomplete evidence fails the readiness check.
        .PARAMETER Context
        Current manager, vCenter scope, and guest credentials.
        .PARAMETER DisplayName
        Optional report label.
        .EXAMPLE
        Test-VcfEsxManagerDnsReadiness -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'esx_manager_dns_readiness' -Area 'ESX' -DisplayName $DisplayName -Body {
        Param($Context, $VCenterFqdn)
        $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Server $VCenterFqdn)
        if ($hosts.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'vCenter returned no ESX hosts to verify.'; Rows = @() }
        }
        $states = Get-VcfUpgradePrecheckEsxManagerDnsState -Context $Context -VMHost $hosts
        $rows = @(foreach ($vmHost in $hosts) {
            $hostName = [String]$vmHost.Name
            Get-VcfUpgradePrecheckEsxManagerDnsFinding -HostName $hostName -State $states[$hostName]
        })
        $status = 'Pass'
        if ('Fail' -in $rows.Status) { $status = 'Fail' }
        return [PSCustomObject]@{ Status = $status; Detail = "Checked $($hosts.Count) ESX host names from SDDC Manager."; Rows = $rows }
    }
}
function Get-VcfUpgradePrecheckEsxHostnameSyntaxFinding {
    <#
        .SYNOPSIS
        Evaluates the VCF 9.0 native host-inventory FQDN syntax prerequisite.
        .DESCRIPTION
        Matches the complete inventory name against the native ASCII label policy.
        Syntax does not establish DNS resolution, address ownership or connectivity.
        .PARAMETER HostName
        HostSystem name collected from the owning vCenter inventory.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostnameSyntaxFinding -HostName 'esx.example.com'
        .NOTES
        Read-only VCF 9 predicate; discovery endpoint validation uses a different contract.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyString()] [String]$HostName
    )

    $status = 'Fail'
    $detail = 'The owning host inventory name is unavailable.'
    if (-not [String]::IsNullOrWhiteSpace($HostName)) {
        try {
            $valid = [Regex]::IsMatch($HostName, '\A((?!-)[A-Za-z0-9-]{1,63}(?<!-)\.)+[A-Za-z]{2,63}\z', [Text.RegularExpressions.RegexOptions]::None, [TimeSpan]::FromMilliseconds(100))
            if ($valid) { $status = 'Pass'; $detail = 'The host inventory name satisfies the VCF 9.0 native FQDN syntax prerequisite.' }
            else { $status = 'Fail'; $detail = 'Host inventory name fails the VCF 9 FQDN syntax prerequisite. Verify its registered identity and supported naming procedure before upgrading.' }
        } catch { $detail = 'Host inventory name syntax could not be evaluated within the validation limit.' }
    }
    $detail += ' Syntax does not establish resolution through SDDC Manager, address ownership or connectivity.'
    return [PSCustomObject]@{ Object = "$HostName / hostname syntax"; Status = $status; FaultType = 'HostnameSyntax'; Detail = $detail }
}
function Get-VcfUpgradePrecheckEsxServiceFinding {
    <#
        .SYNOPSIS
        Evaluates one exact native host service running flag.
        .DESCRIPTION
        Missing, duplicate or non-Boolean evidence errors; startup policy never substitutes for running state.
        .PARAMETER FaultType
        Stable report finding type.
        .PARAMETER HostName
        Owning inventory host name.
        .PARAMETER Key
        Exact service key.
        .PARAMETER Service
        Complete native service list from the owned host view.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxServiceFinding -FaultType NtpService -HostName 'esx.example.com' -Key ntpd -Service $view.Config.Service.Service
        .NOTES
        Does not start services or change the configured time protocol.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$FaultType,
        [Parameter(Mandatory = $true)] [String]$HostName,
        [Parameter(Mandatory = $true)] [ValidateSet('vpxa','ntpd')] [String]$Key,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Service
    )

    $status = 'Fail'
    $detail = "Expected one $Key service with a Boolean running flag; service evidence is missing, ambiguous, or malformed."
    $matching = @($Service | Where-Object { $null -ne $_ -and $_.Key -ceq $Key })
    if ($matching.Count -eq 1 -and $matching[0].Running -is [Bool]) {
        if ($matching[0].Running) { $status = 'Pass'; $detail = "The $Key service is running." }
        else { $status = 'Fail'; $detail = "The $Key service is stopped. Review the host service configuration and native upgrade prechecks before upgrading." }
    }
    if ($Key -eq 'ntpd') { $detail += ' This tests the native NTP-service prerequisite, separately from clock synchronization or PTP; verify target requirements before changing time protocols.' }
    return [PSCustomObject]@{ Object = "$HostName / $Key"; Status = $status; FaultType = $FaultType; Detail = $detail }
}
function Get-VcfUpgradePrecheckEsxPasswordAgingFinding {
    <#
        .SYNOPSIS
        Evaluates the native finite password maximum-age policy prerequisite.
        .DESCRIPTION
        Reads Security.PasswordMaxDays from exactly one native option. This is configured policy,
        not the root account's days remaining, credential validity or password complexity.
        .PARAMETER HostName
        Owning inventory host name.
        .PARAMETER Option
        Complete native host configuration option list.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxPasswordAgingFinding -HostName 'esx.example.com' -Option $view.Config.Option
        .NOTES
        Does not retrieve passwords, rotate credentials or change policy.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$HostName,
        [Parameter(Mandatory = $true)] [AllowNull()] [AllowEmptyCollection()] [Object[]]$Option
    )

    $status = 'Fail'
    $detail = 'A unique integral Security.PasswordMaxDays policy value could not be established.'
    $matching = @($Option | Where-Object { $null -ne $_ -and $_.Key -ceq 'Security.PasswordMaxDays' })
    $days = 0L
    if ($matching.Count -eq 1 -and $matching[0].Value -isnot [Bool] -and
        [Long]::TryParse([String]$matching[0].Value, [Globalization.NumberStyles]::Integer, [Globalization.CultureInfo]::InvariantCulture, [Ref]$days)) {
        if ($days -eq 99999) {
            $detail = 'Security.PasswordMaxDays is 99999 (no expiration). This can cause password validation to fail during ESX host upgrades in VCF Operations. Set a finite maximum age under Advanced System Settings on the host. KB 454682 uses 9999 days as an example.'
        } elseif ($days -gt 0) {
            $status = 'Pass'
            $detail = "Configured Security.PasswordMaxDays=$days days sets a finite lifetime."
        } else {
            $detail = "Security.PasswordMaxDays is $days. Set a positive, finite maximum age under Advanced System Settings on the host."
        }
    }
    $detail += ' This policy value does not establish the root account password expiration date or remaining lifetime.'
    return [PSCustomObject]@{ Object = "$HostName / Security.PasswordMaxDays"; Status = $status; FaultType = 'PasswordAgingPolicy'; Detail = $detail }
}
function Get-VcfUpgradePrecheckEsxHostConfigurationSnapshot {
    <#
        .SYNOPSIS
        Collects shared host configuration in bounded vCenter requests.
        .DESCRIPTION
        Projects only vpxa, NTP and password-aging evidence into a scalar snapshot. Missing
        or duplicate host observations remain unknown. A failed batch stops later requests.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER VMHost
        Fresh selected-domain host inventory.
        .EXAMPLE
        $snapshot = Get-VcfUpgradePrecheckEsxHostConfigurationSnapshot -Server $server -VMHost $hosts
        .NOTES
        SDK views are released between batches and are never retained by worker snapshots.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [String]$Server,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [Object[]]$VMHost
    )

    $snapshot = @{}
    $ids = @($VMHost | Where-Object { $_.ConnectionState -in @('Connected', 'Maintenance') } | ForEach-Object {
        $hostId = [String]$_.ExtensionData.MoRef.Value
        if ($hostId) { "HostSystem-$hostId" }
    } | Sort-Object -Unique)
    foreach ($id in $ids) { $snapshot[$id] = $null }
    $batchSize = 32
    $properties = @('Config.Service', 'Config.Option')
    $requests = 0
    for ($offset = 0; $offset -lt $ids.Count; $offset += $batchSize) {
        $last = [Math]::Min($offset + $batchSize, $ids.Count) - 1
        $batch = @($ids[$offset..$last])
        try {
            $requests++
            $views = @(Get-View -Id $batch -Server $Server -Property $properties -ErrorAction Stop)
        } catch { break }
        foreach ($group in @($views | Group-Object { "$($_.MoRef.Type)-$($_.MoRef.Value)" })) {
            if ($group.Name -notin $batch -or $group.Count -ne 1) { continue }
            $view = $group.Group[0]
            $snapshot[$group.Name] = [PSCustomObject]@{
                MoRef = [PSCustomObject]@{ Type = 'HostSystem'; Value = [String]$view.MoRef.Value }
                Config = [PSCustomObject]@{
                    Service = [PSCustomObject]@{ Service = @($view.Config.Service.Service | Where-Object { $_.Key -cin @('vpxa', 'ntpd') } | ForEach-Object { [PSCustomObject]@{ Key = [String]$_.Key; Running = if ($_.Running -is [Bool]) { $_.Running } else { $null } } }) }
                    Option = @($view.Config.Option | Where-Object Key -CEQ 'Security.PasswordMaxDays' | ForEach-Object { [PSCustomObject]@{ Key = [String]$_.Key; Value = if ($_.Value -is [String] -or $_.Value -is [ValueType]) { $_.Value } else { $null } } })
                }
            }
        }
        $views = $null
        $view = $null
        $group = $null
    }
    Write-LogMessage -Type DEBUG -Message "[$Server] Central host configuration inventory: $($ids.Count) hosts, $requests bounded requests; workers reuse compact evidence."
    return $snapshot
}
function Get-VcfUpgradePrecheckEsxHostConfigurationFinding {
    <#
        .SYNOPSIS
        Shares one owned host view read across vpxa, ntpd and applicable password-aging prerequisites.
        .DESCRIPTION
        Requires one matching HostSystem view. Collection errors produce independent unavailable
        findings without inferring service state or policy from connection state or defaults.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .PARAMETER Snapshot
        Optional centrally collected configuration; missing entries stay unverified without new requests.
        .PARAMETER IncludeHostnameSyntax
        Adds the verified VCF 9.0 native inventory-name syntax predicate.
        .PARAMETER IncludePasswordAging
        Adds the VCF Operations host-upgrade password-aging prerequisite.
        .PARAMETER VMHost
        Inventory host and its managed object reference.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostConfigurationFinding -Server 'vc.example.com' -VMHost $vmHost
        .NOTES
        Read-only configuration collection; no additional root credential, SSH or per-predicate query.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$IncludeHostnameSyntax,
        [Parameter(Mandatory = $false)] [Switch]$IncludePasswordAging,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [Hashtable]$Snapshot,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $view = $null
    $hostId = [String]$VMHost.ExtensionData.MoRef.Value
    if ($VMHost.ConnectionState -in @('Connected','Maintenance') -and -not [String]::IsNullOrWhiteSpace($hostId)) {
        try {
            $views = @()
            if ($PSBoundParameters.ContainsKey('Snapshot')) { $views = @($Snapshot["HostSystem-$hostId"]) }
            else { $views = @(Get-View -Id "HostSystem-$hostId" -Server $Server -Property Config.Service,Config.Option -ErrorAction Stop) }
            if ($views.Count -eq 1 -and $null -ne $views[0] -and $views[0].MoRef.Type -ceq 'HostSystem' -and $views[0].MoRef.Value -ceq $hostId) { $view = $views[0] }
        } catch { Write-LogMessage -Type DEBUG -Message "[$Server] Host '$($VMHost.Name)' configuration evidence could not be collected." }
    }
    $services = @(); $options = @()
    if ($null -ne $view) { $services = @($view.Config.Service.Service); $options = @($view.Config.Option) }
    $rows = @(
        Get-VcfUpgradePrecheckEsxServiceFinding -FaultType VpxaService -HostName $VMHost.Name -Key vpxa -Service $services
        Get-VcfUpgradePrecheckEsxServiceFinding -FaultType NtpService -HostName $VMHost.Name -Key ntpd -Service $services
        if ($IncludePasswordAging) { Get-VcfUpgradePrecheckEsxPasswordAgingFinding -HostName $VMHost.Name -Option $options }
    )
    if ($IncludeHostnameSyntax) { $rows += Get-VcfUpgradePrecheckEsxHostnameSyntaxFinding -HostName $VMHost.Name }
    if ($null -eq $view) {
        foreach ($row in $rows) { $row.Status = 'Fail'; $row.Detail = 'Host configuration is unavailable. Verify connection, object identity, permissions and API access; hostname, service and policy readiness remain unverified.' }
    }
    return $rows
}
#endregion
