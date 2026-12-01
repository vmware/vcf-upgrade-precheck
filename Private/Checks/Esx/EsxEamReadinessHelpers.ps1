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
#region EsxEamReadiness
function Get-VcfUpgradePrecheckEamSession {
    <#
        .SYNOPSIS
        Selects an owning vCenter SOAP session with global EAM visibility.
        .DESCRIPTION
        Reads the owning SessionManager.CurrentSession key for privilege checks and
        the connection cookie for transport, with EAM.View or EAM.Modify on the root folder. Solution-scoped
        agency inventories cannot establish absence.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckEamSession -Server 'vc.example.com'
        .NOTES
        Returns a session secret for immediate transport use only; never report or log it.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $connections = @($global:DefaultVIServers | Where-Object { $_.Name -ieq $Server -and $_.IsConnected })
    if ($connections.Count -ne 1 -or [String]::IsNullOrWhiteSpace($connections[0].SessionId)) {
        throw [InvalidOperationException]::new('An unambiguous owning vCenter session is required for EAM collection.')
    }
    try {
        $instance = Get-View -Id ServiceInstance -Server $Server -ErrorAction Stop
        $manager = Get-View -Id $instance.Content.SessionManager -Server $Server -Property CurrentSession -ErrorAction Stop
        $sessionKey = [String]$manager.CurrentSession.Key
        if ([String]::IsNullOrWhiteSpace($sessionKey)) { throw [InvalidOperationException]::new('Missing current session.') }
        $authorization = Get-View -Id $instance.Content.AuthorizationManager -Server $Server -ErrorAction Stop
        $privileges = @($authorization.HasPrivilegeOnEntity($instance.Content.RootFolder, $sessionKey, @('EAM.View', 'EAM.Modify')))
    } catch {
        throw [InvalidOperationException]::new('Owning vCenter current-session or privilege lookup failed; reconnect and verify vCenter API access.')
    }
    if ($privileges.Count -ne 2 -or $true -notin $privileges) {
        throw [InvalidOperationException]::new('Global EAM.View or EAM.Modify visibility could not be established.')
    }
    return $connections[0].SessionId.Trim('"')
}
function Invoke-VcfUpgradePrecheckEamQuery {
    <#
        .SYNOPSIS
        Sends a read-only EAM SOAP query using the owning vCenter session.
        .DESCRIPTION
        Accepts only agency enumeration and agency/agent runtime reads. Validates
        the SOAP response and distinguishes the native initialization fault.
        .PARAMETER AllowInsecureTls
        Current run TLS policy.
        .PARAMETER Method
        Allowlisted read-only SOAP operation.
        .PARAMETER Reference
        EAM managed object reference value.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER SessionId
        Owning vCenter SOAP session secret.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckEamQuery -AllowInsecureTls $false -Method QueryAgency -Reference EsxAgentManager -Server 'vc.example.com' -SessionId $session
        .NOTES
        Uses EAM 1.0 read operations; does not invoke lifecycle or repair operations.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Bool]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [ValidateSet('QueryAgency', 'AgencyQueryRuntime', 'QueryAgent', 'AgentQueryRuntime')] [String]$Method,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Reference,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$SessionId
    )

    $type = 'Agency'
    if ($Method -eq 'QueryAgency') { $type = 'EsxAgentManager' }
    if ($Method -eq 'AgentQueryRuntime') { $type = 'Agent' }
    $escaped = [Security.SecurityElement]::Escape($Reference)
    $body = "<s:Envelope xmlns:s=`"http://schemas.xmlsoap.org/soap/envelope/`"><s:Body><$Method xmlns=`"urn:eam`"><_this type=`"$type`">$escaped</_this></$Method></s:Body></s:Envelope>"
    $diagnostic = "EAM $Method request failed; verify connectivity and TLS trust."
    try {
        $response = Invoke-WebRequest -Uri "https://$Server/eam/sdk" -Method Post -Body $body -ContentType 'text/xml; charset=utf-8' `
            -Headers @{ SOAPAction = '"urn:eam/1.0"'; Cookie = "vmware_soap_session=`"$SessionId`"" } `
            -TimeoutSec 30 -MaximumRedirection 0 -SkipHttpErrorCheck -SkipCertificateCheck:$AllowInsecureTls -ErrorAction Stop
        $diagnostic = "EAM $Method returned HTTP $([Int]$response.StatusCode) with an invalid SOAP response."
        if ($response.StatusCode -in @(401, 403)) {
            return [PSCustomObject]@{ State = 'Fail'; Values = @(); Diagnostic = "EAM $Method returned HTTP $([Int]$response.StatusCode); reconnect and verify global EAM.View or EAM.Modify privileges." }
        }
        $settings = [Xml.XmlReaderSettings]::new()
        $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null
        $settings.MaxCharactersInDocument = 4194304
        if ($response.Content -is [Byte[]]) { $source = [IO.MemoryStream]::new($response.Content, $false) }
        else { $source = [IO.StringReader]::new([String]$response.Content) }
        $reader = $null
        try {
            $reader = [Xml.XmlReader]::Create($source, $settings)
            $document = [Xml.XmlDocument]::new(); $document.XmlResolver = $null; $document.Load($reader)
        } finally {
            if ($null -ne $reader) { $reader.Dispose() }
            $source.Dispose()
        }
        $ns = [Xml.XmlNamespaceManager]::new($document.NameTable)
        $ns.AddNamespace('s', 'http://schemas.xmlsoap.org/soap/envelope/')
        $ns.AddNamespace('e', 'urn:eam')
        $fault = $document.SelectSingleNode('/s:Envelope/s:Body/s:Fault', $ns)
        if ($null -ne $fault) {
            $nativeFault = $fault.SelectSingleNode('detail/e:EamServiceNotInitializedFault', $ns)
            if ($null -ne $nativeFault) { return [PSCustomObject]@{ State = 'NotInitialized'; Values = @() } }
            $diagnostic = "EAM $Method returned a SOAP fault (HTTP $([Int]$response.StatusCode))."
            foreach ($faultDetail in $fault.SelectNodes('detail/*')) {
                $faultType = $faultDetail.GetAttribute('type', 'http://www.w3.org/2001/XMLSchema-instance').Split(':')
                if ($faultType.Count -ne 2 -or $faultDetail.GetNamespaceOfPrefix($faultType[0]) -ne 'urn:eam') { continue }
                if ($faultType[1] -eq 'EamServiceNotInitialized') { return [PSCustomObject]@{ State = 'NotInitialized'; Values = @() } }
                if ($faultType[1] -eq 'EamInvalidLogin') {
                    $diagnostic = "EAM $Method returned EamInvalidLogin (HTTP $([Int]$response.StatusCode)); reconnect the owning vCenter session."
                }
            }
            foreach ($faultName in @('NotAuthenticated', 'NoPermission', 'InvalidArgument', 'ManagedObjectNotFound')) {
                if ($null -ne $fault.SelectSingleNode("detail/*[local-name()='${faultName}Fault']")) {
                    $diagnostic = "EAM $Method returned $faultName (HTTP $([Int]$response.StatusCode)); verify the session, permissions and EAM API availability."
                    break
                }
            }
            return [PSCustomObject]@{ State = 'Fail'; Values = @(); Diagnostic = $diagnostic }
        }
        $payloads = @($document.SelectNodes("/s:Envelope/s:Body/e:${Method}Response", $ns))
        if ($response.StatusCode -ne 200 -or $payloads.Count -ne 1) { throw [InvalidOperationException]::new('Unexpected EAM SOAP response.') }
        $values = @($payloads[0].SelectNodes('./e:returnval', $ns))
        return [PSCustomObject]@{ State = 'Complete'; Values = $values }
    } catch {
        return [PSCustomObject]@{ State = 'Fail'; Values = @(); Diagnostic = $diagnostic }
    }
}
function Get-VcfUpgradePrecheckEamInventory {
    <#
        .SYNOPSIS
        Collects fresh EAM agency and agent runtime evidence once per vCenter.
        .DESCRIPTION
        Ignores uninstalled agencies and counts only agent runtime VM references.
        Retains proven agents after partial failures; incomplete enumeration cannot pass.
        .PARAMETER Context
        Current TLS policy.
        .PARAMETER Server
        Owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckEamInventory -Context $context -Server 'vc.example.com'
        .NOTES
        Inventory is invocation-scoped and read-only during parallel host projection.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $inventory = [PSCustomObject]@{ Server = $Server; Initialized = $null; Complete = $false; Diagnostic = ''; Agents = [Collections.Generic.List[Object]]::new() }
    try { $session = Get-VcfUpgradePrecheckEamSession -Server $Server } catch {
        $inventory.Diagnostic = 'Owning vCenter session/privilege lookup failed; reconnect and verify vCenter API access and global EAM.View or EAM.Modify privileges.'
        if ($_.Exception.Message -in @('An unambiguous owning vCenter session is required for EAM collection.', 'Global EAM.View or EAM.Modify visibility could not be established.', 'Owning vCenter current-session or privilege lookup failed; reconnect and verify vCenter API access.')) {
            $inventory.Diagnostic = $_.Exception.Message
        }
        return $inventory
    }
    $query = @{ AllowInsecureTls = $Context.AllowInsecureTls; Server = $Server; SessionId = $session }
    $agencies = Invoke-VcfUpgradePrecheckEamQuery @query -Method QueryAgency -Reference EsxAgentManager
    if ($agencies.State -eq 'NotInitialized') { $inventory.Initialized = $false; return $inventory }
    if ($agencies.State -ne 'Complete') {
        if ($agencies.PSObject.Properties['Diagnostic']) { $inventory.Diagnostic = $agencies.Diagnostic }
        return $inventory
    }
    $inventory.Initialized = $true
    $inventory.Complete = $true
    $seenAgencies = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $seenAgents = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $requests = 1
    foreach ($agency in $agencies.Values) {
        if ($requests -ge 1000) { $inventory.Complete = $false; break }
        if ($agency.GetAttribute('type') -ne 'Agency' -or -not $agency.InnerText -or -not $seenAgencies.Add($agency.InnerText)) { $inventory.Complete = $false; continue }
        $runtime = Invoke-VcfUpgradePrecheckEamQuery @query -Method AgencyQueryRuntime -Reference $agency.InnerText
        $requests++
        if ($runtime.State -eq 'NotInitialized') { $inventory.Initialized = $false; $inventory.Complete = $false; break }
        if ($runtime.State -ne 'Complete' -or $runtime.Values.Count -ne 1) {
            $inventory.Complete = $false
            if ($runtime.PSObject.Properties['Diagnostic']) { $inventory.Diagnostic = $runtime.Diagnostic }
            continue
        }
        $goal = [String]$runtime.Values[0].goalState
        if ($goal -eq 'uninstalled') { continue }
        if ($goal -notin @('enabled', 'disabled')) { $inventory.Complete = $false; continue }
        if ($requests -ge 1000) { $inventory.Complete = $false; break }
        $agents = Invoke-VcfUpgradePrecheckEamQuery @query -Method QueryAgent -Reference $agency.InnerText
        $requests++
        if ($agents.State -eq 'NotInitialized') { $inventory.Initialized = $false; $inventory.Complete = $false; break }
        if ($agents.State -ne 'Complete') {
            $inventory.Complete = $false
            if ($agents.PSObject.Properties['Diagnostic']) { $inventory.Diagnostic = $agents.Diagnostic }
            continue
        }
        foreach ($agent in $agents.Values) {
            if ($requests -ge 1000) { $inventory.Complete = $false; break }
            if ($agent.GetAttribute('type') -ne 'Agent' -or -not $agent.InnerText -or -not $seenAgents.Add($agent.InnerText)) { $inventory.Complete = $false; continue }
            $agentRuntime = Invoke-VcfUpgradePrecheckEamQuery @query -Method AgentQueryRuntime -Reference $agent.InnerText
            $requests++
            if ($agentRuntime.State -eq 'NotInitialized') { $inventory.Initialized = $false; $inventory.Complete = $false; break }
            if ($agentRuntime.State -ne 'Complete' -or $agentRuntime.Values.Count -ne 1) {
                $inventory.Complete = $false
                if ($agentRuntime.PSObject.Properties['Diagnostic']) { $inventory.Diagnostic = $agentRuntime.Diagnostic }
                continue
            }
            $value = $agentRuntime.Values[0]
            if ($null -eq $value.host) { continue }
            if ($value.host.type -ne 'HostSystem' -or -not $value.host.InnerText) { $inventory.Complete = $false; continue }
            if ($null -eq $value.vm) { continue }
            if ($value.vm.type -ne 'VirtualMachine' -or -not $value.vm.InnerText) { $inventory.Complete = $false; continue }
            $inventory.Agents.Add([PSCustomObject]@{ HostId = [String]$value.host.InnerText; AgentId = [String]$agent.InnerText; VmId = [String]$value.vm.InnerText })
        }
        if ($inventory.Initialized -eq $false) { break }
    }
    return $inventory
}
function Get-VcfUpgradePrecheckEsxEamFinding {
    <#
        .SYNOPSIS
        Projects independent EAM initialization and agent-presence findings for one host.
        .DESCRIPTION
        Known uninitialized EAM warns for VCF upgrade readiness and fails under assessment policy.
        Positive agent-VM counts warn even with incomplete
        inventory; zero passes only after complete enumeration from the owning vCenter.
        .PARAMETER Inventory
        Invocation-scoped EAM evidence for the owning vCenter.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER UpgradeReadiness
        Applies the VCF upgrade readiness verdict when EAM reports that it is uninitialized.
        .PARAMETER VMHost
        Current host inventory object.
        .EXAMPLE
        Get-VcfUpgradePrecheckEsxEamFinding -Inventory $inventory -Server 'vc.example.com' -VMHost $hostObject
        .NOTES
        Does not infer agent identities from VM names or affect agency lifecycle.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Inventory,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter()] [Switch]$UpgradeReadiness,
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $initialization = 'Fail'
    $presence = 'Fail'
    $detail = 'EAM inventory is incomplete or unavailable; verify global EAM.View privileges and connectivity.'
    $agentDetail = $detail
    $hostId = [String]$VMHost.ExtensionData.MoRef.Value
    if ($null -ne $Inventory -and $Inventory.Server -ieq $Server) {
        if ($Inventory.Diagnostic) {
            $detail = "EAM inventory is incomplete or unavailable. $($Inventory.Diagnostic)"
            $agentDetail = $detail
        }
        if ($Inventory.Initialized -is [Bool]) {
            if ($Inventory.Initialized) { $initialization = 'Pass' }
            else {
                $detail = 'ESX Agent Manager (EAM) has not initialized. Check the service on the owning vCenter and rerun the check. [Troubleshoot EAM](https://knowledge.broadcom.com/external/article/416935).'
                if ($UpgradeReadiness) {
                    $initialization = 'Warning'
                    $presence = 'Skipped'
                    $agentDetail = 'Agent VM presence is unverified because EAM has not initialized.'
                }
            }
        }
        if ($initialization -eq 'Pass') { $detail = 'EAM responded to agency enumeration without an initialization fault.' }
        if ($hostId) {
            $agents = @($Inventory.Agents | Where-Object { $_.HostId -ceq $hostId })
            if ($agents.Count -gt 0) {
                $presence = 'Warning'
                $references = @($agents | ForEach-Object { "agent=$($_.AgentId), VM=$($_.VmId)" }) -join '; '
                $agentDetail = "Found $($agents.Count) agent VM reference(s): $references. Review agent evacuation requirements before upgrading."
            } elseif ($Inventory.Complete -eq $true -and $initialization -eq 'Pass') {
                $presence = 'Pass'; $agentDetail = 'Complete EAM inventory contains no agent VM references for this host.'
            }
        }
        if ($Inventory.Complete -ne $true -and $initialization -eq 'Pass') {
            $initialization = 'Fail'; $detail = 'EAM enumeration began successfully but runtime or visibility evidence is incomplete.'
            if ($Inventory.Diagnostic) { $detail = "$detail $($Inventory.Diagnostic)" }
        }
    }
    return @(
        [PSCustomObject]@{ Object = "$($VMHost.Name) / EAM initialization"; Status = $initialization; FaultType = 'EamInitialization'; Detail = $detail },
        [PSCustomObject]@{ Object = "$($VMHost.Name) / EAM agent VMs"; Status = $presence; FaultType = 'EamAgentVms'; Detail = $agentDetail }
    )
}
#endregion
