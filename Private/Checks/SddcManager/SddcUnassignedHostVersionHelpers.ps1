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
#region Unassigned host version observations
function Get-VcfUpgradePrecheckUnassignedHostVersionRecord {
    <#
        .SYNOPSIS
        Identifies manager-owned unassigned hosts without interpreting missing ownership as absence.
        .DESCRIPTION
        Requires management/all-domain scope, explicit native unassigned status, absent domain/cluster references and unique manager IDs/FQDNs. Contradictory cluster membership prevents authentication.
        .PARAMETER Snapshot
        Complete owner-bound manager snapshot shared by version assessments.
        .EXAMPLE
        Get-VcfUpgradePrecheckUnassignedHostVersionRecord -Snapshot $snapshot
        .NOTES
        Workload-only selections exclude this manager-wide host pool.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    if (@($Snapshot.Domains | Where-Object Type -EQ MANAGEMENT).Count -eq 0) { return @() }
    $ids=@{};$names=@{};$references=@{}
    foreach ($hostRecord in $Snapshot.Hosts) { $ids[[String]$hostRecord.Id]++;$names[([String]$hostRecord.Fqdn).TrimEnd('.')]++ }
    foreach ($cluster in $Snapshot.Clusters) {
        foreach ($reference in $cluster.Hosts) {
            if ($reference.Id) { $references["id/$($reference.Id)"]=$true }
            if ($reference.Fqdn) { $references["name/$(([String]$reference.Fqdn).TrimEnd('.'))"]=$true }
        }
    }
    foreach ($hostRecord in @($Snapshot.Hosts | Where-Object { -not $_.Domain.Id })) {
        $fqdn=[String]$hostRecord.Fqdn;$id=[String]$hostRecord.Id
        $valid=$hostRecord.Id -is [String] -and -not [String]::IsNullOrWhiteSpace($id) -and $hostRecord.Fqdn -is [String] -and $fqdn -ceq $fqdn.Trim() -and $fqdn -match '\.' -and [Uri]::CheckHostName($fqdn.TrimEnd('.')) -eq [UriHostNameType]::Dns
        $valid=$valid -and $null -eq $hostRecord.Domain -and $null -eq $hostRecord.Cluster -and $hostRecord.Status -is [String] -and $hostRecord.Status -cin @('UNASSIGNED_USEABLE','UNASSIGNED_UNUSEABLE')
        $valid=$valid -and $ids[$id] -eq 1 -and $names[$fqdn.TrimEnd('.')] -eq 1 -and -not $references.ContainsKey("id/$id") -and -not $references.ContainsKey("name/$($fqdn.TrimEnd('.'))") -and -not $Snapshot.Errors.ContainsKey('Clusters')
        [PSCustomObject]@{Domain='Unassigned';DomainId='';Cluster='';Component='ESX';Id=$id;Target=$fqdn;Version=[String]$hostRecord.EsxiVersion;Owner='';Mor='';Parent='';Assignment='Unassigned';Valid=[Bool]$valid}
    }
}
function Get-VcfUpgradePrecheckUnassignedHostCredential {
    <#
        .SYNOPSIS
        Resolves resource-bound host credentials from one complete manager read.
        .DESCRIPTION
        Reuses the credential inventory validator. Requires exact resource ID/type/name and prefers one declared SERVICE account with a secret. An absent or secretless SERVICE entry permits one declared root account. Ambiguous or malformed accounts remain unavailable; no authentication retry occurs.
        .PARAMETER Context
        Owning manager context and explicit SDK connection.
        .PARAMETER Records
        Unique validated unassigned hosts.
        .EXAMPLE
        Get-VcfUpgradePrecheckUnassignedHostCredential -Context $context -Records $records
        .NOTES
        Returns only private PSCredentials keyed by host ID; callers release these after workers finish.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records
    )

    $result=@{}
    if ($Records.Count -eq 0) { return $result }
    $uri=$null;$connection=$Context.SddcManagerConnection
    if ($null -eq $connection -or @($connection).Count -ne 1 -or -not [Uri]::TryCreate([String]$connection.ServiceUri,[UriKind]::Absolute,[Ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host.TrimEnd('.') -ine ([String]$Context.SddcManagerFqdn).TrimEnd('.')) { throw [IO.InvalidDataException]::new('A unique owning-manager credential connection is required.') }
    try {
        $response=Invoke-VcfGetCredentials -Server $connection -ResourceType ESXI -ErrorAction Stop
        $entries=@(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $response -RequireMetadata:($Context.Mode -eq 'VCF9'))
        foreach ($record in $Records) {
            $boundEntries=@($entries | Where-Object { $_.Resource.ResourceId -is [String] -and $_.Resource.ResourceId -ceq $record.Id })
            if (@($boundEntries | Where-Object { $_.Resource.ResourceType -cne 'ESXI' -or $_.Resource.ResourceName -isnot [String] -or $_.Resource.ResourceName.TrimEnd('.') -ine $record.Target.TrimEnd('.') -or $_.AccountType -cnotin @('SERVICE','USER','SYSTEM') }).Count) { continue }
            $accounts=@($boundEntries | Where-Object AccountType -CEQ SERVICE)
            if ($accounts.Count -gt 1) { continue }
            $missingServiceSecret=$accounts.Count -eq 1 -and ($null -eq $accounts[0].Password -or ($accounts[0].Password -is [String] -and $accounts[0].Password.Length -eq 0)) -and $accounts[0].Username -match '\A[A-Za-z_][A-Za-z0-9_.@-]{0,127}\z'
            if ($accounts.Count -eq 0 -or $missingServiceSecret) { $accounts=@($boundEntries | Where-Object { $_.Username -ceq 'root' -and $_.AccountType -cin @('USER','SYSTEM') }) }
            if ($accounts.Count -ne 1 -or $accounts[0].Password -isnot [String] -or [String]::IsNullOrEmpty($accounts[0].Password) -or $accounts[0].Username -notmatch '\A[A-Za-z_][A-Za-z0-9_.@-]{0,127}\z') { continue }
            $result[$record.Id]=[PSCredential]::new($accounts[0].Username,(ConvertTo-SecureStringForCredential -PlainText $accounts[0].Password))
        }
    } finally { $entries=$null;$response=$null;$boundEntries=$null;$accounts=$null }
    return $result
}
function Invoke-VcfUpgradePrecheckHostVersionSoapDocument {
    <#
        .SYNOPSIS
        Reads a bounded host SOAP response through the existing private transport.
        .DESCRIPTION
        Disables DTDs and external resolution, rejects non-success HTTP/SOAP responses, and limits XML to one MiB. Request bodies and raw faults never appear in caller diagnostics.
        .PARAMETER ApiVersion
        SOAP version advertised by HostAgent;6.5 is used only for initial discovery.
        .PARAMETER Body
        Private SOAP envelope.
        .PARAMETER Context
        Existing scan TLS policy.
        .PARAMETER Server
        Explicit host FQDN.
        .PARAMETER Session
        Cookie session owned by this probe.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckHostVersionSoapDocument -Body $envelope -Context $context -Server 'esx.example.com' -Session $session
        .NOTES
        No redirects or retries; transport timeout is30seconds per request.
    #>

    [CmdletBinding()]
    [OutputType([Xml])]
    Param (
        [Parameter()] [ValidatePattern('\A[0-9]+(?:\.[0-9]+){1,3}\z')] [String]$ApiVersion='6.5',
        [Parameter(Mandatory = $true)] [String]$Body,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    )

    $response=Invoke-VcfUpgradePrecheckEsxSoapRead -ApiVersion $ApiVersion -Server $Server -Session $Session -Body $Body -AllowInsecureTls $Context.AllowInsecureTls
    if ($response.StatusCode -ne 200 -or $response.Content -isnot [String] -or $response.Content.Length -eq 0 -or $response.Content.Length -gt 1048576) { throw [IO.InvalidDataException]::new('Host SOAP response is unavailable or exceeds the document budget.') }
    $settings=[Xml.XmlReaderSettings]::new();$settings.DtdProcessing=[Xml.DtdProcessing]::Prohibit;$settings.XmlResolver=$null;$settings.MaxCharactersInDocument=1048576
    $reader=$null;$textReader=[IO.StringReader]::new($response.Content)
    try {
        $reader=[Xml.XmlReader]::Create($textReader,$settings)
        $document=[Xml.XmlDocument]::new();$document.XmlResolver=$null;$document.Load($reader)
    } finally { if ($null -ne $reader) { $reader.Dispose() };$textReader.Dispose();$response=$null }
    if ($document.DocumentElement.LocalName -cne 'Envelope' -or $document.DocumentElement.NamespaceURI -cne 'http://schemas.xmlsoap.org/soap/envelope/' -or $document.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*").Count -ne 1 -or $null -ne $document.SelectSingleNode("//*[local-name()='Fault']")) { throw [IO.InvalidDataException]::new('Host SOAP operation did not return one successful response.') }
    return $document
}
function Get-VcfUpgradePrecheckDirectHostSoapProduct {
    <#
        .SYNOPSIS
        Reads an authenticated host product using discovered native references.
        .DESCRIPTION
        Finds the exact host through SearchIndex, then reads one HostSystem's product and configured DNS identity. Rejects missing/duplicate properties, pagination, foreign objects and DNS mismatch.
        .PARAMETER ApiVersion
        SOAP version advertised by the verified HostAgent.
        .PARAMETER Context
        Scan TLS policy.
        .PARAMETER Server
        Exact manager-owned FQDN.
        .PARAMETER ServiceContent
        HostAgent service discovery record.
        .PARAMETER Session
        Authenticated private host session.
        .EXAMPLE
        Get-VcfUpgradePrecheckDirectHostSoapProduct -ApiVersion '9.0.0.0' -Context $context -Server 'esx.example.com' -ServiceContent $content -Session $session
        .NOTES
        Two read operations; no hardcoded host managed-object reference.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidatePattern('\A[0-9]+(?:\.[0-9]+){1,3}\z')] [String]$ApiVersion,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [Xml.XmlElement]$ServiceContent,
        [Parameter(Mandatory = $true)] [Microsoft.PowerShell.Commands.WebRequestSession]$Session
    )

    $prefix='<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25"><soapenv:Body>';$suffix='</soapenv:Body></soapenv:Envelope>'
    $search=$ServiceContent.SelectNodes("./*[local-name()='searchIndex']");$collector=$ServiceContent.SelectNodes("./*[local-name()='propertyCollector']")
    if ($search.Count -ne 1 -or $collector.Count -ne 1 -or $search[0].InnerText -notmatch '\A[A-Za-z0-9_-]+\z' -or $collector[0].InnerText -notmatch '\A[A-Za-z0-9_-]+\z') { throw [IO.InvalidDataException]::new('Host native read references are unavailable.') }
    $dns=[Security.SecurityElement]::Escape($Server)
    $found=Invoke-VcfUpgradePrecheckHostVersionSoapDocument -ApiVersion $ApiVersion -Context $Context -Server $Server -Session $Session -Body ($prefix+'<vim:FindByDnsName><vim:_this type="SearchIndex">'+$search[0].InnerText+'</vim:_this><vim:dnsName>'+$dns+'</vim:dnsName><vim:vmSearch>false</vim:vmSearch></vim:FindByDnsName>'+$suffix)
    $refs=$found.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='FindByDnsNameResponse']/*[local-name()='returnval']")
    if ($refs.Count -ne 1 -or $refs[0].GetAttribute('type') -cne 'HostSystem' -or $refs[0].InnerText -notmatch '\A[A-Za-z0-9_-]+\z') { throw [IO.InvalidDataException]::new('A unique native host reference is unavailable.') }
    $mor=$refs[0].InnerText
    $query='<vim:RetrievePropertiesEx><vim:_this type="PropertyCollector">'+$collector[0].InnerText+'</vim:_this><vim:specSet><vim:propSet><vim:type>HostSystem</vim:type><vim:all>false</vim:all><vim:pathSet>config.product</vim:pathSet><vim:pathSet>config.network.dnsConfig</vim:pathSet></vim:propSet><vim:objectSet><vim:obj type="HostSystem">'+$mor+'</vim:obj><vim:skip>false</vim:skip></vim:objectSet></vim:specSet><vim:options/></vim:RetrievePropertiesEx>'
    $observed=Invoke-VcfUpgradePrecheckHostVersionSoapDocument -ApiVersion $ApiVersion -Context $Context -Server $Server -Session $Session -Body ($prefix+$query+$suffix)
    $values=$observed.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='RetrievePropertiesExResponse']/*[local-name()='returnval']")
    $tokens=@();if ($values.Count -eq 1) { $tokens=@($values[0].SelectNodes("./*[local-name()='token']")) }
    if ($values.Count -ne 1 -or $tokens.Count -gt 1 -or ($tokens.Count -eq 1 -and $tokens[0].InnerText.Length -gt 0) -or $values[0].SelectNodes("./*[local-name()='objects']").Count -ne 1) { throw [IO.InvalidDataException]::new('Host product response is incomplete.') }
    $item=$values[0].SelectSingleNode("./*[local-name()='objects']");$obj=$item.SelectNodes("./*[local-name()='obj']")
    if ($obj.Count -ne 1 -or $obj[0].GetAttribute('type') -cne 'HostSystem' -or $obj[0].InnerText -cne $mor -or $null -ne $item.SelectSingleNode("./*[local-name()='missingSet']")) { throw [IO.InvalidDataException]::new('Host product ownership is unavailable.') }
    $properties=@{}
    foreach ($property in $item.SelectNodes("./*[local-name()='propSet']")) {
        $name=$property.SelectNodes("./*[local-name()='name']");$value=$property.SelectNodes("./*[local-name()='val']")
        if ($name.Count -ne 1 -or $value.Count -ne 1 -or $properties.ContainsKey($name[0].InnerText)) { throw [IO.InvalidDataException]::new('Host product properties are ambiguous.') }
        $properties[$name[0].InnerText]=$value[0]
    }
    if ($properties.Count -ne 2 -or -not $properties.ContainsKey('config.product') -or -not $properties.ContainsKey('config.network.dnsConfig')) { throw [IO.InvalidDataException]::new('Host product properties are unavailable.') }
    $dnsValue=$properties['config.network.dnsConfig'];$names=$dnsValue.SelectNodes("./*[local-name()='hostName']");$domains=$dnsValue.SelectNodes("./*[local-name()='domainName']")
    if ($names.Count -ne 1 -or $domains.Count -ne 1 -or "$($names[0].InnerText).$($domains[0].InnerText)".TrimEnd('.') -ine $Server.TrimEnd('.')) { throw [IO.InvalidDataException]::new('Configured host DNS identity does not match the manager record.') }
    $product=[PSCustomObject]@{Version='';Build='';PatchLevel=$null}
    foreach ($field in @('Version','Build','PatchLevel')) {
        $nodes=$properties['config.product'].SelectNodes("./*[local-name()='$($field.Substring(0,1).ToLowerInvariant()+$field.Substring(1))']")
        if ($nodes.Count -gt 1) { throw [IO.InvalidDataException]::new('Host product identity is ambiguous.') }
        if ($nodes.Count -eq 1) { $product.$field=$nodes[0].InnerText }
    }
    return $product
}
function Get-VcfUpgradePrecheckDirectHostVersion {
    <#
        .SYNOPSIS
        Collects one unassigned host version in a private authenticated SOAP session.
        .DESCRIPTION
        Verifies HostAgent before sending a stored credential. Makes one login attempt, reads identity/product metadata, and closes only this session. Unverifiable evidence is reported as Fail.
        .PARAMETER Context
        Existing scan TLS policy.
        .PARAMETER Credential
        Unique owner/resource-bound stored host credential.
        .PARAMETER LegacyVersionFormat
        Uses the pinned VCF5.2.0–5.2.5 version-build formatter.
        .PARAMETER Server
        Verified unassigned host FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckDirectHostVersion -Context $context -Credential $credential -Server 'esx.example.com'
        .NOTES
        Five SOAP requests on success, including login/logout; no retries or configuration changes.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $result=[PSCustomObject]@{Status='Fail';ActualVersion='';SessionClosed=$null;Detail='Direct host version, identity or authentication could not be verified.'}
    $session=[Microsoft.PowerShell.Commands.WebRequestSession]::new();$manager='';$apiVersion='6.5';$loginAttempted=$false;$authenticated=$false
    $prefix='<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim="urn:vim25"><soapenv:Body>';$suffix='</soapenv:Body></soapenv:Envelope>'
    try {
        if ($Server -notmatch '\.' -or [Uri]::CheckHostName($Server.TrimEnd('.')) -ne [UriHostNameType]::Dns -or $Credential.UserName -notmatch '\A[A-Za-z_][A-Za-z0-9_.@-]{0,127}\z') { return $result }
        $discovery=Invoke-VcfUpgradePrecheckHostVersionSoapDocument -Context $Context -Server $Server -Session $session -Body ($prefix+'<vim:RetrieveServiceContent><vim:_this type="ServiceInstance">ServiceInstance</vim:_this></vim:RetrieveServiceContent>'+$suffix)
        $content=$discovery.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='RetrieveServiceContentResponse']/*[local-name()='returnval']")
        if ($content.Count -ne 1) { return $result }
        $agent=$content[0].SelectNodes("./*[local-name()='about']/*[local-name()='apiType']");$managers=$content[0].SelectNodes("./*[local-name()='sessionManager']")
        if ($agent.Count -ne 1 -or $agent[0].InnerText -cne 'HostAgent' -or $managers.Count -ne 1 -or $managers[0].InnerText -notmatch '\A[A-Za-z0-9_-]+\z') { return $result }
        $versions=$content[0].SelectNodes("./*[local-name()='about']/*[local-name()='apiVersion']")
        if ($versions.Count -ne 1 -or $versions[0].InnerText -notmatch '\A[0-9]+(?:\.[0-9]+){1,3}\z') { return $result }
        $apiVersion=$versions[0].InnerText
        $manager=$managers[0].InnerText
        $password=$Credential.GetNetworkCredential().Password
        if ($password -match '[\r\n]') { return $result }
        $password=[Security.SecurityElement]::Escape($password);$username=[Security.SecurityElement]::Escape($Credential.UserName)
        $body=$prefix+'<vim:Login><vim:_this type="SessionManager">'+$manager+'</vim:_this><vim:userName>'+$username+'</vim:userName><vim:password>'+$password+'</vim:password></vim:Login>'+$suffix
        $loginAttempted=$true
        $login=Invoke-VcfUpgradePrecheckHostVersionSoapDocument -ApiVersion $apiVersion -Context $Context -Server $Server -Session $session -Body $body
        $body=$null;$password=$null
        $users=$login.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='LoginResponse']/*[local-name()='returnval']")
        if ($users.Count -ne 1 -or $null -eq $users[0].SelectSingleNode("./*[local-name()='key']") -or $users[0].SelectNodes("./*[local-name()='userName']").Count -ne 1 -or $users[0].SelectSingleNode("./*[local-name()='userName']").InnerText -cne $Credential.UserName) { return $result }
        $authenticated=$true
        $product=Get-VcfUpgradePrecheckDirectHostSoapProduct -ApiVersion $apiVersion -Context $Context -Server $Server -ServiceContent $content[0] -Session $session
        $result.ActualVersion=Get-VcfUpgradePrecheckObservedProductVersion -Component ESX -Product $product -LegacyVersionFormat:$LegacyVersionFormat
        if ($result.ActualVersion) { $result.Status='Pass';$result.Detail='Authenticated host product and configured DNS identity were verified; the private API session was closed.' }
    } catch { $result.Detail='Direct host identity/version evidence is unavailable; verify API reachability, TLS, stored credentials, permissions and host DNS configuration. No retry was made.' }
    finally {
        $body=$null;$password=$null;$product=$null
        if ($loginAttempted -and $session.Cookies.GetCookies([Uri]"https://$Server/sdk").Count -gt 0) {
            try {
                $logout=Invoke-VcfUpgradePrecheckHostVersionSoapDocument -ApiVersion $apiVersion -Context $Context -Server $Server -Session $session -Body ($prefix+'<vim:Logout><vim:_this type="SessionManager">'+$manager+'</vim:_this></vim:Logout>'+$suffix)
                $result.SessionClosed=$logout.SelectNodes("/*[local-name()='Envelope']/*[local-name()='Body']/*[local-name()='LogoutResponse']").Count -eq 1
            } catch { $result.SessionClosed=$false }
        } elseif ($authenticated) { $result.SessionClosed=$false }
        if ($authenticated -and $result.SessionClosed -ne $true) { $result.Status='Fail';$result.Detail='Host version collection authenticated, but closing this private API session could not be verified.' }
    }
    return $result
}
function Get-VcfUpgradePrecheckUnassignedHostVersionWorker {
    <#
        .SYNOPSIS
        Projects one private direct host observation through the shared worker pool.
        .DESCRIPTION
        Credentials remain in work-item memory; output includes only index, version and safe collection status.
        .PARAMETER Context
        Scan TLS policy.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 source contract.
        .PARAMETER WorkItem
        Indexed validated host with one PSCredential.
        .EXAMPLE
        Get-VcfUpgradePrecheckUnassignedHostVersionWorker -Context $context -WorkItem $item
        .NOTES
        Does not connect a vCenter or alter default PowerCLI sessions.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter(Mandatory = $true)] [PSObject]$WorkItem
    )

    $outcome=Get-VcfUpgradePrecheckDirectHostVersion -Context $Context -Credential $WorkItem.Credential -Server $WorkItem.VMHost.Name -LegacyVersionFormat:$LegacyVersionFormat
    return [PSCustomObject]@{Index=$WorkItem.Index;ActualVersion=$outcome.ActualVersion;Status=$outcome.Status;Detail=$outcome.Detail}
}
function Get-VcfUpgradePrecheckUnassignedHostVersionObservation {
    <#
        .SYNOPSIS
        Collects unassigned versions using one credential inventory and bounded shared workers.
        .DESCRIPTION
        Only validated unassigned records can receive credentials or authentication. Missing worker evidence is reported as Fail. Every ephemeral credential reference is released after collection.
        .PARAMETER Context
        Owning manager and TLS policy.
        .PARAMETER LegacyVersionFormat
        Uses the VCF5.2.0–5.2.5 source contract.
        .PARAMETER MaxConcurrentHosts
        Existing ESX host concurrency setting.
        .PARAMETER Records
        Shared manager component records.
        .EXAMPLE
        Get-VcfUpgradePrecheckUnassignedHostVersionObservation -Context $context -Records $records -MaxConcurrentHosts 10
        .NOTES
        No API supports a bulk authenticated product read across independent host endpoints.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Switch]$LegacyVersionFormat,
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts=10,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records
    )

    $actual=@{};$items=[Collections.Generic.List[Object]]::new();$credentials=@{}
    $hosts=@($Records | Where-Object { $_.Assignment -ceq 'Unassigned' -and $_.Valid })
    if ($hosts.Count -eq 0) { return $actual }
    try {
        try { $credentials=Get-VcfUpgradePrecheckUnassignedHostCredential -Context $Context -Records $hosts } catch { $credentials=@{} }
        for ($index=0;$index -lt $hosts.Count;$index++) {
            $record=$hosts[$index]
            $record | Add-Member -NotePropertyName ObservationError -NotePropertyValue 'A unique owner/resource-bound host credential is unavailable; no login was attempted.' -Force
            if ($credentials[$record.Id] -is [PSCredential]) { $items.Add([PSCustomObject]@{Index=$index;VMHost=[PSCustomObject]@{Name=$record.Target};Credential=$credentials[$record.Id]}) }
        }
        if ($items.Count -eq 0) { return $actual }
        $output=@(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $Context.SddcManagerFqdn -WorkItem $items.ToArray() -CommandName Get-VcfUpgradePrecheckUnassignedHostVersionWorker -CommandParameters @{Context=$Context;LegacyVersionFormat=$LegacyVersionFormat.IsPresent} -MaxConcurrentHosts $MaxConcurrentHosts -SkipVCenterConnection)
        $byIndex=@{}
        foreach ($item in $output) { $key=[String]$item.Index;if (-not $byIndex.ContainsKey($key)) { $byIndex[$key]=@() };$byIndex[$key]+=@($item) }
        foreach ($item in $items) {
            $record=$hosts[$item.Index];$matchedItem=@($byIndex[[String]$item.Index] | Where-Object { $null -ne $_ })
            $record.ObservationError='Direct host worker evidence is unavailable or ambiguous.'
            if ($matchedItem.Count -eq 1 -and $matchedItem[0].Status -cin @('Pass','Fail') -and $matchedItem[0].ActualVersion -is [String]) {
                $actual["ESX/$($record.Id)"]=$matchedItem[0].ActualVersion
                $record.ObservationError='Direct host collection or private API session cleanup could not be verified.'
                if ($matchedItem[0].Status -ceq 'Pass') { $record.ObservationError='' }
            }
        }
    } catch { foreach ($record in $hosts) { $record.ObservationError='Unassigned host worker collection could not be completed.' } }
    finally { foreach ($item in $items) { $item.Credential=$null };$credentials.Clear() }
    return $actual
}
#endregion
