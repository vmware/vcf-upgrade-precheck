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
#region Conditional VxRail version observations
function ConvertTo-VcfUpgradePrecheckVxRailVersionKey {
    <#
        .SYNOPSIS
        Normalizes numeric VxRail versions without inventing a build.
        .DESCRIPTION
        Preserves explicit release segments and distinguishes absent builds, as the pinned native comparator does.
        .PARAMETER Version
        Complete inventory or appliance version.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVxRailVersionKey -Version '8.0.300-28428578'
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Version)

    if ($Version -notmatch '\A[0-9]+(?:\.[0-9]+){2,4}(?:-[0-9]+)?\z') { return '' }
    $parts=$Version.Split('-');$release=[Collections.Generic.List[Int]]::new()
    foreach ($segment in $parts[0].Split('.')) {
        $number=0
        if (-not [Int]::TryParse($segment,[Ref]$number)) { return '' }
        $release.Add($number)
    }
    $build=-1
    if ($parts.Count -eq 2 -and -not [Int]::TryParse($parts[1],[Ref]$build)) { return '' }
    return "$($release -join '.')|$build"
}
function Invoke-VcfUpgradePrecheckVxRailJsonRead {
    <#
        .SYNOPSIS
        Executes one bounded authenticated HTTPS JSON GET.
        .DESCRIPTION
        Disables proxies, redirects and retries. Limits buffered content to one MiB and the complete response to30seconds. Never returns raw HTTP faults.
        .PARAMETER MessageHandler
        Optional in-process transport for verification.
        .PARAMETER Path
        Source-verified inventory or system route.
        .PARAMETER Session
        Private endpoint session with the existing scan TLS policy.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVxRailJsonRead -Path '/rest/vxm/v1/system' -Session $session
    #>
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter()] [Net.Http.HttpMessageHandler]$MessageHandler,
        [Parameter(Mandatory = $true)] [ValidateSet('/v1/vxrail-managers','/rest/vxm/v1/system')] [String]$Path,
        [Parameter(Mandatory = $true)] [PSObject]$Session
    )

    if ($null -eq $MessageHandler) {
        $MessageHandler=[Net.Http.HttpClientHandler]::new();$MessageHandler.AllowAutoRedirect=$false;$MessageHandler.UseProxy=$false
        if ($Session.AllowInsecureTls) { $MessageHandler.ServerCertificateCustomValidationCallback=[Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator }
    }
    $client=[Net.Http.HttpClient]::new($MessageHandler);$client.Timeout=[TimeSpan]::FromSeconds(30);$client.MaxResponseContentBufferSize=1048576
    $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,"https://$($Session.Fqdn):$($Session.Port)$Path")
    $response=$null
    try {
        Set-VcfUpgradePrecheckExtensionRestAuthentication -Request $request -Session $Session
        $null=$request.Headers.TryAddWithoutValidation('Accept','application/json')
        $response=$client.SendAsync($request).GetAwaiter().GetResult()
        if ([Int]$response.StatusCode -ne 200 -or $response.Content.Headers.ContentType.MediaType -notin @('application/json','application/json;charset=UTF-8')) { throw [IO.InvalidDataException]::new('VxRail read did not return successful JSON.') }
        $body=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $document=ConvertFrom-Json -InputObject $body -Depth 12 -ErrorAction Stop
        if ($null -eq $document -or $document -is [Array] -or $document -isnot [PSCustomObject]) { throw [IO.InvalidDataException]::new('VxRail read did not return a JSON object.') }
        return $document
    } catch { throw [IO.InvalidDataException]::new('The bounded VxRail JSON read is unavailable.') }
    finally { if ($null -ne $response) { $response.Dispose() };$request.Dispose();$client.Dispose();$body=$null }
}
function Get-VcfUpgradePrecheckVxRailManagerSession {
    <#
        .SYNOPSIS
        Binds an inventory read to the established owning-manager session.
        .DESCRIPTION
        Requires one HTTPS connection with a cached session token; never uses SDK defaults or obtains new credentials.
        .PARAMETER Context
        Owning manager and current TLS policy.
        .EXAMPLE
        Get-VcfUpgradePrecheckVxRailManagerSession -Context $context
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Context)

    $uri=$null;$connection=$Context.SddcManagerConnection;$manager=[String]$Context.SddcManagerFqdn
    if ($null -eq $connection -or @($connection).Count -ne 1 -or -not [Uri]::TryCreate([String]$connection.ServiceUri,[UriKind]::Absolute,[Ref]$uri) -or $uri.Scheme -cne 'https' -or $uri.Host.TrimEnd('.') -ine $manager.TrimEnd('.') -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or $uri.AbsolutePath -ne '/' -or $connection.SessionSecret -isnot [String] -or [String]::IsNullOrWhiteSpace($connection.SessionSecret)) { throw [IO.InvalidDataException]::new('An owning HTTPS manager session is required for VxRail inventory.') }
    return [PSCustomObject]@{Fqdn=$uri.Host;Port=$uri.Port;SessionId=$connection.SessionSecret;AllowInsecureTls=$Context.AllowInsecureTls}
}
function Get-VcfUpgradePrecheckVxRailVersionRecord {
    <#
        .SYNOPSIS
        Reads complete conditional VxRail inventory and validates its topology.
        .DESCRIPTION
        One unfiltered read serves selected domains. Exact IDs and endpoint names join cluster, vCenter and domain ownership before any appliance authentication. Empty complete inventory needs no product requests.
        .PARAMETER Context
        Verified installed manager profile and established connection.
        .PARAMETER Snapshot
        Shared manager topology; collection failures are recorded in Errors.
        .EXAMPLE
        Get-VcfUpgradePrecheckVxRailVersionRecord -Context $context -Snapshot $snapshot
    #>
    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    if ($Context.Mode -ne 'VCF5' -or $Context.VcfVersion -notmatch '\A5\.2\.[0-5](?:\.[0-9]+)?(?:-[0-9]+)?\z') { return @() }
    try {
        $session=Get-VcfUpgradePrecheckVxRailManagerSession -Context $Context
        $page=Invoke-VcfUpgradePrecheckVxRailJsonRead -Session $session -Path '/v1/vxrail-managers'
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
        if ($page.Elements -isnot [Array]) { throw [IO.InvalidDataException]::new('VxRail inventory elements must be an array.') }
        $entries=@($page.Elements);$ids=@{};$names=@{};$clusters=@{}
        foreach ($entry in $entries) { $ids[[String]$entry.Id]++;$names[([String]$entry.Fqdn).TrimEnd('.')]++;$clusters[[String]$entry.Cluster.Id]++ }
        foreach ($entry in $entries) {
            if ($entry.Domain.Id -is [String] -and $entry.Domain.Id -cnotin @($Snapshot.AllDomains.Id)) { $Snapshot.Errors['VxRail scope']='VxRail references an unknown owning domain.';continue }
            if ($entry.Domain.Id -is [String] -and $entry.Domain.Id -cnotin @($Snapshot.Domains.Id)) { continue }
            $domains=@($Snapshot.Domains | Where-Object Id -CEQ $entry.Domain.Id)
            $vcenters=@($Snapshot.Vcenters | Where-Object Id -CEQ $entry.Vcenter.Id)
            $owners=@($Snapshot.Clusters | Where-Object Id -CEQ $entry.Cluster.Id)
            $fqdn=[String]$entry.Fqdn
            $valid=$entry.Id -is [String] -and $entry.Id -match '\A[A-Za-z0-9_-]{1,128}\z' -and $entry.Fqdn -is [String] -and $fqdn -ceq $fqdn.Trim() -and $fqdn -match '\.' -and [Uri]::CheckHostName($fqdn.TrimEnd('.')) -eq [UriHostNameType]::Dns
            $valid=$valid -and $ids[[String]$entry.Id] -eq 1 -and $names[$fqdn.TrimEnd('.')] -eq 1 -and $clusters[[String]$entry.Cluster.Id] -eq 1 -and $domains.Count -eq 1 -and $vcenters.Count -eq 1 -and $owners.Count -eq 1 -and -not $Snapshot.Errors.ContainsKey('Clusters') -and -not $Snapshot.Errors.ContainsKey('Vcenters')
            $valid=$valid -and $owners[0].Domain.Id -ceq $domains[0].Id -and $owners[0].Vcenter.Id -ceq $vcenters[0].Id -and $vcenters[0].Domain.Id -ceq $domains[0].Id
            $valid=$valid -and @($Snapshot.Vcenters | Where-Object Fqdn -IEQ $vcenters[0].Fqdn).Count -eq 1 -and $fqdn.TrimEnd('.') -notin @($Snapshot.Vcenters.Fqdn)
            $valid=$valid -and @($domains[0].Vcenters | Where-Object { $_.Id -ceq $vcenters[0].Id -and $_.Fqdn -ieq $vcenters[0].Fqdn }).Count -eq 1 -and $entry.Vcenter.Fqdn -ieq $vcenters[0].Fqdn -and [Uri]::CheckHostName([String]$vcenters[0].Fqdn) -eq [UriHostNameType]::Dns
            [PSCustomObject]@{Domain=[String]$domains[0].Name;DomainId=[String]$entry.Domain.Id;Cluster=[String]$owners[0].Name;Component='VXRAIL';Id=[String]$entry.Id;Target=$fqdn;Version=[String]$entry.Version;Owner=[String]$vcenters[0].Fqdn;Valid=[Bool]$valid}
        }
    } catch { $Snapshot.Errors['VxRail inventory']='Complete owning-manager VxRail inventory is unavailable; applicability is unknown.' }
    finally { $session=$null }
}
function Get-VcfUpgradePrecheckVxRailSsoCredential {
    <#
        .SYNOPSIS
        Resolves one manager-bound PSC credential per distinct owning SSO domain.
        .DESCRIPTION
        Uses validated domain topology and explicit SDK server/domain filters, rejecting ambiguous credentials. No interactive prompts, root fallback or authentication retries.
        .PARAMETER Context
        Owning manager connection.
        .PARAMETER Records
        Validated VxRail records.
        .PARAMETER Snapshot
        Complete domain inventory used to resolve shared management SSO.
        .EXAMPLE
        Get-VcfUpgradePrecheckVxRailSsoCredential -Context $context -Records $records -Snapshot $snapshot
    #>
    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $result=@{};$resolved=@{}
    if ($Records.Count -eq 0) { return $result }
    $null=Get-VcfUpgradePrecheckVxRailManagerSession -Context $Context
    foreach ($record in $Records) {
        $domains=@($Snapshot.AllDomains | Where-Object Id -CEQ $record.DomainId)
        if ($domains.Count -ne 1) { continue }
        $domain=$domains[0]
        if ($domain.Type -cne 'MANAGEMENT') {
            if ($domain.IsManagementSsoDomain -isnot [Bool]) { continue }
            if ($domain.IsManagementSsoDomain) {
                $management=@($Snapshot.AllDomains | Where-Object Type -CEQ MANAGEMENT)
                if ($management.Count -ne 1) { continue }
                $domain=$management[0]
            }
        }
        $key=[String]$domain.Name
        if ([String]::IsNullOrWhiteSpace($key)) { continue }
        if (-not $resolved.ContainsKey($key)) {
            $resolved[$key]=$null
            try {
                $page=Invoke-VcfGetCredentials -Server $Context.SddcManagerConnection -ResourceType PSC -AccountType SYSTEM -DomainName $key -ErrorAction Stop
                $accounts=@(Get-VcfUpgradePrecheckCredentialInventoryRecord -Page $page)
                if ($accounts.Count -eq 1 -and $accounts[0].AccountType -ceq 'SYSTEM' -and $accounts[0].Resource.ResourceType -ceq 'PSC' -and $accounts[0].Username -match '\A[^\s:]+@[^\s:]+\z' -and $accounts[0].Password -is [String] -and -not [String]::IsNullOrEmpty($accounts[0].Password)) {
                    $resolved[$key]=[PSCredential]::new($accounts[0].Username,(ConvertTo-SecureStringForCredential -PlainText $accounts[0].Password))
                }
            } catch { throw [IO.InvalidDataException]::new('Owning SSO credential inventory is unavailable for VxRail version collection.') }
            finally { $page=$null;$accounts=$null }
        }
        if ($resolved[$key] -is [PSCredential]) { $result[$record.Id]=$resolved[$key] }
    }
    return $result
}
function Get-VcfUpgradePrecheckVxRailVersionObservation {
    <#
        .SYNOPSIS
        Collects one version per validated VxRail endpoint.
        .DESCRIPTION
        Resolves SSO credentials once per domain, then performs sequential read-only GETs with one authentication attempt per appliance. At most128 endpoints are accepted; dispatch stops after120seconds or a failed request. Each in-flight read has its30second limit. Unresolved observations report Fail.
        .PARAMETER Context
        Existing manager and TLS context.
        .PARAMETER Records
        Validated conditional VxRail records from the complete manager read.
        .PARAMETER Snapshot
        Shared owning-manager topology.
        .EXAMPLE
        Get-VcfUpgradePrecheckVxRailVersionObservation -Context $context -Records $records -Snapshot $snapshot
    #>
    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter(Mandatory = $true)] [PSObject]$Snapshot
    )

    $result=@{};$targets=@($Records | Where-Object { $_.Component -ceq 'VXRAIL' -and $_.Valid })
    if ($targets.Count -eq 0 -or $targets.Count -gt 128) { return $result }
    $credentials=@{};$budget=[Diagnostics.Stopwatch]::StartNew()
    try {
        $credentials=Get-VcfUpgradePrecheckVxRailSsoCredential -Context $Context -Records $targets -Snapshot $Snapshot
        foreach ($record in $targets) {
            if ($budget.Elapsed.TotalSeconds -ge 120) { break }
            if (-not $credentials.ContainsKey($record.Id)) { continue }
            $session=[PSCustomObject]@{Fqdn=$record.Target;Port=443;Credential=$credentials[$record.Id];AllowInsecureTls=$Context.AllowInsecureTls}
            try {
                $product=Invoke-VcfUpgradePrecheckVxRailJsonRead -Path '/rest/vxm/v1/system' -Session $session
                if ($product.version -isnot [String] -or -not (ConvertTo-VcfUpgradePrecheckVxRailVersionKey -Version $product.version)) { break }
                $result["VXRAIL/$($record.Id)"]=$product.version
            } catch { break }
            finally { $session=$null;$product=$null }
        }
    } catch { Write-LogMessage -Type DEBUG -Message 'VxRail version observations are unavailable.' }
    finally { $credentials.Clear();$budget.Stop() }
    return $result
}
#endregion
