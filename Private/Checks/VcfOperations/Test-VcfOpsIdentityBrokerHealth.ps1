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
#region VCF Operations Identity Broker health

function Test-VcfOpsIdentityBrokerDiscovery {
    <#
        .SYNOPSIS
        Checks the broker's OpenID Connect discovery document over HTTPS.
        .DESCRIPTION
        Uses the advertised discovery URL on the broker's host and follows the scan's TLS policy.
        .PARAMETER AllowInsecureTls
        Allows the request to use an untrusted certificate when the scan permits it.
        .PARAMETER Broker
        Broker record from VCF Operations.
        .EXAMPLE
        Test-VcfOpsIdentityBrokerDiscovery -Broker $broker
        .NOTES
        Sends an unauthenticated GET and rejects redirects.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Broker
    )

    $uri = $null
    if (-not [Uri]::TryCreate([String]$Broker.OidcConfigurationUrl, [UriKind]::Absolute, [Ref]$uri) -or
        $uri.Scheme -ne 'https' -or $uri.UserInfo -or $uri.Query -or $uri.Fragment -or
        $uri.IdnHost.TrimEnd('.') -ine ([String]$Broker.Fqdn).TrimEnd('.') -or
        -not $uri.AbsolutePath.EndsWith('/.well-known/openid-configuration', [StringComparison]::Ordinal)) {
        return @{ Status = 'Error'; Finding = 'VCF Operations did not report a valid HTTPS discovery URL on the broker host.' }
    }

    try {
        $metadata = Invoke-RestMethod -Uri $uri -Method Get -MaximumRedirection 0 -TimeoutSec 15 `
            -SkipCertificateCheck:$AllowInsecureTls.IsPresent -ErrorAction Stop
    } catch {
        $httpStatus = [Int]$_.Exception.Response.StatusCode
        if ($httpStatus) {
            return @{ Status = 'Warning'; HttpStatus = $httpStatus; Finding = "The discovery endpoint returned HTTP $httpStatus. Verify the broker's discovery URL and tenant configuration." }
        }
        return @{ Status = 'Warning'; Finding = 'The scan could not retrieve OpenID Connect metadata. Verify DNS, HTTPS connectivity, and certificate trust from the scan runner.' }
    }
    foreach ($field in @('issuer', 'jwks_uri', 'token_endpoint')) {
        $metadataUri = $null
        if (-not [Uri]::TryCreate([String]$metadata.$field, [UriKind]::Absolute, [Ref]$metadataUri) -or
            $metadataUri.Scheme -ne 'https' -or $metadataUri.UserInfo) {
            return @{ Status = 'Warning'; Finding = "The OpenID Connect discovery document has a missing or invalid $field URL." }
        }
    }
    if ($AllowInsecureTls) {
        return @{ Status = 'Pass'; Finding = 'The scan retrieved the OpenID Connect discovery document with TLS certificate validation disabled by the scan setting.' }
    }
    return @{ Status = 'Pass'; Finding = 'The scan retrieved the OpenID Connect discovery document over trusted HTTPS.' }
}
function Get-VcfOpsIdentityBrokerRealmFinding {
    <#
        .SYNOPSIS
        Reports issues from SSO realms that use the broker.
        .DESCRIPTION
        Uses the broker resource ID to match the realms returned by VCF Operations.
        .PARAMETER BrokerId
        Identity Broker resource ID in VCF Operations.
        .PARAMETER Realm
        SSO realms returned by VCF Operations.
        .EXAMPLE
        Get-VcfOpsIdentityBrokerRealmFinding -BrokerId $broker.Id -Realm $realms
        .NOTES
        An unconfigured realm skips this part of the check.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [Guid]$BrokerId,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Realm
    )

    $matchesForBroker = @($Realm | Where-Object { $_.VidbResourceId -eq $BrokerId })
    if ($matchesForBroker.Count -eq 0) {
        return @{ Status = 'Skipped'; Finding = 'VCF Operations lists no SSO realm for this broker.' }
    }

    foreach ($entry in $matchesForBroker) {
        if ($entry.Issues -isnot [Collections.IList]) {
            @{ Status = 'Error'; Finding = "VCF Operations did not report issue details for realm $($entry.Name)." }
            continue
        }
        if ($entry.Issues.Count -eq 0) {
            @{ Status = 'Pass'; Finding = "VCF Operations reported no issues for realm $($entry.Name)." }
            continue
        }
        foreach ($issue in $entry.Issues) {
            $message = $issue.Message
            if ([String]::IsNullOrWhiteSpace($message)) { $message = $issue.Name }
            if ([String]::IsNullOrWhiteSpace($message)) { $message = 'Open the realm in VCF Operations for details.' }
            $finding = "Realm $($entry.Name) reports an issue. $message"
            if ($issue.AlertId) { $finding = "$finding See alert $($issue.AlertId)." }
            @{ Status = 'Warning'; Finding = $finding }
        }
    }
}
function Test-VcfOpsIdentityBrokerHealth {
    <#
        .SYNOPSIS
        Checks Identity Broker health in VCF 9.1.
        .DESCRIPTION
        Reads broker health and SSO realm issues from VCF Operations and checks OpenID Connect discovery.
        Treats HTTP 404 as skipped when a successful realm lookup has no match for the broker.
        .PARAMETER AllowInsecureTls
        Applies the scan's certificate exception to the discovery request.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        VCF Operations address used as the report target.
        .EXAMPLE
        Test-VcfOpsIdentityBrokerHealth -Connection $opsConnection -Fqdn 'ops.example.com'
        .NOTES
        Uses the broker inventory visible to the VCF Operations account.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_identity_broker_health'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    try {
        Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Invoke-VcfOpsGetEligibleVidbs' -ModuleName 'VMware.Sdk.Vcf.Ops'
        $inventory = (Invoke-VcfOpsGetEligibleVidbs -Server $Connection -ErrorAction Stop)._Vidbs
        if ($inventory -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('VCF Operations did not return an Identity Broker inventory list.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $resultArgs.TargetComponent -Evidence 'Identity Broker inventory'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Exception 'Could not read the Identity Broker inventory. Check the VCF Operations connection and your account permissions.' -CompletedAt (Get-Date)
    }
    if ($inventory.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'No brokers listed' -Detail 'VCF Operations lists no Identity Brokers for this account. If you expect a broker, verify its inventory and your account permissions.' -CompletedAt (Get-Date)
    }

    $realms = $null
    $realmOutage = $null
    try {
        Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Invoke-VcfOpsGetSsoRealmList' -ModuleName 'VMware.Sdk.Vcf.Ops'
        $realms = (Invoke-VcfOpsGetSsoRealmList -Server $Connection -ErrorAction Stop)._SsoRealms
    } catch {
        $realmOutage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Fqdn -Evidence 'Operations SSO realms'
        if (-not $realmOutage) { Write-LogMessage -Type DEBUG -Message 'Could not read SSO realms for the Identity Broker health check.' }
    }
    $discoveryByUrl = [Collections.Generic.Dictionary[String, Hashtable]]::new([StringComparer]::Ordinal)
    $rows = foreach ($broker in $inventory) {
        if ($null -eq $broker) {
            [PSCustomObject]@{ Broker = ''; Evidence = 'Operations health'; Status = 'Error'; Finding = 'VCF Operations returned an empty broker record.' }
            continue
        }
        $target = [String]$broker.Fqdn
        if (-not $target) { $target = [String]$broker.Id }
        $status = 'Pass'
        $finding = 'VCF Operations reports this broker as healthy.'
        if ($broker.Healthy -isnot [Bool]) {
            $status = 'Error'
            $finding = 'VCF Operations did not report health for this broker.'
        } elseif (-not $broker.Healthy) {
            $status = 'Warning'
            $finding = 'VCF Operations reports this broker as unhealthy. Review the Identity Broker Health adapter and alerts. If database backups also fail, review the PostgreSQL backup service certificate. [Verify Identity Broker backup certificate identity (KB 443584)](https://knowledge.broadcom.com/external/article/443584/database-backup-failed-for-component-vid.html)'
        }
        [PSCustomObject]@{ Broker = $target; Evidence = 'Operations health'; Status = $status; Finding = $finding }

        $realmFindings = @(@{ Status = 'Error'; Finding = 'Could not read SSO realms. Check your VCF Operations account permissions.' })
        $brokerId = [Guid]::Empty
        if ($realms -is [Collections.IList] -and [Guid]::TryParse([String]$broker.Id, [Ref]$brokerId) -and $brokerId -ne [Guid]::Empty) {
            $realmFindings = @(Get-VcfOpsIdentityBrokerRealmFinding -BrokerId $brokerId -Realm $realms)
        } elseif ($realms -is [Collections.IList]) {
            $realmFindings[0].Finding = 'VCF Operations did not report a valid broker ID for matching SSO realms.'
        } elseif ($realmOutage) {
            $realmFindings = @(@{ Status = $realmOutage.Status; Finding = "$($realmOutage.Detail) $($realmOutage.Remediation)" })
        }

        $key = "$($broker.Fqdn)|$($broker.OidcConfigurationUrl)"
        if (-not $discoveryByUrl.ContainsKey($key)) {
            $discoveryByUrl[$key] = Test-VcfOpsIdentityBrokerDiscovery -Broker $broker -AllowInsecureTls:$AllowInsecureTls.IsPresent
        }
        $discovery = $discoveryByUrl[$key]
        if ($discovery.HttpStatus -eq 404 -and 'Skipped' -in $realmFindings.Status) {
            $discovery = @{ Status = 'Skipped'; Finding = 'The discovery endpoint returned HTTP 404 and VCF Operations lists no SSO realm for this broker.' }
        }
        [PSCustomObject]@{ Broker = $target; Evidence = 'OpenID Connect discovery'; Status = $discovery.Status; Finding = $discovery.Finding }
        foreach ($realmFinding in $realmFindings) {
            [PSCustomObject]@{ Broker = $target; Evidence = 'SSO realm'; Status = $realmFinding.Status; Finding = $realmFinding.Finding }
        }
    }

    $status = 'Pass'
    if ('Error' -in $rows.Status) { $status = 'Error' }
    elseif ('Warning' -in $rows.Status) { $status = 'Warning' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows @($rows) -CompletedAt (Get-Date)
}
#endregion
