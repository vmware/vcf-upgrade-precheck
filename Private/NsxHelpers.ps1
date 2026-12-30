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
#region NsxHelpers
#
# Thin, mockable wrappers around VMware.Sdk.Nsx.Policy cmdlets. Confirmed via reflection that
# these carry a ServerByNameTransformationAttribute on -Server (the NSX Policy SDK's equivalent
# of the ObnArgumentTransformationAttribute found on classic PowerCLI cmdlets in
# InventoryHelpers.ps1 - same underlying problem, different attribute class name, which is why an
# initial grep for "ArgumentTransformation" alone missed it) that resolves a bare string to a live
# connection *before* a Pester mock's body ever runs. Each wrapper here has plain string
# parameters and no such attribute, so the check functions that call them can be fully
# unit-tested against mocks.
#
# Default site/enforcement-point IDs: NSX-T's non-federated default site and enforcement point
# are both literally named "default".

function Get-VcfUpgradePrecheckSelectedNsxDomain {
    <#
        .SYNOPSIS
        Resolves distinct NSX VIPs for selected domains on the owning SDDC Manager.
        .PARAMETER Context
        Current scan with a scoped SDDC Manager connection.
        .EXAMPLE
        Get-VcfUpgradePrecheckSelectedNsxDomain -Context $Context
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Context)

    $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
    if (-not $request.ContainsKey('Server')) { throw [InvalidOperationException]::new('A scoped SDDC Manager connection is required.') }
    $selection = @($Context.SelectedDomains | Where-Object { $_ })
    if ($selection.Count -eq 0) { $request.Type = 'MANAGEMENT' }
    $page = Invoke-VcfGetDomains @request
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
    $domains = @($page.Elements | Where-Object { $_.Name -in $selection -or ($selection.Count -eq 0 -and $_.Type -eq 'MANAGEMENT') })
    if (($selection.Count -eq 0 -and $domains.Count -ne 1) -or
        ($selection.Count -gt 0 -and (@($domains.Name | Select-Object -Unique).Count -ne $selection.Count -or $domains.Count -ne $selection.Count))) {
        throw [IO.InvalidDataException]::new('Could not identify the selected NSX domain inventory.')
    }
    $seenIds = [Collections.Generic.HashSet[Guid]]::new()
    $seenVips = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    $verified = @(foreach ($domain in $domains) {
        $id = [Guid]::Empty
        $vip = ([String]$domain.NsxtCluster.VipFqdn).TrimEnd('.')
        if ($domain.Type -notin 'MANAGEMENT', 'VI' -or
            -not [Guid]::TryParse([String]$domain.Id, [Ref]$id) -or $id -eq [Guid]::Empty -or -not $seenIds.Add($id) -or
            [Uri]::CheckHostName($vip) -ne [UriHostNameType]::Dns) {
            throw [IO.InvalidDataException]::new('Could not verify a selected domain and its registered NSX VIP.')
        }
        if ($seenVips.Add($vip)) { [PSCustomObject]@{ Id = $id.ToString('D'); Name = [String]$domain.Name; Type = [String]$domain.Type; Fqdn = $vip; Request = $request } }
    })
    return $verified
}
function Invoke-VcfUpgradePrecheckNsxtCheck {

    <#
        .SYNOPSIS
        Connects to the management NSX Manager and turns a scriptblock's outcome into a single
        VcfUpgradePrecheck.Result.

        .DESCRIPTION
        Centralizes the "resolve catalog/displayName -> resolve+connect to the management NSX
        Manager (Error result on failure) -> invoke -Body (Error result if it throws) -> build
        the final Result" skeleton duplicated near-verbatim across every check under
        Private/Checks/Nsxt - every one of those checks targets the single management NSX
        Manager by default. Callers can pass a VIP verified in the current SDDC Manager's domain inventory.

        -Body is invoked once, after Connect-VcfUpgradePrecheckNsxManager has already connected, as
        `& $Body $Context $NsxFqdn`. It must return a PSCustomObject with Status and Detail;
        Rows, Blocking, Destination, Remediation and SkipReasonTag are optional and passed
        through when present - Remediation lets a check override the catalog's static remediation
        text with one tailored to the specific failure it hit, and SkipReasonTag (only meaningful
        when Status is Skipped) is a short reason shown next to the badge instead of the full
        Detail sentence.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER CheckId
        The check's catalog ID (Data/CheckCatalog.json), used to resolve DisplayName and passed
        through to the result object.

        .PARAMETER DisplayName
        Overrides the catalog's own displayName when supplied.

        .PARAMETER TargetFqdn
        Optional NSX VIP verified through the current SDDC Manager's domain inventory.
        .PARAMETER Body
        ScriptBlock invoked as `param($Context, $NsxFqdn) ...`, returning an outcome
        PSCustomObject with at least Status and Detail.

        .OUTPUTS
        [PSObject] a single VcfUpgradePrecheck.Result.

        .EXAMPLE
        Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_sites' -DisplayName $DisplayName -Body {
            param($Context, $NsxFqdn)
            $sites = @(Get-VcfUpgradePrecheckNsxSite -Server $NsxFqdn)
            [PSCustomObject]@{ Status = 'Pass'; Detail = "Checked $($sites.Count) site(s)." }
        }
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [String]$TargetFqdn = '',
        [Parameter(Mandatory = $true)] [ScriptBlock]$Body
    )

    $startedAt = Get-Date
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$CheckId]
    $resolvedDisplayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $nsxFqdn = $TargetFqdn
        if (-not $nsxFqdn) { $nsxFqdn = Get-VcfUpgradePrecheckPrimaryNsxManagerFqdn -Context $Context }
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Error `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -Remediation 'Review the target discovery error and verify that the scan can resolve the management NSX Manager. Rerun the check.' `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
    }

    try {
        Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $nsxFqdn
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $nsxFqdn -Evidence 'NSX Manager login'
        if ($outage) {
            return New-VcfUpgradePrecheckResult @outage -CheckId $CheckId -TargetComponent $nsxFqdn `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
        }
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Fail `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -Remediation "Verify network access and authentication for NSX Manager $nsxFqdn from the scan runner, then rerun the check." `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
    }

    try {
        $outcome = & $Body $Context $nsxFqdn
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $nsxFqdn -Evidence $resolvedDisplayName
        if ($outage) {
            return New-VcfUpgradePrecheckResult @outage -CheckId $CheckId -TargetComponent $nsxFqdn `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
        }
        if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) {
            return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Warning -TargetComponent $nsxFqdn `
                -Detail "Could not verify $resolvedDisplayName on NSX Manager $nsxFqdn." `
                -Remediation 'Restore network and API read access to NSX Manager, then rerun the check.' `
                -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
        }
        return New-VcfUpgradePrecheckResult -CheckId $CheckId -Status Error `
            -TargetComponent $nsxFqdn -Exception $_.Exception.Message `
            -Remediation "Review the collection error for $resolvedDisplayName on NSX Manager $nsxFqdn. Verify that the scan account can read the required data, then rerun the check." `
            -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $resolvedDisplayName
    }

    $resultParams = @{
        CheckId         = $CheckId
        Status          = $outcome.Status
        TargetComponent = $nsxFqdn
        Detail          = $outcome.Detail
        StartedAt       = $startedAt
        CompletedAt     = Get-Date
        DisplayName     = $resolvedDisplayName
    }
    if ($outcome.PSObject.Properties['Destination']) { $resultParams['Destination'] = $outcome.Destination }
    if ($outcome.PSObject.Properties['Rows']) { $resultParams['Rows'] = $outcome.Rows }
    if ($outcome.PSObject.Properties['Remediation']) { $resultParams['Remediation'] = $outcome.Remediation }
    if ($outcome.PSObject.Properties['Blocking'] -and $outcome.Blocking) { $resultParams['Blocking'] = $true }
    if ($outcome.Status -eq 'Skipped' -and $outcome.PSObject.Properties['SkipReasonTag']) { $resultParams['SkipReasonTag'] = $outcome.SkipReasonTag }
    return New-VcfUpgradePrecheckResult @resultParams
}
function Get-VcfUpgradePrecheckNsxBackupHistory {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetBackupHistory (see file header for why this wrapper exists).

        .DESCRIPTION
        The SDK deserializes error_code into a fixed enum, so a newer NSX error code such as
        BACKUP_URI_NOT_FOUND fails the whole call. When that conversion error occurs and a
        Context is supplied, the same data is read from the Manager API instead, which returns
        error codes as plain strings.

        .PARAMETER Server
        The connected NSX Manager FQDN.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context used for the REST fallback.

        .OUTPUTS
        [PSObject] Backup history with ClusterBackupStatuses, NodeBackupStatuses and InventoryBackupStatuses.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [PSObject]$Context
    )

    try {
        return Invoke-GetBackupHistory -Server $Server -ErrorAction Stop
    } catch {
        if ($null -eq $Context -or $_.Exception.Message -notmatch 'Error converting value') { throw }
    }
    $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/api/v1/cluster/backups/overview'
    $toStatus = {
        param($Item)
        [PSCustomObject]@{ Success = $Item.success; EndTime = $Item.end_time; ErrorCode = $Item.error_code }
    }
    return [PSCustomObject]@{
        ClusterBackupStatuses   = @($response.cluster_backup_statuses | Where-Object { $null -ne $_ } | ForEach-Object { & $toStatus $_ })
        NodeBackupStatuses      = @($response.node_backup_statuses | Where-Object { $null -ne $_ } | ForEach-Object { & $toStatus $_ })
        InventoryBackupStatuses = @($response.inventory_backup_statuses | Where-Object { $null -ne $_ } | ForEach-Object { & $toStatus $_ })
    }
}
function Get-VcfUpgradePrecheckNsxBackupConfig {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetBackupConfig (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetBackupConfig -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckNsxNappRegistration {
    <#
        .SYNOPSIS
        Reads a complete NAPP registration list from the Policy SDK.
        .DESCRIPTION
        Requires the registration-results collection so an unreadable response cannot be
        interpreted as no deployed platform. Preserves records for per-item validation.
        .PARAMETER Server
        Connected NSX Manager FQDN.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxNappRegistration -Server 'nsx.example.com'
        .NOTES
        NappRegistrationList has no cursor; collection requires one SDK request.
        .OUTPUTS
        [Object[]] Native NAPP registration records.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server
    )

    $response = Invoke-ListNappRegistrations -Server $Server -ErrorAction Stop
    $records = $response.NappRegistrationResults
    if ($response -is [Array] -or $null -eq $records -or $records -is [String] -or $records -is [System.Collections.IDictionary] -or $records -isnot [System.Collections.IEnumerable]) {
        throw [System.IO.InvalidDataException]::new('NAPP registration results are missing or malformed; deployment state is unverified.')
    }
    return $records
}
function Get-VcfUpgradePrecheckNsxPolicyList {
    <#
        .SYNOPSIS
        Reads all pages of an NSX Policy SDK inventory list.
        .DESCRIPTION
        Requires an explicit results collection and validates any declared total before returning evidence.
        .PARAMETER Command
        Policy SDK list command.
        .PARAMETER Parameters
        Owning NSX connection and endpoint parameters.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxPolicyList -Command Invoke-ListSites -Parameters @{ Server = 'nsx.example.com' }
        .NOTES
        The SDK's default page size is preserved and pagination stays on the same connection.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Command,
        [Parameter(Mandatory = $true)] [Hashtable]$Parameters
    )

    $request = $Parameters.Clone()
    $request.ErrorAction = 'Stop'
    $records = [Collections.Generic.List[Object]]::new()
    $cursors = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $maximumPages = 1000
    $expectedTotal = $null
    for ($page = 1; $page -le $maximumPages; $page++) {
        $response = & $Command @request
        $items = $response.Results
        if ($response -is [Array] -or $items -isnot [Collections.IList] -or $items -contains $null) {
            throw [IO.InvalidDataException]::new('NSX policy inventory results are missing or malformed.')
        }
        if ($page -eq 1 -and $null -ne $response.ResultCount) {
            $expectedTotal = $response.ResultCount
            if (($expectedTotal -isnot [Int] -and $expectedTotal -isnot [Int64]) -or $expectedTotal -lt 0) {
                throw [IO.InvalidDataException]::new('NSX policy inventory returned an invalid result count.')
            }
        }
        $cursor = $response.Cursor
        if ($null -ne $cursor -and $cursor -isnot [String]) {
            throw [IO.InvalidDataException]::new('NSX policy inventory returned an invalid continuation cursor.')
        }
        $records.AddRange([Object[]]$items)
        if ($null -ne $expectedTotal -and ($records.Count -gt $expectedTotal -or
            ([String]::IsNullOrEmpty($cursor) -ne ($records.Count -eq $expectedTotal)))) {
            throw [IO.InvalidDataException]::new('NSX policy inventory did not match its declared result count.')
        }
        if ([String]::IsNullOrEmpty($cursor)) { return $records.ToArray() }
        if (-not $cursors.Add($cursor)) {
            throw [IO.InvalidDataException]::new('NSX policy inventory repeated a continuation cursor.')
        }
        $request.Cursor = $cursor
    }
    throw [IO.InvalidDataException]::new('NSX policy inventory exceeded its page limit.')
}
function Get-VcfUpgradePrecheckNsxLatencyProfile {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListPolicyLatencyProfiles (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    return Get-VcfUpgradePrecheckNsxPolicyList -Command 'Invoke-ListPolicyLatencyProfiles' -Parameters @{ Server = $Server }
}
function Get-VcfUpgradePrecheckNsxEdgeCluster {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListEdgeClustersForEnforcementPoint (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.

        .PARAMETER SiteId
        NSX site ID. Defaults to 'default' (the only site in a non-federated deployment).

        .PARAMETER EnforcementPointId
        NSX enforcement point ID. Defaults to 'default'.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [String]$EnforcementPointId = 'default',
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [String]$SiteId = 'default'
    )

    return Get-VcfUpgradePrecheckNsxPolicyList -Command 'Invoke-ListEdgeClustersForEnforcementPoint' -Parameters @{ Server = $Server; SiteId = $SiteId; EnforcementpointId = $EnforcementPointId }
}
function Get-VcfUpgradePrecheckNsxFederationConfig {
    <#
        .SYNOPSIS
        Reads public Federation configuration with usable HTTP status evidence.

        .DESCRIPTION
        With Context, uses the shared REST client because SDK exception wrapping can discard
        HTTP status. Projects the public site list to the existing SDK-shaped contract.
        Without Context, retains direct SDK behavior for existing callers.

        .PARAMETER Context
        Optional owning context for the shared authenticated public REST read.

        .PARAMETER Server
        The connected NSX Manager FQDN.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Context = $null
    )
    if ($null -ne $Context) {
        $response = Invoke-VcfUpgradePrecheckNsxManagerApi -Context $Context -Fqdn $Server -Path '/policy/api/v1/infra/federation-config'
        $sites = @($response.site_config | ForEach-Object {
            if ($null -eq $_) { $null } else { [PSCustomObject]@{ SitePath = $_.site_path } }
        })
        return [PSCustomObject]@{ SiteConfig = $sites }
    }
    return Invoke-ReadFederationConfig -Server $Server -ErrorAction Stop
}
function Get-VcfUpgradePrecheckNsxSite {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListSites (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )

    return Get-VcfUpgradePrecheckNsxPolicyList -Command 'Invoke-ListSites' -Parameters @{ Server = $Server }
}
function Get-VcfUpgradePrecheckNsxEnforcementPoint {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListEnforcementPointForSite (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.

        .PARAMETER SiteId
        NSX site ID.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$SiteId
    )

    return Get-VcfUpgradePrecheckNsxPolicyList -Command 'Invoke-ListEnforcementPointForSite' -Parameters @{ Server = $Server; SiteId = $SiteId }
}
function Get-VcfUpgradePrecheckNsxTransportZone {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-ListTransportZonesForEnforcementPoint (see file header for why this wrapper exists).

        .PARAMETER Server
        The connected NSX Manager FQDN.

        .PARAMETER SiteId
        NSX site ID.

        .PARAMETER EnforcementPointId
        NSX enforcement point ID.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$EnforcementPointId,
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [String]$SiteId
    )

    return Get-VcfUpgradePrecheckNsxPolicyList -Command 'Invoke-ListTransportZonesForEnforcementPoint' -Parameters @{ Server = $Server; SiteId = $SiteId; EnforcementpointId = $EnforcementPointId }
}
function Get-VcfUpgradePrecheckNsxApiServiceConfig {
    <#
        .SYNOPSIS
        Thin, mockable wrapper around Invoke-GetApiServiceConfig (see file header for why this wrapper exists).

        .DESCRIPTION
        Confirmed via Get-NsxOperation -Path '/cluster/api-service' (VMware.Sdk.Nsx.Policy) that
        NSX Manager's API rate-limiting config is covered by the Policy API despite living outside
        the /infra hierarchy most Policy API objects use. The returned ApiServiceConfig object
        includes fields for ClientApiRateLimit, ClientApiConcurrencyLimit, GlobalApiConcurrencyLimit,
        ConnectionTimeout, and RedirectHost.

        .PARAMETER Server
        The connected NSX Manager FQDN.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server
    )
    return Invoke-GetApiServiceConfig -Server $Server -ErrorAction Stop
}

#endregion NsxHelpers
