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
#region Native upgrade exemption observations
function Get-VcfUpgradePrecheckVersionSyncProbeScript {
    <#
        .SYNOPSIS
        Builds an in-memory native policy and decision observation script.
        .DESCRIPTION
        Encodes bounded resource/version inputs as data and disables guest bytecode writes.
        .PARAMETER Manager
        Verified owning manager FQDN.
        .PARAMETER ModernPolicy
        Selects the verified VCF9.1 explicit-false property parser.
        .PARAMETER Requests
        Unique validated resource/version observations.
        .EXAMPLE
        Get-VcfUpgradePrecheckVersionSyncProbeScript -Manager 'manager.example.com' -Requests $requests -ModernPolicy
        .NOTES
        The probe uses only local GET requests and never invokes inventory synchronization.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Manager,
        [Parameter()] [Switch]$ModernPolicy,
        [Parameter(Mandatory = $true)] [Object[]]$Requests
    )

    $payload = @{ Manager = $Manager; ModernPolicy = [Bool]$ModernPolicy; Requests = @($Requests) } | ConvertTo-Json -Depth 5 -Compress
    $encodedPayload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
    $path = Join-Path -Path $PSScriptRoot -ChildPath '../../../Tools/Probes/SddcVersionSyncProbe.py'
    $source = (Get-Content -LiteralPath $path -Raw -ErrorAction Stop).Replace('__VCF_EXEMPTION_PAYLOAD__', $encodedPayload)
    $encodedSource = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($source))
    return "python3 -B - <<'VCF_VERSION_SYNC_PROBE'`nimport base64`nexec(compile(base64.b64decode('$encodedSource'), 'SddcVersionSyncProbe.py', 'exec'))`nVCF_VERSION_SYNC_PROBE"
}
function ConvertTo-VcfUpgradePrecheckAutomaticVersionSyncEvidence {
    <#
        .SYNOPSIS
        Validates observed native decisions against the exact requested identities.
        .DESCRIPTION
        Requires strict schema, owner, Boolean policy and unique resource/version bindings.
        .PARAMETER CheckLcmVersionSyncRequired
        Optional caller-verified policy that must agree with automatic evidence.
        .PARAMETER Evidence
        One parsed guest observation document.
        .PARAMETER Manager
        Expected owning manager FQDN.
        .PARAMETER Requests
        Exact requested resource/version records.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckAutomaticVersionSyncEvidence -Evidence $evidence -Manager 'manager.example.com' -Requests $requests
        .NOTES
        An interrupted batch may retain verified earlier decisions; unobserved resources remain unknown.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [Nullable[Bool]]$CheckLcmVersionSyncRequired = $null,
        [Parameter(Mandatory = $true)] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [String]$Manager,
        [Parameter(Mandatory = $true)] [Object[]]$Requests
    )

    if ($Evidence.SchemaVersion -isnot [Int64] -and $Evidence.SchemaVersion -isnot [Int]) { throw [IO.InvalidDataException]::new('Unsupported native decision schema.') }
    if ($Evidence.SchemaVersion -ne 1 -or $Evidence.Manager -isnot [String] -or $Evidence.Manager -cne $Manager -or $Evidence.PolicyEnabled -isnot [Bool] -or $Evidence.Complete -isnot [Bool] -or $Evidence.Observations -isnot [Array]) { throw [IO.InvalidDataException]::new('Invalid native policy evidence.') }
    if ($null -ne $CheckLcmVersionSyncRequired -and $CheckLcmVersionSyncRequired -ne $Evidence.PolicyEnabled) { throw [IO.InvalidDataException]::new('Automatic and caller policy evidence disagree.') }
    $expected = [Collections.Generic.Dictionary[String,String]]::new([StringComparer]::Ordinal)
    $seen = [Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal); $result = @{}; $components = @{ VCENTER = 'VCENTER'; ESX_HOST = 'ESX'; NSX_T_MANAGER = 'NSX'; VXRAIL = 'VXRAIL' }
    foreach ($request in $Requests) { $expected.Add("$($request.ResourceType)/$($request.ResourceId)", $request.ActualVersion) }
    if ($Evidence.Observations.Count -gt $Requests.Count -or ($Evidence.Complete -and $Evidence.Observations.Count -ne $Requests.Count)) { throw [IO.InvalidDataException]::new('Native decision coverage is inconsistent.') }
    foreach ($observation in $Evidence.Observations) {
        $identity = "$($observation.ResourceType)/$($observation.ResourceId)"
        if ($observation.ResourceType -isnot [String] -or $observation.ResourceId -isnot [String] -or $observation.ActualVersion -isnot [String] -or $observation.SyncRequired -isnot [Bool] -or -not $expected.ContainsKey($identity) -or -not $seen.Add($identity) -or $expected[$identity] -cne $observation.ActualVersion) { throw [IO.InvalidDataException]::new('Native decision identity is ambiguous or stale.') }
        if (-not $Evidence.PolicyEnabled -and -not $observation.SyncRequired) { throw [IO.InvalidDataException]::new('Disabled native exemptions cannot suppress drift.') }
        $result["$Manager/$($components[$observation.ResourceType])/$($observation.ResourceId)"] = @{ ActualVersion = $observation.ActualVersion; SyncRequired = $observation.SyncRequired }
    }
    return $result
}
function Get-VcfUpgradePrecheckAutomaticVersionSyncEvidence {
    <#
        .SYNOPSIS
        Observes native policy and resource-bound exemptions for proven assigned drift.
        .DESCRIPTION
        Reuses an already supplied manager root credential and management-vCenter guest transport.
        Requires a verified source profile and exact manager ownership; never prompts for credentials.
        .PARAMETER Actual
        Component/resource-keyed complete observed versions.
        .PARAMETER CheckLcmVersionSyncRequired
        Optional verified policy; disabled policy needs no automatic query.
        .PARAMETER Context
        Owning manager, verified installed version and cached appliance root credential.
        .PARAMETER Records
        Validated inventory records; unassigned hosts are excluded.
        .PARAMETER VersionSyncEvidence
        Existing caller decisions, which automatic collection never replaces.
        .EXAMPLE
        Get-VcfUpgradePrecheckAutomaticVersionSyncEvidence -Actual $actual -Context $context -Records $records
        .NOTES
        At most128 distinct drifted resources and30 seconds of local HTTP work; unsupported evidence stays unknown.
        This is inventory consistency before any upgrade, including VCF9.1; it does not certify a supported upgrade path.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Actual,
        [Parameter()] [Nullable[Bool]]$CheckLcmVersionSyncRequired = $null,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter()] [Hashtable]$VersionSyncEvidence = @{}
    )

    $result = @{}; $version = [String]$Context.VcfVersion
    if ($CheckLcmVersionSyncRequired -eq $false -or $Context.SddcManagerRootCredential -isnot [PSCredential]) { return $result }
    $legacy = $Context.Mode -eq 'VCF5' -and $version -match '\A5\.2\.[0-5](?:\.[0-9]+)?(?:-[0-9]+)?\z'
    $modern = $Context.Mode -eq 'VCF9' -and $version -match '\A9\.1\.0(?:\.[0-9]+)*(?:-[0-9]+)?\z'
    $supported = $legacy -or $modern -or ($Context.Mode -eq 'VCF9' -and $version -match '\A9\.0\.2(?:\.[0-9]+)*(?:-[0-9]+)?\z')
    if (-not $supported) { return $result }
    $uri = $null; $connection = $Context.SddcManagerConnection; $manager = [String]$Context.SddcManagerFqdn
    if ($null -eq $connection -or @($connection).Count -ne 1 -or -not [Uri]::TryCreate([String]$connection.ServiceUri, [UriKind]::Absolute, [Ref]$uri) -or $uri.Scheme -ne 'https' -or $uri.Host.TrimEnd('.') -ine $manager.TrimEnd('.')) { return $result }
    $types = @{ VCENTER = 'VCENTER'; ESX = 'ESX_HOST'; NSX = 'NSX_T_MANAGER'; VXRAIL = 'VXRAIL' }; $requests = [Collections.Generic.List[Object]]::new(); $seen = @{}
    foreach ($record in $Records) {
        if (-not $record.Valid -or $record.Assignment -ceq 'Unassigned' -or $record.ObservationError -or -not $types.ContainsKey([String]$record.Component)) { continue }
        $key = "$manager/$($record.Component)/$($record.Id)"; $observed = [String]$Actual["$($record.Component)/$($record.Id)"]
        if ($VersionSyncEvidence.ContainsKey($key) -or $record.Id -isnot [String] -or $record.Id -notmatch '\A[A-Za-z0-9_-]{1,128}\z') { continue }
        $expectedKey = ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $record.Component -Version ([String]$record.Version) -LegacyVersionFormat:$legacy
        $observedKey = ConvertTo-VcfUpgradePrecheckInventoryVersionKey -Component $record.Component -Version $observed -LegacyVersionFormat:$legacy
        if (-not $expectedKey -or -not $observedKey -or $expectedKey -ceq $observedKey) { continue }
        $identity = "$($record.Component)/$($record.Id)"
        if ($seen.ContainsKey($identity)) { return @{} }
        $seen[$identity] = $true
        $requests.Add([PSCustomObject]@{ ResourceType = $types[$record.Component]; ResourceId = $record.Id; ActualVersion = $observed })
    }
    if ($requests.Count -eq 0 -or $requests.Count -gt 128) { return $result }
    try {
        $vcenter = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
        $scriptText = Get-VcfUpgradePrecheckVersionSyncProbeScript -Manager $manager -ModernPolicy:$modern -Requests $requests.ToArray()
        $command = Invoke-VcfApplianceCommand -VmName ($manager -split '\.')[0] -Fqdn $manager -Server $vcenter -Credential $Context.SddcManagerRootCredential -ScriptText $scriptText
        if (-not $command.Success -or $command.ScriptOutput -isnot [String] -or $command.ScriptOutput.Length -gt 262144) { return $result }
        $evidence = $command.ScriptOutput | ConvertFrom-Json -ErrorAction Stop
        return ConvertTo-VcfUpgradePrecheckAutomaticVersionSyncEvidence -CheckLcmVersionSyncRequired $CheckLcmVersionSyncRequired -Evidence $evidence -Manager $manager -Requests $requests.ToArray()
    } catch { return $result }
}
#endregion
