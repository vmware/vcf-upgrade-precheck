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
#region Models

function New-VcfUpgradePrecheckResult {

    <#
        .SYNOPSIS
        Builds a standardized result object for a single precheck.

        .DESCRIPTION
        Every Test-Vcf<CheckId> function returns one of these. Returns a PSCustomObject carrying
        the check metadata and result status, including a Skipped status (for scenarios not applicable
        to the environment), a Blocking flag (for upgrade-blocking conditions), and timing fields.

        .PARAMETER CheckId
        The check identifier (e.g. "sddc_lock_table"), matching entries in Data/CheckCatalog.json.

        .PARAMETER Area
        Product area: Aria Suite, ESX, VCF Management Services, NSX, SDDC Manager, vCenter, vSAN, Tanzu, or Sample.

        .PARAMETER DisplayName
        Human-readable title shown in the report.

        .PARAMETER Status
        Pass, Warning, Fail, Error, or Skipped.

        .PARAMETER Blocking
        True if a Fail status is known to hard-block a VCF upgrade.

        .PARAMETER OptionalDiagnostic
        Marks an optional configuration or health diagnostic for troubleshooting or planning.

        .PARAMETER TargetComponent
        The FQDN/VM/host the check actually ran against.

        .PARAMETER TargetType
        The semantic type of the target, such as ESX, vCenter, Aria Automation, or Aria Operations.
        When omitted, the check catalog supplies the type when one is defined.

        .PARAMETER Destination
        The external location the check's subject reports to or depends on, when applicable
        (e.g. an NSX Manager backup target as "server:port/directoryPath"). Left blank for
        checks with no such destination.

        .PARAMETER Detail
        Evidence/result text explaining the status. For a Pass, Warning or Fail result of a check that relies on
        bundled JSON data, the data snapshot's version, retrieval date and age are appended
        (see Get-VcfUpgradePrecheckDataSnapshotSentence).

        .PARAMETER Summary
        Concise plain-text finding supplied by a partner check.

        .PARAMETER Table
        Partner table with ordered columns and keyed rows.

        .PARAMETER RemediationLink
        Validated partner remediation link with label and HTTPS URL.

        .PARAMETER SkipReasonTag
        Short bracketed reason shown on the summary line in place of Detail when Status is
        Skipped (e.g. "Not vSAN Stretched Cluster", "HCX not installed") - Detail's full sentence is
        still shown in the expanded card. Ignored for every other Status.

        .PARAMETER ValidationCriteria
        Plain-language statement of what "Pass" means for this check.

        .PARAMETER EnvironmentType
        Active environment type (e.g. 'VCF5', 'vSphere'). When -Remediation is not supplied, selects the
        catalog entry's remediationByEnvironment text for this type before falling back to remediation.
        Likewise selects validationCriteriaByEnvironment when -ValidationCriteria is not supplied.

        .PARAMETER Remediation
        Guidance for resolving a Warning, Fail or Error status. Custom errors without guidance get a framework action.

        .PARAMETER StartedAt
        UTC timestamp when the check began.

        .PARAMETER CompletedAt
        UTC timestamp when the check finished. Used with StartedAt to compute DurationMs.

        .PARAMETER Exception
        Exception message, populated only when Status is Error. Callers must ensure this
        text never contains a plaintext secret.

        .PARAMETER Domain
        VCF domain name this result pertains to. Left blank by checks that only ever target a
        single fleet-wide/management-only component. Invoke-VcfUpgradePrecheck backfills a blank Domain to
        the real Management domain name after the check returns, unless the check set -Component
        instead (see below) or its area is a non-domain area (see Get-VcfUpgradePrecheckNonDomainArea),
        which stays blank and is reported under Non-Domain Components.

        .PARAMETER DomainType
        VCF domain type ("MANAGEMENT" or "VI") matching Domain. Backfilled the same way as Domain
        when left blank.

        .PARAMETER Component
        Fleet-wide component name (e.g. "Aria Operations") for a check that has no real VCF
        domain to report - it is not scoped to any domain, so backfilling a Domain onto it (as
        happens for other fleet-wide checks like SDDC Manager) would misleadingly imply one.
        Rendered as a "Component: <value>" pill in place of the Domain pill. Setting this
        suppresses Invoke-VcfUpgradePrecheck's Domain/DomainType backfill for this result.

        .PARAMETER InstanceName
        VCF Operations adapter instance name of the SDDC Manager that produced this result (VCF 9
        only, e.g. "San Francisco"). Blank on other environment types and when the name is unknown.

        .PARAMETER Rows
        Structured per-object rows rendered as a single flat table in the JSON/HTML report. Every
        row is expected to share one schema - see Format-VcfUpgradePrecheckHtmlRowsTable.

        .PARAMETER RowsCaption
        Short explanatory text rendered immediately above the Rows table.

        .PARAMETER HostDetails
        Structured per-host hardware/inventory data (e.g. esxi_hardware_details), rendered as one
        collapsible section per host in the HTML report instead of Rows' single flat table - see
        Format-VcfUpgradePrecheckHtmlHostDetailCard. Unrelated to Rows; a check uses whichever shape
        fits its data, not both.

        .PARAMETER HostDetailsLabel
        Section heading for HostDetails in the HTML report. Defaults to "Hosts"; checks whose
        HostDetails entries are not ESX hosts (e.g. NSX transport nodes) should override this so
        the report does not mislabel the entities it lists.

        .PARAMETER SkippedClusters
        Names of clusters a check excluded from evaluation (e.g. clusters without vSAN), shown as
        non-expandable pills next to HostDetails.

        .OUTPUTS
        [PSCustomObject] with PSTypeName 'VcfUpgradePrecheck.Result'.

        .EXAMPLE
        New-VcfUpgradePrecheckResult -CheckId 'sddc_lock_table' -Area 'SddcManager' `
            -DisplayName 'SDDC Manager Platform Lock Table' -Status Fail -Blocking `
            -TargetComponent 'vcf01-sddcmgr01.example.com' `
            -Detail '3 stale lock rows older than 24h found in platform.lock' `
            -ValidationCriteria 'No lock rows with acquired_at older than 24 hours' `
            -Remediation 'Contact Broadcom support before proceeding; do not manually delete lock rows.' `
            -StartedAt $started -CompletedAt (Get-Date)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Area = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $true)] [ValidateSet('Pass', 'Warning', 'Fail', 'Error', 'Skipped')] [String]$Status,
        [Parameter(Mandatory = $false)] [Switch]$Blocking,
        [Parameter(Mandatory = $false)] [Switch]$OptionalDiagnostic,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$TargetComponent = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$TargetType = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Destination = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Detail = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Summary = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$Table = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [Object]$RemediationLink = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$SkipReasonTag = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Information = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$ValidationCriteria = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Remediation = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentType = '',
        [Parameter(Mandatory = $false)] [Nullable[DateTime]]$StartedAt = $null,
        [Parameter(Mandatory = $false)] [Nullable[DateTime]]$CompletedAt = $null,
        [Parameter(Mandatory = $false)] [AllowNull()] [String]$Exception = $null,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Domain = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DomainType = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Component = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$InstanceName = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @(),
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$RowsCaption = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$HostDetails = @(),
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$HostDetailsLabel = 'Hosts',
        [Parameter(Mandatory = $false)] [AllowNull()] [String[]]$SkippedClusters = @()
    )

    $validAreas = @('Aria Suite', 'ESX', 'VCF Management Services', 'NSX', 'SDDC Manager', 'vCenter', 'vSAN', 'Tanzu', 'Custom', 'Sample')
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$CheckId]

    $resolvedArea = if ($PSBoundParameters.ContainsKey('Area') -and -not [String]::IsNullOrWhiteSpace($Area)) { $Area } elseif ($catalogEntry) { [String]$catalogEntry.area } else { '' }
    $resolvedDisplayName = if ($PSBoundParameters.ContainsKey('DisplayName') -and -not [String]::IsNullOrWhiteSpace($DisplayName)) { $DisplayName } elseif ($catalogEntry) { [String]$catalogEntry.displayName } else { '' }
    $resolvedBlocking = if ($PSBoundParameters.ContainsKey('Blocking')) { [Bool]$Blocking } elseif ($catalogEntry) { [Bool]$catalogEntry.blocking } else { $false }
    $resolvedOptionalDiagnostic = if ($PSBoundParameters.ContainsKey('OptionalDiagnostic')) { [Bool]$OptionalDiagnostic } elseif ($catalogEntry) { [Bool]$catalogEntry.optionalDiagnostic } else { $false }
    $resolvedTargetType = if ($PSBoundParameters.ContainsKey('TargetType')) { $TargetType } elseif ($catalogEntry -and $catalogEntry.targetType) { [String]$catalogEntry.targetType } else { '' }
    $catalogValidationCriteria = Get-VcfUpgradePrecheckValidationCriteria -CatalogEntry $catalogEntry -EnvironmentType $EnvironmentType
    $resolvedValidationCriteria = if ($PSBoundParameters.ContainsKey('ValidationCriteria')) { $ValidationCriteria } elseif (-not [String]::IsNullOrWhiteSpace($catalogValidationCriteria)) { $catalogValidationCriteria } else { $null }
    $catalogRemediation = Get-VcfUpgradePrecheckRemediation -CatalogEntry $catalogEntry -EnvironmentType $EnvironmentType
    $resolvedRemediation = if ($PSBoundParameters.ContainsKey('Remediation')) { $Remediation } elseif (-not [String]::IsNullOrWhiteSpace($catalogRemediation)) { $catalogRemediation } else { $null }
    if ($resolvedArea -ceq 'Custom' -and $Status -ceq 'Error' -and -not $resolvedRemediation -and $null -eq $RemediationLink) {
        $resolvedRemediation = "Review the reported error and rerun the check. If the error persists, share the finding and affected endpoint with the owner of extension '$CheckId'."
    }
    $resolvedInformation = if ($PSBoundParameters.ContainsKey('Information')) { $Information } elseif ($catalogEntry -and -not [String]::IsNullOrWhiteSpace($catalogEntry.information)) { [String]$catalogEntry.information } else { $null }

    if ([String]::IsNullOrWhiteSpace($resolvedArea) -or $resolvedArea -notin $validAreas) {
        throw [System.InvalidOperationException]::new("New-VcfUpgradePrecheckResult: check id `"$CheckId`" has no catalog entry to resolve Area from, and no explicit -Area was supplied. Pass -Area explicitly for a check id that is not in Data/CheckCatalog.json.")
    }
    if ([String]::IsNullOrWhiteSpace($resolvedDisplayName)) {
        throw [System.InvalidOperationException]::new("New-VcfUpgradePrecheckResult: check id `"$CheckId`" has no catalog entry to resolve DisplayName from, and no explicit -DisplayName was supplied. Pass -DisplayName explicitly for a check id that is not in Data/CheckCatalog.json.")
    }

    if ($Status -in @('Pass', 'Warning', 'Fail')) { $Detail = "$Detail$(Get-VcfUpgradePrecheckDataSnapshotSentence -CheckId $CheckId)".TrimStart() }

    $durationMs = $null
    if ($null -ne $StartedAt -and $null -ne $CompletedAt) {
        $durationMs = ($CompletedAt - $StartedAt).TotalMilliseconds
    }

    $resolvedRows = @()
    if ($null -ne $Rows) {
        $resolvedRows = $Rows
    }

    $resolvedHostDetails = @()
    if ($null -ne $HostDetails) {
        $resolvedHostDetails = $HostDetails
    }

    return [PSCustomObject]@{
        PSTypeName         = 'VcfUpgradePrecheck.Result'
        CheckId            = $CheckId
        Area               = $resolvedArea
        DisplayName        = $resolvedDisplayName
        Status             = $Status
        Blocking           = $resolvedBlocking
        OptionalDiagnostic = $resolvedOptionalDiagnostic
        TargetComponent    = $TargetComponent
        TargetType         = $resolvedTargetType
        Destination        = $Destination
        Domain             = $Domain
        DomainType         = $DomainType
        Component          = $Component
        InstanceName       = $InstanceName
        Detail             = Protect-VcfUpgradePrecheckLogMessage -Message (ConvertTo-VcfUpgradePrecheckFriendlyVCenterError -ErrorMessage $Detail)
        Summary            = Protect-VcfUpgradePrecheckLogMessage -Message $Summary
        Table              = $Table
        RemediationLink    = $RemediationLink
        SkipReasonTag      = if ($Status -eq 'Skipped') { Protect-VcfUpgradePrecheckLogMessage -Message $SkipReasonTag } else { $null }
        Information        = $resolvedInformation
        ValidationCriteria = $resolvedValidationCriteria
        Remediation        = $resolvedRemediation
        StartedAt          = $StartedAt
        CompletedAt        = $CompletedAt
        DurationMs         = $durationMs
        Exception          = Protect-VcfUpgradePrecheckLogMessage -Message (ConvertTo-VcfUpgradePrecheckFriendlyVCenterError -ErrorMessage $Exception)
        Rows               = $resolvedRows
        RowsCaption        = $RowsCaption
        HostDetails        = $resolvedHostDetails
        HostDetailsLabel   = $HostDetailsLabel
        SkippedClusters    = @($SkippedClusters)
    }
}
function Resolve-VcfUpgradePrecheckEvidenceStatus {
    <#
        .SYNOPSIS
        Rolls up check evidence while preserving confirmed failures.
        .PARAMETER Status
        Status values from the findings and collection steps.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckEvidenceStatus -Status @('Pass', 'Error', 'Skipped')
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$Status
    )

    foreach ($value in 'Fail', 'Error', 'Warning', 'Pass', 'Skipped') {
        if ($value -in $Status) { return $value }
    }
    return 'Error'
}
function Get-VcfUpgradePrecheckBlockingStatusFromCatalog {

    <#
        .SYNOPSIS
        Retrieves the blocking status for a check from the catalog.

        .DESCRIPTION
        Looks up a check ID in CheckCatalog.json and returns its blocking flag.
        This is a convenience wrapper to avoid duplicating the catalog lookup logic
        across check functions.

        .PARAMETER CheckId
        The check identifier to look up in the catalog.

        .OUTPUTS
        [Bool] True if the check is catalog-marked as blocking, false otherwise.
    #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$CheckId
    )

    $catalog = Get-VcfUpgradePrecheckCatalog
    if ($catalog -and $catalog[$CheckId]) {
        return [Bool]$catalog[$CheckId].blocking
    }
    return $false
}
function New-VcfUpgradePrecheckContext {

    <#
        .SYNOPSIS
        Builds the explicit connection/credential context object passed to every check.

        .DESCRIPTION
        Creates an explicit context object that holds all shared state (connections, credentials,
        resolved FQDNs, caches) used by check functions. Every Test-Vcf<CheckId> function
        receives this context and reads/writes through it, making checks testable in isolation
        and centralizing the connect-once-reuse-everywhere behavior in one place.

        .PARAMETER Settings
        The settings object returned by Get-VcfUpgradePrecheckSetting.

        .OUTPUTS
        [PSCustomObject] with PSTypeName 'VcfUpgradePrecheck.Context'.

        .NOTES
        Mode distinguishes VCF5 Mode (SDDC Manager-brokered, the only mode currently exposed
        through any UI/CLI) from the planned vSphere Mode (direct vCenter/NSX Manager
        connections, no SDDC Manager or vRSLCM) - see InternalDocs/vsphere-mode-plan.md. It
        defaults to 'VCF5'. It is read-only metadata (logging, reporting, and the catalog's
        supportedEnvironmentTypes applicability filter); helpers branch on which endpoints and
        credentials the context carries, never on the Mode value.

        NsxManagerFqdn/NsxManagerCredential hold vSphere Mode's directly user-supplied NSX
        Manager connection (no SDDC Manager to auto-discover the FQDN or broker the credential
        from) - separate from ManagementNsxManagerFqdn, which is VCF Mode's SDDC-Manager-resolved
        cluster VIP FQDN. See InternalDocs/vsphere-mode-plan.md.

        VCenterCredential/VCenterRootCredential hold vSphere Mode's user-supplied vCenter SSO and
        appliance root credentials. When set, Get-VcfUpgradePrecheckVCenterSsoCredential and
        Get-VcfUpgradePrecheckComponentCredential (VCENTER/USER) return them instead of querying SDDC
        Manager. Initialize-VcfUpgradePrecheckVSphereContext populates them together with the vCenter list.
        SsoDomains lists the SSO domain names the vSphere Mode SSO password-expiry check queries
        (empty = use the domain part of the SSO user name).

        ComponentCredentialCache is keyed by "<ResourceType>|<AccountType>|<Fqdn>|<Username>"
        (see Get-VcfUpgradePrecheckComponentCredential) rather than one dictionary per resource type -
        live testing against a real SDDC Manager showed the credentials API can return several
        distinct accounts (e.g. admin/audit/root) for the same resource + account type, so the
        cache key has to disambiguate on Username too.

        SddcManagerRootCredential is separate from ComponentCredentialCache: SDDC Manager's own
        appliance root/OS account is NOT retrievable via the VCF credentials API (confirmed
        against a live lab - it never appears in Invoke-VcfGetCredentials output), so it is
        always resolved via a dedicated interactive prompt (Get-VcfUpgradePrecheckSddcManagerRootCredential)
        and cached here instead.

        VrslcmConnection is separate from ComponentCredentialCache for a different reason: Aria
        Suite Lifecycle Manager (VRSLCM) is a fleet-wide shared service with no per-domain FQDN
        lookup (unlike vCenter/NSX Manager, which are resolved from a known domain first) - its
        FQDN can only be discovered from the credential API response itself
        (Invoke-VcfGetCredentials -ResourceType VRSLCM -> Elements[].Resource.Fqdn), so the
        Fqdn/Credential pair is resolved and cached together by Get-VcfUpgradePrecheckVrslcmConnection
        rather than looked up by a caller-supplied Fqdn.

        VrslcmRootCredential is cached separately from VrslcmConnection because it is a different
        SDDC Manager credential entry (CredentialType 'SSH', not 'API') - see
        Get-VcfUpgradePrecheckVrslcmRootCredential.

        AriaOpsEndpointConnections/UnreachableAriaOpsEndpoints/AriaOpsEndpoints/
        AriaOpsEndpointCredentials cache the environment's declared Aria Operations Integrations
        endpoints and their connections - see Get-VcfUpgradePrecheckEnvironmentAriaOpsEndpoint and
        Connect-VcfUpgradePrecheckAriaOpsEndpoint in Private/AriaOpsHelpers.ps1. SDDC Manager never holds an
        Aria Operations credential (it is deployed and lifecycle-managed by Aria Suite Lifecycle,
        but Aria Operations manages its own credentials via its own API), so there is no
        SDDC-Manager-based cache for it. Aria Operations has full SDK
        coverage (VMware.Sdk.Vcf.Ops), so unlike VRSLCM there is no separate REST-API-session
        cache - Invoke-VcfOps* cmdlets take the connection directly via -Server.

        VCenterApiSessions caches vSphere Automation API session tokens (POST /api/session)
        keyed by vCenter FQDN, for checks that call vCenter's own REST API directly rather than
        through PowerCLI (e.g. namespace-management, appliance health/proxy endpoints) - see
        Private/VCenterApiHelpers.ps1.

        AllVCenterFqdns caches every vCenter FQDN SDDC Manager knows about (management domain and
        every workload domain), resolved by Get-VcfUpgradePrecheckAllVCenterFqdn. Checks that inspect
        vCenter/ESXi/vSAN inventory use Get-VcfUpgradePrecheckExecutionVCenterFqdn to select targets
        from this complete topology. ManagementVCenterFqdn remains available independently
        for appliance hosting and credential dependencies.

        VCenterDomainTypesByFqdn is the DomainType sibling of VCenterDomainsByFqdn (kept as a
        separate cache rather than changing that dictionary's value shape, so existing consumers
        of the name-only cache are unaffected) - see Get-VcfUpgradePrecheckVCenterDomainType.

        DomainsByName caches the full domain object (Name, SsoName, IsManagementSsoDomain, Type,
        VCenters, etc.) returned by Invoke-VcfGetDomains, keyed by domain name - populated
        alongside VCenterDomainsByFqdn by Get-VcfUpgradePrecheckAllVCenterFqdn. Needed by
        Get-VcfUpgradePrecheckVCenterSsoCredential to tell an isolated-SSO workload domain (its own PSC/
        SYSTEM credential) from one that joined the Management domain's shared SSO domain (must
        use the Management domain's own credential instead) - a vCenter's PSC/SYSTEM credential in
        SDDC Manager is registered against the owning SSO domain's name, not the vCenter's own
        FQDN, so looking it up by Fqdn silently returns no match for a workload domain vCenter.

        SelectedDomains carries Invoke-VcfUpgradePrecheck's -Domain run-scope filter (domain names,
        empty array = no filtering) so Get-VcfUpgradePrecheckExecutionVCenterFqdn can exclude out-of-scope
        domains' vCenters before any check connects to them.

        OutputPath is Invoke-VcfUpgradePrecheck's resolved findings directory (the same directory
        latest.json is written to), set once before the check loop starts. It lets a long-running
        check report sub-progress (e.g. "host 3/12") via Write-VcfUpgradePrecheckSubProgress without
        needing its own -OutputPath parameter.

        AllowInsecureTls is the resolved, effective decision for this run on whether to accept
        untrusted/self-signed TLS certificates - derived entirely from PowerCLI's own
        InvalidCertificateAction setting (see Invoke-VcfUpgradePrecheck in Orchestrator.ps1; there is no
        VcfUpgradePrecheck-specific setting). Every connector that would otherwise unconditionally bypass
        TLS certificate validation (Aria Automation/Aria Operations/VRSLCM/NSX Manager REST
        helpers) reads this instead of hard-coding the bypass, so an operator who has not opted in
        (via PowerCLI's own configuration) gets a clear connection failure instead of a silently
        accepted untrusted certificate.

        AriaAutomationEndpointConnections/UnreachableAriaAutomationEndpoints/AriaAutomationEndpoints/
        AriaAutomationEndpointCredentials cache the environment's declared Aria Automation
        Integrations endpoints and their connections - see
        Get-VcfUpgradePrecheckEnvironmentAriaAutomationEndpoint and Connect-VcfUpgradePrecheckAriaAutomationEndpoint
        in Private/AriaAutomationHelpers.ps1. SDDC Manager never holds an Aria Automation
        credential (it is deployed and lifecycle-managed by Aria Suite Lifecycle, but Aria
        Automation manages its own credentials via its own API), so there is no
        SDDC-Manager-based cache for it.

        UnreachableVCenters caches, per vCenter FQDN, the reason Connect-VcfUpgradePrecheckVCenter last
        failed to reach or authenticate to it. Confirmed live: when a vCenter drops mid-run, every
        remaining check that targets it independently re-attempts the connection and each surfaces
        its own raw PowerCLI exception text ("Server X is not connected" from Get-VIMachineCertificate,
        a different message from Get-VMHost, etc.) - a confusing, repetitive report for one real
        outage. Connect-VcfUpgradePrecheckVCenter checks this cache first and fails fast with the same
        message every time instead of re-running the TCP/auth attempt (and its timeout) for every
        check that targets the same dead vCenter.

        UnreachableVCenterAcknowledged tracks, per vCenter FQDN, whether some earlier check in
        this run has already surfaced UnreachableVCenters' reason as its own Error result.
        New-VcfUpgradePrecheckPerDomainResult reads this so only the first check to hit a given
        unreachable vCenter reports the real Error - every later check against the same vCenter
        (a cache hit against UnreachableVCenters, not a fresh failure) is reported Skipped
        instead, so one real outage produces one Error plus N Skipped rows rather than N
        identical Error rows.

        UnavailableEsxHosts retains vCenter-observed host failures by owning endpoint and managed object ID.
        UnavailableEsxHostFailures records causes already surfaced by a host request or the
        connectivity check, so dependent checks do not repeat the same failure.
        UnavailableEsxDirectHosts separately suppresses repeated direct API probes; a blocked
        client-to-host route does not invalidate evidence collected through vCenter.

        ComponentCredentialCache, ConnectedVCenters, ConnectedNsxManagers, UnreachableNsxManagers, UnreachableVCenters,
        and UnreachableVCenterAcknowledged are ConcurrentDictionary, not Hashtable/List, because
        Connect-VcfUpgradePrecheckVCenter (which reads and writes all five) is called from inside
        Test-VcfVsanHclCompliance's ForEach-Object -Parallel host loop - a plain
        List[String].Add/-contains pair is a check-then-act race between concurrent runspaces
        (confirmed live: duplicate entries in ConnectedVCenters caused repeated "Could not find
        VIServer" warnings during teardown, one per duplicate). Every call site only uses
        ContainsKey/indexer get-set/TryAdd/TryRemove/Keys/Clear, all of which
        ConcurrentDictionary supports atomically with syntax identical to Hashtable/List.

        AriaOpsCollectorIdentityCache retains successful node FQDN enrichment per endpoint,
        credential and connection; collector health and inventory are always read freshly.

        ApplianceVmResolutionCache retains scalar fallback identity descriptors per vCenter
        connection within one run. Disconnect discards them; DNS and candidate VM state remain fresh.

        InventorySnapshotCache holds complete host, VM, extension, and NSX topology snapshots.
        VmCompatibilityInventory temporarily retains projected VM properties for a second selected check.
        VsanFullMigrationPlanCache retains recent scalar evacuation plans until headroom consumes them.
        Stable inventory consumers opt in with Context; volatile state readers remain uncached.
        Entries serialize concurrent first reads and are replaced by Refresh or a session change.

        EsxHostHardwareDetailCache caches the per-host network/storage adapter collection (VID/
        DID/SSID/SVID, driver, firmware) done by Get-VcfUpgradePrecheckCachedHostHardwareDetail, keyed by
        owning vCenter, managed object ID, and collection section. Get-VcfUpgradePrecheckVMHostNetworkDevice/Get-VcfUpgradePrecheckVMHostStorageAdapter
        are expensive per-host esxcli round-trips (Private/IoDeviceCompatibility.ps1) - both
        Test-VcfEsxIoDeviceCompatibility and Test-VcfVsanHclCompliance need the same raw device data, so
        they share this cache instead of each independently re-scanning every host.

        HardwareInventoryScopes holds bounded synchronization gates and private directory identities,
        never host payloads. Supervised scans persist per-host Platform, Devices and Boot evidence
        across checks and process recovery; device objects are released after publication.

        VsanDiskGroupInventoryCache holds plain OSA membership evidence (HasGroups and canonical
        device names) by owning vCenter and managed object ID. Host-scoped reads isolate inventory failures;
        native disk group and SDK objects are released after membership is projected.

        VsanInUseDeviceNameCache caches, by owning vCenter and managed object ID, the storage controller and
        network adapter device names currently used by vSAN on that host (Get-VcfUpgradePrecheckVsanControllerListForHost/
        Get-VcfUpgradePrecheckVsanNetworkListForHost esxcli round-trips), so Get-VcfUpgradePrecheckVsanHclHostInUseDeviceName
        only pays for those calls once per host per run.

        VsanEsaMemberDiskNameCache caches, by owning vCenter and managed object ID, the canonical names of
        drives esxcli reports as "Used by this host" (Get-VcfUpgradePrecheckVsanStoragePoolListForHost) - a vSAN
        ESA storage pool has no disk groups, so Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName
        falls back to this esxcli-derived membership when no OSA disk groups were found
        for the host, and this cache keeps that fallback to one esxcli round-trip per host per run.

        VsanClusterArchitectureCache caches, per vCenter FQDN, a map of cluster ID to 'OSA' or 'ESA' built
        from the clusters' vSAN configurations (Get-VcfUpgradePrecheckVsanClusterConfig), so
        Get-VcfUpgradePrecheckVsanHclHostVsanMode reads the configuration once per vCenter rather than once per host.

        These five caches are ConcurrentDictionary, not Hashtable, because Test-VcfVsanHclCompliance
        collects hosts concurrently (ForEach-Object -Parallel) - a plain Hashtable is not safe for
        concurrent writes from multiple runspaces. Every call site only uses ContainsKey/indexer
        get/indexer set, all of which ConcurrentDictionary supports with identical syntax.
        VsanHclCacheInitializationLocks serializes successful membership-cache initialization
        per cache and key, while allowing different vCenters and hosts to initialize concurrently.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Settings = $null
    )

    return [PSCustomObject]@{
        PSTypeName                = 'VcfUpgradePrecheck.Context'
        Settings                  = $Settings
        Mode                       = 'VCF5'
        MigrationPath              = ''
        VmwareToolsMinimumVersions = $null
        ImportSddcManagerFqdn      = $null
        ImportSddcManagerCredential = $null
        SddcManagerFqdn            = $null
        SddcManagerConnection      = $null
        SddcManagerRootCredential  = $null
        SddcManagerCredential      = $null
        ManagementVCenterFqdn      = $null
        ManagementNsxManagerFqdn   = $null
        NsxManagerFqdn             = $null
        NsxManagerCredential       = $null
        VCenterCredential          = $null
        VCenterRootCredential      = $null
        SsoDomains                 = @()
        ManagementDomainId         = $null
        ManagementDomainObject     = $null
        AllVCenterFqdns            = $null
        VcfVersion                 = $null
        VCenterDomainsByFqdn       = @{}
        VCenterDomainTypesByFqdn   = @{}
        DomainsByName              = @{}
        SelectedDomains            = @()
        AllowInsecureTls           = $false
        VrslcmConnection           = $null
        VrslcmRootCredential       = $null
        AriaOpsForLogsEndpointConnections = @{}
        UnreachableAriaOpsForLogsEndpoints = @{}
        AriaOpsForLogsEndpoints    = @()
        AriaOpsForLogsEndpointCredentials = @{}
        AriaOpsForNetworksEndpointConnections = @{}
        UnreachableAriaOpsForNetworksEndpoints = @{}
        AriaOpsForNetworksEndpoints = @()
        AriaOpsForNetworksEndpointCredentials = @{}
        VidmEndpointConnections    = @{}
        UnreachableVidmEndpoints   = @{}
        VidmEndpoints              = @()
        VidmEndpointCredentials    = @{}
        AriaOpsEndpointConnections = @{}
        UnreachableAriaOpsEndpoints = @{}
        AriaOpsEndpoints           = @()
        AriaOpsEndpointCredentials = @{}
        AriaAutomationEndpointConnections = @{}
        UnreachableAriaAutomationEndpoints = @{}
        AriaAutomationEndpoints    = @()
        AriaAutomationEndpointCredentials = @{}
        VCenterApiSessions         = @{}
        ComponentCredentialCache   = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        ConnectedVCenters          = [System.Collections.Concurrent.ConcurrentDictionary[String, Boolean]]::new()
        ConnectedNsxManagers       = [System.Collections.Concurrent.ConcurrentDictionary[String, Boolean]]::new()
        UnreachableVCenters        = [System.Collections.Concurrent.ConcurrentDictionary[String, String]]::new()
        UnavailableEsxHosts        = [System.Collections.Concurrent.ConcurrentDictionary[String, String]]::new([StringComparer]::OrdinalIgnoreCase)
        UnavailableEsxHostFailures = [System.Collections.Concurrent.ConcurrentDictionary[String, Boolean]]::new([StringComparer]::OrdinalIgnoreCase)
        UnavailableEsxDirectHosts  = [System.Collections.Concurrent.ConcurrentDictionary[String, String]]::new([StringComparer]::OrdinalIgnoreCase)
        UnreachableVCenterExpiry   = [System.Collections.Concurrent.ConcurrentDictionary[String, DateTime]]::new()
        UnreachableNsxManagers     = [System.Collections.Concurrent.ConcurrentDictionary[String, String]]::new()
        UnreachableVCenterAcknowledged = [System.Collections.Concurrent.ConcurrentDictionary[String, Boolean]]::new()
        AriaOnlyVCenterFqdns       = @{}
        AriaVCenterEndpointCredentials = @{}
        AriaVCenterRootCredentials = @{}
        AriaVmRootCredentials      = @{}
        AriaRequiredVmRootCredentials = @{}
        AriaOpsCollectorVmNames    = @{}
        AriaVCenterRootCredentialValidatedFqdns = @{}
        LogPath                    = $null
        OutputPath                 = $null
        AriaOpsCollectorIdentityCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        ApplianceVmResolutionCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        RunCheckIds               = @()
        VmCompatibilityInventory = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        VsanFullMigrationPlanCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        InventorySnapshotCache    = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new([StringComparer]::OrdinalIgnoreCase)
        EsxHostHardwareDetailCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        HardwareInventoryScopes   = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        VsanHclCacheInitializationLocks = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        VsanDiskGroupInventoryCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        VsanInUseDeviceNameCache   = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        VsanEsaMemberDiskNameCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
        VsanClusterArchitectureCache = [System.Collections.Concurrent.ConcurrentDictionary[String, Object]]::new()
    }
}
function Initialize-VcfUpgradePrecheckVSphereContext {

    <#
        .SYNOPSIS
        Seeds a VcfUpgradePrecheck.Context for vSphere Mode (one directly connected vCenter, no SDDC Manager).

        .DESCRIPTION
        Sets Mode to 'vSphere' and pre-seeds the vCenter list (AllVCenterFqdns,
        ManagementVCenterFqdn) so Get-VcfUpgradePrecheckAllVCenterFqdn never queries SDDC Manager domains.
        The vCenter is registered with domain type 'VCENTER' and no domain name, so results are
        labeled "vCenter: <fqdn>" instead of "Domain: <name>". Optionally stores the NSX Manager
        FQDN and credential.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object to seed.

        .PARAMETER VCenterFqdn
        FQDN of the vCenter to connect to directly.

        .PARAMETER VCenterCredential
        vCenter SSO credential (for example administrator@vsphere.local).

        .PARAMETER VCenterRootCredential
        vCenter appliance root credential, used by the guest-OS checks.

        .PARAMETER NsxManagerFqdn
        Optional NSX Manager FQDN. Requires NsxManagerCredential.

        .PARAMETER NsxManagerCredential
        Optional NSX Manager credential. Requires NsxManagerFqdn.

        .PARAMETER SsoDomain
        Optional SSO domain names to query for password expiry; several may be listed, for example
        when testing against more than one local domain. Each is bound with the SSO user name and
        password from VCenterCredential. When omitted, the domain part of the SSO user name is used.

        .OUTPUTS
        None. Mutates the supplied context.

        .EXAMPLE
        Initialize-VcfUpgradePrecheckVSphereContext -Context $context -VCenterFqdn 'vc01.example.com' -VCenterCredential $sso -VCenterRootCredential $root
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VCenterFqdn,
        [Parameter(Mandatory = $true)] [PSCredential]$VCenterCredential,
        [Parameter(Mandatory = $true)] [PSCredential]$VCenterRootCredential,
        [Parameter(Mandatory = $false)] [String]$NsxManagerFqdn = '',
        [Parameter(Mandatory = $false)] [PSCredential]$NsxManagerCredential,
        [Parameter(Mandatory = $false)] [String[]]$SsoDomain = @()
    )

    if (-not [String]::IsNullOrWhiteSpace($NsxManagerFqdn) -and -not $NsxManagerCredential) {
        throw [System.ArgumentException]::new('NsxManagerCredential is required when NsxManagerFqdn is supplied.')
    }

    foreach ($domain in $SsoDomain) {
        if (-not (Test-VcfUpgradePrecheckSsoDomainName -Name $domain)) {
            throw [System.ArgumentException]::new("`"$domain`" is not a valid SSO domain name.")
        }
    }

    $Context.Mode = 'vSphere'
    $Context.ManagementVCenterFqdn = $VCenterFqdn
    $Context.AllVCenterFqdns = @($VCenterFqdn)
    $Context.VCenterDomainTypesByFqdn[$VCenterFqdn] = 'VCENTER'
    $Context.VCenterCredential = $VCenterCredential
    $Context.VCenterRootCredential = $VCenterRootCredential
    $Context.SsoDomains = @($SsoDomain)
    if (-not [String]::IsNullOrWhiteSpace($NsxManagerFqdn)) {
        $Context.NsxManagerFqdn = $NsxManagerFqdn
        $Context.NsxManagerCredential = $NsxManagerCredential
    }
}

#endregion Models
