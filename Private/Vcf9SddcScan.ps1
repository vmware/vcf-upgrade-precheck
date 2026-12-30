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
#region VCF 9 SDDC scan

function Resolve-VcfUpgradePrecheckVcf9SddcCheckList {

    <#
        .SYNOPSIS
        Resolves checks explicitly validated for VCF 9 SDDC Manager execution.
        .DESCRIPTION
        Allows only manager-area checks with verified VCF 9 catalog scope and manager/vCenter connections.
        .PARAMETER CheckId
        Catalog IDs selected for this manager scan.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcf9SddcCheckList -CheckId 'sddc_manifest_target_release'
        .NOTES
        Unsupported checks are rejected before connecting to an endpoint.
        .OUTPUTS
        [Object[]] catalog check descriptors.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$CheckId
    )

    $checks = @(Resolve-VcfUpgradePrecheckCheckList -CheckId $CheckId)
    foreach ($check in $checks) {
        if ($check.Area -ne 'SDDC Manager' -or 'VCF9' -notin $check.SupportedEnvironmentTypes -or
            @($check.RequiresConnections | Where-Object { $_ -notin @('SddcManager', 'VCenter') }).Count -gt 0) {
            throw [System.ArgumentException]::new("Check '$($check.Id)' is not enabled for VCF 9 SDDC Manager execution.")
        }
    }
    return $checks
}
function Invoke-VcfUpgradePrecheckVcf9SddcInstance {

    <#
        .SYNOPSIS
        Runs selected manager and infrastructure checks in one isolated VCF 9 context.
        .DESCRIPTION
        Binds one manager, its optional root credential and warning settings to an independent context.
        .PARAMETER Manager
        Manager endpoint, API credentials, instance name, optional session-only RootCredential and optional Domains to scope checks to.
        .PARAMETER EnvironmentType
        Installed fleet release family.
        .PARAMETER HardwareCheckId
        Original run selection used to plan shared hardware coverage across recovery batches.

        .PARAMETER Check
        Resolved catalog descriptors for this manager.
        .PARAMETER AllowInsecureTls
        Allows untrusted endpoint certificates when explicitly selected.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9SddcInstance -Manager $manager -Check $checks
        .NOTES
        RootCredential must be a root PSCredential. Missing credentials error only affected checks.
        .PARAMETER RunId
        Scan identity used to resume health collection across process batches.
        .PARAMETER Operations
        Optional Operations identity for certificate renewal metadata and NSX password inventory.
        .PARAMETER OutputPath
        Findings directory used for live sub-progress; empty when no progress file is needed.
        .PARAMETER PasswordWarningThresholdDays
        Password expiration warning window; 0 preserves the check default.
        .PARAMETER CertificateWarningThresholdDays
        Certificate expiration warning window of 31 to 365 days; 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.
        .PARAMETER HealthSummaryMaxPollAttempts
        Poll budget forwarded to the health-summary check.
        .PARAMETER PreUpgradeCheckSetMaxPollAttempts
        Maximum status polls per domain assessment. Time spent running independent checks counts toward the wait budget.

        .PARAMETER MemoryCriticalThresholdPercent
        Optional critical host memory utilization percentage; zero preserves the default.
        .PARAMETER MemoryWarningThresholdPercent
        Optional warning host memory utilization percentage; zero preserves the default.
        .PARAMETER VcfDestinationRelease
        Destination release or family used by target-specific hardware checks.
        .PARAMETER DisableGuestOsChecks
        Skips checks requiring appliance GuestOS credentials without fetching credentials or running guest commands.
        .PARAMETER DatastoreFreeThresholdPercent
        Minimum non-vSAN datastore free percentage; default10.
        .PARAMETER VsanDatastoreFreeThresholdPercent
        Minimum vSAN datastore free percentage; default20.
        .PARAMETER VmfsMinimumVersion
        Minimum VMFS major version. Specify 6 to require VMFS6. The default is 5.
        .PARAMETER SnapshotSizeWarningGb
        Saved snapshot SizeWarningGb threshold.
        .PARAMETER SnapshotSizeCriticalGb
        Saved snapshot SizeCriticalGb threshold.
        .PARAMETER SnapshotCountWarning
        Saved snapshot CountWarning threshold.
        .PARAMETER SnapshotCountCritical
        Saved snapshot CountCritical threshold.
        .PARAMETER SnapshotAgeWarningHours
        Saved snapshot AgeWarningHours threshold.
        .PARAMETER SnapshotAgeCriticalHours
        Saved snapshot AgeCriticalHours threshold.
        .PARAMETER ScanInventoryByManager
        Run-local vCenter inventory counts keyed by SDDC Manager.
        .PARAMETER SnapshotIdentityState
        Shared management identity coverage across the selected managers.
        .PARAMETER VmHardwareMinimumVersion
        Minimum virtual hardware version. Zero uses the bundled ESX 9.1 baseline.
        .PARAMETER WarnOnE1000Adapters
        Include E1000 and E1000e adapters in the VM network adapter performance review.
        .PARAMETER VsanHclMaxConcurrentHosts
        Host concurrency forwarded to selected host-based checks.
        .PARAMETER VmwareToolsMinimumVersions
        Shared VMware Tools minimum versions keyed by major release family.
        .PARAMETER LicenseServerByVCenter
        Optional License Server addresses keyed by vCenter FQDN.
        .OUTPUTS
        [Object[]] check results retaining domain targets and the owning manager instance.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
        [Parameter(Mandatory = $false)] [Switch]$DisableGuestOsChecks,
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$HealthSummaryMaxPollAttempts = 24,
        [Parameter()] [Hashtable]$LicenseServerByVCenter = @{},
        [Parameter(Mandatory = $true)] [PSObject]$Manager,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryCriticalThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryWarningThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter()] [AllowEmptyString()] [String]$OutputPath = '',
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 40,
        [Parameter()] [AllowEmptyString()] [String]$RunId = '',
        [Parameter()] [AllowNull()] [Hashtable]$ScanInventoryByManager,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
        [Parameter()] [AllowNull()] [PSObject]$SnapshotIdentityState = $null,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
        [Parameter()] [ValidateRange(5, 6)] [Int]$VmfsMinimumVersion = 5,
        [Parameter()] [AllowNull()] [PSObject]$VmwareToolsMinimumVersions,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$VsanHclMaxConcurrentHosts = 10,
        [Parameter()] [AllowEmptyCollection()] [String[]]$HardwareCheckId,
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmHardwareMinimumVersion = 0,
        [Parameter()] [Switch]$WarnOnE1000Adapters
    )

    $context = New-VcfUpgradePrecheckContext
    $context.VmwareToolsMinimumVersions = $VmwareToolsMinimumVersions
    $hardwareSelection = @($Check.Id)
    if ($PSBoundParameters.ContainsKey('HardwareCheckId')) { $hardwareSelection = @($HardwareCheckId) }
    $context | Add-Member -NotePropertyName HardwareCheckIds -NotePropertyValue $hardwareSelection -Force
    $context.Mode = 'VCF9'
    $context.OutputPath = $OutputPath
    $context.AllowInsecureTls = $AllowInsecureTls.IsPresent
    $rootProperty = $Manager.PSObject.Properties['RootCredential']
    if ($null -ne $rootProperty -and $rootProperty.Value -is [PSCredential] -and $rootProperty.Value.UserName -ceq 'root') {
        $context.SddcManagerRootCredential = $rootProperty.Value
    }
    $domainsProperty = $Manager.PSObject.Properties['Domains']
    if ($null -ne $domainsProperty) { $context.SelectedDomains = @($domainsProperty.Value | Where-Object { -not [String]::IsNullOrWhiteSpace([String]$_) }) }
    $instanceName = if ([String]::IsNullOrWhiteSpace([String]$Manager.InstanceName)) { [String]$Manager.Fqdn } else { [String]$Manager.InstanceName }
    $componentName = "SDDC Manager ($instanceName)"
    $resultInstanceName = if ($instanceName -ceq [String]$Manager.Fqdn) { '' } else { $instanceName }
    $publishingResult = $false
    $collectInventory = $null -ne $ScanInventoryByManager -and 'VCenter' -in @($Check | ForEach-Object { $_.RequiresConnections })
    try {
        Connect-VcfUpgradePrecheckSddcManager -Context $context -Fqdn $Manager.Fqdn -User $Manager.Username -Password $Manager.Password `
            -IgnoreInvalidCertificate:$AllowInsecureTls
        Initialize-VcfUpgradePrecheckDeferredHealthSummary -Context $context -CheckId @($Check.Id) -RunId $RunId -MaxPollAttempts $HealthSummaryMaxPollAttempts
        Initialize-VcfUpgradePrecheckDeferredCheckUi -Context $context -CheckId @($Check.Id) -RunId $RunId -MaxPollAttempts $PreUpgradeCheckSetMaxPollAttempts
        $deferredIds = @('sddc_check_health_summary', 'sddc_pre_check_ui')
        $Check = @($Check | Where-Object { $_.Id -notin $deferredIds }) + @($Check | Where-Object { $_.Id -in $deferredIds })
        $managerVersion = ''
        try { $managerVersion = Get-VcfUpgradePrecheckVcfVersion -Context $context } catch {
            Write-LogMessage -Type WARNING -Message "Could not resolve the version of SDDC Manager `"$($Manager.Fqdn)`": $($_.Exception.Message)"
        }
        Set-VcfUpgradePrecheckVcf9RunIdentity -Product SddcManager -Fqdn ([String]$Manager.Fqdn) -Version $managerVersion
        $invocationSetting = @{
            Operations = $Operations; VcfDestinationRelease = $VcfDestinationRelease; VsanHclMaxConcurrentHosts = $VsanHclMaxConcurrentHosts
            VmHardwareMinimumVersion = $VmHardwareMinimumVersion
            WarnOnE1000Adapters = $WarnOnE1000Adapters.IsPresent
            HealthSummaryMaxPollAttempts = $HealthSummaryMaxPollAttempts; PreUpgradeCheckSetMaxPollAttempts = $PreUpgradeCheckSetMaxPollAttempts
            CertificateWarningThresholdDays = $CertificateWarningThresholdDays; PasswordWarningThresholdDays = $PasswordWarningThresholdDays
            MemoryWarningThresholdPercent = $MemoryWarningThresholdPercent; MemoryCriticalThresholdPercent = $MemoryCriticalThresholdPercent
            DatastoreFreeThresholdPercent = $DatastoreFreeThresholdPercent; VsanDatastoreFreeThresholdPercent = $VsanDatastoreFreeThresholdPercent; VmfsMinimumVersion = $VmfsMinimumVersion
            SnapshotIdentityState = $SnapshotIdentityState; SnapshotSizeWarningGb = $SnapshotSizeWarningGb; SnapshotSizeCriticalGb = $SnapshotSizeCriticalGb
            SnapshotCountWarning = $SnapshotCountWarning; SnapshotCountCritical = $SnapshotCountCritical
            SnapshotAgeWarningHours = $SnapshotAgeWarningHours; SnapshotAgeCriticalHours = $SnapshotAgeCriticalHours
        }
        $rootRejection = Get-VcfUpgradePrecheckVcf9RootCredentialRejection -Check $Check -Context $context -DisableGuestOsChecks:$DisableGuestOsChecks
        $rootRejectionReported = $false
        $rootRejected = $null -ne $rootRejection -and $rootRejection.Rejected
        $rootVerb = if ($rootRejected) { 'was rejected' } else { 'could not be validated' }
        $rootSkipTag = if ($rootRejected) { 'Root credential rejected' } else { 'Root credential not validated' }
        foreach ($selectedCheck in $Check) {
            $componentName = "$($selectedCheck.Area) ($instanceName)"

            Clear-VcfUpgradePrecheckSubProgress -Context $context
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selectedCheck
            try {
                $invocation = Resolve-VcfUpgradePrecheckInvocationArgument -CheckId $selectedCheck.Id -Setting $invocationSetting
                $checkArgs = $invocation.Argument
                $checkArgs.Context = $context
                if ($selectedCheck.Id -eq 'vcenter_license_upgrade_readiness') {
                    if ($Operations) { $checkArgs.Operations = $Operations }
                    if (-not $DisableGuestOsChecks) { $checkArgs.LicenseServerByVCenter = $LicenseServerByVCenter }
                }
                if ($EnvironmentType -eq 'VCF9.1' -and $selectedCheck.Id -eq 'vsan_health_check') {
                    $checkArgs.CurrentHealthOnly = $true
                }
                $override = $invocation.WarningOverride
                $memoryOverride = $invocation.MemoryOverride
                $checkResults = @()
                if ($DisableGuestOsChecks -and ($selectedCheck.RequiresSddcManagerRootCredential -or $selectedCheck.RequiresVcenterRootCredential)) {
                    $checkResults = @(New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Skipped -TargetComponent $Manager.Fqdn `
                        -SkipReasonTag 'GuestOS checks disabled' -Detail 'GuestOS-based checks are disabled for this environment. No appliance credential or guest command was requested.')
                } elseif ($selectedCheck.RequiresSddcManagerRootCredential -and $null -ne $rootRejection -and $rootRejectionReported) {
                    $checkResults = @(New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Skipped -TargetComponent $Manager.Fqdn `
                        -SkipReasonTag $rootSkipTag -Detail "The SDDC Manager root credential $rootVerb during pre-run validation. No guest command was attempted.")
                } elseif ($selectedCheck.RequiresSddcManagerRootCredential -and $null -ne $rootRejection) {
                    $rootRejectionReported = $true
                    $checkResults = @(New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -Blocking -TargetComponent $Manager.Fqdn `
                        -Detail "The SDDC Manager root credential $rootVerb during pre-run validation: $($rootRejection.Message)" `
                        -ValidationCriteria 'The SDDC Manager appliance root credential must authenticate before guest-operation checks run.' `
                        -Remediation 'Verify the SDDC Manager appliance root password, the management vCenter connection and that VMware Tools guest operations are available, then rerun. Guest-operation checks for this manager were skipped.')
                } elseif ($selectedCheck.RequiresSddcManagerRootCredential -and $null -eq $context.SddcManagerRootCredential) {
                    $checkResults = @(New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $Manager.Fqdn `
                        -Detail 'This GuestOS check requires a session-only RootCredential PSCredential for this manager. No root prompt or guest operation was attempted.')
                } else { $checkResults = @(& $selectedCheck.Function @checkArgs) }
                $checkResults = @($checkResults | Where-Object { $null -ne $_ })
                if ($checkResults.Count -eq 0) { throw [IO.InvalidDataException]::new('The selected check returned no findings.') }
                if ($collectInventory -and 'VCenter' -in $selectedCheck.RequiresConnections -and @($checkResults | Where-Object Status -NE 'Skipped').Count) {
                    $collectInventory = $false
                    $ScanInventoryByManager[[String]$Manager.Fqdn] = Get-VcfUpgradePrecheckScanInventoryCount -Context $context
                }
                foreach ($result in $checkResults) {
                    if ($null -eq $result) { continue }
                    if ($null -ne $override) { Add-VcfUpgradePrecheckWarningThresholdNote -Result @($result) -Override $override }
                    if ($null -ne $memoryOverride) { Add-VcfUpgradePrecheckMemoryThresholdNote -Result @($result) -Override $memoryOverride }
                    Set-VcfUpgradePrecheckResultScope -Context $context -Result @($result) -InstanceName $resultInstanceName
                    $result.Component = $componentName
                    if ([String]::IsNullOrWhiteSpace($result.TargetComponent)) { $result.TargetComponent = $Manager.Fqdn }
                    if ($result.Status -eq 'Error') { $result.Exception = "The check could not be completed for $componentName." }
                    $publishingResult = $true
                    $result
                    $publishingResult = $false
                }
            } catch {
                if ($publishingResult) { throw }
                Assert-VcfUpgradePrecheckNoMemoryPressure
                $publishingResult = $true
                New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $Manager.Fqdn `
                    -Component $componentName -EnvironmentType VCF9 -Exception "The check could not be completed for $componentName."
                $publishingResult = $false
            } finally {
                Clear-VcfUpgradePrecheckSubProgress -Context $context
            }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $selectedCheck.Id
        }
    } catch {
        if ($publishingResult) { throw }
        Assert-VcfUpgradePrecheckNoMemoryPressure
        $connectionFailure = 'Could not connect to this SDDC Manager. Check its network connection and credentials.'
        if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $_.Exception.Message) -eq 'ServiceUnavailable') {
            $connectionFailure = "The SDDC Manager service at $($Manager.Fqdn) is unavailable. Check service health, then retry."
        }
        foreach ($selectedCheck in $Check) {
            $componentName = "$($selectedCheck.Area) ($instanceName)"
            New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $Manager.Fqdn `
                -Component $componentName -EnvironmentType VCF9 -Exception $connectionFailure
        }
    } finally {
        Disconnect-VcfUpgradePrecheckAll -Context $context
    }
}
function Get-VcfUpgradePrecheckVcf9RootCredentialRejection {

    <#
        .SYNOPSIS
        Verifies the session root credential once per SDDC Manager before guest-operation checks run.
        .DESCRIPTION
        Returns a failure object (Rejected, Message) when validation fails, or $null when validation
        passes or is not needed (no selected check requires it, guest OS checks are disabled, or no
        credential was supplied). Rejected is true only when the appliance refused the credential;
        other causes (vCenter unreachable, VMware Tools not running) leave it false.
        .PARAMETER Check
        Checks selected for this manager.
        .PARAMETER Context
        Run context already connected to the SDDC Manager.
        .PARAMETER DisableGuestOsChecks
        Skips validation because guest OS checks will not run.
        .OUTPUTS
        [PSCustomObject] with Rejected and Message, or $null.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [Switch]$DisableGuestOsChecks
    )

    if ($DisableGuestOsChecks -or $null -eq $Context.SddcManagerRootCredential) { return $null }
    if (@($Check | Where-Object { $_.RequiresSddcManagerRootCredential }).Count -eq 0) { return $null }

    Write-LogMessage -Type INFO -Message "Validating SDDC Manager root credential for `"$($Context.SddcManagerFqdn)`" before checks begin..."
    $validation = Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context -RootCredential $Context.SddcManagerRootCredential
    if ($validation.Success) { return $null }
    Write-LogMessage -Type ERROR -Message "SDDC Manager root credential validation failed for `"$($Context.SddcManagerFqdn)`": $($validation.ErrorMessage)"
    return [PSCustomObject]@{ Rejected = ($validation.ErrorCategory -eq 'GuestAuthenticationFailed'); Message = [String]$validation.ErrorMessage }
}
function Set-VcfUpgradePrecheckVcf9RunIdentity {

    <#
        .SYNOPSIS
        Records the VCF Operations or SDDC Manager identity observed during a VCF 9 run.
        .DESCRIPTION
        Stores FQDN and version in run-scoped state read by Get-VcfUpgradePrecheckVcf9RunIdentity so every
        published report names the appliances it covers. Does nothing outside a VCF 9 run.
        .PARAMETER Fqdn
        Appliance FQDN.
        .PARAMETER Product
        Either 'Operations' or 'SddcManager'.
        .PARAMETER Version
        Appliance version; empty when it could not be resolved.
        .EXAMPLE
        Set-VcfUpgradePrecheckVcf9RunIdentity -Product SddcManager -Fqdn 'sddc.example.com' -Version '9.0.1.0'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateSet('Operations', 'SddcManager')] [String]$Product,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$Version = ''
    )

    if ($null -eq $Script:VcfUpgradePrecheckVcf9RunIdentity) { return }
    $Script:VcfUpgradePrecheckVcf9RunIdentity[$Product][$Fqdn] = $Version
}
function Get-VcfUpgradePrecheckVcf9RunIdentity {

    <#
        .SYNOPSIS
        Summarizes the appliances recorded for the current VCF 9 run.
        .DESCRIPTION
        Joins distinct SDDC Manager FQDNs and versions with ', ' in the order they were recorded.
        .OUTPUTS
        [PSCustomObject] with OperationsFqdn, OperationsVersion, SddcManagerFqdn and VcfVersion strings.
        .EXAMPLE
        $identity = Get-VcfUpgradePrecheckVcf9RunIdentity
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()

    $state = $Script:VcfUpgradePrecheckVcf9RunIdentity
    $operations = if ($null -ne $state) { $state.Operations } else { @{} }
    $managers = if ($null -ne $state) { $state.SddcManager } else { @{} }
    return [PSCustomObject]@{
        OperationsFqdn    = @($operations.Keys) -join ', '
        OperationsVersion = (@($operations.Values | Where-Object { $_ } | Select-Object -Unique)) -join ', '
        SddcManagerFqdn   = @($managers.Keys) -join ', '
        VcfVersion        = (@($managers.Values | Where-Object { $_ } | Select-Object -Unique)) -join ', '
    }
}
function Write-VcfUpgradePrecheckVcf9Report {

    <#
        .SYNOPSIS
        Writes the aggregate VCF 9 report after a check group completes.
        .DESCRIPTION
        Reuses JSON fragments for completed results when a run-scoped cache is supplied.
        Results must be finalized before publication; replace a result object to revise it.
        .PARAMETER CheckId
        Explicit check IDs selected for this run.
        .PARAMETER EnvironmentType
        Installed fleet release family.
        .PARAMETER EnvironmentName
        Saved environment name used in the report filename.
        .PARAMETER OutputPath
        Directory containing the run report and latest.json.
        .PARAMETER PublicationState
        Optional run-local state for durable updates and full checkpoints.
        .PARAMETER Result
        Finalized results collected so far, in publication order.
        .PARAMETER RunId
        Unique identifier shared by this run's partial publications.
        .PARAMETER ScanInventory
        vCenter inventory totals for the managers assessed so far.
        .PARAMETER ScopeExclusion
        Areas wholly out of scope for VCF 9 (Get-VcfUpgradePrecheckVcf9ScopeExclusion).
        .PARAMETER SerializedResultCache
        Optional cache shared by publications from one run, released when that run returns.
        .PARAMETER StartedAt
        Start time shared by all publications for this run.
        .PARAMETER VcfDestinationRelease
        Requested upgrade release or family recorded in the report.
        .OUTPUTS
        [String] path to the run report.
        .EXAMPLE
        Write-VcfUpgradePrecheckVcf9Report -CheckId 'sddc_check_failed_task' -Result $results -RunId 'sample' -StartedAt $startedAt -OutputPath './findings'
        .NOTES
        Omitting the cache preserves fresh serialization on every publication.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String[]]$CheckId,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $true)] [String]$OutputPath,
        [Parameter()] [AllowNull()] [Hashtable]$PublicationState,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Result,
        [Parameter(Mandatory = $true)] [String]$RunId,
        [Parameter()] [AllowNull()] [PSObject]$ScanInventory,
        [Parameter()] [AllowNull()] [AllowEmptyCollection()] [Object[]]$ScopeExclusion = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [System.Collections.Generic.List[Object]]$SerializedResultCache,
        [Parameter(Mandatory = $true)] [DateTime]$StartedAt,
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $identity = Get-VcfUpgradePrecheckVcf9RunIdentity
    $report = ConvertTo-VcfUpgradePrecheckReportJson -RunId $RunId -EnvironmentName $EnvironmentName -CheckId $CheckId -Results $Result -StartedAt $StartedAt `
        -CompletedAt (Get-Date) -EnvironmentType $EnvironmentType -VcfDestinationRelease $VcfDestinationRelease -ScanInventory $ScanInventory -ScopeExclusion @($ScopeExclusion) `
        -SddcManagerFqdn $identity.SddcManagerFqdn -VcfVersion $identity.VcfVersion `
        -OperationsFqdn $identity.OperationsFqdn -OperationsVersion $identity.OperationsVersion
    return Write-VcfUpgradePrecheckReport -Report $report -OutputPath $OutputPath -EnvironmentName $EnvironmentName -SerializedResultCache $SerializedResultCache -PublicationState $PublicationState
}
function Assert-VcfUpgradePrecheckVcf9SddcManager {

    <#
        .SYNOPSIS
        Validates one or more supplied SDDC Manager connections before a VCF 9 run.
        .DESCRIPTION
        Requires one or more distinct FQDNs with session-only SecureString passwords.
        .PARAMETER SddcManager
        Saved manager identities with session-only SecureString passwords.
        .EXAMPLE
        Assert-VcfUpgradePrecheckVcf9SddcManager -SddcManager $managers
        .NOTES
        One manager is a complete and valid VCF 9 configuration.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNull()] [Object[]]$SddcManager
    )

    $seenFqdns = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($manager in $SddcManager) {
        if ([String]::IsNullOrWhiteSpace([String]$manager.Fqdn) -or [String]::IsNullOrWhiteSpace([String]$manager.Username) -or
            $manager.Password -isnot [SecureString] -or -not $seenFqdns.Add(([String]$manager.Fqdn).TrimEnd('.'))) {
            throw [System.ArgumentException]::new('Each VCF 9 SDDC Manager requires a distinct FQDN, username, and SecureString password.')
        }
    }
}
function Invoke-VcfUpgradePrecheckVcf9SddcCheck {

    <#
        .SYNOPSIS
        Runs VCF 9-compatible SDDC Manager checks across all supplied instances.
        .DESCRIPTION
        Uses one context per SDDC Manager, continues after a connection or check error,
        and writes one environment report after each instance. Each password must be a
        session-only SecureString. Fleet-wide checks are outside this SDDC-only runner.
        .PARAMETER Operations
        Optional Operations identity for certificate renewal metadata and NSX password inventory.
        .PARAMETER PasswordWarningThresholdDays
        Password expiration warning window; 0 preserves the check default.
        .PARAMETER CertificateWarningThresholdDays
        Certificate expiration warning window of 31 to 365 days; 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.
        .PARAMETER DisableGuestOsChecks
        Skips appliance GuestOS checks without fetching their credentials or running commands.
        .OUTPUTS
        [Object[]] check results from all SDDC Manager instances.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$CheckId,
        [Parameter(Mandatory = $false)] [Switch]$DisableGuestOsChecks,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$SddcManager
    )

    $null = Resolve-VcfUpgradePrecheckVcf9SddcCheckList -CheckId $CheckId
    return Invoke-VcfUpgradePrecheckVcf9Check -CheckId $CheckId -SddcManager $SddcManager -Operations $Operations -DisableGuestOsChecks:$DisableGuestOsChecks -RunId $RunId `
        -OutputPath $OutputPath -EnvironmentName $EnvironmentName -AllowInsecureTls:$AllowInsecureTls `
        -CertificateWarningThresholdDays $CertificateWarningThresholdDays -PasswordWarningThresholdDays $PasswordWarningThresholdDays
}

#endregion VCF 9 SDDC scan
