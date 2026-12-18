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
function Initialize-VcfUpgradePrecheckVsanHclWorkerLogging {

    <#
        .SYNOPSIS
        Restores VcfUpgradePrecheck file logging in a freshly imported vSAN HCL worker runspace.

        .DESCRIPTION
        A parallel worker imports its own VcfUpgradePrecheck module instance, whose script-scope logging
        state starts empty. Copies the caller's file path, level, and check identifier into it.

        .PARAMETER CheckId
        Check identifier attached to worker log records.

        .PARAMETER LogFilePath
        Active log file path in the caller's runspace.

        .PARAMETER LogLevel
        Active log level in the caller's runspace.

        .EXAMPLE
        Initialize-VcfUpgradePrecheckVsanHclWorkerLogging -LogFilePath '/tmp/vcf.log' -LogLevel 'DEBUG' -CheckId 'vsan_hcl_compliance'
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$CheckId = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$LogFilePath = '',
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$LogLevel = ''
    )

    $Script:VcfUpgradePrecheckLogFilePath = $LogFilePath
    $Script:VcfUpgradePrecheckLogLevel = $LogLevel
    $Script:VcfUpgradePrecheckCurrentCheckId = $CheckId
}
function Initialize-VcfUpgradePrecheckVsanHclHardwareInventory {
    <#
        .SYNOPSIS
        Collects selected vSAN hardware before loading assessment references and workers.
        .DESCRIPTION
        Retains per-vCenter selection, start time and independent collection failures.
        Unconfirmed collector cleanup prevents further connections and collection.
        .PARAMETER Context
        Owning run context and durable hardware inventory.
        .PARAMETER MaxConcurrentHosts
        Existing upper bound on collector concurrency.
        .PARAMETER VCenterFqdn
        Selected owning vCenters in assessment order.
        .EXAMPLE
        $inventory = Initialize-VcfUpgradePrecheckVsanHclHardwareInventory -Context $context -VCenterFqdn $servers
        .OUTPUTS
        [Hashtable] Selected hosts, skipped clusters, timestamps and collection errors.
        .NOTES
        Reference data and assessment workers are initialized only after this phase completes.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [ValidateRange(1,50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [String[]]$VCenterFqdn
    )

    $inventory = @{}
    foreach ($server in $VCenterFqdn) {
        $state = [PSCustomObject]@{Hosts=@();SkippedClusterNames=@();StartedAt=Get-Date;Error=$null}
        $inventory[$server] = $state
        try {
            Assert-VcfUpgradePrecheckNoMemoryPressure
            if ($Context.HardwareCollectorCleanupFailure) { throw [InvalidOperationException]::new([String]$Context.HardwareCollectorCleanupFailure) }
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $server
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -IncludeWitness -Server $server)
            if ($hosts.Count -eq 0) { continue }
            $selection = Select-VcfUpgradePrecheckVsanHclHostsInVsanCluster -Server $server -VMHost $hosts
            $state.Hosts = @($selection.Hosts)
            $state.SkippedClusterNames = @($selection.SkippedClusterNames)
            Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $server -VMHost $state.Hosts -MaxConcurrentHosts $MaxConcurrentHosts
            Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $server -VMHost $state.Hosts -MaxConcurrentHosts $MaxConcurrentHosts -Section VsanUsage
        } catch { $state.Error = $_.Exception }
    }
    return $inventory
}
function Test-VcfVsanHclCompliance {

    <#
        .SYNOPSIS
        Flags any ESX host storage controller or NIC that is not on Broadcom's published vSAN
        Hardware Compatibility List (HCL) for the target VCF upgrade release.

        .DESCRIPTION
        For every ESX host across all vCenters managed by SDDC Manager, matches each storage
        controller's and NIC's PCI VendorId/DeviceId/SubVendorId/SubDeviceId against the shipped
        vSAN HCL snapshot (see Resolve-VcfUpgradePrecheckVsanHclCompatibility), and each SSD/HDD drive
        against the shipped drive HCL snapshot by PCI identity when available or reported model
        string otherwise (see Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility and
        Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity - only NVMe drives carry a PCI identity of their
        own, since an NVMe drive is its own PCIe endpoint; SAS/SATA drives sit behind a shared HBA
        and are matched on model string alone), for the target ESX release being
        upgraded to (VcfDestinationRelease), not the host's currently-installed release - this is
        a pre-upgrade readiness check, and the shipped HCL snapshots only carry data for ESXi
        9.0/9.1, so resolving against an older installed release would report every component as
        unconfirmed. NICs additionally match on driver name/version/firmware, since that data is
        available for NICs but not for storage adapters (see Get-VcfUpgradePrecheckVMHostStorageAdapter).

        Reports 'Fail' for a vCenter domain if any host has a component currently in use by vSAN
        (CurrentlyUsedByvSAN) whose PCI identity is not found anywhere in the shipped HCL data
        ('NotListed'), whose driver/firmware combination does not appear on the HCL for an
        otherwise-matched component ('FirmwareNotCertified'), is certified only for another vSAN
        architecture ('VsanModeNotCertified'), or is certified on the HCL only
        for an ESX release older than the target upgrade release ('IncompatibleWithTargetRelease' - see
        Resolve-VcfUpgradePrecheckVsanHclOlderFamily). A component not currently backing vSAN can't cause a
        vSAN upgrade problem, so its status never affects the check's outcome - it's still reported
        (see Get-VcfUpgradePrecheckVsanHclHostDetail's Components/CurrentlyUsedByvSAN), just not counted
        towards NotListedComponents/FirmwareNotCertifiedComponents/VsanModeNotCertifiedComponents/
        IncompatibleWithTargetReleaseComponents.
        A network adapter absent from the shipped feed is reported as 'NotVerifiableOffline'
        rather than 'NotListed': the feed does not cover all NICs, so the absence is not evidence
        of non-certification. It raises the check to 'Warning' (never 'Fail') when in use by vSAN.
        Components that could not be evaluated at all (no shipped HCL data for the target or any
        older ESX release, a missing PCI identity, or unreadable driver/firmware version) are treated
        as 'Unknown' and do not affect
        the check's status, mirroring how Test-VcfEsxCpuCompatibility treats an unevaluable CPU.
        Reports 'Warning' if the only findings are in-use NICs that could not be verified offline.
        Reports 'Pass' if every in-use component is confirmed compatible or could not be
        evaluated, or 'Fail' if no hosts are found, or 'Error' if a vCenter connection fails or an execution
        error occurs. Device usage lookup failures retain an Error entry for the affected host
        while other hosts continue to be assessed.
        Hosts with both VMware PVSCSI and vmxnet3 adapters are skipped because a nested lab
        environment was detected. Other hosts in the domain remain subject to HCL assessment.

        Each component also lists the firmware certified on both the host's installed ESX release
        and the target release (CommonFirmwareVersions), so a recommended firmware update stays
        certified before and after the upgrade. When a host's firmware must change but no firmware
        is certified on both releases, the detail says so; this does not change the status.

        Reuses the per-run device cache shared with Test-VcfEsxIoDeviceCompatibility
        (Get-VcfUpgradePrecheckCachedHostHardwareDetail) so both checks never pay for the expensive
        per-host esxcli collection independently.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must be connected to SDDC Manager.

        .PARAMETER VcfDestinationRelease
        Same top-level destination-release selection Test-VcfSddcManifestTargetRelease accepts - a full
        concrete release, a release family (major.minor.patch), or 'latest'. A family or 'latest'
        is resolved to ESX's own newest matching release via
        Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily, and only that release's major.minor family
        (e.g. '9.1') is used to select the shipped HCL data. Defaults to
        $Script:VcfUpgradePrecheckDefaultDestinationRelease ('latest').

        .PARAMETER DisplayName
        Optional display name for the check. If omitted, defaults to the display name specified in
        the precheck catalog entry for 'vsan_hcl_compliance'.

        .PARAMETER MaxConcurrentHosts
        Maximum concurrent host workers (1-50), default 10. Workers initialize modules under a
        shared lock and reuse their own vCenter session across queued hosts. Initialization stays
        serialized because concurrent first-time PowerCLI imports can corrupt the module cache.
        Sessions close when each worker finishes. A value of 1 uses the caller's runspace so Pester
        mocks apply. Progress counts completed hosts and labels the most recently completed host.

        .OUTPUTS
        [PSObject[]] Array of per-domain check result objects created by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10
    )

    $startedAt = Get-Date
    $checkId = 'vsan_hcl_compliance'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria

    $targetEsxVersion = $VcfDestinationRelease
    $isDestinationReleaseFamily = ($VcfDestinationRelease -eq 'latest') -or ($VcfDestinationRelease -match '^\d+\.\d+\.\d+$')
    if ($isDestinationReleaseFamily) {
        $resolvedRelease = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component 'ESX' -Family $VcfDestinationRelease
        if ($resolvedRelease) { $targetEsxVersion = $resolvedRelease }
    }

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area vSAN -Status Error `
            -Remediation 'Review the target discovery error and verify the selected vCenter targets in the scan setup. Rerun the check.' `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $inventory = Initialize-VcfUpgradePrecheckVsanHclHardwareInventory -Context $Context -VCenterFqdn $vcenterFqdns -MaxConcurrentHosts $MaxConcurrentHosts
    $referenceData = $null
    $assessmentConcurrency = $MaxConcurrentHosts
    $skipAssessmentConnection = $false
    if ($env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -and $env:VCF_UPGRADE_PRECHECK_DOMAIN_EXECUTION -ceq $env:VCF_UPGRADE_PRECHECK_SUPERVISED_RUN) {
        $assessmentConcurrency = 1
        $skipAssessmentConnection = $true
    }
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            $state = $inventory[$vcenterFqdn]
            $iterationStartedAt = $state.StartedAt
            if ($null -ne $state.Error) { throw $state.Error }
            $hosts = @($state.Hosts)
            $skippedClusters = @($state.SkippedClusterNames)

            if ($hosts.Count -gt 0 -and $null -eq $referenceData) {
                $referenceData = Get-VcfUpgradePrecheckVsanHclReferenceData -Refresh
            }
            if ($hosts.Count -eq 0 -and $skippedClusters.Count -gt 0) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Skipped'; Detail = 'No vSAN-enabled cluster found on this vCenter.'; SkipReasonTag = 'no vSAN cluster'; HostDetails = @(); HostDetailsLabel = 'Hosts'; SkippedClusters = $skippedClusters }
            } elseif ($hosts.Count -eq 0) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = 'No ESX hosts found.'; Remediation = "Verify that $vcenterFqdn manages the ESX hosts in scope and that the scan account can list them. Rerun the check."; HostDetails = @(); HostDetailsLabel = 'Hosts' }
            } elseif (-not (Test-VcfUpgradePrecheckVsanHclTargetCoverage -EsxVersion $targetEsxVersion -Feed $referenceData.Feed)) {
                [PSCustomObject]@{
                    VCenterFqdn = $vcenterFqdn; Status = 'Warning'
                    Detail = "The packaged vSAN HCL data does not cover ESX $targetEsxVersion. Hardware compatibility for this target is unverified."
                    Remediation = 'Check the target release in the Broadcom Compatibility Guide or refresh the local vSAN HCL data.'
                    HostDetails = @(); HostDetailsLabel = 'Hosts'; SkippedClusters = $skippedClusters
                }
            } else {
                $hostDetails = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $vcenterFqdn -WorkItem $hosts `
                    -CommandName 'Get-VcfUpgradePrecheckVsanHclHostDetail' -CommandParameters @{ Context = $Context; EsxVersion = $targetEsxVersion; ReferenceData = $referenceData } `
                    -WorkItemParameterName VMHost -MaxConcurrentHosts $assessmentConcurrency -SkipVCenterConnection:$skipAssessmentConnection)

                $sortedHostDetails = @($hostDetails | Sort-Object -Property `
                    @{ Expression = { if ($_.NotListedComponents.Count -gt 0 -or $_.FirmwareNotCertifiedComponents.Count -gt 0 -or $_.VsanModeNotCertifiedComponents.Count -gt 0 -or $_.IncompatibleWithTargetReleaseComponents.Count -gt 0) { 0 } elseif ($_.NotVerifiableOfflineComponents.Count -gt 0) { 1 } else { 2 } } }, HostName)

                $hostFindings = @(
                    @{ Property = 'NotListedComponents'; Fails = $true; Predicate = 'devices not listed in the vSAN HCL'; Advice = '' },
                    @{ Property = 'FirmwareNotCertifiedComponents'; Fails = $true; Predicate = 'network adapter driver and firmware combinations not listed in the vSAN HCL'; Advice = '' },
                    @{ Property = 'VsanModeNotCertifiedComponents'; Fails = $true; Predicate = "hardware that is not certified for the cluster's vSAN architecture"; Advice = 'Replace it with hardware certified for that architecture.' },
                    @{ Property = 'IncompatibleWithTargetReleaseComponents'; Fails = $true; Predicate = "devices certified only before ESX $targetEsxVersion"; Advice = 'Ask the vendor whether the devices support the target release.' },
                    @{ Property = 'NoCommonFirmwareComponents'; Fails = $false; Predicate = "a firmware update to make, but no firmware is certified on both the installed ESX release and $targetEsxVersion"; Advice = 'Confirm firmware sequencing with the vendor.' },
                    @{ Property = 'NotVerifiableOfflineComponents'; Warns = $true; Predicate = 'network adapters missing from the packaged HCL data'; Advice = 'Check them on the online Broadcom Compatibility Guide.' },
                    @{ Property = 'AmbiguousNvmeComponents'; Warns = $true; Predicate = 'NVMe drives with conflicting PCI identities'; Advice = 'Verify the host storage adapter inventory and rerun the check.' },
                    @{ Property = 'AmbiguousDriverComponents'; Warns = $true; Predicate = 'adapters whose installed driver matches multiple HCL packages'; Advice = 'Verify the full driver package and firmware against the Broadcom Compatibility Guide.' }
                )

                $detail = "Checked $($hostDetails.Count) host$(if ($hostDetails.Count -ne 1) { 's' }) against ESX $targetEsxVersion."
                $status = 'Pass'
                $skippedHosts = @($hostDetails | Where-Object Status -EQ 'Skipped')
                $nestedHosts = @($skippedHosts | Where-Object SkipReasonTag -EQ 'nested lab environment')
                $unavailableHostCount = $skippedHosts.Count - $nestedHosts.Count
                if ($skippedHosts.Count -eq $hostDetails.Count) { $status = 'Skipped' }
                if ($unavailableHostCount -gt 0) { $detail += " Skipped $unavailableHostCount unavailable host(s); see ESX Host Connectivity." }
                if ($nestedHosts.Count -gt 0) { $detail += " Skipped $($nestedHosts.Count) host(s): nested lab environment detected (VMware PVSCSI and vmxnet3 adapters)." }
                foreach ($finding in $hostFindings) {
                    $affectedHosts = @($sortedHostDetails | Where-Object { $_.($finding.Property).Count -gt 0 } | ForEach-Object { $_.HostName })
                    if ($affectedHosts.Count -eq 0) { continue }
                    if ($finding.Fails) { $status = 'Fail' } elseif ($status -eq 'Pass' -and $finding.Warns) { $status = 'Warning' }
                    $detail += Format-VcfUpgradePrecheckVsanHclHostSentence -HostName $affectedHosts -TotalCount $hostDetails.Count -Predicate $finding.Predicate -Advice $finding.Advice
                }
                if ($status -in 'Fail', 'Warning') { $detail += ' Affected devices are listed by host below.' }
                $unverifiedHosts = @($hostDetails | Where-Object Status -EQ 'Warning')
                if ($unverifiedHosts.Count -gt 0) {
                    if ($status -eq 'Pass') { $status = 'Warning' }
                    $detail += " Could not verify vSAN device usage for $($unverifiedHosts.Count) host(s). Review the affected host details, restore access to the reported data, then rerun the check."
                }
                $collectionErrors = @($hostDetails | Where-Object Status -EQ 'Error')
                if ($collectionErrors.Count -gt 0) {
                    if ($status -ne 'Fail') { $status='Error' }
                    $detail += " Host collection failed for $($collectionErrors.Count) host(s); those hosts were not assessed."
                }

                if ($skippedClusters.Count -gt 0) {
                    $detail += " Skipped - no vSAN: $($skippedClusters -join ', ')."
                }

                $skipReasonTag = if ($status -eq 'Skipped' -and $nestedHosts.Count -gt 0 -and $nestedHosts.Count -eq $hostDetails.Count) { 'lab system' } else { '' }
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $status; Detail = $detail; HostDetails = $sortedHostDetails; HostDetailsLabel = 'Hosts'; SkippedClusters = $skippedClusters; SkipReasonTag = $skipReasonTag }
            }
        } catch {
            Write-LogMessage -Type DEBUG -Message "vSAN HCL failure on '$vcenterFqdn': $($_.Exception.Message) (errorId=$($_.FullyQualifiedErrorId)). Stack trace: $($_.ScriptStackTrace)"
            $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $vcenterFqdn -Evidence 'vSAN hardware inventory'
            if ($Context.HardwareCollectorCleanupFailure -eq $_.Exception.Message) {
                $failure.Status = 'Error'
                $failure.Detail = $_.Exception.Message
                $failure.Remediation = 'Review the hardware collector shutdown in the engine log before retrying the scan.'
            }
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $failure.Status; Detail = $failure.Detail; Remediation = $failure.Remediation; HostDetails = @(); HostDetailsLabel = 'Hosts' }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -DisplayName $displayName -StartedAt $startedAt
}
function Select-VcfUpgradePrecheckVsanHclHostsInVsanCluster {

    <#
        .SYNOPSIS
        Splits a vCenter's hosts into those in vSAN-enabled clusters and the names of clusters
        without vSAN, which the vSAN HCL check skips.

        .DESCRIPTION
        A cluster without vSAN enabled has no vSAN datastore, so its hosts' hardware can't affect a
        vSAN upgrade. Hosts whose cluster has no vSAN configuration entry at all (for example a
        standalone host) are kept, since nothing shows they are outside vSAN.

        .PARAMETER Server
        The connected vCenter FQDN.

        .PARAMETER VMHost
        VMHost inventory objects retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .OUTPUTS
        [PSCustomObject] with Hosts (hosts to evaluate) and SkippedClusterNames (sorted names of
        clusters without vSAN that contain at least one of the supplied hosts).
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Server,
        [Parameter(Mandatory = $true)] [PSObject[]]$VMHost
    )

    $nonVsanClusterNames = @(Get-VcfUpgradePrecheckVsanClusterConfig -Server $Server | Where-Object { -not $_.VsanEnabled } | ForEach-Object { $_.Cluster.Name })
    $skippedHosts = @($VMHost | Where-Object { $nonVsanClusterNames -contains $_.Parent.Name })

    return [PSCustomObject]@{
        Hosts               = @($VMHost | Where-Object { $nonVsanClusterNames -notcontains $_.Parent.Name })
        SkippedClusterNames = @($skippedHosts | ForEach-Object { $_.Parent.Name } | Sort-Object -Unique)
    }
}
function Get-VcfUpgradePrecheckVsanHclHostDetail {

    <#
        .SYNOPSIS
        Resolves vSAN HCL compliance for a single ESX host's storage controllers and NICs.

        .DESCRIPTION
        Reads the host's network/storage adapter PCI identities and drives from the per-run
        device cache (Get-VcfUpgradePrecheckCachedHostHardwareDetail) and matches each one against the
        shipped vSAN HCL snapshots via Resolve-VcfUpgradePrecheckVsanHclCompatibility /
        Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility, using the target upgrade ESX version
        (EsxVersion) for the verdict. The host's installed version only selects the second release
        used to list firmware certified on both releases (CommonFirmwareVersions). NICs are matched including driver
        name/version/firmware; storage adapters are matched on PCI identity only, since no
        firmware version is available for them (see Get-VcfUpgradePrecheckVMHostStorageAdapter). An NVMe
        drive is its own PCIe endpoint and so is also enumerated as a single-LUN storage adapter -
        those synthetic entries are excluded from storageComponents (matched via Drive.HbaName)
        so the drive isn't evaluated twice under two different PCI-derived identities. Drives are
        matched on PCI identity when the drive is NVMe (see Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity)
        or reported model string otherwise, plus firmware revision. NIC and drive verdicts also
        verify the architecture configured on the host's cluster (see Get-VcfUpgradePrecheckVsanHclHostVsanMode), and match by release only when it cannot be determined. Each component row also
        carries CurrentlyUsedByvSAN: for drives, resolved against the host's vSAN disk group
        inventory (see Get-VcfUpgradePrecheckVsanHclHostMemberDiskCanonicalName); for network adapters and
        storage controllers, resolved against the host's live vSAN traffic/controller usage (see
        Get-VcfUpgradePrecheckVsanHclHostInUseDeviceName). Each network adapter, storage adapter or drive
        found NotListed (or NotVerifiableOffline, for network adapters) is logged at DEBUG with
        its identifying strings and PCI IDs. Storage adapters and drives that are NotListed, not
        used by vSAN and model-named as BOSS boot or AHCI onboard hardware are left out of the
        result (see Test-VcfUpgradePrecheckVsanHclBootOrOnboardDevice).
        Skips hosts with both VMware PVSCSI and vmxnet3 adapters as nested lab environments
        before looking up vSAN usage or HCL verdicts. Hardware collection errors remain errors.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object, used to read the shared per-host device cache.

        .PARAMETER EsxVersion
        The target ESX release being upgraded to (e.g. '9.1.0.0300'), resolved by the caller from
        VcfDestinationRelease. Only the major.minor family is used to select shipped HCL data.

        .PARAMETER ReferenceData
        Caller-owned HCL snapshot and indexes shared by bounded host workers.

        .OUTPUTS
        [PSCustomObject] with HostName, ClusterName, Components (per-component verdicts, grouped
        by Category/DeviceType/Vendor/Model/installed driver and firmware/Status via
        Group-VcfUpgradePrecheckVsanHclComponentsByModel for display - includes hardware not currently used
        by vSAN; Category is Network, Controller or Drive), NotListedComponents,
        NotVerifiableOfflineComponents, FirmwareNotCertifiedComponents,
        VsanModeNotCertifiedComponents, and
        IncompatibleWithTargetReleaseComponents (all ungrouped, filtered by Status from the
        per-device verdicts and restricted to CurrentlyUsedByvSAN components only - these drive the
        check's Fail or Warning status, so hardware not backing vSAN today never affects it), and
        NoCommonFirmwareComponents (FirmwareNotCertified components whose entry certifies no firmware
        on both the installed and target release; informational, does not change the status).
        Each component also carries CurrentRelease, TargetRelease, CommonFirmwareState and CommonFirmwareVersions,
        the firmware certified on both the host's installed ESX release (VMHost.Version) and the target.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VMHost,
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxVersion,
        [Parameter()] [PSObject]$ReferenceData
    )

    $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost
    $unavailableReason = Get-VcfUpgradePrecheckHostUnavailableReason -Context $Context -VMHost $VMHost
    if ($unavailableReason) {
        return [PSCustomObject]@{
            HostName = $VMHost.Name; HostId = $identity.HostId; ClusterName = $VMHost.Parent.Name; ClusterId = $identity.ClusterId; Status = 'Skipped'; Detail = $unavailableReason
            Components = @(); NotListedComponents = @(); NotVerifiableOfflineComponents = @(); FirmwareNotCertifiedComponents = @()
            VsanModeNotCertifiedComponents = @(); IncompatibleWithTargetReleaseComponents = @(); NoCommonFirmwareComponents = @()
        }
    }
    if ($null -ne $ReferenceData) { Set-VcfUpgradePrecheckVsanHclReferenceData -ReferenceData $ReferenceData }
    $cachedDeviceDetail = Get-VcfUpgradePrecheckCachedHostHardwareDetail -Context $Context -VMHost $VMHost
    $collectionError = [String]$cachedDeviceDetail.CollectionError
    $collectionStatus = 'Error'
    $nestedLabReason = Get-VcfUpgradePrecheckNestedLabHostReason -HardwareDetail $cachedDeviceDetail
    if ($nestedLabReason) {
        return [PSCustomObject]@{
            HostName = $VMHost.Name; HostId = $identity.HostId; ClusterName = $VMHost.Parent.Name; ClusterId = $identity.ClusterId; Status = 'Skipped'
            Detail = $nestedLabReason; SkipReasonTag = 'nested lab environment'
            Components = @(); NotListedComponents = @(); NotVerifiableOfflineComponents = @(); FirmwareNotCertifiedComponents = @()
            VsanModeNotCertifiedComponents = @(); IncompatibleWithTargetReleaseComponents = @(); NoCommonFirmwareComponents = @()
        }
    }
    if (-not $collectionError) {
        try {
            $usage = Get-VcfUpgradePrecheckHostVsanUsageInventory -Context $Context -VMHost $VMHost
            $vsanMemberDiskNames = @($usage.MemberDisks | ForEach-Object { $_.Name })
            $inUseDeviceNames = [PSCustomObject]@{ ControllerNames=@($usage.Controllers.Name); NetworkAdapterNames=@($usage.NetworkAdapters.Name) }
            $vsanMode = [String]$usage.Metadata.Mode
        } catch [System.OutOfMemoryException] {
            throw
        } catch {
            $failureException = $_.Exception
            while ($null -ne $failureException) {
                if ($failureException -is [System.OutOfMemoryException]) { throw }
                $failureException = $failureException.InnerException
            }
            $collectionError = Protect-VcfUpgradePrecheckLogMessage -Message "vSAN usage collection failed for '$($VMHost.Name)': $($_.Exception.Message)"
            if (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_) { $collectionStatus = 'Warning' }
            $usageFailure = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -FileOnly -Message "vSAN usage collection on host '$($VMHost.Name)' (cluster ID '$($identity.ClusterId)'). Error ID: $($_.FullyQualifiedErrorId). Exception types: $($usageFailure.ExceptionTypes). $($usageFailure.FullDetail)"
            Write-LogMessage -Type $collectionStatus -Message $collectionError
        }
    }
    if ($collectionError) {
        return [PSCustomObject]@{
            HostName = $VMHost.Name; HostId = $identity.HostId; ClusterName = $VMHost.Parent.Name; ClusterId = $identity.ClusterId; Status=$collectionStatus; Detail=$collectionError
            Components=@(); NotListedComponents=@(); NotVerifiableOfflineComponents=@(); FirmwareNotCertifiedComponents=@()
            VsanModeNotCertifiedComponents=@(); IncompatibleWithTargetReleaseComponents=@(); NoCommonFirmwareComponents=@()
        }
    }
    $vsanModeArgs = @{}
    if ($vsanMode) { $vsanModeArgs.VsanMode = $vsanMode }
    $currentEsxVersion = [String]$VMHost.Version

    $networkComponents = @($cachedDeviceDetail.NetworkAdapters | ForEach-Object {
        $verdict = Resolve-VcfUpgradePrecheckVsanHclCompatibility -VendorId $_.VendorId -DeviceId $_.DeviceId `
            -SubVendorId $_.SubVendorId -SubDeviceId $_.SubDeviceId -EsxVersion $EsxVersion `
            -DriverName $_.Driver -DriverVersion $_.DriverVersion -FirmwareVersion $_.FirmwareVersion -DeviceKind Network -CurrentEsxVersion $currentEsxVersion @vsanModeArgs
        if ($verdict.Status -in 'NotListed', 'NotVerifiableOffline') {
            Write-LogMessage -Type DEBUG -Message "vSAN HCL network adapter $($verdict.Status): host='$($VMHost.Name)' name='$($_.Name)' vendor='$($_.Vendor)' model='$($_.Model)' driver='$($_.Driver)' driverVersion='$($_.DriverVersion)' firmwareVersion='$($_.FirmwareVersion)' vendorId='$($_.VendorId)' deviceId='$($_.DeviceId)' subVendorId='$($_.SubVendorId)' subDeviceId='$($_.SubDeviceId)'."
        }
        [PSCustomObject]@{ Name = $_.Name; Category = 'Network'; DeviceType = 'Network'; InstalledDriverVersion = $_.DriverVersion; InstalledDriverType = $_.DriverType; InstalledFirmware = $_.FirmwareVersion; Vendor = $_.Vendor; Model = $_.Model; Status = $verdict.Status; SupportedVsanTypes = $verdict.SupportedVsanTypes; SupportedCombinations = $verdict.SupportedCombinations; LatestCompatibleRelease = $verdict.LatestCompatibleRelease; CurrentRelease = $verdict.CurrentRelease; TargetRelease = $verdict.TargetRelease; CommonFirmwareState = $verdict.CommonFirmwareState; CommonFirmwareVersions = @($verdict.CommonFirmwareVersions | Where-Object { $_ }); RecommendedCombination = [String]$verdict.RecommendedCombination; RecommendedCertifiedOnBoth = [Bool]$verdict.RecommendedCertifiedOnBoth; CurrentlyUsedByvSAN = ($inUseDeviceNames.NetworkAdapterNames -contains $_.Name); VsanMode = $vsanMode; DriverPackageAmbiguous = $verdict.DriverPackageAmbiguous }
    })

    $nvmeDriveHbaNames = @($cachedDeviceDetail.Drives | Where-Object { "$($_.Type)" -like 'NVMe *' } | ForEach-Object { $_.HbaName })
    $storageComponents = @($cachedDeviceDetail.StorageAdapters | Where-Object { $nvmeDriveHbaNames -notcontains $_.Name } | ForEach-Object {
        $verdict = Resolve-VcfUpgradePrecheckVsanHclStorageAdapterVerdict -Adapter $_ -EsxVersion $EsxVersion -CurrentEsxVersion $currentEsxVersion
        $inUse = $inUseDeviceNames.ControllerNames -contains $_.Name
        if ($verdict.Status -eq 'NotListed' -and -not $inUse -and (Test-VcfUpgradePrecheckVsanHclBootOrOnboardDevice -Model $_.Model)) { return }
        if ($verdict.Status -eq 'NotListed') {
            Write-LogMessage -Type DEBUG -Message "vSAN HCL storage adapter not found: host='$($VMHost.Name)' name='$($_.Name)' type='$($_.Type)' vendor='$($_.Vendor)' model='$($_.Model)' vendorId='$($_.VendorId)' deviceId='$($_.DeviceId)' subVendorId='$($_.SubVendorId)' subDeviceId='$($_.SubDeviceId)'."
        }
        [PSCustomObject]@{ Name = $_.Name; Category = 'Controller'; DeviceType = $_.Type; InstalledDriverVersion = $_.DriverVersion; InstalledDriverType = $_.DriverType; InstalledFirmware = ''; Vendor = $_.Vendor; Model = $_.Model; Status = $verdict.Status; SupportedVsanTypes = $verdict.SupportedVsanTypes; SupportedCombinations = $verdict.SupportedCombinations; LatestCompatibleRelease = $verdict.LatestCompatibleRelease; CurrentRelease = $verdict.CurrentRelease; TargetRelease = $verdict.TargetRelease; CommonFirmwareState = $verdict.CommonFirmwareState; CommonFirmwareVersions = @($verdict.CommonFirmwareVersions | Where-Object { $_ }); RecommendedCombination = [String]$verdict.RecommendedCombination; RecommendedCertifiedOnBoth = [Bool]$verdict.RecommendedCertifiedOnBoth; CurrentlyUsedByvSAN = $inUse; VsanMode = $vsanMode; DriverPackageAmbiguous = $verdict.DriverPackageAmbiguous }
    })

    $driveComponents = @($cachedDeviceDetail.Drives | ForEach-Object {
        $pciIdentity = Get-VcfUpgradePrecheckVsanHclDriveHbaPciIdentity -Drive $_ -StorageAdapters $cachedDeviceDetail.StorageAdapters
        $verdict = if ($pciIdentity.Ambiguous) {
            New-VcfUpgradePrecheckVsanHclVerdict -Status Unknown
        } else {
            Resolve-VcfUpgradePrecheckVsanHclDriveCompatibility -Model $_.Model -Vendor $_.Vendor -EsxVersion $EsxVersion -FirmwareRevision $_.Revision `
                -VendorId $pciIdentity.VendorId -DeviceId $pciIdentity.DeviceId -SubVendorId $pciIdentity.SubVendorId -SubDeviceId $pciIdentity.SubDeviceId `
                -CapacityGB (ConvertTo-VcfUpgradePrecheckVsanHclDriveCapacityGB -SizeMiB $_.CapacityMiB) -CurrentEsxVersion $currentEsxVersion @vsanModeArgs
        }
        $inUse = $vsanMemberDiskNames -contains $_.Name
        if ($verdict.Status -eq 'NotListed' -and -not $inUse -and (Test-VcfUpgradePrecheckVsanHclBootOrOnboardDevice -Model $_.Model)) { return }
        if ($verdict.Status -eq 'NotListed') {
            Write-LogMessage -Type DEBUG -Message "vSAN HCL drive not found: host='$($VMHost.Name)' name='$($_.Name)' type='$($_.Type)' vendor='$($_.Vendor)' model='$($_.Model)' revision='$($_.Revision)' pciVendorId='$($pciIdentity.VendorId)' pciDeviceId='$($pciIdentity.DeviceId)' pciSubVendorId='$($pciIdentity.SubVendorId)' pciSubDeviceId='$($pciIdentity.SubDeviceId)'."
        }
        [PSCustomObject]@{ Name = $_.Name; Category = 'Drive'; DeviceType = $_.Type; InstalledFirmware = $_.Revision; Vendor = $_.Vendor; Model = $_.Model; Status = $verdict.Status; SupportedVsanTypes = $verdict.SupportedVsanTypes; SupportedCombinations = $verdict.SupportedCombinations; LatestCompatibleRelease = $verdict.LatestCompatibleRelease; CurrentRelease = $verdict.CurrentRelease; TargetRelease = $verdict.TargetRelease; CommonFirmwareState = $verdict.CommonFirmwareState; CommonFirmwareVersions = @($verdict.CommonFirmwareVersions | Where-Object { $_ }); RecommendedCombination = [String]$verdict.RecommendedCombination; RecommendedCertifiedOnBoth = [Bool]$verdict.RecommendedCertifiedOnBoth; CurrentlyUsedByvSAN = $inUse; VsanMode = $vsanMode; AmbiguousPciIdentity = $pciIdentity.Ambiguous }
    })

    $components = @($networkComponents) + @($storageComponents) + @($driveComponents)

    $cluster = $null
    try {
        if ($VMHost.Parent -and $VMHost.Parent.Name) {
            $cluster = $VMHost.Parent.Name
        } elseif ($VMHost.ExtensionData.Parent -and $VMHost.ExtensionData.Parent.Name) {
            $cluster = $VMHost.ExtensionData.Parent.Name
        }
    } catch {
        $cluster = $null
    }

    return [PSCustomObject]@{
        HostName                       = $VMHost.Name
        HostId                         = $identity.HostId
        ClusterName                    = $cluster
        ClusterId                      = $identity.ClusterId
        Components                     = Group-VcfUpgradePrecheckVsanHclComponentsByModel -Components $components
        NotListedComponents            = @($components | Where-Object { $_.Status -eq 'NotListed' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
        NotVerifiableOfflineComponents = @($components | Where-Object { $_.Status -eq 'NotVerifiableOffline' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
        AmbiguousNvmeComponents        = @($driveComponents | Where-Object { $_.AmbiguousPciIdentity -and $_.CurrentlyUsedByvSAN })
        AmbiguousDriverComponents      = @($components | Where-Object { $_.DriverPackageAmbiguous -and $_.CurrentlyUsedByvSAN })
        FirmwareNotCertifiedComponents  = @($components | Where-Object { $_.Status -eq 'FirmwareNotCertified' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
        VsanModeNotCertifiedComponents = @($components | Where-Object { $_.Status -eq 'VsanModeNotCertified' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
        IncompatibleWithTargetReleaseComponents = @($components | Where-Object { $_.Status -eq 'IncompatibleWithTargetRelease' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
        NoCommonFirmwareComponents     = @($components | Where-Object { $_.Status -eq 'FirmwareNotCertified' -and $_.CommonFirmwareState -eq 'NoneCommon' -and $_.CurrentlyUsedByvSAN } | Select-Object -ExcludeProperty SupportedVsanTypes -Property *)
    }
}
