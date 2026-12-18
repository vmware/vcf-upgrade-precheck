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
function Get-VcfUpgradePrecheckVsanAggregateHealthOutcome {
    <#
        .SYNOPSIS
        Retains the existing overall/category health evaluation independently of required tests.
        .DESCRIPTION
        Preserves conservative overall severity and the existing category evidence.
        Reports live health as not assessed for clusters with unavailable ESX members.
        .PARAMETER Context
        Current progress and connection context.
        .PARAMETER ExcludedClusterId
        Cluster managed object IDs confirmed outside vSAN scope by native configuration.
        .PARAMETER Server
        Explicit owning vCenter endpoint.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanAggregateHealthOutcome -Context $context -Server 'vc.example.com'
        .NOTES
        Required native test predicates are evaluated separately in the same check.
        The Pass/Warning/Fail status comes only from OverallHealthStatus; per-category sub-test results are
        reported for detail and do not change it.

    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [String[]]$ExcludedClusterId = @(),
        [Parameter(Mandatory = $true)] [String]$Server
    )

    $collectionError = $null
    $skippedClusters = [Collections.Generic.List[Object]]::new()
    try { $healthResults = @(Get-VcfUpgradePrecheckVsanClusterHealth -Server $Server -Context $Context -ExcludedClusterId $ExcludedClusterId -SkippedCluster $skippedClusters) }
    catch {
        if (-not $_.Exception.Data.Contains('VsanClusterName')) { throw }
        $detail = Get-VcfExceptionDetail -ErrorRecord $_
        $clusterName = [String]$_.Exception.Data['VsanClusterName']
        $position = [String]$_.Exception.Data['VsanCollectionPosition']
        $notAttempted = [Int]$_.Exception.Data['VsanNotAttemptedCount']
        $message = "Assessment incomplete. Overall/category health collection failed for cluster $clusterName on $Server (cluster $position). $notAttempted remaining cluster(s) were not attempted. Test-VsanClusterHealth [$($detail.ExceptionTypes)]: $($detail.FullDetail). Error ID: $($_.FullyQualifiedErrorId). Check vCenter/vSAN Health Service events around $([DateTime]::UtcNow.ToString('o')). Restore access to Skyline Health for $clusterName, then rerun the check. Native required-test findings remain independent."
        $collectionError = [PSCustomObject]@{
            ClusterName = $clusterName; ClusterId = [String]$_.Exception.Data['VsanClusterId']
            Assessment = 'Overall/category collection'; Status = (Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $Server -Evidence 'Skyline Health').Status
            Detail = Protect-VcfUpgradePrecheckLogMessage -Message $message
        }
        Write-LogMessage -Type DEBUG -Message "vSAN overall/category health stack trace on ${Server}: $($_.ScriptStackTrace)"
        $healthResults = @($_.Exception.Data['VsanCompletedHealth'])
    }

    $skipDetail = ''
    if ($skippedClusters.Count -gt 0) {
        $skipDetail = ' ' + ($skippedClusters.OverallHealthDescription -join ' ')
    }
    if ($healthResults.Count -eq 0 -and -not $collectionError) {
        if ($skippedClusters.Count -gt 0) {
            return [PSCustomObject]@{
                Status = 'Skipped'; Detail = $skipDetail.Trim(); SkipReasonTag = 'ESX host unavailable'; Rows = @()
                HostDetails = $skippedClusters.ToArray(); HostDetailsLabel = 'vSAN Cluster Health Details'
            }
        }
        return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'No clusters in scope for vSAN health were found on this vCenter.'; SkipReasonTag = 'no vSAN cluster'; Rows = @() }
    }

    $rows = @($healthResults | ForEach-Object {
        [PSCustomObject]@{
            ClusterName = $_.Cluster.Name
            OverallHealthStatus = $_.OverallHealthStatus
            OverallHealthDescription = $_.OverallHealthDescription
            SubTasks = Get-VcfUpgradePrecheckVsanHealthFailingSubTest -HealthResult $_
        }
    })

    $hostDetails = @($healthResults | ForEach-Object {
        [PSCustomObject]@{
            HostName = $_.Cluster.Name
            Status = ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel -Status $_.OverallHealthStatus
            OverallHealthDescription = $_.OverallHealthDescription
            SubTests = @(Get-VcfUpgradePrecheckVsanHealthAllSubTest -HealthResult $_)
        }
    })

    $hostDetails += $skippedClusters.ToArray()
    if ($collectionError) {
        $status = $collectionError.Status
        if ($status -eq 'Warning' -and 'Fail' -in $hostDetails.Status) { $status = 'Fail' }
        return [PSCustomObject]@{ Status = $status; Detail = $collectionError.Detail + $skipDetail; Rows = $rows; CollectionErrors = @($collectionError); HostDetails = $hostDetails; HostDetailsLabel = 'vSAN Cluster Health Details' }
    }

    $troubleshootingReference = Get-VcfUpgradePrecheckVsanTroubleshootingKbText -Number '142884' -Url 'https://knowledge.broadcom.com/external/article/142884' -Prefix 'For unresolved health findings, open a Broadcom Support case using'
    $failRows = @($rows | Where-Object { (ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel -Status $_.OverallHealthStatus) -eq 'Fail' } | Sort-Object -Property ClusterName)
    $warnRows = @($rows | Where-Object { (ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel -Status $_.OverallHealthStatus) -eq 'Warning' } | Sort-Object -Property ClusterName)

    if ($failRows.Count -gt 0) {
        $clusterNames = ($failRows.ClusterName) -join '; '
        return [PSCustomObject]@{ Status = 'Fail'; Detail = "vSAN health is unhealthy on $clusterNames. Open Results to review affected clusters and their Skyline Health findings. $troubleshootingReference$skipDetail"; Rows = ($failRows + $warnRows); HostDetails = $hostDetails; HostDetailsLabel = 'vSAN Cluster Health Details' }
    }

    if ($warnRows.Count -gt 0) {
        $clusterNames = ($warnRows.ClusterName) -join '; '
        return [PSCustomObject]@{ Status = 'Warning'; Detail = "vSAN health needs attention on the following cluster(s) with Warning status (clusters reporting Pass are not shown): $clusterNames. $troubleshootingReference$skipDetail"; Rows = $warnRows; HostDetails = $hostDetails; HostDetailsLabel = 'vSAN Cluster Health Details' }
    }

    return [PSCustomObject]@{ Status = 'Pass'; Detail = "Checked $($healthResults.Count) vSAN cluster(s); all report healthy.$skipDetail"; Rows = $rows; HostDetails = $hostDetails; HostDetailsLabel = 'vSAN Cluster Health Details' }
}
function Test-VcfVsanHealthCheck {
    <#
        .SYNOPSIS
        Combines current vSAN health with profile-specific required native predicates.
        .DESCRIPTION
        Preserves overall/category findings and separately evaluates exact native test IDs,
        allowed health states and applicability. Missing supplemental evidence remains
        visible separately from overall health; silenced required tests are Skipped.
        No configuration or remediation tasks run.
        .PARAMETER ClusterExpectations
        Optional Server/ClusterId map with DatastoreType and ExpectedStretched declarations.
        Uses owning manager cluster metadata by default; never infers expected topology from witnesses.
        .PARAMETER Context
        Current owning manager and selected-domain context.
        .PARAMETER CurrentHealthOnly
        Collects current vSAN health for assessments of an installed fleet.
        .PARAMETER DisplayName
        Optional display name.
        .PARAMETER NativeProfile
        Optional audited reference profile. Modern/standalone defaults to VCF9.0;
        VCF5 uses a verified 5.0, 5.1 or 5.2.5 source version, otherwise skips supplemental assessment.
        .PARAMETER VcfDestinationRelease
        Requested destination release, displayed separately from the native reference profile.
        .EXAMPLE
        Test-VcfVsanHealthCheck -Context $context -NativeProfile 'VCF9.0'
        .NOTES
        Reference-profile results do not certify target-bundle readiness or cache freshness.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter()] [Hashtable]$ClusterExpectations = @{},
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter()] [Switch]$CurrentHealthOnly,
        [Parameter()] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter()] [AllowEmptyString()] [ValidateSet('','VCF5.0','VCF5.1','VCF5.2.5','VCF9.0')] [String]$NativeProfile = '',
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_health_check' -Area vSAN -DisplayName $DisplayName -Body {
        Param ($Context, $VCenterFqdn)
        $excludedClusterIds = @()
        if (-not $CurrentHealthOnly) {
            try { $native = Get-VcfUpgradePrecheckVsanRequiredOutcome -ClusterExpectations $ClusterExpectations -Context $Context -HealthProfile $NativeProfile -Server $VCenterFqdn -VcfDestinationRelease $VcfDestinationRelease }
            catch {
                Write-LogMessage -Type WARNING -Message "vSAN native required-test collection failed on $VCenterFqdn [$($_.Exception.GetType().FullName)]: $($_.Exception.Message)"
                $detail = Get-VcfExceptionDetail -ErrorRecord $_
                Write-LogMessage -Type DEBUG -Message "vSAN native required-test exception chain on ${VCenterFqdn} [$($detail.ExceptionTypes)]: $($detail.FullDetail)"
                Write-LogMessage -Type DEBUG -Message "vSAN native required-test stack trace on ${VCenterFqdn}: $($_.ScriptStackTrace)"
                $native = [PSCustomObject]@{ Status = 'Fail'; Rows = @(); Profile = $NativeProfile }
            }
            $excludedClusterIds = @($native.Rows | Where-Object { $_.Assessment -eq 'Cluster scope' -and $_.Status -eq 'Skipped' -and $_.ClusterId } | ForEach-Object -MemberName ClusterId)
        }
        try { $aggregate = Get-VcfUpgradePrecheckVsanAggregateHealthOutcome -Context $Context -ExcludedClusterId $excludedClusterIds -Server $VCenterFqdn }
        catch {
            Write-LogMessage -Type WARNING -Message "vSAN overall/category health collection failed on $VCenterFqdn [$($_.Exception.GetType().FullName)]: $($_.Exception.Message)"
            $detail = Get-VcfExceptionDetail -ErrorRecord $_
            Write-LogMessage -Type DEBUG -Message "vSAN overall/category exception chain on ${VCenterFqdn} [$($detail.ExceptionTypes)]: $($detail.FullDetail)"
            Write-LogMessage -Type DEBUG -Message "vSAN overall/category health stack trace on ${VCenterFqdn}: $($_.ScriptStackTrace)"
            $failure = Get-VcfUpgradePrecheckVCenterCollectionFailure -Failure $_ -Target $VCenterFqdn -Evidence 'Skyline Health'
            $aggregate = [PSCustomObject]@{ Status = $failure.Status; Rows = @(); Detail = (Protect-VcfUpgradePrecheckLogMessage -Message "Assessment incomplete. Overall/category health collection failed on $VCenterFqdn [$($detail.ExceptionTypes)]: $($detail.FullDetail). Error ID: $($_.FullyQualifiedErrorId). Verify that Skyline Health opens in the vSphere Client and that the scan account can read it, then rerun the check. Native required-test findings remain independent.") }
        }
        if ($CurrentHealthOnly) { return $aggregate }
        return New-VcfUpgradePrecheckVsanCombinedHealthOutcome -Aggregate $aggregate -Native $native -VcfDestinationRelease $VcfDestinationRelease
    }
}
function ConvertTo-VcfUpgradePrecheckVsanFlagHealth {

    <#
        .SYNOPSIS
        Converts a boolean success flag into a standard vSAN health status string.

        .DESCRIPTION
        Maps nullable boolean flags returned by vSAN health queries to standardized 'green' or 'red'
        status indicators used in sub-test results. Returns $null if the input flag is $null.

        .PARAMETER Flag
        The boolean success flag to convert.

        .OUTPUTS
        [String] 'green', 'red', or $null.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [Nullable[Boolean]]$Flag
    )

    if ($null -eq $Flag) { return $null }
    if ($Flag) { return 'green' } else { return 'red' }
}
function ConvertTo-VcfUpgradePrecheckVsanIssueHealth {

    <#
        .SYNOPSIS
        Converts an IssueFound boolean flag into a standard vSAN health status string.

        .DESCRIPTION
        Maps nullable IssueFound boolean flags returned by vSAN health queries to standardized 'green'
        or 'red' status indicators (where $true converts to 'red' and $false converts to 'green').
        Returns $null if the input flag is $null.

        .PARAMETER IssueFound
        The IssueFound flag to convert.

        .OUTPUTS
        [String] 'green', 'red', or $null.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [Nullable[Boolean]]$IssueFound
    )

    if ($null -eq $IssueFound) { return $null }
    if ($IssueFound) { return 'red' } else { return 'green' }
}
function ConvertTo-VcfUpgradePrecheckVsanOverallStatusLabel {

    <#
        .SYNOPSIS
        Normalizes a vSAN OverallHealthStatus value into the check's Pass/Warning/Fail badge vocabulary.

        .DESCRIPTION
        vCenter's vSAN health API returns OverallHealthStatus as a mix of color words ('green', 'yellow',
        'red') and state words ('passed', 'warning', 'failed', 'info'). 'info' means "nothing wrong" - it is
        not a warning - so it maps to 'Pass' alongside 'green'/'passed'. An unrecognized value defaults to
        'Warning' rather than silently rendering as a healthy Pass.

        .PARAMETER Status
        The raw OverallHealthStatus value returned by Test-VsanClusterHealth.

        .OUTPUTS
        [String] 'Pass', 'Warning', or 'Fail'.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [String]$Status
    )

    if (-not $Status) { return 'Warning' }
    $normalized = $Status.ToLowerInvariant()
    if ($normalized -in @('red', 'failed')) { return 'Fail' }
    if ($normalized -in @('yellow', 'warning')) { return 'Warning' }
    if ($normalized -in @('green', 'passed', 'info')) { return 'Pass' }
    return 'Warning'
}
function ConvertTo-VcfUpgradePrecheckVsanSafeArray {

    <#
        .SYNOPSIS
        Safely wraps array properties from vSAN health responses.

        .DESCRIPTION
        Ensures null or unpopulated array properties from vSAN health API responses evaluate to an empty
        array rather than a single $null element.

        .PARAMETER Value
        The array property value to evaluate and wrap.

        .OUTPUTS
        [Object[]] Empty array if input is $null; otherwise an array wrapping the input value.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [PSObject]$Value
    )

    if ($null -eq $Value) { return @() }
    return @($Value)
}
function New-VcfUpgradePrecheckVsanHealthTestRow {

    <#
        .SYNOPSIS
        Constructs a structured sub-test report object for vSAN cluster health details.

        .DESCRIPTION
        Creates a custom object representing an individual vSAN health sub-test result, containing Category,
        CategoryRollup, TestName, TestResult, and TestDescription properties.

        .PARAMETER Category
        The vSAN health category name (e.g., 'Network', 'Limits').

        .PARAMETER CategoryRollup
        The worst health among every sub-test in the category; the same value repeats on each of the category's rows.

        .PARAMETER TestName
        The display name of the sub-test.

        .PARAMETER TestResult
        This row's own health status (defaults to 'N/A' if empty); independent of the category's rollup.

        .PARAMETER TestDescription
        Optional descriptive details for the sub-test outcome.

        .OUTPUTS
        [PSCustomObject] Structured sub-test report row object.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Category,
        [Parameter(Mandatory = $false)] [String]$CategoryRollup,
        [Parameter(Mandatory = $true)] [String]$TestName,
        [Parameter(Mandatory = $false)] [String]$TestResult,
        [Parameter(Mandatory = $false)] [String]$TestDescription
    )

    return [PSCustomObject]@{
        Category = $Category
        CategoryRollup = $CategoryRollup
        TestName = $TestName
        TestResult = if ($TestResult) { $TestResult } else { 'N/A' }
        TestDescription = $TestDescription
    }
}
function Get-VcfUpgradePrecheckVsanHealthClusterTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for the Cluster vSAN health category.

        .DESCRIPTION
        Extracts cluster-level health indicators from a vSAN cluster health object, including overall health findings,
        software version compatibility, daemon liveness, and advanced configuration synchronization state.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for the Cluster category.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()

    if ($HealthResult.HealthSystemStatus) {
        $status = $HealthResult.HealthSystemStatus.Status
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Cluster' -CategoryRollup $status -TestName 'Overall health findings' -TestResult $status))
    }
    if ($HealthResult.HealthSystemVersion) {
        $versionHealth = ConvertTo-VcfUpgradePrecheckVsanIssueHealth -IssueFound $HealthResult.HealthSystemVersion.IssueFound
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Cluster' -CategoryRollup $versionHealth -TestName 'Software version compatibility' -TestResult $versionHealth -TestDescription $HealthResult.HealthSystemVersion.VsanVersion))
    }
    if ($HealthResult.ClomdLiveness) {
        $clomdHealth = ConvertTo-VcfUpgradePrecheckVsanIssueHealth -IssueFound $HealthResult.ClomdLiveness.IssueFound
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Cluster' -CategoryRollup $clomdHealth -TestName 'vSAN daemon liveness' -TestResult $clomdHealth))
    }
    if ('AdvancedConfigInSync' -in $HealthResult.PSObject.Properties.Name) {
        # $null here means "no mismatches found" (healthy), not "not applicable" - unlike the
        # other categories, so this checks the property's existence rather than its truthiness
        # to avoid fabricating a green result for an object that never had this field.
        $advancedConfigHealth = if ((ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $HealthResult.AdvancedConfigInSync).Count -gt 0) { 'red' } else { 'green' }
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Cluster' -CategoryRollup $advancedConfigHealth -TestName 'Advanced vSAN configuration in sync' -TestResult $advancedConfigHealth))
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthNetworkTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for the Network vSAN health category.

        .DESCRIPTION
        Extracts network health indicators from a vSAN cluster health object, including unicast ping tests,
        MTU packet size tests, vmknic presence, subnet matching, multicast configuration, partition status,
        and host communication status.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for the Network category.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    if (-not $HealthResult.NetworkHealth) {
        return $rows.ToArray()
    }

    $net = $HealthResult.NetworkHealth
    $pingHealth = ConvertTo-VcfUpgradePrecheckVsanFlagHealth -Flag $net.PingTestSuccess
    $largePingHealth = ConvertTo-VcfUpgradePrecheckVsanFlagHealth -Flag $net.LargePingTestSuccess
    $vmknicHealth = ConvertTo-VcfUpgradePrecheckVsanFlagHealth -Flag $net.VsanVmknicPresent
    $subnetHealth = ConvertTo-VcfUpgradePrecheckVsanFlagHealth -Flag $net.MatchingIPSubnets
    $multicastHealth = ConvertTo-VcfUpgradePrecheckVsanFlagHealth -Flag $net.MatchingMulticastConfig

    # NetworkPartition always lists at least one group - the group containing all connected
    # hosts - so a count of 1 means the cluster is unified, not partitioned. Only 2+ groups
    # indicate an actual network split.
    $partitionCount = (ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $net.NetworkPartition).Count
    $partitionHealth = if ($partitionCount -gt 1) { 'red' } else { 'green' }
    $partitionDescription = if ($partitionCount -gt 1) { "Cluster is split into $partitionCount network partitions" } else { $null }

    $connectivityIssueHostCount = (ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $net.HostDisconnected).Count + (ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $net.HostCommunicationFailure).Count
    $connectivityHealth = if ($connectivityIssueHostCount -gt 0) { 'red' } else { 'green' }

    # CategoryRollup is derived as the worst of this category's own sub-tests, not vCenter's
    # separate net.IssueFound rollup - that flag doesn't always agree with the sub-tests below
    # (e.g. a 1-host partition it doesn't count as "IssueFound"), which let CategoryRollup show
    # green next to a red TestResult in the same row.
    $netHealth = if (@($pingHealth, $largePingHealth, $vmknicHealth, $subnetHealth, $multicastHealth, $partitionHealth, $connectivityHealth) -contains 'red') { 'red' } else { 'green' }

    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'vSAN: Basic (unicast) connectivity check' -TestResult $pingHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'vSAN: MTU check (ping with large packet size)' -TestResult $largePingHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'All hosts have a vSAN vmknic configured' -TestResult $vmknicHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'All hosts have matching subnets' -TestResult $subnetHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'Multicast configuration consistent' -TestResult $multicastHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'vSAN cluster partition' -TestResult $partitionHealth -TestDescription $partitionDescription))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Network' -CategoryRollup $netHealth -TestName 'Hosts with connectivity issues' -TestResult $connectivityHealth))

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthLimitTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for the Limits vSAN health category.

        .DESCRIPTION
        Extracts resource limit health indicators from a vSAN cluster health object, including component limits,
        disk free space, and read cache reservations.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for the Limits category.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    if (-not $HealthResult.LimitHealth) {
        return $rows.ToArray()
    }

    $limit = $HealthResult.LimitHealth
    $limitHealth = ConvertTo-VcfUpgradePrecheckVsanIssueHealth -IssueFound $limit.IssueFound
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Limits' -CategoryRollup $limitHealth -TestName 'Current cluster situation' -TestResult $limit.ComponentLimitHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Limits' -CategoryRollup $limitHealth -TestName 'Disk space' -TestResult $limit.DiskFreeSpaceHealth))
    $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Limits' -CategoryRollup $limitHealth -TestName 'Read cache reservations' -TestResult $limit.ReadCacheFreeReservationHealth))

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthPhysicalDiskTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for the Physical Disk vSAN health category.

        .DESCRIPTION
        Extracts physical disk health indicators from a vSAN cluster health object, including vSAN disk balance
        and per-host physical disk health statuses.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for the Physical Disk category.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()

    $diskBalance = ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $HealthResult.DiskBalance
    $diskBalanceHealth = $null
    if ($diskBalance.Count -gt 0) {
        $imbalancedCount = @($diskBalance | Where-Object { $_.UsageAboveThreshold -gt 0 }).Count
        $diskBalanceHealth = if ($imbalancedCount -gt 0) { 'yellow' } else { 'green' }
    }

    $diskHealthResult = ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $HealthResult.DiskHealthResult

    # CategoryRollup is the worst of the disk balance result and every per-host disk health below -
    # there is no separate "Physical Disk" rollup field on the health result to read instead, and
    # leaving CategoryRollup unset here (as before) left it blank on every per-host row.
    $perHostHealthValues = @($diskHealthResult | ForEach-Object { $_.OverallHealth })
    $physicalDiskHealth = if (@($diskBalanceHealth) + $perHostHealthValues -contains 'red') { 'red' }
        elseif (@($diskBalanceHealth) + $perHostHealthValues -contains 'yellow') { 'yellow' }
        else { 'green' }

    if ($diskBalance.Count -gt 0) {
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Physical Disk' -CategoryRollup $physicalDiskHealth -TestName 'vSAN Disk Balance' -TestResult $diskBalanceHealth -TestDescription "$imbalancedCount of $($diskBalance.Count) disk(s) above balance threshold"))
    }

    foreach ($perHostDiskHealth in $diskHealthResult) {
        $diskHostName = if ($perHostDiskHealth.Host) { $perHostDiskHealth.Host.Name } else { 'Unknown host' }
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Physical Disk' -CategoryRollup $physicalDiskHealth -TestName "Disk health: $diskHostName" -TestResult $perHostDiskHealth.OverallHealth -TestDescription $perHostDiskHealth.Error))
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthDataTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for the Data vSAN health category.

        .DESCRIPTION
        Extracts per-host "Create a new VM" data-health results from a vSAN cluster health object. vCenter's
        OverallHealthStatus rollup includes this test, but it was previously absent from every category function
        below - a cluster could show OverallHealthStatus 'yellow' ("Cluster health issue") while every visible
        sub-test read green, because CreateVMHealth was never surfaced in the Rows/HostDetails tables.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for the Data category.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $createVmResults = ConvertTo-VcfUpgradePrecheckVsanSafeArray -Value $HealthResult.CreateVMHealth
    if ($createVmResults.Count -eq 0) {
        return $rows.ToArray()
    }

    $dataHealth = if (@($createVmResults | Where-Object { $_.State -and $_.State -ne 'green' -and $_.State -ne 'passed' }).Count -gt 0) { 'red' } else { 'green' }

    foreach ($createVmResult in $createVmResults) {
        $hostName = if ($createVmResult.Host) { $createVmResult.Host.Name } else { 'Unknown host' }
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Data' -CategoryRollup $dataHealth -TestName "Create a new VM: $hostName" -TestResult $createVmResult.State))
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthMiscTest {

    <#
        .SYNOPSIS
        Builds sub-test report rows for Encryption, Hardware Compatibility, and File Service vSAN health categories.

        .DESCRIPTION
        Extracts health indicators for Encryption (configuration and KMS cluster health), Hardware Compatibility
        (HCL database age), and File Service overall health from a vSAN cluster health object.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Array of sub-test report rows for Encryption, Hardware Compatibility, and File Service categories.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $rows = [System.Collections.Generic.List[Object]]::new()

    if ($HealthResult.EncryptionHealth) {
        $encryption = $HealthResult.EncryptionHealth
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Encryption' -CategoryRollup $encryption.OverallHealth -TestName 'Encryption configuration' -TestResult $encryption.ConfigurationHealth))
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Encryption' -CategoryRollup $encryption.OverallHealth -TestName 'KMS cluster health' -TestResult $encryption.OverallKmsHealth))
    }

    if ($HealthResult.HclInfo) {
        $hcl = $HealthResult.HclInfo
        $hclDescription = if ($hcl.LastUpdated) { "Last updated: $($hcl.LastUpdated)" } else { $null }
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'Hardware Compatibility' -CategoryRollup $hcl.DatabaseAgeHealth -TestName 'HCL database up to date' -TestResult $hcl.DatabaseAgeHealth -TestDescription $hclDescription))
    }

    if ($HealthResult.FileServiceHealth -and 'OverallHealth' -in $HealthResult.FileServiceHealth.PSObject.Properties.Name) {
        $fileServiceHealth = $HealthResult.FileServiceHealth.OverallHealth
        $rows.Add((New-VcfUpgradePrecheckVsanHealthTestRow -Category 'File Service' -CategoryRollup $fileServiceHealth -TestName 'File service health' -TestResult $fileServiceHealth))
    }

    return $rows.ToArray()
}
function Get-VcfUpgradePrecheckSeverityOrderedVsanHealthTest {

    <#
        .SYNOPSIS
        Sorts vSAN health sub-test report rows by health severity.

        .DESCRIPTION
        Orders sub-test report rows so that unhealthy or warning items ('red', 'failed', 'yellow', 'warning')
        appear ahead of healthy items ('green', 'passed'), preserving logical grouping and scannability.

        .PARAMETER Tests
        Array of sub-test report row objects to sort.

        .OUTPUTS
        [PSObject[]] Sorted array of sub-test report rows.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowEmptyCollection()] [PSObject[]]$Tests
    )

    $severityRank = @{ 'red' = 0; 'failed' = 0; 'yellow' = 1; 'warning' = 1; 'green' = 3; 'passed' = 3 }
    $rankedTests = foreach ($test in $Tests) {
        $rank = if ($test.TestResult -ne 'N/A' -and $severityRank.ContainsKey($test.TestResult.ToLowerInvariant())) { $severityRank[$test.TestResult.ToLowerInvariant()] } else { 2 }
        $test | Add-Member -MemberType NoteProperty -Name SeverityRank -Value $rank -PassThru
    }

    return @(@($rankedTests) | Sort-Object -Property SeverityRank -Stable | Select-Object -Property Category, CategoryRollup, TestName, TestResult, TestDescription)
}
function Get-VcfUpgradePrecheckVsanHealthAllSubTest {

    <#
        .SYNOPSIS
        Retrieves all sub-test results across categories for a vSAN cluster health evaluation.

        .DESCRIPTION
        Aggregates sub-tests across Cluster, Network, Limits, Physical Disk, Data, Encryption, Hardware Compatibility,
        and File Service categories from a vSAN cluster health object, returning a severity-sorted list of all sub-tests.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [PSObject[]] Severity-sorted array of all sub-test report rows for the cluster.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $allTests = [System.Collections.Generic.List[Object]]::new()
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthClusterTest -HealthResult $HealthResult))
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthNetworkTest -HealthResult $HealthResult))
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthLimitTest -HealthResult $HealthResult))
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthPhysicalDiskTest -HealthResult $HealthResult))
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthDataTest -HealthResult $HealthResult))
    $allTests.AddRange([Object[]]@(Get-VcfUpgradePrecheckVsanHealthMiscTest -HealthResult $HealthResult))

    return Get-VcfUpgradePrecheckSeverityOrderedVsanHealthTest -Tests $allTests.ToArray()
}
function Get-VcfUpgradePrecheckVsanHealthFailingSubTest {

    <#
        .SYNOPSIS
        Extracts red/yellow failing sub-tests from a vSAN cluster health evaluation.

        .DESCRIPTION
        Filters the full set of sub-tests returned by Get-VcfUpgradePrecheckVsanHealthAllSubTest to isolate red/yellow
        findings - explicitly excluding 'N/A' sub-tests that were never applicable rather than treating them as
        failures - formatting the result as a semicolon-separated summary string. Returns 'N/A' if no failing
        sub-tests are detected.

        .PARAMETER HealthResult
        A vSAN cluster health result object returned by Test-VsanClusterHealth.

        .OUTPUTS
        [String] Semicolon-delimited summary string of failing sub-tests, or 'N/A'.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$HealthResult
    )

    $allSubTests = @(Get-VcfUpgradePrecheckVsanHealthAllSubTest -HealthResult $HealthResult)
    if ($allSubTests.Count -eq 0) {
        return 'N/A'
    }

    $failingValues = @('red', 'failed', 'yellow', 'warning')
    $failingTests = foreach ($test in $allSubTests) {
        if ($test.TestResult -and $test.TestResult.ToLowerInvariant() -in $failingValues) {
            $description = if ($test.TestDescription) { $test.TestDescription } else { $test.TestName }
            "$($test.Category): $($test.TestName) - $description"
        }
    }

    if (@($failingTests).Count -eq 0) { return 'N/A' }
    return ($failingTests -join '; ')
}
