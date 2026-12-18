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
function ConvertTo-VcfUpgradePrecheckVsanObjectStatus {

    <#
        .SYNOPSIS
        Classifies reported vSAN object health and optional policy compliance.
        .DESCRIPTION
        Treats accessible remote objects as healthy. Known health faults or noncompliance
        fail; missing identity and unrecognized evidence report Fail. Omitted policy
        compliance is not interpreted as a completed policy assessment.
        .PARAMETER VsanObject
        Object inventory record.
        .OUTPUTS
        [String] Pass or Fail.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVsanObjectStatus -VsanObject $object
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$VsanObject
    )

    if ([String]::IsNullOrWhiteSpace([String]$VsanObject.Id)) { return 'Fail' }
    $health = [String]$VsanObject.VsanHealth
    $compliance = [String]$VsanObject.ComplianceStatus
    $faults = @('inaccessible', 'reducedavailabilitywithnorebuild', 'reducedavailabilitywithnorebuilddelaytimer',
        'reducedavailabilitywithactiverebuild', 'datamove', 'nonavailabilityrelatedreconfig',
        'nonavailabilityrelatedincompliance', 'reducedavailabilitywithpolicypending',
        'reducedavailabilitywithpolicypendingfailed', 'reducedavailabilitywithpausedrebuild',
        'nonavailabilityrelatedincompliancewithpolicypending', 'nonavailabilityrelatedincompliancewithpolicypendingfailed',
        'nonavailabilityrelatedincompliancewithpausedrebuild')
    if ($health -in $faults -or $compliance -in @('nonCompliant', 'non-compliant')) { return 'Fail' }
    if ($health -notin @('healthy', 'remoteAccessible')) { return 'Fail' }
    if ($compliance -and $compliance -notin @('compliant', 'notApplicable')) { return 'Fail' }
    return 'Pass'
}
function ConvertTo-VcfUpgradePrecheckVsanResyncIndex {

    <#
        .SYNOPSIS
        Indexes a native resync summary by object UUID.
        .DESCRIPTION
        Sums component bytes to sync per object and keeps the longest component recovery ETA.
        A missing summary returns $null so callers treat the backlog as unknown; a summary with
        no syncing objects returns an empty index, which is a measured empty backlog.
        A repeated object UUID leaves that object's backlog unverified.
        .PARAMETER Summary
        Native QuerySyncingVsanObjectsSummary result, or $null when unavailable.
        .OUTPUTS
        [Hashtable] Object UUID to BytesToSync and EtaSeconds, or $null.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckVsanResyncIndex -Summary $summary
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter()] [AllowNull()] [PSObject]$Summary
    )

    if ($null -eq $Summary) { return $null }
    $index = @{}
    foreach ($syncObject in @($Summary.Objects)) {
        $uuid = [String]$syncObject.Uuid
        if ([String]::IsNullOrWhiteSpace($uuid)) { continue }
        if ($index.ContainsKey($uuid)) {
            $index[$uuid] = $null
            continue
        }
        $bytes = [Int64]0
        $eta = $null
        foreach ($component in @($syncObject.Components)) {
            $bytes += [Int64]$component.BytesToSync
            if ($null -ne $component.RecoveryETA -and ($null -eq $eta -or [Int64]$component.RecoveryETA -gt $eta)) { $eta = [Int64]$component.RecoveryETA }
        }
        $index[$uuid] = [PSCustomObject]@{ BytesToSync = $bytes; EtaSeconds = $eta }
    }
    return $index
}
function Get-VcfUpgradePrecheckVsanObjectCorrelation {

    <#
        .SYNOPSIS
        Correlates one object's health and compliance with the resync backlog.
        .DESCRIPTION
        An object that reports a repairable fault or noncompliance and is actively syncing is a
        Warning with its backlog and ETA. A fault with no running rebuild, an inaccessible object,
        or noncompliance with no backlog entry is a Fail. When the backlog is unknown, a fault that
        could be an in-flight rebuild is a Fail marked Unverified instead of being assumed benign.
        .PARAMETER ResyncIndex
        Index from ConvertTo-VcfUpgradePrecheckVsanResyncIndex, or $null when the backlog is unknown.
        .PARAMETER VsanObject
        Object inventory record.
        .OUTPUTS
        [PSCustomObject] Status, Cause, ResyncBytes, and ResyncEtaSeconds.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanObjectCorrelation -VsanObject $object -ResyncIndex $index
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [AllowNull()] [Hashtable]$ResyncIndex,
        [Parameter(Mandatory = $true)] [PSObject]$VsanObject
    )

    $result = [PSCustomObject]@{ Status = 'Pass'; Cause = ''; ResyncBytes = $null; ResyncEtaSeconds = $null }
    if ((ConvertTo-VcfUpgradePrecheckVsanObjectStatus -VsanObject $VsanObject) -eq 'Pass') { return $result }
    $health = ([String]$VsanObject.VsanHealth).ToLowerInvariant()
    $progressing = @('reducedavailabilitywithactiverebuild', 'datamove', 'nonavailabilityrelatedreconfig', 'nonavailabilityrelatedincompliance')
    $notRunning = @('reducedavailabilitywithnorebuild', 'reducedavailabilitywithnorebuilddelaytimer', 'reducedavailabilitywithpausedrebuild',
        'reducedavailabilitywithpolicypending', 'reducedavailabilitywithpolicypendingfailed',
        'nonavailabilityrelatedincompliancewithpolicypending', 'nonavailabilityrelatedincompliancewithpolicypendingfailed',
        'nonavailabilityrelatedincompliancewithpausedrebuild')
    $nonCompliant = [String]$VsanObject.ComplianceStatus -in @('nonCompliant', 'non-compliant')
    $entry = $null
    $id = [String]$VsanObject.Id
    if ($null -ne $ResyncIndex) { $entry = $ResyncIndex[$id] }
    $unverified = $null -eq $ResyncIndex -or ($null -eq $entry -and $ResyncIndex.ContainsKey($id))
    $syncing = $null -ne $entry -and $entry.BytesToSync -gt 0
    $result.Status = 'Fail'
    if ($health -eq 'inaccessible') { $result.Cause = 'Inaccessible' }
    elseif ($health -in $notRunning) { $result.Cause = 'RebuildNotRunning' }
    elseif ($unverified -and ($health -in $progressing -or $nonCompliant)) { $result.Cause = 'Unverified' }
    elseif ($syncing -and ($health -in $progressing -or ($health -in @('healthy', 'remoteaccessible') -and $nonCompliant))) { $result.Status = 'Warning'; $result.Cause = 'Resyncing' }
    elseif ($health -in $progressing) { $result.Cause = 'RebuildNotRunning' }
    elseif ($nonCompliant -and $health -in @('healthy', 'remoteaccessible')) { $result.Cause = 'PolicyNoncompliant' }
    else { $result.Cause = 'Unclassified' }
    if ($syncing) { $result.ResyncBytes = $entry.BytesToSync; $result.ResyncEtaSeconds = $entry.EtaSeconds }
    return $result
}
function Get-VcfUpgradePrecheckVsanObjectCorrelationRow {

    <#
        .SYNOPSIS
        Builds report rows for unhealthy objects with resync correlation.
        .DESCRIPTION
        Reads each affected cluster's resync backlog once, only when at least one object is not
        healthy. A failed backlog read leaves the index unknown. Healthy objects produce no row.
        .PARAMETER Server
        Owning vCenter endpoint.
        .PARAMETER VsanObject
        Object inventory records tagged with ClusterId and ClusterName.
        .OUTPUTS
        [Object[]] Rows for objects that are not Pass.
        .EXAMPLE
        Get-VcfUpgradePrecheckVsanObjectCorrelationRow -VsanObject $objects -Server 'vc.example.com'
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Server,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$VsanObject
    )

    $unhealthy = @($VsanObject | Where-Object { (ConvertTo-VcfUpgradePrecheckVsanObjectStatus -VsanObject $_) -ne 'Pass' })
    if ($unhealthy.Count -eq 0) { return @() }
    $indexes = @{}
    $legacyIndexes = @{}
    try {
        foreach ($entry in @(Get-VcfUpgradePrecheckVsanResyncInventory -Server $Server)) {
            $index = ConvertTo-VcfUpgradePrecheckVsanResyncIndex -Summary $entry.Summary
            $clusterId = [String]$entry.ClusterId
            $name = [String]$entry.ClusterName
            if ($clusterId) {
                if ($indexes.ContainsKey($clusterId)) { $indexes[$clusterId] = $null }
                else { $indexes[$clusterId] = $index }
            }
            if ($name) {
                if ($legacyIndexes.ContainsKey($name)) { $legacyIndexes[$name] = $null }
                else { $legacyIndexes[$name] = $index }
            }
        }
    } catch { Write-LogMessage -Type DEBUG -Message "[$Server] vSAN resync backlog could not be correlated: $($_.Exception.Message)" }
    return @($unhealthy | ForEach-Object {
        $index = if ($_.ClusterId) { $indexes[[String]$_.ClusterId] } else { $legacyIndexes[[String]$_.ClusterName] }
        $correlation = Get-VcfUpgradePrecheckVsanObjectCorrelation -VsanObject $_ -ResyncIndex $index
        [PSCustomObject]@{
            Cluster = if ($_.ClusterName) { $_.ClusterName } else { 'N/A' }
            VM = if ($_.VM) { $_.VM.Name } else { 'N/A' }
            VsanHealth = [String]$_.VsanHealth
            ObjectId = [String]$_.Id
            Type = [String]$_.Type
            ComplianceStatus = [String]$_.ComplianceStatus
            Cause = $correlation.Cause
            ResyncGB = if ($null -ne $correlation.ResyncBytes) { [Math]::Round($correlation.ResyncBytes / 1GB, 2) } else { 'N/A' }
            ResyncEtaMinutes = if ($null -ne $correlation.ResyncEtaSeconds) { [Math]::Ceiling($correlation.ResyncEtaSeconds / 60) } else { 'N/A' }
            Status = $correlation.Status
        }
    })
}
function Test-VcfVsanInaccessibleObject {

    <#
        .SYNOPSIS
        Checks for vSAN objects reporting an inaccessible, unhealthy, or non-compliant state.

        .DESCRIPTION
        Queries vSAN object inventory across all vCenter appliances connected to SDDC Manager using Get-VcfUpgradePrecheckVsanObjectInventory.

        Evaluates vSAN object health and storage policy compliance:
        - Pass: All objects report healthy or remoteAccessible; reported applicable policies are compliant.
        - Warning: Every unhealthy or non-compliant object is actively resyncing; the backlog GB and ETA are reported.
        - Warning: HTTP 503 prevented collection of vSAN object inventory.
        - Fail: One or more objects report a known health fault or non-compliant policy that is not actively resyncing.
        - Fail: Object identity, health, or reported compliance evidence cannot be classified.
        - Skipped: No vSAN objects are found in the target vCenter inventory.

        Appends Broadcom KB 389599 troubleshooting guidance to failure detail messages.

        Correlates each unhealthy object with the cluster resync backlog (QuerySyncingVsanObjectsSummary) and reports Cause, ResyncGB, and ResyncEtaMinutes.
        When the backlog cannot be read the object stays a Fail marked Unverified.

        Populates a structured Rows table detailing Cluster, VM, VsanHealth, ObjectId, Type, ComplianceStatus, Cause, ResyncGB, and ResyncEtaMinutes.
        Delegates per-vCenter execution and per-domain outcome packaging to Invoke-VcfUpgradePrecheckPerVCenterCheck.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional friendly display name for the check result.

        .OUTPUTS
        [PSObject[]] Per-vCenter check results generated by Invoke-VcfUpgradePrecheckPerVCenterCheck.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckPerVCenterCheck -Context $Context -CheckId 'vsan_inaccessible_object' -Area vSAN -DisplayName $DisplayName -Body {
        param($Context, $VCenterFqdn)

        try {
            $vsanObjects = @(Get-VcfUpgradePrecheckVsanObjectInventory -Server $VCenterFqdn)
        } catch {
            $failure = Get-VcfExceptionDetail -ErrorRecord $_
            if (-not (Test-VcfUpgradePrecheckHttpServiceUnavailable -ExceptionDetail $failure)) { throw }

            Write-LogMessage -Type DEBUG -FileOnly -Message "[$VCenterFqdn] vSAN object health assessment is unverified because inventory collection returned HTTP 503."
            return [PSCustomObject]@{
                Status = 'Warning'
                Detail = "The vSAN object inventory request to $VCenterFqdn returned HTTP 503 (Service Unavailable). Object health and storage policy compliance could not be verified."
                Remediation = "Check the vSAN Health service on $VCenterFqdn and review its logs around the scan time. Rerun this check when the service is responding."
                Rows = @()
            }
        }

        if ($vsanObjects.Count -eq 0) {
            return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'vCenter returned no vSAN objects to assess.'; SkipReasonTag = 'no vSAN objects'; Rows = @() }
        }

        $rows = @(Get-VcfUpgradePrecheckVsanObjectCorrelationRow -VsanObject $vsanObjects -Server $VCenterFqdn)
        $failedCount = @($rows | Where-Object Status -eq 'Fail').Count
        $resyncingRows = @($rows | Where-Object Status -eq 'Warning')
        if ($failedCount -gt 0) {
            $troubleshootingReference = Get-VcfUpgradePrecheckVsanTroubleshootingKbText -Number '389599' -Url 'https://knowledge.broadcom.com/external/article/389599/vsan-health-service-data-health-vsan-o.html'
            $resyncNote = if ($resyncingRows.Count -gt 0) { " $($resyncingRows.Count) other object(s) are resyncing." } else { '' }
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "$failedCount unhealthy object(s) found.$resyncNote See results table below. $troubleshootingReference"; Rows = $rows }
        }
        if ($resyncingRows.Count -gt 0) {
            $backlogGB = [Math]::Round((@($resyncingRows | Where-Object { $_.ResyncGB -is [Double] } | Measure-Object -Property ResyncGB -Sum).Sum), 2)
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "$($resyncingRows.Count) object(s) are resyncing toward health or policy compliance ($backlogGB GB remaining). Wait for resync to finish before maintenance or upgrade. See results table below."; Rows = $rows }
        }
        $objectCount = if ($vsanObjects.Count -eq 1) { '1 vSAN object' } else { "$($vsanObjects.Count) vSAN objects" }
        return [PSCustomObject]@{ Status = 'Pass'; Detail = "The check assessed $objectCount and found no issues."; Rows = @() }
    }
}
