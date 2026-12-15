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
function Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail {

    <#
        .SYNOPSIS
        Evaluates one ESX host's server make, model and BIOS against the shipped Compatibility Guide snapshot.

        .DESCRIPTION
        Skips VMware lab systems and returns server and BIOS certification findings for physical hosts.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER EsxDestinationVersion
        The ESX release family to evaluate against, for example '9.1'.

        .PARAMETER Context
        Optional scan context for shared platform inventory.

        .PARAMETER SkipBiosDestination
        The selected VCF destination could not be resolved to an ESX release.

        .OUTPUTS
        [PSCustomObject] with HostName, ClusterName, Status ('Pass', 'Warning', 'Fail' or 'Skipped'), Vendor, Model, BiosVersion, CpuModel, ServerCompatibility ('Certified', 'NotCertified',
        'NotListed', 'Unknown' or 'NotEvaluated'), BiosCompatibility ('Certified', 'NotListed', 'Unknown' or 'NotEvaluated'), Note, BiosRemediation and BiosCertificationComparison.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail -VMHost $vmHost -EsxDestinationVersion '9.1'

        .NOTES
        Uses shared platform inventory when a scan context is available.
    #>

    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSObject])]
    Param (
        [Parameter(Position = 2)] [PSObject]$Context,
        [Parameter(Mandatory = $true, Position = 0)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter()] [Switch]$SkipBiosDestination,
        [Parameter(Mandatory = $true, Position = 1)] [PSObject]$VMHost
    )

    $platform = Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $VMHost
    $hardware = $platform.Hardware
    $biosInfo = $platform.Bios
    $biosVersion = $biosInfo.BiosVersion
    $biosRelease = if ($null -ne $biosInfo.MajorRelease -and $null -ne $biosInfo.MinorRelease) { "$($biosInfo.MajorRelease).$($biosInfo.MinorRelease)" } else { '' }
    $cpuInfo = $platform.Cpu
    $biosStatus = 'NotEvaluated'
    $note = ''
    $biosRemediation = ''
    $biosComparison = $null
    if ($hardware.Vendor -ieq 'VMware, Inc.') {
        $server = [PSCustomObject]@{ Status = 'NotEvaluated' }
        $hostStatus = 'Skipped'
        $note = 'Lab system detected (server vendor VMware, Inc.). Server and BIOS compatibility checks do not apply to virtual hardware.'
    } else {
        $cpuSeries = (Resolve-VcfUpgradePrecheckEsxCpuCompatibility -CpuModel $cpuInfo.CpuSeries -EsxVersion $EsxDestinationVersion).MatchedSeries
        $server = Resolve-VcfUpgradePrecheckEsxServerCompatibility -Vendor $hardware.Vendor -Model $hardware.Model -EsxVersion $EsxDestinationVersion -CpuSeries $cpuSeries
        $hostStatus = if ($server.Status -eq 'NotCertified') { 'Fail' } elseif ($server.Status -in @('NotListed', 'Unknown')) { 'Warning' } else { 'Pass' }
    }
    if ($hostStatus -ne 'Skipped') {
        $sourceVersion = [String]$VMHost.Version
        if ($sourceVersion -match '^8[.]\d+$' -and $VMHost.Build) {
            $marketingRelease = Resolve-VcfUpgradePrecheckMarketingVersionAliasKeyFromBuild -Component ESX -RawVersion ([String]$VMHost.Build)
            if ($marketingRelease -match '^(8[.]\d+)U(\d+)') { $sourceVersion = "$($Matches[1]).$($Matches[2])" }
        }
        $sourceRelease = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $sourceVersion
        $destinationRelease = ''
        if (-not $SkipBiosDestination) { $destinationRelease = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $EsxDestinationVersion }
        $installedBios = [String]$biosVersion
        if ($server.Vendor -eq 'Hewlett Packard Enterprise' -and $biosRelease -and $installedBios -match '^[A-Za-z]\d{2,3}$') { $installedBios = "${biosVersion}_$biosRelease" }
        $firmwareType = $biosInfo.FirmwareType
        if ([String]::IsNullOrWhiteSpace($firmwareType) -and $server.BiosRow -and $sourceRelease -and $destinationRelease) {
            try { $firmwareType = $VMHost.ExtensionData.Hardware.BiosInfo.FirmwareType }
            catch { Write-LogMessage -Type DEBUG -Message "Could not read boot mode from ESX host '$($VMHost.Name)': $($_.Exception.Message)" }
        }
        $biosComparison = Get-VcfUpgradePrecheckEsxBiosCertificationComparison -ServerRow $server.BiosRow -Source $sourceRelease -Destination $destinationRelease -Installed $installedBios -BootMode $firmwareType
    }
    if ($server.Status -eq 'Certified') {
        $biosResult = Resolve-VcfUpgradePrecheckEsxBiosCompatibility -Vendor $server.Vendor -HostBios $biosVersion -CertifiedBios $server.CertifiedBios -HostBiosRelease $biosRelease
        $biosStatus = $biosResult.Status
        $note = $biosResult.Detail
        $biosRemediation = [String]$biosResult.Remediation
        if ($biosComparison.RequiresUefi) {
            $biosStatus = 'NotListed'
            $biosRemediation = 'Plan the move to UEFI with the server vendor before upgrading ESX.'
        }
        if ($biosStatus -eq 'NotListed') { $hostStatus = 'Warning' }
        if ($biosStatus -eq 'Unknown' -and ($server.Vendor -in @('Dell', 'Hewlett Packard Enterprise') -or
                [String]::IsNullOrWhiteSpace($biosVersion))) {
            $hostStatus = 'Warning'
            $biosRemediation = "Verify the installed BIOS version and confirm support for this server model on ESX $EsxDestinationVersion in the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/search?program=server&persona=live)."
        }
    }

    $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost
    return [PSCustomObject]@{
        HostName            = $VMHost.Name
        HostId              = $identity.HostId
        ClusterName         = Get-VcfUpgradePrecheckVMHostClusterName -VMHost $VMHost
        ClusterId           = $identity.ClusterId
        Status              = $hostStatus
        Vendor              = $hardware.Vendor
        Model               = $hardware.Model
        BiosVersion         = $biosVersion
        CpuModel            = $cpuInfo.CpuSeries
        ServerCompatibility = $server.Status
        BiosCompatibility   = $biosStatus
        Note                = $note
        BiosRemediation     = $biosRemediation
        BiosCertificationComparison = $biosComparison
    }
}
function Write-VcfUpgradePrecheckEsxServerDataGapLog {

    <#
        .SYNOPSIS
        Logs each server make, model and BIOS combination the bundled data could not resolve, so shared logs show what the data set is missing.

        .DESCRIPTION
        Writes one INFO line per distinct combination, prefixed with "ESX server data gap:". Lines carry only hardware
        identifiers (vendor, model, BIOS string, CPU model) and a host count, never host or cluster names. A server the
        Guide lists without the target release is a finding, not a gap, and is not logged.

        .PARAMETER HostRow
        Rows from Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail.

        .PARAMETER EsxDestinationVersion
        The ESX release family the rows were evaluated against.

        .EXAMPLE
        Write-VcfUpgradePrecheckEsxServerDataGapLog -EsxDestinationVersion '9.1' -HostRow $hostRows

        .NOTES
        BIOS gaps are logged even when the server model is certified.
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$HostRow
    )

    $gapRows = @($HostRow | Where-Object { $_.ServerCompatibility -in @('NotListed', 'Unknown') -or $_.BiosCompatibility -in @('NotListed', 'Unknown') })
    $groups = $gapRows | Group-Object -Property { "$($_.ServerCompatibility)|$($_.BiosCompatibility)|$($_.Vendor)|$($_.Model)|$($_.BiosVersion)|$($_.CpuModel)" }
    foreach ($group in $groups) {
        $row = $group.Group[0]
        Write-LogMessage -Type INFO -Message "ESX server data gap: server=$($row.ServerCompatibility) bios=$($row.BiosCompatibility) vendor=`"$($row.Vendor)`" model=`"$($row.Model)`" biosVersion=`"$($row.BiosVersion)`" cpu=`"$($row.CpuModel)`" target=$EsxDestinationVersion hosts=$($group.Count)"
    }
}
function Format-VcfUpgradePrecheckEsxServerGroupSummary {

    <#
        .SYNOPSIS
        Summarizes host rows as one phrase per distinct server model (or model and BIOS version), with the number of hosts each covers.

        .PARAMETER HostRow
        Rows from Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail.

        .PARAMETER IncludeBios
        Adds the BIOS version to the group key and text.

        .PARAMETER Limit
        Most groups to name; the remainder is counted.

        .OUTPUTS
        [String] for example "Dell Inc. PowerEdge R630 on 12 hosts; HPE ProLiant DL380 Gen9 on 2 hosts; and 1 more model".
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$HostRow,
        [Parameter(Mandatory = $false)] [Switch]$IncludeBios,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$Limit = 5
    )

    $groups = @($HostRow | Group-Object -Property { if ($IncludeBios) { "$($_.Vendor) $($_.Model) BIOS $($_.BiosVersion)" } else { "$($_.Vendor) $($_.Model)" } } | ForEach-Object {
            [PSCustomObject]@{ Text = "$($_.Name) on $($_.Count) host$(if ($_.Count -ne 1) { 's' })"; HostCount = $_.Count }
        } | Sort-Object -Property @{ Expression = 'HostCount'; Descending = $true }, Text)
    $named = @($groups | Select-Object -First $Limit | ForEach-Object { $_.Text })
    if ($groups.Count -gt $Limit) { $named += "and $($groups.Count - $Limit) more $(if ($IncludeBios) { 'combination' } else { 'model' })$(if ($groups.Count - $Limit -ne 1) { 's' })" }
    return $named -join '; '
}
function Resolve-VcfUpgradePrecheckEsxServerCompatibilityOutcome {

    <#
        .SYNOPSIS
        Rolls per-host server compatibility findings up to one vCenter status and detail message.

        .DESCRIPTION
        Preserves physical-host findings and returns Skipped when all hosts are lab systems.

        .PARAMETER HostDetail
        Output of Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail for every host in the vCenter.

        .PARAMETER EsxDestinationVersion
        The ESX release family evaluated, for the message text.

        .PARAMETER SnapshotStale
        Downgrades Fail to Warning, for the vCenter and for each host, because a snapshot that old or undated cannot support a blocking verdict.

        .OUTPUTS
        [PSCustomObject] with Status ('Pass', 'Warning', 'Fail' or 'Skipped'), Detail, Remediation and HostDetails (problem hosts first).

        .EXAMPLE
        Resolve-VcfUpgradePrecheckEsxServerCompatibilityOutcome -HostDetail $hostRows -EsxDestinationVersion '9.1'

        .NOTES
        Skipped hosts remain visible in host details but are excluded from the evaluated count.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$HostDetail,
        [Parameter(Mandatory = $false)] [Switch]$SnapshotStale
    )

    $sortRank = @{ NotCertified = 0; NotListed = 1; Unknown = 1; Certified = 2; NotEvaluated = 3 }
    if ($SnapshotStale) {
        $HostDetail = @($HostDetail | ForEach-Object { if ($_.Status -eq 'Fail') { $row = $_.PSObject.Copy(); $row.Status = 'Warning'; $row } else { $_ } })
    }
    $sorted = @($HostDetail | Sort-Object -Property @{ Expression = { $sortRank[$_.ServerCompatibility] } }, @{ Expression = { if ($_.BiosCompatibility -eq 'NotListed' -or $_.Status -eq 'Warning') { 0 } else { 1 } } }, HostName)
    $notCertified = @($sorted | Where-Object { $_.ServerCompatibility -eq 'NotCertified' })
    $notListed = @($sorted | Where-Object { $_.ServerCompatibility -in @('NotListed', 'Unknown') })
    $biosNotListed = @($sorted | Where-Object { $_.BiosCompatibility -eq 'NotListed' })
    $biosUnverified = @($sorted | Where-Object { $_.BiosCompatibility -eq 'Unknown' -and $_.Status -eq 'Warning' })
    $skipped = @($sorted | Where-Object { $_.Status -eq 'Skipped' })
    $evaluatedCount = $sorted.Count - $skipped.Count

    $status = 'Pass'
    if ($skipped.Count -gt 0 -and $evaluatedCount -eq 0) { $status = 'Skipped' }
    $remediation = [System.Collections.Generic.List[String]]::new()
    $detail = ''
    $summary = "Evaluated server make, model and BIOS for $evaluatedCount host$(if ($evaluatedCount -ne 1) { 's' }) against ESX $EsxDestinationVersion."
    if ($skipped.Count -gt 0) { $summary += " Skipped $($skipped.Count) host(s): lab system detected (server vendor VMware, Inc.)." }
    if ($notCertified.Count -gt 0) {
        $status = if ($SnapshotStale) { 'Warning' } else { 'Fail' }
        $remediation.Add("Confirm server support for ESX $EsxDestinationVersion with the server vendor; replace models that are not supported.")
        $detail += " The Compatibility Guide lists the server model without ESX ${EsxDestinationVersion}: $(Format-VcfUpgradePrecheckEsxServerGroupSummary -HostRow $notCertified)."
        if ($SnapshotStale) { $detail += ' This result is a warning, not a failure, because the bundled Compatibility Guide data is more than 14 days old or undated; confirm in the Compatibility Guide.' }
    }
    if ($notListed.Count -gt 0) {
        if ($status -eq 'Pass') { $status = 'Warning' }
        $remediation.Add("Look up unmatched server models in the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/search?program=server&persona=live) for ESX $EsxDestinationVersion.")
        $detail += " Not matched in the bundled Compatibility Guide data: $(Format-VcfUpgradePrecheckEsxServerGroupSummary -HostRow $notListed). Confirm them in the Compatibility Guide."
    }
    if ($biosNotListed.Count -gt 0) {
        if ($status -eq 'Pass') { $status = 'Warning' }
        $biosActions = @($biosNotListed | ForEach-Object { if ($_.BiosRemediation) { $_.BiosRemediation } else { 'Update the BIOS to a certified version using the server vendor''s supported update procedure.' } } | Select-Object -Unique)
        $biosFinding = if (@($biosActions | Where-Object { $_ -notlike 'Update the BIOS*' }).Count -eq 0) { 'BIOS update required' } else { 'BIOS not certified' }
        $detail += " ${biosFinding}: $(Format-VcfUpgradePrecheckEsxServerGroupSummary -HostRow $biosNotListed -IncludeBios)."
        foreach ($action in $biosActions) { $remediation.Add($action) }
        $remediation.Add("Use a BIOS version certified for the server model and ESX $EsxDestinationVersion in the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/search?program=server&persona=live).")
    }
    if ($biosUnverified.Count -gt 0) {
        if ($status -eq 'Pass') { $status = 'Warning' }
        $detail += " BIOS compatibility is unverified for $($biosUnverified.Count) host(s)."
        foreach ($action in @($biosUnverified.BiosRemediation | Where-Object { $_ } | Select-Object -Unique)) {
            $remediation.Add($action)
        }
    }
    $detail = "$($detail.Trim()) $summary".Trim()
    if ($status -in @('Warning', 'Fail')) { $detail += ' Expand a host to see the affected fields and certified versions.' }

    return [PSCustomObject]@{ Status = $status; Detail = $detail; HostDetails = $sorted; Remediation = $remediation -join ' ' }
}
function Test-VcfEsxServerCompatibility {

    <#
        .SYNOPSIS
        Checks every ESX host's server make, model and BIOS version against the Broadcom Compatibility Guide for the target ESX release.

        .DESCRIPTION
        Matches each host's vendor and model against the bundled Compatibility Guide server snapshot, entirely offline,
        using exact model equality after vendor aliasing (see Resolve-VcfUpgradePrecheckEsxServerCompatibility).
        Hosts reporting server vendor 'VMware, Inc.' are skipped as lab systems with virtual hardware.

        Reports 'Fail' for a vCenter domain when a host's server model is in the Guide but no entry lists the target
        release. Reports 'Warning' when a model cannot be matched in the bundled data (never a guessed Pass or Fail), or
        when a host BIOS is below or between the certified versions. A BIOS newer than the highest certified version
        passes, matching how vCenter treats a newer vendor update. Reports 'Error' when a vCenter connection fails.
        Results are returned per domain using New-VcfUpgradePrecheckPerDomainResult.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must be connected to SDDC Manager.

        .PARAMETER DisplayName
        Optional display name for the check. If omitted, defaults to the catalog display name for 'esx_server_compatibility'.

        .PARAMETER EsxDestinationVersion
        The ESX release family to evaluate against, for example '9.0' or '9.1'. Defaults to '9.1'.

        .PARAMETER VcfDestinationRelease
        Optional selected VCF destination; resolves the ESX target from its release metadata.

        .EXAMPLE
        Test-VcfEsxServerCompatibility -Context $context -EsxDestinationVersion '9.1'

        .OUTPUTS
        [PSObject[]] Array of per-domain check result objects created by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion = '9.1',
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_server_compatibility'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area ESX -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $catalogEntry.validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $target = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $EsxDestinationVersion
    if ([String]::IsNullOrWhiteSpace($target)) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -DisplayName $displayName `
            -Detail "Could not resolve the ESX release for VCF $VcfDestinationRelease. Hardware compatibility is unverified." `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    if (-not [String]::IsNullOrWhiteSpace($target)) {
        $targetFamily = ConvertTo-VcfUpgradePrecheckVsanHclReleaseKey -EsxVersion $target
        $EsxDestinationVersion = $target
        if ($targetFamily -match '^\d+\.\d+$') { $EsxDestinationVersion = $targetFamily }
    }

    $snapshotAvailable = @(Get-VcfUpgradePrecheckEsxServerCompatibilityData).Count -gt 0
    $snapshotStale = Test-VcfUpgradePrecheckEsxHardwareSnapshotStale -FileName 'EsxServerCompatibility.json'
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            if (-not $snapshotAvailable) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Skipped'; Detail = 'The bundled server compatibility data is unavailable, so server models were not evaluated.'; HostDetails = @(); HostDetailsLabel = 'Summary' }
            } else {
                Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
                $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $vcenterFqdn)
                if ($hosts.Count -eq 0) {
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = 'No ESX hosts found.'; HostDetails = @(); HostDetailsLabel = 'Summary' }
                } else {
                    Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $vcenterFqdn -VMHost $hosts -Section Platform
                    $hostIndex = 0
                    $hostDetails = @($hosts | ForEach-Object {
                        Get-VcfUpgradePrecheckEsxServerCompatibilityHostDetail -VMHost $_ -EsxDestinationVersion $EsxDestinationVersion -Context $Context
                        $hostIndex++
                        Write-VcfUpgradePrecheckSubProgress -Context $Context -Current $hostIndex -Total $hosts.Count -Label $_.Name
                    })
                    Write-VcfUpgradePrecheckEsxServerDataGapLog -HostRow $hostDetails -EsxDestinationVersion $EsxDestinationVersion
                    $rollup = Resolve-VcfUpgradePrecheckEsxServerCompatibilityOutcome -HostDetail $hostDetails -EsxDestinationVersion $EsxDestinationVersion -SnapshotStale:$snapshotStale
                    [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $rollup.Status; Detail = $rollup.Detail; Remediation = $rollup.Remediation; HostDetails = $rollup.HostDetails; HostDetailsLabel = 'Summary'; SkipReasonTag = if ($rollup.Status -eq 'Skipped') { 'lab system' } else { '' } }
                }
            }
        } catch {
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Error'; Detail = $_.Exception.Message; HostDetails = @(); HostDetailsLabel = 'Summary' }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId -StartedAt $startedAt
}
