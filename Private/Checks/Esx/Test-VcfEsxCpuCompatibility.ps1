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
#region ESX CPU compatibility
function Test-VcfEsxCpuCompatibility {

    <#
        .SYNOPSIS
        Checks CPU compatibility for every ESX host across the selected vCenters.

        .DESCRIPTION
        Assesses CPU series against the bundled Compatibility Guide and KB 318697 snapshots
        for the selected ESX destination. Unlisted or discontinued CPUs fail; deprecated
        CPUs warn. Unknown CPUs require review. Platform evidence is shared with server
        and IO compatibility checks without collecting network or storage devices.
        Returns one result per domain and optionally exports CPU findings as JSON.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must be connected to SDDC Manager. May contain ReportDirectoryPath
        for JSON report export.

        .PARAMETER DisplayName
        Optional display name for the check. If omitted, defaults to the display name specified in the
        precheck catalog entry for 'esx_hardware_detail'.

        .PARAMETER EsxDestinationVersion
        The ESX release family to flag CPU compatibility against, e.g. '9.0' or '9.1'. Defaults to
        '9.1', the newest release the shipped CPU compatibility snapshot covers.

        .PARAMETER VcfDestinationRelease
        Optional selected VCF destination; resolves the CPU target from its ESX release metadata.

        .PARAMETER MaxConcurrentHosts
        Maximum concurrent platform collectors (1-50), default 10. CPU assessment uses the
        existing session and shared checkpoint dispatcher without starting additional workers.

        .EXAMPLE
        Test-VcfEsxCpuCompatibility -Context $context -EsxDestinationVersion '9.1'

        .NOTES
        The stable esx_hardware_detail check ID preserves saved selections and recovery records.

        .OUTPUTS
        [PSObject[]] Array of per-domain check result objects created by New-VcfUpgradePrecheckPerDomainResult.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion = '9.1',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$MaxConcurrentHosts = 10,
        [Parameter()] [AllowEmptyString()] [String]$VcfDestinationRelease = ''
    )

    $startedAt = Get-Date
    $checkId = 'esx_hardware_detail'
    $catalogEntry = (Get-VcfUpgradePrecheckCatalog)[$checkId]
    $displayName = if ([String]::IsNullOrEmpty($DisplayName)) { $catalogEntry.displayName } else { $DisplayName }
    $validationCriteria = $catalogEntry.validationCriteria

    try {
        $vcenterFqdns = Get-VcfUpgradePrecheckExecutionVCenterFqdn -Context $Context
    } catch {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Area ESX -Status Error `
            -Exception $_.Exception.Message -ValidationCriteria $validationCriteria -StartedAt $startedAt -CompletedAt (Get-Date) -DisplayName $displayName
    }

    $cpuTarget = Resolve-VcfUpgradePrecheckEsxBootStorageTarget -Context $Context -Destination $VcfDestinationRelease -EsxVersion $EsxDestinationVersion
    if ([String]::IsNullOrWhiteSpace($cpuTarget)) {
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Warning -DisplayName $displayName `
            -Detail "Could not resolve the ESX release for VCF $VcfDestinationRelease. Hardware compatibility is unverified." `
            -StartedAt $startedAt -CompletedAt (Get-Date)
    }
    if (-not [String]::IsNullOrWhiteSpace($cpuTarget)) {
        $cpuFamily = [Regex]::Match($cpuTarget, '^\d+\.\d+').Value
        $EsxDestinationVersion = if ($cpuFamily) { $cpuFamily } else { $cpuTarget }
    }
    $cpuIssueSortRank = @{ NotListed = 0; Discontinued = 0; Deprecated = 1; Unknown = 2; Compatible = 3; None = 3 }
    $outcomes = foreach ($vcenterFqdn in $vcenterFqdns) {
        $iterationStartedAt = Get-Date
        $outcome = try {
            Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenterFqdn
            $hostInventoryStartedAt = Get-Date
            $hosts = @(Get-VcfUpgradePrecheckVMHostInventory -Context $Context -Server $vcenterFqdn)
            $hostInventoryMs = ((Get-Date) - $hostInventoryStartedAt).TotalMilliseconds
            Write-LogMessage -Type DEBUG -Message "[$vcenterFqdn] Host inventory returned $($hosts.Count) host(s) in $(Format-VcfUpgradePrecheckDuration -Milliseconds $hostInventoryMs)."
            if ($hosts.Count -eq 0) {
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Fail'; Detail = 'No ESX hosts found.'; HostDetails = @(); HostDetailsLabel = 'Summary' }
            } else {
                Initialize-VcfUpgradePrecheckHostHardwareCache -Context $Context -VCenterFqdn $vcenterFqdn -VMHost $hosts -MaxConcurrentHosts $MaxConcurrentHosts -Section Platform
                $hostDetails = @(Invoke-VcfUpgradePrecheckPerHostParallel -Context $Context -VCenterFqdn $vcenterFqdn -WorkItem $hosts `
                    -CommandName 'Get-VcfUpgradePrecheckEsxHostCpuCompatibility' -CommandParameters @{ Context = $Context; EsxDestinationVersion = $EsxDestinationVersion } `
                    -WorkItemParameterName VMHost -MaxConcurrentHosts 1)

                $reportPath = $null
                if ($Context.ReportDirectoryPath) {
                    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
                    $reportPath = Join-Path -Path $Context.ReportDirectoryPath -ChildPath "esx-cpu-compatibility-report-$timestamp.json"
                    $report = @{
                        GeneratedAt = Get-Date -Format 'o'
                        VCenter     = $vcenterFqdn
                        Hosts       = $hostDetails
                    }
                    $json = $null
                    foreach ($depth in @(5, 3, 2)) {
                        try {
                            $json = $report | ConvertTo-Json -Depth $depth -ErrorAction Stop
                            break
                        }
                        catch {
                            if ($depth -eq 2) {
                                throw $_
                            }
                        }
                    }
                    $json | Set-Content -LiteralPath $reportPath -Encoding utf8
                }

                $detail = "Evaluated CPU compatibility for $($hostDetails.Count) host$(if ($hostDetails.Count -ne 1) { 's' })."
                if ($reportPath) { $detail += " CPU compatibility report: $reportPath" }

                $sortedHostDetails = @($hostDetails | Sort-Object -Property `
                    @{ Expression = { [Math]::Min($cpuIssueSortRank[$_.CpuCompatibility], $cpuIssueSortRank[$_.CpuDeprecationStatus]) } }, HostName)

                $notListedHosts = @($sortedHostDetails | Where-Object { $_.CpuCompatibility -eq 'NotListed' })
                $discontinuedHosts = @($sortedHostDetails | Where-Object { $_.CpuDeprecationStatus -eq 'Discontinued' })
                $deprecatedHosts = @($sortedHostDetails | Where-Object { $_.CpuDeprecationStatus -eq 'Deprecated' })

                $status = 'Pass'
                $unverified = @($sortedHostDetails | Where-Object { $_.CpuCompatibility -eq 'Unknown' -and $_.Status -notin @('Skipped', 'Error') })
                if ($unverified.Count -gt 0) {
                    $status = 'Warning'
                    $detail += " Could not verify CPU compatibility for $($unverified.Count) host(s) against ESX $EsxDestinationVersion."
                }
                if ($notListedHosts.Count -gt 0) {
                    $status = 'Fail'
                    $detail += " $($notListedHosts.Count) hosts have CPUs absent from the Compatibility Guide for ESX ${EsxDestinationVersion}: $(($notListedHosts | ForEach-Object { $_.HostName }) -join ', ')."
                }
                if ($discontinuedHosts.Count -gt 0) {
                    $status = 'Fail'
                    $detail += " $($discontinuedHosts.Count) host$(if ($discontinuedHosts.Count -ne 1) { 's' }) with a CPU discontinued for ESX $EsxDestinationVersion`: $(($discontinuedHosts | ForEach-Object { $_.HostName }) -join ', ')."
                }
                if ($deprecatedHosts.Count -gt 0) {
                    if ($status -eq 'Pass') { $status = 'Warning' }
                    $detail += " Hosts with deprecated CPUs ($($deprecatedHosts.Count)): $(($deprecatedHosts | ForEach-Object { $_.HostName }) -join ', '). These CPU series remain supported on ESX $EsxDestinationVersion when the server model is listed for that release in the Broadcom Compatibility Guide. Support for these series will be discontinued in future versions. See [KB 318697](https://knowledge.broadcom.com/external/article/318697)."
                }

                if ('Error' -in $hostDetails.Status -and $status -ne 'Fail') { $status = 'Error' }
                $collectionErrors = @($hostDetails | Where-Object Status -EQ 'Error')
                if ($collectionErrors.Count -gt 0) { $detail = "Retrieved CPU evidence for $($hostDetails.Count - $collectionErrors.Count) of $($hostDetails.Count) hosts. $($collectionErrors.Count) host(s) have incomplete CPU collection; see their Error details." }
                [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = $status; Detail = $detail; HostDetails = $sortedHostDetails; HostDetailsLabel = 'Summary' }
            }
        } catch {
            [PSCustomObject]@{ VCenterFqdn = $vcenterFqdn; Status = 'Error'; Detail = $_.Exception.Message; HostDetails = @(); HostDetailsLabel = 'Summary' }
        }
        $outcome | Add-Member -NotePropertyName StartedAt -NotePropertyValue $iterationStartedAt -Force
        $outcome | Add-Member -NotePropertyName CompletedAt -NotePropertyValue (Get-Date) -Force
        $outcome
    }

    return New-VcfUpgradePrecheckPerDomainResult -Context $Context -PerVCenterOutcome $outcomes -CheckId $checkId `
        -StartedAt $startedAt
}
function Get-VcfUpgradePrecheckEsxHostCpuCompatibility {

    <#
        .SYNOPSIS
        Assesses CPU compatibility and support lifecycle for a single ESX host.

        .DESCRIPTION
        Reads CPU series and core count from shared Platform inventory and resolves compatibility
        and deprecation independently against the selected ESX release. Returns host and cluster
        identity with CPU findings only.

        .PARAMETER VMHost
        A VMHost inventory object retrieved via Get-VcfUpgradePrecheckVMHostInventory.

        .PARAMETER Context
        Scan context owning the shared Platform inventory.

        .PARAMETER EsxDestinationVersion
        The ESX release family to flag CPU compatibility against, e.g. '9.0' or '9.1'.

        .EXAMPLE
        Get-VcfUpgradePrecheckEsxHostCpuCompatibility -Context $context -VMHost $vmHost

        .NOTES
        Supervised scans reuse committed Platform JSON across checks and retries.

        .OUTPUTS
        [PSCustomObject] Host and cluster identity, CPU series, core count and CPU verdicts.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$EsxDestinationVersion = '9.1',
        [Parameter(Mandatory = $true)] [PSObject]$VMHost
    )

    $platform = Get-VcfUpgradePrecheckHostPlatformInventory -Context $Context -VMHost $VMHost
    $cpuInfo = $platform.Cpu
    $cpuCompatibility = Resolve-VcfUpgradePrecheckEsxCpuCompatibility -CpuModel $cpuInfo.CpuSeries -EsxVersion $EsxDestinationVersion
    $cpuDeprecation = Resolve-VcfUpgradePrecheckEsxCpuDeprecationStatus -CpuModel $cpuInfo.CpuSeries -EsxVersion $EsxDestinationVersion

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

    $identity = Get-VcfUpgradePrecheckVMHostReportIdentity -VMHost $VMHost
    $result = [PSCustomObject]@{
        HostName                      = $VMHost.Name
        HostId                        = $identity.HostId
        ClusterName                   = $cluster
        ClusterId                     = $identity.ClusterId
        CpuSeries                     = $cpuInfo.CpuSeries
        CpuCores                      = $cpuInfo.TotalCores
        CpuCompatibility              = $cpuCompatibility.Status
        CpuCompatibilityMatchedSeries = $cpuCompatibility.MatchedSeries
        CpuDeprecationStatus          = $cpuDeprecation.Status
        CpuDeprecationMatchedSeries   = $cpuDeprecation.MatchedSeries
    }

    return $result
}
#endregion ESX CPU compatibility
