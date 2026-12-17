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
#region SddcManifestTargetRelease
function Get-VcfUpgradePrecheckSddcManifest {
    <#
        .SYNOPSIS
        Reads the active LCM manifest from one explicit SDDC Manager SDK connection.
        .DESCRIPTION
        Uses GET /v1/manifests. Does not save a manifest or trigger polling or depot downloads.
        .PARAMETER Connection
        Current manager's connected SDK server; ambient default servers are not used.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcManifest -Connection $context.SddcManagerConnection
        .NOTES
        Installed VCF PowerCLI exposes PublishedDate as an ISO 8601 string.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Connection)

    return Invoke-VcfGetManifest -Server @($Connection) -ErrorAction Stop
}
function Get-VcfUpgradePrecheckManifestAge {
    <#
        .SYNOPSIS
        Reports when the manifest was published and how many days old it is.
        .DESCRIPTION
        Background information only. Returns empty values when the publication date is missing, malformed, timezone-free, or in the future.
        .PARAMETER Manifest
        One active manifest returned by the manager.
        .PARAMETER Now
        Observation time.
        .EXAMPLE
        Get-VcfUpgradePrecheckManifestAge -Manifest $manifest -Now (Get-Date)
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Manifest,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    $text = $Manifest.PublishedDate
    $published = [DateTimeOffset]::MinValue
    $nowUtc = $Now.ToUniversalTime()
    if ($text -isnot [String] -or $text -cnotmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$' -or
        -not [DateTimeOffset]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [Ref]$published) -or
        $published.UtcDateTime -gt $nowUtc) {
        return [PSCustomObject]@{ PublishedUtc = ''; AgeDays = '' }
    }
    return [PSCustomObject]@{
        PublishedUtc = $published.UtcDateTime.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        AgeDays = [Int][Math]::Floor(($nowUtc - $published.UtcDateTime).TotalDays)
    }
}
function ConvertTo-VcfUpgradePrecheckReleaseFamily {
    <#
        .SYNOPSIS
        Reduces a release string to its first three numeric segments.
        .DESCRIPTION
        '9.1.1.0.25713928', '9.1.1.0400' and '9.1.1' all reduce to '9.1.1'. Anything without three leading numeric segments returns an empty string.
        .PARAMETER Version
        Release or component version string.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckReleaseFamily -Version '9.1.1.0.25713928'
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [AllowEmptyString()] [AllowNull()] [String]$Version)

    if ($Version -cmatch '\A([0-9]+)\.([0-9]+)\.([0-9]+)(?:[.-]|\z)') { return "$([Int]$Matches[1]).$([Int]$Matches[2]).$([Int]$Matches[3])" }
    return ''
}
function Get-VcfUpgradePrecheckManifestSddcManagerRelease {
    <#
        .SYNOPSIS
        Lists the SDDC Manager release published by each VCF release in a manifest.
        .DESCRIPTION
        Reads the SDDC_MANAGER entry of each release's BOM. A release without exactly one parseable SDDC_MANAGER entry is skipped. A manifest without a releases list throws.
        .PARAMETER Manifest
        Active manifest returned by the manager.
        .EXAMPLE
        Get-VcfUpgradePrecheckManifestSddcManagerRelease -Manifest $manifest
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Manifest)

    if ($null -eq $Manifest.Releases) { throw [System.InvalidOperationException]::new('Manifest has no releases list.') }
    $found = [Collections.Generic.List[PSCustomObject]]::new()
    foreach ($release in @($Manifest.Releases)) {
        $entries = @($release.Bom | Where-Object { $_.Name -ceq 'SDDC_MANAGER' })
        if ($entries.Count -ne 1) { continue }
        $family = ConvertTo-VcfUpgradePrecheckReleaseFamily -Version ([String]$entries[0].Version)
        if (-not $family) { continue }
        $found.Add([PSCustomObject]@{ Family = $family; VcfRelease = [String]$release.Version; SddcManagerVersion = [String]$entries[0].Version })
    }
    return $found.ToArray()
}
function Resolve-VcfUpgradePrecheckManifestTargetFamily {
    <#
        .SYNOPSIS
        Resolves the selected VCF target release to its major.minor.patch family.
        .DESCRIPTION
        'latest' resolves to the newest SDDC Manager release in the shipped Interop Matrix snapshot, the same source the target release selector lists. Returns an empty string when the selection cannot be resolved.
        .PARAMETER VcfDestinationRelease
        A release family or full release such as '9.1.1', or 'latest'.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckManifestTargetFamily -VcfDestinationRelease 'latest'
    #>
    [CmdletBinding()]
    [OutputType([String])]
    Param ([Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease)

    if ($VcfDestinationRelease -ceq 'latest') {
        $newest = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family 'latest'
        if ([String]::IsNullOrEmpty($newest)) { return '' }
        return ConvertTo-VcfUpgradePrecheckReleaseFamily -Version $newest
    }
    return ConvertTo-VcfUpgradePrecheckReleaseFamily -Version $VcfDestinationRelease
}
function Test-VcfSddcManifestTargetRelease {
    <#
        .SYNOPSIS
        Checks that the active manifest lists the selected SDDC Manager target release.
        .DESCRIPTION
        Lists all manifest builds whose first three SDDC Manager version segments match the selected VCF target release. Warns when a readable manifest lacks the selected target. Unreadable manifests and unresolvable targets report Fail. Reports the manifest publication date and age as background columns that never change the status. Uses one read-only request bound to the current SDDC Manager.
        .PARAMETER Context
        Current manager identity and SDK connection.
        .PARAMETER DisplayName
        Optional friendly display name.
        .PARAMETER VcfDestinationRelease
        Release family (for example '9.1.1') or 'latest', the newest family the target release selector offers.
        .EXAMPLE
        Test-VcfSddcManifestTargetRelease -Context $context -VcfDestinationRelease '9.1.0'
        .NOTES
        Available in VCF 5.x and VCF 9; requires no root credentials or depot internet access.
    #>
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = '',
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = $Script:VcfUpgradePrecheckDefaultDestinationRelease
    )

    $startedAt = Get-Date
    $arguments = @{ CheckId = 'sddc_manifest_target_release'; TargetComponent = [String]$Context.SddcManagerFqdn; StartedAt = $startedAt; DisplayName = $DisplayName }
    try {
        if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) {
            throw [System.InvalidOperationException]::new('A single manager connection is required.')
        }
        $family = Resolve-VcfUpgradePrecheckManifestTargetFamily -VcfDestinationRelease $VcfDestinationRelease
        if (-not $family) {
            return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception "Could not resolve the VCF target release '$VcfDestinationRelease'. Choose a listed target release and rerun." -CompletedAt (Get-Date)
        }
        $manifests = @(Get-VcfUpgradePrecheckSddcManifest -Connection $Context.SddcManagerConnection)
        if ($manifests.Count -ne 1) { throw [System.InvalidOperationException]::new('Expected exactly one active manifest.') }
        $published = @(Get-VcfUpgradePrecheckManifestSddcManagerRelease -Manifest $manifests[0])
        $matchingBuilds = @($published | Where-Object { $_.Family -ceq $family } |
            Sort-Object -Property SddcManagerVersion, VcfRelease -Unique)
        $age = Get-VcfUpgradePrecheckManifestAge -Manifest $manifests[0] -Now (Get-Date)
        $status = if ($matchingBuilds.Count) { 'Pass' } else { 'Warning' }
        $rowBuilds = $matchingBuilds
        if ($rowBuilds.Count -eq 0) { $rowBuilds = @($null) }
        $sequence = [String]$manifests[0].SequenceNumber
        $rows = foreach ($build in $rowBuilds) {
            [PSCustomObject]@{
                Component = 'SDDC Manager'; TargetRelease = $family; ManifestVcfRelease = [String]$build.VcfRelease
                ManifestSddcManagerVersion = [String]$build.SddcManagerVersion; ManifestSequence = $sequence
                ManifestPublishedUtc = $age.PublishedUtc; ManifestAgeDays = $age.AgeDays; Status = $status
            }
        }
        $detail = if ($matchingBuilds.Count -eq 1) {
            "The active manifest lists SDDC Manager release $($matchingBuilds[0].SddcManagerVersion) for target $family."
        } else {
            "The active manifest lists $($matchingBuilds.Count) release records for target $family. The table shows their SDDC Manager and VCF versions."
        }
        if ($age.PublishedUtc) { $detail += " The manifest was published $($age.PublishedUtc) ($($age.AgeDays) days ago)." }
        if ($matchingBuilds.Count -eq 0) { $detail = "The active manifest does not list an SDDC Manager release for target $family. Refresh the manifest and rerun." }
        return New-VcfUpgradePrecheckResult @arguments -Status $status -Rows @($rows) -Detail $detail -Destination $family -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception 'Could not read one active manifest from this SDDC Manager. Verify its API connection, permissions, and manifest availability.' -CompletedAt (Get-Date)
    }
}
function Test-VcfSddcStaleManagementDomainTarget {

    <#
        .SYNOPSIS
        Detects the stale management domain upgrade target described in Broadcom KB 444168.
        .DESCRIPTION
        Compares the owning SDDC Manager's current management domain release and saved target.
        .PARAMETER Context
        The connected manager's scan context and selected domains.
        .OUTPUTS
        [PSCustomObject] Management domain target comparison.
        .EXAMPLE
        Test-VcfSddcStaleManagementDomainTarget -Context $context
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context
    )

    $result = @{
        CheckId = 'sddc_stale_management_domain_target'; TargetComponent = [String]$Context.SddcManagerFqdn
        EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    try {
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        if (-not $request.ContainsKey('Server')) {
            throw [InvalidOperationException]::new('A scoped SDDC Manager connection is required.')
        }
        $domainPage = Invoke-VcfGetDomains @request -Type MANAGEMENT
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage
        $domains = @($domainPage.Elements)
        $domainId = [Guid]::Empty
        if ($domains.Count -ne 1 -or $domains[0].Type -ne 'MANAGEMENT' -or -not $domains[0].Name -or
            -not [Guid]::TryParse([String]$domains[0].Id, [Ref]$domainId) -or $domainId -eq [Guid]::Empty) {
            throw [IO.InvalidDataException]::new('The management domain identity is incomplete or ambiguous.')
        }
        $domainName = [String]$domains[0].Name
        if ($Context.SelectedDomains -and $domainName -notin $Context.SelectedDomains) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Management domain not selected' -CompletedAt (Get-Date)
        }
        $result.Domain = $domainName
        $result.DomainType = 'MANAGEMENT'
        $id = $domainId.ToString('D')
        $current = Invoke-VcfGetReleases @request -DomainId $id
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $current
        if (@($current.Elements).Count -ne 1) {
            throw [IO.InvalidDataException]::new('The installed management domain release is ambiguous.')
        }
        $versionPattern = '\A\d{1,4}(?:\.\d{1,6}){2,3}(?:[.-]\d{7,10})?\z'
        $sourceText = [String]$current.Elements[0].Version
        if ($sourceText -notmatch $versionPattern) {
            throw [IO.InvalidDataException]::new('The installed management domain version is unavailable.')
        }
        $sourceVersion = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $sourceText
        if ($sourceVersion.Major -ne 9 -or $sourceVersion.Minor -ne 1) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside VCF 9.1' -Detail "The management domain reports installed release $sourceText." -CompletedAt (Get-Date)
        }
        $target = Invoke-VcfGetReleaseByDomain @request -DomainId $id
        if ($target.DomainId -ne $id) {
            throw [IO.InvalidDataException]::new('SDDC Manager returned a target release for a different domain.')
        }
        $targetText = [String]$target.TargetVersion
        $status = 'Pass'
        $detail = 'SDDC Manager reports no saved target release for the management domain.'
        if ($targetText -match $versionPattern) {
            $targetVersion = ConvertTo-VcfUpgradePrecheckSimpleVersion -VersionString $targetText
            $detail = "The saved target $targetText matches or exceeds the installed VCF release $sourceText."
            if ($targetVersion -lt $sourceVersion) {
                $status = 'Fail'
                $result.BlockedUpgradeSteps = @('vCenter', 'NSX')
                $detail = "The saved target $targetText is older than the installed release $sourceText. A stale target can disable plan actions and prevent management domain vCenter and NSX upgrades from starting."
            }
        } elseif ($targetText -or $target.TargetSddcManagerVersion -or $target.Patches -or $target.IsCustomizedBom -ne $false) {
            throw [IO.InvalidDataException]::new('SDDC Manager did not return a comparable target version or an empty target record.')
        }
        $row = [PSCustomObject]@{ Domain = $domainName; DomainId = $id; InstalledVcfRelease = $sourceText; SavedTargetRelease = $targetText; Status = $status }
        return New-VcfUpgradePrecheckResult @result -Status $status -Detail $detail -Rows @($row) -CompletedAt (Get-Date)
    } catch {
        Write-LogMessage -Type DEBUG -Message "Management domain target could not be verified on $($Context.SddcManagerFqdn): $($_.Exception.Message)"
        return New-VcfUpgradePrecheckResult @result -Status Error -Exception 'Could not verify the installed and saved management domain releases on SDDC Manager.' -CompletedAt (Get-Date)
    }
}
function Get-VcfUpgradePrecheckDomainDraftFinding {

    <#
        .SYNOPSIS
        Reads SDDC Manager's release applicability decision for one domain.
        .DESCRIPTION
        Recognizes the documented draft code. A blocked release without a reason remains unverified.
        .PARAMETER DomainId
        ID of the domain owned by this manager.
        .PARAMETER Request
        Scoped SDDC Manager SDK request parameters.
        .EXAMPLE
        Get-VcfUpgradePrecheckDomainDraftFinding -DomainId $domainId -Request $request
        .NOTES
        The related-domain reason uses a domain ID as its first argument.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [Guid]$DomainId,
        [Parameter(Mandatory)] [Hashtable]$Request
    )

    $page = Invoke-VcfGetFutureReleases @Request -DomainId $DomainId.ToString('D')
    Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page -AllowEmpty
    $unverified = [PSCustomObject]@{ Status = 'Warning'; Code = ''; DraftDomainId = ''; Detail = 'Could not verify the draft state from the upgrade eligibility details SDDC Manager returned.' }
    if (@($page.Elements).Count -eq 0) { return $unverified }
    $incomplete = $false
    foreach ($release in @($page.Elements)) {
        $reasons = @($release.ReasonNotApplicable) + @($release.ReasonsNotApplicable)
        $keys = @($reasons | ForEach-Object { $_.MessageKey } | Where-Object { $_ -is [String] -and $_ })
        $legacyReason = [String]$release.NotApplicableReason
        if ($keys -ccontains 'DOMAIN_HAVE_DRAFT_UPDATE' -or $legacyReason -ceq 'DOMAIN_HAVE_DRAFT_UPDATE') {
            return [PSCustomObject]@{
                Status = 'Fail'; Code = 'DOMAIN_HAVE_DRAFT_UPDATE'; DraftDomainId = $DomainId.ToString('D')
                Detail = 'A draft upgrade plan blocks upgrades for this domain.'
            }
        }
        if ($keys -ccontains 'SHARED_DOMAIN_HAVE_DRAFT_UPDATE' -or $legacyReason -ceq 'SHARED_DOMAIN_HAVE_DRAFT_UPDATE') {
            $sharedReason = $reasons | Where-Object MessageKey -CEQ 'SHARED_DOMAIN_HAVE_DRAFT_UPDATE' | Select-Object -First 1
            $arguments = @($sharedReason.Arguments)
            $sharedId = [Guid]::Empty
            $draftDomainId = ''
            if ($arguments.Count -gt 0 -and [Guid]::TryParse([String]$arguments[0], [Ref]$sharedId) -and $sharedId -ne [Guid]::Empty) {
                $draftDomainId = $sharedId.ToString('D')
            }
            return [PSCustomObject]@{
                Status = 'Fail'; Code = 'SHARED_DOMAIN_HAVE_DRAFT_UPDATE'; DraftDomainId = $draftDomainId
                Detail = 'A draft upgrade plan in a shared domain blocks upgrades for this domain.'
            }
        }
        if ($release.ApplicabilityStatus -cne 'APPLICABLE' -and
            ($release.ApplicabilityStatus -cne 'NOT_APPLICABLE' -or $keys.Count -eq 0)) { $incomplete = $true }
    }
    if ($incomplete) { return $unverified }
    return [PSCustomObject]@{ Status = 'Pass'; Code = ''; DraftDomainId = ''; Detail = 'SDDC Manager reports no draft upgrade plan blocking this domain.' }
}
function Test-VcfSddcDomainDraftUpgradePlan {

    <#
        .SYNOPSIS
        Checks whether a draft upgrade plan blocks a VCF 9.1 domain.
        .DESCRIPTION
        Reads release applicability for each selected management or workload domain on the owning manager.
        .PARAMETER Context
        Connected SDDC Manager scan context and selected domains.
        .EXAMPLE
        Test-VcfSddcDomainDraftUpgradePlan -Context $context
        .NOTES
        This check reads upgrade eligibility without opening, editing, or cancelling a plan.
    #>

    [CmdletBinding()]
    [OutputType([PSObject[]])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context
    )

    $common = @{
        CheckId = 'sddc_domain_draft_upgrade_plan'; TargetComponent = [String]$Context.SddcManagerFqdn
        EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    try {
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        if (-not $request.ContainsKey('Server')) { throw [InvalidOperationException]::new('A scoped SDDC Manager connection is required.') }
        $page = Invoke-VcfGetDomains @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $page
        $domains = @($page.Elements | Where-Object { -not $Context.SelectedDomains -or $_.Name -in $Context.SelectedDomains })
        $domainIds = [Collections.Generic.HashSet[Guid]]::new()
        $domainNames = [Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($domain in $domains) {
            $domainId = [Guid]::Empty
            if (-not $domain.Name -or -not $domainNames.Add([String]$domain.Name) -or $domain.Type -notin 'MANAGEMENT', 'VI' -or
                -not [Guid]::TryParse([String]$domain.Id, [Ref]$domainId) -or $domainId -eq [Guid]::Empty -or -not $domainIds.Add($domainId)) {
                throw [IO.InvalidDataException]::new('SDDC Manager returned an incomplete or repeated domain identity.')
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not read the selected SDDC domains ($($_.Exception.GetType().Name))."
        return New-VcfUpgradePrecheckResult @common -Status Error -Detail 'Could not verify the domain inventory. Check the SDDC Manager connection and selected domains.' -CompletedAt (Get-Date)
    }
    if ($domains.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @common -Status Skipped -SkipReasonTag 'No selected domains' -Detail 'SDDC Manager returned no domains in the scan selection.' -CompletedAt (Get-Date)
    }
    foreach ($domain in $domains) {
        try {
            $finding = Get-VcfUpgradePrecheckDomainDraftFinding -DomainId $domain.Id -Request $request
        } catch {
            Write-LogMessage -Type DEBUG -Message "Could not read release applicability for $($domain.Name) ($($_.Exception.GetType().Name))."
            $finding = [PSCustomObject]@{ Status = 'Error'; Code = ''; DraftDomainId = ''; Detail = 'Could not read upgrade eligibility. Check the domain and the SDDC Manager connection, then rerun VCF Upgrade PreCheck.' }
        }
        $row = [PSCustomObject]@{ Domain = [String]$domain.Name; DomainId = [String]$domain.Id; DraftDomainId = $finding.DraftDomainId; ReasonCode = $finding.Code; Status = $finding.Status }
        New-VcfUpgradePrecheckResult @common -Domain $domain.Name -DomainType $domain.Type -Status $finding.Status -Detail $finding.Detail -Rows @($row) -CompletedAt (Get-Date)
    }
}
function Get-VcfUpgradePrecheckSddc912ManifestEvidence {

    <#
        .SYNOPSIS
        Reads the VCF release key and component build for the documented 9.1.2 upgrade path.
        .PARAMETER Connection
        The owning SDDC Manager connection.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddc912ManifestEvidence -Connection $connection
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Connection
    )

    $release = '9.1.2.0'
    $build = '9.1.2.0.25936686'
    $manifestEvidence = 'Unverified'
    try {
        $manifests = @(Get-VcfUpgradePrecheckSddcManifest -Connection $Connection)
        if ($manifests.Count -ne 1 -or $null -eq $manifests[0].Releases) {
            throw [IO.InvalidDataException]::new('Expected one active manifest with release entries.')
        }
        $topLevel = @($manifests[0].Releases | Where-Object Version -CEQ $release)
        if ($topLevel.Count -eq 0) {
            $manifestEvidence = 'Top-level VCF release missing'
        } elseif ($topLevel.Count -eq 1) {
            $component = @(Get-VcfUpgradePrecheckManifestSddcManagerRelease -Manifest $manifests[0] | Where-Object VcfRelease -CEQ $release)
            if ($component.Count -eq 1 -and ($component[0].SddcManagerVersion -replace '-', '.') -ceq $build) {
                $manifestEvidence = 'Release key and component build present'
            } else {
                $manifestEvidence = 'Top-level release present. Component build unverified.'
            }
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify the 9.1.2 manifest entries ($($_.Exception.GetType().Name))."
    }
    return $manifestEvidence
}
function Test-VcfUpgradePrecheckSddc912UpdatePath {
    <#
        .SYNOPSIS
        Warns about the documented 9.1.2 SDDC Manager shortcut failure.
        .DESCRIPTION
        Compares the exact release key and component build in the active manifest.
        .PARAMETER Context
        Connected SDDC Manager context.
        .PARAMETER InstalledVersion
        Observed SDDC Manager source release.
        .PARAMETER ResultArgument
        Common result scope and timing fields.
        .EXAMPLE
        Test-VcfUpgradePrecheckSddc912UpdatePath -Context $context -InstalledVersion '9.1.1.0200.25801071' -ResultArgument $result
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter(Mandatory)] [String]$InstalledVersion,
        [Parameter(Mandatory)] [Hashtable]$ResultArgument
    )

    $release = '9.1.2.0'
    $build = '9.1.2.0.25936686'
    $manifestEvidence = Get-VcfUpgradePrecheckSddc912ManifestEvidence -Connection $Context.SddcManagerConnection
    $row = [PSCustomObject]@{
        'Installed build' = $InstalledVersion; 'VCF release key' = $release; 'Target component build' = $build
        'Manifest evidence' = $manifestEvidence; Status = 'Warning'
    }
    $detail = "The SDDC Manager shortcut can fail because it uses build $build as the manifest release key. This can happen even when the manifest contains both the release key and the build."
    $remediation = 'Run prechecks from the management domain in VCF Operations. Open Build > Lifecycle > Upgrades > VCF Instances. Expand your instance, select its management domain, and choose Upgrades > Run Prechecks. Once the prechecks pass, use Plan Domain Upgrade or Plan Component Upgrade on that page. [Troubleshoot the SDDC Manager compatibility precheck (KB 464005)](https://knowledge.broadcom.com/external/article/464005).'
    if ($manifestEvidence -eq 'Top-level VCF release missing') {
        $remediation += ' For an offline depot, check whether SDDC Manager polls the manifest. [Check manifest polling (KB 457878)](https://knowledge.broadcom.com/external/article/457878).'
    }
    return New-VcfUpgradePrecheckResult @ResultArgument -Status Warning -Rows @($row) -Detail $detail -Remediation $remediation -CompletedAt (Get-Date)
}
function Test-VcfSddcManagerUpdatePrecheckPath {
    <#
        .SYNOPSIS
        Detects the SDDC Manager update paths in Broadcom KBs 455225, 459815, and 464005.
        .DESCRIPTION
        Reads the management domain, its installed manager build, and that manager's advertised update targets.
        .PARAMETER Context
        The connected manager's scan context and selected domains.
        .PARAMETER VcfDestinationRelease
        Selected VCF release, or latest. Without a selection the existing update-inventory assessment applies.
        .OUTPUTS
        [PSCustomObject] Management domain update-path finding.
        .EXAMPLE
        Test-VcfSddcManagerUpdatePrecheckPath -Context $context
        .NOTES
        The VCF Instances component upgrade plan is separate from a saved Fleet Lifecycle plan.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [PSObject]$Context,
        [Parameter()] [String]$VcfDestinationRelease = ''
    )

    $managerFqdn = ([String]$Context.SddcManagerFqdn).TrimEnd('.')
    $result = @{
        CheckId = 'sddc_manager_update_precheck_path'; TargetComponent = $managerFqdn
        EnvironmentType = 'VCF9.1'; StartedAt = Get-Date
    }
    try {
        $request = Get-VcfUpgradePrecheckSddcManagerRequestParameter -Context $Context
        if (-not $request.ContainsKey('Server') -or -not $managerFqdn) {
            throw [InvalidOperationException]::new('A scoped SDDC Manager connection is required.')
        }
        $domainPage = Invoke-VcfGetDomains @request -Type MANAGEMENT
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $domainPage
        $domains = @($domainPage.Elements)
        $domainId = [Guid]::Empty
        if ($domains.Count -ne 1 -or $domains[0].Type -ne 'MANAGEMENT' -or -not $domains[0].Name -or
            -not [Guid]::TryParse([String]$domains[0].Id, [Ref]$domainId) -or $domainId -eq [Guid]::Empty) {
            throw [IO.InvalidDataException]::new('The management domain identity is incomplete or ambiguous.')
        }
        $domain = $domains[0]
        if ($Context.SelectedDomains -and $domain.Name -notin $Context.SelectedDomains) {
            return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Management domain not selected' -CompletedAt (Get-Date)
        }
        $result.Domain = $domain.Name
        $result.DomainType = 'MANAGEMENT'
        $managerPage = Invoke-VcfGetSddcManagers @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $managerPage
        $domainIdText = $domainId.ToString('D')
        $managers = @($managerPage.Elements | Where-Object {
            ([String]$_.Fqdn).TrimEnd('.') -eq $managerFqdn -and $_.Domain.Id -eq $domainIdText
        })
        if ($managers.Count -ne 1) { throw [IO.InvalidDataException]::new('SDDC Manager inventory does not identify one owning manager.') }
        $installed = [String]$managers[0].Version
        if ($installed -notmatch '\A\d+\.\d+\.\d+(?:\.\d+)?(?:[.-]\d{7,10})?\z') {
            throw [IO.InvalidDataException]::new('Could not verify the installed SDDC Manager build.')
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify the installed SDDC Manager build on $managerFqdn ($($_.Exception.GetType().Name))."
        return New-VcfUpgradePrecheckResult @result -Status Warning -Detail 'Unverified. Check the SDDC Manager connection and confirm the installed build.' -CompletedAt (Get-Date)
    }

    if ($installed.Replace('-', '.') -in '9.1.1.0200', '9.1.1.0200.25801071' -and $VcfDestinationRelease) {
        $target = $VcfDestinationRelease
        if ($target -eq 'latest') { $target = Resolve-VcfUpgradePrecheckManifestTargetFamily -VcfDestinationRelease $target }
        if ($target -in '9.1.2', '9.1.2.0', '9.1.2.0.25936686') {
            return Test-VcfUpgradePrecheckSddc912UpdatePath -Context $Context -InstalledVersion $installed -ResultArgument $result
        }
    }

    $affectedSource = '9.1.1.0.25713928'
    $affectedTarget = '9.1.1.0200.25801071'
    $targetRelease = '9.1.1.0200'
    $workflow = 'a component upgrade plan'
    $kb = '459815'
    if ($installed -in @('9.1.1', '9.1.1.0')) {
        return New-VcfUpgradePrecheckResult @result -Status Warning -Detail "SDDC Manager reports $installed without a build number. Check whether it is build $affectedSource before using the update shortcut." -CompletedAt (Get-Date)
    }
    if ($installed -match '\A9\.1\.0\.0400(?:[.-]\d{7,10})?\z') {
        $affectedTarget = '9.1.1.0.25713928'
        $targetRelease = '9.1.1.0'
        $workflow = 'a domain or component upgrade plan'
        $kb = '455225'
    } elseif ($installed.Replace('-', '.') -ne $affectedSource) {
        return New-VcfUpgradePrecheckResult @result -Status Skipped -SkipReasonTag 'Outside affected build' -Detail "SDDC Manager $installed is outside the source builds documented in KBs 455225 and 459815." -CompletedAt (Get-Date)
    }

    $row = [PSCustomObject]@{
        'Installed build' = $installed; 'KB target build' = $affectedTarget; 'Advertised target' = ''; 'Target applicability' = ''; Status = 'Warning'
    }
    try {
        $targetPage = Invoke-VcfGetSddcManagerUpgradables @request
        Assert-VcfUpgradePrecheckSddcInventoryPage -Page $targetPage -AllowEmpty
        $detail = "SDDC Manager runs the affected build. Its update inventory does not list $affectedTarget. If you select that target, use $workflow. See KB $kb."
        $targetVersions = @($affectedTarget, $targetRelease)
        if ($kb -eq '455225') { $targetVersions += '9.1.1' }
        $matchesTarget = @($targetPage.Elements | Where-Object { ([String]$_.Version).Replace('-', '.') -in $targetVersions })
        if ($matchesTarget.Count -gt 1) {
            throw [IO.InvalidDataException]::new('SDDC Manager returned ambiguous update targets.')
        }
        if ($matchesTarget.Count -eq 1) {
            $row.'Advertised target' = [String]$matchesTarget[0].Version
            $row.'Target applicability' = [String]$matchesTarget[0].ApplicabilityStatus
            $detail = "The SDDC Manager update shortcut can fail when running prechecks for $affectedTarget. In VCF Operations, use $workflow and run its prechecks. See KB $kb."
            if ($row.'Advertised target'.Replace('-', '.') -ne $affectedTarget) {
                $detail = "SDDC Manager lists $($row.'Advertised target') without a build number. Use $workflow if the build matches KB ${kb}."
            }
        }
    } catch {
        $detail = "SDDC Manager runs the affected build. The patch list is unverified. Use $workflow if the target is $affectedTarget. See KB $kb."
        Write-LogMessage -Type DEBUG -Message "Could not verify SDDC Manager update targets on $managerFqdn ($($_.Exception.GetType().Name))."
    }
    return New-VcfUpgradePrecheckResult @result -Status Warning -Rows @($row) -Detail $detail -CompletedAt (Get-Date)
}
#endregion
