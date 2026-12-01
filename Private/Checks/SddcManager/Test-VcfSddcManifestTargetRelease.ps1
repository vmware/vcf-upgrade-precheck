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
        Passes when a manifest release carries an SDDC Manager build whose first three version segments match the selected VCF target release. Fails when the manifest is readable but lists none. Unreadable manifests and unresolvable targets report Fail. Reports the manifest publication date and age as background columns that never change the status. Uses one read-only request bound to the current SDDC Manager.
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
        $match = $published | Where-Object { $_.Family -ceq $family } | Select-Object -Last 1
        $age = Get-VcfUpgradePrecheckManifestAge -Manifest $manifests[0] -Now (Get-Date)
        $row = [PSCustomObject]@{
            Component = 'SDDC Manager'; TargetRelease = $family; ManifestVcfRelease = [String]$match.VcfRelease
            ManifestSddcManagerVersion = [String]$match.SddcManagerVersion; ManifestSequence = [String]$manifests[0].SequenceNumber
            ManifestPublishedUtc = $age.PublishedUtc; ManifestAgeDays = $age.AgeDays
            Status = $(if ($match) { 'Pass' } else { 'Fail' })
        }
        $detail = "The active manifest lists SDDC Manager release $($match.SddcManagerVersion) for target $family."
        if ($age.PublishedUtc) { $detail += " The manifest was published $($age.PublishedUtc) ($($age.AgeDays) days ago)." }
        if (-not $match) { $detail = "The active manifest does not list an SDDC Manager release for target $family. Refresh the manifest and rerun." }
        return New-VcfUpgradePrecheckResult @arguments -Status $row.Status -Rows @($row) -Detail $detail -Destination $family -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception 'Could not read one active manifest from this SDDC Manager. Verify its API connection, permissions, and manifest availability.' -CompletedAt (Get-Date)
    }
}
#endregion
