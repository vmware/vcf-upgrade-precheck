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

#region ReportingFindings

# Static HTML ports of the component-grouped finding renderers in Tools/ui/common.js
# (VcfUpgradePrecheckUI.renderComponentFindings and its config objects), used for the version-alias and
# password-complexity checks so the saved report groups their rows like the downloaded one.

function Get-VcfUpgradePrecheckHtmlFindingConfig {

    <#
        .SYNOPSIS
        Returns the grouping configuration for one component-findings renderer.

        .DESCRIPTION
        Mirrors VcfUpgradePrecheckUI.versionFindingConfig, VcfUpgradePrecheckUI.passwordFindingConfig and
        VcfUpgradePrecheckUI.precheckFindingConfig.

        .PARAMETER Kind
        One of 'Version', 'Password' or 'Precheck'.

        .OUTPUTS
        [Hashtable] with ClassName, NoteKey, AssessmentKey, Noun, PassTitle, StatusLabels, Order
        and BadgeStatus.

        .EXAMPLE
        $config = Get-VcfUpgradePrecheckHtmlFindingConfig -Kind Version
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateSet('Version', 'Password', 'Precheck')] [String]$Kind
    )

    if ($Kind -eq 'Version') {
        return @{
            ClassName     = 'version-findings-results'
            NoteKey       = 'Note'
            AssessmentKey = 'Assessment'
            Noun          = 'Assessments'
            HiddenColumns = @('ResourceId', 'Exemption')
            SortColumn    = 'Target'
            PassTitle     = 'Covered'
            StatusLabels  = @{ Skipped = 'Exempt' }
            Order         = @('Fail', 'Error', 'Warning', 'Skipped', 'Pass')
            BadgeStatus   = @{}
        }
    }
    if ($Kind -eq 'Precheck') {
        return @{
            ClassName     = 'precheck-findings-results'
            NoteKey       = 'Detail'
            AssessmentKey = ''
            Noun          = 'Findings'
            PassTitle     = 'No detail recorded'
            StatusLabels  = @{}
            Order         = @('Fail', 'Error', 'Warning', 'Skipped', 'Pass')
            BadgeStatus   = @{}
        }
    }
    return @{
        ClassName     = 'password-findings-results'
        NoteKey       = 'Detail'
        AssessmentKey = ''
        Noun          = 'Result entries'
        PassTitle     = 'Requirements met'
        StatusLabels  = @{}
        Order         = @('Fail', 'Error', 'Warning', 'Unavailable', 'Informational', 'Skipped', 'Pass')
        BadgeStatus   = @{ Unavailable = 'Warning'; Informational = 'Skipped' }
    }
}
function Format-VcfUpgradePrecheckHtmlFindingBadge {

    <#
        .SYNOPSIS
        Renders a status badge span using the report's cluster-badge classes.

        .PARAMETER Label
        Badge text.

        .PARAMETER Status
        Pass, Warning, Fail, Error or Skipped. Any other value renders as Error, as in the browser.

        .PARAMETER ChipStatus
        Unavailable or Informational. Emitted as data-chip-status so the filter script keeps these
        badges separate from the Warning and Skipped badges that share their CSS class.

        .OUTPUTS
        [String] the span markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlFindingBadge -Label '3 Fail' -Status Fail
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Label,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Status,
        [Parameter(Mandatory = $false)] [ValidateSet('', 'Unavailable', 'Informational')] [String]$ChipStatus = ''
    )

    $badgeClass = @{ Pass = 'compatible'; Warning = 'deprecated'; Fail = 'unsupported'; Error = 'error'; Skipped = 'neutral' }
    $class = if ($badgeClass.ContainsKey($Status)) { $badgeClass[$Status] } else { 'error' }
    $chipAttr = if ($ChipStatus) { ' data-chip-status="' + $ChipStatus.ToLowerInvariant() + '"' } else { '' }
    return '<span class="cluster-badge ' + $class + '"' + $chipAttr + '>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Label) + '</span>'
}
function Get-VcfUpgradePrecheckHtmlFindingRank {

    <#
        .SYNOPSIS
        Returns a status's position in a findings config's severity order.

        .PARAMETER Config
        The hashtable from Get-VcfUpgradePrecheckHtmlFindingConfig.

        .PARAMETER Status
        Row status. Statuses not in the order rank after every listed one.

        .OUTPUTS
        [Int] the zero-based rank.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlFindingRank -Config $config -Status 'Fail'
    #>

    [CmdletBinding()]
    [OutputType([Int])]
    Param (
        [Parameter(Mandatory = $true)] [Hashtable]$Config,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Status
    )

    $index = [Array]::IndexOf([String[]]$Config.Order, $Status)
    if ($index -eq -1) { return $Config.Order.Count }
    return $index
}
function Format-VcfUpgradePrecheckHtmlFindingBadgeSet {

    <#
        .SYNOPSIS
        Renders one leading-space-separated badge per status that has at least one row.

        .PARAMETER Rows
        The rows to count.

        .PARAMETER Config
        The hashtable from Get-VcfUpgradePrecheckHtmlFindingConfig.

        .OUTPUTS
        [String] the concatenated badge markup, or an empty string.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlFindingBadgeSet -Rows $rows -Config $config
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [Hashtable]$Config
    )

    $sb = [System.Text.StringBuilder]::new()
    foreach ($status in $Config.Order) {
        $count = @($Rows | Where-Object { $(if ($_.Status) { [String]$_.Status } else { 'Error' }) -eq $status }).Count
        if ($count -eq 0) { continue }
        $label = if ($Config.StatusLabels.ContainsKey($status)) { $Config.StatusLabels[$status] } else { $status }
        $badgeStatus = if ($Config.BadgeStatus.ContainsKey($status)) { $Config.BadgeStatus[$status] } else { $status }
        $chipStatus = if ($status -in @('Unavailable', 'Informational')) { $status } else { '' }
        $null = $sb.Append(' ').Append((Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$count $label" -Status $badgeStatus -ChipStatus $chipStatus))
    }
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlFindingColumn {

    <#
        .SYNOPSIS
        Lists the table columns shared by every group of one findings result.

        .DESCRIPTION
        First-seen property order across all rows, excluding the Component, assessment, note and
        Status properties (which the grouping already shows) and configured hidden columns,
        with Status appended last.

        .PARAMETER Rows
        All rows of the result.

        .PARAMETER Config
        The hashtable from Get-VcfUpgradePrecheckHtmlFindingConfig.

        .OUTPUTS
        [String[]] the column names.

        .EXAMPLE
        Get-VcfUpgradePrecheckHtmlFindingColumn -Rows $rows -Config $config
    #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [Hashtable]$Config
    )

    $grouped = @('Component', $Config.AssessmentKey, $Config.NoteKey, 'Status')
    if ($Config.ContainsKey('HiddenColumns')) { $grouped += $Config.HiddenColumns }
    $columns = [System.Collections.Generic.List[String]]::new()
    foreach ($row in $Rows) {
        foreach ($name in $row.PSObject.Properties.Name) {
            if ($name -notin $grouped -and -not $columns.Contains($name)) { $columns.Add($name) }
        }
    }
    $columns.Add('Status')
    return $columns.ToArray()
}
function Format-VcfUpgradePrecheckHtmlFindingGroup {

    <#
        .SYNOPSIS
        Renders one status/assessment/note group as a collapsible card with its rows table.

        .PARAMETER Rows
        The rows sharing the group's status, assessment and note.

        .PARAMETER Status
        The group's status.

        .PARAMETER Assessment
        The group's assessment text, or an empty string.

        .PARAMETER Note
        The group's note text, or an empty string.

        .PARAMETER Column
        Columns from Get-VcfUpgradePrecheckHtmlFindingColumn.

        .PARAMETER Config
        The hashtable from Get-VcfUpgradePrecheckHtmlFindingConfig.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlFindingGroup -Rows $rows -Status Fail -Assessment '' -Note 'x' -Column $columns -Config $config
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [String]$Status,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Assessment,
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Note,
        [Parameter(Mandatory = $true)] [String[]]$Column,
        [Parameter(Mandatory = $true)] [Hashtable]$Config
    )

    $title = if ($Note) { $Note } elseif ($Status -eq 'Pass') { $Config.PassTitle } else { 'No detail recorded' }
    $prefix = if ($Assessment) { "${Assessment}: " } else { '' }
    $label = "$($Rows.Count) $([char]0x00D7) $prefix$title"
    if ($Config.ClassName -eq 'password-findings-results') {
        $entryNoun = if ($Rows.Count -eq 1) { 'entry' } else { 'entries' }
        $label = "$($Rows.Count) result ${entryNoun}: $prefix$title"
    }
    $badgeStatus = if ($Config.BadgeStatus.ContainsKey($Status)) { $Config.BadgeStatus[$Status] } else { $Status }
    $chipStatus = if ($Status -in @('Unavailable', 'Informational')) { $Status } else { '' }
    $openAttr = if ((Get-VcfUpgradePrecheckHtmlFindingRank -Config $Config -Status $Status) -le (Get-VcfUpgradePrecheckHtmlFindingRank -Config $Config -Status 'Error')) { ' open' } else { '' }

    $present = @($Column | Where-Object {
        $name = $_
        $name -eq 'Status' -or @($Rows | Where-Object { $null -ne $_.$name -and "$($_.$name)" -ne '' }).Count -gt 0
    })
    $orderedRows = $Rows
    if ($Config.ContainsKey('SortColumn') -and $Config.SortColumn -in $present) {
        $orderedRows = @($Rows | Sort-Object -Stable -Property $Config.SortColumn)
    }
    $compactRows = foreach ($row in $orderedRows) {
        $compact = [Ordered]@{}
        foreach ($name in $present) { $compact[$name] = $row.$name }
        [PSCustomObject]$compact
    }

    return '<details class="host-details"' + $openAttr + '><summary>' + (ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $label) + ' ' +
        (Format-VcfUpgradePrecheckHtmlFindingBadge -Label $Status -Status $badgeStatus -ChipStatus $chipStatus) + '</summary><div class="host-details-body">' +
        (Format-VcfUpgradePrecheckHtmlRowsTable -Rows @($compactRows) -PreserveColumnOrder) + '</div></details>'
}
function Format-VcfUpgradePrecheckHtmlFindingComponent {

    <#
        .SYNOPSIS
        Renders one component's rows as a collapsible block of status/assessment/note groups.

        .PARAMETER Name
        Component name.

        .PARAMETER Rows
        The component's rows.

        .PARAMETER Column
        Columns from Get-VcfUpgradePrecheckHtmlFindingColumn.

        .PARAMETER Config
        The hashtable from Get-VcfUpgradePrecheckHtmlFindingConfig.

        .OUTPUTS
        [String] the details markup.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlFindingComponent -Name 'vCenter' -Rows $rows -Column $columns -Config $config
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter(Mandatory = $true)] [Object[]]$Rows,
        [Parameter(Mandatory = $true)] [String[]]$Column,
        [Parameter(Mandatory = $true)] [Hashtable]$Config
    )

    $errorRank = Get-VcfUpgradePrecheckHtmlFindingRank -Config $Config -Status 'Error'
    $worstRank = ($Rows | ForEach-Object { Get-VcfUpgradePrecheckHtmlFindingRank -Config $Config -Status $(if ($_.Status) { [String]$_.Status } else { 'Error' }) } | Measure-Object -Minimum).Minimum
    $openAttr = if ($worstRank -le $errorRank) { ' open' } else { '' }

    $groups = [Ordered]@{}
    foreach ($row in $Rows) {
        $status = if ($row.Status) { [String]$row.Status } else { 'Error' }
        $assessment = if ($Config.AssessmentKey -and $row.$($Config.AssessmentKey)) { [String]$row.$($Config.AssessmentKey) } else { '' }
        $note = if ($row.$($Config.NoteKey)) { [String]$row.$($Config.NoteKey) } else { '' }
        $key = "$status`0$assessment`0$note"
        if (-not $groups.Contains($key)) {
            $groups[$key] = @{ Status = $status; Assessment = $assessment; Note = $note; Rows = [System.Collections.Generic.List[Object]]::new() }
        }
        $groups[$key].Rows.Add($row)
    }
    $orderedGroups = @($groups.Values | Sort-Object -Stable -Property @{ Expression = { Get-VcfUpgradePrecheckHtmlFindingRank -Config $Config -Status $_.Status } }, @{ Expression = { $_.Assessment } })

    $sb = [System.Text.StringBuilder]::new()
    $null = $sb.Append('<details class="host-cluster-group"').Append($openAttr).Append('><summary>').Append((ConvertTo-VcfUpgradePrecheckHtmlEncoded -Value $Name))
    $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingBadgeSet -Rows $Rows -Config $Config)).Append('</summary><div class="host-cluster-body">')
    foreach ($group in $orderedGroups) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingGroup -Rows $group.Rows.ToArray() -Status $group.Status -Assessment $group.Assessment -Note $group.Note -Column $Column -Config $Config))
    }
    $null = $sb.Append('</div></details>')
    return $sb.ToString()
}
function Format-VcfUpgradePrecheckHtmlComponentFinding {

    <#
        .SYNOPSIS
        Renders a result's rows grouped by component, as the downloaded report does for the
        version-alias and password-complexity checks.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.renderComponentFindings: a Summary bar with a total badge and per-status
        badges, then one collapsible block per component (worst status first, then name), each
        holding collapsible status/assessment/note groups. Blocks and groups holding Fail or Error
        rows start open.

        .PARAMETER Rows
        The result's rows. Each needs Component and Status properties.

        .PARAMETER Kind
        One of 'Version', 'Password' or 'Precheck'.

        .OUTPUTS
        [String] the findings markup, or an empty string when there are no rows.

        .EXAMPLE
        Format-VcfUpgradePrecheckHtmlComponentFinding -Rows $result.Rows -Kind Version
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @(),
        [Parameter(Mandatory = $true)] [ValidateSet('Version', 'Password', 'Precheck')] [String]$Kind
    )

    $rowList = @($Rows | Where-Object { $null -ne $_ })
    if ($rowList.Count -eq 0) { return '' }

    $config = Get-VcfUpgradePrecheckHtmlFindingConfig -Kind $Kind
    $noun = if ($rowList.Count -eq 1) { $config.Noun -replace 'ies$', 'y' -replace 's$', '' } else { $config.Noun }
    $columns = Get-VcfUpgradePrecheckHtmlFindingColumn -Rows $rowList -Config $config

    $byComponent = [Ordered]@{}
    foreach ($row in $rowList) {
        $name = if ($row.Component) { [String]$row.Component } else { 'Unknown component' }
        if (-not $byComponent.Contains($name)) { $byComponent[$name] = [System.Collections.Generic.List[Object]]::new() }
        $byComponent[$name].Add($row)
    }
    $components = foreach ($name in $byComponent.Keys) {
        $worstRank = ($byComponent[$name] | ForEach-Object { Get-VcfUpgradePrecheckHtmlFindingRank -Config $config -Status $(if ($_.Status) { [String]$_.Status } else { 'Error' }) } | Measure-Object -Minimum).Minimum
        @{ Name = $name; Rows = $byComponent[$name].ToArray(); Worst = $worstRank }
    }

    $sb = [System.Text.StringBuilder]::new()
    $summaryBadges = (Format-VcfUpgradePrecheckHtmlFindingBadge -Label "$($rowList.Count) $noun Total" -Status 'Skipped') + (Format-VcfUpgradePrecheckHtmlFindingBadgeSet -Rows $rowList -Config $config)
    $null = $sb.Append('<div class="').Append($config.ClassName).Append('">').Append((Format-VcfUpgradePrecheckHtmlBadgeFilterBar -Label 'Summary' -BadgeHtml $summaryBadges))
    foreach ($component in @($components | Sort-Object -Stable -Property @{ Expression = { $_.Worst } }, @{ Expression = { $_.Name } })) {
        $null = $sb.Append((Format-VcfUpgradePrecheckHtmlFindingComponent -Name $component.Name -Rows $component.Rows -Column $columns -Config $config))
    }
    $null = $sb.Append('</div>')
    return $sb.ToString()
}
function Get-VcfUpgradePrecheckHtmlPasswordRow {

    <#
        .SYNOPSIS
        Sorts and projects password-complexity rows the way the downloaded report does.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.sortPasswordComplexityRows: orders by Component, Account, then Target
        (case-insensitive) and preserves coverage while excluding password fields.

        .PARAMETER Rows
        The result's rows.

        .OUTPUTS
        [Object[]] the projected rows.

        .EXAMPLE
        $rows = Get-VcfUpgradePrecheckHtmlPasswordRow -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $sorted = @($Rows | Where-Object { $null -ne $_ } | Sort-Object -Stable -Property @{ Expression = { [String]$_.Component } }, @{ Expression = { [String]$_.Account } }, @{ Expression = { [String]$_.Target } })
    return @($sorted | ForEach-Object {
        [PSCustomObject][Ordered]@{
            Component = $_.Component
            Target    = $_.Target
            Account   = $_.Account
            Source    = if ($_.Source) { $_.Source } else { '' }
            'Hosts covered' = $_.'Hosts covered'
            Status    = $_.Status
            Detail    = $_.Detail
        }
    })
}
function Get-VcfUpgradePrecheckHtmlPrecheckRow {

    <#
        .SYNOPSIS
        Projects SDDC Manager pre-check rows onto the component-findings layout.

        .DESCRIPTION
        Port of VcfUpgradePrecheckUI.precheckFindingRows: the check text becomes the Component and the
        remediation text becomes the Detail, each with the row's Resource name replaced by
        '<resource>' so identical findings on different hosts share one group. Resource names
        shorter than four characters are left unmasked. Unrecognized statuses map to Error.

        .PARAMETER Rows
        The result's rows, each with Resource, Check, Status and Error properties.

        .OUTPUTS
        [Object[]] the projected rows with Component, Target, Status and Detail.

        .EXAMPLE
        $rows = Get-VcfUpgradePrecheckHtmlPrecheckRow -Rows $result.Rows
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [Object[]]$Rows = @()
    )

    $statusMap = @{ CRITICAL = 'Fail'; FAIL = 'Fail'; ERROR = 'Error'; WARNING = 'Warning'; SKIPPED = 'Skipped'; PASS = 'Pass' }
    $minMaskLength = 4
    $mask = {
        param ([String]$Text, [String]$Resource)
        if ($Resource.Length -lt $minMaskLength) { return $Text }
        return $Text.Replace($Resource, '<resource>')
    }

    return @($Rows | Where-Object { $null -ne $_ } | ForEach-Object {
        $resource = [String]$_.Resource
        $key = ([String]$_.Status).ToUpperInvariant()
        $component = & $mask ([String]$_.Check) $resource
        [PSCustomObject][Ordered]@{
            Component = if ($component) { $component } else { 'Unknown check' }
            Target    = if ($resource) { $resource } else { 'N/A' }
            Status    = if ($statusMap.ContainsKey($key)) { $statusMap[$key] } else { 'Error' }
            Detail    = & $mask ([String]$_.Error) $resource
        }
    })
}

#endregion ReportingFindings
