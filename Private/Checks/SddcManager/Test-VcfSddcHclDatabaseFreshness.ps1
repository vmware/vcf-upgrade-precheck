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
#region SddcHclDatabaseFreshness
function Get-VcfUpgradePrecheckSddcHclAttribute {
    <#
        .SYNOPSIS
        Reads native HCL freshness attributes from one explicit manager connection.
        .DESCRIPTION
        Uses GET /v1/vsan-hcl/attributes. Does not download HCL data or update its configuration.
        .PARAMETER Connection
        Current manager's connected SDK server.
        .EXAMPLE
        Get-VcfUpgradePrecheckSddcHclAttribute -Connection $context.SddcManagerConnection
        .NOTES
        Native booleans reflect the product's effective HCL age thresholds.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param ([Parameter(Mandatory = $true)] [PSObject]$Connection)

    return Invoke-VcfGetVsanHclAttributes -Server @($Connection) -ErrorAction Stop
}
function ConvertTo-VcfUpgradePrecheckHclDatabaseFreshness {
    <#
        .SYNOPSIS
        Evaluates native SDDC Manager HCL age flags and local database evidence.
        .DESCRIPTION
        Valid native warning/error flags produce Pass/Warning/Fail. Proven missing local data
        fails. Missing/contradictory flags and invalid local timestamps report Fail. Uses seconds
        for the API timestamp, never the formatted LocalDataTime or file modification time.
        .PARAMETER Attributes
        One native HCL attributes response.
        .PARAMETER Now
        Observation time in UTC.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckHclDatabaseFreshness -Attributes $attributes -Now ([DateTime]::UtcNow)
        .NOTES
        Does not reuse manifest age defaults or assess the bundled hardware compatibility feed.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Attributes,
        [Parameter(Mandatory = $true)] [DateTime]$Now
    )

    $row = [PSCustomObject]@{
        LocalPublishedUtc = ''; AgeDays = ''; NewDataAvailable = $Attributes.IsNewDataAvailable; Status = 'Fail'
    }
    if ($Attributes.IsLocalDataMissing -is [Bool] -and $Attributes.IsLocalDataMissing) {
        $row.Status = 'Fail'
        return [PSCustomObject]@{ Status = 'Fail'; Rows = @($row); Detail = 'SDDC Manager explicitly reports that its local HCL database is missing.' }
    }
    try {
        foreach ($flag in @('IsWarningThresholdExceeded', 'IsErrorThresholdExceeded', 'IsLocalDataMissing')) {
            if ($Attributes.$flag -isnot [Bool]) { throw [System.InvalidOperationException]::new('Required native HCL flag is absent or malformed.') }
        }
        if ($Attributes.IsErrorThresholdExceeded -and -not $Attributes.IsWarningThresholdExceeded) {
            throw [System.InvalidOperationException]::new('Native HCL warning and error flags contradict each other.')
        }
        $timestamp = 0L
        if (-not [Int64]::TryParse([String]$Attributes.LocalDataTimestamp, [Ref]$timestamp) -or $timestamp -le 0) {
            throw [System.InvalidOperationException]::new('Local HCL publication timestamp is invalid.')
        }
        $published = [DateTimeOffset]::FromUnixTimeSeconds($timestamp).UtcDateTime
        if ($published -gt $Now.ToUniversalTime()) { throw [System.InvalidOperationException]::new('Local HCL publication timestamp is in the future.') }
        $row.LocalPublishedUtc = $published.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $row.AgeDays = [Int][Math]::Floor(($Now.ToUniversalTime() - $published).TotalDays)
        $row.Status = if ($Attributes.IsErrorThresholdExceeded) { 'Fail' } elseif ($Attributes.IsWarningThresholdExceeded) { 'Warning' } else { 'Pass' }
        return [PSCustomObject]@{
            Status = $row.Status; Rows = @($row)
            Detail = 'Evaluated native HCL age flags using manager thresholds. Publication age supports the verdict; newer-data availability is informational. Bundled-feed thresholds are excluded.'
        }
    } catch {
        return [PSCustomObject]@{
            Status = 'Fail'; Rows = @($row)
            Detail = 'Native HCL flags or local publication timestamp are missing, malformed, contradictory, or in the future. Verify the manager HCL attributes and clock.'
        }
    }
}
function Test-VcfSddcHclDatabaseFreshness {
    <#
        .SYNOPSIS
        Checks freshness of SDDC Manager's local HCL database using native product flags.
        .DESCRIPTION
        Reads attributes once from the current manager. Missing connection or unavailable/ambiguous
        evidence reports Fail. Never starts an update, probes a depot, or requires root credentials.
        .PARAMETER Context
        Current manager identity and SDK connection.
        .PARAMETER DisplayName
        Optional friendly display name.
        .EXAMPLE
        Test-VcfSddcHclDatabaseFreshness -Context $context
        .NOTES
        Available in VCF 5.x and VCF 9; distinct from vSAN hardware compliance and feed maintenance.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $arguments = @{ CheckId = 'sddc_hcl_database_freshness'; TargetComponent = [String]$Context.SddcManagerFqdn; StartedAt = $startedAt; DisplayName = $DisplayName }
    try {
        if ($null -eq $Context.SddcManagerConnection -or @($Context.SddcManagerConnection).Count -ne 1) {
            throw [System.InvalidOperationException]::new('A single manager connection is required.')
        }
        $attributes = @(Get-VcfUpgradePrecheckSddcHclAttribute -Connection $Context.SddcManagerConnection)
        if ($attributes.Count -ne 1) { throw [System.InvalidOperationException]::new('Expected exactly one HCL attributes response.') }
        $assessment = ConvertTo-VcfUpgradePrecheckHclDatabaseFreshness -Attributes $attributes[0] -Now (Get-Date)
        return New-VcfUpgradePrecheckResult @arguments -Status $assessment.Status -Rows $assessment.Rows -Detail $assessment.Detail -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception 'Could not read HCL attributes from this SDDC Manager. Verify its API connection, permissions, and HCL availability.' -CompletedAt (Get-Date)
    }
}
#endregion
