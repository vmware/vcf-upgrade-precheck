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
#region Fleet Manager status

function Test-VcfFleetManagerStatus {

    <#
        .SYNOPSIS
        Checks the four documented Fleet Manager 9.0 service states.
        .DESCRIPTION
        Reads the public, read-only health API and reports each service state. A missing state
        prevents a healthy verdict; a proven stopped service fails even beside unavailable evidence.
        Nonempty unrecognized state strings warn; malformed values report Fail.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .OUTPUTS
        [PSCustomObject] VcfUpgradePrecheck result for the Fleet Manager appliance.
        .EXAMPLE
        $password = Read-Host -Prompt 'Fleet Manager password' -AsSecureString
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn 'fleet.example.com' -Password $password
        Test-VcfFleetManagerStatus -Connection $connection
        .NOTES
        The public VCF 9.0 health API reports bootstrap, postgres, blackstone, and vrlcm-server.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $startedAt = Get-Date
    $checkId = 'fleet_manager_status'
    $target = [String]$Connection.Fqdn
    $serviceNames = [Ordered]@{
        bootstrap = 'Bootstrap'
        postgres = 'Postgres'
        blackstone = 'Blackstone'
        'vrlcm-server' = 'Lifecycle Manager'
    }
    try {
        $health = Invoke-VcfUpgradePrecheckFleetManagerApi -Connection $Connection -Path '/lcm/health/api/v2/status'
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence 'Fleet Manager service health'
        if ($outage) {
            return New-VcfUpgradePrecheckResult @outage -CheckId $checkId -TargetComponent $target -TargetType 'VCF Fleet Manager' `
                -Component 'VCF Fleet Manager' -EnvironmentType VCF9 -StartedAt $startedAt -CompletedAt (Get-Date)
        }
        return New-VcfUpgradePrecheckResult -CheckId $checkId -Status Fail -TargetComponent $target -TargetType 'VCF Fleet Manager' `
            -Component 'VCF Fleet Manager' -EnvironmentType VCF9 -StartedAt $startedAt -CompletedAt (Get-Date) `
            -Exception 'Could not read Fleet Manager service health. Check its connection and credentials.'
    }
    $rows = [System.Collections.Generic.List[Object]]::new()
    $missing = [System.Collections.Generic.List[String]]::new()
    $stopped = [System.Collections.Generic.List[String]]::new()
    $other = [System.Collections.Generic.List[String]]::new()
    foreach ($key in $serviceNames.Keys) {
        $name = $serviceNames[$key]
        $state = $null
        if ($health -is [PSCustomObject] -or $health -is [Collections.IDictionary]) { $state = $health.$key }
        if ($state -isnot [String] -or [String]::IsNullOrWhiteSpace($state)) {
            $missing.Add($name)
            $state = 'Unknown'
        } elseif ($state -ceq 'DOWN' -or $state -ceq 'OUT_OF_SERVICE') {
            $stopped.Add($name)
        } elseif ($state -cne 'UP') {
            $other.Add($name)
        }
        $rows.Add([PSCustomObject]@{ Service = $name; Status = $state })
    }
    $resultArgs = @{
        CheckId = $checkId; TargetComponent = $target; TargetType = 'VCF Fleet Manager'
        Component = 'VCF Fleet Manager'; EnvironmentType = 'VCF9'; Rows = $rows.ToArray()
        StartedAt = $startedAt; CompletedAt = (Get-Date)
    }
    if ($stopped.Count -gt 0) {
        $detail = "Fleet Manager service stopped: $($stopped -join ', ')."
        if ($missing.Count -gt 0) { $detail += " Unavailable service evidence: $($missing -join ', ')." }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Detail $detail
    }
    if ($missing.Count -gt 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Exception "Fleet Manager health omitted or returned malformed states for: $($missing -join ', ')."
    }
    if ($other.Count -gt 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Detail "Fleet Manager service requires review: $($other -join ', ')."
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status Pass -Detail 'All four Fleet Manager services report UP.'
}

#endregion Fleet Manager status
