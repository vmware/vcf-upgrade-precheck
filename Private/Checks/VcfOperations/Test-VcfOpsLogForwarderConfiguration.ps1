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
#region VCF Operations Log Management forwarder configuration

function Test-VcfOpsLogForwarderConfiguration {
    <#
        .SYNOPSIS
        Checks the destination and TLS settings for configured Log Management forwarders.
        .DESCRIPTION
        Reads the forwarder inventory and checks whether each destination is enabled and uses TLS.
        .PARAMETER AllowInsecureTls
        Uses the scan's certificate policy to read configuration.
        .PARAMETER Connection
        Authenticated VCF Operations SDK connection.
        .PARAMETER Fqdn
        VCF Operations endpoint used as the report target.
        .EXAMPLE
        Test-VcfOpsLogForwarderConfiguration -Connection $opsConnection -Fqdn 'ops.example.com'
        .OUTPUTS
        [PSCustomObject] Environment-level forwarder configuration result.
        .NOTES
        Skips the check when Log Management has no configured forwarders.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [String]$Fqdn
    )

    $resultArgs = @{
        CheckId = 'ops_log_forwarder_configuration'; TargetComponent = $Fqdn; TargetType = 'VCF Operations'
        Component = 'VCF Operations'; EnvironmentType = 'VCF9.1'; StartedAt = (Get-Date)
    }
    try {
        $session = New-VcfUpgradePrecheckOpsLogManagementSession -Connection $Connection
        $forwarders = Invoke-VcfUpgradePrecheckOpsLogManagementRead -Session $session -AllowInsecureTls:$AllowInsecureTls
        if ($forwarders -isnot [Collections.IList]) {
            throw [IO.InvalidDataException]::new('Log Management returned no forwarder inventory array.')
        }
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $resultArgs.TargetComponent -Evidence 'Operations log forwarder inventory'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Exception $_.Exception.Message -CompletedAt (Get-Date)
    }
    if ($forwarders.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'No configured forwarders' -Detail 'Log Management has no configured forwarders. If you expect forwarding, review the destination settings.' -CompletedAt (Get-Date)
    }

    $rows = foreach ($forwarder in $forwarders) {
        $status = 'Pass'
        $finding = 'Forwarder is enabled and uses TLS.'
        if ($forwarder.name -isnot [String] -or [String]::IsNullOrWhiteSpace($forwarder.name) -or
            $forwarder.enabled -isnot [Bool] -or $forwarder.sslEnabled -isnot [Bool] -or
            ($forwarder.port -isnot [Int] -and $forwarder.port -isnot [Long]) -or
            $forwarder.port -lt 1 -or $forwarder.port -gt 65535 -or
            [Uri]::CheckHostName([String]$forwarder.host) -eq [UriHostNameType]::Unknown) {
            $status = 'Error'
            $finding = 'Log Management returned incomplete or invalid forwarder settings.'
        } elseif (-not $forwarder.enabled -or -not $forwarder.sslEnabled) {
            $status = 'Warning'
            $finding = 'Check whether this destination should receive logs, and verify its TLS settings.'
        }
        [PSCustomObject]@{
            Name = [String]$forwarder.name; Destination = [String]$forwarder.host; Port = $forwarder.port
            Enabled = $forwarder.enabled; TlsEnabled = $forwarder.sslEnabled; Status = $status; Finding = $finding
        }
    }
    $status = 'Pass'
    $detail = 'All listed forwarders are enabled and use TLS. Review the destination addresses and ports.'
    if ('Error' -in $rows.Status) {
        $status = 'Error'
        $detail = 'Log Management returned incomplete or invalid forwarder settings.'
    } elseif ('Warning' -in $rows.Status) {
        $status = 'Warning'
        $detail = 'Review forwarders that are disabled or have TLS turned off.'
    }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Detail $detail -Rows @($rows) -CompletedAt (Get-Date)
}
#endregion
