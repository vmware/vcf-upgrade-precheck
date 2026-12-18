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
#region VCF Automation scan
function Invoke-VcfUpgradePrecheckVcf9AutomationCheck {
    <#
        .SYNOPSIS
        Runs selected Automation checks with one provider session.
        .DESCRIPTION
        Skips when no Automation endpoint is configured. Missing credentials fail explicitly.
        Always closes the created session; never exposes provider response bodies or secrets.
        .PARAMETER AllowInsecureTls
        Explicit scan TLS exception.
        .PARAMETER Automation
        Optional configured FQDN, username and SecureString password.
        .PARAMETER Check
        Selected Automation check descriptors.
        .PARAMETER CertificateWarningThresholdDays
        Certificate warning override; zero selects the default.
        .PARAMETER Endpoint
        Saved management identities used to distinguish absence from missing credentials.
        .PARAMETER EnvironmentType
        Installed VCF release family.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9AutomationCheck -Automation $automation -Check $checks -Endpoint $endpoints
        .NOTES
        Authentication and logout are the only session changes; certificate operations are GET only.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [AllowNull()] [PSObject]$Automation = $null,
        [Parameter()] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Endpoint = @(),
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9'
    )

    $targets = @($Endpoint | Where-Object Type -ceq 'VCF Automation')
    $connection = $null
    $failure = ''
    $loginOutage = $null
    $absent = $targets.Count -eq 0 -and $null -eq $Automation
    if (-not $absent) {
        try {
            if ($null -eq $Automation -or $Automation.Password -isnot [SecureString] -or
                [String]::IsNullOrWhiteSpace([String]$Automation.Username) -or $targets.Count -gt 1 -or
                ($targets.Count -eq 1 -and $targets[0].Fqdn.TrimEnd('.') -ine $Automation.Fqdn.TrimEnd('.'))) {
                throw [ArgumentException]::new('Automation provider credentials are missing or do not match the saved endpoint.')
            }
            $credential = [PSCredential]::new($Automation.Username, $Automation.Password)
            $connection = Connect-VcfUpgradePrecheckVcfAutomation -Fqdn $Automation.Fqdn -Credential $credential -AllowInsecureTls:$AllowInsecureTls
        } catch [ArgumentException] {
            $failure = 'VCF Automation provider credentials are missing or do not match the saved endpoint. Configure a provider account in the system domain and verify the endpoint identity.'
        } catch {
            $loginOutage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Automation.Fqdn -Evidence 'Automation provider login'
            if (-not $loginOutage) {
                $failure = Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name 'VCF Automation' -Fqdn $Automation.Fqdn -Detail $_.Exception.Message
            }
        }
    }
    try {
        foreach ($selected in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selected
            $target = [String]$Automation.Fqdn
            if ($targets.Count -eq 1) { $target = [String]$targets[0].Fqdn }
            $resultArgs = @{ CheckId = $selected.Id; TargetComponent = $target; TargetType = 'VCF Automation'; Component = 'VCF Automation'; EnvironmentType = $EnvironmentType }
            if ($absent) {
                New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF Automation not configured' -Detail 'No VCF Automation endpoint is configured.'
            } elseif ($loginOutage) {
                New-VcfUpgradePrecheckResult @resultArgs @loginOutage
            } elseif ($failure -ne '') {
                New-VcfUpgradePrecheckResult @resultArgs -Status Fail -Detail $failure
            } else {
                $checkArgs = @{ Connection = $connection; EnvironmentType = $EnvironmentType }
                $override = Resolve-VcfUpgradePrecheckWarningThresholdOverride -CheckId $selected.Id -CertificateWarningThresholdDays $CertificateWarningThresholdDays
                if ($null -ne $override) { $checkArgs.WarningThresholdDays = $override.Days }
                try { $results = @(& $selected.Function @checkArgs) }
                catch {
                    $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence 'Automation certificate inventory'
                    if (-not $outage) { $outage = @{ Status = 'Fail'; Detail = 'Automation certificate evidence could not be verified.' } }
                    $results = @(New-VcfUpgradePrecheckResult @resultArgs @outage)
                }
                $results
            }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $selected.Id
        }
    } finally {
        if ($null -ne $connection) { Disconnect-VcfUpgradePrecheckVcfAutomation -Connection $connection }
    }
}
#endregion
