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
function Test-VcfNsxtCheckApiRate {

    <#
        .SYNOPSIS
        Compares NSX Manager's API rate-limiting configuration with the legacy diagnostic baseline.

        .DESCRIPTION
        Queries NSX Manager's API rate-limiting configuration (/cluster/api-service) via Policy API
        (Get-VcfUpgradePrecheckNsxApiServiceConfig / Invoke-GetApiServiceConfig).

        Compares these legacy baseline values:
        - ClientApiRateLimit == 100
        - ClientApiConcurrencyLimit == 40
        - GlobalApiConcurrencyLimit == 199
        - ConnectionTimeout == 30

        RedirectHost is informational only and does not affect the result. Missing or invalid values on any of
        the four core rate-limiting fields return Fail. A baseline difference warns; it does
        not prove an upgrade blocker. Release-specific defaults and Support-approved overrides
        must be confirmed before changing settings.

        .PARAMETER Context
        The VcfUpgradePrecheck.Context object. Must already be connected to SDDC Manager.

        .OUTPUTS
        [PSObject] a VcfUpgradePrecheck.Result.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [String]$DisplayName = ''
    )

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_check_api_rate' -DisplayName $DisplayName -Body {
        param($Context, $NsxFqdn)
        $expected = [Ordered]@{
            ClientApiRateLimit        = 100
            ClientApiConcurrencyLimit = 40
            GlobalApiConcurrencyLimit = 199
            ConnectionTimeout         = 30
        }
        $apiServiceConfig = Get-VcfUpgradePrecheckNsxApiServiceConfig -Server $NsxFqdn

        $missing = [System.Collections.Generic.List[String]]::new()
        $mismatched = [System.Collections.Generic.List[String]]::new()
        $rows = @()
        $numericValue = 0L
        foreach ($field in $expected.Keys) {
            $value = $apiServiceConfig.$field
            if ([String]$value -notmatch '^[0-9]+$' -or -not [Int64]::TryParse([String]$value, [Ref]$numericValue)) {
                $missing.Add($field)
                $rows += [PSCustomObject]@{ Field = $field; CurrentValue = $value; ExpectedLimit = $expected[$field]; Status = 'Fail' }
                continue
            }
            $rowStatus = 'Pass'
            if ($numericValue -ne $expected[$field]) {
                $rowStatus = 'Warning'
                $mismatched.Add("$field=$value (expected $($expected[$field]))")
            }
            $rows += [PSCustomObject]@{ Field = $field; CurrentValue = $value; ExpectedLimit = $expected[$field]; Status = $rowStatus }
        }
        $rows += [PSCustomObject]@{ Field = 'RedirectHost'; CurrentValue = $apiServiceConfig.RedirectHost; ExpectedLimit = $null; Status = 'Pass' }

        if ($missing.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Fail'; Detail = "Required field(s) missing or invalid in api-service config: $($missing -join '; '). API rate-limit configuration could not be evaluated."; Rows = $rows }
        }

        if ($mismatched.Count -gt 0) {
            return [PSCustomObject]@{ Status = 'Warning'; Detail = "Baseline differences: $($mismatched -join '; '). Confirm release-specific defaults and Support-approved overrides before changing settings; differences alone do not establish an upgrade blocker."; Rows = $rows }
        }

        return [PSCustomObject]@{ Status = 'Pass'; Detail = 'NSX Manager API rate-limiting configuration matches the legacy diagnostic baseline. This does not establish upgrade readiness.'; Rows = $rows }
    }
}
