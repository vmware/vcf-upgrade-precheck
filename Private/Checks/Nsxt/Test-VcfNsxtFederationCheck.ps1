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
function Get-VcfUpgradePrecheckNsxFederationOutcome {
    <#
        .SYNOPSIS
        Projects complete Federation site paths without claiming target compatibility.
        .DESCRIPTION
        The public contract returns a site list. Missing, malformed or duplicate paths report
        Fail. Verified presence warns for a separate Global Manager upgrade-plan review.
        .PARAMETER Configuration
        Public FederationConfig SDK response.
        .EXAMPLE
        Get-VcfUpgradePrecheckNsxFederationOutcome -Configuration $configuration
    #>
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Configuration
    )

    $invalid = [PSCustomObject]@{ Status = 'Fail'; Detail = 'Federation configuration returned no complete unique site paths. Verify configuration and API access in NSX, then rerun.'; Rows = @() }
    $sites = @($Configuration.SiteConfig)
    if ($sites.Count -eq 0 -or @($sites | Where-Object { $null -eq $_ }).Count -gt 0) { return $invalid }
    $paths = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::Ordinal)
    $rows = [System.Collections.Generic.List[Object]]::new()
    foreach ($site in $sites) {
        if ($site.SitePath -isnot [String] -or $site.SitePath -notmatch '^/(?:global-)?infra/sites/[^/\s]+\z' -or
            -not $paths.Add($site.SitePath)) { return $invalid }
        $rows.Add([PSCustomObject]@{ SitePath = $site.SitePath })
    }
    return [PSCustomObject]@{
        Status = 'Warning'; Rows = @($rows.ToArray() | Sort-Object SitePath)
        Detail = "Found $($rows.Count) Federation sites. Review Global Manager-first sequencing using [KB 435153](https://knowledge.broadcom.com/external/article/435153). Versions, synchronization, standby readiness and target compatibility remain unverified."
    }
}
function Test-VcfNsxtFederationCheck {

    <#
        .SYNOPSIS
        Detects whether NSX Federation is configured on the management NSX Manager.

        .DESCRIPTION
        Queries GET /policy/api/v1/infra/federation-config via Get-VcfUpgradePrecheckNsxFederationConfig /
        Invoke-ReadFederationConfig to determine if NSX Federation site configuration is present.
        An explicit HTTP404 is Skipped because this endpoint returned no configuration; this does
        not independently establish absence of Federation. Other failures report sanitized Fail.

        When federation configuration is detected, returns a Warning status with guidance pointing to
        the Global Manager upgrade instructions for VMware Cloud Foundation.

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

    return Invoke-VcfUpgradePrecheckNsxtCheck -Context $Context -CheckId 'nsxt_federation_check' -DisplayName $DisplayName -Body {
        param($Context, $NsxFqdn)
        try {
            $federationConfig = Get-VcfUpgradePrecheckNsxFederationConfig -Server $NsxFqdn -Context $Context
        } catch {
            $errorDetail = Get-VcfExceptionDetail -ErrorRecord $_
            if ($errorDetail.HttpStatusCode -eq 404) {
                return [PSCustomObject]@{ Status = 'Skipped'; Detail = 'The Federation API returned no configuration (HTTP 404). Confirm Federation status in NSX before planning the upgrade.'; SkipReasonTag = 'Federation configuration not found'; Rows = @() }
            }
            return [PSCustomObject]@{ Status = 'Fail'; Detail = 'Could not read Federation configuration. Verify NSX API access and permissions, then rerun.'; Rows = @() }
        }

        return Get-VcfUpgradePrecheckNsxFederationOutcome -Configuration $federationConfig
    }
}
