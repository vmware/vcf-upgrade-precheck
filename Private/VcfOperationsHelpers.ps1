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
#region VcfOperationsHelpers
# VCF Operations 9 discovery uses the VMware.Sdk.Vcf.Ops PowerCLI SDK. CASA Fleet discovery is
# a separate REST call because the SDK has no CASA capabilities operation.

function Connect-VcfUpgradePrecheckVcfOperations {
    <#
        .SYNOPSIS
        Connects to the VCF Operations discovery endpoint.
        .DESCRIPTION
        Uses the VCF Operations SDK connection pattern validated in Patch Scanner. A username
        suffix selects its auth source; bare usernames use Local. The caller owns the returned
        connection lifecycle and passes it explicitly to subsequent SDK calls.
        .PARAMETER AllowInsecureTls
        Allows an untrusted appliance certificate when explicitly selected by the caller.
        .PARAMETER Credential
        Session-only VCF Operations credential.
        .PARAMETER Fqdn
        VCF Operations FQDN.
        .OUTPUTS
        The SDK connection object.
        .EXAMPLE
        $credential = [PSCredential]::new('admin@local', (Read-Host -Prompt 'Password' -AsSecureString))
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn 'ops.example.com' -Credential $credential
        .NOTES
        The SDK's explicit User/Password/AuthSource form matches VCF Operations 9 discovery.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'VcfOperations is a product name, not a plural.')]
    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    Assert-VcfUpgradePrecheckPowerCliCommand -CommandName 'Connect-VcfOpsServer' -ModuleName 'VMware.Sdk.Vcf.Ops'
    $username = $Credential.UserName
    $bareUser = $username
    $authSource = 'Local'
    if ($username.Contains('@')) {
        $parts = $username.Split('@', 2)
        $bareUser = $parts[0]
        $authSource = $parts[1]
    }
    if ([String]::IsNullOrWhiteSpace($bareUser) -or [String]::IsNullOrWhiteSpace($authSource)) {
        throw [System.ArgumentException]::new('VCF Operations username must contain a user and, when qualified, an auth source.')
    }

    return Invoke-VcfUpgradePrecheckHttpRequestWithRetry -Operation "VCF Operations login at $Fqdn" -Request {
        Connect-VcfOpsServer -Server $Fqdn -User $bareUser -Password $Credential.Password -AuthSource $authSource -IgnoreInvalidCertificate:$AllowInsecureTls.IsPresent -ErrorAction Stop
    }
}
function Get-VcfUpgradePrecheckVcfOperationsVersion {
    <#
        .SYNOPSIS
        Reads the VCF Operations product version.
        .DESCRIPTION
        Uses the Operations SDK version endpoint and returns the release label used to select
        VCF 9 discovery behavior.
        .PARAMETER Connection
        SDK connection returned by Connect-VcfUpgradePrecheckVcfOperations.
        .OUTPUTS
        [String] release label.
        .EXAMPLE
        $version = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $connection
        .NOTES
        An absent release label is an error because discovery cannot select the 9.0 CASA path.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $version = Invoke-VcfOpsGetCurrentVersionOfServer -Server $Connection -ErrorAction Stop
    $releaseName = [String]$version.ReleaseName
    if ([String]::IsNullOrWhiteSpace($releaseName)) {
        throw [System.InvalidOperationException]::new('VCF Operations did not return a release name.')
    }
    return $releaseName.Trim()
}
function Get-VcfUpgradePrecheckVcfOperationsService {
    <#
        .SYNOPSIS
        Reads VCF Operations node-service health through the installed SDK.
        .DESCRIPTION
        Returns the SDK response for the public 9.0 service-health endpoint.
        .PARAMETER Connection
        SDK connection returned by Connect-VcfUpgradePrecheckVcfOperations.
        .OUTPUTS
        [PSObject] service-health response.
        .EXAMPLE
        $services = Get-VcfUpgradePrecheckVcfOperationsService -Connection $connection
        .NOTES
        The response has a Service collection with Name, Health, and Details properties.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    return Invoke-VcfOpsGetServicesInfo -Server $Connection -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVcfOperationsLicenseInfo {
    <#
        .SYNOPSIS
        Reads VCF Operations license information through the installed SDK.
        .DESCRIPTION
        Returns the public 9.0 product licensing response.
        .PARAMETER Connection
        SDK connection returned by Connect-VcfUpgradePrecheckVcfOperations.
        .OUTPUTS
        [PSObject] license information response.
        .EXAMPLE
        $licenseInfo = Get-VcfUpgradePrecheckVcfOperationsLicenseInfo -Connection $connection
        .NOTES
        The public response exposes Licensed, optional ExpirationDate, and optional LicenseName.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    return Invoke-VcfOpsGetLicenseInfo -Server $Connection -ErrorAction Stop
}
function Get-VcfUpgradePrecheckVcfOperationsSddcManager {
    <#
        .SYNOPSIS
        Discovers SDDC Managers registered with VCF Operations.
        .DESCRIPTION
        Enumerates VcfAdapter instances and verifies one distinct SDDC Manager hostname per adapter.
        Duplicate hostnames are collapsed without losing their first instance name. Credentials
        are never read from the Operations credential store.
        .PARAMETER Connection
        SDK connection returned by Connect-VcfUpgradePrecheckVcfOperations.
        .OUTPUTS
        [Object[]] with Fqdn, InstanceName, and empty SuggestedUsername.
        .EXAMPLE
        $managers = Get-VcfUpgradePrecheckVcfOperationsSddcManager -Connection $connection
        .NOTES
        SuggestedUsername is reserved for a future, separately verified lookup.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    $response = Get-VcfUpgradePrecheckOperationsAdapterInstance -Connection $Connection -AdapterKindKey 'VcfAdapter'
    $results = [System.Collections.Generic.List[PSObject]]::new()
    $seen = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($instance in @($response.AdapterInstancesInfoDto)) {
        if ($null -eq $instance) { continue }
        $hostnames = @($instance.ResourceKey.ResourceIdentifiers | Where-Object { $_.IdentifierType.Name -ieq 'SDDCManager_Hostname' } |
            ForEach-Object { ([String]$_.Value).Trim().TrimEnd('.').ToLowerInvariant() } | Where-Object { $_ } | Sort-Object -Unique)
        if ($hostnames.Count -gt 1) {
            throw [IO.InvalidDataException]::new('A VCF Operations adapter reported conflicting SDDC Manager hostnames.')
        }
        if ($hostnames.Count -eq 0) { continue }
        $fqdn = $hostnames[0]
        if (-not $seen.Add($fqdn)) { continue }
        $results.Add([PSCustomObject]@{
            Fqdn              = $fqdn
            InstanceName      = [String]$instance.ResourceKey.Name
            SuggestedUsername = ''
        })
    }
    return $results.ToArray()
}
function Disconnect-VcfUpgradePrecheckVcfOperations {
    <#
        .SYNOPSIS
        Closes a VCF Operations SDK connection.
        .DESCRIPTION
        Disconnects only the supplied connection.
        .PARAMETER Connection
        SDK connection returned by Connect-VcfUpgradePrecheckVcfOperations.
        .EXAMPLE
        Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection
        .NOTES
        Call from a finally block after headless discovery.
    #>

    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'VcfOperations is a product name, not a plural.')]
    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection
    )

    Disconnect-VcfOpsServer -Server $Connection -Force -ErrorAction Stop | Out-Null
}
#endregion VcfOperationsHelpers
