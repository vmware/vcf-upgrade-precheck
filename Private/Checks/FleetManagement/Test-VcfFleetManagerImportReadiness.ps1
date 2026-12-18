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
#region Fleet import readiness
function Test-VcfUpgradePrecheckFleetImportTransport {
    <#
        .SYNOPSIS
        Probes the Fleet import port and, for Networks, the endpoint's IP SAN.
        .DESCRIPTION
        Reports the transport evidence observed from the VCF Upgrade PreCheck runner.
        .PARAMETER Endpoint
        Validated legacy import address.
        .PARAMETER ComponentType
        Fleet Lifecycle component type.
        .EXAMPLE
        Test-VcfUpgradePrecheckFleetImportTransport -Endpoint '192.0.2.10' -ComponentType OPS_NETWORKS
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory)] [String]$ComponentType,
        [Parameter(Mandatory)] [String]$Endpoint
    )

    $port = 443
    if ($ComponentType -eq 'OPS_LOGS') { $port = 9543 }
    $row = [PSCustomObject]@{ Port = $port; Reachability = 'Unreachable'; CertificateSan = 'Not assessed'; Status = 'Warning' }
    if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Endpoint -Port $port -TimeoutSeconds 5)) { return $row }
    $row.Reachability = 'Reachable'
    if ($ComponentType -ne 'OPS_NETWORKS') { return $row }
    $leaf = $null
    try {
        $leaf = Get-VcfUpgradePrecheckPresentedHttpsCertificate -HostName $Endpoint -Port $port
        $extension = $leaf.Extensions['2.5.29.17']
        if ($extension) {
            $san = [System.Security.Cryptography.X509Certificates.X509SubjectAlternativeNameExtension]::new($extension.RawData, $extension.Critical)
            if ([Net.IPAddress]::Parse($Endpoint) -in $san.EnumerateIPAddresses()) {
                $row.CertificateSan = 'IP SAN present'
                return $row
            }
        }
        $row.CertificateSan = 'IP SAN missing'
        $row.Status = 'Fail'
    } catch {
        $row.CertificateSan = 'Unverified'
        Write-LogMessage -Type DEBUG -Message "Could not inspect the Networks import certificate ($($_.Exception.GetType().Name))."
    } finally {
        if ($leaf) { $leaf.Dispose() }
    }
    return $row
}
function Test-VcfUpgradePrecheckFleetImportApiCredential {

    <#
        .SYNOPSIS
        Validates a Networks or Logs import credential.
        .DESCRIPTION
        Uses the legacy import login route and the default HTTPS trust policy.
        .PARAMETER ComponentType
        OPS_NETWORKS or OPS_LOGS.
        .PARAMETER Credential
        Session-only credential for this endpoint.
        .PARAMETER Endpoint
        Validated import endpoint.
        .EXAMPLE
        Test-VcfUpgradePrecheckFleetImportApiCredential -ComponentType OPS_LOGS -Credential $credential -Endpoint 'logs.example.com'
    #>

    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingPlainTextForPassword', '', Justification = 'The legacy login routes require a password in the HTTPS request body.')]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory)] [ValidateSet('OPS_NETWORKS', 'OPS_LOGS')] [String]$ComponentType,
        [Parameter(Mandatory)] [PSCredential]$Credential,
        [Parameter(Mandatory)] [String]$Endpoint
    )

    $networks = $ComponentType -eq 'OPS_NETWORKS'
    $uri = if ($networks) { [UriBuilder]::new('https', $Endpoint, 443, '/api/auth/login') }
    else { [UriBuilder]::new('https', $Endpoint, 9543, '/api/v1/sessions') }
    $payload = @{ username = $Credential.UserName; password = $Credential.GetNetworkCredential().Password }
    if (-not $networks) { $payload.provider = 'Local' }
    $session = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
    $request = @{ WebSession = $session; MaximumRedirection = 0; TimeoutSec = 10; ErrorAction = 'Stop' }
    try {
        $response = Invoke-WebRequest @request -Uri $uri.Uri -Method Post -ContentType 'application/json' -Body (ConvertTo-Json -InputObject $payload -Compress) -SkipHttpErrorCheck
        $loginStatus = $response.StatusCode
        if ($loginStatus -eq 401) { return 'Rejected' }
        if ($loginStatus -notin 200, 201) { return 'Unverified' }
        $reply = ConvertFrom-Json -InputObject $response.Content -ErrorAction Stop
        if ($networks -and $loginStatus -eq 200 -and $reply.status -is [Bool]) {
            if (-not $reply.status) { return 'Rejected' }
            if ($reply.csrfToken -isnot [String] -or -not $reply.csrfToken) { return 'Unverified' }
            try {
                $logout = [Uri]::new($uri.Uri, '/api/auth/logout')
                $null = Invoke-RestMethod @request -Uri $logout -Method Get -Headers @{ 'x-vrni-csrf-token' = $reply.csrfToken }
            } catch {
                Write-LogMessage -Type DEBUG -Message 'Could not close the temporary Networks import session.'
            }
            return 'Accepted'
        }
        if (-not $networks -and $loginStatus -in 200, 201 -and $reply.sessionId -is [String] -and $reply.sessionId) { return 'Accepted' }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Could not verify the $ComponentType import login ($($_.Exception.GetType().Name))."
    } finally {
        $payload.Clear()
        $session.Dispose()
    }
    return 'Unverified'
}
function Test-VcfFleetManagerImportReadiness {

    <#
        .SYNOPSIS
        Identifies VCF 9.0 components expected in Fleet Lifecycle after the upgrade.
        .DESCRIPTION
        Reports missing and repeated import identities, affected Logs builds, and import transport evidence.
        .PARAMETER Connection
        Authenticated VCF 9.0 Fleet Manager connection.
        .PARAMETER ImportCredentialByEndpoint
        Optional session-only Networks and Logs credentials keyed by the exact import endpoint.
        .PARAMETER VcfDestinationRelease
        Selected VCF release or latest.
        .EXAMPLE
        Test-VcfFleetManagerImportReadiness -Connection $connection -VcfDestinationRelease '9.1.0'
        .OUTPUTS
        [PSCustomObject] Fleet import inventory findings.
        .NOTES
        Component registration takes place in VCF Management Services during the transition.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter()] [Hashtable]$ImportCredentialByEndpoint = @{},
        [Parameter()] [String]$VcfDestinationRelease = 'latest'
    )

    $resultArgs = @{
        CheckId = 'fleet_manager_import_readiness'; TargetComponent = [String]$Connection.Fqdn
        TargetType = 'VCF Fleet Manager'; Component = 'VCF Fleet Manager'
        EnvironmentType = 'VCF9'; StartedAt = Get-Date
    }
    $destination = $VcfDestinationRelease
    if ($destination -eq 'latest') {
        $destination = Resolve-VcfUpgradePrecheckInteropMatrixReleaseInFamily -Component SDDC_MANAGER -Family 'latest'
    }
    if ($destination -notmatch '^9\.1(?:\.|$)') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'VCF 9.1 target required'
    }
    if ([String]$Connection.Version -notmatch '^9\.0(?:\.|$)') {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Warning -Detail 'Could not verify the Fleet Manager 9.0 release.' `
            -Remediation 'Verify the installed Fleet Manager release, then rerun the check.'
    }
    try {
        $inventory = Get-VcfUpgradePrecheckFleetManagerInventory -Connection $Connection
    } catch {
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $Connection.Fqdn -Evidence 'Fleet Manager import inventory'
        if ($outage) { return New-VcfUpgradePrecheckResult @resultArgs @outage -CompletedAt (Get-Date) }
        return New-VcfUpgradePrecheckResult @resultArgs -Status Error -Detail 'Could not read the Fleet Manager component inventory.'
    }

    $types = @{ vrops = 'OPS'; vra = 'VCFA'; vrni = 'OPS_NETWORKS'; vrli = 'OPS_LOGS'; vidb = 'VIDB' }
    $products = @($inventory.Products | Where-Object { $types.ContainsKey([String]$_.Id) })
    $identityCounts = @{}
    $endpoints = @{}
    foreach ($product in $products) {
        $endpoint = ([String]$product.Fqdn).TrimEnd('.')
        if ($product.Id -ne 'vrops' -and $null -ne $product.ImportEndpoint) { $endpoint = $product.ImportEndpoint }
        $endpoints[$product] = $endpoint
        $key = "$($product.Id)/$endpoint"
        $identityCounts[$key] = 1 + [Int]$identityCounts[$key]
    }
    $logsFixedRelease = [Version]'9.0.2.200'
    $rows = @(foreach ($product in $products) {
        $fqdn = ([String]$product.Fqdn).TrimEnd('.')
        $endpoint = $endpoints[$product]
        $state = 'Pending import'
        $finding = 'Confirm registration in Fleet Lifecycle after deployment.'
        $transport = $null
        $credentialStatus = ''
        if ($product.ImportEndpointIssue) {
            $state = 'Fail'
            $finding = $product.ImportEndpointIssue
        } elseif ([String]::IsNullOrWhiteSpace($endpoint) -or $identityCounts["$($product.Id)/$endpoint"] -gt 1) {
            $state = 'Fail'
            $finding = 'Correct the missing or repeated component identity in Fleet Manager. See [KB 441858](https://knowledge.broadcom.com/external/article/441858).'
        } elseif ($product.Id -eq 'vrli' -and $product.Version -match '^(?<release>9\.0\.\d+(?:\.\d+)?)(?:-\d+)?$' -and [Version]$Matches.release -lt $logsFixedRelease) {
            $state = 'Warning'
            $finding = 'Check Logs for primary-node restarts. Confirm a fixed build in [KB 439198](https://knowledge.broadcom.com/external/article/439198).'
        }
        if ($state -ne 'Fail' -and $product.ImportEndpoint -and $product.Id -ne 'vrops') {
            $transport = Test-VcfUpgradePrecheckFleetImportTransport -ComponentType $types[$product.Id] -Endpoint $endpoint
            if ($transport.Status -eq 'Fail') {
                $state = 'Fail'
                $finding = 'Replace the Networks certificate with one that includes the platform IP as an IP-address SAN. See [KB 440459](https://knowledge.broadcom.com/external/article/440459).'
            } elseif ($transport.Reachability -eq 'Unreachable' -or $transport.CertificateSan -eq 'Unverified') {
                $state = 'Warning'
                $finding = 'Verify the import endpoint from SDDC Manager. Follow [KB 441858](https://knowledge.broadcom.com/external/article/441858).'
            }
        }
        if ($product.Id -in 'vra', 'vidb') {
            $credentialStatus = 'Verify SSH and sudo as vmware-system-user. See [KB 424323](https://knowledge.broadcom.com/external/article/424323).'
        }
        if ($product.Id -in 'vrni', 'vrli') {
            $credentialStatus = 'Verify the import account. Follow [KB 441858](https://knowledge.broadcom.com/external/article/441858).'
            if ($endpoint -and $state -ne 'Fail' -and $transport.Reachability -eq 'Reachable') {
                $credential = $ImportCredentialByEndpoint[$endpoint]
                if ($credential -is [PSCredential]) {
                    $credentialStatus = Test-VcfUpgradePrecheckFleetImportApiCredential -ComponentType $types[$product.Id] -Credential $credential -Endpoint $endpoint
                    if ($credentialStatus -ne 'Accepted') {
                        $state = 'Warning'
                        $finding = 'Verify HTTPS trust and the import account. Follow [KB 441858](https://knowledge.broadcom.com/external/article/441858).'
                    }
                }
            }
        }
        [PSCustomObject]@{
            Component = $product.Name; ComponentType = $types[$product.Id]; Fqdn = $fqdn
            ImportEndpoint = $endpoint; Port = $transport.Port; 'VCF Upgrade PreCheck runner reachability' = $transport.Reachability
            CertificateSan = $transport.CertificateSan; 'Import credential' = $credentialStatus; SourceVersion = $product.Version; Status = $state; Finding = $finding
        }
    })
    if ($rows.Count -eq 0) {
        return New-VcfUpgradePrecheckResult @resultArgs -Status Skipped -SkipReasonTag 'No managed components found'
    }
    $status = 'Warning'
    if ($rows.Status -contains 'Fail') { $status = 'Fail' }
    return New-VcfUpgradePrecheckResult @resultArgs -Status $status -Rows $rows -CompletedAt (Get-Date) -Detail 'Use the import endpoints to verify Fleet registration after deployment. Transport observations come from the VCF Upgrade PreCheck runner.'
}
#endregion Fleet import readiness
