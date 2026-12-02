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
#region SddcTrustAndKnownHostsHealth
function Get-VcfUpgradePrecheckTrustHealthProbeScript {
    <#
        .SYNOPSIS
        Loads the read-only native trust health collector for guest operations.
        .DESCRIPTION
        Reads two fixed loopback GET endpoints using appliance Python 3 without bytecode writes.
        .EXAMPLE
        Get-VcfUpgradePrecheckTrustHealthProbeScript
        .NOTES
        No credentials or user-controlled endpoints are embedded in the script.
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param ()

    $path = Join-Path -Path $PSScriptRoot -ChildPath '../../../Tools/Probes/SddcTrustHealthProbe.py'
    $source = Get-Content -LiteralPath $path -Raw -ErrorAction Stop
    $encodedSource = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($source))
    return "python3 -B - <<'VCF_TRUST_HEALTH_PROBE'`nimport base64`nexec(compile(base64.b64decode('$encodedSource'), 'SddcTrustHealthProbe.py', 'exec'))`nVCF_TRUST_HEALTH_PROBE"
}
function ConvertTo-VcfUpgradePrecheckTrustHealthAssessment {
    <#
        .SYNOPSIS
        Evaluates independent native trust-store and known-hosts findings.
        .DESCRIPTION
        Requires explicit SUCCESS with an empty failure list. Known native failures fail;
        unknown, duplicate, missing, or contradictory evidence reports Fail per finding.
        .PARAMETER Evidence
        Decoded guest collector evidence.
        .PARAMETER Fqdn
        Expected manager identity.
        .EXAMPLE
        ConvertTo-VcfUpgradePrecheckTrustHealthAssessment -Evidence $evidence -Fqdn 'sddc.example.com'
        .NOTES
        Trust-store password and file permission health are separate from certificate expiration.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [PSObject]$Evidence,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $rows = [System.Collections.Generic.List[Object]]::new()
    $validNames = @($Fqdn.TrimEnd('.'), ($Fqdn -split '\.')[0])
    $envelopeDetail = ''
    if ($null -eq $Evidence) {
        $envelopeDetail = 'The trust health collector returned no evidence. Verify appliance Python 3 and rerun this check.'
    } elseif ($Evidence.SchemaVersion -ne 1) {
        $envelopeDetail = 'Trust health evidence has a missing or unsupported schema; expected SchemaVersion 1. Verify that the module and packaged collector are from the same installation.'
    } elseif (([String]$Evidence.ApplianceName).TrimEnd('.') -notin $validNames) {
        $envelopeDetail = "Trust health evidence identifies appliance '$($Evidence.ApplianceName)'; expected '$Fqdn'. Verify the manager hostname and guest target."
    } elseif ($Evidence.Findings -isnot [Array]) {
        $envelopeDetail = 'Trust health evidence has a missing or invalid Findings array. Verify the packaged collector and rerun this check.'
    }
    $validEnvelope = -not $envelopeDetail
    $definitions = @(
        @{ Id = 'trust_store'; Name = 'Trust store'; Failures = @('PERMISSIONS_FAILURE', 'PASSWORD_FAILURE') },
        @{ Id = 'known_hosts'; Name = 'SSH known hosts'; Failures = @('PERMISSIONS_FAILURE') }
    )
    $collectionDetails = @{
        REQUEST_FAILED = 'The local commonsvcs request failed. Verify that commonsvcs is running and listening on localhost port 7100.'
        INVALID_RESPONSE = 'The local commonsvcs endpoint returned invalid health JSON. Verify the endpoint response and appliance version.'
        HTTP_STATUS = 'The local commonsvcs endpoint returned an unsuccessful HTTP status. Verify service availability and endpoint support.'
    }
    foreach ($definition in $definitions) {
        $row = [PSCustomObject]@{
            Finding = $definition.Name; NativeStatus = 'Unavailable'; FailureFiles = ''; Status = 'Fail'
            CollectionErrorCode = 'INVALID_ENVELOPE'
            Detail = $envelopeDetail
        }
        if ($validEnvelope) {
            $matchingFindings = @($Evidence.Findings | Where-Object { $_.Id -ceq $definition.Id })
            $row.CollectionErrorCode = 'FINDING_COUNT'
            $row.Detail = 'Expected exactly one native finding; evidence is missing or duplicated.'
            if ($matchingFindings.Count -eq 1) {
                $finding = $matchingFindings[0]
                $row.CollectionErrorCode = 'INVALID_FINDING'
                $row.Detail = 'Native status and failure filenames are missing, unsupported, or inconsistent. Verify the endpoint response.'
                $collectionCode = [String]$finding.CollectionErrorCode
                if ($collectionDetails.ContainsKey($collectionCode)) {
                    $row.CollectionErrorCode = $collectionCode
                    $row.Detail = $collectionDetails[$collectionCode]
                } elseif ($collectionCode -cmatch '^HTTP_STATUS_([1-5][0-9]{2})$') {
                    $row.CollectionErrorCode = $collectionCode
                    $row.Detail = "The local commonsvcs endpoint returned HTTP $($Matches[1]). Verify service availability and endpoint support on this appliance version."
                } elseif ($collectionCode) {
                    $row.CollectionErrorCode = 'COLLECTION_FAILED'
                    $row.Detail = 'Native health collection failed. Verify the local commonsvcs health endpoint.'
                }
                $files = @($finding.FailureFiles)
                $validFiles = $finding.FailureFiles -is [Array] -and
                    @($files | Where-Object { $_ -isnot [String] -or [String]::IsNullOrWhiteSpace($_) }).Count -eq 0
                if (-not $finding.CollectionErrorCode -and $finding.NativeStatus -is [String] -and $validFiles) {
                    if ($finding.NativeStatus -ceq 'SUCCESS' -and $files.Count -eq 0) {
                        $row.NativeStatus = 'SUCCESS'; $row.Status = 'Pass'
                    } elseif ($finding.NativeStatus -cin $definition.Failures -and $files.Count -gt 0) {
                        $row.NativeStatus = $finding.NativeStatus
                        $row.FailureFiles = $files -join '; '; $row.Status = 'Fail'
                    }
                }
                if ($row.NativeStatus -ne 'Unavailable') {
                    $row.CollectionErrorCode = ''
                    $row.Detail = ''
                }
            }
        }
        $rows.Add($row)
    }
    $status = 'Pass'
    if (@($rows | Where-Object Status -eq 'Fail').Count -gt 0) { $status = 'Fail' }
    return [PSCustomObject]@{ Status = $status; Rows = $rows.ToArray() }
}
function Test-VcfSddcTrustAndKnownHostsHealth {
    <#
        .SYNOPSIS
        Checks native SDDC Manager trust-store and SSH known-hosts health.
        .DESCRIPTION
        Uses a single management-vCenter guest operation to GET the two commonsvcs health
        endpoints locally. Preserves independent findings without launching a native assessment.
        .PARAMETER Context
        Current manager identity, management vCenter, and root credential flow.
        .PARAMETER DisplayName
        Optional friendly display name.
        .EXAMPLE
        Test-VcfSddcTrustAndKnownHostsHealth -Context $context
        .NOTES
        VCF 5.x and VCF 9. Never regenerates certificates, synchronizes hosts, or replaces trust entries.
    #>

    [CmdletBinding()]
    [OutputType([PSObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$DisplayName = ''
    )

    $startedAt = Get-Date
    $arguments = @{ CheckId = 'sddc_trust_and_known_hosts_health'; TargetComponent = [String]$Context.SddcManagerFqdn; StartedAt = $startedAt; DisplayName = $DisplayName }
    try {
        $vcenter = Get-VcfUpgradePrecheckPrimaryVCenterFqdn -Context $Context
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $vcenter
        $credential = Get-VcfUpgradePrecheckSddcManagerRootCredential -Context $Context
        $vmName = ($Context.SddcManagerFqdn -split '\.')[0]
        $probeScript = Get-VcfUpgradePrecheckTrustHealthProbeScript
        $maxAttempts = 3
        for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
            $command = Invoke-VcfApplianceCommand -VmName $vmName -Server $vcenter -Fqdn $Context.SddcManagerFqdn -Context $Context -Credential $credential -ScriptText $probeScript
            if (-not $command.Success -or -not [String]::IsNullOrWhiteSpace($command.ScriptOutput)) { break }
            Write-LogMessage -Type DEBUG -Message "Trust health collector returned empty output on attempt $attempt of $maxAttempts."
            if ($attempt -lt $maxAttempts) { Start-Sleep -Seconds 2 }
        }
        if (-not $command.Success) {
            return New-VcfUpgradePrecheckResult @arguments -Status Fail -Detail 'Native trust health could not be collected. Verify guest operations, root credentials, appliance Python 3, and local commonsvcs availability.' -CompletedAt (Get-Date)
        }
        $evidence = $command.ScriptOutput | ConvertFrom-Json -ErrorAction Stop
        if (@($evidence).Count -ne 1) { throw [System.InvalidOperationException]::new('Expected one trust health evidence object.') }
        $assessment = ConvertTo-VcfUpgradePrecheckTrustHealthAssessment -Evidence $evidence -Fqdn $Context.SddcManagerFqdn
        $detail = 'Checked native trust-store permissions/passwords and known-hosts permissions independently. Fail rows identify unavailable or inconsistent evidence; expiration and remote host-key comparisons require separate validation.'
        return New-VcfUpgradePrecheckResult @arguments -Status $assessment.Status -Rows $assessment.Rows -Detail $detail -CompletedAt (Get-Date)
    } catch {
        return New-VcfUpgradePrecheckResult @arguments -Status Fail -Exception 'Native trust health evidence could not be evaluated. Verify manager identity, guest access, and the local commonsvcs health endpoints.' -CompletedAt (Get-Date)
    }
}
#endregion
