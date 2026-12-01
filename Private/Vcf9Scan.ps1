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
#region VCF 9 scan

function Get-VcfUpgradePrecheckVcf9CredentialFailureMessage {

    <#
        .SYNOPSIS
        Builds the user-facing message for a failed VCF 9 connection check.
        .DESCRIPTION
        Classifies the failure detail as a missing SDK command, rejected credentials, an expired or untrusted
        certificate, or an unreachable appliance. The detail itself is not returned.
        .PARAMETER Name
        Display name of the component, such as "SDDC Manager".
        .PARAMETER Fqdn
        FQDN of the appliance.
        .PARAMETER Detail
        Exception message from the failed connection attempt.
        .OUTPUTS
        [String]
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name 'SDDC Manager' -Fqdn 'sddc.example.com' -Detail 'HTTP 401'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Name,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter()] [AllowEmptyString()] [String]$Detail = ''
    )

    if ($Detail -match "Required PowerCLI command '(Connect-VcfOpsServer|Connect-VcfSddcManagerServer)' is unavailable") {
        $commandName = $Matches[1]
        $moduleName = 'VMware.Sdk.Vcf.Ops'
        if ($commandName -eq 'Connect-VcfSddcManagerServer') { $moduleName = 'VMware.Sdk.Vcf.SddcManager' }
        return "Required PowerCLI command '$commandName' is unavailable. Repair the $moduleName module in the VCF.PowerCLI installation, then restart PreCheck. See the log for import and repair steps."
    }
    if (Test-VcfUpgradePrecheckCertificateExpiredText -Text $Detail) {
        return "The certificate for $Name at $Fqdn is expired or not yet valid. Renew or replace it and check that the clocks are in sync."
    }
    if ($Detail -match '(?i)certificate|\bssl\b|\btls\b|trust relationship') {
        return "Could not verify the certificate for $Name at $Fqdn. Check the trusted CA or the lab TLS setting."
    }
    if ($Detail -match '(?i)\b40[13]\b|unauthori[sz]ed|authentication failed|username[/ ]*(and )?password|not valid|invalid credentials|forbidden') {
        return "$Name at $Fqdn did not accept the supplied credentials. Check the username and password."
    }
    return "Could not connect to $Name at $Fqdn. Check the FQDN and network connection."
}
function Invoke-VcfUpgradePrecheckVcf9RootCredentialProbe {

    <#
        .SYNOPSIS
        Verifies one SDDC Manager appliance root password through VMware Tools guest operations.
        .DESCRIPTION
        Connects to the SDDC Manager API with a private context, runs Test-VcfUpgradePrecheckSddcManagerRootCredential,
        and disconnects when it owns the context. Returns a status and a user-facing message that does not expose SDK
        details or credentials.
        .PARAMETER AllowInsecureTls
        Trusts an untrusted SDDC Manager certificate.
        .PARAMETER Context
        Optional connected context owned by this validation attempt. The caller disconnects it.
        .PARAMETER Fqdn
        FQDN of the SDDC Manager appliance.
        .PARAMETER Password
        SDDC Manager API password.
        .PARAMETER RootPassword
        SDDC Manager appliance root password to verify.
        .PARAMETER Username
        SDDC Manager API username.
        .OUTPUTS
        [PSCustomObject] with Success and Message.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9RootCredentialProbe -Fqdn 'sddc.example.com' -Username 'administrator@vsphere.local' -Password $api -RootPassword $root
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter(Mandatory = $true)] [SecureString]$RootPassword,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username
    )

    $ownsContext = $null -eq $Context
    if ($ownsContext) {
        $Context = New-VcfUpgradePrecheckContext
        $Context.AllowInsecureTls = $AllowInsecureTls.IsPresent
    } elseif (-not $Context.SddcManagerConnection -or $Context.SddcManagerFqdn -ine $Fqdn -or $Context.AllowInsecureTls -ne $AllowInsecureTls.IsPresent) {
        throw [System.ArgumentException]::new('The shared credential validation context must be connected to the requested SDDC Manager with the same TLS policy.')
    }
    try {
        if ($ownsContext) { Connect-VcfUpgradePrecheckSddcManager -Context $Context -Fqdn $Fqdn -User $Username -Password $Password -IgnoreInvalidCertificate:$AllowInsecureTls }
        $validation = Test-VcfUpgradePrecheckSddcManagerRootCredential -Context $context -RootCredential ([PSCredential]::new('root', $RootPassword))
    } catch {
        Write-LogMessage -Type DEBUG -Message "Root credential probe for `"$Fqdn`" could not run: $($_.Exception.Message)"
        return [PSCustomObject]@{ Success = $false; Message = "Could not verify the root password for SDDC Manager at $Fqdn. Check the network connection and that the management vCenter is reachable." }
    } finally {
        if ($ownsContext) { Disconnect-VcfUpgradePrecheckAll -Context $Context }
    }
    if ($validation.Success) { return [PSCustomObject]@{ Success = $true; Message = $null } }
    if ($validation.ErrorCategory -eq 'GuestAuthenticationFailed') {
        return [PSCustomObject]@{ Success = $false; Message = "SDDC Manager at $Fqdn did not accept the root password. Check the password." }
    }
    return [PSCustomObject]@{ Success = $false; Message = "Could not verify the root password for SDDC Manager at $Fqdn. Check that the management vCenter is reachable and VMware Tools is running on the appliance." }
}
function Get-VcfUpgradePrecheckVcf9StoredCredentialPhase {

    <#
        .SYNOPSIS
        Converts one stored-credential login attempt into a credential check phase.
        .DESCRIPTION
        Classifies a connector failure as a rejected stored credential or an inconclusive attempt.
        Messages name the component and the SDDC Manager that holds the credential, and never
        include SDK or cmdlet detail.
        .PARAMETER Fqdn
        FQDN of the component that was signed in to.
        .PARAMETER Kind
        Component label used in the phase name and message.
        .PARAMETER Manager
        FQDN of the SDDC Manager that stores the credential.
        .PARAMETER Failure
        Connector failure text, or empty when the sign-in succeeded.
        .OUTPUTS
        [PSCustomObject] with name, status and error.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9StoredCredentialPhase -Fqdn 'vc01.example.com' -Kind 'vCenter SSO' -Manager 'sddc.example.com' -Failure ''
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyString()] [String]$Failure,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Kind,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Manager
    )

    $name = "$Kind Stored Credential ($Fqdn)"
    if ([String]::IsNullOrEmpty($Failure)) { return [PSCustomObject]@{ name = $name; status = 'pass'; error = $null } }
    if ($Failure -match '(?i)authentication failed|login failed|rejected credential|40[13]\b') {
        return [PSCustomObject]@{ name = $name; status = 'fail'
            error = "The $Kind password that SDDC Manager $Manager has stored for $Fqdn was rejected. Update it in SDDC Manager so it matches the component, then rerun." }
    }
    return [PSCustomObject]@{ name = $name; status = 'fail'
        error = "Could not verify the $Kind password that SDDC Manager $Manager has stored for $Fqdn. Check that $Fqdn is reachable." }
}
function Invoke-VcfUpgradePrecheckVcf9StoredCredentialProbe {

    <#
        .SYNOPSIS
        Verifies that the vCenter SSO and NSX Manager passwords stored in SDDC Manager still sign in.
        .DESCRIPTION
        Connects to one SDDC Manager with a private context, then signs in once to every vCenter and
        NSX Manager cluster it manages using the credentials it has on file. Each component gets one
        attempt; the connectors cache a failure, so a rejected password is never retried and cannot
        accumulate lockout attempts. Disconnects when it owns the context.
        .PARAMETER AllowInsecureTls
        Trusts untrusted component certificates.
        .PARAMETER Context
        Optional connected context owned by this validation attempt. The caller disconnects it.
        .PARAMETER Fqdn
        FQDN of the SDDC Manager appliance.
        .PARAMETER Password
        SDDC Manager API password.
        .PARAMETER Username
        SDDC Manager API username.
        .OUTPUTS
        [PSCustomObject[]] phases with name, status and error.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9StoredCredentialProbe -Fqdn 'sddc.example.com' -Username 'administrator@vsphere.local' -Password $api
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject[]])]
    Param (
        [Parameter()] [Switch]$AllowInsecureTls,
        [Parameter()] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username
    )

    $ownsContext = $null -eq $Context
    if ($ownsContext) {
        $Context = New-VcfUpgradePrecheckContext
        $Context.AllowInsecureTls = $AllowInsecureTls.IsPresent
    } elseif (-not $Context.SddcManagerConnection -or $Context.SddcManagerFqdn -ine $Fqdn -or $Context.AllowInsecureTls -ne $AllowInsecureTls.IsPresent) {
        throw [System.ArgumentException]::new('The shared credential validation context must be connected to the requested SDDC Manager with the same TLS policy.')
    }
    $phases = [System.Collections.Generic.List[Object]]::new()
    try {
        if ($ownsContext) { Connect-VcfUpgradePrecheckSddcManager -Context $Context -Fqdn $Fqdn -User $Username -Password $Password -IgnoreInvalidCertificate:$AllowInsecureTls }
        $vcenterFqdns = @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $context | Where-Object { -not $context.AriaOnlyVCenterFqdns.ContainsKey($_) })
        $nsxFqdns = @(Get-VcfUpgradePrecheckDomain | ForEach-Object { $_.NsxtCluster.VipFqdn } | Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
        foreach ($vcenterFqdn in $vcenterFqdns) {
            $failure = ''
            try { Connect-VcfUpgradePrecheckVCenter -Context $context -Fqdn $vcenterFqdn -Quiet } catch { $failure = $_.Exception.Message }
            $phases.Add((Get-VcfUpgradePrecheckVcf9StoredCredentialPhase -Fqdn $vcenterFqdn -Kind 'vCenter SSO' -Manager $Fqdn -Failure $failure))
        }
        foreach ($nsxFqdn in $nsxFqdns) {
            $failure = ''
            try { Connect-VcfUpgradePrecheckNsxManager -Context $context -Fqdn $nsxFqdn } catch { $failure = $_.Exception.Message }
            $phases.Add((Get-VcfUpgradePrecheckVcf9StoredCredentialPhase -Fqdn $nsxFqdn -Kind 'NSX Manager' -Manager $Fqdn -Failure $failure))
        }
    } catch {
        Write-LogMessage -Type DEBUG -Message "Stored credential probe for `"$Fqdn`" could not run: $($_.Exception.Message)"
        $phases.Add([PSCustomObject]@{ name = "Stored Credentials ($Fqdn)"; status = 'fail'
            error = "Could not read the stored component credentials from SDDC Manager at $Fqdn. Check the network connection and that the SDDC Manager inventory is available." })
    } finally {
        if ($ownsContext) { Disconnect-VcfUpgradePrecheckAll -Context $Context }
    }
    return $phases.ToArray()
}
function Invoke-VcfUpgradePrecheckEndpointCredentialProbe {

    <#
        .SYNOPSIS
        Checks TCP reachability and then credentials for one endpoint and returns a status.
        .DESCRIPTION
        Skips the login when TCP 443 does not answer within the timeout. Otherwise runs the supplied
        connect scriptblock and classifies a failure as authentication failed, timed out, or
        connection failed. Detail goes to the DEBUG log and the result; nothing is written at INFO.
        .PARAMETER Name
        Display name of the component, such as "SDDC Manager".
        .PARAMETER Fqdn
        FQDN of the appliance.
        .PARAMETER Connect
        Scriptblock that authenticates, disconnects, and throws on failure.
        .PARAMETER TimeoutSeconds
        Maximum time to wait for the TCP 443 pre-flight.
        .OUTPUTS
        [PSCustomObject] with Name, Fqdn, Status, and Detail.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckEndpointCredentialProbe -Name 'SDDC Manager' -Fqdn 'sddc.example.com' -Connect { Connect-VcfSddcManagerServer -Server 'sddc.example.com' }
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Name,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter(Mandatory = $true)] [ScriptBlock]$Connect,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 300)] [Int]$TimeoutSeconds = 5
    )

    $statusByCategory = @{
        NetworkUnreachable   = 'unreachable'
        AuthenticationFailed = 'authentication failed'
        TimedOut             = 'timed out'
        Unknown              = 'connection failed'
    }
    if (-not (Test-VcfUpgradePrecheckTcpConnectivity -ComputerName $Fqdn -Port 443 -TimeoutSeconds $TimeoutSeconds)) {
        $detail = "Could not reach `"$Fqdn`" on port 443 within $TimeoutSeconds second(s)."
        Write-LogMessage -Type DEBUG -Message "${Name}: $detail"
        return [PSCustomObject]@{ Name = $Name; Fqdn = $Fqdn; Status = 'unreachable'; Detail = $detail }
    }
    try {
        $null = & $Connect
    } catch {
        $detail = [String]$_.Exception.Message
        $category = 'Unknown'
        if (-not [String]::IsNullOrWhiteSpace($detail)) {
            $category = Get-VcfUpgradePrecheckSddcManagerConnectionFailureCategory -ErrorMessage $detail
        }
        Write-LogMessage -Type DEBUG -Message "${Name} at ${Fqdn}: $detail"
        return [PSCustomObject]@{ Name = $Name; Fqdn = $Fqdn; Status = $statusByCategory[$category]; Detail = $detail }
    }
    return [PSCustomObject]@{ Name = $Name; Fqdn = $Fqdn; Status = 'success'; Detail = '' }
}
function Format-VcfUpgradePrecheckCredentialProbeMessage {

    <#
        .SYNOPSIS
        Builds the one-line log message for a credential probe result.
        .DESCRIPTION
        Names the component, the full FQDN, the account that was tried, and the outcome, using the same wording as the VCF 5 credential check.
        .PARAMETER Result
        Object returned by Invoke-VcfUpgradePrecheckEndpointCredentialProbe.
        .PARAMETER Username
        Account the probe signed in with.
        .OUTPUTS
        [String]
        .EXAMPLE
        Format-VcfUpgradePrecheckCredentialProbeMessage -Result $result -Username 'admin'
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Result,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Username
    )

    $target = "$($Result.Name) `"$($Result.Fqdn)`" as `"$Username`""
    switch ([String]$Result.Status) {
        'success' { return "Authentication successful: $target." }
        'authentication failed' { return "Authentication failed: $target." }
        default { return "Could not connect to $target`: $($Result.Status)." }
    }
}
function Get-VcfUpgradePrecheckCredentialProbeSummary {

    <#
        .SYNOPSIS
        Builds the closing log line that counts verified and failed endpoints.
        .PARAMETER Result
        Objects returned by Invoke-VcfUpgradePrecheckEndpointCredentialProbe.
        .OUTPUTS
        [String]
        .EXAMPLE
        Get-VcfUpgradePrecheckCredentialProbeSummary -Result $results
    #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [PSObject[]]$Result
    )

    $verified = @($Result | Where-Object { $_.Status -eq 'success' }).Count
    $parts = [System.Collections.Generic.List[String]]::new()
    $parts.Add("$verified of $($Result.Count) endpoints verified")
    foreach ($status in @('authentication failed', 'unreachable', 'timed out', 'connection failed')) {
        $count = @($Result | Where-Object { $_.Status -eq $status }).Count
        if ($count -gt 0) { $parts.Add("$count $status") }
    }
    return "Credential check complete: $($parts -join ', ')"
}
function Resolve-VcfUpgradePrecheckVcf9RunCheckGroup {

    <#
        .SYNOPSIS
        Resolves the VCF 9 checks supported by the current scan runner.
        .DESCRIPTION
        Accepts enabled management-service checks and manager-scoped infrastructure checks with supported connections.
        .PARAMETER CheckId
        Explicit catalog IDs to run.
        .OUTPUTS
        [PSCustomObject] with Operations, Fleet, Automation, and manager-scoped check arrays.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcf9RunCheckGroup -CheckId 'ops_health', 'fleet_manager_status', 'sddc_check_failed_task'
        .NOTES
        Check sets outside these areas and connection roles remain gated.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$CheckId
    )

    $operations = [System.Collections.Generic.List[Object]]::new()
    $fleet = [System.Collections.Generic.List[Object]]::new()
    $automation = [System.Collections.Generic.List[Object]]::new()
    $sddc = [System.Collections.Generic.List[Object]]::new()
    foreach ($check in @(Resolve-VcfUpgradePrecheckCheckList -CheckId $CheckId)) {
        if ('VCF9' -notin $check.SupportedEnvironmentTypes) {
            throw [System.ArgumentException]::new("Check '$($check.Id)' is not enabled for VCF 9 execution.")
        }
        if ($check.Area -in @('VCF Management Services', 'SDDC Manager') -and
            'VcfOperations' -in $check.RequiresConnections -and
            @($check.RequiresConnections | Where-Object { $_ -ne 'VcfOperations' }).Count -eq 0) {
            $operations.Add($check)
        } elseif ($check.Area -eq 'VCF Management Services' -and
            'FleetManager' -in $check.RequiresConnections -and
            @($check.RequiresConnections | Where-Object { $_ -ne 'FleetManager' }).Count -eq 0) {
            $fleet.Add($check)
        } elseif ($check.Area -eq 'VCF Management Services' -and $check.RequiresConnections.Count -eq 1 -and 'VcfAutomation' -in $check.RequiresConnections) {
            $automation.Add($check)
        } elseif ($check.Id -eq 'password_complexity' -and $check.Area -eq 'vCenter' -and $check.RequiresConnections.Count -eq 0) {
            $sddc.Add($check)
        } elseif ($check.Area -in @('SDDC Manager', 'ESX', 'vCenter', 'vSAN') -and
            $check.RequiresConnections.Count -gt 0 -and
            @($check.RequiresConnections | Where-Object { $_ -notin @('SddcManager', 'VCenter') }).Count -eq 0) {
            $sddc.Add($check)
        } elseif ($check.Area -eq 'NSX' -and
            $check.RequiresConnections.Count -gt 0 -and
            @($check.RequiresConnections | Where-Object { $_ -notin @('SddcManager', 'NsxManager') }).Count -eq 0) {
            $sddc.Add($check)
        } else {
            throw [System.ArgumentException]::new("Check '$($check.Id)' is not enabled for VCF 9 execution.")
        }
    }
    return [PSCustomObject]@{ Operations = $operations.ToArray(); Fleet = $fleet.ToArray(); Automation = $automation.ToArray(); Sddc = $sddc.ToArray() }
}
function New-VcfUpgradePrecheckVcf9OperationsCheckParameter {

    <#
        .SYNOPSIS
        Binds only the dependencies needed by a selected Operations check.
        .DESCRIPTION
        Uses SDK sessions for public checks and request-scoped credentials for CASA checks.
        .PARAMETER AllowInsecureTls
        Explicit certificate exception for REST checks.
        .PARAMETER CheckId
        Validated catalog ID.
        .PARAMETER Connection
        Current Operations SDK connection.
        .PARAMETER Credential
        Current session-only Operations credential.
        .PARAMETER Fqdn
        Operations target address.
        .PARAMETER LicenseCriticalPercent
        Critical license-utilization threshold.
        .PARAMETER LicenseWarningPercent
        Warning license-utilization threshold.
        .PARAMETER SddcManager
        Configured manager identities for filesystem checks and certificate component labels.
        .OUTPUTS
        [Hashtable] Parameters for the selected check.
        .EXAMPLE
        New-VcfUpgradePrecheckVcf9OperationsCheckParameter -CheckId 'ops_health' -Connection $connection -Credential $credential -Fqdn 'ops.example.com' -SddcManager $managers
        .NOTES
        Threshold-window overrides are applied by the runner after dependency binding.
    #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $true)] [String]$CheckId,
        [Parameter(Mandatory = $true)] [PSObject]$Connection,
        [Parameter(Mandatory = $true)] [PSCredential]$Credential,
        [Parameter(Mandatory = $true)] [String]$Fqdn,
        [Parameter(Mandatory = $false)] [Int]$LicenseCriticalPercent = 95,
        [Parameter(Mandatory = $false)] [Int]$LicenseWarningPercent = 85,
        [Parameter(Mandatory = $true)] [Object[]]$SddcManager
    )

    if ($CheckId -in @('ops_cluster_readiness', 'ops_node_time_skew')) {
        return @{ Fqdn = $Fqdn; Credential = $Credential; AllowInsecureTls = $AllowInsecureTls }
    }
    $parameters = @{ Connection = $Connection; Fqdn = $Fqdn }
    if ($CheckId -in @('ops_license_manager', 'ops_license_utilization', 'ops_active_critical_alert', 'ops_adapter_collection')) {
        $parameters.AllowInsecureTls = $AllowInsecureTls
    }
    if ($CheckId -in @('ops_health', 'ops_upgrade_health')) {
        $parameters.Credential = $Credential
        $parameters.AllowInsecureTls = $AllowInsecureTls
    }
    if ($CheckId -eq 'ops_license_utilization') {
        $parameters.CriticalPercent = $LicenseCriticalPercent
        $parameters.WarningPercent = $LicenseWarningPercent
    } elseif ($CheckId -eq 'sddc_manager_filesystem_usage_v9') {
        $parameters.SddcManager = $SddcManager
    } elseif ($CheckId -eq 'ops_certificate_expiration') {
        $parameters.Remove('Connection')
        $parameters.Credential = $Credential
        $parameters.AllowInsecureTls = $AllowInsecureTls
    }
    return $parameters
}
function Invoke-VcfUpgradePrecheckVcf9OperationsCheck {

    <#
        .SYNOPSIS
        Runs selected VCF Operations checks once for a VCF 9 environment.
        .DESCRIPTION
        Opens one SDK connection and publishes each check before starting the next. Disconnects without stopping
        the remaining environment check groups if a connection or check fails.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .PARAMETER AriaOpsAlertLookbackDays
        Alert start-time window of 1 to 365 days; 0 keeps the default of 30.
        .PARAMETER CertificateWarningThresholdDays
        Certificate warning window; 0 keeps the default of 45 days.
        .PARAMETER Check
        Validated VCF Operations check descriptors.
        .PARAMETER Operations
        Saved Operations identity and session-only SecureString password.
        .PARAMETER VcfDestinationRelease
        Operations target release or family for upgrade-path validation.
        .PARAMETER SddcManager
        Configured SDDC Manager identities used to scope appliance filesystem metrics.
        .PARAMETER LicenseCriticalPercent
        Critical utilization threshold for VCF 9.0 license allocations.
        .PARAMETER LicenseWarningThresholdDays
        License expiration warning window of 90 to 365 days; 0 keeps the check default.
        .PARAMETER LicenseWarningPercent
        Warning utilization threshold for VCF 9.0 license allocations.
        .OUTPUTS
        [Object[]] VCF Operations check results.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9OperationsCheck -Check $checks -Operations $operations
        .NOTES
        Each check result belongs to the environment, independent of SDDC Manager count.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$AriaOpsAlertLookbackDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$LicenseCriticalPercent = 95,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$LicenseWarningPercent = 85,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [PSObject]$Operations,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$SddcManager,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest'
    )

    $target = [String]$Operations.Fqdn
    $username = [String]$Operations.Username
    if ([String]::IsNullOrWhiteSpace($target) -or [String]::IsNullOrWhiteSpace($username) -or
        $Operations.Password -isnot [SecureString]) {
        throw [System.ArgumentException]::new('VCF Operations requires an FQDN, username, and SecureString password.')
    }
    $publishingResult = $false
    $connection = $null
    try {
        $credential = [PSCredential]::new($username, $Operations.Password)
        $connection = Connect-VcfUpgradePrecheckVcfOperations -Fqdn $target -Credential $credential -AllowInsecureTls:$AllowInsecureTls
        $operationsVersion = ''
        try { $operationsVersion = Get-VcfUpgradePrecheckVcfOperationsVersion -Connection $connection } catch {
            Write-LogMessage -Type WARNING -Message "Could not resolve the VCF Operations version for `"$target`": $($_.Exception.Message)"
        }
        Set-VcfUpgradePrecheckVcf9RunIdentity -Product Operations -Fqdn $target -Version $operationsVersion
        foreach ($selectedCheck in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selectedCheck
            try {
                $checkArgs = New-VcfUpgradePrecheckVcf9OperationsCheckParameter -CheckId $selectedCheck.Id -Connection $connection `
                    -Credential $credential -Fqdn $target -SddcManager $SddcManager -AllowInsecureTls:$AllowInsecureTls `
                    -LicenseCriticalPercent $LicenseCriticalPercent -LicenseWarningPercent $LicenseWarningPercent
                $invocation = Resolve-VcfUpgradePrecheckInvocationArgument -CheckId $selectedCheck.Id -Setting @{
                    VcfDestinationRelease = $VcfDestinationRelease; LicenseWarningThresholdDays = $LicenseWarningThresholdDays
                    CertificateWarningThresholdDays = $CertificateWarningThresholdDays
                    AriaOpsAlertLookbackDays = $AriaOpsAlertLookbackDays
                }
                foreach ($name in $invocation.Argument.Keys) { $checkArgs[$name] = $invocation.Argument[$name] }
                $override = $invocation.WarningOverride
                $checkResults = @(& $selectedCheck.Function @checkArgs | Where-Object { $null -ne $_ })
                if ($checkResults.Count -eq 0) { throw [IO.InvalidDataException]::new('The selected check returned no findings.') }
                foreach ($result in $checkResults) {
                    if ($null -ne $result) {
                        if ($null -ne $override) { Add-VcfUpgradePrecheckWarningThresholdNote -Result @($result) -Override $override }
                        $publishingResult = $true
                        $result
                        $publishingResult = $false
                    }
                }
            } catch {
                if ($publishingResult) { throw }
                $publishingResult = $true
                New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                    -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType VCF9 `
                    -Exception 'The VCF Operations check could not be completed.'
                $publishingResult = $false
            }
        }
    } catch {
        if ($publishingResult) { throw }
        foreach ($selectedCheck in $Check) {
            New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType VCF9 `
                -Exception 'Could not connect to VCF Operations. Check its network connection and credentials.'
        }
    } finally {
        if ($null -ne $connection) {
            try {
                Disconnect-VcfUpgradePrecheckVcfOperations -Connection $connection
            } catch {
                Write-LogMessage -Type WARNING -Message 'VCF Operations disconnect did not complete.'
            }
        }
    }
}
function Invoke-VcfUpgradePrecheckVcf9FleetCheck {

    <#
        .SYNOPSIS
        Runs selected Fleet Manager checks once for a VCF 9 environment.
        .DESCRIPTION
        Connects once to Fleet Manager, runs each selected check, and publishes each completed result before the next check. Records connection errors
        without stopping the subsequent SDDC Manager scan.
        .PARAMETER Check
        Validated Fleet check descriptors.
        .PARAMETER FleetManager
        Saved Fleet Manager identity and session-only SecureString password.
        .PARAMETER ManagementEndpoint
        Saved nonsecret management HTTPS identities.
        .PARAMETER OperationsFqdn
        Optional configured Operations identity, without credentials.
        .PARAMETER CertificateWarningThresholdDays
        Certificate warning override; zero keeps each check's default.
        .PARAMETER VcfDestinationRelease
        Selected upgrade destination, forwarded to appliance upgrade-path checks.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .OUTPUTS
        [Object[]] Fleet Manager check results.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9FleetCheck -Check $checks -FleetManager $fleet
        .NOTES
        Fleet Manager HTTP Basic authentication uses the in-memory session credential.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter()] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [Object[]]$Check,
        [Parameter(Mandatory = $true)] [PSObject]$FleetManager,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$ManagementEndpoint = @(),
        [Parameter()] [AllowEmptyString()] [String]$OperationsFqdn = '',
        [Parameter()] [ValidatePattern('^(?:latest|\d+\.\d+\.\d+(?:\.\d+)?)$')] [String]$VcfDestinationRelease = 'latest'
    )

    $target = [String]$FleetManager.Fqdn
    if ([String]::IsNullOrWhiteSpace($target) -or $FleetManager.Password -isnot [SecureString]) {
        throw [System.ArgumentException]::new('VCF Fleet Manager requires an FQDN and SecureString password.')
    }
    $publishingResult = $false
    try {
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn $target -Password $FleetManager.Password -AllowInsecureTls:$AllowInsecureTls
        foreach ($selectedCheck in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selectedCheck
            try {
                $checkArgs = @{ Connection = $connection }
                if ($selectedCheck.Id -in @('vcf_management_appliance_upgrade_path', 'vcf_automation_cluster_health', 'fleet_manager_import_readiness')) { $checkArgs.VcfDestinationRelease = $VcfDestinationRelease }
                if ($selectedCheck.Id -eq 'vcf_management_https_certificate') {
                    $endpoints = @($ManagementEndpoint)
                    $opsEndpoints = @($endpoints | Where-Object Type -ceq 'VCF Operations')
                    if ($OperationsFqdn -ne '' -and $opsEndpoints.Count -eq 0) { $endpoints += [PSCustomObject]@{ Type = 'VCF Operations'; Fqdn = $OperationsFqdn } }
                    elseif ($OperationsFqdn -ne '' -and $opsEndpoints.Count -eq 1 -and $opsEndpoints[0].Fqdn.TrimEnd('.') -ine $OperationsFqdn.TrimEnd('.')) {
                        throw [IO.InvalidDataException]::new('Configured Operations endpoint identities conflict.')
                    }
                    $checkArgs.Endpoint = $endpoints
                    $override = Resolve-VcfUpgradePrecheckWarningThresholdOverride -CheckId $selectedCheck.Id -CertificateWarningThresholdDays $CertificateWarningThresholdDays
                    if ($null -ne $override) { $checkArgs.WarningThresholdDays = $override.Days }
                }
                $checkResults = @(& $selectedCheck.Function @checkArgs | Where-Object { $null -ne $_ })
                if ($checkResults.Count -eq 0) { throw [IO.InvalidDataException]::new('The selected check returned no findings.') }
                foreach ($result in $checkResults) {
                    if ($null -ne $result) {
                        $publishingResult = $true
                        $result
                        $publishingResult = $false
                    }
                }
            } catch {
                if ($publishingResult) { throw }
                $publishingResult = $true
                New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                    -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9 `
                    -Exception 'The Fleet Manager check could not be completed.'
                $publishingResult = $false
            }
        }
    } catch {
        if ($publishingResult) { throw }
        foreach ($selectedCheck in $Check) {
            New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9 `
                -Exception 'Could not connect to VCF Fleet Manager. Check its network connection and credentials.'
        }
    }
}
function Write-VcfUpgradePrecheckVcf9CheckProgress {

    <#
        .SYNOPSIS
        Prints the next "[N/Total] Running <check>..." line for the active VCF 9 run.
        .DESCRIPTION
        Does nothing when no VCF 9 run is active, so group runners stay callable on their own.
        .PARAMETER Check
        The catalog check about to run (Resolve-VcfUpgradePrecheckCheckList).
        .OUTPUTS
        None. Writes directly to the console.
        .EXAMPLE
        Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selectedCheck
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Check
    )

    if ($null -eq $Script:VcfUpgradePrecheckVcf9Progress) { return }
    $Script:VcfUpgradePrecheckVcf9Progress.Index++
    Write-VcfUpgradePrecheckCheckProgress -Index $Script:VcfUpgradePrecheckVcf9Progress.Index -Total $Script:VcfUpgradePrecheckVcf9Progress.Total `
        -CheckId $Check.Id -DisplayName $Check.DisplayName
}
function Get-VcfUpgradePrecheckVcf9ScopeExclusion {

    <#
        .SYNOPSIS
        Lists the catalog areas that have no VCF 9 checks.
        .DESCRIPTION
        The VCF 9 runner accepts only checks that list VCF9 (Resolve-VcfUpgradePrecheckVcf9RunCheckGroup),
        so an area is out of scope when none of its checks does, including checks that list no types.
        .OUTPUTS
        [PSCustomObject[]] with area, reasonCode, reason, hint and checkCount.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9ScopeExclusion
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ()

    $observations = foreach ($check in @(Resolve-VcfUpgradePrecheckCheckList)) {
        $outcome = if ('VCF9' -in @($check.SupportedEnvironmentTypes)) { 'ran' } else { 'mode' }
        [PSCustomObject]@{ Area = $check.Area; Outcome = $outcome }
    }
    return @(Get-VcfUpgradePrecheckScopeExclusion -Observation @($observations) -EnvironmentType 'VCF9')
}
function Publish-VcfUpgradePrecheckVcf9Result {

    <#
        .SYNOPSIS
        Records one finalized VCF 9 result, prints its outcome and writes the partial report.
        .PARAMETER State
        Run state holding Results, RunId, CheckId, StartedAt, OutputPath, EnvironmentName, Cache,
        PublicationState and ScopeExclusion.
        .PARAMETER Result
        The finalized check result.
        .OUTPUTS
        None.
        .EXAMPLE
        Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $result
    #>

    [CmdletBinding()]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$State,
        [Parameter(Mandatory = $true)] [PSObject]$Result
    )

    $State.Results.Add($Result)
    Write-VcfUpgradePrecheckCheckOutcome -Result $Result
    $null = Write-VcfUpgradePrecheckVcf9Report -RunId $State.RunId -CheckId $State.CheckId -Result $State.Results.ToArray() `
        -StartedAt $State.StartedAt -OutputPath $State.OutputPath -EnvironmentName $State.EnvironmentName `
        -ScopeExclusion $State.ScopeExclusion -SerializedResultCache $State.Cache -PublicationState $State.PublicationState
}
function Invoke-VcfUpgradePrecheckVcf9Check {

    <#
        .SYNOPSIS
        Runs management services once and infrastructure checks per manager in one VCF 9 report.
        .DESCRIPTION
        Writes a partial report after each management-service and manager-scoped result.
        A run-local cache reuses JSON fragments for finalized results across these publications.
        Failed Operations or Fleet connections do not prevent other groups from running.
        .PARAMETER CheckId
        Explicit VCF 9-compatible check IDs.
        .PARAMETER SddcManager
        One or more saved SDDC Manager identities with session-only SecureString passwords.
        .PARAMETER FleetManager
        Fleet Manager identity with a session-only SecureString password when Fleet checks are selected.
        .PARAMETER Operations
        Operations identity with a session-only SecureString password when Operations checks are selected.
        .PARAMETER AriaOpsAlertLookbackDays
        Alert start-time window of 1 to 365 days; 0 keeps the default of 30.
        .PARAMETER CertificateWarningThresholdDays
        Certificate expiration warning window of 31 to 365 days; 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.
        .PARAMETER LicenseCriticalPercent
        Critical utilization threshold for VCF 9.0 license allocations.
        .PARAMETER LicenseWarningThresholdDays
        License expiration warning window of 90 to 365 days; 0 keeps the check default.
        .PARAMETER LicenseWarningPercent
        Warning utilization threshold for VCF 9.0 license allocations.
        .PARAMETER RunId
        Unique report run identifier.
        .PARAMETER HealthSummaryMaxPollAttempts
        Poll budget forwarded to each SDDC Manager health-summary check.
        .PARAMETER PreUpgradeCheckSetMaxPollAttempts
        Maximum status polls per domain assessment. Time spent running independent checks counts toward the wait budget.

        .PARAMETER PasswordWarningThresholdDays
        Password expiry warning window for manager-scoped checks; 0 preserves defaults.
        .PARAMETER MemoryCriticalThresholdPercent
        Optional critical host memory utilization percentage; zero preserves the default.
        .PARAMETER MemoryWarningThresholdPercent
        Optional warning host memory utilization percentage; zero preserves the default.
        .PARAMETER VcfDestinationRelease
        Destination release or family used by target-specific hardware checks.
        .PARAMETER DisableGuestOsChecks
        Skips checks requiring appliance GuestOS credentials without fetching credentials or running guest commands.
        .PARAMETER DatastoreFreeThresholdPercent
        Minimum non-vSAN datastore free percentage; default10.
        .PARAMETER VsanDatastoreFreeThresholdPercent
        Minimum vSAN datastore free percentage; default20.
        .PARAMETER VsanHclMaxConcurrentHosts
        Host concurrency forwarded to selected host-based checks for each manager.
        .PARAMETER OutputPath
        Findings directory.
        .PARAMETER EnvironmentName
        Saved environment display name.
        .PARAMETER SnapshotSizeWarningGb
        Saved snapshot SizeWarningGb threshold.
        .PARAMETER SnapshotSizeCriticalGb
        Saved snapshot SizeCriticalGb threshold.
        .PARAMETER SnapshotCountWarning
        Saved snapshot CountWarning threshold.
        .PARAMETER SnapshotCountCritical
        Saved snapshot CountCritical threshold.
        .PARAMETER SnapshotAgeWarningHours
        Saved snapshot AgeWarningHours threshold.
        .PARAMETER SnapshotAgeCriticalHours
        Saved snapshot AgeCriticalHours threshold.
        .PARAMETER Automation
        Optional Automation provider identity and session-only SecureString password.
        .PARAMETER ManagementEndpoint
        Saved Fleet and Automation identities without credentials.
        .PARAMETER AllowInsecureTls
        Allows the explicitly configured certificate exception.
        .OUTPUTS
        [Object[]] aggregate VCF 9 check results.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVcf9Check -CheckId 'ops_health', 'fleet_manager_status' -SddcManager $managers `
            -Operations $operations -FleetManager $fleet -RunId 'vcf9-run' -OutputPath './findings'
        .NOTES
        At least one SDDC Manager belongs to a VCF 9 environment; Fleet-only check selection
        still receives the saved manager list without connecting to it.
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter(Mandatory = $false)] [Switch]$AllowInsecureTls,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$AriaOpsAlertLookbackDays = 0,
        [Parameter()] [AllowNull()] [PSObject]$Automation = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 31 })] [Int]$CertificateWarningThresholdDays = 0,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$CheckId,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$DatastoreFreeThresholdPercent = 10,
        [Parameter(Mandatory = $false)] [Switch]$DisableGuestOsChecks,
        [Parameter(Mandatory = $false)] [AllowEmptyString()] [String]$EnvironmentName = '',
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$FleetManager = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$HealthSummaryMaxPollAttempts = 24,
        [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$LicenseCriticalPercent = 95,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$LicenseWarningPercent = 85,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$ManagementEndpoint = @(),
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryCriticalThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryWarningThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 40,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$SddcManager,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$VsanHclMaxConcurrentHosts = 10
    )

    Start-VcfUpgradePrecheckRunLogging
    Write-LogMessage -Type INFO -FileOnly -Message "===== Run $RunId started ====="
    Assert-VcfUpgradePrecheckVcf9SddcManager -SddcManager $SddcManager
    $extensionIds = @($CheckId | Where-Object { $_ -clike 'custom.*' })
    $catalogIds = @($CheckId | Where-Object { $_ -cnotlike 'custom.*' })
    $groups = [PSCustomObject]@{ Operations = @(); Fleet = @(); Automation = @(); Sddc = @() }
    if ($catalogIds.Count -gt 0) { $groups = Resolve-VcfUpgradePrecheckVcf9RunCheckGroup -CheckId $catalogIds }
    $extensionGroups = [PSCustomObject]@{ Manager = @(); Management = @() }
    if ($extensionIds.Count -gt 0) { $extensionGroups = Resolve-VcfUpgradePrecheckVcf9ExtensionGroup -ExtensionId $extensionIds }
    if ($groups.Fleet.Count -gt 0 -and $null -eq $FleetManager) {
        throw [System.ArgumentException]::new('VCF Fleet Manager credentials are required for selected checks.')
    }
    if ($groups.Operations.Count -gt 0 -and $null -eq $Operations) {
        throw [System.ArgumentException]::new('VCF Operations credentials are required for selected checks.')
    }
    $snapshotState=$null
    if ('vcenter_snapshot_size' -in $CheckId) {
        $snapshotState=New-VcfUpgradePrecheckSnapshotIdentityState -Endpoint $ManagementEndpoint -FleetManager $FleetManager -Operations $Operations -AllowInsecureTls:$AllowInsecureTls
        Initialize-VcfUpgradePrecheckSnapshotManagerIdentity -State $snapshotState -Manager $SddcManager -AllowInsecureTls:$AllowInsecureTls
    }
    $results = [System.Collections.Generic.List[Object]]::new()
    $recoveredReport = Get-VcfUpgradePrecheckRecoveryReport -OutputPath $OutputPath -RunId $RunId
    $reportCheckIds = @($CheckId)
    $reportStartedAt = Get-Date
    if ($null -ne $recoveredReport) {
        $results.AddRange([Object[]]$recoveredReport.results)
        $reportCheckIds = @($recoveredReport.checkIds)
        $reportStartedAt = [DateTime]$recoveredReport.startedAt
    }
    $publicationState = New-VcfUpgradePrecheckReportPublicationState
    $Script:VcfUpgradePrecheckVcf9RunIdentity = @{ Operations = [Ordered]@{}; SddcManager = [Ordered]@{} }
    if ($null -ne $Operations -and -not [String]::IsNullOrWhiteSpace([String]$Operations.Fqdn)) {
        Set-VcfUpgradePrecheckVcf9RunIdentity -Product Operations -Fqdn ([String]$Operations.Fqdn)
    }
    foreach ($manager in $SddcManager) { Set-VcfUpgradePrecheckVcf9RunIdentity -Product SddcManager -Fqdn ([String]$manager.Fqdn) }
    $runState = [PSCustomObject]@{
        Results = $results; RunId = $RunId; CheckId = $reportCheckIds; StartedAt = $reportStartedAt; OutputPath = $OutputPath
        EnvironmentName = $EnvironmentName; Cache = [System.Collections.Generic.List[Object]]::new()
        PublicationState = $publicationState; ScopeExclusion = @(Get-VcfUpgradePrecheckVcf9ScopeExclusion)
    }
    $Script:VcfUpgradePrecheckVcf9Progress = [PSCustomObject]@{ Index = 0; Total = $groups.Operations.Count + $groups.Fleet.Count + $groups.Automation.Count + $extensionGroups.Management.Count + ($groups.Sddc.Count + $extensionGroups.Manager.Count) * $SddcManager.Count }
    try {
        if ($groups.Operations.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9OperationsCheck -Check $groups.Operations -Operations $Operations -SddcManager $SddcManager -VcfDestinationRelease $VcfDestinationRelease `
                -AllowInsecureTls:$AllowInsecureTls -LicenseWarningPercent $LicenseWarningPercent `
                -LicenseCriticalPercent $LicenseCriticalPercent -LicenseWarningThresholdDays $LicenseWarningThresholdDays `
                -AriaOpsAlertLookbackDays $AriaOpsAlertLookbackDays `
                -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($groups.Fleet.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9FleetCheck -Check $groups.Fleet -FleetManager $FleetManager -VcfDestinationRelease $VcfDestinationRelease `
                -AllowInsecureTls:$AllowInsecureTls -ManagementEndpoint $ManagementEndpoint -OperationsFqdn ([String]$Operations.Fqdn) `
                -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($groups.Automation.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9AutomationCheck -Check $groups.Automation -Automation $Automation -Endpoint $ManagementEndpoint `
                -AllowInsecureTls:$AllowInsecureTls -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($extensionGroups.Management.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9ManagementExtension -Descriptor $extensionGroups.Management -Operations $Operations -FleetManager $FleetManager `
                -AllowInsecureTls:$AllowInsecureTls | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($extensionGroups.Manager.Count -gt 0) {
            foreach ($manager in $SddcManager) {
                Invoke-VcfUpgradePrecheckVcf9ManagerExtension -Manager $manager -ExtensionId $extensionGroups.Manager -AllowInsecureTls:$AllowInsecureTls | ForEach-Object {
                    Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
                }
            }
        }
        if ($groups.Sddc.Count -gt 0) {
            foreach ($manager in $SddcManager) {
                Invoke-VcfUpgradePrecheckVcf9SddcInstance -Manager $manager -Check $groups.Sddc -Operations $Operations -OutputPath $OutputPath -RunId $RunId -PasswordWarningThresholdDays $PasswordWarningThresholdDays `
                    -AllowInsecureTls:$AllowInsecureTls -HealthSummaryMaxPollAttempts $HealthSummaryMaxPollAttempts -PreUpgradeCheckSetMaxPollAttempts $PreUpgradeCheckSetMaxPollAttempts `
                    -VsanHclMaxConcurrentHosts $VsanHclMaxConcurrentHosts -VcfDestinationRelease $VcfDestinationRelease `
                    -MemoryWarningThresholdPercent $MemoryWarningThresholdPercent -MemoryCriticalThresholdPercent $MemoryCriticalThresholdPercent `
                    -DatastoreFreeThresholdPercent $DatastoreFreeThresholdPercent -VsanDatastoreFreeThresholdPercent $VsanDatastoreFreeThresholdPercent `
                    -SnapshotIdentityState $snapshotState -HardwareCheckId $reportCheckIds `
                    -SnapshotSizeWarningGb $SnapshotSizeWarningGb `
                    -SnapshotSizeCriticalGb $SnapshotSizeCriticalGb `
                    -SnapshotCountWarning $SnapshotCountWarning `
                    -SnapshotCountCritical $SnapshotCountCritical `
                    -SnapshotAgeWarningHours $SnapshotAgeWarningHours `
                    -SnapshotAgeCriticalHours $SnapshotAgeCriticalHours `
                    -DisableGuestOsChecks:$DisableGuestOsChecks `
                    -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                    Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
                }
            }
        }
        if ($null -ne $snapshotState) {
            Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result (Get-VcfUpgradePrecheckSnapshotCoverageResult -State $snapshotState)
        }
    } catch {
        Complete-VcfUpgradePrecheckReportPublication -State $publicationState -SuppressFailure
        throw
    } finally {
        $Script:VcfUpgradePrecheckVcf9Progress = $null
        $Script:VcfUpgradePrecheckVcf9RunIdentity = $null
    }
    Complete-VcfUpgradePrecheckReportPublication -State $publicationState
    if ($publicationState.LastReport -and $publicationState.RunPath) {
        $null = Publish-VcfUpgradePrecheckFinalReportFile -Report $publicationState.LastReport -ReportPath $publicationState.RunPath -RunId $RunId
    }
    return $results.ToArray()
}

#endregion VCF 9 scan
