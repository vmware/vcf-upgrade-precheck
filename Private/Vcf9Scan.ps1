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
        Classifies SDK, service availability, credential, certificate, and network failures.
        The detail itself is not returned.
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
        return "Required PowerCLI command '$commandName' is unavailable. Repair the $moduleName module in the VCF.PowerCLI installation, then restart VCF Upgrade PreCheck. See the log for import and repair steps."
    }
    if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $Detail) -eq 'ServiceUnavailable') {
        return "The $Name service at $Fqdn is unavailable. Check service health, then retry."
    }
    if ($Detail -match '^VCF Automation provider login failed \(HTTP (\d{3})\)\.$') {
        return "$Name at $Fqdn returned HTTP $($Matches[1]) during provider login. See the engine log for details."
    }
    if (Test-VcfUpgradePrecheckCertificateExpiredText -Text $Detail) {
        return "The certificate for $Name at $Fqdn is expired or not yet valid. Renew or replace it and check that the clocks are in sync."
    }
    if ($Detail -eq 'VCF Automation TLS handshake failed during provider login.') {
        return "The TLS handshake with $Name at $Fqdn failed before sign-in. Check the appliance or load balancer for TLS errors, then retry."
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
    if ($Failure -match '^(?i:Authentication failed connecting to vCenter\b|Login failed \(HTTP 401/403\))') {
        return [PSCustomObject]@{ name = $name; status = 'fail'
            error = "The $Kind password that SDDC Manager $Manager has stored for $Fqdn was rejected. Update it in SDDC Manager so it matches the component, then rerun." }
    }
    if ($Kind -eq 'vCenter SSO' -and (Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $Failure) -eq 'ServiceUnavailable') {
        return [PSCustomObject]@{ name = $name; status = 'fail'
            error = "The vCenter API at https://$Fqdn/sdk is unavailable, so the SSO credential stored in SDDC Manager $Manager remains unverified. Check vCenter service health and rerun when the API is responding." }
    }
    $guidance = 'Review the engine log for the cause, then rerun the credential check.'
    if ($Failure -match '^Could not reach vCenter .+ on port 443\b|^Failed to connect to NSX Manager .+\. Verify network connectivity') {
        $guidance = "Check network connectivity to $Fqdn on port 443, then rerun."
    }
    return [PSCustomObject]@{ name = $name; status = 'fail'
        error = "Could not verify the $Kind credential stored in SDDC Manager $Manager for $Fqdn. $guidance" }
}
function Invoke-VcfUpgradePrecheckVCenterStoredCredentialProbe {

    <#
        .SYNOPSIS
        Verifies the vCenter SSO credential stored in SDDC Manager.
        .DESCRIPTION
        Uses the shared vCenter connector and returns the credential validation phase
        for this vCenter. The caller owns the connection context.
        .PARAMETER Context
        Context connected to the SDDC Manager that stores the credential.
        .PARAMETER Fqdn
        FQDN of the SDDC-managed vCenter to verify.
        .EXAMPLE
        Invoke-VcfUpgradePrecheckVCenterStoredCredentialProbe -Context $context -Fqdn 'vc01.example.com'
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [PSObject]$Context,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn
    )

    $failure = ''
    try {
        Connect-VcfUpgradePrecheckVCenter -Context $Context -Fqdn $Fqdn -Quiet
    } catch {
        $failure = $_.Exception.Message
    }
    return (Get-VcfUpgradePrecheckVcf9StoredCredentialPhase -Fqdn $Fqdn -Kind 'vCenter SSO' -Manager $Context.SddcManagerFqdn -Failure $failure)
}
function Invoke-VcfUpgradePrecheckVcf9StoredCredentialProbe {

    <#
        .SYNOPSIS
        Verifies that the vCenter SSO and NSX Manager passwords stored in SDDC Manager still sign in.
        .DESCRIPTION
        Connects to one SDDC Manager with a private context, then signs in once to every vCenter and
        NSX Manager cluster it manages using the credentials it has on file. The vCenter connector
        can retry transient connection failures, while a rejected password is never retried.
        Disconnects when it owns the context.
        .PARAMETER AllowInsecureTls
        Trusts untrusted component certificates.
        .PARAMETER Context
        Optional connected context owned by this validation attempt. The caller disconnects it.
        .PARAMETER Domain
        Domain names included in the scan.
        .PARAMETER DomainInventory
        Domain inventory already discovered for this connected SDDC Manager.
        .PARAMETER Fqdn
        FQDN of the SDDC Manager appliance.
        .PARAMETER IncludeManagementVCenter
        Also verifies the management vCenter for checks that use it to reach appliance VMs.
        .PARAMETER ManagementVCenterOnly
        Limits vCenter verification to the management domain.
        .PARAMETER IncludeAllDomainNsx
        Verifies NSX across the manager's inventory when a check uses all domains to identify appliance VMs.
        .PARAMETER Password
        SDDC Manager API password.
        .PARAMETER SkipNsx
        Omits stored NSX Manager credential verification.
        .PARAMETER SkipVCenter
        Omits stored vCenter credential verification.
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
        [Parameter()] [String[]]$Domain = @(),
        [Parameter()] [Object[]]$DomainInventory,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$Fqdn,
        [Parameter()] [Switch]$IncludeAllDomainNsx,
        [Parameter()] [Switch]$IncludeManagementVCenter,
        [Parameter()] [Switch]$ManagementVCenterOnly,
        [Parameter(Mandatory = $true)] [SecureString]$Password,
        [Parameter()] [Switch]$SkipNsx,
        [Parameter()] [Switch]$SkipVCenter,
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
        $vcenterFqdns = @()
        $nsxFqdns = @()
        if ($PSBoundParameters.ContainsKey('DomainInventory')) {
            $selectedDomains = $DomainInventory
            if ($Domain.Count) {
                $selectedDomains = @($DomainInventory | Where-Object { $_.Name -in $Domain })
            }
            if (-not $selectedDomains.Count) {
                throw [System.IO.InvalidDataException]::new('No selected domains were found in the SDDC Manager inventory.')
            }
            if (-not $SkipVCenter) {
                $vcenterDomains = $selectedDomains
                if ($IncludeManagementVCenter -and $Domain.Count) {
                    $vcenterDomains = @($DomainInventory | Where-Object { $_.Name -in $Domain -or $_.Type -eq 'MANAGEMENT' })
                }
                if ($ManagementVCenterOnly) {
                    $vcenterDomains = @($vcenterDomains | Where-Object Type -EQ 'MANAGEMENT')
                }
                $vcenterFqdns = @($vcenterDomains | ForEach-Object { $_.VCenters.Fqdn } |
                    Where-Object { $_ } | Select-Object -Unique)
            }
            if (-not $SkipNsx) {
                $nsxDomains = $selectedDomains
                if ($IncludeAllDomainNsx) { $nsxDomains = $DomainInventory }
                $nsxFqdns = @($nsxDomains | ForEach-Object { $_.NsxtCluster.VipFqdn } |
                    Where-Object { $_ } | Select-Object -Unique)
            }
        } else {
            if (-not $SkipVCenter) {
                $vcenterFqdns = @(Get-VcfUpgradePrecheckAllVCenterFqdn -Context $Context |
                    Where-Object { -not $Context.AriaOnlyVCenterFqdns.ContainsKey($_) })
            }
            if (-not $SkipNsx) {
                $nsxFqdns = @(Get-VcfUpgradePrecheckDomain | ForEach-Object { $_.NsxtCluster.VipFqdn } |
                    Where-Object { -not [String]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
            }
        }
        foreach ($vcenterFqdn in $vcenterFqdns) {
            $phases.Add((Invoke-VcfUpgradePrecheckVCenterStoredCredentialProbe -Context $Context -Fqdn $vcenterFqdn))
        }
        foreach ($nsxFqdn in $nsxFqdns) {
            $failure = ''
            try { Connect-VcfUpgradePrecheckNsxManager -Context $Context -Fqdn $nsxFqdn } catch { $failure = $_.Exception.Message }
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
        connect scriptblock and classifies service availability, authentication, timeout, and other
        connection failures. Detail goes to the DEBUG log and the result; nothing is written at INFO.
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
        ServiceUnavailable   = 'service unavailable'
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
        if ((Get-VcfUpgradePrecheckConnectionFailureKind -ErrorRecord $detail) -eq 'ServiceUnavailable') {
            $category = 'ServiceUnavailable'
        } elseif (-not [String]::IsNullOrWhiteSpace($detail)) {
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
        'service unavailable' { return "Service unavailable: $($Result.Name) `"$($Result.Fqdn)`"." }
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
    foreach ($status in @('authentication failed', 'service unavailable', 'unreachable', 'timed out', 'connection failed')) {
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
        .PARAMETER EnvironmentType
        Installed fleet release family.
        .OUTPUTS
        [PSCustomObject] with Operations, Fleet, Automation, Networks, and manager-scoped check arrays.
        .EXAMPLE
        Resolve-VcfUpgradePrecheckVcf9RunCheckGroup -CheckId 'ops_health', 'fleet_manager_status', 'sddc_check_failed_task'
        .NOTES
        Check sets outside these areas and connection roles remain gated.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String[]]$CheckId,
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9'
    )

    $operations = [System.Collections.Generic.List[Object]]::new()
    $fleet = [System.Collections.Generic.List[Object]]::new()
    $automation = [System.Collections.Generic.List[Object]]::new()
    $networks = [System.Collections.Generic.List[Object]]::new()
    $sddc = [System.Collections.Generic.List[Object]]::new()
    foreach ($check in @(Resolve-VcfUpgradePrecheckCheckList -CheckId $CheckId)) {
        if ($EnvironmentType -notin $check.SupportedEnvironmentTypes) {
            throw [System.ArgumentException]::new("Check '$($check.Id)' is not enabled for VCF 9 execution.")
        }
        if ($check.Area -in @('VCF Management Services', 'SDDC Manager') -and
            'VcfOperations' -in $check.RequiresConnections -and
            @($check.RequiresConnections | Where-Object { $_ -ne 'VcfOperations' }).Count -eq 0) {
            $operations.Add($check)
        } elseif ($check.Area -eq 'VCF Management Services' -and (
            ($check.RequiresConnections.Count -eq 1 -and $check.RequiresConnections[0] -in @('FleetManager', 'FleetLifecycle')) -or
            ($check.RequiresConnections.Count -eq 3 -and 'FleetLifecycle' -in $check.RequiresConnections -and
                'SddcManager' -in $check.RequiresConnections -and 'VCenter' -in $check.RequiresConnections))) {
            $fleet.Add($check)
        } elseif ($check.Area -eq 'VCF Management Services' -and $check.RequiresConnections.Count -eq 1 -and 'VcfAutomation' -in $check.RequiresConnections) {
            $automation.Add($check)
        } elseif ($check.Area -eq 'VCF Management Services' -and $check.RequiresConnections.Count -eq 1 -and 'VcfOperationsForNetworks' -in $check.RequiresConnections) {
            $networks.Add($check)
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
    return [PSCustomObject]@{ Operations = $operations.ToArray(); Fleet = $fleet.ToArray(); Automation = $automation.ToArray(); Networks = $networks.ToArray(); Sddc = $sddc.ToArray() }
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
    if ($CheckId -in @('ops_license_manager', 'ops_license_utilization', 'ops_active_critical_alert', 'ops_adapter_collection',
        'ops_log_forwarder_configuration', 'ops_log_collection', 'fleet91_certificate_inventory', 'ops_identity_broker_health')) {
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
        .PARAMETER EnvironmentType
        Installed VCF release family.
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
        .PARAMETER ManagementEndpoint
        Saved endpoint identities for the VCF 9.1 Automation certificate probe.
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
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$LicenseCriticalPercent = 95,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$LicenseWarningPercent = 85,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$ManagementEndpoint = @(),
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
                if ($selectedCheck.Id -eq 'ops_active_critical_alert') { $checkArgs.EnvironmentType = $EnvironmentType }
                if ($selectedCheck.Id -eq 'fleet91_certificate_inventory') { $checkArgs.Endpoint = $ManagementEndpoint }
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
                $outcome = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence $selectedCheck.DisplayName
                if ($outcome) {
                    New-VcfUpgradePrecheckResult @outcome -CheckId $selectedCheck.Id -TargetComponent $target `
                        -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType $EnvironmentType
                } else {
                    New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                        -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType $EnvironmentType `
                        -Remediation "Rerun $($selectedCheck.DisplayName) for $target. If the check still fails to complete, share the check name, target, and scan logs with Broadcom Support." `
                        -Exception 'The VCF Operations check could not be completed.'
                }
                $publishingResult = $false
            }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $selectedCheck.Id
        }
    } catch {
        if ($publishingResult) { throw }
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence 'VCF Operations login'
        foreach ($selectedCheck in $Check) {
            if ($outage) {
                New-VcfUpgradePrecheckResult @outage -CheckId $selectedCheck.Id -TargetComponent $target `
                    -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType $EnvironmentType
                continue
            }
            if ($null -eq $connection -and (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) {
                New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Warning -TargetComponent $target `
                    -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType $EnvironmentType `
                    -Detail (Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name 'VCF Operations' -Fqdn $target -Detail $_.Exception.Message) `
                    -Remediation "Verify network access and the configured VCF Operations credentials for $target, then rerun the check."
                continue
            }
            New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                -TargetType 'VCF Operations' -Component 'VCF Operations' -EnvironmentType $EnvironmentType `
                -Remediation "Verify network access and the configured VCF Operations credentials for $target, then rerun the check." `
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
        .PARAMETER ImportCredentialByEndpoint
        Optional session-only Networks and Logs credentials keyed by their import endpoint.
        .PARAMETER FleetManager
        Saved Fleet Manager identity and session-only SecureString password.
        .PARAMETER ManagementEndpoint
        Saved nonsecret management HTTPS identities.
        .PARAMETER OperationsFqdn
        Optional configured Operations identity, without credentials.
        .PARAMETER CertificateWarningThresholdDays
        Certificate warning override; zero keeps each check's default.
        .PARAMETER ImportManager
        Selected owning SDDC Manager for optional import transport checks.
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
        [Parameter()] [Hashtable]$ImportCredentialByEndpoint = @{},
        [Parameter()] [AllowNull()] [PSObject]$ImportManager,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$ManagementEndpoint = @(),
        [Parameter()] [AllowEmptyString()] [String]$OperationsFqdn = '',
        [Parameter()] [ValidatePattern('^(?:latest|\d+\.\d+\.\d+(?:\.\d+)?)$')] [String]$VcfDestinationRelease = 'latest'
    )

    $target = [String]$FleetManager.Fqdn
    if ([String]::IsNullOrWhiteSpace($target) -or $FleetManager.Password -isnot [SecureString]) {
        throw [System.ArgumentException]::new('VCF Fleet Manager requires an FQDN and SecureString password.')
    }
    $publishingResult = $false
    $connection = $null
    try {
        $connection = Connect-VcfUpgradePrecheckFleetManager -Fqdn $target -Password $FleetManager.Password -AllowInsecureTls:$AllowInsecureTls
        foreach ($selectedCheck in $Check) {
            Write-VcfUpgradePrecheckVcf9CheckProgress -Check $selectedCheck
            $checkFailureAction = "Rerun $($selectedCheck.DisplayName) for $target. If the check still fails to complete, share the check name, target, and scan logs with Broadcom Support."
            try {
                $checkArgs = @{ Connection = $connection }
                if ($selectedCheck.Id -in @('vcf_management_appliance_upgrade_path', 'vcf_automation_cluster_health', 'fleet_manager_import_readiness')) { $checkArgs.VcfDestinationRelease = $VcfDestinationRelease }
                if ($selectedCheck.Id -eq 'fleet_manager_import_readiness') {
                    $checkArgs.ImportCredentialByEndpoint = $ImportCredentialByEndpoint
                    if ($ImportManager) { $checkArgs.SddcManager = $ImportManager }
                }
                if ($selectedCheck.Id -eq 'vcf_management_https_certificate') {
                    $endpoints = @($ManagementEndpoint)
                    $opsEndpoints = @($endpoints | Where-Object Type -ceq 'VCF Operations')
                    if ($OperationsFqdn -ne '' -and $opsEndpoints.Count -eq 0) { $endpoints += [PSCustomObject]@{ Type = 'VCF Operations'; Fqdn = $OperationsFqdn } }
                    elseif ($OperationsFqdn -ne '' -and $opsEndpoints.Count -eq 1 -and $opsEndpoints[0].Fqdn.TrimEnd('.') -ine $OperationsFqdn.TrimEnd('.')) {
                        $checkFailureAction = 'Verify that the Operations FQDN in the scan setup matches the Operations endpoint in the Fleet Management inventory. Correct the conflicting endpoint, then rerun the check.'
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
                $outcome = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence $selectedCheck.DisplayName
                if ($outcome) {
                    New-VcfUpgradePrecheckResult @outcome -CheckId $selectedCheck.Id -TargetComponent $target `
                        -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9
                } else {
                    New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                        -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9 `
                        -Remediation $checkFailureAction `
                        -Exception 'The Fleet Manager check could not be completed.'
                }
                $publishingResult = $false
            }
            Write-VcfUpgradePrecheckCheckCompletion -CheckId $selectedCheck.Id
        }
    } catch {
        if ($publishingResult) { throw }
        $outage = Get-VcfUpgradePrecheckHttpUnavailableOutcome -Failure $_ -Target $target -Evidence 'VCF Fleet Manager login'
        foreach ($selectedCheck in $Check) {
            if ($outage) {
                New-VcfUpgradePrecheckResult @outage -CheckId $selectedCheck.Id -TargetComponent $target `
                    -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9
                continue
            }
            if ($null -eq $connection -and (Test-VcfUpgradePrecheckRemoteEvidenceUnavailable -Failure $_)) {
                New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Warning -TargetComponent $target `
                    -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9 `
                    -Detail (Get-VcfUpgradePrecheckVcf9CredentialFailureMessage -Name 'VCF Fleet Manager' -Fqdn $target -Detail $_.Exception.Message) `
                    -Remediation "Verify network access and the configured VCF Fleet Manager credentials for $target, then rerun the check."
                continue
            }
            New-VcfUpgradePrecheckResult -CheckId $selectedCheck.Id -Status Error -TargetComponent $target `
                -TargetType 'VCF Fleet Manager' -Component 'VCF Fleet Manager' -EnvironmentType VCF9 `
                -Remediation "Verify network access and the configured VCF Fleet Manager credentials for $target, then rerun the check." `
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
        An area is out of scope when none of its checks lists the installed fleet release family.
        .PARAMETER EnvironmentType
        Installed fleet release family.
        .OUTPUTS
        [PSCustomObject[]] with area, reasonCode, reason, hint and checkCount.
        .EXAMPLE
        Get-VcfUpgradePrecheckVcf9ScopeExclusion
    #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param (
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9'
    )

    $observations = foreach ($check in @(Resolve-VcfUpgradePrecheckCheckList)) {
        $outcome = if ($EnvironmentType -in @($check.SupportedEnvironmentTypes)) { 'ran' } else { 'mode' }
        [PSCustomObject]@{ Area = $check.Area; Outcome = $outcome }
    }
    return @(Get-VcfUpgradePrecheckScopeExclusion -Observation @($observations) -EnvironmentType $EnvironmentType)
}
function Publish-VcfUpgradePrecheckVcf9Result {

    <#
        .SYNOPSIS
        Records one finalized VCF 9 result, prints its outcome and writes the partial report.
        .PARAMETER State
        Run state holding Results, RunId, CheckId, StartedAt, OutputPath, EnvironmentName, Cache,
        PublicationState, ScanInventoryByManager, ScopeExclusion and VcfDestinationRelease.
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
    $environmentType = 'VCF9'
    if ($State.EnvironmentType) { $environmentType = $State.EnvironmentType }
    $scanInventory = $State.RecoveredInventory
    if ($State.ScanInventoryByManager) {
        $counts = @{ vCenters = 0; clusters = 0; hosts = 0 }
        $partial = $false
        $hasInventory = $false
        foreach ($inventory in $State.ScanInventoryByManager.Values) {
            if ($null -eq $inventory) {
                $partial = $true
                continue
            }
            $hasInventory = $true
            $partial = $partial -or $inventory.partial -eq $true
            $counts.vCenters += $inventory.vCenters
            $counts.clusters += $inventory.clusters
            $counts.hosts += $inventory.hosts
        }
        if ($hasInventory) {
            if ($partial) { $counts.partial = $true }
            $scanInventory = [PSCustomObject]$counts
        }
    }
    $null = Write-VcfUpgradePrecheckVcf9Report -RunId $State.RunId -CheckId $State.CheckId -Result $State.Results.ToArray() `
        -StartedAt $State.StartedAt -OutputPath $State.OutputPath -EnvironmentName $State.EnvironmentName `
        -EnvironmentType $environmentType -VcfDestinationRelease ([String]$State.VcfDestinationRelease) -ScanInventory $scanInventory -ScopeExclusion $State.ScopeExclusion -SerializedResultCache $State.Cache -PublicationState $State.PublicationState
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
        .PARAMETER EnvironmentType
        Installed fleet release family.
        .PARAMETER FleetPlanId
        Optional saved Fleet Lifecycle patch plan for VCF 9.1.
        .PARAMETER RuntimeGuestCredentialByFqdn
        Session-only control-plane guest credentials keyed by registered Runtime or standalone Automation FQDN.
        .PARAMETER FleetManager
        Fleet Manager or management VSP identity and session-only SecureString password for selected Fleet checks.
        .PARAMETER Operations
        Operations identity with a session-only SecureString password when Operations checks are selected.
        .PARAMETER AriaOpsAlertLookbackDays
        Alert start-time window of 1 to 365 days; 0 keeps the default of 30.
        .PARAMETER CertificateWarningThresholdDays
        Certificate expiration warning window of 31 to 365 days; 0 keeps the default of 45. The 31-day floor keeps warnings ahead of critical expiry at 30 whole days or fewer.
        .PARAMETER ImportCredentialByEndpoint
        Optional session-only Networks and Logs credentials keyed by their Fleet import endpoint.
        .PARAMETER LicenseCriticalPercent
        Critical utilization threshold for VCF 9.0 license allocations.
        .PARAMETER LicenseWarningThresholdDays
        License expiration warning window of 90 to 365 days; 0 keeps the check default.
        .PARAMETER LicenseServerByVCenter
        Optional License Server addresses keyed by vCenter FQDN for the licensing readiness check.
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
        .PARAMETER VmfsMinimumVersion
        Minimum VMFS major version. Specify 6 to require VMFS6. The default is 5.
        .PARAMETER VmwareToolsMinimumVersions
        Shared VMware Tools minimum versions keyed by major release family.
        .PARAMETER VmHardwareMinimumVersion
        Minimum virtual hardware version. Zero uses the bundled ESX 9.1 baseline.
        .PARAMETER WarnOnE1000Adapters
        Include E1000 and E1000e adapters in the VM network adapter performance review.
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
        .PARAMETER Networks
        Detected Networks platform identities with session-only SecureString passwords.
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
        At least one SDDC Manager belongs to a VCF 9 environment. Fleet checks can use the
        saved manager list to verify component ownership and read vCenter evidence.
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
        [Parameter()] [ValidateSet('VCF9', 'VCF9.1')] [String]$EnvironmentType = 'VCF9',
        [Parameter()] [Guid]$FleetPlanId = [Guid]::Empty,
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$FleetManager = $null,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 60)] [Int]$HealthSummaryMaxPollAttempts = 24,
        [Parameter()] [Hashtable]$ImportCredentialByEndpoint = @{},
        [Parameter(Mandatory = $false)] [ValidateRange(2, 100)] [Int]$LicenseCriticalPercent = 95,
        [Parameter()] [Hashtable]$LicenseServerByVCenter = @{},
        [Parameter(Mandatory = $false)] [ValidateRange(1, 99)] [Int]$LicenseWarningPercent = 85,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [ValidateScript({ $_ -eq 0 -or $_ -ge 90 })] [Int]$LicenseWarningThresholdDays = 0,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$ManagementEndpoint = @(),
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryCriticalThresholdPercent = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 99)] [Int]$MemoryWarningThresholdPercent = 0,
        [Parameter()] [AllowEmptyCollection()] [Object[]]$Networks = @(),
        [Parameter(Mandatory = $false)] [AllowNull()] [PSObject]$Operations = $null,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$OutputPath,
        [Parameter(Mandatory = $false)] [ValidateRange(0, 365)] [Int]$PasswordWarningThresholdDays = 0,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 80)] [Int]$PreUpgradeCheckSetMaxPollAttempts = 40,
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$RunId,
        [Parameter()] [Hashtable]$RuntimeGuestCredentialByFqdn = @{},
        [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [Object[]]$SddcManager,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeCriticalHours = 168,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotAgeWarningHours = 72,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountCritical = 10,
        [Parameter()] [ValidateRange(1, 32)] [Int]$SnapshotCountWarning = 3,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeCriticalGb = 50,
        [Parameter()] [ValidateRange(1, 999)] [Int]$SnapshotSizeWarningGb = 5,
        [Parameter(Mandatory = $false)] [ValidateNotNullOrEmpty()] [String]$VcfDestinationRelease = 'latest',
        [Parameter(Mandatory = $false)] [ValidateRange(1, 100)] [Int]$VsanDatastoreFreeThresholdPercent = 20,
        [Parameter()] [ValidateRange(5, 6)] [Int]$VmfsMinimumVersion = 5,
        [Parameter(Mandatory = $false)] [ValidateRange(1, 50)] [Int]$VsanHclMaxConcurrentHosts = 10,
        [Parameter()] [ValidateRange(0, [Int]::MaxValue)] [Int]$VmHardwareMinimumVersion = 0,
        [Parameter()] [AllowNull()] [PSObject]$VmwareToolsMinimumVersions,
        [Parameter()] [Switch]$WarnOnE1000Adapters
    )

    Start-VcfUpgradePrecheckRunLogging
    Write-LogMessage -Type INFO -FileOnly -Message "===== Run $RunId started ====="
    Assert-VcfUpgradePrecheckVcf9SddcManager -SddcManager $SddcManager
    $extensionIds = @($CheckId | Where-Object { $_ -clike 'custom.*' })
    $catalogIds = @($CheckId | Where-Object { $_ -cnotlike 'custom.*' })
    $groups = [PSCustomObject]@{ Operations = @(); Fleet = @(); Automation = @(); Networks = @(); Sddc = @() }
    if ($catalogIds.Count -gt 0) { $groups = Resolve-VcfUpgradePrecheckVcf9RunCheckGroup -CheckId $catalogIds -EnvironmentType $EnvironmentType }
    $extensionGroups = [PSCustomObject]@{ Manager = @(); Management = @() }
    if ($EnvironmentType -eq 'VCF9.1' -and $extensionIds.Count -gt 0) {
        throw [ArgumentException]::new('Partner checks require explicit VCF 9.1 support.')
    }
    if ($extensionIds.Count -gt 0) { $extensionGroups = Resolve-VcfUpgradePrecheckVcf9ExtensionGroup -ExtensionId $extensionIds }
    if ($groups.Fleet.Count -gt 0 -and $null -eq $FleetManager) {
        if ($EnvironmentType -eq 'VCF9.1') {
            throw [ArgumentException]::new('Enter the management VSP credentials to run the selected Fleet Lifecycle checks.')
        }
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
    $scanInventoryByManager = @{}
    if ('VCenter' -in @($groups.Sddc | ForEach-Object { $_.RequiresConnections })) {
        foreach ($manager in $SddcManager) { $scanInventoryByManager[[String]$manager.Fqdn] = $null }
    }
    $runState = [PSCustomObject]@{
        ScanInventoryByManager = $scanInventoryByManager; RecoveredInventory = $recoveredReport.scope.inventory
        VcfDestinationRelease = $VcfDestinationRelease
        Results = $results; RunId = $RunId; CheckId = $reportCheckIds; StartedAt = $reportStartedAt; OutputPath = $OutputPath
        EnvironmentName = $EnvironmentName; EnvironmentType = $EnvironmentType; Cache = [System.Collections.Generic.List[Object]]::new()
        PublicationState = $publicationState; ScopeExclusion = @(Get-VcfUpgradePrecheckVcf9ScopeExclusion -EnvironmentType $EnvironmentType)
    }
    $Script:VcfUpgradePrecheckVcf9Progress = [PSCustomObject]@{ Index = 0; Total = $groups.Operations.Count + $groups.Fleet.Count + $groups.Automation.Count + $groups.Networks.Count + $extensionGroups.Management.Count + ($groups.Sddc.Count + $extensionGroups.Manager.Count) * $SddcManager.Count }
    try {
        if ($groups.Operations.Count -gt 0) {
            $operationsEndpoints = $ManagementEndpoint
            if ($Automation.Fqdn -and 'VCF Automation' -cnotin $ManagementEndpoint.Type) {
                $operationsEndpoints += [PSCustomObject]@{ Type = 'VCF Automation'; Fqdn = $Automation.Fqdn }
            }
            Invoke-VcfUpgradePrecheckVcf9OperationsCheck -Check $groups.Operations -EnvironmentType $EnvironmentType -Operations $Operations -SddcManager $SddcManager -VcfDestinationRelease $VcfDestinationRelease `
                -AllowInsecureTls:$AllowInsecureTls -LicenseWarningPercent $LicenseWarningPercent `
                -LicenseCriticalPercent $LicenseCriticalPercent -LicenseWarningThresholdDays $LicenseWarningThresholdDays `
                -AriaOpsAlertLookbackDays $AriaOpsAlertLookbackDays `
                -CertificateWarningThresholdDays $CertificateWarningThresholdDays -ManagementEndpoint $operationsEndpoints | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($groups.Fleet.Count -gt 0 -and $EnvironmentType -eq 'VCF9.1') {
            Invoke-VcfUpgradePrecheckFleet91Scan -Check $groups.Fleet -ExpectedManagerFqdn @($SddcManager.Fqdn) -FleetManager $FleetManager -Operations $Operations `
                -PlanId $FleetPlanId -SddcManager $SddcManager -RuntimeGuestCredentialByFqdn $RuntimeGuestCredentialByFqdn `
                -DisableGuestOsChecks:$DisableGuestOsChecks -AllowInsecureTls:$AllowInsecureTls | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        } elseif ($groups.Fleet.Count -gt 0) {
            $importManager = $null
            if (-not $DisableGuestOsChecks -and @($SddcManager).Count -eq 1) { $importManager = @($SddcManager)[0] }
            Invoke-VcfUpgradePrecheckVcf9FleetCheck -ImportManager $importManager -Check $groups.Fleet -FleetManager $FleetManager -ImportCredentialByEndpoint $ImportCredentialByEndpoint -VcfDestinationRelease $VcfDestinationRelease `
                -AllowInsecureTls:$AllowInsecureTls -ManagementEndpoint $ManagementEndpoint -OperationsFqdn ([String]$Operations.Fqdn) `
                -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        $applicationEndpoints = @($ManagementEndpoint)
        $knownNetworks = @($ManagementEndpoint | Where-Object Type -CEQ 'VCF Operations for Networks' | ForEach-Object Fqdn)
        $fleetRows = @($results | Where-Object CheckId -CEQ 'vcf_management_appliance_upgrade_path' | ForEach-Object Rows)
        $knownNetworks += @($fleetRows | Where-Object { $_.Component -ceq 'VCF Operations for Networks' -and $_.Fqdn } | ForEach-Object Fqdn)
        if (-not $Automation.Fqdn -and 'VCF Automation' -cnotin $applicationEndpoints.Type) {
            $applicationEndpoints += @(foreach ($fqdn in ($fleetRows | Where-Object { $_.Component -ceq 'VCF Automation' -and $_.Fqdn } | ForEach-Object Fqdn | Sort-Object -Unique)) {
                [PSCustomObject]@{ Type = 'VCF Automation'; Fqdn = $fqdn }
            })
        }
        if ($groups.Automation.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9AutomationCheck -Check $groups.Automation -Automation $Automation -Endpoint $applicationEndpoints -EnvironmentType $EnvironmentType `
                -AllowInsecureTls:$AllowInsecureTls -CertificateWarningThresholdDays $CertificateWarningThresholdDays | ForEach-Object {
                Publish-VcfUpgradePrecheckVcf9Result -State $runState -Result $_
            }
        }
        if ($groups.Networks.Count -gt 0) {
            Invoke-VcfUpgradePrecheckVcf9NetworksCheck -Check $groups.Networks -DiscoveredFqdn $knownNetworks -Endpoint $Networks -EnvironmentType $EnvironmentType `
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
                Invoke-VcfUpgradePrecheckVcf9SddcInstance -Manager $manager -EnvironmentType $EnvironmentType -Check $groups.Sddc -Operations $Operations -OutputPath $OutputPath -RunId $RunId -PasswordWarningThresholdDays $PasswordWarningThresholdDays `
                    -LicenseServerByVCenter $LicenseServerByVCenter -ScanInventoryByManager $scanInventoryByManager `
                    -AllowInsecureTls:$AllowInsecureTls -HealthSummaryMaxPollAttempts $HealthSummaryMaxPollAttempts -PreUpgradeCheckSetMaxPollAttempts $PreUpgradeCheckSetMaxPollAttempts `
                    -VmHardwareMinimumVersion $VmHardwareMinimumVersion -WarnOnE1000Adapters:$WarnOnE1000Adapters -VsanHclMaxConcurrentHosts $VsanHclMaxConcurrentHosts -VcfDestinationRelease $VcfDestinationRelease `
                    -VmwareToolsMinimumVersions $VmwareToolsMinimumVersions `
                    -MemoryWarningThresholdPercent $MemoryWarningThresholdPercent -MemoryCriticalThresholdPercent $MemoryCriticalThresholdPercent `
                    -DatastoreFreeThresholdPercent $DatastoreFreeThresholdPercent -VsanDatastoreFreeThresholdPercent $VsanDatastoreFreeThresholdPercent -VmfsMinimumVersion $VmfsMinimumVersion `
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
