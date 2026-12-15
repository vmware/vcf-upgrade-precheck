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
#region Partner extension package validation
function New-ExtensionIssue {

    <# .SYNOPSIS Creates one safe, structured validation issue. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$SourceFile,
        [Parameter(Mandatory = $true)] [String]$Message,
        [String]$PropertyPath,
        [Int32]$Line,
        [Int32]$Column
    )

    $issue = [ordered]@{ sourceFile = $SourceFile; message = $Message }
    if ($PropertyPath) { $issue.propertyPath = $PropertyPath }
    if ($Line -gt 0) { $issue.line = $Line }
    if ($Column -gt 0) { $issue.column = $Column }
    return [PSCustomObject]$issue
}
function Read-ExtensionJson {

    <# .SYNOPSIS Reads strictly valid JSON without executing package code. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Path,
        [Parameter(Mandatory = $true)] [String]$SourceFile
    )

    $document = $null
    try {
        $content = [System.IO.File]::ReadAllText($Path)
        $document = [System.Text.Json.JsonDocument]::Parse($content)
        $value = ConvertFrom-Json -InputObject $content -AsHashtable -Depth 40
        return [PSCustomObject]@{ value = $value; issue = $null }
    } catch [System.Text.Json.JsonException] {
        $lineNumber = [Int32]($_.Exception.LineNumber + 1)
        $columnNumber = [Int32]($_.Exception.BytePositionInLine + 1)
        $issue = New-ExtensionIssue -SourceFile $SourceFile -Message 'Invalid JSON syntax. Correct the file and validate again.' -Line $lineNumber -Column $columnNumber
        return [PSCustomObject]@{ value = $null; issue = $issue }
    } catch {
        $issue = New-ExtensionIssue -SourceFile $SourceFile -Message 'Unable to read or parse this JSON file.'
        return [PSCustomObject]@{ value = $null; issue = $issue }
    } finally {
        if ($null -ne $document) { $document.Dispose() }
    }
}
function Test-ExtensionText {

    <# .SYNOPSIS Validates a bounded nonblank manifest string. #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Object]$Value,
        [Int32]$Maximum
    )

    return ($Value -is [String] -and -not [String]::IsNullOrWhiteSpace($Value) -and $Value.Length -le $Maximum)
}
function Test-ExtensionArray {

    <# .SYNOPSIS Validates a nonempty array of unique finite choices. #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Object]$Value,
        [String[]]$Allowed
    )

    if ($Value -isnot [Array] -or $Value.Count -eq 0) { return $false }
    $seen = [System.Collections.Generic.HashSet[String]]::new([System.StringComparer]::Ordinal)
    foreach ($item in $Value) {
        if ($item -isnot [String] -or $item -cnotin $Allowed -or -not $seen.Add($item)) { return $false }
    }
    return $true
}
function Get-ExtensionEngineMatrix {

    <# .SYNOPSIS Returns target and engine combinations supported by manifest schema v1. #>

    [CmdletBinding()]
    [OutputType([Hashtable])]
    Param ()

    return @{
        sddcManager = @('sddcManagerSdk', 'rest', 'guestOs')
        vCenter = @('vCenterSdk', 'rest', 'guestOs')
        nsxManager = @('nsxSdk', 'rest')
        ariaAutomation = @('rest', 'guestOs')
        ariaOperations = @('ariaOperationsSdk', 'rest', 'guestOs')
        ariaOperationsForLogs = @('rest', 'guestOs')
        ariaOperationsForNetworks = @('rest', 'guestOs')
        vidm = @('rest', 'guestOs')
        vcfOperations = @('vcfOperationsSdk', 'rest')
        fleetManager = @('rest')
    }
}
function Test-ExtensionVcf9Scope {

    <# .SYNOPSIS Validates the target and engine limits of packages that declare VCF9 support. #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Manifest)

    $issues = [System.Collections.Generic.List[Object]]::new()
    $modes = @()
    if ($Manifest.Contains('supportedEnvironmentTypes') -and $Manifest.supportedEnvironmentTypes -is [Array]) { $modes = @($Manifest.supportedEnvironmentTypes) }
    $target = ''
    if ($Manifest.Contains('targetType') -and $Manifest.targetType -is [String]) { $target = $Manifest.targetType }
    if ($target -cin @('vcfOperations', 'fleetManager') -and ($modes.Count -ne 1 -or $modes[0] -cne 'VCF9')) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'supportedEnvironmentTypes' -Message "Target '$target' exists only in VCF 9. Set supportedEnvironmentTypes to [""VCF9""]."))
    }
    if ('VCF9' -cnotin $modes) { return $issues.ToArray() }
    if ($target -ne '' -and $target -cnotin @('sddcManager', 'vCenter', 'nsxManager', 'vcfOperations', 'fleetManager')) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'supportedEnvironmentTypes' -Message "VCF9 supports targets sddcManager, vCenter, nsxManager, vcfOperations, and fleetManager; '$target' is not available in VCF 9."))
    }
    if ($Manifest.Contains('engines') -and $Manifest.engines -is [Array] -and @($Manifest.engines | Where-Object { $_ -cin @('guestOs', 'ariaOperationsSdk') }).Count -gt 0) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'engines' -Message 'VCF9 packages cannot use the guestOs or ariaOperationsSdk engines. Use sddcManagerSdk, vCenterSdk, nsxSdk, vcfOperationsSdk, or rest.'))
    }
    return $issues.ToArray()
}
function Test-ExtensionManifest {

    <# .SYNOPSIS Validates the v1 manifest fields and target/engine compatibility. #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [AllowNull()] [Object]$Manifest)

    $issues = [System.Collections.Generic.List[Object]]::new()
    $required = @('schemaVersion', 'extensionApiVersion', 'packageVersion', 'id', 'displayName', 'targetType', 'engines', 'validationCriteria')
    $allowed = @($required + @('supportedEnvironmentTypes', 'blocking', 'remediation', 'parameters'))
    $targets = @('sddcManager', 'vCenter', 'nsxManager', 'ariaAutomation', 'ariaOperations', 'ariaOperationsForLogs', 'ariaOperationsForNetworks', 'vidm', 'vcfOperations', 'fleetManager')
    $engines = @('sddcManagerSdk', 'vCenterSdk', 'nsxSdk', 'ariaOperationsSdk', 'vcfOperationsSdk', 'rest', 'guestOs')
    $matrix = Get-ExtensionEngineMatrix
    if ($Manifest -isnot [System.Collections.IDictionary]) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -Message 'Manifest must be a JSON object. Example: {"schemaVersion":1,"extensionApiVersion":1,...}'))
        return $issues.ToArray()
    }
    $missing = @($required | Where-Object { -not $Manifest.Contains($_) })
    if ($missing.Count -gt 0) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -Message "Missing required properties: $($missing -join ', ')."))
    }
    foreach ($name in @($Manifest.Keys | Sort-Object)) {
        if ($name -cnotin $allowed) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath $name -Message "Unknown property '$name'. Valid properties: $($allowed -join ', ')."))
        }
    }
    if ($Manifest.Contains('schemaVersion') -and ($Manifest.schemaVersion -isnot [Long] -or $Manifest.schemaVersion -ne 1)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'schemaVersion' -Message 'schemaVersion must be the JSON integer 1.'))
    }
    if ($Manifest.Contains('extensionApiVersion') -and ($Manifest.extensionApiVersion -isnot [Long] -or $Manifest.extensionApiVersion -notin @(1, 2))) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'extensionApiVersion' -Message 'extensionApiVersion must be the JSON integer 1 or 2.'))
    }
    $semver = '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-((0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(\.(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
    if ($Manifest.Contains('packageVersion') -and ($Manifest.packageVersion -isnot [String] -or $Manifest.packageVersion -cnotmatch $semver)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'packageVersion' -Message 'Use strict SemVer 2.0 without a v prefix, for example 1.0.0-beta.1+build.2.'))
    }
    $idPattern = '^custom\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$'
    if ($Manifest.Contains('id') -and ($Manifest.id -isnot [String] -or $Manifest.id -cnotmatch $idPattern)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'id' -Message 'Use custom.<publisher>.<check-name>, for example custom.rainpole.service-accounts; each segment must be 1–63 lowercase ASCII letters, digits, or internal hyphens.'))
    }
    foreach ($field in @(@('displayName', 120), @('validationCriteria', 2000))) {
        $name = [String]$field[0]
        $maximum = [Int32]$field[1]
        if ($Manifest.Contains($name) -and -not (Test-ExtensionText -Value $Manifest[$name] -Maximum $maximum)) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath $name -Message "$name must be nonblank plain text of at most $maximum characters. Example: All nodes are healthy."))
        }
    }
    if ($Manifest.Contains('targetType') -and ($Manifest.targetType -isnot [String] -or $Manifest.targetType -cnotin $targets)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'targetType' -Message "Invalid targetType '$($Manifest.targetType)'. Valid values: $($targets -join ', ')."))
    }
    if ($Manifest.Contains('engines') -and -not (Test-ExtensionArray -Value $Manifest.engines -Allowed $engines)) {
        $invalid = @()
        if ($Manifest.engines -is [Array]) { $invalid = @($Manifest.engines | Where-Object { $_ -is [String] -and $_ -cnotin $engines }) }
        $message = "engines must be a nonempty array of unique supported IDs. Valid values: $($engines -join ', ')."
        if ($invalid.Count -gt 0) { $message = "Unknown engine ID '$($invalid[0])'. Valid values: $($engines -join ', ')." }
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'engines' -Message $message))
    } elseif ($Manifest.Contains('engines') -and $Manifest.Contains('targetType') -and $matrix.ContainsKey([String]$Manifest.targetType)) {
        foreach ($engine in $Manifest.engines) {
            if ($engine -cnotin $matrix[[String]$Manifest.targetType]) {
                $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'engines' -Message "Engine '$engine' is not supported for target '$($Manifest.targetType)'. Valid engines: $($matrix[[String]$Manifest.targetType] -join ', ')."))
            }
        }
    }
    if ($Manifest.Contains('supportedEnvironmentTypes') -and -not (Test-ExtensionArray -Value $Manifest.supportedEnvironmentTypes -Allowed @('VCF5', 'vSphere', 'VCF9'))) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'supportedEnvironmentTypes' -Message 'Use a nonempty array of unique values: VCF5, vSphere, VCF9.'))
    }
    foreach ($issue in @(Test-ExtensionVcf9Scope -Manifest $Manifest)) { $issues.Add($issue) }
    if ($Manifest.Contains('blocking') -and $Manifest.blocking -isnot [Bool]) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'blocking' -Message 'blocking must be a JSON Boolean: true or false.'))
    }
    if ($Manifest.Contains('parameters')) {
        foreach ($issue in @(Test-ExtensionParameterDefinition -Definitions $Manifest.parameters)) { $issues.Add($issue) }
    }
    if ($Manifest.Contains('remediation')) {
        $remediation = $Manifest.remediation
        if ($remediation -isnot [System.Collections.IDictionary]) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'remediation' -Message 'remediation must be an object with label and HTTPS url.'))
        } else {
            foreach ($name in @('label', 'url')) {
                if (-not $remediation.Contains($name)) { $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "remediation.$name" -Message "remediation requires $name.")) }
            }
            foreach ($name in @($remediation.Keys)) {
                if ($name -cnotin @('label', 'url')) { $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "remediation.$name" -Message "Unknown remediation property '$name'. Valid properties: label, url.")) }
            }
            if ($remediation.Contains('label') -and -not (Test-ExtensionText -Value $remediation.label -Maximum 120)) {
                $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'remediation.label' -Message 'remediation.label must be nonblank plain text of at most 120 characters. Example: Read the product guide.'))
            }
            if ($remediation.Contains('url')) {
                $uri = $null
                $validUri = $remediation.url -is [String] -and $remediation.url.Length -le 2048 -and [Uri]::TryCreate($remediation.url, [UriKind]::Absolute, [Ref]$uri)
                if (-not $validUri -or -not $remediation.url.StartsWith('https://', [System.StringComparison]::Ordinal) -or $uri.UserInfo -or $uri.Fragment) {
                    $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'remediation.url' -Message 'remediation.url must be an absolute HTTPS URL without embedded credentials or a fragment. Example: https://example.com/help.'))
                }
            }
        }
    }
    return $issues.ToArray()
}
function Test-ExtensionParameterValue {

    <# .SYNOPSIS Returns an error message when a value does not satisfy one parameter definition, otherwise an empty string. #>

    [CmdletBinding()]
    [OutputType([String])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Definition,
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Value
    )

    switch ($Definition.type) {
        'integer' {
            if ($Value -isnot [Long]) { return 'must be a JSON integer.' }
            if ($Definition.Contains('minimum') -and $Value -lt $Definition.minimum) { return "must be at least $($Definition.minimum)." }
            if ($Definition.Contains('maximum') -and $Value -gt $Definition.maximum) { return "must be at most $($Definition.maximum)." }
        }
        'boolean' {
            if ($Value -isnot [Bool]) { return 'must be a JSON Boolean.' }
        }
        'string' {
            if ($Value -isnot [String] -or $Value.Length -gt 256 -or $Value -cmatch '[\x00-\x1f\x7f]') { return 'must be plain text of at most 256 characters.' }
        }
    }
    return ''
}
function Test-ExtensionParameterDefinition {

    <# .SYNOPSIS Validates the manifest's optional parameters array. #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [AllowNull()] [Object]$Definitions)

    $issues = [System.Collections.Generic.List[Object]]::new()
    if ($Definitions -isnot [Array] -or $Definitions.Count -eq 0 -or $Definitions.Count -gt 20) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'parameters' -Message 'parameters must be an array of 1 to 20 parameter definitions.'))
        return $issues.ToArray()
    }
    $allowed = @('name', 'type', 'default', 'minimum', 'maximum', 'description')
    $names = [System.Collections.Generic.HashSet[String]]::new([System.StringComparer]::Ordinal)
    for ($index = 0; $index -lt $Definitions.Count; $index++) {
        $definition = $Definitions[$index]
        $path = "parameters[$index]"
        if ($definition -isnot [System.Collections.IDictionary]) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath $path -Message 'Each parameter must be an object with name, type, default, and description.'))
            continue
        }
        foreach ($key in @($definition.Keys)) {
            if ($key -cnotin $allowed) { $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.$key" -Message "Unknown parameter property '$key'. Valid properties: $($allowed -join ', ').")) }
        }
        foreach ($key in @('name', 'type', 'default', 'description')) {
            if (-not $definition.Contains($key)) { $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.$key" -Message "Parameter requires $key.")) }
        }
        if ($definition.Contains('name')) {
            if ($definition.name -isnot [String] -or $definition.name -cnotmatch '^[a-z][A-Za-z0-9]{0,39}$') {
                $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.name" -Message 'name must start with a lowercase letter and contain only ASCII letters and digits, at most 40 characters. Example: staleMinutes.'))
            } elseif (-not $names.Add($definition.name)) {
                $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.name" -Message "Parameter name '$($definition.name)' is declared more than once."))
            }
        }
        if ($definition.Contains('description') -and -not (Test-ExtensionText -Value $definition.description -Maximum 300)) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.description" -Message 'description must be nonblank plain text of at most 300 characters.'))
        }
        if (-not $definition.Contains('type')) { continue }
        if ($definition.type -isnot [String] -or $definition.type -cnotin @('integer', 'boolean', 'string')) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.type" -Message 'type must be integer, boolean, or string.'))
            continue
        }
        foreach ($bound in @('minimum', 'maximum')) {
            if ($definition.Contains($bound) -and ($definition.type -cne 'integer' -or $definition[$bound] -isnot [Long])) {
                $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.$bound" -Message "$bound is allowed only for integer parameters and must be a JSON integer."))
            }
        }
        if ($definition.Contains('minimum') -and $definition.Contains('maximum') -and $definition.minimum -is [Long] -and $definition.maximum -is [Long] -and $definition.minimum -gt $definition.maximum) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.minimum" -Message 'minimum cannot exceed maximum.'))
        }
        if ($definition.type -ceq 'integer' -and -not ($definition.Contains('minimum') -and $definition.Contains('maximum'))) {
            $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath $path -Message 'Integer parameters require minimum and maximum.'))
        }
        if ($definition.Contains('default')) {
            $reason = Test-ExtensionParameterValue -Definition $definition -Value $definition.default
            if ($reason) { $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath "$path.default" -Message "default $reason")) }
        }
    }
    return $issues.ToArray()
}
function Resolve-ExtensionParameterValue {

    <# .SYNOPSIS Merges saved overrides over manifest defaults and reports invalid overrides. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Manifest,
        [Parameter(Mandatory = $true)] [AllowNull()] [System.Collections.IDictionary]$Overrides
    )

    $values = [ordered]@{}
    $issues = [System.Collections.Generic.List[Object]]::new()
    $definitions = @()
    if ($Manifest.Contains('parameters')) { $definitions = @($Manifest.parameters) }
    foreach ($definition in $definitions) { $values[[String]$definition.name] = $definition.default }
    if ($null -ne $Overrides) {
        foreach ($name in @($Overrides.Keys)) {
            $definition = $definitions | Where-Object { $_.name -ceq $name } | Select-Object -First 1
            if ($null -eq $definition) {
                $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath "parameterValues.$($Manifest.id).$name" -Message "Package '$($Manifest.id)' does not declare parameter '$name'."))
                continue
            }
            $reason = Test-ExtensionParameterValue -Definition $definition -Value $Overrides[$name]
            if ($reason) { $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath "parameterValues.$($Manifest.id).$name" -Message "Parameter '$name' $reason")) }
            else { $values[$name] = $Overrides[$name] }
        }
    }
    return [PSCustomObject]@{ values = $values; issues = $issues.ToArray() }
}
function Test-ExtensionSetting {

    <# .SYNOPSIS Validates the nonsecret v1 extension settings object. #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [AllowNull()] [Object]$Settings)

    $issues = [System.Collections.Generic.List[Object]]::new()
    if ($Settings -isnot [System.Collections.IDictionary]) {
        $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -Message 'Settings must be a JSON object.'))
        return $issues.ToArray()
    }
    foreach ($name in @($Settings.Keys)) {
        if ($name -cnotin @('schemaVersion', 'extensionRoot', 'enabledCheckIds', 'parameterValues', 'thirdPartyUpdatesEnabled', 'reviewedPackageFingerprint')) {
            $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath $name -Message "Unknown property '$name'. Valid properties: schemaVersion, extensionRoot, enabledCheckIds, parameterValues, thirdPartyUpdatesEnabled, reviewedPackageFingerprint."))
        }
    }
    if (-not $Settings.Contains('schemaVersion') -or $Settings.schemaVersion -isnot [Long] -or $Settings.schemaVersion -ne 1) {
        $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'schemaVersion' -Message 'schemaVersion must be the JSON integer 1.'))
    }
    if ($Settings.Contains('extensionRoot') -and ($Settings.extensionRoot -isnot [String] -or [String]::IsNullOrWhiteSpace($Settings.extensionRoot) -or -not [System.IO.Path]::IsPathFullyQualified($Settings.extensionRoot))) {
        $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'extensionRoot' -Message 'extensionRoot must be a nonblank absolute path.'))
    }
    if ($Settings.Contains('thirdPartyUpdatesEnabled') -and $Settings.thirdPartyUpdatesEnabled -isnot [Bool]) {
        $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'thirdPartyUpdatesEnabled' -Message 'thirdPartyUpdatesEnabled must be a JSON boolean.'))
    }
    if ($Settings.Contains('reviewedPackageFingerprint') -and ($Settings.reviewedPackageFingerprint -isnot [String] -or $Settings.reviewedPackageFingerprint -cnotmatch '^[A-F0-9]{64}$')) {
        $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'reviewedPackageFingerprint' -Message 'reviewedPackageFingerprint must be a SHA-256 fingerprint.'))
    }
    if ($Settings.Contains('enabledCheckIds')) {
        $ids = $Settings.enabledCheckIds
        if ($ids -isnot [Array] -or @($ids | Where-Object { $_ -isnot [String] -or $_ -cnotmatch '^custom\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' }).Count -gt 0 -or @($ids | Select-Object -Unique).Count -ne $ids.Count) {
            $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'enabledCheckIds' -Message 'enabledCheckIds must be an array of unique custom.<publisher>.<check-name> IDs.'))
        }
    }
    if ($Settings.Contains('parameterValues')) {
        $valid = $Settings.parameterValues -is [System.Collections.IDictionary]
        if ($valid) {
            foreach ($id in @($Settings.parameterValues.Keys)) {
                if ($id -cnotmatch '^custom\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$' -or $Settings.parameterValues[$id] -isnot [System.Collections.IDictionary]) { $valid = $false }
            }
        }
        if (-not $valid) {
            $issues.Add((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'parameterValues' -Message 'parameterValues must map custom.<publisher>.<check-name> IDs to objects of parameter values.'))
        }
    }
    return $issues.ToArray()
}
function Test-ExtensionEntryPoint {

    <# .SYNOPSIS Parses the package script and finds a top-level entry point without execution. #>

    [CmdletBinding()]
    [OutputType([Object[]])]
    Param ([Parameter(Mandatory = $true)] [String]$PackageDirectory)

    $issues = [System.Collections.Generic.List[Object]]::new()
    $scriptPath = Join-Path -Path $PackageDirectory -ChildPath 'check.ps1'
    if (-not [System.IO.File]::Exists($scriptPath)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'check.ps1' -Message 'Package root must contain check.ps1 with a top-level Invoke-PartnerCheck function.'))
        return $issues.ToArray()
    }
    $tokens = $null
    $parseErrors = $null
    try {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($scriptPath, [Ref]$tokens, [Ref]$parseErrors)
    } catch {
        $issues.Add((New-ExtensionIssue -SourceFile 'check.ps1' -Message 'Unable to parse check.ps1.'))
        return $issues.ToArray()
    }
    foreach ($parseError in $parseErrors) {
        $issues.Add((New-ExtensionIssue -SourceFile 'check.ps1' -Message $parseError.Message -Line $parseError.Extent.StartLineNumber -Column $parseError.Extent.StartColumnNumber))
    }
    $entryPoints = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Invoke-PartnerCheck' })
    if ($entryPoints.Count -ne 1) {
        $issues.Add((New-ExtensionIssue -SourceFile 'check.ps1' -Message 'Define exactly one top-level Invoke-PartnerCheck function in check.ps1.'))
    }
    return $issues.ToArray()
}
function Test-ExtensionPackagePath {

    <# .SYNOPSIS Confines a package directory to one child of the configured root. #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$PackagePath
    )

    if ($PackagePath -in @('.', '..') -or $PackagePath -match '[\\/:]' -or [System.IO.Path]::IsPathRooted($PackagePath)) { return $false }
    $path = Join-Path -Path $Root -ChildPath $PackagePath
    $directory = [System.IO.DirectoryInfo]::new($path)
    if (-not $directory.Exists) { return $false }
    try {
        $resolved = $directory.ResolveLinkTarget($true)
        if ($null -ne $resolved) { $directory = [System.IO.DirectoryInfo]::new($resolved.FullName) }
        $rootPath = [System.IO.Path]::GetFullPath($Root).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $parentPath = [System.IO.Path]::GetFullPath($directory.Parent.FullName).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $comparison = [System.StringComparison]::Ordinal
        if ($IsWindows) { $comparison = [System.StringComparison]::OrdinalIgnoreCase }
        return [String]::Equals($rootPath, $parentPath, $comparison)
    } catch {
        return $false
    }
}
function Test-ExtensionPackageFile {

    <# .SYNOPSIS Rejects package file links that resolve outside the package. #>

    [CmdletBinding()]
    [OutputType([Bool])]
    Param (
        [Parameter(Mandatory = $true)] [String]$PackageDirectory,
        [Parameter(Mandatory = $true)] [String]$FileName
    )

    $file = [System.IO.FileInfo]::new((Join-Path -Path $PackageDirectory -ChildPath $FileName))
    if (-not $file.Exists) { return $false }
    try {
        $resolved = $file.ResolveLinkTarget($true)
        if ($null -eq $resolved) { return $true }
        $packagePath = [System.IO.Path]::GetFullPath($PackageDirectory).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $parentPath = [System.IO.Path]::GetFullPath($resolved.DirectoryName).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $comparison = [System.StringComparison]::Ordinal
        if ($IsWindows) { $comparison = [System.StringComparison]::OrdinalIgnoreCase }
        return [String]::Equals($packagePath, $parentPath, $comparison)
    } catch {
        return $false
    }
}
function Get-ExtensionPackageRecord {

    <# .SYNOPSIS Validates one package without loading its PowerShell script. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [String]$PackagePath
    )

    $issues = [System.Collections.Generic.List[Object]]::new()
    $directory = Join-Path -Path $Root -ChildPath $PackagePath
    $manifestPath = Join-Path -Path $directory -ChildPath 'manifest.json'
    $manifest = $null
    if (-not (Test-ExtensionPackagePath -Root $Root -PackagePath $PackagePath)) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -Message 'Package path must name one directory contained in the extension root.'))
    } elseif (-not (Test-ExtensionPackageFile -PackageDirectory $directory -FileName 'manifest.json')) {
        $issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -Message 'Package root must contain manifest.json; a file link outside the package is not allowed.'))
    } else {
        $read = Read-ExtensionJson -Path $manifestPath -SourceFile 'manifest.json'
        if ($null -ne $read.issue) { $issues.Add($read.issue) }
        else {
            $manifest = $read.value
            foreach ($issue in @(Test-ExtensionManifest -Manifest $manifest)) { $issues.Add($issue) }
            if (-not (Test-ExtensionPackageFile -PackageDirectory $directory -FileName 'check.ps1')) {
                $issues.Add((New-ExtensionIssue -SourceFile 'check.ps1' -Message 'Package root must contain check.ps1; a file link outside the package is not allowed.'))
            } else {
                foreach ($issue in @(Test-ExtensionEntryPoint -PackageDirectory $directory)) { $issues.Add($issue) }
            }
        }
    }
    $id = $null
    if ($manifest -is [System.Collections.IDictionary] -and $manifest.id -is [String]) { $id = $manifest.id }
    return [PSCustomObject]@{ id = $id; packagePath = $PackagePath; manifest = $manifest; issues = $issues }
}
function Get-ExtensionDescriptor {

    <# .SYNOPSIS Applies documented defaults to a validated manifest. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $false)] [AllowNull()] [System.Collections.IDictionary]$ParameterValues,
        [Parameter(Mandatory = $true)] [PSCustomObject]$Record
    )

    $manifest = $Record.manifest
    $modes = @('VCF5', 'vSphere')
    if ($manifest.targetType -cin @('vcfOperations', 'fleetManager')) { $modes = @('VCF9') }
    if ($manifest.Contains('supportedEnvironmentTypes')) { $modes = @($manifest.supportedEnvironmentTypes) }
    $blocking = $false
    if ($manifest.Contains('blocking')) { $blocking = $manifest.blocking }
    $descriptor = [ordered]@{
        id = $manifest.id
        schemaVersion = $manifest.schemaVersion
        extensionApiVersion = $manifest.extensionApiVersion
        packageVersion = $manifest.packageVersion
        displayName = $manifest.displayName
        targetType = $manifest.targetType
        engines = @($manifest.engines)
        validationCriteria = $manifest.validationCriteria
        supportedEnvironmentTypes = $modes
        blocking = $blocking
        packagePath = $Record.packagePath
    }
    if ($manifest.Contains('remediation')) { $descriptor.remediation = $manifest.remediation }
    if ($manifest.Contains('parameters')) {
        $descriptor.parameters = @($manifest.parameters)
        $descriptor.parameterValues = (Resolve-ExtensionParameterValue -Manifest $manifest -Overrides $ParameterValues).values
    }
    return [PSCustomObject]$descriptor
}
function Get-ExtensionDraftResult {

    <# .SYNOPSIS Validates one unsaved manifest against schema and installed IDs. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowNull()] [Object]$Manifest,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Response,
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [String[]]$FirstPartyIds,
        [Parameter(Mandatory = $true)] [Hashtable]$Claims
    )

    $Response['builderOptions'] = Get-ExtensionEngineMatrix
    $draftIssues = [System.Collections.Generic.List[Object]]::new()
    foreach ($issue in @(Test-ExtensionManifest -Manifest $Manifest)) { $draftIssues.Add($issue) }
    $draftId = $null
    if ($Manifest -is [System.Collections.IDictionary] -and $Manifest.id -is [String]) { $draftId = $Manifest.id }
    if ($draftId -and $draftId -cin $FirstPartyIds) {
        $draftIssues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'id' -Message "ID '$draftId' conflicts with a first-party check."))
    }
    if ($draftId -and $Claims.ContainsKey($draftId)) {
        $draftIssues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'id' -Message "ID '$draftId' is already claimed by an installed package."))
    }
    if ($draftIssues.Count -gt 0) {
        $Response.diagnostics = @([PSCustomObject]@{ id = $draftId; state = 'InvalidDraft'; issues = @($draftIssues.ToArray()) })
    } else {
        $record = [PSCustomObject]@{ id = $draftId; packagePath = $draftId; manifest = $Manifest; issues = @() }
        $Response.validPackages = @(Get-ExtensionDescriptor -Record $record)
    }
    return [PSCustomObject]$Response
}
function Assert-ExtensionRequest {

    <# .SYNOPSIS Throws when a validator request has an unsupported version, operation or property. #>

    [CmdletBinding()]
    [OutputType([Void])]
    Param ([Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Request)

    if ($Request.contractVersion -isnot [Long] -or $Request.contractVersion -ne 1 -or $Request.operation -cnotin @('Discover', 'ValidateSelected', 'ValidatePackage', 'ValidateDraft')) {
        throw [System.ArgumentException]::new('Unsupported validator request version or operation.')
    }
    $requestFields = @('contractVersion', 'operation')
    if ($Request.operation -eq 'Discover') { $requestFields += 'selectedIds' }
    if ($Request.operation -eq 'ValidateSelected') { $requestFields += 'selectedIds' }
    if ($Request.operation -eq 'ValidatePackage') { $requestFields += 'packagePath' }
    if ($Request.operation -eq 'ValidateDraft') { $requestFields += 'manifest' }
    if (@($Request.Keys | Where-Object { $_ -cnotin $requestFields }).Count -gt 0) { throw [System.ArgumentException]::new('Unknown validator request property.') }
    if ($Request.operation -eq 'ValidateSelected' -and -not $Request.Contains('selectedIds')) { throw [System.ArgumentException]::new('ValidateSelected requires selectedIds.') }
    if ($Request.Contains('selectedIds') -and ($Request.selectedIds -isnot [Array] -or @($Request.selectedIds | Where-Object { $_ -isnot [String] }).Count -gt 0)) { throw [System.ArgumentException]::new('selectedIds must be an array of strings.') }
    if ($Request.operation -eq 'ValidatePackage' -and ($Request.packagePath -isnot [String] -or [String]::IsNullOrWhiteSpace($Request.packagePath) -or $Request.packagePath -in @('.', '..') -or $Request.packagePath -match '[\\/:]')) { throw [System.ArgumentException]::new('packagePath must name one package directory below the extension root.') }
    if ($Request.operation -eq 'ValidateDraft' -and -not $Request.Contains('manifest')) { throw [System.ArgumentException]::new('ValidateDraft requires manifest.') }
}
function Get-ExtensionSettingsState {

    <# .SYNOPSIS Reads extensions.json and returns the extension root, saved selection, parameter overrides and settings issues. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ()

    $settings = [ordered]@{ status = 'Valid'; issues = @(); thirdPartyUpdatesEnabled = $false; reviewedPackageFingerprint = '' }
    $root = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Extensions'
    $settingsPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Config/extensions.json'
    $savedIds = @()
    $parameterOverrides = @{}
    if ([System.IO.File]::Exists($settingsPath)) {
        $read = Read-ExtensionJson -Path $settingsPath -SourceFile 'extensions.json'
        if ($null -ne $read.issue) { $settings.issues = @($read.issue) }
        else {
            $settings.issues = @(Test-ExtensionSetting -Settings $read.value)
            if ($settings.issues.Count -eq 0) {
                foreach ($name in @('thirdPartyUpdatesEnabled', 'reviewedPackageFingerprint')) {
                    if ($read.value.Contains($name)) { $settings[$name] = $read.value[$name] }
                }
                if ($read.value.Contains('extensionRoot')) { $root = $read.value.extensionRoot }
                if ($read.value.Contains('enabledCheckIds')) { $savedIds = @($read.value.enabledCheckIds) }
                if ($read.value.Contains('parameterValues')) { $parameterOverrides = $read.value.parameterValues }
            }
        }
    }
    if ($settings.issues.Count -eq 0) {
        $moduleRoot = [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath '..')).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $extensionRoot = [System.IO.Path]::GetFullPath($root).TrimEnd([System.IO.Path]::DirectorySeparatorChar)
        $comparison = [System.StringComparison]::Ordinal
        if ($IsWindows) { $comparison = [System.StringComparison]::OrdinalIgnoreCase }
        if ([String]::Equals($moduleRoot, $extensionRoot, $comparison) -or $extensionRoot.StartsWith($moduleRoot + [System.IO.Path]::DirectorySeparatorChar, $comparison)) {
            $settings.issues = @((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'extensionRoot' -Message 'The extension root must be outside the installed VCF Upgrade PreCheck module.'))
        }
    }
    if ($settings.issues.Count -gt 0) { $settings.status = 'Invalid' }
    return [PSCustomObject]@{ Settings = $settings; Root = $root; SavedIds = $savedIds; ParameterOverrides = $parameterOverrides }
}
function Get-FirstPartyCheckIdList {

    <# .SYNOPSIS Returns the first-party check IDs used for partner ID collision validation. #>

    [CmdletBinding()]
    [OutputType([String[]])]
    Param ()

    $catalogPath = Join-Path -Path $env:VcfUpgradePrecheckBaseDirectory -ChildPath 'Data/CheckCatalog.json'
    if (-not [System.IO.File]::Exists($catalogPath)) {
        $catalogPath = Join-Path -Path $PSScriptRoot -ChildPath '../Data/CheckCatalog.json'
    }
    $firstPartyIds = @()
    if ([System.IO.File]::Exists($catalogPath)) {
        $catalogRead = Read-ExtensionJson -Path $catalogPath -SourceFile 'CheckCatalog.json'
        if ($null -ne $catalogRead.issue -or $catalogRead.value -isnot [System.Collections.IDictionary] -or $catalogRead.value.checks -isnot [System.Collections.IDictionary]) {
            throw [System.InvalidOperationException]::new('Unable to read the first-party check catalog for collision validation.')
        }
        $firstPartyIds = @($catalogRead.value.checks.Keys)
    }
    return $firstPartyIds
}
function Get-ExtensionTrustState {

    <#
        .SYNOPSIS Computes consent for the installed partner manifests and entry points.
        .DESCRIPTION Hashes confined package files without executing partner code. Changed content requires a new decision.
        .PARAMETER Records Validated package records from discovery.
        .PARAMETER Root Configured extension root.
        .PARAMETER Settings Validated settings and saved trust decision.
        .EXAMPLE
        Get-ExtensionTrustState -Records $records -Root $root -Settings $settings
        .NOTES Consent does not authenticate the publisher or sandbox partner code.
    #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param (
        [Parameter(Mandatory = $true)] [AllowEmptyCollection()] [Object[]]$Records,
        [Parameter(Mandatory = $true)] [String]$Root,
        [Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Settings
    )

    $parts = [System.Collections.Generic.List[String]]::new()
    $parts.Add([System.IO.Path]::GetFullPath($Root))
    $fileNames = @('manifest.json', 'check.ps1')
    foreach ($record in @($Records | Sort-Object packagePath)) {
        $parts.Add($record.packagePath)
        if (-not (Test-ExtensionPackagePath -Root $Root -PackagePath $record.packagePath)) { continue }
        $directory = Join-Path -Path $Root -ChildPath $record.packagePath
        foreach ($fileName in $fileNames) {
            if (-not (Test-ExtensionPackageFile -PackageDirectory $directory -FileName $fileName)) { continue }
            $path = Join-Path -Path $directory -ChildPath $fileName
            $parts.Add($fileName)
            $parts.Add((Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash)
        }
    }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes(($parts | ConvertTo-Json -Compress))
    $fingerprint = [System.Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData($bytes))
    $pending = $Records.Count -gt 0 -and $Settings.reviewedPackageFingerprint -cne $fingerprint
    $enabled = $Settings.thirdPartyUpdatesEnabled -eq $true -and -not $pending
    return [PSCustomObject]@{ fingerprint = $fingerprint; detected = $Records.Count -gt 0; reviewRequired = $pending; enabled = $enabled }
}
function Invoke-ExtensionValidation {

    <# .SYNOPSIS Dispatches a versioned validator request and returns one response envelope. #>

    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    Param ([Parameter(Mandatory = $true)] [System.Collections.IDictionary]$Request)

    Assert-ExtensionRequest -Request $Request
    if ([String]::IsNullOrWhiteSpace($env:VcfUpgradePrecheckBaseDirectory)) { throw [System.InvalidOperationException]::new('VcfUpgradePrecheckBaseDirectory is not configured.') }
    $state = Get-ExtensionSettingsState
    $settings = $state.Settings
    $root = $state.Root
    $savedIds = $state.SavedIds
    $parameterOverrides = $state.ParameterOverrides
    $response = [ordered]@{ contractVersion = 1; settings = $settings; validPackages = @(); diagnostics = @() }
    if ($settings.status -eq 'Invalid') { return [PSCustomObject]$response }
    $records = [System.Collections.Generic.List[Object]]::new()
    if ([System.IO.Directory]::Exists($root)) {
        foreach ($directory in @([System.IO.Directory]::GetDirectories($root) | Sort-Object)) {
            $name = [System.IO.Path]::GetFileName($directory)
            $records.Add((Get-ExtensionPackageRecord -Root $root -PackagePath $name))
        }
    }
    $response.trust = Get-ExtensionTrustState -Records $records.ToArray() -Root $root -Settings $settings
    $firstPartyIds = Get-FirstPartyCheckIdList
    $claims = @{}
    foreach ($record in $records) {
        if (-not $record.id) { continue }
        if (-not $claims.ContainsKey($record.id)) { $claims[$record.id] = [System.Collections.Generic.List[Object]]::new() }
        $claims[$record.id].Add($record)
    }
    if ($Request.operation -eq 'ValidateDraft') {
        return Get-ExtensionDraftResult -Manifest $Request.manifest -Response $response -FirstPartyIds $firstPartyIds -Claims $claims
    }
    foreach ($record in $records) {
        if ($record.id -and $record.id -cin $firstPartyIds) {
            $record.issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'id' -Message "ID '$($record.id)' conflicts with a first-party check."))
        }
        if ($record.id -and $claims[$record.id].Count -gt 1) {
            $others = @($claims[$record.id] | Where-Object { $_.packagePath -cne $record.packagePath } | ForEach-Object { $_.packagePath })
            $record.issues.Add((New-ExtensionIssue -SourceFile 'manifest.json' -PropertyPath 'id' -Message "ID '$($record.id)' is also claimed by package(s): $($others -join ', ')."))
        }
    }
    foreach ($record in $records) {
        if ($record.id -and $record.manifest -is [System.Collections.IDictionary] -and $record.issues.Count -eq 0 -and $parameterOverrides.ContainsKey($record.id)) {
            foreach ($issue in @((Resolve-ExtensionParameterValue -Manifest $record.manifest -Overrides $parameterOverrides[$record.id]).issues)) { $record.issues.Add($issue) }
        }
    }
    $selected = @($savedIds)
    if ($Request.Contains('selectedIds')) { $selected = @($Request.selectedIds) }
    foreach ($record in @($records | Sort-Object @{ Expression = { $_.id } }, @{ Expression = { $_.packagePath } })) {
        if ($Request.operation -eq 'ValidateSelected' -and $record.id -cnotin $selected) { continue }
        if ($Request.operation -eq 'ValidatePackage' -and $record.packagePath -cne $Request.packagePath -and -not ($record.id -and $claims[$record.id].Count -gt 1 -and @($claims[$record.id] | Where-Object { $_.packagePath -ceq $Request.packagePath }).Count -gt 0)) { continue }
        if ($record.issues.Count -gt 0) {
            $diagnostic = [ordered]@{ packagePath = $record.packagePath; state = 'InvalidPackage'; issues = @($record.issues | Sort-Object sourceFile, propertyPath, line, column) }
            if ($record.id) { $diagnostic.id = $record.id }
            $response.diagnostics += [PSCustomObject]$diagnostic
        } else {
            $recordOverrides = $null
            if ($record.id -and $parameterOverrides.ContainsKey($record.id)) { $recordOverrides = $parameterOverrides[$record.id] }
            $response.validPackages += Get-ExtensionDescriptor -Record $record -ParameterValues $recordOverrides
        }
    }
    if ($Request.operation -ne 'ValidatePackage') {
        foreach ($id in @($selected | Sort-Object -Unique)) {
            if ($id -cnotin @($claims.Keys)) {
                $response.diagnostics += [PSCustomObject]@{ id = $id; state = 'MissingSelectedPackage'; issues = @((New-ExtensionIssue -SourceFile 'extensions.json' -PropertyPath 'enabledCheckIds' -Message "Package '$id' was not found in the configured extension root.")) }
            }
        }
    } elseif ($Request.packagePath -cnotin @($records | ForEach-Object { $_.packagePath })) {
        $response.diagnostics += [PSCustomObject]@{ packagePath = $Request.packagePath; state = 'InvalidPackage'; issues = @((New-ExtensionIssue -SourceFile 'manifest.json' -Message 'Package directory was not found in the configured extension root.')) }
    }
    if ($Request.operation -eq 'ValidateSelected' -and -not $response.trust.enabled) {
        $response.validPackages = @()
        $response.diagnostics += [PSCustomObject]@{ state = 'ThirdPartyUpdatesDisabled'; issues = @((New-ExtensionIssue -SourceFile 'extensions.json' -Message 'Third-party updates are disabled. Review partner updates in the web interface before running partner checks.')) }
    }
    $response.diagnostics = @($response.diagnostics | Sort-Object id, packagePath, state)
    return [PSCustomObject]$response
}

try {
    $requestText = [Console]::In.ReadToEnd()
    $requestDocument = [System.Text.Json.JsonDocument]::Parse($requestText)
    try { $request = ConvertFrom-Json -InputObject $requestText -AsHashtable -Depth 20 }
    finally { $requestDocument.Dispose() }
    if ($request -isnot [System.Collections.IDictionary]) { throw [System.ArgumentException]::new('Validator request must be a JSON object.') }
    $response = Invoke-ExtensionValidation -Request $request
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $response -Depth 30 -Compress))
} catch {
    [Console]::Error.WriteLine("Extension validator service failure: $($_.Exception.Message)")
    exit 1
}
#endregion Partner extension package validation
