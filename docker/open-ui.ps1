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
# FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
# DEALINGS IN THE SOFTWARE.
#
# =============================================================================

#Requires -Version 7.4

<#
.SYNOPSIS
    Opens the Docker-hosted VCF Upgrade PreCheck UI in the default browser.
.DESCRIPTION
    Waits for the running Compose service on the local Docker host and verifies its
    session token before opening the browser.
.EXAMPLE
    ./docker/open-ui.ps1
#>

[CmdletBinding()]
Param ()

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandArgumentPassing = 'Standard'
$PSNativeCommandUseErrorActionPreference = $false

$docker = Get-Command -Name docker -CommandType Application -TotalCount 1 -ErrorAction SilentlyContinue
if (-not $docker) {
    throw [System.InvalidOperationException]::new('Install Docker and make the Docker CLI available on PATH.')
}

if ($env:DOCKER_CONTEXT -or -not $env:DOCKER_HOST) {
    $endpoint = (& $docker.Source context inspect --format '{{.Endpoints.docker.Host}}') -join "`n"
    if ($LASTEXITCODE -ne 0) {
        throw [System.InvalidOperationException]::new('Could not inspect the active Docker context.')
    }
} else {
    $endpoint = $env:DOCKER_HOST
}

if ($endpoint -notmatch '\A(?:unix:///[^\r\n]+|npipe:////\./pipe/[A-Za-z0-9_.-]+)\z') {
    throw [System.InvalidOperationException]::new('Select a local Docker context before opening the browser.')
}

$composePath = Join-Path -Path $PSScriptRoot -ChildPath 'docker-compose.yml'
$container = (& $docker.Source compose -f $composePath ps -q vcf-upgrade-precheck) -join "`n"
if ($LASTEXITCODE -ne 0 -or $container -notmatch '\A[0-9a-f]{12,64}\z') {
    throw [System.InvalidOperationException]::new('Start the VCF Upgrade PreCheck container with Docker Compose first.')
}

$binding = (& $docker.Source port $container) -join "`n"
if ($LASTEXITCODE -ne 0 -or $binding -notmatch '\A(?<port>[1-9][0-9]{0,4})/tcp[ \t]+->[ \t]+127\.0\.0\.1:\k<port>\z' -or [Int]$Matches.port -gt 65535) {
    throw [System.InvalidOperationException]::new('VCF Upgrade PreCheck must publish its browser port on 127.0.0.1.')
}

$url = "http://127.0.0.1:$($Matches.port)"
$requestOptions = @{
    NoProxy             = $true
    MaximumRedirection  = 0
    SkipHttpErrorCheck  = $true
    Verbose             = $false
    Debug               = $false
    ErrorAction         = 'Stop'
}

$startupTimer = [System.Diagnostics.Stopwatch]::StartNew()
do {
    try {
        $response = Invoke-WebRequest -Uri "$url/ui/session-auth.js" -ConnectionTimeoutSeconds 2 -OperationTimeoutSeconds 2 @requestOptions
        if ($response.StatusCode -eq 200) {
            break
        }
    } catch {
        $response = $null
    }
    Start-Sleep -Seconds 1
} while ($startupTimer.Elapsed.TotalSeconds -lt 30)

if ($null -eq $response -or $response.StatusCode -ne 200) {
    throw [System.InvalidOperationException]::new('VCF Upgrade PreCheck did not respond. Check its Docker Compose logs.')
}

$token = (& $docker.Source exec $container cat /data/Run/server.token) -join "`n"
if ($LASTEXITCODE -ne 0 -or $token -cnotmatch '\A[A-Za-z0-9_-]+\z') {
    throw [System.InvalidOperationException]::new('Could not read the VCF Upgrade PreCheck sign-in token. Check its Docker Compose logs.')
}

$signInUrl = "$url/?token=$token"
try {
    $response = Invoke-WebRequest -Uri $signInUrl -ConnectionTimeoutSeconds 5 -OperationTimeoutSeconds 5 @requestOptions
} catch {
    $response = $null
}
if ($null -eq $response -or $response.StatusCode -ne 200) {
    throw [System.InvalidOperationException]::new("The server at $url did not accept the container sign-in token. Check for another service on that port or rerun the launcher after VCF Upgrade PreCheck restarts.")
}

try {
    if ($IsWindows) {
        Start-Process -FilePath $signInUrl -ErrorAction Stop
    } else {
        $opener = if ($IsMacOS) { 'open' } else { 'xdg-open' }
        $browser = Get-Command -Name $opener -CommandType Application -TotalCount 1 -ErrorAction Stop
        $null = & $browser.Source $signInUrl 2>$null
        if ($LASTEXITCODE -ne 0) {
            throw [System.InvalidOperationException]::new('The browser opener failed.')
        }
    }
} catch {
    throw [System.InvalidOperationException]::new('Could not open the default browser. Check that a browser is configured and that you are running from a desktop session.')
}
