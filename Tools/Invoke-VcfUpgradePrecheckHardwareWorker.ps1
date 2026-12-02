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
#region Isolated hardware worker
<#
    .SYNOPSIS
    Collects one bounded hardware batch over private stdin/stdout pipes.
    .DESCRIPTION
    Receives a serialized credential and host identities from its owning scan. Exits when
    that exact parent process disappears, including after native crashes or forceful cancellation.
    .PARAMETER ParentProcessId
    PID of the launcher owning this collector.
    .PARAMETER ParentIdentity
    Parent kernel start-time identity, preventing PID reuse from keeping an orphan alive.
    .NOTES
    Requests and credentials are never written to files or command parameters.
#>
[CmdletBinding()]
Param (
    [Parameter(Mandatory = $true)] [ValidateRange(1, [Int]::MaxValue)] [Int]$ParentProcessId,
    [Parameter(Mandatory = $true)] [ValidateNotNullOrEmpty()] [String]$ParentIdentity
)

$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
public static class VcfHardwareParentGuard {
    private static Timer timer;
    private static string GetIdentity(Process parent) {
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) {
            string path = Path.Combine(Path.DirectorySeparatorChar.ToString(), "proc", parent.Id.ToString(), "stat");
            string stat = File.ReadAllText(path);
            string[] fields = stat.Substring(stat.LastIndexOf(')') + 1).Split(' ', StringSplitOptions.RemoveEmptyEntries);
            return "linux:" + fields[19];
        }
        return "utc:" + parent.StartTime.ToUniversalTime().Ticks;
    }
    public static void Start(int pid, string identity) {
        timer = new Timer(_ => {
            try {
                using (var parent = Process.GetProcessById(pid)) {
                    if (!parent.HasExited && GetIdentity(parent) == identity) return;
                }
            } catch (Exception) { }
            Environment.Exit(3);
        }, null, 0, 1000);
    }
}
'@ -ErrorAction Stop
[VcfHardwareParentGuard]::Start($ParentProcessId, $ParentIdentity)
$request = $null
try {
    $serialized = [Console]::In.ReadToEnd()
    if ($serialized.Length -gt 1MB) { throw [IO.InvalidDataException]::new('Hardware collector request exceeds its limit.') }
    $request = [Management.Automation.PSSerializer]::Deserialize($serialized)
    $serialized = $null
    $module = Import-Module -Name $request.ModulePath -PassThru -ErrorAction Stop | Select-Object -First 1
    if ($request.CoreModulePath) {
        $coreModulePath = [String]$request.CoreModulePath
        $coreManifestPath = [IO.Path]::ChangeExtension($coreModulePath, '.psd1')
        if (Test-Path -LiteralPath $coreManifestPath -PathType Leaf) { $coreModulePath = $coreManifestPath }
        Import-Module -Name $coreModulePath -ErrorAction Stop
    }
    $code = & $module { Param ($Request) Invoke-VcfUpgradePrecheckHardwareBatchWorker -Request $Request } $request
    exit ([Int]$code)
} catch {
    [Console]::Error.WriteLine("Hardware collector startup failed: $($_.Exception.GetType().FullName)")
    exit 2
} finally {
    $request = $null
    $serialized = $null
}
#endregion
