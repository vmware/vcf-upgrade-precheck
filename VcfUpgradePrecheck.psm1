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
# PowerShell Module: VcfUpgradePrecheck
# Lightweight VCF upgrade-readiness engine.
#
# Private implementation files (dot-sourced below):
# - Checks/SddcManager/SddcVersionDriftHelpers.ps1: shared inventory and observed version consistency (loaded by check discovery).
# - Checks/SddcManager/SddcVxRailVersionHelpers.ps1: conditional VCF5.2 VxRail version reads (loaded by check discovery).
# - Checks/SddcManager/SddcServiceHealthHelpers.ps1: independent direct service health (loaded by check discovery).
# - Checks/VCenter/VcenterMemoryExhaustionHelpers.ps1: read-only memory alarm evidence (loaded by check discovery).
# - Checks/Esx/Test-VcfEsxUplinkRedundancy.ps1: non-blocking physical link findings (loaded by check discovery).
# - Checks/Esx/EsxPnicReadinessHelpers.ps1: assigned uplink health (loaded by check discovery).
# - Checks/Esx/EsxRebootReadinessHelpers.ps1: scoped pending reboot evidence (loaded by check discovery).
# - Checks/Vsan/VsanRequiredHealth*Helpers.ps1: required native test rules/collection (loaded by check discovery).
# - Checks/Esx/EsxEamReadinessHelpers.ps1: read-only EAM inventory (loaded by check discovery).
# - Checks/Esx/EsxBootStorageHelpers.ps1: read-only boot capacity evidence (loaded by check discovery).
# - Checks/Nsxt/Test-VcfNsxtManagementClusterHealth.ps1: three cluster-health predicates (loaded by check discovery).
# - Checks/VCenter/Test-VcfVcenterHostProfileVersion.ps1: read-only profile minimum versions (loaded by check discovery).
# - Checks/VCenter/Test-VcfVcenterDatastoreTransferAdvisory.ps1: datastore transfer risk and VM file metadata (loaded by check discovery).
# - Checks/VCenter/Test-VcfVcenterWorkloadDomainClusterFolder.ps1: workload-domain vCenter hosting cluster folder (loaded by check discovery).
#   Private/Logging.ps1             - Write-LogMessage, log initialization
#   Private/SecureStringHelpers.ps1 - SecureString <-> plaintext conversion primitives
#   Private/Models.ps1              - New-VcfUpgradePrecheckResult, New-VcfUpgradePrecheckContext
#   Private/HardwareInventory.ps1   - run-scoped, scalar hardware evidence shared across checks
#   Private/ExtensionRuntime.ps1    - validated partner package invocation and result conversion
#   Private/Settings.ps1            - settings.json CRUD, credential resolution, Initialize-VcfUpgradePrecheck
#   Private/Environments.ps1        - environments.json CRUD (multi-environment support)
#   Private/ErrorHelpers.ps1        - Get-VcfExceptionDetail: full InnerException chain + REST detail extraction
#   Private/EsxCpuCompatibilityHelpers.ps1 - Shipped Broadcom Compatibility Guide CPU series lookup (offline)
#   Private/EsxHardwareCompatibilityHelpers.ps1 - Shipped Broadcom Compatibility Guide server model and BIOS lookup (offline)
#   Private/EsxIoCompatibilityHelpers.ps1 - Shipped Broadcom Compatibility Guide NIC and HBA driver and firmware lookup (offline)
#   Private/Connections.ps1         - SDDC Manager / vCenter / component credential + connection lifecycle
#   Private/ApplianceCommand.ps1    - Invoke-VMScript wrapper for guest-OS commands
#   Private/AriaGuestOsHelpers.ps1 - Shared Aria guestOS target preparation and node results
#   Private/AriaCertificateNameHelpers.ps1 - Aria certificate CN/SAN coverage of configured FQDNs and IPs
#   Private/AriaDiskHelpers.ps1       - Shared Aria guestOS df node evaluation and check runner
#   Private/AriaLifecycleHelpers.ps1 - Shared Aria lifecycle evaluation and result handling
#   Private/AriaSshHelpers.ps1        - Shared Aria SSH node evaluation and check runner
#   Private/AriaOpsHelpers.ps1      - Aria Operations credential resolution + Connect-VcfOpsServer wrapper
#   Private/VcfOperationsHelpers.ps1 - VCF Operations 9 SDK connection and SDDC discovery
#   Private/VcfOperationsCasaHelpers.ps1 - Shared CASA requests and node identities
#   Private/VcfOperationsQueryHelpers.ps1 - Shared Operations queries, pagination, and collection evidence
#   Private/VcfOperationsTimeHelpers.ps1 - Operations clock sampling and skew evidence
#   Private/VcfFleetManagerHelpers.ps1 - VCF 9.0 Fleet REST connection and product inventory
#   Private/FleetCertificateHelpers.ps1 - Complete Fleet certificate renewal evidence
#   Private/CertificateHelpers.ps1 - Credential-free presented HTTPS certificate inspection
#   Private/Fleet91Scan.ps1         - VCF 9.1 runtime and patch readiness checks
#   Private/Fleet91RuntimeWorkerSizing.ps1 - VCF 9.1 Runtime worker sizing evidence
#   Private/Fleet91NetworksStorage.ps1 - VCF 9.1 Operations for Networks appliance storage
#   Private/Vcf9Discovery.ps1       - staged VCF 9 Operations and Fleet discovery results
#   Private/Vcf9SddcScan.ps1        - isolated VCF 9 SDDC Manager check fan-out
#   Private/Vcf9Extensions.ps1      - partner package execution inside VCF 9 scans
#   Private/Vcf9Scan.ps1            - Fleet and SDDC Manager VCF 9 run orchestration
#   Private/AriaAutomationMigrationHelpers.ps1 - read-only vRA database, export, and stored vIDM migration checks
#   Private/AriaAutomationHelpers.ps1 - Aria Automation credential resolution + hand-written REST auth/API client
#   Private/SupervisorInventoryHelpers.ps1 - Supervisor topology and current-version joins
#   Private/InventoryHelpers.ps1    - Mockable wrappers around PowerCLI inventory cmdlets
#   Private/ScanInventory.ps1       - Report inventory, core totals, and vSAN witness evidence
#   Private/SnapshotInventoryHelpers.ps1 - Paged snapshot appliance discovery
#   Private/IoDeviceCompatibility.ps1 - ESX host network/storage adapter + SCSI device inventory
#   Private/BomHelpers.ps1          - Live VCF release BOM lookup (Invoke-VcfGetReleases) + version-match comparison
#   Private/Catalog.ps1             - Data/CheckCatalog.json loading + strict JSON validation
#   Private/InteropDataContract.ps1 - Shape validation for interop dataset files (bundle build, installer, loader)
#   Private/InteropMatrixHelpers.ps1 - Broadcom public Interop Matrix API wrapper (fallback release-existence check)
#   Private/NsxHelpers.ps1          - Mockable wrappers around NSX Policy SDK cmdlets
#   Private/VrslcmHelpers.ps1       - Aria Suite Lifecycle connection + REST helper
#   Private/AriaOpsForLogsHelpers.ps1 - Aria Operations for Logs session-token connection + REST helper
#   Private/AriaOpsForNetworksHelpers.ps1 - Aria Operations for Networks auth-token connection + REST helper
#   Private/VidmHelpers.ps1         - VMware Identity Manager (vIDM) session-token connection + tenant/diagnostics REST helpers
#   Private/NsxManagerApiHelpers.ps1 - NSX Manager node/fabric/cluster REST API helper
#   Private/Tools.ps1               - Start-/Stop-/Get-/Restart-VcfUpgradePrecheckServer (Python report viewer lifecycle)
#   Private/Reporting.ps1           - JSON report writing
#   Private/Scope.ps1               - Out-of-scope area detection (mode, endpoint, domain, absent Aria)
#   Private/SizingEstimator.ps1     - VCF management domain sizing and upgrade delta estimator
#   Private/CheckInvocation.ps1     - Shared check parameter resolver
#   Private/PerTargetCheck.ps1      - Shared per-target skip/connect-error/query runner for product checks
#   Private/Orchestrator.ps1        - Invoke-VcfUpgradePrecheck (top-level entry point)
#   Private/VsanHclFeedLoader.ps1   - Streaming loader for the shipped raw vSAN HCL feed
#   Private/VsanHclHelpers.ps1      - Shipped vSAN Hardware Compatibility List lookup (offline)
#   Private/Checks/**/*.ps1         - One Test-Vcf<CheckId> function per check

$privatePath = Join-Path -Path $PSScriptRoot -ChildPath 'Private'
$privateFiles = @(
    'ApplianceCommand.ps1'
    'VcenterDatabaseHelpers.ps1'
    'SddcInventoryHelpers.ps1'
    'AriaAutomationHelpers.ps1'
    'AriaAutomationMigrationHelpers.ps1'
    'AriaGuestOsHelpers.ps1'
    'AriaCertificateNameHelpers.ps1'
    'AriaDiskHelpers.ps1'
    'AriaLifecycleHelpers.ps1'
    'AriaOpsForLogsHelpers.ps1'
    'AriaOpsForNetworksHelpers.ps1'
    'VidmHelpers.ps1'
    'AriaOpsHelpers.ps1'
    'AriaSshHelpers.ps1'
    'BomHelpers.ps1'
    'Catalog.ps1'
    'Connections.ps1'
    'Environments.ps1'
    'ErrorHelpers.ps1'
    'EsxCpuCompatibilityHelpers.ps1'
    'EsxHardwareCompatibilityHelpers.ps1'
    'EsxIoCompatibilityHelpers.ps1'
    'EsxMemoryTierCompatibilityHelpers.ps1'
    'InteropDataContract.ps1'
    'InteropMatrixHelpers.ps1'
    'InventoryHelpers.ps1'
    'ScanInventory.ps1'
    'SnapshotInventoryHelpers.ps1'
    'SupervisorInventoryHelpers.ps1'
    'IoDeviceCompatibility.ps1'
    'MemoryBackoff.ps1'
    'HostEvidence.ps1'
    'DomainExecution.ps1'
    'HardwareInventory.ps1'
    'HardwareCollection.ps1'
    'HardwareProcess.ps1'
    'Logging.ps1'
    'Models.ps1'
    'ExtensionRuntime.ps1'
    'NsxHelpers.ps1'
    'NsxManagerApiHelpers.ps1'
    'CheckInvocation.ps1'
    'PerTargetCheck.ps1'
    'Orchestrator.ps1'
    'Reporting.ps1'
    'ReportingFindings.ps1'
    'ReportingHostFindings.ps1'
    'ReportingMaintenance.ps1'
    'Scope.ps1'
    'SecureStringHelpers.ps1'
    'Settings.ps1'
    'SizingEstimator.ps1'
    'Tools.ps1'
    'VrslcmHelpers.ps1'
    'VsanHclFeedLoader.ps1'
    'VsanHclHelpers.ps1'
    'VcfOperationsCasaHelpers.ps1'
    'VcfOperationsUpgradeHealthHelpers.ps1'
    'VcfOperationsQueryHelpers.ps1'
    'EsxHostReadHelpers.ps1'
    'ComponentClockHelpers.ps1'
    'VcfOperationsTimeHelpers.ps1'
    'VcfOperationsHelpers.ps1'
    'VcfOperationsLogDiagnostics.ps1'
    'VcfAutomationHealthHelpers.ps1'
    'VcfFleetManagerHelpers.ps1'
    'Fleet91Evidence.ps1'
    'Fleet91NetworksStorage.ps1'
    'Fleet91RuntimeWorkerSizing.ps1'
    'Fleet91PodCapacity.ps1'
    'Fleet91Readiness.ps1'
    'Fleet91Scan.ps1'
    'Vcf91SourceReadiness.ps1'
    'CertificateHelpers.ps1'
    'FleetCertificateHelpers.ps1'
    'VcfAutomationHelpers.ps1'
    'VcfAutomationScan.ps1'
    'VcfNetworksScan.ps1'
    'Vcf9Discovery.ps1'
    'Vcf9SddcScan.ps1'
    'Vcf9Extensions.ps1'
    'Vcf9Scan.ps1'
)

foreach ($file in $privateFiles) {
    $filePath = Join-Path -Path $privatePath -ChildPath $file
    if (Test-Path -LiteralPath $filePath) {
        . $filePath
    } else {
        Write-Warning "Private module file not found: $filePath"
    }
}

# Check implementation files - one function per precheck, discovered by convention
# (loaded here; active checks are controlled by Data/CheckCatalog.json).
$checksPath = Join-Path -Path $privatePath -ChildPath 'Checks'
if (Test-Path -LiteralPath $checksPath) {
    $manifestPath = Join-Path -Path $PSScriptRoot -ChildPath 'VcfUpgradePrecheck.psd1'
    $shippedFiles = $null
    if (Test-Path -LiteralPath $manifestPath) {
        $shippedFiles = [System.Collections.Generic.HashSet[String]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in @((Import-PowerShellDataFile -LiteralPath $manifestPath).FileList)) {
            $null = $shippedFiles.Add(([String]$entry).Replace('\', '/'))
        }
    }
    $staleCheckFiles = [System.Collections.Generic.List[String]]::new()
    foreach ($checkFile in @(Get-ChildItem -Path $checksPath -Filter '*.ps1' -Recurse)) {
        $relativePath = [System.IO.Path]::GetRelativePath($PSScriptRoot, $checkFile.FullName).Replace('\', '/')
        if ($shippedFiles -and -not $shippedFiles.Contains($relativePath)) {
            $staleCheckFiles.Add($relativePath)
            continue
        }
        . $checkFile.FullName
    }
    if ($staleCheckFiles.Count -gt 0) {
        Write-Warning "Ignored $($staleCheckFiles.Count) check file(s) not listed in VcfUpgradePrecheck.psd1 FileList, which are leftovers from an incomplete update and could override current functions: $($staleCheckFiles -join ', '). Delete them or reinstall VcfUpgradePrecheck."
    }
}

# Module constants - set once at load time, never mutate.
$Script:VcfUpgradePrecheckModuleLoaded = $true
$Script:VcfUpgradePrecheckVersion      = '1.0.0.1026'

# Environment variable that stores the active base directory (set by Initialize-VcfUpgradePrecheck).
$Script:VCF_UPGRADE_PRECHECK_ENV_VAR     = 'VcfUpgradePrecheckBaseDirectory'
$Script:VCF_UPGRADE_PRECHECK_DEFAULT_DIR = 'VcfUpgradePrecheck'

# Subdirectory names under the user base directory.
$Script:CHECK_CONFIG_DIR_NAME   = 'Config'
$Script:CHECK_DATA_DIR_NAME     = 'Data'
$Script:CHECK_CATALOG_SCHEMA_VERSION = 1
$Script:CHECK_CATALOG_MIN_SCHEMA_VERSION = 1
$Script:ENVIRONMENT_TYPES_SCHEMA_VERSION = 1
$Script:CHECK_DOCS_DIR_NAME     = 'Docs'
$Script:CHECK_DOCS_SOURCE_DIR_NAME = 'PublicDocs'
$Script:CHECK_FINDINGS_DIR_NAME = 'Findings'
$Script:CHECK_LOGS_DIR_NAME     = 'Logs'
$Script:CHECK_RUN_DIR_NAME      = 'Run'
$Script:CHECK_TOOLS_DIR_NAME    = 'Tools'

# File names within their respective subdirectories.
$Script:CHECK_SETTINGS_FILE_NAME     = 'settings.json'
$Script:CHECK_ENVIRONMENTS_FILE_NAME = 'environments.json'

# Tool files copied to the user's Tools subdirectory on Initialize-VcfUpgradePrecheck.
$Script:CHECK_TOOL_FILE_NAMES = @(
    'Invoke-VcfUpgradePrecheckExtensionValidator.ps1'
    'Invoke-VcfUpgradePrecheckLauncher.ps1'
    'Invoke-VcfUpgradePrecheckHardwareWorker.ps1'
    'Invoke-VcfUpgradePrecheckSizingDetect.ps1'
    'Invoke-VcfUpgradePrecheckVcf9Discovery.ps1'
    'Invoke-VcfUpgradePrecheckVcf9Launcher.ps1'
    'Invoke-VcfUpgradePrecheckSizingEstimate.ps1'
    'Invoke-VcfUpgradePrecheckSizingWorker.ps1'
    'Invoke-VcfUpgradePrecheckValidateCredentials.ps1'
    'Invoke-VcfUpgradePrecheckValidateVcf9Credentials.ps1'
    'Invoke-VcfUpgradePrecheckValidateVSphereCredentials.ps1'
    'Invoke-VcfUpgradePrecheckVrslcmLockerDiagnostic.ps1'
    'Read-VcfUpgradePrecheckLauncherCredentialInput.ps1'
    'Manage-VcfUpgradePrecheckServer.py'
    'Start-VcfUpgradePrecheckServer.py'
    'vcf-upgrade-precheck-ui.html'
    'vcf_upgrade_precheck_server/__init__.py'
    'vcf_upgrade_precheck_server/check_catalog.py'
    'vcf_upgrade_precheck_server/environments.py'
    'vcf_upgrade_precheck_server/extension_builder.py'
    'vcf_upgrade_precheck_server/extension_starter.ps1'
    'vcf_upgrade_precheck_server/http_security.py'
    'vcf_upgrade_precheck_server/interop_contract.py'
    'vcf_upgrade_precheck_server/interop_update.py'
    'vcf_upgrade_precheck_server/extension_parameters.py'
    'vcf_upgrade_precheck_server/extension_validator.py'
    'vcf_upgrade_precheck_server/scale_io.py'
    'vcf_upgrade_precheck_server/json_utils.py'
    'vcf_upgrade_precheck_server/report_evidence.py'
    'vcf_upgrade_precheck_server/run_recovery.py'
    'vcf_upgrade_precheck_server/domain_execution.py'
    'vcf_upgrade_precheck_server/memory_limits.py'
    'vcf_upgrade_precheck_server/log_scrub.py'
    'vcf_upgrade_precheck_server/logs.py'
    'vcf_upgrade_precheck_server/paths.py'
    'vcf_upgrade_precheck_server/workspace_lock.py'
    'vcf_upgrade_precheck_server/server_process.py'
    'vcf_upgrade_precheck_server/permissions.py'
    'vcf_upgrade_precheck_server/powershell.py'
    'vcf_upgrade_precheck_server/security_events.py'
    'vcf_upgrade_precheck_server/session_auth.py'
    'vcf_upgrade_precheck_server/sizing.py'
    'vcf_upgrade_precheck_server/telemetry.py'
    'vcf_upgrade_precheck_server/vcf_release.py'
    'vcf_upgrade_precheck_server/vcf9_discovery.py'
    'vcf_upgrade_precheck_server/vcf9_run_credentials.py'
    'vcf_upgrade_precheck_server/vsan_hcl_feed.py'
    'ui/advanced-settings.js'
    'ui/telemetry.js'
    'ui/common.js'
    'ui/environments.js'
    'ui/environment-list.js'
    'ui/extension-builder.js'
    'ui/extension-parameters.js'
    'ui/export.js'
    'ui/filters.js'
    'ui/fqdn-validation.js'
    'ui/partner-trust.js'
    'ui/health-checks.js'
    'ui/init.js'
    'ui/live-log-filter.js'
    'ui/logbundle-export.js'
    'ui/password-toggle.js'
    'ui/report-render.js'
    'ui/run-actions-polling.js'
    'ui/run-scan.js'
    'ui/session-auth.js'
    'ui/page-startup.js'
    'ui/sizing-wizard-core.js'
    'ui/sizing-wizard-detect.js'
    'ui/sizing-wizard-steps.js'
    'ui/state.js'
    'ui/theme.js'
    'ui/vsan-hcl-update.js'
    'ui/interop-update.js'
    'ui/zip-writer.js'
)

# Multiple simultaneous vCenter connections are required so Invoke-VMScript can address VMs
# by bare name and -Server parameter across connected vCenter instances.
try {
    if (Get-Module -Name 'VMware.VimAutomation.Core' -ErrorAction SilentlyContinue) {
        $currentMode = Get-VcfUpgradePrecheckPersistedVIServerMode
        if ($currentMode -ne 'Multiple') {
            throw [System.InvalidOperationException]::new("VcfUpgradePrecheck requires PowerCLI's DefaultVIServerMode to be 'Multiple' at User or AllUsers scope (found '$currentMode') so scan processes can address VMs across more than one connected vCenter. Run: Set-PowerCLIConfiguration -Scope User -DefaultVIServerMode Multiple -Confirm:`$false, then import VcfUpgradePrecheck again.")
        }
    }
} catch [System.InvalidOperationException] {
    throw
} catch {
    throw [System.InvalidOperationException]::new("Could not check PowerCLI DefaultVIServerMode: $($_.Exception.Message)", $_.Exception)
}
