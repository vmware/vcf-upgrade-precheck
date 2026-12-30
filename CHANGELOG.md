# VCF Upgrade PreCheck release notes

## 1.0.0.1026 : UNRELEASED

Six new checks cover NSX upgrade readiness, vSAN trace capacity, and VMware Cloud Foundation (VCF) 9.1 deployment and staging. Scan reports show physical-core inventory, explain upgrade blockers, and identify findings that still need verification. You can download each deployment’s report as soon as its scan completes.

### New checks

- **NSX Manager Sizing Consistency.** Warns when nodes in a selected cluster report different sizes before an NSX 9.1.2 upgrade. [Check NSX Manager sizing](CHECK_REFERENCE.md#nsx-manager-sizing-consistency)
- **NSX Manager-to-Policy Readiness.** Flags pending NSX 4.x objects or incomplete counts before a VCF 5.2 to VCF 9.1 upgrade. [Review promotion readiness](CHECK_REFERENCE.md#nsx-manager-to-policy-readiness)
- **vSAN Trace Ramdisk Headroom.** Warns at 90% usage and fails when a trace ramdisk is full. [Review vSAN trace capacity](CHECK_REFERENCE.md#vsan-trace-ramdisk-headroom)
- **Management Services IPv4 Pool.** Validates subnet fit, 12 to 30 usable addresses, and address conflicts before a VCF 9.1 deployment. [Validate the IPv4 pool](CHECK_REFERENCE.md#management-services-ipv4-pool)
- **Runtime Template Staging Connectivity.** An optional check tests that verifies TCP port 443 connectivity from a verified Runtime control-plane guest to ESX hosts in its cluster. [Test staging connectivity](CHECK_REFERENCE.md#runtime-template-staging-connectivity)
- **Runtime and Automation Pod Capacity.** An optional check that identifies Kubernetes nodes and pods blocked by node limits. For a confirmed VCF 9.1.0.0 support-bundle backlog, upgrade to VCF 9.1 Express Patch 2 or later. [Check pod capacity](CHECK_REFERENCE.md#runtime-and-automation-pod-capacity)

### Upgrade and health findings

- **Fleet patch readiness.** Flags older patch targets. Saved prechecks identify affected components and explain backup, service-account, Runtime placement, Automation, Fluentd, staging, and PostgreSQL space failures. Identity Broker findings link to certificate recovery when backup evidence confirms a name mismatch. [Fleet patch readiness](CHECK_REFERENCE.md#vcf-91-fleet-patch-readiness) · [Identity Broker health](CHECK_REFERENCE.md#identity-broker-health)
- **Fleet Manager.** Reports flag duplicate registrations within a lifecycle scope and show depot registration separately from metadata refresh. Import findings distinguish rejected credentials, certificate failures, and missing endpoints. [Fleet Manager depot configuration](CHECK_REFERENCE.md#vcf-fleet-manager-depot-configuration)
- **Runtime.** Health findings show when the check last verified vCenter service-account access and flag expired internal Lifecycle certificates. Backup findings warn about uppercase SFTP hostnames. [Runtime health](CHECK_REFERENCE.md#vcf-services-runtime-health)
- **SDDC Manager.** Findings identify inactive domain inventory, stale upgrade targets, rejected version pairs, and guest hostname mismatches. Saved update prechecks distinguish missing manifest releases from build-key lookup failures. Credential findings flag failed NSX service-account sign-ins and give lockout guidance when SDDC Manager confirms a lockout. [Domain upgrade planning](CHECK_REFERENCE.md#domain-upgrade-planning-readiness) · [Update precheck path](CHECK_REFERENCE.md#sddc-manager-update-precheck-path)
- **NSX.** Findings identify untrusted NSX Manager certificates before a 9.1 upgrade and domains blocked from shared NSX finalization. Physical and mixed Edge clusters warn so you can verify hardware compatibility. [Restore certificate trust (KB 442766)](https://knowledge.broadcom.com/external/article/442766) · [Verify physical Edge compatibility (KB 455158)](https://knowledge.broadcom.com/external/article/455158)
- **ESX.** VCF 9.1 scans include device compatibility, image details, and depot readiness. Findings flag affected `bnxtnet` firmware, explain saved image conflicts and missing Supervisor versions, and name hosts with insufficient vSphere HA failover capacity. [ESX image and lifecycle details](CHECK_REFERENCE.md#esx-image-and-lifecycle-details) · [Restore HA failover capacity (KB 439134)](https://knowledge.broadcom.com/external/article/439134/vcf-cluster-upgrade-precheck-fails-at-es.html)
- **Aria Operations for Networks.** Unsupported direct upgrades to 9.1 now block readiness. For 6.13.0 to 9.1.2.0, upgrade to 6.14.0 first. [Review the upgrade path](CHECK_REFERENCE.md#aria-operations-for-networks-version)
- **vCenter licensing.** Flags instance identifier case mismatches on affected builds. With guest checks enabled, the License Server probe reports name resolution, connectivity, certificate validation, and clock skew. [Review license upgrade readiness](CHECK_REFERENCE.md#vcenter-license-upgrade-readiness)
- **Compatibility data.** This release bundles the December 22, 2026 vSAN Hardware Compatibility List. [Manage compatibility data](README.md#data-updates)

### Scan and report fixes

- In **Run Scan**, verify the fully qualified domain name (FQDN) in each credential group. The component type and any friendly name appear above the address in light and dark mode. [Run a scan](README.md#run-a-scan)
- While other deployments are scanning, select a completed deployment and choose **Download**, then **HTML** or **ZIP**. [Export a report](README.md#export-a-report)
- The vCenter License Utilization (VCF 9.0) results omit **Information** in the live report and new HTML exports. This also applies when you reopen or re-export earlier scan results. [Review license utilization](CHECK_REFERENCE.md#vcenter-license-utilization-vcf-90)
- VCF Upgrade PreCheck stores readiness caches under `Run/Readiness`. A successful scan clears old readiness caches from that environment’s findings folder. It removes older recovery folders after verifying their final reports.
- **Physical-core inventory.** Expand **Scanned Resource Details** in the HTML report to see physical cores by vCenter, cluster, and host. The report flags partial counts. If a completed scan omitted **ESX Host Connectivity** and has no core total, select the check and rerun.
- **Unreachable ESX hosts.** ESX Host Connectivity shows the last successful connection recorded by vCenter when event history is available. Affected checks name hosts they couldn’t assess. vSAN rebuild planning continues for reachable hosts. [Review ESX host connectivity](CHECK_REFERENCE.md#esx-host-connectivity)
- Scans retain verified findings during retries. The VMFS Datastore Version and Paths check again reports datastore inventory and cluster-level path findings.
- **Readiness review.** VCF Upgrade PreCheck reads fewer archived reports when it compares readiness or exports HTML. SDDC Manager local password expiration warnings appear only in the detailed results.
- Reports keep backup failures visible. VCF Operations for Networks shows the backup schedule and latest job result separately.
- **Check notes.** Collapsed findings show the saved note count. Select the count to see notes for that check across scans in the same environment. [Add a note to a check](README.md#add-a-note-to-a-check)
- You can search for and select one-time checks before choosing an environment. [Choose health checks](README.md#health-checks)
- +**PowerCLI compatibility.** Report hidden VMware PowerCLI 13.3 module copies during initialization. Detect NSX SDK version conflicts before sign-in and identify the loaded module paths in the engine log.

## 1.0.0.1025 : 2026-12-18

### Highlights

- **See what each upgrade blocker affects.** Scan results and HTML reports name the component or upgrade step that each confirmed blocker affects. Before you run a scan, the check picker shows which components a failure could block. Use **Blocking failures only** to focus on confirmed blockers. [Review results](README.md#review-results)
- **Coordinate fixes with shared notes.** Leave notes on environments and individual checks to track fixes. HTML downloads include all saved notes for the environment by default. In **Advanced settings** > **Report exports**, choose to include only notes from each exported scan or omit notes. [Add a note to a check](README.md#add-a-note-to-a-check) · [Choose which notes to export](README.md#choose-which-notes-to-export)
- **Run only the checks you pick.** In **Run Scan**, open **Choose checks for one run…**. The picker starts with every check cleared so you can select the ones you need. Your regular selection and saved defaults stay intact. [Choose health checks](README.md#health-checks)

### New checks

- **vCenter Datastore Transfer Advisory.** Warns about VM backup and datastore upload issues when you run or target vCenter 9.1.2.0 build 25946533. It lists VM NVRAM files over 256&nbsp;KiB so you know which VMs to test. [Check reference](CHECK_REFERENCE.md#vcenter-datastore-transfer-advisory) · [Datastore downloads (KB 431375)](https://knowledge.broadcom.com/external/article/431375) · [Datastore uploads (KB 377127)](https://knowledge.broadcom.com/external/article/377127)
- **VCF Services Runtime Worker Sizing.** This optional PowerShell diagnostic checks for sizing drift in VCF 9.1 and premature worker replacement risk during a 9.1.2 GA upgrade. It reports sizing as unverified if it can’t read the settings from a verified control-plane node. [Check reference](CHECK_REFERENCE.md#vcf-services-runtime-worker-sizing) · [Runtime worker sizing (KB 466798)](https://knowledge.broadcom.com/external/article/466798)
- **VMFS Datastore Version and Paths.** Checks each datastore once per cluster and identifies hosts with All Paths Down or Permanent Device Loss. It keeps verified findings if a later inventory request fails. The default minimum is VMFS5. Set **Minimum VMFS version** to **VMFS6** to see migration guidance for VMFS5 datastores. [Check reference](CHECK_REFERENCE.md#vmfs-datastore-version-and-paths)

### Updates to existing checks

- **vSphere Supervisor Upgrade Path.** Now flags Supervisors running Kubernetes earlier than 1.33 as blockers when you target vCenter 9.1.2.0 build 25946533. [Check reference](CHECK_REFERENCE.md#vsphere-supervisor-upgrade-path) · [Supervisor upgrade availability (KB 454714)](https://knowledge.broadcom.com/external/article/454714)
- **Upgrade and import guidance.** Findings explain how upgrade order, stale targets, draft plans, and unmet staging or import requirements can stall an upgrade. Aria Automation findings explain what to verify for sizing, database health, and export capacity before migration. [VCF 9.1 Upgrade Sequence](CHECK_REFERENCE.md#vcf-91-upgrade-sequence) · [Check reference](CHECK_REFERENCE.md)
- **SDDC Manager VxRail Manager Table.** VCF 5.2 scans no longer run this check.
- VCF 9.1 scans include VCF Core Component Upgrade Path and VCF Automation Cluster Health. The ESX password-aging prerequisite applies only to VCF 9 upgrades. Aria Operations for Networks warns when it can’t verify a direct upgrade and lists a verified intermediate path when available. [VCF Automation Cluster Health](CHECK_REFERENCE.md#vcf-automation-cluster-health) · [Aria Operations for Networks Version](CHECK_REFERENCE.md#aria-operations-for-networks-version)
- The ESX certificate check warns when it can’t verify evidence and keeps confirmed failures visible. The vCenter certificate revocation list check reads the entry count from the VMware Endpoint Certificate Store. The SDDC Manager bundle check warns about incomplete downloads. [vCenter and ESX Certificates](CHECK_REFERENCE.md#vcenter-and-esx-certificates) · [vCenter Trusted Root CRL Accumulation](CHECK_REFERENCE.md#vcenter-trusted-root-crl-accumulation) · [SDDC Manager Bundle Download Status](CHECK_REFERENCE.md#sddc-manager-bundle-download-status)
- Bundled interoperability data version `2026.12.18-201122` includes AMD EPYC 9006 support for ESX 9.1.

### Scan and report fixes

- **Scan startup.** Scans start when **Warn on E1000 and E1000e adapters** is on. With validation off, you can start a scan without selecting checks or entering credentials needed only for validation. You can also run environment-level VCF 9 checks with all SDDC Manager domains deselected.
- **Reruns and cancellations.** When you rerun a scan for previous findings, VCF Upgrade PreCheck tells you if no checks match. If you cancel a domain scan, the report keeps saved findings and shows which checks the scan couldn’t assess.
- **Incomplete results.** Reports show what the scan couldn’t verify and label partial inventory counts. Appliance, backup, and license checks flag ambiguous or missing records.
- The console and HTML reports show scan completion separately from upgrade readiness.
- **vCenter checks.** License Upgrade Readiness runs in standalone vSphere scans and skips vCenter 8.x. When VMware Tools is unavailable, the database consistency check explains how to restore access. [vCenter License Upgrade Readiness](CHECK_REFERENCE.md#vcenter-license-upgrade-readiness)
- **Report performance.** VCF Upgrade PreCheck does less processing when you filter or sort results, compare scans, or export HTML.
- **Log downloads and browser sessions.** **Collect Logs** explains where to find the downloaded ZIP and how to share it separately. If your browser session expires, the page shows you how to reopen VCF Upgrade PreCheck.

## 1.0.0.1024 : <SKIPPED>

## 1.0.0.1023 : 2026-12-15

### Highlights

- **26 new checks, 230 in total.** The new checks cover fleet health and patch readiness in VMware Cloud Foundation (VCF) 9.1, appliance health in VCF 9.0 and 9.1, and upgrade and import readiness across vSphere and VCF.
- **Health checks for installed VCF 9.1 fleets.** Check fleet services, backups, certificates, identity, and log collection after a fresh deployment or an upgrade.
- **Run VCF Upgrade PreCheck in Docker.** Use Docker or a docker compatible runtime to run a prebuilt AMD64 or ARM64 image on Windows, macOS, or Linux. Open the app in your browser on the same workstation.
- **Finding-specific remediation.** Reports explain what to verify for warnings and what to fix for critical findings.

### New checks for VCF 9.1 Environments

Thirteen new checks cover SDDC Manager upgrades, fleet services, and post-upgrade health. Known upgrade issues include their Broadcom Knowledge Base (KB) article numbers.

- **SDDC Manager Update Precheck Path.** Flags known failures in the update shortcut for 9.1.1.0, 9.1.1.0200, and 9.1.2.0 (KBs 455225, 459815, and 464005). For 9.1.2.0, the report shows the release key and SDDC Manager build from the active manifest.
- **Management Domain Stale Upgrade Target.** Flags saved targets older than the installed release that can disable management domain upgrades (KB 444168).
- **Domain Draft Upgrade Plan.** Flags draft plans in a selected or shared domain that block an upgrade (KB 447646).
- **SDDC Manager VMware Tools Disk Reporting.** Verifies that VMware Tools reports the required disks before patching SDDC Manager 9.1.1.0 to 9.1.1.0200 (KB 459691).
- **VCF 9.1 Fleet Patch Readiness.** Reviews component eligibility, upgrade order, required bundles, and saved prechecks for a Fleet Lifecycle plan.
- **VCF Services Runtime Health.** Checks Fleet Lifecycle, SDDC Lifecycle, and registered management runtime nodes.
- **VCF Services Runtime Backups.** Checks each management runtime for a restore point from the past 48 hours and an enabled backup schedule.
- **VCF Fleet Certificates.** Flags expired or expiring certificates and failed renewals. Checks the certificate served by the VCF Automation virtual IP address.
- **Identity Broker Health.** Checks broker health and single sign-on (SSO) realms in VCF Operations. Verifies OpenID Connect discovery from the scan runner.
- **Log Management Forwarder Configuration.** Lists forwarding destinations and flags disabled forwarders or connections without Transport Layer Security (TLS).
- **Log Management vCenter Log Collection.** Checks whether Log Management received events from each vCenter listed in Operations during the past hour.
- **VCF Operations for Networks XL Platform Storage.** Flags undersized virtual disks on 9.1 XL Platform appliances that can block an upgrade (KB 454602).
- **Workload Domain vCenter Cluster Folder.** Flags custom folders above the hosting cluster that can block workload domain import or inventory sync in SDDC Manager 9.1.0 (KB 446163).

### New checks shared by VCF 9.0 and 9.1

Six new checks cover vCenter patch readiness and VCF Operations for Networks health.

- **vCenter Patch Time Zone.** Checks the appliance time zone before patching vCenter 9.0.x or 9.1.0.x to 9.1.1.0 (KB 455439).
- **VCF Operations for Networks Backups.** Checks whether scheduled backups are enabled and the latest configuration backup succeeded within 24 hours.
- **VCF Operations for Networks Certificates.** Checks certificate validity, expiry, and hostname on platform and collector nodes. Uses a verified installed collector certificate when the HTTPS probe can’t read it.
- **VCF Operations for Networks Node Health.** Flags missing or unhealthy platform and collector nodes, unhealthy services, and mismatched builds. On VCF 9.1, reports active appliance upgrades. Credential Check verifies access to per-service health using the Networks username and password.
- **VCF Operations for Networks Resource Alerts.** Reports open alerts for CPU, memory, and disk usage on Networks appliances.
- **VCF Operations for Networks Data Source Health.** Checks collection health for each enabled data source.

### New check for Aria Operations for Networks

- **Aria Operations for Networks Data Source Health.** Reports collection health and last activity for enabled data sources in VCF 5.2 and vSphere 8.x environments with Aria. An incomplete API response is reported as an error.

### New checks for vSphere import, vCenter, and vSAN

Six more checks cover import policy, vCenter licensing, virtual machine hardware and adapters, VMware Tools, and vSAN service access.

- **ESX offline VM evacuation policy for import.** Checks whether image-managed vSphere 8 clusters allow powered-off and suspended VMs to migrate before import (KB 409568).
- **vCenter License Upgrade Readiness.** Checks Operations licensing registration for licensed vCenter 9.x appliances before a standalone upgrade to 9.1.x. In PowerShell, you can also test whether vCenter can reach a specified License Server on TCP port 443 (KBs 440471 and 424533).
- **VM Virtual Hardware Compatibility.** Defaults to hardware version `vmx-4`, the ESX 9.1 minimum. Compare versions and their ESX requirements under **Advanced settings → Virtual hardware** before choosing a higher minimum. The report identifies a custom minimum and shows the hardware version, minimum used, and finding for each VM. [VM Virtual Hardware Compatibility](CHECK_REFERENCE.md#vm-virtual-hardware-compatibility)
- **Deprecated VM Network Adapters.** Flags legacy adapters in powered-on and powered-off VMs. Under **Advanced settings → Virtual hardware → Network adapters**, select **Warn on E1000 and E1000e adapters**. The advisory warnings identify VMs to consider for a switch to VMXNET3 where the guest operating system supports it. [Deprecated VM Network Adapters](CHECK_REFERENCE.md#deprecated-vm-network-adapters)
- **VMware Tools Compatibility.** Compares VMware-managed Tools with the destination ESX and vCenter releases. Cluster results mark VMs without VMware Tools as Informational. Install Tools only on VMs that need it.
- **vSAN Service Authentication.** Flags vSAN sessions that vCenter keeps rejecting after reconnecting. When appliance logs are available, the check can confirm a recent vSAN service-account lockout.

### Docker deployment

Use the Docker release kit with the image archive for your workstation’s architecture. The image includes PowerShell, Python, and VCF PowerCLI. Compose persists the workspace and exposes the browser interface on the host’s loopback address. VCF Upgrade PreCheck runs as an unprivileged user and validates TLS certificates by default. [Docker downloads and setup](docker/README.md#download-the-docker-files)

### Improvements to existing checks and reports

Existing checks use more of the inventory you configure and give you more detail when evidence is missing.

- **Aria proxy and collector checks.** Assign Aria Operations cloud proxies and Aria Operations for Networks collectors to additional vCenters in the environment editor. Credential Check and guest OS checks use the vCenter you assign to each VM.
- **Aria Operations for Networks readiness.** Detects undersized legacy boot partitions. JournalNode findings link to Broadcom KB 436725 when the source version matches the documented failure.
- **VCF Fleet Manager Import Readiness.** Lists the endpoints Fleet Lifecycle uses to import VCF 9.0 components during a 9.1 upgrade. It checks port reachability from the VCF Upgrade PreCheck runner and verifies that the Networks certificate includes the platform IP address.
- **vCenter and NSX Manager VM placement.** For vSphere 8 imports, provide optional destination SDDC Manager credentials to verify that the destination classifies the vCenter VM’s distributed port group as `VM_MANAGEMENT` (KB 420920).
- **Credential checks.** If vCenter’s `/sdk` endpoint is unavailable, VCF Upgrade PreCheck tells you it couldn’t verify the stored SSO credential. It also reports sign-in outages for SDDC Manager, VCF Automation, the management VSP, and Aria Automation.
- **Finding details.** SDDC Manager assessments retain Critical findings and their native remedies. Reports link directly to Broadcom Knowledge Base articles and give specific actions for issues such as failed backups, certificate renewal, and incomplete hardware evidence.
- **VM finding filters.** Search VM names in the browser and in HTML reports. Combine the search with a hardware version or cutoff, a network adapter type, or a VMware Tools release and status.
- **Advanced settings.** Find the shared lookback window for Aria Operations alerts and NSX Manager alarms under **Alert and alarm checks**. Under **Scan timing and resources**, find scan memory controls and separate SDDC Manager wait budgets for Health Summary and pre-upgrade assessments.
- **Partner extensions.** Extension API v2 package tests require a plain-text next step for Warning, Fail, and Error results. If guidance is missing during a live scan, VCF Upgrade PreCheck keeps the finding and points you to the extension owner.

### Resolved issues

VCF Upgrade PreCheck fixes issues that affect scan setup, cancellation, and recovery. Reports keep verified findings when inventory collection fails and flag gaps in coverage.

#### Environment setup and scan controls

- **Browser startup.** Setup and tool refresh install the report component needed to start the browser interface. If the local server is busy, the browser retries loading your environments and checking for an active scan.
- **Environment edits and discovery.** The editor keeps your open draft when the environment list refreshes. Saving an environment preserves workload domains discovered at the same time.
- **Scan passwords.** Run Scan shows which actions need passwords and takes you to the first missing field.
- **Scan cancellation.** Use one **Cancel** action during automatic Credential Check and during the scan. If the queue advances while you’re confirming cancellation of a single scan, the next scan keeps running.
- **Appliance sign-in.** VCF Upgrade PreCheck retries supported VCF and Aria sign-in requests once after an HTTP 503 response. Aria Automation and Aria Operations for Logs send credentials only to the configured appliance endpoint.
- **Certificate validation.** Browser scans and Credential Check apply the PowerCLI TLS certificate policy captured at server startup. Direct ESX guest file transfers still require trusted ESX host certificates, even when PowerCLI allows untrusted certificates.

#### Incomplete scans and reports

- **Workload domain reports.** Combined VCF 9 reports exclude duplicate findings and findings that identify the wrong workload domain or SDDC Manager. The report marks affected domains incomplete and keeps verified findings from other domains.
- **Scan progress and report totals.** Progress counts a check after it finishes. The live report, saved HTML, and run comparisons count blocking failures consistently. Reports keep valid findings and flag incomplete coverage if a saved result has an invalid status.
- **Scan recovery.** When VCF Upgrade PreCheck recovers an interrupted scan, it rebuilds the saved HTML report from the recovered findings.
- **VCF 9.1 fleet health.** The browser and saved reports describe fleet health and any coverage gaps. A patch readiness assessment requires a Fleet Lifecycle plan ID.
- **SDDC Manager task history.** The Failed Tasks and Backup Status checks read the pages needed for each check and flag incomplete task history.
- **SDDC Manager Health Summary.** The report warns when it can’t verify a health category.
- **vCenter inventory.** The report keeps verified findings when VCF Upgrade PreCheck can’t read individual VM or datastore properties. If a later inventory request fails, it flags incomplete coverage. Appliance placement stays unverified unless VCF Upgrade PreCheck can confirm a unique match. The VM hardware, network adapter, and VMware Tools checks can verify when the scan account sees no VMs.
- **NSX and Operations inventory.** NSX checks read all pages of Policy inventory. Reports flag incomplete evidence for NSX accounts and load balancers and for collectors and adapters in Aria Operations and VCF Operations.
- **vSAN evacuation.** If PowerCLI can’t build a host evacuation plan, vSAN Rebuild Headroom and Resync Forecast tries the vCenter and vSAN APIs. The report distinguishes unverified capacity from confirmed shortfalls and keeps completed host findings. The check matches hosts to fault domains by inventory ID.
- **vSAN cluster health.** If an ESX host is unreachable, the report identifies clusters it can’t assess and continues checking other clusters. When vCenter returns only overall Skyline Health, the report shows that status and its description.
- **Alerts, alarms, and certificates.** If a later request fails, the report keeps the VCF Operations alerts, NSX alarms, and fleet certificate findings that VCF Upgrade PreCheck already verified. Fleet Certificate Inventory also flags incomplete coverage.
- **License reporting.** VCF Operations licensing flags missing allocations and expiry dates it can’t read. License Planning shows which CPU and vSAN totals are partial or unavailable.
- **Hardware scan recovery.** VCF Upgrade PreCheck keeps completed host results when it recovers from a memory allocation error.
- **Browser reports.** The browser retries loading the completed report after a temporary error. You can still download the HTML or ZIP if the preview fails to load.

#### Hosts and VMs that share a name

- **Host and cluster results.** Time synchronization, lockdown, and hardware reports distinguish hosts and clusters that share a name. Snapshot, vSAN disk, and host memory checks also keep results separate for objects with matching names.
- **Host connectivity.** A connection failure applies only to the affected host in its vCenter. Maintenance and lockdown checks tell you when they can’t verify the host’s status.
- **ESX credentials and password policy.** If VCF Upgrade PreCheck can’t uniquely identify a host, it leaves that host’s root credentials and password dictionary enforcement unverified.
- **Management appliance snapshots.** If multiple VMs match the configured name, the report keeps snapshot findings for appliances VCF Upgrade PreCheck verified by IP address.

#### Checks that report unverified or skipped results

- **Hardware compatibility.** ESX hardware and vSAN compatibility checks report an unverified result when the local compatibility data doesn’t cover the target ESX release.
- **Nested labs.** ESX NIC, HBA, and NVMe Device Compatibility and vSAN Hardware Compatibility List checks show **lab system** when every host in scope is a nested lab host.
- **ESX image assessment.** ESX Image and Lifecycle Details shows installed images even when it skips the target image assessment. The report explains whether the cluster’s baseline management mode or the selected release caused the skip.
- **vCenter upgrade paths.** If the appliance version endpoint is unavailable, VCF Upgrade PreCheck uses the connected vCenter 8 build to check the upgrade path.
- **Offline VM evacuation.** The check shows **No eligible clusters** when none of the image-managed clusters have hosts in scope.
- **vSphere 8 without NSX.** VCF Upgrade PreCheck skips NSX checks when you haven’t configured an NSX Manager.

#### Estimates, downloads, and logs

- **Interoperability data updates.** Fixed an issue where a bundle with newly added datasets could fail to install. VCF Upgrade PreCheck now verifies the bundle and uses the datasets it recognizes. Version 1.0.0.1023 uses a separate update channel so 1.0.0.1022 can continue to use its compatible data.
- **Management Resources Upgrade Estimator.** Select an eligible VCF 5.2 environment. Switching environments clears previous detection results, and incompatible vCenter storage settings block the estimate.
- **Backup and restore guidance.** The backup section starts collapsed in the browser and in saved HTML reports. It keeps your choice as results arrive and includes the guidance in print and PDF exports.
- **Report exports.** A single-report ZIP includes a saved estimate only if it belongs to that report’s environment. PDF exports include skipped-check details even when you leave them collapsed. ZIP preparation status and errors appear beside the download action.
- **ZIP downloads.** VCF Upgrade PreCheck blocks line breaks in ZIP download headers.
- **Credential redaction.** VCF Upgrade PreCheck scans quoted credential fields in a single pass when redacting logs.

## 1.0.0.1022 : 2026-12-03

* Initial release

