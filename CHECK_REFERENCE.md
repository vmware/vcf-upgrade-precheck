# VCF Upgrade PreCheck check reference

Use this reference to interpret check scope, prerequisites, findings, and remediation. See [coverage by environment and component](#coverage-by-environment-and-component) for catalog totals. For supported source environments, see the [operator guide](README.md#check-coverage). In the app, **Health checks** shows which checks apply to your selection.

## Coverage by environment and component

These catalog totals include optional checks and can exceed the number of checks in a particular scan.

### Supported components by environment type

| Component | VCF 5.2 | VCF 9.0 | vSphere |
| --- | --- | --- | --- |
| ESX | Yes | Yes | Yes |
| Aria Suite Lifecycle | Yes (Optional) | No | No |
| Aria Automation | Yes (Optional) | No | Yes (Optional) |
| Aria Operations | Yes (Optional) | No | Yes (Optional) |
| Aria Operations for Logs | Yes (Optional) | No | Yes (Optional) |
| Aria Operations for Networks | Yes (Optional) | No | Yes (Optional) |
| VMware Identity Manager (vIDM) | Yes (Optional) | No | Yes (Optional) |
| NSX | Yes (Required) | Yes (Required) | Yes (Optional) |
| SDDC Manager | Yes (Required) | Yes (Required) | No |
| vCenter | Yes (Required) | Yes (Required) | Yes (Required) |
| VCF Automation | No | Yes (Optional) | No |
| VCF Fleet Manager | No | Yes (Required) | No |
| VCF Operations | No | Yes (Required) | No |

### Check totals by environment type

Maximum number of checks by environment type, counted from the check catalog:

| Environment type | Maximum checks | Exclusive to this environment type |
| --- | --- | --- |
| vSphere 8.x with Aria | 152 | 3 |
| vSphere 8.x without Aria | 86 | 3 |
| VCF 5.2 with Aria | 175 | 12 |
| VCF 5.2 without Aria | 106 | 9 |
| VCF 9.0 | 122 | 16 |
| VCF 9.1 | 93 | 17 |

“Without Aria” excludes checks in the Aria Suite area. An exclusive check applies to only one environment type.

### Check totals by component category

Total checks by component category and the number of them that apply to each environment type, counted from the check catalog:

| Component category | Total checks | vSphere 8.x | VCF 5.2 | VCF 9.0 | VCF 9.1 |
| --- | --- | --- | --- | --- | --- |
| Aria Suite (total of the seven components below) | 69 | 66 | 69 | 0 | 0 |
| &nbsp;&nbsp;Aria Automation | 19 | 19 | 19 | 0 | 0 |
| &nbsp;&nbsp;Aria Operations | 15 | 15 | 15 | 0 | 0 |
| &nbsp;&nbsp;Aria Operations for Logs | 13 | 13 | 13 | 0 | 0 |
| &nbsp;&nbsp;Aria Operations for Networks | 10 | 10 | 10 | 0 | 0 |
| &nbsp;&nbsp;VMware Identity Manager (vIDM) | 8 | 8 | 8 | 0 | 0 |
| &nbsp;&nbsp;Aria Suite Lifecycle | 3 | 0 | 3 | 0 | 0 |
| &nbsp;&nbsp;Aria components common | 1 | 1 | 1 | 0 | 0 |
| vCenter | 59 | 50 | 47 | 44 | 29 |
| SDDC Manager | 30 | 0 | 22 | 18 | 11 |
| NSX | 18 | 15 | 16 | 12 | 11 |
| VCF Management Services | 37 | 0 | 0 | 26 | 27 |
| &nbsp;&nbsp;VCF Automation | 2 | 0 | 0 | 2 | 2 |
| &nbsp;&nbsp;VCF Operations | 11 | 0 | 0 | 11 | 7 |
| &nbsp;&nbsp;VCF Operations for Networks | 6 | 0 | 0 | 5 | 6 |
| &nbsp;&nbsp;Log Management | 2 | 0 | 0 | 0 | 2 |
| &nbsp;&nbsp;Identity Broker | 1 | 0 | 0 | 0 | 1 |
| &nbsp;&nbsp;Fleet Manager and Fleet Lifecycle | 10 | 0 | 0 | 8 | 4 |
| &nbsp;&nbsp;VCF Services Runtime | 5 | 0 | 0 | 0 | 5 |
| ESX | 14 | 12 | 12 | 13 | 8 |
| vSAN | 9 | 9 | 9 | 9 | 7 |
| **Total** | **236** | **152** | **175** | **122** | **93** |

The Aria Suite and VCF Management Services rows include their indented components. Environment counts overlap because a check can apply to several environment types.

Fleet Manager and Fleet Lifecycle include checks that span several appliances. On VCF 9.0, the shared management appliance upgrade path check covers VCF Operations for Logs and Identity Broker.

## Checks by component

Each check lists the source environments supported by the check catalog. Whether it runs in your scan also depends on the configured components, scan scope, and any check-specific prerequisites or upgrade destinations described below.

- [Aria](#aria)
- [ESX](#esx)
- [VCF Management Services](#vcf-management-services)
- [SDDC Manager](#sddc-manager)
- [vCenter](#vcenter)
- [NSX](#nsx)
- [vSAN](#vsan)

### Aria

#### Aria VM Cluster Placement

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that configured Aria appliance VMs share the management vCenter VM’s vCenter and cluster.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Applies to VCF 5.2 and vSphere environments. Covers Operations cluster nodes, Automation application nodes, Logs primary and worker nodes, and Networks platform appliances. For vSphere convergence, select the intended management vCenter.
  * Each row shows the observed and required placement. A verified mismatch reports Fail. Missing, ambiguous, or inaccessible placement evidence reports Error. The check skips when no applicable appliance VMs are configured.
  * A Pass confirms management cluster co-location for the configured VMs only. For VCF 9.1, run the native Automation upgrade prechecks. They verify source node placement by IP and check requirements such as datastore compatibility, networking, and source health. For Logs transfers, see the Logs Migration Path check. Operations imports into Fleet Lifecycle require placement in the management vCenter. [Broadcom KB 440630](https://knowledge.broadcom.com/external/article/440630) · [Broadcom KB 451552](https://knowledge.broadcom.com/external/article/451552)

#### Aria Suite Lifecycle Appliance Health

* **Source environments:** VCF 5.2 with Aria
* **Purpose:** Verifies that every Aria Suite Lifecycle service reports UP.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Uses a read-only API call. A service that is not UP fails the check.

#### Aria Suite Lifecycle Disk Space

* **Source environments:** VCF 5.2 with Aria
* **Purpose:** Verifies that the vRealize Suite Lifecycle Manager (vRSLCM) root volume has at least 3 GB of free space available for upgrades.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * A vRSLCM upgrade is only necessary in the rare instance that an Aria appliance requires it prior to upgrading to VCF 9.x.

#### Aria Operations Adapter Collection Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks every configured Aria Operations adapter using its associated resource collection states. An adapter passes when every resource has a known state and at least one reports `DATA_RECEIVING` or `OLD_DATA_RECEIVING`. Unknown states, unavailable inventory, and adapters with monitored resources but none receiving data fail. Empty adapters are skipped.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * Reports each adapter's name, kind, resource count, receiving/nonreceiving/unknown counts, and status. Resource queries include every page.

#### Aria Operations Certificates

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Scans every certificate registered with Aria Operations (Administration > Certificates), reporting critical (Fail) for certificates with 30 whole days or fewer remaining and Warning above 30 whole days through the configurable warning threshold (default 45 days).
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * A certificate whose expiration date can't be parsed reports Error.
  * Fails when the certificate's Common Name or Subject Alternative Names omit a name you entered under **FQDNs for Load Balancer and Cluster Nodes**. Leave the field empty to skip this check.

#### Aria Operations Collector Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Connects directly to Aria Operations (independent of vRSLCM) and verifies that every registered collector (the primary appliance and any remote collectors or collector groups) reports an `UP` State, since a collector that has gone `DOWN` stops delivering the metrics/alerts that operators rely on both before and after the upgrade. Reports each collector's Name, HostName, State, and LastHeartbeat for drill-down.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * Connects to a standalone Aria Operations endpoint declared on the environment (`Integrations`), not through vRSLCM.

#### Aria Operations Collector Type Inventory

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports the deployment Type (`INTERNAL`, `REMOTE`, `CLOUD_PROXY`, `AAP`, `OTHER`) of every Aria Operations collector for reviewer visibility.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * No failure condition; reports each collector's Name, HostName, and Type for drill-down.

#### Aria Operations Licensing

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports Aria Operations' license entitlement: expiration date, capacity, usage, edition, license type, and statuses. Flags a non-permanent license that is already expired or expiring within the configurable warning threshold (default 90 days).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * A `PERMANENT` license is never flagged, even though Aria Operations still reports a numeric expiration date for it.

#### Aria Operations NTP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks every configured Aria Operations appliance VM through vCenter GuestOS operations as `root`, using `systemctl is-active ntpd ntp` and `ntpq -pn`.
  * **Pass:** NTP is active, an external peer is selected, and all reported peers are reachable.
  * **Warn:** A reported external peer is unreachable.
  * **Fail:** NTP is inactive, no external peer is selected, or the guest command or NTP output could not be verified.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Requires GuestOS settings with vCenter and VM names on the Aria Operations endpoint. The selected-peer offset is diagnostic. Aria Operations Cluster Upgrade Readiness compares clocks between nodes against the native 30-second limit. See [KB 342839](https://knowledge.broadcom.com/external/article/342839/time-synchronization-issues-after-upgrad.html) for upgrade symptoms and [KB 388732](https://knowledge.broadcom.com/external/article/388732) for drift troubleshooting.

#### Aria Operations Disk Space

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Runs `df -h` on every configured Aria Operations appliance VM through vCenter GuestOS operations as `root` and evaluates every file system, excluding `tmpfs`, `shm`, and `overlay`.
  * **Pass:** Every file system is at or below 80% utilization.
  * **Warn:** A file system is above 80% utilization, or its utilization could not be parsed.
  * **Fail:** A file system is at 100% utilization.
  * **Error:** The target connection or GuestOS preparation fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Requires GuestOS settings with vCenter and VM names on the Aria Operations endpoint. A node whose VMware Tools is not running is skipped. Follow [KB 318408](https://knowledge.broadcom.com/external/article/318408/troubleshooting-storage-issues-in-aria-o.html); expanding an existing disk is not supported. Skipped in VCF 9.0.

#### Aria Operations SSH Server Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Warns if the SSH server (sshd) is active on any Aria Operations appliance node, via `systemctl is-active sshd`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations instance is known, or if guestOS checks aren't enabled for the target.
  * SSH is a per-node service, so the check reads every appliance node.

#### Aria Operations Root Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks root account password expiration on every Aria Operations appliance node, via `chage -l root` run through vCenter guest operations:
  * **Pass:** Password expires after the configured warning period (or is set to never expire).
  * **Warn:** Password expires within that period (30 days by default).
  * **Fail:** Password is already expired.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations instance is known, or if guestOS checks aren't enabled for the target.
  * Every configured appliance node is checked; a node whose guestOS command fails is reported as an error.
  * Covers configured Aria Operations integrations and their configured appliance nodes. Enable GuestOS checks to read root password expiration.

#### Aria Operations for Logs Certificate Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Retrieves Aria Operations for Logs' appliance certificate (`GET /api/v2/certificate`), reporting critical (Fail) with 30 whole days or fewer remaining and Warning above 30 whole days through the configurable warning threshold (default 45 days).
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * If expiry cannot be read, the result is Fail. Verify the installed certificate and its expiry in **Configuration > SSL**, then restore access to the certificate details and rerun the check.
  * This product's API exposes no SAN or signature-algorithm field, so unlike the Aria Operations Certificates, this check evaluates expiration only.

#### Aria Operations for Logs Cluster Node Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports the state of each node returned by the source appliance at `GET /api/v2/cluster/nodes`. Disconnected, pending, nonmember, and maintenance states warn. Missing or malformed membership data reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Open **Management > Cluster**. Finish maintenance and confirm each node reconnects. For 8.18, see [Troubleshoot a disconnected Logs cluster node (KB 399087)](https://knowledge.broadcom.com/external/article/399087/unable-to-access-one-node-of-aria-operat.html).

#### Aria Operations for Logs Cluster VIP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads `GET /api/v2/cluster/vips` and reports the IP address, FQDN, and status of every configured VIP. Warns if a VIP has no IP address or does not report `AVAILABLE`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * Skips with a "Not Configured" row when no VIP exists; a single-node deployment may not need one.
  * VIP availability does not establish whether the cluster has the required nodes or HA configuration.

#### Aria Operations for Logs Licensing

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports Aria Operations for Logs' license state: status, configuration, license type, and expiration date per license. Flags any license that is not `Active`, reports an error, or, if not infinite, is already expired or expiring within the configurable warning threshold (default 90 days).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * An infinite license is never flagged for expiry, even if it reports a non-zero expiration date.

#### Logs Migration Path

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the installed Logs version and reports the documented migration or upgrade path for the selected VCF release.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * For Aria Logs 8.18.x moving to VCF 9.0, warns that a fresh Logs deployment is required. For Aria Logs 8.x moving to VCF 9.1, warns that logs must be transferred to the Log Management service.
  * Reports Error when the source version, target release, or path cannot be verified. An in-place upgrade passes only when the Broadcom Product Interoperability Matrix confirms the exact release pair.
  * Skips when no Logs source endpoint is configured.

#### Aria Operations for Logs vSphere Integration Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Retrieves configured vCenter Server integrations from Aria Operations for Logs (`GET /api/v2/vsphere`) and flags reported `collectionStatus` values other than `Collecting`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * Skips, reporting "Not Configured" rather than a blank/null value, when no vCenter Server integration is configured at all. This is a valid deployment state, not a failure.
  * Reads the native `vCenterServers` wrapper, with support for the schema's `vSenterServers` spelling. Only a verified empty array establishes no configured integrations. Missing, ambiguous, duplicate or malformed inventory reports Error.
  * Status text comes from stored event-monitor connection state and may be localized. This check does not establish status freshness, current event delivery, or end-to-end ESX syslog ingestion. Interpret localized status text when reviewing a Warning.

#### Aria Operations for Logs Log Forwarder Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Retrieves every log forwarder configured in Aria Operations for Logs (`GET /api/v2/log-forwarder?showDetails=true`) and warns for `IDLE`/`PENDING`, disabled SSL or disk cache below 2 GB (2,000,000,000 bytes). Missing or malformed observations fail verification.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Verify unavailable SSL settings directly on the affected forwarder. Correct confirmed SSL, disk cache or connectivity issues and verify event delivery.
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * Skips, reporting "Not Configured" rather than a blank/null value, when no log forwarder is configured at all. This is a valid deployment state, not a failure.
  * `ACTIVE` describes recent aggregate activity; `IDLE` can follow ten minutes without traffic. Neither establishes complete worker coverage or current destination delivery. Failed native statistics reads may leave configuration present without statistics.
  * SSL enablement must be a Boolean value. Missing or malformed values fail verification; a string such as `"false"` cannot establish that SSL is enabled.
  * Applies to VCF 5.2 and vSphere; native VCF 9 ownership and target readiness remain separate.
  * The result retains each forwarder’s Status and Detail alongside its configured SSL flag and cache size in GB and exact bytes. The 2 GB threshold comes from Barclays T-058; the API reports cache size as an integer, and its 1,000,000,000 default indicates decimal byte units.

#### Aria Operations for Logs NTP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Measures NTP synchronization on every configured appliance VM through vCenter GuestOS operations as `root`, using `systemctl is-active ntpd ntp` and `ntpq -pn`.
  * **Pass:** An NTP service is active, at least two distinct time servers are reported, a server is selected with offset under 100 ms, and all reported peers are reachable.
  * **Warn:** Fewer than two distinct time servers are reported, the selected-peer offset is at least 100 ms, or a reported peer is unreachable.
  * **Fail:** No NTP service is active, no time server is selected, or the selected-peer offset is at least 1000 ms.
  * **Error:** The guest command fails or its NTP output cannot be parsed.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped when no Aria Operations for Logs instance is known or the target lacks GuestOS vCenter and VM settings.
  * The reported offset measures each node against its selected NTP peer, not the direct difference between cluster node clocks.

#### Aria Operations for Logs Disk Space

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Runs `df -h` on every configured Aria Operations for Logs appliance VM through vCenter GuestOS operations as `root` and evaluates every file system, excluding `tmpfs`, `shm`, and `overlay`.
  * **Pass:** `/storage/core` is at or below 97% utilization and every other file system is at or below 90%.
  * **Warn:** A file system exceeds its threshold, or its utilization could not be parsed.
  * **Fail:** A file system is at 100% utilization.
  * **Error:** The target connection or GuestOS preparation fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Requires GuestOS settings with vCenter and VM names on the Aria Operations for Logs endpoint. A node whose VMware Tools is not running is skipped. `/storage/core` runs near 97% by design ([KB 395747](https://knowledge.broadcom.com/external/article/395747/aria-operations-for-logs-storagecore-ful.html)). Skipped in VCF 9.0.

#### Aria Operations for Logs SMTP Configuration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads `GET /api/v2/notification/channels` and checks that at least one email channel has an SMTP server, valid port, and default sender. Every configured email channel must meet these criteria.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * Warns when no email channel exists or a configured channel is incomplete.
  * Reports server, port, sender, TLS, and SSL authentication settings. Passwords are excluded from results.
  * TLS and authentication flags are reported only from Boolean API values; missing or malformed flags display **Unknown**. The verdict assesses server, port, and sender configuration without imposing a TLS policy.
  * This checks configuration only; it does not send a message or confirm delivery. `/api/v2/notification/email` lists recipients, not SMTP server settings.

#### Aria Operations for Logs vIDM Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks Aria Operations for Logs 8.x vIDM state (`GET /api/v2/vidm/status`). `DISCONNECTED` warns; missing or unrecognized state reports Error. VCF 9 Identity Broker SSO requires separate validation.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Logs isn't deployed in the environment.
  * Passes when vIDM is `UNCONFIGURED`. This is a valid deployment state, not a failure.
  * Unlike a configuration-presence read, `state` is the appliance's own live assessment of the vIDM connection.

#### Aria Operations for Logs SSH Server Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Warns if the SSH server (sshd) is active on any Aria Operations for Logs appliance node, via `systemctl is-active sshd`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Logs instance is known, or if guestOS checks aren't enabled for the target.
  * SSH is a per-node service, so the check reads every appliance node.

#### Aria Operations for Logs Root Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks root account password expiration on every Aria Operations for Logs appliance node, via `chage -l root` run through vCenter guest operations:
  * **Pass:** Password expires after the configured warning period (or is set to never expire).
  * **Warn:** Password expires within that period (30 days by default).
  * **Fail:** Password is already expired.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Logs instance is known, or if guestOS checks aren't enabled for the target.
  * Every configured appliance node is checked; a node whose guestOS command fails is reported as an error.
  * Covers configured Aria Operations for Logs integrations and their configured appliance nodes. Enable GuestOS checks to read root password expiration.

#### Aria Operations for Networks Certificates

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Remediation:** Use the Results rows to identify the affected appliances. Renew or replace platform certificates that are expired or have fewer than 31 days left. If a certificate lacks required names or addresses, install a replacement with the required SANs on that appliance.
* **Purpose** Checks platform HTTPS certificate expiration and configured endpoint identities. For VCF 9.1 targets, also checks DNS and IP subject alternative names (SANs) on platforms and HTTPS-enabled collectors.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* The check fails if a platform certificate has expired or expires in less than 31 days. Otherwise, it warns if the certificate expires within the configured warning window (45 days by default). Platform identity validation uses the endpoint and the names configured under **FQDNs and IPs for Platform Appliances**.
* The appliance sets the validity dates for its default self-signed certificate. For a custom CA-signed certificate, the issuing certificate authority sets those dates. VCF Upgrade PreCheck applies its expiration thresholds to assess readiness. [Replace a default self-signed certificate (KB 324447)](https://knowledge.broadcom.com/external/article/324447) · [Renew a custom CA-signed platform certificate (KB 324471)](https://knowledge.broadcom.com/external/article/324471).
* GuestOS access uses the support account to read the installed nginx certificate on configured platform VMs. Otherwise, the check inspects the HTTPS certificates presented by API-discovered platform nodes. A collector whose HTTPS connection times out or is refused shows Not assessed for SANs. For other HTTPS errors, the check can read the installed certificate through configured GuestOS access.
* [Replace certificates missing Fleet registration SANs (KB 424807)](https://knowledge.broadcom.com/external/article/424807).

#### Aria Operations for Networks Node and Service Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the appliance inventory and service status. Reports each platform and collector, with any unhealthy services or missing health observations.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Remediation:** Review the flagged node and services under **Settings > Infrastructure and Support**. For a disconnected collector, see [Troubleshoot a disconnected Networks collector (KB 445123)](https://knowledge.broadcom.com/external/article/445123/aria-operations-for-networks-collector-d.html). For unhealthy time services, see [Restore Networks time synchronization (KB 340847)](https://knowledge.broadcom.com/external/article/340847).

#### Aria Operations for Networks Data Source Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports collection health and last activity for each enabled data source. Disabled sources are skipped. An incomplete API response reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Open **Settings > Accounts and Data Sources**. Verify credentials and connectivity for the affected source and collector, then confirm fresh collection. [Restore collector connectivity (KB 391732)](https://knowledge.broadcom.com/external/article/391732/vmware-aria-operations-for-networks-plat.html).

#### Aria Operations for Networks Licensing

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the current license (`GET /api/ni/settings/licensing/v2`) and reports its type (`VCF_ENABLED` or `EVALUATION`), expiration date, days remaining, and the expired and grace-period flags:
  * **Pass:** The license is not expired, not in its grace period, and its expiration date, if any, is more than the configurable warning threshold (default 90 days) away.
  * **Warn:** The license is expired, is in its grace period, or expires within the warning threshold.
  * **Fail:** The appliance returns no license information.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Networks instance is known.
  * A `VCF_ENABLED` license is entitled through the VCF subscription, so only its expired and grace-period flags are evaluated, not its expiration date.
  * The API does not return the license key, so none is shown.

#### Aria Operations for Networks Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks password expiration for the `root`, `support`, and `consoleuser` accounts on every Aria Operations for Networks appliance node, via `sudo chage -l <user>` run through vCenter guest operations as `support`:
  * **Pass:** Every account's password expires after the configured warning period (or is set to never expire).
  * **Warn:** An account's password expires within that period (30 days by default).
  * **Fail:** An account's password is already expired.
  * **Error:** The command failed or returned no `chage` output (for example, `support` cannot run `sudo`).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Networks instance is known, if guestOS checks aren't enabled for the target, or if no VM name is configured.
  * The appliance does not allow root logins; enter the `support` password on Run Scan. The details table has one row per node and account.

#### Aria Operations for Networks NTP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies NTP on every Aria Operations for Networks appliance node, via `ntpq -pn` and `systemctl is-active ntpsec ntp ntpd` run through vCenter guest operations as `support`:
  * **Pass:** NTP is active, a time server is selected, and all reported time servers are reachable.
  * **Warn:** A reported time server is unreachable.
  * **Fail:** NTP is inactive, no time server is selected, or the command or NTP output could not be verified.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Networks instance is known, if guestOS checks aren't enabled for the target, or if no VM name is configured.
  * Enter the `support` password on Run Scan. The results include the selected-peer offset for each node. See [KB 340847](https://knowledge.broadcom.com/external/article/340847) for synchronization guidance and [KB 427029](https://knowledge.broadcom.com/external/article/427029/ntp-leap-seconds-file-may-expires-on-the.html) for leap-second data issues.

#### Aria Operations for Networks Disk Space

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Runs `df -h` on every configured Aria Operations for Networks appliance VM through vCenter GuestOS operations as `support` and evaluates `/` and a separate `/boot` when present.
  * **Pass:** `/` has at least 12 GB available and is at or below 90% utilization.
  * **Warn:** A monitored mount is above 90% utilization or its utilization is unverified, or `/boot` has legacy capacity of 256 MiB or less.
  * **Fail:** `/` has less than 12 GB available or a monitored mount is full.
  * **Error:** The target connection or GuestOS preparation fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Requires GuestOS settings with vCenter and VM names on the Aria Operations for Networks endpoint. A node whose VMware Tools is not running is skipped. [Resolve low root space (KB 409323)](https://knowledge.broadcom.com/external/article/409323) · [Expand a legacy boot partition (KB 372215)](https://knowledge.broadcom.com/external/article/372215)

#### Aria Operations for Networks SSH Server Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Warns if an SSH service unit is active on any Networks appliance node, read-only through vCenter guest operations as `support`.
  * **Pass:** All checked SSH units are inactive on every node.
  * **Warn:** At least one SSH unit is active on a node.
  * **Error:** Collection failed or service states are missing, incomplete, transient, or unrecognized. All-unknown units do not prove SSH is inactive.
  * **Remediation:** On nodes with an active SSH service, log in as `consoleuser` and run `ssh-service disable`. If Networks health checks need SSH, see [KB 391210](https://knowledge.broadcom.com/external/article/391210).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Networks instance is known, if guestOS checks aren't enabled for the target, or if no VM name is configured.
  * The appliance does not allow root logins; enter the `support` password on Run Scan. Up to 20 VMs (10 nodes and 10 collectors) can be listed.

#### Aria Operations for Networks Recent Backup

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the last (or running) configuration backup job (`GET /api/ni/settings/backup/status` (falls back to `/api/ni/config/backup/status`)) and verifies it succeeded within the last 24 hours. The details also list the backup schedule, the file server type (LOCAL, SSH, FTP, or S3), and that type's settings (`GET /api/ni/config/backup`); passwords are never shown:
  * **Pass:** The last backup job succeeded no more than 24 hours ago.
  * **Warn:** A backup job is currently in progress, so the last completed backup cannot be confirmed.
  * **Fail:** No backup has ever run, the last job failed, or the last successful backup is older than 24 hours.
  * **Error:** The successful job has an invalid or future timestamp.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Operations for Networks instance is known.
  * The appliance reports only the most recent job, so a successful backup followed by a failed one is reported as a failure.
  * Age limits use the full timestamp; displayed ages are rounded.

#### Aria Operations for Networks Version

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Requires one installed product release across all platforms and collectors and an explicit supported path to the resolved VCF 9.1 target. A direct path marked Incompatible or Not Supported fails. An unverified direct path warns. The check shows a verified intermediate path when available. Use Fleet Lifecycle in VCF Operations for the upgrade.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations for Networks isn't deployed in the environment.

#### VMware Identity Manager (vIDM) Account Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the password state of the configured account through the vIDM SCIM API on the FQDN (port 443).
  * **Pass:** The account is active and unlocked, and its password has no expiry or expires after the warning period.
  * **Warn:** The password expires within the warning period (30 days by default).
  * **Fail:** The account is locked, inactive, or its password has expired.
  * **Error:** Sign-in or the SCIM lookup fails.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Compare expiry with the migration and rollback dates. Rotate the password if it expires during that window, then update and verify stored access. For a locked or inactive account, restore access in the vIDM console and retest.
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured. An account with no password expiry passes.

#### VMware Identity Manager (vIDM) Root Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the `root` and `sshuser` password expiration dates from the appliance diagnostics service (port 8443).
  * **Pass:** Each password expires after the warning period or never expires.
  * **Warn:** A password expires within the warning period (30 days by default).
  * **Fail:** A password has expired, or the appliance reports no readable date.
  * **Error:** The diagnostics request fails.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Verify expiry for the reported account on the affected appliance when the diagnostics cannot read it. Rotate a confirmed expired or soon-to-expire password, then verify access and rerun the check.
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured. The check applies its own thresholds and ignores the appliance severity.

#### VMware Identity Manager (vIDM) DNS

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies forward and reverse DNS entries for each vIDM node, using the appliance port connectivity diagnostic (port 8443).
  * **Pass:** Every forward and reverse entry is found.
  * **Fail:** An entry is missing, or the diagnostic returns no DNS data.
  * **Error:** The diagnostics request fails.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured.

#### VMware Identity Manager (vIDM) HTTPS Certificate Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reads the HTTPS certificate expiration date from the appliance diagnostics service (port 8443).
  * **Pass:** The certificate expires after the warning period (45 days by default).
  * **Warn:** The certificate expires within the warning period.
  * **Fail:** The certificate expires in 30 whole days or fewer, or has expired.
  * **Error:** The diagnostics request fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured.

#### VMware Identity Manager (vIDM) NTP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies NTP on every vIDM appliance node through vCenter guest operations as `root`.
  * **Pass:** The NTP service is active, a time server is selected, and the offset is under 100 ms.
  * **Warn:** The offset is 100 ms or more, or a configured time server is unreachable.
  * **Fail:** The NTP service is not active, no time server is selected, or the offset is 1000 ms or more.
  * **Error:** The command failed or returned no parseable NTP data.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured or GuestOS checks are off. Enter the `root` password on Run Scan.

#### VMware Identity Manager (vIDM) Disk Space

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Runs `df -h` on every vIDM appliance node through vCenter guest operations as `root` and evaluates every mount.
  * **Pass:** Every mount is at or below 90% utilization.
  * **Warn:** A mount is above 90% utilization.
  * **Fail:** A mount is at 100% utilization.
  * **Error:** The target connection or GuestOS preparation fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured or GuestOS checks are off.

#### VMware Identity Manager (vIDM) Version

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports the installed vIDM version and the release-aligned VCF Identity Broker (VIDB) version for identity transition planning.
  * **Pass:** The installed vIDM version was read and the migration target was resolved.
  * **Warn:** The installed version or migration target could not be verified.
* **Blocks upgrade?** No.
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured. An upgraded Aria Automation VM Apps organization can keep using vIDM in VCF 9.1. Keep vIDM and Aria Suite Lifecycle in service while that dependency remains. See [Migrating VMware Identity Manager to Identity Broker](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/fleet-management/managing-identity-and-access-using-vcf-single-sign-on/migrating-vmware-identity-manager-to-vcf-identity-broker.html) for supported transition scenarios.

#### VMware Identity Manager (vIDM) SSH Server Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Warns if an SSH service unit is active on any vIDM appliance node, read-only through vCenter guest operations as `root`.
  * **Pass:** All checked SSH units are inactive on every node.
  * **Warn:** At least one SSH unit is active on a node.
  * **Error:** Collection failed or service states are missing, incomplete, or unrecognized.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Skipped if no VMware Identity Manager (vIDM) is configured or GuestOS checks are off.

#### Aria Operations Version

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks the exact installed and target releases. An unsupported package can start installing and then fail.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** For Aria Operations 8.18.7, select VCF Operations 9.1.1.0 or a later supported release. See the [8.18.7 upgrade path](https://knowledge.broadcom.com/external/article/455088).

#### Aria Operations Legacy Remote Collectors

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Finds legacy Remote Collectors that prevent installation of a VCF Operations 9.0 package.
* **Blocks upgrade?** Yes
* **Notes:** Verify unreported collector roles in the source Operations inventory. For a confirmed legacy Remote Collector, move adapter collection to supported Cloud Proxies and verify that collection resumes. [Replace Remote Collectors and redeploy Cloud Proxies](https://knowledge.broadcom.com/external/article/368898)

#### Aria Operations Cluster Upgrade Readiness

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks package installation readiness, peer reachability, node time, and high availability. Reports analytics startup, services, active alerts, cluster activity, and Cloud Proxy upgrade activity.
* **Blocks upgrade?** Yes
* **Notes:** A confirmed package rejection can stop the upgrade. Investigate persistent startup symptoms using [Aria 8.x analytics troubleshooting](https://knowledge.broadcom.com/external/article/407781). Use [cluster NTP configuration](https://knowledge.broadcom.com/external/article/451157) for clock and NTP issues.

#### Aria Operations Appliance Upgrade Readiness

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks package capacity, temporary entries, recovery state, HTTPD, and PostgreSQL on configured guests. For configured Cloud Proxy guests, checks HAProxy and both HTTPD services.
* **Blocks upgrade?** Yes
* **Notes:** Requires GuestOS access through vCenter. Pass the parsed installer manifest with `-PackageManifest` to check exact capacity. Use [storage troubleshooting](https://knowledge.broadcom.com/external/article/318408) or the [replication bootstrap procedure](https://knowledge.broadcom.com/external/article/385736) when the symptoms match.

#### Aria Operations Open Alerts

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Queries Aria Operations for any open alert at `CRITICAL` or `IMMEDIATE` criticality using the active-only alert filter, which excludes suspended and canceled alerts, surfacing unresolved issues on monitored resources so they can be triaged before proceeding with the upgrade rather than being discovered afterward.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * Reports each matching alert's definition name, resource name (resolved from the resource ID, falling back to the raw ID if lookup fails), criticality, and start time.
  * If the start time is unavailable or invalid, expand the alert definition and open **Alerts to verify**. Find the alert by ID or by its definition and resource.

#### Aria Operations Sizing Overview

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports Aria Operations' own self-monitored CPU, memory, disk, network, and object-count metrics for reviewer visibility, and warns if any self-monitoring resource reports no sizing-related metrics.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Operations isn't deployed in the environment.
  * No exact `StatKey` names are hardcoded. Metrics are pulled from Aria Operations' self-monitoring adapter with no `-StatKey` filter, then filtered by name pattern (CPU/memory/disk/network/storage/object/latency/capacity) since no live instance was available to confirm the exact key set.
  * Lists each self-monitoring resource with a Pass/Warning status. `Warning` (and an overall `Warning` result) if any resource reports zero sizing-related metrics; `Pass` otherwise.

#### Aria Suite Lifecycle Root Password Expiration

* **Source environments:** VCF 5.2 with Aria
* **Purpose:** Checks root password expiration on Aria Suite Lifecycle appliance nodes through vCenter guest operations.
  * **Pass:** Passwords never expire or remain valid for at least the configured warning period (30 days by default).
  * **Warning:** A password expires before that period ends, or its expiration cannot be fully interpreted.
  * **Fail:** A password has expired, expiration data cannot be retrieved, or no Lifecycle root SSH credentials are found.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped when Aria Suite Lifecycle is not deployed.
  * Uses only Lifecycle root SSH credentials registered in SDDC Manager.
  * Configure the individual Aria product integrations and their required credentials and appliance nodes to check those products' passwords.

#### Aria Automation Version

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks whether the Broadcom Product Interoperability Matrix supports a direct upgrade from the version reported by Aria Automation to the selected VCF destination release. If the matrix has no verdict for the release pair, the check compares the installed release with the minimum supported version.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Skipped if Aria Automation isn't deployed in the environment.
  * The installed version is read from the embedded vRealize Orchestrator's `GET /vco/api/about`, which Aria Automation ships 1:1 with the product release, with the trailing vRO build number stripped (e.g. `8.18.0.24015865` reports as `8.18.0`).

  * Upgrading to VCF Automation 9.1 requires Aria Automation 8.18.1 or a later 8.x release. Unsupported source versions and missing compatibility evidence fail.

#### Aria Automation Import Sizing

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Scope:** Reads the Kubernetes cluster node count and guest memory through one configured node only. Memory on other appliances is not assessed.

* **Purpose:** Detects the single-node XL source profile that prevents import into VCF Automation 9.1, as described in [KB 458362](https://knowledge.broadcom.com/external/article/458362/the-aria-automation-single-node-fails-to.html).
* **Blocks upgrade?** Yes, for a Fail result.
* **Validation:** Reads the Kubernetes node inventory and `/proc/meminfo` from a Aria Automation 8.x source. The importer supports one or three nodes and classifies guest `MemTotal` above 94 GiB as XL. A single-node XL source fails. Exactly 94 GiB does not trigger this issue. Three-node XL sources pass this predicate. Missing, incomplete, or invalid evidence fails verification.
* **Remediation:** If node count or memory is unverified, check the Kubernetes node inventory and guest memory on the reported appliance. If a confirmed topology has other than one or three nodes, contact Broadcom Support for a supported migration path. For a confirmed single-node XL source, follow [the resize procedure (KB 458362)](https://knowledge.broadcom.com/external/article/458362/the-aria-automation-single-node-fails-to.html) during a maintenance window. Stop services, power off the VM, set 12 CPUs and 92 GB of memory, power on, and restart services. Verify pod and service health, then rerun the check.
* **Limits:** The check is read-only. It uses actual Kubernetes node count and guest memory, not configured VM-name count or allocated RAM. It does not validate every CPU/memory sizing requirement or resize the source. Other upgrade targets and VCF 9.0 sources are outside its scope.

#### Aria Automation Database Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Scope:** Queries PostgreSQL roles and the shared EBS audit log once through one configured node. The result names the collection node; other nodes are not queried separately.

* **Purpose:** Checks that PostgreSQL has one primary and counts EBS audit-log rows before migrating Aria Automation 8.x to VCF Automation 9.1. Zero or multiple primaries fail. At least 2,000,000 audit rows warn. Unavailable evidence fails verification and retains any verified primary count.
* **Blocks upgrade?** Yes, for a Fail result.
* **Validation:** Select a 9.1 target, enable guest OS checks, and configure the source VM names and hosting vCenter. The probe confirms Aria Automation 8.18.1 or later in the 8.x family, then reads database evidence once per source endpoint.
* **Remediation:** If the audit-log count is unavailable, verify database access and the count on the source appliance. For a count at or above the warning threshold, [clean up the audit log (KB 450004)](https://knowledge.broadcom.com/external/article/450004/audit-log-retention-and-cleanup-procedur.html). For multiple primaries, review node connectivity and [the PostgreSQL recovery procedure (KB 317721)](https://knowledge.broadcom.com/external/article/317721/network-isolation-causes-splitbrain-scen.html) with Broadcom Support. Take the backups required by those procedures before changing database state. Rerun the check afterward.
* **Limits:** This read-only check does not assess replication lag, WAL consistency, or disk latency. It does not change database roles or delete audit records.

#### Aria Automation Database Export Capacity

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Measures database-export space on each configured Aria Automation source node for a 9.1 upgrade.
* **Blocks upgrade?** Yes, for a Fail result. Mixed node results warn; select an export node with a verified Pass before proceeding.
* **Validation:** Uses the native integer calculation in MiB: `available = free /data + size of /data/db/backup`; `required = 2 × size of /data/db/live + floor(live size / 5)`. Available space must be **greater than** required space; equality fails. A missing backup directory contributes zero. Permission errors and failed measurements remain unverified.
* **Remediation:** If measurements are unavailable, resolve the row detail and rerun before changing storage. For a measured shortage, expand the source data disk through the supported procedure in [KB 392881](https://knowledge.broadcom.com/external/article/392881) and [appliance expansion guidance](https://techdocs.broadcom.com/us/en/vmware-cis/aria/aria-automation/8-18/vmware-aria-automation-on-prem-administering-8-18/maintaining-your-appliance/increase-appliance-disk.html). Leave live database files intact. Rerun this check and confirm that the node selected for export passes.
* **Limits:** The tool does not select the migration export node or reclaim backup space. A Pass covers the configured nodes, not unconfigured appliances. Target datastore capacity requires separate assessment. Directory measurements run sequentially on each node; no cross-node concurrency is added. Live response sizes, memory use, latency, and timeout behavior have not been measured on an appliance.

#### Aria Automation Stored vIDM Connectivity

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Scope:** Tests connectivity from one configured node only. The result names that node; it does not verify network access from every appliance.

* **Purpose:** Checks source-to-vIDM connectivity before migrating Aria Automation 8.x to VCF Automation 9.1. Reads the URL and certificate from the source appliance's stored configuration.
* **Blocks upgrade?** Yes, for a Fail result.
* **Validation:** A stored CA requires a valid certificate chain and hostname. A stored leaf certificate requires an exact SHA-256 fingerprint match before the HTTP request. The health endpoint must return HTTP 2xx. Redirects, missing settings, trust failures, and unavailable evidence fail verification.
* **Remediation:** Check DNS and network access from the source appliance to its stored vIDM endpoint. If the certificate changed, restore trust through Aria Suite Lifecycle using [KB 325818](https://knowledge.broadcom.com/external/article/325818/redirection-to-the-vmware-identity-manag.html). For retrust error LCMVRAVACONFIG590062, follow [KB 388670](https://knowledge.broadcom.com/external/article/388670). Rerun this check after the repair.
* **Limits:** No vIDM credentials are sent. Stored settings, certificates, and response bodies are withheld from reports. The probe verifies connectivity using stored trust; it does not validate user login or tenant health. Leaf fingerprint matching follows the source migration script and does not establish certificate lifetime or a trusted CA chain. The scan's insecure-TLS setting does not override stored vIDM trust.

#### Aria Automation Appliance Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every `vracli health check` self-check on every Aria Automation appliance node reports a status of `passed`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known.
  * VCF 5/vSphere only. For a 9.1 target, explicit failed diagnostics retain Fail severity. Empty or malformed evidence reports Error; valid neighboring rows remain visible. Unrecognized status strings warn and retain the observed value.

#### Aria Automation Certificates

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks the certificate presented at the configured Aria Automation VIP on port 443. A certificate with 30 whole days or fewer remaining fails; one above 30 whole days through the configured certificate warning period (45 days by default) warns.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Requires GuestOS checks, a configured appliance VM name, and a vCenter root credential. Reads from one appliance VM through VMware Tools, so the Automation API need not be healthy.
  * The VIP probe shows the certificate clients receive. The check reads it through one configured appliance VM.
  * The certificate warning setting in Advanced Settings accepts 1–365 days. An unreadable certificate reports Error.
  * Fails when the certificate's Common Name or Subject Alternative Names omit a name you entered under **FQDNs for Load Balancer and Application Nodes**. Leave the field empty to skip this check.

#### Aria Automation Licensing

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that Aria Automation reports an active, valid license via `vracli license current`, flagging a missing or invalid license.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * License state is a cluster-wide setting in Aria Automation, so this queries a single appliance node rather than every node.
  * The active license key is never shown in full. Only its last 4 characters are reported.

  * VCF 5/vSphere only. VCF 9 licensing evidence is collected through Operations; this legacy product collector is excluded.

#### Aria Automation Cloud Account Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every Aria Automation cloud account reports a healthy connection to its underlying cloud provider, flagging any cloud account whose connectivity has failed or whose stored credentials are invalid.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Optional diagnostic for current account health. Native migration separately checks for unsupported account types.
  * Skipped if no Aria Automation instance is known.
  * A cloud account in maintenance mode is noted but does not on its own fail the check.
  * Uses the reported Boolean health flag, not a new provider connection test. False fails; missing or malformed health reports Error. Maintenance mode is displayed independently as Boolean or Unknown.
* Shares a bounded paged reader with project-zone configuration. Requests up to 100 records per page and 100 pages; declared totals and resource IDs must agree. Without a total, an empty final page is required.

    These are client budgets, not product limits. Previously collected failures remain visible if a later page fails; incomplete coverage cannot pass or appear as an empty configuration.
  * Reports each cloud account's Name, CloudAccountType, Healthy, InMaintenanceMode, and Status. Coverage is limited to the authenticated API scope, not all tenants. This legacy check is excluded from VCF 9.0 pending a verified organization-aware connector.

#### Aria Automation vRO Integration Health

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every vRO Orchestrator integration (embedded or externally registered) known to Aria Automation last reported a successful enumeration.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known.
  * Only the `vro` integration type carries a health-style field in the API; other integration types (embedded ABX, Ansible, GitHub, AD, etc.) are reported as non-failing, out-of-scope rows.
  * Reports each integration's Name, IntegrationType, EnumerationTaskState, and Status.

  * Reads bounded pages for the authenticated API scope using the required legacy API date. A verified empty inventory skips; incomplete inventory reports Error and retains earlier observations.
  * A stored `FINISHED` enumeration warns because its age and current reachability are unknown. `FAILED` fails; missing or unrecognized states report Error. A state such as `RUNNING` alone does not prove a stalled task. Known failures remain visible beside unknown states or later page errors.
  * VCF 5/vSphere only; no workflow execution, re-enumeration or VCF 9 tenant coverage is implied.

#### Aria Automation Project Zone Configuration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every project configured in Aria Automation has at least one Cloud Zone assigned, since a project with no Cloud Zone cannot place any workload.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Optional diagnostic for project assignments. Native migration separately checks for unsupported VPC zones.
  * Skipped if no Aria Automation instance is known.
  * Skips if no projects are configured at all.
  * Reads all bounded pages through the shared cloud-account/project collector. Explicit empty zone arrays fail; missing, null, scalar or malformed assignments report Error. Known failures retain precedence beside incomplete evidence. Administrator counts are descriptive and may be Unknown.
  * Reports each project's Name, ZoneCount, AdministratorCount, and Status for the authenticated scope. Assignment alone does not establish placement capacity or resource availability. This legacy check is excluded from VCF 9.0 pending verified tenant and organization coverage.

#### Aria Automation NTP Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every Aria Automation appliance node reports its system clock as synchronized and its NTP service as active, via `vracli ntp status --local`.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * There is no JSON output mode for this vracli subcommand; the plain-text "System clock synchronized"/"NTP service" lines are parsed directly.

  * VCF 5/vSphere only. Missing, duplicate or unrecognized local status lines remain Unknown/Error; an explicit unsynchronized clock or inactive service retains Fail.

#### Aria Automation DNS Configuration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports the DNS servers configured on every Aria Automation appliance node, via `vracli network dns status --local`.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * Primarily informational. Warns only if a node reports zero configured DNS servers, otherwise reports the configured server list without judging which servers are configured.

  * VCF 5/vSphere only. Requires one complete local record and valid IP address entries; malformed evidence reports Error with valid neighbors retained. Configuration does not prove server reachability or target runtime DNS readiness.

#### Aria Automation Orchestrator Extensions

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports every Aria Orchestrator extension and its active/inactive state via `vracli vro extensions`.
* **Scope:** VCF 5.2 and vSphere environments with an Aria Automation integration. Excluded from VCF 9.0 readiness; successful inventory collection does not validate target-version compatibility.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * The extension registry is a cluster-wide setting, so this queries a single appliance node rather than every node.
  * Reports each extension's Extension and Status.

#### Aria Automation Orchestrator Properties

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Reports every Aria Orchestrator advanced property, its default value, and its current value via `vracli vro properties advanced`.
* **Scope:** VCF 5.2 and vSphere environments with an Aria Automation integration. Excluded from VCF 9.0 readiness; this inventory has no upgrade-specific configuration baseline.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * The advanced property store is a cluster-wide setting, so this queries a single appliance node rather than every node.
  * Reports each property's Id, Name, DefaultValue, and CurrentValue. The Description field is omitted to save screen space.

#### Aria Automation SSH Server Status

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks that SSH runs on each configured Aria Automation source node. The upgrade to VCF Automation connects over SSH to run migration checks and collect source data.
* **Blocks upgrade?** Yes, if the check confirms that SSH is inactive or has failed. An unknown or transitional state reports **Warning**. A failed GuestOS read reports **Error**.
* **Informational only check?** No
* **Notes:** This check uses GuestOS access to read the SSH service state. After importing Aria Automation into VCF Operations, go to **Build > Lifecycle > VCF Management**. Run the precheck for the Automation update to verify SSH connectivity and authentication.

#### Aria Automation SSH Hardening

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Optional diagnostic for SSH service state outside the VCF 9.1 migration path. Inactive SSH passes and active SSH warns.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Uses GuestOS access. Disable SSH after authorized maintenance.

#### Aria Automation Root Password Expiration

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Checks root account password expiration on every Aria Automation appliance node, via `chage -l root` run through vCenter guest operations:
  * **Pass:** Password expires after the configured warning period (or is set to never expire).
  * **Warn:** Password expires within that period (30 days by default).
  * **Fail:** Password is already expired.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * Every configured appliance node is checked; a node whose guestOS command fails is reported as an error.
  * Covers configured Aria Automation integrations and their configured appliance nodes. Enable GuestOS checks to read root password expiration.

  * VCF 5/vSphere only. VCF 9 runtime account scope and component credentials require separate verification.

#### Aria Automation Appliance Disk Space

* **Source environments:** vSphere 8.x with Aria, VCF 5.2 with Aria
* **Purpose:** Verifies that every mount reported by `vracli disk-mgr` on every Aria Automation appliance node is within its usage Warn/Fail threshold.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Skipped if no Aria Automation instance is known, or if guestOS checks aren't enabled for the target.
  * Thresholds mirror the tiers of the earlier Aria appliance disk space check by best-fit mount name: `/` and `/home` at Warn 90%/Fail 100%, `/data` at Warn 80%/Fail 100%, `/var/log` at Warn 90%/Fail 100%; any other mount defaults to the `/` tier.

### ESX

Host-level checks that support `-MaxConcurrentHosts` honor **Host scan parallelism** (default 10, range 1–50). A value of 1 runs host reads sequentially. Independent image-profile, lockdown exception-user, hardware, and evacuation reads use the shared worker and progress reporting.

Cluster-wide metadata remains batched, and image inventory keeps its representative-host optimization. Worker accounting preserves input order and makes missing or duplicate evidence visible; each check retains its existing severity and best-effort inventory policy.

  * VCF 5/vSphere only. Malformed or duplicate mount blocks remain Error rows; valid full volumes stay visible. Free percentages must be between 0 and 100.

#### ESX CPU Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks each host's CPU against bundled compatibility and lifecycle data for the target ESX release. Reports CPU series, core count, and support status by host and cluster.
* **Blocks upgrade?** Yes, when a host's CPU is unlisted for the target release or discontinued. Deprecated and unverified CPUs report a non-blocking warning.
* **Informational only check?** No
* **Remediation:** Verify flagged CPUs against the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/) and review support dates in [KB 318697](https://knowledge.broadcom.com/external/article/318697). Resolve Unknown CPU findings before relying on the result.
* **Scope:** Uses bundled data and host CPU inventory. The check reports CPU compatibility as unverified when the local data lacks coverage for the target release. Separate checks cover NICs, HBAs, drives, and boot devices.

#### ESX Physical Uplink Redundancy

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks every pNIC assigned to a host vDS, including switches carrying VMkernel networks. Warns for disconnected links and fewer than two connected uplinks per host/vDS; excludes unassigned NICs and standard switches.
* **Blocks upgrade?** No. Missing or ambiguous inventory reports Error rather than claiming a disconnected link.
* **Informational only check?** No
* **Notes:** Supports VCF 5.2, VCF 9.0, and vSphere. Uses the shared host concurrency setting and one bulk vDS assignment read per vCenter. Physical link presence does not prove end-to-end failover, teaming policy, or physical path diversity.

#### ESX Server Make, Model and BIOS Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Compares each host's vendor, model, and BIOS version with bundled Broadcom Compatibility Guide data for the target ESX release.
* **Blocks upgrade?** Yes, when a recognized server model is absent from the target release's list and the bundled data is current. An unrecognized model or a BIOS below or between certified versions reports a warning.
* **Informational only check?** No
* **Results:** If the compatibility data is more than 14 days old or undated, a missing model entry for the target release warns. Dell BIOS versions above the highest certified version pass, matching vCenter. For HPE, a ROM version below the lowest certified version for its family warns. Missing installed BIOS data warns. The check also warns when it cannot verify a Dell or HPE BIOS version. BIOS ordering is outside scope for other vendors. The check reports compatibility as unverified when the local data lacks coverage for the target release.
* **Scope:** Reads host inventory and runs offline. The model must match exactly. GPUs and DIMMs are outside this check. NICs and HBAs are covered by **ESX NIC, HBA, and NVMe Device Compatibility**.
* **Remediation:** Verify the reported model and BIOS against the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/). Search the engine log for `ESX server data gap:` to investigate models and BIOS findings the bundled data could not resolve.

#### ESX NIC, HBA, and NVMe Device Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks NICs, HBAs, and NVMe devices used for memory tiering against bundled compatibility data for the target ESX release. It verifies target driver availability and whether the installed NIC firmware works with a certified driver.
* **Blocks upgrade?** No. Missing target support, incompatible NIC firmware, unmatched or unverified devices, and restricted Guide entries report warnings. An installed driver difference is informational when a certified target driver is available.
* **Informational only check?** No
* **Scope:** Includes vSAN hosts and skips hosts whose server model lacks target certification. HBA firmware is outside this check. This check covers NVMe only when the drive is used for memory tiering. Use the separate vSAN HCL check to assess vSAN compatibility.
* **Unreachable hosts:** The check warns when vCenter cannot reach a host and assesses the other hosts in the domain. See **ESX Host Connectivity** for the affected host’s connection state.
* **Known firmware issue:** The check warns when an ESX 8.0.3 or 9.1 host reports affected bnxtnet firmware on a Broadcom BCM57-series NIC. Confirm the fixed driver and firmware pair with the hardware vendor. [Resolve bnxtnet packet loss (KB 460367)](https://knowledge.broadcom.com/external/article/460367)
* **Certification evidence:** Expand a device's result to review its installed versions, certified driver and firmware pairs, and Guide entry. Recommendations use pairs from the same Guide entry and prefer firmware supported on both the installed and target releases. The driver can differ between releases. The primary I/O data covers ESX 9.0 and later. Bundled vSAN NIC data can establish support for a matching NIC on the exact ESX 8 update when that release is present. This fallback applies only to NICs.
* **Memory tiering:** A drive needs an unambiguous compatibility match and firmware that matches a certified target driver and firmware pair. Ambiguous matches, unresolved minimum-only firmware evidence, and qualification notes report warnings. Review the Guide entry and notes under **Certification evidence**.
* **Unverified compatibility:** VCF Upgrade PreCheck couldn’t verify the device against its local copy of the Broadcom Compatibility Guide.
  1. Open **Data updates** and check for newer compatibility data. If an update is available, apply it and rerun the check.
  2. If the warning remains, look up the exact device and target ESX release. Verify the listed driver and any firmware requirements. [I/O Devices Guide](https://compatibilityguide.broadcom.com/search?program=io&persona=live) · [Memory Tiering Guide](https://compatibilityguide.broadcom.com/search?program=memorytier&persona=live)
  3. If the live guide still doesn’t confirm compatibility, contact Broadcom Support. Include the device model, PCI IDs, target ESX release, and reported driver and firmware versions.
* **Remediation:** Confirm the update sequence with the hardware vendor if the report lacks source-release evidence or a firmware version certified on both releases. Search the engine log for `ESX IO data gap:` for unmatched or unverified devices, `ESX IO identity:` for PCI IDs, and `ESX memory tiering data gap:` for unmatched or unverified memory-tiering drives.

#### ESX Boot Device and Bootbank Capacity

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks boot-device size and partition 5 capacity for ESX 7/8 hosts upgrading to ESX 9.x, independently of hardware inventory and CPU compatibility.
* **Blocks upgrade?** Yes, if an eligible boot device is below the minimum. A small bootbank warns.
* **Boot-storage readiness:** For ESX 7/8 sources targeting ESX 9.x, the minimum boot-device sizes are **7,629 MiB** for non-USB and **3,814 MiB** for USB. Both use a **1 MiB** rounding allowance. This device-size rule applies to image-managed clusters or baseline-managed clusters with vCenter 8. Partition **5** at **524,288,000 bytes (500 MiB) or less** warns; larger partitions pass independently of lifecycle mode.
* **Applicability and evidence:** Hosts already on ESX 9 and targets below 9 skip storage readiness. Unsupported or unresolved targets, missing/ambiguous boot devices or partition 5, malformed sizes, unavailable lifecycle scope and API failures report Error. Verified failures retain precedence over other errors or warnings. These are standalone diagnostics; the scan does not infer the product's feature-flag activation or validate full installer sizing, alternate bootbanks, bootbank symlinks or bootability.
* **Target and access:** Uses the selected VCF destination's ESX release, or the direct ESX target (default 9.1). Reads device and partition metadata through ESXCLI over a vCenter session, without SSH, appliance root credentials or storage changes. Supervised Automatic scans collect applicable boot evidence in a dedicated process before host assessment.
* **Remediation:** Review boot media against [KB 313156](https://knowledge.broadcom.com/external/article/313156/guidance-on-minimum-boot-device-size-req.html) and identify the boot disk/partition using [KB 305267](https://knowledge.broadcom.com/external/article/305267/determine-the-boot-drive-for-the-esxi-ho.html). Follow supported installation or migration guidance for the intended release; this minimum predicate does not replace full hardware requirements.

#### ESX Stored Root Credential Validity

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Validates the stored root credential for each selected managed host with a verified credential match by attempting one direct API login. Separate from password complexity, expiry, service-account metadata, and a successful vCenter connection.
* **Blocks upgrade?** Yes, for explicit `InvalidLogin` rejection.
* **Informational only check?** No
* **Evidence:** Verifies `HostAgent` service identity before sending credentials, uses a private cookie session, and verifies logout. An explicit `InvalidLogin` marks the credential as rejected. A rejection can reflect a locked or expired account, an access policy, or a wrong password. Missing or ambiguous evidence leaves credential validity unverified. The check makes one login attempt and closes its own session.
* **Scope:** VCF 5.2 and VCF 9.0. Credentials come from the owning manager's explicit SDK connection. The check verifies that each host name identifies a unique host across the selected vCenter inventories. It leaves credential validity unverified when names are ambiguous or the selected inventory is incomplete.

  Uses shared host parallelism, default 10 and range 1–50. Does not validate arbitrary service accounts or SSH login; native SSH password validation has a different transport contract.
* **Remediation:** Verify the reported host root credential, account lock and expiry, host access policy, API reachability, and TLS trust. Repair stored credentials through the supported credential-management workflow, then rerun.


#### ESX and Witness vDS Requirements

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks that ESX VMkernel interfaces selected for management, vMotion, vSAN or vSAN witness traffic use a vSphere Distributed Switch. Dedicated vMotion stacks are included. This assesses the VCF 9 upgrade networking prerequisite on VCF 5.2/vSphere and the configured policy on VCF 9; it does not change the existing VDS version check or hardware compatibility findings.
* **Blocks upgrade?** Yes. VCF 9 readiness fails when an assigned vDS uplink has no physical link. Other scan modes show the link finding as informational. Verified VSS backing fails and links the affected interface to [KB 430625](https://knowledge.broadcom.com/external/article/430625/upgrading-to-vcf-90-requires-distributed.html).

  A disconnected or NotResponding host is Skipped because it was not assessed and points to ESX Host Connectivity. Missing, conflicting, opaque or unresolvable backing reports Fail.
* **Coverage:** Scans every managed ESX host in the selected domains. Optional traffic types that are explicitly unconfigured are Skipped; management interface identity is required. Unused standard switches and unrelated VMkernel services do not cause failure. Each row reports the host, traffic type, interface, switch type, switch and port group.
* **Physical uplinks:** Checks physical NICs assigned to distributed and standard switches. Standard-switch assignments fail regardless of link state. An assigned vDS uplink with no physical link fails in VCF 9 and shows as informational in other modes. Logs identify each host/vDS with only one physically connected NIC and no physical uplink redundancy. Unassigned NICs are outside this assessment.

  Missing or duplicate assigned devices, unavailable link properties, and incomplete vDS inventory report Fail while retaining known evidence. Findings identify the host, pNIC, switch name, and uplink port-group key. Uplink remediation directs users to the physical link and vDS assignment; KB 430625 provides guidance for standard-switch assignments.
* **Reading results:** “Requires changes” identifies confirmed configuration issues; “Could not verify” identifies incomplete evidence. Both retain Fail as their stored blocking status. Explicitly unconfigured optional traffic shows “Not applicable”; skipped host assessments remain unverified. Affected interfaces appear first, with passing interfaces in a separate disclosure. Shared vDS names appear once where backing is verified, and filter controls name the hidden items and offer **Show all**.
* **Witness appliances:** Uses configured vSAN witness-host references and exact host/VM BIOS UUIDs to identify appliance VMs. Their outer virtual network adapters are checked in the hosting vCenter; nested switching inside an identified witness appliance is outside these VM-adapter findings. Physical or otherwise unmatched managed witness hosts retain the host VMkernel assessment.

  Missing or ambiguous optional witness discovery warns rather than pretending coverage is complete. The vSAN witness traffic requirement is an explicit extension of this project's requested scope; the KB identifies management, vMotion and vSAN traffic.
* **Parallelism:** Shares **Host scan parallelism**, default 10 and range 1–50. `-MaxConcurrentHosts 1` runs sequentially. Switch/port-group inventory is read once per owning vCenter group, and witness VM identity inventory is cached within the check. No network settings, adapters or switches are changed.

#### ESX Maintenance Mode Evacuation Readiness

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Simulates evacuation of each clustered ESX host through its owning vCenter's REST/JSON API. Each request evaluates one host against current compute capacity, reservations, vMotion compatibility, and affinity constraints. Requests run concurrently using the shared host worker pool.
* **Blocks upgrade?** Yes, for reported evacuation faults, stopped vpxa/ntpd services, a disabled or invalid password-aging policy for VCF 9 host upgrades through VCF Operations, invalid VCF 9.0 host inventory names, or a verified NSX-managed host requiring reboot.
* **Informational only check?** No
If vSphere HA reports insufficient failover capacity, add capacity or reduce active workloads while preserving the HA policy. Review the affected host and cluster, then rerun the simulation. [Restore HA failover capacity (KB 439134)](https://knowledge.broadcom.com/external/article/439134/vcf-cluster-upgrade-precheck-fails-at-es.html)

* **Notes:**
  * Pass requires an explicit evacuation recommendation for the selected host. The check preserves confirmed faults when a host assessment reports a collection error. A collection error without a confirmed blocker reports Error. A disconnected or NotResponding host is skipped and points to ESX Host Connectivity. Hosts already in maintenance mode and recommendation warnings report Warning.
* Reads fresh `HostSystem.Config.Service` and `Config.Option` evidence for each host through its owning vCenter in the same parallel worker. The `vpxa` management agent must have a Boolean running flag: true passes and false fails. Missing, duplicate, malformed, disconnected, or unreadable evidence reports Error.

    This service finding remains independent when evacuation cannot be simulated, including hosts already in maintenance mode. It does not start or restart services. The result reflects vCenter's observation of host service state; it is not an independent direct-host process probe.
* Shares one owned host view read across `vpxa`, `ntpd`, and `Security.PasswordMaxDays`. A stopped `ntpd` service fails the native NTP-service prerequisite independently of clock synchronization. For intentional PTP, verify the exact upgrade requirements before changing time protocols.

  The password-aging prerequisite applies to VCF 9 environments. A positive, finite whole-number password maximum age passes. The check fails for `99999` (no expiration) and for zero, negative, missing, duplicate, or malformed settings. The value `99999` can cause password validation to fail during ESX host upgrades in VCF Operations. Set a finite maximum age in the host’s **Advanced System Settings**. The KB uses `9999` days as an example. [Troubleshoot host upgrade password validation (KB 454682)](https://knowledge.broadcom.com/external/article/454682)

    This is configured password aging policy, **not** the root account’s expiration date or days remaining. Review supported host policy and credential-management requirements; do not rotate credentials solely to change this policy finding. No extra root credential, SSH, service restart, or policy change is performed.
* VCF 9.0 also checks the owning vCenter's host inventory name against the native FQDN syntax prerequisite. Invalid names fail; unavailable owned evidence reports Error. Labels must contain 1–63 ASCII letters, digits or hyphens, without leading or trailing hyphens; the final label must contain 2–63 letters. IP literals, single labels and trailing dots fail this prerequisite.

    Verify the registered name and supported host naming procedure before upgrading. This checks syntax only; resolution through SDDC Manager, address ownership and connectivity remain unverified. Older environment modes retain their existing behavior.
* Reads EAM agencies and agent runtime through `POST /eam/sdk` once per owning vCenter. Ignores agencies whose goal state is `uninstalled` and counts only agents with a VM reference on the host. Confirmed EAM initialization failure warns in VCF 9 and fails in other modes. A positive agent VM count warns. A zero count passes only after complete enumeration.

    Missing global `EAM.View` or `EAM.Modify` visibility, malformed responses, or partial collection reports Error while retaining known agent warnings. The existing parallel workers project independent initialization and agent-VM findings; it never changes agencies, agents, or VMs. Queries have a 30-second timeout and a 1,000-request inventory limit; reaching the limit reports incomplete evidence.
* Checks `HostSystem.Summary.RebootRequired` for verified NSX-managed ESX hosts. Boolean true fails; false passes only after complete membership and flag collection. Verified nonmembers and standalone environments with no configured NSX Manager are Skipped for this prerequisite.

    Unknown scope, endpoint aliases, unreadable flags, and malformed/partial evidence report Error. The owning manager's domain selects NSX; exact vCenter compute-manager and host FQDN identities prevent cross-vCenter matching. NSX inventory is cursor-paged and reused only within this invocation.

    Reboot flags use batches of up to 32 host IDs through the owning vCenter; a failed batch stops later requests while retaining earlier flags. Existing parallel workers project the findings independently of evacuation, vpxa and EAM. This diagnostic never reboots a host or substitutes for target-bundle NSX prechecks.
* Groups results by cluster and issue, with separate compute, vSAN Full, and EnsureAccessibility verdicts. DRS-disabled VM lists support search and retain affected host simulations. Passed findings, raw evidence, and long object lists are expandable; browser HTML exports preserve the grouping.

    Name lookup failures retain the object ID. A proven failure retains precedence when another host cannot be evaluated.
  * Uses `POST /sdk/vim25/8.0.1.0/ClusterComputeResource/{clusterId}/ClusterEnterMaintenanceMode`, which only generates recommendations. It never enters maintenance mode, applies recommendations, or migrates workloads. Requires **vCenter 8.0 Update 1 or later**, an API session, and the documented `System.View` and `Host.Config.Maintenance` privileges.
* This public cluster simulation covers compute evacuation readiness. It does **not** replace VCF's internal host-level `QueryWhatIfEnterMaintenance` validator, certify full storage-policy/fault-domain placement, or guarantee success after inventory changes. Native `Get-VsanEvacuationPlan` now adds independent **Full** and **EnsureAccessibility** capacity/accessibility findings when vSAN is enabled. Unsuccessful evacuation, extra capacity requirements, or inaccessible objects fail; predicted compliance loss warns.

    Explicit native success is required for each mode. Successful native responses may omit failure-only fields; omitted fields alone do not cause Error. Missing modes, missing success verdicts, or malformed reported fields report Error. Selected domains are filtered before connection and simulation.
  * Available through VCF 5.2, vSphere, and VCF 9 scan dispatch.

* **Parallelism:** Uses the existing **Host scan parallelism** setting: 10 hosts per vCenter by default, configurable from 1 through 50. Direct calls accept `-MaxConcurrentHosts`; 1 runs sequentially. VCF 5, vSphere, and VCF 9 dispatch forward the setting.

  Workers retain individual faults, preserve host order, report omitted worker evidence as Error, and update progress as hosts complete. Each worker uses its owning vCenter session; API-session creation is synchronized.
* **Collection:** Compute simulations retain the configured host parallelism. vSAN SDK queries share synchronized access to prevent client initialization races; each host retains its own findings and collection errors.

  Affected-object context uses exact cluster references from the current host inventory. Native identity requests contain at most 1,000 affected UUIDs; VM names, storage policies, and current compliance use batches of at most 100 records. VM-name and policy-version caches retain scalar data for this vCenter only. This avoids repeated broad `Get-VsanObject` lookups while preserving the affected UUIDs and simulation verdicts.

  The VM/object label uses the association available from the native identity response; it is not a complete list of every VM attached to a shared disk. Current compliance remains **Unknown** when the current policy version is unavailable, a generation mismatch is reported, or metadata cannot be read. Availability health is never treated as policy compliance. A failed metadata request stops further enrichment and retains the simulation findings. These request bounds do not establish live latency or a full-scan memory guarantee.

#### ESX Hostname Resolution from SDDC Manager

* **Source environments:** VCF 9.0, VCF 9.1

VCF 9 upgrade readiness can fail when SDDC Manager cannot resolve an ESX inventory hostname. Enable guest OS checks and supply the owning SDDC Manager’s root credential to run this check. It uses the manager’s resolver through VMware Tools.

A negative lookup or missing evidence fails the check. Correct the affected DNS records and rerun. [Resolve ESX hostname issues in VCF](https://knowledge.broadcom.com/external/article/447709).

#### ESX offline VM evacuation policy for import

* **Source environments:** vSphere 8.x

Before import, check whether image-managed clusters let ESX move powered-off and suspended virtual machines (VMs) during maintenance. VCF compares the effective cluster setting, including inherited values, with the SDDC Manager default of `true`.

The check warns when the setting is `false` and reports Error when it cannot verify the policy. It skips Converge, baseline-managed clusters, and clusters without hosts.

In vSphere Client, open the affected cluster and go to **Updates** > **Hosts** > **Image**. From the **Image Compliance** menu, select **Edit remediation settings** and enable migration of powered-off and suspended VMs. If the cluster inherits the setting, review the **Image** settings under **Lifecycle Manager** > **Settings** > **Cluster Lifecycle**. Rerun the check. [Resolve the import policy mismatch (KB 409568)](https://knowledge.broadcom.com/external/article/409568).

#### ESX Lifecycle Manager Depot Readiness

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

For image-managed clusters, VCF Upgrade PreCheck reads the latest visible **Sync Updates** task and checks the depot for duplicate base-image IDs, repeated builds, and the selected ESX 9 release. A failed sync or conflicting imports can stop VCF 9.1 from creating the target image. Review failed sync tasks for conflicts between sources that the combined catalog may omit. For a VCF 9.1 target, the check also flags enabled direct Broadcom download sources that may need to migrate to Fleet Depot. Resolve the sync error, confirm the bundle’s exact base image, and open **Pre-remediation Check** for that image. [Resolve VCF 9.1 image precheck failures](https://knowledge.broadcom.com/external/article/454485) · [Resolve conflicting depot images](https://knowledge.broadcom.com/external/article/445052) · [Confirm the ESX build](https://knowledge.broadcom.com/external/article?articleNumber=316595)

For VCF 9.0, the check reports whether vCenter lists an enabled download source for the owning SDDC Manager. Add or enable the source if your upgrade uses the SDDC Manager depot. Then rerun the precheck in SDDC Manager. The saved precheck review also recognizes the native missing-source finding. [Restore the SDDC Manager depot source (KB 402522)](https://knowledge.broadcom.com/external/article/402522/precheck-in-sddc-manager-fails-with-erro.html)

Verify these paths from their originating endpoints. VCF Upgrade PreCheck reports ESX-to-vCenter connectivity and TLS as manual verification.

| Traffic path | What to verify |
| --- | --- |
| ESX management network to owning vCenter | Verify DNS and use the configured depot URL to test HTTPS and certificate trust on TCP 9087 with vCenter 8.0 Update 3 and later. Check the host’s Lifecycle Manager log for the actual depot URL and verify TCP 9084 if that URL uses it. Review the outgoing vCenter Update Manager firewall ruleset on ESX. For all-9.x deployments configured for HTTPS only, validate compliance and staging on TCP 9087. [Verify host depot connectivity](https://knowledge.broadcom.com/external/article/398817) · [Troubleshoot depot TLS](https://knowledge.broadcom.com/external/article/370533) · [Review the ESX firewall ruleset](https://knowledge.broadcom.com/external/article/451978/error-host-status-is-unknown-during-vlcm.html) · [Review the HTTPS-only configuration](https://knowledge.broadcom.com/external/article/417890/security-scanner-is-reporting-that-vcent.html) |
| Lifecycle Manager coordination | Review the ports for your version and workflow. Broadcom lists TCP 443 for management, UDP 902 from ESX to vCenter for heartbeats, TCP 9080 from ESX to vCenter for update communications, and TCP 80 or 9000 from vCenter to ESX for redirects. Older Update Manager configurations also list TCP 8083 and 8084. [Review vCenter Update Manager network ports](https://knowledge.broadcom.com/external/article/320264) · [Review ESX port requirements](https://knowledge.broadcom.com/external/article?legacyId=2039095) |
| vCenter to Fleet Depot | In VCF 9.1, verify that vCenter can sync from its configured Fleet Depot source. [Verify the Fleet Depot source](https://knowledge.broadcom.com/external/article/460185/vcenter-url-sync-auto-replaced-with-loca.html) |
| Connected VCF 9.1 Fleet Depot to Broadcom | Verify TCP 443 from the Fleet runtime addresses through the configured firewall or proxy to the required endpoints. Missing access can block depot activation and metadata sync. [Verify Fleet Depot HTTPS access](https://knowledge.broadcom.com/external/article/443166) · [Troubleshoot Fleet metadata sync](https://knowledge.broadcom.com/external/article/452142) |

#### ESX Image and Lifecycle Details

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

Review failed and warning findings from the saved remediation precheck. Open **Pre-remediation Check** for the exact target image. Resolve any vendor add-on or driver downgrades and verify firmware before remediating hosts. [Resolve image component downgrades](https://knowledge.broadcom.com/external/article/443279) · [Verify target firmware compatibility](https://knowledge.broadcom.com/external/article/451628)

If the saved precheck reports the NSX transport-node-profile conflict, confirm that the result belongs to the selected cluster and target. Follow the KB to complete the documented NSX upgrade sequence, verify inventory sync, and rerun the ESX precheck. [Resolve the NSX draft-image conflict (KB 455572)](https://knowledge.broadcom.com/external/article/455572)

If the saved result reports a missing Supervisor solution, verify the saved image before acting on the version shown. Restore that version in the owning vCenter depot, then validate the image again. [Restore the Supervisor solution in the depot (KB 448674)](https://knowledge.broadcom.com/external/article/448674)

* **Purpose:** Generates cluster-level reports on ESXi builds, applied image profiles, vLCM compliance, and lifecycle details (add-ons, components, firmware, and drivers). Image-managed clusters include compliance status and affected host IDs; baseline-managed VUM clusters are identified separately.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Rolls up identical results within each cluster. Unreadable host evidence reports an error alongside verified findings. The check skips assessment when every host is unavailable.
  * Shows the status, completion time, and image commit of the last saved remediation precheck.
  * Warns when the desired base release differs from the selected ESX 9.x release. The check reports **Error** if it cannot verify the target image or match the saved precheck to the image and policy. It skips the target assessment for baseline-managed clusters. With no destination selected, **Pass** means the check collected inventory.

#### ESX Host Connectivity

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reviews vCenter inventory connection states and reports unavailable hosts. Other host checks report these hosts as not assessed instead of repeating the connectivity failure.
* **Blocks upgrade?** Yes. If your VCF upgrade includes NSX, restore host connectivity before the NSX phase, ahead of the ESX upgrade. NSX Manager must reach ESX transport nodes to complete its upgrade pre-checks. If a host goes offline after the NSX phase, its own ESX upgrade is blocked until it reconnects. See [NSX transport node connectivity (KB 452881)](https://knowledge.broadcom.com/external/article/452881).
* **Informational only check?** No
* **Notes:**
  * Reads fresh vCenter inventory once per vCenter. Connected and Maintenance hosts pass; unavailable or unknown states fail. Remembered host unavailability and failure deduplication remain in effect for the current run.
  * Run the native NSX upgrade pre-check to verify reachability from NSX Manager, including transport nodes outside vCenter inventory.
  * The summary names up to ten failed hosts; the Hosts section retains every host and its observed connection state.
  * Available through VCF 5.2, vSphere, and VCF 9 scan dispatch.
  * Restore the host’s management network connectivity and verify that its management agents respond. Reconnect the host in vCenter and rerun this check. See [Troubleshoot disconnected ESX hosts (KB 344682)](https://knowledge.broadcom.com/external/article/344682).
  * If you confirm that the host was decommissioned, remove any stale transport node entry from NSX and rerun the NSX upgrade pre-check. See [Remove stale NSX transport nodes (KB 452156)](https://knowledge.broadcom.com/external/article/452156).

#### ESX Lockdown Mode

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reports host Lockdown Mode for both vSphere and VCF-managed scans. In vSphere mode, enabled Lockdown Mode raises a readiness warning because it can prevent VCF import from creating host service accounts. For SDDC Manager managed hosts, the check verifies that each host with Lockdown Mode enabled lists its actual registered VCF service account under Exception Users. Missing or ambiguous identity and unknown Lockdown Mode report Error.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Rolls up identical results within each cluster. Unreadable host evidence reports an error alongside verified findings. The check skips assessment when every host is unavailable.
  * Shows ServiceAccount as N/A in vSphere mode and when Lockdown Mode is disabled.
  * Temporarily disable Lockdown Mode before VCF import; see [KB 430056](https://knowledge.broadcom.com/external/article/430056/vcf-9x-brownfield-import-fails-due-to-es.html).


### VCF Management Services

#### VCF Services Runtime Health

* **Source environments:** VCF 9.1

Checks Fleet Lifecycle and SDDC Lifecycle services. Reports disk pressure, memory pressure, kubelet readiness, and kernel deadlock for registered runtime nodes.

In VCF Operations, open **Operate > VCF Health > Component View > VCF Management Services**. Check **Nodes Health** for the affected node and **Build > Lifecycle > Tasks** for active maintenance. [Troubleshoot runtime node and service health (KB 417255)](https://knowledge.broadcom.com/external/article/417255)

When a native error identifies an expired certificate on an internal Lifecycle connection, check the certificate that backend serves. Follow the temporary restart procedure on affected builds and plan an upgrade to a fixed release. [Restore Lifecycle certificate health (KB 448618)](https://knowledge.broadcom.com/external/article/448618)

For Runtime addresses that match Fleet registration and component inventory, the check reads the native platform health endpoint on TCP port 30006. It uses service-account observations from the past hour. If vCenter rejects the Runtime account, verify the account and certificate identity. Follow the Runtime recovery procedure, then rerun the health check. [Repair the Runtime vCenter service account (KB 448804)](https://knowledge.broadcom.com/external/article/448804)

#### VCF Services Runtime Worker Sizing

* **Source environments:** VCF 9.1

This optional diagnostic reads the Runtime's worker configuration and presize annotation. It distinguishes confirmed sizing drift, a leftover annotation, an intentional migration from 9.1.0, and conditional risk when upgrading to 9.1.2 GA. Missing or conflicting control-plane evidence is reported as unverified.

To collect evidence, run `Invoke-VcfUpgradePrecheckVcf9Check` with `-EnvironmentType VCF9.1`, `-CheckId fleet91_runtime_worker_sizing`, and `-RuntimeGuestCredentialByFqdn @{'runtime.example.com' = (Get-Credential -UserName 'vmware-system-user')}`. Use the registered Runtime FQDN for the key. The diagnostic uses VMware Tools guest operations on a verified control-plane VM. The guest account needs noninteractive sudo for Kubernetes reads.

For confirmed drift or a leftover annotation, contact Broadcom Support for the handling described in KB 466798. [Runtime access requirements (KB 455288)](https://knowledge.broadcom.com/external/article/455288)

#### Runtime Template Staging Connectivity

* **Source environments:** VCF 9.1
* **Purpose:** Tests TCP 443 from a verified Runtime control-plane guest to connected ESX hosts outside maintenance mode in its configured cluster.
* **Blocks upgrade?** No
* **Informational only check?** No

Run the optional PowerShell check with `Invoke-VcfUpgradePrecheckVcf9Check -EnvironmentType VCF9.1 -CheckId fleet91_runtime_template_connectivity` using the configured VCF 9.1 endpoints. Supply the Runtime guest credential in `RuntimeGuestCredentialByFqdn`. The check verifies the owning vCenter, cluster, and control-plane VM through Fleet inventory and VMware Tools before it starts the test.

Review the origin node and ESX host in each warning. Correct DNS or the network path and rerun the check before staging. A successful connection verifies TCP reachability on port 443. [Open a Broadcom Support case and reference KB 453406](https://knowledge.broadcom.com/external/article/142884)

After identifying the control-plane VM, the check reads the cluster and its hosts in two vCenter requests. Each guest operation tests up to eight hosts with a three-second timeout per host. A failed guest operation stops later batches and keeps earlier results.

#### Runtime and Automation Pod Capacity

* **Source environments:** VCF 9.1

This optional diagnostic checks each node’s pod limit and identifies pending pods that Kubernetes cannot schedule because of pod limits. On VCF 9.1.0.0, it also checks for multiple unfinished jobs from the same support-bundle CronJob.

Run `Invoke-VcfUpgradePrecheckVcf9Check` with `-EnvironmentType VCF9.1` and `-CheckId fleet91_pod_capacity`. Pass session-only guest credentials in `-RuntimeGuestCredentialByFqdn`, keyed by the registered Runtime or standalone Automation FQDN. The control-plane VM needs running VMware Tools. The guest account needs noninteractive sudo for Kubernetes reads.

If the check reports a support-bundle backlog, upgrade to VCF 9.1 Express Patch 2 or later. Take a backup before using the workaround. [Resolve pod capacity exhaustion (KB 450243)](https://knowledge.broadcom.com/external/article/450243)

#### Management Services IPv4 Pool

Run `Test-VcfManagementServicesIpv4Pool` before deploying VCF 9.1 Management Services. Supply the selected management subnet, the pool, the gateway, and the resolved IPv4 addresses for `Runtime`, `Fleet`, `Instance`, `IdentityBroker`, and `LicenseServer`.

Pass one pool form in `-Pool` using `cidr`, `ipRange`, or `addresses`. The check requires at least 12 usable addresses and allows up to 30. Use `-RequiredAddresses 30` to validate a fully scaled deployment. Keep the pool within the selected subnet and give each component a unique address outside the pool. Run native deployment validation before deploying. [Choose the Management Services IPv4 pool (KB 440223)](https://knowledge.broadcom.com/external/article/440223)

#### VCF Services Runtime Backups

* **Source environments:** VCF 9.1

Checks each management runtime for a restore point from the past 48 hours and an enabled backup schedule. A recent restore point without a verified schedule produces a warning. An uppercase SFTP DNS hostname also warns. Remove the backup location and add it again with the lowercase hostname. Verify a successful backup before retrying the upgrade. [Configure the backup hostname (KB 453300)](https://knowledge.broadcom.com/external/article/453300)

Open **Build > Lifecycle > VCF Management > Backup & Restore** and select the affected instance. If it has no recent restore point, check the backup destination and run an on-demand backup. [Verify scheduled backups and restore points (KB 443851)](https://knowledge.broadcom.com/external/article/443851/completed-scheduled-backups-data-does-no.html)

#### VCF 9.1 Fleet Patch Readiness

* **Source environments:** VCF 9.1

This check reviews saved prechecks when both the source and target component versions are in the VCF 9.1 family. Run the native prechecks in Fleet Lifecycle. Then [find the plan ID and start the assessment](README.md#assess-a-fleet-lifecycle-patch-plan). In PowerShell, run `Invoke-VcfUpgradePrecheckVcf9Check` with `-EnvironmentType VCF9.1`, `-CheckId fleet91_patch_readiness`, and the plan ID in `-FleetPlanId`. The report marks confirmed managed service-account failures and stale vSphere placement or snapshot references as blocking for the component whose precheck failed. Review the KB action in that row. Rerun the native precheck after repair.

If the saved Migration Service Engine precheck reports that PostgreSQL failed its free-space requirement, verify the data volume. Back up the deployment and confirm that the storage class supports expansion before increasing capacity. Verify database health and rerun the native precheck. [Restore PostgreSQL free space (KB 467384)](https://knowledge.broadcom.com/external/article/467384)

When a saved backup failure identifies an invalid destination, a host-key mismatch, or a key exchange mismatch, verify the reported destination and correct the matching issue. If the selected plan references a failed Migration Service Engine or Identity Broker upgrade, the check also reviews that task for backup errors. Confirm a successful backup before retrying the upgrade. [Resolve an SFTP host-key mismatch (KB 454215)](https://knowledge.broadcom.com/external/article/454215/error-vcfmsprecheckbackupconfig002-durin.html)

For an Automation integration validation failure, open the saved precheck to identify the affected endpoint. Correct its configuration, then rerun the precheck. If the saved precheck reports node IP exhaustion, verify allocations and exclusions before expanding the pool. [Correct Automation integration endpoints (KB 446198)](https://knowledge.broadcom.com/external/article/446198/vcf-automation-upgrade-to-9x-fails-fips.html) · [Restore Automation node IP capacity (KB 459549)](https://knowledge.broadcom.com/external/article/459549)

When a saved staging failure names an Operations assessment package or a Networks precheck bundle, verify that exact file in the configured depot. For a Runtime template upload failure, test TCP port 443 from the Runtime control-plane node to the ESX hosts in its hosting cluster. [Restore the Operations assessment package (KB 456189)](https://knowledge.broadcom.com/external/article/456189) · [Verify Networks precheck downloads (KB 457040)](https://knowledge.broadcom.com/external/article/457040) · [Open a Broadcom Support case and reference KB 453406](https://knowledge.broadcom.com/external/article/142884)

The check verifies typed Runtime placement references for the selected Runtime and its plan dependencies. Display names and inaccessible inventory leave placement unverified. [Repair stale Runtime placement (KB 452124)](https://knowledge.broadcom.com/external/article/452124)

If a failed native precheck identifies Fluentd readiness, verify the affected workload’s buffer count and log destination before applying the workaround. [Restore Runtime Fluentd readiness (KB 449078)](https://knowledge.broadcom.com/external/article/449078) · [Restore Automation Fluentd readiness (KB 438093)](https://knowledge.broadcom.com/external/article/438093)

If the selected Fleet plan lists an older component target, open **Customize Patch Versions**, select a supported forward upgrade for that component, and rerun its native precheck. Use the source and target fields to verify the version comparison. [Correct an older Fleet patch target (KB 454286)](https://knowledge.broadcom.com/external/article/454286)

For a 9.1.1.0 upgrade order warning, open **Build > Lifecycle > VCF Management > Upgrade** in VCF Operations. Upgrade VCF Automation on its own. Wait for it to finish before upgrading the Migration service engine. [Upgrade VCF Automation before the Migration service engine (KB 455559)](https://knowledge.broadcom.com/external/article/455559)

In **Build > Lifecycle > VCF Management > Upgrade**, resolve the reported findings and rerun the component precheck. If the Software Depot metadata refresh is stuck, check the offline depot configuration. [Troubleshoot a stuck Software Depot refresh (KB 452344)](https://knowledge.broadcom.com/external/article/452344/troubleshooting-stuck-software-depot-met.html)

#### VCF Operations for Networks XL Platform Storage

* **Source environments:** VCF 9.1

Checks provisioned virtual disk capacity for registered 9.1 XL Platform appliances. The check fails below 2048 GB, warns from 2048 GB up to 2048 GiB, and passes at 2048 GiB or more. Incomplete inventory also produces a warning.

If the VM is undersized, add a 1 TB disk in vCenter. Wait 10–15 minutes and check **Settings > Infrastructure and Support** in VCF Operations for Networks. After the disk warning clears, rerun the native `system.health.status.check` precheck to verify usable storage. [Add storage to an XL Platform appliance (KB 454602)](https://knowledge.broadcom.com/external/article/454602/the-vcf-operations-for-networks-upgrade.html)

#### VCF Automation Cluster Health

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Reads background platform and Automation service health checks over HTTPS port 30006 without Automation provider credentials. VCF 9.0 resolves cluster endpoints through Fleet Manager primary VIP records. VCF 9.1 uses Automation endpoints registered in Fleet Lifecycle.
* **Blocks upgrade?** Yes. Resolve failing checks and obtain complete health evidence before upgrading.
* **Informational only check?** No
* **Notes:** HTTP `200` passes only when every returned health state is Boolean `true` and both platform and Automation checks are present. HTTP `218` means some checks fail. A health response with HTTP `503` means all checks fail. Missing or inconsistent health evidence prevents a pass. Unreachable services and TLS certificate validation failures warn. The check skips when verified Fleet inventory lists no Automation deployment. Missing or ambiguous endpoint metadata fails.

  Findings show readable service names, native check identifiers, interpreted conditions, and specific actions rather than full service JSON. Failing and unverified checks appear first. Last-checked and failure-transition times are shown in UTC when available; these are background observations, not evidence of a fresh live test. Healthy checks do not display historical errors.

  Follow [Broadcom KB 389510](https://knowledge.broadcom.com/external/article/389510/vcf-services-platform-cluster-health-che.html): verify maintenance or node replacement before investigating control plane, package, or core service failures. Rerun after maintenance; persistent failures after about 60 minutes warrant a support case with a support bundle. Review vCenter service account health and VM template availability when node provisioning fails.

  DNS findings point to Fleet Manager DNS records and Update DNS Configuration. Persistent-volume findings point to Storage Resize; node-disk findings point to the supported local storage resize workflow. Snapshot findings call for review in vCenter, because snapshots can block volume detachment during node rotation. SFTP findings call for cluster-to-repository connectivity, free-space, and configured-credential checks plus Fleet logs. The tool provides advice only and performs no remediation.


#### VCF Automation Certificate Expiration

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Reads the Automation certificate library and trusted certificate store through the provider API on HTTPS port 443. Evaluates every certificate in each PEM chain and reports subject, issuer, expiration, days remaining, usage and SHA256 thumbprint.
* **Blocks upgrade?** Expired, not-yet-valid, unreadable and critically expiring certificates (30 whole days or fewer) fail. The 30-day window is scan policy. Date findings for library certificates with zero consumers warn rather than block.
* **Informational only check?** No
* **Notes:** Uses the shared 45-day warning default and certificate override. Missing usage metadata, incomplete pagination, denied access or unreadable inventory fail explicitly. Both verified empty stores pass. No configured Automation endpoint skips; a configured endpoint without provider credentials fails. Provider sessions close after collection. Stored certificates do not establish active endpoint identity, chain trust or renewal status. Private keys and passphrases are excluded from findings.

  Collection uses sequential pages of at most 128 entries, capped at 1,000 pages per store, without automatic retries. Regression tests verify request counts; live response sizes, memory use, latency and timeout behavior have not been measured.

  Renew or replace affected certificates through the supported Automation certificate management workflow. Review unused entries before removal. See the [certificate library API](https://developer.broadcom.com/xapis/provider-infrastructure-apis/latest/certificate-library/).

#### VCF Fleet Certificates

* **Source environments:** VCF 9.1
* **Purpose:** Checks Fleet inventory for certificate expiry and renewal across VCF components. A live probe checks the configured VCF Automation HTTPS endpoint on TCP 443.
* **Blocks upgrade?** A failed live probe flags that Automation endpoint as blocking. Fleet inventory expiry is a readiness finding. Broadcom documents an expired lifecycle service certificate stopping an Automation upgrade precheck. [Restore lifecycle services after a certificate error (KB 459968)](https://knowledge.broadcom.com/external/article/459968)
* **Why results can differ:** After renewal, a service can keep using the old certificate until it reloads or restarts. Fleet can retain expired records for inactive certificates.
* **Remediation:** Review failed renewals in VCF Operations Certificate Management. If the endpoint still serves the old certificate, follow the supported reload procedure and rerun the check. If it serves a valid replacement, check whether the expired Fleet record is inactive. For a hostname mismatch, correct the configured Automation endpoint or install a certificate that covers it. [Troubleshoot a stale Automation certificate (KB 450789)](https://knowledge.broadcom.com/external/article/450789) · [Investigate an inactive Fleet certificate (KB 464010)](https://knowledge.broadcom.com/external/article/464010) · [Troubleshoot missing Fleet certificate data (KB 456557)](https://knowledge.broadcom.com/external/article/456557)
* **Validation:** Expired certificates and those with 30 days or fewer left fail. Later expiry within the warning window (45 days by default) and failed renewals warn. The live probe also checks the validity start date and hostname. If inventory is incomplete, the report keeps verified rows and the live result. [Fleet certificate inventory API](https://developer.broadcom.com/xapis/vcf-operations-api/latest/suite-api/api/fleet-management/certificate-management/certificates/query/post/)

#### VCF Management HTTPS Certificates

* **Source environments:** VCF 9.0
* **Purpose:** Checks the active HTTPS certificates on the configured Operations, Fleet Manager and optional Automation endpoints. Expired, not-yet-valid or critically expiring certificates fail; warning-window expiry and hostname mismatches warn. Unreadable evidence reports Error.
* **Blocks upgrade?** Treat a failure as a certificate issue to resolve before upgrading. The 30-day critical window is scan policy, not a universal native upgrade limit.
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment with Fleet authentication. Operations and Automation API passwords are not needed. Uses the shared 45-day warning default and certificate override. Renewal settings and task outcomes appear only when Fleet metadata uniquely matches the active leaf and component identity; unavailable evidence stays Unknown.

  Enabled renewal never suppresses expiration findings. A failed enabled renewal warns even outside the expiration window. This check assesses configured HTTPS endpoints, separately from Operations' registered certificate inventory; it does not validate certificate chains or every appliance node and transport endpoint. Review the named endpoint and its renewal task through the supported component or Fleet certificate workflow.

  Obtain a supported backup before replacement and verify that the renewed certificate is deployed. For unresolved errors, [open a Broadcom Support case](https://knowledge.broadcom.com/external/article/142884).

#### VCF Operations Adapter Collection Status

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks collection evidence for every configured adapter through the public Operations APIs. An adapter passes when every resource has a known state and at least one reports `DATA_RECEIVING` or `OLD_DATA_RECEIVING`. Unknown states, unavailable inventory, and adapters with monitored resources but none receiving data fail. Empty adapters are skipped.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once across the Operations instance and reports receiving, nonreceiving, and unknown counts for each adapter. These counts are observations per adapter; the same resource can belong to several adapters. Review Operations alerts for individual resource collection failures.

#### VCF Operations Active Critical Alerts

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks all resources monitored by VCF Operations for active Critical or Immediate alerts, including Log Management alerts that VCF Operations returns. Any confirmed alert results in Fail, even if alert collection is incomplete. Without a confirmed alert, unexpected query or response errors result in Error. Unverified alerts or access failures result in Warning if no other finding takes precedence. The check passes when it completes and finds no qualifying alerts.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** In VCF Operations, review each confirmed alert’s symptoms and recommendations to resolve the underlying issue. For “Objects are not receiving data” alerts, use [KB 399614](https://knowledge.broadcom.com/external/article/399614) to find affected objects. If the report cannot confirm an alert, expand the alert row and open **Alerts to verify**. Find the alert in VCF Operations by ID, resource, or start time. Confirm its status and criticality before following its recommendation.
* **Alert window:** By default, the check reviews alerts that started in the past 30 days. To review a different period, change **Alert and alarm window (days)** in **Advanced Settings**. The same setting also applies to Aria Operations alerts and NSX Manager alarms.
* **Notes:** The check runs once per VCF Operations instance and can include resources outside an individual SDDC Manager. The report shows the resource name or ID, alert, criticality, and UTC start time. If a later request fails, the report keeps confirmed alerts from earlier requests. For log-based alert rules, open Log Management in VCF Operations.

#### VCF Management Appliance Upgrade Paths

* **Source environments:** VCF 9.0
* **Purpose:** Checks Fleet Manager's installed VCF Automation, VCF Operations for Networks, VCF Operations for Logs, and Identity Broker releases against their shipped product upgrade-path matrices.
* **Blocks upgrade?** Yes, for incompatible or unconfirmed paths.
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment, reads Fleet inventory once, and reports each appliance's environment, endpoint, installed release, resolved target, and matrix verdict. The selected release family resolves independently for each product. Products absent from complete inventory require no assessment; an inventory with none of these products is skipped. Unknown paths fail. Cross-product interoperability requires separate validation. Identity Broker uses the packaged [product 1956 matrix](https://interopmatrix.broadcom.com/Upgrade?productId=1956&isHidePatch=false).

#### VCF Operations Upgrade Path

* **Source environments:** VCF 9.0
* **Purpose:** Checks the installed Operations release and selected destination against the shipped Broadcom Product Interoperability Matrix. A confirmed compatible pair passes; an incompatible pair fails; an unresolved pair or unreadable source release reports Error.
* **Blocks upgrade?** Yes, for a confirmed incompatible path.
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment through the public Operations version API. Release families resolve to their newest Operations release in the shipped data. The report shows the resolved target and any incompatibility reason.

  Review the current [Broadcom Product Interoperability Matrix](https://interopmatrix.broadcom.com/Upgrade) before proceeding. Package capacity, management packs and cross-product interoperability require separate validation.

#### VCF Operations Node Time Skew

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Compares clocks on eligible VCF Operations nodes. The report shows node times, request duration, and offsets from the earliest sampled node. One-way remote collectors are excluded.
* **Blocks upgrade?** Yes, when eligible node clocks are confirmed to differ by more than 30 seconds.
* **Informational only check?** No
* **Results:** Incomplete clock readings or uncertainty that prevents a verdict report Error. With one eligible node, a confirmed difference above 30 seconds from the workstation clock warns. With zero eligible nodes, the check skips.
* **Remediation:** Restore access to nodes with missing readings. Verify that each node can reach its configured NTP servers and is synchronized, then rerun the check. The separate appliance NTP checks report each node’s selected peer and synchronization status. [Configure global Operations NTP](https://knowledge.broadcom.com/external/article/451157) · [Configure Cloud Proxy NTP](https://knowledge.broadcom.com/external/article/381486)

#### VCF Operations Node and HA Readiness

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks whether VCF Operations nodes are online and whether the cluster and HA are healthy.
* **Blocks upgrade?** Yes, when a node reports FAILURE, UNREACHABLE, UNKNOWN, or REMOVING, or an offline HA cluster is missing its replica.
* **Informational only check?** No
* **Results:** OFFLINE nodes, cluster transitions, and degraded HA warn. An offline HA cluster needs at least two declared admin or replica members and a verified replica role. Missing or ambiguous evidence reports Error. A single-node cluster and disabled HA are valid configurations.
* **Remediation:** Restore connectivity between cluster members, verify replica membership in the admin interface, and use the startup procedure for your topology. Package disk requirements and time skew have separate checks. [Operations cluster shutdown and startup](https://knowledge.broadcom.com/external/article/341964) · [Recover an inaccessible replica](https://knowledge.broadcom.com/external/article/450547)

#### VCF Operations Certificates

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks the certificate each VCF Operations node and the load balancer VIP present on port 443. Certificates expiring within 30 days fail; those within the configured warning window (default 45 days) warn. Every certificate must list all node names and the VIP as DNS SAN entries.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment. Node names come from the cluster inventory when the Operations credential is available; otherwise only the configured Operations FQDN is inspected. An unreadable certificate or node inventory fails. Rows include subject, UTC expiry, days remaining, and any missing names; certificate contents are excluded. Certificates of other components, such as NSX or vCenter, are not part of this check.

#### VCF Operations Collector Health and Inventory

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks every registered VCF Operations collector through the public API and reports type, host address, state, and last heartbeat. DOWN collectors fail; missing, unknown, or ambiguous state reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment. Host addresses can be IP addresses. Heartbeat timestamps are shown in UTC; heartbeat age has no separate alarm threshold. Collector type is included in this check's inventory.

#### VCF Operations for Networks Node Health

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Verifies platform and collector inventory, node and service health, and full software build consistency. VCF 9.1 also reports current upgrade activity. Credential Check verifies that the Networks account can read the management service-health endpoint.
* **Blocks upgrade?** No
* **Notes:** Verify the node inventory in **Settings > Infrastructure and Support** or in VCF Operations Fleet Lifecycle. Add any missing required node so the deployment has at least one platform node and at least one registered collector node. Review the health details for any affected existing nodes, then rerun the check. For stopped or unhealthy services in a Networks 6.x or 9.0.x cluster, [troubleshoot essential service failures (KB 444697)](https://knowledge.broadcom.com/external/article/444697/).

#### VCF Operations for Networks Certificates

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Probes the configured Networks platform endpoint on TCP 443, even if API sign-in or node inventory fails. It also checks the discoverable platform and collector endpoints.
* **Blocks upgrade?** Fleet must establish TLS to the registered platform API to run its Networks node health precheck. VCF Upgrade PreCheck flags the configured platform endpoint as blocking when it serves an expired or not-yet-valid certificate. [Networks upgrade precheck rejects the platform certificate (KB 448425)](https://knowledge.broadcom.com/external/article/448425/error-certificateunknown46-appears-durin.html)
* **Readiness findings:** Certificates with 30 whole days or fewer left and unreadable platform certificates fail the readiness check. Later expiry within the warning window (45 days by default) and hostname mismatches warn. Per-node findings outside the configured endpoint report certificate health.
* **Collector HTTPS:** The listener depends on webhook configuration. If the probe cannot read the live certificate, the check reads installed certificate inventory once per deployment. It assesses a uniquely matched certificate and labels the evidence as installed. If no match exists, a refused connection skips the collector and other transport failures warn. [Collector HTTPS listener (KB 459579)](https://knowledge.broadcom.com/external/article/459579/aria-operations-for-networks-collector-v.html) · [Installed certificates API](https://developer.broadcom.com/xapis/vcf-operations-for-networks-api/latest/api/ni/settings/certificates/get/)

#### VCF Operations for Networks Backups

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks the configured schedule and latest configuration backup job. A missing, failed, or stale job fails. A disabled or unconfigured schedule or a running job warns. The latest successful job must be no more than 24 hours old, evaluated before display rounding.
* **Blocks upgrade?** No
* **Notes:** Unavailable job or schedule evidence reports Error. The check reads the latest job and schedule through the Networks API. [Networks backup API](https://developer.broadcom.com/xapis/vcf-operations-for-networks-api/latest/config/)

#### VCF Operations for Networks Data Source Health

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks collection health for enabled data sources and shows the assigned collector ID and last reported activity in UTC. Disabled sources are skipped.
* **Blocks upgrade?** No
* **Notes:** Open **Settings > Accounts and Data Sources** and review the affected source. Verify its credentials and the collector's connection to the source. If the platform receives no data from the collector, [troubleshoot collector connectivity (KB 391732)](https://knowledge.broadcom.com/external/article/391732).

#### VCF Operations for Networks Resource Alerts

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Reports open CPU, memory, and disk alerts from the Networks API. Critical alerts fail the check. Other matching alerts warn. Incomplete alert data reports an error.
* **Blocks upgrade?** No
* **Remediation:** Open **Settings > Infrastructure and Support** and follow the action for each alert. If the appliance name is missing, use the alert ID to identify the affected node. For high disk utilization, [investigate Networks appliance storage (KB 464295)](https://knowledge.broadcom.com/external/article/464295/).

#### VCF Operations Cluster Upgrade Health

* **Source environments:** VCF 9.0
* **Purpose:** Checks package installation readiness, peer connectivity, analytics startup, cluster activity, and Cloud Proxy upgrade progress. Reports self-monitoring alerts and resource counts for applicable targets.
* **Blocks upgrade?** Yes, when Operations confirms a package installation rejection.
* **Notes:** When an interrupted 9.1.x upgrade leaves analytics offline, follow [recover an interrupted Operations upgrade](https://knowledge.broadcom.com/external/article/462638). For a stalled Cloud Proxy renewal during 9.0.2 to 9.1.x, follow [recover Cloud Proxy upgrade activity](https://knowledge.broadcom.com/external/article/446552).

#### Log Management Forwarder Configuration

* **Source environments:** VCF 9.1
* **Purpose:** Shows the destination address, port, enabled state, and TLS setting for each listed forwarder. Warns when a forwarder is disabled or TLS is off.
* **Blocks upgrade?** No
* **Notes:** Use a VCF Operations account with permission to view log forwarding. Review the listed settings against your forwarding requirements. [Configure log forwarding](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/infrastructure-operations/log-analysis/configuring-log-forwarding.html)

#### Log Management vCenter Log Collection

* **Source environments:** VCF 9.1
* **Purpose:** Searches for events from the past hour tagged with each vCenter address in the Operations adapter inventory.
* **Blocks upgrade?** No
* **Notes:** Select this optional check after cutover. Use a VCF Operations account that can search logs for those vCenters. If you expect logs from a vCenter with no matches, verify that its adapter is running and log collection is enabled. [Troubleshoot Log Collection (KB 433089)](https://knowledge.broadcom.com/external/article/433089/)

#### Identity Broker Health

* **Source environments:** VCF 9.1
* **Purpose:** Reports the health and single sign-on (SSO) realm issues that VCF Operations sees for each listed broker. Checks OpenID Connect discovery from the scan runner using the scan's TLS settings.
* **Blocks upgrade?** No
* **Notes:** When broker health and database backups both fail, verify the PostgreSQL backup service certificate. Fleet Patch Readiness reports the exact certificate name mismatch if it appears in saved evidence. [Restore Identity Broker database backups (KB 443584)](https://knowledge.broadcom.com/external/article/443584/database-backup-failed-for-component-vid.html)

If you expect a broker and the check skips, verify its inventory and your Operations account permissions. Review realm alerts and the Identity Broker Health adapter for reported issues. Verify sign-in separately. [Troubleshoot Identity Broker health (KB 459084)](https://knowledge.broadcom.com/external/article/459084)

#### VCF Operations Service Health

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Reads health from each Operations node. A service fault can interrupt package installation or prevent the cluster from coming online.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Verify missing service names and health states in Operations self-monitoring. For a confirmed fault, check the affected service and node logs. [Recover analytics after an outage on VCF 9.0](https://knowledge.broadcom.com/external/article/406917/data-center-went-down-attempting-to-brin.html)

#### VCF Operations License Status

* **Source environments:** VCF 9.0
* **Purpose:** Checks the licensed flag and optional expiration date from the public VCF Operations 9.0 licensing API. An unlicensed or expired response fails; a reported expiration within the configured license warning window (default and minimum 90 days) warns. Missing licensing state or an unavailable product licensing API fails. Unavailable allocation inventory or an unreadable allocation expiry warns while verified license findings stay visible.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment. License keys are excluded from reports.

#### vCenter License Utilization (VCF 9.0)

* **Source environments:** VCF 9.0
* **Purpose:** Reports ESX core and vSAN TiB licensing usage for each vCenter from VCF Operations. Warns when a shared allocation reaches 85% utilization and fails at 95%; both limits are configurable under Advanced settings.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** VCF Operations can assign one allocation to multiple vCenters, so the alarm uses total usage divided by total capacity for that allocation. Each row also shows its vCenter's licensed contribution. Current capacity and usage come from the Operations entitlement search; historical consumption receipts do not establish current utilization. If a vCenter has no assigned allocation, its reported raw usage remains visible with no utilization percentage and the check warns.

  If Operations cannot provide current entitlement data, the check reports Error. The report excludes license keys and session tokens.

#### VCF Fleet Manager Service Health

* **Source environments:** VCF 9.0
* **Purpose:** Checks the four VCF Fleet Manager 9.0 service states (Bootstrap, Postgres, Blackstone, and Lifecycle Manager) through the read-only health API. A stopped service fails even beside missing evidence; another non-UP string warns. Missing or malformed service data and unavailable APIs report Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment, whether Operations has one or multiple SDDC Managers.

#### VCF Fleet Manager Depot Configuration

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks the public Fleet Manager 9.0 depot configuration API for at least one enabled depot. No configured or enabled depot warns; missing state or an unavailable API reports Error. This check does not test network connectivity.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment. Depot credentials are excluded from reports.

On VCF 9.1, review depot registration and service state separately from the latest Fleet metadata refresh. Verify the upstream configuration in **Build > Software Depot**. If the latest refresh reports a pending or failed cleanup step, use the reported task ID to check the step in **Build > Lifecycle > Tasks**. Contact Broadcom Support if the cleanup reports that it could not read a workflow payload. [Open a Broadcom Support case and reference KB 458639](https://knowledge.broadcom.com/external/article/142884) [Restore online depot connectivity (KB 443216)](https://knowledge.broadcom.com/external/article/443216) · [Configure proxy trust (KB 442978)](https://knowledge.broadcom.com/external/article/442978) · [Renew an offline depot certificate (KB 467067)](https://knowledge.broadcom.com/external/article/467067)

#### VCF Fleet Manager Backups

* **Source environments:** VCF 9.0
* **Purpose:** Checks that Fleet Manager, VCF Automation and VCF Identity Broker each have a scheduled backup enabled and a backup location configured. A disabled schedule or missing location warns that application-level backup is not configured. An unreadable location or failed latest backup fails. A backup older than 48 hours or unverified backup history warns. Fleet Manager reports its last backup directly. VCF Upgrade PreCheck evaluates the bounded Fleet request history for Automation and Identity Broker.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** For the Management Node on VCF Operations 9.0.0.0 or 9.0.1.0, use an image-based backup stored outside the appliance. For other builds, open a Broadcom Support case with the installed build and recovery scenario. Confirm the supported backup and restore procedure before relying on the backup. Configure native SFTP backups for VCF Automation and VCF Identity Broker. Confirm that you can retrieve a current backup with the source offline and test an isolated restore. [Management Node backup guidance (KB 420088)](https://knowledge.broadcom.com/external/article/420088) · [Configure SFTP backups (KB 455965)](https://knowledge.broadcom.com/external/article/455965)
* **Notes:** Runs once per VCF 9.0 environment. Backup server credentials and passphrases are excluded from reports.

##### Restore points and recovery test

The check probes the configured repository TCP port from the VCF Upgrade PreCheck host and requests Fleet's live SFTP status check for deployed Automation and Identity Broker components when their environment IDs, enabled schedules, and valid backup location are available. An unreachable TCP endpoint warns; a failed live SFTP check fails the component. Management Node has no equivalent live SFTP probe in this check. TCP connectivity alone does not establish authentication, file access, or appliance-to-repository connectivity.

The VCF 9.0 Fleet API specifications used by this check provide backup status and request history, but no restore-point listing. A passing result does not verify retained backup files, a complete incremental chain, decryption, or a successful restore. Recovery readiness requires the following operator-run test for each deployed component:

1. Record the component, installed version/build, recovery owner, recovery point objective (RPO), and recovery time objective (RTO). Select the release-specific Broadcom recovery procedure and an isolated recovery environment that meets its prerequisites. Keep recovery identities and networking isolated from production; arrange local administrator access if SSO will be unavailable.
2. Verify the actual recovery source. For Automation and Identity Broker, use an authorized repository account to list retained SFTP backup sets; record the chosen path, UTC backup time, size, and required full/incremental dependencies. Confirm the set meets the RPO and is readable from the recovery environment with the required credentials and encryption passphrase. Record secret references, never secret values.
3. Verify Management Node protection separately. Identify a completed recovery point, its repository and retention, and whether the recovery environment can reach it. For VCF Operations 9.0.0.0/9.0.1.0, [KB 420088](https://knowledge.broadcom.com/external/article/420088/management-node-backups-are-stored-local.html) explains that Management Node ad-hoc backups remain local and directs operators to image-based backup. A successful local backup is insufficient evidence of external protection.
4. Restore the selected recovery point using the procedure for that component and release. Use supported backup/restore for Automation and Identity Broker; [KB 403412](https://knowledge.broadcom.com/external/article/403412/snapshot-management-options-removed-from.html) explains their snapshot restrictions. Follow required inventory reconciliation and identity steps; [KB 436356](https://knowledge.broadcom.com/external/article/436356/restore-and-failover-of-vcf-identity-bro.html) describes VCF 9.0.x Identity Broker recovery and must not be applied to VCF 9.1.
5. Validate service health, administrator login, recovered configuration, Fleet inventory, and component integrations. For Automation, validate a representative nonproduction workflow; for Identity Broker, validate SSO to a test relying service. Measure recovery duration and recovered data age against RTO/RPO. Record cleanup and production isolation checks.
6. Retain a recovery test record with the component/build, backup path or image recovery-point ID, backup and test UTC timestamps, repository access evidence and source host, procedure link/revision, restore task/log references, validation results, measured RPO/RTO, owner, outcome, and next test date. Mark recovery as unverified until an actual restore and its validation succeed. Rerun after material backup, repository, credential, or release changes according to the recovery policy.

#### VCF Fleet Manager Component Inventory

* **Source environments:** VCF 9.0
* **Purpose:** Lists the managed component names, versions, and DNS addresses returned by the public Fleet Manager 9.0 environments API. This is an inventory snapshot, not a health or compatibility assessment. An unavailable or unusable inventory response reports Error. Missing, malformed or duplicate environment/product identities cannot become an empty successful inventory; product types may repeat under different owning environments.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:** Runs once per VCF 9.0 environment. Only component identity fields are included in reports.

#### VCF Fleet Manager Failed and Duplicate Components

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Fails when Fleet Manager reports a component in a failed state, or when a product type repeats within an environment or repeats with the same FQDN across environments. Each finding lists the component name, component ID and last state change.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Runs once per VCF 9.0 environment. Fleet Manager reports no state-change time, so the date is the update time of the request that produced the component, and shows Not reported when that request has aged out of the request history. Fleet Manager does not expose imported components that can no longer be upgraded or components deployed with an incorrect FQDN, so investigate those separately. Remediation: on VCF 9.0 delete the impacted component in Fleet Management ([KB 419586](https://knowledge.broadcom.com/external/article/419586/deletion-of-failed-vcf-operations-for-lo.html)); if Delete is greyed out, retry the failed deployment task with `skiptask` set to true, and do not delete the task through the Request Controller API. On VCF 9.1 use `cleanup_component.py` per [KB 441333](https://knowledge.broadcom.com/external/article/441333) for duplicate imported 9.0 components, components that can no longer be upgraded, or components deployed with an incorrect FQDN. That script does not support VCF Automation upgrade failures; contact Broadcom Support.

On VCF 9.1, the check compares Automation and Identity Broker registrations within each Fleet or SDDC Lifecycle scope. Review duplicates against active migrations before cleanup. [Review Fleet component cleanup (KB 441333)](https://knowledge.broadcom.com/external/article/441333)

#### VCF Fleet Manager Import Readiness

* **Source environments:** VCF 9.0

For a VCF 9.0 source targeting 9.1, VCF Upgrade PreCheck shows the addresses Fleet Lifecycle uses for import. It checks TCP 9543 for Logs and TCP 443 for the other legacy components from the VCF Upgrade PreCheck runner. Confirm connectivity from SDDC Manager before deployment. Verify SSH and sudo access for the Automation and Identity Broker import user. [Reset the import user password (KB 424323)](https://knowledge.broadcom.com/external/article/424323)

To verify Networks and Logs API sign-in, pass a hashtable of import endpoints and session-only credentials to the PowerShell scan with `-ImportCredentialByEndpoint`. After deployment, pass the check rows to `Invoke-VcfUpgradePrecheckFleet91Evidence -ExpectedComponent` to compare them with Fleet registrations. [Resolve failed imports (KB 441858)](https://knowledge.broadcom.com/external/article/441858)

With one selected SDDC Manager and its guest credential, the check also probes Networks and Logs from that appliance. The result identifies the probe source and its system trust. Review the native task for the import service’s authentication and trust verdict.

To review an exact saved SDDC Lifecycle import task, run `Invoke-VcfUpgradePrecheckFleet91Evidence` with its HTTPS origin, `-ImportTaskId`, and `-ImportTaskService sddc-lcm`. The result distinguishes reported credential rejection, certificate validation failure, and missing endpoint inventory.

If the Networks certificate lacks the platform IP, replace it with a certificate that includes an IP-address subject alternative name (SAN). If the check flags a Logs build, check for primary-node restarts. [Replace the Networks certificate (KB 440459)](https://knowledge.broadcom.com/external/article/440459) · [Resolve Logs node restarts (KB 439198)](https://knowledge.broadcom.com/external/article/439198)

### SDDC Manager

#### SDDC Manager Update Precheck Path

* **Source environments:** VCF 9.1

Checks the update paths from SDDC Manager 9.1.0.0400 to 9.1.1.0.25713928 and from 9.1.1.0.25713928 to 9.1.1.0200.25801071. The check reports what the manager lists and warns when it cannot verify the target.

In VCF Operations, open **Build > Lifecycle > VCF Instances** and select your instance and domain. Under **Upgrades**, choose the plan for your target release.

- **9.1.1.0**. Choose **Plan Domain Upgrade** or **Plan Component Upgrade**. [Plan the SDDC Manager upgrade to 9.1.1.0 (KB 455225)](https://knowledge.broadcom.com/external/article/455225)
- **9.1.1.0200**. Choose **Plan Component Upgrade** and select **SDDC Manager**. [Plan the SDDC Manager patch to 9.1.1.0200 (KB 459815)](https://knowledge.broadcom.com/external/article/459815)

Submit the plan, then select **Run Prechecks** under **Upgrades**.

For 9.1.1 EP1 targeting 9.1.2.0 build 25936686, the shortcut can fail because it uses the full build number as the manifest release key. The report shows whether the active manifest contains both the release key and the SDDC Manager build.

Run prechecks from the management domain in VCF Operations.

1. Open **Build > Lifecycle > Upgrades > VCF Instances**.
2. Expand your instance, select its management domain, and choose **Upgrades > Run Prechecks**.
3. Once the prechecks pass, choose **Plan Domain Upgrade** or **Plan Component Upgrade** on that page.

[Troubleshoot the SDDC Manager compatibility precheck (KB 464005)](https://knowledge.broadcom.com/external/article/464005)

The saved-precheck review distinguishes a missing manifest release from a build-key lookup error for the documented 9.1.1.0 and 9.1.2.0 targets. [Review the 9.1.1.0 manifest lookup issue (KB 458864)](https://knowledge.broadcom.com/external/article/458864)

Use `Get-VcfUpgradePrecheckSddcSavedPrecheck` with the owning SDDC Manager connection, upgrade ID, and saved precheck ID to review an interoperability rejection. Verify the reported product versions in the Broadcom Product Interoperability Matrix. If the matrix lists them as compatible, ask Broadcom Support for the compatibility data refresh procedure. [Open a Broadcom Support case and reference KB 433069](https://knowledge.broadcom.com/external/article/142884)

#### Domain Upgrade Planning Readiness

* **Source environments:** VCF 9.1

VCF Upgrade PreCheck checks upgrade eligibility for each selected management or workload domain. It flags a blocking draft or a native inactive-inventory reason in that domain or a domain that shares its NSX instance. If SDDC Manager provides too little eligibility information, VCF Upgrade PreCheck warns.

If SDDC Manager rejects an exact product version pair for the selected destination, verify that pair in the Broadcom Product Interoperability Matrix. Ask Broadcom Support for the refresh procedure if the matrix lists the pair as compatible. [Open a Broadcom Support case and reference KB 433069](https://knowledge.broadcom.com/external/article/142884)

In SDDC Manager, open **Plan Domain Upgrade** for the domain that owns the draft. Use the draft domain ID in the report when available. Cancel the plan if it’s abandoned, then rerun VCF Upgrade PreCheck. If cancellation fails or both plan controls are disabled, confirm no upgrade is active and contact Broadcom Support. [Review disabled plan controls (KB 443928)](https://knowledge.broadcom.com/external/article/443928/the-editcancel-plan-option-is-grayed-out.html) [Resolve an incomplete draft upgrade plan (KB 447646)](https://knowledge.broadcom.com/external/article/447646/vcenter-upgrade-option-grayed-out-in-sdd.html)

If SDDC Manager reports inactive inventory, run the VCF Diagnostic Tool for SDDC Manager to locate the affected component. Check its health in the owning product. If the product is healthy and SDDC Manager still reports an error, open a Broadcom Support case to reconcile inventory. Then retry upgrade planning. [Investigate inactive domain inventory (KB 451446)](https://knowledge.broadcom.com/external/article/451446) · [Verify the NSX Edge cluster status (KB 452708)](https://knowledge.broadcom.com/external/article/452708)

#### SDDC Manager Guest Disk Reporting

* **Source environments:** VCF 9.1

Before patching SDDC Manager 9.1.1.0 to 9.1.1.0200, VCF Upgrade PreCheck verifies that VMware Tools is running. It checks disk entries for `/`, `/data`, `/opt/vmware/vcf`, and `/var/log/vmware`. VCF Upgrade PreCheck needs access to the management vCenter and must be able to identify the appliance VM there. It reads vCenter inventory without guest credentials.

Open the SDDC Manager VM in vCenter and check the VMware Tools status. If Tools is running and disk entries are still missing, follow the restore procedure. Rerun VCF Upgrade PreCheck before retrying the patch. [Restore VMware Tools disk reporting (KB 459691)](https://knowledge.broadcom.com/external/article/459691/error-triggering-sddc-manager-upgrade-bu.html)

When the registered SDDC Manager IP identifies the appliance VM, the check compares its VMware Tools guest DNS name with the registered fully qualified domain name (FQDN). If the report shows a mismatch, use the registered name to correct the appliance hostname. Refresh VMware Tools guest information, then repeat the patch validation in SDDC Manager. [Correct the SDDC Manager guest hostname (KB 445062)](https://knowledge.broadcom.com/external/article/445062)

#### Domain Stale Upgrade Target

* **Source environments:** VCF 9.1

When SDDC Manager retains a target older than the installed release, its lifecycle service cannot calculate a valid upgrade path. The check fails for a stale management-domain target, warns for a stale workload-domain target, and reports an error when it cannot verify the releases. [How a stale target affects upgrade planning (KB 434258)](https://knowledge.broadcom.com/external/article/434258/vcf-domain-upgrade-fails-with-error-targ.html)

In VCF 9.1, this can disable the management domain upgrade actions for vCenter and NSX. It can also disable **Edit Plan** and **Cancel Plan**. [Affected management domain upgrade actions (KB 444168)](https://knowledge.broadcom.com/external/article/444168/management-domain-upgrade-option-for-vc.html)

Use the domain ID in the finding to confirm the saved release. If the target is stale, follow the reset procedure and check that SDDC Manager enables the upgrade actions. [Clear a stale management domain target (KB 444168)](https://knowledge.broadcom.com/external/article/444168/management-domain-upgrade-option-for-vc.html)

For a workload-domain warning, confirm the domain ID and the two VCF releases. Follow the workload domain reset procedure if that saved release is stale, then run upgrade planning again to confirm the domain is eligible. [Clear a stale workload domain target (KB 434258)](https://knowledge.broadcom.com/external/article/434258)

#### SDDC Manager and vCenter Host Membership

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Compares each selected domain’s managed cluster hosts with its owning vCenter inventory. An ACTIVE manager host missing from vCenter, or a vCenter host missing from its manager cluster, fails.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** VCF 9.0 only. Uses exact domain and cluster references, with case-insensitive hostnames. Known nonactive manager-only hosts are excluded.

  Missing or unknown configuration states, incomplete inventory, or ambiguous identities report Error; independent failures remain visible. Uses read-only API inventory without GuestOS credentials. This check does not assess version drift or synchronize inventory.
* **Remediation:** Review each host’s intended cluster and ownership. Reconcile differences through supported SDDC Manager and vCenter host workflows, then rerun. Restore API access for incomplete evidence. For unresolved differences, [open a Broadcom Support case](https://knowledge.broadcom.com/external/article/142884) with the reported domain and cluster identities.

#### VCF Core Component Upgrade Path

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Validates the installed release of each core component (SDDC Manager, vCenter, ESX and NSX) against the resolved target release in the shipped Broadcom Product Interoperability Matrix. Reports once per SDDC Manager domain, with components grouped by installed release and ESX hosts listed under their cluster. Incompatible pairs fail and name the component, its targets and the minimum compatible release. Inventory or assessment errors report Error. If only unreachable ESX hosts remain unverified, the domain reports Warning and names the hosts to check in ESX Host Connectivity.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Reads installed releases through read-only APIs. NSX releases come from SDDC Manager. The management domain can also show unassigned ESX hosts from SDDC Manager inventory. These hosts are outside the report header’s vCenter inventory count. VxRail-managed hosts are outside the check scope.
* **Remediation:** Upgrade each named component to the minimum compatible release, or choose a different target release. Verify the exact installed and target releases in the [Broadcom Product Interoperability Matrix](https://interopmatrix.broadcom.com/Upgrade) and choose supported intermediate upgrades. Restore API access if an installed release could not be read.

#### VCF 9.1 Upgrade Sequence

* **Source environments:** VCF 5.2, VCF 9.0

VCF Upgrade PreCheck compares live Operations, SDDC Manager, and management vCenter releases. It fails when those releases show that Operations or SDDC Manager is behind a component that depends on it. The report also shows SDDC Manager inventory for vCenter, NSX Manager, and ESX in the assessed domains. Review the ESX rows for mixed releases within a cluster. Manager inventory can lag the running release.

If the VCF 5.2 scan has no configured Operations integration and SDDC Manager and management vCenter are still on earlier releases, the check records **Skipped** with **Confirm Operations deployment**. Confirm whether Aria Operations is deployed. Verify the upgrade path if it is present, or plan to deploy VCF Operations 9.1 if it is absent. Without Aria Suite Lifecycle inventory, confirm other Aria components separately. [Review the VCF 9.1 upgrade order](https://knowledge.broadcom.com/external/article/440630) · [Resolve upgrade order and version skew](https://knowledge.broadcom.com/external/article/440407)

For a resolved VCF 9.1.2 destination from VCF 5.2.x or 9.0.x, the check shows the Operations release required before SDDC Manager. For an environment already on 9.1, use `Invoke-VcfUpgradePrecheckFleet91Evidence -PlanId` to review a saved plan. It shows the patch order when a component on 9.1.0.x or 9.1.1.x has a 9.1.2 destination. Patch Fleet Lifecycle first. Patch VCF Operations on its own if included, and wait for any software depot patch to finish before patching other components. The guidance also covers the 9.1.0.x dependencies for Identity Broker, Salt RaaS, and the Migration Service Engine. [Review the VCF 9.1.2 patch order](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/release-notes/vmware-cloud-foundation-9-1-2-0-release-notes.html)

#### VCF 9 Cluster Resource Utilization

* **Source environments:** VCF 9.0
* **Purpose:** Checks CPU, memory, and storage utilization for every cluster returned by each VCF 9.0 SDDC Manager. CPU and memory at or above 75% and storage at or above 65% warn. Missing, invalid, or non-finite capacity measurements or an unavailable API report Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Reads complete cluster and domain lists once per configured SDDC Manager. Conflicting inventory totals report Error. Uses read-only APIs without vCenter credentials.

#### SDDC Manager Async-Patch Upgrade History

* **Source environments:** VCF 5.2
* **Purpose:** This check verifies SDDC Manager's appliance logs for any record of an out-of-band async-patch having been applied, flagging it so it can be reviewed with Broadcom support before proceeding with the upgrade.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** If the log directory contains no history files, verify patch history in SDDC Manager and compare installed component builds with the intended target release. If history entries are present, review them with Broadcom Support.

#### Hotfix Version Alias Coverage

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Checks whether the vCenter, ESX, and NSX Manager builds recorded in SDDC Manager match the current bill of materials (BOM) or a registered version alias. On supported releases it also compares the recorded builds with the versions found on the components.
* **Blocks upgrade?** Yes, when a recorded build matches neither the BOM nor an alias. An observed version difference alone is advisory.
* **Informational only check?** No
* **Scope:** Observed-version comparisons run on VCF 9 and verified VCF 5.2.0–5.2.5 releases. Other or unverified VCF 5 releases use alias coverage only. Selecting the management domain includes all domains managed by that SDDC Manager. Selecting a workload domain includes that domain and domains sharing its NSX cluster. Unassigned hosts are included in management or all-domain scope and have no domain BOM. VxRail Manager version observations are limited to the verified VCF 5.2.0–5.2.5 profile.
* **Results:** Compare **ManagerVersion** with **ActualVersion**, including the full builds. A registered alias can cover the recorded build. An observed difference remains visible. A matching version passes. A confirmed difference that requires synchronization warns, and a verified exemption reports Skipped. A confirmed difference for an unassigned host warns. Missing, ambiguous, or unsupported version evidence, or an unverified exemption, reports Error. The report retains verified findings alongside collection errors.
* **Exemptions:** Where available, the check can reuse an existing SDDC Manager appliance credential to verify native exemption evidence without prompting for a root password. Native decisions use the target configured for the domain in SDDC Manager. An exemption applies to the reported component and version. Confirm compatibility with the planned upgrade target separately. Automatic exemption collection has limited live validation. Live VxRail appliance version reads remain unverified.
* **Remediation:** Review uncovered builds and resolve version aliases using [KB 330354](https://knowledge.broadcom.com/external/article/330354). Investigate observed differences before reconciling inventory. On VCF 5.2, review inventory version synchronization failures and follow [KB 311975](https://knowledge.broadcom.com/external/article/311975/how-to-modify-inventory-version-synchron.html) if the schedule conflicts with other operations. Rerun the check after correcting the issue.

#### Management Domain Resource Utilization

* **Source environments:** VCF 5.2
* **Purpose:** Validates that you have sufficient resources in your primary cluster in the Management (MGMT) workload domain for a VCF 9.1.1 upgrade.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Warning threshold:** 20% or less free CPU, memory, or storage capacity.

#### SDDC Manager Appliance Disk Space

* **Source environments:** VCF 5.2
* **Purpose:** Reports free and used space per SDDC Manager filesystem and evaluates reported upgrade-precheck mounts against the free-space limits below.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * This check uses `Invoke-VMScript` to inspect the file system on the SDDC Manager appliance.
  * A failed SDDC Manager upgrade precheck despite adequate measured free space may indicate stale runtime cache; see [KB 439946](https://knowledge.broadcom.com/external/article/439946/precheck-fails-sddc-diskspace-where-ther.html).

#### SDDC Manager Filesystem Usage (VCF 9.0)

* **Source environments:** VCF 9.0
* **Purpose:** Reports current free space and utilization for each configured SDDC Manager appliance through the public VCF Operations resource and latest stats APIs, using the same upgrade-precheck limits as the VCF 5.2 check.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Requires a unique VM name in the Operations inventory and current guest filesystem metrics. Missing or ambiguous VM inventory and unavailable metrics report Error. The check does not require an appliance root password. Adequate free space does not rule out the stale SDDC Manager precheck cache described in [KB 439946](https://knowledge.broadcom.com/external/article/439946/precheck-fails-sddc-diskspace-where-ther.html).

This check also assesses whether `/` fits in `/storage/alt_root`, because upgrade copies `/` to that partition (matching the pinned VCF 9.0.2 provider). Data used on `/` **must be less than or equal to the total capacity of `/storage/alt_root`**; equal values pass. Free space on `/storage/alt_root` is not the comparison. If it fails, remove unneeded data from `/` until it fits, then rerun the check.

A second table, **Fits in /storage/alt_root**, shows the `/` usage, the `/storage/alt_root` capacity, and the verdict. The verdict contributes to the overall result without another API query. Comparison uses the original metric values before display rounding.

The `/storage/alt_root` evidence must identify both mounts uniquely and use one observation timestamp. VCF Upgrade PreCheck requires samples no older than 15 minutes and no more than 60 seconds in the future; these are telemetry validation limits, not VCF capacity thresholds. Missing, duplicate, stale, or inconsistent evidence reports **Error**.

A known free-space or alt-root fit failure retains **Fail** precedence. This extension applies to the VCF 9.0 check; the VCF 5.2 disk check retains its existing scope.

Both checks evaluate the reported mounts against the SDDC Manager upgrade assessment's free-space thresholds. Values at or below the lower limit report **Fail**; values above the lower limit and below green report **Warning**; values at or above green report **Pass**. Other reported mounts remain visible without an invented threshold.

| Mount | Fail at or below | Pass at or above |
|---|---:|---:|
| `/` | 3 GiB | 6 GiB |
| `/data` | 1 GiB | 2 GiB |
| `/var/log/vmware` | 10 GiB | 20 GiB |
| `/opt/vmware/vcf` | 10 GiB | 20 GiB |
| `/nfs/vmware/vcf/nfs-mount` | 50 GiB | 110 GiB |

#### SDDC Manager Certificate Expiration

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks the SDDC Manager certificate listed in the management domain resource certificate inventory. Certificates with 30 whole days or fewer remaining fail; certificates above 30 whole days through the configured warning period (45 days by default) warn.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Runs for VCF 5.2 and separately for each VCF 9.0 SDDC Manager. The check reports an error if the certificate or a usable expiration date cannot be retrieved. Its result lists the resource name, expiry date, and days remaining. For VCF 9.0, configured Operations credentials also allow a read-only renewal lookup.

  Automatic renewal, renewal state and the last reported outcome appear only when the owning domain, active HTTPS certificate SHA-256 fingerprint, and expiration date match. Unavailable or ambiguous renewal evidence remains Unknown. Enabled renewal does not suppress expiration findings; a verified renewal failure warns even outside the expiration warning period.

#### SDDC Manager Depot Account Status

* **Source environments:** VCF 5.2
* **Purpose:** Verifies both the online and offline software depot accounts are configured and actively connected. If one is improperly configured, it relays the reason why.
* **Blocks upgrade?** Yes
* **Informational only check?** No

#### SDDC Manager Failed Tasks

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks SDDC Manager's most recent tasks for any with a `Failed` status, rolling up repeated occurrences by task name (with counts and timestamps) and their failing sub-tasks, so operators can spot and resolve underlying issues before upgrading.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Review failed tasks before proceeding.
  * The check rolls up repeated occurrences of failed tasks to improve the signal-to-noise ratio.

#### SDDC Manager Backup Status

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Confirms that scheduled SDDC Manager backups are enabled, the backup destination is separate from SDDC Manager, and the latest backup is recent, so a current backup exists before an upgrade.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * The latest completed backup task passes within 24 hours, warns between 24 and 48 hours, and fails when older or failed.
  * SDDC Manager has no backup history API, so the check reads backup tasks from its task history. No backup task on record warns.
  * Disabled or missing scheduling fails. An unconfigured backup location or a destination that matches the current SDDC Manager by hostname or IP address warns. An unresolved destination fails.

#### SDDC Manager Health Summary

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks direct service status and runs SDDC Manager health-summary collection for 11 categories and reports collection and category task status on VCF 5.2 and VCF 9.0. Failed category tasks fail the check. Collection still reporting IN_PROGRESS or PENDING when monitoring stops warns, as does successful collection with incomplete category status. Missing or unrecognized task status remains Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Execution:** Selected collection starts before independent checks and its result is gathered afterward. Domain scans start it during discovery and collect the result after the domain checks. Task IDs and direct service evidence survive supervised process recycling, separately for each manager. Overlapping work counts against the original wait budget; final collection always refreshes status once. Canceling the local scan does not cancel the SDDC Manager task.
* **Direct service health:** Reads the owning manager's public GET /v1/vcf-services API once. COMMON_SERVICES, LCM, OPERATIONS_MANAGER, DOMAIN_MANAGER and SDDC_MANAGER_UI must each report UP. DOWN is Fail; missing or duplicate services/identities, malformed or unrecognized state and incomplete response metadata report Error. Verified failures retain precedence over independent errors.
* **Evidence:** Direct service rows show service name, ID and reported state alongside collection and category rows. Successful collection does not substitute for healthy services. The service read performs no service actions; the existing health-summary workflow still starts or attaches to a collection task.

  The check retains its advisory catalog classification. These are API-reported inventory states, not independent process or endpoint probes.
* **Notes:**
  * Retrieve the generated health report archive from `/var/log/vmware/vcf/sddc-support` and review its itemized DNS, NTP, certificate, password, service, storage, connectivity, compute, hardware compatibility, general, and version findings. Successful collection alone does not confirm that these findings are healthy.
  * Category task status is included when available. The check does not download the report archive.
  * Health-summary requests preserve the active-workflow guard and SSH known-host verification. If a health collection is already running, the check monitors that task without starting another.

#### SDDC Manager HCL Database Freshness

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Checks SDDC Manager's local HCL database through `GET /v1/vsan-hcl/attributes`, using the same native warning/error age flags as VCF.
* **Blocks upgrade?** Yes, for Fail.
* **Informational only check?** No
* **Results:** Native warning/error flags both false pass; warning alone warns; both true fail. An explicit `isLocalDataMissing=true` fails. Missing or contradictory flags, and missing, malformed, or future local publication timestamps, report **Error**.
* **Evidence:** The API's `localDataTimestamp` is Unix time in **seconds**. Its UTC publication time and age accompany the native flags. The verdict uses the product's effective HCL age thresholds, rather than substituting manifest thresholds.

  Newer-data availability and a previous update-error indicator are informational; raw update diagnostics are excluded from reports. An offline depot does not by itself invalidate usable local data.
* **Scope:** VCF 5.2 and VCF 9.0, with one read-only request bound to each saved manager's SDK connection and instance labels. No root credentials or HCL download/configuration changes are required. This is separate from VCF Upgrade PreCheck's bundled vSAN HCL feed and hardware compliance: updating that feed does not update SDDC Manager's database.
* **Action:** Refresh the manager database using [Broadcom HCL download/upload guidance](https://knowledge.broadcom.com/external/article/373209/downloadupload-hcl-data-for-vcf.html), then rerun this check. Updating vCenter alone does not refresh the manager database.


#### SDDC Manager LCM Manifest Polling

* **Source environments:** VCF 5.2
* **Purpose:** Verifies that SDDC Manager's LCM manifest polling setting (lcm.core.enableManifestPolling) is enabled, which is required for LCM to display all available download bundles.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * This check uses `Invoke-VMScript` to inspect configuration files on the SDDC Manager VM using its root credentials.
  * Comments do not count as active settings. The check warns when the active setting is missing, invalid, disabled, or conflicting.

* **Related check:** **SDDC Manager Manifest Target Release** confirms the active manifest lists the selected target. Enabled polling alone does not prove the manifest is current.

#### Disconnected SDDC Manager Service Accounts

* **Source environments:** VCF 5.2
* **Collection:** Matches SERVICE credential inventory by credential ID against the native connectivity cache (`/v1/credentials/ui?includeExpiryOnly=true`). The regular UI inventory excludes service accounts on newer managers. Unresolved rows explain missing credential IDs, missing cache records, duplicate records, or unavailable connectivity status.

  SDDC Manager can manage and rotate a service account (such as an NSX SSO account) without recording its connectivity. Absent records report Warning with connectivity unverified; missing IDs, duplicate records and unknown cached statuses remain Error.
* **Purpose:** Identifies SDDC Manager service accounts with a connectivity status of ERROR and reports their credential type, username, and connectivity state. Absent cache records warn; unknown cached connectivity reports Error.
* **Blocks upgrade?** Confirmed disconnections Fail and collection Errors block; absent cache evidence warns for review.
* **Informational only check?** No
* **Remediation:** Restore connectivity for the listed service accounts by following [KB 327195](https://knowledge.broadcom.com/external/article?articleId=327195). For absent cache records, verify the account consumer and connectivity in that service; do not reset credentials solely because a cache record is absent.

#### SDDC Manager Credential Connectivity

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Reports the connectivity SDDC Manager last recorded for credentials it manages in VCF 9.
* **Blocks upgrade?** A cached ERROR blocks for assessed accounts. Unknown or missing connectivity warns for review. Unconfirmed NSX-owned service accounts show as Not validated. The manager’s last sign-in result is independent of the host’s current vCenter connectivity.
* **Informational only check?** No
* **Collection:** Reads the managed account inventory and connectivity cache in two bulk requests and matches them by credential ID. Cached service-account results are included when the inventory view omits them.
* **Notes:** The check attempts no sign-ins and retrieves no passwords. The cached status can lag a recent password change.
* **Remediation:** Review affected accounts in VCF Operations under **Fleet Management > Passwords**. Confirm the stored credential and remediate disconnected accounts as needed. Rerun the check once SDDC Manager refreshes connectivity. See [Broadcom KB 412269](https://knowledge.broadcom.com/external/article/412269).

For a failed NSX Manager API service-account sign-in, verify the account in Fleet Management > Passwords. A conflicting cache record leaves sign-in unverified. Use the lockout procedure when SDDC Manager explicitly reports a lockout for the account. [Restore service-account connectivity (KB 430558)](https://knowledge.broadcom.com/external/article/430558) · [Recover a locked service account (KB 449684)](https://knowledge.broadcom.com/external/article/449684)

#### SDDC Manager Platform Lock Table

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Reads SDDC Manager platform locks. VCF 9.0 warns when locks are present so users can correlate them with running or pending workflows; confirmed empty inventory passes. Missing, malformed, duplicate or incomplete evidence reports Error. VCF 5.2 retains its legacy Fail verdict for populated tables.
* **Blocks upgrade?** A VCF 9.0 lock-presence Warning requires review. Collection Error leaves readiness unverified; legacy VCF 5.2 Fail blocks.
* **Informational only check?** No
* **Notes:** Uses the owning manager's root credential and VMware Tools. The VCF 9.0 query runs in a read-only PostgreSQL session and returns up to 1,000 verified lock IDs/types. Existing rows require workflow correlation before staleness can be established. For persistent locks after workflows finish, have Broadcom Support verify the condition and backup prerequisites in [KB 439473](https://knowledge.broadcom.com/external/article/439473/sddc-manager-health-check-fails-with-res.html) before cleanup.

#### SDDC Manager Local Password Expiration

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Checks the manager appliance's local `root`, `vcf`, and `backup` password lifetimes. Complements root login validation, service-account connectivity, password complexity, and expiration checks for other appliances.
* **Blocks upgrade?** Yes, for expired or forced-change passwords.
* **Informational only check?** No
* **Results:** **Fail** when whole calendar days remaining are negative or `chage` reports that the password must be changed. **Warning** from **0 through 30 days**, including equality at both boundaries. **Pass** above 30 days. Verified non-expiring passwords warn in VCF 5.2 and VCF 9.0 scans for VCF 9.1 readiness. [KB 459764](https://knowledge.broadcom.com/external/article/459764)

  Expiration today therefore warns, matching VCF's assessment. The shared **Password** warning setting changes the inclusive warning window from 1 through 365 days; it defaults to 30. Custom native assessment variables are not read.
* **Collection:** Collects read-only `chage -l` output for all three accounts in one VMware Tools guest operation using the manager root credential and `LC_ALL=C`. Validates the guest hostname and reads the appliance calendar date before and after collection. It uses that date rather than the scan computer's date or time zone, and reports Fail if collection crosses midnight.

  Rows show the account, password state, expiration date, signed days remaining, and effective warning threshold. No password, hash, or shadow-file contents are collected.
* **Evidence errors:** Missing, duplicate, or unparseable fields and wrong-appliance evidence report **Fail**. A configured maximum password age alone cannot prove the remaining lifetime. Guest authentication failure can prevent reading expiration; it reports a credential/collection error rather than inferring that the password is expired. Account expiration, lock state, and password complexity are separate conditions.
* **Requirements:** VCF 5.2 or VCF 9.0 with Component GuestOS-based checks enabled, SDDC Manager root credentials, VMware Tools through the management vCenter, and appliance `chage`, `date`, and `hostname` commands. No direct SSH session is needed. VCF 9 dispatch uses the session-only manager RootCredential; live-appliance validation remains pending.
* **Remediation:** Change expired or forced-change passwords through the supported SDDC Manager procedure. Configure a finite lifetime for any non-expiring account and rerun the check. The scan does not change passwords or expiration policy.

#### SDDC Manager Trust Store and Known Hosts Health

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Reads the native trust-store and SSH known-hosts health verdicts in one guest operation and reports them as separate findings. Complements Certificate Expiration and Health Summary without starting another assessment.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Results:** Both findings must explicitly report `SUCCESS` with empty failure lists to Pass. Trust-store `PERMISSIONS_FAILURE` or `PASSWORD_FAILURE`, and known-hosts `PERMISSIONS_FAILURE`, report **Fail** with the affected paths. Unavailable endpoints, unknown statuses, missing or duplicate findings, and inconsistent evidence also report **Fail**. The check shows both rows when it can evaluate them.
* **Native scope:** Trust-store health checks owner read/write permissions and whether the configured stores open with their configured passwords. Known-hosts health checks owner read/write permissions on the configured files and directory. This does not establish certificate expiration, certificate-chain validity, remote SSH host-key agreement, or SSH reachability.
* **Collection and requirements:** VCF 5.2 or 9.0, guest OS checks enabled, SDDC Manager root credentials, VMware Tools through the management vCenter, and appliance Python 3. Uses fixed local GET requests to commonsvcs on port 7100: `/appliancemanager/trustStore/health` and `/appliancemanager/ssh/knownHosts/health`. Each request has a 10-second socket timeout and a bounded response; redirects are not followed.
* **Remediation:** Investigate the named paths' product-managed permissions or trust-store/password consistency. Use Broadcom Support for repair guidance; the scan does not regenerate certificates or accept changed host keys.

#### SDDC Manager Bundle Repository Access

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Collects read-only evidence for the configured LCM repository mount and the running LCM service account's directory permissions. Complements Appliance Disk Space, depot-account status, and the native pre-upgrade assessment.
* **Blocks upgrade?** Yes, for proven faults.
* **Informational only check?** No
* **Results:** A read/write repository mount with read, write and directory-search permissions for the running LCM account reports **Pass**. Missing mounts, read-only filesystems or denied permissions report **Fail**. Missing, ambiguous or inconsistent evidence reports **Error**.
* **Collection:** Resolves `nfs.mount.dir` from the appliance LCM properties and supported environment/JVM/command-line overrides. Checks the exact mount point, including mount and superblock read-only flags; a directory on an ancestor filesystem is insufficient. The directory name does not require an NFS filesystem type. Permission probes use the running LCM process's UID, GID, and supplementary groups, rather than root's access.
* **Evidence limits:** Rejects ambiguous configuration sources, unsupported Spring config/profile overrides or escaped property values, configuration newer than the running service, changed process credentials, and a different mount namespace or security context.
* **Requirements:** VCF 5.2 or VCF 9.0 with Component GuestOS-based checks enabled, SDDC Manager root credentials, VMware Tools guest operations through its management vCenter, appliance Python 3, systemd, and procfs. The check uses the existing credential flow. VCF 9 dispatch is enabled with session-only manager `RootCredential`; live browser collection and export have been verified at both owning managers.

#### SDDC Manager Bundle Download Status

* **Source environments:** VCF 5.2
* **Purpose:** Finds SDDC Manager bundles whose download status is not `SUCCESS`, such as `FAILED` or `PENDING` after an interrupted download. These bundles can stop SDDC Manager from loading upgrade bundles, so resolve them before you upgrade.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Remediation:** Follow [KB 441889](https://knowledge.broadcom.com/external/article/441889) to clean up the listed bundles. Clean them up immediately if an upgrade shows the "LcmException - LCM crashed during bundle download" banner.
* **Notes:** Uses `psql` on the SDDC Manager VM with its root credentials.

#### SDDC Manager Pre-Upgrade Check-Set Assessment

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Runs the SDDC Manager check-set for General Upgrade Readiness without selecting a target release. Critical validation rows and Critical summary counts both cause Fail. When SDDC Manager supplies an action for a validation, the report shows it on that validation's row.
* **Blocks upgrade?** VCF Upgrade PreCheck reports these assessment failures as non-blocking. SDDC Manager can enforce the same underlying conditions during planning and commit prechecks for the selected upgrade.
* **Informational only check?** No
* **Notes:** Available for VCF 5.2 and VCF 9.0 and included in recommended scans for supported environments. It runs the allowlisted SDDC Manager upgrade check-set. The NSX check-set resets and rewrites the NSX upgrade plan, the vCenter check-set enables SSH on the vCenter appliance, and the cluster check-set runs host-level validators that have not been reviewed as read-only, so none of them is started. The result detail names each check-set that was not started, and the check skips when no allowed check-set applies. A successfully completed collection can still contain readiness failures.
* **Assessment side effects.** Starting the assessment creates a task and run record on SDDC Manager. In UPF mode, it can acquire a domain precheck lock. The first run registers the assessment data source.
* **Review findings.** Open the run ID for the reported workload domain in the SDDC Manager **Tasks** tab. Review the warning or failed subtask, follow its remedy, and rerun the native assessment. If the summary gives only a warning count, use the native run to find the individual warnings.
* **Escalate unresolved findings.** If the native task gives no remedy, open a Broadcom Support case with the assessment report, run ID, workload domain, source and target releases, and relevant diagnostics. [VCF Diagnostic Tool for SDDC Manager (KB 314610)](https://knowledge.broadcom.com/external/article/314610)
* **Record approved exceptions.** When an applicable Broadcom KB or Support case authorizes proceeding, record the exact warning, workload domain, upgrade path, and approval reference in the change record. VCF Upgrade PreCheck keeps the native Warning visible. A fresh assessment that clears the finding verifies resolution.

#### SDDC Manager Manifest Target Release

* **Source environments:** VCF 5.2, VCF 9.0
* **Purpose:** Confirms the active SDDC Manager manifest lists an SDDC Manager release in the selected VCF target family, because the manager can only offer an upgrade its manifest contains.
* **Blocks upgrade?** Yes, for a missing target entry.
* **Informational only check?** No
* **Evidence:** Reads `GET /v1/manifests` and takes each release's `SDDC_MANAGER` bill-of-materials version. The first three version segments must match the target; for example, target `9.1.1` matches `9.1.1.0.25713928`. `latest` resolves to the highest release the **VCF Target Release** selector offers.
* **Scope:** VCF 5.2 and VCF 9.0. Both can upgrade directly to VCF 9.1.x. No root credentials or manifest changes are required.
* **Results:** A matching entry passes; a readable manifest without one fails. An unreadable manifest, ambiguous response, or unresolvable target reports Error. The manifest publication date and age appear as background columns and never change the status; an invalid or future date leaves them empty.
* **Action:** Refresh the manager manifest through the supported online or offline workflow, then rerun this check.

#### VCF License Key Expiration

* **Source environments:** VCF 5.2
* **Purpose:**  Fails on any already-expired VCF-managed license key and warns on keys expiring within the configured threshold (default 90 days), listing every key's status and days remaining.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * This data is based on what's known to the local SDDC Manager, rather than the Broadcom licensing portal.

### vCenter

#### VCF 9.1 Password Complexity

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Evaluates passwords available during a scan against observable VCF 9.1 default length and character rules for supported component accounts. The report dialog lists account level findings and credential sources without password values.
* **VCF 9.0 scope:** Uses complete public credential inventory bound to each selected SDDC Manager, plus available entered manager accounts. ESX service accounts use their registered account type and actual username, including custom names. Management-service credentials are outside this scope.

  Withheld passwords remain unavailable, incomplete inventory reports Error, and confirmed character failures remain Fail. No guest operation or credential-expiration refresh is used for this check in VCF 9.0.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Known accounts without credential data appear as informational rows; those added rows do not affect the check status. ESX host findings collapse to a cluster row when every host has the same account status, and stay at host level when statuses differ or coverage is incomplete. ESX dictionary policy evidence requires a unique host match in the owning vCenter. Ambiguous matches leave dictionary enforcement unverified. Unavailable credentials and password history require separate verification. Stored ESX service secrets returned by SDDC Manager may differ from the current host password.

#### Datastore Free Space

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reports each datastore’s free space. Warns when a datastore is inaccessible or falls below its configured minimum: 20% for vSAN and 10% for other datastores by default.
* **Blocks upgrade?** No
* **Informational only check?** No

* **Notes:** The check reads datastore identity and capacity in pages of 100 per vCenter. An empty inventory or failed page reports Error. The report keeps findings from completed pages. Missing, malformed, or conflicting capacity or accessibility evidence reports Fail for the affected datastore. The check compares unrounded percentages and displays four decimal places. It deduplicates identical datastore records by ID.

  VCF 9.0 uses the same saved threshold settings. These policy thresholds do not certify target appliance placement or vSAN reserved capacity; review native vSAN capacity health separately.

#### VMFS Datastore Version and Paths

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks whether each Virtual Machine File System (VMFS) datastore meets the minimum version. Shared datastores appear once per cluster. All Paths Down (APD) and Permanent Device Loss (PDL) fail the check, even when other hosts can access the datastore.
* **Minimum version:** The default is VMFS5. To require VMFS6, open **Advanced Settings** and expand **Storage and memory thresholds**. Set **Minimum VMFS version** to **VMFS6**, then select **Save**.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Inventory coverage.** The check reads datastore mount records from vCenter, including datastores that no longer appear in the cluster’s datastore list. A mounted VMFS datastore that a host reports as inaccessible without a recognized cause reports Error. If an inventory request fails, the report keeps findings from completed batches and identifies the incomplete coverage.
* **Restore storage paths.** If the report shows All Paths Down, restore connectivity at the storage array or fabric. [Troubleshoot All Paths Down (KB 318850)](https://knowledge.broadcom.com/external/article/318850/vcenter-server-alarm-cannot-connect-to-s.html)
* **Migrate to VMFS6.** VMFS6 uses a different metadata layout for 4K alignment. ESX cannot upgrade VMFS5 to VMFS6 in place, online or offline. Move the virtual machines permanently to a new VMFS6 datastore. To reuse the same storage, evacuate the virtual machines and verify the VMFS5 datastore is empty. Unmount it from every host, delete it, and create a VMFS6 datastore. [Migrate a VMFS5 datastore to VMFS6 (KB 316475)](https://knowledge.broadcom.com/external/article/316475)

#### vSphere Component Upgrade Path

* **Source environments:** vSphere 8.x
* **Purpose:** Validates the installed release of the vCenter, each ESX host and, when one is supplied, the NSX Manager against the resolved target release in the shipped Broadcom Product Interoperability Matrix. Reports once for the vCenter, with ESX hosts listed under their cluster.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Standalone vSphere only. Reads installed releases through read-only vCenter and NSX Manager APIs. If only unreachable ESX hosts remain unverified, the check reports Warning and names the affected hosts. Other unreadable releases and unconfirmed pairs report Error.
* **Remediation:** Upgrade each named component to the minimum compatible release, or choose a different target release. Verify the exact installed and target releases in the [Broadcom Product Interoperability Matrix](https://interopmatrix.broadcom.com/Upgrade) and choose supported intermediate upgrades. Restore API access if an installed release could not be read.

#### Host Profile Deprecation

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Warns when a cluster or host on the owning vCenter uses a Host Profile. Host Profiles are deprecated in VCF 9 and vSphere 9 in favor of vSphere Configuration Profiles (VCP).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Uses public vCenter inventory reads with no root or GuestOS access in VCF 5.2, VCF 9.0 and standalone vSphere modes. Reads the owning HostProfileManager list, then fetches each profile's name and attached entities in one batch, then reads the cached per-entity compliance status with the read-only `QueryComplianceStatus` method. The same logic applies to every environment type and upgrade destination. This is separate from the ESX installed image-profile check and does not run compliance or remediation tasks.
* **Evidence and remediation:** The Configuration column shows how each cluster is managed. Clusters pass if they use vSphere Configuration Profiles or have no profile attached. A Host Profile attached to a cluster or any member host triggers a warning. The report also lists direct Host Profile attachments and their cached compliance, which does not affect the result. Incomplete inventory fails the check.

  Migrate host configuration to [vSphere Configuration Profiles (VCP)](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-0/managing-host-and-cluster-lifecycle/using-vsphere-config-profiles-to-manage-host-configuration-at-a-cluster-level.html), then detach and retire the Host Profiles. The check never edits or deletes profiles.

#### Port Mirroring Uplink Traffic

* **Source environments:** VCF 9.0
* **Purpose:** Detects the vCenter 9.1 precheck conditions for disallowed normal uplink traffic and mirror VLAN conflicts with standard distributed port groups.
* **Blocks upgrade?** Yes, when either native condition is present.
* **Informational only check?** No
* **Notes:** VCF 9.0 environments only. Uses existing root/GuestOS access for one bounded, read-only VCDB query per owning vCenter. The VLAN assessment compares session encapsulation VLANs and per-port mirror VLANs with non-uplink standard port groups on the same switch, covering VLAN IDs, PVLAN IDs and inclusive configured trunk ranges.

  Runtime-only trunk ranges are excluded by the native predicate. Each conflict retains switch/session identities, port-group identity and VLAN ID, including separate findings when display names repeat.
* **Evidence and remediation:** Complete empty results pass. Matching sessions or VLAN conflicts fail; incomplete, malformed, duplicate or over-budget evidence reports Error. An error in one assessment remains visible alongside a verified failure in the other.

  Review named sessions and port groups in vSphere Client, back up switch configuration and plan supported changes that allow normal uplink traffic or remove mirror VLAN overlap while preserving monitoring requirements and connectivity. Do not edit the database. For conflicting inventory or unclear remediation, [open a Broadcom Support case](https://knowledge.broadcom.com/external/article/142884).

#### vSphere Distributed Switch Version

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:**  Flags vSphere Distributed Switches below version 7.0, the minimum required by vCenter Server 9.0 and 9.1.
* **Blocks upgrade?** Yes
* **Informational only check?** No

* **Notes:** Missing or unparseable switch versions report Error with their rows retained. A known below-minimum version retains Fail alongside incomplete evidence. Uses public vCenter inventory without root access.

  This version floor does not establish host compatibility or feature readiness. Review host support and back up switch configuration before upgrading a switch through the supported vSphere workflow; switch upgrades cannot be rolled back. See [KB 318256](https://knowledge.broadcom.com/external/article/318256/source-vcenter-server-has-instances-of-d.html).

#### DRS, HA, and Affinity Rules

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks Distributed Resource Scheduler (DRS) automation, vSphere High Availability (HA), and mandatory affinity rules on each cluster. Each cluster passes or warns:
  * Pass: DRS is fully automated, HA is enabled, and no mandatory rule is enabled.
  * Warning: DRS is disabled, manual, or partially automated; HA is disabled; or a mandatory rule is enabled.
  * Fail: DRS or HA configuration is missing or malformed.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Results list each cluster alphabetically, with its DRS and HA rows before its rules.
  * Mandatory rules and DRS settings affect running VMs because they can stop a host from entering maintenance mode. Review findings with the workload owner before changing cluster settings.
  * A finding does not prove that an evacuation will fail, and this check does not simulate one.

#### ESX Host Memory Utilization

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reports each ESX host's memory usage against RED (≥95% by default)/YELLOW (≥80% by default)/GREEN thresholds (adjustable under `Utilization thresholds` in Advanced Settings), flagging any host approaching capacity before the upgrade proceeds. Missing host inventory or invalid memory measurements report Error, preserving the affected host rows.
* **Blocks upgrade?** No
* **Informational only check?** No

#### ESX Host Power State

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks the power state of reachable ESX hosts. Hosts already in maintenance mode warn for remediation planning. ESX Host Connectivity reports unreachable hosts. Missing host inventory or usable power state reports Error.
* **Blocks upgrade?** Yes
* **Informational only check?** No

#### Cross-Component Clock Skew

* **Source environments:** VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Compares the selected domains' vCenter, ESX, and NSX Manager node clocks with their SDDC Manager. Complements NTP peer-offset and host synchronization checks; synchronized services can still use inconsistent time sources. Operations node-to-node skew remains a separate 30-second check.
* **Blocks upgrade?** Yes, for proven violations of the stated comparison boundaries, including the NSX check policy.
* **Informational only check?** No
* **Upgrade boundaries:** VCF 9 requires vCenter and ESX skew **below 45 seconds**. VCF 5 permits exactly 45 seconds for vCenter. The NSX scan allows up to 45 seconds.

  Signed offsets and absolute minimum/maximum skew bounds appear in each row. Verdicts use unrounded measurements.
* **Timing uncertainty:** A shared monotonic stopwatch accounts for elapsed collection time. Each sample includes half its request duration plus one millisecond of timestamp uncertainty. The comparison passes only when the entire interval satisfies its boundary and fails only when the entire interval violates it.

  A crossing interval reports **Error**. Missing clocks, host/NSX inventory, or domain-to-NSX mappings, invalid identities/units/dates, and samples older than five minutes also report Error. A proven failure retains aggregate Fail alongside Error rows.
* **Collection and requirements:** VCF 5.2 or VCF 9.0 with Component GuestOS-based checks enabled, SDDC Manager root credentials, Python 3 on the manager, and VMware Tools through its management vCenter. Reads the manager's UTC epoch clock through guest operations, vCenter's `ServiceInstance.CurrentTime`, and each ESX host's `HostDateTimeSystem.QueryDateTime` through its owning vCenter. NSX cluster inventory comes from GET `/api/v1/cluster/nodes`, with each node clock read through GET `/api/v1/cluster/{node-id}/node` using the domain cluster endpoint and existing NSX credentials/TLS settings.

  Node UUID/type and numeric epoch milliseconds are validated. NSX rows identify the cluster endpoint and node UUID. Direct ESX root credentials are unnecessary.

  Selected-domain filtering happens before target collection; the management vCenter is still used to read the manager reference. Aria-only vCenters are excluded. Samples are fresh per domain and never shared across managers or scans.
* **Scope:** Uses VCF's default threshold rather than custom native variable overrides. NSX Edge/transport-node clocks and standalone external PSCs remain outside scope; live manager-root validation is tracked separately. VCF 9 uses the same per-manager GuestOS credential gate. The check never changes clocks, NTP configuration, or time services.
* **Remediation:** Verify consistent reachable time sources across the named components. Investigate clock steps or failed synchronization. Restore guest/API access for unavailable readings, and rerun inconclusive comparisons.

#### ESX Host Time Synchronization

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reads each ESX host's `serviceSync` state from vCenter. Results are grouped by cluster, with expandable details for each host. A live diagnostic that reports a time-service problem or disagrees with vCenter warns. An unverified state fails.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** The API reports synchronization with the configured NTP or PTP source. It does not provide clock skew in milliseconds.

#### HCX Plugin Detection

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Checks the registered HCX extension version against the 9.1 minimum for a VCF/vCenter 9.1 upgrade. Older or unrecognized versions warn; an absent extension is skipped.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** If the extension version is unrecognized, verify the installed release in HCX Manager. Check Service Mesh versions and pairing compatibility before deciding how to upgrade. [HCX upgrade requirements for VMware Cloud Foundation 9.1 (KB 450437)](https://knowledge.broadcom.com/external/article/450437)

#### IPFIX/NetFlow Configuration Consistency

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Flags vSphere Distributed Switches on any attached vCenter that have inconsistent IPFIX/NetFlow configuration (enabled on some, disabled on others).
* **Blocks upgrade?** No
* **Informational only check?** No

#### Integrated Windows Authentication (IWA) Detection

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Detects vCenter appliances joined to Active Directory for Integrated Windows Authentication (IWA), which must be removed before upgrading to vCenter 9.0 or higher.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * Requires the vCenter root credential and VMware Tools running on the appliance. Removal steps: [Remove Integrated Windows Authentication](https://knowledge.broadcom.com/external/article/373005/remove-integrated-windows-authentication.html).

#### VCF Operations vCenter Plug-in Prerequisite

* **Source environments:** VCF 9.0

Registration guidance: [Broadcom KB 338384](https://knowledge.broadcom.com/external/article/338384/).

* **Purpose:** Checks the Operations plug-in registered in the owning management vCenter for VCF 9 upgrade assessments only. Uses the shared extension inventory. Appliance health, appliance version and Fleet inventory remain separate checks.
* **Applicability:** Requires independently verified complete native validator `extraArgs`, including the selected `upgradeComponent` and `upgradeVersion`. An absent `disabled` entry in this supplied complete configuration means not disabled; only the exact string `true` skips. Without supplied configuration, the selected vCenter upgrade target is resolved from the destination release with the validator treated as enabled; an unresolvable target reports Error and makes no inventory requests. Automatic deployed configuration discovery is not implemented; direct PowerShell invocation accepts `-NativeExtraArgs`.
* **Target gates:** SDDC_MANAGER strictly above `9.0.0.0`; VCENTER at least `9.0.0.0`; HOST at least `9.0.0`; NSX_T_MANAGER at least `9.0.0.0.0`. Confirmed targets outside these gates are Skipped. Workload-domain selection still requires this management-vCenter dependency.
* **Registration:** Below management vCenter `8.0.1`, either `com.vmware.vrops` or `com.vmware.vcops` can satisfy the minimum. Otherwise `com.vmware.vrops.ui` is required. The registered-version minimum is `9.0.0`.

  Versions and target gates retain the native precheck's ordinal string comparisons, including its unusual treatment of multi-digit major versions: registered `10.0.0` compares below `9.0.0` and warns. This is native-policy parity, not a semantic-version compatibility verdict.
* **Results:** Missing or old registrations warn. Unknown applicability, malformed evidence, duplicate identities and failed collection report Error; observed registration rows remain visible. Error for unknown evidence is deliberately more conservative than the native precheck's Warning.

  An empty inventory does not prove absence. Collection is read-only: one complete bounded owning-manager domain list, one management vCenter version read and the shared extension snapshot (maximum 1,000 registrations).
* **Blocks upgrade?** No
* **Informational only check?** No

```powershell
$nativeExtraArgs = @{ upgradeComponent = 'VCENTER'; upgradeVersion = '9.0.0.0' }
# Supply these values only after verifying the selected target and complete deployed validator configuration.
Test-VcfVcenterOperationsPluginPrerequisite -Context $context -NativeExtraArgs $nativeExtraArgs
```

#### Management Appliance Snapshot Size

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Flags management VMs when the largest snapshot, snapshot count, or oldest snapshot age reaches its configured warning or critical limit. Defaults are >5/>50 GB, at least 3/10 snapshots, and at least 72/168 hours. The check covers vCenter and configured NSX Manager and Aria VMs in vSphere mode; VCF 5.2 also covers SDDC Manager and Aria Suite Lifecycle. VCF 9 covers the owning managers, vCenters, every domain’s NSX Manager nodes, Operations nodes, Fleet Manager and configured Automation nodes.
* **Blocks upgrade?** VCF Upgrade PreCheck reports critical findings as nonblocking failures.
* **Informational only check?** No
* **Notes:** Snapshots are matched to their VM by exact inventory ID within each vCenter. Missing ownership, invalid sizes, or missing or future creation times report Error. Verified critical findings retain Fail; partial values are labeled in the report. VCF 9 matches exact guest FQDNs or literal IPs to authoritative inventory, never short VM names. Legacy name-based matches require complete name coverage and a unique match. When a name is ambiguous, the report keeps independently verified guest IP matches.

  Operations node identities come from CASA; Fleet resolves the saved Automation VIP to node IPs and hosting vCenters. All manager identities are collected before scanning VMs, so appliances hosted under another manager remain discoverable. An additional identity-coverage result warns without blocking when an API-discovered appliance has no matching VM in the scanned vCenters. Its snapshot state remains unverified; this does not establish a snapshot threshold breach. Unmatched Fleet nodes include environment, component and node IDs, deployment and environment states, declared hosting vCenter, completed hosting inventory coverage, and exact guest identity candidates excluded by hosting scope. Failed deployments remain in coverage because they can leave real VMs; a possible stale or incomplete deployment is identified without assuming the VM is absent. Matching includes the direct guest IP address as well as guest network and summary identity evidence. Ambiguous ownership and inventory collection failures still fail. Coverage findings provide inventory-correlation guidance; verified per-vCenter snapshot findings retain their threshold status and remediation. Saved Operations and Fleet credentials are used only for these read-only inventory requests, and arbitrary product properties are excluded from reports.

  All six Advanced Settings thresholds apply to VCF 9. Direct invocation without the environment’s shared identity state reports incomplete coverage rather than assuming management-service absence.

#### Multiwriter-Enabled Virtual Disks

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Flags VMs across every attached vCenter with a multiwriter-enabled virtual disk for migration planning. Live Storage vMotion is restricted; compute vMotion support depends on the application and disk configuration. This finding does not prove that host evacuation will fail.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter STS Signing Certificate Health

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

The Security Token Service (STS) issues tokens that upgrade checks use to authenticate. VCF Upgrade PreCheck verifies dates, signatures, and chain order for the active signing certificate. It warns when any certificate in that chain expires within 30 days or the verification list contains duplicate chains. An expired historical certificate alone does not affect the result. Review the active chain in Certificate Management or vCert. [View STS signing certificates](https://knowledge.broadcom.com/external/article/318968) · [Troubleshoot STS authentication](https://knowledge.broadcom.com/external/article/444576)

#### vCenter EAM Upgrade Authorization

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0

The vCenter upgrade uses its machine account to read ESX Agent Manager (EAM). VCF Upgrade PreCheck reports the local SSO Administrators group and its role at the vCenter inventory root. A missing or different role warns. If vCenter does not provide the SSO domain or root permission evidence, the check reports an error.

In the vSphere Client, select the vCenter inventory root and open Permissions to verify the reported group has the Administrator role. Run the native vCenter upgrade precheck to verify machine-account access and EAM download certificate trust. [Verify EAM authorization](https://knowledge.broadcom.com/external/article/461695) · [Resolve EAM download certificate trust](https://knowledge.broadcom.com/external/article/313026)

#### vCenter License Upgrade Readiness

* **Source environments:** vSphere 8.x, VCF 9.0, VCF 9.1

Before a standalone upgrade to vCenter 9.1.x, check the Operations version in the vCenter licensing registration. The sequence check applies to vCenter 9.x with an assigned license. It skips 8.x sources and confirmed evaluation mode.

If the check warns about the registration, verify which Operations instance manages licensing and upgrade it first. Configure the License Server and check connectivity from vCenter on TCP 443. To run the connectivity probe from PowerShell, pass `-LicenseServerByVCenter` to `Invoke-VcfUpgradePrecheckVcf9Check`. Supply a hashtable with each vCenter FQDN and its License Server address. The probe uses VMware Tools guest access. [Restore licensing after an upgrade (KB 440471)](https://knowledge.broadcom.com/external/article/440471) · [Troubleshoot License Server connectivity (KB 424533)](https://knowledge.broadcom.com/external/article/424533)

On affected vCenter 9.1.0 builds, uppercase letters in the instance UUID can prevent license assignment. VCF Upgrade PreCheck compares the UUID with the matching Operations licensing record when available. Upgrade to vCenter 9.1.0.0200, build 25573614, or later. [Resolve the licensing UUID mismatch (KB 440982)](https://knowledge.broadcom.com/external/article/440982)

When guest checks are enabled, the License Server probe reports DNS, TCP, and TLS separately. It samples clock offset from the HTTPS Date header when available. A recent vCenter entitlement request can identify a different endpoint. Verify the current registration in VCF Operations. [Correct the License Server endpoint (KB 442564)](https://knowledge.broadcom.com/external/article/442564)

#### vCenter Patch Time Zone

* **Source environments:** VCF 9.0, VCF 9.1

When you target 9.1.1.0 from vCenter 9.0.x or 9.1.0.x, the check reads the appliance time zone. A non-UTC time zone can cause the patch precheck to fail even when the clock is synchronized.

Open the vCenter appliance management interface on port 5480. Under **Time > Time Zone**, select **Edit** and set the time zone to UTC. Retry the 9.1.1.0 patch precheck. [Set the vCenter time zone to UTC (KB 455439)](https://knowledge.broadcom.com/external/article/455439)

#### vCenter Update and Migration Readiness

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0

For 8.0 Update 3 or 9.0.x sources and a VCF 9.1 destination, review the installed migration lifecycle component. If a previous attempt left it on 9.1, compare it with the exact upgrade bundle before retrying Reduced Downtime Upgrade. [Resolve the migration lifecycle version mismatch](https://knowledge.broadcom.com/external/article/455614)

Check for conflicting appliance updates and Reduced Downtime Upgrade (RDU) operations on vCenter 8.0 Update 3 or 9.x. The report shows both states so you can identify the operation to finish or resolve. Open vCenter to review that operation before retrying. [Review appliance update status](https://knowledge.broadcom.com/external/article/372619) · [Review RDU status](https://knowledge.broadcom.com/external/article/372402)

#### vCenter and ESX Certificates

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks vCenter certificate expiration and ESX certificate validity and hostname.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **VCF 9 ESX policy:** The inventory hostname must match a certificate common name or DNS subject alternative name exactly. A mismatch or an invalid validity period fails. Fewer than 30 whole days remaining warns.
* **Other environments:** Standard hostname matching applies to ESX. A mismatch warns, and 30 whole days or fewer remaining fails. The configurable expiry warning defaults to 45 days.
* **Evidence:** Each responding host is queried through its owning vCenter using the existing PowerCLI certificate wrapper. Disconnected hosts are skipped. Absent or duplicate results, wrong inventory entities, malformed data, and failed queries warn. One host's collection failure does not discard other findings.

  Confirmed failures take precedence over warnings and identify the affected upgrade steps. All rows remain visible. Selected domains are filtered before connecting. No direct ESX credentials are required.
* **VCF 9 renewal context:** Verifies the owning domain, active vCenter HTTPS leaf SHA256 and matching expiration. ESX rows use the certificate already retrieved through the owning vCenter and require a unique SHA256 match in a complete Operations snapshot. Reports renewal setting, state and outcome separately.

  Failed enabled renewal warns when the certificate otherwise passes; enabled renewal never suppresses critical or expired findings. Unavailable, mismatched or duplicate evidence stays Unknown. No host TLS probes or additional host credentials are required; Operations credentials remain outside host workers.
* **Renewal collection:** Reuses one Operations session for the domain's ESX certificate details, with a default 256-record budget. Failed, incomplete or over-budget collection leaves renewal context Unknown without changing expiry findings. Temporary fingerprint fields are excluded from reports.
* **Scope:** Supports VCF 5.2, vSphere and selected VCF 9.0 execution. Certificate chain trust, revocation, and signature-algorithm compatibility are outside this check.

#### vCenter Appliance Disk Space, Inode, and Heap Dump

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Evaluates root (`/`) free space using VCF thresholds: **Pass at ≥20% free**, **Warning at ≥15% and <20% free**, and **critical (`Fail`) below 15% free**. Uses capacity and available bytes rather than rounded `df` usage percentages. Other filesystems still warn at ≥80% space usage; all filesystems warn at ≥80% inode usage.

  Leftover .hprof (Java heap dump) files also produce a warning. Also covers vCenters SDDC Manager does not manage but that an Aria component references.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:**
  * This check uses `Invoke-VMScript` to check disk-space, inode data, and search for heap files on the appropriate vCenter VM using its root credentials.

#### vCenter Appliance Health Endpoints

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks each vCenter Appliance VAMI health value: red fails, yellow/orange warns. In VCF 9, gray or unavailable system, memory or storage health reports Error; legacy modes and other endpoints retain Warning. Shows VAMI diagnostic messages and resolutions when available.
* **Blocks upgrade?** Native vCenter 9.1 prechecks can block before staging on red, gray or unavailable system, memory or storage health. This scan preserves the native evidence gap as Error and does not claim the upgrade has been staged or validated.
* **Informational only check?** No

* **Notes:** Missing or unknown health evidence, empty service inventory, or invalid uptime reports Error. Known red health retains Fail precedence. The separate Service Status check evaluates required service states.

* **Memory-exhaustion alarms:** Reads native alarm definitions and retained states from each owning vCenter root folder in VCF 5.2, VCF 9 and standalone vSphere. Disabled or missing definitions warn. Retained states warn through **30 whole days**, including 30.999 elapsed days; **31 whole days** passes. States timestamped within one epoch second of the alarm's last modification are excluded.
* **Evidence and scope:** Reports every matching alarm and state independently. Missing timestamps, malformed enablement or incomplete collection reports Error, while appliance red retains Fail precedence. Alarm color or acknowledgement does not suppress the native age predicate.

  Enablement refers to the alarm definition, not its notification/action settings. Empty retained states do not prove an exhaustive event history.
* **Memory remediation:** Review alarm configuration and appliance resource availability in the vSphere Client and VAMI. [KB 430034](https://knowledge.broadcom.com/external/article/430034/memory-exhaustion-alarm-triggered-on-vce.html) covers memory ballooning as a possible cause. This check performs no alarm edits, acknowledgements or resets.

#### vCenter NTP Clock Offset

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Runs `ntpq -pn` on every vCenter appliance VM and measures the selected NTP peer's clock offset. Passes below 100 ms; warns at 100 ms or when another peer is unreachable; fails at 1000 ms, when no peer is selected, or when the selected peer is not a reachable external source.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Supports VCF 5.2, vSphere, and VCF 9.0. Uses VMware Tools guest operations and the appliance root credential. The 100/1000 ms thresholds are scan policy, not a claimed native upgrade precheck limit.

  The offset is measured against the NTP peer, not another vCenter or the scan computer. See [KB 434419](https://knowledge.broadcom.com/external/article/434419/vcenter-virtual-machine-ntp-synchronizat.html) for a vCenter example with a large offset and no selected peer.

#### vCenter DNS Server Reachability

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reads each vCenter appliance's configured DNS servers and tests each server separately from that appliance through the vSphere API.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Reports each server's reachability result and diagnostic message. It uses the existing vCenter connection and does not test resolution of a particular hostname.

#### vCenter Appliance Outbound Proxy Configuration

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Flags any vCenter with an outbound proxy configured as a Warning and points to KB guidance to verify its health before starting the upgrade.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter Appliance Root Password Expiration

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Flags expired or soon-to-expire vCenter appliance root passwords. VCF 5.2 results also report the SDDC Manager rotation policy; that policy does not determine the check verdict.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Remediation:** If SDDC Manager reports an expired password with a future expiry date, verify expiry on the vCenter appliance. If the appliance confirms that expiry is outside the warning window, check the stored root credential in SDDC Manager. Synchronize it if it differs from the appliance credential and rerun the check.
* **Notes:** VCF 9.x and vSphere read root expiration through the public vCenter appliance local-accounts API using the existing vCenter connection. The check requires no root credential, GuestOS command, or password task. Verified disabled expiration warns for VCF 9.1 readiness, including in source VCF 5.2 and vSphere scans. Missing or unreadable expiration evidence fails as unverified. [KB 435599](https://knowledge.broadcom.com/external/article/435599)

#### Workload Domain vCenter Cluster Folder

* **Source environments:** VCF 9.1

Checks registered workload-domain vCenter appliances on SDDC Manager 9.1.0. A cluster inside a custom folder can block workload-domain import or inventory sync. The report shows the hosting vCenter and cluster path. Missing or ambiguous inventory produces an Unverified warning.

If the report confirms a custom folder, upgrade SDDC Manager to 9.1.1 or later. To retry import on 9.1.0, use the vSphere Client to move the cluster directly under its datacenter. Retry the import. After it completes, move the cluster back if needed. [Resolve workload-domain import failures (KB 446163)](https://knowledge.broadcom.com/external/article/446163/vcf-import-fails-when-workload-domain-vc.html)

The scan uses vCenters known to the owning SDDC Manager. A candidate outside that inventory requires a separate inventory check before import.

#### vCenter and NSX Manager VM placement

* **Source environments:** vSphere 8.x
* **Purpose:** Checks where the vCenter and NSX Manager VMs run for Converge or Import. The report lists their hosting clusters and networks. For Import, the check also verifies the NSX compute manager connection.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Destination setup:** In **Add Environment** or **Edit Environment**, enter the VCF 9 destination SDDC Manager FQDN and username on the optional **Destination SDDC Manager** step. Enter the password under **Run Scan** when this check is selected. The scan verifies any supplied destination password before it starts. Use an account that can read the Platform Services Controller (PSC) credential for the management domain and the cluster network inventory.
* **Destination verification:** The check uses the guest hostname from VMware Tools to find the source vCenter VM. It then checks whether SDDC Manager lists the connected port group as `VM_MANAGEMENT`.
* **Report results:** The check fails if it confirms that the port group is missing from the cluster inventory or uses an incompatible traffic type. It warns when it cannot confirm the traffic type or finds a host management (`MANAGEMENT`) port group. [Resolve import network failures (Broadcom KB 420920)](https://knowledge.broadcom.com/external/article/420920)
* **VCF import validation:** Use VCF import validation to confirm the traffic type for VMs in the source vCenter inventory and to verify NSX Manager placement at the destination.

#### vCenter Upgrade Placement Capacity

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Simulates placement of a replacement appliance in its current hosting cluster and resource pool while the source remains running. Supports target releases with native manager sizing or supplied OVF metadata; the shipped references cover **8.0.0 through 8.0.3** and **9.0.0 through 9.0.2**, including patch/build versions, and any **9.1.x or later** release.
* **Blocks upgrade?** Yes, for proven placement, storage or target-hardware failures.
* **Informational only check?** No
* **Target sizing:** `-TargetSizingSource Auto` is the default. With SDDC Manager 9.1 or later it reads the owning manager's recommended target CPU, memory, storage and supported inventory limits through the read-only sizing API. On VCF 5.2 and 9.0.x, Auto skips that route and uses a supplied OVF or the verified reference for the selected target. Missing or malformed owning-manager versions report Error.

  A unique typed recommendation must cover measured host/VM counts. An unsupported sizing route may fall back to a supplied OVF or the verified reference; authorization, server and malformed-data errors remain Error. `Manager` requires native sizing on a supported manager and errors on older releases, `Reference` explicitly selects shipped 8.0, 9.0.0 through 9.0.2, or 9.1.x-or-later data, and `Ovf` requires an extracted descriptor.

  Manager-reported storage GB is conservatively reserved as GiB. Results retain the sizing source and storage profile.
* **Target OVF:** Direct PowerShell invocation accepts `-TargetOvfPath './vcsa.ovf'` and optional `-TargetOvfDeploymentOption '<option-id>'`. Reads one local descriptor up to eight MiB, requires a single vCenter appliance and matching release/build metadata, and selects the explicit option or a unique default. Derives CPU, memory and virtual hardware version from that option. Native `OvfManager.ValidateHost` checks the descriptor's hardware/devices against each candidate host without importing it.

  The descriptor's SHA256 and selected option appear in the report. This checks descriptor compatibility, **not** package authenticity, VMDK contents/signatures, network mappings or installation/migration feasibility. OVF-only sizing assesses the selected configuration; it does not infer its management-scale limits or database growth requirements.
* **Storage:** Native manager sizing or OVF validation supplies required capacity automatically. The OVF path reserves native flat-deployment capacity rounded upward to GiB. If vCenter omits that optional total, the selected disks’ declared capacity is checked and the result remains Warning because VM metadata overhead and installer data growth are unverified.

  Missing or unsupported disk capacities report Error. `-TargetStorageGiB` may increase that requirement but cannot reduce it. `-TargetDatastoreId` selects the destination; otherwise the source appliance's first datastore is used.

  Checks additional free capacity and writable host mounts, then includes a fully allocated aggregate-capacity disk in the placement simulation. Source storage is never reclaimed. The synthetic disk models capacity; native OVF validation separately checks the descriptor's actual devices. Without either metadata source or explicit storage, reference mode remains compute-only and labels storage unverified.
* **Placement:** Uses read-only REST/JSON `PlaceVm`, requiring **vCenter 8.0 Update 1 or later**. CPU preserves the larger source/target allocation; memory preserves the larger target requirement or source plus **2,048 MB**, fully reserved. Appliance identity must be unique by guest FQDN or literal management IP.

  Non-colocated appliances use their actual owning vCenter. Candidate hosts must belong to the hosting cluster; supplied OVFs restrict placement to hosts that passed native validation and have writable destination access. Excluded or advisory host findings warn when a verified candidate remains; no verified candidate reports Fail only when all are proven incompatible, otherwise Error.
* **Reference sizing:** The [vCenter 8.0 hardware requirements](https://www.vmware.com/docs/vsphere-vcenter-802-installation-guide) match the shipped CPU, memory and inventory tiers. VCF 5 destinations retain their exact vCenter 8.0 patch/build and use the 8.0 reference; manual storage overrides use the separate 8.0 storage minimum. Without explicit storage or native metadata, the result remains compute-only.
* **Destination and scope:** VCF 5/9 destination selection prefers the owning manager's VCF release BOM and preserves the vCenter component version/build. A VCF 5 release is not treated as a vCenter 5 release. `latest` selects the newest SDDC Manager family in the interoperability snapshot. If the selected family is absent from the manager catalog, Auto uses reference sizing or a supplied OVF with the snapshot's vCenter target. Successful placement reports Warning and directs you to update manager lifecycle metadata; upgrade availability remains unverified. Explicit Manager sizing, missing exact VCF releases, unreadable or incomplete catalogs, and ambiguous releases still error.

  Direct `-TargetVersion` defaults to `9.1.1`; any 9.1.x or later target uses the shipped 9.1 reference, and 9.0.0 through 9.0.2 use the shipped 9.0 reference. A standalone vSphere call can use explicit target/OVF metadata without manager access. Different destination clusters/resource pools and full installer upgrade readiness remain outside this check.

Example with a normally obtained, extracted target descriptor:

```powershell
Test-VcfVcenterUpgradePlacementCapacity -Context $context -TargetVersion '9.0.2' `
    -TargetSizingSource Ovf -TargetOvfPath './vcsa.ovf' -TargetOvfDeploymentOption 'small' `
    -TargetDatastoreId 'datastore-42'
```

The [native OVF validation API](https://developer.broadcom.com/xapis/vsphere-web-services-api/latest/vim.OvfManager.html) validates hardware support; this check never calls VM import, disk upload, reconfiguration or recommendation-application operations.

#### vCenter Appliance Size

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Reviews vCenter compute sizing and disk totals against reference presets. An undersized appliance or unmatched disk total reports Warning; missing appliance size evidence reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Scope:** VCF 5.2, VCF 9.x and vSphere. Compares the current appliance with the shipped inventory tiers and disk presets. Target-specific sizing and replacement placement require separate native metadata and placement validation.
* **Remediation:** Review actual partition usage and the target installer's storage recommendations. [KB 326287](https://knowledge.broadcom.com/external/article/326287/the-vcsa-installation-wizard-incorrectly.html) explains storage-size detection and migration guidance. Confirm destination resources before resizing.

#### vCenter Appliance Storage Usage Detail

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Shows per-partition storage usage across every vCenter appliance attached to SDDC Manager, for capacity planning.
* **Blocks upgrade?** No
* **Informational only check?** Yes

* **Notes:** Uses MAX samples in 30-minute intervals over the last hour. Pass means the reported partitions returned usable metrics; it does not certify current free space or target-upgrade disk requirements. Negative, inconsistent, or nonfinite usage is unavailable evidence.

#### vCenter Core and vSAN TiB (VCF 9 License Planning)

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** This informational check reports total CPU core counts and vSAN storage capacity (in TiB) per vCenter and domain, to assist with license estimation for VCF 9.x.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * The report identifies partial subtotals and unavailable inventory. It shows zero vSAN capacity when the datastore query succeeds and finds no vSAN datastores.

#### vCenter Enhanced Linked Mode (ELM) Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reports configured local vmdir replication agreements separately from each partner's health. ELM membership remains a compatibility advisory before adopting VCF SSO; healthy replication does not remove that advisory. This check does not assess VCF Linking.
* **Scope:** VCF 5.2, vSphere and VCF 9. Reuses selected-domain discovery and owning-manager root/SSO credentials through existing GuestOS access. Native PNID must match the intended appliance before read-only commands run locally.
* **Evidence:** Reads native `showpartners`, `showpartnerstatus` and `showpartners` again with bounded timeouts, explicit success and complete output boundaries. Reports every configured partner's host/status availability, local and observed change counters, lag and individual verdict. Inventory must remain stable and reconcile exactly with status identities; aliases are not guessed. SSO credentials are supplied through native stdin and are excluded from report evidence.
* **Verdicts:** Two complete empty local agreement lists with no partner-status records pass, without certifying global SSO topology health. Configured agreements produce an overall Warning even when all partner health rows pass. Explicit host unavailability and positive lag warn; lag is a point-in-time observation that should be rechecked for persistence.

  Missing, duplicate, malformed, contradictory or unavailable status evidence is Error, with verified partner advisory rows retained. Stopped VMware Tools retains Skipped behavior.
* **Remediation:** Review partner findings and involve Support for unavailable or inconsistent directory evidence. Before adopting VCF SSO, follow the [ELM transition guide](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/fleet-management/what-is/points-to-consider-while-setting-up-vmware-cloud-foundation-sso/how-to-deactivate-enhanced-link-mode-in-vcenter-without-downtime.html) and [VCF 9 linking guidance](https://blogs.vmware.com/cloud-foundation/2026/06/02/vcenter-management-evolved-new-vcenter-linking-in-vmware-cloud-foundation-9-x/). Deactivation depends on the intended SSO transition; ELM presence alone is not an instruction to break replication. No agreement, topology, password or appliance configuration is changed.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter Lookup Service SSL Trust Mismatch

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Compares every configured HTTPS port443 trust registration with real X.509 SHA256 identities from its presented TLS chain. Separate service IDs and endpoint ordinals remain visible when registrations share an endpoint or have different trust sets. Each unique authority is inspected once; multiple valid trust alternatives within one registration may match any presented chain certificate.
* **Scope:** VCF 5.2, vSphere and VCF 9. Uses existing appliance-root and GuestOS access through the owning manager's management vCenter. Both reads verify the intended appliance's native PNID before collecting registration or TLS evidence.
* **Verdicts:** A verified mismatch is Warning. Malformed trust, unreadable certificates, unreachable endpoints, duplicate identities or incomplete collection are Error, with verified mismatch rows retained. Native endpoints with no optional SSL trust pin remain visible as Skipped; they are not classified as matches.

  An entirely unpinned inventory Skips rather than passing. A connected OpenSSL banner alone is insufficient evidence.
* **Evidence:** Shows service ID, endpoint ordinal, sanitized URL, configured-pin state, registered/presented SHA256 values and differing trust sets. URL credentials, query strings, fragments and raw command/certificate output are excluded. Comparison does not assess expiry, hostname validity or general PKI trust. A CA anchor omitted by the server remains unverified without path validation.
* **Remediation:** Review [KB 320837](https://knowledge.broadcom.com/external/article/320837/using-the-lsdoctor-tool.html) for build-supported lsdoctor diagnostics and [KB 412746](https://knowledge.broadcom.com/external/article/412746/ssl-trust-mismatch-reported-by-vdt-on-vc.html) for confirmed mismatch guidance before repair. The check reads registrations and anonymous TLS observations; it does not run lsdoctor, replace certificates, fix trust or restart services.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter Appliance Filesystem Usage

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Checks Tools-reported used space on every vCenter partition. A partition at 80% used or more warns; below 80% passes. `/storage/archive` is listed but exempt because it is designed to fill. Uses half-up rounding to two decimal places before comparison.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Scope:** VCF 9.0. Uses the existing vCenter API connection and exact appliance identity in its hosting inventory. Requires a powered-on VM, running VMware Tools, one root disk record and valid capacity for every reported partition; missing or ambiguous evidence reports Error. No appliance root credential or GuestOS command is needed.
* **Notes:** Reads VMware Tools disk reporting rather than measuring through an appliance shell. Does not validate target migration capacity, inodes or heap dumps.
* **Remediation:** Follow [KB 318953](https://knowledge.broadcom.com/external/article/318953/vcenter-server-appliance-disk-space-is-f.html) to free space on each flagged partition, then rerun this check.

#### VM Network Adapter Review

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Scope** covers VMs in every power state on each selected vCenter. VM templates are excluded.
* **Warnings** identify each VLANCE, Flexible, VMXNET, or VMXNET2 (Enhanced VMXNET) adapter by VM name, VM ID, and adapter label, with its network backing when available. VLANCE and VMXNET2 are deprecated as of VCF 9.0 and will be removed in a future release. [VCF 9.0 vSphere product support notes](https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/release-notes/vmware-cloud-foundation-90-release-notes/platform-product-support-notes/product-support-notes-vsphere.html)
* **Remediation** is to choose E1000 or VMXNET3 based on guest operating system and driver support, replace the adapter during a maintenance window, and verify guest connectivity. [Compare network adapter types](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/vsphere-virtual-machine-administration/configuring-virtual-machine-hardware/virtual-machine-network-configuration/network-adapter-types.html) · [Change the virtual network adapter configuration](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/vsphere-virtual-machine-administration/configuring-virtual-machine-hardware/virtual-machine-network-configuration/change-the-virtual-network-adapter-nic-configuration.html)
* **Inventory coverage.** Unreadable VM properties warn. A failed page reports Error and keeps adapter findings from completed pages.
* **Report filters.** Expand a cluster and then a VM to see its flagged adapters. Select the Pass count to hide passing VMs. Choose an adapter type to find VMs with that finding.
* **Upgrade impact** is a nonblocking warning.
* In **Advanced settings**, open **Virtual hardware**. Select **Warn on E1000 and E1000e adapters**, then select **Save**. This setting is off by default. Turn it on to flag these adapters for performance review. The warnings are advisory. vSphere 9.1 supports both adapter types. [E1000 and E1000e support (KB 447191)](https://knowledge.broadcom.com/external/article/447191)

#### VM Virtual Hardware Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Scope:** The check covers every VM power state on ESX 8.0 and newer. It excludes templates and vSphere Cluster Services (vCLS) VMs.
* **Advanced settings → Virtual hardware** lets you compare two levels and set the scan minimum. The default is hardware version 4, the ESX 9.1 minimum. The comparison lists each level’s minimum ESX release and its documented feature differences. [Broadcom hardware features by compatibility level](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/vsphere-virtual-machine-administration/configuring-virtual-machine-hardware/virtual-machine-compatibility/hardware-features-available-with-virtual-machine-compatibility-levels.html)
* **VM results** group findings by cluster. Versions below 4 or above the recorded host’s limit are critical. Versions absent from the catalog, missing evidence, and versions below the check minimum warn. If you override the minimum to vmx-22 and the VM’s host supports up to vmx-21, the check compares that VM against vmx-21. For newer ESX families outside the catalog, the check evaluates your selected minimum and marks the host limit as unverified. [ESX host compatibility (KB 312100)](https://knowledge.broadcom.com/external/article/312100)
* **Inventory coverage.** The check distinguishes an empty visible VM inventory from an inventory whose VMs are all on hosts older than ESX 8.0. The report identifies VMs with unreadable properties. A failed page reports Error and keeps findings from completed pages.
* **Upgrade guidance.** Upgrade VM hardware only when you need a newer feature or must meet a security requirement. Security compliance may require a newer version to expose CPU flags that help the guest mitigate known vulnerabilities. A hardware upgrade changes the virtual devices presented to the guest. Verify that the guest OS can handle the change before upgrading. [vSphere Configuration Hardening Guide](https://knowledge.broadcom.com/external/article/396963) · [Upgrade virtual machine hardware (KB 1010675)](https://knowledge.broadcom.com/external/article/315390/upgrading-a-virtual-machine-to-the-lates.html) · [Upgrading the virtual hardware (KB 315655)](https://knowledge.broadcom.com/external/article/315655/virtual-machine-hardware-versions.html)

#### VMware Tools Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Compares VMware-managed Tools releases with the destination ESX and vCenter releases.
* **Scope:** Runs once per workload domain. Reads VM inventory from vCenter and shows expandable clusters with counts by verdict. Excludes VM templates. Unreadable Tools properties warn on the affected VM. A failed page reports Error and keeps findings from completed pages.
* **Compatibility:** Running VMware-managed Tools pass when the matrix lists the release as compatible with both destinations. Running incompatible or unsupported releases are critical. Stopped, starting, or unverified Tools warn on powered-on VMs. Informational means VMware Tools isn’t installed. Install it only if the VM needs it. Guest-managed Tools pass and receive updates through the guest operating system. [Guest Managed VMware Tools (KB 343269)](https://knowledge.broadcom.com/external/article/343269)
* **Powered-off VMs:** The check uses the last reported release. It warns when that release is incompatible, unsupported, or below a configured minimum. Verify the installed release in the guest before choosing a replacement.
* **Optional minimum versions:** Set a shared minimum for 11.x, 12.x, or 13.x in **Advanced settings**. The check keeps the compatibility verdict and warns separately when an installed VMware-managed release is below its family’s active minimum. If the targets or matrix change, the report identifies any saved minimums you need to review. See [Set minimum VMware Tools versions](README.md#set-minimum-vmware-tools-versions).
* **Report filters:** Search by VM name and filter by Tools release and status. Choose a release family, an exact release, or the version number reported by vCenter. An update can appear alongside a passing compatibility verdict.
* **Compare releases:** Select VMware Tools and your destination products in the [Broadcom Product Interoperability Matrix](https://interopmatrix.broadcom.com/Interoperability).
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Manual VMware Tools upgrades are unsupported on VMware virtual appliances, including the vCenter Server Appliance. Apply appliance updates through the product’s supported update process. [vCenter Server Appliance upgrade restrictions (KB 404649)](https://knowledge.broadcom.com/external/article/404649) · [VMware virtual appliance support policy (KB 367354)](https://knowledge.broadcom.com/external/article/367354)
* **Workload VM updates:** Install VMware Tools only if the VM needs it. For upgrades, choose a release that supports both destinations and meets any configured minimum. Update guest-managed Tools through the guest OS. [Install or upgrade VMware Tools (KB 316546)](https://knowledge.broadcom.com/external/article/316546) · [Download VMware Tools](https://packages.vmware.com/tools/releases/) · [Configure optional automatic upgrades](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/vsphere/9-1/managing-host-and-cluster-lifecycle/upgrading-virtual-machines-with-vsphere-lifecycle-manager/upgrading-virtual-machines/upgrade-vmware-tools-for-virtual-machines-h5.html)
* **Release notes:** [VMware Tools 12.5.x](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/tools/12-5-0/release-notes.html), [13.0.x](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/tools/13-0-0/release-notes.html), [13.1.x](https://techdocs.broadcom.com/us/en/vmware-cis/vsphere/tools/13-1-0/release-notes.html).

#### vCenter Uplink NetFlow Readiness

* **Source environments:** VCF 9.0
* **Purpose:** Detects uplink port-group NetFlow settings that prevent upgrading vCenter to 9.1. Reports affected port-group names and IDs.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Scope:** VCF 9.0. Uses a bounded read-only appliance database query through existing GuestOS access; requires appliance root access. Query failures, incomplete output or more than 1,000 affected groups report Error. The legacy switch-level consistency check is separate.
* **Remediation:** Follow [KB 441813](https://knowledge.broadcom.com/external/article/441813/vcenter-upgrade-to-91-fails-with-netflow.html) for component upgrade order and residual NetFlow configuration. Rerun this check afterward. Do not edit database tables.

#### vCenter Datastore Transfer Advisory

* **Source environments:** vSphere 8.x, VCF 9.0, VCF 9.1
* **Purpose:** Warns when installed or selected vCenter build 25946533 can affect VM backups and uploads that use the datastore HTTP endpoint. Lists NVRAM files over 256 KiB from VM file inventory and labels the list partial if a later inventory page fails.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** Confirm whether your backup product uses vCenter datastore HTTP access. Verify a backup and restore for the listed VMs and test required uploads after patching. [Verify datastore downloads (KB 431375)](https://knowledge.broadcom.com/external/article/431375) · [Troubleshoot uploads (KB 377127)](https://knowledge.broadcom.com/external/article/377127)

#### vCenter Recent Backup

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks public vCenter file-based backup history. VCF 9.0 uses default vCenter 9.1 NDU age windows: a success within 24 hours passes, over 24 through 72 hours warns, and over 72 hours fails. No recorded success or a later failed job warns.

  VCF 5.2 and standalone vSphere use the configurable age limit (24 hours by default) and fail on older or absent success. Exact timestamps determine the boundary before display rounding.
* **Blocks upgrade?** A backup older than 72 hours can block an applicable native vCenter 9.1 NDU precheck. This scan does not establish native applicability or effective threshold overrides; review failed or unverified findings before proceeding.
* **Informational only check?** No
* **Remediation:** If a newer job failed, open backup history in the vCenter appliance management interface. Find the job by ID, correct its reported error, and verify that the next backup succeeds.
* **Destination isolation (VCF 5.2 and VCF 9):** A destination for a newest attempt or latest successful backup warns when its normalized hostname or resolved IPv4/IPv6 address matches the owning SDDC Manager. Missing, malformed, or unresolved destination identity fails. The check includes tied timestamps and undated active attempts.

  Confirmed failures retain precedence over independent errors. Empty history follows the mode-specific no-backup policy without asserting isolation. Standalone vSphere does not apply this comparison. The existing advisory catalog classification is retained.
* **Notes:** Uses the existing vCenter connection without root credentials or GuestOS commands. Unknown states, invalid/future timestamps, unavailable history or ambiguous completion order report Error. VCF 9 requires completion times; VCF 5.2 and standalone vSphere can use a start time when it proves freshness.

  Native NDU applicability depends on upgrade method, stage, ELM and effective settings. Reports the latest five jobs and relevant successful or uncertain evidence, with timestamp source and credential-free backup locations. Job history does not validate remote backup contents or restore success.

  vCenter assigns a **Job ID** to each backup attempt. Use it to find the attempt in backup history. The **Backup configuration** row has no Job ID.
* **Remediation:** Review backups in VAMI, use a destination separate from the owning SDDC Manager, and verify a current recoverable file-based backup. For scheduled jobs failing with server validation errors against a shared target, follow [KB 435925](https://knowledge.broadcom.com/external/article/435925/scheduled-filebased-backups-periodically.html), which includes vCenter 9.x.

##### Backup integrity and recovery test

A Pass from vCenter Recent Backup establishes the reported backup age and, where applicable, destination isolation. It does not establish backup integrity or successful recovery. Record these separately through an operator-run test in a recovery environment:

1. Record the source vCenter version/build, topology (including Enhanced Linked Mode), backup job ID, UTC completion time, repository path, recovery owner, recovery point objective (RPO), and recovery time objective (RTO). Select the procedure for the installed release using [Broadcom's backup and restore overview (KB 318731)](https://knowledge.broadcom.com/external/article/318731). Review its restore considerations, supported installation media, topology requirements, and backup contents before testing.
2. From the recovery environment, verify that the selected backup set still exists and can be read using the intended repository account. Confirm that the required files are present and available, and that any encryption password is retrievable through approved secret storage. Run available repository integrity checks; compare files against trusted checksums recorded at backup time when available. A checksum created only during the test establishes a baseline, not proof that the original backup was complete. Preserve the original backup set.
3. Prepare isolated recovery compute, storage, DNS, time services, and networking according to the release-specific restore procedure. Prevent the recovered vCenter from reaching production ESX hosts, SSO peers, SDDC Manager, or integrations under a duplicate identity. Provide direct recovery-host access independent of the production vCenter and account for linked-node recovery requirements.
4. Use the supported vCenter installer Restore workflow and compatible media to restore the selected file-based backup into that environment. Complete appliance deployment and data restoration, including the installer's validation of the backup and any required decryption. Record both stage outcomes and logs. Metadata validation, readable files, or successful deployment alone do not demonstrate a completed restore.
5. Validate appliance and vCenter service health, VAMI and vSphere Client access, local SSO administrator login, expected inventory, permissions, certificates, and recovered configuration against a recorded baseline. Check a representative management operation using recovery-only ESX hosts or test resources. Validate applicable linked-node and integration behavior within the isolated environment; record anything that cannot be exercised as unverified.
6. Measure total recovery duration and the age of the recovered data against RTO/RPO. Record the selected backup ID/path, source and recovered builds, backup/test UTC timestamps, integrity-check output, restore logs, validation evidence, isolation and cleanup results, exceptions, owner, outcome, and next test date. Retain secret references rather than passwords. Mark recovery verified only when the restore and required functional checks succeed; record failures and retest after remediation or material backup, repository, topology, credential, or release changes.

This read-only precheck does not deploy a recovery appliance, start a restore, or import a recovery-test record. Keep the recovery evidence with the upgrade change record and assess it alongside the scan report.

#### vCenter Service Status

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Requires lookupsvc and vpxd to be STARTED. Other states for these services fail; missing required-service evidence reports Error. Unknown optional-service states warn.
* **Blocks upgrade?** Yes
* **Informational only check?** No

#### vCenter SSO Administrator Password Expiry

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Evaluates registered PSC/SYSTEM SSO account expiration separately from appliance root passwords. Covers VCF 5.2, vSphere and VCF 9; external identity-provider accounts are outside scope.
* **Collection:** Managed VCF resolves complete domain-filtered account inventory through the owning manager and reads account last-change time, domain password lifetime and the explicit never-expire property from local vmdir. Shared SSO domains resolve to their owning management-domain accounts. Native PNID proof, exact account/policy DNs, bounded LDAP reads and completion evidence are required.

  Uses the existing protected temporary LDAP password file and root/GuestOS access; disabling GuestOS checks skips this check. Standalone vSphere retains its direct directory collector.
* **Thresholds:** Default password warning window is 30 days. Shared `PasswordWarningThresholdDays` uses 0 for the default; explicit values from 1 through 365 can increase or reduce the window. Derived expiry at or before the evaluation time fails. Future expiry strictly inside the window warns; equality passes.

  Displayed days are whole days remaining. A verified per-account exemption reports Never Expires. A zero domain lifetime without that exemption remains Error.
* **Evidence:** Managed VCF reports each registered account ID, username, owning SDDC domain, policy basis, derived UTC expiry and verdict. Missing, duplicate, malformed or contradictory account/policy evidence is Error; proven expiration retains Fail with other Error rows visible. This is password-expiration evidence, separate from general account connectivity, external IdP policy and password complexity.
* **Read-only behavior:** The SDDC Manager expiration-refresh endpoint is not invoked. Its native implementation can rotate a vCenter service credential after authentication failure. Direct directory reads avoid that repair behavior; no password or expiration policy is changed. Existing `MaxPollAttempts` and `PollDelaySeconds` parameters remain accepted for compatibility and do not trigger tasks or polling.
* **Remediation:** If expiry cannot be verified, confirm the account and its expiry in the vCenter directory. Restore directory and appliance access as needed, then rerun the check. For confirmed expiry in VCF 9, use **VCF Operations > Fleet Management > Passwords > VCF Instances**. Coordinate SDDC Manager rotation using [VCF password rotation (KB 426872)](https://knowledge.broadcom.com/external/article/426872/password-rotation-in-vcf-9.html).
* **Blocks upgrade?** Yes, for proven expiration.
* **Informational only check?** No

#### vCenter Trusted Root CRL Accumulation

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reports the number of entries in the vCenter appliance's `TRUSTED_ROOT_CRLS` VECS store. The legacy diagnostic policy fails at 1,000 entries.
* **Scope:** VCF 5.2 and vSphere. The supporting [KB 374146](https://knowledge.broadcom.com/external/article/374146/certificatemanager-failed-at-0-because-t.html) covers vCenter 7.x/8.x; it does not establish a VCF 9 upgrade threshold.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter VMAFD Machine ID

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Compares the VMAFD machine UUID with the UUID in the vpxd principal configured in `vpxd.cfg`. A verified mismatch fails; missing, malformed, or conflicting identity evidence reports Error.
* **Notes:** Supports VCF 5.2, vSphere, and VCF 9.0, including the service-account naming format used by vCenter 9. Uses the existing VMware Tools/root path and reports both compared UUIDs. Does not modify identities or establish that the directory is otherwise healthy.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vCenter VMDir Database File Size

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reads logical file size in bytes. A verified zero-byte file fails; unreadable or malformed evidence reports Error. Legacy thresholds warn at 900 MiB and fail at 1024 MiB.
* **Blocks upgrade?** Yes, for failures under this legacy diagnostic policy.
* **Informational only check?** No
* **Scope:** VCF 5.2 and vSphere. Uses appliance root access through VMware Tools. The configured database maximum is not read, and size alone does not establish corruption or exhausted capacity. The default-size guidance in [KB 344675](https://knowledge.broadcom.com/external/article/344675) covers vCenter 6.x–8.x; VCF 9.0 requires a separate validated capacity rule.
* **Remediation:** For a verified zero-byte file, investigate directory service and backup integrity with Support before recovery. For growth near a threshold, review the actual configured maximum and the KB guidance.

#### vCenter VMDir Health State

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reads the local directory state using `vdcadmintool` option 6. Normal passes; recognized abnormal states fail. Missing, duplicated or unrecognized state evidence reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Scope:** VCF 5.2, vSphere and VCF 9.0. Uses the existing appliance root credential and VMware Tools; local state does not establish backup success or remote replication health.
* **VCF 9.0 remediation:** Review abnormal-state backup failures using [KB 344950](https://knowledge.broadcom.com/external/article/344950). Contact Support before changing directory configuration.

#### Validate VMware Update Manager Database (VUMDB) Consistency

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Runs the read-only schema validation from [Broadcom KB 455737](https://knowledge.broadcom.com/external/article?articleNumber=455737) on vCenter 8.0 Update 3 and 9.0 appliances for any upgrade destination. Missing schema elements can put Supervisor control plane VMs and Foundation Load Balancers at risk when upgrading to an affected 9.1 build before 9.1.1.0100.
* **Blocks upgrade?** A confirmed schema defect blocks upgrades to affected builds and reports Warning for other or unresolved destinations. Unavailable schema evidence reports Error.
* **Informational only check?** No
* **Notes:** Uses GuestOS operations and the vCenter appliance root credential to send SQL to the local VCDB through `/opt/vmware/vpostgres/current/bin/psql` and the `/var/run/vpostgres` socket. In VCF, results are reported per domain. A vSphere run checks its selected vCenter. Follow KB 455737 repair guidance for affected upgrade paths.

#### vSphere Lifecycle Manager (vLCM) Enablement

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks whether each cluster with hosts uses a vLCM image or VUM baselines. Image-managed clusters pass. Baseline-managed clusters warn for other or unknown targets. The check warns when it can't determine the management mode.
* **Blocks upgrade?** Yes, for baseline-managed clusters targeting ESX 9.x. Convert to a vLCM image before using the standard ESX upgrade workflow.
* **Heterogeneous hardware:** Clusters that require different vendor add-ons use a separate procedure. After upgrading vCenter to 9.x, temporarily enable VUM, upgrade the hosts to ESX 9, then convert the cluster to images. [VMware’s heterogeneous hardware upgrade procedure](https://github.com/vmware/powershell-script-for-vmware-cloud-foundation-vum-unrestrict#overview)
* **Informational only check?** No

#### vSphere Supervisor Cluster Detection

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reports whether any vSphere Supervisor (Workload Management) cluster is enabled, warning when a Supervisor-enabled cluster is still vLCM baseline (VUM) managed since it can't transition to vLCM images until its vCenter is upgraded to 9.0.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Missing cluster identity or image-management evidence reports Error instead of assuming image management.
  * Uses Workload Management cluster inventory. This check does not establish Supervisor service health or target compatibility.
  * This check will be skipped with no call to action if no vSphere Supervisors are enabled on any cluster in this vCenter.

#### vSphere Supervisor Cluster Kubernetes Versions

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reports the current Kubernetes version of each vSphere Supervisor cluster.
* **Blocks upgrade?** No
* **Informational only check?** Yes
* **Notes:**
  * Missing cluster identity or current-version evidence reports Error, with the collected rows retained.
  * This inventory does not certify target compatibility or workload Kubernetes cluster readiness.
  * This check will be skipped with no call to action if no vSphere Supervisors are enabled on any cluster in this vCenter.

#### vSphere Supervisor Upgrade Path

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Confirms every vSphere Supervisor already runs a Supervisor service release from VCF 9.1, or has a compatible direct upgrade to one in the Broadcom Product Interoperability Matrix shipped with the product. A Supervisor with no direct path names the intermediate Supervisor releases that do have one.
* **Blocks upgrade?** The vCenter 9.1.2.0 build 25946533 bundle rejects Supervisors below Kubernetes 1.33.
* **Informational only check?** No
* **Notes:**
  * Missing Supervisor version evidence, an unknown release with no established path, or an unavailable matrix reports Fail.
  * An unresolved destination warns if the general Supervisor upgrade path passes. The check skips vCenters without an enabled Supervisor.
* **Remediation:** For vCenter build 25946533, upgrade the Supervisor to Kubernetes 1.33 or later and rerun the vCenter bundle precheck. [Resolve Supervisor upgrade availability (KB 454714)](https://knowledge.broadcom.com/external/article/454714)

#### Workload Kubernetes Release Compatibility

* **Source environments:** VCF 9.0
* **Purpose:** Reports vCenter's saved guest-cluster compatibility verdict for each exact VCF 9.1 Supervisor target.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Applies to VCF 9 environments with an enabled Supervisor and VKS installed. VKS installation alone does not establish that workload clusters exist.
  * Uses PowerCLI and the existing vCenter connection. A saved Pass appears as a warning because workload inventory may have changed. Missing or incomplete evidence also warns. A saved failure on the intended target reports Fail. PowerCLI read failures report Error.
  * If vCenter has no saved precheck for the selected build, run the Supervisor upgrade precheck in vSphere Client once that build is available. Rerun this check after the precheck completes.
  * When several Supervisor builds are reachable and the intended build is unresolved, the scan reports **Warning** and lists the saved verdicts for the alternative builds. Confirm the intended build in vCenter and run its Supervisor upgrade precheck. For direct PowerCLI use, supply the exact build with `Test-VcfVcenterVkrCompatibility -SupervisorTargetBuild`.
  * Review the details for any incompatible workload and resolve it before upgrading the Supervisor. [Broadcom workload compatibility guidance](https://knowledge.broadcom.com/external/article/371838)

#### vSphere Supervisor Health

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

With a VCF destination selected, review the saved precheck for its recorded Supervisor version. Confirm the intended Supervisor version and run its upgrade precheck for etcd, workload clusters, installed Supervisor Services, and NSX networking. [Resolve Supervisor upgrade precheck findings](https://knowledge.broadcom.com/external/article/371838) · [Run Supervisor diagnostics](https://knowledge.broadcom.com/external/article/402184)

* **Purpose:** Reports each vSphere Supervisor's configuration status, Kubernetes status, and condition details, the values vSphere Client shows on the Supervisor Summary tab. An ERROR status, or an ERROR condition that is not yet satisfied, fails. CONFIGURING, REMOVING, a WARNING Kubernetes status, or a WARNING condition warns.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Requires vCenter 8.0 Update 3 or later. An unrecognized status reports **Fail**.
  * Open the Supervisor upgrade precheck for node-level and target-specific findings.
  * Skips vCenters without an enabled Supervisor.

#### vSphere Supervisor Namespaces

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reports every vSphere Namespace, its hosting cluster or Supervisor, and configuration state. Only RUNNING passes; ERROR, CONFIGURING, and REMOVING warn. Missing, duplicate, or unrecognized identity/state reports Error.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * An empty namespace list is Skipped. It does not establish whether Supervisor is enabled.
  * Namespace state does not establish workload Kubernetes cluster health, version, or target-release compatibility.

### NSX

#### NSX Distributed Load Balancer Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks distributed load balancers in the default NSX infra scope for selected 9.1 upgrade destinations. Other destinations skip before NSX requests; environments without DLB skip after service discovery. Edge load balancers are excluded.
* **Blocks upgrade?** Yes, for verified incompatibility or unverified evidence. `connectivity_path=ALL` fails; attach the service to a specific group before upgrading.
* **Advisories:** Configured access logging, nondefault error logging, or persistence profiles warn that unsupported settings will reset during upgrade. Group attachment warns about potential connection interruption during host upgrades. Empty attachment without unsupported features retains the 9.1.0 advisory; later 9.1 patches pass this configuration.
* **Collection:** Uses the installed Policy SDK to paginate service inventory and, only when DLB exists, virtual-server inventory. Virtual servers are matched to services by exact policy path. Incomplete inventory fails without publishing partial results. Group membership, active traffic and project-scoped services are not assessed; group warnings are conservative and do not assert that traffic exists.
* **Remediation:** Follow [Broadcom KB 440901](https://knowledge.broadcom.com/external/article/440901/nsx-upgrade-precheck-distributed-load-ba.html) to resolve the reported configuration issue, then rerun this check.

#### NSX Application Platform (NAPP) Registration

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Evaluates each NAPP registration's identity, status and deployment mode. `HEALTHY` or `DEPLOYMENT_SUCCESSFUL` with a named cluster and explicit boolean mode passes. Disconnected deployment mode is not treated as a runtime outage. Missing, unknown or malformed evidence fails; valid peer rows are retained.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Scope:** VCF 5.2 and vSphere. VCF 9 requires separate SSP health and target-interoperability validation; NAPP registration metadata does not establish that coverage.
* **Notes:**
  * An explicitly empty registration list skips. Missing or malformed SDK results cannot establish absence and report an error. Runtime reachability and target-version compatibility remain unverified.

#### NSX Compute Manager Registration Status

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Verifies that every vCenter registered as an NSX Manager compute manager remains registered and connected, flagging any that have lost registration or connectivity.
* **Blocks upgrade?** No
* **Informational only check?** No

#### NSX Edge Cluster Failover Readiness

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Verifies that every Edge cluster is healthy with at least two UP Edge nodes, and that every Tier-0 and Tier-1 gateway with service routers has an ACTIVE service router and, when active-standby, a STANDBY failover target. Single-node clusters and gateways warn.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Membership:** Configured transport-node IDs must be complete and unique. Status must contain exactly one known-state record for each configured ID, with no extra nodes. Missing, duplicate or unexpected identities fail with the UP count marked Unknown. This failover policy requires UP members even though native node-status upgrade checks may accept ADMIN_DOWN.
* **Gateway evidence:** Each HA entry must identify a distinct transport node with a recognized state. Missing, duplicate or conflicting identities fail with redundancy counts marked Unknown. A missing or malformed per-node status list fails; an explicitly empty list means no service routers and is omitted from HA assessment.
* **Notes:** BGP/BFD neighbor state and upstream reachability are not tested.

Clusters that report physical or mixed Edge deployment types warn. For each physical Edge, verify the server, NIC, driver, and firmware against the requirements for the selected NSX target. [Verify bare-metal Edge compatibility (KB 455158)](https://knowledge.broadcom.com/external/article/455158/guidelines-for-bare-metal-edge-compatibi.html)

#### NSX Host Registration Coverage

* **Source environments:** VCF 9.0, VCF 9.1
* **Purpose:** Compares all NSX policy host registrations with the owning SDDC Manager’s complete host inventory, including shared domains. A host name missing from the manager fails; incomplete or ambiguous evidence reports Error.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Reads the policy host-transport-node inventory for the default site and enforcement point, with complete cursor traversal. The manager’s declared NSX VIP must match the selected endpoint.

  Host names are compared without DNS alias guesses. This checks registration by name, not UUID equality, versions, credentials, connectivity, or full target-bundle readiness. Empty host inventory is Skipped.
* **Remediation:** Review each listed host and its intended manager/NSX ownership. Reconcile through supported host import or removal workflows after confirming the intended deployment. Do not delete or re-register hosts solely to clear a finding.

  Restore API access for unavailable evidence. For unresolved differences, [open a Broadcom Support case](https://knowledge.broadcom.com/external/article/142884) with both inventories, then rerun this check after corrections.

If multiple domains share the NSX instance, the check also reads current host deployment state. Failed or unverified states produce a warning when registration succeeds. Review the affected host in NSX Manager and use the native upgrade results to verify the selected stage. [Investigate shared dataplane failures (KB 455606)](https://knowledge.broadcom.com/external/article/455606/vcf-upgrade-fails-with-not-all-vcenters.html)

On VCF 9.1, the check also reads active dataplane eligibility from the owning SDDC Manager. An eligibility blocker names the affected domain and bundle. Review vCenter and ESX upgrade completion across the domains that share the NSX instance. If those components are current, resolve any host installation failures under **System > Fabric** before retrying finalization. Without a domain selection, the check reads the management NSX instance. The owning manager supplies one domain, host inventory, and eligibility traversal per check. For each blocked VIP, the check reads Fabric host status in a bounded paginated request. [Review the VCF 9.1 upgrade sequence (KB 440630)](https://knowledge.broadcom.com/external/article/440630)

#### NSX Federation Configuration

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Reports unique Federation site paths from each instance's management NSX Manager and warns for upgrade-plan review. Supports VCF 5.2 and vSphere.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:** Explicit HTTP 404 is Skipped because the endpoint returned no configuration; confirm Federation status separately. Missing, malformed or duplicate site evidence and other API failures report Error. Does not validate Global Manager versions, synchronization, standby readiness or target compatibility.
* **Remediation:** Review [KB 435153](https://knowledge.broadcom.com/external/article/435153/nsx-federation-upgrade-sequencing-global.html) for Global Manager-first sequencing and verify the selected target's interoperability before proceeding.

#### NSX Latency Profile (pNIC Latency Stats)

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Verifies that no NSX latency-monitoring profile has pNIC latency stats enabled on an NSX Manager older than 4.2.1.2, since that combination is a known upgrade blocker (KB 376769). Excluded from VCF 9.0 scans because the defect was fixed in NSX 4.2.1.2.
* **Blocks upgrade?** Yes
* **Informational only check?** No

#### NSX Manager and Edge Password Expiration

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks the admin/audit/root account password expiration on NSX Manager and every NSX Edge transport node, flagging accounts that are already expired or expiring within the configured warning period (30 days by default).
* **Blocks upgrade?** No
* **Informational only check?** No

* **Scope:** VCF 5.2 and VCF 9.0 read complete NSX system-account inventory and expiration metadata through SDDC Manager. VCF 9.0 binds inventory, task and poll requests to the owning manager. An environment can have no Edge nodes. The check reads the native password lifetime from each NSX node, including in direct vSphere mode.
* **VCF 9.0 Operations evidence:** When the scan has Operations credentials, it also compares the local accounts with **Fleet Management > Passwords > VCF Instances** for the owning manager. Missing accounts, reported disconnections or expiry, and unavailable Operations evidence warn for review. A valid Operations record does not override an SDDC Manager finding.
* **Results:** Expired passwords fail; passwords expiring in fewer than the configured number of days warn. When SDDC Manager cannot find an account's credentials, its unavailable expiry is informational; the check is Skipped unless another account has a warning, failure or error. Other missing, malformed or unknown expiration evidence reports Error. Automatic rotation does not suppress an expiration finding.
* **VCF 9.0 remediation:** Review the account under **Fleet Management > Passwords > VCF Instances** in VCF Operations. Use [KB 408116](https://knowledge.broadcom.com/external/article/408116/unable-to-manage-certificates-or-passwor.html) for an empty instance view and [KB 379319](https://knowledge.broadcom.com/external/article/379319/) for failed password workflows. Contact Support rather than editing the database.
* **Persistent NSX Manager Password Expired alarm:** If expiration was disabled through Linux, use the NSX CLI to verify it with `get user <username> password-expiration` and set a finite interval that meets your password policy with `set user <username> password-expiration <days>`. Confirm the alarm clears and recheck VCF Operations. [KB 453339](https://knowledge.broadcom.com/external/article/453339)

* **Direct vSphere evidence:** NSX `PASSWORD_EXPIRED` always fails, including when age metadata is missing or reports a zero lifetime. An active account with a verified zero lifetime warns. NSX Manager policies of 9999 days also warn because VCF 9.x can interpret that setting as no expiry. [KB 441866](https://knowledge.broadcom.com/external/article/441866) Other missing, malformed or out-of-range lifetime/age values remain Unknown and fail; valid accounts on the same node remain visible. Numeric limits follow the native API: lifetime 0–9999 days and last-change age 0–2147483647 days.

#### NSX Manager API Rate Limits

* **Source environments:** vSphere 8.x, VCF 5.2
* **Purpose:** Compares NSX Manager's API limits with the legacy 100/40/199/30 diagnostic baseline. Differences warn; missing or malformed values report Error. This does not establish upgrade readiness.
* **Remediation:** Confirm the release-specific defaults and any Support-approved override before changing settings. [KB 379700](https://knowledge.broadcom.com/external/article/379700/nsxt-api-configuration-for-http-on-nsxt.html) describes the legacy limits and recommends changing them only with Support guidance.
* **Blocks upgrade?** No
* **Informational only check?** No

#### NSX Manager Backup History

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Evaluates backup configuration and cluster, node, and inventory backup history in one check. Each type fails when its latest attempt failed, no backup exists, or its last success is older than 48 hours; it warns between 24 and 48 hours.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Remediation:** If the check cannot read backup evidence, open **System > Lifecycle Management > Backup & Restore** in NSX Manager. Verify the saved configuration and job history. Restore API access and rerun before changing backup settings.
* **Notes:** Reads configuration once and reports configuration and history findings separately. Disabled scheduling fails. A destination matching the current SDDC Manager's normalized hostname or resolved IPv4/IPv6 address warns. An unconfigured or unresolved destination fails.

  Destination isolation is not applicable in vSphere mode without an SDDC Manager. Restore activity is evaluated separately below. Existing selections retain the `nsxt_backup_history` ID.

#### NSX Management Cluster Health

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Correlates control, management and overall cluster health with native upgrade phase and node service runtime in VCF 5.2, VCF 9.0 and vSphere modes. Reads cluster status, upgrade status summary, coordinator configuration and the paginated node inventory through the owning management NSX cluster.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Results:** All three planes must be `STABLE`. Overall and reported component upgrade phases must be `NOT_STARTED` or `SUCCESS`; failed, active, pausing and paused workflows fail readiness for a new upgrade. Manager and controller services must be running on nodes assigned those roles. Both coordinator checks require a literal IPv4 or IPv6 address in `enabled_on`, matching the native API contract. DNS names and abbreviated IPv4 values are rejected without resolution. Install/upgrade must be running on exactly one manager matching the configured coordinator address; standby nodes are not required to run it. Reported service health must be `STABLE` when present. Rows show node identity, service, state, overall upgrade phase and native failure details. Unknown or malformed evidence fails. An API error stops subsequent reads, preserves prior evidence and adds an explicitly unverified failure row. Correlated observations do not establish causality or replace native upgrade prechecks.
* **Remediation:** Resolve affected cluster nodes, required services and failed or unfinished upgrade workflows before starting a new upgrade. For VCF 9.0 and above, see [KB 386023](https://knowledge.broadcom.com/external/article/386023/nsx-manager-cluster-status-is-not-stable.html). Unverified coordinator ownership, health or API evidence requires investigation. The check reads status only.
* **Collection cost:** Sequential requests with no added concurrency or retries: one cluster status, one upgrade summary, one coordinator configuration, paginated inventory, one read per assigned manager/controller service and one coordinator runtime read. For three dual-role nodes and one inventory page, this is 11 requests. Live response size, memory, latency and timeout behavior have not been measured.

#### NSX Manager Sizing Consistency

* **Source environments:** VCF 9.1
* **Purpose:** Compares the current NSX Manager node sizes in selected domains when targeting NSX 9.1.2. Without a domain selection, checks the management cluster. Shared VIPs are checked once.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Results:** Matching sizes pass. Mixed or unverified sizes warn. Single-node clusters are skipped.
* **Remediation:** In NSX Manager, open **System > Appliances**. Compare vCPU and memory across the nodes. Ask Broadcom Support for the supported resize procedure. Verify cluster stability before retrying the upgrade. [Open a Broadcom Support case and reference KB 464674](https://knowledge.broadcom.com/external/article/142884)
* **Collection cost:** Uses one domain inventory request when domains are selected. For each distinct VIP, it reads node inventory and up to three node statuses in sequence. A failed status request stops further status reads for that VIP.

#### NSX Manager Restore State

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Remediation:** If the restore state is unknown, verify it in NSX Manager. Restore API access and rerun the check. Complete or resolve a confirmed active restore before upgrading.
* **Purpose:** Reads the NSX cluster restore status and fails for `RUNNING`, `SUSPENDED`, `SUSPENDED_BY_USER`, or `SUSPENDED_FOR_USER_ACTION`.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** `INITIAL`, `SUCCESS`, `FAILED`, and `ABORTED` are known inactive states. Passing establishes only that no restore is active; a prior failed or aborted restore is not proof of recovery success. Missing or unknown state and API failures report Error.

  This check reads status only and performs no restore actions. Runs against each VCF 9.0 instance's management NSX Manager; also supports VCF 5.2 and vSphere with configured NSX credentials.

#### NSX Manager Certificates

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Inspects the active HTTPS leaf certificate at the cluster VIP and each NSX Manager node, with one result row per endpoint. Certificates with 30 whole days or fewer remaining fail; those above 30 whole days through the configured warning period (45 days by default) warn. An active leaf that is not yet valid fails.

  For a selected **9.1 upgrade destination**, the VIP certificate must contain the VIP FQDN in its DNS SAN, and each Manager node API certificate must contain that node's FQDN in its DNS SAN. CN alone does not satisfy this requirement. Separate node certificates do not need the VIP name. A certificate shared across all endpoints must contain all Manager node FQDNs and the VIP FQDN in SAN. Matching is literal and ignores case and a terminal DNS dot; IP endpoints require IP SANs. See [Broadcom KB 443348](https://knowledge.broadcom.com/external/article/443348/workload-domain-import-into-vcf-operatio.html).

  For 9.1, the check also reads the complete certificate inventory once and matches each Manager node ID to exactly one `CBM_CORFU` service binding. Separate rows report validity dates, client authentication, server authentication, and purpose status. Missing, conflicting or unreadable evidence fails while verified peers remain visible. Explicit EKU restrictions must permit both authentication purposes; absent EKU or `anyExtendedKeyUsage` is reported as unrestricted. The first PEM leaf is assessed; appended CA certificates cannot supply missing leaf purposes. Chain trust, key usage constraints and live Corfu service presentation are not established. Follow [Broadcom KB 440244](https://knowledge.broadcom.com/external/article/440244) to replace incompatible certificates before upgrading.

  The selected destination controls this rule across VCF 5.2, vSphere and VCF 9 source environments. “Latest” uses the resolved NSX destination; an unresolved destination reports Error. Other destinations retain the existing literal CN/SAN identity rules: VIP name at the VIP endpoint, and own FQDN plus VIP name at each node. Missing node FQDNs fail rather than guessing identities.
* **Blocks upgrade?** Yes
* **Informational only check?** No
* **Notes:** Supports VCF 5.2, vSphere and each VCF 9.0 instance's management NSX Manager. Reports expiry and required name coverage separately. Unreachable endpoints and missing required names fail the check.
  * Inspection sends no application credentials and does not establish chain trust, revocation or transport-node certificate readiness.
* **SDDC Manager trust:** For a 9.1 destination, the check reads the owning SDDC Manager's trust decision for each distinct NSX VIP in selected domains. Without a domain selection, it checks the management VIP. If SDDC Manager reports that the certificate is untrusted, verify the active chain on the domain's **Certificates** tab, trust it, and retry the upgrade precheck. Missing or conflicting records warn. [Restore NSX Manager certificate trust (KB 442766)](https://knowledge.broadcom.com/external/article/442766)
* **VCF 9 renewal context:** Optional Operations metadata must match the owning manager/domain, active VIP certificate SHA256 and exact public leaf expiry. Reports renewal setting, state and outcome separately; other certificate scopes remain Unknown. Failed enabled renewal warns when expiration otherwise passes. Enabled renewal never suppresses critical or expired findings, and no renewal setting is changed.

* **VCF 9.0 scope:** The management NSX cluster for each selected SDDC Manager. Applied certificate inventory does not establish transport-node certificate readiness. For self-signed recovery, review [KB 369034](https://knowledge.broadcom.com/external/article/369034); NSX 9.x prefers UI certificate management.


#### NSX Manager-to-Policy Readiness

* **Source environments:** VCF 5.2

For a VCF 9 destination, the check reads current pre-promotion counts from the management domain’s NSX 4.x Manager. Pending objects or incomplete counts produce a warning. Review the reported object types and promote the objects that still require migration. Confirm the selected upgrade in NSX after promotion. [Promote Manager objects to Policy (KB 396253)](https://knowledge.broadcom.com/external/article/396253/runbook-to-promote-manager-objects-to-po.html)

If the check lists IP pool allocations, verify them before making changes. NSX can report allocations that don’t need promotion. [Verify IP pool allocation counts (KB 459420)](https://knowledge.broadcom.com/external/article/459420)

#### NSX Manager Node Install/Upgrade Service

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks that the NSX Manager node install/upgrade service is enabled and reports a literal IPv4 or IPv6 coordinator address. DNS names are rejected without resolution. Missing or non-boolean enablement state reports Fail; a disabled service or invalid coordinator address fails.
* **Scope:** Reads the service configuration in VCF 5.2, vSphere, and VCF 9. Coordinator reachability is outside this check.

* **Blocks upgrade?** No
* **Informational only check?** No

#### NSX Manager Active Alarms

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reads complete OPEN and ACKNOWLEDGED alarm inventories. Native upgrade event IDs are evaluated without an age limit. Other OPEN alarms retain the configurable lookback (default 30 days), failing for CRITICAL/HIGH severity and warning for lower or unknown severity.
* **Upgrade events:** Duplicate Manager IP, very high Manager config-disk usage and expired passwords fail. Very high Manager CPU, disk or memory usage and passwords approaching expiration warn, following the NSX QE 9.1.0 catalog. Native event severity takes precedence over general alarm severity.
* **Evidence:** Rows preserve event ID, alarm state, severity, last-reported date, affected nodes and instance count. The report retains alarms from validated pages and flags incomplete coverage. A confirmed failure remains a failure when a later query fails. Invalid alarm state or timestamp fails. API status queries are sequential, independently paginated and stop on failure; live response-size, latency, memory and timeout behavior have not been measured.
* **Blocks upgrade?** No automatic blocking; review Fail findings before upgrading.
* **Informational only check?** No
* **Limits:** These seven event rules do not establish complete target-bundle readiness. Resolve listed events and restore unavailable evidence before rerunning this check. General NTP alarms remain visible when they match the OPEN alarm lookback.

#### NSX Node Disk Space

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Checks filesystem utilization and reports available space on every NSX Manager appliance and transport node. Usage above 75% warns, except `vsantraces` above 95%; equality passes.
* **Scope:** Reads paginated node inventories through each instance's owning NSX Manager API, then queries each unique node sequentially. Manager `/image`, `/config`, and `/tmp` mounts must each have exactly one valid measurement. Filesystem capacity values are reported from the API's kilobyte telemetry.
* **Results:** Missing, duplicate required mounts or invalid measurements report Fail. Inventory failure stops status requests for that inventory. A failed node read retains evidence from healthy peers and the independent inventory; unavailable capacity stays unknown.
* **Limits:** Utilization thresholds are health advisories. Passing does not establish capacity for the destination upgrade bundle. Target-specific free-space requirements, Edge upgrade datastore headroom, and inode availability remain unverified.
* **Blocks upgrade?** No
* **Informational only check?** No

### vSAN

#### vSAN Cluster Health

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

If your 9.1 upgrade crosses a major ESX version, verify that enabled File Services can evacuate its nodes. File Services affinity rules can leave a cluster on mixed ESX releases. [Resolve File Services evacuation blockers](https://knowledge.broadcom.com/external/article/430981)

* **Purpose:** Preserves overall green Skyline Health and its per-cluster breakdown, and independently evaluates required native health tests by exact group/test ID and allowed health states. Includes compute-only clusters where the reference rules apply.
* **Reference profiles:** VCF 9 and standalone vSphere use the released VCF 9.0 reference (36 predicates, including 32 group/test predicates). VCF 5 selects 5.0, 5.1 or 5.2.5 from the owning manager version; unmapped versions skip supplemental assessment while retaining the overall-health result. Direct PowerShell calls can select `-NativeProfile VCF5.0`, `VCF5.1`, `VCF5.2.5` or `VCF9.0` after reviewing applicability. These are reference rules, not certification for the destination bundle.
* **Applicability:** Uses observed OSA/ESA/Max, compute-only, RDMA, encryption, remote datastore and image-management state. The owning manager supplies workflow storage type and independently expected stretched topology. Missing declarations remain unknown.

  For standalone or direct calls, supply authoritative metadata through `-ClusterExpectations @{ 'vc.example.com/domain-c123' = @{ DatastoreType = 'VSAN'; ExpectedStretched = $false } }`; keys include the exact owning vCenter and cluster managed-object ID. Witness observations never establish the expected topology.
* **Results:** Each predicate shows native IDs, observed and accepted health, timestamp and verdict. Allowed colors and warning severity vary by rule; green/info acceptance is not universal. Missing required tests, malformed or duplicate evidence, unknown applicability and incomplete collection remain visible as supplemental Error rows without changing the overall-health result. Explicitly optional missing tests and verified inapplicable rules are Skipped.

  Silenced/skipped required tests are reported as Skipped and do not change the combined result. Results show clusters with overall-health warnings alongside failed clusters. Verified native Fail and Warning findings affect the check status. The overall-health policy can remain more conservative than individual native predicates. Overall-health collection failures report Error. Restore access to Skyline Health and rerun the check.
* **Collection:** Required-test collection reuses its cluster inventory and native views per vCenter, with one summary request per applicable cluster. It requests `fetchFromCache=false` with a null VM-creation timeout. In VCF 9, aggregate health also explicitly disables VM creation while querying current results. No remediation or configuration change runs.

  Processes up to 128 groups and 5,000 test records per cluster; larger responses report incomplete coverage. Reported timestamps do not certify freshness. A successful empty witness inventory means no observed stretched topology. Live validation covers one lab cluster at each of two managers; other storage topologies and fleet-scale collection behavior remain unverified.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vSAN Disk Format Compatibility

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Checks OSA disk-group and ESA storage-pool formats against the installed cluster's native format ceiling and the selected ESX target's documented format support. Every 9.1.x build shares one format ceiling and is reported as 9.1.x. Keeps the existing OSA version-3 floor and native current-update findings separate. Uses exact owning-vCenter cluster/host IDs; duplicate names cannot mix cluster membership.
* **Scope:** VCF 5.2, vSphere and VCF 9. Defaults to the latest ESX release in the shipped release catalog. The scan's destination selector is forwarded to each assessment.

  VCF 5 destinations resolve the ESX component in the owning manager's release BOM; modern three-part families resolve through the existing shipped ESX catalog. Direct calls accept `-VcfDestinationRelease`.
* **Target interpretation:** [KB 327034](https://knowledge.broadcom.com/external/article/327034) defines cumulative format support; [KB 381160](https://knowledge.broadcom.com/external/article/381160) confirms release formats for OSA and ESA. A target ceiling is **not a pre-upgrade minimum**. For example, current format 21 can pass the format comparison against target 9.1's ceiling of 23.

  Evaluate format conversion after the supported host/witness upgrade sequence. No conversion is triggered.
* **Evidence:** Every cluster requires a unique configuration with explicit vSAN and OSA/ESA state. Disconnected hosts, missing formats, unknown releases, inconsistent identities, empty cluster storage inventory or incomplete workers report Error. Verified native update failures, formats exceeding a supported ceiling and the existing OSA floor violations remain Fail alongside collection errors.

  All evidence rows remain visible. Format compatibility does not certify the complete host upgrade path, package, hardware, witness or policy compatibility.
* **Collection:** OSA disk groups use bounded inventory reads. ESA storage-pool disks are read through the shared host dispatcher at configured host concurrency. Each request targets one host, and SDK disk objects remain inside its worker. A collection failure prevents queued hosts from starting further disk reads; already active requests may finish, and completed evidence remains visible. `-MaxConcurrentHosts` controls simultaneous host reads.

  Cluster conversion prechecks run once per valid cluster. Resource-check views are reused for serial evacuation simulations; these do not convert disks or modify storage. Disk mount and health findings remain in their existing check.
* **Blocks upgrade?** No
* **Informational only check?** No

**vSAN Disk Format Compatibility** reports when a format change is required before ESX upgrade or recommended afterward. Expand **View evidence** for native conversion readiness, data movement, existing resync bytes/ETA, and independent evacuation capacity scenarios. Native estimates describe installed hosts; rerun after upgrading ESX to validate the target conversion. Object-format upgrades are assessed separately and can prevent rollback. Capacity simulations run serially, stop after a failure, and schedule at most 16 scenarios per cluster within 30 seconds; individual API latency can extend elapsed time. Partial results remain warnings, not approval for the complete rolling transition.

Movement-time ranges require explicit sustained throughput assumptions. For direct PowerShell calls, pass both `-PlanningResyncMinimumMiBPerSecond 100` and `-PlanningResyncMaximumMiBPerSecond 250` to `Test-VcfVsanDiskformatVersionCheck` to model 100–250 MiB/s. Without both bounds, movement time stays Unknown. These estimates exclude conversion overhead, synchronization waits, and object-format work; total conversion duration remains Unknown. Existing resync ETA describes current work only.

#### vSAN Disk Group Mount Status

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Verifies every vSAN disk group across all workload domains is mounted, with per-disk tier, format, and cluster-level dedup/compression/encryption detail.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * Collects up to 10 hosts per vCenter concurrently by default, adjustable up to 50 via the `Host scan parallelism` Advanced Setting in the web UI (or `-MaxConcurrentHosts` on `Test-VcfVsanCheckDiskAndGroup` directly), since each host's disk group, disk, and esxcli collection is an independent round trip. The setting is shared by all ESX checks, vSAN HCL, vSAN Disk Group Mount Status, and unassigned-host reads in Hotfix Version Alias Coverage.

  * If only unreachable hosts remain unassessed, the check reports Warning and names the hosts. Other unreadable members, failed ESXCLI health queries, and incomplete ESA collection report Fail. Collected disk records remain available, and known disk failures retain precedence.

#### vSAN Inaccessible Objects

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Flags vSAN objects with unhealthy or policy-noncompliant status across every vCenter attached to SDDC Manager, correlates each with the cluster's resync backlog, and points to the affected cluster and a KB for remediation.
* **Blocks upgrade?** No
* **Informational only check?** No

* **Notes:** Accessible remote objects are healthy. Objects that are actively resyncing report Warning with remaining GB and ETA. Inaccessible objects, rebuilds that are not running, noncompliance with no resync in progress and an unreadable backlog fail; missing identity or unrecognized evidence reports Error. Omitted policy compliance does not establish a completed policy assessment.

#### vSAN Hardware Compatibility List (HCL)

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0
* **Purpose:** Matches every ESX host's storage controller, NIC, and drive PCI identity (and, for NICs, driver/firmware combination) against Broadcom's published vSAN Hardware Compatibility List for the target ESX upgrade release.
* **VCF 9.0 scope:** Runs per saved SDDC Manager. Uses the configured VCF destination release and shared host parallelism setting. Verify missing or incompatible hardware against the [Broadcom Compatibility Guide](https://compatibilityguide.broadcom.com/) before deciding on a driver, firmware, or hardware change.
* **Blocks upgrade?** VCF Upgrade PreCheck reports a Fail as a blocking readiness finding. vSphere Lifecycle Manager (vLCM) can stop ESX image remediation if a storage controller uses an unsupported driver and firmware combination. The cluster’s remediation settings can make hardware compatibility warnings block remediation. [Storage controller incompatibility (KB 455090)](https://knowledge.broadcom.com/external/article/455090/vsan-cluster-upgrade-fails-during-image.html) · [vLCM remediation settings (KB 423828)](https://knowledge.broadcom.com/external/article/423828/intel-volume-management-device-used-by-v.html)
* **Informational only check?** No
* **Notes:**
  * Hosts with both VMware PVSCSI and vmxnet3 adapters are skipped with the reason “nested lab environment.” Other hosts in a mixed environment are still assessed.
  * Only hardware currently in use by vSAN can fail this check. A storage controller, NIC, or drive not currently backing vSAN is still shown in the report (in a collapsed "All Components Not Used By vSAN" table) for visibility, but a compatibility or firmware issue on it never fails the check or counts towards its status.
  * A failed lookup of vSAN device usage reports an error, since the check cannot establish which hardware affects the cluster.
  * SDDC Manager can fail its own upgrade precheck if its HCL database is stale, even when vCenter’s copy is current. [Stale SDDC Manager HCL database (KB 316041)](https://knowledge.broadcom.com/external/article/316041)
  * Uses packaged HCL data. You can update it through **Data updates** without changing the vCenter HCL feed. The packaged snapshot covers ESX 8.0/8.0 Un and 9.0/9.1, so the report can distinguish devices certified only for an older release from devices with no certification data. If the local data does not cover the target ESX family, the check warns and leaves compatibility unverified.
  * Collects up to 10 hosts per vCenter concurrently by default, adjustable up to 50 via the `Host scan parallelism` Advanced Setting in the web UI (or `-MaxConcurrentHosts` on `Test-VcfVsanHclCompliance` directly), to keep large-fleet scans fast, since each host's storage controller/NIC/drive collection is an independent esxcli round trip. A workload domain with fewer hosts than the configured value simply runs all of them concurrently, with no error. The sub-progress line during a run (e.g. "Scanning N/Total hosts") still counts accurately with concurrent collection, but names whichever host most recently finished rather than advancing host-by-host in order. The setting is shared by all ESX checks, vSAN HCL, vSAN Disk Group Mount Status, and unassigned-host reads in Hotfix Version Alias Coverage.
* **Per-device status meanings** (the same table appears under "Status Reference" in the report):
  * `Compatible`: certified on the Broadcom Compatibility Guide for the target ESX release.
  * `FirmwareNotCertified`: listed on the Broadcom Compatibility Guide, but the driver/firmware combination in use is not a certified combination for the target ESX release. Change the driver or firmware to a certified combination; the installed firmware may also be newer than any certified one. **This fails the check** when the affected hardware is currently in use by vSAN.
  * `VsanModeNotCertified`: certified for the target ESX release, but not for this cluster's vSAN architecture (OSA or ESA). Replace the device with one certified for your architecture. **This fails the check** when the affected hardware is currently in use by vSAN.
  * `IncompatibleWithTargetRelease`: listed on the Broadcom Compatibility Guide, but only certified through an ESX release older than the target, so it is not supported on the target ESX release. Ask the vendor whether it is supported on the target release before upgrading. **This fails the check** when the affected hardware is currently in use by vSAN.
  * `NotListed`: not found in this tool's HCL data for any shipped ESX release. It may be unsupported, or newer than the packaged HCL data. Search the Broadcom Compatibility Guide; if the device is listed there, update the HCL data.
  * `NotVerifiableOffline`: a network adapter absent from the packaged data whose certification requires a manual guide check. Warns when in use by vSAN.
  * `Unknown`: could not be evaluated against the Broadcom Compatibility Guide (missing device identity, no HCL data for this device on any shipped ESX release, or an unreadable driver or firmware version). Does not fail the check.

#### vSAN Rebuild Headroom and Resync Forecast

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Estimates whether each vSAN cluster can absorb a host evacuation and how long the rebuild would take, using native full-migration evacuation plans, the live resync backlog and the cluster topology (stretched, fault domains or flat).
* **Thresholds:** Maximum host rebuild time defaults to 12 hours and minimum planning headroom to 20% of cluster capacity. Direct PowerShell calls can override both and supply a sustained rate with `-MaximumHostRebuildHours`, `-MinimumHeadroomPercent` and `-PlanningResyncMiBPerSecond`.
* **Forecast:** Forecasts are estimates. The rate is a supplied value, else the rate implied by the live resync ETA, else a built-in planning default per architecture that is halved for stretched clusters and capped by any vSAN resync throttle. Headroom subtracts the evacuated data and the live backlog from free capacity and is a conservative planning figure; only a native extra-space requirement is authoritative.
* **Results:** A native extra-space requirement, an unsuccessful evacuation plan, insufficient headroom, or missing or invalid evidence fails. If reported extra space is invalid, run the vSAN Data Migration Pre-check with **Full Data Migration** for the affected host. A forecast above the limit, or any active or suspended resync, warns. Clusters without vSAN are skipped. Hosts already in maintenance mode skip the evacuation simulation and report Warning, with headroom and forecast marked as not assessed.
* **Rolling upgrade:** Verify that vSAN has no active resync before starting the cluster upgrade. After each upgraded host exits maintenance mode, wait for resync to finish before putting the next host into maintenance mode. In vCenter, open the cluster and select **Monitor > vSAN > Resyncing Objects**. Resolve suspended resync. [vSAN upgrade best practices (KB 326927)](https://knowledge.broadcom.com/external/article/326927)
* **Evacuation capacity:** If VCF Upgrade PreCheck could not verify full evacuation capacity, run the native vSAN Data Migration Pre-check with **Full Data Migration** selected for the affected host. Resolve confirmed capacity or headroom shortages before maintenance.
* **Reading results:** Expand cluster and host groups for planning evidence. The check uses host inventory IDs to match fault domains. If a later evacuation plan fails, the report keeps completed host findings and shows incomplete coverage under cluster evidence.
* **Blocks upgrade?** No
* **Informational only check?** No

#### vSAN Trace Ramdisk Headroom

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1

VCF Upgrade PreCheck reads trace ramdisk usage from each vSAN host. A full ramdisk fails and usage at or above 90% warns. The report also warns when evidence is missing for a cluster’s vSAN status or a host’s usage.

Review the affected host’s trace retention or the persistent scratch option before maintenance. [Restore vSAN trace ramdisk headroom (KB 326990)](https://knowledge.broadcom.com/external/article/326990)

#### vSAN Service Authentication

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Reads one vSAN-enabled cluster configuration per vCenter. If the vSAN API keeps rejecting authentication after reconnecting, the check reports a failure for that vCenter.
* **Lockout evidence:** If appliance guest access is available, the check looks for a recent `vsansvc` lockout in `vsanvcmgmtd.log`. For a confirmed lockout on vSAN 9.0.x or 9.1.x, see [Broadcom KB 459439](https://knowledge.broadcom.com/external/article/459439/notauthenticated-error-occurs-during-vsa.html).
* **Blocks upgrade?** No
* **Informational only check?** No

#### vSAN Witness Host Version

* **Source environments:** vSphere 8.x, VCF 5.2, VCF 9.0, VCF 9.1
* **Purpose:** Compares current witness and data-host ESX builds in stretched and two-node vSAN configurations, including VCF 9. Uses exact cluster and host inventory IDs within the owning vCenter, so duplicate names cannot mix cluster membership. Missing witness assignments warn; verified mismatches fail under the existing nonblocking build-parity policy. This is a current-build comparison, not selected-target certification.
* **Blocks upgrade?** No
* **Informational only check?** No
* **Notes:**
  * An explicitly non-stretched cluster is skipped. If vCenter reports a stretched cluster without a witness, verify the witness assignment in the owning vCenter and rerun the check. Missing or invalid build, inventory, or topology evidence fails verification.
  * All witness, data-host and topology rows are retained. A known mismatch remains Fail alongside collection Errors.
  * Uses bulk vCenter inventories; there are no per-host collection calls requiring the ESX worker pool.
  * Review [KB 438341](https://knowledge.broadcom.com/external/article/438341/esx-host-compliance-fails-adding-host-to.html) for VCF 9 witness/data-host version and build guidance. The check does not determine upgrade sequencing or target compatibility. Positive stretched/two-node topology remains fixture-tested until a matching live environment is available.
