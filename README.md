# VCF Upgrade PreCheck

[![PS Version](https://img.shields.io/powershellgallery/v/VcfUpgradePreCheck?label=Version)](https://www.powershellgallery.com/packages/VcfUpgradePreCheck)
[![PS Gallery Downloads](https://img.shields.io/badge/dynamic/xml?url=https%3A%2F%2Fwww.powershellgallery.com%2Fapi%2Fv2%2FFindPackagesById%28%29%3Fid%3D%27VcfUpgradePreCheck%27&query=sum%28%2F%2F*%5Blocal-name%28%29%3D%27VersionDownloadCount%27%5D%29&label=PS%20Gallery%20Downloads)](https://www.powershellgallery.com/packages/VcfUpgradePreCheck)
[![Downloads](https://img.shields.io/github/downloads/vmware/vcf-upgrade-precheck/total?label=GitHub%20Release%20Downloads)](https://github.com/vmware/vcf-upgrade-precheck/releases)
[![Changelog](https://img.shields.io/badge/Changelog-Read-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/License-Broadcom-green.svg)](LICENSE.md)

Use VCF Upgrade PreCheck from a Windows, macOS, or Linux workstation. Assess vSphere 8.x, VMware Cloud Foundation (VCF) 5.2, or VCF 9.0 before upgrading to VCF 9.1. You can also check infrastructure and management service health on an installed VCF 9.1 fleet. Upgrade reports identify potential blockers, items to review, and prerequisites the scan couldn’t verify.

<!-- BEGIN README-MD-ONLY -->

<!-- markdownlint-configure-file { "MD033": { "allowed_elements": ["a"] } } -->

- [Install and launch](#install-and-launch)
  - [Installation](#installation)
    - [PowerShell Gallery](#install-from-the-powershell-gallery)
    - [GitHub release ZIP](#install-from-a-github-release-zip)
    - [Git clone](#install-from-a-git-clone)
    - [Docker](#docker)
  - [Initialize and launch](#initialize-and-launch)
- [Add an environment](#add-an-environment)
  - [Add an installed VCF 9.1 fleet](#add-an-installed-vcf-91-fleet)
- [Run a scan](#run-a-scan)
- [Scan an installed VCF 9.1 fleet](#scan-an-installed-vcf-91-fleet)
  - [Assess a Fleet Lifecycle patch plan](#assess-a-fleet-lifecycle-patch-plan)
- [Health checks](#health-checks)
- [Review results](#review-results)
- [Deployment requirements](#deployment-requirements)
- [Check coverage](#check-coverage)
- [Test Log Management on VCF 9.1](#test-log-management-on-vcf-91)
- [Configure scan and data settings](#configure-scan-and-data-settings)
- [Update or remove VCF Upgrade PreCheck](#update-or-remove-vcf-upgrade-precheck)
- [Troubleshoot](#troubleshoot)
  - [Collect logs](#collect-logs)
- [Local browser access and support exports](#local-browser-access-and-support-exports)
- [GitHub releases](https://github.com/vmware/vcf-upgrade-precheck/releases)

<!-- END README-MD-ONLY -->

<a id="get-started"></a>

## Install and launch

<!-- BEGIN README-MD-ONLY -->

<a id="docker"></a>

Choose a native installation or [run VCF Upgrade PreCheck in Docker](docker/README.md). Docker supplies PowerShell, Python, and VCF PowerCLI in the image. For Docker, follow the linked guide from download through browser sign-in.

<!-- END README-MD-ONLY -->

For a native installation, use the PowerShell Gallery unless you need an offline ZIP or a repository checkout.

1. Check the [prerequisites](#prerequisites). [Install VCF PowerCLI](#install-vcf-powercli) if needed. Then [configure it for multiple vCenter connections](#configure-powercli-for-multiple-vcenter-connections).
2. Choose a [native installation method](#installation).
3. In a fresh PowerShell session, run `Initialize-VcfUpgradePrecheck`. When it succeeds, run `Start-VcfUpgradePrecheckServer` to open the app. See [Initialize and launch](#initialize-and-launch).

<a id="software"></a>

### Prerequisites

- [PowerShell 7.4 or later](https://learn.microsoft.com/en-us/powershell/scripting/install/install-powershell).
- [VCF PowerCLI 9.0 or later](#install-vcf-powercli).
- [Python 3.13 or later](#installing-python) available from the PowerShell session that runs VCF Upgrade PreCheck.
- A recent version of the Chrome, Firefox, or Safari web browser on the same workstation as VCF Upgrade PreCheck.
- [Network access](#network-access) and [component accounts](#access-rights) for the systems you plan to scan.

For the workstation that runs scans, use 8 GB of installed RAM as a starting point and aim to have 3 GB available when you start a scan. The memory a scan needs depends on how many hosts and VMs it covers and how many hosts it checks in parallel. On Windows, VCF Upgrade PreCheck also checks available memory at scan launch. If a scan runs low on memory, reduce **Host scan parallelism** in [Settings](#settings) or scan fewer workload domains at a time.

### Install VCF PowerCLI

You can use your existing VCF PowerCLI installation if it’s version 9.0 or later. For a new online installation, run this command to install the latest stable release from PowerShell Gallery.

```powershell
Install-Module -Name VCF.PowerCLI -Repository PSGallery
```

For an offline installation, use the current release ZIP and follow Broadcom’s offline installation steps. [Download the latest VCF PowerCLI ZIP](https://developer.broadcom.com/tools/vcf-powercli/latest/) · [Broadcom PowerCLI installation guide](https://developer.broadcom.com/powercli/installation-guide)

<a id="enabling-multiple-vcenter-connections"></a>
<a id="enable-multiple-vcenter-connections"></a>
<a id="configure-powercli-for-multiple-vcenter-connections"></a>

### Configure VCF.PowerCLI for multiple vCenter connections

Sign in to the workstation as the account that will run VCF Upgrade PreCheck. From PowerShell, check its saved setting for multiple vCenter connections.

```powershell
(Get-PowerCLIConfiguration -Scope User).DefaultVIServerMode
```

If the saved value is anything other than `Multiple`, set it before continuing. Scans use the saved setting.

```powershell
Set-PowerCLIConfiguration -Scope User -DefaultVIServerMode Multiple
```

<a id="choose-a-native-installation-method"></a>

### Installation

- [PowerShell Gallery](#install-from-the-powershell-gallery). Install the published module from PowerShell.
- [GitHub release ZIP](#install-from-a-github-release-zip). Download and extract the published ZIP, then run the bundled installer.
- [Git clone](#install-from-a-git-clone). Clone the repository and run the installer from the default branch checkout.

#### Install from the PowerShell Gallery

In PowerShell 7.4 or later, run the following command.

```powershell
Install-Module -Name VcfUpgradePreCheck -Repository PSGallery
```

<a id="install-from-the-partner-provided-zip"></a>

#### Install from a GitHub release ZIP

1. [Download the latest VCF Upgrade PreCheck ZIP](https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/VcfUpgradePrecheck.zip). Set `$zipPath` to the downloaded file, then extract it and locate the installer.

   ```powershell
   $zipPath = 'your_downloaded_zip_path'
   $folderName = "VcfUpgradePrecheck-$([Guid]::NewGuid())"
   $extractPath = Join-Path ([System.IO.Path]::GetTempPath()) $folderName
   Expand-Archive -LiteralPath $zipPath -DestinationPath $extractPath
   $scriptName = 'Install-VcfUpgradePrecheckModule.ps1'
   $installer = Get-ChildItem $extractPath -Filter $scriptName -File -Recurse |
       Select-Object -First 1 -ExpandProperty FullName
   ```

2. Run the installer and check the version and path in its output. The installer copies the module to `VcfUpgradePrecheck/<version>` under the first entry in `$env:PSModulePath`.

   ```powershell
   pwsh -File $installer
   ```

   On Windows, if the `RemoteSigned` execution policy blocks the downloaded installer, verify that the ZIP came from the official release link, then unblock the installer and retry.

   ```powershell
   Unblock-File -LiteralPath $installer
   pwsh -File $installer
   ```

#### Install from a Git clone

A clone starts on the repository’s default branch. For the latest published release, use the [PowerShell Gallery](#install-from-the-powershell-gallery) or the [GitHub release ZIP](#install-from-a-github-release-zip). To install from the repository, clone it and change to its directory.

```powershell
git clone https://github.com/vmware/vcf-upgrade-precheck.git
Set-Location ./vcf-upgrade-precheck
```

Run the installer from the repository directory.

```powershell
pwsh -File ./Install-VcfUpgradePrecheckModule.ps1
```

### Initialize and launch

1. Open a fresh PowerShell session. Run this command to set up the workspace and check prerequisites.

   ```powershell
   Initialize-VcfUpgradePrecheck
   ```

2. After initialization succeeds, start the app.

   ```powershell
   Start-VcfUpgradePrecheckServer
   ```

3. On first launch, **Share usage statistics with Broadcom** is selected. Clear the checkbox before choosing **Continue** to opt out. You can change your choice in **Advanced settings**. See [what Broadcom receives](#optional-usage-statistics).

VCF Upgrade PreCheck opens your default browser and signs it in. If this fails, see [Open or sign in to the browser](#open-or-sign-in-to-the-browser). If initialization reports conflicting VMware PowerCLI modules, see [Recover from VMware PowerCLI 13.3 conflicts](#recover-from-vmware-powercli-133-conflicts).

To restart an existing VCF Upgrade PreCheck server, run `Start-VcfUpgradePrecheckServer -Force`. Use this option only after confirming that VCF Upgrade PreCheck is using the selected port, because `-Force` can stop any process listening on that port. If another application is using the port, use `-Port` to start VCF Upgrade PreCheck on a different port.

<a id="managing-environments"></a>
<a id="manage-environments"></a>

## Add an environment

1. Open **Settings & Environments** > **Environments** > **Add Environment**.
2. Enter a **Display Name** and select the **Existing environment type** you run today.
   - **vSphere 8.0** covers vCenter 8.x with optional NSX Manager. Choose **Converge** to converge your existing vSphere environment, with optional Aria components. Choose **Import** to import its vCenter as a workload domain, with optional NSX Manager.
   - **VCF 5.2** covers VMware Cloud Foundation 5.2.x. VCF Upgrade PreCheck discovers Aria Suite Lifecycle through SDDC Manager when it’s deployed.
   - **VCF 9.0** covers a fleet managed by VCF Operations. VCF Upgrade PreCheck discovers its SDDC Managers, Fleet Manager, and management appliances during setup.
   - **VCF 9.1** covers an installed fleet. VCF Upgrade PreCheck discovers its SDDC Managers, management VCF Services Platform (VSP), and management appliances during setup.
3. Decide whether to leave **Enable guest OS checks** selected. These guest operating system (OS) checks use VMware Tools and vSphere Guest Operations. Clear it if VMware Tools or the required credentials are unavailable.
4. Select **Next**, then follow the setup instructions for your environment below.

### vSphere 8.0 and VCF 5.2

1. Enter the fully qualified domain name (FQDN) and username for vCenter or SDDC Manager. For vSphere, use the user principal name (UPN), such as `administrator@vsphere.local`. Keep the local vSphere single sign-on domain `vsphere.local` unless yours differs. Enter any NSX Manager details on the next step.
2. For vSphere **Import**, you can fill in the **Destination SDDC Manager** step. Enter its FQDN and username, then supply its password at scan time. This lets the scan check whether the source vCenter virtual machine (VM) connects to the destination management domain’s `VM_MANAGEMENT` port group. See the [check reference](CHECK_REFERENCE.md).
3. If you use Aria with vSphere **Converge** or VCF 5.2, follow [Configure Aria components](#configure-aria-components) on the **Aria Components** step. Otherwise, continue to **Review**.
4. Review the environment and select **Save**. VCF Upgrade PreCheck asks for passwords at scan time.

### VCF 9.0

1. Enter the VCF Operations FQDN, username, and password. Select **Connect and discover**, review the discovered systems, then select **Continue to SDDC Managers**.
2. Enter a username for each SDDC Manager and select **Next**.
3. Review the VCF Fleet Manager FQDN. Enter the password for `admin@local` and select **Connect and discover**.
4. Review the discovered components. If VCF Upgrade PreCheck finds VCF Automation, enter its **Provider Username** including the `@system` suffix, such as `admin@system`. Select **Continue to Review**, then select **Save**.

<a id="edit-an-environment"></a>
<a id="delete-an-environment"></a>

### Add an installed VCF 9.1 fleet

Use the **VCF 9.1** environment type to run health checks on an installed fleet.

1. Enter the VCF Operations FQDN, username, and password. Select **Connect and discover**, then review the discovered SDDC Managers and management VSP.
2. Select **Continue to SDDC Managers**. Enter a username for each discovered manager, then select **Next**.
3. In the **VCF Fleet Lifecycle** step, review the discovered management VSP endpoint and username. Enter that account’s password and select **Connect and discover**.
4. Review the discovered appliances. Enter the requested usernames for VCF Automation or VCF Operations for Networks if you plan to use those sign-ins. Select **Continue to Review**, then **Save**.

Enter the discovery passwords again when you [scan the fleet](#scan-an-installed-vcf-91-fleet).

For VCF 9.0, enter the VCF Operations and Fleet Manager discovery passwords again at scan time. To edit or delete a saved configuration, open **Settings & Environments**. Deleting a configuration leaves earlier reports and logs in the workspace.

When you change an environment’s **Display Name**, earlier reports stay in the `Findings/` folder for the previous name. The next scan saves its reports in a folder based on the new name. The UI looks for reports under the new name, so earlier reports may disappear from view.

## Run a scan

Set the target, select an environment, and run the recommended checks.

VCF Upgrade PreCheck connects to management endpoints over HTTPS. Scans require no SSH access. Checks leave installed software and configuration alone. Native SDDC Manager assessments can create task records, register an assessment data source on first use, or acquire a precheck lock.

<a id="assess-readiness-for-vcf-91"></a>
<a id="select-environments"></a>
<a id="run-checks"></a>

1. In **Settings & Environments** > **Advanced settings**, set **VCF Target Release** to your planned 9.1 release and select **Save**.
2. In **Run Scan**, select your environment and enter the requested passwords. Check the FQDN below each component name to confirm where the password will be used. See [Access rights](#access-rights) for the required accounts.
3. Select **Run Recommended Scan**. VCF Upgrade PreCheck verifies endpoints and credentials before scanning. If validation fails, correct the entry in **Credential Check** and try again.

The recommended scan includes the readiness checks that apply to your environment. To run just the applicable checks below, select **Run specific checks** in the **Health checks** card and pick them from the list.

| Source environment | Readiness checks                                                        |
| ------------------ | ----------------------------------------------------------------------- |
| vSphere 8.x        | **vSphere Component Upgrade Path**                                      |
| VCF 5.2            | **VCF 9.1 Upgrade Sequence**                                            |
| VCF 9.0            | **VCF 9.1 Upgrade Sequence** and **VCF Fleet Manager Import Readiness** |

### After VCF Management Services starts

For a VCF 9.0 upgrade, compare the expected Fleet imports from your report with the components registered in VCF Operations. Open the lifecycle task in VCF Operations to review its native precheck results. If the report flags an affected VCF Operations for Logs build, check for primary-node restarts before proceeding. [Review the upgrade sequence](https://knowledge.broadcom.com/external/article/440630) · [Review Fleet import tasks](https://knowledge.broadcom.com/external/article/441858) · [Resolve Logs restarts](https://knowledge.broadcom.com/external/article/439198)

<a id="scan-several-environments"></a>
<a id="rerun-checks-that-need-follow-up"></a>
<a id="discover-workload-domains-optional"></a>

### Health checks

The one-time picker starts with zero checks selected.

1. In **Run Scan**, select **Run specific checks** in the **Health checks** card. You can open the picker before selecting an environment.
2. In **Search all health checks**, search by check name, component, or description. The description below each check explains what it assesses. Select the checkbox for the check you want, such as **VMware Tools Compatibility**. You can also select individual optional diagnostics.
3. Select your environment and enter the requested passwords. Select **Run 1 check once** for a single check. For multiple checks, the button shows how many you selected.

If the one-time **Run** button is disabled because no environment is selected, hover over it to see what’s required.

If you already entered a search under **Customize Checks** and no components are selected, select **Search all checks for one run** to carry that search into the one-time picker.

The scan uses your selected environments and domains regardless of previous findings. Your regular selection and saved defaults stay intact.

Use **Customize Checks** to change the regular check selection before or after choosing an environment. Use **Choose domains…** to limit a VCF 5.2, 9.0, or 9.1 scan to specific workload domains. Select multiple environments to queue one scan per environment. After a fix, select **Rerun only previous errors, warnings, and failures** in **Health checks**.

## Scan an installed VCF 9.1 fleet

Use this workflow after you [add the installed fleet](#add-an-installed-vcf-91-fleet). Before scanning, make sure the workstation can reach the required services and that their APIs accept the configured credentials.

- VCF Operations, the management VSP, and each SDDC Manager configured for the environment
- VCF Automation, if you configured a sign-in for it
- The vCenter `/sdk` API and NSX Manager for each domain that SDDC Manager manages, including domains outside the scan selection

VCF Upgrade PreCheck uses the credentials stored in SDDC Manager to sign in to vCenter and NSX Manager. If vCenter answers on port 443 but `/sdk` is unavailable, restore the vCenter API before retrying. If you supply an SDDC Manager root password for guest OS checks, the appliance VM also needs running VMware Tools.

1. In **Run Scan**, select the saved **VCF 9.1** environment. Enter the requested passwords, including the management VSP password.
2. Select **Run Recommended Scan**. For a one-time scan, select **Run specific checks** in the **Health checks** card and pick the infrastructure or VCF Management Services checks you need.
3. Review the results after **Credential Check** passes and the scan runs.

### Assess a Fleet Lifecycle patch plan

Use this optional check to review saved prechecks for a patch between VCF 9.1 releases, such as 9.1.1 → 9.1.2. The plan ID identifies the saved plan in Fleet Lifecycle.

1. Run the native prechecks for the plan in Fleet Lifecycle.
2. On the Management VSP, call `GET /fleet-lcm/v1/upgrade-plans`. Match the plan by target version and creation time, then copy its `id`. [Get Upgrade Plans API](https://developer.broadcom.com/xapis/vcf-fleet-lcm-service-apis/latest/fleet-lcm/v1/upgrade-plans/get/)
3. In **Run Scan**, enter the ID in **Fleet Lifecycle upgrade plan ID (Optional)**. In **Health checks**, select **VCF 9.1 Fleet Patch Readiness** and start the scan.

In PowerShell, run `Invoke-VcfUpgradePrecheckVcf9Check` with `-EnvironmentType VCF9.1`, `-CheckId fleet91_patch_readiness`, and the plan ID in `-FleetPlanId`.

A saved native precheck can confirm a service-account failure or a stale Runtime resource pool. The report names the blocked component and gives the recovery action. If the plan has no usable saved result, run the native precheck and scan again. [Fleet Patch Readiness criteria and remediation](CHECK_REFERENCE.md#vcf-91-fleet-patch-readiness)

The Runtime backup check warns about uppercase SSH File Transfer Protocol (SFTP) hostnames. The ESX device check warns when the installed bnxtnet firmware matches a documented packet-loss issue. You can run both checks without a Fleet Lifecycle plan. [Runtime backup checks](CHECK_REFERENCE.md#vcf-services-runtime-backups) · [ESX device compatibility checks](CHECK_REFERENCE.md#esx-nic-hba-and-nvme-device-compatibility)

<a id="reading-results"></a>

## Review results

Start with the report summary. For installed VCF 9.1 fleets, look for **Review patch readiness** and blocking fleet health findings. Expand a finding to see its evidence, affected component or domain, and remediation.

<a id="review-check-results"></a>

| Result | What it means |
| --- | --- |
| **Blocking failure** | Resolve the finding before the affected upgrade phase, then rerun the check. The report names the phase when known. |
| **Non-blocking failure** | The result misses a check criterion. Review the evidence and remediation before upgrading. |
| **Warning** | Review the advisory and any follow-up in the finding. |
| **Error** | VCF Upgrade PreCheck couldn’t evaluate the check. Restore access or verify the prerequisite through the appropriate product workflow. |
| **Skipped** | Open the result to see why the check didn’t run. |
| **Passed** | The result met the check criteria for the scope shown. |

<a id="filter-results"></a>
<a id="track-scan-progress"></a>
<a id="environment-badges"></a>
<a id="password-complexity-findings"></a>

Select **Blocking failures only** to focus on upgrade blockers. Select **Failures** to include both failure levels. Use component and domain filters to narrow the report. Select **Show all** to reset filters. These controls also work in HTML reports.

Results appear as checks finish. Closing the browser leaves the scan running. To stop it, return to the app and select **Cancel**.

In the HTML report, expand **Scanned Resource Details** to see host counts and physical-core totals by vCenter and cluster. Expand a cluster to see individual hosts. The report labels partial totals. If the report says the scan omitted **ESX Host Connectivity**, select that check and rerun to collect core counts.

See the [check reference](CHECK_REFERENCE.md) for individual checks, including **VCF 9.1 Password Complexity**.

### Interpret certificate findings

The component sets the validity dates for certificates it issues. For a custom certificate, the issuing certificate authority sets those dates. VCF Upgrade PreCheck compares the reported expiration date with the readiness thresholds listed under **Validation Criteria**. The product can also enforce requirements such as specific certificate names for Fleet registration.

### Filter VM findings

Open a VM check in the report. Use **Search VM names** with the filters next to it. The report shows findings that match all active filters.

- **VM Virtual Hardware Compatibility.** Choose an exact **Hardware version**, such as `vmx-14`, or choose **vmx-14 or newer**. If you set a custom scan minimum, **Detail** shows it next to the default. Each finding shows the VM’s hardware version and the minimum the check used for that VM.
- **VM Network Adapter Review.** Expand a cluster and then a VM to see its flagged adapters. Select the **Pass** count to hide passing VMs. Choose an **Adapter type** to find VMs with that finding.
- **VMware Tools Compatibility.** Combine **Tools release** with **Tools status**. For example, choose `13.0.x` and **Update available**. You can also select an exact release or a reported version number. **Informational** means VMware Tools isn’t installed.

These filters also work in HTML reports. Select **Show all** to clear filters for the open check.

### Add a note to a check

Expand the check, select **Add note**, enter your note, and select **Save note**. The help icon beside **Add note** explains where the note is saved. Open **Notes** for the environment to review saved notes. Use **Check note drafts** in the report to resume an unfinished note.

<a id="exporting-your-report"></a>
<a id="report-dates-and-guest-os-checks"></a>

### Export a report

During a multi-environment scan, use **Download** beside the completed report and choose **HTML** or **ZIP**. If **Environment reports** shows tabs, select the completed environment first.

Use **Export** in the top toolbar to download the open report, or choose **Download** beside the report name. After a multi-environment scan finishes, use **Download** beside an environment in **Scan reports**. When at least two reports are available, select **Download all reports (ZIP)** in **Scan reports**.

- **HTML** downloads a filterable report.
- **PDF** opens the browser’s print dialog. Choose **Save as PDF** to create the file.
- **ZIP** downloads HTML, JSON, and CSV copies. A single-report ZIP also includes the environment’s resource estimate if you saved it in this browser session.

A report ZIP allows up to 128&nbsp;MiB per file, 2&nbsp;GiB of file contents, and 3,000 files. Export fewer reports if the archive exceeds its total size or file count limit. If one file exceeds 128&nbsp;MiB, narrow the scan scope to produce a smaller report. If a completed scan has JSON findings but no HTML report, use the retained JSON under `Findings`.

#### Choose which notes to export

Set **Notes in exported HTML** under **Settings & Environments** > **Advanced settings** > **Report exports**.

- **All saved notes** includes the environment’s notes and check notes from all scans. This is the default.
- **Only notes from each exported scan** includes only notes linked to the scan in each report.
- **No notes** omits notes from every report you download.

Select **Save** to apply your choice to HTML downloads, including HTML reports inside ZIP files.

## Deployment requirements

Confirm workstation access, component accounts, and workspace storage before your first scan.

<a id="system-requirements"></a>
<a id="installing-python"></a>
<a id="install-python"></a>
<a id="open-a-new-powershell-session"></a>

### Workstation setup

See [Prerequisites](#prerequisites) for supported platforms and software versions. Install Python 3.13 or later from [python.org](https://www.python.org/downloads/) or your platform’s package manager. On Windows, select **Add python.exe to PATH** if the installer offers it. Open a new PowerShell session and check that `python3 --version` or `python --version` reports the required version. If PowerShell can’t find the VCF Upgrade PreCheck commands, verify that `Get-Module -ListAvailable VcfUpgradePrecheck` lists the module.

### Network access

Allow the VCF Upgrade PreCheck workstation to reach the HTTPS ports for your environment. You can keep SSH port 22 closed for VCF Upgrade PreCheck.

For guest OS checks with VCF PowerCLI 9 and ESX 8.0 or later, allow outbound TCP 443 to the management interfaces of the hosts that can run the appliance VMs. Guest file transfers connect directly to those hosts even when PowerCLI connects through vCenter. Trust the certificate chain for each host in the scan runner’s trust store. [Broadcom KB 431327](https://knowledge.broadcom.com/external/article/431327)

For management API connections, check **Insecure TLS Settings** under **Advanced settings** > **Telemetry & overrides**. The status reflects PowerCLI’s Transport Layer Security (TLS) certificate setting, `InvalidCertificateAction`, when the server starts. Guest file transfers still require trusted ESX certificates when PowerCLI allows untrusted certificates. [PowerCLI certificate settings](https://developer.broadcom.com/powercli/latest/vmware.vimautomation.core/commands/set-powercliconfiguration)

| Component                      | Port                  | VCF 5.2  | VCF 9.0  | vSphere 8.x |
| ------------------------------ | --------------------- | -------- | -------- | ----------- |
| Aria Suite Lifecycle           | HTTPS (443)           | Optional | Not used | Not used    |
| Aria Automation                | HTTPS (443)           | Optional | Not used | Optional    |
| Aria Operations                | HTTPS (443)           | Optional | Not used | Optional    |
| Aria Operations for Logs       | HTTPS (9543)          | Optional | Not used | Optional    |
| Aria Operations for Networks   | HTTPS (443)           | Optional | Not used | Optional    |
| VMware Identity Manager (vIDM) | HTTPS (443 and 8443)  | Optional | Not used | Optional    |
| ESX *                          | HTTPS (443)           | Required | Required | Required    |
| NSX Manager                    | HTTPS (443)           | Required | Required | Optional    |
| SDDC Manager                   | HTTPS (443)           | Required | Required | Not used    |
| VCF Automation                 | HTTPS (443 and 30006) | Not used | Optional | Not used    |
| VCF Fleet Manager              | HTTPS (443)           | Not used | Required | Not used    |
| VCF Operations                 | HTTPS (443)           | Not used | Required | Not used    |
| vCenter                        | HTTPS (443)           | Required | Required | Required    |

\* Every ESX server in each cluster

For **VCF Automation Cluster Health**, allow the scan workstation to reach each Automation health service on TCP port 30006. In VCF 9.1, the check uses the Automation endpoint registered in Fleet Lifecycle. In VCF 9.0, it uses the hostname from Fleet Manager or falls back to the primary virtual IP address. The check warns if it can’t reach the endpoint or validate its certificate under the scan’s TLS setting.

### Access rights

Use the account and role listed for each configured component.

- `Named User`: The specified account is required.
- `Role`: Use a local or AD/LDAP account with this role unless noted otherwise.
- `Inherited`: The manager supplies access; no separate credentials are needed.
- Use the shell account to authenticate inside the appliance VM through VMware Tools when you enable guest OS checks.

The vRealize Automation (vRA) 8.x to Automation 9.1 migration workflow requires SSH access during upgrade preparation.

| Component                                 | Type (API/Shell) | Named User or Role?                       | Notes                                                                   |
| ----------------------------------------- | ---------------- | ----------------------------------------- | ----------------------------------------------------------------------- |
| Aria Suite Lifecycle                      | API              | Role: \<Inherited\>                       | Access inherited from SDDC Manager                                      |
| Aria Automation                           | API              | Role: Configuration Administrator         | Example user: `configadmin`                                             |
| Aria Automation                           | Shell            | User: root                                | Only for guest OS checks                                                |
| Aria Operations                           | API              | Role: PowerUser                           | Example user: `admin`                                                   |
| Aria Operations                           | Shell            | User: root                                | Only for guest OS checks                                                |
| Aria Operations for Logs                  | API              | Role: Super Admin *                       | Example user: `admin`                                                   |
| Aria Operations for Logs                  | Shell            | User: root                                | Only for guest OS checks                                                |
| Aria Operations for Networks              | API              | Role: Admin *                             | Example user: `admin@local`                                             |
| Aria Operations for Networks              | Shell            | User: support                             | Only for guest OS checks                                                |
| VMware Identity Manager (vIDM)            | API              | Role: Local administrator (System Domain) | Example user: `admin`                                                   |
| VMware Identity Manager (vIDM)            | Shell            | User: root                                | Only for guest OS checks                                                |
| Fleet Manager                             | API              | User: `admin@local`                       | Fixed account                                                           |
| VCF Automation (VCF 9.0)                  | API              | Provider account in the system domain     | Example user: `admin@system`; password verified at scan time            |
| NSX Manager (VCF 5.2 / 9.0)               | API              | Role: \<Inherited\>                       | N/A                                                                     |
| NSX Manager (vSphere)                     | API              | Role: admin                               | Example user: admin                                                     |
| vCenter managed by SDDC Manager (VCF 5.2) | API              | Role: \<Inherited\>                       | SSO credential retrieved from SDDC Manager                              |
| vCenter managed by SDDC Manager (VCF 5.2) | Shell            | User: root                                | Credential retrieved from SDDC Manager; no separate password entry      |
| vCenter (vSphere)                         | API              | Role: Administrator                       | Enter the account password; Example user: `administrator@vsphere.local` |
| vCenter (vSphere)                         | Shell            | User: root                                | Enter the appliance root password                                       |
| Separate vCenter hosting Aria VMs         | API              | Role: Administrator                       | Enter its account password for guest OS checks                          |
| SDDC Manager                              | API              | Role: ADMIN                               | example: `administrator@vsphere.local`                                  |
| SDDC Manager                              | Shell            | User: root                                | Only for guest OS checks                                                |
| VCF Operations                            | API              | Role: PowerUser                           | Example user: `admin`                                                   |

\* Local accounts only (no AD/LDAP)

<a id="aria-component-requirements"></a>

### Configure Aria components

Use the **Aria Components** step to add appliances to a vSphere **Converge** or VCF 5.2 environment.

Select a component type and choose **Add component**. Enter its **Display Name**, **FQDN**, and **Username**. For Aria Operations, Aria Automation, and Aria Operations for Logs, enter the node FQDN for one VM or the load balancer FQDN for two or more. For Aria Operations for Networks, enter the FQDN of one platform appliance.

For VMware Identity Manager (vIDM), the endpoint can be a load balancer. Allow HTTPS on ports 443 and 8443.

#### Enter appliance VM names

Enter each name as it appears in the vCenter inventory. Separate names with commas and fill in the required VM lists even if guest OS checks are off.

| Component | Required VM names | Optional VM names |
| --- | --- | --- |
| Aria Automation | One or three application nodes | |
| Aria Operations | One to 16 cluster nodes | Up to 200 cloud proxies |
| Aria Operations for Logs | One to 18 primary and worker nodes | Up to 20 log forwarder cloud proxies |
| Aria Operations for Networks | One to 15 platform appliances and at least one collector appliance | Additional collector appliances, with no configured limit |
| VMware Identity Manager | One or three appliance VMs | |

When you edit an environment saved with a single VM list, the form puts those names in the first list. Verify each list before saving. For Aria Operations for Networks, move collector names to the collector list.

#### Choose how to enter shell passwords

For guest OS checks, select **Appliances use different shell passwords** if a component’s appliances use different passwords. The section appears when you enter more than one appliance VM. At scan time, enter a shell password for each named VM in that component. Leave the option cleared to enter one shared shell password. Enter the API account password separately.

#### Enter certificate names

Enter the names that the certificate must include in its Common Name or Subject Alternative Names. Leave the optional field empty to skip the name check. For Aria Operations and Aria Automation, the field appears when you enter two or more VM names. For one VM, the check uses the node FQDN.

| Component | Field |
| --- | --- |
| Aria Operations | **FQDNs for Load Balancer and Cluster Nodes** |
| Aria Automation | **FQDNs for Load Balancer and Application Nodes** |
| Aria Operations for Networks | **FQDNs and IPs for Platform Appliances** |
| Aria Operations for Logs | No certificate name list |

#### Choose the vCenters that host the Aria VMs

With guest OS checks enabled, choose the **vCenter hosting the Aria VMs**. Use the source vCenter in vSphere mode or the management vCenter in VCF 5.2 when it hosts those VMs. For another shared vCenter, select **Use one other vCenter for all components** and enter its FQDN and username. If the components use different vCenters, select **Choose a vCenter for each component** and enter each vCenter’s FQDN and username.

If cloud proxies or collectors use another vCenter, select **Add cloud proxy vCenter** or **Add collector vCenter**. Enter that vCenter’s FQDN, username, and VM names. Add a group for each additional vCenter and enter any remaining proxies or collectors in the default vCenter list. **Credential Check** verifies guest access through the vCenter assigned to each VM.

You can scan VMs on another vCenter now. Before the VCF 9.1 upgrade, move the core Aria appliance VMs to the management vCenter. Collectors, cloud proxies, and log forwarders can stay on their existing vCenters.

<a id="check-details"></a>
<a id="supported-components-by-environment-type"></a>
<a id="check-totals-by-environment-type"></a>
<a id="check-totals-by-component-category"></a>

## Check coverage

The catalog contains more than 200 health and compatibility checks. The checks that run depend on the selected environment, components, and scan scope.

| Source environment | Core scope                                                             | Optional components                                                   |
| ------------------ | ---------------------------------------------------------------------- | --------------------------------------------------------------------- |
| vSphere 8.x        | vCenter and ESX                                                        | NSX and supported Aria components on **Converge**. NSX on **Import**. |
| VCF 5.2            | SDDC Manager, vCenter, ESX, and NSX                                    | Supported Aria components                                             |
| VCF 9.0            | SDDC Manager, vCenter, ESX, NSX, VCF Operations, and VCF Fleet Manager | VCF Automation                                                        |
| Installed VCF 9.1  | Infrastructure and management service health across SDDC Manager, vCenter, ESX, NSX, VCF Operations, and the management VSP | VCF Automation and VCF Operations for Networks |

The catalog lists these VCF Management Services checks by environment. Counts include optional checks.

| VCF Management Services | VCF 9.0 | VCF 9.1 |
| --- | --- | --- |
| VCF Automation | 2 | 2 |
| VCF Operations | 11 | 7 |
| VCF Operations for Networks | 5 | 6 |
| Log Management | 0 | 2 |
| Identity Broker | 0 | 1 |
| Fleet Manager and Fleet Lifecycle | 8 | 4 |
| VCF Services Runtime | 0 | 5 |
| **Total** | **26** | **27** |

Fleet Manager and Fleet Lifecycle include checks that span several appliances. On VCF 9.0, the shared management appliance upgrade path check covers VCF Operations for Logs and Identity Broker.

Use **Health checks** to see what applies to your selection. See the [check reference](CHECK_REFERENCE.md#check-totals-by-component-category) for coverage totals across all components, and the [VCF Management Services check descriptions](CHECK_REFERENCE.md#vcf-management-services) for criteria and remediation.

## Test Log Management on VCF 9.1

Run these PowerShell diagnostics to send test logs. Existing forwarding or alert rules can match the test records.

Connect to VCF Operations with an account that can access Log Management. Replace `ops.example.com` with your Operations hostname. Each diagnostic prompts before it sends a test log. Add `-WhatIf` to preview the action.

```powershell
Import-Module VcfUpgradePrecheck
$opsConnection = Connect-VcfOpsServer -Server ops.example.com `
    -Credential (Get-Credential) -NotDefault
```

Use the exact name of a configured forwarder to send one test message. The result reports the TLS handshake outcome when the forwarder uses TLS. Check the destination to confirm receipt. [Forwarder test API](https://developer.broadcom.com/xapis/log-management-api/latest/api/v2/logs/forwarders/test/post/) · [Configure forwarding to an external syslog server (KB 423960)](https://knowledge.broadcom.com/external/article/423960/how-to-forward-logs-from-vcf-operations.html)

```powershell
Invoke-VcfUpgradePrecheckLogManagementDiagnostic -Connection $opsConnection `
    -ForwarderName 'Security syslog'
```

Use `-Ingestion` to submit one uniquely tagged event and search for it in Log Management. VCF Upgrade PreCheck reports a warning if the event does not appear after six searches. Use the returned `SampleId` to look for the event later. [Troubleshoot ingestion failures (KB 423987)](https://knowledge.broadcom.com/external/article/423987/ingestion-troubleshooting.html)

```powershell
Invoke-VcfUpgradePrecheckLogManagementDiagnostic -Connection $opsConnection `
    -Ingestion
```

<a id="settings"></a>

## Configure scan and data settings

<a id="run-options"></a>
<a id="expiration-warnings"></a>
<a id="utilization-thresholds"></a>
<a id="management-vm-snapshots"></a>
<a id="timeouts-and-performance"></a>
<a id="hardware-collection-troubleshooting"></a>
<a id="usage-and-overrides"></a>

Open **Settings & Environments** > **Advanced settings**. Select **Save** to apply changes.

- In **Scan timing and resources**, set connection and credential check timeouts, host parallelism, scan memory, and SDDC Manager wait budgets.
- In **Alert and alarm checks**, set the shared lookback window for Aria Operations alerts and NSX Manager alarms.
- In **Virtual hardware**, compare hardware versions, set the scan minimum, or enable advisory warnings for E1000 and E1000e adapters.
- In **Report exports**, [choose which notes to include in HTML downloads](#choose-which-notes-to-export).

### Set minimum VMware Tools versions

Open **Settings & Environments** > **Advanced settings** > **Minimum VMware Tools versions** to set the VMware Tools policy for all environments.

Choose a minimum for **11.x**, **12.x**, or **13.x**, then select **Save**. If you previously used environment-level minimums, choose the shared values here. Each list shows releases compatible with both destination products. The options label compatible releases that Broadcom hasn’t tested. Leave a family at **No minimum** to use compatibility alone.

The report records the active minimums and warns when a reported release falls below its family’s minimum. If a change to the target release or matrix makes a saved minimum unavailable, review it in **Advanced settings**. Check Broadcom advisories separately for security patch requirements. See **VMware Tools Compatibility** in the [check reference](CHECK_REFERENCE.md).

### Data updates

VCF Upgrade PreCheck ships with vSAN Hardware Compatibility List (HCL) and interoperability data. Online update checks are off by default. In **Data updates**, you can enable online checks or load approved files offline. Updates replace the workstation’s local copy.

### Optional usage statistics

Sharing starts after you save an opt-in. Change your choice in **Advanced settings**. VCF Upgrade PreCheck stops future submissions when you opt out. A request already in progress may finish. Broadcom’s service policies govern data it has already received.

Broadcom receives launch and scan activity, the tool version, collection day, built-in check names and final statuses, and known source and target releases. It can also receive summaries of scan outcomes and whether issues cleared on follow-up scans. A randomly generated local ID links submissions. For completed or failed scans, VCF Upgrade PreCheck shares available vCenter instance UUIDs. Findings, credentials, environment names, and report identifiers stay local.

<a id="update-or-remove-precheck"></a>

## Update or remove VCF Upgrade PreCheck

<a id="update-from-a-new-zip"></a>

### Update an installation

Stop the server with `Stop-VcfUpgradePrecheckServer` before you update the module. If you started the server with `-Port`, pass the same port to the stop command.

- **PowerShell Gallery.** Run `Update-Module -Name VcfUpgradePreCheck`.
- **GitHub release ZIP.** [Run the installer from the new ZIP](#install-from-a-github-release-zip). Use this method to update a ZIP install or install a newer release alongside a Gallery version.
- **Git clone.** Open your existing checkout and run `git pull --ff-only`. After it succeeds, [rerun the installer](#install-from-a-git-clone) from that directory.

The ZIP installer keeps earlier version folders. If a previous ZIP installer put files directly in `VcfUpgradePrecheck/`, the new installer backs them up and prints the backup path.

Open a fresh PowerShell session and refresh the existing workspace. The refresh replaces the bundled tools, data, and documentation. Saved environments, settings, and separately downloaded compatibility data are stored under `Config`.

```powershell
Initialize-VcfUpgradePrecheck -RefreshTools -RefreshData
```

After the refresh succeeds, start the server and reload the browser tab.

```powershell
Start-VcfUpgradePrecheckServer
```

#### Recover from an older installed copy

If the module warns about ignored check files or a scan reports an unknown parameter, list the installed versions and module paths.

```powershell
Get-Module -Name VcfUpgradePreCheck -ListAvailable | Select-Object Version, Path
```

Identify the stale copy by its path. If you installed it from the Gallery and the version appears at one path, run `Uninstall-Module -Name VcfUpgradePreCheck -RequiredVersion` followed by that version.

For a manual install, remove the files for the identified copy. Keep any sibling version folders and your scan workspace. Reinstall from your chosen source if needed.

Open a fresh PowerShell session and verify the version and path PowerShell loads before refreshing the workspace again.

```powershell
Import-Module -Name VcfUpgradePreCheck -PassThru | Select-Object Version, Path
```

### Remove VCF Upgrade PreCheck

Stop the server with `Stop-VcfUpgradePrecheckServer`. If you started the server with `-Port`, pass the same port to the stop command. If you installed from the PowerShell Gallery, open a fresh PowerShell session and run `Uninstall-Module -Name VcfUpgradePreCheck -AllVersions`.

For a ZIP or Git clone install, list the installed versions and their paths.

```powershell
Get-Module -Name VcfUpgradePrecheck -ListAvailable | Select-Object Version, Path
```

Close every PowerShell session that uses the module. Delete only the version folder for the ZIP or Git clone copy you want to remove. If its manifest is directly in `VcfUpgradePrecheck/`, follow the steps to [recover from an older installed copy](#recover-from-an-older-installed-copy).

#### Optional: remove the workspace and user settings

Removing the module leaves your workspace in place, so a later reinstall picks up your saved environments and results. You can delete the workspace separately.

> **Warning:** This permanently deletes saved environments, configuration, scan results, and logs in the workspace. Back up anything you need first.

The default workspace is `~/VcfUpgradePrecheck`. Print the saved path and confirm it points to the workspace you intend to remove.

```powershell
$workspace = $env:VcfUpgradePrecheckBaseDirectory
$workspace
```

After verifying the path, delete the workspace.

```powershell
Remove-Item -LiteralPath $workspace -Recurse -Force
```

During setup, `Initialize-VcfUpgradePrecheck` adds a line to your PowerShell profile that sets `VcfUpgradePrecheckBaseDirectory` to your workspace path in each new session. On Windows, setup also saves the path as a user-level environment variable. After deleting the workspace, clear the saved path so new sessions stop pointing to the deleted folder.

- On all platforms, run `$PROFILE` in PowerShell to see the profile file path. Open that file and delete the line that starts with `$env:VcfUpgradePrecheckBaseDirectory =`.
- On Windows, also run `[System.Environment]::SetEnvironmentVariable('VcfUpgradePrecheckBaseDirectory', $null, 'User')` to clear the user-level variable.

Start a new PowerShell session afterward.

<a id="troubleshooting"></a>

## Troubleshoot

Use the symptom to find the next step. Review the [support sharing guidance](#support-disclosure-procedure) before sharing diagnostics, logs, or findings.

### Fix a PowerCLI module import error

If setup can’t load `VMware.VimAutomation.Core`, reproduce the import error in a fresh PowerShell session.

1. Sign in as the account that runs VCF Upgrade PreCheck and start PowerShell with `pwsh -NoProfile`. Run these commands to list the installed versions and see the full import error.

   ```powershell
   Get-Module -ListAvailable VCF.PowerCLI, VMware.VimAutomation.Core,
       VMware.VimAutomation.Common, VMware.VimAutomation.Sdk |
       Select-Object Name, Version, Path | Format-List
   Import-Module -Name VMware.VimAutomation.Core -ErrorAction Stop
   ```

2. If the import fails, read the module name and version in the error’s manifest path. That path can identify a dependency outside the list above. Installing an older release with `-RequiredVersion` can pull in dependencies from newer builds.
3. If a dependency is missing or comes from a different build, clean up the installation and reinstall the latest release. See the [Broadcom PowerCLI installation guide](https://developer.broadcom.com/powercli/installation-guide) and [online and offline install options](#install-vcf-powercli).

Once Core imports, [verify the saved connection mode](#configure-powercli-for-multiple-vcenter-connections) and rerun `Initialize-VcfUpgradePrecheck`.

<a id="launching-vcf-upgrade-precheck"></a>
<a id="get-the-session-token"></a>

### Open or sign in to the browser

- **If the server is already running**, run `Copy-VcfUpgradePrecheckSignInUrl` to copy its sign-in URL to your clipboard. The command uses port `8766` by default. If you started the server with a different port, pass that number when you copy the URL. For example, if you started it with `-Port 9000`, run `Copy-VcfUpgradePrecheckSignInUrl -Port 9000`.
- **If the server is stopped**, run `Start-VcfUpgradePrecheckServer -NoBrowser` to start it and copy the sign-in URL to your clipboard without launching the default browser. Add `-Port` to this command if you want to start the server on a different port.

Paste the copied URL into the address bar of Chrome, Firefox, or Safari on the same workstation. Keep the URL private because it contains the session token used to sign in.

### The server won't start or the page won't load

<a id="the-server-exits-during-startup"></a>
<a id="the-server-exited-after-it-started"></a>
<a id="the-process-is-running-but-isnt-listening"></a>
<a id="another-program-holds-the-port"></a>
<a id="the-server-runs-but-no-browser-opened"></a>
<a id="the-default-browser-cant-run-vcf-upgrade-precheck"></a>
<a id="the-browser-opens-and-closes-immediately"></a>

Run both commands in the PowerShell session where you started VCF Upgrade PreCheck. If you chose another port, pass it to `Get-VcfUpgradePrecheckServerDiagnostic` using `-Port`.

```powershell
Get-VcfUpgradePrecheckServerStatus
Get-VcfUpgradePrecheckServerDiagnostic
```

If the diagnostic reports a port conflict, start VCF Upgrade PreCheck on a different port. If the server is listening, follow [Open or sign in to the browser](#open-or-sign-in-to-the-browser).

<a id="recover-from-vmware-powercli-133-conflicts"></a>
<a id="failed-to-connect-to-a-vcenter-because-of-an-interactive-prompt"></a>

If initialization reports a VCF.PowerCLI conflict, start a fresh PowerShell session with a supported VCF.PowerCLI version available. If a scan reports an interactive prompt while connecting to vCenter, verify the [saved VCF.PowerCLI setting](#configure-powercli-for-multiple-vcenter-connections).

<a id="choose-which-log-to-open"></a>
<a id="interrupted-scans-and-native-crash-diagnostics"></a>

### Find logs for a failed scan

Open the engine log for check results or component connections. Open the server log for startup, browser, or queue problems. Find both under `Logs` in the workspace.

<a id="collecting-logs"></a>
<a id="optional-scrubbing"></a>
<a id="look-up-a-scrubbed-value"></a>

### Collect logs

Select **Collect Logs**, then **Save ZIP to this device**. The ZIP can contain endpoint names and IP addresses, environment names and topology, service account usernames, logs, and error messages.

Before saving, select **Scrub identifying details in the ZIP** to replace endpoint names and IP addresses with dummy values. Scrubbing is best effort. Other identifying details can remain, and dated logs can include details from other environments even when you filter the findings.

To look up a scrubbed value, open `scrub-info.json` in the ZIP and find `lookupFile`. Open that relative path from your local VCF Upgrade PreCheck workspace. The file is in `LogBundleMappings` and maps replacement values to the original values. Keep this private file separate from the ZIP.

See [Share a support ZIP](#support-disclosure-procedure) before sending the files.

<a id="security-operating-requirements"></a>

## Local browser access and support exports

<a id="how-the-local-browser-connection-protects-credentials"></a>

### How the session token controls browser access

The server listens on `127.0.0.1` and generates a random session token each time it starts. Keep the sign-in URL private. Anyone with the URL can use it on the same workstation to start scans or view results.

<a id="local-event-evidence-and-shared-use"></a>

Local audit records identify the server’s operating system account and record actions and support exports. Use the run queue and findings to verify whether a scan finished.

<a id="support-disclosure-procedure"></a>

### Share a support ZIP

Review the files before sharing, even if you scrubbed the ZIP. Follow your company’s InfoSec policies and share the ZIP only with Broadcom or an authorized Broadcom partner.
