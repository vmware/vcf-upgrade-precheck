# Run VCF Upgrade PreCheck in Docker

Load a prebuilt Linux image, start VCF Upgrade PreCheck with Docker Compose, and open it in your browser. The image includes PowerShell, Python, and VCF PowerCLI. Run the host commands from the folder containing `docker/`. Unlabeled Docker commands work in Bash and PowerShell.

## Requirements

- **Windows** requires a local engine that runs Linux containers, plus the Docker CLI with Compose. Use Docker Desktop in Linux container mode or [set up Rancher Desktop](#set-up-rancher-desktop-on-windows).
- **macOS** requires a local engine that runs Linux containers, plus the Docker CLI with Compose. Docker Desktop is one option.
- **Linux** uses Docker Engine 28 or later with the Compose plugin. Older versions can expose ports published to loopback to other machines on the same network segment. [Docker port publishing](https://docs.docker.com/engine/network/port-publishing/)

Run VCF Upgrade PreCheck as a single operator on a dedicated, managed workstation. Use a local Docker context and open the UI from a browser on the same host. Keep the browser port on loopback and avoid shared Docker hosts, reverse proxies, and port forwarding. Anyone who controls the Docker daemon can read the workspace and its sign-in token. The container needs DNS resolution and network access to the VCF or vSphere endpoints you scan.

### Set up Rancher Desktop on Windows

1. Set up Windows Subsystem for Linux (WSL) 2, then install and start Rancher Desktop. [Rancher Desktop installation](https://docs.rancherdesktop.io/getting-started/installation/#windows)
2. In Rancher Desktop preferences, open **Container Engine → General**, select **dockerd (moby)**, and apply the change. The Docker CLI uses the Moby engine. If you previously loaded the VCF Upgrade PreCheck image with `nerdctl` under `containerd`, load it again after switching engines. [Rancher Desktop container engine settings](https://docs.rancherdesktop.io/ui/preferences/container-engine/general/)
3. Open a new PowerShell window and run these commands. The first should print `linux`. The second should print the Compose version.

   ```powershell
   docker info --format '{{.OSType}}'
   docker compose version
   ```

After [downloading the Docker files](#download-the-docker-files), [verify, load, and tag the prebuilt image](#install-or-upgrade-from-a-prebuilt-image), [start the container](#start-precheck), and [open the UI](#open-the-ui) in your Windows browser.

## Download the Docker files

The Docker setup kit is a ZIP that extracts to a `docker/` folder. It contains the Compose file you use to start VCF Upgrade PreCheck. The kit also includes scripts that open the app in your browser and an HTML copy of this guide.

Download the setup kit, image archive, and checksum from the same release.

1. Download the files for your Docker engine from the latest release. If you’re unsure which row to use, run `docker info --format '{{.Architecture}}'`.

   | Docker engine | Setup kit | Image archive | SHA-256 checksum |
   | --- | --- | --- | --- |
   | AMD64 (`x86_64`) | [Setup kit ZIP][docker-kit] | [AMD64 archive](https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/vcf-upgrade-precheck-docker-linux-amd64.tar.gz) | [AMD64 checksum](https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/vcf-upgrade-precheck-docker-linux-amd64.tar.gz.SHA256) |
   | ARM64 (`aarch64`) | [Setup kit ZIP][docker-kit] | [ARM64 archive](https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/vcf-upgrade-precheck-docker-linux-arm64.tar.gz) | [ARM64 checksum](https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/vcf-upgrade-precheck-docker-linux-arm64.tar.gz.SHA256) |

2. Put the three downloads in one folder on the Docker host and keep their original filenames. If you already cloned the repository, put the image archive and checksum in the repository root and [install the image](#install-or-upgrade-from-a-prebuilt-image).

3. Open a terminal in the folder containing the downloads. Run the command for your shell to extract the kit into that folder.

   **PowerShell on Windows**

   ```powershell
   Expand-Archive -LiteralPath './vcf-upgrade-precheck-docker-kit.zip' -DestinationPath '.'
   ```

   **Bash on macOS or Linux**

   ```bash
   unzip vcf-upgrade-precheck-docker-kit.zip
   ```

   Check that `docker/docker-compose.yml` is under the current folder. The image archive and checksum should be beside `docker/`. Run the remaining commands from this folder.

If a download is missing, choose an [earlier release with all three files](https://github.com/vmware/vcf-upgrade-precheck/releases) or use [native installation](https://github.com/vmware/vcf-upgrade-precheck#install-and-launch).

[docker-kit]: https://github.com/vmware/vcf-upgrade-precheck/releases/latest/download/vcf-upgrade-precheck-docker-kit.zip

## Install or upgrade from a prebuilt image

From the folder containing the archive and checksum, verify the archive before loading it. Replace `arm64` with `amd64` in the examples below if you downloaded the AMD64 archive.

**Linux**

```bash
sha256sum -c vcf-upgrade-precheck-docker-linux-arm64.tar.gz.SHA256
```

**macOS**

```bash
shasum -a 256 -c vcf-upgrade-precheck-docker-linux-arm64.tar.gz.SHA256
```

**PowerShell on Windows**

```powershell
$archive = './vcf-upgrade-precheck-docker-linux-arm64.tar.gz'
Get-FileHash -Algorithm SHA256 -LiteralPath $archive
Get-Content -LiteralPath "$archive.SHA256"
```

In PowerShell, compare the hash with the first value in the checksum file. Letter case can differ. Load the archive only if the hashes match.

### AMD64

Load and tag the AMD64 image.

```bash
docker image load -i './vcf-upgrade-precheck-docker-linux-amd64.tar.gz'
docker image tag vcf-upgrade-precheck:amd64 vcf-upgrade-precheck:local
```

### ARM64

Load and tag the ARM64 image.

```bash
docker image load -i './vcf-upgrade-precheck-docker-linux-arm64.tar.gz'
docker image tag vcf-upgrade-precheck:arm64 vcf-upgrade-precheck:local
```

<a id="start-precheck"></a>

### Start the container

From the same folder where you verified the image archive, check for `docker/docker-compose.yml` and set `COMPOSE_FILE`.

**PowerShell**

```powershell
Test-Path -LiteralPath './docker/docker-compose.yml' -PathType Leaf
$env:COMPOSE_FILE = 'docker/docker-compose.yml'
```

**Bash**

```bash
ls ./docker/docker-compose.yml
export COMPOSE_FILE='docker/docker-compose.yml'
```

Continue when PowerShell prints `True` or Bash lists the file. If the file is missing, return to the folder where you [extracted the setup kit](#download-the-docker-files) or to your repository root.

The base Compose file is sufficient for a standard install. If you use [optional Compose overrides](#optional-docker-configuration), keep the full file list. Use the same Docker context, working directory, and file list for later commands.

Compose uses the `vcf-upgrade-precheck:local` tag. After each image load, run the tagging command for [AMD64](#amd64) or [ARM64](#arm64) before inspecting `:local`. The inspect command should print `10001:10001`.

```bash
docker image inspect --format '{{.Config.User}}' vcf-upgrade-precheck:local
```

Start VCF Upgrade PreCheck after the check reports the expected user.

```bash
docker compose up -d --no-build
```

Compose mounts the container's root filesystem read-only. PowerCLI preferences and temporary files use temporary mounts. The `/data` workspace stays writable and retains settings, reports, and any opted-in telemetry identifier across container replacements.

To upgrade, verify and load the new archive, then tag it and run the same start command. If you [built an image with your organization’s CA certificates](#trust-your-organizations-certificates-optional), repeat that build with the new archive before you start the container. To recreate the container from a new image with the same version number, see [Resolve startup and port errors](#resolve-startup-and-port-errors).

## Open the UI

Run either launcher from a desktop session to open VCF Upgrade PreCheck in your default browser. Both launchers use `xdg-open` on Linux.

**Bash on macOS or Linux** with `curl` installed.

```bash
bash ./docker/open-ui.sh
```

**PowerShell 7.4 or later** on Windows, macOS, or Linux.

```powershell
pwsh -NoProfile -File ./docker/open-ui.ps1
```

If you can’t use a launcher, read the current sign-in token after the server starts.

```bash
docker compose exec -T vcf-upgrade-precheck cat /data/Run/server.token
```

Open `http://127.0.0.1:18766/?token=your_sign_in_token` and replace `your_sign_in_token` with the command output. If you changed the published port, use that port. Keep the token and sign-in URL private. After a restart or upgrade, open the app again to sign in with the new token.

## Optional Docker configuration

The standard install uses a Docker named volume for the workspace and verifies TLS certificates. Use the procedure that matches your environment.

| If you need to | Follow this procedure |
| --- | --- |
| Store findings, logs, and settings in a specific folder on the Docker host | [Store the workspace in a host folder](#store-the-workspace-in-a-host-folder-optional) |
| Scan endpoints that use certificates issued by your organization | [Trust your organization’s certificates](#trust-your-organizations-certificates-optional) |
| Allow self-signed certificates in an isolated lab | [Configure TLS for an isolated lab](#configure-tls-for-an-isolated-lab-optional) |
| Cap CPU, memory, or process usage | [Set container resource limits](#set-container-resource-limits-optional) |

Run the commands from the same folder you used to start the container. If you add a Compose override, keep `docker/docker-compose.yml` first in `COMPOSE_FILE`. Set the full list again when you open a new terminal.

### Store the workspace in a host folder (optional)

Use a Compose override to mount a private host folder at `/data`. The folder and existing workspace contents must appear inside the container as owned by UID `10001`, with owner write access. Arrange ownership on the Docker host before starting VCF Upgrade PreCheck. Use a named volume if your host file-sharing setup cannot provide that ownership. [Docker bind mounts](https://docs.docker.com/engine/storage/bind-mounts/)

Save the following as `docker/compose.workspace.yml` and replace the source with your folder’s absolute path.

```yaml
services:
  vcf-upgrade-precheck:
    volumes:
      - type: bind
        source: /srv/precheck/workspace
        target: /data
```

Add the workspace override to your Compose file list. Keep the base file first and include any resource override you already use.

**PowerShell**

```powershell
$env:COMPOSE_FILE += [IO.Path]::PathSeparator + 'docker/compose.workspace.yml'
```

**Bash**

```bash
export COMPOSE_FILE="$COMPOSE_FILE:docker/compose.workspace.yml"
```

Run `docker compose up -d --no-build` and [open the UI](#open-the-ui). If you switch from a named volume to an empty host folder, the app starts with a fresh workspace. Existing reports and settings stay in the named volume until you copy them to the host folder.

### Trust your organization’s certificates (optional)

For endpoints with certificates issued by a private certificate authority (CA), add the CA certificates to the container’s trust store. ESX guest file transfers require that trust even when you enable the lab override. Adding a CA to the Docker host’s trust store alone leaves the container’s trust store unchanged. [Docker CA certificate guidance](https://docs.docker.com/engine/network/ca-certs/)

After loading the image archive, put your trusted CA certificates in `docker/trust/` as PEM-encoded `.crt` files with one certificate per file. Save the following as `docker/trust/Dockerfile`. Change `arm64` to `amd64` if your archive uses AMD64.

```dockerfile
FROM vcf-upgrade-precheck:arm64
USER root
COPY *.crt /usr/local/share/ca-certificates/
RUN update-ca-certificates
USER 10001:10001
```

Build the image under the tag Compose uses, then run the [start command](#start-precheck) with your existing file list.

```bash
docker build -t vcf-upgrade-precheck:local ./docker/trust
```

### Configure TLS for an isolated lab (optional)

VCF Upgrade PreCheck verifies Transport Layer Security (TLS) certificates by default. To allow self-signed certificates in an isolated lab, create or edit `docker/.env` next to `docker-compose.yml` and add this line.

```dotenv
VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS=true
```

Run the [start command](#start-precheck) with your full Compose file list to apply the setting. Compose reads `docker/.env` when it evaluates the configuration. Restarting the same container keeps the setting it already has. [Docker Compose environment files](https://docs.docker.com/compose/how-tos/environment-variables/variable-interpolation/#local-env-file-versus-project-directory-env-file)

<a id="enable-tls-override-for-one-start"></a>

#### Apply a TLS override from your shell

Set the override from your shell if you want to leave `docker/.env` as it is. Compose recreates the container when the setting changes. The override stays active in that container across restarts until you recreate it with verification enabled. Keep the full `COMPOSE_FILE` list for both commands below. [Docker Compose up](https://docs.docker.com/reference/cli/docker/compose/up/)

**Bash on Linux or macOS**

```bash
VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS=true docker compose up -d --no-build
```

**PowerShell on Windows, Linux, or macOS**

```powershell
$env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS = 'true'
docker compose up -d --no-build
```

#### Verify or restore TLS settings

Check the setting in the running container. The command should print `true` when the override is enabled.

**Bash**

```bash
docker compose exec -T vcf-upgrade-precheck printenv \
  VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS
```

**PowerShell**

```powershell
docker compose exec -T vcf-upgrade-precheck printenv `
  VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS
```

[Open the UI](#open-the-ui) and confirm that **Insecure TLS Settings** shows **Allowed** under **Advanced settings** > **Usage & overrides**.

To restore verification, set `VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS=false` in `docker/.env` if you changed it there. Clear the shell setting and recreate the container with the same Compose file list.

**Bash**

```bash
unset VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS
docker compose up -d --no-build
```

**PowerShell**

```powershell
$env:VCF_UPGRADE_PRECHECK_ALLOW_INSECURE_TLS = $null
docker compose up -d --no-build
```

Open the app again and confirm that **Insecure TLS Settings** shows **Blocked**.

### Set container resource limits (optional)

For a workload you have measured, add `docker/compose.resource-limits.yml` to your Compose file list. Set `VCF_UPGRADE_PRECHECK_CPUS`, `VCF_UPGRADE_PRECHECK_MEMORY`, and `VCF_UPGRADE_PRECHECK_PIDS` in `docker/.env` or your shell. The values are the CPU allocation, memory limit with a unit such as `g`, and maximum process count. Allow headroom above the observed peaks of your largest representative scan.

**PowerShell**

```powershell
$resourceOverride = 'docker/compose.resource-limits.yml'
$env:COMPOSE_FILE += [IO.Path]::PathSeparator + $resourceOverride
```

**Bash**

```bash
export COMPOSE_FILE="$COMPOSE_FILE:docker/compose.resource-limits.yml"
```

Run `docker compose up -d --no-build` with the updated list. If you use both overrides, keep both in `COMPOSE_FILE` whenever you manage the container.

## Stop and restart

Use `down` to stop and remove the container. With the same Compose project and configuration, the app reuses your named volume or host workspace the next time you [start the container](#start-precheck).

```bash
docker compose down
```

## Copy findings and logs to the host

The workspace is under `/data` in the container. Copy findings or logs to the host while the container is running. [Docker Compose copy command](https://docs.docker.com/reference/cli/docker/compose/cp/)

```bash
docker compose cp vcf-upgrade-precheck:/data/Findings ./precheck-findings
docker compose cp vcf-upgrade-precheck:/data/Logs ./precheck-logs
```

| Container path | Contents |
| --- | --- |
| `/data/Findings/` | JSON findings and HTML reports. Browser scans group results by environment. |
| `/data/Logs/` | Engine and server logs |
| `/data/Config/` | Workspace settings and environment configuration |
| `/data/Run/` | Runtime files, including the private sign-in token |

For support, use **Collect Logs** in the UI to create a scrubbed bundle. Review the bundle before sharing it. [Support disclosure procedure](https://github.com/vmware/vcf-upgrade-precheck#support-disclosure-procedure)

## Resolve startup and port errors

- If image inspection reports `No such image: vcf-upgrade-precheck:local`, run the tagging command for [AMD64](#amd64) or [ARM64](#arm64), then repeat the inspection.
- To install a new build with the same version number, or if VCF Upgrade PreCheck still shows the previous version after an upgrade, verify and [load and tag the new image](#install-or-upgrade-from-a-prebuilt-image). From the setup kit’s extraction folder or the repository root, run the following command in PowerShell or Bash. Recreating the container briefly stops the app and preserves settings and reports in the mounted workspace. [Docker Compose up](https://docs.docker.com/reference/cli/docker/compose/up/)

  ```bash
  docker compose -f ./docker/docker-compose.yml up -d --no-build --pull never --force-recreate vcf-upgrade-precheck
  ```

  If your existing setup uses Compose overrides, add a `-f` option for each override in the original order after the base file. Reuse the same Docker context and any custom Compose project name.

- If Compose reports `no configuration file provided: not found`, check for `docker/docker-compose.yml` under [Start the container](#start-precheck). If you downloaded only the image archive, [download and extract the setup kit](#download-the-docker-files). If you already loaded and tagged the new image, rerun the Compose command once the file is in place.
- If `docker image load` reports `unsupported os linux`, run `docker info --format '{{.OSType}}'`. If it reports `windows`, connect the Docker CLI to a Linux container engine and retry the load. If you use Docker Desktop, select **Switch to Linux containers** from the tray menu. A Linux VM with Docker Engine and Compose also works. Run the guide commands and open the UI from the VM to use its loopback address. [Docker Desktop container modes](https://docs.docker.com/desktop/setup/install/windows-install/#windows-containers)
- If VCF Upgrade PreCheck won’t open or the token file is missing, run `docker compose logs vcf-upgrade-precheck`. The server starts after workspace initialization.
- If port `18766` is in use, set `VCF_UPGRADE_PRECHECK_DOCKER_PORT` to a free port in `docker/.env` and run the [start command](#start-precheck) with your existing Compose file list. The launcher detects the published port automatically.
