# Copyright (c) 2026 Broadcom. All Rights Reserved.
# Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
# and/or its subsidiaries.

ARG UBUNTU_RELEASE=26.04
ARG UBUNTU_IMAGE_DIGEST=sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
ARG POWERSHELL_VERSION=7.6.11
ARG POWERSHELL_SHA256_AMD64=8c0150127a24e1d2058b725d205fde9c64217934f9ff7bb1b5e14ccc68a2d798
ARG POWERSHELL_SHA256_ARM64=92e565d57588b625d3f086b94101bc5b1250cc22d07f50b02b1f7313fee7ebb0
ARG VCF_POWERCLI_VERSION=9.1.2.25952617
ARG LIBZSTD1_MIN_VERSION=1.5.7+dfsg-3ubuntu0.1
ARG LIBSQLITE3_MIN_VERSION=3.46.1-9ubuntu0.5

FROM docker.io/library/ubuntu:${UBUNTU_RELEASE}@${UBUNTU_IMAGE_DIGEST}

ARG TARGETARCH
ARG POWERSHELL_VERSION
ARG POWERSHELL_SHA256_AMD64
ARG POWERSHELL_SHA256_ARM64
ARG VCF_POWERCLI_VERSION
ARG LIBZSTD1_MIN_VERSION
ARG LIBSQLITE3_MIN_VERSION

RUN set -eu; \
    case "$TARGETARCH" in \
        amd64) ps_arch=x64; ps_sha256="$POWERSHELL_SHA256_AMD64" ;; \
        arm64) ps_arch=arm64; ps_sha256="$POWERSHELL_SHA256_ARM64" ;; \
        *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    attempt=1; \
    until apt-get -o Acquire::Retries=3 -o Acquire::http::No-Cache=true --error-on=any update \
        && apt-get -o Acquire::Retries=3 upgrade -y \
        && apt-get -o Acquire::Retries=3 install -y --no-install-recommends ca-certificates curl libgssapi-krb5-2 libicu78 libssl3t64 libstdc++6 libzstd1 python3; do \
        if [ "$attempt" -eq 3 ]; then \
            echo "Ubuntu package setup failed after $attempt attempts" >&2; \
            exit 100; \
        fi; \
        delay=$((10 * attempt)); \
        echo "Ubuntu package setup failed (attempt $attempt of 3); refreshing package indexes and retrying in ${delay}s" >&2; \
        sleep "$delay"; \
        attempt=$((attempt + 1)); \
    done; \
    libzstd1_version="$(dpkg-query --show --showformat='${Version}' libzstd1)"; \
    dpkg --compare-versions "$libzstd1_version" ge "$LIBZSTD1_MIN_VERSION" || { \
        echo "libzstd1 $libzstd1_version is below the required $LIBZSTD1_MIN_VERSION" >&2; \
        exit 1; \
    }; \
    libsqlite3_version="$(dpkg-query --show --showformat='${Version}' libsqlite3-0)"; \
    dpkg --compare-versions "$libsqlite3_version" ge "$LIBSQLITE3_MIN_VERSION" || { \
        echo "libsqlite3-0 $libsqlite3_version is below the required $LIBSQLITE3_MIN_VERSION" >&2; \
        exit 1; \
    }; \
    curl --fail --silent --show-error --location --retry 3 \
        --output /tmp/powershell.tar.gz \
        "https://github.com/PowerShell/PowerShell/releases/download/v${POWERSHELL_VERSION}/powershell-${POWERSHELL_VERSION}-linux-${ps_arch}.tar.gz"; \
    echo "$ps_sha256  /tmp/powershell.tar.gz" | sha256sum --check; \
    mkdir -p /opt/microsoft/powershell/7; \
    python3 -m tarfile --extract /tmp/powershell.tar.gz /opt/microsoft/powershell/7 --filter data; \
    ln -s /opt/microsoft/powershell/7/pwsh /usr/bin/pwsh; \
    test "$(pwsh --version)" = "PowerShell $POWERSHELL_VERSION"; \
    rm /tmp/powershell.tar.gz; \
    apt-get purge -y --auto-remove curl mount; \
    rm -rf /var/lib/apt/lists/*

# never set -InvalidCertificateAction Ignore here.
RUN pwsh -NoProfile -NonInteractive -Command " \
    \$ErrorActionPreference = 'Stop'; \
    Install-PSResource -Name VCF.PowerCLI -Version \$env:VCF_POWERCLI_VERSION -Repository PSGallery -Scope AllUsers -TrustRepository -AcceptLicense; \
    if ((Get-Module -ListAvailable -Name VCF.PowerCLI).Version -ne [Version]\$env:VCF_POWERCLI_VERSION) { exit 1 }; \
    Import-Module -Name VMware.VimAutomation.Core; \
    Set-PowerCLIConfiguration -Scope AllUsers -DefaultVIServerMode Multiple -ParticipateInCEIP \$false -Confirm:\$false"

COPY --chmod=u=rwX,go=rX . /opt/PowerShell/Modules/VcfUpgradePrecheck/
COPY --chmod=755 docker/docker-entrypoint.sh /opt/docker-entrypoint.sh
RUN rm -f /usr/bin/pebble \
    && groupadd --gid 10001 precheck \
    && useradd --uid 10001 --gid 10001 --create-home --no-log-init --shell /usr/sbin/nologin precheck \
    && chmod 0700 /home/precheck \
    && install -d -m 0700 -o precheck -g precheck /data

ENV PSModulePath="/opt/PowerShell/Modules:/usr/local/share/powershell/Modules"
ENV VCF_UPGRADE_PRECHECK_IN_CONTAINER=1
ENV XDG_STATE_HOME=/data/Config
VOLUME ["/data"]
EXPOSE 8766

WORKDIR /opt/PowerShell/Modules/VcfUpgradePrecheck/Tools
USER 10001:10001
ENTRYPOINT ["/opt/docker-entrypoint.sh"]
