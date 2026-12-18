"use strict";

(function () {
    // ---- Theme: dark/light toggle, persisted server-side via /api/settings ----

    var _ICON_SUN = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"/><line x1="12" y1="1" x2="12" y2="3"/><line x1="12" y1="21" x2="12" y2="23"/><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/><line x1="1" y1="12" x2="3" y2="12"/><line x1="21" y1="12" x2="23" y2="12"/><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/></svg>';
    var _ICON_MOON = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 9 0 0 0 21 12.79z"/></svg>';

    VcfUpgradePrecheckUI.applyTheme = function (isLight) {
        document.body.classList.toggle("light", isLight);
        localStorage.setItem("vcfUpgradePrecheckTheme", isLight ? "light" : "dark");
        var btn = document.getElementById("theme-toggle");
        VcfUpgradePrecheckUI.setInlineSvg(btn, isLight ? _ICON_MOON : _ICON_SUN);
        btn.appendChild(document.createTextNode(isLight ? " Dark" : " Light"));
        btn.title = isLight ? 'Switch to dark mode' : 'Switch to light mode';
    }

    function saveThemePreference(theme) {
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ theme: theme })
        }).then(function (response) {
            if (!response.ok) {
                console.warn("Failed to save theme preference: HTTP " + response.status);
            }
        }).catch(function (error) {
            console.warn("Failed to save theme preference:", error);
        });
    }

    function toggleTheme() {
        var isLight = !document.body.classList.contains("light");
        VcfUpgradePrecheckUI.applyTheme(isLight);
        saveThemePreference(isLight ? "light" : "dark");
    }

    document.getElementById("theme-toggle").addEventListener("click", toggleTheme);

    var magnificationSelect = document.getElementById("magnification-select");
    var savedMagnification = localStorage.getItem("vcfUpgradePrecheckMagnification");
    if (Array.from(magnificationSelect.options).some(function (option) { return option.value === savedMagnification; })) {
        magnificationSelect.value = savedMagnification;
    }
    magnificationSelect.addEventListener("change", function () {
        document.body.style.zoom = magnificationSelect.value + "%";
        localStorage.setItem("vcfUpgradePrecheckMagnification", magnificationSelect.value);
    });

    VcfUpgradePrecheckUI.loadVersion = function () {
        return VcfUpgradePrecheckUI.fetchJson("/api/version").then(function (data) {
            document.getElementById("version-badge").textContent = "v" + (data.version || "unknown");
        }).catch(function () { /* badge just stays empty if the server can't resolve a version */ });
    }

    var settingsLoad = 0;
    VcfUpgradePrecheckUI.loadSettings = function () {
        var load = ++settingsLoad;
        return VcfUpgradePrecheckUI.fetchJson("/api/settings").then(function (data) {
            if (load !== settingsLoad) return;
            VcfUpgradePrecheckUI.settingsRevision = data.settingsRevision;
            VcfUpgradePrecheckUI.applyTheme(data.theme !== "dark");
            VcfUpgradePrecheckUI.applyTelemetrySettings(data);
            VcfUpgradePrecheckUI.logViewLevel = ["DEBUG", "WARNING"].indexOf(data.logViewLevel) !== -1 ? data.logViewLevel : "INFO";
            document.getElementById("log-view-level-select").value = VcfUpgradePrecheckUI.logViewLevel;
            VcfUpgradePrecheckUI.reportExportNotes = ["scan", "none"].includes(data.reportExportNotes) ? data.reportExportNotes : "all";
            document.getElementById("report-export-notes-select").value = VcfUpgradePrecheckUI.reportExportNotes;

            var tcpTimeoutSeconds = parseInt(data.tcpTimeoutSeconds, 10);
            if (!Number.isInteger(tcpTimeoutSeconds) || tcpTimeoutSeconds < 1 || tcpTimeoutSeconds > 300) {
                tcpTimeoutSeconds = 30;
            }
            document.getElementById("tcp-timeout-input").value = tcpTimeoutSeconds;

            var destinationOptions = VcfUpgradePrecheckUI.loadVcfDestinationReleaseOptions(data.vcfDestinationRelease || "");
            if (VcfUpgradePrecheckUI.loadVmHardwareSettings) {
                VcfUpgradePrecheckUI.loadVmHardwareSettings(data.vmHardwareCompatibility, data.vmHardwareMinimumVersion);
            }

            var healthSummaryMaxPollAttempts = [12, 24, 48, 60].indexOf(data.healthSummaryMaxPollAttempts) !== -1 ? data.healthSummaryMaxPollAttempts : 24;
            document.getElementById("health-summary-max-poll-attempts-select").value = healthSummaryMaxPollAttempts;

            var preUpgradeCheckSetMaxPollAttempts = [20, 40, 60, 80].indexOf(data.preUpgradeCheckSetMaxPollAttempts) !== -1 ? data.preUpgradeCheckSetMaxPollAttempts : 40;
            document.getElementById("pre-upgrade-check-set-max-poll-attempts-select").value = preUpgradeCheckSetMaxPollAttempts;

            var vsanHclMaxConcurrentHosts = parseInt(data.vsanHclMaxConcurrentHosts, 10);
            if (!Number.isInteger(vsanHclMaxConcurrentHosts) || vsanHclMaxConcurrentHosts < 1 || vsanHclMaxConcurrentHosts > 50) {
                vsanHclMaxConcurrentHosts = 10;
            }
            document.getElementById("vsan-hcl-max-concurrent-hosts-input").value = vsanHclMaxConcurrentHosts;
            document.getElementById("hardware-collection-mode-input").value = ["Automatic", "Isolated", "InProcess"].indexOf(data.hardwareCollectionMode) !== -1 ? data.hardwareCollectionMode : "Automatic";

            var scanMemoryLimitMiB = data.scanMemoryLimitMiB;
            document.getElementById("scan-memory-automatic-checkbox").checked = data.scanMemoryAutomatic === true;
            document.getElementById("warn-on-e1000-adapters-checkbox").checked = data.warnOnE1000Adapters === true;
            document.getElementById("scan-memory-limit-mib-input").value = Number.isInteger(scanMemoryLimitMiB) && scanMemoryLimitMiB >= 1024 && scanMemoryLimitMiB <= 8192 ? scanMemoryLimitMiB : 3072;

            var ariaOpsAlertLookbackDays = parseInt(data.ariaOpsAlertLookbackDays, 10);
            if (!Number.isInteger(ariaOpsAlertLookbackDays) || ariaOpsAlertLookbackDays < 1 || ariaOpsAlertLookbackDays > 365) {
                ariaOpsAlertLookbackDays = 30;
            }
            document.getElementById("aria-ops-alert-lookback-days-input").value = ariaOpsAlertLookbackDays;

            [
                ["passwordWarningThresholdDays", "password-warning-threshold-days-input", 1],
                ["certificateWarningThresholdDays", "certificate-warning-threshold-days-input", 31, 45],
                ["licenseWarningThresholdDays", "license-warning-threshold-days-input", 90]
            ].forEach(function (setting) {
                var warningThresholdDays = parseInt(data[setting[0]], 10);
                if (!Number.isInteger(warningThresholdDays) || warningThresholdDays < setting[2] || warningThresholdDays > 365) {
                    warningThresholdDays = setting[3] || Math.max(30, setting[2]);
                }
                document.getElementById(setting[1]).value = warningThresholdDays;
            });

            [
                ["datastoreFreeThresholdPercent", "datastore-free-threshold-percent-input", 10],
                ["vsanDatastoreFreeThresholdPercent", "vsan-datastore-free-threshold-percent-input", 20]
            ].forEach(function (setting) {
                var value = data[setting[0]];
                document.getElementById(setting[1]).value = Number.isInteger(value) && value >= 1 && value <= 100 ? value : setting[2];
            });

            document.getElementById("vmfs-minimum-version-input").value = data.vmfsMinimumVersion === 6 ? "6" : "5";

            var memoryWarningThresholdPercent = parseInt(data.memoryWarningThresholdPercent, 10);
            var memoryCriticalThresholdPercent = parseInt(data.memoryCriticalThresholdPercent, 10);
            if (!Number.isInteger(memoryWarningThresholdPercent) || !Number.isInteger(memoryCriticalThresholdPercent)
                || memoryWarningThresholdPercent < 1 || memoryCriticalThresholdPercent > 99
                || memoryWarningThresholdPercent >= memoryCriticalThresholdPercent) {
                memoryWarningThresholdPercent = 80;
                memoryCriticalThresholdPercent = 95;
            }
            document.getElementById("memory-warning-threshold-percent-input").value = memoryWarningThresholdPercent;
            document.getElementById("memory-critical-threshold-percent-input").value = memoryCriticalThresholdPercent;

            var licenseWarningPercent = data.licenseUtilizationWarningPercent;
            var licenseCriticalPercent = data.licenseUtilizationCriticalPercent;
            if (!Number.isInteger(licenseWarningPercent) || !Number.isInteger(licenseCriticalPercent)
                || licenseWarningPercent < 1 || licenseCriticalPercent > 100
                || licenseWarningPercent >= licenseCriticalPercent) {
                licenseWarningPercent = 85;
                licenseCriticalPercent = 95;
            }
            document.getElementById("license-utilization-warning-percent-input").value = licenseWarningPercent;
            document.getElementById("license-utilization-critical-percent-input").value = licenseCriticalPercent;

            [
                ["snapshotSizeWarningGb", "snapshot-size-warning-input", 5, 999],
                ["snapshotSizeCriticalGb", "snapshot-size-critical-input", 50, 999],
                ["snapshotCountWarning", "snapshot-count-warning-input", 3, 32],
                ["snapshotCountCritical", "snapshot-count-critical-input", 10, 32],
                ["snapshotAgeWarningHours", "snapshot-age-warning-input", 72, 999],
                ["snapshotAgeCriticalHours", "snapshot-age-critical-input", 168, 999]
            ].forEach(function (setting) {
                var value = data[setting[0]];
                document.getElementById(setting[1]).value = Number.isInteger(value) && value >= 1 && value <= setting[3] ? value : setting[2];
            });

            var credentialCheckTimeoutSeconds = parseInt(data.credentialCheckTimeoutSeconds, 10);
            if (!Number.isInteger(credentialCheckTimeoutSeconds) || credentialCheckTimeoutSeconds < 60 || credentialCheckTimeoutSeconds > 1800) {
                credentialCheckTimeoutSeconds = 300;
            }
            document.getElementById("credential-check-timeout-input").value = credentialCheckTimeoutSeconds;

            VcfUpgradePrecheckUI.skipAllChecks = data.skipAllChecks === true;
            document.getElementById("skip-all-checks-checkbox").checked = VcfUpgradePrecheckUI.skipAllChecks;
            if (VcfUpgradePrecheckUI.initialLoadComplete) VcfUpgradePrecheckUI.refreshScanActionAvailability();

            document.getElementById("sizing-section").style.display = data.sizingEstimatorEnabled ? "" : "none";

            VcfUpgradePrecheckUI.savedDefaultCheckIds = Array.isArray(data.defaultCheckIds) ? data.defaultCheckIds : null;
            VcfUpgradePrecheckUI.savedDefaultAreaIds = Array.isArray(data.defaultAreaIds) ? data.defaultAreaIds : null;
            VcfUpgradePrecheckUI.savedDefaultCheckCatalogIds = Array.isArray(data.defaultCheckCatalogIds) ? data.defaultCheckCatalogIds : null;

            VcfUpgradePrecheckUI.loadPowerCliTlsStatus();
            return destinationOptions.then(function () {
                if (load === settingsLoad) VcfUpgradePrecheckUI.loadVmwareToolsSettings(data.vmwareToolsMinimumVersions);
            });
        });
    }

    VcfUpgradePrecheckUI.loadPowerCliTlsStatus = function () {
        var valueEl = document.getElementById("powercli-tls-status-value");
        return VcfUpgradePrecheckUI.fetchJson("/api/powercli-tls-status").then(function (data) {
            if (data.allowInsecureTls === null || data.allowInsecureTls === undefined) {
                valueEl.textContent = "Unknown";
                valueEl.style.color = "";
                return;
            }
            if (data.allowInsecureTls) {
                valueEl.textContent = "Allowed";
                valueEl.style.color = "var(--warning-text)";
            } else {
                valueEl.textContent = "Blocked";
                valueEl.style.color = "";
            }
        }).catch(function () {
            valueEl.textContent = "Unknown";
            valueEl.style.color = "";
        });
    }

})();
