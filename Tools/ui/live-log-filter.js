"use strict";

(function () {
    // ---- Live log detail filter (persisted server-side via /api/settings) ----
    // The server always writes every severity to the log file (Write-LogMessage's own console
    // threshold only affects a terminal session, never the file), and the Live Log panel (shared by the
    // credential check and the scan) tails that file byte-for-byte - so without a client-side filter, DEBUG
    // lines always show regardless of any server-side LogLevel configuration. Raw, unfiltered
    // text is kept per box so switching the filter re-renders instantly without re-fetching.

    VcfUpgradePrecheckUI.LOG_LEVEL_ORDER = { DEBUG: 0, INFO: 1, ADVISORY: 1, WARNING: 2, ERROR: 3 };
    VcfUpgradePrecheckUI.logViewLevel = "INFO";
    VcfUpgradePrecheckUI.liveLogRawText = "";

    VcfUpgradePrecheckUI.LOG_BUFFER_LIMIT = 200000;
    VcfUpgradePrecheckUI.appendLogText = function (current, incoming) {
        var combined = current + incoming;
        if (combined.length <= VcfUpgradePrecheckUI.LOG_BUFFER_LIMIT) return combined;
        var tail = combined.slice(-VcfUpgradePrecheckUI.LOG_BUFFER_LIMIT);
        var lineEnd = tail.indexOf("\n");
        return lineEnd >= 0 && lineEnd < tail.length - 1 ? tail.slice(lineEnd + 1) : tail;
    };

    function filterLogText(rawText, minLevel) {
        var minOrder = VcfUpgradePrecheckUI.LOG_LEVEL_ORDER[minLevel];
        if (minOrder === undefined || !rawText) return rawText;

        return rawText.split("\n").filter(function (line) {
            var match = line.match(/^\[[^\]]*\]\s*\[(DEBUG|INFO|ADVISORY|WARNING|ERROR)\]/);
            // A line that doesn't start with a recognized "[timestamp] [TYPE]" tag (e.g. a
            // trailing blank line, or a wrapped/multi-line message) is kept rather than
            // dropped - the filter should never risk hiding real content it can't classify.
            if (!match) return true;
            return VcfUpgradePrecheckUI.LOG_LEVEL_ORDER[match[1]] >= minOrder;
        }).join("\n");
    }

    VcfUpgradePrecheckUI.renderFilteredLiveLog = function () {
        var box = document.getElementById("live-log");
        var emptyState = document.getElementById("live-log-empty");
        var hasRawText = VcfUpgradePrecheckUI.liveLogRawText.trim().length > 0;
        var filteredText = filterLogText(VcfUpgradePrecheckUI.liveLogRawText, VcfUpgradePrecheckUI.logViewLevel);
        var hasVisibleText = filteredText.trim().length > 0;
        box.textContent = filteredText;
        box.classList.toggle("hidden", !hasVisibleText);
        emptyState.classList.toggle("hidden", hasVisibleText);
        emptyState.textContent = hasRawText
            ? "No log entries match the selected live log detail level."
            : "Waiting for log output. New entries will appear here automatically.";
        document.getElementById("live-log-copy-button").disabled = !hasRawText;
        box.scrollTop = box.scrollHeight;
    }

    function saveLogViewLevelPreference(level) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ logViewLevel: level })
        }).catch(function (error) {
            console.warn("Failed to save live log detail preference:", error);
        });
    }

    document.getElementById("log-view-level-select").addEventListener("change", function () {
        VcfUpgradePrecheckUI.logViewLevel = this.value;
        saveLogViewLevelPreference(VcfUpgradePrecheckUI.logViewLevel);
        VcfUpgradePrecheckUI.renderFilteredLiveLog();
    });

    function saveTcpTimeoutPreference(seconds) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ tcpTimeoutSeconds: seconds })
        }).catch(function (error) {
            console.warn("Failed to save TCP connection timeout preference:", error);
        });
    }

    document.getElementById("tcp-timeout-input").addEventListener("change", function () {
        var seconds = parseInt(this.value, 10);
        if (!Number.isInteger(seconds) || seconds < 1 || seconds > 300) {
            return;
        }
        saveTcpTimeoutPreference(seconds);
    });

    function saveHealthSummaryMaxPollAttemptsPreference(attempts) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ healthSummaryMaxPollAttempts: attempts })
        }).catch(function (error) {
            console.warn("Failed to save SDDC Manager Health Summary poll budget preference:", error);
        });
    }

    document.getElementById("health-summary-max-poll-attempts-select").addEventListener("change", function () {
        saveHealthSummaryMaxPollAttemptsPreference(parseInt(this.value, 10));
    });

    function saveVsanHclMaxConcurrentHostsPreference(hosts) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ vsanHclMaxConcurrentHosts: hosts })
        }).catch(function (error) {
            console.warn("Failed to save host scan parallelism preference:", error);
        });
    }

    document.getElementById("vsan-hcl-max-concurrent-hosts-input").addEventListener("change", function () {
        var hosts = parseInt(this.value, 10);
        if (!Number.isInteger(hosts) || hosts < 1 || hosts > 50) {
            return;
        }
        saveVsanHclMaxConcurrentHostsPreference(hosts);
    });

    function saveWarningThresholdDaysPreference(settingKey, days) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        var body = {};
        body[settingKey] = days;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        }).catch(function (error) {
            console.warn("Failed to save " + settingKey + " preference:", error);
        });
    }

    [
        ["passwordWarningThresholdDays", "password-warning-threshold-days-input", 1],
        ["certificateWarningThresholdDays", "certificate-warning-threshold-days-input", 31],
        ["licenseWarningThresholdDays", "license-warning-threshold-days-input", 90]
    ].forEach(function (setting) {
        document.getElementById(setting[1]).addEventListener("input", function () {
            this.value = this.value.replace(/[^0-9]/g, "").slice(0, 3);
        });
        document.getElementById(setting[1]).addEventListener("change", function () {
            var days = parseInt(this.value, 10);
            if (!Number.isInteger(days) || days < setting[2] || days > 365) {
                return;
            }
            saveWarningThresholdDaysPreference(setting[0], days);
        });
    });

    function saveMemoryThresholdPercentPreference(warningPercent, criticalPercent) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ memoryWarningThresholdPercent: warningPercent, memoryCriticalThresholdPercent: criticalPercent })
        }).catch(function (error) {
            console.warn("Failed to save ESX host memory utilization threshold preference:", error);
        });
    }

    ["memory-warning-threshold-percent-input", "memory-critical-threshold-percent-input"].forEach(function (inputId) {
        document.getElementById(inputId).addEventListener("input", function () {
            this.value = this.value.replace(/[^0-9]/g, "").slice(0, 2);
        });
        document.getElementById(inputId).addEventListener("change", function () {
            var warningInput = document.getElementById("memory-warning-threshold-percent-input");
            var criticalInput = document.getElementById("memory-critical-threshold-percent-input");
            var warningPercent = parseInt(warningInput.value, 10);
            var criticalPercent = parseInt(criticalInput.value, 10);
            if (!Number.isInteger(warningPercent) || !Number.isInteger(criticalPercent)
                || warningPercent < 1 || criticalPercent > 99 || warningPercent >= criticalPercent) {
                return;
            }
            saveMemoryThresholdPercentPreference(warningPercent, criticalPercent);
        });
    });

    function saveSkipAllChecksPreference(skipAllChecks) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ skipAllChecks: skipAllChecks })
        }).catch(function (error) {
            console.warn("Failed to save skip all validation checks preference:", error);
        });
    }

    document.getElementById("skip-all-checks-checkbox").addEventListener("change", function () {
        saveSkipAllChecksPreference(this.checked);
    });

    function saveCredentialCheckTimeoutPreference(seconds) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ credentialCheckTimeoutSeconds: seconds })
        }).catch(function (error) {
            console.warn("Failed to save credential check timeout preference:", error);
        });
    }

    document.getElementById("credential-check-timeout-input").addEventListener("change", function () {
        var seconds = parseInt(this.value, 10);
        if (!Number.isInteger(seconds) || seconds < 60 || seconds > 1800) {
            return;
        }
        saveCredentialCheckTimeoutPreference(seconds);
    });

    function savePreUpgradeCheckSetMaxPollAttemptsPreference(attempts) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ preUpgradeCheckSetMaxPollAttempts: attempts })
        }).catch(function (error) {
            console.warn("Failed to save SDDC Manager Pre-Upgrade Check-Set poll budget preference:", error);
        });
    }

    document.getElementById("pre-upgrade-check-set-max-poll-attempts-select").addEventListener("change", function () {
        savePreUpgradeCheckSetMaxPollAttemptsPreference(parseInt(this.value, 10));
    });

    function saveVcfDestinationReleasePreference(version) {
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) return;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ vcfDestinationRelease: version })
        }).catch(function (error) {
            console.warn("Failed to save VCF destination release preference:", error);
        });
    }

    document.getElementById("vcf-destination-release-input").addEventListener("change", function () {
        saveVcfDestinationReleasePreference(this.value.trim());
    });

    var destinationOptionsLoad = 0;
    VcfUpgradePrecheckUI.loadVcfDestinationReleaseOptions = function (savedValue) {
        var load = ++destinationOptionsLoad;
        var hint = document.getElementById("vcf-destination-release-hint");
        var select = document.getElementById("vcf-destination-release-input");
        return fetch("/api/vcf-destination-releases").then(function (response) {
            return response.json();
        }).then(function (data) {
            if (load !== destinationOptionsLoad) return;
            var versions = data.versions || [];
            select.innerHTML = "";
            versions.forEach(function (version) {
                var option = document.createElement("option");
                option.value = version;
                option.textContent = version;
                select.appendChild(option);
            });
            hint.textContent = data.available
                ? ""
                : "The shipped Broadcom Product Interoperability Matrix data is missing or unreadable. Only 'latest' is available.";

            // Zero-touch default: a user should never have to pick a value themselves the first
            // time - versions[0] is always 'latest' (the server always offers it first,
            // regardless of whether the live release list could be fetched, since it's resolved
            // locally at check time rather than depending on this list) - so auto-fill and
            // persist it to settings.json immediately, the same as if the user had picked it and
            // moved on. Only when nothing has ever been chosen/saved before - never overwrites
            // an explicit prior choice.
            if (savedValue && versions.indexOf(savedValue) !== -1) {
                select.value = savedValue;
            } else if (versions.length > 0) {
                select.value = versions[0];
                if (!VcfUpgradePrecheckUI.deferAdvancedSettings) {
                    saveVcfDestinationReleasePreference(select.value);
                }
            }
        }).catch(function (error) {
            if (load !== destinationOptionsLoad) return;
            console.warn("Failed to load VCF destination release options:", error);
            hint.textContent = "Could not load destination releases from the Broadcom Product Interoperability Matrix data.";
            select.innerHTML = "";
            var fallbackVersions = savedValue && savedValue !== "latest" ? ["latest", savedValue] : ["latest"];
            fallbackVersions.forEach(function (version) {
                var option = document.createElement("option");
                option.value = version;
                option.textContent = version;
                select.appendChild(option);
            });
            select.value = savedValue || "latest";
        }).then(function () {
            VcfUpgradePrecheckUI.refreshAdvancedSettingsState();
        });
    }

})();
