"use strict";

(function () {
    // ---- Initial load ----

    VcfUpgradePrecheckUI.installSummaryChipFilter(document);

    [
        ["environments-card", "environments-card-toggle"],
        ["extension-package-tester", "extension-package-tester-toggle"],
        ["sizing-card", "sizing-card-toggle"],
        ["checks-card", "checks-card-toggle"],
        ["live-log-wrap", "live-log-toggle"]
    ].forEach(function (entry) {
        var card = document.getElementById(entry[0]);
        var toggle = document.getElementById(entry[1]);
        function syncExpanded() {
            toggle.setAttribute("aria-expanded", String(!card.classList.contains("collapsed")));
        }
        syncExpanded();
        new MutationObserver(syncExpanded).observe(card, { attributes: true, attributeFilter: ["class"] });
    });

    document.getElementById("rerun-issues").checked = false;
    document.getElementById("rerun-skipped-hosts").checked = false;

    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("chk-legend-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("live-log-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("optional-diagnostics-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("health-summary-poll-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("pre-upgrade-poll-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("vcf-destination-release-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("vsan-hcl-max-concurrent-hosts-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("e1000-adapter-support-info-link"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("vsan-hcl-data-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("interop-update-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("vsan-hcl-side-load-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("interop-side-load-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("password-warning-threshold-days-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("certificate-warning-threshold-days-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("license-warning-threshold-days-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("memory-warning-threshold-percent-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("memory-critical-threshold-percent-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("vmfs-minimum-version-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("powercli-tls-status-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("env-form-root-checks-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("skip-all-checks-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    VcfUpgradePrecheckUI.setInlineSvg(document.getElementById("credential-check-timeout-info-icon"), VcfUpgradePrecheckUI._INFO_ICON);
    var privacyDetails = document.querySelector("#telemetry-consent-dialog .telemetry-privacy-details");
    document.getElementById("telemetry-environment-hint").before(privacyDetails.cloneNode(true));

    var environmentsReady = VcfUpgradePrecheckUI.loadEnvironmentTypes().catch(function () {}).then(function () {
        VcfUpgradePrecheckUI.populateEnvironmentTypeSelect();
        return VcfUpgradePrecheckUI.loadEnvironments(true);
    }).then(function () {
        VcfUpgradePrecheckUI.applyInitialEnvironmentsCardState();
    });
    var settingsReady = VcfUpgradePrecheckUI.loadSettings().then(function () {
        VcfUpgradePrecheckUI.refreshAdvancedSettingsState();
        VcfUpgradePrecheckUI.loadVersion();
        VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus();
        VcfUpgradePrecheckUI.refreshInteropUpdateStatus();
    });
    Promise.all([environmentsReady, settingsReady]).then(function () {
        return VcfUpgradePrecheckUI.loadChecks();
    }).then(function () {
        VcfUpgradePrecheckUI.clearReport();
        return VcfUpgradePrecheckUI.fetchJson("/api/run/status", false, { retryIfBusy: true }).catch(function () {
            return null;
        }).then(function (status) {
            VcfUpgradePrecheckUI.preselectSoleEnvironment();
            if (status && status.running) {
                VcfUpgradePrecheckUI.activeScan = { runId: status.runId, batchId: status.batchId };
                VcfUpgradePrecheckUI.isRunning = true;
                VcfUpgradePrecheckUI.setRunningState(true);
                VcfUpgradePrecheckUI.lastQueue = status.queue || [];
                VcfUpgradePrecheckUI.renderQueueStrip(VcfUpgradePrecheckUI.lastQueue);
                // Rebase the elapsed clock on the server's own run start time, not "now" -
                // otherwise a mid-scan page refresh makes an hours-old run look like it just began.
                VcfUpgradePrecheckUI.runStartTime = status.startedAt ? new Date(status.startedAt).getTime() : Date.now();
                VcfUpgradePrecheckUI.finalRunTime = null;
                VcfUpgradePrecheckUI.resumePolling();
            }
        });
    }).catch(function () {
        VcfUpgradePrecheckUI.applyTheme(true);
        VcfUpgradePrecheckUI.clearReport();
    }).then(function () {
        VcfUpgradePrecheckUI.initialLoadComplete = true;
        VcfUpgradePrecheckUI.refreshDiscoverButtonState();
    });

})();
