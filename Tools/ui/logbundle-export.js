"use strict";

(function () {

    var logbundleWarningResolve = null;
    var logbundleButton = document.getElementById("export-logbundle-button");
    var logbundleLabel = document.getElementById("logbundle-button-label");
    var logbundleIdleLabel = logbundleLabel.textContent;
    var logbundleResetTimer;

    function showLogbundleWarning() {
        return new Promise(function (resolve) {
            logbundleWarningResolve = resolve;
            document.getElementById("logbundle-approval-error").textContent = "";
            VcfUpgradePrecheckUI.openModal(
                document.getElementById("logbundle-modal-overlay"),
                document.getElementById("logbundle-modal-title"),
                function () { dismissLogbundleWarning(false); }
            );
        });
    }

    function dismissLogbundleWarning(proceeded) {
        if (proceeded) {
            var body = { proceeded: true, scrub: document.getElementById("logbundle-scrub-checkbox").checked,
                environmentId: VcfUpgradePrecheckUI.reportEnvironmentId || null };
            var button = document.getElementById("logbundle-proceed-button");
            if (button.disabled) return;
            button.disabled = true;
            VcfUpgradePrecheckUI.postJson("/api/export/logbundle-ack", body).then(function (approval) {
                if (!approval.approvalToken) throw new Error("Export approval was not recorded.");
                VcfUpgradePrecheckUI.closeModal(document.getElementById("logbundle-modal-overlay"));
                if (logbundleWarningResolve) {
                    var resolve = logbundleWarningResolve;
                    logbundleWarningResolve = null;
                    resolve({ token: approval.approvalToken, scrub: body.scrub, environmentId: body.environmentId });
                }
            }).catch(function (error) {
                document.getElementById("logbundle-approval-error").textContent = error.message || "Approval failed.";
            }).finally(function () { button.disabled = false; });
            return;
        }
        if (document.getElementById("logbundle-proceed-button").disabled) return;
        VcfUpgradePrecheckUI.closeModal(document.getElementById("logbundle-modal-overlay"));
        VcfUpgradePrecheckUI.postJson("/api/export/logbundle-ack", { proceeded: proceeded }).catch(function () {});
        if (logbundleWarningResolve) {
            var resolve = logbundleWarningResolve;
            logbundleWarningResolve = null;
            resolve(proceeded);
        }
    }

    document.getElementById("logbundle-cancel-button").addEventListener("click", function () {
        dismissLogbundleWarning(false);
    });
    document.getElementById("logbundle-proceed-button").addEventListener("click", function () {
        dismissLogbundleWarning(true);
    });

    function exportLogBundle() {
        if (logbundleButton.getAttribute("aria-disabled") === "true") return;
        return showLogbundleWarning().then(function (confirmed) {
            if (!confirmed) return;
            clearTimeout(logbundleResetTimer);
            logbundleLabel.textContent = logbundleIdleLabel;
            logbundleButton.setAttribute("aria-disabled", "true");
            logbundleButton.classList.add("is-busy");
            var scrub = confirmed.scrub;
            var params = [];
            if (confirmed.environmentId) params.push("environmentId=" + encodeURIComponent(confirmed.environmentId));
            params.push("scrub=" + (scrub ? "1" : "0"));
            var url = "/api/export/logbundle" + (params.length ? "?" + params.join("&") : "");
            return fetch(url, { headers: { "X-VcfUpgradePrecheck-Export-Approval": confirmed.token } }).then(function (resp) {
                if (!resp.ok) {
                    return resp.json().catch(function () { return {}; }).then(function (data) {
                        throw new Error(data.error || (resp.status + " " + resp.statusText));
                    });
                }
                var disposition = resp.headers.get("Content-Disposition") || "";
                var match = disposition.match(/filename="([^"]+)"/);
                var filename = match ? match[1] : "VcfUpgradePrecheck-logbundle.zip";
                return resp.blob().then(function (blob) {
                    var blobUrl = URL.createObjectURL(blob);
                    var a = document.createElement("a");
                    a.href = blobUrl;
                    a.download = filename;
                    a.click();
                    URL.revokeObjectURL(blobUrl);
                    logbundleLabel.textContent = "✓ Downloaded";
                });
            }).catch(function (err) {
                VcfUpgradePrecheckUI.showErrorNotification(err.message || "Failed to collect logs.");
                logbundleLabel.textContent = "✗ Failed";
            }).finally(function () {
                logbundleButton.removeAttribute("aria-disabled");
                logbundleButton.classList.remove("is-busy");
                logbundleResetTimer = setTimeout(function () { logbundleLabel.textContent = logbundleIdleLabel; }, 3000);
            });
        });
    }

    logbundleButton.addEventListener("click", exportLogBundle);

    document.getElementById("logbundle-guide-link").addEventListener("click", function (event) {
        event.preventDefault();
        VcfUpgradePrecheckUI.openLocalPage(event.currentTarget.href);
    });

    document.getElementById("documentation-button").addEventListener("click", function () {
        VcfUpgradePrecheckUI.openLocalPage("/docs");
    });

    document.getElementById("report-issue-button").addEventListener("click", function () {
        window.open("https://github.com/vmware/vcf-upgrade-precheck/issues", "_blank", "noopener");
    });


})();
