"use strict";

(function () {
    // ---- Interoperability data updates (shares the opt-in toggle with the vSAN HCL feed) ----

    var state = { enabled: false };
    var urlHidden = false;
    var previewEnabled = null;
    var POLL_INTERVAL_MS = 2000;
    var MAX_POLLS = 10;
    var STATUS_REQUEST_TIMEOUT_MS = 5000;

    function element(id) {
        return document.getElementById(id);
    }

    var settingsApplyButton = element("interop-update-apply-button");
    var applyButtons = [settingsApplyButton, element("interop-banner-apply-button")];

    function describeInstalled(current) {
        return VcfUpgradePrecheckUI.describeDataAge(current.installedVersion || current.shippedVersion,
            current.installedVersion ? "downloaded" : "built-in");
    }

    function describeProbe(current) {
        if (previewEnabled !== null && previewEnabled !== !!current.enabled) {
            return previewEnabled ? "Select Save to enable interoperability data update checks, or select Check now to save and check." :
                "Select Save to turn off interoperability data update checks.";
        }
        if (!current.enabled) {
            return "Off. VCF Upgrade PreCheck makes no network requests.";
        }
        if (current.status === "upToDate" || current.status === "updated") {
            return "Up to date.";
        }
        if (current.status === "unreachable") {
            return (current.detail || "The update source could not be reached.") + " Using the installed interoperability data.";
        }
        if (current.status === "error") {
            return current.detail || "The update check did not complete.";
        }
        return "Checking for interoperability data updates…";
    }

    function renderProbe(current) {
        var reinstall = current.status === "reverted";
        var available = current.enabled && previewEnabled !== false && (current.status === "updateAvailable" || reinstall);
        var banner = element("interop-update-banner");
        var status = element("interop-update-status");
        var action = reinstall ? "Reinstall interoperability data" : "Update interoperability data";
        applyButtons.forEach(function (button) { button.textContent = action; });
        settingsApplyButton.classList.toggle("hidden", !available);
        banner.classList.toggle("hidden", !available);
        if (!available) {
            status.textContent = describeProbe(current);
            return;
        }
        var date = VcfUpgradePrecheckUI.formatDataTime(current.remoteVersion);
        var published = VcfUpgradePrecheckUI.formatDataTime(current.channelPublishedAt);
        var detail = date ? "Data dated " + date + "." : "Data date unavailable.";
        if (published) {
            detail += " Channel published " + published + ".";
        }
        VcfUpgradePrecheckUI.renderDataUpdateBanner("interop",
            reinstall ? "Interoperability data available to reinstall" : "New interoperability data available",
            current.remoteVersion, current.installedVersion || current.shippedVersion);
        if (reinstall) {
            detail += " This version is available to reinstall because you reverted it earlier.";
        }
        VcfUpgradePrecheckUI.renderDataUpdateAvailable(status, detail);
    }

    function renderUpdatesPageUrl(pageUrl) {
        var link = element("interop-updates-page-link");
        element("interop-updates-page-row").classList.toggle("hidden", !pageUrl || urlHidden);
        if (pageUrl) {
            link.href = pageUrl;
            link.textContent = pageUrl;
        }
    }

    function copyUpdatesPageUrl() {
        var button = element("interop-updates-page-copy-button");
        var copied = navigator.clipboard && window.isSecureContext ?
            navigator.clipboard.writeText(element("interop-updates-page-link").href) :
            Promise.reject(new Error("clipboard unavailable"));
        copied.then(function () {
            button.textContent = "Copied";
        }, function () {
            button.textContent = "Copy failed. Select the URL manually.";
        }).then(function () {
            setTimeout(function () { button.textContent = "Copy URL"; }, 1800);
        });
    }

    function renderInteropUpdateState(current) {
        if (current.stateRevision < state.stateRevision) return;
        state = current;
        urlHidden = previewEnabled === null ? !!current.enabled : previewEnabled;
        renderUpdatesPageUrl(current.updatesPageUrl);
        renderProbe(current);
        var installedLine = element("interop-installed-line");
        installedLine.textContent = describeInstalled(current);
        installedLine.title = "Version " + (current.installedVersion || current.shippedVersion || "unknown");
        VcfUpgradePrecheckUI.noteInteropState(current);
        element("interop-update-revert-button").classList.toggle("hidden", !current.installedVersion);
        renderCustomSource(current);
    }

    function renderCustomSource(current) {
        var origins = { environment: "the VCF_UPGRADE_PRECHECK_UPDATE_BASE_URL environment variable", settings: "Config/settings.json" };
        var origin = origins[current.customSourceOrigin];
        element("interop-custom-source-text").textContent = "Custom update source is active" +
            (origin ? " (from " + origin + ")" : "") + ". Updates are not coming from the default channel.";
        element("interop-custom-source-url").textContent = current.customSourceUrl || "";
        element("interop-custom-source-banner").classList.toggle("hidden", !current.customSource);
    }

    function fetchState(url, options) {
        return fetch(url, options).then(function (response) {
            return response.json().then(function (body) {
                return { ok: response.ok, body: body };
            });
        });
    }

    VcfUpgradePrecheckUI.renderInteropUpdateState = renderInteropUpdateState;

    VcfUpgradePrecheckUI.previewInteropUpdateSetting = function (enabled) {
        urlHidden = enabled;
        previewEnabled = enabled;
        renderUpdatesPageUrl(state.updatesPageUrl);
        renderProbe(state);
    };

    VcfUpgradePrecheckUI.refreshInteropUpdateStatus = function (pollsRemaining) {
        var remaining = pollsRemaining === undefined ? MAX_POLLS : pollsRemaining;
        var previous = state;
        return fetchState("/api/interop-update", { signal: AbortSignal.timeout(STATUS_REQUEST_TIMEOUT_MS) }).then(function (result) {
            if (!result.ok) {
                throw new Error(result.body.error || "The update status is unavailable.");
            }
            if (state !== previous) {
                return;
            }
            var current = result.body;
            var pending = current.enabled && current.status === "notChecked";
            if (pending && remaining === 0) {
                current.status = "error";
                current.detail = "The interoperability data update check did not finish in time. Select Check now to try again.";
            }
            renderInteropUpdateState(current);
            if (pending && remaining > 0) {
                setTimeout(function () {
                    if (state === current) {
                        VcfUpgradePrecheckUI.refreshInteropUpdateStatus(remaining - 1);
                    }
                }, POLL_INTERVAL_MS);
            }
        }).catch(function (error) {
            console.warn("Failed to read the interoperability update status:", error);
            if (state === previous) {
                renderInteropUpdateState(Object.assign({}, previous, {
                    enabled: previous.status === undefined ? previewEnabled !== false : previous.enabled,
                    status: "error", detail: "The interoperability data update status could not be read. Select Check now to try again."
                }));
            }
        });
    };

    function runProbe(path, busyText, showResult) {
        var status = element("interop-update-status");
        var buttons = applyButtons.concat(element("interop-update-revert-button"));
        buttons.forEach(function (button) { button.disabled = true; });
        status.textContent = busyText;
        return fetchState(path, { method: "POST" }).then(function (result) {
            if (showResult && !result.ok) {
                status.textContent = result.body.detail || result.body.error || "The update did not complete.";
                VcfUpgradePrecheckUI.showUpdateResult("interop", status.textContent, false);
                return;
            }
            if (result.body.enabled === undefined) {
                status.textContent = result.body.error || "The update check did not complete.";
                return;
            }
            renderInteropUpdateState(result.body);
            if (showResult) {
                var updated = result.body.status === "updated";
                var succeeded = updated || result.body.status === "upToDate";
                VcfUpgradePrecheckUI.showUpdateResult("interop", updated ? "Updated interoperability data." : status.textContent, succeeded);
            }
        }).catch(function (error) {
            console.warn("Interoperability update request failed:", error);
            status.textContent = "The update request failed.";
            if (showResult) {
                VcfUpgradePrecheckUI.showUpdateResult("interop", status.textContent, false);
            }
        }).then(function () {
            buttons.forEach(function (button) { button.disabled = false; });
        });
    }

    VcfUpgradePrecheckUI.checkInteropUpdateNow = function () {
        return runProbe("/api/interop-update/check", "Checking for interoperability data updates…", false);
    };

    var revertPending = false;
    function revert() {
        if (revertPending || !state.installedVersion) return;
        revertPending = true;
        var button = element("interop-update-revert-button");
        button.disabled = true;
        return fetchState("/api/interop-update/revert", {
            method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                expectedInstalledVersion: state.installedVersion, expectedInstalledRevision: state.installedRevision
            })
        }).then(function (result) {
            if (result.ok) {
                renderInteropUpdateState(result.body);
            }
            VcfUpgradePrecheckUI.showUpdateResult("interop",
                result.ok ? "Reverted to the previous interoperability data. " + describeInstalled(result.body) :
                    (result.body.error || "The revert did not complete."),
                result.ok);
        }).catch(function (error) {
            console.warn("Interoperability revert failed:", error);
            VcfUpgradePrecheckUI.showUpdateResult("interop", "The revert did not complete.", false);
        }).finally(function () {
            revertPending = false;
            button.disabled = false;
        });
    }

    applyButtons.forEach(function (button) {
        button.addEventListener("click", function () {
            runProbe("/api/interop-update/apply", "Downloading interoperability data…", true);
        });
    });
    element("interop-update-revert-button").addEventListener("click", revert);
    element("interop-updates-page-copy-button").addEventListener("click", copyUpdatesPageUrl);
})();
