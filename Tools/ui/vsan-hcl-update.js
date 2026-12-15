"use strict";

(function () {
    // ---- vSAN HCL data updates (opt-in; the server makes no network call unless enabled) ----

    var POLL_INTERVAL_MS = 2000;
    var MAX_POLLS = 10;
    var savedState = { enabled: false, status: "notChecked" };
    var draftEnabled = null;

    var MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September",
        "October", "November", "December"];
    var MS_PER_DAY = 86400000;
    var DATA_TIME_FORMAT = new Intl.DateTimeFormat("en-US", {
        year: "numeric", month: "long", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short"
    });

    function parseDataDate(text) {
        if (/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$/.test(text || "")) {
            var timestamp = new Date(text);
            return Number.isNaN(timestamp.getTime()) ? null : timestamp;
        }
        var feed = /^([A-Za-z]+) (\d{1,2}), (\d{4})(?:, (\d{1,2}):(\d{2}) (AM|PM))?/.exec(text || "");
        if (feed && MONTHS.indexOf(feed[1]) >= 0) {
            var hour = feed[4] ? (+feed[4] % 12) + (feed[6] === "PM" ? 12 : 0) : 0;
            return new Date(Date.UTC(+feed[3], MONTHS.indexOf(feed[1]), +feed[2], hour, feed[5] ? +feed[5] : 0));
        }
        var version = /^(\d{4})\.(\d{2})\.(\d{2})-(\d{2})(\d{2})(\d{2})$/.exec(text || "");
        return version ? new Date(Date.UTC(+version[1], +version[2] - 1, +version[3], +version[4], +version[5], +version[6])) : null;
    }

    function formatDataTime(text) {
        var date = parseDataDate(text);
        return date ? DATA_TIME_FORMAT.format(date) : "";
    }

    function describeDataAge(text, source) {
        var origin = source === "downloaded" ? "downloaded" : "built-in";
        var date = parseDataDate(text);
        if (!date) {
            return "Using " + origin + " data (date unknown).";
        }
        var days = Math.max(0, Math.floor((Date.now() - date.getTime()) / MS_PER_DAY));
        var age = days === 0 ? "today" : days === 1 ? "1 day old" : days + " days old";
        return "Using " + origin + " data dated " + DATA_TIME_FORMAT.format(date) + " (" + age + ").";
    }

    VcfUpgradePrecheckUI.formatDataTime = formatDataTime;
    VcfUpgradePrecheckUI.describeDataAge = describeDataAge;

    function formatUpdateDuration(milliseconds) {
        var unit = "day";
        var count = Math.floor(milliseconds / MS_PER_DAY);
        if (count === 0) {
            unit = "hour";
            count = Math.floor(milliseconds / 3600000);
        }
        if (count === 0) {
            unit = "minute";
            count = Math.floor(milliseconds / 60000);
        }
        return count ? count + " " + unit + (count === 1 ? "" : "s") : "less than a minute";
    }

    VcfUpgradePrecheckUI.renderDataUpdateBanner = function (bundle, text, remoteTime, installedTime) {
        var remote = parseDataDate(remoteTime);
        var installed = parseDataDate(installedTime);
        var detail = "Source data date unknown";
        if (remote) {
            var age = Date.now() - remote.getTime();
            detail = age >= 0 ? "Source data updated " + formatUpdateDuration(age) + " ago" :
                "Source data dated " + DATA_TIME_FORMAT.format(remote);
            var gap = installed ? remote - installed : 0;
            if (gap) {
                detail += " · " + formatUpdateDuration(Math.abs(gap)) + (gap > 0 ? " newer" : " older") + " than installed";
            }
        }
        document.getElementById(bundle + "-update-banner-text").textContent = text;
        document.getElementById(bundle + "-update-banner-detail").textContent = detail;
    };

    VcfUpgradePrecheckUI.renderDataUpdateAvailable = function (status, detail) {
        var label = document.createElement("strong");
        label.className = "data-update-available";
        label.textContent = "Update available.";
        status.replaceChildren(label, detail ? " " + detail : "");
    };

    function describeVersions(state) {
        var local = formatDataTime(state.localUpdatedTime);
        var source = state.localSource === "downloaded" ? "downloaded" : "built-in";
        return "using " + source + " data" + (local ? " from " + local : " (date unknown)");
    }

    var FEED_STATUS_VIEWS = {
        off: { text: "Online updates off", title: "Online updates for vSAN HCL and interoperability data are off." },
        checking: { text: "Checking update sources…", title: "Checking the vSAN HCL and interoperability update sources." },
        online: { text: "Update sources reachable", title: "The vSAN HCL and interoperability update sources responded on the last check." },
        offline: { text: "Update check incomplete", title: "VCF Upgrade PreCheck continues to use the installed data. Select to retry or turn off online updates." }
    };
    var FRESH_MAX_DAYS = 45;
    var AGING_MAX_DAYS = 90;
    var installedData = { hcl: null, interop: null };

    function dataAgeInDays(version) {
        var date = parseDataDate(version);
        return date ? Math.max(0, Math.floor((Date.now() - date.getTime()) / MS_PER_DAY)) : null;
    }

    function describeAgeDays(days) {
        return days === null ? "date unknown" : days === 0 ? "today" : days === 1 ? "1 day old" : days + " days old";
    }

    function freshnessLevel(days) {
        return days === null ? "unknown" : days <= FRESH_MAX_DAYS ? "fresh" : days <= AGING_MAX_DAYS ? "aging" : "stale";
    }

    var HCL_ONLINE = ["upToDate", "updateAvailable"];
    var HCL_OFFLINE = ["unreachable", "unknown"];
    var INTEROP_ONLINE = ["upToDate", "updateAvailable", "reverted", "updated"];
    var INTEROP_OFFLINE = ["unreachable", "error"];
    var interopFeed = null;
    var lastFeedState = null;

    function singleFeedKey(status, onlineStatuses, offlineStatuses) {
        return onlineStatuses.indexOf(status) !== -1 ? "online" : offlineStatuses.indexOf(status) !== -1 ? "offline" : "checking";
    }

    function feedStatusKey(state) {
        if (!state.enabled) {
            return "off";
        }
        var keys = [singleFeedKey(state.status, HCL_ONLINE, HCL_OFFLINE)];
        if (state.enabled === savedState.enabled && (!interopFeed || interopFeed.enabled)) {
            keys.push(interopFeed ? singleFeedKey(interopFeed.status, INTEROP_ONLINE, INTEROP_OFFLINE) : "checking");
        }
        return keys.indexOf("offline") !== -1 ? "offline" : keys.indexOf("checking") !== -1 ? "checking" : "online";
    }

    function renderDataFreshness() {
        var button = document.getElementById("hcl-feed-status");
        var ages = [installedData.hcl, installedData.interop].map(dataAgeInDays);
        var known = ages.filter(function (days) { return days !== null; });
        var oldest = known.length === ages.length ? Math.max.apply(null, known) : null;
        var view = FEED_STATUS_VIEWS[button.dataset.state];
        var unsaved = button.dataset.unsaved === "true";
        button.dataset.freshness = freshnessLevel(oldest);
        button.dataset.dataAge = oldest === null ? "of unknown age" : describeAgeDays(oldest);
        button.title = unsaved ? "Unsaved online update preference. Select Save in Advanced Settings to apply it across server restarts." :
            view.title + (button.dataset.state === "offline" ? "" : " Select to open the data update settings.");
        document.getElementById("hcl-feed-status-text").textContent = unsaved ?
            (lastFeedState.enabled ? "Online updates on (unsaved)" : "Online updates off (unsaved)") : view.text;
        document.getElementById("data-update-offline-hint").classList.toggle("hidden", button.dataset.state !== "offline");
    }

    VcfUpgradePrecheckUI.noteInteropState = function (current) {
        interopFeed = current;
        installedData.interop = current.installedVersion || current.shippedVersion || null;
        if (lastFeedState) {
            renderFeedStatus(lastFeedState);
        } else {
            renderDataFreshness();
        }
    };

    function renderFeedStatus(state) {
        lastFeedState = state;
        var button = document.getElementById("hcl-feed-status");
        button.dataset.state = feedStatusKey(state);
        button.dataset.unsaved = String(state.enabled !== savedState.enabled);
        installedData.hcl = state.localUpdatedTime || null;
        renderDataFreshness();
    }

    var feedUrlHidden = false;

    function renderFeedUrl(feedUrl, enabled) {
        feedUrlHidden = !!enabled;
        var link = document.getElementById("vsan-hcl-feed-url-link");
        document.getElementById("vsan-hcl-feed-url-row").classList.toggle("hidden", !feedUrl || feedUrlHidden);
        if (feedUrl) {
            link.href = feedUrl;
            link.textContent = feedUrl;
        }
    }

    function copyFeedUrl() {
        var button = document.getElementById("vsan-hcl-feed-url-copy-button");
        var url = document.getElementById("vsan-hcl-feed-url-link").href;
        var copied = navigator.clipboard && window.isSecureContext ?
            navigator.clipboard.writeText(url) :
            new Promise(function (resolve, reject) {
                var field = document.createElement("textarea");
                field.value = url;
                field.setAttribute("readonly", "");
                field.style.position = "fixed";
                field.style.opacity = "0";
                document.body.appendChild(field);
                field.select();
                var succeeded = document.execCommand("copy");
                document.body.removeChild(field);
                return succeeded ? resolve() : reject(new Error("copy command rejected"));
            });
        copied.then(function () {
            button.textContent = "Copied";
        }, function () {
            button.textContent = "Copy failed. Select the URL manually.";
        }).then(function () {
            setTimeout(function () { button.textContent = "Copy URL"; }, 1800);
        });
    }

    function renderVsanHclUpdateState(state) {
        if (state.stateRevision < savedState.stateRevision) return;
        savedState = state;
        if (draftEnabled !== null) {
            state = Object.assign({}, state, { enabled: draftEnabled });
            if (state.enabled && !savedState.enabled) {
                state.status = "notChecked";
            }
        }
        renderFeedStatus(state);
        renderFeedUrl(state.feedUrl, state.enabled);
        document.getElementById("vsan-hcl-installed-line").textContent =
            describeDataAge(state.localUpdatedTime, state.localSource);
        if (VcfUpgradePrecheckUI.previewInteropUpdateSetting) {
            VcfUpgradePrecheckUI.previewInteropUpdateSetting(!!state.enabled);
        }
        var banner = document.getElementById("vsan-hcl-update-banner");
        var applyButton = document.getElementById("vsan-hcl-update-apply-button");
        var status = document.getElementById("vsan-hcl-update-status");
        var updateAvailable = state.enabled && savedState.enabled && state.status === "updateAvailable";
        banner.classList.toggle("hidden", !updateAvailable);
        applyButton.classList.toggle("hidden", !updateAvailable);

        document.getElementById("vsan-hcl-auto-check-checkbox").checked = !!state.enabled;
        document.getElementById("data-update-check-button").classList.toggle("hidden", !state.enabled);
        document.getElementById("vsan-hcl-side-load-field").classList.toggle("hidden", !!state.enabled);
        document.getElementById("interop-side-load-field").classList.toggle("hidden", !!state.enabled);

        if (!state.enabled) {
            status.textContent = savedState.enabled ? "Select Save to turn off vSAN HCL data update checks." :
                "Off. VCF Upgrade PreCheck makes no network requests and uses the installed vSAN HCL data.";
            return;
        }

        if (state.enabled !== savedState.enabled) {
            status.textContent = "Select Save to enable vSAN HCL data update checks, or select Check now to save and check.";
            return;
        }

        if (updateAvailable) {
            var available = formatDataTime(state.remoteUpdatedTime);
            var detail = available ? "JSON file updated " + available + "." : "JSON file date unavailable.";
            VcfUpgradePrecheckUI.renderDataUpdateBanner("vsan-hcl", "New vSAN HCL data available",
                state.remoteUpdatedTime, state.localUpdatedTime);
            VcfUpgradePrecheckUI.renderDataUpdateAvailable(status, detail);
            return;
        }

        if (state.status === "upToDate") {
            status.textContent = "Up to date.";
        } else if (state.status === "unreachable" || state.status === "unknown") {
            status.textContent = (state.detail || "The update check did not complete.") + " Still " + describeVersions(state) + ".";
        } else {
            status.textContent = "Checking for updates…";
        }
    }

    function showUpdateResult(bundle, message, succeeded) {
        var banner = document.getElementById(bundle + "-update-result-banner");
        banner.classList.toggle("update-result-success", succeeded);
        banner.classList.toggle("update-result-failure", !succeeded);
        banner.classList.remove("hidden");
        document.getElementById(bundle + "-update-result-text").textContent = message;
    }

    VcfUpgradePrecheckUI.showUpdateResult = showUpdateResult;

    VcfUpgradePrecheckUI.previewVsanHclUpdateSetting = function () {
        draftEnabled = document.getElementById("vsan-hcl-auto-check-checkbox").checked;
        renderVsanHclUpdateState(savedState);
    };

    VcfUpgradePrecheckUI.clearVsanHclUpdateDraft = function () {
        draftEnabled = null;
    };

    function fetchState(url, options) {
        return fetch(url, options).then(function (response) {
            return response.json().then(function (body) {
                return { ok: response.ok, body: body };
            });
        });
    }

    VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus = function (pollsRemaining) {
        var remaining = pollsRemaining === undefined ? MAX_POLLS : pollsRemaining;
        var previous = savedState;
        return fetchState("/api/vsan-hcl-update").then(function (result) {
            var current = result.body;
            if (savedState !== previous && !(current.stateRevision > savedState.stateRevision)) return;
            if (current.stateRevision < savedState.stateRevision) return;
            var pending = current.enabled && current.status === "notChecked";
            if (pending && remaining === 0) {
                current.status = "unknown";
                current.detail = "The vSAN HCL update check did not finish in time. Select Check now to try again.";
            }
            renderVsanHclUpdateState(current);
            if (pending && remaining > 0) {
                setTimeout(function () {
                    if (savedState === current) VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus(remaining - 1);
                }, POLL_INTERVAL_MS);
            }
        }).catch(function (error) {
            console.warn("Failed to read the vSAN HCL update status:", error);
        });
    };

    function checkNow() {
        var status = document.getElementById("vsan-hcl-update-status");
        status.textContent = "Checking for updates…";
        return fetchState("/api/vsan-hcl-update/check", { method: "POST" }).then(function (result) {
            if (result.ok) {
                renderVsanHclUpdateState(result.body);
            } else {
                status.textContent = result.body.error || "The update check failed.";
            }
        }).catch(function (error) {
            console.warn("vSAN HCL update check failed:", error);
            status.textContent = "The update check failed.";
        });
    }

    VcfUpgradePrecheckUI.checkVsanHclUpdateNow = checkNow;

    function checkAllNow() {
        var button = document.getElementById("data-update-check-button");
        var status = document.getElementById("vsan-hcl-update-status");
        button.disabled = true;
        var enabled = draftEnabled;
        var revision = VcfUpgradePrecheckUI.settingsRevision;
        var saved = enabled === null || enabled === savedState.enabled ? Promise.resolve() :
            VcfUpgradePrecheckUI.postJson("/api/settings", {
                vsanHclAutoCheckForUpdates: enabled, expectedSettingsRevision: revision
            }).then(function (response) {
                if (VcfUpgradePrecheckUI.settingsRevision === revision) {
                    VcfUpgradePrecheckUI.settingsRevision = response.settingsRevision;
                }
                savedState = Object.assign({}, savedState, { enabled: enabled });
                if (draftEnabled === enabled) VcfUpgradePrecheckUI.clearVsanHclUpdateDraft();
            });
        return saved.then(function () {
            return Promise.all([checkNow(), VcfUpgradePrecheckUI.checkInteropUpdateNow()]);
        }).catch(function (error) {
            status.textContent = error.message || "The update check failed.";
        }).then(function () {
            button.disabled = false;
        });
    }

    function applyUpdate() {
        var buttons = [document.getElementById("vsan-hcl-update-apply-button"),
            document.getElementById("vsan-hcl-banner-apply-button")];
        var status = document.getElementById("vsan-hcl-update-status");
        buttons.forEach(function (button) { button.disabled = true; });
        status.textContent = "Downloading the vSAN HCL data…";
        return fetchState("/api/vsan-hcl-update/apply", { method: "POST" }).then(function (result) {
            if (result.ok) {
                renderVsanHclUpdateState(result.body);
                showUpdateResult("vsan-hcl", result.body.updated ? "Updated vSAN HCL data." : result.body.message, true);
                return;
            }
            status.textContent = result.body.message || result.body.error || "The update did not complete.";
            showUpdateResult("vsan-hcl", status.textContent, false);
        }).catch(function (error) {
            console.warn("vSAN HCL update failed:", error);
            status.textContent = "The update did not complete.";
            showUpdateResult("vsan-hcl", status.textContent, false);
        }).then(function () {
            buttons.forEach(function (button) { button.disabled = false; });
        });
    }

    function sideLoadFile(bundle, extension) {
        var input = document.getElementById(bundle + "-side-load-input");
        var status = document.getElementById(bundle + "-side-load-status");
        var file = input.files[0];
        if (!file) {
            return Promise.resolve();
        }
        if (!file.name.toLowerCase().endsWith(extension)) {
            status.textContent = "Select a " + extension + " file.";
            showUpdateResult(bundle, status.textContent, false);
            input.value = "";
            return Promise.resolve();
        }
        var headers = { "Content-Type": "application/octet-stream" };
        var uploadUrl = "/api/data-update/side-load";
        if (bundle === "interop") {
            var checksum = document.getElementById("interop-side-load-sha256");
            var sha256 = checksum.value.trim();
            if (sha256.length !== 64 || !/^[0-9a-f]+$/i.test(sha256)) {
                status.textContent = "Enter the published 64-character SHA-256 checksum.";
                showUpdateResult(bundle, status.textContent, false);
                input.value = "";
                checksum.focus();
                return Promise.resolve();
            }
            headers["X-Interop-SHA256"] = sha256;
            uploadUrl = "/api/interop-update/side-load";
        }
        status.textContent = "Validating " + file.name + "…";
        return fetch(uploadUrl, {
            method: "POST",
            headers: headers,
            body: file
        }).then(function (response) {
            return response.json();
        }).then(function (body) {
            var installed = "";
            var resultBundle = bundle;
            if (body.updated && body.kind === "interop") {
                resultBundle = "interop";
                VcfUpgradePrecheckUI.renderInteropUpdateState(body.interop);
                installed = formatDataTime(body.interop.installedVersion);
            } else if (body.updated) {
                resultBundle = "vsan-hcl";
                renderVsanHclUpdateState(Object.assign({ enabled: savedState.enabled }, body.vsanHcl));
                installed = formatDataTime(body.vsanHcl.localUpdatedTime);
            }
            status.textContent = installed ? "Loaded data from the file dated " + installed + "." :
                (body.message || body.error || "The file was not loaded.");
            showUpdateResult(resultBundle, status.textContent, !!body.updated);
        }).catch(function (error) {
            console.warn("vSAN HCL side-load failed:", error);
            status.textContent = "The file could not be uploaded.";
            showUpdateResult(bundle, status.textContent, false);
        }).then(function () {
            input.value = "";
        });
    }

    document.getElementById("vsan-hcl-auto-check-checkbox").addEventListener("change", function () {
        var enabled = this.checked;
        if (VcfUpgradePrecheckUI.deferAdvancedSettings) {
            VcfUpgradePrecheckUI.previewVsanHclUpdateSetting();
            return;
        }
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ vsanHclAutoCheckForUpdates: enabled })
        }).then(function () {
            return enabled ? checkNow() : VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus(0);
        }).catch(function (error) {
            console.warn("Failed to save the vSAN HCL automatic update check preference:", error);
        });
    });

    document.getElementById("hcl-feed-status").addEventListener("click", function () {
        var checkbox = document.getElementById("vsan-hcl-auto-check-checkbox");
        document.getElementById("environments-card").classList.remove("collapsed");
        for (var section = checkbox.closest("details"); section; section = section.parentElement && section.parentElement.closest("details")) {
            section.open = true;
        }
        checkbox.scrollIntoView({ block: "center" });
        checkbox.focus();
    });
    document.getElementById("data-update-check-button").addEventListener("click", checkAllNow);
    document.getElementById("vsan-hcl-update-apply-button").addEventListener("click", applyUpdate);
    document.getElementById("vsan-hcl-banner-apply-button").addEventListener("click", applyUpdate);
    [["vsan-hcl", ".json"], ["interop", ".zip"]].forEach(function (column) {
        var bundle = column[0];
        var prefix = bundle + "-side-load";
        document.getElementById(bundle + "-update-result-dismiss").addEventListener("click", function () {
            document.getElementById(bundle + "-update-result-banner").classList.add("hidden");
        });
        document.getElementById(prefix + "-button").addEventListener("click", function () {
            document.getElementById(prefix + "-input").click();
        });
        document.getElementById(prefix + "-input").addEventListener("change", function () {
            sideLoadFile(bundle, column[1]);
        });
    });
    document.getElementById("vsan-hcl-feed-url-copy-button").addEventListener("click", copyFeedUrl);
})();
