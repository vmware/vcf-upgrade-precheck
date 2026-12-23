"use strict";

(function () {
    VcfUpgradePrecheckUI.reportEnvironmentId = null;
    VcfUpgradePrecheckUI.expandedResultKeys = {};
    VcfUpgradePrecheckUI.expandedHostKeys = {};
    VcfUpgradePrecheckUI.allTilesExpanded = false;
    VcfUpgradePrecheckUI.resultSortMode = "severity";
    VcfUpgradePrecheckUI.runStartTime = null;
    VcfUpgradePrecheckUI.runElapsedTimer = null;
    VcfUpgradePrecheckUI.finalRunTime = null;

    var errorBannerHideTimer = null;

    var activeModal = null;
    var helpTipSelector = ".result-info-icon[data-tooltip], .hcl-status-badge[data-tooltip], .chk-root-excluded-hint[data-tooltip], .env-badge[data-tooltip]";
    function prepareHelpTips(root) {
        var tips = root.matches && root.matches(helpTipSelector) ? [root] : [];
        if (root.querySelectorAll) tips = tips.concat(Array.from(root.querySelectorAll(helpTipSelector)));
        tips.forEach(function (tip) {
            tip.setAttribute("role", "button");
            tip.setAttribute("tabindex", "0");
            tip.setAttribute("aria-label", (tip.textContent.trim() || "Help") + ": " + tip.dataset.tooltip);
            tip.setAttribute("aria-expanded", tip.classList.contains("help-open") ? "true" : "false");
        });
    }
    prepareHelpTips(document.body);
    var tipCompactQuery = window.matchMedia("(max-width: 600px)");
    var TIP_EDGE_MARGIN = 8;
    var TIP_ANCHOR_GAP = 6;
    var TIP_PREFERRED_HEIGHT = 260;
    var TIP_MINIMUM_HEIGHT = 80;
    var TIP_FALLBACK_WIDTH = 340;
    var activeHelpTip = null;
    function positionHelpTip(tip) {
        if (tipCompactQuery.matches) return;
        var rect = tip.getBoundingClientRect();
        var zoom = parseFloat(getComputedStyle(document.body).zoom) || 1;
        var viewportWidth = document.documentElement.clientWidth;
        var roomBelow = window.innerHeight - rect.bottom - TIP_EDGE_MARGIN;
        var roomAbove = rect.top - TIP_EDGE_MARGIN;
        var placeAbove = roomBelow < TIP_PREFERRED_HEIGHT * zoom && roomAbove > roomBelow;
        var tipWidth = (parseFloat(getComputedStyle(tip, "::after").maxWidth) || TIP_FALLBACK_WIDTH) * zoom;
        var alignRight = rect.left + tipWidth > viewportWidth - TIP_EDGE_MARGIN;
        var room = placeAbove ? roomAbove : roomBelow;
        tip.style.setProperty("--tip-top", placeAbove ? "auto" : (rect.bottom + TIP_ANCHOR_GAP) / zoom + "px");
        tip.style.setProperty("--tip-bottom", placeAbove ? (window.innerHeight - rect.top + TIP_ANCHOR_GAP) / zoom + "px" : "auto");
        tip.style.setProperty("--tip-max-height", Math.max(TIP_MINIMUM_HEIGHT, (room - TIP_ANCHOR_GAP) / zoom) + "px");
        tip.style.setProperty("--tip-left", alignRight ? "auto" : Math.max(TIP_EDGE_MARGIN, rect.left) / zoom + "px");
        tip.style.setProperty("--tip-right", alignRight ? Math.max(TIP_EDGE_MARGIN, viewportWidth - rect.right) / zoom + "px" : "auto");
    }
    function repositionActiveHelpTip() {
        if (!activeHelpTip || !activeHelpTip.isConnected) return;
        if (activeHelpTip.matches(":hover") || activeHelpTip.classList.contains("help-open")) {
            positionHelpTip(activeHelpTip);
        }
    }
    document.addEventListener("mouseover", function (event) {
        var tip = event.target.closest && event.target.closest(helpTipSelector);
        if (!tip) return;
        activeHelpTip = tip;
        positionHelpTip(tip);
    });
    window.addEventListener("scroll", repositionActiveHelpTip, true);
    window.addEventListener("resize", repositionActiveHelpTip);
    new MutationObserver(function (changes) {
        changes.forEach(function (change) {
            change.addedNodes.forEach(function (node) {
                if (node.nodeType === 1) prepareHelpTips(node);
            });
        });
    }).observe(document.body, { childList: true, subtree: true });
    document.addEventListener("click", function (event) {
        var tip = event.target.closest && event.target.closest(helpTipSelector);
        document.querySelectorAll(helpTipSelector).forEach(function (openTip) {
            if (!openTip.classList.contains("help-open")) return;
            if (openTip !== tip) {
                openTip.classList.remove("help-open");
                openTip.setAttribute("aria-expanded", "false");
            }
        });
        if (!tip) return;
        event.preventDefault();
        event.stopPropagation();
        tip.classList.toggle("help-open");
        tip.setAttribute("aria-expanded", tip.classList.contains("help-open") ? "true" : "false");
        activeHelpTip = tip;
        positionHelpTip(tip);
    });
    document.addEventListener("keydown", function (event) {
        var tip = event.target.matches && event.target.matches(helpTipSelector) ? event.target : null;
        if (tip && (event.key === "Enter" || event.key === " ")) {
            event.preventDefault();
            tip.click();
        }
        if (event.key === "Escape") {
            document.querySelectorAll(helpTipSelector).forEach(function (openTip) {
                if (!openTip.classList.contains("help-open")) return;
                openTip.classList.remove("help-open");
                openTip.setAttribute("aria-expanded", "false");
            });
        }
    });
    var modalFocusSelector = "a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex='-1'])";

    function modalFocusTargets(overlay) {
        return Array.from(overlay.querySelectorAll(modalFocusSelector)).filter(function (element) {
            return element.getClientRects().length > 0 && getComputedStyle(element).visibility !== "hidden";
        });
    }

    VcfUpgradePrecheckUI.openModal = function (overlay, initialFocus, onDismiss) {
        if (activeModal) return;

        var trigger = document.activeElement;
        var background = Array.from(document.body.children).filter(function (element) {
            return element !== overlay && element.tagName !== "SCRIPT";
        }).map(function (element) {
            return { element: element, inert: element.inert };
        });

        function handleKeydown(event) {
            if (event.key === "Escape") {
                event.preventDefault();
                onDismiss();
                return;
            }
            if (event.key !== "Tab") return;

            var targets = modalFocusTargets(overlay);
            if (!targets.length) {
                event.preventDefault();
                overlay.querySelector(".modal-box").focus();
                return;
            }
            var current = document.activeElement;
            if (targets.indexOf(current) === -1 || (event.shiftKey && current === targets[0]) || (!event.shiftKey && current === targets[targets.length - 1])) {
                event.preventDefault();
                (event.shiftKey ? targets[targets.length - 1] : targets[0]).focus();
            }
        }

        function keepFocus(event) {
            if (!overlay.contains(event.target)) {
                (initialFocus || modalFocusTargets(overlay)[0] || overlay.querySelector(".modal-box")).focus();
            }
        }

        activeModal = { overlay: overlay, trigger: trigger, background: background, keydown: handleKeydown, focusin: keepFocus };
        overlay.classList.add("open");
        background.forEach(function (entry) { entry.element.inert = true; });
        document.addEventListener("keydown", handleKeydown, true);
        document.addEventListener("focusin", keepFocus, true);
        (initialFocus || modalFocusTargets(overlay)[0] || overlay.querySelector(".modal-box")).focus();
    };

    VcfUpgradePrecheckUI.closeModal = function (overlay) {
        if (!activeModal || activeModal.overlay !== overlay) return;

        var modal = activeModal;
        activeModal = null;
        document.removeEventListener("keydown", modal.keydown, true);
        document.removeEventListener("focusin", modal.focusin, true);
        overlay.classList.remove("open");
        modal.background.forEach(function (entry) { entry.element.inert = entry.inert; });
        if (modal.trigger && modal.trigger.isConnected && !modal.trigger.disabled) modal.trigger.focus();
    };

    VcfUpgradePrecheckUI.showErrorNotification = function (message, sticky) {
        // Log to browser console for debugging
        console.error("[VcfUpgradePrecheck Error]", message);

        // Create or update error banner
        var errorBanner = document.getElementById("vcf-error-banner");
        if (!errorBanner) {
            errorBanner = document.createElement("div");
            errorBanner.id = "vcf-error-banner";
            errorBanner.className = "error-banner hidden";
            var mainContainer = document.querySelector("main") || document.body;
            mainContainer.insertBefore(errorBanner, mainContainer.firstChild);
        }

        errorBanner.textContent = "";

        // Extract and display log file path if present. message may originate from a server
        // error response, so it's built with textContent/createElement below, never assigned
        // as markup.
        var logPathParts = message.indexOf("Check the server log at:") !== -1
            ? message.split("Check the server log at:")
            : null;

        if (logPathParts && logPathParts.length > 1) {
            errorBanner.appendChild(VcfUpgradePrecheckUI.el("strong", null, "⚠️ Server Error"));
            errorBanner.appendChild(document.createElement("br"));
            errorBanner.appendChild(document.createTextNode("Check the server log file for details:"));
            errorBanner.appendChild(document.createElement("br"));
            var codeEl = VcfUpgradePrecheckUI.el("code", null, logPathParts[1].trim());
            errorBanner.appendChild(codeEl);
        } else {
            errorBanner.appendChild(VcfUpgradePrecheckUI.el("strong", null, "⚠️ Error:"));
            errorBanner.appendChild(document.createTextNode(" " + message));
        }

        errorBanner.classList.remove("hidden");

        clearTimeout(errorBannerHideTimer);
        errorBannerHideTimer = null;
        if (sticky) {
            var dismissButton = VcfUpgradePrecheckUI.el("button", null, "Dismiss");
            dismissButton.type = "button";
            dismissButton.style.marginLeft = "12px";
            dismissButton.addEventListener("click", function () { errorBanner.classList.add("hidden"); });
            errorBanner.appendChild(dismissButton);
            return;
        }

        errorBannerHideTimer = setTimeout(function() {
            errorBanner.classList.add("hidden");
        }, 15000);
    }

    VcfUpgradePrecheckUI.formatElapsedTime = function (milliseconds) {
        var totalSeconds = Math.floor(milliseconds / 1000);
        var hours = Math.floor(totalSeconds / 3600);
        var minutes = Math.floor((totalSeconds % 3600) / 60);
        var seconds = totalSeconds % 60;
        if (hours > 0) {
            return hours + "h " + minutes + "m " + seconds + "s";
        } else if (minutes > 0) {
            return minutes + "m " + seconds + "s";
        } else {
            return seconds + "s";
        }
    }

    // TEST-EXTRACT-TIMING-START (see Tests/vcf-upgrade-precheck-ui.timing-breakdown.test.js)
    VcfUpgradePrecheckUI.formatDurationCompact = function (milliseconds) {
        if (milliseconds < 1000) {
            return Math.round(milliseconds) + " ms";
        }
        var totalSeconds = Math.round(milliseconds / 1000);
        var hours = Math.floor(totalSeconds / 3600);
        var minutes = Math.floor((totalSeconds % 3600) / 60);
        var seconds = totalSeconds % 60;
        if (hours > 0) {
            return hours + "h " + minutes + "m " + seconds + "s";
        }
        if (minutes > 0) {
            return minutes + "m " + seconds + "s";
        }
        return seconds + "s";
    }

    VcfUpgradePrecheckUI.buildTimingBreakdown = function (results) {
        var byName = {};
        var totalMs = 0;
        results.forEach(function (result) {
            if (result.status === "Skipped" || typeof result.durationMs !== "number") return;
            var name = result.displayName || result.checkId;
            if (!byName[name]) byName[name] = { name: name, count: 0, totalMs: 0 };
            byName[name].count++;
            byName[name].totalMs += result.durationMs;
            totalMs += result.durationMs;
        });
        var rows = Object.keys(byName).map(function (name) {
            var row = byName[name];
            row.percent = totalMs > 0 ? (row.totalMs / totalMs) * 100 : 0;
            return row;
        });
        rows.sort(function (a, b) { return b.totalMs - a.totalMs || a.name.localeCompare(b.name); });
        return { rows: rows, totalMs: totalMs };
    }
    // TEST-EXTRACT-TIMING-END

    VcfUpgradePrecheckUI.formatCheckDuration = function (milliseconds) {
        if (milliseconds < 1000) {
            return Math.round(milliseconds) + " ms to execute";
        }
        return (Math.round(milliseconds / 100) / 10) + " seconds to execute";
    }

    VcfUpgradePrecheckUI.el = function (tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = text;
        return node;
    }

    VcfUpgradePrecheckUI.setPrerequisiteNotice = function (id, title = "", message = "", shortcutLabel, resolveTarget) {
        var status = document.getElementById(id);
        var notice = status.closest(".prerequisite-notice");
        var heading = notice.querySelector("strong");
        var shortcut = notice.querySelector("button");
        notice.classList.toggle("prerequisite-active", Boolean(message));
        if (heading.textContent !== title) heading.textContent = title;
        if (status.textContent !== message) status.textContent = message;
        shortcut.classList.toggle("hidden", !resolveTarget);
        shortcut.textContent = shortcutLabel || "";
        shortcut.onclick = resolveTarget ? function () {
            var target = resolveTarget();
            if (!target) return;
            target.scrollIntoView({ block: "center" });
            target.focus({ preventScroll: true });
        } : null;
    };

    // Replaces an element's content with a fixed, compile-time SVG icon constant (never
    // user-controlled data) via DOMParser rather than assigning markup as a string, so
    // no HTML-assignment site anywhere in this file needs auditing for untrusted content.
    VcfUpgradePrecheckUI.setInlineSvg = function (target, svgMarkup) {
        target.textContent = "";
        var parsed = new DOMParser().parseFromString(svgMarkup, "image/svg+xml").documentElement;
        target.appendChild(document.importNode(parsed, true));
    }

    // TEST-EXTRACT-CHECKTEXTLINKS-START
    VcfUpgradePrecheckUI.renderTextWithLinks = function (text, broadcomOnly) {
        var fragment = document.createDocumentFragment();
        if (!text) return fragment;
        text = String(text);

        var lastIndex = 0;
        var links = /\[([^[\]\r\n]+)\]\((https?:\/\/[^\s<>"'()]+)\)|(https:\/\/[^\s<>"'()[\]]+)/gi;
        var match;
        while ((match = links.exec(text)) !== null) {
            var url = match[2] || match[3].replace(/[.,;:!?]+$/, "");
            if (broadcomOnly && !/^https:\/\/knowledge\.broadcom\.com(?:[/?#]|$)/i.test(url)) continue;
            if (match.index > lastIndex) fragment.appendChild(document.createTextNode(text.slice(lastIndex, match.index)));
            var link = document.createElement("a");
            link.href = url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            link.textContent = match[1] || url;
            fragment.appendChild(link);
            lastIndex = match.index + (match[2] ? match[0].length : url.length);
        }

        if (lastIndex < text.length) fragment.appendChild(document.createTextNode(text.slice(lastIndex)));
        return fragment;
    };

    VcfUpgradePrecheckUI.appendCheckText = function (element, value) {
        if (value === undefined || value === null) return;
        var text = String(value);
        if (/https:\/\/knowledge\.broadcom\.com/i.test(text)) {
            element.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(text, true));
        } else {
            element.appendChild(document.createTextNode(text));
        }
    };

    VcfUpgradePrecheckUI.checkTextToHtml = function (value) {
        if (typeof value !== "string" || !/https:\/\/knowledge\.broadcom\.com/i.test(value)) return VcfUpgradePrecheckUI.escapeHtml(value);
        return VcfUpgradePrecheckUI.textWithLinksToHtml(value, true);
    };

    VcfUpgradePrecheckUI.textWithLinksToHtml = function (text, broadcomOnly) {
        var holder = document.createElement("div");
        holder.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(text, broadcomOnly));
        return holder.outerHTML.slice("<div>".length, -"</div>".length);
    };
    // TEST-EXTRACT-CHECKTEXTLINKS-END

    // A fetch() call rejects with a bare TypeError ("Failed to fetch"/"NetworkError...") when the
    // request never got a response at all - the local VcfUpgradePrecheck server isn't running, crashed,
    // or the browser blocked the request outright. That is a categorically different situation
    // from a target environment being unreachable (Connect-VcfUpgradePrecheckSddcManager's own TCP
    // pre-flight already turns THAT into a clean, specific Error-status check result - see
    // InternalDocs/architecture.md - so it never surfaces as a fetch-level failure). Rewriting the raw
    // TypeError into a message that names the actual failure (this browser tab lost contact with
    // the local server) avoids the misleading impression that the SDDC Manager target itself is
    // what's unreachable.
    VcfUpgradePrecheckUI.toFriendlyFetchError = function (err) {
        if (err instanceof TypeError) {
            return new Error(
                "Could not reach the VcfUpgradePrecheck server at " + window.location.origin +
                ". Check that Start-VcfUpgradePrecheckServer is still running, then reload this page and try again."
            );
        }
        return err;
    }

    VcfUpgradePrecheckUI.sessionExpiredMessage =
        "This tab’s session is no longer valid. A newer session may have replaced it. " +
        "Use the latest VCF Upgrade PreCheck window. To reopen it, run Copy-VcfUpgradePrecheckSignInUrl in PowerShell and paste the link into your browser. " +
        "For Docker Compose, reopen the app with pwsh -NoProfile -File ./docker/open-ui.ps1.";

    VcfUpgradePrecheckUI.isSessionRejection = function (response, data) {
        return response.status === 401 || (response.status === 429 &&
            (data?.code === "invalid_token" || data?.code === "missing_token"));
    };

    VcfUpgradePrecheckUI.fetchJson = function (url, suppressErrorBanner, { retryIfBusy = false } = {}) {
        async function fetchResponse() {
            var response = await fetch(url);
            if (!retryIfBusy || response.status !== 429) return response;
            var retryAfter = response.headers.get("Retry-After");
            if (!/^\d+$/.test(retryAfter) || Number(retryAfter) > 5) return response;
            if (response.body) await response.body.cancel();
            await new Promise(function (resolve) { setTimeout(resolve, Number(retryAfter) * 1000); });
            return fetch(url);
        }

        return fetchResponse().then(async function (resp) {
            if (!resp.ok) {
                var errorMsg = resp.status + " " + resp.statusText + " from " + url;
                console.error("[VcfUpgradePrecheck API Error]", errorMsg);
                var data;
                if (resp.status === 429) {
                    data = await resp.json().catch(function () { return null; });
                } else if (resp.body) {
                    await resp.body.cancel();
                }
                var sessionRejected = VcfUpgradePrecheckUI.isSessionRejection(resp, data);
                var error = new Error(sessionRejected ? VcfUpgradePrecheckUI.sessionExpiredMessage : errorMsg);
                error.status = resp.status;
                error.sessionRejected = sessionRejected;
                throw error;
            }
            return resp.json().catch(function(parseErr) {
                console.error("[VcfUpgradePrecheck JSON Parse Error]", "Failed to parse response from " + url, parseErr);
                throw new Error("Invalid JSON response from " + url);
            });
        }).catch(function (err) {
            var friendlyErr = VcfUpgradePrecheckUI.toFriendlyFetchError(err);
            console.error("[VcfUpgradePrecheck Fetch Error]", friendlyErr.message);
            if (!suppressErrorBanner) {
                VcfUpgradePrecheckUI.showErrorNotification(friendlyErr.message, friendlyErr.sessionRejected);
            }
            throw friendlyErr;
        });
    }

    VcfUpgradePrecheckUI.postJson = function (url, body, methodOrOptions) {
        var options = {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body)
        };
        // Support both method string (backward compat) and options object
        if (typeof methodOrOptions === "string") {
            options.method = methodOrOptions;
        } else if (typeof methodOrOptions === "object" && methodOrOptions) {
            Object.assign(options, methodOrOptions);
        }
        return fetch(url, options).then(function (resp) {
            return resp.json().then(function (data) {
                if (!resp.ok) {
                    var error = new Error(VcfUpgradePrecheckUI.isSessionRejection(resp, data)
                        ? VcfUpgradePrecheckUI.sessionExpiredMessage : data.error || (resp.status + " " + resp.statusText));
                    error.status = resp.status;
                    error.batchId = data.batchId;
                    throw error;
                }
                return data;
            });
        }).catch(function (err) { throw VcfUpgradePrecheckUI.toFriendlyFetchError(err); });
    }

    VcfUpgradePrecheckUI.deleteJson = function (url) {
        return fetch(url, { method: "DELETE" }).then(function (resp) {
            return resp.json().then(function (data) {
                if (!resp.ok) {
                    throw new Error(VcfUpgradePrecheckUI.isSessionRejection(resp, data)
                        ? VcfUpgradePrecheckUI.sessionExpiredMessage : data.error || (resp.status + " " + resp.statusText));
                }
                return data;
            });
        }).catch(function (err) { throw VcfUpgradePrecheckUI.toFriendlyFetchError(err); });
    }

    VcfUpgradePrecheckUI.csvEscape = function (value) {
        var str = value === undefined || value === null ? "" : String(value);
        var formulaLike = typeof value === "string" &&
            /^(?:[\x00-\x1f\x7f]|[\s\x00-\x1f\x7f\u0085\u200b]*[=+\-@\uff1d\uff0b\uff0d\uff20])/.test(str);
        if (formulaLike || /["\r\n,;\t]/.test(str)) {
            if (formulaLike) str = "'" + str;
            return '"' + str.replace(/"/g, '""') + '"';
        }
        return str;
    }

    // TEST-EXTRACT-ESCAPEHTML-START
    VcfUpgradePrecheckUI.escapeHtml = function (value) {
        var str = value === undefined || value === null ? "" : String(value);
        return str
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }
    // TEST-EXTRACT-ESCAPEHTML-END

    // TEST-EXTRACT-ROWSTATUSCLASS-START (see Tests/vcf-upgrade-precheck-ui.row-status-class.test.js -
    // keep this marker in sync if rowStatusClass or its class maps move or are renamed)
    // Same convention as the static HTML report's Format-VcfUpgradePrecheckHtmlRowsTable: a Rows cell
    // whose trimmed value case-insensitively matches a known status word gets the matching
    // color class, reusing the --pass/--warning/--fail/--error/--skipped variables.
    VcfUpgradePrecheckUI.ROW_STATUS_CLASSES = {
        PASS: "cell-pass", PASSED: "cell-pass", GREEN: "cell-pass",
        WARNING: "cell-warning", WARNED: "cell-warning", YELLOW: "cell-warning",
        FAIL: "cell-fail", FAILED: "cell-fail", RED: "cell-fail",
        ERROR: "cell-error",
        SKIPPED: "cell-skipped"
    };

    // vSAN HCL device Status values (Compatible/FirmwareNotCertified/VsanModeNotCertified/IncompatibleWithTargetRelease/
    // NotListed/NotVerifiableOffline/Unknown) share the "Status" column header with other non-status text in the same
    // rows-table (e.g. Vendor's own "Unknown" value), so these only apply when the column is
    // literally "Status" - unlike ROW_STATUS_CLASSES above, which is safe to match against any
    // column's value. IncompatibleWithTargetRelease is a confirmed HCL certification for an older ESX
    // release only, so it is colored as a failure, unlike NotListed/Unknown which are uncertain.
    VcfUpgradePrecheckUI.HCL_STATUS_ROW_CLASSES = {
        COMPATIBLE: "cell-pass", SUPPORTED: "cell-pass",
        "DRIVER UPDATE REQUIRED": "cell-warning", "FIRMWARE UPDATE REQUIRED": "cell-warning",
        "DEVICE NOT CERTIFIED FOR TARGET": "cell-warning", "DEVICE NOT FOUND IN GUIDE DATA": "cell-warning",
        "COULD NOT VERIFY": "cell-warning", "VENDOR RESTRICTIONS APPLY": "cell-warning",
        FIRMWARENOTCERTIFIED: "cell-warning", NOTLISTED: "cell-warning", NOTVERIFIABLEOFFLINE: "cell-warning", UNKNOWN: "cell-warning",
        INCOMPATIBLEWITHTARGETRELEASE: "cell-fail", VSANMODENOTCERTIFIED: "cell-fail"
    };

    // One-line explanations shown as a tooltip on vSAN HCL status badges (hcl-status-badge) and,
    // via VcfUpgradePrecheckUI.hclStatusTooltip, wherever a bare HCL Status value is rendered - these exist
    // because "NotListed" and "Unknown" look interchangeable to a reader without this context.
    VcfUpgradePrecheckUI.HCL_STATUS_TOOLTIPS = {
        Compatible: "Certified on the Broadcom Compatibility Guide for the target ESX release.",
        FirmwareNotCertified: "Listed on the Broadcom Compatibility Guide, but the driver/firmware combination in use is not certified for the target ESX release. Change the driver or firmware to a certified combination.",
        VsanModeNotCertified: "Certified for the target ESX release, but not for this cluster's vSAN architecture (OSA or ESA). Replace it with a device certified for your architecture.",
        IncompatibleWithTargetRelease: "Listed on the Broadcom Compatibility Guide, but only certified through an ESX release older than the target. Ask the vendor whether it is supported on the target release before upgrading.",
        NotListed: "Not found in this tool's HCL data for any shipped ESX release. It may be unsupported, or newer than the packaged HCL data. Search the Broadcom Compatibility Guide; if the device is listed there, update the HCL data.",
        NotVerifiableOffline: "A network adapter that is absent from this tool's packaged vSAN HCL data, so its certification cannot be confirmed offline. Verify it on the Broadcom Compatibility Guide. Does not fail the check.",
        Unknown: "Could not be evaluated against the Broadcom Compatibility Guide (missing device identity, or no HCL data for this device on any shipped ESX release)."
    };
    VcfUpgradePrecheckUI.hclStatusTooltip = function (status) {
        return VcfUpgradePrecheckUI.HCL_STATUS_TOOLTIPS[status] || null;
    };

    VcfUpgradePrecheckUI.HCL_STATUS_LEGEND_CHECK_ID = "vsan_hcl_compliance";
    VcfUpgradePrecheckUI.HCL_STATUS_LEGEND = [
        { Status: "Compatible", Meaning: "Certified for the target ESX release.", "What To Do": "None.", "Fails Check": "No" },
        { Status: "FirmwareNotCertified", Meaning: "Listed, but this driver/firmware isn't certified for the target release.", "What To Do": "Change the driver or firmware to a certified combination.", "Fails Check": "Yes, if in use by vSAN" },
        { Status: "VsanModeNotCertified", Meaning: "Not certified for this cluster's vSAN architecture (OSA or ESA).", "What To Do": "Replace the device with one certified for this cluster's architecture.", "Fails Check": "Yes, if in use by vSAN" },
        { Status: "IncompatibleWithTargetRelease", Meaning: "Certified only for an older ESX release, not the target.", "What To Do": "Ask the vendor about target release support before upgrading.", "Fails Check": "Yes, if in use by vSAN" },
        { Status: "NotListed", Meaning: "Not in this tool's packaged HCL data.", "What To Do": "Search the Compatibility Guide. If listed, update the HCL data.", "Fails Check": "Yes, if in use by vSAN" },
        { Status: "NotVerifiableOffline", Meaning: "Network adapter missing from the packaged HCL data; not verified.", "What To Do": "Check the online Broadcom Compatibility Guide.", "Fails Check": "No (warning)" },
        { Status: "Unknown", Meaning: "Missing or unreadable device, driver or HCL data.", "What To Do": "Check the device on the Broadcom Compatibility Guide.", "Fails Check": "No" }
    ];
    VcfUpgradePrecheckUI.hclStatusLegendRows = function (checkId) {
        return checkId === VcfUpgradePrecheckUI.HCL_STATUS_LEGEND_CHECK_ID ? VcfUpgradePrecheckUI.HCL_STATUS_LEGEND : null;
    };

    // The ESX CPU Compatibility Check's fleet-wide CPU series summary shares
    // "Compatible" with the HCL Status values above but needs a different color (Deprecated is a
    // warning, not a pass), so this only applies to a column literally named "Compatibility".
    VcfUpgradePrecheckUI.CPU_COMPATIBILITY_ROW_CLASSES = {
        COMPATIBLE: "cell-pass", DEPRECATED: "cell-warning", UNSUPPORTED: "cell-fail"
    };

    // The vSAN HCL device table's "LatestCompatibleRelease" column holds an ESX major.minor family
    // (e.g. "8.0", "9.0", "9.1"), not a status word, so it can't use a fixed word-to-class map like
    // the ones above - it's colored red only when the family is older than 9.0, the first release
    // family this check's shipped HCL data covers.
    VcfUpgradePrecheckUI.isLatestCompatibleReleaseBelowNine = function (value) {
        var match = /^(\d+)\.(\d+)/.exec(String(value).trim());
        if (!match) return false;
        return parseInt(match[1], 10) < 9;
    };

    VcfUpgradePrecheckUI.rowStatusClass = function (value, column) {
        if (value === undefined || value === null) return null;
        var key = String(value).trim().toUpperCase();
        if (column === "Status" && VcfUpgradePrecheckUI.HCL_STATUS_ROW_CLASSES[key]) return VcfUpgradePrecheckUI.HCL_STATUS_ROW_CLASSES[key];
        if (column === "Compatibility" && VcfUpgradePrecheckUI.CPU_COMPATIBILITY_ROW_CLASSES[key]) return VcfUpgradePrecheckUI.CPU_COMPATIBILITY_ROW_CLASSES[key];
        if (column === "LatestCompatibleRelease" && VcfUpgradePrecheckUI.isLatestCompatibleReleaseBelowNine(value)) return "cell-fail";
        return VcfUpgradePrecheckUI.ROW_STATUS_CLASSES[key] || null;
    }
    // TEST-EXTRACT-ROWSTATUSCLASS-END

    // Column headers come from the first row's own keys; verdict columns move to the right.
    // Every subsequent row reads that same fixed key list (a row missing one of those keys
    // renders an empty cell), matching Format-VcfUpgradePrecheckHtmlRowsTable.
    //
    // rows[0] is expected to be an object - if a row is a bare string instead (confirmed live:
    // a PowerShell ConvertTo-Json -Depth cutoff had stringified nested adapter/device objects to
    // "@{Name=vmnic0; ...}" text), Object.keys() on a string returns one numeric-index key per
    // character ("0","1",...), rendering the string exploded across dozens of single-character
    // columns instead of as text. Guard here so a row that isn't a plain object degrades to a
    // single "Value" column instead.
    // TEST-EXTRACT-ROWSTABLECOLUMNS-START (see Tests/vcf-upgrade-precheck-ui.rows-table-columns.test.js)
    function isReportIdentityField(name) {
        return /^\s*(?:vm|cluster|host|datastore)[\s_-]*id\s*$/i.test(name);
    }

    VcfUpgradePrecheckUI.partnerTableColumns = function (columns) {
        return VcfUpgradePrecheckUI.moveVerdictColumnsLast(columns.filter(function (column) {
            return !isReportIdentityField(column.key) && !isReportIdentityField(column.label);
        }));
    };

    VcfUpgradePrecheckUI.rowsTableColumns = function (rows, preserveColumnOrder) {
        if (!rows || !rows.length) return [];
        var first = rows[0];
        if (first === null || typeof first !== "object") return ["Value"];
        var columns = Object.keys(first).filter(function (column) { return !isReportIdentityField(column); });
        if (columns.indexOf("locking_context") !== -1 && columns.indexOf("resource_type") !== -1 && columns.indexOf("creation_time") !== -1) {
            columns = columns.filter(function (column) { return column !== "modification_time"; });
        }
        if ((first.AdapterKindKey && first.AdapterKindKey.kind === "details") || columns.includes("ContainsSANStatus")) {
            columns = columns.filter(function (column) { return column !== "Status"; });
        }
        return preserveColumnOrder ? columns : VcfUpgradePrecheckUI.moveVerdictColumnsLast(columns);
    }

    VcfUpgradePrecheckUI.moveVerdictColumnsLast = function (columns) {
        var ordinary = [], statuses = [], compatibility = [], results = [];
        columns.forEach(function (column) {
            var name = String(typeof column === "string" ? column : column.label || "").replace(/\s+/g, "").toLowerCase();
            if (name === "result") results.push(column);
            else if (name === "compatibility") compatibility.push(column);
            else if (name.endsWith("status")) statuses.push(column);
            else ordinary.push(column);
        });
        return ordinary.concat(statuses, compatibility, results);
    }

    VcfUpgradePrecheckUI.WIDE_ROWS_TABLE_COLUMNS = 8;

    VcfUpgradePrecheckUI.rowsTableClassName = function (columnCount) {
        return columnCount > VcfUpgradePrecheckUI.WIDE_ROWS_TABLE_COLUMNS ? "rows-table rows-table-wide" : "rows-table";
    }
    VcfUpgradePrecheckUI.rowsTableColumnLabel = function (column) {
        var labels = {
            DeviceType: "Device type", InstalledFirmware: "Installed firmware", CommonFirmwareState: "Shared firmware status",
            RecommendedCertifiedOnBoth: "Certified on both releases", CurrentlyUsedByvSAN: "Used by vSAN",
            VsanMode: "vSAN architecture", LatestCompatibleRelease: "Latest ESX match",
            TargetRelease: "Target release", ManifestVcfRelease: "VCF release", ManifestSddcManagerVersion: "SDDC version",
            ManifestSequence: "Sequence", ManifestPublishedUtc: "Published (UTC)", ManifestAgeDays: "Age (days)",
            NodeHealth: "Node health", ServiceHealth: "Service health", UnhealthyServices: "Unhealthy services",
            ServiceEvidenceComplete: "Service evidence complete", ContainsSANStatus: "Name / SAN status",
            MinimumDirectUpgradeVersion: "Minimum source version", ReadyforUpgrade: "Upgrade ready",
            InstalledVersion: "Installed version", DestinationVersion: "Target version", FailureReason: "Failure reason",
            SupervisorName: "Supervisor name",
            ExpectedBomVersion: "Expected BOM", MigrationTargetComponent: "Migration target",
            MigrationTargetVersion: "Migration version", ContainsNamesStatus: "Name status",
            "Last Password Change": "Password changed", "Shared Allocation Capacity": "Shared capacity",
            "Allocation Utilization (%)": "Allocation used (%)"
        };
        return labels[column] || column;
    };
    // TEST-EXTRACT-ROWSTABLECOLUMNS-END

    // Rank used to sort a rows-table that has both a Severity and a Count column (e.g. an
    // alarm/event summary): ERROR first, then CRITICAL, HIGH, MEDIUM, LOW, WARNING, INFO, with
    // any other value pushed to the end. Within a severity, higher Count sorts first, then
    // Summary alphabetically.
    VcfUpgradePrecheckUI.ROW_SEVERITY_ORDER = { ERROR: 0, CRITICAL: 1, HIGH: 2, MEDIUM: 3, LOW: 4, WARNING: 5, INFO: 6 };

    VcfUpgradePrecheckUI.sortRowsBySeverityCount = function (rows, columns) {
        if (!rows || rows.length < 2) return rows;
        if (columns.indexOf("Severity") === -1 || columns.indexOf("Count") === -1) return rows;
        return rows.slice().sort(function (a, b) {
            var orderA = VcfUpgradePrecheckUI.ROW_SEVERITY_ORDER[String(a.Severity).trim().toUpperCase()];
            var orderB = VcfUpgradePrecheckUI.ROW_SEVERITY_ORDER[String(b.Severity).trim().toUpperCase()];
            if (orderA === undefined) orderA = 99;
            if (orderB === undefined) orderB = 99;
            if (orderA !== orderB) return orderA - orderB;
            var countA = Number(a.Count);
            var countB = Number(b.Count);
            if (!isNaN(countA) && !isNaN(countB) && countA !== countB) return countB - countA;
            var summaryA = a.Summary === undefined || a.Summary === null ? "" : String(a.Summary);
            var summaryB = b.Summary === undefined || b.Summary === null ? "" : String(b.Summary);
            return summaryA.localeCompare(summaryB);
        });
    }

    // Companion to VcfUpgradePrecheckUI.rowsTableColumns' "Value" fallback above - a non-object row has no such
    // property, so read the row itself rather than indexing into it.
    VcfUpgradePrecheckUI.rowsTableCellValue = function (row, column) {
        if (row === null || typeof row !== "object") return column === "Value" ? row : undefined;
        return row[column];
    }

    // Mirrors Reporting.ps1's ConvertTo-VcfUpgradePrecheckNormalizedExpiryDateText: display-only
    // normalization of expiration-date/Last Backup Date columns to YYYY-MM-DD, leaving
    // non-date text (e.g. "Never", or a stale-backup cell's trailing "more than 48 hours
    // ago." suffix) and the underlying JSON result untouched.
    VcfUpgradePrecheckUI.normalizeExpiryCellValue = function (column, value) {
        if (typeof value !== "string" || !/Expir.*Date|Next Rotation|Last Backup Date/i.test(column)) return value;
        var parsed = new Date(value);
        if (isNaN(parsed.getTime())) return value;
        var month = String(parsed.getUTCMonth() + 1).padStart(2, "0");
        var day = String(parsed.getUTCDate()).padStart(2, "0");
        return parsed.getUTCFullYear() + "-" + month + "-" + day;
    }

    // The SDDC Manager health-summary API returns one semicolon-joined string per SubTask
    // where the same templated message (e.g. "License mismatch found for ESXi <host> with
    // VCF License...") repeats once per affected host. Group those repeats into one line with
    // a host list so 27 near-identical sentences don't render as a single unreadable paragraph.
    var ERROR_GROUP_HOST_PATTERN = /\b[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+){2,}\b/g;

    VcfUpgradePrecheckUI.groupErrorMessages = function (value) {
        if (typeof value !== "string" || value.indexOf(";") === -1) return null;
        var items = value.split(/;\s*/).map(function (s) { return s.trim(); }).filter(Boolean);
        if (items.length <= 1) return null;

        var order = [];
        var groups = {};
        items.forEach(function (item) {
            var hosts = item.match(ERROR_GROUP_HOST_PATTERN) || [];
            var template = hosts.length ? item.replace(ERROR_GROUP_HOST_PATTERN, "{host}") : item;
            if (!groups[template]) {
                groups[template] = { template: template, hosts: [], items: [] };
                order.push(template);
            }
            groups[template].items.push(item);
            hosts.forEach(function (host) {
                if (groups[template].hosts.indexOf(host) === -1) groups[template].hosts.push(host);
            });
        });

        return order.map(function (template) { return groups[template]; });
    }

    // A template only repeats when the same message text recurs for multiple hosts; a
    // one-off message (even one that happens to contain a dotted hostname) is shown verbatim
    // rather than having its host text stripped out into a "(1 host): ..." suffix.
    VcfUpgradePrecheckUI.buildErrorGroupLine = function (group) {
        if (group.items.length <= 1) return group.items[0];
        var prefix = group.template.replace("{host}", "").trim() + " (" + group.items.length + " hosts): ";
        return prefix + group.hosts.join(", ");
    }

    VcfUpgradePrecheckUI.renderErrorCell = function (td, value) {
        var groups = /https:\/\/knowledge\.broadcom\.com/i.test(value) ? null : VcfUpgradePrecheckUI.groupErrorMessages(value);
        if (!groups) {
            VcfUpgradePrecheckUI.appendCheckText(td, value);
            return;
        }
        var list = document.createElement("ul");
        list.className = "error-message-list";
        groups.forEach(function (group) {
            var item = VcfUpgradePrecheckUI.el("li");
            VcfUpgradePrecheckUI.appendCheckText(item, VcfUpgradePrecheckUI.buildErrorGroupLine(group));
            list.appendChild(item);
        });
        td.appendChild(list);
    }

    // An expandable table cell: a native <details> whose summary counts the lists inside it
    // (e.g. "2 devices, 9 combinations") and whose body lists every item on its own line, so
    // long device IDs and driver/firmware combinations wrap inside the cell instead of
    // widening the table. Built by compactComponentRow; mirrored by Reporting.ps1's
    // ConvertTo-VcfUpgradePrecheckHtmlCompactComponentRow.
    VcfUpgradePrecheckUI.isDetailsCell = function (value) {
        return value !== null && typeof value === "object" && value.kind === "details";
    }

    VcfUpgradePrecheckUI.appendDisclosureContent = function (details, render, deferClosed) {
        var populated = false;
        function populate() {
            if (populated || (deferClosed && !details.open)) return;
            populated = true;
            details.appendChild(render());
        }
        if (deferClosed) details.addEventListener("toggle", populate);
        populate();
    };

    VcfUpgradePrecheckUI.renderUpgradeAction = function (action) {
        var box = VcfUpgradePrecheckUI.el("section", "io-upgrade-action");
        box.appendChild(VcfUpgradePrecheckUI.el("p", "io-upgrade-description", action.description));
        if (action.comparison) {
            var table = VcfUpgradePrecheckUI.el("table", "io-upgrade-comparison");
            var head = document.createElement("thead"), header = document.createElement("tr");
            action.comparison.columns.forEach(function (column) {
                var th = VcfUpgradePrecheckUI.el("th", null, column);
                th.scope = "col";
                header.appendChild(th);
            });
            head.appendChild(header);
            table.appendChild(head);
            var body = document.createElement("tbody");
            action.comparison.rows.forEach(function (row) {
                var tr = document.createElement("tr");
                row.forEach(function (text, index) {
                    var cell = VcfUpgradePrecheckUI.el(index ? "td" : "th", null, text);
                    if (!index) cell.scope = "row";
                    tr.appendChild(cell);
                });
                body.appendChild(tr);
            });
            table.appendChild(body);
            box.appendChild(table);
        }
        box.appendChild(VcfUpgradePrecheckUI.el("p", "io-upgrade-next", "Next step: " + action.nextStep));
        var controls = VcfUpgradePrecheckUI.el("div", "io-upgrade-controls");
        if (/^https:\/\/[^\s]+$/.test(action.url)) {
            var linkLabel = action.comparison ? "Verify certified combination ↗" : "Review Compatibility Guide ↗";
            var link = VcfUpgradePrecheckUI.el("a", "io-upgrade-verify", linkLabel);
            link.href = action.url;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            controls.appendChild(link);
        }
        var copy = VcfUpgradePrecheckUI.el("button", "io-upgrade-copy", "Copy upgrade details");
        copy.type = "button";
        copy.setAttribute("data-upgrade-copy", action.copyText || "");
        controls.appendChild(copy);
        var feedback = VcfUpgradePrecheckUI.el("span", "io-upgrade-feedback");
        feedback.setAttribute("role", "status");
        controls.appendChild(feedback);
        box.appendChild(controls);
        if (action.reason) box.appendChild(VcfUpgradePrecheckUI.el("p", "io-upgrade-reason", "Why this option? " + action.reason));
        return box;
    };

    VcfUpgradePrecheckUI.renderDetailsListItem = function (item) {
        var li = document.createElement("li");
        if (/^https:\/\/[^\s]+$/.test(item) && !/^https:\/\/knowledge\.broadcom\.com/i.test(item)) {
            li.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(item));
        } else {
            VcfUpgradePrecheckUI.appendCheckText(li, item);
        }
        return li;
    };

    VcfUpgradePrecheckUI.renderDetailsCell = function (value, deferClosed) {
        var details = VcfUpgradePrecheckUI.el(value.inline ? "div" : "details", value.inline ? "cell-details cell-details-inline" : "cell-details");
        if (!value.inline) details.open = !!value.open;
        var summary = VcfUpgradePrecheckUI.el(value.inline ? "div" : "summary", null, value.summary);
        if (value.badges && value.badges.length) {
            var badgeLine = VcfUpgradePrecheckUI.el("span", "cell-badges");
            value.badges.forEach(function (badge) {
                badgeLine.appendChild(VcfUpgradePrecheckUI.el("span", "cell-badge cell-badge-" + badge.tone, badge.label + " " + badge.count));
            });
            summary.appendChild(badgeLine);
        }
        (value.preview || []).forEach(function (line) {
            if (isReportIdentityField(line.label)) return;
            var entry = VcfUpgradePrecheckUI.el("span", "cell-details-preview");
            entry.appendChild(VcfUpgradePrecheckUI.el("strong", null, line.label));
            var text = VcfUpgradePrecheckUI.el("span");
            VcfUpgradePrecheckUI.appendCheckText(text, line.text);
            entry.appendChild(text);
            summary.appendChild(entry);
        });
        details.appendChild(summary);
        VcfUpgradePrecheckUI.appendDisclosureContent(details, function () {
            var content = document.createDocumentFragment();
            if (value.action) content.appendChild(VcfUpgradePrecheckUI.renderUpgradeAction(value.action));
            visibleDetailsGroups(value.groups).forEach(function (group) {
                if (group.collapsed && group.items) {
                    var nested = VcfUpgradePrecheckUI.el("details", "cell-details-nested");
                    nested.appendChild(VcfUpgradePrecheckUI.el("summary", null, group.label));
                    VcfUpgradePrecheckUI.appendDisclosureContent(nested, function () {
                        var nestedList = document.createElement("ul");
                        nestedList.className = "cell-details-list";
                        group.items.forEach(function (item) { nestedList.appendChild(VcfUpgradePrecheckUI.renderDetailsListItem(item)); });
                        return nestedList;
                    }, deferClosed);
                    content.appendChild(nested);
                    return;
                }
                content.appendChild(VcfUpgradePrecheckUI.el("div", "cell-details-label", group.label));
                if (group.columns) {
                    var table = VcfUpgradePrecheckUI.el("table", "cell-details-table");
                    var headRow = document.createElement("tr");
                    group.columns.forEach(function (column) { headRow.appendChild(VcfUpgradePrecheckUI.el("th", null, column)); });
                    var thead = document.createElement("thead");
                    thead.appendChild(headRow);
                    table.appendChild(thead);
                    var tbody = document.createElement("tbody");
                    group.rows.forEach(function (cells) {
                        var tr = document.createElement("tr");
                        cells.forEach(function (cellText, index) {
                            var statusClass = group.columns[index] === "Status" ? VcfUpgradePrecheckUI.rowStatusClass(cellText, "Status") : null;
                            var cell = VcfUpgradePrecheckUI.el("td", statusClass);
                            VcfUpgradePrecheckUI.appendCheckText(cell, cellText);
                            tr.appendChild(cell);
                        });
                        tbody.appendChild(tr);
                    });
                    table.appendChild(tbody);
                    content.appendChild(table);
                    return;
                }
                var list = document.createElement("ul");
                list.className = "cell-details-list";
                group.items.forEach(function (item) { list.appendChild(VcfUpgradePrecheckUI.renderDetailsListItem(item)); });
                content.appendChild(list);
            });
            return content;
        }, deferClosed && !value.inline);
        return details;
    }

    // TEST-EXTRACT-DETAILSCELLHTML-START
    function visibleDetailsGroups(groups) {
        return groups.flatMap(function (group) {
            if (isReportIdentityField(group.label)) return [];
            if (!group.columns) return [group];
            var visible = group.columns.map(function (_, index) { return index; }).filter(function (index) {
                return !isReportIdentityField(group.columns[index]);
            });
            if (!visible.length) return [];
            if (visible.length === group.columns.length) return [group];
            return [{
                label: group.label,
                columns: visible.map(function (index) { return group.columns[index]; }),
                rows: group.rows.map(function (row) {
                    return visible.map(function (index) { return row[index]; });
                })
            }];
        });
    }

    VcfUpgradePrecheckUI.upgradeActionToHtml = function (action) {
        var escape = VcfUpgradePrecheckUI.escapeHtml;
        var comparison = "";
        if (action.comparison) {
            var head = action.comparison.columns.map(function (column) { return '<th scope="col">' + escape(column) + '</th>'; }).join("");
            var rows = action.comparison.rows.map(function (row) {
                return '<tr>' + row.map(function (text, index) {
                    return index ? '<td>' + escape(text) + '</td>' : '<th scope="row">' + escape(text) + '</th>';
                }).join("") + '</tr>';
            }).join("");
            comparison = '<table class="io-upgrade-comparison"><thead><tr>' + head + '</tr></thead><tbody>' + rows + '</tbody></table>';
        }
        var linkLabel = action.comparison ? "Verify certified combination ↗" : "Review Compatibility Guide ↗";
        var link = /^https:\/\/[^\s]+$/.test(action.url) ? '<a class="io-upgrade-verify" href="' + escape(action.url) + '" target="_blank" rel="noopener noreferrer">' + linkLabel + '</a>' : "";
        return '<section class="io-upgrade-action"><p class="io-upgrade-description">' + escape(action.description) + '</p>' + comparison +
            '<p class="io-upgrade-next">Next step: ' + escape(action.nextStep) + '</p><div class="io-upgrade-controls">' + link +
            '<button class="io-upgrade-copy" type="button" data-upgrade-copy="' + escape(action.copyText || "") + '">Copy upgrade details</button><span class="io-upgrade-feedback" role="status"></span></div>' +
            (action.reason ? '<p class="io-upgrade-reason">Why this option? ' + escape(action.reason) + '</p>' : '') + '</section>';
    };

    VcfUpgradePrecheckUI.detailsCellToHtml = function (value) {
        var body = visibleDetailsGroups(value.groups).map(function (group) {
            if (group.columns) {
                var head = group.columns.map(function (column) { return "<th>" + VcfUpgradePrecheckUI.escapeHtml(column) + "</th>"; }).join("");
                var tableRows = group.rows.map(function (cells) {
                    return "<tr>" + cells.map(function (cellText, index) {
                        var statusClass = group.columns[index] === "Status" ? VcfUpgradePrecheckUI.rowStatusClass(cellText, "Status") : null;
                        return "<td" + (statusClass ? " class=\"" + statusClass + "\"" : "") + ">" + VcfUpgradePrecheckUI.checkTextToHtml(cellText) + "</td>";
                    }).join("") + "</tr>";
                }).join("");
                return "<div class=\"cell-details-label\">" + VcfUpgradePrecheckUI.escapeHtml(group.label) + "</div><table class=\"cell-details-table\"><thead><tr>" + head + "</tr></thead><tbody>" + tableRows + "</tbody></table>";
            }
            var items = group.items.map(function (item) {
                var encoded = VcfUpgradePrecheckUI.checkTextToHtml(item);
                if (/^https:\/\/[^\s]+$/.test(item) && !/^https:\/\/knowledge\.broadcom\.com/i.test(item)) {
                    encoded = '<a href="' + encoded + '" target="_blank" rel="noopener noreferrer">' + encoded + '</a>';
                }
                return "<li>" + encoded + "</li>";
            }).join("");
            if (group.collapsed) return "<details class=\"cell-details-nested\"><summary>" + VcfUpgradePrecheckUI.escapeHtml(group.label) + "</summary><ul class=\"cell-details-list\">" + items + "</ul></details>";
            return "<div class=\"cell-details-label\">" + VcfUpgradePrecheckUI.escapeHtml(group.label) + "</div><ul class=\"cell-details-list\">" + items + "</ul>";
        }).join("");
        var badges = (value.badges || []).map(function (badge) {
            return "<span class=\"cell-badge cell-badge-" + VcfUpgradePrecheckUI.escapeHtml(badge.tone) + "\">" + VcfUpgradePrecheckUI.escapeHtml(badge.label + " " + badge.count) + "</span>";
        }).join("");
        var badgeLine = badges ? "<span class=\"cell-badges\">" + badges + "</span>" : "";
        var preview = (value.preview || []).filter(function (line) {
            return !isReportIdentityField(line.label);
        }).map(function (line) {
            return '<span class="cell-details-preview"><strong>' + VcfUpgradePrecheckUI.escapeHtml(line.label) + '</strong><span>' + VcfUpgradePrecheckUI.checkTextToHtml(line.text) + '</span></span>';
        }).join("");
        var heading = VcfUpgradePrecheckUI.escapeHtml(value.summary) + badgeLine + preview;
        var content = (value.action ? VcfUpgradePrecheckUI.upgradeActionToHtml(value.action) : "") + body;
        if (value.inline) return '<div class="cell-details cell-details-inline"><div>' + heading + '</div>' + content + '</div>';
        return "<details class=\"cell-details\"" + (value.open ? " open" : "") + "><summary>" + heading + "</summary>" + content + "</details>";
    }
    // TEST-EXTRACT-DETAILSCELLHTML-END

    // TEST-EXTRACT-ACCOUNTTOOLTIP-START
    VcfUpgradePrecheckUI.accountTooltips = {
        "admin (OS)": "The operating system admin account on the Aria Operations appliance. It is separate from the admin login to the Aria Operations UI. No credential source exists for it, so its password was not evaluated."
    };

    VcfUpgradePrecheckUI.appendAccountTooltip = function (td, column, value) {
        if (column !== "Account" || !Object.prototype.hasOwnProperty.call(VcfUpgradePrecheckUI.accountTooltips, value)) return;
        var tooltip = VcfUpgradePrecheckUI.accountTooltips[value];
        var icon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
        icon.tabIndex = 0;
        icon.setAttribute("data-tooltip", tooltip);
        VcfUpgradePrecheckUI.setInlineSvg(icon, VcfUpgradePrecheckUI._INFO_ICON);
        td.appendChild(document.createTextNode(" "));
        td.appendChild(icon);
    };
    // TEST-EXTRACT-ACCOUNTTOOLTIP-END

    VcfUpgradePrecheckUI.rowsTableCellClass = function (column) {
        if (column === "Devices") return "cell-devices";
        if (column === "SupportedCombinations" || column === "Supported Combinations") return "cell-combinations";
        if (column === "Installed") return "cell-installed";
        return null;
    }

    VcfUpgradePrecheckUI.compactNsxCertificateRows = function (rows) {
        var columns = ["EntityName", "EntityType", "ExpiryDate", "DaysRemaining", "IssuedTo", "ExpiryResult", "ContainsNamesStatus", "Status"];
        var includePurposes = (rows || []).some(function (row) { return Object.prototype.hasOwnProperty.call(row, "AuthenticationPurposesStatus"); });
        if (includePurposes) columns.push("AuthenticationPurposesStatus");
        function expiryOrder(row) {
            var days = row.DaysRemaining;
            return days === null || days === undefined || String(days).trim() === "" || !Number.isFinite(Number(days))
                ? -Infinity : Number(days);
        }
        return (rows || []).slice().sort(function (a, b) {
            var left = expiryOrder(a), right = expiryOrder(b);
            if (left !== right) return left < right ? -1 : 1;
            return String(a.EntityName || "").localeCompare(String(b.EntityName || ""));
        }).map(function (row) {
            var groups = Object.keys(row).filter(function (key) {
                return columns.indexOf(key) === -1 && row[key] !== null && row[key] !== undefined && String(row[key]).trim() !== "";
            }).map(function (key) { return { label: key, items: [String(row[key])] }; });
            var projected = {
                EntityName: groups.length ? { kind: "details", summary: row.EntityName, groups: groups } : row.EntityName,
                EntityType: row.EntityType,
                ExpiryDate: row.ExpiryDate,
                DaysRemaining: row.DaysRemaining,
                IssuedTo: row.IssuedTo,
                ExpiryResult: row.ExpiryResult,
                ContainsNamesStatus: row.ContainsNamesStatus
            };
            if (includePurposes) projected.AuthenticationPurposesStatus = row.AuthenticationPurposesStatus;
            projected.Status = row.Status;
            return projected;
        });
    };

    VcfUpgradePrecheckUI.compactNetworksCertificateRows = function (rows) {
        var nodes = new Map();
        var severity = ["Error", "Fail", "Warning", "Pass", "Skipped"];
        function worst(statuses) {
            return severity.find(function (status) { return statuses.includes(status); }) || "Not assessed";
        }
        function rank(status) {
            var index = severity.indexOf(status);
            return index === -1 ? severity.length : index;
        }
        function remainingDays(row) {
            var days = row.DaysRemaining;
            return days != null && String(days).trim() && Number.isFinite(Number(days)) ? Number(days) : Infinity;
        }
        (rows || []).filter(Boolean).forEach(function (row) {
            var node = (row.Node || row.EntityName || "Unknown").trim().replace(/\.+$/, "");
            var role = (row.Role || "PLATFORM_VM").toUpperCase();
            var key = JSON.stringify([node.toLowerCase(), role]);
            if (!nodes.has(key)) nodes.set(key, { node: node, role: role, rows: [] });
            nodes.get(key).rows.push(row);
        });
        return Array.from(nodes.values()).map(function (node) {
            var entries = node.rows.sort(function (left, right) {
                return rank(left.ExpiryStatus) - rank(right.ExpiryStatus) || remainingDays(left) - remainingDays(right);
            });
            var first = entries[0];
            var sanStatuses = entries.flatMap(function (row) {
                return [row.ContainsSANStatus, row["Fleet SAN"], row.ContainsNamesStatus, row["Platform certificate names"]];
            });
            var findings = Array.from(new Set(entries.flatMap(function (row) {
                var messages = [row.HttpsDetail];
                if ((row.Status || row.OverallStatus) !== "Pass") messages.push(row.Detail, row.NameDetail);
                return messages;
            }).filter(Boolean)));
            function evidence(row) {
                return [
                    row.IssuedTo || "—",
                    VcfUpgradePrecheckUI.normalizeExpiryCellValue("Expiry date", row.ExpiryDate) || "—",
                    row.DaysRemaining ?? "—",
                    worst([row.ExpiryStatus])
                ];
            }
            function describe(values) {
                return values[0] + " · Expiry date " + values[1] + " · Days remaining " + values[2] + " · " + values[3];
            }
            var primary = evidence(first);
            var primaryDescription = describe(primary);
            var other = Array.from(new Set(entries.slice(1).map(function (row) {
                return describe(evidence(row));
            }))).filter(function (value) { return value !== primaryDescription; });
            var groups = [];
            if (findings.length) groups.push({ label: "Findings", items: findings });
            if (other.length) groups.push({ label: "Additional certificate evidence", items: other });
            var role = node.role === "PLATFORM_VM" ? "Platform" : node.role === "PROXY_VM" ? "Collector" : node.role;
            var label = node.node + "\n(" + role + ")";
            return {
                Node: groups.length ? { kind: "details", inline: true, summary: label, groups: groups } : label,
                "Issued to": primary[0], "Expiry date": primary[1], "Days remaining": primary[2], "Expiry status": primary[3],
                ContainsSANStatus: worst(sanStatuses),
                Status: worst(entries.map(function (row) { return row.Status || row.OverallStatus; }))
            };
        });
    };

    // TEST-EXTRACT-GROUPALERTROWS-START (see Tests/vcf-upgrade-precheck-ui.group-alert-rows.test.js)
    VcfUpgradePrecheckUI.ALERT_BADGE_TONES = { CRITICAL: "fail", IMMEDIATE: "warning" };

    // Collapses an alert list into one expandable row per alert definition: badges count
    // the CRITICAL/IMMEDIATE alerts, and the body lists one line per resource and criticality
    // with its hit count and first/last start date, as a table. Blank fields show "N/A" (criticality
    // "UNKNOWN") and sorting is ordinal on the lowercased text so the order never depends on
    // the locale. Rows from VCF Operations name the definition "Alert" and the start time
    // "Started (UTC)"; those rows keep "Alert" as the column. Mirrored by Reporting.ps1's
    // ConvertTo-VcfUpgradePrecheckHtmlAlertGroupRow.
    VcfUpgradePrecheckUI.groupAlertRows = function (rows) {
        rows = (rows || []).filter(function (row) { return row !== null && row !== undefined; });
        if (rows.length === 0) return rows;
        var opsRows = rows[0].AlertDefinition === undefined && rows[0].Alert !== undefined;
        var nameKey = opsRows ? "Alert" : "AlertDefinition";
        var startKey = opsRows ? "Started (UTC)" : "StartTime";
        function text(value, fallback) {
            var trimmed = value === undefined || value === null ? "" : String(value).trim();
            return trimmed === "" ? fallback : trimmed;
        }
        function compare(a, b) {
            var left = a.toLowerCase(), right = b.toLowerCase();
            if (left !== right) return left < right ? -1 : 1;
            return a === b ? 0 : a < b ? -1 : 1;
        }
        var definitions = new Map();
        rows.forEach(function (row) {
            var name = text(row[nameKey], "N/A");
            if (!definitions.has(name)) definitions.set(name, { levels: new Map(), entries: new Map(), verification: [] });
            var definition = definitions.get(name);
            var level = text(row.Criticality, "UNKNOWN").toUpperCase();
            var resource = text(row.Resource, "N/A");
            var start = text(row[startKey], "");
            if (row.Action) definition.verification.push([resource, level, start, row["Alert ID"] || "", row.Action]);
            definition.levels.set(level, (definition.levels.get(level) || 0) + 1);
            var key = resource + "\u0000" + level;
            if (!definition.entries.has(key)) definition.entries.set(key, { resource: resource, level: level, hits: 0, first: null, last: null, firstTime: null, lastTime: null });
            var entry = definition.entries.get(key);
            entry.hits += 1;
            var utc = /^(?!0000)\d{4}-\d{2}-\d{2}(?:[ T](\d{2}:\d{2}:\d{2})(?:\.(\d{1,7}))?Z)?$/.exec(start);
            if (!utc) return;
            var instant = Date.parse(start.replace(" ", "T"));
            if (!Number.isFinite(instant) || new Date(instant).toISOString().slice(0, 10) !== start.slice(0, 10)) return;
            var time = start.slice(0, 10) + "T" + (utc[1] || "00:00:00") + "." + (utc[2] || "").padEnd(7, "0");
            if (entry.firstTime === null || time < entry.firstTime || (time === entry.firstTime && start < entry.first)) { entry.first = start; entry.firstTime = time; }
            if (entry.lastTime === null || time > entry.lastTime || (time === entry.lastTime && start > entry.last)) { entry.last = start; entry.lastTime = time; }
        });
        return Array.from(definitions.keys()).sort(compare).map(function (name) {
            var definition = definitions.get(name);
            var badges = Array.from(definition.levels.keys()).sort(compare).map(function (level) {
                return { label: level, count: definition.levels.get(level), tone: VcfUpgradePrecheckUI.ALERT_BADGE_TONES[level] || "skipped" };
            });
            var tableRows = Array.from(definition.entries.values()).sort(function (a, b) {
                return compare(a.resource, b.resource) || compare(a.level, b.level);
            }).map(function (entry) {
                return [entry.resource, entry.level, String(entry.hits), entry.first || "N/A", entry.last || "N/A"];
            });
            var groups = [{ label: "Affected resources", columns: ["Resource", "Criticality", "Hits", "First seen", "Last seen"], rows: tableRows }];
            if (definition.verification.length) {
                groups.push({ label: "Alerts to verify", columns: ["Resource", "Criticality", "Started (UTC)", "Alert ID", "Action"], rows: definition.verification });
            }
            var cell = { kind: "details", open: false, summary: name, badges: badges, groups: groups };
            var grouped = {};
            grouped[nameKey] = cell;
            return grouped;
        });
    };
    // TEST-EXTRACT-GROUPALERTROWS-END

    // TEST-EXTRACT-GROUPADAPTERROWS-START (see Tests/vcf-upgrade-precheck-ui.group-adapter-rows.test.js)
    VcfUpgradePrecheckUI.ADAPTER_STATUS_ORDER = ["fail", "error", "warning", "pass", "skipped"];
    VcfUpgradePrecheckUI.ADAPTER_BADGE_TONES = { fail: "fail", error: "fail", warning: "warning", pass: "pass" };
    VcfUpgradePrecheckUI.ADAPTER_MEMBER_COLUMNS = ["Name", "ResourceCount", "Receiving", "NotReceiving", "Unknown", "Status"];

    // Groups adapter instance rows under their adapter kind: one expandable row per AdapterKindKey
    // whose body lists the member adapters, plus a Status column carrying the worst member status so
    // the Pass/Fail/Warning chips still filter the groups. Rows stay flat when none carries an adapter
    // kind. Mirrored by Reporting.ps1's ConvertTo-VcfUpgradePrecheckHtmlAdapterGroupRow.
    VcfUpgradePrecheckUI.groupAdapterRows = function (rows) {
        rows = (rows || []).filter(function (row) { return row !== null && row !== undefined; });
        var order = VcfUpgradePrecheckUI.ADAPTER_STATUS_ORDER;
        function text(value, fallback) {
            var trimmed = value === undefined || value === null ? "" : String(value).trim();
            return trimmed === "" ? fallback : trimmed;
        }
        function compare(a, b) {
            var left = a.toLowerCase(), right = b.toLowerCase();
            if (left !== right) return left < right ? -1 : 1;
            return a === b ? 0 : a < b ? -1 : 1;
        }
        function rank(status) {
            var index = order.indexOf(status.toLowerCase());
            return index === -1 ? order.length : index;
        }
        if (!rows.some(function (row) { return text(row.AdapterKindKey, "") !== ""; })) return rows;
        var kinds = new Map();
        rows.forEach(function (row) {
            var kind = text(row.AdapterKindKey, "N/A");
            if (!kinds.has(kind)) kinds.set(kind, []);
            kinds.get(kind).push(row);
        });
        return Array.from(kinds.keys()).sort(compare).map(function (kind) {
            var members = kinds.get(kind).slice().sort(function (a, b) { return compare(text(a.Name, "N/A"), text(b.Name, "N/A")); });
            var counts = new Map();
            var worst = "";
            members.forEach(function (member) {
                var status = text(member.Status, "Unknown");
                counts.set(status, (counts.get(status) || 0) + 1);
                if (worst === "" || rank(status) < rank(worst)) worst = status;
            });
            var badges = Array.from(counts.keys()).sort(function (a, b) { return rank(a) - rank(b) || compare(a, b); }).map(function (status) {
                return { label: status, count: counts.get(status), tone: VcfUpgradePrecheckUI.ADAPTER_BADGE_TONES[status.toLowerCase()] || "skipped" };
            });
            var tableRows = members.map(function (member) {
                return VcfUpgradePrecheckUI.ADAPTER_MEMBER_COLUMNS.map(function (column) { return text(member[column], "N/A"); });
            });
            var cell = { kind: "details", open: rank(worst) < rank("pass"), summary: kind, badges: badges, groups: [{ label: "Adapter instances", columns: VcfUpgradePrecheckUI.ADAPTER_MEMBER_COLUMNS, rows: tableRows }] };
            return { AdapterKindKey: cell, Status: worst };
        });
    };
    // TEST-EXTRACT-GROUPADAPTERROWS-END

    VcfUpgradePrecheckUI.compactDiskFormatRows = function (rows) {
        return (rows || []).map(function (row) {
            var fields = [
                ["Detail", "Finding"], ["Architecture", "Storage architecture"], ["DiskFormatVersion", "Disk format"],
                ["InstalledCompatibility", "Installed support"], ["TargetCompatibility", "Target support"],
                ["Device", "Device"], ["DiskGroupUuid", "Disk group UUID"],
                ["InstalledMaximumFormat", "Installed maximum format"], ["UpdateSupported", "Format update supported"],
                ["RequestedDestination", "Selected destination"], ["TargetEsxRelease", "Target ESX release"],
                ["TargetMaximumFormat", "Target maximum format"], ["BelowMinimumVersion", "Minimum format check"],
                ["UpgradeTiming", "Upgrade timing"],
                ["UpgradeRequirement", "Upgrade requirement"],
                ["Impact", "Conversion impact"],
                ["EvidenceScope", "Evidence scope"],
                ["ObservedAt", "Observed at"],
                ["ConversionTargetFormat", "Native conversion target format"],
                ["ConversionReadiness", "Native conversion readiness"],
                ["ConversionIssues", "Conversion issues"],
                ["DataMovementRequired", "Data movement required"],
                ["ExistingResyncBytes", "Existing resync bytes"],
                ["ExistingResyncETASeconds", "Existing resync ETA (seconds)"],
                ["TotalConversionSeconds", "Total conversion duration (seconds)"]
            ];
            var evacuationFields = [
                ["CapacityStatus", "Evacuation capacity status"],
                ["CapacityObservedAt", "Capacity observed at"],
                ["PredictedMovementBytes", "Predicted movement bytes"],
                ["AdditionalRequiredCapacityBytes", "Additional capacity required (bytes)"],
                ["PostOperationCapacityBytes", "Post-operation physical capacity (bytes)"],
                ["PostOperationUsedBytes", "Post-operation used capacity (bytes)"],
                ["PostOperationFreeBytes", "Post-operation free capacity (bytes)"],
                ["PostOperationUsedPercent", "Post-operation used percent"],
                ["InaccessibleObjects", "Predicted inaccessible objects"],
                ["NoncompliantObjects", "Predicted noncompliant objects"],
                ["CapacityMessages", "Capacity messages"],
                ["MovementSecondsMinimum", "Estimated movement minimum (seconds)"],
                ["MovementSecondsMaximum", "Estimated movement maximum (seconds)"],
                ["ThroughputMinimumMiBPerSecond", "Assumed throughput minimum (MiB/s)"],
                ["ThroughputMaximumMiBPerSecond", "Assumed throughput maximum (MiB/s)"]
            ];
            if ((row.Architecture === "Planning" && String(row.DataMovementRequired).toLowerCase() !== "false") || row.Architecture === "Capacity") {
                fields = fields.concat(evacuationFields);
            }
            var groups = fields.filter(function (field) {
                var value = row[field[0]];
                return value !== undefined && value !== null && String(value) !== "";
            }).map(function (field) { return { label: field[1], items: [String(row[field[0]])] }; });
            var finding = row.Detail || "Compatibility could not be verified.";
            var action = "Restore missing or inconsistent vSAN inventory, then rerun this check.";
            if (row.Status === "Pass") {
                finding = row.Architecture === "Native" ? "Native format update supported." :
                    row.Architecture + " format " + row.DiskFormatVersion + " compatible.";
                action = "None";
            } else if (row.Status === "Fail") {
                action = "Review the supported host/witness upgrade sequence in KB 327034 and KB 381160 before changing disk format.";
                if (row.BelowMinimumVersion === "Warn") {
                    finding = row.Architecture + " format " + row.DiskFormatVersion + " is below the minimum (3).";
                } else if (row.InstalledCompatibility === "Unsupported" || row.TargetCompatibility === "Unsupported") {
                    var limits = [];
                    if (row.InstalledCompatibility === "Unsupported") limits.push("installed maximum " + row.InstalledMaximumFormat);
                    if (row.TargetCompatibility === "Unsupported") limits.push("target maximum " + row.TargetMaximumFormat);
                    finding = row.Architecture + " format " + row.DiskFormatVersion + " exceeds " + limits.join(" and ") + ".";
                } else if (row.Architecture === "Native") {
                    action = "Resolve the cluster's disk-format update issues in vCenter, then rerun this check.";
                }
            }
            if (row.Recommendation) action = row.Recommendation;
            if (row.Architecture === "Planning" || row.Architecture === "Capacity") finding = row.Detail;
            if (row.Architecture === "Planning" && row.Detail === "Conversion planning is separate from format compatibility.") {
                if (row.Status === "Warning" && Number(row.ExistingResyncBytes) > 0) {
                    finding = "vSAN resynchronization is in progress.";
                } else if (row.ConversionReadiness === "Ready" && String(row.DataMovementRequired).toLowerCase() === "false") {
                    finding = "vSAN predicts no data movement for conversion on the installed hosts.";
                }
            }
            if (row.Architecture === "Capacity" && row.HostName) finding = row.HostName + " · " + finding;
            return {
                "Cluster / host": [row.ClusterName, row.HostName].filter(Boolean).join(" / ") || "Unknown",
                Finding: finding,
                "Next step": action,
                Details: { kind: "details", open: false, summary: "View evidence", groups: groups },
                Status: row.Status
            };
        });
    }

    VcfUpgradePrecheckUI.renderDiskFormat = function (rows, resultKey) {
        if (!rows || !rows.length) return null;
        var compact = VcfUpgradePrecheckUI.compactDiskFormatRows(rows);
        var wrap = VcfUpgradePrecheckUI.el("div", "disk-format-results");
        var hosts = new Map();
        var clusterFindings = new Map();
        rows.forEach(function (row, index) {
            var clusterName = row.ClusterName || "No cluster recorded";
            var planning = row.Architecture === "Planning" || row.Architecture === "Capacity";
            var entry = { Status: row.Status, row: compact[index], planning: planning };
            delete entry.row["Cluster / host"];
            if (!row.HostName || planning) {
                if (!clusterFindings.has(clusterName)) clusterFindings.set(clusterName, []);
                clusterFindings.get(clusterName).push(entry);
                return;
            }
            var key = JSON.stringify([clusterName, row.HostName]);
            if (!hosts.has(key)) hosts.set(key, { HostName: row.HostName, ClusterName: clusterName, rows: [] });
            hosts.get(key).rows.push(entry);
        });
        var targets = Array.from(hosts.values());
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Host disk format"));
        VcfUpgradePrecheckUI.networkCounts(summary, targets, "Hosts");
        wrap.appendChild(summary);
        var clusterNames = new Set(targets.map(function (target) { return target.ClusterName; }));
        clusterFindings.forEach(function (entries, name) { clusterNames.add(name); });
        var groups = new Map(VcfUpgradePrecheckUI.groupHostDetailsByCluster(targets).map(function (group) { return [group.clusterName, group.hosts]; }));
        Array.from(clusterNames).sort(function (a, b) { return a.localeCompare(b); }).forEach(function (clusterName) {
            var clusterHosts = groups.get(clusterName) || [];
            var findings = clusterFindings.get(clusterName) || [];
            var key = resultKey + "|diskformat|" + clusterName;
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, clusterName);
            VcfUpgradePrecheckUI.networkCounts(heading, clusterHosts, "Hosts");
            [false, true].forEach(function (planning) {
                var scopedFindings = findings.filter(function (entry) { return entry.planning === planning; });
                if (!scopedFindings.length) return;
                var status = VcfUpgradePrecheckUI.networkStatus(scopedFindings);
                var label = planning ? "Conversion planning" : "Cluster checks";
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge(label + ": " + (status === "Skipped" ? "Not assessed" : status), status));
            });
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            if (findings.length) {
                body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(findings.map(function (entry) { return entry.row; }), false, "Status", VcfUpgradePrecheckUI.statusChipKey));
            }
            clusterHosts.forEach(function (host) {
                var card = VcfUpgradePrecheckUI.networkDisclosure("host-details", key + "|" + host.HostName);
                var hostSummary = VcfUpgradePrecheckUI.el("summary", null, host.HostName);
                var status = VcfUpgradePrecheckUI.networkStatus(host.rows);
                hostSummary.appendChild(VcfUpgradePrecheckUI.networkBadge(status === "Pass" ? "Compatible" : status === "Skipped" ? "Not assessed" : status, status));
                card.appendChild(hostSummary);
                var hostBody = VcfUpgradePrecheckUI.el("div", "host-details-body");
                hostBody.appendChild(VcfUpgradePrecheckUI.renderRowsTable(host.rows.map(function (entry) { return entry.row; })));
                card.appendChild(hostBody);
                body.appendChild(card);
            });
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.renderWitnessVersion = function (rows, resultKey) {
        if (!rows || !rows.length) return null;
        var clusters = new Map();
        rows.forEach(function (row) {
            var name = row.ClusterName || "No cluster recorded";
            if (!clusters.has(name)) clusters.set(name, { HostName: name, hosts: [], findings: [] });
            clusters.get(name)[row.HostName ? "hosts" : "findings"].push(row);
        });
        var groups = Array.from(clusters.values()).sort(function (a, b) { return a.HostName.localeCompare(b.HostName); });
        var assessed = groups.reduce(function (all, group) { return all.concat(group.hosts); }, []).map(function (row) {
            return { HostName: row.HostName, rows: [row] };
        });
        var wrap = VcfUpgradePrecheckUI.el("div", "witness-version-results");
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.networkCounts(summary, assessed, "Hosts");
        wrap.appendChild(summary);
        groups.forEach(function (group) {
            var key = resultKey + "|witness|" + group.HostName;
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, group.HostName);
            if (group.hosts.length) {
                VcfUpgradePrecheckUI.networkCounts(heading, group.hosts.map(function (row) { return { rows: [row] }; }), "Hosts");
            }
            var notStretched = !group.hosts.length && group.findings.length && group.findings.every(function (row) { return row.Status === "Skipped"; });
            var findingStatus = VcfUpgradePrecheckUI.networkStatus(group.findings);
            if (notStretched) {
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge("Skipped · " + group.findings[0].Detail, "Skipped"));
            } else if (group.findings.length) {
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge("Cluster: " + findingStatus, findingStatus));
            }
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            if (group.findings.length && !notStretched) {
                body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(group.findings.map(function (row) {
                    return { Detail: row.Detail, Status: row.Status };
                }), true, "Status", VcfUpgradePrecheckUI.statusChipKey));
            }
            var showDetail = group.hosts.some(function (row) { return row.Status !== "Pass"; });
            if (group.hosts.length) {
                body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(group.hosts.slice().sort(function (a, b) {
                    return String(a.HostName).localeCompare(String(b.HostName));
                }).map(function (row) {
                    var compact = { Host: row.HostName, HostBuildNumber: row.HostBuildNumber, WitnessName: row.WitnessName,
                        WitnessBuildNumber: row.WitnessBuildNumber, Matched: row.Matched };
                    if (showDetail) compact.Detail = row.Detail;
                    compact.Status = row.Status;
                    return compact;
                }), true, "Status", VcfUpgradePrecheckUI.statusChipKey));
            }
            if (body.childNodes.length) cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.renderClusterRules = function (rows, resultKey) {
        if (!rows || !rows.length) return null;
        var clusters = new Map();
        rows.forEach(function (row) {
            var name = row.Cluster || "No cluster recorded";
            if (!clusters.has(name)) clusters.set(name, []);
            clusters.get(name).push(row);
        });
        var names = Array.from(clusters.keys()).sort(function (a, b) { return a.localeCompare(b); });
        var wrap = VcfUpgradePrecheckUI.el("div", "cluster-rules-results");
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.networkCounts(summary, rows.map(function (row) { return { rows: [row] }; }), "Findings");
        wrap.appendChild(summary);
        VcfUpgradePrecheckUI.autoOpenedHealthKeys = VcfUpgradePrecheckUI.autoOpenedHealthKeys || {};
        names.forEach(function (name) {
            var clusterRows = clusters.get(name);
            var key = resultKey + "|clusterrules|" + name;
            if (VcfUpgradePrecheckUI.networkStatus(clusterRows) !== "Pass" && !VcfUpgradePrecheckUI.autoOpenedHealthKeys[key]) {
                VcfUpgradePrecheckUI.autoOpenedHealthKeys[key] = true;
                VcfUpgradePrecheckUI.expandedHostKeys[key] = true;
            }
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, name);
            VcfUpgradePrecheckUI.networkCounts(heading, clusterRows.map(function (row) { return { rows: [row] }; }), "Findings");
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(clusterRows.map(function (row) {
                var compact = {};
                Object.keys(row).forEach(function (column) { if (column !== "Cluster") compact[column] = row[column]; });
                return compact;
            }), true, "Status", VcfUpgradePrecheckUI.statusChipKey));
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.versionFindingConfig = {
        className: "version-findings-results", keyPrefix: "versionfindings", noteKey: "Note", assessmentKey: "Assessment",
        noun: "Assessments", passTitle: "Covered", statusLabels: { Skipped: "Exempt" },
        hiddenColumns: ["ResourceId", "Exemption"], sortColumn: "Target",
        order: ["Fail", "Error", "Warning", "Skipped", "Pass"], badgeStatus: {}
    };

    VcfUpgradePrecheckUI.passwordFindingConfig = {
        className: "password-findings-results", keyPrefix: "passwordfindings", noteKey: "Detail", assessmentKey: null,
        noun: "Result entries", passTitle: "Requirements met", statusLabels: {},
        order: ["Fail", "Error", "Warning", "Unavailable", "Informational", "Skipped", "Pass"],
        badgeStatus: { Unavailable: "Warning", Informational: "Skipped" }
    };

    VcfUpgradePrecheckUI.precheckFindingConfig = {
        className: "precheck-findings-results", keyPrefix: "precheckfindings", noteKey: "Detail", assessmentKey: null,
        noun: "Findings", passTitle: "No detail recorded", statusLabels: {},
        order: ["Fail", "Error", "Warning", "Skipped", "Pass"], badgeStatus: {}
    };

    VcfUpgradePrecheckUI.findingStatus = function (row) {
        return row.Status || "Error";
    };

    VcfUpgradePrecheckUI.findingRank = function (config, status) {
        var index = config.order.indexOf(status);
        return index === -1 ? config.order.length : index;
    };

    VcfUpgradePrecheckUI.findingBadges = function (container, rows, config) {
        config.order.forEach(function (status) {
            var count = rows.filter(function (row) { return VcfUpgradePrecheckUI.findingStatus(row) === status; }).length;
            if (!count) return;
            container.appendChild(document.createTextNode(" "));
            var badge = VcfUpgradePrecheckUI.networkBadge(count + " " + (config.statusLabels[status] || status), config.badgeStatus[status] || status);
            badge.setAttribute("data-chip-status", status);
            container.appendChild(badge);
        });
    };

    VcfUpgradePrecheckUI.findingColumns = function (rows, config) {
        var grouped = ["Component", config.assessmentKey, config.noteKey, "Status"].concat(config.hiddenColumns || []);
        var columns = [];
        rows.forEach(function (row) {
            Object.keys(row).forEach(function (column) {
                if (grouped.indexOf(column) === -1 && columns.indexOf(column) === -1) columns.push(column);
            });
        });
        columns.push("Status");
        return columns;
    };

    VcfUpgradePrecheckUI.findingGroups = function (rows, config) {
        var groups = new Map();
        rows.forEach(function (row) {
            var status = VcfUpgradePrecheckUI.findingStatus(row);
            var assessment = config.assessmentKey ? row[config.assessmentKey] || "" : "";
            var note = row[config.noteKey] || "";
            var key = JSON.stringify([status, assessment, note]);
            if (!groups.has(key)) groups.set(key, { status: status, assessment: assessment, note: note, rows: [] });
            groups.get(key).rows.push(row);
        });
        return Array.from(groups.values()).sort(function (a, b) {
            return VcfUpgradePrecheckUI.findingRank(config, a.status) - VcfUpgradePrecheckUI.findingRank(config, b.status) || a.assessment.localeCompare(b.assessment);
        });
    };

    // TEST-EXTRACT-SORTROWS-START
    VcfUpgradePrecheckUI.sortRowsByColumn = function (rows, column) {
        var text = function (row) { return row[column] == null ? "" : String(row[column]); };
        return rows.slice().sort(function (a, b) {
            return text(a).localeCompare(text(b), undefined, { numeric: true, sensitivity: "base" });
        });
    };
    // TEST-EXTRACT-SORTROWS-END

    VcfUpgradePrecheckUI.renderFindingGroup = function (group, key, columns, config) {
        var card = VcfUpgradePrecheckUI.networkDisclosure("host-details", key);
        var title = group.note || (group.status === "Pass" ? config.passTitle : "No detail recorded");
        var label = group.rows.length + (config.keyPrefix === "passwordfindings" ? " result " + (group.rows.length === 1 ? "entry" : "entries") + ": " : " × ") + (group.assessment ? group.assessment + ": " : "") + title;
        var summary = VcfUpgradePrecheckUI.el("summary", null, label);
        if (VcfUpgradePrecheckUI.findingRank(config, group.status) <= VcfUpgradePrecheckUI.findingRank(config, "Error") && !(key in VcfUpgradePrecheckUI.expandedHostKeys)) card.open = true;
        summary.appendChild(document.createTextNode(" "));
        var statusBadge = VcfUpgradePrecheckUI.networkBadge(group.status, config.badgeStatus[group.status] || group.status);
        statusBadge.setAttribute("data-chip-status", group.status);
        summary.appendChild(statusBadge);
        card.appendChild(summary);
        var present = columns.filter(function (column) {
            return column === "Status" || group.rows.some(function (row) { return row[column] != null && row[column] !== ""; });
        });
        var body = VcfUpgradePrecheckUI.el("div", "host-details-body");
        var sortedRows = VcfUpgradePrecheckUI.sortRowsByColumn(group.rows, present.indexOf(config.sortColumn) !== -1 ? config.sortColumn : present[0]);
        body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(sortedRows.map(function (row) {
            var compact = {};
            present.forEach(function (column) { compact[column] = row[column]; });
            return compact;
        }), true));
        card.appendChild(body);
        return card;
    };

    VcfUpgradePrecheckUI.renderFindingComponent = function (name, rows, resultKey, columns, config) {
        var key = resultKey + "|" + config.keyPrefix + "|" + name;
        var component = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
        var heading = VcfUpgradePrecheckUI.el("summary", null, name);
        var worst = Math.min.apply(null, rows.map(function (row) { return VcfUpgradePrecheckUI.findingRank(config, VcfUpgradePrecheckUI.findingStatus(row)); }));
        if (worst <= VcfUpgradePrecheckUI.findingRank(config, "Error") && !(key in VcfUpgradePrecheckUI.expandedHostKeys)) component.open = true;
        VcfUpgradePrecheckUI.findingBadges(heading, rows, config);
        component.appendChild(heading);
        var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
        VcfUpgradePrecheckUI.findingGroups(rows, config).forEach(function (group, index) {
            body.appendChild(VcfUpgradePrecheckUI.renderFindingGroup(group, key + "|" + index, columns, config));
        });
        component.appendChild(body);
        return component;
    };

    VcfUpgradePrecheckUI.renderComponentFindings = function (rows, resultKey, config) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", config.className);
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        summary.appendChild(VcfUpgradePrecheckUI.networkBadge(rows.length + " " + VcfUpgradePrecheckUI.countNoun(rows.length, config.noun) + " Total", "Skipped"));
        VcfUpgradePrecheckUI.findingBadges(summary, rows, config);
        wrap.appendChild(summary);
        var columns = VcfUpgradePrecheckUI.findingColumns(rows, config);
        var components = new Map();
        rows.forEach(function (row) {
            var name = row.Component || "Unknown component";
            if (!components.has(name)) components.set(name, []);
            components.get(name).push(row);
        });
        var worst = function (list) {
            return Math.min.apply(null, list.map(function (row) { return VcfUpgradePrecheckUI.findingRank(config, VcfUpgradePrecheckUI.findingStatus(row)); }));
        };
        Array.from(components.entries()).sort(function (a, b) {
            return worst(a[1]) - worst(b[1]) || a[0].localeCompare(b[0]);
        }).forEach(function (entry) {
            wrap.appendChild(VcfUpgradePrecheckUI.renderFindingComponent(entry[0], entry[1], resultKey, columns, config));
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.renderVersionFindings = function (rows, resultKey) {
        return VcfUpgradePrecheckUI.renderComponentFindings(rows, resultKey, VcfUpgradePrecheckUI.versionFindingConfig);
    };

    function sortRowsByText(rows, keys) {
        return rows.slice().sort(function (a, b) {
            for (var key of keys) {
                var comparison = String(a[key] || "").localeCompare(String(b[key] || ""), undefined, { sensitivity: "base" });
                if (comparison) return comparison;
            }
            return 0;
        });
    }

    VcfUpgradePrecheckUI.sortResultRows = function (result) {
        if (result.checkId === "vcenter_deprecated_vm_network_adapters" && result.hostDetails?.length) return [];
        var rows = result.rows;
        if (!Array.isArray(rows) || rows.length < 2) return rows;
        if (result.checkId === "esx_manager_dns_readiness") return sortRowsByText(rows, ["Object"]);
        if (result.checkId === "aria_ops_upgrade_health") return sortRowsByText(rows, ["Node", "Check"]);
        if (result.checkId === "ops_certificate_expiration") return sortRowsByText(rows, ["Component", "Endpoint"]);
        if (result.checkId === "ops_health") return sortRowsByText(rows, ["Node", "Service"]);
        if (result.checkId === "fleet_manager_status") return sortRowsByText(rows, ["Service"]);
        if (result.checkId === "ops_node_time_skew") return sortRowsByText(rows, ["Node"]);
        if (result.checkId === "nsxt_password_expiration") return sortRowsByText(rows, ["Hostname", "Username"]);
        if (result.checkId === "sddc_root_password_expiration") return sortRowsByText(rows, ["Appliance", "Username"]);
        if (result.checkId === "sddc_trust_and_known_hosts_health") return sortRowsByText(rows, ["Finding"]);
        return rows;
    };

    VcfUpgradePrecheckUI.sortPasswordComplexityRows = function (rows) {
        return sortRowsByText(rows, ["Component", "Account", "Target"]).map(function (row) {
            return { Component: row.Component, Target: row.Target, Account: row.Account,
                Source: row.Source || "", "Hosts covered": row["Hosts covered"] || "", Status: row.Status, Detail: row.Detail };
        });
    };

    VcfUpgradePrecheckUI.renderPasswordFindings = function (rows, resultKey) {
        return VcfUpgradePrecheckUI.renderComponentFindings(rows, resultKey, VcfUpgradePrecheckUI.passwordFindingConfig);
    };

    // TEST-EXTRACT-PRECHECKFINDINGS-START (see Tests/vcf-upgrade-precheck-ui.precheck-findings.test.js)
    VcfUpgradePrecheckUI.PRECHECK_GROUPING_THRESHOLD = 10;
    VcfUpgradePrecheckUI.PRECHECK_MIN_MASK_LENGTH = 4;
    VcfUpgradePrecheckUI.PRECHECK_STATUS_MAP = { CRITICAL: "Fail", FAIL: "Fail", ERROR: "Error", WARNING: "Warning", SKIPPED: "Skipped", PASS: "Pass" };

    VcfUpgradePrecheckUI.precheckMaskResource = function (text, resource) {
        var value = String(text == null ? "" : text);
        var name = String(resource == null ? "" : resource);
        if (name.length < VcfUpgradePrecheckUI.PRECHECK_MIN_MASK_LENGTH) return value;
        return value.split(name).join("<resource>");
    };

    VcfUpgradePrecheckUI.precheckFindingRows = function (rows) {
        return (rows || []).map(function (row) {
            var status = VcfUpgradePrecheckUI.PRECHECK_STATUS_MAP[String(row.Status || "").toUpperCase()] || "Error";
            return {
                Component: VcfUpgradePrecheckUI.precheckMaskResource(row.Check, row.Resource) || "Unknown check",
                Target: row.Resource || "N/A",
                Status: status,
                Detail: VcfUpgradePrecheckUI.precheckMaskResource(row.Error, row.Resource)
            };
        });
    };
    // TEST-EXTRACT-PRECHECKFINDINGS-END

    VcfUpgradePrecheckUI.renderPrecheckFindings = function (rows, resultKey) {
        if (!rows || rows.length <= VcfUpgradePrecheckUI.PRECHECK_GROUPING_THRESHOLD) return null;
        return VcfUpgradePrecheckUI.renderComponentFindings(VcfUpgradePrecheckUI.precheckFindingRows(rows), resultKey, VcfUpgradePrecheckUI.precheckFindingConfig);
    };

    VcfUpgradePrecheckUI.vsanHealthTestRow = function (row, includeDetail) {
        var scope = row.ReferenceProfile || row.TargetRelease
            ? "Target selection: " + (row.TargetRelease || "Not specified") + "; reference profile: " + (row.ReferenceProfile || "Unknown") + ". Target readiness not assessed."
            : "";
        var compact = { Test: row.Assessment, "Native group ID": row.GroupId || "", "Native test ID": row.TestId || "",
            Reported: row.ReportedHealth, Expected: row.AcceptedHealth,
            "Assessment scope": scope, Applicability: row.ApplicabilityRationale || "" };
        if (row.EvidenceSource || row.NativeEvidence) {
            compact["Evidence source"] = row.EvidenceSource || "";
            compact["Snapshot timestamp"] = row.SnapshotTimestamp || "Unknown";
            compact["Health evidence"] = row.NativeEvidence || "";
        }
        if (includeDetail) compact.Detail = row.Detail || "";
        compact.Status = row.Status;
        return compact;
    };

    VcfUpgradePrecheckUI.renderVsanHealth = function (rows, resultKey, skylineDetails) {
        rows = rows || [];
        skylineDetails = skylineDetails || [];
        if (!rows.length && !skylineDetails.length) return null;
        var clusters = new Map();
        var collectionRows = rows.filter(function (row) { return row.Assessment === "Overall/category collection"; });
        var coverageRows = rows.filter(function (row) { return row.Assessment === "Supplemental coverage"; });
        rows = rows.filter(function (row) { return row.Assessment !== "Supplemental coverage" && row.Assessment !== "Overall/category collection"; });
        rows.forEach(function (row) {
            if (!row.Assessment && Object.prototype.hasOwnProperty.call(row, "OverallHealthStatus")) {
                var health = String(row.OverallHealthStatus || "").toLowerCase();
                var status = "Warning";
                if (["green", "passed", "info"].includes(health)) status = "Pass";
                if (["red", "failed"].includes(health)) status = "Fail";
                row = {
                    ClusterName: row.ClusterName,
                    Assessment: "Overall/category health",
                    Status: status,
                    Detail: row.OverallHealthDescription,
                    SubTasks: row.SubTasks
                };
            }
            var name = row.ClusterName || "Not tied to a cluster";
            if (!clusters.has(name)) clusters.set(name, { HostName: name, rows: [], overall: null, tests: [] });
            var cluster = clusters.get(name);
            cluster.rows.push(row);
            if (row.Assessment === "Overall/category health") cluster.overall = row;
            else cluster.tests.push(row);
        });
        collectionRows.forEach(function (row) {
            if (row.ClusterName && !clusters.has(row.ClusterName)) {
                clusters.set(row.ClusterName, { HostName: row.ClusterName, rows: [], overall: null, tests: [] });
            }
        });
        skylineDetails.forEach(function (detail) {
            var name = detail.HostName || "Not tied to a cluster";
            if (!clusters.has(name)) clusters.set(name, { HostName: name, rows: [], overall: null, tests: [] });
            var cluster = clusters.get(name);
            cluster.skylineTests = detail.SubTests;
            if (!cluster.overall) {
                cluster.overall = { Status: detail.Status, Detail: detail.OverallHealthDescription };
                cluster.rows.push(cluster.overall);
            }
        });
        var targets = Array.from(clusters.values());
        var severity = { Fail: 0, Error: 1, Warning: 2, Skipped: 3, Pass: 4 };
        targets.forEach(function (target) {
            target.overallUnavailable = collectionRows.length && !target.overall;
            target.collectionFailed = collectionRows.some(function (row) { return !row.ClusterName || row.ClusterName === target.HostName; });
            if (target.overallUnavailable && target.collectionFailed) target.rows.push({ Status: "Error" });
            target.status = VcfUpgradePrecheckUI.networkStatus(target.rows);
            if (target.overallUnavailable && target.status === "Pass") target.status = "Skipped";
            target.tests.sort(function (a, b) { return String(a.Assessment).localeCompare(String(b.Assessment)); });
        });
        targets.sort(function (a, b) {
            return (severity[a.status] - severity[b.status]) || a.HostName.localeCompare(b.HostName);
        });
        var wrap = VcfUpgradePrecheckUI.el("div", "vsan-health-results");
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.networkCounts(summary, targets.map(function (target) { return { rows: [{ Status: target.status }] }; }), "Clusters");
        wrap.appendChild(summary);
        coverageRows.forEach(function (row) {
            wrap.appendChild(VcfUpgradePrecheckUI.el("div", "rows-caption", "Supplemental coverage (" + row.Status + "): " + (row.Detail || "")));
        });
        collectionRows.forEach(function (row) {
            wrap.appendChild(VcfUpgradePrecheckUI.el("div", "rows-caption vsan-collection-error", "Overall/category collection (" + row.Status + ")" + (row.ClusterName ? " — " + row.ClusterName : "") + ": " + (row.Detail || "")));
        });
        VcfUpgradePrecheckUI.autoOpenedHealthKeys = VcfUpgradePrecheckUI.autoOpenedHealthKeys || {};
        targets.forEach(function (target) {
            var key = resultKey + "|vsanhealth|" + target.HostName;
            if (target.status !== "Pass" && !VcfUpgradePrecheckUI.autoOpenedHealthKeys[key]) {
                VcfUpgradePrecheckUI.autoOpenedHealthKeys[key] = true;
                VcfUpgradePrecheckUI.expandedHostKeys[key] = true;
            }
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, target.HostName);
            heading.appendChild(VcfUpgradePrecheckUI.networkBadge("Cluster: " + (target.status === "Skipped" ? "Not assessed" : target.status), target.status));
            if (target.overall) {
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge("Skyline overall: " + (target.overall.Status === "Skipped" ? "Not assessed" : target.overall.Status), target.overall.Status));
            }
            if (collectionRows.length && !target.overall) {
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge(target.collectionFailed ? "Skyline overall: Unavailable" : "Skyline overall: Not assessed", target.collectionFailed ? "Error" : "Skipped"));
            }
            var attention = target.tests.filter(function (row) { return row.Status !== "Pass" && row.Status !== "Skipped"; });
            var notAssessed = target.tests.filter(function (row) { return row.Status === "Skipped"; });
            var assessedCount = target.tests.length - notAssessed.length;
            if (target.tests.length) {
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(attention.length
                    ? VcfUpgradePrecheckUI.networkBadge(attention.length + " of " + assessedCount + " assessed tests need attention", VcfUpgradePrecheckUI.networkStatus(attention))
                    : VcfUpgradePrecheckUI.networkBadge(assessedCount + " tests passing", assessedCount ? "Pass" : "Skipped"));
            }
            if (notAssessed.length) {
                heading.appendChild(document.createTextNode(" "));
                heading.appendChild(VcfUpgradePrecheckUI.networkBadge(notAssessed.length + " not applicable or not assessed", "Skipped"));
            }
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            if (target.overallUnavailable && !target.collectionFailed) {
                body.appendChild(VcfUpgradePrecheckUI.el("div", "rows-caption", "Skyline overall: Not assessed; overall collection stopped before a result was available. Independent native tests are shown below."));
            }
            var subTasks = target.overall && target.overall.SubTasks;
            var subTaskText = Array.isArray(subTasks) ? subTasks.join("; ") : String(subTasks || "");
            if (target.overall && target.overall.Detail && (target.overall.Status !== "Pass" || !target.tests.length)) {
                var skylineDetail = target.overall.Status === "Pass" && target.overall.Detail === "Online vSAN health issue" ?
                    "Skyline Health reports a passing overall status." : target.overall.Detail;
                body.appendChild(VcfUpgradePrecheckUI.el("div", "rows-caption", skylineDetail));
            }
            if (subTaskText && subTaskText !== "N/A") {
                body.appendChild(VcfUpgradePrecheckUI.el("div", "rows-caption", "Failing sub-tasks: " + subTaskText));
            }
            if (target.skylineTests?.length) {
                var skylineBlock = VcfUpgradePrecheckUI.networkDisclosure("host-details", key + "|skyline");
                skylineBlock.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Skyline Health tests (" + target.skylineTests.length + ")"));
                var skylineBody = VcfUpgradePrecheckUI.el("div", "host-details-body");
                skylineBody.appendChild(VcfUpgradePrecheckUI.renderRowsTable(target.skylineTests, true));
                skylineBlock.appendChild(skylineBody);
                body.appendChild(skylineBlock);
            }
            var attentionTable = VcfUpgradePrecheckUI.renderRowsTable(attention.map(function (row) { return VcfUpgradePrecheckUI.vsanHealthTestRow(row, true); }), true);
            if (attentionTable) body.appendChild(attentionTable);
            var passing = target.tests.filter(function (row) { return row.Status === "Pass"; });
            if (passing.length) {
                var passingBlock = VcfUpgradePrecheckUI.networkDisclosure("host-details", key + "|passing");
                passingBlock.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Passing tests (" + passing.length + ")"));
                var passingBody = VcfUpgradePrecheckUI.el("div", "host-details-body");
                passingBody.appendChild(VcfUpgradePrecheckUI.renderRowsTable(passing.map(function (row) { return VcfUpgradePrecheckUI.vsanHealthTestRow(row, false); }), true));
                passingBlock.appendChild(passingBody);
                body.appendChild(passingBlock);
            }
            if (notAssessed.length) {
                var skippedBlock = VcfUpgradePrecheckUI.networkDisclosure("host-details", key + "|skipped");
                skippedBlock.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Not applicable or not assessed (" + notAssessed.length + ")"));
                var skippedBody = VcfUpgradePrecheckUI.el("div", "host-details-body");
                skippedBody.appendChild(VcfUpgradePrecheckUI.renderRowsTable(notAssessed.map(function (row) { return VcfUpgradePrecheckUI.vsanHealthTestRow(row, true); }), true));
                skippedBlock.appendChild(skippedBody);
                body.appendChild(skippedBlock);
            }
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.compactImageProfileRow = function (row) {
        if (!row || !Object.prototype.hasOwnProperty.call(row, "ImageProfileName") ||
            !Object.prototype.hasOwnProperty.call(row, "FirmwareAndDriversAddOn")) return row;
        var fields = [
            ["ImageProfileName", "Image profile"], ["Vendor", "Profile vendor"],
            ["AcceptanceLevel", "Acceptance level"], ["AddOn", "OEM add-on"],
            ["Components", "Components"], ["FirmwareAndDriversAddOn", "Firmware and drivers add-on"],
            ["ComplianceImpact", "Compliance impact"], ["NonCompliantHosts", "Noncompliant hosts"],
            ["IncompatibleHosts", "Incompatible hosts"], ["UnavailableHosts", "Unavailable hosts"]
        ];
        var groups = fields.map(function (field) {
            var value = row[field[0]];
            var items = (Array.isArray(value) ? value : [value]).filter(function (item) {
                return item !== null && item !== undefined && String(item).trim() !== "";
            });
            return { label: field[1], items: items.length ? items : ["N/A"] };
        });
        return {
            Cluster: row.Cluster,
            Hosts: String(row.Hostname || "").replace(/^All (\d+) hosts? in the cluster have the identical image$/, "$1 hosts (identical image)"),
            "Installed Image": row.Image,
            "Image Compliance": row.ComplianceStatus,
            Details: { kind: "details", open: false, summary: "Profile, add-ons and affected hosts", groups: groups }
        };
    }

    VcfUpgradePrecheckUI.compactAutomationHealthRow = function (row) {
        if (!row || !Object.prototype.hasOwnProperty.call(row, "CheckName") ||
            !Object.prototype.hasOwnProperty.call(row, "FailingSince")) return row;
        var groups = [{ label: "Native check identifier", items: [row.Check] }];
        if (row.Status !== "Pass") {
            ["Finding", "Action"].forEach(function (field) {
                if (row[field]) groups.push({ label: field, items: [row[field]] });
            });
            if (row.Status === "Fail") groups.push({ label: "Failing since", items: [row.FailingSince] });
        }
        return {
            Component: row.Component,
            Check: { kind: "details", open: row.Status !== "Pass", summary: row.CheckName, groups: groups },
            "Last checked": row.LastChecked,
            Status: row.Status
        };
    };

    VcfUpgradePrecheckUI.compactComponentClockRow = function (row) {
        if (!row || !Object.prototype.hasOwnProperty.call(row, "SignedOffsetSeconds") ||
            !Object.prototype.hasOwnProperty.call(row, "Boundary")) return row;
        var visible = ["Component", "Type", "SignedOffsetSeconds", "Detail", "Status"];
        var groups = Object.keys(row).filter(function (key) {
            return visible.indexOf(key) === -1 && row[key] !== null && row[key] !== undefined && String(row[key]).trim() !== "";
        }).map(function (key) { return { label: key, items: [String(row[key])] }; });
        return {
            Component: { kind: "details", open: false, summary: row.Component, groups: groups },
            Type: row.Type, "Offset (s)": row.SignedOffsetSeconds, Finding: row.Detail, Status: row.Status
        };
    };

    // TEST-EXTRACT-COMPACTLOOKUPTRUST-START (see Tests/vcf-upgrade-precheck-ui.compact-lookup-trust-row.test.js)
    VcfUpgradePrecheckUI.compactLookupTrustRow = function (row) {
        if (!row || !Object.prototype.hasOwnProperty.call(row, "RegisteredSha256") ||
            !Object.prototype.hasOwnProperty.call(row, "PresentedSha256") ||
            !Object.prototype.hasOwnProperty.call(row, "DifferingTrustRecords")) return row;
        var registered = String(row.RegisteredSha256 || "");
        var presented = String(row.PresentedSha256 || "");
        var identical = registered !== "" && registered === presented;
        var groups = [{ label: "Service ID", items: [row.ServiceId || "N/A"] }, { label: "Endpoint", items: [row.URL || row.Endpoint || "N/A"] }];
        if (identical) {
            groups.push({ label: "SHA-256 (registered = presented)", items: [registered] });
        } else {
            groups.push({ label: "Registered SHA-256", items: [registered || "None"] });
            groups.push({ label: "Presented SHA-256", items: [presented || "None"] });
        }
        groups.push({ label: "Registered trust records", items: [String(row.RegisteredTrustCount)] });
        if (row.DifferingTrustRecords === "Yes") groups.push({ label: "Differing trust records", items: ["Yes"] });
        var path = String(row.URL || "").replace(/^[a-z]+:\/\/[^/]+/i, "") || row.Endpoint;
        return {
            "Service endpoint": path,
            Finding: row.Message,
            Details: { kind: "details", open: row.Status !== "Pass" || row.DifferingTrustRecords === "Yes", summary: "Trust evidence", groups: groups },
            Status: row.Status
        };
    };
    // TEST-EXTRACT-COMPACTLOOKUPTRUST-END

    // TEST-EXTRACT-SEVERITYCHIPS-START
    VcfUpgradePrecheckUI.SEVERITY_CHIP_LEVELS = [
        { key: "critical", text: "Critical", chipClass: "unsupported" },
        { key: "high", text: "High", chipClass: "unsupported" },
        { key: "medium", text: "Medium", chipClass: "deprecated" },
        { key: "low", text: "Low", chipClass: "deprecated" },
        { key: "unknown", text: "Unknown", chipClass: "neutral" }
    ];

    VcfUpgradePrecheckUI.severityChipKey = function (severity) {
        var key = String(severity === undefined || severity === null ? "" : severity).trim().toLowerCase();
        return VcfUpgradePrecheckUI.SEVERITY_CHIP_LEVELS.some(function (level) { return level.key === key; }) ? key : "unknown";
    };

    VcfUpgradePrecheckUI.severityChipTallies = function (rows) {
        var total = 0;
        var counts = {};
        (rows || []).forEach(function (row) {
            if (row === null || row === undefined) return;
            var parsed = parseInt(row.Count, 10);
            var instances = Number.isInteger(parsed) && parsed > 0 ? parsed : 1;
            var key = VcfUpgradePrecheckUI.severityChipKey(row.Severity);
            counts[key] = (counts[key] || 0) + instances;
            total += instances;
        });
        return { total: total, chips: VcfUpgradePrecheckUI.SEVERITY_CHIP_LEVELS.filter(function (level) { return counts[level.key]; }).map(function (level) {
            return { key: level.key, chipClass: level.chipClass, label: counts[level.key] + " " + level.text };
        }) };
    };

    VcfUpgradePrecheckUI.severityChipBar = function (rows) {
        var tallies = VcfUpgradePrecheckUI.severityChipTallies(rows);
        if (!tallies.chips.length) return null;
        var bar = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        bar.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        bar.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", tallies.total + " Total"));
        tallies.chips.forEach(function (chip) {
            var badge = VcfUpgradePrecheckUI.el("span", "cluster-badge " + chip.chipClass, chip.label);
            badge.setAttribute("data-chip-key", chip.key);
            bar.appendChild(badge);
        });
        return bar;
    };

    VcfUpgradePrecheckUI.severityChipBarHtml = function (rows) {
        var tallies = VcfUpgradePrecheckUI.severityChipTallies(rows);
        if (!tallies.chips.length) return "";
        return "<div class=\"host-summary-bar\"><span class=\"host-summary-label\">Summary</span><span class=\"cluster-badge neutral\">" + tallies.total + " Total</span>" +
            tallies.chips.map(function (chip) {
                return "<span class=\"cluster-badge " + chip.chipClass + "\" data-chip-key=\"" + chip.key + "\">" + VcfUpgradePrecheckUI.escapeHtml(chip.label) + "</span>";
            }).join("") + "</div>";
    };

    // TEST-EXTRACT-SEVERITYCHIPS-END

    VcfUpgradePrecheckUI.renderSeverityFilteredRows = function (rows) {
        var table = VcfUpgradePrecheckUI.renderRowsTable(rows, false, "Severity");
        if (!table) return null;
        var fragment = document.createDocumentFragment();
        var bar = VcfUpgradePrecheckUI.severityChipBar(rows);
        if (bar) fragment.appendChild(bar);
        fragment.appendChild(table);
        return fragment;
    };

    VcfUpgradePrecheckUI.severityFilteredRowsToHtml = function (rows) {
        return VcfUpgradePrecheckUI.severityChipBarHtml(rows) + VcfUpgradePrecheckUI.rowsToHtml(rows, false, "Severity");
    };

    // TEST-EXTRACT-STATUSCHIPS-START
    VcfUpgradePrecheckUI.STATUS_CHIP_LEVELS = [
        { key: "unsupported", status: "fail", text: "Fail" },
        { key: "error", status: "error", text: "Error" },
        { key: "deprecated", status: "warning", text: "Warning" },
        { key: "compatible", status: "pass", text: "Pass" },
        { key: "neutral", status: "skipped", text: "Skipped" }
    ];

    VcfUpgradePrecheckUI.statusChipKey = function (status) {
        var word = String(status === null || status === undefined ? "" : status).trim().toLowerCase();
        var level = VcfUpgradePrecheckUI.STATUS_CHIP_LEVELS.filter(function (entry) { return entry.status === word; })[0];
        return level ? level.key : "";
    };

    VcfUpgradePrecheckUI.statusChipColumn = function (rows) {
        var list = (rows || []).filter(function (row) { return row && typeof row === "object"; });
        if (!list.length) return "";
        if (list.some(function (row) { return VcfUpgradePrecheckUI.statusChipKey(row.Status); })) return "Status";
        var stateValues = list.map(function (row) { return row.State; });
        var allStatuses = stateValues.every(function (value) { return VcfUpgradePrecheckUI.statusChipKey(value); });
        return allStatuses ? "State" : "";
    };

    VcfUpgradePrecheckUI.statusChipSpec = function (rows) {
        var counts = {};
        var total = 0;
        var column = VcfUpgradePrecheckUI.statusChipColumn(rows);
        (rows || []).forEach(function (row) {
            var key = row && column ? VcfUpgradePrecheckUI.statusChipKey(row[column]) : "";
            if (!key) return;
            counts[key] = (counts[key] || 0) + 1;
            total += 1;
        });
        var chips = VcfUpgradePrecheckUI.STATUS_CHIP_LEVELS.filter(function (level) { return counts[level.key]; }).map(function (level) {
            return { key: level.key, chipClass: level.key, label: counts[level.key] + " " + level.text };
        });
        if (!chips.length) return null;
        var hidePass = rows.length > 20 && counts.compatible && total > counts.compatible;
        return { total: rows.length, chips: chips, off: hidePass ? "compatible" : "" };
    };

    VcfUpgradePrecheckUI.statusChipBar = function (rows) {
        var spec = VcfUpgradePrecheckUI.statusChipSpec(rows);
        if (!spec) return null;
        var bar = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        if (spec.off) bar.setAttribute("data-chips-off", spec.off);
        bar.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Results"));
        bar.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", spec.total + " Total"));
        spec.chips.forEach(function (chip) {
            bar.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge " + chip.chipClass, chip.label));
        });
        return bar;
    };

    VcfUpgradePrecheckUI.statusChipBarHtml = function (rows) {
        var spec = VcfUpgradePrecheckUI.statusChipSpec(rows);
        if (!spec) return "";
        return "<div class=\"host-summary-bar\"" + (spec.off ? " data-chips-off=\"" + spec.off + "\"" : "") + "><span class=\"host-summary-label\">Results</span><span class=\"cluster-badge neutral\">" + spec.total + " Total</span>" +
            spec.chips.map(function (chip) {
                return "<span class=\"cluster-badge " + chip.chipClass + "\">" + VcfUpgradePrecheckUI.escapeHtml(chip.label) + "</span>";
            }).join("") + "</div>";
    };
    // TEST-EXTRACT-STATUSCHIPS-END

    VcfUpgradePrecheckUI.fleetBackupFindingText = function (finding) {
        return String(finding || "").replace(/\b(\d+) hours old\b/g, function (match, value) {
            var hours = Number(value);
            if (hours < 24) return hours + (hours === 1 ? " hour" : " hours") + " old at check time";
            var days = Math.floor(hours / 24), remainder = hours % 24;
            return days + (days === 1 ? " day" : " days") +
                (remainder ? ", " + remainder + (remainder === 1 ? " hour" : " hours") : "") + " old at check time";
        });
    };

    VcfUpgradePrecheckUI.isFleetBackupNotConfigured = function (row) {
        return row.ScheduleEnabled === false || row.BackupLocation === "Not configured";
    };

    VcfUpgradePrecheckUI.renderFleetBackup = function (result) {
        var rows = result.rows;
        if (!Array.isArray(rows) || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "fleet-backup");
        var displayRows = rows.map(function (row) {
            return {
                Component: row.Component,
                Result: VcfUpgradePrecheckUI.isFleetBackupNotConfigured(row) ? "Not configured" : row.Result,
                Detail: VcfUpgradePrecheckUI.fleetBackupFindingText(row.Finding)
            };
        });
        var counts = ["Fail", "Warning", "Error", "Pass", "Skipped", "Not configured"].map(function (status) {
            var count = displayRows.filter(function (row) { return row.Result === status; }).length;
            var label = { Fail: "failed", Warning: count === 1 ? "warning" : "warnings", Error: count === 1 ? "error" : "errors", Pass: "passed", Skipped: "skipped", "Not configured": "not configured" }[status];
            return count ? count + " " + label : "";
        }).filter(Boolean);
        wrap.appendChild(VcfUpgradePrecheckUI.el("p", "fleet-backup-counts", counts.join(" · ")));
        var table = VcfUpgradePrecheckUI.renderRowsTable(displayRows, true);
        table.classList.add("fleet-backup-table");
        wrap.appendChild(table);
        var notConfigured = new Set(displayRows.filter(function (row) { return row.Result === "Not configured"; })
            .map(function (row) { return row.Component; }));
        if (notConfigured.size) {
            var notes = ["Application-level backups are not configured for these components. Confirm the backup method is supported for each component and planned upgrade."];
            if (notConfigured.has("Fleet Manager (Management Node)")) {
                notes.push("For the Management Node on VCF Operations 9.0.0.0 or 9.0.1.0, use an image-based backup stored outside the appliance. For other builds, open a Broadcom Support case with the installed build and recovery scenario. Confirm the supported backup and restore procedure before relying on the backup. [Management Node backup guidance (KB 420088)](https://knowledge.broadcom.com/external/article/420088)");
            }
            var sftpComponents = Array.from(notConfigured).filter(function (component) {
                return component === "VCF Automation" || component === "VCF Identity Broker";
            });
            if (sftpComponents.length) {
                notes.push("Configure native SFTP backups for " + sftpComponents.join(" and ") +
                    ". Verify a fresh backup in the repository and use the documented component restore procedure. [Configure SFTP backups (KB 455965)](https://knowledge.broadcom.com/external/article/455965)");
            }
            notes.push("Verify you can retrieve a current backup while the source is offline and test an isolated restore.");
            notes.forEach(function (note) {
                var paragraph = VcfUpgradePrecheckUI.el("p", "fleet-backup-remediation");
                paragraph.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(note));
                wrap.appendChild(paragraph);
            });
        }
        if (displayRows.some(function (row) { return ["Fail", "Warning", "Error"].includes(row.Result); }) && result.remediation) {
            wrap.appendChild(VcfUpgradePrecheckUI.el("p", "fleet-backup-label", "Next steps"));
            var remediation = VcfUpgradePrecheckUI.el("p", "fleet-backup-remediation");
            remediation.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(result.remediation));
            wrap.appendChild(remediation);
        }
        if (result.validationCriteria || result.information) {
            var criteria = VcfUpgradePrecheckUI.el("details", "fleet-backup-criteria");
            criteria.appendChild(VcfUpgradePrecheckUI.el("summary", null, "What this check verifies"));
            [result.validationCriteria, result.information].filter(Boolean).forEach(function (text) {
                var paragraph = VcfUpgradePrecheckUI.el("p");
                paragraph.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(text));
                criteria.appendChild(paragraph);
            });
            wrap.appendChild(criteria);
        }
        var technical = VcfUpgradePrecheckUI.el("details", "fleet-backup-technical");
        technical.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Technical details"));
        var sharedLocation = rows.every(function (row) { return row.BackupLocation === rows[0].BackupLocation; });
        if (sharedLocation && rows[0].BackupLocation) technical.appendChild(VcfUpgradePrecheckUI.el("p", "fleet-backup-location", "Backup location: " + rows[0].BackupLocation));
        var labels = {
            ScheduleEnabled: "Scheduled backups", HourUtc: "Schedule time (UTC)", IncrementalEnabled: "Incremental backups",
            RetentionCount: "Retention count", BackupLocation: "Backup location", RepositoryCheck: "Repository check",
            LastBackupStatus: "Last backup status", LastBackupUtc: "Last backup (UTC)"
        };
        rows.forEach(function (row) {
            technical.appendChild(VcfUpgradePrecheckUI.el("h4", null, row.Component));
            var fields = VcfUpgradePrecheckUI.el("dl", "fleet-backup-fields");
            Object.keys(row).forEach(function (key) {
                if (["Component", "Result", "Finding"].indexOf(key) !== -1 || (sharedLocation && key === "BackupLocation")) return;
                var value = row[key];
                if (key === "ScheduleEnabled" || key === "IncrementalEnabled") {
                    if (value === true || value === "True") value = "Enabled";
                    if (value === false || value === "False") value = "Disabled";
                }
                if (key === "HourUtc" && value !== null && value !== "" && Number.isInteger(Number(value)) && Number(value) >= 0 && Number(value) <= 23) value = String(value).padStart(2, "0") + ":00";
                if (key === "LastBackupStatus" && ["SUCCESS", "COMPLETED"].indexOf(value) !== -1) value = "Succeeded";
                fields.appendChild(VcfUpgradePrecheckUI.el("dt", null, labels[key] || key));
                fields.appendChild(VcfUpgradePrecheckUI.el("dd", null, value == null ? "Not reported" : String(value)));
            });
            technical.appendChild(fields);
        });
        wrap.appendChild(technical);
        return wrap;
    };

    function formatFailedTaskTimestamp(value) {
        if (typeof value !== "string") return value;
        return value.replace(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?$/, function (_, timestamp, offset) {
            return timestamp + (offset || "").replace(":", "");
        });
    }

    VcfUpgradePrecheckUI.renderFailedTaskRows = function (rows) {
        if (!rows || !rows.length) return null;
        var table = VcfUpgradePrecheckUI.renderRowsTable(rows.map(function (row) {
            return {
                Name: row.Name,
                Count: row.Count,
                FirstOccurred: formatFailedTaskTimestamp(row.FirstOccurred),
                LastOccurred: formatFailedTaskTimestamp(row.LastOccurred),
                FailedSubTasks: row.FailedSubTasks
            };
        }), true);
        table.classList.add("failed-task-table");
        return table;
    };

    VcfUpgradePrecheckUI.renderLicenseUtilizationRows = function (rows) {
        if (!rows || !rows.length) return null;
        var displayRows = rows.map(function (row) {
            var usage = row["vCenter Usage"];
            return {
                vCenter: row.vCenter,
                Metric: row.Metric,
                Usage: usage == null || usage === "" ? "" : row.Unit ? usage + " " + row.Unit : usage,
                "Shared Allocation Used": row["Shared Allocation Used"],
                "Shared Allocation Capacity": row["Shared Allocation Capacity"],
                "Allocation Utilization (%)": row["Allocation Utilization (%)"],
                State: row.State
            };
        }).sort(function (left, right) {
            return String(left.vCenter || "").toLowerCase().localeCompare(String(right.vCenter || "").toLowerCase());
        });
        var content = VcfUpgradePrecheckUI.el("div");
        content.appendChild(VcfUpgradePrecheckUI.renderStatusFilteredRows(displayRows));
        var table = content.querySelector("table");
        table.classList.add("license-utilization-table");
        if (!table.rows[0].cells[0] || table.rows[0].cells[0].textContent !== "vCenter") return content;
        var groups = new Map();
        var rowsByIndex = Array.from(table.rows);
        table.createTHead().appendChild(rowsByIndex[0]);
        displayRows.forEach(function (row, index) {
            var key = String(row.vCenter || "").toLowerCase();
            var metricRow = rowsByIndex[index + 1];
            var nameCell = metricRow.cells[0];
            if (!groups.has(key)) {
                var group = table.createTBody();
                var heading = VcfUpgradePrecheckUI.el("th", null, nameCell.textContent || "N/A");
                heading.scope = "rowgroup";
                heading.setAttribute("data-label", "vCenter");
                metricRow.replaceChild(heading, nameCell);
                groups.set(key, { body: group, heading: heading });
            } else {
                nameCell.remove();
            }
            var entry = groups.get(key);
            entry.body.appendChild(metricRow);
            entry.heading.rowSpan = entry.body.rows.length;
        });
        return content;
    };

    VcfUpgradePrecheckUI.renderStatusFilteredRows = function (rows) {
        var bar = VcfUpgradePrecheckUI.statusChipBar(rows);
        var table = VcfUpgradePrecheckUI.renderRowsTable(rows, false, bar ? VcfUpgradePrecheckUI.statusChipColumn(rows) : "", VcfUpgradePrecheckUI.statusChipKey);
        if (!table || !bar) return table;
        var fragment = document.createDocumentFragment();
        fragment.appendChild(bar);
        fragment.appendChild(table);
        return fragment;
    };

    VcfUpgradePrecheckUI.statusFilteredRowsToHtml = function (rows) {
        var bar = VcfUpgradePrecheckUI.statusChipBarHtml(rows);
        return bar + VcfUpgradePrecheckUI.rowsToHtml(rows, false, bar ? VcfUpgradePrecheckUI.statusChipColumn(rows) : "", VcfUpgradePrecheckUI.statusChipKey);
    };

    VcfUpgradePrecheckUI.renderRowKbLinks = function (column, value) {
        if (typeof value === "string" && /https:\/\/knowledge\.broadcom\.com/i.test(value)) return VcfUpgradePrecheckUI.renderTextWithLinks(value, true);
        if (typeof value !== "string" || !["Detail", "Action", "BiosRecommendation"].includes(column)) return null;
        var pattern = column === "BiosRecommendation" ? /(?<!\[)\bKB (313152)\b/ : /(?<!\[)\bKB (454682|327195|314657)\b/;
        var parts = value.split(pattern);
        if (parts.length === 1) return null;
        var fragment = document.createDocumentFragment();
        for (var index = 0; index < parts.length; index += 2) {
            fragment.appendChild(document.createTextNode(parts[index]));
            var articleId = parts[index + 1];
            if (articleId) {
                var url = "https://knowledge.broadcom.com/external/article/" + articleId;
                fragment.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks("[KB " + articleId + "](" + url + ")"));
            }
        }
        return fragment;
    };

    VcfUpgradePrecheckUI.renderRowsTable = function (rows, preserveColumnOrder, chipColumn, chipKeyFn, deferDetails) {
        if (!rows || !rows.length) return null;
        rows = rows.map(VcfUpgradePrecheckUI.compactImageProfileRow).map(VcfUpgradePrecheckUI.compactComponentClockRow).map(VcfUpgradePrecheckUI.compactLookupTrustRow).map(VcfUpgradePrecheckUI.compactAutomationHealthRow);
        var columns = VcfUpgradePrecheckUI.rowsTableColumns(rows, preserveColumnOrder);
        var hcl = columns.indexOf("LatestCompatibleRelease") !== -1 || columns.indexOf("CurrentlyUsedByvSAN") !== -1;
        var sortedRows = VcfUpgradePrecheckUI.sortRowsBySeverityCount(rows, columns);
        var table = document.createElement("table");
        table.className = VcfUpgradePrecheckUI.rowsTableClassName(columns.length) + (columns.indexOf("Vendor / model") !== -1 ? " io-compatibility" : "") + (hcl ? " hcl-components" : "");

        var headRow = document.createElement("tr");
        columns.forEach(function (column) {
            var headerClass = column === "Error" || (hcl && column === "Details") ? "col-" + column.toLowerCase() : null;
            headRow.appendChild(VcfUpgradePrecheckUI.el("th", headerClass, VcfUpgradePrecheckUI.rowsTableColumnLabel(column)));
        });
        table.appendChild(headRow);

        sortedRows.forEach(function (row) {
            var tr = document.createElement("tr");
            var chipKey = chipColumn ? (chipKeyFn || VcfUpgradePrecheckUI.severityChipKey)(row[chipColumn]) : "";
            if (chipKey) tr.setAttribute("data-chip", chipKey);
            columns.forEach(function (column) {
                var td = document.createElement("td");
                td.setAttribute("data-label", VcfUpgradePrecheckUI.rowsTableColumnLabel(column));
                var value = VcfUpgradePrecheckUI.normalizeExpiryCellValue(column, VcfUpgradePrecheckUI.rowsTableCellValue(row, column));
                var isDetails = VcfUpgradePrecheckUI.isDetailsCell(value);
                var statusClass = isDetails ? null : VcfUpgradePrecheckUI.rowStatusClass(value, column);
                var classNames = [statusClass, VcfUpgradePrecheckUI.rowsTableCellClass(column)].filter(Boolean);
                if (classNames.length) td.className = classNames.join(" ");
                if (isDetails) {
                    td.appendChild(VcfUpgradePrecheckUI.renderDetailsCell(value, deferDetails));
                } else if (column === "Error") {
                    VcfUpgradePrecheckUI.renderErrorCell(td, value);
                } else {
                    td.textContent = value === undefined || value === null ? "" : hcl && column === "Status" ? String(value).replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/^./, function (letter) { return letter.toUpperCase(); }).replace(/^Vsan /, "vSAN ") : value;
                    var kbLinks = VcfUpgradePrecheckUI.renderRowKbLinks(column, value);
                    if (kbLinks) td.replaceChildren(kbLinks);
                    VcfUpgradePrecheckUI.appendAccountTooltip(td, column, value);
                }
                tr.appendChild(td);
            });
            table.appendChild(tr);
        });

        return table;
    }

    VcfUpgradePrecheckUI.rowsToHtml = function (rows, preserveColumnOrder, chipColumn, chipKeyFn) {
        if (!rows || !rows.length) return "";
        rows = rows.map(VcfUpgradePrecheckUI.compactImageProfileRow).map(VcfUpgradePrecheckUI.compactComponentClockRow).map(VcfUpgradePrecheckUI.compactLookupTrustRow).map(VcfUpgradePrecheckUI.compactAutomationHealthRow);
        var columns = VcfUpgradePrecheckUI.rowsTableColumns(rows, preserveColumnOrder);
        var hcl = columns.indexOf("LatestCompatibleRelease") !== -1 || columns.indexOf("CurrentlyUsedByvSAN") !== -1;
        var sortedRows = VcfUpgradePrecheckUI.sortRowsBySeverityCount(rows, columns);
        var head = "<tr>" + columns.map(function (column) {
            var headerClass = column === "Error" || (hcl && column === "Details") ? " class=\"col-" + column.toLowerCase() + "\"" : "";
            return "<th" + headerClass + ">" + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.rowsTableColumnLabel(column)) + "</th>";
        }).join("") + "</tr>";
        var body = sortedRows.map(function (row) {
            var chipKey = chipColumn ? (chipKeyFn || VcfUpgradePrecheckUI.severityChipKey)(row[chipColumn]) : "";
            var chipAttr = chipKey ? " data-chip=\"" + chipKey + "\"" : "";
            return "<tr" + chipAttr + ">" + columns.map(function (column) {
                var value = VcfUpgradePrecheckUI.normalizeExpiryCellValue(column, VcfUpgradePrecheckUI.rowsTableCellValue(row, column));
                var isDetails = VcfUpgradePrecheckUI.isDetailsCell(value);
                var statusClass = isDetails ? null : VcfUpgradePrecheckUI.rowStatusClass(value, column);
                var cellClass = [statusClass, VcfUpgradePrecheckUI.rowsTableCellClass(column)].filter(Boolean).join(" ");
                var label = VcfUpgradePrecheckUI.rowsTableColumnLabel(column);
                var kbLinks = VcfUpgradePrecheckUI.renderRowKbLinks(column, value);
                if (kbLinks) {
                    var cell = VcfUpgradePrecheckUI.el("td", cellClass);
                    cell.setAttribute("data-label", label);
                    cell.appendChild(kbLinks);
                    return cell.outerHTML;
                }
                var classAttr = " data-label=\"" + VcfUpgradePrecheckUI.escapeHtml(label) + "\"";
                if (cellClass) classAttr += " class=\"" + cellClass + "\"";
                if (isDetails) {
                    return "<td" + classAttr + ">" + VcfUpgradePrecheckUI.detailsCellToHtml(value) + "</td>";
                }
                if (column === "Error") {
                    var groups = VcfUpgradePrecheckUI.groupErrorMessages(value);
                    if (groups) {
                        var items = groups.map(function (group) { return "<li>" + VcfUpgradePrecheckUI.checkTextToHtml(VcfUpgradePrecheckUI.buildErrorGroupLine(group)) + "</li>"; }).join("");
                        return "<td" + classAttr + "><ul class=\"error-message-list\">" + items + "</ul></td>";
                    }
                }
                if (hcl && column === "Status") value = String(value || "").replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().replace(/^./, function (letter) { return letter.toUpperCase(); }).replace(/^Vsan /, "vSAN ");
                return "<td" + classAttr + ">" + VcfUpgradePrecheckUI.escapeHtml(value) + "</td>";
            }).join("") + "</tr>";
        }).join("");
        return "<table class=\"" + VcfUpgradePrecheckUI.rowsTableClassName(columns.length) + (columns.indexOf("Vendor / model") !== -1 ? " io-compatibility" : "") + (hcl ? " hcl-components" : "") + "\">" + head + body + "</table>";
    }

    // Matches the static HTML report's Format-VcfUpgradePrecheckHtmlHostDetailCard: one collapsible
    // <details> per host, a key/value summary table for scalar fields, and a rows-table per
    // array-valued field (NetworkAdapters, StorageAdapters, ScsiDevices, etc.).
    VcfUpgradePrecheckUI.hostDetailFieldLabel = function (fieldName, host) {
        if (fieldName === "DB free bytes") return "Free space on /storage/db";
        if (fieldName === "Package requirement bytes") return "Upgrade package space requirement";
        if (fieldName === "PostgreSQL data" || fieldName === "PostgreSQL replication") return fieldName;
        if (fieldName === "FailureReasons" && host && host["DB free bytes"] !== undefined) return "Findings";
        if (fieldName === "CpuCompatibility") {
            return "VCF 9.1 CPU Compatibility";
        }
        if (fieldName === "BiosVersion") return "BIOS Version";
        if (fieldName === "BiosBootMode") return "Boot Mode";
        if (fieldName === "BiosRemediation") return "BIOS Remediation";
        if (fieldName === "BiosRecommendation") return "BIOS Recommendation";
        if (fieldName === "BiosCompatibility") {
            var comparison = host && host.BiosCertificationComparison;
            return comparison && comparison.Destination ? "BIOS Certification (target ESX " + comparison.Destination + ")" : "BIOS Certification";
        }
        if (fieldName === "ServerCompatibility") return "Server Certification";
        if (fieldName === "ComponentsInUseByVsan") {
            return "All Components In Use By vSAN";
        }
        if (fieldName === "ComponentsNotUsedByVsan") {
            return "All Components Not Used By vSAN";
        }
        if (fieldName === "DrivesInUseByVsan") {
            return "All Drives In Use By vSAN";
        }
        if (fieldName === "DrivesNotUsedByVsan") {
            return "All Drives Not Used By vSAN";
        }
        return fieldName.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/ Mi B$/, " in MiB").replace(/\bCpu\b/g, "CPU");
    }

    // TEST-EXTRACT-COMPACTCOMPONENTROW-START (see Tests/vcf-upgrade-precheck-ui.compact-component-row.test.js -
    // keep this marker in sync if compactComponentRow moves or is renamed)
    VcfUpgradePrecheckUI.splitComponentList = function (value) {
        if (Array.isArray(value)) return value.filter(Boolean).map(String);
        if (value === undefined || value === null || value === "") return [];
        return String(value).split(/,\s*/).filter(Boolean);
    }

    // Collapses combination strings of the form "driver version / firmware fw" into one line per
    // driver version listing its firmware revisions, so firmware sharing a driver is not repeated.
    // Strings in any other shape pass through unchanged. Mirrored by Reporting.ps1's
    // Group-VcfUpgradePrecheckHtmlCombinationByDriver.
    VcfUpgradePrecheckUI.groupCombinationsByDriver = function (combinations) {
        var order = [];
        var byDriver = {};
        var passthrough = [];
        combinations.forEach(function (combination) {
            var match = /^(\S+ \S+) \/ firmware (.+)$/.exec(combination);
            if (!match) { passthrough.push(combination); return; }
            if (!Object.prototype.hasOwnProperty.call(byDriver, match[1])) { byDriver[match[1]] = []; order.push(match[1]); }
            byDriver[match[1]].push(match[2]);
        });
        return order.map(function (driver) { return driver + " / firmware " + byDriver[driver].join(", "); }).concat(passthrough);
    }

    // Component row shared by the fleet summary and the "All Components/Drives ..." host tables: Vendor and Model
    // share one cell, installed driver/firmware share one cell, the long lists (Devices,
    // SupportedVsanTypes, SupportedCombinations) move into one expandable Details cell, and
    // CurrentlyUsedByvSAN is dropped because the table title already states it. Rows that are not
    // Compatible start expanded. A component with a RecommendedCombination shows it first and
    // folds the remaining combinations into a collapsed group, replacing the separate
    // "certified for both" list, which the recommendation already summarizes.
    VcfUpgradePrecheckUI.compactComponentRow = function (component, deviceCount) {
        var vendor = component.Vendor && component.Vendor !== "Unknown" ? component.Vendor + " " : "";
        var installed = [];
        if (component.InstalledDriverVersion) installed.push("Driver: " + component.InstalledDriverVersion + (component.InstalledDriverType ? " (" + component.InstalledDriverType + ")" : ""));
        if (component.InstalledFirmware) installed.push("Firmware: " + component.InstalledFirmware);
        var fleetSummary = deviceCount !== undefined;
        var devices = fleetSummary ? [] : VcfUpgradePrecheckUI.splitComponentList(component.Devices);
        var combinations = VcfUpgradePrecheckUI.splitComponentList(component.SupportedCombinations);
        var vsanTypes = VcfUpgradePrecheckUI.splitComponentList(component.SupportedVsanTypes);
        var commonFirmware = VcfUpgradePrecheckUI.splitComponentList(component.CommonFirmwareVersions);
        var installedLabel = component.CurrentRelease ? "ESX " + component.CurrentRelease + " (installed)" : "the installed ESX release";
        var targetLabel = component.TargetRelease ? "ESX " + component.TargetRelease + " (target)" : "the target ESX release";
        var commonLabel = "Firmware certified for both " + installedLabel + " and " + targetLabel;
        var recommended = component.RecommendedCombination ? String(component.RecommendedCombination) : "";
        var recommendedLabel = component.RecommendedCertifiedOnBoth
            ? "Recommended update (certified for both " + installedLabel + " and " + targetLabel + ")"
            : "Recommended update (certified for " + targetLabel + " only; apply after the ESX upgrade)";
        var alternatives = recommended ? VcfUpgradePrecheckUI.groupCombinationsByDriver(combinations.filter(function (combination) { return combination !== recommended; })) : [];
        var groups = [];
        var summaryParts = [];
        var preview = [];
        if (recommended) {
            preview.push({ label: "Recommended update", text: recommended.replace(" / firmware ", "\nFirmware: ") });
            if (!component.RecommendedCertifiedOnBoth) preview.push({ label: "Apply after the ESX upgrade", text: "Certified for " + targetLabel + " only" });
            groups.push({ label: "Compatibility", items: [recommendedLabel] });
        }
        if (devices.length) preview.push({ label: "Applies to", text: devices.slice(0, 2).join(", ") + (devices.length > 2 ? " + " + (devices.length - 2) + " more" : "") });
        if (devices.length) {
            groups.push({ label: "Devices", items: devices });
            summaryParts.push(devices.length + (devices.length === 1 ? " device" : " devices"));
        }
        var modeMismatch = component.Status === "VsanModeNotCertified";
        if (modeMismatch) {
            var architecture = component.VsanMode ? "vSAN " + component.VsanMode : "the cluster's vSAN architecture";
            groups.push({
                label: component.CurrentlyUsedByvSAN ? "Blocking vSAN architecture mismatch" : "vSAN architecture mismatch",
                items: ["The installed configuration lacks certification for " + architecture + " on " + targetLabel + "."]
            });
            var typeLabels = { "AF-Cache": "vSAN OSA all-flash cache", "AF-Cap": "vSAN OSA all-flash capacity",
                "HY-Cache": "vSAN OSA hybrid cache", "HY-Cap": "vSAN OSA hybrid capacity",
                "vSANESA-Singletier": "vSAN ESA single tier", "vSAN": "vSAN OSA" };
            vsanTypes = vsanTypes.map(function (type) { return Object.prototype.hasOwnProperty.call(typeLabels, type) ? typeLabels[type] : type; });
        }
        if (vsanTypes.length) groups.push({ label: modeMismatch ? "Certified vSAN types on the target ESX release" : "Supported vSAN types", items: vsanTypes });
        if (modeMismatch && component.CurrentlyUsedByvSAN) {
            groups.push({ label: "Replacement before the ESX upgrade", items: ["Verify that the replacement is certified for " + architecture + " on both " + installedLabel + " and " + targetLabel + "."] });
        }
        if (recommended) {
            summaryParts.push("1 recommended");
            if (alternatives.length) {
                groups.push({ label: alternatives.length + (alternatives.length === 1 ? " other certified driver version" : " other certified driver versions"), items: alternatives, collapsed: true });
                summaryParts.push(alternatives.length + (alternatives.length === 1 ? " alternative" : " alternatives"));
            }
        } else {
            if (combinations.length) {
                groups.push({ label: modeMismatch ? "HCL-listed combinations" : "Supported combinations", items: combinations });
                summaryParts.push(combinations.length + (combinations.length === 1 ? " combination" : " combinations"));
            }
            if (component.CommonFirmwareState === "Common" && commonFirmware.length) {
                groups.push({ label: commonLabel, items: commonFirmware });
            } else if (!modeMismatch && component.CommonFirmwareState === "NoneCommon") {
                groups.push({ label: commonLabel, items: ["None: no firmware is certified for both releases"] });
            }
        }
        var row = {
            DeviceType: component.DeviceType,
            Model: vendor + (component.Model === undefined || component.Model === null ? "" : component.Model),
            Installed: installed.join("\n"),
            LatestCompatibleRelease: component.LatestCompatibleRelease,
            Status: component.Status
        };
        if (fleetSummary) row["Device count"] = deviceCount;
        row.Details = groups.length && !(fleetSummary && component.Status === "Compatible")
            ? { kind: "details", open: component.Status !== "Compatible", summary: recommended ? "Compatibility details" + (alternatives.length ? " · " + alternatives.length + (alternatives.length === 1 ? " alternative" : " alternatives") : "") : summaryParts.join(", ") || "Details", preview: preview, groups: groups }
            : "";
        return row;
    }
    // TEST-EXTRACT-COMPACTCOMPONENTROW-END

    VcfUpgradePrecheckUI.splitComponentsByVsanUsage = function (components) {
        function pick(isDrive, inUse) {
            return components.filter(function (component) {
                return (component.Category === "Drive") === isDrive && !!component.CurrentlyUsedByvSAN === inUse;
            }).map(function (component) { return VcfUpgradePrecheckUI.compactComponentRow(component); });
        }
        return [
            ["ComponentsInUseByVsan", pick(false, true)],
            ["DrivesInUseByVsan", pick(true, true)],
            ["ComponentsNotUsedByVsan", pick(false, false)],
            ["DrivesNotUsedByVsan", pick(true, false)]
        ];
    }

    // A sub-table field name that should start collapsed rather than expanded. Only the
    // vSAN HCL Compliance check's "not used by vSAN" table defaults closed; every other
    // array-valued field on a host detail card defaults open.
    VcfUpgradePrecheckUI.COLLAPSED_HOST_DETAIL_FIELDS = { ComponentsNotUsedByVsan: true, DrivesNotUsedByVsan: true };

    VcfUpgradePrecheckUI.hostDetailFieldValue = function (fieldName, value) {
        if (value === undefined || value === null || value === "") {
            return (fieldName === "CpuCompatibilityMatchedSeries" || fieldName === "CpuDeprecationMatchedSeries") ? "N/A" : "";
        }
        if (fieldName === "BiosCompatibility" || fieldName === "ServerCompatibility") {
            if (value === "NotListed") return fieldName === "BiosCompatibility" ? "Not certified" : "Model not found in Guide data";
            if (value === "NotCertified") return "Not certified for target ESX";
            if (value === "Unknown") return "Could not verify";
            if (value === "NotEvaluated") return "Not checked";
        }
        if (fieldName === "CpuCompatibility" && value === "NotListed") {
            return "Not Supported";
        }
        if (fieldName === "CpuDeprecationStatus" && value === "None") {
            return "Not Deprecated";
        }
        if (fieldName === "DB free bytes" || fieldName === "Package requirement bytes") {
            var bytes = String(value);
            if (/^\d+$/.test(bytes)) {
                var gib = (Number(bytes) / (1024 ** 3)).toFixed(2);
                return gib + " GiB (" + bytes.replace(/\B(?=(\d{3})+(?!\d))/g, ",") + " bytes)";
            }
        }
        return value;
    }

    VcfUpgradePrecheckUI.hostDetailFieldClass = function (fieldName, value, host) {
        if (fieldName === "Status") return VcfUpgradePrecheckUI.rowStatusClass(value);
        if (fieldName === "BiosCompatibility" || fieldName === "ServerCompatibility") {
            if (value === "Certified") return "cell-pass";
            if (value === "NotCertified") return host.Status === "Warning" ? "cell-warning" : "cell-fail";
            if (value === "NotListed") return "cell-warning";
            if (value === "Unknown") return fieldName === "ServerCompatibility" ? "cell-warning" : "cell-skipped";
            if (value === "NotEvaluated") return "cell-skipped";
        }
        if ((fieldName === "BiosVersion" || fieldName === "Note" || fieldName === "BiosRemediation") && host.BiosCompatibility === "NotListed") return "cell-warning";
        if (fieldName === "Model" && host.ServerCompatibility === "NotCertified") return host.Status === "Warning" ? "cell-warning" : "cell-fail";
        if (fieldName === "Model" && (host.ServerCompatibility === "NotListed" || host.ServerCompatibility === "Unknown")) return "cell-warning";
        return null;
    };

    VcfUpgradePrecheckUI.biosRecommendation = function (comparison) {
        if (!comparison) return "";
        return comparison.Recommendation || (String(comparison.Message || "").startsWith("For UEFI hosts,") ? comparison.Message : "");
    };

    VcfUpgradePrecheckUI.splitHostDetailFields = function (host) {
        if (host["Virtual Hardware"] !== undefined && host["Effective Minimum"] !== undefined) {
            var labels = { "Virtual Hardware": "Hardware version", "Effective Minimum": "Minimum applied", Detail: "Finding" };
            return {
                summaryFields: Object.keys(labels).filter(function (key) {
                    return host[key] !== undefined;
                }).map(function (key) {
                    return [key, host[key], labels[key]];
                }),
                arrayFields: []
            };
        }
        var summaryFields = [];
        var arrayFields = [];
        var comparison = host.BiosCertificationComparison;
        var recommendation = VcfUpgradePrecheckUI.biosRecommendation(comparison);
        Object.keys(host).forEach(function (key) {
            if (isReportIdentityField(key) || key === "HostName" || key === "ClusterName" || key === "GroupName" || key === "BiosCertificationComparison" || (key === "Status" && host["VM ID"])) return;
            if (comparison && comparison.RecommendedRevision && (key === "Note" || key === "BiosRemediation")) return;
            if (Array.isArray(host[key])) {
                if (key === "Components" && host[key].length && host[key][0].CurrentlyUsedByvSAN !== undefined) {
                    arrayFields = arrayFields.concat(VcfUpgradePrecheckUI.splitComponentsByVsanUsage(host[key]));
                } else if (key === "DiskUsage" && host.Role && /^(Manager|Transport)$/.test(host.Role)) {
                    var hasDetail = host[key].some(function (row) { return !!row.Detail; });
                    arrayFields.push([key, host[key].map(function (row) {
                        var compact = { Filesystem: row.Filesystem, Mount: row.Mount, Size: row.Size, Used: row.Used,
                            Available: row.Available, "Usage %": row.UsedPercent, Status: row.Status };
                        if (hasDetail) compact.Detail = row.Detail || "";
                        return compact;
                    })]);
                } else {
                    arrayFields.push([key, host[key]]);
                }
            } else {
                summaryFields.push([key, host[key]]);
                if (key === "BiosVersion" && comparison && comparison.BootMode) summaryFields.push(["BiosBootMode", comparison.BootMode]);
                if (key === "BiosCompatibility" && recommendation) summaryFields.push(["BiosRecommendation", recommendation]);
            }
        });
        return { summaryFields: summaryFields, arrayFields: arrayFields };
    }

    // The label used when a HostDetails entry has no ClusterName (i.e. HostDetails isn't
    // grouping hosts by vSphere cluster at all - e.g. Aria Operations self-monitoring resources).
    VcfUpgradePrecheckUI.UNGROUPED_CLUSTER_LABEL = "Summary";

    VcfUpgradePrecheckUI.pluralizeUnitLabel = function (label, count) {
        var word = label || "Hosts";
        if (word === "Hosts") {
            return count + " host" + (count === 1 ? "" : "s");
        }
        var singular = word.replace(/s$/i, "");
        return count + " " + (count === 1 ? singular : word);
    }

    VcfUpgradePrecheckUI.clusterHostStatusCounts = function (hosts) {
        var counts = {};
        hosts.forEach(function (host) {
            if (!host.Status || VcfUpgradePrecheckUI.hostBootStorageStatus(host)) return;
            counts[host.Status] = (counts[host.Status] || 0) + 1;
        });
        return counts;
    }

    VcfUpgradePrecheckUI.groupHostDetailsByCluster = function (hostDetails, hostDetailsLabel) {
        var clusters = new Map();
        var groupDisksByHost = hostDetailsLabel === "Disks";
        hostDetails.forEach(function (host) {
            var clusterName = host.ClusterName || VcfUpgradePrecheckUI.UNGROUPED_CLUSTER_LABEL;
            var key = host.ClusterId ? "id:" + host.ClusterId : "name:" + clusterName;
            if (groupDisksByHost) {
                clusterName = String(host.Host || "").trim() || "Unknown host";
                key = "host:" + clusterName.toLowerCase();
            }
            if (!clusters.has(key)) clusters.set(key, { key: key, clusterName: clusterName, hosts: [] });
            clusters.get(key).hosts.push(host);
        });
        return Array.from(clusters.values()).sort(function (a, b) {
            return a.clusterName.localeCompare(b.clusterName) || a.key.localeCompare(b.key);
        }).map(function (group) {
            group.hosts.sort(function (a, b) { return String(a.HostName).localeCompare(String(b.HostName)); });
            return group;
        });
    };

    VcfUpgradePrecheckUI.performanceNow = function () {
        return typeof performance !== "undefined" ? performance.now() : Date.now();
    };

    VcfUpgradePrecheckUI.logRenderPerformance = function (stage, started, counts) {
        if (typeof console === "undefined" || typeof console.debug !== "function") return;
        console.debug("VCF_PERF " + JSON.stringify({
            Stage: stage, ElapsedMs: Math.max(0, VcfUpgradePrecheckUI.performanceNow() - started),
            Hosts: counts.Hosts, HostBodies: counts.HostBodies, Results: counts.Results
        }));
    };

    VcfUpgradePrecheckUI.renderBiosCertificationComparison = function (comparison) {
        if (!comparison) return null;
        var recommendationOnly = comparison.Message && comparison.Message === VcfUpgradePrecheckUI.biosRecommendation(comparison);
        if (recommendationOnly && !comparison.SourceNote) return null;
        var el = VcfUpgradePrecheckUI.el;
        var details = el("details", "host-detail-field bios-comparison");
        details.appendChild(el("summary", null, "BIOS certification comparison"));
        if (comparison.SourceNote) details.appendChild(el("p", "bios-source-note", comparison.SourceNote));
        if (comparison.Message) {
            if (!recommendationOnly) details.appendChild(el("p", null, comparison.Message));
            return details;
        }
        if (comparison.RequiresUefi && !comparison.SourceOnly.length && !comparison.Both.length && !comparison.DestinationOnly.length) {
            return comparison.SourceNote ? details : null;
        }

        var regions = [
            { label: "Source only", release: comparison.Source, revisions: comparison.SourceOnly },
            { label: "Certified on both", revisions: comparison.Both },
            { label: "Destination only", release: comparison.Destination, revisions: comparison.DestinationOnly }
        ];
        var venn = el("div", "bios-venn");
        venn.setAttribute("aria-hidden", "true");
        regions.forEach(function (region) {
            var count = el("div");
            count.appendChild(el("strong", null, region.revisions.length));
            count.appendChild(el("span", null, region.label));
            if (region.release) count.appendChild(el("small", null, "ESX " + region.release));
            venn.appendChild(count);
        });
        details.appendChild(venn);
        if (!comparison.Both.length) {
            details.appendChild(el("p", null, comparison.BootMode
                ? "No shared certified BIOS found for the reported boot mode."
                : "No shared certified BIOS found. Confirm upgrade sequencing with the server vendor."));
        }
        var installed = String(comparison.Installed || "");
        var installedLower = installed.toLowerCase();
        var installedListed = regions.some(function (region) {
            return region.revisions.some(function (revision) { return String(revision).toLowerCase() === installedLower; });
        });
        if (installed && !installedListed && !comparison.SourceNote) {
            details.appendChild(el("p", null, "Installed BIOS " + installed + " has no exact match in either list."));
        }
        regions.forEach(function (region) {
            var heading = region.release ? region.label + " (ESX " + region.release + ")" : region.label;
            var group = el("details");
            group.appendChild(el("summary", null, heading + " (" + region.revisions.length + ")"));
            if (region.revisions.length) {
                var list = el("ul");
                region.revisions.forEach(function (revision) {
                    var note = String(revision).toLowerCase() === installedLower ? " (installed)" : "";
                    list.appendChild(el("li", null, String(revision) + note));
                });
                group.appendChild(list);
            } else {
                group.appendChild(el("p", null, "No listed revisions."));
            }
            details.appendChild(group);
        });
        return details;
    };

    VcfUpgradePrecheckUI.biosRecommendationLead = function (fieldName, value, host) {
        var comparison = host.BiosCertificationComparison;
        if (fieldName !== "BiosRecommendation" || !comparison || !comparison.RecommendedRevision) return "";
        var sentenceEnd = value.indexOf(". ");
        return sentenceEnd < 0 ? value : value.slice(0, sentenceEnd + 1);
    };

    VcfUpgradePrecheckUI.renderHostDetailSummaryCell = function (fieldName, fieldValue, host) {
        var value = String(VcfUpgradePrecheckUI.hostDetailFieldValue(fieldName, fieldValue));
        var lead = VcfUpgradePrecheckUI.biosRecommendationLead(fieldName, value, host);
        var statusClass = VcfUpgradePrecheckUI.hostDetailFieldClass(fieldName, fieldValue, host);
        var cell = VcfUpgradePrecheckUI.el("td", statusClass);
        if (lead) {
            var emphasis = VcfUpgradePrecheckUI.el("strong");
            VcfUpgradePrecheckUI.appendCheckText(emphasis, lead);
            cell.appendChild(emphasis);
        }
        var remainder = value.slice(lead.length);
        var links = VcfUpgradePrecheckUI.renderRowKbLinks(fieldName, remainder);
        cell.appendChild(links || document.createTextNode(remainder));
        return cell;
    };

    VcfUpgradePrecheckUI.renderHostDetailBody = function (host) {
        var fields = VcfUpgradePrecheckUI.splitHostDetailFields(host);
        var body = VcfUpgradePrecheckUI.el("div", "host-details-body");
        var summaryTable = document.createElement("table");
        summaryTable.className = "host-detail-summary";
        fields.summaryFields.forEach(function (pair) {
            var tr = document.createElement("tr");
            tr.appendChild(VcfUpgradePrecheckUI.el("th", null, pair[2] || VcfUpgradePrecheckUI.hostDetailFieldLabel(pair[0], host)));
            tr.appendChild(VcfUpgradePrecheckUI.renderHostDetailSummaryCell(pair[0], pair[1], host));
            summaryTable.appendChild(tr);
        });
        body.appendChild(summaryTable);
        var biosComparison = VcfUpgradePrecheckUI.renderBiosCertificationComparison(host.BiosCertificationComparison);
        if (biosComparison) body.appendChild(biosComparison);

        fields.arrayFields.forEach(function (pair) {
            var subTable = VcfUpgradePrecheckUI.renderRowsTable(pair[1]);
            if (subTable) {
                var fieldDetails = document.createElement("details");
                fieldDetails.className = "host-detail-field";
                fieldDetails.open = !VcfUpgradePrecheckUI.COLLAPSED_HOST_DETAIL_FIELDS[pair[0]];
                fieldDetails.appendChild(VcfUpgradePrecheckUI.el("summary", null, VcfUpgradePrecheckUI.hostDetailFieldLabel(pair[0])));
                fieldDetails.appendChild(subTable);
                body.appendChild(fieldDetails);
            }
        });

        return body;
    };

    VcfUpgradePrecheckUI.renderHostDetailCard = function (host, hostKey, eager) {
        var details = document.createElement("details");
        details.className = "host-details";
        if (Array.isArray(host["Flagged adapters"])) {
            details.dataset.adapterTypes = host["Flagged adapters"].map(function (row) { return row["Adapter Type"]; }).join("|");
        }
        if (host["Virtual Hardware"] !== undefined) details.dataset.virtualHardware = host["Virtual Hardware"];
        if (host["VMware Tools"] !== undefined) {
            details.dataset.toolsRelease = host["Tools Release"] || "";
            details.dataset.vmwareTools = host["VMware Tools"] || "";
            details.dataset.toolsUpdate = host["Tools Update"] || "";
        }
        details.open = !!VcfUpgradePrecheckUI.expandedHostKeys[hostKey];
        var body = null;
        function loadBody() {
            if (body) return;
            var started = VcfUpgradePrecheckUI.performanceNow();
            body = VcfUpgradePrecheckUI.renderHostDetailBody(host);
            details.appendChild(body);
            VcfUpgradePrecheckUI.logRenderPerformance("host-detail-render", started, { Hosts: 1, HostBodies: 1 });
        }
        details.addEventListener("toggle", function () {
            if (details.open) {
                loadBody();
                VcfUpgradePrecheckUI.expandedHostKeys[hostKey] = true;
            } else {
                delete VcfUpgradePrecheckUI.expandedHostKeys[hostKey];
            }
        });
        var summary = VcfUpgradePrecheckUI.el("summary", null, host.HostName);
        if (host.Status) {
            var statusLabel = VcfUpgradePrecheckUI.hostDetailStatusLabel(host.Status, host["VM ID"] ? "VMs" : "");
            summary.appendChild(VcfUpgradePrecheckUI.el("span", VcfUpgradePrecheckUI.hostStatusBadgeClass(host.Status), statusLabel));
        }
        var cpuStatus = VcfUpgradePrecheckUI.hostCpuStatus(host);
        if (cpuStatus) {
            summary.appendChild(VcfUpgradePrecheckUI.el("span", "cpu-status-badge " + cpuStatus, VcfUpgradePrecheckUI.CPU_STATUS_LABEL[cpuStatus]));
        }
        VcfUpgradePrecheckUI.hclStatusBadgeEntries(VcfUpgradePrecheckUI.hostHclStatusCounts(host)).forEach(function (entry) {
            var hclBadge = VcfUpgradePrecheckUI.el("span", "hcl-status-badge " + entry.status + " " + VcfUpgradePrecheckUI.HCL_SEVERITY_KEY[entry.status], entry.label);
            if (entry.tooltip) hclBadge.setAttribute("data-tooltip", entry.tooltip);
            summary.appendChild(hclBadge);
        });
        details.appendChild(summary);

        details.addEventListener("click", function (event) {
            if (event.target.closest("summary") !== summary || event.target.closest(helpTipSelector)) return;
            if (details.open) delete VcfUpgradePrecheckUI.expandedHostKeys[hostKey];
            else VcfUpgradePrecheckUI.expandedHostKeys[hostKey] = true;
        });
        if (eager || details.open) loadBody();
        return details;
    };

    // Classifies a host's CPU as compatible/deprecated/unsupported so counts and badges can
    // surface CPU issues without parsing the check's comma-delimited Detail sentences.
    VcfUpgradePrecheckUI.CPU_STATUS_LABEL = { compatible: "Compatible CPU", deprecated: "Deprecated CPU", unsupported: "Unsupported CPU" };
    VcfUpgradePrecheckUI.hostCpuStatus = function (host) {
        if (host.CpuCompatibility === "NotListed" || host.CpuDeprecationStatus === "Discontinued") {
            return "unsupported";
        }
        if (host.CpuDeprecationStatus === "Deprecated") {
            return "deprecated";
        }
        if (host.CpuCompatibility === "Compatible") {
            return "compatible";
        }
        return null;
    }

    // Counts vSAN HCL device statuses for a host's summary badges. Components rows are already
    // grouped by DeviceType/Vendor/Model/Status (Group-VcfUpgradePrecheckVsanHclComponentsByModel), so each
    // row is one unique DeviceType/Vendor/Model/Status combination on this host and adds one to
    // its status bucket - a row's comma-joined Devices count is the physical device count behind
    // that combination (shown as Device count in the per-row tables), not a second "unique
    // devices" tally, so it is not summed here. This keeps the unit identical to
    // clusterHclStatusCounts, which counts the same kind of combination across the whole cluster.
    // Only components currently in use by vSAN count towards these badges - hardware that isn't
    // backing vSAN today can't cause a vSAN upgrade problem, so it's tracked in the "not used"
    // table but never bubbled up here.
    // TEST-EXTRACT-HCLSTATUSCOUNTS-START (see Tests/vcf-upgrade-precheck-ui.hcl-status-counts.test.js -
    // keep this marker in sync if hostHclStatusCounts moves or is renamed)
    VcfUpgradePrecheckUI.HCL_SEVERITY_KEY = { Compatible: "compatible", FirmwareNotCertified: "deprecated", NotVerifiableOffline: "deprecated", VsanModeNotCertified: "unsupported", NotListed: "unsupported", IncompatibleWithTargetRelease: "unsupported", Unknown: "neutral" };
    VcfUpgradePrecheckUI.HCL_DEVICE_STATUSES = ["Compatible", "FirmwareNotCertified", "VsanModeNotCertified", "IncompatibleWithTargetRelease", "NotListed", "NotVerifiableOffline", "Unknown"];
    VcfUpgradePrecheckUI.hostHclStatusCounts = function (host) {
        var counts = { Compatible: 0, FirmwareNotCertified: 0, VsanModeNotCertified: 0, IncompatibleWithTargetRelease: 0, NotListed: 0, NotVerifiableOffline: 0, Unknown: 0 };
        (host.Components || []).forEach(function (component) {
            if (!component.CurrentlyUsedByvSAN) return;
            var status = component.Status;
            if (counts[status] === undefined) return;
            counts[status]++;
        });
        return counts;
    }
    // TEST-EXTRACT-HCLSTATUSCOUNTS-END

    // Single source of truth for which HCL status badges to show and what each says, consumed by
    // both the live DOM renderer (renderHostDetailCard/renderHostDetailCards) and the
    // exported/emailed static-HTML renderer (hostDetailCardToHtml/hostDetailsToHtml) - those two
    // paths previously built badge markup independently, and the exported path was missing HCL
    // badges entirely because nothing kept its badge list in sync with the live view's. Routing
    // both through this one array-of-entries function means a badge added here reaches both
    // renderers automatically; see Tests/vcf-upgrade-precheck-ui.hcl-status-badge-entries.test.js for the
    // parity test that would catch either renderer silently diverging from it again.
    // TEST-EXTRACT-HCLSTATUSBADGEENTRIES-START (see Tests/vcf-upgrade-precheck-ui.hcl-status-badge-entries.test.js -
    // keep this marker in sync if hclStatusBadgeEntries moves or is renamed)
    VcfUpgradePrecheckUI.hclStatusBadgeEntries = function (counts) {
        return VcfUpgradePrecheckUI.HCL_DEVICE_STATUSES.filter(function (status) {
            return !!counts[status];
        }).map(function (status) {
            return { status: status, label: counts[status] + " " + status + " Device Models", tooltip: VcfUpgradePrecheckUI.hclStatusTooltip(status) };
        });
    }
    // TEST-EXTRACT-HCLSTATUSBADGEENTRIES-END

    // Cluster badges count installed configurations per status across hosts. Different
    // recommendations for the same configuration share a badge count.
    // TEST-EXTRACT-CLUSTERHCLSTATUSCOUNTS-START (see Tests/vcf-upgrade-precheck-ui.cluster-hcl-status-counts.test.js -
    // keep this marker in sync if clusterHclStatusCounts moves or is renamed)
    VcfUpgradePrecheckUI.clusterHclStatusCounts = function (hosts) {
        var counts = { Compatible: 0, FirmwareNotCertified: 0, VsanModeNotCertified: 0, IncompatibleWithTargetRelease: 0, NotListed: 0, NotVerifiableOffline: 0, Unknown: 0 };
        var configurations = new Set();
        hosts.forEach(function (host) {
            (host.Components || []).forEach(function (component) {
                if (!component.CurrentlyUsedByvSAN || !Object.prototype.hasOwnProperty.call(counts, component.Status)) return;
                var key = JSON.stringify(VcfUpgradePrecheckUI.vsanHclDeviceConfiguration(component));
                if (configurations.has(key)) return;
                configurations.add(key);
                counts[component.Status]++;
            });
        });
        return counts;
    }
    // TEST-EXTRACT-CLUSTERHCLSTATUSCOUNTS-END

    VcfUpgradePrecheckUI.hostBootStorageStatus = function (host) {
        if (host.BootDeviceStatus === undefined || host.BootBankStatus === undefined) return null;
        if (host.Status === "Pass") return "compatible";
        if (host.Status === "Fail") return "unsupported";
        return null;
    }

    VcfUpgradePrecheckUI.clusterCpuStatusCounts = function (hosts) {
        var counts = { compatible: 0, deprecated: 0, unsupported: 0 };
        hosts.forEach(function (host) {
            var status = VcfUpgradePrecheckUI.hostCpuStatus(host) || VcfUpgradePrecheckUI.hostBootStorageStatus(host);
            if (status) counts[status]++;
        });
        return counts;
    }

    VcfUpgradePrecheckUI.cpuStatusBadgesHtml = function (counts) {
        return ["compatible", "deprecated", "unsupported"].map(function (status) {
            if (!counts[status]) return "";
            var label = status === "unsupported" ? "Incompatible" : status.charAt(0).toUpperCase() + status.slice(1);
            return "<span class=\"cluster-badge " + status + "\">" + counts[status] + " " + VcfUpgradePrecheckUI.countNoun(counts[status], "Hosts") + " " + label + "</span>";
        }).join("");
    }

    // A host's non-"Pass" Status (Warning/Fail/Error) rolls up onto its cluster group's summary
    // as a badge, worst status wins, so a warning cluster is spottable without expanding it.
    VcfUpgradePrecheckUI.HOST_STATUS_SEVERITY = { Error: 3, Fail: 2, Warning: 1 };
    VcfUpgradePrecheckUI.clusterWorstHostStatus = function (hosts) {
        var worst = null;
        var worstRank = 0;
        hosts.forEach(function (host) {
            var rank = VcfUpgradePrecheckUI.HOST_STATUS_SEVERITY[host.Status] || 0;
            if (rank > worstRank) {
                worstRank = rank;
                worst = host.Status;
            }
        });
        return worst;
    }

    // TEST-EXTRACT-VSANHCLMETASUMMARY-START (see Tests/vcf-upgrade-precheck-ui.vsan-hcl-meta-summary.test.js -
    // keep this marker in sync if aggregateVsanHclDeviceSummary moves or is renamed)
    // The vSAN HCL Compliance check's per-host Components rows are already grouped by
    // DeviceType/Vendor/Model/Status/Devices within a single host (Group-VcfUpgradePrecheckVsanHclComponentsByModel),
    // but a fleet of dozens of otherwise-identical hosts still repeats the same combination once per
    // host. Only combine devices that share the same compatibility guidance so the count applies
    // to every device shown in the row.
    VcfUpgradePrecheckUI.vsanHclDeviceConfiguration = function (component) {
        return [component.Category, component.DeviceType, component.Vendor, component.Model,
            component.InstalledDriverVersion, component.InstalledDriverType, component.InstalledFirmware, component.Status];
    };

    VcfUpgradePrecheckUI.aggregateVsanHclDeviceSummary = function (hostDetails) {
        var groups = new Map();
        var sortFields = ["Status", "DeviceType", "Vendor", "Model"];
        hostDetails.forEach(function (host) {
            (host.Components || []).forEach(function (component) {
                if (!component.CurrentlyUsedByvSAN) return;
                var keyParts = VcfUpgradePrecheckUI.vsanHclDeviceConfiguration(component);
                keyParts.push(component.LatestCompatibleRelease);
                if (component.Status !== "Compatible") {
                    keyParts.push(component.CurrentRelease, component.TargetRelease, component.RecommendedCombination, !!component.RecommendedCertifiedOnBoth,
                        component.SupportedCombinations, component.SupportedVsanTypes,
                        component.Status === "VsanModeNotCertified" ? component.VsanMode : null);
                    if (!component.RecommendedCombination) keyParts.push(component.CommonFirmwareState, component.CommonFirmwareVersions);
                }
                var key = JSON.stringify(keyParts);
                if (!groups.has(key)) groups.set(key, { component: component, deviceCount: 0 });
                groups.get(key).deviceCount += VcfUpgradePrecheckUI.splitComponentList(component.Devices).length || 1;
            });
        });
        return Array.from(groups.values()).sort(function (a, b) {
            for (var field of sortFields) {
                var comparison = String(a.component[field] || "").localeCompare(String(b.component[field] || ""));
                if (comparison) return comparison;
            }
            return 0;
        });
    }
    // TEST-EXTRACT-VSANHCLMETASUMMARY-END

    VcfUpgradePrecheckUI.renderVsanHclDeviceMetaSummary = function (hostDetails) {
        var hasComponents = hostDetails.some(function (host) {
            return Array.isArray(host.Components) && host.Components.length && host.Components[0].CurrentlyUsedByvSAN !== undefined;
        });
        if (!hasComponents) return null;
        var rows = VcfUpgradePrecheckUI.aggregateVsanHclDeviceSummary(hostDetails);
        var wrap = document.createDocumentFragment();
        [["Unique Adapters In Use By vSAN", false], ["Unique Drives In Use By vSAN", true]].forEach(function (spec) {
            var subset = rows.filter(function (row) { return (row.component.Category === "Drive") === spec[1]; }).map(function (row) {
                return VcfUpgradePrecheckUI.compactComponentRow(row.component, row.deviceCount);
            });
            var table = VcfUpgradePrecheckUI.renderRowsTable(subset);
            if (!table) return;
            var details = document.createElement("details");
            details.className = "host-detail-field vsan-hcl-meta-summary";
            details.open = true;
            details.appendChild(VcfUpgradePrecheckUI.el("summary", null, spec[0] + " (" + subset.length + ")"));
            details.appendChild(table);
            wrap.appendChild(details);
        });
        return wrap.childNodes.length ? wrap : null;
    }

    // TEST-EXTRACT-CPUCOMPATSUMMARY-START (see Tests/vcf-upgrade-precheck-ui.cpu-compatibility-summary.test.js -
    // keep this marker in sync if aggregateCpuCompatibilitySummary moves or is renamed)
    // The ESX CPU Compatibility Check's per-host CpuSeries/hostCpuStatus is
    // already surfaced on each host's own card, but a fleet of dozens of otherwise-identical
    // hosts still repeats the same CPU series once per host. Re-grouping across every host into
    // one row per distinct CpuSeries/Compatibility combination, with a count of the hosts
    // matching it, gives a single table showing the actual remediation surface at a glance.
    VcfUpgradePrecheckUI.CPU_COMPATIBILITY_SORT_RANK = { Unsupported: 0, Deprecated: 1, Compatible: 2 };
    VcfUpgradePrecheckUI.aggregateCpuCompatibilitySummary = function (hostDetails) {
        var groups = {};
        var order = [];
        hostDetails.forEach(function (host) {
            // hostCpuStatus() returns lowercase ("compatible") for its CSS class name; this
            // table's Compatibility column instead shows the capitalized word, matching the
            // per-host cpu-status-badge label and Reporting.ps1's Get-VcfUpgradePrecheckHtmlHostCpuStatus.
            var rawStatus = VcfUpgradePrecheckUI.hostCpuStatus(host);
            if (!rawStatus) return;
            var compatibility = rawStatus.charAt(0).toUpperCase() + rawStatus.slice(1);
            var cpuSeries = host.CpuSeries || "Unknown";
            var key = cpuSeries + "|" + compatibility;
            if (!groups[key]) {
                groups[key] = { "CPU Series": cpuSeries, "Host Count": 0, Compatibility: compatibility };
                order.push(key);
            }
            groups[key]["Host Count"]++;
        });
        return order.map(function (key) { return groups[key]; }).sort(function (a, b) {
            var rankDiff = VcfUpgradePrecheckUI.CPU_COMPATIBILITY_SORT_RANK[a.Compatibility] - VcfUpgradePrecheckUI.CPU_COMPATIBILITY_SORT_RANK[b.Compatibility];
            if (rankDiff !== 0) return rankDiff;
            return a["CPU Series"].localeCompare(b["CPU Series"]);
        });
    }
    // TEST-EXTRACT-CPUCOMPATSUMMARY-END

    VcfUpgradePrecheckUI.renderCpuCompatibilitySummary = function (hostDetails) {
        var hasCpuData = hostDetails.some(function (host) { return host.CpuCompatibility !== undefined; });
        if (!hasCpuData) return null;
        var rows = VcfUpgradePrecheckUI.aggregateCpuCompatibilitySummary(hostDetails);
        var table = VcfUpgradePrecheckUI.renderRowsTable(rows);
        if (!table) return null;

        var details = document.createElement("details");
        details.className = "host-detail-field cpu-compatibility-summary";
        details.open = true;
        details.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Unique CPU Series (" + rows.length + ")"));
        details.appendChild(table);
        return details;
    }

    VcfUpgradePrecheckUI.networkStatus = function (rows) {
        for (var status of ["Fail", "Error", "Warning"]) {
            if (rows.some(function (row) { return (row.Assessment === "Could not verify" ? "Error" : row.Status) === status; })) return status;
        }
        if (rows.some(function (row) { return row.Status !== "Pass" && row.Status !== "Skipped" && row.Status !== "Informational"; })) return "Error";
        return rows.length && rows.every(function (row) { return row.Status === "Pass" || row.Status === "Skipped" || row.Status === "Informational"; }) &&
            rows.some(function (row) { return row.Status === "Pass" || row.Status === "Informational"; }) ? "Pass" : "Skipped";
    };

    VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS = { Pass: "cluster-badge compatible", Warning: "cluster-badge deprecated", Fail: "cluster-badge unsupported", Error: "cluster-badge error", Skipped: "cluster-badge neutral", Informational: "cluster-badge informational" };

    VcfUpgradePrecheckUI.hostStatusBadgeClass = function (status) {
        return VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS[status] || VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS.Error;
    };

    VcfUpgradePrecheckUI.networkBadge = function (label, status) {
        return VcfUpgradePrecheckUI.el("span", VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS[status] || VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS.Error, label);
    };

    VcfUpgradePrecheckUI.networkDisclosure = function (className, key) {
        var details = VcfUpgradePrecheckUI.el("details", className);
        details.open = !!VcfUpgradePrecheckUI.expandedHostKeys[key];
        details.addEventListener("click", function (event) {
            if (event.target.closest("summary") !== details.firstElementChild) return;
            if (!details.open) VcfUpgradePrecheckUI.expandedHostKeys[key] = true;
            else delete VcfUpgradePrecheckUI.expandedHostKeys[key];
        });
        details.addEventListener("toggle", function () {
            if (!details.isConnected) return;
            if (details.open) VcfUpgradePrecheckUI.expandedHostKeys[key] = true;
            else delete VcfUpgradePrecheckUI.expandedHostKeys[key];
        });
        return details;
    };

    VcfUpgradePrecheckUI.countNoun = function (count, pluralNoun) {
        return count === 1 ? pluralNoun.replace(/ies$/, "y").replace(/s$/, "") : pluralNoun;
    };

    // TEST-EXTRACT-REPORTCSP-START
    VcfUpgradePrecheckUI.REPORT_CSP_TEMPLATE = "default-src 'none'; script-src 'nonce-{NONCE}'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'";
    // TEST-EXTRACT-REPORTCSP-END

    // TEST-EXTRACT-SUMMARYCHIPFILTER-START
    // Self-contained (no VcfUpgradePrecheckUI references): export.js and the saved report's PowerShell generator embed it verbatim.
    VcfUpgradePrecheckUI.installSummaryChipFilter = function (doc) {
        var SEVERITY = ["unsupported", "error", "deprecated", "unavailable", "informational", "compatible", "neutral"];
        var ITEMS = ".host-cluster-group, .host-details";
        var BARS = ".host-summary-bar";
        var CHIPS = ".host-summary-bar > .cluster-badge";
        var HIDE_PASS_ABOVE = 20;
        var vmSearchValues = new WeakMap();
        var vmSearchDisclosures = new WeakMap();
        function chipKey(chip) {
            if (chip.hasAttribute("data-chip-key")) return chip.getAttribute("data-chip-key");
            var status = (chip.getAttribute("data-chip-status") || "").toLowerCase();
            if (status === "unavailable" || status === "informational") return status;
            if (chip.classList.contains("neutral")) return /Total$/.test(chip.textContent.trim()) ? "total" : "neutral";
            for (var i = 0; i < SEVERITY.length; i++) {
                if (chip.classList.contains(SEVERITY[i])) return SEVERITY[i];
            }
            return null;
        }
        function itemKey(item) {
            if (item.hasAttribute("data-chip-key")) return chipKey(item);
            var heading = item.firstElementChild;
            if (!heading) return null;
            var worst = SEVERITY.length;
            Array.prototype.forEach.call(heading.querySelectorAll(".cluster-badge, .cpu-status-badge, .hcl-status-badge"), function (badge) {
                var index = SEVERITY.indexOf(chipKey(badge));
                if (index !== -1 && index < worst) worst = index;
            });
            return SEVERITY[worst] || null;
        }
        function offKeys(bar) {
            return (bar.getAttribute("data-chips-off") || "").split(",").filter(Boolean);
        }
        function filterKeys(bar) {
            return Array.prototype.map.call(bar.children, chipKey).filter(function (key) { return key && key !== "total"; });
        }
        function scopeItems(bar) {
            var items = [];
            for (var sibling = bar.nextElementSibling; sibling && !sibling.classList.contains("host-summary-bar"); sibling = sibling.nextElementSibling) {
                if (sibling.matches(ITEMS)) items.push(sibling);
                items = items.concat(Array.prototype.slice.call(sibling.querySelectorAll(ITEMS)));
            }
            return items;
        }
        function scopeRows(bar) {
            var rows = [];
            for (var sibling = bar.nextElementSibling; sibling && !sibling.classList.contains("host-summary-bar"); sibling = sibling.nextElementSibling) {
                rows = rows.concat(Array.prototype.slice.call(sibling.querySelectorAll("tr[data-chip]")));
            }
            return rows;
        }
        function vmEvidence(item) {
            if (!vmSearchValues.has(item)) {
                var name = item.firstElementChild.firstChild.textContent.trim();
                var release = item.dataset.toolsRelease || "";
                var tools = item.dataset.vmwareTools || "";
                var update = item.dataset.toolsUpdate || "";
                var hardware = item.dataset.virtualHardware;
                if (!item.hasAttribute("data-vmware-tools") && !item.hasAttribute("data-virtual-hardware")) {
                    item.querySelectorAll(".host-detail-summary tr").forEach(function (row) {
                        if (row.cells[0].textContent === "Tools Release") release = row.cells[1].textContent;
                        if (row.cells[0].textContent === "VMware Tools") tools = row.cells[1].textContent;
                        if (row.cells[0].textContent === "Tools Update") update = row.cells[1].textContent;
                        if (["Virtual Hardware", "Hardware version"].includes(row.cells[0].textContent)) hardware = row.cells[1].textContent;
                    });
                }
                release = release.trim();
                var releaseFamily = /^(\d+\.\d+)(?:\.|$)/.exec(release);
                var reportedVersion = tools.match(/\bversion:\s*(\S+)/i);
                var hardwareVersion = /^vmx-(\d{1,9})$/i.exec((hardware || "").trim());
                if (hardware !== undefined) hardware = hardwareVersion ? Number(hardwareVersion[1]) : null;
                vmSearchValues.set(item, {
                    name: name.toLowerCase(),
                    toolsRelease: release,
                    toolsFamily: releaseFamily ? releaseFamily[1] + ".x" : "",
                    toolsVersion: reportedVersion ? reportedVersion[1] : "",
                    hardware: hardware,
                    adapterTypes: item.dataset.adapterTypes?.split("|").filter(Boolean),
                    status: tools.split(/,| \(Guest Managed\)/)[0],
                    update: update
                });
            }
            return vmSearchValues.get(item);
        }
        function hiddenText(bar, items, rows) {
            var hidden = items.filter(function (item) {
                return item.classList.contains("summary-filter-hidden") && !(item.parentElement && item.parentElement.closest(".summary-filter-hidden"));
            });
            var clusters = hidden.filter(function (item) { return item.classList.contains("host-cluster-group"); }).length;
            var network = !!bar.closest(".distributed-networking");
            var witnesses = hidden.filter(function (item) { return item.getAttribute("data-network-kind") === "witness"; }).length;
            var hosts = hidden.length - clusters - witnesses;
            var rowCount = rows.filter(function (row) { return row.classList.contains("summary-filter-hidden"); }).length;
            var nodeLabel = /Nodes$/i.test((bar.querySelector(".host-summary-label") || {}).textContent || "");
            var hiddenNodes = nodeLabel ? items.filter(function (item) { return !item.querySelector(ITEMS) && item.closest(".summary-filter-hidden"); }).length : 0;
            return (network ? [[clusters, "cluster"], [hosts, "host"], [witnesses, "witness VM"]] : [[nodeLabel ? hiddenNodes : hidden.length, nodeLabel ? "node" : "group"]]).concat([[rowCount, "row"]]).filter(function (entry) { return entry[0]; })
                .map(function (entry) { return entry[0] + " " + entry[1] + (entry[0] === 1 ? "" : "s"); }).join(", ");
        }
        function apply(bar) {
            var off = offKeys(bar);
            var search = bar.querySelector(".vm-summary-search");
            var query = search ? search.value.trim().toLowerCase() : "";
            var toolsFilter = bar.querySelector(".vm-tools-filter");
            var toolsStatus = toolsFilter ? toolsFilter.value : "";
            var toolsReleaseFilter = bar.querySelector(".vm-tools-release-filter");
            var [toolsReleaseField, toolsReleaseValue] = toolsReleaseFilter ? toolsReleaseFilter.value.split(":") : [];
            var hardwareFilter = bar.querySelector(".vm-hardware-filter");
            var hardwareSelection = hardwareFilter ? hardwareFilter.value : "";
            var hardwareMinimum = hardwareSelection.startsWith("min:") ? Number(hardwareSelection.slice(4)) : null;
            var adapterSelection = bar.querySelector(".vm-adapter-filter")?.value || "";
            var vmFilterActive = !!(query || toolsStatus || toolsReleaseField || hardwareSelection || adapterSelection);
            Array.prototype.forEach.call(bar.children, function (chip) {
                if (!chipKey(chip)) return;
                var total = chipKey(chip) === "total";
                var active = total ? !off.length && !vmFilterActive : off.indexOf(chipKey(chip)) === -1;
                chip.classList.toggle("summary-chip-off", !total && !active);
                chip.setAttribute("aria-pressed", String(active));
                chip.setAttribute("aria-label", chip.textContent.trim() + (total ? ". Show all results" : active ? ". Shown. Select to hide" : ". Hidden. Select to show"));
                chip.setAttribute("title", total ? "Show all results" : active ? "Hide these results" : "Show these results");
            });
            var items = scopeItems(bar);
            function hiddenByFilter(item) {
                var key = itemKey(item);
                if (key && off.indexOf(key) !== -1) return true;
                if (!vmFilterActive) return false;
                var evidence = vmEvidence(item);
                var hardware = evidence.hardware;
                var hardwareMismatch = hardwareMinimum !== null
                    ? typeof hardware !== "number" || hardware < hardwareMinimum
                    : hardwareSelection && String(hardware ?? "unknown") !== hardwareSelection;
                return (toolsStatus && evidence.status !== toolsStatus && evidence.update !== toolsStatus) ||
                    (toolsReleaseField && evidence[toolsReleaseField] !== toolsReleaseValue) ||
                    hardwareMismatch ||
                    (adapterSelection && !evidence.adapterTypes?.includes(adapterSelection)) ||
                    (query && !evidence.name.includes(query));
            }
            items.forEach(function (item) {
                var leaves = Array.prototype.slice.call(item.querySelectorAll(search ? ".host-details" : ITEMS));
                var hidden = item.hasAttribute("data-chip-key") || !leaves.length ? hiddenByFilter(item) : leaves.every(hiddenByFilter);
                item.classList.toggle("summary-filter-hidden", hidden);
                if (search && leaves.length) {
                    if (vmFilterActive) {
                        if (!vmSearchDisclosures.has(item)) vmSearchDisclosures.set(item, item.open);
                        if (!hidden) item.open = true;
                    } else if (vmSearchDisclosures.has(item)) {
                        item.open = vmSearchDisclosures.get(item);
                        vmSearchDisclosures.delete(item);
                    }
                }
            });
            items.forEach(function (item) {
                var heading = item.firstElementChild;
                if (!heading) return;
                Array.prototype.forEach.call(heading.querySelectorAll(".cluster-badge"), function (badge) {
                    var key = chipKey(badge);
                    badge.classList.toggle("summary-filter-hidden", !!key && key !== "total" && off.indexOf(key) !== -1);
                });
            });
            var rows = scopeRows(bar);
            rows.forEach(function (row) {
                row.classList.toggle("summary-filter-hidden", off.indexOf(row.getAttribute("data-chip")) !== -1);
            });
            var licenseGroups = new Set(rows.filter(function (row) {
                return row.parentElement.matches(".license-utilization-table > tbody");
            }).map(function (row) { return row.parentElement; }));
            licenseGroups.forEach(function (group) {
                var heading = group.querySelector('th[scope="rowgroup"]');
                if (!heading) return;
                var visibleRows = Array.from(group.rows).filter(function (row) {
                    return !row.classList.contains("summary-filter-hidden");
                });
                var firstRow = visibleRows[0] || group.rows[0];
                if (heading.parentElement !== firstRow) firstRow.prepend(heading);
                heading.rowSpan = visibleRows.length || group.rows.length;
            });
            var visibility = bar.querySelector(".summary-filter-status");
            if (!visibility) {
                visibility = doc.createElement("span");
                visibility.className = "summary-filter-status";
                visibility.setAttribute("role", "status");
                bar.appendChild(visibility);
            }
            var leaves = items.filter(function (item) { return !item.querySelector(ITEMS); });
            var counted = leaves.length ? leaves : rows;
            var visibleCount = counted.filter(function (item) { return !item.closest(".summary-filter-hidden"); }).length;
            var totalChip = bar.querySelector('[data-chip-filter="total"]');
            var nounMatch = totalChip && totalChip.textContent.trim().match(/^\d+ (.+) Total$/);
            var noun = nounMatch ? nounMatch[1].toLowerCase() : leaves.length ? "groups" : "rows";
            var visibilityText = counted.length ? "Showing " + visibleCount + " of " + counted.length + " " + noun + " · " : "";
            if (search) {
                visibilityText = visibleCount ? "Showing " + visibleCount + " of " + counted.length + " VMs" :
                    "No VMs in this report match these filters.";
            } else {
                var hidden = hiddenText(bar, items, rows);
                visibilityText += hidden ? hidden + " hidden by filters" : "Filters active";
            }
            if (visibility.textContent !== visibilityText) visibility.textContent = visibilityText;
            var filtered = !!(off.length || vmFilterActive);
            visibility.hidden = !filtered;
            var reset = bar.querySelector(".summary-show-all");
            if (!reset) {
                reset = doc.createElement("button");
                reset.type = "button";
                reset.className = "summary-show-all";
                reset.addEventListener("click", function () {
                    resetBar(bar);
                    if (search) search.focus();
                });
                bar.appendChild(reset);
            }
            reset.hidden = !filtered;
            if (reset.textContent !== "Show all") reset.textContent = "Show all";
            bar.classList.toggle("summary-hint-active", filtered);
            bar.setAttribute("data-chip-hint", filtered ? "" : "Select a status to filter results");
        }
        function resetBar(bar) {
            var search = bar.querySelector(".vm-summary-search");
            if (search) search.value = "";
            bar.querySelectorAll(".vm-tools-filter, .vm-tools-release-filter, .vm-hardware-filter, .vm-adapter-filter").forEach(function (filter) {
                filter.value = "";
            });
            bar.setAttribute("data-chips-off", "");
            apply(bar);
        }
        function toggle(chip) {
            var key = chipKey(chip);
            var bar = chip.parentElement;
            if (!key) return;
            if (key === "total") {
                resetBar(bar);
                return;
            }
            var off = offKeys(bar);
            if (off.indexOf(key) === -1) off.push(key);
            else off.splice(off.indexOf(key), 1);
            bar.setAttribute("data-chips-off", off.join(","));
            apply(bar);
        }
        function appendOption(select, label, value) {
            var option = doc.createElement("option");
            option.value = value;
            option.textContent = label;
            select.appendChild(option);
        }
        function createVmSearch(applyFilter) {
            var search = doc.createElement("input");
            search.type = "search";
            search.className = "vm-summary-search";
            search.placeholder = "Search VM names";
            search.setAttribute("aria-label", search.placeholder);
            search.autocomplete = "off";
            search.addEventListener("input", applyFilter);
            return search;
        }
        function appendHardwareFilter(bar, versions) {
            var select = doc.createElement("select");
            select.className = "vm-hardware-filter";
            select.setAttribute("aria-label", "Hardware version");
            appendOption(select, "All hardware versions", "");

            var sortedVersions = Array.from(new Set(versions.filter(function (version) {
                return typeof version === "number";
            }))).sort(function (first, second) { return first - second; });
            if (sortedVersions.length) {
                var exact = doc.createElement("optgroup");
                exact.label = "Exact version";
                var minimum = doc.createElement("optgroup");
                minimum.label = "Version or newer";
                sortedVersions.forEach(function (version) {
                    var label = "vmx-" + String(version).padStart(2, "0");
                    appendOption(exact, label, String(version));
                    appendOption(minimum, label + " or newer", "min:" + version);
                });
                select.append(exact, minimum);
            }
            if (versions.some(function (version) { return typeof version !== "number"; })) {
                appendOption(select, "Unknown hardware version", "unknown");
            }
            select.addEventListener("change", function () { apply(bar); });
            bar.appendChild(select);
        }
        function appendToolsReleaseFilter(bar, evidence) {
            var select = doc.createElement("select");
            select.className = "vm-tools-release-filter";
            select.setAttribute("aria-label", "Tools release");
            appendOption(select, "All Tools releases", "");

            [
                { field: "toolsFamily", label: "Release family" },
                { field: "toolsRelease", label: "Exact release" },
                { field: "toolsVersion", label: "Reported version number" }
            ].forEach(function (group) {
                var values = Array.from(new Set(evidence.map(function (vm) {
                    return vm[group.field];
                }).filter(Boolean))).sort(function (first, second) {
                    return first.localeCompare(second, undefined, { numeric: true });
                });
                if (!values.length) return;
                var options = doc.createElement("optgroup");
                options.label = group.label;
                values.forEach(function (value) {
                    var label = group.field === "toolsVersion" ? "Version " + value : value;
                    appendOption(options, label, group.field + ":" + value);
                });
                select.appendChild(options);
            });
            select.addEventListener("change", function () { apply(bar); });
            bar.appendChild(select);
        }
        function initBar(bar) {
            if (bar.hasAttribute("data-chip-init") || !filterKeys(bar).length) return;
            bar.setAttribute("data-chip-init", "true");
            var label = bar.querySelector(".host-summary-label");
            if (label && label.textContent === "VMs") {
                bar.removeAttribute("data-chips-off");
                var evidence = scopeItems(bar).filter(function (item) {
                    return item.matches(".host-details");
                }).map(vmEvidence);
                var versions = evidence.map(function (vm) { return vm.hardware; });
                var hardwareReport = versions.some(function (version) { return version !== undefined; });
                bar.appendChild(createVmSearch(function () { apply(bar); }));
                if (hardwareReport) {
                    appendHardwareFilter(bar, versions);
                } else if (evidence.some(function (vm) { return vm.adapterTypes; })) {
                    var adapterTypes = new Set(evidence.flatMap(function (vm) { return vm.adapterTypes || []; }));
                    if (adapterTypes.size) bar.appendChild(createAdapterFilter(adapterTypes, function () { apply(bar); }));
                } else {
                    appendToolsReleaseFilter(bar, evidence);
                    var toolsFilter = doc.createElement("select");
                    toolsFilter.className = "vm-tools-filter";
                    toolsFilter.setAttribute("aria-label", "Tools status");
                    ["All Tools statuses", "Not installed", "Not running", "Update available"].forEach(function (label, index) {
                        appendOption(toolsFilter, label, index ? label : "");
                    });
                    toolsFilter.addEventListener("change", function () { apply(bar); });
                    bar.appendChild(toolsFilter);
                }
            } else {
                var leaves = scopeItems(bar).filter(function (item) { return !item.querySelector(ITEMS); });
                var hasProblem = leaves.some(function (item) { var key = itemKey(item); return key && key !== "compatible"; });
                if (filterKeys(bar).indexOf("compatible") !== -1 && leaves.length > HIDE_PASS_ABOVE && hasProblem) {
                    bar.setAttribute("data-chips-off", "compatible");
                }
            }
            apply(bar);
        }
        function createAdapterFilter(adapterTypes, applyFilter) {
            var select = doc.createElement("select");
            select.className = "vm-adapter-filter";
            select.setAttribute("aria-label", "Adapter type");
            appendOption(select, "All adapters", "");
            Array.from(adapterTypes).sort().forEach(function (type) { appendOption(select, type, type); });
            select.addEventListener("change", applyFilter);
            return select;
        }
        function initAdapterTable(table) {
            var entries = [];
            var adapterTypes = new Set();
            Array.prototype.forEach.call(table.rows, function (row) {
                var vm = row.querySelector('td[data-label="VM"]');
                var adapter = row.querySelector('td[data-label="Adapter Type"]');
                if (!vm || !adapter) return;
                var type = adapter.textContent.trim();
                if (type) adapterTypes.add(type);
                entries.push({ row: row, vm: vm.textContent.trim().toLowerCase(), type: type });
            });
            if (!entries.length) return;
            table.setAttribute("data-adapter-filter-init", "true");
            var toolbar = doc.createElement("div");
            toolbar.className = "vm-adapter-filters";
            var search = createVmSearch(applyAdapterFilters);
            var select = createAdapterFilter(adapterTypes, applyAdapterFilters);
            var status = doc.createElement("span");
            status.className = "summary-filter-status";
            status.setAttribute("role", "status");
            status.hidden = true;
            var reset = doc.createElement("button");
            reset.type = "button";
            reset.className = "summary-show-all";
            reset.textContent = "Show all";
            reset.hidden = true;
            reset.addEventListener("click", function () {
                search.value = "";
                select.value = "";
                applyAdapterFilters();
                search.focus();
            });
            toolbar.append(search, select, status, reset);
            table.before(toolbar);

            function applyAdapterFilters() {
                var query = search.value.trim().toLowerCase();
                var type = select.value;
                var visibleCount = 0;
                entries.forEach(function (entry) {
                    var matches = entry.vm.includes(query) && (!type || entry.type === type);
                    entry.row.classList.toggle("summary-filter-hidden", !matches);
                    if (matches) visibleCount++;
                });
                var message = visibleCount ? "Showing " + visibleCount + " of " + entries.length + " findings" :
                    "No adapter findings match these filters.";
                if (status.textContent !== message) status.textContent = message;
                status.hidden = reset.hidden = !query && !type;
            }
        }
        function decorate(root) {
            Array.prototype.forEach.call(root.querySelectorAll(CHIPS), function (chip) {
                var key = chipKey(chip);
                if (!key || chip.hasAttribute("data-chip-filter")) return;
                chip.setAttribute("data-chip-filter", key);
                chip.setAttribute("role", "button");
                chip.setAttribute("tabindex", "0");
                chip.setAttribute("aria-pressed", "true");
                chip.setAttribute("title", key === "total" ? "Show all rows" : "Click to hide or show these rows");
            });
            Array.prototype.forEach.call(root.querySelectorAll(BARS), initBar);
            root.querySelectorAll('.result-detail .rows-table:not([data-adapter-filter-init]):has(td[data-label="Adapter Type"]):has(td[data-label="VM"])')
                .forEach(initAdapterTable);
        }
        doc.addEventListener("click", function (event) {
            var chip = event.target.closest && event.target.closest(CHIPS);
            if (chip && chip.hasAttribute("data-chip-filter")) toggle(chip);
        });
        doc.addEventListener("keydown", function (event) {
            if (event.key !== "Enter" && event.key !== " ") return;
            var chip = event.target.closest && event.target.closest(CHIPS);
            if (!chip || !chip.hasAttribute("data-chip-filter")) return;
            event.preventDefault();
            toggle(chip);
        });
        decorate(doc);
        if (typeof MutationObserver !== "undefined") {
            new MutationObserver(function () { decorate(doc); }).observe(doc.body || doc.documentElement, { childList: true, subtree: true });
        }
    };
    // TEST-EXTRACT-SUMMARYCHIPFILTER-END

    // TEST-EXTRACT-SKIPGROUPTITLE-START
    VcfUpgradePrecheckUI.skipGroupTitle = function (skippedResults) {
        var names = [];
        var seen = new Set();
        var allNotDeployed = skippedResults.length > 0;
        skippedResults.forEach(function (result) {
            var match = /^(.+) not deployed$/.exec(result.skipReasonTag || "");
            if (!match) {
                allNotDeployed = false;
            } else if (!seen.has(match[1])) {
                seen.add(match[1]);
                names.push(match[1]);
            }
        });
        if (!allNotDeployed) {
            return "These checks were skipped. Each result explains why and whether action is needed.";
        }
        return "Checks not applicable because " + names.join(", ") + (names.length === 1 ? " was" : " were") + " not found : no action required";
    };
    // TEST-EXTRACT-SKIPGROUPTITLE-END

    // TEST-EXTRACT-SUPERVISORGROUPS-START
    VcfUpgradePrecheckUI.supervisorResultLabel = function (checkId) {
        switch (checkId) {
        case "vcenter_detect_vsphere_supervisor": return "Supervisor detection and cluster image management";
        case "vcenter_vsphere_supervisor_cluster_version": return "Installed Supervisor Kubernetes version";
        case "vcenter_supervisor_health": return "Supervisor health and saved prechecks";
        case "vcenter_supervisor_upgrade_path": return "Supervisor software upgrade path";
        case "vcenter_vkr_compatibility": return "VKS workload cluster compatibility";
        default: return "";
        }
    };
    VcfUpgradePrecheckUI.groupSupervisorResults = function (root, supervisorResultLabel) {
        var disclosures = new Map();
        if (!root) return disclosures;
        var doc = root.ownerDocument;
        var groups = new Map();
        var normalize = function (value) { return (value || "").trim().toLowerCase().replace(/\.$/, ""); };
        root.querySelectorAll("[data-supervisor-check]").forEach(function (row) {
            var data = row.dataset;
            var endpoint = normalize(data.vcenter);
            var label = supervisorResultLabel(data.supervisorCheck);
            if (!endpoint || !label) return;
            var heading = row.querySelector(":scope > .result-summary .result-name-text");
            heading.textContent = heading.title = label;
            if (row.closest(".skip-group")) {
                if (data.noSupervisor === "true") {
                    var reason = row.querySelector(":scope > .result-summary .result-skip-reason");
                    if (!reason) {
                        reason = doc.createElement("span");
                        reason.className = "result-skip-reason";
                        heading.parentElement.appendChild(reason);
                    }
                    reason.textContent = "No Supervisor";
                }
                return;
            }
            var key = JSON.stringify([normalize(data.manager), normalize(data.scope), endpoint]);
            if (!groups.has(key)) groups.set(key, []);
            groups.get(key).push(row);
        });
        groups.forEach(function (rows, key) {
            var first = rows[0];
            var card = doc.createElement("details");
            card.className = "result-row supervisor-group";
            var summary = doc.createElement("summary");
            summary.className = "result-summary";
            var name = doc.createElement("span");
            name.className = "result-name";
            var title = doc.createElement("span");
            title.className = "result-name-text";
            title.textContent = "Supervisor and Kubernetes upgrade readiness";
            name.appendChild(title);
            var versions = new Set(rows.map(function (row) { return row.dataset.vcenterVersion; }).filter(Boolean));
            if (!versions.size && normalize(root.dataset.vcenter) === normalize(first.dataset.vcenter) && root.dataset.vcenterVersion) {
                versions.add(root.dataset.vcenterVersion);
            }
            var source = doc.createElement("span");
            source.className = "result-domain";
            source.textContent = "vCenter " + first.dataset.vcenter + (versions.size === 1 ? " (" + [...versions][0] + ")" : " (version unverified)");
            name.appendChild(source);
            first.querySelectorAll(":scope > .result-summary .result-domain").forEach(function (scope) {
                name.appendChild(scope.cloneNode(true));
            });
            if (root.dataset.destination) {
                var target = doc.createElement("span");
                target.className = "result-domain";
                target.textContent = "VCF destination " + root.dataset.destination;
                name.appendChild(target);
            }
            var chevron = doc.createElement("span");
            chevron.className = "result-chevron";
            chevron.textContent = "▼";
            summary.append(name, chevron);
            var body = doc.createElement("div");
            body.className = "supervisor-group-body";
            card.append(summary, body);
            first.before(card);
            ["--sort-severity", "--sort-alpha"].forEach(function (property) {
                var ranks = rows.map(function (row) { return row.style.getPropertyValue(property); }).filter(Boolean);
                if (ranks.length) card.style.setProperty(property, Math.min(...ranks));
            });
            rows.forEach(function (row) {
                body.appendChild(row);
            });
            disclosures.set(key, card);
        });
        return disclosures;
    };
    // TEST-EXTRACT-SUPERVISORGROUPS-END

    // TEST-EXTRACT-STATUSFILTER-START
    VcfUpgradePrecheckUI.installStatusFilter = function (doc, skipGroupTitle) {
        var blocking = doc.getElementById("export-filter-blockingFailures");
        var reset = doc.getElementById("show-all-statuses");
        if (!blocking || !reset) return;
        var search = doc.getElementById("report-search");
        var statuses = Array.from(doc.querySelectorAll("#tiles .export-filter-input"));
        var scopeFilters = doc.querySelectorAll("#area-tiles .export-filter-input, #domain-tiles .export-filter-input");
        var results = doc.getElementById("results");
        var rows = Array.from(results.querySelectorAll(".result-row[data-status]"));
        var supervisorGroups = results.querySelectorAll(".supervisor-group");
        var showing = results.querySelector(".results-showing");
        var skipGroup = results.querySelector(".skip-group");
        var skipCount = skipGroup && skipGroup.querySelector(".skip-group-count");
        var skipTitle = skipGroup && skipGroup.querySelector(".result-name-text");
        var searchCount = doc.getElementById("report-search-count");
        var hiddenSummary = doc.getElementById("filter-hidden-summary");
        var hiddenList = doc.getElementById("filter-hidden-summary-list");
        var hiddenText = doc.getElementById("filter-hidden-summary-text");
        var empty = doc.createElement("div");
        empty.className = "report-empty-state";
        var message = doc.createElement("p");
        message.setAttribute("role", "status");
        var recovery = doc.createElement("button");
        recovery.type = "button";
        recovery.className = "result-sort-option";
        empty.append(message, recovery);
        results.before(empty);
        var summary = doc.getElementById("status-filter-summary");
        var onlyBlocking = blocking.checked;
        var previousStatuses = statuses.map(function (input) { return input !== blocking && (onlyBlocking || input.checked); });
        function updateReportVisibility() {
            var count = 0;
            var eligible = 0;
            var skipped = [];
            var hidden = [];
            var visibleGroups = new Set();
            rows.forEach(function (row) {
                var style = doc.defaultView.getComputedStyle(row);
                if (style.getPropertyValue("--report-filtered-out")) {
                    hidden.push({ row: row, rank: Number(style.order) });
                    return;
                }
                eligible++;
                if (row.classList.contains("report-search-hidden")) return;
                count++;
                var supervisorGroup = row.closest(".supervisor-group");
                if (supervisorGroup) visibleGroups.add(supervisorGroup);
                if (skipGroup && skipGroup.contains(row)) {
                    skipped.push({ skipReasonTag: row.querySelector(".result-skip-reason")?.textContent, rank: Number(style.order) });
                }
            });
            supervisorGroups.forEach(function (group) { group.hidden = !visibleGroups.has(group); });
            var searching = search && search.value.trim();
            if (searchCount) searchCount.textContent = searching ? count + " of " + rows.length + " checks match" : "";
            if (showing) showing.textContent = "Showing " + count + " of " + rows.length + " checks";
            if (skipGroup) {
                skipGroup.hidden = skipped.length === 0;
                skipCount.textContent = skipped.length + " check" + (skipped.length === 1 ? "" : "s");
                if (skipped.length) {
                    skipped.sort(function (left, right) { return left.rank - right.rank; });
                    skipTitle.textContent = skipGroupTitle(skipped);
                }
            }
            if (hiddenSummary) {
                hiddenSummary.hidden = hidden.length === 0;
                if (!hidden.length) hiddenSummary.open = false;
                hiddenText.textContent = hidden.length + " check" + (hidden.length === 1 ? "" : "s") + " hidden by the selected tiles";
                var items = doc.createDocumentFragment();
                hidden.sort(function (left, right) { return left.rank - right.rank; }).forEach(function (entry) {
                    var item = doc.createElement("li");
                    item.textContent = entry.row.dataset.name + " (" + entry.row.dataset.status + ")";
                    items.appendChild(item);
                });
                hiddenList.replaceChildren(items);
            }
            if (summary) summary.textContent = blocking.checked ? "Showing " + count + " blocking failure" + (count === 1 ? "" : "s") : "";
            empty.hidden = count > 0;
            if (count) return;
            var text = "No findings are available for this scan.";
            if (rows.length) text = eligible ? "No findings match your search." : "No findings match the selected filters.";
            if (message.textContent !== text) message.textContent = text;
            recovery.textContent = eligible ? "Clear search" : "Reset filters";
            recovery.hidden = !rows.length;
        }
        statuses.forEach(function (input) {
            input.addEventListener("change", function () {
                if (input === blocking && blocking.checked) {
                    previousStatuses = statuses.map(function (other) { return other !== blocking && other.checked; });
                    statuses.forEach(function (other) { if (other !== blocking) other.checked = false; });
                } else if (input === blocking) {
                    statuses.forEach(function (other, index) { other.checked = previousStatuses[index]; });
                } else if (onlyBlocking) {
                    statuses.forEach(function (other) { if (other !== input) other.checked = false; });
                }
                onlyBlocking = blocking.checked;
                updateReportVisibility();
            });
        });
        scopeFilters.forEach(function (input) { input.addEventListener("change", updateReportVisibility); });
        doc.querySelectorAll('input[name="export-sort"]').forEach(function (input) {
            input.addEventListener("change", updateReportVisibility);
        });
        reset.addEventListener("click", function () {
            statuses.forEach(function (input) { input.checked = input !== blocking; });
            scopeFilters.forEach(function (input) { input.checked = true; });
            onlyBlocking = false;
            if (search && search.value) {
                search.value = "";
                search.dispatchEvent(new Event("input", { bubbles: true }));
            } else {
                updateReportVisibility();
            }
        });
        doc.addEventListener("input", function (event) {
            if (event.target === search) updateReportVisibility();
        });
        recovery.addEventListener("click", function () {
            if (recovery.textContent === "Clear search") {
                search.value = "";
                search.dispatchEvent(new Event("input", { bubbles: true }));
            } else {
                reset.click();
            }
            (search || reset).focus();
        });
        updateReportVisibility();
    };
    // TEST-EXTRACT-STATUSFILTER-END

    // TEST-EXTRACT-REPORTSEARCH-START
    // Self-contained (no VcfUpgradePrecheckUI references): export.js and the saved report's PowerShell generator embed it verbatim.
    VcfUpgradePrecheckUI.installReportSearch = function (doc) {
        var input = doc.getElementById("report-search");
        if (!input) return;
        var rows = doc.querySelectorAll("#results .result-row[data-status]");
        input.addEventListener("input", function () {
            var terms = input.value.toLowerCase().split(/\s+/).filter(Boolean);
            Array.prototype.forEach.call(rows, function (row) {
                var heading = row.querySelector(".result-name-text");
                var name = ((row.getAttribute("data-name") || "") + (heading ? " " + heading.textContent : "")).toLowerCase();
                var hidden = !terms.every(function (term) { return name.indexOf(term) !== -1; });
                row.classList.toggle("report-search-hidden", hidden);
            });
        });
    };
    // TEST-EXTRACT-REPORTSEARCH-END

    // TEST-EXTRACT-UPGRADECOPY-START
    VcfUpgradePrecheckUI.installUpgradeCopy = function (doc) {
        doc.addEventListener("click", function (event) {
            var button = event.target.closest && event.target.closest("[data-upgrade-copy]");
            if (!button) return;
            var feedback = button.parentElement.querySelector('[role="status"]');
            var text = button.getAttribute("data-upgrade-copy");
            var host = button.closest(".host-details");
            if (host && host.firstElementChild) text = host.firstElementChild.textContent.trim() + "\n" + text;
            function fallback() {
                var field = doc.createElement("textarea");
                field.className = "io-upgrade-copy-text";
                field.readOnly = true;
                field.value = text;
                field.setAttribute("aria-label", "Upgrade details to copy");
                var old = button.parentElement.querySelector("textarea");
                if (old) old.remove();
                button.parentElement.appendChild(field);
                field.focus();
                field.select();
                feedback.textContent = "Select and copy the upgrade details below.";
            }
            var clipboard = doc.defaultView && doc.defaultView.navigator.clipboard;
            if (!clipboard || !clipboard.writeText) { fallback(); return; }
            clipboard.writeText(text).then(function () {
                feedback.textContent = "Upgrade details copied.";
            }, fallback);
        });
    };
    // TEST-EXTRACT-UPGRADECOPY-END
    VcfUpgradePrecheckUI.installUpgradeCopy(document);

    // TEST-EXTRACT-EXPANDALL-START
    // Self-contained (no VcfUpgradePrecheckUI references): export.js and the saved report's PowerShell generator embed it verbatim.
    VcfUpgradePrecheckUI.installExpandAllToggle = function (doc) {
        var toggle = doc.getElementById("export-expand-all");
        if (!toggle) return;
        var label = doc.querySelector("label[for='export-expand-all']");
        function loadDetails(row) {
            var template = row.querySelector("template.result-detail-template");
            if (template) template.replaceWith(template.content);
        }
        var rows = doc.querySelectorAll("#results details.result-row[data-status]");
        var groups = doc.querySelectorAll("#results > :is(details.skip-group, details.supervisor-group)");
        doc.addEventListener("toggle", function (event) {
            var row = event.target;
            if (row.open && row.matches("#results details.result-row[data-status]")) loadDetails(row);
        }, true);
        if (doc.defaultView) doc.defaultView.addEventListener("beforeprint", function () {
            rows.forEach(loadDetails);
        });
        toggle.addEventListener("change", function () {
            if (label) label.textContent = toggle.checked ? "Collapse all" : "Expand all";
            groups.forEach(function (group) { group.open = toggle.checked; });
            rows.forEach(function (row) {
                if (toggle.checked) loadDetails(row);
                row.open = toggle.checked;
            });
        });
    };
    // TEST-EXTRACT-EXPANDALL-END

    // TEST-EXTRACT-BACKUPCHECKLINKS-START
    VcfUpgradePrecheckUI.installBackupCheckLinks = function (doc) {
        doc.addEventListener("click", function (event) {
            var link = event.target.closest && event.target.closest("a[data-backup-check]");
            if (!link || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
            var id = link.hash.slice(1);
            var row = doc.getElementById(id);
            if (!row || doc.defaultView.getComputedStyle(row).display === "none") {
                doc.getElementById("show-all-statuses")?.click();
                row = doc.getElementById(id);
            }
            if (!row) return;
            event.preventDefault();
            var summary = row.querySelector(".result-summary");
            if (row.tagName === "DETAILS") {
                var skipGroup = row.closest("details.skip-group, details.supervisor-group");
                if (skipGroup) skipGroup.open = true;
                row.open = true;
            } else if (summary.getAttribute("aria-expanded") === "false") {
                var supervisorGroup = row.closest("details.supervisor-group");
                if (supervisorGroup) supervisorGroup.open = true;
                summary.click();
            }
            summary.focus();
            row.scrollIntoView({ block: "start" });
        });
    };
    // TEST-EXTRACT-BACKUPCHECKLINKS-END
    VcfUpgradePrecheckUI.installBackupCheckLinks(document);

    // TEST-EXTRACT-INTEROPTIME-START
    VcfUpgradePrecheckUI.localizeInteropSnapshotTimes = function (doc) {
        var format = new Intl.DateTimeFormat("en-US", {
            year: "numeric", month: "long", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short"
        });
        function localize(root) {
            root.querySelectorAll(".interop-snapshot time").forEach(function (time) {
                time.textContent = format.format(new Date(time.dateTime));
            });
        }
        localize(doc);
        doc.querySelectorAll("template.result-detail-template").forEach(function (template) {
            localize(template.content);
        });
    };
    // TEST-EXTRACT-INTEROPTIME-END

    VcfUpgradePrecheckUI.networkCounts = function (summary, targets, noun, requirements) {
        summary.appendChild(VcfUpgradePrecheckUI.networkBadge(targets.length + " " + VcfUpgradePrecheckUI.countNoun(targets.length, noun) + " Total", "Skipped"));
        var compatible = targets.filter(function (target) { return VcfUpgradePrecheckUI.networkStatus(target.rows) === "Pass"; }).length;
        summary.appendChild(VcfUpgradePrecheckUI.networkBadge(compatible + " " + VcfUpgradePrecheckUI.countNoun(compatible, noun) + " Compatible", "Pass"));
        ["Fail", "Error", "Warning", "Skipped"].forEach(function (status) {
            var count = targets.filter(function (target) { return VcfUpgradePrecheckUI.networkStatus(target.rows) === status; }).length;
            if (count) {
                summary.appendChild(document.createTextNode(" "));
                summary.appendChild(VcfUpgradePrecheckUI.networkBadge(count + " " + VcfUpgradePrecheckUI.countNoun(count, noun) + " " + (requirements && status === "Fail" ? (count === 1 ? "Requires changes" : "Require changes") : requirements && status === "Error" ? "Could not verify" : status === "Skipped" ? "Unverified" : status), status));
            }
        });
    };

    VcfUpgradePrecheckUI.renderNetworkHost = function (target, key) {
        var card = VcfUpgradePrecheckUI.networkDisclosure("host-details", key);
        card.setAttribute("data-network-kind", target.kind);
        var summary = VcfUpgradePrecheckUI.el("summary", null, target.HostName);
        if (target.kind === "witness") summary.appendChild(VcfUpgradePrecheckUI.networkBadge("Witness VM", "Skipped"));
        var traffic = new Map();
        target.rows.forEach(function (row) {
            var name = row.TrafficType || "Inventory";
            var trafficKey = JSON.stringify([name, VcfUpgradePrecheckUI.networkStatus([row])]);
            if (!traffic.has(trafficKey)) traffic.set(trafficKey, []);
            traffic.get(trafficKey).push(row);
        });
        traffic.forEach(function (rows) {
            var name = rows[0].TrafficType || "Inventory";
            var status = VcfUpgradePrecheckUI.networkStatus(rows);
            var interfaces = Array.from(new Set(rows.map(function (row) { return row.Interface; }).filter(Boolean)));
            var label = name + (interfaces.length ? ": " + interfaces.join(", ") : "");
            if (status !== "Pass") label += " · " + (status === "Error" ? "Could not verify" : status === "Fail" ? "Requires changes" : status === "Skipped" ? (rows.every(function (row) { return row.Assessment === "Not applicable"; }) ? "Not applicable" : "Could not verify") : status);
            summary.appendChild(VcfUpgradePrecheckUI.networkBadge(label, status));
            var down = rows.filter(function (row) { return row.Status === "Informational"; });
            if (down.length) summary.appendChild(VcfUpgradePrecheckUI.networkBadge("Link down: " + down.map(function (row) { return row.Interface; }).join(", ") + " · Informational", "Skipped"));
        });
        card.appendChild(summary);
        var body = VcfUpgradePrecheckUI.el("div", "host-details-body");
        var applicable = target.rows.filter(function (row) { return row.Status !== "Skipped"; });
        var sharedSwitch = applicable.length && applicable.every(function (row) {
            return row.SwitchType === "vDS" && row.Switch && row.Switch === applicable[0].Switch;
        }) ? applicable[0].Switch : "";
        if (sharedSwitch) body.appendChild(VcfUpgradePrecheckUI.el("p", "network-shared-switch", "vDS: " + sharedSwitch));
        var tableRows = function (source) {
            return source.map(function (row) {
                var item = { Interface: row.Interface || "—", "Traffic Type": row.TrafficType, "Switch Type": row.SwitchType || "—" };
                if (!sharedSwitch) item.Switch = row.Switch || "—";
                item["Port Group"] = row.PortGroup || "—";
                item.Detail = row.Status === "Pass" ? "—" : row.Detail;
                item.Remediation = row.Remediation && row.Remediation !== "N/A" ? row.Remediation : "—";
                item.Status = row.Status;
                return item;
            });
        };
        var findings = target.rows.filter(function (row) { return row.Status !== "Pass"; });
        var passing = target.rows.filter(function (row) { return row.Status === "Pass"; });
        var rank = { Fail: 0, Error: 1, Warning: 2, Informational: 3, Skipped: 4 };
        findings.sort(function (a, b) { return (rank[a.Status] ?? 1) - (rank[b.Status] ?? 1); });
        if (findings.length) body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(tableRows(findings)));
        if (passing.length) {
            var passed = VcfUpgradePrecheckUI.networkDisclosure("network-passing", key + "|passing");
            passed.appendChild(VcfUpgradePrecheckUI.el("summary", null, "Show passing interfaces (" + passing.length + ")"));
            passed.appendChild(VcfUpgradePrecheckUI.renderRowsTable(tableRows(passing)));
            body.appendChild(passed);
        }
        card.appendChild(body);
        return card;
    };

    VcfUpgradePrecheckUI.renderDistributedNetworking = function (rows, resultKey) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "distributed-networking");
        var targets = new Map();
        var coverage = [];
        rows.forEach(function (row) {
            if (row.TargetType === "Witness discovery" || (row.TargetType === "Collection" && !row.Cluster)) {
                coverage.push(row);
                return;
            }
            var kind = row.TargetType === "Witness VM adapter" ? "witness" : "host";
            var key = JSON.stringify([row.Cluster, row.Host, kind]);
            if (!targets.has(key)) targets.set(key, { HostName: row.Host, ClusterName: row.Cluster, kind: kind, rows: [] });
            targets.get(key).rows.push(row);
        });
        var allTargets = Array.from(targets.values());
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.networkCounts(summary, allTargets.filter(function (target) { return target.kind === "host"; }), "Hosts", true);
        wrap.appendChild(summary);
        VcfUpgradePrecheckUI.groupHostDetailsByCluster(allTargets).forEach(function (group) {
            var key = resultKey + "|network|" + group.clusterName;
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, group.clusterName);
            VcfUpgradePrecheckUI.networkCounts(heading, group.hosts.filter(function (target) { return target.kind === "host"; }), "Hosts", true);
            var witnesses = group.hosts.filter(function (target) { return target.kind === "witness"; });
            if (witnesses.length) VcfUpgradePrecheckUI.networkCounts(heading, witnesses, "Witness VMs", true);
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            group.hosts.forEach(function (target) {
                body.appendChild(VcfUpgradePrecheckUI.renderNetworkHost(target, key + "|" + target.kind + "|" + target.HostName));
            });
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        if (coverage.length) {
            wrap.appendChild(VcfUpgradePrecheckUI.el("div", "host-summary-label", "Collection and witness coverage"));
            wrap.appendChild(VcfUpgradePrecheckUI.renderRowsTable(coverage.map(function (row) {
                return { Target: row.Host, Finding: row.TrafficType, Detail: row.Detail, Remediation: row.Remediation, Status: row.Status };
            })));
        }
        if (rows.some(function (row) { return row.Status === "Fail" || row.Status === "Error" || row.Assessment === "Could not verify"; })) {
            var guide = VcfUpgradePrecheckUI.el("details", "network-status-help");
            guide.appendChild(VcfUpgradePrecheckUI.el("summary", null, "What these statuses mean"));
            guide.appendChild(VcfUpgradePrecheckUI.el("p", null, "Requires changes: The check found a configuration issue. Follow the remediation for each affected interface, then rerun this check."));
            guide.appendChild(VcfUpgradePrecheckUI.el("p", null, "Could not verify: The check could not collect enough evidence to confirm compatibility. Resolve the reported collection issue, then rerun this check."));
            wrap.appendChild(guide);
        }
        return wrap;
    };

    VcfUpgradePrecheckUI.renderMachineCertificateFindings = function (rows, resultKey, eager) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "machine-certificate-findings");
        if (!rows.every(function (row) { return row && row.Entity && row.EntityType; })) {
            wrap.appendChild(VcfUpgradePrecheckUI.renderStatusFilteredRows(rows));
            return wrap;
        }
        var standalone = [];
        var hosts = [];
        rows.forEach(function (row) {
            var card = Object.assign({}, row, {
                HostName: row.EntityType === "VCenter" ? "vCenter · " + row.Entity : row.Entity,
                ClusterName: row.Cluster && row.Cluster !== "N/A" ? row.Cluster : "No cluster recorded"
            });
            if ("ExpiryDate" in row) card.ExpiryDate = VcfUpgradePrecheckUI.normalizeExpiryCellValue("ExpiryDate", row.ExpiryDate);
            delete card.Entity;
            delete card.Cluster;
            if (row.EntityType === "EsxHost") hosts.push(card);
            else standalone.push(card);
        });
        wrap.appendChild(VcfUpgradePrecheckUI.renderHostSummaryBar(standalone.concat(hosts), "Certificates"));
        standalone.forEach(function (card, index) {
            wrap.appendChild(VcfUpgradePrecheckUI.renderHostDetailCard(card, resultKey + "|certificate|" + index, eager));
        });
        VcfUpgradePrecheckUI.groupHostDetailsByCluster(hosts).forEach(function (group) {
            var key = resultKey + "|certificate-cluster|" + group.clusterName;
            wrap.appendChild(VcfUpgradePrecheckUI.renderClusterGroupDetails(group, resultKey, key, key, "Certificates", function (body) {
                group.hosts.forEach(function (host) {
                    body.appendChild(VcfUpgradePrecheckUI.renderHostDetailCard(host, key + "|" + host.HostName, eager));
                });
            }));
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.maintenanceLane = function (row) {
        if (row.FaultType === "PendingReboot") return "Pending reboot";
        if (row.FaultType === "EamInitialization") return "EAM initialization";
        if (row.FaultType === "EamAgentVms") return "EAM agent VMs";
        if (row.FaultType === "VpxaService") return "vpxa management agent";
        if (row.FaultType === "NtpService") return "NTP service";
        if (row.FaultType === "PasswordAgingPolicy") return "Password aging policy";
        if (row.FaultType === "HostnameSyntax") return "Hostname syntax";
        if (row.FaultType === "ManagerDnsResolution") return "Manager DNS resolution";
        if (row.FaultType !== "VsanCapacitySimulation" && !row.Mode) return "Compute evacuation";
        var mode = row.Mode || String(row.Object || "").split(" / vSAN ")[1];
        if (mode === "Full") return "vSAN full data migration";
        if (mode === "EnsureAccessibility") return "vSAN workload availability";
        return "vSAN evidence";
    };

    VcfUpgradePrecheckUI.renderVsanResyncHeadroom = function (rows, resultKey, interactive) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "vsan-resync-headroom");
        var hosts = [];
        var evidence = new Map();
        rows.forEach(function (row) {
            if (row.Topology === "Flat") {
                row = Object.assign({}, row, { Topology: "Standard vSAN cluster (Flat)" });
            }
            if (!row.HostName || row.HostName === "(cluster)") {
                var cluster = row.Cluster || "No cluster recorded";
                if (!evidence.has(cluster)) evidence.set(cluster, []);
                evidence.get(cluster).push(row);
                return;
            }
            var host = Object.assign({}, row, { ClusterName: row.Cluster });
            if (typeof host.DataToSyncGB === "number") {
                host.DataToSyncGB = host.DataToSyncGB.toLocaleString("en-US", { maximumFractionDigits: 1 });
            }
            delete host.Cluster;
            hosts.push(host);
        });
        if (interactive === false && hosts.length) {
            wrap.appendChild(VcfUpgradePrecheckUI.renderHostSummaryBar(hosts, "Hosts"));
            VcfUpgradePrecheckUI.groupHostDetailsByCluster(hosts).forEach(function (group) {
                var key = resultKey + "|headroom|" + group.clusterName;
                wrap.appendChild(VcfUpgradePrecheckUI.renderClusterGroupDetails(group, resultKey, key, key, "Hosts", function (body) {
                    group.hosts.forEach(function (host) {
                        body.appendChild(VcfUpgradePrecheckUI.renderHostDetailCard(host, key + "|" + host.HostName, true));
                    });
                }));
            });
        } else if (hosts.length) wrap.appendChild(VcfUpgradePrecheckUI.renderHostDetailCards(hosts, resultKey + "|headroom", "Hosts"));
        evidence.forEach(function (clusterRows, name) {
            var cluster = VcfUpgradePrecheckUI.networkDisclosure("host-cluster-group", resultKey + "|headroom-evidence|" + name);
            var heading = VcfUpgradePrecheckUI.el("summary", null, name + " · Cluster evidence");
            var status = VcfUpgradePrecheckUI.networkStatus(clusterRows);
            heading.appendChild(VcfUpgradePrecheckUI.networkBadge(status, status));
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(clusterRows));
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.hasMaintenanceGroups = function (result) {
        return result.checkId === "esx_maintenance_readiness" && result.rows && result.rows.length &&
            result.rows.every(function (row) { return "Host" in row && "Cluster" in row && "Object" in row; });
    };

    VcfUpgradePrecheckUI.maintenanceMethodology = function (result, resultKey) {
        var card = resultKey
            ? VcfUpgradePrecheckUI.networkDisclosure("maintenance-methodology", resultKey + "|methodology")
            : VcfUpgradePrecheckUI.el("details", "maintenance-methodology");
        card.appendChild(VcfUpgradePrecheckUI.el("summary", null, "How this check works"));
        var body = VcfUpgradePrecheckUI.el("dl");
        var remediationShownAbove = ["Fail", "Warning", "Error"].indexOf(result.status) !== -1;
        [["Information", result.information], ["Validation Criteria", result.validationCriteria],
            ["Remediation", remediationShownAbove ? null : result.remediation]].forEach(function (pair) {
            if (!pair[1]) return;
            body.appendChild(VcfUpgradePrecheckUI.el("dt", null, pair[0]));
            var description = VcfUpgradePrecheckUI.el("dd");
            description.appendChild(VcfUpgradePrecheckUI.renderTextWithLinks(pair[1]));
            body.appendChild(description);
        });
        card.appendChild(body);
        return card;
    };

    VcfUpgradePrecheckUI.maintenanceSummary = function (heading, rows) {
        var lanes = ["Compute evacuation", "vSAN full data migration", "vSAN workload availability", "vSAN evidence", "vpxa management agent", "NTP service", "Password aging policy", "Hostname syntax", "Manager DNS resolution", "EAM initialization", "EAM agent VMs", "Pending reboot"];
        var assessments = lanes.map(function (lane, index) {
            var evidence = rows.filter(function (row) { return VcfUpgradePrecheckUI.maintenanceLane(row) === lane; });
            if (!evidence.length && index > 2) return null;
            return { lane: lane, status: evidence.length ? VcfUpgradePrecheckUI.networkStatus(evidence) : "Skipped",
                assessed: evidence.length > 0,
                affected: new Set(evidence.filter(function (row) { return row.Status !== "Pass" && row.Status !== "Skipped"; }).map(function (row) { return row.Host; })).size };
        }).filter(Boolean);
        var counts = VcfUpgradePrecheckUI.el("span", "maintenance-counts");
        counts.setAttribute("aria-label", "Assessment categories");
        counts.appendChild(document.createTextNode("Categories: "));
        [["Fail", "failed"], ["Error", "error"], ["Warning", "warning"], ["Skipped", "not assessed"], ["Pass", "passed"]].forEach(function (entry) {
            var count = assessments.filter(function (assessment) { return assessment.status === entry[0]; }).length;
            if (!count) return;
            if (counts.childNodes.length > 1) counts.appendChild(document.createTextNode(" · "));
            counts.appendChild(VcfUpgradePrecheckUI.el("span", "maintenance-count " + entry[0], count + " " + entry[1] + (count > 1 && (entry[0] === "Error" || entry[0] === "Warning") ? "s" : "")));
        });
        heading.querySelector(".maintenance-cluster-heading").appendChild(counts);
        var findings = VcfUpgradePrecheckUI.el("span", "maintenance-exceptions");
        var rank = { Fail: 0, Error: 1, Warning: 2, Skipped: 3, Pass: 4 };
        assessments.sort(function (a, b) { return rank[a.status] - rank[b.status]; }).forEach(function (assessment) {
            if (assessment.status === "Pass") return;
            var finding = VcfUpgradePrecheckUI.el("span", "maintenance-exception " + assessment.status);
            var icon = VcfUpgradePrecheckUI.el("span", "maintenance-status-icon", assessment.status === "Warning" ? "⚠" : assessment.status === "Skipped" ? "○" : "✕");
            icon.setAttribute("aria-hidden", "true");
            finding.appendChild(icon);
            var label = assessment.lane + ": " + (assessment.assessed ? assessment.status : "Not assessed");
            if (assessment.affected) label += " · " + assessment.affected + " host" + (assessment.affected === 1 ? "" : "s");
            finding.appendChild(document.createTextNode(label));
            findings.appendChild(finding);
        });
        heading.appendChild(findings);
    };

    VcfUpgradePrecheckUI.renderMaintenanceVmList = function (rows, interactive) {
        var wrap = VcfUpgradePrecheckUI.el("div", "maintenance-vm-list");
        var targets = new Map();
        rows.forEach(function (row) {
            var name = row.Object || "Unknown VM/object";
            if (!targets.has(name)) targets.set(name, new Set());
            targets.get(name).add(row.Host || "Unknown host");
        });
        var tableRows = Array.from(targets.keys()).sort().map(function (name) {
            return { "VM": name, "Affected host simulations": Array.from(targets.get(name)).sort().join(", ") };
        });
        var table = VcfUpgradePrecheckUI.renderRowsTable(tableRows);
        if (interactive) {
            var input = VcfUpgradePrecheckUI.el("input");
            input.type = "search";
            input.placeholder = "VM or host name";
            var filterLabel = VcfUpgradePrecheckUI.el("label", null, "Filter listed VMs or hosts: ");
            filterLabel.appendChild(input);
            var count = VcfUpgradePrecheckUI.el("p", null, tableRows.length + " VM entries");
            input.addEventListener("input", function () {
                var query = input.value.toLowerCase();
                var visible = 0;
                Array.from(table.querySelectorAll("tr")).slice(1).forEach(function (row) {
                    row.hidden = row.textContent.toLowerCase().indexOf(query) === -1;
                    if (!row.hidden) visible++;
                });
                count.textContent = visible + " of " + tableRows.length + " VM entries";
            });
            count.setAttribute("aria-live", "polite");
            wrap.appendChild(filterLabel);
            wrap.appendChild(count);
        }
        wrap.appendChild(table);
        return wrap;
    };

    VcfUpgradePrecheckUI.renderMaintenanceIssue = function (rows, key, interactive) {
        var first = rows[0];
        var lane = VcfUpgradePrecheckUI.maintenanceLane(first);
        var isDrs = lane === "Compute evacuation" && first.FaultType === "DrsDisabledOnVm";
        var names = new Set(rows.map(function (row) { return row.Object; })).size;
        var hosts = new Set(rows.map(function (row) { return row.Host; })).size;
        var label = first.Status === "Pass" ? "Passed findings" : isDrs ? "DRS disabled (DrsDisabledOnVm)" :
            lane === "Compute evacuation" ? (first.FaultType || "Compute evacuation evidence") : lane;
        if (isDrs) label += " · " + names + " VM entries";
        label += " · " + hosts + " host" + (hosts === 1 ? "" : "s");
        var card = VcfUpgradePrecheckUI.credentialDisclosure("host-details maintenance-issue", key);
        var heading = VcfUpgradePrecheckUI.el("summary", null, label);
        heading.appendChild(VcfUpgradePrecheckUI.networkBadge(first.Status, first.Status));
        card.appendChild(heading);
        VcfUpgradePrecheckUI.appendDisclosureContent(card, function () {
            var body = VcfUpgradePrecheckUI.el("div", "host-details-body");
            if (isDrs) {
                if (first.Detail) {
                    var explanation = VcfUpgradePrecheckUI.el("p");
                    explanation.appendChild(VcfUpgradePrecheckUI.el("strong", null, "Description: "));
                    explanation.appendChild(VcfUpgradePrecheckUI.isDetailsCell(first.Detail) ? VcfUpgradePrecheckUI.renderDetailsCell(first.Detail) :
                        VcfUpgradePrecheckUI.renderTextWithLinks(String(first.Detail)));
                    body.appendChild(explanation);
                }
                var remediation = VcfUpgradePrecheckUI.el("p");
                remediation.appendChild(VcfUpgradePrecheckUI.el("strong", null, "Remediation: "));
                remediation.appendChild(document.createTextNode("Enable DRS participation for these VMs, or plan manual evacuation if the override is intentional."));
                body.appendChild(remediation);
                body.appendChild(VcfUpgradePrecheckUI.renderMaintenanceVmList(rows, interactive));
            } else {
                if (first.FaultType === "VsanCapacitySimulation" && lane === "vSAN workload availability" && first.Status === "Warning") {
                    var recommendation = VcfUpgradePrecheckUI.el("p", "maintenance-recommendation");
                    recommendation.appendChild(document.createTextNode("After you resolve blocking findings, choose "));
                    recommendation.appendChild(VcfUpgradePrecheckUI.el("strong", null, "Ensure Accessibility"));
                    recommendation.appendChild(document.createTextNode(" in the vSphere Client when entering maintenance mode if your plan allows temporary storage policy noncompliance. Take one host into maintenance at a time. Wait for vSAN to finish resynchronizing before starting the next host."));
                    body.appendChild(recommendation);
                }
                body.appendChild(VcfUpgradePrecheckUI.renderRowsTable(rows.map(function (row) {
                    var finding = { Host: row.Host };
                    if (first.Status === "Pass") finding.Assessment = VcfUpgradePrecheckUI.maintenanceLane(row);
                    else if (lane === "Compute evacuation") finding.Object = row.Object;
                    finding.Detail = row.Detail;
                    finding.Status = row.Status;
                    return finding;
                }), false, null, null, interactive));
            }
            var evidence = VcfUpgradePrecheckUI.el("details", "maintenance-source-evidence");
            evidence.appendChild(VcfUpgradePrecheckUI.el("summary", null, isDrs ? "Simulation evidence" : "Simulation metadata"));
            VcfUpgradePrecheckUI.appendDisclosureContent(evidence, function () {
            return VcfUpgradePrecheckUI.renderRowsTable(isDrs ? rows : rows.map(function (row) {
                var metadata = Object.assign({}, row);
                delete metadata.Detail;
                return metadata;
            }), false, null, null, interactive);
            }, interactive);
            body.appendChild(evidence);
            return body;
        }, interactive);
        return card;
    };

    VcfUpgradePrecheckUI.renderMaintenanceReadiness = function (rows, resultKey, interactive) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "maintenance-readiness");
        var clusters = new Map();
        rows.forEach(function (row) {
            var name = row.Cluster || "No cluster recorded";
            if (!clusters.has(name)) clusters.set(name, []);
            clusters.get(name).push(row);
        });
        wrap.appendChild(VcfUpgradePrecheckUI.el("p", null, "Expand a cluster, then a category, to see affected VMs, hosts, and simulation results."));
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.networkCounts(summary, Array.from(clusters.values()).map(function (clusterRows) { return { rows: clusterRows }; }), "Clusters");
        wrap.appendChild(summary);
        Array.from(clusters.keys()).sort(function (a, b) {
            var rank = { Fail: 0, Error: 1, Warning: 2, Skipped: 3, Pass: 4 };
            return rank[VcfUpgradePrecheckUI.networkStatus(clusters.get(a))] - rank[VcfUpgradePrecheckUI.networkStatus(clusters.get(b))] || a.localeCompare(b);
        }).forEach(function (name) {
            var clusterRows = clusters.get(name);
            var key = resultKey + "|maintenance|" + name;
            var cluster = VcfUpgradePrecheckUI.credentialDisclosure("host-cluster-group maintenance-cluster", key);
            cluster.setAttribute("data-chip-key", VcfUpgradePrecheckUI.hostStatusBadgeClass(VcfUpgradePrecheckUI.networkStatus(clusterRows)).split(" ")[1]);
            var count = new Set(clusterRows.map(function (row) { return row.Host; })).size;
            var heading = VcfUpgradePrecheckUI.el("summary");
            var title = VcfUpgradePrecheckUI.el("span", "maintenance-cluster-heading");
            title.appendChild(VcfUpgradePrecheckUI.el("span", "maintenance-cluster-name", name + " · " + count + " host" + (count === 1 ? "" : "s")));
            heading.appendChild(title);
            VcfUpgradePrecheckUI.maintenanceSummary(heading, clusterRows);
            cluster.appendChild(heading);
            VcfUpgradePrecheckUI.appendDisclosureContent(cluster, function () {
                var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
                var issues = new Map();
                clusterRows.forEach(function (row) {
                    var groupKey = row.Status === "Pass" ? "Passed findings" : JSON.stringify([
                        VcfUpgradePrecheckUI.maintenanceLane(row), row.FaultType, row.Status,
                        row.FaultType === "VsanCapacitySimulation" ? "" : row.Detail
                    ]);
                    if (!issues.has(groupKey)) issues.set(groupKey, []);
                    issues.get(groupKey).push(row);
                });
                Array.from(issues.keys()).sort(function (a, b) {
                    var rank = { Fail: 0, Error: 1, Warning: 2, Skipped: 3, Pass: 4 };
                    return (rank[issues.get(a)[0].Status] || 0) - (rank[issues.get(b)[0].Status] || 0) || a.localeCompare(b);
                }).forEach(function (issueKey) {
                    body.appendChild(VcfUpgradePrecheckUI.renderMaintenanceIssue(issues.get(issueKey), key + "|" + issueKey, interactive));
                });
                return body;
            }, interactive);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.credentialCounts = function (summary, hosts) {
        summary.appendChild(VcfUpgradePrecheckUI.networkBadge(hosts.length + " " + VcfUpgradePrecheckUI.countNoun(hosts.length, "Hosts") + " Total", "Skipped"));
        [["Pass", "Valid"], ["Fail", "Failed"], ["Error", "Error"], ["Warning", "Warning"], ["Skipped", "Skipped"]].forEach(function (entry) {
            var count = hosts.filter(function (host) { return VcfUpgradePrecheckUI.networkStatus(host.rows) === entry[0]; }).length;
            if (count) summary.appendChild(VcfUpgradePrecheckUI.networkBadge(count + " " + VcfUpgradePrecheckUI.countNoun(count, "Hosts") + " " + entry[1], entry[0]));
        });
    };

    VcfUpgradePrecheckUI.credentialDisclosure = function (className, key) {
        return VcfUpgradePrecheckUI.networkDisclosure(className, key);
    };

    VcfUpgradePrecheckUI.renderStoredCredentialValidity = function (rows, resultKey) {
        if (!rows || !rows.length) return null;
        var wrap = VcfUpgradePrecheckUI.el("div", "stored-credential-validity");
        var targets = new Map();
        rows.forEach(function (row) {
            var key = JSON.stringify([row.Cluster || "", row.HostId ? "id:" + row.HostId : "name:" + (row.Host || "")]);
            if (!targets.has(key)) targets.set(key, { HostName: row.Host || "Unknown host", HostId: row.HostId, ClusterName: row.Cluster, rows: [] });
            targets.get(key).rows.push(row);
        });
        var hosts = Array.from(targets.values());
        var summary = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", "Summary"));
        VcfUpgradePrecheckUI.credentialCounts(summary, hosts);
        wrap.appendChild(summary);
        VcfUpgradePrecheckUI.groupHostDetailsByCluster(hosts).forEach(function (group) {
            var key = resultKey + "|credential|" + group.clusterName;
            var cluster = VcfUpgradePrecheckUI.credentialDisclosure("host-cluster-group", key);
            var heading = VcfUpgradePrecheckUI.el("summary", null, group.clusterName);
            VcfUpgradePrecheckUI.credentialCounts(heading, group.hosts);
            cluster.appendChild(heading);
            var body = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
            group.hosts.forEach(function (host) {
                var card = VcfUpgradePrecheckUI.credentialDisclosure("host-details", key + "|" + (host.HostId || host.HostName));
                var hostSummary = VcfUpgradePrecheckUI.el("summary", null, host.HostName);
                var status = VcfUpgradePrecheckUI.networkStatus(host.rows);
                var authentication = host.rows.every(function (row) { return row.Authentication === "Authenticated"; }) ? "Authenticated" :
                    host.rows.some(function (row) { return row.Authentication === "Rejected"; }) ? "Rejected" :
                    host.rows.some(function (row) { return row.Authentication === "Unknown"; }) ? "Unknown" : null;
                var label = authentication === "Authenticated" ? "Root credential valid" : authentication === "Rejected" ? "Root credential rejected" :
                    authentication === "Unknown" ? "Credential validity unknown" : status === "Pass" ? "Root credential valid" : "Credential check: " + status;
                var credentialStatus = authentication === "Authenticated" ? "Pass" : authentication === "Unknown" ? "Skipped" : status;
                hostSummary.appendChild(VcfUpgradePrecheckUI.networkBadge(label, credentialStatus));
                var closed = host.rows.every(function (row) { return row.SessionClosed === true; });
                var unclosed = host.rows.some(function (row) { return row.SessionClosed === false; });
                hostSummary.appendChild(VcfUpgradePrecheckUI.networkBadge(closed ? "Session closed" : unclosed ? "Session not closed" : "Session cleanup unverified", closed ? "Pass" : unclosed ? "Error" : "Skipped"));
                card.appendChild(hostSummary);
                var hostBody = VcfUpgradePrecheckUI.el("div", "host-details-body");
                hostBody.appendChild(VcfUpgradePrecheckUI.renderRowsTable(host.rows.map(function (row) {
                    return { Account: row.Account, "Session Closed": row.SessionClosed === true ? "Yes" : row.SessionClosed === false ? "No" : "Unverified", Detail: row.Detail, Status: row.Status };
                })));
                card.appendChild(hostBody);
                body.appendChild(card);
            });
            cluster.appendChild(body);
            wrap.appendChild(cluster);
        });
        return wrap;
    };

    VcfUpgradePrecheckUI.hostCountNoun = function (label) {
        if (["Certificates", "Components", "Disks", "VMs"].includes(label)) return label;
        return /Nodes$/i.test(label || "") ? "Nodes" : "Hosts";
    };

    VcfUpgradePrecheckUI.hostDetailStatusLabel = function (status, noun) {
        return noun === "VMs" && status === "Fail" ? "Critical" : status;
    };

    VcfUpgradePrecheckUI.hostSummaryChips = function (hostDetails, label) {
        var noun = VcfUpgradePrecheckUI.hostCountNoun(label);
        var chips = [];
        var seen = {};
        function add(key, count, suffix, merge) {
            if (!count) return;
            var text = count + " " + VcfUpgradePrecheckUI.countNoun(count, noun) + " " + suffix;
            if (seen[key]) {
                if (merge) seen[key].text += " / " + text;
                return;
            }
            seen[key] = { key: key, text: text };
            chips.push(seen[key]);
        }
        var cpuCounts = VcfUpgradePrecheckUI.clusterCpuStatusCounts(hostDetails);
        ["compatible", "deprecated", "unsupported"].forEach(function (status) {
            add(status, cpuCounts[status], status === "unsupported" ? "Incompatible" : status.charAt(0).toUpperCase() + status.slice(1));
        });
        var statusCounts = VcfUpgradePrecheckUI.clusterHostStatusCounts(hostDetails);
        ["Pass", "Warning", "Fail", "Error", "Skipped", "Informational"].forEach(function (status) {
            add(VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS[status].split(" ")[1], statusCounts[status], VcfUpgradePrecheckUI.hostDetailStatusLabel(status, noun));
        });
        var hclHosts = {};
        hostDetails.forEach(function (host) {
            var counts = VcfUpgradePrecheckUI.hostHclStatusCounts(host);
            var hostKeys = {};
            Object.keys(counts).forEach(function (status) {
                if (!counts[status]) return;
                hostKeys[VcfUpgradePrecheckUI.HCL_SEVERITY_KEY[status]] = true;
            });
            Object.keys(hostKeys).forEach(function (key) {
                hclHosts[key] = (hclHosts[key] || 0) + 1;
            });
        });
        [["compatible", "HCL Compatible"], ["deprecated", "HCL Warning"], ["unsupported", "HCL Incompatible"], ["neutral", "HCL Unknown"]].forEach(function (entry) {
            add(entry[0], hclHosts[entry[0]], entry[1], true);
        });
        return chips;
    };

    VcfUpgradePrecheckUI.renderHostSummaryBar = function (hostDetails, label) {
        var summaryBar = VcfUpgradePrecheckUI.el("div", "host-summary-bar");
        summaryBar.appendChild(VcfUpgradePrecheckUI.el("span", "host-summary-label", label));
        summaryBar.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", hostDetails.length + " " + VcfUpgradePrecheckUI.countNoun(hostDetails.length, VcfUpgradePrecheckUI.hostCountNoun(label)) + " Total"));
        VcfUpgradePrecheckUI.hostSummaryChips(hostDetails, label).forEach(function (chip) {
            summaryBar.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge " + chip.key, chip.text));
        });
        return summaryBar;
    }

    VcfUpgradePrecheckUI.groupVersionLabels = function (hosts) {
        if (!hosts.some(function (host) { return host.InstalledVersion !== undefined; })) return [];
        var seen = {};
        var labels = [];
        hosts.forEach(function (host) {
            var label = "Version " + (host.InstalledVersion || "unknown");
            if (!seen[label]) {
                seen[label] = true;
                labels.push(label);
            }
        });
        return labels.sort(function (a, b) { return a.localeCompare(b); });
    }

    VcfUpgradePrecheckUI.renderClusterGroupDetails = function (group, resultKey, clusterKey, hostKeyPrefix, hostDetailsLabel, renderMembers) {
        var clusterDetails = document.createElement("details");
        clusterDetails.className = "host-cluster-group";
        clusterDetails.open = !!VcfUpgradePrecheckUI.expandedHostKeys[clusterKey];
        clusterDetails.addEventListener("toggle", function () {
            if (clusterDetails.open) {
                VcfUpgradePrecheckUI.expandedHostKeys[clusterKey] = true;
            } else {
                delete VcfUpgradePrecheckUI.expandedHostKeys[clusterKey];
            }
        });
        var summary = VcfUpgradePrecheckUI.el("summary", null, group.clusterName);
        var cpuCounts = VcfUpgradePrecheckUI.clusterCpuStatusCounts(group.hosts);
        VcfUpgradePrecheckUI.groupVersionLabels(group.hosts).forEach(function (label) {
            summary.appendChild(document.createTextNode(" "));
            summary.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", label));
        });
        summary.appendChild(document.createTextNode(" "));
        summary.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", group.hosts.length + " " + VcfUpgradePrecheckUI.countNoun(group.hosts.length, VcfUpgradePrecheckUI.hostCountNoun(hostDetailsLabel)) + " Total"));
        VcfUpgradePrecheckUI.hclStatusBadgeEntries(VcfUpgradePrecheckUI.clusterHclStatusCounts(group.hosts)).forEach(function (entry) {
            summary.appendChild(document.createTextNode(" "));
            var clusterHclBadge = VcfUpgradePrecheckUI.el("span", "hcl-status-badge " + entry.status + " " + VcfUpgradePrecheckUI.HCL_SEVERITY_KEY[entry.status], entry.label);
            if (entry.tooltip) clusterHclBadge.setAttribute("data-tooltip", entry.tooltip);
            summary.appendChild(clusterHclBadge);
        });
        ["compatible", "deprecated", "unsupported"].forEach(function (status) {
            if (!cpuCounts[status]) return;
            summary.appendChild(document.createTextNode(" "));
            var label = status === "unsupported" ? "Incompatible" : status.charAt(0).toUpperCase() + status.slice(1);
            summary.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge " + status, String(cpuCounts[status]) + " " + VcfUpgradePrecheckUI.countNoun(cpuCounts[status], "Hosts") + " " + label));
        });
        var statusCounts = VcfUpgradePrecheckUI.clusterHostStatusCounts(group.hosts);
        ["Pass", "Warning", "Fail", "Error", "Skipped", "Informational"].forEach(function (status) {
            if (!statusCounts[status]) return;
            summary.appendChild(document.createTextNode(" "));
            summary.appendChild(VcfUpgradePrecheckUI.el("span", VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS[status], statusCounts[status] + " " + VcfUpgradePrecheckUI.hostDetailStatusLabel(status, hostDetailsLabel)));
        });
        clusterDetails.appendChild(summary);

        var clusterBody = VcfUpgradePrecheckUI.el("div", "host-cluster-body");
        if (renderMembers) renderMembers(clusterBody);
        else group.hosts.forEach(function (host) {
            var hostKey = hostKeyPrefix + "|" + (host["VM ID"] || host.HostId || host.HostName);
            clusterBody.appendChild(VcfUpgradePrecheckUI.renderHostDetailCard(host, hostKey));
        });
        clusterDetails.appendChild(clusterBody);
        return clusterDetails;
    }

    VcfUpgradePrecheckUI.groupHostDetailsByType = function (hostDetails) {
        var types = {};
        var order = [];
        hostDetails.forEach(function (host) {
            var typeName = host.GroupName || VcfUpgradePrecheckUI.UNGROUPED_CLUSTER_LABEL;
            if (!types[typeName]) {
                types[typeName] = [];
                order.push(typeName);
            }
            types[typeName].push(host);
        });
        order.sort(function (a, b) { return a.localeCompare(b); });
        return order.map(function (typeName) { return { typeName: typeName, hosts: types[typeName] }; });
    }

    VcfUpgradePrecheckUI.renderTypeGroupDetails = function (typeGroup, resultKey, hostDetailsLabel) {
        var typeKey = resultKey + "|type|" + typeGroup.typeName;
        var group = { clusterName: typeGroup.typeName, hosts: typeGroup.hosts.slice().sort(function (a, b) { return String(a.HostName).localeCompare(String(b.HostName)); }) };
        var hasClusters = typeGroup.hosts.some(function (host) { return host.ClusterName; });
        if (!hasClusters) return VcfUpgradePrecheckUI.renderClusterGroupDetails(group, resultKey, typeKey, typeKey, hostDetailsLabel);
        return VcfUpgradePrecheckUI.renderClusterGroupDetails(group, resultKey, typeKey, typeKey, hostDetailsLabel, function (typeBody) {
            VcfUpgradePrecheckUI.groupHostDetailsByCluster(typeGroup.hosts).forEach(function (clusterGroup) {
                typeBody.appendChild(VcfUpgradePrecheckUI.renderClusterGroupDetails(clusterGroup, resultKey, typeKey + "|cluster|" + clusterGroup.key, typeKey + "|" + clusterGroup.key, hostDetailsLabel));
            });
        });
    }

    VcfUpgradePrecheckUI.renderHostDetailCards = function (hostDetails, resultKey, hostDetailsLabel) {
        if (!hostDetails || !hostDetails.length) return null;
        var wrap = document.createDocumentFragment();
        wrap.appendChild(VcfUpgradePrecheckUI.renderHostSummaryBar(hostDetails, hostDetailsLabel));

        var metaSummary = VcfUpgradePrecheckUI.renderVsanHclDeviceMetaSummary(hostDetails);
        if (metaSummary) wrap.appendChild(metaSummary);

        var cpuCompatSummary = VcfUpgradePrecheckUI.renderCpuCompatibilitySummary(hostDetails);
        if (cpuCompatSummary) wrap.appendChild(cpuCompatSummary);

        if (hostDetailsLabel !== "Disks" && hostDetails.some(function (host) { return host.GroupName; })) {
            VcfUpgradePrecheckUI.groupHostDetailsByType(hostDetails).forEach(function (typeGroup) {
                wrap.appendChild(VcfUpgradePrecheckUI.renderTypeGroupDetails(typeGroup, resultKey, hostDetailsLabel));
            });
        } else {
            VcfUpgradePrecheckUI.groupHostDetailsByCluster(hostDetails, hostDetailsLabel).forEach(function (group) {
                wrap.appendChild(VcfUpgradePrecheckUI.renderClusterGroupDetails(group, resultKey, resultKey + "|cluster|" + group.key, resultKey + "|" + group.key, hostDetailsLabel));
            });
        }

        return wrap;
    }

    VcfUpgradePrecheckUI.hostStatusCountsBadgesHtml = function (counts, noun) {
        return ["Pass", "Warning", "Fail", "Error", "Skipped", "Informational"].map(function (status) {
            if (!counts[status]) return "";
            return " <span class=\"" + VcfUpgradePrecheckUI.CLUSTER_STATUS_BADGE_CLASS[status] + "\">" + counts[status] + " " + VcfUpgradePrecheckUI.hostDetailStatusLabel(status, noun) + "</span>";
        }).join("");
    }

    // Static-HTML-string equivalent of the hcl-status-badge loops in renderHostDetailCard /
    // renderHostDetailCards, used by the export/email report path (hostDetailsToHtml), which
    // builds markup as strings instead of DOM nodes. Reads its badge list from
    // hclStatusBadgeEntries, the same source those DOM loops read from, so this can't drift from
    // the live view again the way it did before (see that function's comment).
    // TEST-EXTRACT-HCLSTATUSBADGESHTML-START (see Tests/vcf-upgrade-precheck-ui.hcl-status-badges-html.test.js -
    // keep this marker in sync if hclStatusCountsBadgesHtml moves or is renamed)
    VcfUpgradePrecheckUI.hclStatusCountsBadgesHtml = function (counts) {
        return VcfUpgradePrecheckUI.hclStatusBadgeEntries(counts).map(function (entry) {
            var tooltipAttr = entry.tooltip ? " data-tooltip=\"" + VcfUpgradePrecheckUI.escapeHtml(entry.tooltip) + "\"" : "";
            return " <span class=\"hcl-status-badge " + entry.status + " " + VcfUpgradePrecheckUI.HCL_SEVERITY_KEY[entry.status] + "\"" + tooltipAttr + ">" + entry.label + "</span>";
        }).join("");
    }
    // TEST-EXTRACT-HCLSTATUSBADGESHTML-END

    VcfUpgradePrecheckUI.hostDetailCardToHtml = function (host) {
        var fields = VcfUpgradePrecheckUI.splitHostDetailFields(host);
        var summaryRows = fields.summaryFields.map(function (pair) {
            var cell = VcfUpgradePrecheckUI.renderHostDetailSummaryCell(pair[0], pair[1], host);
            var label = pair[2] || VcfUpgradePrecheckUI.hostDetailFieldLabel(pair[0], host);
            return "<tr><th>" + VcfUpgradePrecheckUI.escapeHtml(label) + "</th>" + cell.outerHTML + "</tr>";
        }).join("");
        var arrayHtml = fields.arrayFields.map(function (pair) {
            var subTable = VcfUpgradePrecheckUI.rowsToHtml(pair[1]);
            if (!subTable) return "";
            var openAttr = VcfUpgradePrecheckUI.COLLAPSED_HOST_DETAIL_FIELDS[pair[0]] ? "" : " open";
            return "<details class=\"host-detail-field\"" + openAttr + "><summary>" + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.hostDetailFieldLabel(pair[0])) + "</summary>" + subTable + "</details>";
        }).join("");
        var statusLabel = VcfUpgradePrecheckUI.hostDetailStatusLabel(host.Status, host["VM ID"] ? "VMs" : "");
        var statusBadgeHtml = host.Status ? "<span class=\"" + VcfUpgradePrecheckUI.hostStatusBadgeClass(host.Status) + "\">" + VcfUpgradePrecheckUI.escapeHtml(statusLabel) + "</span>" : "";
        var cpuStatus = VcfUpgradePrecheckUI.hostCpuStatus(host);
        var cpuBadgeHtml = cpuStatus ? "<span class=\"cpu-status-badge " + cpuStatus + "\">" + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.CPU_STATUS_LABEL[cpuStatus]) + "</span>" : "";
        var hclBadgeHtml = VcfUpgradePrecheckUI.hclStatusCountsBadgesHtml(VcfUpgradePrecheckUI.hostHclStatusCounts(host));
        var biosComparison = VcfUpgradePrecheckUI.renderBiosCertificationComparison(host.BiosCertificationComparison);
        var comparisonHtml = biosComparison ? biosComparison.outerHTML : "";
        var adapterAttr = Array.isArray(host["Flagged adapters"]) ? ' data-adapter-types="' +
            VcfUpgradePrecheckUI.escapeHtml(host["Flagged adapters"].map(function (row) { return row["Adapter Type"]; }).join("|")) + '"' : "";
        return "<details class=\"host-details\"" + adapterAttr + "><summary>" + VcfUpgradePrecheckUI.escapeHtml(host.HostName) + statusBadgeHtml + cpuBadgeHtml + hclBadgeHtml + "</summary>" +
            "<div class=\"host-details-body\"><table class=\"host-detail-summary\">" + summaryRows + "</table>" + comparisonHtml + arrayHtml + "</div></details>";
    }

    VcfUpgradePrecheckUI.clusterGroupToHtml = function (group, hostDetailsLabel, bodyHtml) {
        var hostCountLabel = group.hosts.length + " " + VcfUpgradePrecheckUI.countNoun(group.hosts.length, VcfUpgradePrecheckUI.hostCountNoun(hostDetailsLabel)) + " Total";
        var hostsHtml = bodyHtml !== undefined ? bodyHtml : group.hosts.map(VcfUpgradePrecheckUI.hostDetailCardToHtml).join("");
        var cpuCounts = VcfUpgradePrecheckUI.clusterCpuStatusCounts(group.hosts);
        var versionBadgesHtml = VcfUpgradePrecheckUI.groupVersionLabels(group.hosts).map(function (label) {
            return "<span class=\"cluster-badge neutral\">" + VcfUpgradePrecheckUI.escapeHtml(label) + "</span> ";
        }).join("");
        var totalBadgeHtml = versionBadgesHtml + "<span class=\"cluster-badge neutral" + "\">" + VcfUpgradePrecheckUI.escapeHtml(hostCountLabel) + "</span>";
        var hclBadgesHtml = VcfUpgradePrecheckUI.hclStatusCountsBadgesHtml(VcfUpgradePrecheckUI.clusterHclStatusCounts(group.hosts));
        var cpuBadgesHtml = VcfUpgradePrecheckUI.cpuStatusBadgesHtml(cpuCounts);
        var statusBadgeHtml = VcfUpgradePrecheckUI.hostStatusCountsBadgesHtml(VcfUpgradePrecheckUI.clusterHostStatusCounts(group.hosts), hostDetailsLabel);
        return "<details class=\"host-cluster-group\"><summary>" + VcfUpgradePrecheckUI.escapeHtml(group.clusterName) +
            " " + totalBadgeHtml + hclBadgesHtml + cpuBadgesHtml + statusBadgeHtml + "</summary>" +
            "<div class=\"host-cluster-body\">" + hostsHtml + "</div></details>";
    }

    VcfUpgradePrecheckUI.hostDetailsToHtml = function (hostDetails, hostDetailsLabel) {
        if (!hostDetails || !hostDetails.length) return "";
        var summaryBarHtml = VcfUpgradePrecheckUI.renderHostSummaryBar(hostDetails, hostDetailsLabel || "Summary").outerHTML;
        var metaSummary = VcfUpgradePrecheckUI.renderVsanHclDeviceMetaSummary(hostDetails);
        if (metaSummary) summaryBarHtml += Array.from(metaSummary.children, function (section) { return section.outerHTML; }).join("");
        if (hostDetailsLabel !== "Disks" && hostDetails.some(function (host) { return host.GroupName; })) {
            return summaryBarHtml + VcfUpgradePrecheckUI.groupHostDetailsByType(hostDetails).map(function (typeGroup) {
                var hasClusters = typeGroup.hosts.some(function (host) { return host.ClusterName; });
                var inner = hasClusters
                    ? VcfUpgradePrecheckUI.groupHostDetailsByCluster(typeGroup.hosts).map(function (group) { return VcfUpgradePrecheckUI.clusterGroupToHtml(group, hostDetailsLabel); }).join("")
                    : typeGroup.hosts.slice().sort(function (a, b) { return String(a.HostName).localeCompare(String(b.HostName)); }).map(VcfUpgradePrecheckUI.hostDetailCardToHtml).join("");
                return VcfUpgradePrecheckUI.clusterGroupToHtml({ clusterName: typeGroup.typeName, hosts: typeGroup.hosts }, hostDetailsLabel, inner);
            }).join("");
        }
        return summaryBarHtml + VcfUpgradePrecheckUI.groupHostDetailsByCluster(hostDetails, hostDetailsLabel).map(function (group) {
            return VcfUpgradePrecheckUI.clusterGroupToHtml(group, hostDetailsLabel);
        }).join("");
    }


})();
