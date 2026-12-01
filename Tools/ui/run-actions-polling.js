"use strict";

(function () {
    // ---- Run Check / Discover Workload Domains actions + live log/queue polling ----

    function setExtensionTestStage(stage, status) {
        if (typeof VcfUpgradePrecheckUI.setExtensionTestStage === "function") VcfUpgradePrecheckUI.setExtensionTestStage(stage, status);
    }

    function setLauncherError(message) {
        var errorEl = document.getElementById("launcher-error");
        if (message) {
            errorEl.textContent = "";
            var textNode = document.createTextNode(message);
            errorEl.appendChild(textNode);

            // Add Force Clear button if the error is about a stuck run
            if (message.includes("already in progress") || message.includes("holding the run lock")) {
                var button = document.createElement("button");
                button.type = "button";
                button.textContent = "Force Clear";
                button.style.marginLeft = "12px";
                button.style.padding = "4px 8px";
                button.style.fontSize = "14px";
                button.style.backgroundColor = "var(--fail)";
                button.style.color = "white";
                button.style.border = "none";
                button.style.borderRadius = "var(--radius-sm)";
                button.style.cursor = "pointer";
                button.addEventListener("click", function () {
                    button.disabled = true;
                    button.textContent = "Clearing...";
                    VcfUpgradePrecheckUI.postJson("/api/run/force-clear", {})
                        .then(function () {
                            setLauncherError("Run state cleared. You can now start a new scan.");
                            setTimeout(function () {
                                setLauncherError(null);
                            }, 3000);
                        })
                        .catch(function (err) {
                            button.disabled = false;
                            button.textContent = "Force Clear";
                            setLauncherError("Force clear failed: " + err.message);
                        });
                });
                errorEl.appendChild(document.createTextNode(" "));
                errorEl.appendChild(button);
            }
            errorEl.style.display = "block";
        } else {
            errorEl.textContent = "";
            errorEl.style.display = "none";
        }
    }

    VcfUpgradePrecheckUI.setRunningState = function (running) {
        var button = document.getElementById("health-check-button");
        var statusBox = document.getElementById("launcher-status-box");
        document.getElementById("run-scan-section").classList.toggle("scan-running", running);
        button.classList.toggle("running", running);
        button.textContent = running ? (runCancelPending ? "Cancelling..." : "Cancel") : VcfUpgradePrecheckUI.selectedChecksRunLabel;
        if (running) {
            button.disabled = false;
            document.getElementById("scan-launch-actions").classList.remove("hidden");
            document.getElementById("scan-environment-required").textContent = "";
        }
        document.getElementById("recommended-scan-action").classList.toggle("hidden", running);
        document.getElementById("selected-scan-hint").classList.toggle("hidden", running);
        document.getElementById("run-recommended-scan-button").classList.toggle("hidden", running);
        document.getElementById("customize-checks-link").classList.toggle("hidden", running);
        button.classList.add("secondary");
        if (!running && VcfUpgradePrecheckUI.refreshScanActionPriority) VcfUpgradePrecheckUI.refreshScanActionPriority();
        if (running) {
            document.getElementById("scan-report-summary").classList.add("hidden");
            document.getElementById("scan-reports-link").classList.add("hidden");
            document.getElementById("environment-report-header").classList.add("hidden");
            document.getElementById("report-selection-status").textContent = "";
            document.getElementById("discover-workload-domains-button").disabled = true;
            // Collapsed, not hidden - matches the live-log-wrap pattern below so the
            // checklist stays reachable after the run without cluttering the progress view.
            document.getElementById("checks-card").classList.add("collapsed");
            document.getElementById("checks-card-toggle").setAttribute("aria-expanded", "false");
            document.getElementById("customize-checks-link").setAttribute("aria-expanded", "false");
            document.getElementById("checks-card").classList.add("hidden");
        } else {
            document.getElementById("checks-card").classList.remove("hidden");
            VcfUpgradePrecheckUI.refreshDiscoverButtonState();
        }
        statusBox.classList.toggle("hidden", !running);
        var coverage = document.getElementById("launcher-check-coverage");
        coverage.open = false;
        coverage.classList.add("hidden");
        document.getElementById("launcher-check-count-summary").textContent = "";
        document.getElementById("launcher-check-count-summary").classList.add("hidden");
        document.getElementById("sticky-progress-bar").classList.toggle("hidden", !running);
        // The credential-entry fields are only useful before a run starts - once checks are
        // actually executing they just take up screen real estate above the live progress/log.
        document.getElementById("run-scan-select-row").classList.toggle("hidden", running);
        document.getElementById("run-scan-environment-list").classList.toggle("hidden", running);
        document.querySelector(".rerun-issues-field").classList.toggle("hidden", running);
        document.getElementById("domain-field").classList.toggle("hidden", running);
        VcfUpgradePrecheckUI.updateDomainControlsVisibility();
        if (!running) {
            VcfUpgradePrecheckUI.previousRunByEnvironment = {};
            VcfUpgradePrecheckUI.skippedHostChecksByEnvironment = {};
            VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
            document.getElementById("queue-strip").classList.add("hidden");
            // Collapsed, not hidden - the log stays reachable so the user can expand it
            // again to review what happened during the run.
            document.getElementById("live-log-wrap").classList.add("collapsed");
        }
    }

    // TEST-EXTRACT-QUEUESTRIP-START (see Tests/vcf-upgrade-precheck-ui.queue-strip.test.js - evaluated verbatim)
    VcfUpgradePrecheckUI.isSingleDomainScan = function (item) {
        if (!item) return false;
        var count = item.checkCounts && item.checkCounts.domainCount;
        if (Number.isInteger(count) && count >= 0) return count === 1;
        return (item.domains || []).filter(function (domain) { return domain.kind !== "shared"; }).length === 1;
    };

    VcfUpgradePrecheckUI.checkRunSummary = function (item) {
        var counts = item && item.checkCounts;
        if (!counts || ![counts.uniqueChecks, counts.environmentChecks, counts.domainCount].every(function (value) {
            return Number.isInteger(value) && value >= 0;
        })) return "";
        var unique = counts.uniqueChecks + (counts.uniqueChecks === 1 ? " unique check" : " unique checks");
        if (counts.domainCount <= 1) return unique + (counts.uniqueChecks === 1 ? " runs" : " run") + " once for the environment.";
        var domains = "each of the " + counts.domainCount + " domains";
        if (Number.isInteger(counts.checksPerDomain) && counts.checksPerDomain >= 0) {
            if (counts.environmentChecks === 0) return unique + " run separately in " + domains + ".";
            return unique + ": " + counts.environmentChecks + " run once for the environment, and " + counts.checksPerDomain + " run separately in " + domains + ".";
        }
        return unique + " across " + counts.domainCount + " domains. " + counts.environmentChecks + " run once for the environment; other checks run where applicable.";
    };

    VcfUpgradePrecheckUI.renderQueueStrip = function (queue) {
        var strip = document.getElementById("queue-strip");
        strip.innerHTML = "";
        if (!queue || queue.length === 0) {
            strip.classList.add("hidden");
            return;
        }
        strip.classList.remove("hidden");
        queue.forEach(function (item) {
            var row = VcfUpgradePrecheckUI.el("div", "queue-item");
            row.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-status " + item.status,
                item.status === "pending" ? "Queued" : item.status));
            row.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-name", item.name));
            var preparing = item.status === "running" && item.completedChecks === 0 && !(item.domains || []).some(function (domain) { return domain.status === "running"; });
            row.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-progress", preparing ? "Preparing..." : item.completedChecks + "/" + item.totalChecks + " check runs"));
            strip.appendChild(row);
            if (VcfUpgradePrecheckUI.isSingleDomainScan(item)) return;
            (item.domains || []).forEach(function (domain) {
                var domainRow = VcfUpgradePrecheckUI.el("div", "queue-item queue-domain");
                domainRow.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-status queue-domain-status " + domain.status, domain.status));
                var shared = domain.kind === "shared";
                var vcenters = (domain.vCenterFqdns || []).join(", ");
                var name = shared ? (!domain.name || domain.name === "Environment-wide checks" ? "Shared checks" : domain.name)
                    : (vcenters && vcenters !== domain.name ? domain.name + " (vCenter: " + vcenters + ")" : domain.name);
                var nameElement = VcfUpgradePrecheckUI.el("span", "queue-item-name", name);
                if (shared) nameElement.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-scope", " · Runs once"));
                domainRow.appendChild(nameElement);
                var detail = domain.status === "completed" ? "Results available" : domain.completedChecks + "/" + domain.totalChecks + " checks";
                domainRow.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-progress", detail));
                strip.appendChild(domainRow);
            });
        });
    }
    // TEST-EXTRACT-QUEUESTRIP-END

    function appendLiveLog(text) {
        if (!text) return;
        VcfUpgradePrecheckUI.liveLogRawText = VcfUpgradePrecheckUI.appendLogText(VcfUpgradePrecheckUI.liveLogRawText, text);
        VcfUpgradePrecheckUI.renderFilteredLiveLog();
        // pollLog()'s fetch is async and can resolve after pollOnce has already called
        // setRunningState(false) for this same tick (run just completed) - without this guard,
        // that late response re-shows a stale live-log-wrap that never gets hidden again until
        // the next run's own setRunningState(true), so it sits on screen alongside the next
        // run's credential-check panel.
        if (VcfUpgradePrecheckUI.isRunning) {
            document.getElementById("live-log-wrap").classList.remove("hidden");
        }
    }

    var logPollInFlight = false;
    var runEpoch = 0;

    function pollLog() {
        if (logPollInFlight) return;
        logPollInFlight = true;
        var epoch = runEpoch;
        VcfUpgradePrecheckUI.fetchJson("/api/run/log?since=" + VcfUpgradePrecheckUI.logOffset).then(function (data) {
            if (epoch !== runEpoch) return;
            VcfUpgradePrecheckUI.logOffset = data.offset || VcfUpgradePrecheckUI.logOffset;
            appendLiveLog(data.text);
        }).catch(function () { /* log tail is best-effort - never blocks the status poll */ }).finally(function () {
            logPollInFlight = false;
        });
    }

    var currentCheckName = null;
    var currentCheckStartTime = null;
    var pollInFlight = false;
    var statusUnavailable = false;

    function latestLogSubProgress() {
        var lines = (VcfUpgradePrecheckUI.liveLogRawText || "").split('\n');
        for (var i = lines.length - 1; i >= 0; i--) {
            if (/\[\d+\/\d+\]\s+Running\s|\[STATUS\]/.test(lines[i])) return null;
            var match = lines[i].match(/\[INFO\]\s+(?:\[[A-Za-z0-9_.-]+\]\s+)?Progress: (vCenter [^:]+: \d+\/\d+ .+?|\d+ hosts out of \d+ hosts scanned|\d+ of \d+ .+?)(?: \(last: (.*?)\))?(?:, estimated (\d+ ms|\d+(?:h|m|s)(?: \d+[ms])*) remaining)?\s*$/);
            if (match) {
                var scoped = match[1].match(/^vCenter ([^:]+): (\d+)\/(\d+) (hosts|vSAN hosts) scanned$/);
                return {
                    vCenter: scoped ? "vCenter: " + scoped[1] : "",
                    lastHost: scoped && match[2] ? "Last host scanned: " + match[2] : "",
                    text: scoped ? (scoped[4] === "vSAN hosts" ? "vSAN hosts scanned: " : "Hosts scanned: ") + scoped[2] + " of " + scoped[3]
                        : match[1] + (match[2] ? " (" + (match[1].indexOf("vCenter ") === 0 ? "last: " : "") + match[2] + ")" : ""),
                    estimate: match[3] ? "About " + match[3] + " remaining for this check" : ""
                };
            }
        }
        return null;
    }

    function pollOnce() {
        if (pollInFlight) return;
        pollInFlight = true;
        var statusRequestFailed = false;
        return VcfUpgradePrecheckUI.fetchJson("/api/run/status", true).catch(function (err) {
            statusRequestFailed = true;
            throw err;
        }).then(function (status) {
            if (statusUnavailable) {
                setLauncherError(null);
                statusUnavailable = false;
            }
            VcfUpgradePrecheckUI.lastQueue = status.queue || [];
            if (status.running && !VcfUpgradePrecheckUI.isRunning) {
                VcfUpgradePrecheckUI.isRunning = true;
                VcfUpgradePrecheckUI.setRunningState(true);
            }
            VcfUpgradePrecheckUI.renderQueueStrip(VcfUpgradePrecheckUI.lastQueue);
            pollLog();

            var reports = VcfUpgradePrecheckUI.lastQueue.filter(VcfUpgradePrecheckUI.hasScanReport);
            var selectedReport = reports.find(function (item) { return item.environmentId === VcfUpgradePrecheckUI.reportEnvironmentId; });
            var viewingEnvironmentId = VcfUpgradePrecheckUI.reportEnvironmentId;
            if (status.running) {
                var liveReport = selectedReport ||
                    reports.find(function (item) { return item.environmentId === status.currentEnvironmentId; }) || reports[0];
                viewingEnvironmentId = liveReport ? liveReport.environmentId : status.currentEnvironmentId;
                if (viewingEnvironmentId !== VcfUpgradePrecheckUI.reportEnvironmentId) {
                    VcfUpgradePrecheckUI.clearReportForNewScan();
                    VcfUpgradePrecheckUI.reportEnvironmentId = viewingEnvironmentId;
                }
            }
            var viewingRunningEnvironment = !viewingEnvironmentId || viewingEnvironmentId === status.currentEnvironmentId;
            var viewingItem = VcfUpgradePrecheckUI.lastQueue.find(function (item) { return item.environmentId === viewingEnvironmentId; });
            var recovery = status.running && viewingRunningEnvironment && viewingItem ? viewingItem.recovery : null;
            var activeRecovery = recovery && ["pausing", "retrying"].includes(recovery.phase) ? recovery : null;
            if (JSON.stringify(activeRecovery) !== JSON.stringify(VcfUpgradePrecheckUI.activeRunRecovery || null)) {
                VcfUpgradePrecheckUI.reportCacheKey = null;
            }
            VcfUpgradePrecheckUI.activeRunRecovery = activeRecovery;
            var recoveryBanner = document.getElementById("run-recovery-banner");
            if (recoveryBanner) {
                var recoveryText = "";
                if (recovery) {
                    var checks = Object.values(VcfUpgradePrecheckUI.checksByArea || {}).flat();
                    var checkName = (checks.find(function (check) { return check.id === recovery.checkId; }) || {}).displayName || recovery.checkId;
                    if (recovery.phase === "exhausted") {
                        recoveryText = "Automatic retry exhausted for " + checkName + ". Completed evidence is retained; remaining hosts could not be assessed.";
                    } else if (recovery.phase === "unavailable") {
                        recoveryText = "Automatic recovery cannot retry " + checkName + " within the remaining recovery limits. Completed evidence is retained; remaining hosts could not be assessed.";
                    } else {
                        recoveryText = (recovery.phase === "pausing" ? "Automatic retry pending" : "Automatically retrying") +
                            " for " + checkName + (recovery.reason === "memory" ? " after memory pressure. " : " after an interruption. ") +
                            "Completed host evidence is retained. Earlier Error results for this attempt are provisional until retry finishes. " +
                            "Retry " + recovery.attempt + " of " + recovery.maxAttempts + ".";
                    }
                }
                recoveryBanner.textContent = recoveryText;
                recoveryBanner.classList.toggle("hidden", !recoveryText);
            }
            var reportLoad = status.running
                ? VcfUpgradePrecheckUI.loadRun(viewingEnvironmentId, (viewingItem && viewingItem.runId) || (viewingRunningEnvironment ? status.runId : null),
                    viewingRunningEnvironment, viewingItem && viewingItem.reportVersion).then(VcfUpgradePrecheckUI.renderEnvironmentReports)
                : Promise.resolve();
            if (status.running && !reports.length && !VcfUpgradePrecheckUI.currentReport) {
                VcfUpgradePrecheckUI.renderEnvironmentReports();
            }

            var runningItem = VcfUpgradePrecheckUI.lastQueue.find(function (item) { return item.environmentId === status.currentEnvironmentId; });
            var completed = runningItem ? runningItem.completedChecks : 0;
            var total = runningItem ? runningItem.totalChecks : status.totalChecks || completed;
            var statusText;
            if (status.running) {
                var elapsedMs = Date.now() - VcfUpgradePrecheckUI.runStartTime;
                var elapsedTime = VcfUpgradePrecheckUI.formatElapsedTime(elapsedMs);

                // Extract currently running check (or, before the check loop starts, the current
                // startup activity - "[STATUS] ..." lines emitted while connecting to SDDC Manager,
                // resolving the check list, etc.) from the log. Reads the raw, unfiltered buffer
                // (not the displayed box) since these lines are INFO-level and would otherwise be
                // invisible whenever the WARNING display filter is active. Scanning from the most
                // recent line means once real "[N/M] Running ..." lines appear they naturally take
                // over from the startup status lines, since they're always more recent.
                if (VcfUpgradePrecheckUI.liveLogRawText) {
                    var logLines = VcfUpgradePrecheckUI.liveLogRawText.split('\n');
                    for (var i = logLines.length - 1; i >= 0; i--) {
                        var match = logLines[i].match(/\[\d+\/\d+\]\s+Running\s+(.+?)\.\.\./);
                        var statusMatch = match ? null : logLines[i].match(/\[STATUS\]\s+(.+?)\.\.\./);
                        if (match || statusMatch) {
                            var newCheckName = match ? match[1] : statusMatch[1];
                            if (newCheckName !== currentCheckName) {
                                currentCheckName = newCheckName;
                                currentCheckStartTime = Date.now();
                            }
                            break;
                        }
                    }
                }

                var progressText;
                var preparing = completed === 0 && !(runningItem && (runningItem.domains || []).some(function (domain) { return domain.status === "running"; }));
                if (preparing) {
                    progressText = "Preparing environment...";
                } else {
                    progressText = completed + " of " + total + (total === 1 ? " check run complete" : " check runs complete");
                    if (runningItem) { progressText += " (" + runningItem.name + ")"; }
                }
                document.getElementById("launcher-progress-text").textContent = progressText;
                var countSummary = VcfUpgradePrecheckUI.checkRunSummary(runningItem);
                var countSummaryElement = document.getElementById("launcher-check-count-summary");
                countSummaryElement.textContent = countSummary;
                countSummaryElement.classList.toggle("hidden", !countSummary);
                document.getElementById("launcher-check-coverage").classList.toggle("hidden", !countSummary);
                document.getElementById("launcher-elapsed-text").textContent = "Elapsed: " + elapsedTime;

                var progressPercent = total > 0 ? Math.min(100, (completed / total) * 100) : 0;
                document.getElementById("launcher-progress-fill").style.width = progressPercent + "%";

                var currentCheckElement = document.getElementById("launcher-current-check");
                var stickyText = document.getElementById("sticky-progress-bar-text");
                if (currentCheckName) {
                    var checkElapsedMs = Date.now() - currentCheckStartTime;
                    var checkElapsedTime = VcfUpgradePrecheckUI.formatElapsedTime(checkElapsedMs);
                    currentCheckElement.textContent = "Current: " + currentCheckName + " (" + checkElapsedTime + ")";
                    stickyText.textContent = "Running: " + currentCheckName + " (" + checkElapsedTime + ")";
                } else {
                    currentCheckElement.textContent = "";
                    stickyText.textContent = "Running checks...";
                }
                if (activeRecovery) {
                    currentCheckElement.textContent = recovery.phase === "pausing" ? "Preparing automatic retry; completed work is retained" : "Automatic retry in progress; completed work is retained";
                    stickyText.textContent = currentCheckElement.textContent;
                }
                var stickyCountText;
                if (preparing) {
                    stickyCountText = "preparing...";
                } else {
                    stickyCountText = completed > total ? completed + " result(s)" : completed + "/" + total;
                }
                document.getElementById("sticky-progress-bar-count").textContent = stickyCountText;

                var subProgressElement = document.getElementById("launcher-sub-progress");
                var estimateElement = document.getElementById("launcher-sub-progress-estimate");
                var subProgress = runningItem ? runningItem.subProgress : null;
                var showVCenter = !VcfUpgradePrecheckUI.isSingleDomainScan(runningItem);
                var subProgressText = "";
                var estimateText = "";
                var vCenterText = "";
                var lastHostText = "";
                if (subProgress && subProgress.total > 0) {
                    var unit = subProgress.unit || "hosts";
                    var scoped = !!subProgress.vCenterFqdn;
                    if (scoped && (unit === "hosts" || unit === "vSAN hosts")) {
                        if (showVCenter) { vCenterText = "vCenter: " + subProgress.vCenterFqdn; }
                        subProgressText = (unit === "vSAN hosts" ? "vSAN hosts scanned: " : "Hosts scanned: ") + subProgress.current + " of " + subProgress.total;
                        if (subProgress.label) { lastHostText = "Last host scanned: " + subProgress.label; }
                    } else {
                        subProgressText = unit === "hosts"
                            ? (subProgress.current + " hosts out of " + subProgress.total + " hosts scanned")
                            : (subProgress.current + "/" + subProgress.total + " " + unit);
                        if (scoped && showVCenter) { subProgressText = "vCenter " + subProgress.vCenterFqdn + ": " + subProgressText; }
                        if (subProgress.label) { subProgressText += " (" + (scoped ? "last: " : "") + subProgress.label + ")"; }
                    }
                    if (typeof subProgress.etaSeconds === "number" && subProgress.etaSeconds >= 0) {
                        estimateText = "About " + VcfUpgradePrecheckUI.formatElapsedTime(subProgress.etaSeconds * 1000) + " remaining for this check";
                    }
                } else {
                    var logProgress = latestLogSubProgress();
                    if (logProgress) {
                        subProgressText = showVCenter ? logProgress.text : logProgress.text.replace(/^vCenter [^:]+: /, "");
                        estimateText = logProgress.estimate;
                        if (showVCenter) { vCenterText = logProgress.vCenter; }
                        lastHostText = logProgress.lastHost;
                    }
                }
                subProgressElement.textContent = subProgressText;
                estimateElement.textContent = estimateText;
                document.getElementById("launcher-sub-progress-vcenter").textContent = vCenterText;
                document.getElementById("launcher-sub-progress-last-host").textContent = lastHostText;
            } else {
                if (Number.isFinite(status.elapsedMs) && status.elapsedMs >= 0) {
                    VcfUpgradePrecheckUI.finalRunTime = VcfUpgradePrecheckUI.formatElapsedTime(status.elapsedMs);
                } else if (VcfUpgradePrecheckUI.runStartTime) {
                    VcfUpgradePrecheckUI.finalRunTime = VcfUpgradePrecheckUI.formatElapsedTime(Date.now() - VcfUpgradePrecheckUI.runStartTime);
                }
                var failedItems = VcfUpgradePrecheckUI.lastQueue.filter(function (item) { return item.status === "failed"; });
                if (failedItems.length > 0) {
                    // A "failed" queue item means the launcher subprocess itself crashed/exited
                    // non-zero (e.g. an unhandled file-lock error) partway through - whatever
                    // report exists is only a partial flush from before the crash, not a complete
                    // run. Confirmed live: without this, the headline text said "Run complete"
                    // regardless, and the only failure signal was a small queue-strip chip easy to
                    // miss, so a crashed run looked identical to a clean one at a glance.
                    var failedNames = failedItems.map(function (item) { return item.name; }).join(", ");
                    var failureReasons = failedItems.filter(function (item) { return item.failureReason; })
                        .map(function (item) { return item.name + ": " + item.failureReason; }).join(" ");
                    var failedChecks = failedItems.map(function (item) {
                        return item.name + ": " + VcfUpgradePrecheckUI.processFailureCheckText(item.crashedCheckIds);
                    }).join(" ");
                    document.getElementById("launcher-progress-text").textContent = "Run failed - did not complete";
                    setLauncherError("Scan interrupted for " + failedNames + ". " + failedChecks + " " + failureReasons +
                        " " + VcfUpgradePrecheckUI.processFailureGuidance);
                    VcfUpgradePrecheckUI.showErrorNotification("The scan did not complete for: " + failedNames + ". " +
                        failedChecks + " " +
                        (failureReasons ? "Reason - " + failureReasons + " " : "") +
                        VcfUpgradePrecheckUI.processFailureGuidance, true);
                } else if (VcfUpgradePrecheckUI.lastQueue.some(function (item) { return (item.crashedCheckIds || []).length > 0; })) {
                    document.getElementById("launcher-progress-text").textContent = "Run finished with unassessed checks";
                    var recoveredChecks = VcfUpgradePrecheckUI.lastQueue.filter(function (item) {
                        return (item.crashedCheckIds || []).length > 0;
                    }).map(function (item) {
                        return item.name + ": " + VcfUpgradePrecheckUI.processFailureCheckText(item.crashedCheckIds);
                    }).join(" ");
                    setLauncherError("The scan continued after a PowerShell process failure. " + recoveredChecks + " " +
                        VcfUpgradePrecheckUI.processFailureGuidance);
                } else {
                    document.getElementById("launcher-progress-text").textContent = "Run complete";
                }
                document.getElementById("launcher-elapsed-text").textContent = VcfUpgradePrecheckUI.finalRunTime ? ("Total execution time: " + VcfUpgradePrecheckUI.finalRunTime) : "";
                document.getElementById("launcher-progress-fill").style.width = "100%";
                document.getElementById("launcher-current-check").textContent = "";
                document.getElementById("launcher-sub-progress").textContent = "";
                document.getElementById("launcher-sub-progress-estimate").textContent = "";
                document.getElementById("launcher-sub-progress-vcenter").textContent = "";
                document.getElementById("launcher-sub-progress-last-host").textContent = "";
            }

            if (!status.running) {
                VcfUpgradePrecheckUI.isRunning = false;
                clearInterval(VcfUpgradePrecheckUI.pollTimer);
                VcfUpgradePrecheckUI.pollTimer = null;
                clearInterval(VcfUpgradePrecheckUI.runElapsedTimer);
                VcfUpgradePrecheckUI.runElapsedTimer = null;
                VcfUpgradePrecheckUI.setRunningState(false);
                var reportItems = VcfUpgradePrecheckUI.lastQueue;
                var finalItem = selectedReport || reports[reports.length - 1] || reportItems[reportItems.length - 1];
                var finalEnvironmentId = finalItem ? finalItem.environmentId : null;
                var reportUnavailable = reportItems.length > 1 && reports.length === 0;
                if (reportItems.length > 1 && (reportUnavailable || finalEnvironmentId !== VcfUpgradePrecheckUI.reportEnvironmentId)) {
                    VcfUpgradePrecheckUI.clearReport();
                }
                VcfUpgradePrecheckUI.reportEnvironmentId = finalEnvironmentId;
                var finalRunId = finalItem && finalItem.runId;
                if (!finalRunId && VcfUpgradePrecheckUI.reportEnvironmentId === status.currentEnvironmentId) finalRunId = status.runId;
                if (reportUnavailable) {
                    VcfUpgradePrecheckUI.reportLoadRequest = null;
                    document.getElementById("report-selection-status").textContent = "Report unavailable for " + finalItem.name + ".";
                } else {
                    reportLoad = VcfUpgradePrecheckUI.loadRun(VcfUpgradePrecheckUI.reportEnvironmentId, finalRunId)
                        .then(VcfUpgradePrecheckUI.renderEnvironmentReports);
                }
                VcfUpgradePrecheckUI.renderEnvironmentReports();
                VcfUpgradePrecheckUI.renderScanReportSummary();
                VcfUpgradePrecheckUI.loadEnvironments();
            }
            return reportLoad;
        }).catch(function (err) {
            // A transient blip here shouldn't stop polling - the next tick (2s later) retries on
            // its own rather than surfacing every missed poll as a user-facing error.
            console.error("Status poll failed:", err.message);
            if (statusRequestFailed) {
                statusUnavailable = true;
                setLauncherError("Cannot refresh scan status. The scan may still be running. Retrying automatically.");
                document.getElementById("launcher-progress-text").textContent = "Scan status unknown — reconnecting...";
            } else {
                VcfUpgradePrecheckUI.showErrorNotification("Server error: " + err.message);
            }
        }).finally(function () {
            pollInFlight = false;
        });
    }

    function startPolling() {
        if (VcfUpgradePrecheckUI.pollTimer) clearInterval(VcfUpgradePrecheckUI.pollTimer);
        VcfUpgradePrecheckUI.runStartTime = Date.now();
        VcfUpgradePrecheckUI.reportEnvironmentId = null;
        VcfUpgradePrecheckUI.finalRunTime = null;
        currentCheckName = null;
        currentCheckStartTime = null;
        VcfUpgradePrecheckUI.pollTimer = setInterval(pollOnce, 2000);
        pollOnce();
    }

    // Reattach the poll loop to a run that is already in progress (e.g. a page-load resume,
    // or a rejected "already in progress" second Run Check click) without touching
    // runStartTime/liveLogRawText/logOffset - those belong to the run that's actually active,
    // and resetting them here would re-base its elapsed clock or blank its live log.
    VcfUpgradePrecheckUI.resumePolling = function () {
        if (VcfUpgradePrecheckUI.pollTimer) return;
        VcfUpgradePrecheckUI.pollTimer = setInterval(pollOnce, 2000);
        pollOnce();
    }

    var credentialCheckRunning = false;
    var credentialCheckCancelRequested = false;
    var credentialCheckWasCancelled = false;
    var credentialCheckAbortController = null;
    var credentialLogOffset = 0;
    var credentialLogGeneration = 0;
    var credentialLogInFlight = null;
    var credentialElapsedTimer = null;
    var credentialStartTime = null;

    // Signature of the environment ids Discover Workload Domains last succeeded against - null
    // means "not yet discovered, or the environment selection has moved since". Lets the button
    // gray out once discovery has already run for the current selection, instead of inviting a
    // redundant re-authentication every time the user revisits this section.
    VcfUpgradePrecheckUI.discoveredDomainsSignature = null;

    function environmentSelectionSignature() {
        return Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"))
            .map(function (checkbox) { return checkbox.value; })
            .sort()
            .join(",");
    }

    VcfUpgradePrecheckUI.refreshDiscoverButtonState = function () {
        var testButton = document.getElementById("discover-workload-domains-button");
        if (credentialCheckRunning || VcfUpgradePrecheckUI.isRunning) return;
        var signature = environmentSelectionSignature();
        var noneSelected = signature === "";
        var alreadyDiscovered = VcfUpgradePrecheckUI.discoveredDomainsSignature !== null &&
            VcfUpgradePrecheckUI.discoveredDomainsSignature === signature;
        testButton.disabled = !VcfUpgradePrecheckUI.initialLoadComplete ||
            VcfUpgradePrecheckUI.environments.length === 0 || alreadyDiscovered;
        testButton.title = alreadyDiscovered
            ? "Workload domains already discovered for the selected environment(s). Change the environment selection to re-discover."
            : "Optional: verify credentials and choose which workload domains to scan.";
        refreshEnvironmentGatedButtons(noneSelected);
        if (VcfUpgradePrecheckUI.environments.length > 0 && noneSelected) {
            testButton.disabled = true;
            testButton.title = NO_ENVIRONMENT_SELECTED_TITLE;
        }
    }

    var NO_ENVIRONMENT_SELECTED_TITLE = "Select at least one environment first.";

    function setCredentialValidationLock(active) {
        var checksCard = document.getElementById("checks-card");
        document.getElementById("run-recommended-scan-button").disabled = active;
        document.getElementById("customize-checks-link").disabled = active;
        if (active) {
            checksCard.classList.add("collapsed");
        }
        checksCard.classList.toggle("hidden", active);
        document.querySelector(".rerun-issues-field").classList.toggle("hidden", active || VcfUpgradePrecheckUI.isRunning);
    }

    function cancelCredentialCheck() {
        credentialCheckCancelRequested = true;
        if (credentialCheckAbortController) {
            credentialCheckAbortController.abort();
        }
    }

    function refreshEnvironmentGatedButtons(noneSelected) {
        document.getElementById("scan-launch-actions").classList.toggle("hidden", noneSelected);
        var hint = document.getElementById("scan-environment-required");
        var message = noneSelected && VcfUpgradePrecheckUI.environments.length > 0
            ? "Select an environment above to run a scan."
            : "";
        if (hint.textContent !== message) hint.textContent = message;
        ["run-recommended-scan-button", "health-check-button", "customize-checks-link"].forEach(function (id) {
            var button = document.getElementById(id);
            if (!button.dataset.readyTitle) button.dataset.readyTitle = button.title;
            button.disabled = noneSelected || !VcfUpgradePrecheckUI.initialLoadComplete;
            button.title = noneSelected ? NO_ENVIRONMENT_SELECTED_TITLE : button.dataset.readyTitle;
        });
    }

    var CREDENTIAL_STATUS_LABELS = { pending: "Pending", checking: "Checking…", success: "Authenticated", failed: "Failed" };
    var CREDENTIAL_STATUS_ICONS = { pending: "–", success: "✓", failed: "✗" };

    function fmtElapsedDuration(totalSeconds) {
        var minutes = Math.floor(totalSeconds / 60);
        var seconds = totalSeconds % 60;
        return minutes > 0 ? (minutes + "m " + seconds + "s") : (seconds + "s");
    }

    function startCredentialElapsedTimer() {
        stopCredentialElapsedTimer();
        credentialStartTime = Date.now();
        var badge = document.getElementById("credential-check-elapsed");
        badge.textContent = "0s elapsed";
        credentialElapsedTimer = setInterval(function () {
            badge.textContent = fmtElapsedDuration(Math.round((Date.now() - credentialStartTime) / 1000)) + " elapsed";
        }, 1000);
    }

    function stopCredentialElapsedTimer() {
        if (credentialElapsedTimer) {
            clearInterval(credentialElapsedTimer);
            credentialElapsedTimer = null;
        }
    }

    function hideCredentialCheckPanel() {
        stopCredentialElapsedTimer();
        document.getElementById("credential-check-panel").classList.add("hidden");
    }

    // TEST-EXTRACT-REJECTEDCREDENTIAL-START
    var REJECTED_CREDENTIAL_PATTERN = /invalid|login failed|40[13]|incorrect|rejected|locked|password|credential/i;
    var VCF9_PHASE_PATTERN = /^(SDDC Manager|VCF Operations|VCF Fleet Manager) \((.+)\)$/;
    var COMPONENT_AUTH_PATTERN = /^(.+) Authentication \((.+)\)$/;
    function rejectedCredentialTarget(phase) {
        if (!phase || phase.status !== "fail") return null;
        var error = phase.error || "";
        var rootCredential = /^Aria Appliance Root Credential \((.+)\)$/.exec(phase.name);
        if (rootCredential) {
            var failures = [];
            var pattern = /Guest OS login failed for (.+?)(?: \(([^)]+)\))? in vCenter "([^"]+)"/g;
            var match;
            while ((match = pattern.exec(error)) !== null) {
                failures.push({ component: match[1], vmName: match[2] || "", vCenterFqdn: match[3] });
            }
            return failures.length ? { selector: ".rs-aria-vcenter-root-password", failures: failures } : null;
        }
        if (!REJECTED_CREDENTIAL_PATTERN.test(error)) return null;
        if (/^(SDDC Manager|vCenter) Root Authentication\b/.test(phase.name)) return { selector: ".rs-root-password" };
        if (/^(SDDC Manager|vCenter) Authentication\b/.test(phase.name)) return { selector: ".rs-password" };
        if (/^NSX Manager Authentication\b/.test(phase.name)) return { selector: ".rs-nsx-password" };
        var vcf9Root = /^SDDC Manager Root \((.+)\)$/.exec(phase.name);
        if (vcf9Root) return { selector: ".rs-vcf9-root-password", fqdn: vcf9Root[1] };
        var vcf9 = VCF9_PHASE_PATTERN.exec(phase.name);
        if (vcf9) return { selector: ".rs-vcf9-password", fqdn: vcf9[2] };
        var component = COMPONENT_AUTH_PATTERN.exec(phase.name);
        if (component) return { selector: ".rs-integration-password", component: component[1], fqdn: component[2] };
        return null;
    }
    function sameFqdn(a, b) {
        return String(a || "").toLowerCase() === String(b || "").toLowerCase();
    }
    function targetMatchesInput(target, input, environment, displayNameOf) {
        var integrations = (environment && environment.integrations) || [];
        if (target.selector === ".rs-vcf9-password" || target.selector === ".rs-vcf9-root-password") return sameFqdn(input.dataset.fqdn, target.fqdn);
        if (target.selector === ".rs-integration-password") {
            var integration = integrations[Number(input.dataset.integrationIndex)];
            if (!integration || displayNameOf(integration.type) !== target.component) return false;
            var endpoints = integration.endpoints || [];
            if (input.dataset.endpointIndex !== undefined) endpoints = [endpoints[Number(input.dataset.endpointIndex)]];
            return endpoints.some(function (endpoint) { return endpoint && sameFqdn(endpoint.fqdn, target.fqdn); });
        }
        if (target.selector === ".rs-aria-vcenter-root-password") {
            var rootIntegration = integrations[Number(input.dataset.integrationIndices)];
            if (!rootIntegration) return false;
            var rootEndpoints = rootIntegration.endpoints || [];
            if (input.dataset.endpointIndex !== undefined) rootEndpoints = [rootEndpoints[Number(input.dataset.endpointIndex)]];
            return target.failures.some(function (failure) {
                if (displayNameOf(rootIntegration.type) !== failure.component) return false;
                if (input.dataset.vmName && !sameFqdn(input.dataset.vmName, failure.vmName)) return false;
                return rootEndpoints.some(function (endpoint) {
                    if (!endpoint) return false;
                    var configuredFqdn = ariaVCenterFqdnFor(rootIntegration, endpoint);
                    var usesDiscoveredVCenter = environment.environmentType === "VCF5" &&
                        sameFqdn(configuredFqdn, "@management-vcenter") && Boolean(failure.vmName);
                    if (!usesDiscoveredVCenter && !sameFqdn(configuredFqdn, failure.vCenterFqdn)) return false;
                    return !failure.vmName || (endpoint.vmNames || []).some(function (name) { return sameFqdn(name, failure.vmName); });
                });
            });
        }
        return true;
    }
    // TEST-EXTRACT-REJECTEDCREDENTIAL-END

    VcfUpgradePrecheckUI.clearRejectedCredentialInput = function (input) {
        if (!input.classList.contains("input-rejected")) return;
        input.classList.remove("input-rejected");
        input.removeAttribute("aria-invalid");
        input.removeAttribute("title");
    };

    function clearRejectedCredentialInputs() {
        Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list .input-rejected")).forEach(VcfUpgradePrecheckUI.clearRejectedCredentialInput);
    }

    function markRejectedCredentialInput(step, phase) {
        var target = rejectedCredentialTarget(phase);
        if (!target || !step.item || !step.item.environmentId) return;
        var row = document.querySelector('#run-scan-environment-list .run-scan-env-row[data-environment-id="' + step.item.environmentId + '"]');
        if (!row) return;
        var environment = VcfUpgradePrecheckUI.environments.filter(function (env) { return env.id === step.item.environmentId; })[0];
        Array.prototype.slice.call(row.querySelectorAll(target.selector)).forEach(function (input) {
            if (!targetMatchesInput(target, input, environment, VcfUpgradePrecheckUI.integrationTypeDisplayName)) return;
            input.classList.add("input-rejected");
            input.setAttribute("aria-invalid", "true");
            input.title = phase.error;
        });
    }

    function renderCredentialCheckItems(steps) {
        var container = document.getElementById("credential-check-items");
        container.innerHTML = "";
        steps.forEach(function (step) {
            var hasPhases = step.phases && Array.isArray(step.phases) && step.phases.length > 0;

            if (hasPhases) {
                // Render phase-based view
                var envGroup = VcfUpgradePrecheckUI.el("div", "credential-check-group");
                var envHeader = VcfUpgradePrecheckUI.el("div", "credential-check-env-name", step.label);
                envGroup.appendChild(envHeader);

                var phaseList = VcfUpgradePrecheckUI.el("div", "credential-check-phases");
                step.phases.forEach(function (phase) {
                    var phaseRow = VcfUpgradePrecheckUI.el("div", "credential-check-phase pi-" + phase.status);
                    var iconSpan = VcfUpgradePrecheckUI.el("span", "pi-icon");

                    // Show spinning icon only if phase is pending AND step is still checking
                    var isPhaseComplete = phase.status === "pass" || phase.status === "fail";
                    var isStepComplete = step.status === "success" || step.status === "failed";

                    if (!isPhaseComplete && !isStepComplete) {
                        iconSpan.appendChild(VcfUpgradePrecheckUI.el("span", "spin", "↻"));
                    } else {
                        var statusMap = { pass: "✓", fail: "✗", skipped: "–", pending: "–" };
                        var icon = statusMap[phase.status] || "–";
                        iconSpan.textContent = icon;
                    }

                    markRejectedCredentialInput(step, phase);
                    phaseRow.appendChild(iconSpan);
                    phaseRow.appendChild(VcfUpgradePrecheckUI.el("span", "pi-label", phase.name));

                    if (phase.error) {
                        phaseRow.appendChild(VcfUpgradePrecheckUI.el("span", "pi-status", phase.error));
                    }

                    phaseList.appendChild(phaseRow);
                });

                envGroup.appendChild(phaseList);
                var hasPhaseError = step.phases.some(function (phase) { return phase.status === "fail" && phase.error; });
                if (step.status === "failed" && step.detail && !hasPhaseError) {
                    envGroup.appendChild(VcfUpgradePrecheckUI.el("div", "credential-check-step-error", step.detail));
                }
                container.appendChild(envGroup);
            } else {
                // Render simple row view (fallback for old format or when phases unavailable)
                var row = VcfUpgradePrecheckUI.el("div", "progress-item pi-" + step.status);
                var iconSpan = VcfUpgradePrecheckUI.el("span", "pi-icon");
                if (step.status === "checking") {
                    iconSpan.appendChild(VcfUpgradePrecheckUI.el("span", "spin", "↻"));
                } else {
                    iconSpan.textContent = CREDENTIAL_STATUS_ICONS[step.status] || "–";
                }
                row.appendChild(iconSpan);
                row.appendChild(VcfUpgradePrecheckUI.el("span", "pi-label", step.label));
                var statusText = step.detail || CREDENTIAL_STATUS_LABELS[step.status] || "Validating...";
                row.appendChild(VcfUpgradePrecheckUI.el("span", "pi-status", statusText));
                container.appendChild(row);
            }
        });
    }

    function appendCredentialLog(text) {
        if (!text) return;
        document.getElementById("live-log-wrap").classList.remove("hidden");
        VcfUpgradePrecheckUI.liveLogRawText = VcfUpgradePrecheckUI.appendLogText(VcfUpgradePrecheckUI.liveLogRawText, text);
        VcfUpgradePrecheckUI.renderFilteredLiveLog();
    }

    function pollCredentialLog() {
        if (credentialLogInFlight) return credentialLogInFlight;
        var generation = credentialLogGeneration;
        var request = VcfUpgradePrecheckUI.fetchJson("/api/validate-credentials/log?since=" + credentialLogOffset).then(function (data) {
            if (generation !== credentialLogGeneration) return;
            if (typeof data.offset === "number") credentialLogOffset = data.offset;
            appendCredentialLog(data.text);
        }).catch(function () { /* log tail is best-effort - never blocks the credential check itself */ });
        credentialLogInFlight = request.finally(function () {
            if (generation === credentialLogGeneration) credentialLogInFlight = null;
        });
        return credentialLogInFlight;
    }

    // TEST-EXTRACT-MERGECREDENTIALPHASES-START
    function mergeCredentialPhases(clientPhases, serverPhases, fqdn) {
        var merged = clientPhases.map(function (clientPhase) {
            return { name: clientPhase.name, status: clientPhase.status, error: clientPhase.error || null };
        });
        var qualifiedNames = new Map([
            ["Network Reachability", "SDDC Manager Network Reachability (" + fqdn + ")"],
            ["SDDC Manager Network Reachability", "SDDC Manager Network Reachability (" + fqdn + ")"],
            ["SDDC Manager Authentication", "SDDC Manager Authentication (" + fqdn + ")"],
            ["VMware Tools Status", "VMware Tools Status on " + fqdn],
            ["SDDC Manager Root Authentication", "SDDC Manager Root Authentication (" + fqdn + ")"]
        ]);
        var claimed = new Set();
        serverPhases.forEach(function (serverPhase) {
            var target = merged.findIndex(function (phase, index) {
                return phase.name === serverPhase.name && !claimed.has(index);
            });
            if (target === -1 && qualifiedNames.has(serverPhase.name)) {
                var qualifiedName = qualifiedNames.get(serverPhase.name);
                target = merged.findIndex(function (phase, index) {
                    return phase.name === qualifiedName && !claimed.has(index);
                });
            }
            if (target === -1) {
                target = merged.length;
                merged.push({ name: serverPhase.name });
            }
            claimed.add(target);
            merged[target].status = serverPhase.status;
            merged[target].error = serverPhase.error || null;
        });
        return merged;
    }
    function finalCredentialPhases(initialPhases, resultPhases, fqdn) {
        return Array.isArray(resultPhases) && resultPhases.length > 0
            ? mergeCredentialPhases(initialPhases, resultPhases, fqdn) : [];
    }
    // TEST-EXTRACT-MERGECREDENTIALPHASES-END

    // Applies mid-run phase statuses from /api/validate-credentials/progress onto the currently
    // checking step - lets the checklist flip checkmarks as each phase completes instead of only
    // once the whole step's request resolves. Skipped once the step has already finished, since
    // the final POST response's own phases merge is authoritative and this fetch can still resolve
    // afterward (its own network delay racing the request that just settled step.status), which
    // would otherwise overwrite the confirmed final phases with an earlier, possibly-stale
    // progress snapshot.
    // TEST-EXTRACT-POLLCREDENTIALPROGRESS-START
    function pollCredentialProgress(step, steps) {
        if (step.status === "success" || step.status === "failed") { return Promise.resolve(); }
        return VcfUpgradePrecheckUI.fetchJson("/api/validate-credentials/progress").then(function (data) {
            if (data.attemptId !== step.attemptId) { return; }
            var progressPhases = data.phases;
            if (!progressPhases || !Array.isArray(progressPhases) || !step.phases) { return; }
            if (step.status === "success" || step.status === "failed") { return; }
            var mergedPhases = mergeCredentialPhases(step.phases, progressPhases, step.fqdn);
            var phasesChanged = mergedPhases.length !== step.phases.length || mergedPhases.some(function (phase, index) {
                var previous = step.phases[index];
                return phase.name !== previous.name || phase.status !== previous.status || phase.error !== previous.error;
            });
            if (phasesChanged) {
                step.phases = mergedPhases;
                renderCredentialCheckItems(steps);
            }
        }).catch(function () { /* progress polling is best-effort - never blocks the credential check itself */ });
    }
    // TEST-EXTRACT-POLLCREDENTIALPROGRESS-END

    // TEST-EXTRACT-VSPHEREPHASES-START
    // Phase names mirror Test-VcfUpgradePrecheckVSphereCredential, which reports them in this order.
    function vSphereInitialPhases(runTarget) {
        var phases = [
            { name: 'vCenter Authentication (' + runTarget.fqdn + ')', status: 'pending', error: null },
            { name: 'vCenter Root Authentication (' + runTarget.fqdn + ')', status: 'pending', error: null }
        ];
        if (runTarget.nsxFqdn) {
            phases.push({ name: 'NSX Manager Authentication (' + runTarget.nsxFqdn + ')', status: 'pending', error: null });
        }
        return phases;
    }
    function ariaInitialPhases(environment, integrationCredentials, displayNameOf) {
        var phases = [];
        (integrationCredentials || []).forEach(function (credential) {
            var integration = environment && environment.integrations ? environment.integrations[credential.integrationIndex] : null;
            if (!integration || (integration.type !== 'AriaOperations' && integration.type !== 'AriaAutomation' && integration.type !== 'AriaOpsForLogs' && integration.type !== 'AriaOpsForNetworks' && integration.type !== 'Vidm')) { return; }
            var typeDisplayName = displayNameOf(integration.type);
            var endpoints = integration.sharedCredentials ? (integration.endpoints || []) : [integration.endpoints[credential.endpointIndex]];
            endpoints.forEach(function (endpoint) {
                if (!endpoint) { return; }
                phases.push({ name: typeDisplayName + ' Network Reachability (' + endpoint.fqdn + ')', status: 'pending', error: null });
                phases.push({ name: typeDisplayName + ' Authentication (' + endpoint.fqdn + ')', status: 'pending', error: null });
            });
        });
        return phases;
    }
    function ariaVCenterFqdnFor(integration, endpoint) {
        return integration.ariaVCenterSharedAcrossEndpoints === false ? (endpoint || {}).vCenterFqdn : integration.ariaVCenterFqdn;
    }

    function ariaEndpointHasVmNames(endpoint) {
        if (!endpoint) return false;
        var tiers = Object.keys(endpoint).filter(function (key) { return /^vmNames[A-Z]/.test(key); });
        if (tiers.length) {
            return tiers.some(function (key) { return Array.isArray(endpoint[key]) && endpoint[key].length > 0; });
        }
        return Boolean(endpoint.vmNames && endpoint.vmNames.length);
    }

    function ariaRootInitialPhases(environment, ariaVCenterCredentials) {
        var integrations = (environment && environment.integrations) || [];
        var fqdnsByType = { vCenterUser: {}, vCenterRoot: {} };
        (ariaVCenterCredentials || []).forEach(function (credential) {
            var integration = integrations[credential.integrationIndex];
            if (!integration || !integration.enableGuestOsChecks || !fqdnsByType[credential.credentialType]) { return; }
            var endpoints = integration.endpoints || [];
            var fqdn = ariaVCenterFqdnFor(integration, endpoints[credential.endpointIndex]);
            if (fqdn) { fqdnsByType[credential.credentialType][fqdn] = true; }
        });
        var seen = {};
        var phases = [];
        integrations.forEach(function (integration) {
            if (!integration || !integration.enableGuestOsChecks) { return; }
            (integration.endpoints || []).forEach(function (endpoint) {
                var hasVmNames = ariaEndpointHasVmNames(endpoint);
                var fqdn = hasVmNames ? ariaVCenterFqdnFor(integration, endpoint) : null;
                if (!fqdn || seen[fqdn] || !fqdnsByType.vCenterUser[fqdn] || !fqdnsByType.vCenterRoot[fqdn]) { return; }
                seen[fqdn] = true;
                phases.push({ name: 'Aria Appliance Root Credential (' + fqdn + ')', status: 'pending', error: null });
            });
        });
        return phases;
    }
    // TEST-EXTRACT-VSPHEREPHASES-END

    function getCredentialValidationItems(items, checkIds) {
        var partnerOnlyRoot = checkIds.some(function (id) { return id.indexOf("custom.") === 0; }) &&
            !checkIds.some(function (id) { return VcfUpgradePrecheckUI.rootCredentialCheckIds.indexOf(id) !== -1; });
        if (!partnerOnlyRoot) return items;
        return items.map(function (item) {
            var environment = VcfUpgradePrecheckUI.environments.filter(function (env) { return env.id === item.environmentId; })[0];
            if (environment && environment.environmentType === "VCF9") return item;
            var target = environment ? VcfUpgradePrecheckUI.environmentRunTarget(environment) : null;
            if (target && target.isVSphere) return item;
            return Object.assign({}, item, { rootPassword: "" });
        });
    }

    function runCredentialValidation(items) {
        // Shared by the "Discover Workload Domains" button and Run Check's automatic pre-flight (below) -
        // same per-environment phase panel (Network Reachability -> SDDC Manager Authentication
        // -> ...), same live log, same domain-checkbox population, so a connectivity/auth problem
        // reads identically whether the user asked for it explicitly or Run Check caught it for
        // them. Resolves with the finished `steps` array (each with .status "success"/"failed")
        // rather than throwing, so callers can inspect per-environment outcomes themselves.
        var testedDomains = [];
        var rediscoveredEnvironmentIds = {};
        clearRejectedCredentialInputs();

        var steps = items.map(function (item) {
            var environment = VcfUpgradePrecheckUI.environments.filter(function (env) { return env.id === item.environmentId; })[0];
            var rootPasswordProvided = item.rootPassword && item.rootPassword.trim().length > 0;
            var isVcf9Target = !!(environment && environment.environmentType === "VCF9");
            var runTarget = environment ? VcfUpgradePrecheckUI.environmentRunTarget(environment) : null;
            var fqdn = isVcf9Target ? (environment.endpoints.vcf_ops || {}).fqdn : (runTarget ? runTarget.fqdn : item.fqdn || "SDDC Manager");
            var isVSphereTarget = !!(runTarget && runTarget.isVSphere);
            var initialPhases = isVcf9Target ? (item.credentials || []).map(function (credential) {
                var label = credential.role === "vcf_ops" ? "VCF Operations" :
                    (credential.role === "fleet_management" ? "VCF Fleet Manager" :
                        credential.role === "vcf_automation" ? "VCF Automation" : "SDDC Manager");
                return { name: label + " (" + credential.fqdn + ")", status: "pending", error: null };
            }).concat((item.credentials || []).filter(function (credential) {
                return credential.role === "sddc_manager" && credential.rootPassword;
            }).map(function (credential) {
                return { name: "SDDC Manager Root (" + credential.fqdn + ")", status: "pending", error: null };
            })) : (isVSphereTarget ? vSphereInitialPhases(runTarget) : [
                { name: 'SDDC Manager Network Reachability (' + fqdn + ')', status: 'pending', error: null },
                { name: 'SDDC Manager Authentication (' + fqdn + ')', status: 'pending', error: null }
            ]);
            if (rootPasswordProvided && !isVSphereTarget && !isVcf9Target) {
                initialPhases.push({ name: 'VMware Tools Status on ' + fqdn, status: 'pending', error: null });
                initialPhases.push({ name: 'SDDC Manager Root Authentication (' + fqdn + ')', status: 'pending', error: null });
            }
            if (!isVcf9Target) ariaInitialPhases(environment, item.integrationCredentials, VcfUpgradePrecheckUI.integrationTypeDisplayName).forEach(function (phase) { initialPhases.push(phase); });
            if (isVSphereTarget) {
                ariaRootInitialPhases(environment, item.ariaVCenterCredentials).forEach(function (phase) { initialPhases.push(phase); });
            }
            return {
                item: item,
                label: environment ? environment.name : item.environmentId,
                status: "pending",
                detail: null,
                phases: initialPhases,
                initialPhases: initialPhases,
                attemptId: "credential-" + Date.now() + "-" + Math.random().toString(36).slice(2),
                fqdn: fqdn
            };
        });

        var testButton = document.getElementById("discover-workload-domains-button");
        var healthButton = document.getElementById("health-check-button");
        credentialCheckRunning = true;
        credentialCheckCancelRequested = false;
        credentialCheckAbortController = new AbortController();
        setCredentialValidationLock(true);
        testButton.disabled = false;
        testButton.classList.add("cancelling");
        healthButton.disabled = true;
        testButton.textContent = "Cancel";

        document.getElementById("credential-check-panel").classList.remove("hidden");
        VcfUpgradePrecheckUI.liveLogRawText = "";
        credentialLogGeneration++;
        credentialLogInFlight = null;
        VcfUpgradePrecheckUI.renderFilteredLiveLog();
        document.getElementById("live-log-wrap").classList.remove("hidden", "collapsed");
        renderCredentialCheckItems(steps);
        startCredentialElapsedTimer();

        // Primes credentialLogOffset to the log file's current size (an out-of-range `since`
        // clamps server-side) so only lines this credential check itself produces are shown.
        credentialLogOffset = Number.MAX_SAFE_INTEGER;
        return pollCredentialLog().then(function () {
            return steps.reduce(function (chain, step) {
                return chain.then(function () {
                    // Check if cancel was requested before processing this step
                    if (credentialCheckCancelRequested) {
                        return Promise.reject(new Error("Credential test cancelled by user."));
                    }

                    step.status = "checking";
                    step.detail = null;
                    renderCredentialCheckItems(steps);
                    var logTimer = setInterval(function () {
                        pollCredentialLog();
                        pollCredentialProgress(step, steps);
                    }, 800);

                    return VcfUpgradePrecheckUI.postJson("/api/validate-credentials", { items: [Object.assign({}, step.item, { credentialAttemptId: step.attemptId })] }, { signal: credentialCheckAbortController.signal }).then(function (data) {
                        var result = (data.results || [])[0] || {};
                        step.status = result.success ? "success" : "failed";

                        (result.domains || []).forEach(function (domain) {
                            if (domain && domain.name) {
                                testedDomains.push({
                                    name: domain.name, type: domain.type || "",
                                    environmentId: domain.environmentId || step.item.environmentId || "",
                                    environmentName: domain.environmentName || "",
                                    sddcManagerFqdn: domain.sddcManagerFqdn || "",
                                    sddcManagerName: domain.sddcManagerName || "",
                                    environmentType: domain.environmentType || ""
                                });
                            }
                        });
                        if (step.item.environmentId && result.success) {
                            rediscoveredEnvironmentIds[step.item.environmentId] = true;
                            VcfUpgradePrecheckUI.recordEnvironmentDomains(step.item.environmentId, result.domains);
                        }

                        step.phases = finalCredentialPhases(step.initialPhases, result.phases, step.fqdn);

                        step.detail = result.success ? null : (result.error || "Credentials could not be validated.");
                        if (result.rootCredentialTested && step.phases.length === 0) {
                            step.detail = (step.detail ? step.detail + " " : "") +
                                (result.rootCredentialSuccess
                                    ? "— root credential verified"
                                    : ("— root credential check failed: " + (result.rootCredentialError || "unknown error")));
                        }
                        // Always render immediately after status/phases update
                        renderCredentialCheckItems(steps);
                    }).catch(function (err) {
                        step.status = "failed";
                        step.detail = err.message;
                        renderCredentialCheckItems(steps);
                    }).finally(function () {
                        clearInterval(logTimer);
                        return pollCredentialLog();
                    }).then(function () {
                        renderCredentialCheckItems(steps);
                    });
                });
            }, Promise.resolve());
        }).catch(function (err) {
            // Handle cancellation or other errors
            if (err.message && err.message.includes("cancelled")) {
                // User cancelled - already set error message above
            } else {
                setLauncherError(err.message || "An error occurred during credential validation.");
            }
        }).finally(function () {
            var wasCancelled = credentialCheckCancelRequested;
            stopCredentialElapsedTimer();
            credentialCheckRunning = false;
            credentialCheckWasCancelled = wasCancelled;
            credentialCheckCancelRequested = false;
            credentialCheckAbortController = null;
            testButton.classList.remove("cancelling");
            healthButton.disabled = false;
            setCredentialValidationLock(false);
            testButton.textContent = "Choose domains…";
            // Union with whatever was already known - a re-test of a subset of environments
            // (e.g. after fixing one password) shouldn't drop domains from environments not
            // re-tested this round.
            var domainMap = {};
            VcfUpgradePrecheckUI.knownDomains.filter(function (domain) { return !rediscoveredEnvironmentIds[domain.environmentId]; })
                .forEach(function (domain) { domainMap[VcfUpgradePrecheckUI.domainKey(domain)] = domain; });
            testedDomains.forEach(function (domain) { domainMap[VcfUpgradePrecheckUI.domainKey(domain)] = domain; });
            VcfUpgradePrecheckUI.renderDomainCheckboxes(Object.keys(domainMap).map(function (key) { return domainMap[key]; }));
            if (!wasCancelled && steps.every(function (step) { return step.status === "success"; })) {
                VcfUpgradePrecheckUI.discoveredDomainsSignature = environmentSelectionSignature();
            }
            VcfUpgradePrecheckUI.refreshDiscoverButtonState();
            if (wasCancelled) document.getElementById("live-log-wrap").classList.add("collapsed");
        }).then(function () {
            return steps;
        });
    }

    document.getElementById("discover-workload-domains-button").addEventListener("click", function () {
        // Handle cancel if already running
        if (credentialCheckRunning) {
            cancelCredentialCheck();
            setLauncherError("Credential test cancelled.");
            return;
        }

        if (VcfUpgradePrecheckUI.isRunning) {
            setLauncherError("A check is already running - wait for it to finish (or click Cancel) before testing credentials.");
            return;
        }

        setLauncherError(null);

        var items;
        try {
            items = VcfUpgradePrecheckUI.getSelectedEnvironmentItems();
        } catch (err) {
            setLauncherError(err.message);
            return;
        }
        if (items.length === 0) {
            setLauncherError("Select at least one environment to test.");
            return;
        }

        runCredentialValidation(items).then(function (steps) {
            if (steps.every(function (step) { return step.status === "success"; })) {
                document.getElementById("live-log-wrap").classList.add("collapsed");
            }
        });
    });

    var runCancelPending = false;

    function requestRunCancel(scope) {
        if (runCancelPending) return;
        runCancelPending = true;
        var button = document.getElementById("health-check-button");
        button.setAttribute("aria-disabled", "true");
        var originalText = button.textContent;
        button.textContent = "Cancelling...";
        setLauncherError("Cancellation requested. Waiting for scan processes to stop...");

        VcfUpgradePrecheckUI.postJson("/api/run/cancel", { scope: scope })
            .then(function () {
                setLauncherError(scope === "current" ? "Current scan cancelled; continuing with the remaining scans." : "Scan cancelled successfully.");
            })
            .catch(function (err) {
                setLauncherError("Cancel request sent, but got error: " + err.message + ". The scan may still be stopping.");
            })
            .finally(function () {
                runCancelPending = false;
                if (VcfUpgradePrecheckUI.pollTimer) {
                    clearInterval(VcfUpgradePrecheckUI.pollTimer);
                    VcfUpgradePrecheckUI.pollTimer = null;
                }
                // Wait 2 seconds then check status to see if run actually stopped
                setTimeout(function () {
                    VcfUpgradePrecheckUI.fetchJson("/api/run/status").then(function (status) {
                        if (!status.running) {
                            VcfUpgradePrecheckUI.isRunning = false;
                            VcfUpgradePrecheckUI.setRunningState(false);
                            button.removeAttribute("aria-disabled");
                        } else if (scope === "current") {
                            button.removeAttribute("aria-disabled");
                            button.textContent = originalText;
                            VcfUpgradePrecheckUI.resumePolling();
                        } else {
                            // Still running - re-enable cancel for another attempt
                            setLauncherError("Run still in progress. Click Cancel again to retry, or restart the server.");
                            button.removeAttribute("aria-disabled");
                            button.textContent = originalText;
                            VcfUpgradePrecheckUI.resumePolling();
                        }
                    }).catch(function () {
                        setLauncherError("Cannot confirm that the scan stopped. Retrying status automatically; Cancel remains available.");
                        button.removeAttribute("aria-disabled");
                        button.textContent = originalText;
                        VcfUpgradePrecheckUI.resumePolling();
                    });
                }, 2000);
            });
    }

    function countUnstartedReports() {
        return (VcfUpgradePrecheckUI.lastQueue || []).filter(function (item) { return item.status === "pending"; }).length;
    }

    document.getElementById("run-cancel-current-button").addEventListener("click", function () {
        VcfUpgradePrecheckUI.closeModal(document.getElementById("run-cancel-modal-overlay"));
        requestRunCancel("current");
    });
    document.getElementById("run-cancel-all-button").addEventListener("click", function () {
        VcfUpgradePrecheckUI.closeModal(document.getElementById("run-cancel-modal-overlay"));
        requestRunCancel("all");
    });
    document.getElementById("run-cancel-dismiss-button").addEventListener("click", function () {
        VcfUpgradePrecheckUI.closeModal(document.getElementById("run-cancel-modal-overlay"));
    });

    document.getElementById("health-check-button").addEventListener("click", function () {
        if (this.getAttribute("aria-disabled") === "true") return;
        if (VcfUpgradePrecheckUI.isRunning) {
            if (countUnstartedReports() > 0) {
                VcfUpgradePrecheckUI.openModal(
                    document.getElementById("run-cancel-modal-overlay"),
                    document.getElementById("run-cancel-dismiss-button"),
                    function () { VcfUpgradePrecheckUI.closeModal(document.getElementById("run-cancel-modal-overlay")); }
                );
            } else {
                requestRunCancel("all");
            }
            return;
        }

        if (credentialCheckRunning) {
            cancelCredentialCheck();
            return;
        }

        setLauncherError(null);
        hideCredentialCheckPanel();

        var items;
        try {
            items = VcfUpgradePrecheckUI.getSelectedEnvironmentItems();
        } catch (err) {
            setExtensionTestStage("Target/connection validation", "failed · " + err.message);
            setLauncherError(err.message);
            return;
        }
        if (items.length === 0) {
            setExtensionTestStage("Target/connection validation", "failed · no environment selected");
            setLauncherError("Select at least one environment to scan.");
            return;
        }

        var rerunIssues = document.getElementById("rerun-issues").checked;
        var rerunSkippedHosts = rerunIssues && document.getElementById("rerun-skipped-hosts").checked;
        var checkIds = VcfUpgradePrecheckUI.checkedValues("check-checkboxes", ".chk-area-items ");
        if (VcfUpgradePrecheckUI.extensionTestId && (items.length !== 1 || checkIds.length !== 1 || checkIds[0] !== VcfUpgradePrecheckUI.extensionTestId)) {
            VcfUpgradePrecheckUI.extensionTestId = null;
        }
        if (checkIds.length === 0) {
            setLauncherError("Select at least one health check.");
            return;
        }

        // Only enforce a non-empty domain selection when domains are actually loaded - an empty
        // selection with none loaded (Discover Workload Domains skipped or failed for every environment)
        // just means "no domain filter", matching -CheckSet/-CheckId's own "empty means all".
        var selectedDomains = VcfUpgradePrecheckUI.checkedValues("domain-checkboxes");
        var hasDomainCheckboxes = document.getElementById("domain-checkboxes").querySelector("input[type=checkbox]") !== null;
        if (hasDomainCheckboxes && selectedDomains.length === 0) {
            setLauncherError("Select at least one domain.");
            return;
        }

        function startTheRun(keepTranscript) {
            setExtensionTestStage("Target/connection validation", "complete");
            setExtensionTestStage("Check execution", "starting");
            runEpoch++;
            VcfUpgradePrecheckUI.scanEpoch = runEpoch;
            VcfUpgradePrecheckUI.isRunning = true;
            VcfUpgradePrecheckUI.setRunningState(true);
            hideCredentialCheckPanel();
            // Clear the previous run's results immediately - otherwise the first status poll
            // (fired right away by startPolling) still fetches /api/runs/latest before this run
            // has written its own first partial report, and briefly re-renders the old run's
            // results as if they belonged to the one just started.
            // Use clearReportForNewScan to avoid showing "No runs found" during active scan.
            VcfUpgradePrecheckUI.clearReportForNewScan();

            var runBody = { items: items, checkIds: checkIds, domains: selectedDomains, domainsByEnvironment: VcfUpgradePrecheckUI.domainsByEnvironment, selectedDomainsByEnvironment: VcfUpgradePrecheckUI.selectedDomainsByEnvironment(), domainsByManager: VcfUpgradePrecheckUI.domainsByManager, selectedDomainsByManager: VcfUpgradePrecheckUI.selectedDomainsByManager(), rerunIssues: rerunIssues, rerunSkippedHosts: rerunSkippedHosts };
            if (VcfUpgradePrecheckUI.extensionTestId && VcfUpgradePrecheckUI.extensionTestTarget) {
                runBody.extensionTest = { endpointId: VcfUpgradePrecheckUI.extensionTestTarget, showEngineOutput: !!VcfUpgradePrecheckUI.extensionTestShowOutput };
            }
            VcfUpgradePrecheckUI.postJson("/api/run/start", runBody).then(function () {
                setExtensionTestStage("Check execution", "running");
                // Only reset the shared Live Log/offset/elapsed-timer globals once the server
                // has actually accepted this run - resetting them earlier stomps the still-active
                // prior run's in-progress log and elapsed baseline if this request is instead
                // rejected below with "already in progress".
                VcfUpgradePrecheckUI.logOffset = 0;
                VcfUpgradePrecheckUI.liveLogRawText = keepTranscript
                    ? VcfUpgradePrecheckUI.appendLogText(VcfUpgradePrecheckUI.liveLogRawText, "\n----- Credential check finished; starting scan -----\n")
                    : "";
                VcfUpgradePrecheckUI.renderFilteredLiveLog();
                document.getElementById("live-log-wrap").classList.remove("hidden", "collapsed");
                startPolling();
            }).catch(function (err) {
                // If a run is already in progress, keep isRunning=true so the Cancel button appears.
                // Do NOT touch liveLogRawText/logOffset/runStartTime here or reuse startPolling's
                // reset path - the run that's already in progress owns those globals and this
                // request was rejected, not accepted.
                if (err.message && err.message.includes("already in progress")) {
                    VcfUpgradePrecheckUI.isRunning = true;
                    VcfUpgradePrecheckUI.setRunningState(true);
                    VcfUpgradePrecheckUI.resumePolling();
                    setLauncherError("A run is already in progress. Click Cancel to stop it, or wait for it to complete.");
                } else {
                    setExtensionTestStage("Check execution", "failed · " + err.message);
                    VcfUpgradePrecheckUI.isRunning = false;
                    VcfUpgradePrecheckUI.setRunningState(false);
                    setLauncherError(err.message);
                }
            });
        }

        // Skip the redundant pre-flight when Discover Workload Domains already validated
        // reachability/credentials for this exact environment selection - re-running it here
        // would just re-authenticate against the same SDDC Managers a second time in a row.
        if (VcfUpgradePrecheckUI.discoveredDomainsSignature !== null &&
            VcfUpgradePrecheckUI.discoveredDomainsSignature === environmentSelectionSignature()) {
            startTheRun(false);
            return;
        }

        // Verify reachability/credentials before committing to a scan - a network/auth problem
        // then surfaces as the same friendly per-environment phase panel Discover Workload Domains shows
        // (which distinguishes "unreachable" from "authentication failed"), instead of the scan
        // starting, running for a while, and only then reporting a per-check connection error.
        var healthButton = document.getElementById("health-check-button");
        // Hide "No runs found" the moment Run Check is clicked, not just once the
        // connectivity pre-flight succeeds and startTheRun() fires - otherwise it stays
        // visible for the entire "Verifying connectivity..." phase.
        VcfUpgradePrecheckUI.clearReportForNewScan();
        var validation = runCredentialValidation(getCredentialValidationItems(items, checkIds));
        healthButton.disabled = false;
        healthButton.textContent = "Cancel verification";
        healthButton.title = "Stop verifying. The scan will not start.";
        validation.then(function (steps) {
            healthButton.textContent = VcfUpgradePrecheckUI.selectedChecksRunLabel;

            if (credentialCheckWasCancelled) {
                setLauncherError("Scan cancelled - connectivity verification was stopped before the scan started.");
                return;
            }

            var failed = steps.filter(function (step) { return step.status !== "success"; });
            if (failed.length === 0) {
                hideCredentialCheckPanel();
                startTheRun(true);
                return;
            }

            var failedNames = failed.map(function (step) { return step.label; }).join(", ");
            setExtensionTestStage("Target/connection validation", "failed · " + failedNames);
            setLauncherError(
                "Scan was not started for: " + failedNames +
                ". Fix the failed checks below and retry, or deselect the affected environment."
            );
            var failureNotice = document.getElementById("launcher-error");
            failureNotice.focus({ preventScroll: true });
            failureNotice.scrollIntoView({ block: "center" });
        }).catch(function (err) {
            setExtensionTestStage("Target/connection validation", "failed · " + err.message);
            healthButton.textContent = VcfUpgradePrecheckUI.selectedChecksRunLabel;
            setLauncherError(err.message || "Connectivity/credential check failed before the scan could start.");
        });
    });


})();
