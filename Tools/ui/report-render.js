"use strict";

(function () {
    // ---- Report rendering (tiles + result rows) ----

    VcfUpgradePrecheckUI.processFailureGuidance = "Select Collect Logs before you rerun the scan. If it fails again, select Report Issue.";

    VcfUpgradePrecheckUI.processFailureCheckText = function (checkIds, results) {
        var ids = Array.from(new Set(checkIds || []));
        if (!ids.length) return "The active check could not be identified.";
        var names = Object.create(null);
        Object.keys(VcfUpgradePrecheckUI.checksByArea || {}).forEach(function (area) {
            VcfUpgradePrecheckUI.checksByArea[area].forEach(function (check) {
                if (check.displayName) names[check.id] = check.displayName;
            });
        });
        (results || []).forEach(function (result) {
            if (result.DisplayName) names[result.CheckId] = result.DisplayName;
        });
        return (ids.length === 1 ? "Interrupted check: " : "Interrupted checks: ") +
            ids.map(function (id) { return names[id] || id; }).join(", ") + ".";
    };

    VcfUpgradePrecheckUI.filterTileTitle = function (label, selected) {
        return (selected ? "Hide " : "Show ") + label + " results";
    };

    var statusFiltersBeforeBlocking = null;
    var resultSearch = document.getElementById("result-search");
    var emptyState = document.getElementById("report-empty-state");
    var emptyMessage = document.getElementById("report-empty-message");
    var emptyAction = document.getElementById("report-empty-action");

    function setReportFilters(onlyStatus) {
        statusFiltersBeforeBlocking = null;
        VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
            VcfUpgradePrecheckUI.statusFilters[entry[0]] = onlyStatus ? entry[0] === onlyStatus : !entry[2];
        });
        VcfUpgradePrecheckUI.AREA_FILTER_TILES.forEach(function (entry) {
            VcfUpgradePrecheckUI.areaFilters[entry[0]] = true;
        });
        VcfUpgradePrecheckUI.domainFilters = {};
        resultSearch.value = "";
        var results = VcfUpgradePrecheckUI.currentNormalizedResults;
        updateStatusTiles();
        VcfUpgradePrecheckUI.renderAreaTiles(results);
        VcfUpgradePrecheckUI.renderDomainTiles(results);
        VcfUpgradePrecheckUI.renderResults(results);
    }

    VcfUpgradePrecheckUI.renderTiles = function (summary) {
        var tiles = document.getElementById("tiles");
        tiles.innerHTML = "";
        var showAll = document.getElementById("show-all-statuses");
        showAll.classList.remove("hidden");
        showAll.onclick = function () { setReportFilters(); };
        var totalResults = (summary.pass || 0) + (summary.warning || 0) + (summary.fail || 0) + (summary.error || 0) + (summary.skipped || 0);
        var totalLabel = document.getElementById("tiles-total-count");
        if (totalLabel) {
            totalLabel.textContent = "(" + totalResults + " result" + (totalResults === 1 ? "" : "s") + ")";
            totalLabel.title = "Counts individual check results, not distinct checks. A check that runs against multiple domains or vCenters produces one result per domain, so this can exceed the \"checks\" count shown while a scan is running.";
        }
        VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
            var key = entry[0], label = entry[1], isBlocking = entry[2];
            var tile = VcfUpgradePrecheckUI.el("button", "tile tile-" + key + " filter-tile" + (isBlocking ? " blocking" : "") + ((summary[key] || 0) === 0 ? " tile-zero" : "") + (VcfUpgradePrecheckUI.statusFilters[key] ? "" : " filter-off"));
            tile.type = "button";
            tile.setAttribute("aria-pressed", String(!!VcfUpgradePrecheckUI.statusFilters[key]));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "filter-check"));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "count", String(summary[key] != null ? summary[key] : 0)));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "label", label));
            tile.addEventListener("click", function () {
                var selected = !VcfUpgradePrecheckUI.statusFilters[key];
                var wasBlocking = VcfUpgradePrecheckUI.statusFilters.blockingFailures;
                if (isBlocking && selected) {
                    statusFiltersBeforeBlocking = Object.assign({}, VcfUpgradePrecheckUI.statusFilters);
                    VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
                        VcfUpgradePrecheckUI.statusFilters[entry[0]] = entry[2];
                    });
                } else if (isBlocking) {
                    VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
                        VcfUpgradePrecheckUI.statusFilters[entry[0]] = !entry[2] &&
                            (statusFiltersBeforeBlocking ? !!statusFiltersBeforeBlocking[entry[0]] : true);
                    });
                    statusFiltersBeforeBlocking = null;
                } else {
                    if (wasBlocking) {
                        VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
                            VcfUpgradePrecheckUI.statusFilters[entry[0]] = false;
                        });
                        statusFiltersBeforeBlocking = null;
                    }
                    VcfUpgradePrecheckUI.statusFilters[key] = selected;
                }
                updateStatusTiles();
                VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
            });
            tiles.appendChild(tile);
        });
        updateStatusTiles();
    }

    function updateStatusTiles() {
        VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (entry) {
            var selected = !!VcfUpgradePrecheckUI.statusFilters[entry[0]];
            var tile = document.querySelector("#tiles .tile-" + entry[0]);
            tile.classList.toggle("filter-off", !selected);
            tile.setAttribute("aria-pressed", String(selected));
            var label = entry[1].toLowerCase();
            if (entry[0] === "pass" || entry[0] === "skipped") label += " checks";
            tile.title = entry[2] ? (selected ? "Restore previous status filters" : VcfUpgradePrecheckUI.BLOCKING_FILTER_TITLE)
                : (selected ? "Hide " : "Show ") + label;
        });
    }

    // TEST-EXTRACT-READINESS-START (see Tests/vcf-upgrade-precheck-ui.extension-export.test.js)
    function plural(count, noun) { return count + " " + noun + (count === 1 ? "" : "s"); }

    VcfUpgradePrecheckUI.reportStatusCounts = function (summary) {
        var blocking = summary.blockingFailures || 0;
        return [
            plural(blocking, "blocking failure"),
            plural(Math.max((summary.fail || 0) - blocking, 0), "non-blocking failure"),
            plural(summary.warning || 0, "warning"),
            plural(summary.error || 0, "error"),
            (summary.pass || 0) + " passed",
            (summary.skipped || 0) + " skipped"
        ].join(" · ");
    };

    VcfUpgradePrecheckUI.unassessedCheckCount = function (execution) {
        if (!execution) return 0;
        if (Array.isArray(execution.unassessedCheckIds)) return execution.unassessedCheckIds.length;
        return execution.status === "completed_with_errors" ? (execution.crashedCheckIds || []).length : 0;
    };

    VcfUpgradePrecheckUI.readinessVerdict = function (summary, execution, isFleetHealth) {
        var blocking = summary.blockingFailures || 0;
        var failures = Math.max((summary.fail || 0) - blocking, 0);
        var errors = summary.error || 0;
        var warnings = summary.warning || 0;
        var skipped = summary.skipped || 0;
        var assessed = (summary.pass || 0) + (summary.fail || 0) + errors + warnings;
        if (assessed === 0 && blocking === 0) {
            return { level: "review", text: isFleetHealth ? "No fleet checks assessed." : "No checks assessed. Readiness has not been established." };
        }
        if (blocking > 0) {
            var issueCount = plural(blocking, "blocking issue");
            return { level: "blocked", text: issueCount + (isFleetHealth ? " found. Review the failed checks." : " must be resolved before upgrading.") };
        }
        execution = execution || {};
        if (execution.invalidResultCount || execution.incompleteEvidence || execution.invalidScope || ["cancelled", "failed", "running"].includes(execution.status) || VcfUpgradePrecheckUI.unassessedCheckCount(execution) > 0) {
            return { level: "review", text: (execution.status === "cancelled" ? "Scan cancelled. " : "Scan incomplete. ") +
                (isFleetHealth ? "Fleet health coverage is incomplete." : "Readiness has not been established.") };
        }
        if (failures > 0 || errors > 0) {
            var open = [];
            if (failures > 0) open.push(plural(failures, "failure"));
            if (errors > 0) open.push(plural(errors, "check error"));
            return { level: "review", text: "0 blocking issues, but " + open.join(" and ") + " need review." };
        }
        if (warnings > 0) {
            return { level: "review", text: "0 blocking issues. " + plural(warnings, "warning") + " to review." };
        }
        if (skipped > 0) {
            return { level: "review", text: "No blocking issues found in assessed checks. Review " + plural(skipped, "skipped check") + " for coverage gaps." };
        }
        return { level: "ready", text: isFleetHealth ? "All assessed fleet checks passed." : "No blocking issues found in assessed checks." };
    }
    VcfUpgradePrecheckUI.DATA_DEPENDENT_CHECK_IDS = ["ops_upgrade_path", "sddc_component_upgrade_path", "vsphere_component_upgrade_path", "sddc_manifest_target_release",
        "vsan_hcl_compliance", "vsan_diskformat_version_check", "aria_ops_lifecycle_status",
        "aria_ops_for_logs_lifecycle_status", "aria_ops_for_networks_lifecycle_status", "aria_automation_lifecycle_status"];

    VcfUpgradePrecheckUI.dataDependentFindingCount = function (results) {
        return (results || []).filter(function (result) {
            var status = String(result.status || "").toLowerCase();
            return VcfUpgradePrecheckUI.DATA_DEPENDENT_CHECK_IDS.indexOf(result.checkId) !== -1 &&
                (status === "fail" || status === "warning" || status === "error");
        }).length;
    }

    function appendDataUpdateHint(box, results) {
        var indicator = document.getElementById("hcl-feed-status");
        var count = VcfUpgradePrecheckUI.dataDependentFindingCount(results);
        if (!indicator || count === 0 || ["aging", "stale"].indexOf(indicator.dataset.freshness) === -1) return;
        var age = indicator.dataset.dataAge;
        var hint = VcfUpgradePrecheckUI.el("p", "readiness-data-hint", plural(count, "finding") +
            (count === 1 ? " relies" : " rely") + " on interoperability or vSAN HCL data that is " + age + ". Newer data may change them. ");
        var link = VcfUpgradePrecheckUI.el("button", "readiness-data-update", "Open data update settings");
        link.type = "button";
        link.id = "readiness-data-update-button";
        link.addEventListener("click", function () { indicator.click(); });
        hint.appendChild(link);
        box.appendChild(hint);
    }

    function hasUpgradeWarning(result, matches) {
        return Array.isArray(result.rows) && result.rows.some(function (row) {
            return row && row.Status === "Warning" && matches(row);
        });
    }

    function upgradeReviewAction(result) {
        if (result.status !== "Warning") return "";
        switch (result.checkId) {
            case "vsan_resync_headroom":
                return hasUpgradeWarning(result, function (row) { return Number.isFinite(row.ForecastHours); })
                    ? "Review the rebuild forecast and active resync. Adjust the host batches or maintenance window if needed." : "";
            case "nsxt_edge_cluster_readiness":
                return hasUpgradeWarning(result, function (row) { return row.Scope || row.MembersUp != null; })
                    ? "Check gateway failover capacity and plan for interruption during Edge rotation." : "";
            case "nsxt_distributed_load_balancer_compatibility":
                return hasUpgradeWarning(result, function (row) {
                    return /^\/infra\//.test(row.ConnectivityPath || "") ||
                        (row.UnsupportedFeatures && ["None configured", "Unknown"].indexOf(row.UnsupportedFeatures) === -1);
                }) ? "Review connection interruption and feature resets for the affected load balancers." : "";
            case "vcf_management_https_certificate":
                return "Review each affected endpoint. Check expiry against the upgrade and rollback window, verify hostname coverage, or inspect the failed renewal task as indicated.";
            case "vcf_automation_certificate_expiration": {
                var warnings = (result.rows || []).filter(function (row) { return row && row.Status === "Warning"; });
                var unknownUsage = warnings.length === 0 || warnings.some(function (row) { return !row.Usage; });
                var actions = [];
                if (unknownUsage || warnings.some(function (row) { return row.Usage === "0 consumer(s)"; })) {
                    actions.push("Verify usage for library certificates that show zero consumers before deciding whether to renew or remove them.");
                }
                if (unknownUsage || warnings.some(function (row) { return row.Usage !== "0 consumer(s)"; })) {
                    actions.push("For certificates in use, check expiry against the upgrade and rollback dates and renew if needed.");
                }
                return actions.join(" ");
            }
            case "nsxt_certificate_expiration":
                return "Verify hostname coverage for an identity warning. For near expiry, compare certificate validity with the upgrade and rollback dates.";
            case "sddc_root_password_expiration":
                return "Configure a finite lifetime for accounts that never expire. For near expiry, check the upgrade and rollback dates and rotate if needed.";
            case "ops_certificate_expiration":
            case "vcenter_password_policy_expiry":
                return "Check the required certificate or account against the upgrade and rollback dates. Renew or rotate it if needed.";
            default:
                return "";
        }
    }

    function backupRestoreEntries(result, isRunning) {
        if (result.status === "Skipped") return [];
        var rows = Array.isArray(result.rows) ? result.rows : [];
        var passed = result.status === "Pass";
        switch (result.checkId) {
            case "fleet_backup":
                if (!rows.length) return [["VCF Fleet Manager backups", "Verify"]];
                return rows.filter(function (row) {
                    return row && typeof row.Component === "string" && row.Component.trim();
                }).map(function (row) {
                    var target = row.Target || (row.Component === "Fleet Manager (Management Node)" ? result.targetComponent : "") || "";
                    if (VcfUpgradePrecheckUI.isFleetBackupNotConfigured(row)) {
                        return [row.Component, "Not configured", false, target];
                    }
                    var completed = ["COMPLETED", "SUCCESS"].includes(row.LastBackupStatus);
                    return [row.Component, row.Result === "Pass" && completed ? "Passing" : "Verify", false, target];
                });
            case "fleet91_runtime_backup":
                if (!rows.length) return [["VCF Services Runtime", "Verify"]];
                return rows.filter(function (row) { return row && row.Target; }).map(function (row) {
                    var state = "Verify";
                    if (row.ScheduleEnabled === false) state = "Not configured";
                    else if (row.Status === "Pass" && row.LatestRestorePoint) state = "Passing";
                    return ["VCF Services Runtime", state, false, row.Target];
                });
            case "sddc_manager_backup":
            case "nsxt_backup_history":
                var isSddc = result.checkId === "sddc_manager_backup";
                var product = isSddc ? "SDDC Manager" : "NSX Manager";
                var disabledDetail = isSddc ? "Scheduled backups are not enabled." : "Automated backups are disabled.";
                var notConfigured = rows.some(function (row) {
                    return row && ((row.Name === "Backup destination" && row["Backup Target"] === "Not configured") ||
                        (row.Name === "Automated backups" && row.Detail === disabledDetail));
                });
                var expectedRows = isSddc ? ["Last backup"] : ["Cluster", "Node", "Inventory"];
                var successful = expectedRows.every(function (name) {
                    return rows.some(function (row) { return row && row.Name === name && row.Status === "Pass"; });
                });
                var historyEntries = [];
                if (successful) historyEntries.push([product, "Passing"]);
                else historyEntries.push([product, "Verify"]);
                if (notConfigured) historyEntries.push([product, "Not configured"]);
                return historyEntries;
            case "vcenter_recent_backup":
                var actions = [];
                if (passed && rows.some(function (row) { return row && row.Status === "SUCCEEDED"; })) {
                    actions.push(["vCenter", "Passing"]);
                } else {
                    actions.push(["vCenter", "Verify"]);
                }
                if (rows.some(function (row) { return row && row.Type === "Backup configuration" && row.Status === "Not configured"; })) {
                    actions.push(["vCenter", "Not configured"]);
                }
                return actions;
            case "vcf_networks_recent_backup":
                var networkBackup = "VCF Operations for Networks";
                var networkActions = [];
                if (rows.some(function (row) { return row && ["Disabled", "Not configured"].includes(row["Backup Schedule"]); })) {
                    networkActions.push([networkBackup, "Review schedule"]);
                }
                var recent = rows.some(function (row) {
                    if (!row) return false;
                    if (Object.hasOwn(row, "Latest Backup Verified")) return row["Latest Backup Verified"] === true;
                    var age = row["Age (Hours)"];
                    return ["SUCCESS", "COMPLETED"].includes(row["Last Backup Status"]) && !row["Failed Components"] &&
                        (passed || (row.Status === "Warning" && typeof age === "number" && age >= 0 && age < 24));
                });
                networkActions.push([networkBackup, recent ? "Passing" : "Verify"]);
                return networkActions;
            case "aria_ops_for_networks_recent_backup":
                if (rows.some(function (row) { return row && row.Setting === "File Server Type" && row.Value === "Not configured"; })) {
                    return [["Aria Operations for Networks", "Not configured"]];
                }
                return [["Aria Operations for Networks", passed && rows.some(function (row) {
                    return row && row.Setting === "Status" && ["SUCCESS", "COMPLETED"].includes(row.Value);
                }) ? "Passing" : "Verify"]];
            default:
                if (isRunning || !result.targetComponent) return [];
                switch (String(result.targetType || "").toLowerCase()) {
                    case "ariaautomation": return [["Aria Automation", "Verify", true]];
                    case "ariaoperations": return [["Aria Operations", "Verify", true]];
                    case "arialogs": return [["Aria Operations for Logs", "Verify", true]];
                    case "vcf operations": return [["VCF Operations cluster", "Verify", true]];
                    default: return [];
                }
        }
    }

    function buildBackupRestoreHtml(results, resultIndexes, isRunning, openBackup) {
        var items = new Map();
        var escape = VcfUpgradePrecheckUI.escapeHtml;
        var groups = [
            { state: "Passing", heading: "Test restores for backups that passed VCF Upgrade PreCheck", action: "Confirm you can retrieve the backup and any required passphrase while the source system is offline. Test the restore in an isolated environment. Verify that the restored service or configuration works." },
            { state: "Not configured", heading: "Application-level backups are not configured", action: "Confirm the backup method is supported for each component and planned upgrade. Verify you can retrieve a current backup while the source is offline and test an isolated restore." },
            { state: "Review schedule", heading: "Scheduled Networks backups are off or unconfigured", action: "Review the backup schedule for these appliances." },
            { state: "Verify", heading: "Confirm a current backup", action: "VCF Upgrade PreCheck couldn’t confirm a passing backup. Find a current backup in your backup system and test a restore." }
        ];
        var sources = new Map([
            ["VCF Automation", ["https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/fleet-management/backup-and-restore-of-cloud-foundation/restore-vcf-automation.html", "Restore VCF Automation (VCF 9.0)"]],
            ["VCF Identity Broker", ["https://knowledge.broadcom.com/external/article/436356/restore-and-failover-of-vcf-identity-bro.html", "VCF Identity Broker planned recovery (VCF 9.0.x)"]],
            ["SDDC Manager", ["https://developer.broadcom.com/xapis/vmware-cloud-foundation-api/latest/backup-restore/", "SDDC Manager file-based backup and restore (API guide)"]],
            ["NSX Manager", ["https://techdocs.broadcom.com/us/en/vmware-cis/nsx/vmware-nsx/4-0/administration-guide/backing-up-and-restoring-the-nsx-manager.html", "NSX Manager backup and restore (NSX 4.x)"]],
            ["vCenter", ["https://knowledge.broadcom.com/external/article/318731", "vCenter backup and restore options"]],
            ["Aria Operations for Networks", ["https://techdocs.broadcom.com/us/en/vmware-cis/aria/aria-operations-for-networks/6-14/vrealize-network-insight-ug-4-1-and-later-6-14/backup-and-restore-of-deployment/backup-restore-prcocedure.html", "Aria Operations for Networks backup and restore (6.14)"]],
            ["Aria Automation", ["https://knowledge.broadcom.com/external/article/404870", "Aria Automation recovery planning (8.x)"]],
            ["Aria Operations", ["https://knowledge.broadcom.com/external/article/441149/backups-on-vcf-operationsaria-operations.html", "Aria Operations backup options (8.x)"]],
            ["Aria Operations for Logs", ["https://knowledge.broadcom.com/external/article/451583/restore-aria-operations-for-logs-from-ba.html", "Restore Aria Operations for Logs (8.18.x)"]],
            ["VCF Services Runtime", ["https://knowledge.broadcom.com/external/article/457119", "VCF Management Services component restore (VCF 9.1)"]],
            ["VCF Operations cluster", ["https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-0/fleet-management/backup-and-restore-of-cloud-foundation/configure-vmware-cloud-foundation-operations-vm-level-backup.html", "VCF Operations image-based backup (VCF 9.0)"]]
        ]);
        results.forEach(function (result, index) {
            var target = Array.from(new Set([result.domain, result.targetComponent].filter(Boolean))).join(" / ");
            backupRestoreEntries(result, isRunning).forEach(function (entry) {
                var [name, state, productOnly, rowTarget] = entry;
                var entryTarget = rowTarget ?? target;
                var label = name + (entryTarget && !productOnly ? " (" + entryTarget + ")" : "");
                var domainKey = !productOnly && rowTarget == null ? String(result.domain || "").toLowerCase() : "";
                var addressKey = productOnly ? "" : String(rowTarget ?? result.targetComponent ?? "");
                if (/^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.?$/i.test(addressKey.trim())) {
                    addressKey = addressKey.trim().replace(/\.$/, "").toLowerCase();
                }
                var key = JSON.stringify([name, domainKey, addressKey]);
                var actions = items.get(key) || {};
                var failedVerification = state === "Verify" && (["Fail", "Error"].includes(result.status) ||
                    (result.checkId === "vcenter_recent_backup" && (result.rows || []).some(function (row) {
                        return row && row.Status === "FAILED";
                    })));
                if (actions[state] && (!failedVerification || actions.failedVerification)) return;
                if (failedVerification) actions.failedVerification = true;
                var encodedLabel = escape(label);
                var row = "<strong>" + encodedLabel + "</strong>";
                var source = sources.get(name);
                var hasBackupCheck = !productOnly;
                if (state !== "Passing" && hasBackupCheck) {
                    var resultIndex = resultIndexes ? resultIndexes.get(result) : index;
                    row = '<a data-backup-check href="#check-' + resultIndex + '" aria-label="View ' + encodedLabel +
                        ' backup check">' + row + "</a>";
                } else if (source) {
                    row += ' <a href="' + source[0] + '" target="_blank" rel="noopener noreferrer">' + source[1] + "</a>";
                }
                actions[state] = "<li>" + row + "</li>";
                items.set(key, actions);
            });
        });
        if (!items.size) return "";
        var reminders = Array.from(items.values());
        var sections = groups.map(function (group) {
            var rows = reminders.map(function (item) {
                if (group.state === "Passing" && item.failedVerification) return "";
                if (group.state === "Verify" && !item.failedVerification && (item.Passing || item["Not configured"])) return "";
                return item[group.state];
            }).filter(Boolean);
            if (!rows.length) return "";
            return "<p><strong>" + group.heading + ".</strong> " + group.action + "</p><ul>" +
                rows.join("") + "</ul>";
        }).join("");
        return '<details class="readiness-attention readiness-backup"' + (openBackup ? " open" : "") +
            "><summary>Backup and restore readiness (" + items.size +
            ")</summary>" + sections +
            "<p>Use a backup method your component supports for the installed release. For snapshot-based VM backups, check whether it supports recovery from a crash-consistent backup.</p></details>";
    }

    VcfUpgradePrecheckUI.buildUpgradeReviewHtml = function (results, execution, resultIndexes, options = {}) {
        var warnings = [];
        var unverified = 0;
        var escape = VcfUpgradePrecheckUI.escapeHtml;
        results.forEach(function (result) {
            if (result.blocking && result.status === "Error") unverified++;
            var action = options.isFleetHealth
                ? (result.checkId === "fleet91_patch_readiness" && ["Warning", "Fail", "Error"].includes(result.status)
                    ? "Review the Fleet Lifecycle patch readiness findings." : "")
                : upgradeReviewAction(result);
            if (!action) return;
            var target = [result.domain, result.targetComponent].filter(Boolean).join(" / ");
            var label = (result.displayName || result.checkId) + (target ? " (" + target + ")" : "");
            warnings.push("<li><strong>" + escape(label) + "</strong> " + escape(action) + "</li>");
        });
        execution = execution || {};
        var unassessed = VcfUpgradePrecheckUI.unassessedCheckCount(execution);
        var coverage = unassessed ? plural(unassessed, "selected check") + (unassessed === 1 ? " remains" : " remain") + " unassessed." : "";
        if (!coverage && ["cancelled", "failed"].includes(execution.status)) {
            coverage = "The scan did not finish normally. Selected checks may remain unassessed.";
        }
        var html = coverage ? '<p class="readiness-attention readiness-coverage">' + coverage + '</p>' : "";
        if (unverified) {
            html += '<p class="readiness-attention">' + (options.isFleetHealth
                ? plural(unverified, "blocking check") + " could not be evaluated."
                : "Could not verify " + plural(unverified, "upgrade prerequisite") + ".") + " Review the check errors.</p>";
        }
        if (warnings.length) {
            html += '<details class="readiness-attention"' + (warnings.length <= 5 ? " open" : "") +
                "><summary>" + (options.isFleetHealth ? "Review patch readiness" : "Review before upgrade") +
                " (" + warnings.length + ")</summary><ul>" + warnings.join("") + "</ul></details>";
        }
        return html + buildBackupRestoreHtml(results, resultIndexes, execution.status === "running", options.openBackup);
    };
    // TEST-EXTRACT-READINESS-END

    VcfUpgradePrecheckUI.renderReadinessSummary = function (summary, results, execution, isFleetHealth) {
        var box = document.getElementById("readiness-summary");
        var previousBackup = box.classList.contains("readiness-running") && box.querySelector(".readiness-backup");
        var backupToggleFocused = previousBackup && previousBackup.firstElementChild === document.activeElement;
        var verdict = VcfUpgradePrecheckUI.isRunning
            ? { level: "running", text: "Scan in progress. Results so far:" }
            : VcfUpgradePrecheckUI.readinessVerdict(summary, execution, isFleetHealth);
        box.innerHTML = "";
        box.className = "readiness-summary readiness-" + verdict.level;
        box.appendChild(VcfUpgradePrecheckUI.el("p", "readiness-verdict", verdict.text));
        box.appendChild(VcfUpgradePrecheckUI.el("p", "readiness-counts", VcfUpgradePrecheckUI.reportStatusCounts(summary)));
        if (VcfUpgradePrecheckUI.lastQueue.length <= 1 && (verdict.level === "blocked" || verdict.level === "review")) {
            var exportButton = VcfUpgradePrecheckUI.el("button", "readiness-export", "Export report (HTML)");
            exportButton.type = "button";
            exportButton.id = "readiness-export-button";
            exportButton.title = "Download this run as a standalone HTML file to share or track the findings";
            exportButton.addEventListener("click", function () {
                document.getElementById("export-html-button").click();
            });
            box.appendChild(exportButton);
        }
        box.insertAdjacentHTML("beforeend", VcfUpgradePrecheckUI.buildUpgradeReviewHtml(results || [], execution, undefined, {
            isFleetHealth: isFleetHealth,
            openBackup: previousBackup && previousBackup.open
        }));
        if (backupToggleFocused) box.querySelector(".readiness-backup > summary")?.focus({ preventScroll: true });
        appendDataUpdateHint(box, results);
    }

    VcfUpgradePrecheckUI.readinessDeltaText = function (delta) {
        var parts = [];
        if (delta.blockingResolved > 0) parts.push(delta.blockingResolved + " blocking resolved");
        if (delta.blockingNew > 0) parts.push(delta.blockingNew + " new blocking");
        if (delta.resolved - delta.blockingResolved > 0) parts.push((delta.resolved - delta.blockingResolved) + " other resolved");
        if (delta.new - delta.blockingNew > 0) parts.push((delta.new - delta.blockingNew) + " other new");
        var baseline = typeof delta.previousRunId === "string" && delta.previousRunId.trim()
            ? "Compared with run " + delta.previousRunId : "Since the last run";
        if (delta.targetChanged === true) {
            return baseline + ": upgrade target changed. Finding counts aren’t comparable.";
        }
        if (delta.unverified > 0) parts.push(plural(delta.unverified, "previous finding") + " unverified");
        return baseline + ": " + (parts.length ? parts.join(" · ") : delta.comparedChecks === 0 ? "no comparable checks" : "no change") + ".";
    }

    VcfUpgradePrecheckUI.readinessDeltaCache = {};

    function applyReadinessDelta(report, delta) {
        var counts = document.querySelector("#readiness-summary .readiness-counts");
        if (!delta || !counts || !VcfUpgradePrecheckUI.currentReport || VcfUpgradePrecheckUI.currentReport.runId !== report.runId) return;
        var existing = document.querySelector("#readiness-summary .readiness-delta");
        if (existing) existing.remove();
        counts.after(VcfUpgradePrecheckUI.el("p", "readiness-delta", VcfUpgradePrecheckUI.readinessDeltaText(delta)));
    }

    VcfUpgradePrecheckUI.getReportReadinessDelta = function (report, environmentId) {
        if (report.readinessDelta) return Promise.resolve(report.readinessDelta);
        if (!environmentId || !report.runId) return Promise.resolve(null);
        var key = JSON.stringify([environmentId, report.runId]);
        var cache = VcfUpgradePrecheckUI.readinessDeltaCache;
        if (!Object.prototype.hasOwnProperty.call(cache, key)) {
            cache[key] = VcfUpgradePrecheckUI.fetchJson("/api/runs/delta?environmentId=" + encodeURIComponent(environmentId) +
                "&runId=" + encodeURIComponent(report.runId), true).then(function (delta) {
                    if (delta && (!delta.runId || delta.runId === report.runId)) return delta;
                    delete cache[key];
                    return null;
                }, function () {
                    delete cache[key];
                    return null;
                });
        }
        return cache[key];
    };

    VcfUpgradePrecheckUI.renderReadinessDelta = function (report) {
        if (VcfUpgradePrecheckUI.isRunning) return Promise.resolve();
        var environmentId = VcfUpgradePrecheckUI.reportEnvironmentId;
        return VcfUpgradePrecheckUI.getReportReadinessDelta(report, environmentId).then(function (delta) {
            if (VcfUpgradePrecheckUI.reportEnvironmentId === environmentId) applyReadinessDelta(report, delta);
        });
    };

    VcfUpgradePrecheckUI.clearReadinessSummary = function () {
        var box = document.getElementById("readiness-summary");
        box.innerHTML = "";
        box.className = "readiness-summary hidden";
    }

    // TEST-EXTRACT-SCOPE-START (see Tests/vcf-upgrade-precheck-ui.scope.test.js - evaluated verbatim,
    // keep self-contained)
    function isReportScopeExclusion(exclusion) {
        return exclusion && typeof exclusion.area === "string" && exclusion.area.trim() &&
            (exclusion.checkCount === undefined || (Number.isInteger(exclusion.checkCount) && exclusion.checkCount >= 0));
    }

    VcfUpgradePrecheckUI.findScopeExclusion = function (excludedAreas, area) {
        if (!Array.isArray(excludedAreas)) return null;
        return excludedAreas.find(function (exclusion) {
            return isReportScopeExclusion(exclusion) && exclusion.area === area;
        }) || null;
    }

    VcfUpgradePrecheckUI.scopeExclusionTooltip = function (exclusion) {
        return exclusion.hint ? exclusion.reason + ". " + exclusion.hint : exclusion.reason + ".";
    }

    // TEST-EXTRACT-SCOPE-END

    VcfUpgradePrecheckUI.renderAreaTiles = function (results, environmentType) {
        var tiles = document.getElementById("area-tiles");
        tiles.innerHTML = "";
        var counts = VcfUpgradePrecheckUI.countResultsBy(results, function (result) { return result.area; });
        VcfUpgradePrecheckUI.AREA_FILTER_TILES.forEach(function (entry) {
            var key = entry[0], label = entry[1];
            var count = counts.get(key) || 0;
            if (key === "Custom" && count === 0) return;
            var exclusion = count === 0 ? VcfUpgradePrecheckUI.findScopeExclusion(VcfUpgradePrecheckUI.currentScopeExclusions, key) : null;
            if (exclusion) {
                var scopeTile = VcfUpgradePrecheckUI.el("div", "tile tile-out-of-scope");
                scopeTile.tabIndex = 0;
                scopeTile.appendChild(VcfUpgradePrecheckUI.el("div", "label", label));
                scopeTile.appendChild(VcfUpgradePrecheckUI.el("div", "scope-state", "Not in scope"));
                scopeTile.appendChild(VcfUpgradePrecheckUI.el("div", "scope-reason", exclusion.reason));
                scopeTile.title = VcfUpgradePrecheckUI.scopeExclusionTooltip(exclusion);
                tiles.appendChild(scopeTile);
                return;
            }
            var tile = VcfUpgradePrecheckUI.el("button", "tile filter-tile" + (count === 0 ? " tile-zero" : "") + (VcfUpgradePrecheckUI.areaFilters[key] ? "" : " filter-off"));
            tile.type = "button";
            tile.setAttribute("aria-pressed", String(!!VcfUpgradePrecheckUI.areaFilters[key]));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "filter-check"));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "count", String(count)));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "label", label));
            tile.title = VcfUpgradePrecheckUI.filterTileTitle(label, VcfUpgradePrecheckUI.areaFilters[key]);
            tile.addEventListener("click", function () {
                VcfUpgradePrecheckUI.areaFilters[key] = !VcfUpgradePrecheckUI.areaFilters[key];
                tile.classList.toggle("filter-off", !VcfUpgradePrecheckUI.areaFilters[key]);
                tile.setAttribute("aria-pressed", String(VcfUpgradePrecheckUI.areaFilters[key]));
                tile.title = VcfUpgradePrecheckUI.filterTileTitle(label, VcfUpgradePrecheckUI.areaFilters[key]);
                VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
            });
            tiles.appendChild(tile);
        });
    }

    VcfUpgradePrecheckUI.renderDomainTiles = function (results) {
        var section = document.getElementById("domain-tiles-section");
        var tiles = document.getElementById("domain-tiles");
        tiles.innerHTML = "";
        VcfUpgradePrecheckUI.setDomainFilterTiles(results);
        renderDomainScopeSummary(VcfUpgradePrecheckUI.domainFilterTiles);
        var hasDomainTiles = VcfUpgradePrecheckUI.domainFilterTiles.length > 0;
        section.classList.toggle("hidden", !hasDomainTiles);
        document.getElementById("report-scope-filter-label").textContent = hasDomainTiles
            ? "Filter by component or domain"
            : "Filter by component";
        if (!hasDomainTiles) return;
        var counts = VcfUpgradePrecheckUI.countResultsBy(results, VcfUpgradePrecheckUI.resultDomainKey);
        VcfUpgradePrecheckUI.domainFilterTiles.forEach(function (entry) {
            var key = entry[0], label = entry[1], tooltip = entry[3];
            var count = counts.get(key) || 0;
            function titleText() {
                var action = VcfUpgradePrecheckUI.filterTileTitle(label, VcfUpgradePrecheckUI.domainFilters[key]);
                return tooltip ? tooltip + ". " + action : action;
            }
            var tile = VcfUpgradePrecheckUI.el("button", "tile filter-tile" + (count === 0 ? " tile-zero" : "") + (VcfUpgradePrecheckUI.domainFilters[key] ? "" : " filter-off"));
            tile.type = "button";
            tile.setAttribute("aria-pressed", String(!!VcfUpgradePrecheckUI.domainFilters[key]));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "filter-check"));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "count", String(count)));
            tile.appendChild(VcfUpgradePrecheckUI.el("span", "label", label));
            tile.title = titleText();
            tile.addEventListener("click", function () {
                VcfUpgradePrecheckUI.domainFilters[key] = !VcfUpgradePrecheckUI.domainFilters[key];
                tile.classList.toggle("filter-off", !VcfUpgradePrecheckUI.domainFilters[key]);
                tile.setAttribute("aria-pressed", String(VcfUpgradePrecheckUI.domainFilters[key]));
                tile.title = titleText();
                VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
            });
            tiles.appendChild(tile);
        });
    }

    // TEST-EXTRACT-DOMAINPILL-START (see Tests/vcf-upgrade-precheck-ui.domain-pill.test.js -
    // evaluated verbatim, keep self-contained)
    VcfUpgradePrecheckUI.domainPillLabel = function (domainType) {
        return domainType === "VCENTER" ? "vCenter" : "Domain";
    }

    VcfUpgradePrecheckUI.domainPillClass = function (domainType) {
        if (domainType === "MANAGEMENT") { return " result-domain-management"; }
        if (domainType) { return " result-domain-workload"; }
        return "";
    }
    // TEST-EXTRACT-DOMAINPILL-END

    // ESX/vSAN-area checks are executed per-vCenter and their TargetComponent is always a
    // vCenter FQDN, not an ESXi host or vSAN cluster - see New-VcfUpgradePrecheckPerDomainResult in
    // Connections.ps1.
    var TARGET_TYPE_LABELS = {
        "ESX": "vCenter",
        "vSAN": "vCenter",
        "vCenter": "vCenter",
        "Tanzu": "vCenter",
        "NSX": "NSX Manager",
        "SDDC Manager": "SDDC Manager",
        "Aria Suite": "Aria Suite Lifecycle"
    };

    // One SDDC-Manager-area check routes through the same per-vCenter merge helpers as
    // the ESX/vSAN checks above, so its TargetComponent is a vCenter FQDN too, despite the
    // "SDDC Manager" area - the Area-based table alone would mislabel it as targeting SDDC
    // Manager itself.
    // The "Aria Suite" area also covers aria_ops_*, aria_automation_*, and aria_ops_for_logs_*
    // checks, whose TargetComponent is an Aria Operations / Aria Automation / Aria Operations
    // for Logs FQDN, not vRSLCM's - the TARGET_TYPE_LABELS "Aria Suite" entry alone would
    // mislabel every one of them as targeting Aria Suite Lifecycle.
    var TARGET_TYPE_OVERRIDES_BY_CHECK_ID = {
        "sddc_cluster_resource_utilization": "vCenter",
        "aria_vm_cluster_placement": "vCenter",
        "aria_ops_adapter_collection_status": "Aria Operations",
        "aria_ops_collector_status": "Aria Operations",
        "aria_ops_collector_type": "Aria Operations",
        "aria_ops_critical_alert": "Aria Operations",
        "aria_ops_certificate_expiration": "Aria Operations",
        "aria_ops_license": "Aria Operations",
        "aria_ops_lifecycle_status": "Aria Operations",
        "aria_ops_appliance_readiness": "Aria Operations",
        "aria_ops_legacy_collector": "Aria Operations",
        "aria_ops_upgrade_health": "Aria Operations",
        "aria_ops_sizing_overview": "Aria Operations",
        "aria_ops_root_password_expiration": "Aria Operations",
        "aria_ops_ntp_status": "Aria Operations",
        "aria_ops_disk_space": "Aria Operations",
        "aria_ops_for_logs_disk_space": "Aria Operations for Logs",
        "aria_ops_for_networks_disk_space": "Aria Operations for Networks",
        "aria_ops_ssh_server_status": "Aria Operations",
        "aria_automation_lifecycle_status": "Aria Automation",
        "aria_automation_cloud_account_health": "Aria Automation",
        "aria_automation_vro_integration_health": "Aria Automation",
        "aria_automation_project_zone_configuration": "Aria Automation",
        "aria_automation_appliance_health": "Aria Automation",
        "aria_automation_certificate_expiration": "Aria Automation",
        "aria_automation_disk_space": "Aria Automation",
        "aria_automation_dns_configuration": "Aria Automation",
        "aria_automation_fips_status": "Aria Automation",
        "aria_automation_licensing": "Aria Automation",
        "aria_automation_ntp_status": "Aria Automation",
        "aria_automation_orchestrator_extension": "Aria Automation",
        "aria_automation_orchestrator_property": "Aria Automation",
        "aria_automation_root_password_expiration": "Aria Automation",
        "aria_automation_ssh_server_status": "Aria Automation",
        "aria_ops_for_logs_certificate_expiration": "Aria Operations for Logs",
        "aria_ops_for_logs_cluster_vip_status": "Aria Operations for Logs",
        "aria_ops_for_logs_license": "Aria Operations for Logs",
        "aria_ops_for_logs_lifecycle_status": "Aria Operations for Logs",
        "aria_ops_for_logs_vsphere_integration_status": "Aria Operations for Logs",
        "aria_ops_for_logs_log_forwarder_status": "Aria Operations for Logs",
        "aria_ops_for_logs_ntp_status": "Aria Operations for Logs",
        "aria_ops_for_logs_smtp_configuration": "Aria Operations for Logs",
        "aria_ops_for_logs_vidm_status": "Aria Operations for Logs",
        "aria_ops_for_logs_root_password_expiration": "Aria Operations for Logs",
        "aria_ops_for_logs_ssh_server_status": "Aria Operations for Logs",
        "aria_ops_for_networks_certificate_expiration": "Aria Operations for Networks",
        "aria_ops_for_networks_license": "Aria Operations for Networks",
        "aria_ops_for_networks_recent_backup": "Aria Operations for Networks",
        "aria_ops_for_networks_password_expiration": "Aria Operations for Networks",
        "aria_ops_for_networks_ntp_status": "Aria Operations for Networks",
        "aria_ops_for_networks_ssh_server_status": "Aria Operations for Networks",
        "vidm_account_password_expiration": "VMware Identity Manager (vIDM)",
        "vidm_root_password_expiration": "VMware Identity Manager (vIDM)",
        "vidm_dns": "VMware Identity Manager (vIDM)",
        "vidm_https_certificate_expiration": "VMware Identity Manager (vIDM)",
        "vidm_ntp_status": "VMware Identity Manager (vIDM)",
        "vidm_ssh_server_status": "VMware Identity Manager (vIDM)",
        "vidm_disk_space": "VMware Identity Manager (vIDM)",
        "vidm_lifecycle_status": "VMware Identity Manager (vIDM)"
    };

    // TEST-EXTRACT-TARGETLABEL-START (see Tests/vcf-upgrade-precheck-ui.target-label.test.js)
    var TARGET_TYPE_FRIENDLY_NAMES = {
        "ariaautomation": "Aria Automation",
        "ariaoperations": "Aria Operations",
        "vrslcm": "Aria Suite Lifecycle",
        "vrslm": "Aria Suite Lifecycle",
        "arialogs": "Aria Operations for Logs",
        "ariaoperationsforlogs": "Aria Operations for Logs",
        "ariaopsfornetworks": "Aria Operations for Networks",
        "ariaoperationsfornetworks": "Aria Operations for Networks",
        "vidm": "VMware Identity Manager (vIDM)"
    };

    VcfUpgradePrecheckUI.targetComponentLabel = function (checkId, area, targetComponent, targetType) {
        if (!targetComponent) return targetComponent;
        if (["esx_host_connectivity", "vsan_check_disk_and_group"].includes(checkId) && String(targetType).toLowerCase() === "esx") {
            return "vCenter: " + targetComponent;
        }
        if (typeof targetType === "string") {
            targetType = TARGET_TYPE_FRIENDLY_NAMES[targetType.trim().toLowerCase()] || targetType;
        }
        var vcfType = /^ops_/.test(checkId) ? "VCF Operations" : /^fleet_/.test(checkId) ? "VCF Fleet Manager" : "";
        var typeLabel = (typeof targetType === "string" && targetType.trim()) || vcfType || TARGET_TYPE_OVERRIDES_BY_CHECK_ID[checkId] || TARGET_TYPE_LABELS[area];
        return typeLabel ? typeLabel + ": " + targetComponent : targetComponent;
    }
    // TEST-EXTRACT-TARGETLABEL-END

    VcfUpgradePrecheckUI.resultScopeLabels = function (result) {
        var area = result.area || "";
        var component = result.component || "";
        var instanceName = result.instanceName || "";
        var legacyPrefix = area + " (";
        if (!instanceName && area && area !== "Custom" && area !== "Sample" &&
            component.startsWith(legacyPrefix) && component.endsWith(")")) {
            instanceName = component.slice(legacyPrefix.length, -1);
        }
        if (instanceName) {
            component = "SDDC Manager instance: " + instanceName;
        } else if (result.targetComponent && ["Aria Suite", "NSX", "SDDC Manager"].includes(area)) {
            component = VcfUpgradePrecheckUI.targetComponentLabel(result.checkId, area, result.targetComponent, result.targetType);
        }
        var areaPattern = area.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        var title = result.displayName || result.checkId || "";
        var areaInTitle = area && new RegExp("\\b" + areaPattern + "\\b", "i").test(title);
        var specificAriaComponent = area === "Aria Suite" && /^(Aria |VMware Identity Manager\b|vIDM\b)/i.test(component);
        return {
            area: areaInTitle || specificAriaComponent ? "" : area,
            domain: result.domain ? VcfUpgradePrecheckUI.domainPillLabel(result.domainType) + ": " + result.domain : "",
            component: component
        };
    };

    function checkDescriptionFor(area, displayName) {
        var checks = VcfUpgradePrecheckUI.checksByArea[area];
        if (!checks) return "";
        for (var i = 0; i < checks.length; i++) {
            if (checks[i].displayName === displayName) return checks[i].description || "";
        }
        return "";
    }

    VcfUpgradePrecheckUI.checkDescriptionFor = checkDescriptionFor;

    var upgradeTargetList = new Intl.ListFormat("en", { type: "conjunction" });

    VcfUpgradePrecheckUI.formatUpgradeTargets = function (components) {
        return upgradeTargetList.format(components) + (components.length === 1 ? " upgrade" : " upgrades");
    };

    function blockingImpact(result) {
        var label = "";
        var phases = [];
        if (result.blockedUpgradeSteps.length) {
            label = "Blocks " + result.blockedUpgradeSteps.join(", ");
            phases = result.blockedUpgradeSteps.map(function (step) { return step.replace(/ upgrade$/i, ""); });
        } else {
            var checks = VcfUpgradePrecheckUI.checksByArea[result.area] || [];
            var check = checks.find(function (entry) { return entry.id === result.checkId; });
            var components = check && check.blockingComponent;
            if (Array.isArray(components) && components.length) {
                label = "Blocks " + VcfUpgradePrecheckUI.formatUpgradeTargets(components);
                phases = components;
            }
        }
        if (!phases.length) return null;
        if (result.isFleetHealth) return { label: label, title: label };
        var phaseLabel = phases.length === 1 ? " phase" : " phases";
        return {
            label: label,
            title: "Resolve this issue before starting the " + upgradeTargetList.format(phases) + phaseLabel + " of the upgrade."
        };
    }

    VcfUpgradePrecheckUI.resultStatusBadge = function (result) {
        var failed = result.status === "Fail";
        var blocking = failed && result.blocking;
        return {
            className: "badge " + result.status + (blocking ? " blocking-failure" : ""),
            label: VcfUpgradePrecheckUI.statusLabel(result.status, blocking),
            impact: blocking ? blockingImpact(result) : null,
            title: failed ? (blocking ? "Will impact VCF Upgrade" : "May impact VCF Upgrade") : ""
        };
    };

    VcfUpgradePrecheckUI.renderFindingLinks = function (result, value) {
        var links = VcfUpgradePrecheckUI.renderTextWithLinks(value);
        if (result.checkId === "vcenter_deprecated_vm_network_adapters") {
            var supportLink = links.querySelector('a[href="https://knowledge.broadcom.com/external/article/447191"]');
            if (supportLink) {
                var icon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
                VcfUpgradePrecheckUI.setInlineSvg(icon, VcfUpgradePrecheckUI._INFO_ICON);
                icon.setAttribute("aria-hidden", "true");
                supportLink.classList.add("result-info-link");
                supportLink.prepend(icon);
            }
        }
        return links;
    };

    VcfUpgradePrecheckUI.findingFields = function (result, maintenanceGroups, fleetBackup) {
        var skipped = result.status === "Skipped";
        var showRemediation = ["Fail", "Warning", "Error"].includes(result.status);
        var standardEvidence = !maintenanceGroups && !fleetBackup;
        var custom = result.area === "Custom";
        var showDetail = result.status !== "Pass" ||
            ["vcenter_vm_hardware_compatibility", "vcenter_deprecated_vm_network_adapters",
                "vcenter_host_profile_version", "vcenter_multiwriter_enabled_vm", "vsan_inaccessible_object"].includes(result.checkId);
        return [
            ["Target", VcfUpgradePrecheckUI.targetComponentLabel(result.checkId, result.area, result.targetComponent, result.targetType)],
            ["Destination", result.destination],
            ["Information", standardEvidence && !skipped && result.information, "links"],
            ["Summary", result.summary, custom ? "literal" : ""],
            ["Detail", standardEvidence && showDetail && result.detail, custom ? "literal" : "links"],
            ["Evidence", result.evidenceIssue, "plain"],
            ["Validation Criteria", standardEvidence && !skipped && result.validationCriteria, "links"],
            ["Remediation", !fleetBackup && showRemediation && result.remediation, result.remediationIsPlainText ? "plain" : "links"],
            ["Remediation Link", showRemediation && VcfUpgradePrecheckUI.safeRemediationLink(result.remediationLink), "remediationLink"],
            ["Status Reference", VcfUpgradePrecheckUI.hclStatusLegendRows(result.checkId), "statusReference"],
            ["Exception", result.exception]
        ].filter(function (field) { return field[1]; });
    };

    function addResultSummaryClickHandler(summaryRow, nameText, toggle) {
        var mouseDown;
        summaryRow.addEventListener("mousedown", function (event) {
            mouseDown = nameText.contains(event.target) ? { x: event.clientX, y: event.clientY } : null;
        });
        summaryRow.addEventListener("click", function (event) {
            var dragged = event.detail > 0 && mouseDown &&
                (event.clientX !== mouseDown.x || event.clientY !== mouseDown.y);
            mouseDown = null;
            if (dragged) {
                var selection = window.getSelection();
                if (selection && !selection.isCollapsed && nameText.contains(selection.anchorNode)) return;
            }
            toggle();
        });
    }

    var expansionKeysByContent = new WeakMap();
    var expansionKeysByResults = new WeakMap();

    var reportNotes;

    function updateCheckNoteCount(button) {
        var count = reportNotes?.counts?.get(button.dataset.checkId) || 0;
        var label = plural(count, "note");
        button.hidden = count === 0;
        button.textContent = label;
        button.setAttribute("aria-label", "View " + label + " for " + button.dataset.checkName);
    }

    VcfUpgradePrecheckUI.updateReportNoteCounts = function (environmentId, notes) {
        if (reportNotes?.environmentId !== environmentId || VcfUpgradePrecheckUI.reportEnvironmentId !== environmentId) return;
        var counts = new Map();
        (notes || []).forEach(function (note) {
            if (note.checkId) counts.set(note.checkId, (counts.get(note.checkId) || 0) + 1);
        });
        reportNotes.counts = counts;
        document.querySelectorAll("#results .check-note-count").forEach(updateCheckNoteCount);
    };

    async function loadReportNoteCounts(environmentId) {
        if (!VcfUpgradePrecheckUI.hasEnvironmentNotebook?.(environmentId) || reportNotes?.environmentId === environmentId) return;
        var state = { environmentId: environmentId };
        reportNotes = state;
        try {
            var notes = await VcfUpgradePrecheckUI.loadEnvironmentNotes(environmentId);
            if (reportNotes === state && !state.counts) VcfUpgradePrecheckUI.updateReportNoteCounts(environmentId, notes);
        } catch {
            if (reportNotes === state && !state.counts) state.counts = new Map();
        }
    }

    function makeCheckNoteCountButton(environmentId, context) {
        var button = VcfUpgradePrecheckUI.el("button", "result-sort-option check-note-count");
        button.type = "button";
        button.dataset.checkId = context.checkId;
        button.dataset.checkName = context.checkName || context.checkId;
        button.setAttribute("aria-haspopup", "dialog");
        button.setAttribute("aria-controls", "environment-notebook");
        button.addEventListener("click", function () {
            VcfUpgradePrecheckUI.openEnvironmentNotebook(environmentId, this, context);
        });
        updateCheckNoteCount(button);
        return button;
    }

    function makeCheckNoteButton(environmentId, context) {
        var button = VcfUpgradePrecheckUI.el("button", "result-sort-option check-note-shortcut", "Add note");
        button.type = "button";
        button.setAttribute("aria-label", "Add note for " + (context.checkName || context.checkId));
        button.setAttribute("aria-haspopup", "dialog");
        button.setAttribute("aria-controls", "check-note-composer");
        button.addEventListener("click", function () {
            VcfUpgradePrecheckUI.openCheckNote(environmentId, this, context);
        });
        return button;
    }

    VcfUpgradePrecheckUI.supervisorResultAttributes = function (result) {
        if (result.area !== "vCenter" || typeof result.targetComponent !== "string" || !result.targetComponent.trim() ||
            !VcfUpgradePrecheckUI.supervisorResultLabel(result.checkId)) return {};
        return {
            "supervisor-check": result.checkId,
            vcenter: result.targetComponent,
            "vcenter-version": result.vcenterVersion || "",
            manager: result.executionManager || result.instanceName || "",
            scope: result.domain || "",
            "no-supervisor": result.status === "Skipped" && /^No Supervisor(?:\/Workload Management cluster)? is enabled(?: on this vCenter)?\.$|^vSphere Supervisor is not deployed \(no Supervisor clusters found\)\.$/.test(result.detail),
        };
    };

    function renderResultRow(result, resultKey, runId) {
        var row = VcfUpgradePrecheckUI.el("div", "result-row" + (result.checkId === "esx_maintenance_readiness" ? " maintenance-result" : ""));
        Object.entries(VcfUpgradePrecheckUI.supervisorResultAttributes(result)).forEach(function ([name, value]) {
            row.setAttribute("data-" + name, value);
        });
        var summaryRow = VcfUpgradePrecheckUI.el("button", "result-summary");
        summaryRow.type = "button";

        var checkDescription = checkDescriptionFor(result.area, result.displayName);
        if (checkDescription) row.classList.add("has-description");

        var statusBadge = VcfUpgradePrecheckUI.resultStatusBadge(result);
        var badge = VcfUpgradePrecheckUI.el("span", statusBadge.className, statusBadge.label);
        if (statusBadge.title) badge.title = statusBadge.title;
        summaryRow.appendChild(badge);

        var nameWrap = VcfUpgradePrecheckUI.el("span", "result-name");
        var nameText = VcfUpgradePrecheckUI.el("span", "result-name-text");
        nameText.appendChild(document.createTextNode(result.displayName || result.checkId));
        nameText.title = result.displayName || result.checkId;
        nameWrap.appendChild(nameText);
        var scopeLabels = VcfUpgradePrecheckUI.resultScopeLabels(result);
        if (scopeLabels.area) {
            nameWrap.appendChild(VcfUpgradePrecheckUI.el("span", "result-area", "(" + scopeLabels.area + ")"));
        }
        if (scopeLabels.domain) {
            nameWrap.appendChild(VcfUpgradePrecheckUI.el("span", "result-domain" + VcfUpgradePrecheckUI.domainPillClass(result.domainType), scopeLabels.domain));
        }
        if (scopeLabels.component) {
            nameWrap.appendChild(VcfUpgradePrecheckUI.el("span", "result-domain result-domain-component", scopeLabels.component));
        }
        if (result.optionalDiagnostic) {
            nameWrap.appendChild(VcfUpgradePrecheckUI.el("span", "result-optional-diagnostic", "Optional diagnostic"));
        }
        if (result.status === "Skipped" && result.skipReasonTag) {
            var skipReasonPill = VcfUpgradePrecheckUI.el("span", "result-skip-reason", result.skipReasonTag);
            skipReasonPill.title = result.detail || result.skipReasonTag;
            nameWrap.appendChild(skipReasonPill);
        }
        if (statusBadge.impact) {
            var impact = VcfUpgradePrecheckUI.el("span", "result-upgrade-impact", statusBadge.impact.label);
            impact.title = statusBadge.impact.title;
            nameWrap.appendChild(impact);
        }
        summaryRow.appendChild(nameWrap);

        var detail = VcfUpgradePrecheckUI.el("dl", "result-detail");
        var maintenanceGroups = VcfUpgradePrecheckUI.hasMaintenanceGroups(result);
        var fleetBackup = result.checkId === "fleet_backup" ? VcfUpgradePrecheckUI.renderFleetBackup(result) : null;
        VcfUpgradePrecheckUI.findingFields(result, maintenanceGroups, fleetBackup).forEach(function (field) {
            var label = field[0], value = field[1], kind = field[2];
            detail.appendChild(VcfUpgradePrecheckUI.el("dt", null, label));
            var dd = VcfUpgradePrecheckUI.el("dd");
            if (label === "Remediation" && maintenanceGroups) dd.className = "result-remediation";
            if (kind === "statusReference") {
                dd.className = "hcl-status-reference";
                dd.appendChild(VcfUpgradePrecheckUI.renderRowsTable(value, true));
                detail.appendChild(dd);
                return;
            }
            if (kind === "remediationLink") {
                var link = VcfUpgradePrecheckUI.el("a");
                link.href = value.url;
                link.rel = "noopener noreferrer";
                link.textContent = value.label;
                dd.appendChild(link);
                detail.appendChild(dd);
                return;
            }
            if (kind === "plain") {
                dd.textContent = String(value);
                dd.style.whiteSpace = "pre-wrap";
                detail.appendChild(dd);
                return;
            }
            if (kind === "literal") {
                VcfUpgradePrecheckUI.appendCheckText(dd, value);
                dd.style.whiteSpace = "pre-wrap";
                detail.appendChild(dd);
                return;
            }
            if (kind === "links") {
                dd.appendChild(VcfUpgradePrecheckUI.renderFindingLinks(result, value));
            } else {
                VcfUpgradePrecheckUI.appendCheckText(dd, value);
            }
            detail.appendChild(dd);
        });
        var resultRows = result.checkId === "password_complexity" ? VcfUpgradePrecheckUI.sortPasswordComplexityRows(result.rows || [])
            : VcfUpgradePrecheckUI.sortResultRows(result);
        if (result.checkId === "nsxt_certificate_expiration") resultRows = VcfUpgradePrecheckUI.compactNsxCertificateRows(resultRows);
        if (result.checkId === "aria_ops_for_networks_certificate_expiration") resultRows = VcfUpgradePrecheckUI.compactNetworksCertificateRows(resultRows);
        if (result.checkId === "aria_ops_critical_alert" || result.checkId === "ops_active_critical_alert") resultRows = VcfUpgradePrecheckUI.groupAlertRows(resultRows);
        if (result.checkId === "aria_ops_adapter_collection_status" || result.checkId === "ops_adapter_collection") resultRows = VcfUpgradePrecheckUI.groupAdapterRows(resultRows);
        var precheckTable = result.checkId === "sddc_pre_check_ui" ? VcfUpgradePrecheckUI.renderPrecheckFindings(resultRows, resultKey) : null;
        var rowsTable = fleetBackup ? fleetBackup : result.checkId === "esx_distributed_networking"
            ? VcfUpgradePrecheckUI.renderDistributedNetworking(resultRows, resultKey)
            : result.checkId === "esx_stored_credential_validity"
                ? VcfUpgradePrecheckUI.renderStoredCredentialValidity(resultRows, resultKey)
            : result.checkId === "vsan_diskformat_version_check"
                ? VcfUpgradePrecheckUI.renderDiskFormat(resultRows, resultKey)
            : result.checkId === "vsan_witnessnode_version"
                ? VcfUpgradePrecheckUI.renderWitnessVersion(resultRows, resultKey)
            : result.checkId === "vcenter_check_drs_and_affinity_rule"
                ? VcfUpgradePrecheckUI.renderClusterRules(resultRows, resultKey)
            : result.checkId === "vsan_health_check"
                ? VcfUpgradePrecheckUI.renderVsanHealth(resultRows, resultKey, result.hostDetails)
            : result.checkId === "vsan_resync_headroom"
                ? VcfUpgradePrecheckUI.renderVsanResyncHeadroom(resultRows, resultKey, true)
            : result.checkId === "sddc_version_alias_check"
                ? VcfUpgradePrecheckUI.renderVersionFindings(resultRows, resultKey)
            : result.checkId === "password_complexity"
                ? VcfUpgradePrecheckUI.renderPasswordFindings(resultRows, resultKey)
            : result.checkId === "vcenter_verify_certificate_expirationdate"
                ? VcfUpgradePrecheckUI.renderMachineCertificateFindings(resultRows, resultKey)
            : precheckTable ? precheckTable
            : maintenanceGroups ? VcfUpgradePrecheckUI.renderMaintenanceReadiness(resultRows, resultKey, true)
            : result.checkId === "ops_license_utilization" ? VcfUpgradePrecheckUI.renderLicenseUtilizationRows(resultRows)
            : result.checkId === "sddc_check_failed_task" ? VcfUpgradePrecheckUI.renderFailedTaskRows(resultRows)
            : result.checkId === "nsxt_alarm" ? VcfUpgradePrecheckUI.renderSeverityFilteredRows(resultRows)
            : VcfUpgradePrecheckUI.renderStatusFilteredRows(resultRows);
        if (rowsTable) {
            detail.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Results"));
            var rowsDd = VcfUpgradePrecheckUI.el("dd");
            [maintenanceGroups && result.detail, result.rowsCaption].filter(Boolean).forEach(function (value) {
                var caption = VcfUpgradePrecheckUI.el("div", "rows-caption");
                VcfUpgradePrecheckUI.appendCheckText(caption, value);
                rowsDd.appendChild(caption);
            });
            rowsDd.appendChild(rowsTable);
            detail.appendChild(rowsDd);
        }
        if (maintenanceGroups) {
            var methodology = VcfUpgradePrecheckUI.el("dd");
            methodology.appendChild(VcfUpgradePrecheckUI.maintenanceMethodology(result, resultKey));
            detail.appendChild(methodology);
        }
        var partnerColumns = result.table && Array.isArray(result.table.columns) && Array.isArray(result.table.rows)
            ? VcfUpgradePrecheckUI.partnerTableColumns(result.table.columns) : [];
        if (partnerColumns.length) {
            var partnerTable = VcfUpgradePrecheckUI.el("table", "rows-table");
            var partnerHead = VcfUpgradePrecheckUI.el("tr");
            partnerColumns.forEach(function (column) {
                partnerHead.appendChild(VcfUpgradePrecheckUI.el("th", null, column.label));
            });
            partnerTable.appendChild(partnerHead);
            result.table.rows.forEach(function (row) {
                var tableRow = VcfUpgradePrecheckUI.el("tr");
                partnerColumns.forEach(function (column) {
                    var value = row[column.key];
                    var cell = VcfUpgradePrecheckUI.el("td");
                    VcfUpgradePrecheckUI.appendCheckText(cell, value);
                    cell.dataset.label = column.label;
                    tableRow.appendChild(cell);
                });
                partnerTable.appendChild(tableRow);
            });
            if (result.table.rows.length === 0) {
                var emptyRow = VcfUpgradePrecheckUI.el("tr");
                var emptyCell = VcfUpgradePrecheckUI.el("td", null, "No rows");
                emptyCell.colSpan = partnerColumns.length;
                emptyRow.appendChild(emptyCell);
                partnerTable.appendChild(emptyRow);
            }
            detail.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Results"));
            var partnerDd = VcfUpgradePrecheckUI.el("dd");
            partnerDd.appendChild(partnerTable);
            detail.appendChild(partnerDd);
        }
        var hostDetailCards = result.checkId === "vsan_health_check" ? null :
            VcfUpgradePrecheckUI.renderHostDetailCards(result.hostDetails, resultKey, result.hostDetailsLabel);
        if (hostDetailCards) {
            var hostDetailsDd = VcfUpgradePrecheckUI.el("dd");
            hostDetailsDd.appendChild(hostDetailCards);
            detail.appendChild(hostDetailsDd);
        }

        if (result.skippedClusters && result.skippedClusters.length) {
            var skippedDd = VcfUpgradePrecheckUI.el("dd");
            result.skippedClusters.forEach(function (clusterName) {
                skippedDd.appendChild(VcfUpgradePrecheckUI.el("span", "cluster-badge neutral", clusterName + " - Skipped - no vSAN"));
            });
            detail.appendChild(skippedDd);
        }

        if (result.interopSnapshot || typeof result.durationMs === "number") {
            var footer = VcfUpgradePrecheckUI.el("div", "check-result-footer");
            if (result.interopSnapshot) {
                var snapshot = result.interopSnapshot;
                var snapshotLabel = VcfUpgradePrecheckUI.el("div", "interop-snapshot", snapshot.label);
                var time = VcfUpgradePrecheckUI.el("time", null, snapshot.retrieved);
                time.dateTime = snapshot.isoTime;
                snapshotLabel.appendChild(time);
                snapshotLabel.appendChild(document.createTextNode(snapshot.age));
                footer.appendChild(snapshotLabel);
                VcfUpgradePrecheckUI.localizeInteropSnapshotTimes(footer);
            }
            if (typeof result.durationMs === "number") {
                footer.appendChild(VcfUpgradePrecheckUI.el("div", "check-duration-badge", VcfUpgradePrecheckUI.formatCheckDuration(result.durationMs)));
            }
            detail.appendChild(footer);
        }

        var chevron = VcfUpgradePrecheckUI.el("span", "result-chevron", "▼");
        summaryRow.appendChild(chevron);
        row.appendChild(summaryRow);
        if (checkDescription) {
            var infoIcon = VcfUpgradePrecheckUI.el("span", "result-info-icon result-description-tip");
            VcfUpgradePrecheckUI.setInlineSvg(infoIcon, VcfUpgradePrecheckUI._INFO_ICON);
            infoIcon.setAttribute("data-tooltip", checkDescription);
            row.appendChild(infoIcon);
        }

        detail.dataset.resultKey = [result.checkId, result.area, result.component, result.domain, result.targetComponent].join("|");
        expansionKeysByContent.set(detail, resultKey);
        detail.id = "result-detail-" + (++VcfUpgradePrecheckUI.resultDetailId);
        summaryRow.setAttribute("aria-controls", detail.id);
        if (VcfUpgradePrecheckUI.expandedResultKeys[resultKey] || VcfUpgradePrecheckUI.allTilesExpanded) {
            detail.classList.add("open");
            chevron.classList.add("open");
        }
        summaryRow.setAttribute("aria-expanded", detail.classList.contains("open") ? "true" : "false");

        addResultSummaryClickHandler(summaryRow, nameText, function () {
            detail.classList.toggle("open");
            chevron.classList.toggle("open");
            summaryRow.setAttribute("aria-expanded", detail.classList.contains("open") ? "true" : "false");
            if (detail.classList.contains("open")) {
                VcfUpgradePrecheckUI.expandedResultKeys[resultKey] = true;
            } else {
                delete VcfUpgradePrecheckUI.expandedResultKeys[resultKey];
            }
        });

        var environmentId = VcfUpgradePrecheckUI.reportEnvironmentId;
        if (result.checkId && VcfUpgradePrecheckUI.hasEnvironmentNotebook?.(environmentId)) {
            var noteAction = VcfUpgradePrecheckUI.el("div", "check-note-action");
            var noteContext = {
                checkId: result.checkId,
                checkName: result.displayName,
                checkScope: [scopeLabels.area, scopeLabels.domain, scopeLabels.component].filter(Boolean).join(" · "),
                runId: runId || ""
            };
            row.insertBefore(makeCheckNoteCountButton(environmentId, noteContext), summaryRow.nextSibling);
            var noteHelp = VcfUpgradePrecheckUI.el("span", "result-info-icon check-note-help");
            VcfUpgradePrecheckUI.setInlineSvg(noteHelp, VcfUpgradePrecheckUI._INFO_ICON);
            noteHelp.setAttribute("data-tooltip", "Add a note about this check to the environment’s Notes.");
            noteAction.append(noteHelp, makeCheckNoteButton(environmentId, noteContext));
            row.appendChild(noteAction);
        }
        row.appendChild(detail);
        return row;
    }

    function renderDomainScopeSummary(domainTiles) {
        var summary = document.getElementById("domain-scope-summary");
        var names = domainTiles.filter(function (tile) { return tile[0] !== VcfUpgradePrecheckUI.NON_DOMAIN_KEY; })
            .map(function (tile) { return tile[1]; });
        summary.innerHTML = "";
        if (names.length === 0) {
            summary.classList.add("hidden");
            return;
        }
        summary.appendChild(VcfUpgradePrecheckUI.el("div", "", "Showing results for: " + names.join(", ")));
        summary.classList.remove("hidden");
    }

    VcfUpgradePrecheckUI.sortResultsForDisplay = function (results, mode) {
        if ((mode || VcfUpgradePrecheckUI.resultSortMode) === "alphabetical") {
            var collator = new Intl.Collator(undefined, { sensitivity: "base" });
            return results.slice().sort(function (a, b) {
                return collator.compare(String(a.displayName || a.checkId || ""), String(b.displayName || b.checkId || ""));
            });
        }
        return results.slice().sort(function (a, b) {
            var orderA = VcfUpgradePrecheckUI.STATUS_ORDER[a.status] != null ? VcfUpgradePrecheckUI.STATUS_ORDER[a.status] : 99;
            var orderB = VcfUpgradePrecheckUI.STATUS_ORDER[b.status] != null ? VcfUpgradePrecheckUI.STATUS_ORDER[b.status] : 99;
            if (orderA !== orderB) return orderA - orderB;
            if (a.blocking !== b.blocking) return a.blocking ? -1 : 1;
            // Sort by area within the same status and blocking flag
            var areaOrderA = VcfUpgradePrecheckUI.AREA_ORDER[a.area] != null ? VcfUpgradePrecheckUI.AREA_ORDER[a.area] : 99;
            var areaOrderB = VcfUpgradePrecheckUI.AREA_ORDER[b.area] != null ? VcfUpgradePrecheckUI.AREA_ORDER[b.area] : 99;
            return areaOrderA - areaOrderB;
        });
    }

    function renderFilterHiddenSummary(hiddenResults) {
        var wrap = document.getElementById("filter-hidden-summary");
        var text = document.getElementById("filter-hidden-summary-text");
        var list = document.getElementById("filter-hidden-summary-list");
        if (hiddenResults.length === 0) {
            wrap.open = false;
            wrap.classList.add("hidden");
            text.textContent = "";
            list.innerHTML = "";
            return;
        }
        text.textContent = hiddenResults.length + " check" + (hiddenResults.length === 1 ? "" : "s") + " hidden by the selected tiles";
        list.innerHTML = "";
        hiddenResults.forEach(function (result) {
            var item = document.createElement("li");
            item.textContent = (result.displayName || result.checkId) + " (" + result.status + ")";
            list.appendChild(item);
        });
        wrap.classList.remove("hidden");
    }

    var SKIP_GROUP_KEY = "__skipped-group__";

    function renderSkipGroupRow(skippedResults, expansionKeys, runId) {
        var row = VcfUpgradePrecheckUI.el("div", "result-row skip-group");
        var summaryRow = VcfUpgradePrecheckUI.el("button", "result-summary");
        summaryRow.type = "button";

        var badge = VcfUpgradePrecheckUI.el("span", "badge Skipped", VcfUpgradePrecheckUI.statusLabel("Skipped"));
        summaryRow.appendChild(badge);

        var nameWrap = VcfUpgradePrecheckUI.el("span", "result-name");
        var nameText = VcfUpgradePrecheckUI.el("span", "result-name-text", VcfUpgradePrecheckUI.skipGroupTitle(skippedResults));
        nameWrap.appendChild(nameText);
        summaryRow.appendChild(nameWrap);

        var count = VcfUpgradePrecheckUI.el("span", "skip-group-count",
            skippedResults.length + " check" + (skippedResults.length === 1 ? "" : "s"));
        summaryRow.appendChild(count);

        var chevron = VcfUpgradePrecheckUI.el("span", "result-chevron", "▼");
        summaryRow.appendChild(chevron);

        var body = VcfUpgradePrecheckUI.el("div", "skip-group-body");
        skippedResults.forEach(function (result) {
            body.appendChild(renderResultRow(result, expansionKeys.get(result), runId));
        });

        expansionKeysByContent.set(body, SKIP_GROUP_KEY);
        body.id = "result-detail-" + (++VcfUpgradePrecheckUI.resultDetailId);
        summaryRow.setAttribute("aria-controls", body.id);
        if (VcfUpgradePrecheckUI.expandedResultKeys[SKIP_GROUP_KEY] || VcfUpgradePrecheckUI.allTilesExpanded) {
            body.classList.add("open");
            chevron.classList.add("open");
        }
        summaryRow.setAttribute("aria-expanded", body.classList.contains("open") ? "true" : "false");

        addResultSummaryClickHandler(summaryRow, nameText, function () {
            body.classList.toggle("open");
            chevron.classList.toggle("open");
            summaryRow.setAttribute("aria-expanded", body.classList.contains("open") ? "true" : "false");
            if (body.classList.contains("open")) {
                VcfUpgradePrecheckUI.expandedResultKeys[SKIP_GROUP_KEY] = true;
            } else {
                delete VcfUpgradePrecheckUI.expandedResultKeys[SKIP_GROUP_KEY];
            }
        });

        row.appendChild(summaryRow);
        row.appendChild(body);
        return row;
    }

    function getResultExpansionKeys(results) {
        var cachedKeys = expansionKeysByResults.get(results);
        if (cachedKeys) return cachedKeys;
        var frequencies = new Map();
        var identities = results.map(function (result) {
            var identity = JSON.stringify([
                result.checkId, result.area, result.component, result.instanceName, result.domain, result.targetComponent,
                result.displayName, result.startedAt, result.detail, result.exception, result.status,
            ]);
            frequencies.set(identity, (frequencies.get(identity) || 0) + 1);
            return identity;
        });
        var occurrences = new Map();
        var keys = new Map(results.map(function (result, index) {
            var identity = identities[index];
            if (frequencies.get(identity) > 1) {
                identity += JSON.stringify([result.summary, result.rows, result.hostDetails, result.table]);
            }
            var occurrence = occurrences.get(identity) || 0;
            occurrences.set(identity, occurrence + 1);
            return [result, identity + ":" + occurrence];
        }));
        expansionKeysByResults.set(results, keys);
        return keys;
    }

    VcfUpgradePrecheckUI.renderResults = function (results, report = VcfUpgradePrecheckUI.currentReport) {
        var runId = report?.runId;
        VcfUpgradePrecheckUI.resultDetailId = 0;
        VcfUpgradePrecheckUI.currentNormalizedResults = results;
        var sorted = VcfUpgradePrecheckUI.sortResultsForDisplay(results);
        var query = resultSearch.value.trim();
        var eligible = [];
        var hidden = [];
        sorted.forEach(function (result) {
            (VcfUpgradePrecheckUI.isResultVisible(result) ? eligible : hidden).push(result);
        });
        var visible = query ? eligible.filter(function (result) {
            var label = result.targetComponent && VcfUpgradePrecheckUI.supervisorResultLabel(result.checkId);
            if (!label) return VcfUpgradePrecheckUI.matchesResultSearch(result, query);
            return VcfUpgradePrecheckUI.matchesResultSearch({ displayName: (result.displayName || result.checkId) + " " + label }, query);
        }) : eligible;
        document.getElementById("status-filter-summary").textContent = VcfUpgradePrecheckUI.statusFilters.blockingFailures
            ? "Showing " + visible.length + " blocking failure" + (visible.length === 1 ? "" : "s") : "";
        var container = document.getElementById("results");
        container.innerHTML = "";
        container.dataset.vcenter = report?.vcenterFqdn || "";
        container.dataset.vcenterVersion = report?.vcenterVersion || "";
        container.dataset.destination = report?.scope?.requestedVcfDestinationRelease || "";
        container.appendChild(VcfUpgradePrecheckUI.el("div", "results-showing", "Showing " + visible.length + " of " + results.length + " checks"));
        var skipped = visible.filter(function (result) { return result.status === "Skipped"; });
        var nonSkipped = visible.filter(function (result) { return result.status !== "Skipped"; });
        var indexes = new Map(results.map(function (result, index) { return [result, index]; }));
        var expansionKeys = getResultExpansionKeys(results);
        nonSkipped.forEach(function (result) {
            var row = renderResultRow(result, expansionKeys.get(result), runId);
            row.id = "check-" + indexes.get(result);
            container.appendChild(row);
        });
        if (skipped.length > 0) {
            container.appendChild(renderSkipGroupRow(skipped, expansionKeys, runId));
        }
        VcfUpgradePrecheckUI.groupSupervisorResults(container, VcfUpgradePrecheckUI.supervisorResultLabel).forEach(function (group, scopeKey) {
            var key = "supervisor:" + scopeKey;
            group.open = !!(VcfUpgradePrecheckUI.expandedResultKeys[key] || VcfUpgradePrecheckUI.allTilesExpanded);
            group.addEventListener("toggle", function () {
                if (!group.isConnected) return;
                if (group.open) VcfUpgradePrecheckUI.expandedResultKeys[key] = true;
                else delete VcfUpgradePrecheckUI.expandedResultKeys[key];
            });
        });
        var otherSkipped = container.querySelector(".skip-group");
        if (otherSkipped) {
            var remaining = skipped.filter(function (result) { return !Object.keys(VcfUpgradePrecheckUI.supervisorResultAttributes(result)).length; });
            otherSkipped.querySelector(".result-name-text").textContent = VcfUpgradePrecheckUI.skipGroupTitle(remaining);
            otherSkipped.querySelector(".skip-group-count").textContent = remaining.length + " check" + (remaining.length === 1 ? "" : "s");
        }
        renderFilterHiddenSummary(hidden);
        var searchCount = document.getElementById("result-search-count");
        searchCount.textContent = query ? visible.length + " of " + results.length + " checks match" : "";
        renderEmptyResults(visible.length, eligible.length, results.length);
    }

    function renderEmptyResults(visibleCount, eligibleCount, totalCount) {
        emptyState.hidden = visibleCount > 0;
        if (visibleCount) return;
        var message = "No findings are available for this scan.";
        if (totalCount) message = eligibleCount ? "No findings match your search." : "No findings match the selected filters.";
        if (emptyMessage.textContent !== message) emptyMessage.textContent = message;
        emptyAction.hidden = !totalCount;
        emptyAction.textContent = eligibleCount ? "Clear search" : "Reset filters";
        emptyAction.onclick = function () {
            if (eligibleCount) {
                resultSearch.value = "";
                VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
            } else {
                setReportFilters();
            }
            resultSearch.focus();
        };
    }

    function viewReportErrors() {
        setReportFilters("error");
        var firstRow = document.querySelector("#results > .result-row");
        if (!firstRow) return;
        if (firstRow.classList.contains("supervisor-group")) {
            firstRow.open = true;
            firstRow = firstRow.querySelector(".supervisor-group-body > .result-row");
        }
        var firstError = firstRow.querySelector(":scope > .result-summary");
        firstError.focus({ preventScroll: true });
        firstError.scrollIntoView({ block: "center" });
    }

    function setTileRowOpen(row, open) {
        if (row.classList.contains("supervisor-group")) {
            row.open = open;
            return;
        }
        var summaryRow = row.querySelector(":scope > .result-summary");
        var chevron = row.querySelector(":scope > .result-summary > .result-chevron");
        var content = row.querySelector(":scope > .result-detail") || row.querySelector(":scope > .skip-group-body");
        if (!content) return;
        content.classList.toggle("open", open);
        if (summaryRow) summaryRow.setAttribute("aria-expanded", open ? "true" : "false");
        if (chevron) chevron.classList.toggle("open", open);
        var key = expansionKeysByContent.get(content);
        if (!key) return;
        if (open) {
            VcfUpgradePrecheckUI.expandedResultKeys[key] = true;
        } else {
            delete VcfUpgradePrecheckUI.expandedResultKeys[key];
        }
    }

    function updateToggleAllTilesButton() {
        document.getElementById("toggle-all-tiles-button").textContent = VcfUpgradePrecheckUI.allTilesExpanded ? "Collapse all" : "Expand all";
    }

    function toggleAllTiles() {
        VcfUpgradePrecheckUI.allTilesExpanded = !VcfUpgradePrecheckUI.allTilesExpanded;
        document.querySelectorAll("#results .result-row").forEach(function (row) {
            setTileRowOpen(row, VcfUpgradePrecheckUI.allTilesExpanded);
        });
        updateToggleAllTilesButton();
    }

    document.getElementById("toggle-all-tiles-button").addEventListener("click", toggleAllTiles);

    resultSearch.addEventListener("input", function () {
        if (VcfUpgradePrecheckUI.currentNormalizedResults && VcfUpgradePrecheckUI.currentNormalizedResults.length > 0) {
            VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
        }
    });

    document.querySelectorAll(".result-sort-group button[data-sort-mode]").forEach(function (button) {
        button.addEventListener("click", function () {
            VcfUpgradePrecheckUI.resultSortMode = button.dataset.sortMode;
            document.querySelectorAll(".result-sort-group button[data-sort-mode]").forEach(function (other) {
                other.setAttribute("aria-pressed", other === button ? "true" : "false");
            });
            if (VcfUpgradePrecheckUI.currentNormalizedResults && VcfUpgradePrecheckUI.currentNormalizedResults.length > 0) {
                VcfUpgradePrecheckUI.renderResults(VcfUpgradePrecheckUI.currentNormalizedResults);
            }
        });
    });

    VcfUpgradePrecheckUI.safeRemediationLink = function (link) {
        if (!link || typeof link.label !== "string" || !link.label.trim() || typeof link.url !== "string" || !link.url.startsWith("https://")) return null;
        try {
            var parsed = new URL(link.url);
            if (parsed.protocol !== "https:" || !parsed.hostname || parsed.username || parsed.password || parsed.hash) return null;
            return { label: link.label, url: link.url };
        } catch (_) {
            return null;
        }
    };

    function splitInteropSnapshot(detail) {
        var match = /(?:^|\s+)Interop data snapshot: version (?<version>\d{4}\.\d{2}\.\d{2}-\d{6}) \((?<source>shipped|downloaded)\), retrieved (?<retrieved>\d{4}-\d{2}-\d{2} UTC|[A-Za-z]+ \d{1,2}, \d{4} at \d{1,2}:\d{2} [AP]M UTC[+-]\d{2}:\d{2})(?<age>, \d+ days? old\.)$/.exec(detail || "");
        if (!match) return null;
        var snapshot = match.groups;
        var isoTime = snapshot.version.replace(/(\d{4})\.(\d{2})\.(\d{2})-(\d{2})(\d{2})(\d{2})/, "$1-$2-$3T$4:$5:$6.000Z");
        var date = new Date(isoTime);
        if (isoTime.startsWith("0000-") || isNaN(date.getTime()) || date.toISOString() !== isoTime) return null;
        var source = snapshot.source === "shipped" ? "included with VCF Upgrade PreCheck" : "installed update";
        var label = "Compatibility data version " + snapshot.version + " (" + source + "), retrieved ";
        return { detail: detail.slice(0, match.index), label: label, isoTime: isoTime, retrieved: snapshot.retrieved, age: snapshot.age };
    }

    var reportVerdicts = new Map([
        ["pass", "Pass"], ["warning", "Warning"], ["fail", "Fail"], ["error", "Error"], ["skipped", "Skipped"],
    ]);

    function reportVerdict(status) {
        return typeof status === "string" ? reportVerdicts.get(status.toLowerCase()) : undefined;
    }

    VcfUpgradePrecheckUI.reportFindingVerdict = function (row) {
        return row && typeof row.CheckId === "string" && row.CheckId.trim() ? reportVerdict(row.Status) : undefined;
    };

    function reportEvidenceRecords(value, label, issues) {
        if (value == null) return [];
        if (Array.isArray(value)) {
            var isRecord = function (record) { return record && typeof record === "object" && !Array.isArray(record); };
            if (value.every(isRecord)) return value;
            issues.add(label);
            return value.filter(isRecord);
        }
        issues.add(label);
        return [];
    }

    VcfUpgradePrecheckUI.normalizeResult = function (raw) {
        var detail = raw.Detail;
        var status = reportVerdict(raw.Status) || raw.Status;
        if (raw.CheckId === "esx_server_compatibility" && typeof detail === "string") {
            detail = detail.replace(/(?:^|\s+)ESX server compatibility snapshot: (?:retrieved [0-9]{4}-[0-9]{2}-[0-9]{2} UTC, [0-9]+ days? old|retrieval date unknown)\.(?=\s+Interop data snapshot: version |$)/, "").trimStart();
        }
        var interopSnapshot = splitInteropSnapshot(detail);
        var issues = new Set();
        var rows = reportEvidenceRecords(raw.Rows, "result rows", issues);
        var hostDetails = reportEvidenceRecords(raw.HostDetails, "host details", issues).map(function (host) {
            if (host.Components == null) return host;
            var components = reportEvidenceRecords(host.Components, "host components", issues);
            return components === host.Components ? host : { ...host, Components: components };
        });
        var skippedClusters = [];
        if (Array.isArray(raw.SkippedClusters)) {
            skippedClusters = raw.SkippedClusters.filter(function (name) {
                return typeof name === "string" && name.trim();
            });
            if (skippedClusters.length !== raw.SkippedClusters.length) issues.add("skipped clusters");
        } else if (raw.SkippedClusters != null) {
            issues.add("skipped clusters");
        }
        var table;
        if (raw.Table != null) {
            if (Array.isArray(raw.Table.columns) && Array.isArray(raw.Table.rows)) {
                var columns = reportEvidenceRecords(raw.Table.columns, "table columns", issues).filter(function (column) {
                    return typeof column.key === "string" && column.key.trim() && typeof column.label === "string";
                });
                if (columns.length !== raw.Table.columns.length) issues.add("table columns");
                table = { columns: columns, rows: reportEvidenceRecords(raw.Table.rows, "table rows", issues) };
            } else {
                issues.add("table");
            }
        }
        var evidenceIssue = issues.size
            ? "Some report evidence could not be displayed because it was malformed (" + Array.from(issues).join(", ") + ")."
            : "";
        if (raw.CheckId === "sddc_bundle_repository_access") {
            rows = rows.map(function (row) {
                var visible = Object.assign({}, row);
                delete visible.WriteProbe;
                return visible;
            });
        }
        if (raw.CheckId === "vcenter_snapshot_size" && rows.some(row => Object.hasOwn(row, "Next step"))) {
            rows = rows.map(({ "Next step": nextStep, ...evidence }) => evidence);
        }
        if (raw.CheckId === "vcenter_supervisor_health") {
            rows = rows.map(({ Supervisor, ...evidence }) => evidence);
        }
        // PowerShell's ConvertTo-Json preserves the PascalCase property names from
        // New-VcfUpgradePrecheckResult; normalize to the camelCase keys this UI expects.
        return {
            checkId: raw.CheckId,
            area: raw.Area,
            displayName: raw.DisplayName,
            startedAt: raw.StartedAt,
            status: status,
            blocking: raw.Blocking === true || (typeof raw.Blocking === "string" && raw.Blocking.toLowerCase() === "true"),
            blockedUpgradeSteps: Array.isArray(raw.BlockedUpgradeSteps)
                ? raw.BlockedUpgradeSteps.filter(function (step) { return typeof step === "string" && step.trim(); }).map(function (step) { return step.trim(); })
                : [],
            optionalDiagnostic: !!raw.OptionalDiagnostic,
            targetComponent: raw.TargetComponent,
            vcenterVersion: raw.VCenterVersion,
            targetType: raw.TargetType,
            destination: raw.Destination,
            domain: raw.Domain,
            domainType: raw.DomainType,
            instanceName: raw.InstanceName || "",
            executionManager: raw.ExecutionManager || "",
            component: raw.Component,
            information: raw.CheckId === "sddc_bundle_repository_access" ? "" : raw.Information,
            summary: raw.Summary,
            detail: interopSnapshot ? interopSnapshot.detail : detail,
            interopSnapshot: interopSnapshot,
            table: table,
            evidenceIssue: evidenceIssue,
            remediationLink: raw.RemediationLink,
            skipReasonTag: raw.SkipReasonTag,
            validationCriteria: raw.ValidationCriteria,
            remediation: raw.Remediation,
            remediationIsPlainText: raw.RemediationIsPlainText === true,
            exception: raw.Exception,
            rows: rows,
            rowsCaption: raw.RowsCaption,
            hostDetails: hostDetails,
            hostDetailsLabel: raw.HostDetailsLabel || "Hosts",
            skippedClusters: skippedClusters,
            durationMs: raw.DurationMs
        };
    }

    VcfUpgradePrecheckUI.setExportButtonsEnabled = function (enabled) {
        VcfUpgradePrecheckUI.EXPORT_BUTTON_IDS.forEach(function (id) {
            document.getElementById(id).disabled = !enabled;
        });
        document.getElementById("export-actions").classList.toggle("hidden", !enabled);
    }

    function renderTimingBreakdown(results) {
        var section = document.getElementById("timing-breakdown");
        var breakdown = VcfUpgradePrecheckUI.buildTimingBreakdown(results);
        if (breakdown.rows.length === 0) {
            section.classList.add("hidden");
            return;
        }
        var body = document.getElementById("timing-breakdown-body");
        body.innerHTML = "";
        breakdown.rows.forEach(function (row) {
            var tr = document.createElement("tr");
            var label = row.count > 1 ? row.name + " (x" + row.count + ")" : row.name;
            var percent = row.percent > 0 && row.percent < 0.1 ? "<0.1%" : row.percent.toFixed(1) + "%";
            [label, VcfUpgradePrecheckUI.formatDurationCompact(row.totalMs), percent].forEach(function (text) {
                tr.appendChild(VcfUpgradePrecheckUI.el("td", null, text));
            });
            body.appendChild(tr);
        });
        document.getElementById("timing-breakdown-total").textContent = VcfUpgradePrecheckUI.formatDurationCompact(breakdown.totalMs);
        section.classList.remove("hidden");
    }

    VcfUpgradePrecheckUI.getReportEvidence = function (report) {
        var rawResults = [];
        var results = [];
        var summary = { total: 0, pass: 0, warning: 0, fail: 0, error: 0, skipped: 0, blockingFailures: 0 };
        var hasResults = Array.isArray(report.results);
        var candidates = hasResults ? report.results : [];
        var scope = report.scope || {};
        var excludedAreas = scope.excludedAreas;
        var isFleetHealth = scope.environmentType === "VCF9.1";
        var invalidScope = excludedAreas != null && (!Array.isArray(excludedAreas) || !excludedAreas.every(isReportScopeExclusion));
        var incompleteEvidence = false;
        candidates.forEach(function (row) {
            var status = VcfUpgradePrecheckUI.reportFindingVerdict(row);
            if (!status) return;
            var result = VcfUpgradePrecheckUI.normalizeResult(row);
            result.isFleetHealth = isFleetHealth;
            incompleteEvidence = incompleteEvidence || !!result.evidenceIssue;
            rawResults.push(row);
            results.push(result);
            summary[status.toLowerCase()]++;
            if (status === "Fail" && result.blocking) summary.blockingFailures++;
        });
        summary.total = results.length;
        var invalidResultCount = hasResults ? candidates.length - results.length : 1;
        return {
            results: results,
            rawResults: rawResults,
            summary: summary,
            isFleetHealth: isFleetHealth,
            execution: { ...report.execution, invalidResultCount: invalidResultCount, incompleteEvidence: incompleteEvidence, invalidScope: invalidScope },
        };
    };

    VcfUpgradePrecheckUI.renderReport = function (report, isRunning) {
        var renderStarted = VcfUpgradePrecheckUI.performanceNow();
        VcfUpgradePrecheckUI.closeCheckNoteOnReportChange?.(VcfUpgradePrecheckUI.reportEnvironmentId, report.runId);
        var evidence = VcfUpgradePrecheckUI.getReportEvidence(report);
        var results = evidence.results;
        VcfUpgradePrecheckUI.renderExtensionReportDiagnostics(report.extensionDiagnostics || []);
        VcfUpgradePrecheckUI.renderExtensionTestResult(report);
        VcfUpgradePrecheckUI.currentScopeExclusions = (report.scope && report.scope.excludedAreas) || [];
        var execution = evidence.execution;
        if (isRunning && !execution.status) execution.status = "running";
        VcfUpgradePrecheckUI.renderReadinessSummary(evidence.summary, results, execution, evidence.isFleetHealth);
        VcfUpgradePrecheckUI.renderTiles(evidence.summary);
        VcfUpgradePrecheckUI.renderAreaTiles(results, (report.scope || {}).environmentType);
        VcfUpgradePrecheckUI.renderDomainTiles(results);
        loadReportNoteCounts(VcfUpgradePrecheckUI.reportEnvironmentId);
        VcfUpgradePrecheckUI.renderResults(results, report);
        renderTimingBreakdown(results);
        var scopeFilters = document.getElementById("report-scope-filters");
        if (VcfUpgradePrecheckUI.currentReport?.runId !== report.runId) {
            scopeFilters.open = true;
        }
        VcfUpgradePrecheckUI.currentReport = report;
        document.getElementById("environment-notebook-button").hidden = !VcfUpgradePrecheckUI.hasEnvironmentNotebook?.(VcfUpgradePrecheckUI.reportEnvironmentId);
        VcfUpgradePrecheckUI.setExportButtonsEnabled(!VcfUpgradePrecheckUI.isRunning);
        VcfUpgradePrecheckUI.renderReadinessDelta(report);
        var totalRunTimeElement = document.getElementById("total-run-time");
        if (VcfUpgradePrecheckUI.finalRunTime && VcfUpgradePrecheckUI.lastQueue.length <= 1) {
            totalRunTimeElement.textContent = "Total run time: " + VcfUpgradePrecheckUI.finalRunTime;
            totalRunTimeElement.classList.remove("hidden");
        } else {
            totalRunTimeElement.classList.add("hidden");
        }
        var runIncompleteElement = document.getElementById("run-incomplete-banner");
        var errorCount = evidence.summary.error;
        var unassessedCount = VcfUpgradePrecheckUI.unassessedCheckCount(execution);
        var processFailure = (execution.crashedCheckIds || []).length > 0 ||
            evidence.rawResults.some(function (row) { return row.ProcessFailure === true; });
        if (execution.status === "cancelled") {
            runIncompleteElement.textContent = "Scan cancelled. Completed findings were retained. " +
                (unassessedCount > 0
                    ? unassessedCount + " selected check" + (unassessedCount === 1 ? " remains" : "s remain") + " unassessed."
                    : "The scan did not finish normally.");
            runIncompleteElement.classList.remove("hidden");
        } else if (VcfUpgradePrecheckUI.activeRunRecovery) {
            var retryCheckId = VcfUpgradePrecheckUI.activeRunRecovery.checkId;
            var otherErrors = evidence.rawResults.some(function (row) {
                return (row.CheckId || row.checkId) !== retryCheckId && String(row.Status || row.status).toLowerCase() === "error";
            }) || (execution.crashedCheckIds || []).some(function (checkId) { return checkId !== retryCheckId; });
            runIncompleteElement.textContent = otherErrors
                ? "Other checks could not be assessed. Automatic recovery applies only to the check identified in the retry notice."
                : "";
            runIncompleteElement.classList.toggle("hidden", !otherErrors);
        } else if (execution.status === "failed" || (execution.status === "completed_with_errors" && processFailure)) {
            runIncompleteElement.textContent = (execution.status === "failed" ? "Scan interrupted. " : "Scan continued after a process failure. ") +
                VcfUpgradePrecheckUI.processFailureCheckText(execution.crashedCheckIds, evidence.rawResults) + " " +
                (execution.reason || "Some checks could not be assessed.") + " " + VcfUpgradePrecheckUI.processFailureGuidance;
            runIncompleteElement.classList.remove("hidden");
        } else if (execution.status === "completed_with_errors" && unassessedCount > 0) {
            runIncompleteElement.textContent = "Scan incomplete. " + plural(unassessedCount, "selected check") +
                (unassessedCount === 1 ? " remains" : " remain") + " unassessed. Completed findings were retained.";
            runIncompleteElement.classList.remove("hidden");
        } else if (execution.invalidResultCount) {
            runIncompleteElement.textContent = "Scan incomplete. Some findings have missing or invalid check IDs or verdicts. Valid findings were retained.";
            runIncompleteElement.classList.remove("hidden");
        } else if (execution.incompleteEvidence) {
            runIncompleteElement.textContent = "Scan incomplete. Some finding details could not be displayed. Valid evidence was retained.";
            runIncompleteElement.classList.remove("hidden");
        } else if (execution.invalidScope) {
            runIncompleteElement.textContent = "Scan incomplete. Some scope exclusions could not be verified.";
            runIncompleteElement.classList.remove("hidden");
        } else if (errorCount > 0) {
            var onlyError = errorCount === 1 && results.find(function (result) { return result.status === "Error"; });
            runIncompleteElement.textContent = (onlyError && onlyError.displayName
                ? onlyError.displayName + " returned an error."
                : plural(errorCount, "check") + (errorCount === 1 ? " returned an error." : " returned errors."));
            runIncompleteElement.classList.remove("hidden");
        } else {
            runIncompleteElement.classList.add("hidden");
        }
        if (errorCount && !runIncompleteElement.classList.contains("hidden")) {
            var viewErrors = VcfUpgradePrecheckUI.el("button", "result-sort-option", "View errors");
            viewErrors.type = "button";
            viewErrors.addEventListener("click", viewReportErrors);
            runIncompleteElement.append(viewErrors);
        }
        document.getElementById("area-tiles-hint").classList.remove("hidden");
        scopeFilters.classList.remove("hidden");
        document.getElementById("toggle-all-tiles-button").classList.remove("hidden");
        VcfUpgradePrecheckUI.logRenderPerformance("report-render", renderStarted, {
            Hosts: results.reduce(function (count, result) { return count + (result.hostDetails || []).length; }, 0),
            HostBodies: document.querySelectorAll("#results .host-details-body").length, Results: results.length
        });
    }

    VcfUpgradePrecheckUI.clearReport = function () {
        reportNotes = null;
        VcfUpgradePrecheckUI.closeCheckNoteOnReportChange?.();
        VcfUpgradePrecheckUI.renderExtensionReportDiagnostics([]);
        VcfUpgradePrecheckUI.currentReport = null;
        document.getElementById("environment-notebook-button").hidden = true;
        VcfUpgradePrecheckUI.expandedResultKeys = {};
        VcfUpgradePrecheckUI.expandedHostKeys = {};
        VcfUpgradePrecheckUI.allTilesExpanded = false;
        VcfUpgradePrecheckUI.setExportButtonsEnabled(false);
        document.getElementById("tiles").innerHTML = "";
        VcfUpgradePrecheckUI.clearReadinessSummary();
        document.getElementById("area-tiles").innerHTML = "";
        document.getElementById("domain-tiles").innerHTML = "";
        document.getElementById("domain-tiles-section").classList.add("hidden");
        VcfUpgradePrecheckUI.domainFilterTiles = [];
        VcfUpgradePrecheckUI.domainFilters = {};
        document.getElementById("results").innerHTML = "";
        document.getElementById("tiles-total-count").textContent = "";
        document.getElementById("run-incomplete-banner").classList.add("hidden");
        document.getElementById("total-run-time").classList.add("hidden");
        document.getElementById("timing-breakdown").classList.add("hidden");
        document.getElementById("area-tiles-hint").classList.add("hidden");
        document.getElementById("show-all-statuses").classList.add("hidden");
        document.getElementById("status-filter-summary").textContent = "";
        var scopeFilters = document.getElementById("report-scope-filters");
        scopeFilters.classList.add("hidden");
        emptyState.hidden = true;
        document.getElementById("toggle-all-tiles-button").classList.add("hidden");
        updateToggleAllTilesButton();
        VcfUpgradePrecheckUI.currentScopeExclusions = [];
        renderDomainScopeSummary([]);
        VcfUpgradePrecheckUI.currentNormalizedResults = [];
        renderFilterHiddenSummary([]);
    }

    VcfUpgradePrecheckUI.clearReportForNewScan = VcfUpgradePrecheckUI.clearReport;

    // TEST-EXTRACT-LOADRUN-START (see Tests/vcf-upgrade-precheck-ui.load-run.test.js - keep this marker
    // and the matching END marker in sync with any change to loadRun's signature or logic).
    var recentReports = new Map();
    var reportCacheEpoch;
    var reportCacheRunning;

    function rememberReport(environmentId, cacheKey, report) {
        recentReports.delete(environmentId);
        recentReports.set(environmentId, { key: cacheKey, report: report });
        if (recentReports.size > 2) recentReports.delete(recentReports.keys().next().value);
    }

    VcfUpgradePrecheckUI.loadRun = function (environmentId, expectedRunId, isRunning, reportVersion) {
        var epoch = VcfUpgradePrecheckUI.scanEpoch;
        var running = VcfUpgradePrecheckUI.isRunning;
        var resetCache = reportCacheEpoch !== epoch || reportCacheRunning !== running;
        if (resetCache) {
            recentReports.clear();
            reportCacheEpoch = epoch;
            reportCacheRunning = running;
            VcfUpgradePrecheckUI.staleReportCacheKey = null;
            VcfUpgradePrecheckUI.staleReportExpectedRunId = null;
        }

        var cacheKey = reportVersion ? JSON.stringify([environmentId || "", reportVersion, Boolean(isRunning)]) : null;
        var pending = VcfUpgradePrecheckUI.reportLoadRequest;
        if (!resetCache && cacheKey && pending && pending.promise && pending.cacheKey === cacheKey &&
                pending.expectedRunId === expectedRunId && pending.isRunning === isRunning) {
            return pending.promise;
        }

        var request = { cacheKey: cacheKey, expectedRunId: expectedRunId, isRunning: isRunning };
        VcfUpgradePrecheckUI.reportLoadRequest = request;
        if (isRunning && !expectedRunId) {
            VcfUpgradePrecheckUI.clearReportForNewScan();
            return Promise.resolve();
        }
        if (cacheKey && VcfUpgradePrecheckUI.staleReportCacheKey === cacheKey &&
                VcfUpgradePrecheckUI.staleReportExpectedRunId === expectedRunId) {
            if (VcfUpgradePrecheckUI.currentReport) VcfUpgradePrecheckUI.clearReportForNewScan();
            return Promise.resolve();
        }
        var cached = recentReports.get(environmentId);
        if (cacheKey && cached && cached.key === cacheKey && (!expectedRunId || cached.report.runId === expectedRunId)) {
            rememberReport(environmentId, cacheKey, cached.report);
            if (VcfUpgradePrecheckUI.currentReport !== cached.report || VcfUpgradePrecheckUI.reportCacheKey !== cacheKey) {
                VcfUpgradePrecheckUI.renderReport(cached.report, isRunning);
                VcfUpgradePrecheckUI.reportCacheKey = cacheKey;
            }
            return Promise.resolve();
        }

        var query = environmentId ? ("?environmentId=" + encodeURIComponent(environmentId)) : "";
        var reportUrl = "/api/runs/latest" + query;
        var retries = !running && !isRunning && expectedRunId ? 2 : 0;
        var isCurrentRequest = function () {
            return epoch === VcfUpgradePrecheckUI.scanEpoch && request === VcfUpgradePrecheckUI.reportLoadRequest;
        };
        function fetchReport(retriesLeft) {
            if (!isCurrentRequest()) return Promise.resolve();
            return VcfUpgradePrecheckUI.fetchJson(reportUrl, true).catch(function (error) {
                if (!isCurrentRequest() || !retriesLeft || ![429, 502, 503, 504].includes(error.status)) throw error;
                return new Promise(function (resolve) { setTimeout(resolve, 2000); }).then(function () {
                    return fetchReport(retriesLeft - 1);
                });
            });
        }
        request.promise = fetchReport(retries).then(function (report) {
            if (!isCurrentRequest()) return;
            // latest.json can still hold the previous run until the first partial result is written.
            if (expectedRunId && report.runId !== expectedRunId) {
                VcfUpgradePrecheckUI.staleReportCacheKey = cacheKey;
                VcfUpgradePrecheckUI.staleReportExpectedRunId = expectedRunId;
                VcfUpgradePrecheckUI.clearReportForNewScan();
                return;
            }
            VcfUpgradePrecheckUI.renderReport(report, isRunning);
            VcfUpgradePrecheckUI.staleReportCacheKey = null;
            VcfUpgradePrecheckUI.staleReportExpectedRunId = null;
            VcfUpgradePrecheckUI.reportCacheKey = cacheKey;
            if (cacheKey) rememberReport(environmentId, cacheKey, report);
        }).catch(function (error) {
            if (!isCurrentRequest()) return;
            if (!running && expectedRunId) console.error("Could not load completed report " + expectedRunId, error);
            if (expectedRunId) {
                VcfUpgradePrecheckUI.clearReportForNewScan();
            } else {
                VcfUpgradePrecheckUI.clearReport();
            }
        }).finally(function () {
            request.promise = null;
        });
        return request.promise;
    };
    // TEST-EXTRACT-LOADRUN-END

    var reportEnvironmentStatus = {
        success: "Completed", completed: "Completed", failed: "Interrupted",
        cancelled: "Cancelled", blocked: "Blocked", running: "Running", pending: "Queued"
    };

    VcfUpgradePrecheckUI.hasScanReport = function (item) {
        if (item.status === "pending") return false;
        if (item.completedChecks > 0) return true;
        var completed = ["success", "completed"].includes(item.status);
        return item.reportVersion === undefined ? completed
            : Boolean(item.reportVersion) && (completed || item.completedChecks === undefined);
    };

    function selectEnvironmentReport(item, focusReport) {
        var status = document.getElementById("report-selection-status");
        if (VcfUpgradePrecheckUI.reportEnvironmentId !== item.environmentId) {
            VcfUpgradePrecheckUI.clearReport();
        }
        VcfUpgradePrecheckUI.reportEnvironmentId = item.environmentId;
        VcfUpgradePrecheckUI.renderEnvironmentReports();
        var showStatus = !VcfUpgradePrecheckUI.isRunning;
        if (showStatus) status.textContent = "Loading report…";
        var heading = focusReport ? document.getElementById("environment-report-heading") : null;
        if (heading) {
            heading.focus({ preventScroll: true });
            heading.scrollIntoView({ block: "start" });
        }
        var epoch = VcfUpgradePrecheckUI.scanEpoch;
        var load = VcfUpgradePrecheckUI.loadRun(item.environmentId, item.runId, item.status === "running", item.reportVersion);
        var request = VcfUpgradePrecheckUI.reportLoadRequest;
        load.then(function () {
            if (!showStatus || epoch !== VcfUpgradePrecheckUI.scanEpoch || request !== VcfUpgradePrecheckUI.reportLoadRequest) return;
            status.textContent = VcfUpgradePrecheckUI.currentReport ? "" : "Report unavailable for " + item.name + ".";
            if (heading && document.activeElement === heading) heading.scrollIntoView({ block: "start" });
        });
    }

    function createReportDownload(item) {
        var wrapper = VcfUpgradePrecheckUI.el("div", "scan-report-download-wrap");
        var download = VcfUpgradePrecheckUI.el("details", "scan-report-download");
        var summary = VcfUpgradePrecheckUI.el("summary", "", "Download");
        summary.setAttribute("aria-label", "Download report for " + item.name);
        summary.addEventListener("click", function (event) {
            if (summary.getAttribute("aria-disabled") === "true") event.preventDefault();
        });
        var status = VcfUpgradePrecheckUI.el("span", "chk-count report-export-feedback");
        status.setAttribute("role", "status");
        var errorStatus = VcfUpgradePrecheckUI.el("span", "chk-count report-export-feedback");
        errorStatus.setAttribute("role", "alert");
        var formats = VcfUpgradePrecheckUI.el("div", "scan-report-formats");
        ["HTML", "ZIP"].forEach(function (format) {
            var button = VcfUpgradePrecheckUI.el("button", "secondary", "Download " + format);
            button.type = "button";
            button.dataset.reportFormat = format;
            button.addEventListener("click", function () {
                download.open = false;
                summary.focus();
                VcfUpgradePrecheckUI.downloadEnvironmentReport(item, format, summary, status, errorStatus);
            });
            formats.appendChild(button);
        });
        download.append(summary, formats);
        download.addEventListener("focusout", function (event) {
            if (!download.contains(event.relatedTarget)) download.open = false;
        });
        download.addEventListener("keydown", function (event) {
            if (event.key === "Escape" && download.open) {
                event.preventDefault();
                download.open = false;
                summary.focus();
            }
        });
        wrapper.append(download, status, errorStatus);
        return wrapper;
    }

    VcfUpgradePrecheckUI.renderScanReportSummary = function () {
        var summary = document.getElementById("scan-report-summary");
        var reportsLink = document.getElementById("scan-reports-link");
        var items = VcfUpgradePrecheckUI.lastQueue;
        var singleDownload = document.getElementById("environment-report-download");
        var singleReport = items.length === 1 && VcfUpgradePrecheckUI.hasScanReport(items[0]);
        singleDownload.replaceChildren(...(singleReport ? [createReportDownload(items[0])] : []));
        singleDownload.classList.toggle("hidden", !singleReport);
        summary.classList.toggle("hidden", items.length <= 1);
        if (items.length <= 1) {
            reportsLink.classList.add("hidden");
            return;
        }

        var list = document.getElementById("scan-report-list");
        var available = 0;
        list.replaceChildren();
        items.forEach(function (item) {
            var canOpen = VcfUpgradePrecheckUI.hasScanReport(item);
            var row = VcfUpgradePrecheckUI.el("li", "queue-item");
            var environment = VcfUpgradePrecheckUI.el("div", "scan-report-environment");
            environment.appendChild(VcfUpgradePrecheckUI.el("strong", "", item.name));
            var outcome = reportEnvironmentStatus[item.status] || "Finished";
            if (Number.isFinite(item.elapsedMs) && item.elapsedMs >= 0) {
                outcome += " · " + VcfUpgradePrecheckUI.formatElapsedTime(item.elapsedMs);
            }
            environment.appendChild(VcfUpgradePrecheckUI.el("span", "queue-item-progress",
                outcome + (canOpen ? "" : " · No report available")));
            row.appendChild(environment);
            if (canOpen) {
                available++;
                var actions = VcfUpgradePrecheckUI.el("div", "launcher-actions scan-report-actions");
                var button = VcfUpgradePrecheckUI.el("button", "secondary", "View report");
                button.type = "button";
                button.setAttribute("aria-label", "View report for " + item.name);
                button.addEventListener("click", function () { selectEnvironmentReport(item, true); });
                actions.append(button, createReportDownload(item));
                row.appendChild(actions);
            }
            list.appendChild(row);
        });
        var elapsed = VcfUpgradePrecheckUI.finalRunTime;
        document.getElementById("scan-report-count").textContent =
            "Scan finished. " + available + (available === 1 ? " report available." : " reports available.") +
            (elapsed ? " Total scan time: " + elapsed : "");
        var hideZip = available <= 1;
        document.getElementById("scan-report-zip").classList.toggle("hidden", hideZip);
        reportsLink.classList.toggle("hidden", hideZip);
    };

    var reportTabs = document.getElementById("environment-report-tabs");
    var reportPanel = document.getElementById("environment-report-panel");

    VcfUpgradePrecheckUI.renderEnvironmentReports = function () {
        var queue = VcfUpgradePrecheckUI.lastQueue;
        var selectedId = VcfUpgradePrecheckUI.reportEnvironmentId;
        var selectedItem = queue.find(function (item) { return item.environmentId === selectedId; });
        var reports = queue.filter(VcfUpgradePrecheckUI.hasScanReport);
        var showTabs = VcfUpgradePrecheckUI.isRunning && reports.length > 1;
        var current = VcfUpgradePrecheckUI.currentReport;
        var hasRenderedReport = current && (!VcfUpgradePrecheckUI.isRunning || (current.results || []).length > 0);
        var hasSelectedReport = selectedItem && (reports.includes(selectedItem) || hasRenderedReport);
        var waiting = VcfUpgradePrecheckUI.isRunning && !hasSelectedReport && reports.length === 0;
        var heading = document.getElementById("environment-report-heading");
        var outcome = document.getElementById("environment-report-outcome");
        var status = hasSelectedReport && !showTabs ? reportEnvironmentStatus[selectedItem.status] || "" : "";
        var headingText = showTabs ? "Environment reports" : (hasSelectedReport ? selectedItem.name + " report" : "Environment report");
        if (heading.textContent !== headingText) heading.textContent = headingText;
        if (!VcfUpgradePrecheckUI.isRunning && queue.length > 1 && status === "Completed") status = "";
        if (outcome.textContent !== status) outcome.textContent = status;
        outcome.classList.toggle("hidden", !status);
        document.getElementById("environment-report-header").classList.toggle("hidden", !showTabs && !hasSelectedReport);
        document.getElementById("environment-report-waiting").classList.toggle("hidden", !waiting);
        document.getElementById("environment-report-findings").classList.toggle("hidden", waiting);
        var showRowDownloads = !VcfUpgradePrecheckUI.isRunning && queue.length > 1;
        document.getElementById("export-html-button").classList.toggle("hidden", showRowDownloads);
        document.getElementById("export-zip-button").classList.toggle("hidden", showRowDownloads);
        if (!showTabs && hasSelectedReport && reportTabs.contains(document.activeElement)) {
            heading.focus({ preventScroll: true });
        }
        renderReportTabs(showTabs ? reports : [], selectedId);
    }

    function renderReportTabs(reports, selectedId) {
        reportTabs.classList.toggle("hidden", reports.length === 0);
        if (reports.length === 0) {
            reportTabs.replaceChildren();
            reportPanel.removeAttribute("role");
            reportPanel.removeAttribute("aria-labelledby");
            reportPanel.removeAttribute("tabindex");
            return;
        }

        var existing = new Map(Array.from(reportTabs.children, function (button) {
            return [button.dataset.environmentId, button];
        }));
        var selectedIndex = Math.max(0, reports.findIndex(function (item) { return item.environmentId === selectedId; }));
        var focusedId = reportTabs.contains(document.activeElement) ? document.activeElement.dataset.environmentId : null;
        var focusedIndex = reports.findIndex(function (item) { return item.environmentId === focusedId; });
        reports.forEach(function (item, index) {
            var tab = existing.get(item.environmentId);
            if (!tab) {
                tab = VcfUpgradePrecheckUI.el("button", "environment-report-tab", "");
                tab.type = "button";
                tab.dataset.environmentId = item.environmentId;
                tab.setAttribute("role", "tab");
                tab.setAttribute("aria-controls", reportPanel.id);
            }
            if (tab.textContent !== item.name) tab.textContent = item.name;
            tab.id = "environment-report-tab-" + index;
            tab.tabIndex = index === (focusedIndex < 0 ? selectedIndex : focusedIndex) ? 0 : -1;
            tab.setAttribute("aria-selected", String(index === selectedIndex));
            if (tab !== reportTabs.children[index]) reportTabs.insertBefore(tab, reportTabs.children[index] || null);
            existing.delete(item.environmentId);
        });
        existing.forEach(function (tab) { tab.remove(); });
        reportPanel.setAttribute("role", "tabpanel");
        reportPanel.setAttribute("aria-labelledby", reportTabs.children[selectedIndex].id);
        reportPanel.tabIndex = 0;
    }

    reportTabs.addEventListener("click", function (event) {
        var environmentId = event.target.dataset.environmentId;
        if (!environmentId || environmentId === VcfUpgradePrecheckUI.reportEnvironmentId) return;
        var item = VcfUpgradePrecheckUI.lastQueue.find(function (entry) { return entry.environmentId === environmentId; });
        if (item) selectEnvironmentReport(item, false);
    });

    reportTabs.addEventListener("keydown", function (event) {
        var tabs = Array.from(reportTabs.children);
        var index = tabs.indexOf(event.target);
        if (index === -1) return;
        var nextIndex;
        switch (event.key) {
            case "ArrowLeft": nextIndex = (index + tabs.length - 1) % tabs.length; break;
            case "ArrowRight": nextIndex = (index + 1) % tabs.length; break;
            case "Home": nextIndex = 0; break;
            case "End": nextIndex = tabs.length - 1; break;
            default: return;
        }
        event.preventDefault();
        tabs[index].tabIndex = -1;
        tabs[nextIndex].tabIndex = 0;
        tabs[nextIndex].focus();
    });

    reportTabs.addEventListener("focusout", function (event) {
        if (reportTabs.contains(event.relatedTarget)) return;
        Array.from(reportTabs.children).forEach(function (tab) {
            tab.tabIndex = tab.getAttribute("aria-selected") === "true" ? 0 : -1;
        });
    });

})();
