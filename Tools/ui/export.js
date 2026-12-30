"use strict";

(function () {
    function buildJsonExportContent(report) {
        return JSON.stringify(report, null, 2);
    }

    function reportExportBasename(timestamp, environmentId, fallbackName, savedName) {
        var environment = (VcfUpgradePrecheckUI.environments || []).filter(function (item) {
            return item.id === environmentId;
        })[0];
        var rawName = (typeof savedName === "string" && savedName.trim()) || (environment && environment.name) || fallbackName || "";
        var name = rawName.trim().toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 120);
        return "vcf-upgrade-precheck-" + (name ? name + "-" : "") + timestamp;
    }

    function buildCsvExportContent(report) {
        var rows = [VcfUpgradePrecheckUI.CSV_COLUMNS.join(",")];
        var results = Array.isArray(report.results) ? report.results : [];
        results.forEach(function (raw) {
            if (!VcfUpgradePrecheckUI.reportFindingVerdict(raw)) return;
            rows.push(VcfUpgradePrecheckUI.CSV_COLUMNS.map(function (key) { return VcfUpgradePrecheckUI.csvEscape(raw[key]); }).join(","));
        });
        return rows.join("\r\n");
    }

    function partnerTableToHtml(table) {
        if (!table || !Array.isArray(table.columns) || !Array.isArray(table.rows)) return "";
        var columns = VcfUpgradePrecheckUI.partnerTableColumns(table.columns);
        if (!columns.length) return "";
        var head = columns.map(function (column) { return "<th>" + VcfUpgradePrecheckUI.escapeHtml(column.label) + "</th>"; }).join("");
        var rows = table.rows.map(function (row) {
            return "<tr>" + columns.map(function (column) {
                var value = row[column.key];
                return "<td data-label=\"" + VcfUpgradePrecheckUI.escapeHtml(column.label) + "\">" + VcfUpgradePrecheckUI.checkTextToHtml(value) + "</td>";
            }).join("") + "</tr>";
        }).join("");
        if (!rows) rows = "<tr><td colspan=\"" + columns.length + "\">No rows</td></tr>";
        return "<table class=\"rows-table\"><tr>" + head + "</tr>" + rows + "</table>";
    }

    function resultToHtml(result, index, sortRanks, domainIndexByKey) {
        var maintenanceGroups = VcfUpgradePrecheckUI.hasMaintenanceGroups(result);
        var fleetBackup = result.checkId === "fleet_backup" ? VcfUpgradePrecheckUI.renderFleetBackup(result) : null;
        var escape = VcfUpgradePrecheckUI.escapeHtml;
        var details = VcfUpgradePrecheckUI.findingFields(result, maintenanceGroups, fleetBackup).map(function (field) {
            var label = field[0], value = field[1], kind = field[2];
            var attributes = "";
            var valueHtml;
            if (kind === "remediationLink") {
                valueHtml = "<a href=\"" + escape(value.url) + "\" rel=\"noopener noreferrer\">" + escape(value.label) + "</a>";
            } else if (kind === "statusReference") {
                attributes = ' class="hcl-status-reference"';
                valueHtml = VcfUpgradePrecheckUI.rowsToHtml(value, true);
            } else if (kind === "links") {
                var links = VcfUpgradePrecheckUI.el("dd", label === "Remediation" && maintenanceGroups ? "result-remediation" : "");
                links.appendChild(VcfUpgradePrecheckUI.renderFindingLinks(result, String(value)));
                return "<dt>" + escape(label) + "</dt>" + links.outerHTML;
            } else if (kind === "plain") {
                attributes = ' style="white-space:pre-wrap"';
                valueHtml = escape(value);
            } else {
                if (kind === "literal") attributes = ' style="white-space:pre-wrap"';
                valueHtml = VcfUpgradePrecheckUI.checkTextToHtml(value);
            }
            return "<dt>" + escape(label) + "</dt><dd" + attributes + ">" + valueHtml + "</dd>";
        }).join("");
        var precheckDetails = result.checkId === "sddc_pre_check_ui" ? VcfUpgradePrecheckUI.renderPrecheckFindings(result.rows, "export|" + index) : null;
        var networkDetails = result.checkId === "esx_distributed_networking"
            ? VcfUpgradePrecheckUI.renderDistributedNetworking(result.rows, "export|" + index)
            : result.checkId === "esx_stored_credential_validity"
                ? VcfUpgradePrecheckUI.renderStoredCredentialValidity(result.rows, "export|" + index)
                : result.checkId === "vsan_diskformat_version_check"
                    ? VcfUpgradePrecheckUI.renderDiskFormat(result.rows, "export|" + index)
                    : result.checkId === "vsan_witnessnode_version"
                        ? VcfUpgradePrecheckUI.renderWitnessVersion(result.rows, "export|" + index)
                    : result.checkId === "vcenter_check_drs_and_affinity_rule"
                        ? VcfUpgradePrecheckUI.renderClusterRules(result.rows, "export|" + index)
                    : result.checkId === "vsan_health_check"
                        ? VcfUpgradePrecheckUI.renderVsanHealth(result.rows, "export|" + index, result.hostDetails)
                    : result.checkId === "vsan_resync_headroom"
                        ? VcfUpgradePrecheckUI.renderVsanResyncHeadroom(result.rows, "export|" + index, false)
                    : result.checkId === "sddc_version_alias_check"
                        ? VcfUpgradePrecheckUI.renderVersionFindings(result.rows, "export|" + index)
                    : result.checkId === "password_complexity"
                        ? VcfUpgradePrecheckUI.renderPasswordFindings(VcfUpgradePrecheckUI.sortPasswordComplexityRows(result.rows || []), "export|" + index)
                    : result.checkId === "vcenter_verify_certificate_expirationdate"
                        ? VcfUpgradePrecheckUI.renderMachineCertificateFindings(result.rows, "export|" + index, true)
                    : precheckDetails ? precheckDetails
                        : maintenanceGroups ? VcfUpgradePrecheckUI.renderMaintenanceReadiness(result.rows, "export|" + index, false) : null;
        var resultRows = VcfUpgradePrecheckUI.sortResultRows(result);
        if (result.checkId === "nsxt_certificate_expiration") resultRows = VcfUpgradePrecheckUI.compactNsxCertificateRows(resultRows);
        if (result.checkId === "aria_ops_for_networks_certificate_expiration") resultRows = VcfUpgradePrecheckUI.compactNetworksCertificateRows(resultRows);
        if (result.checkId === "aria_ops_critical_alert" || result.checkId === "ops_active_critical_alert") resultRows = VcfUpgradePrecheckUI.groupAlertRows(resultRows);
        if (result.checkId === "aria_ops_adapter_collection_status" || result.checkId === "ops_adapter_collection") resultRows = VcfUpgradePrecheckUI.groupAdapterRows(resultRows);
        var failedTaskTable = result.checkId === "sddc_check_failed_task" ? VcfUpgradePrecheckUI.renderFailedTaskRows(resultRows) : null;
        var licenseTable = result.checkId === "ops_license_utilization" ? VcfUpgradePrecheckUI.renderLicenseUtilizationRows(resultRows) : null;
        var detailTable = fleetBackup || networkDetails || failedTaskTable || licenseTable;
        var rowsHtml = detailTable ? detailTable.outerHTML
            : result.checkId === "nsxt_alarm" ? VcfUpgradePrecheckUI.severityFilteredRowsToHtml(resultRows)
            : VcfUpgradePrecheckUI.statusFilteredRowsToHtml(resultRows);
        if (rowsHtml) {
            var scopeCaptionHtml = maintenanceGroups && result.detail ? "<div class=\"rows-caption\">" + VcfUpgradePrecheckUI.checkTextToHtml(result.detail) + "</div>" : "";
            var rowsCaptionHtml = scopeCaptionHtml + (result.rowsCaption ? "<div class=\"rows-caption\">" + VcfUpgradePrecheckUI.checkTextToHtml(result.rowsCaption) + "</div>" : "");
            details += "<dt>" + VcfUpgradePrecheckUI.escapeHtml("Results") + "</dt><dd>" + rowsCaptionHtml + rowsHtml + "</dd>";
        }
        if (maintenanceGroups) details += "<dd>" + VcfUpgradePrecheckUI.maintenanceMethodology(result).outerHTML + "</dd>";
        var partnerTableHtml = partnerTableToHtml(result.table);
        if (partnerTableHtml) details += "<dt>Results</dt><dd>" + partnerTableHtml + "</dd>";
        var hostDetailsHtml = result.checkId === "vsan_health_check" ? "" :
            VcfUpgradePrecheckUI.hostDetailsToHtml(result.hostDetails, result.hostDetailsLabel);
        if (hostDetailsHtml) {
            details += "<dt>" + VcfUpgradePrecheckUI.escapeHtml(result.hostDetailsLabel || "Hosts") + "</dt><dd>" + hostDetailsHtml + "</dd>";
        }
        if (result.skippedClusters && result.skippedClusters.length) {
            details += "<dd>" + result.skippedClusters.map(function (clusterName) {
                return "<span class=\"cluster-badge neutral\">" + VcfUpgradePrecheckUI.escapeHtml(clusterName + " - Skipped - no vSAN") + "</span>";
            }).join("") + "</dd>";
        }
        var scopeLabels = VcfUpgradePrecheckUI.resultScopeLabels(result);
        var areaHtml = scopeLabels.area
            ? " <span class=\"result-area\">(" + VcfUpgradePrecheckUI.escapeHtml(scopeLabels.area) + ")</span>"
            : "";
        var domainHtml = scopeLabels.domain
            ? " <span class=\"result-domain" + VcfUpgradePrecheckUI.domainPillClass(result.domainType) + "\">" + VcfUpgradePrecheckUI.escapeHtml(scopeLabels.domain) + "</span>"
            : "";
        if (scopeLabels.component) {
            domainHtml += " <span class=\"result-domain result-domain-component\">" + VcfUpgradePrecheckUI.escapeHtml(scopeLabels.component) + "</span>";
        }
        var optionalDiagnosticHtml = result.optionalDiagnostic ? " <span class=\"result-optional-diagnostic\">Optional diagnostic</span>" : "";
        var statusBadge = VcfUpgradePrecheckUI.resultStatusBadge(result);
        var statusTitle = statusBadge.title ? " title=\"" + escape(statusBadge.title) + "\"" : "";
        var impactHtml = statusBadge.impact
            ? "<span class=\"result-upgrade-impact\" title=\"" + escape(statusBadge.impact.title) + "\">" + escape(statusBadge.impact.label) + "</span>"
            : "";
        var checkDescription = VcfUpgradePrecheckUI.checkDescriptionFor ? VcfUpgradePrecheckUI.checkDescriptionFor(result.area, result.displayName) : "";
        var descriptionClass = checkDescription ? " has-description" : "";
        var infoIconHtml = checkDescription
            ? "<span class=\"result-info-icon result-description-tip\" tabindex=\"0\" data-tooltip=\"" + VcfUpgradePrecheckUI.escapeHtml(checkDescription) + "\">" + VcfUpgradePrecheckUI._INFO_ICON + "</span>"
            : "";
        var anchorId = index != null ? " id=\"check-" + index + "\"" : "";
        var sortStyle = sortRanks ? " style=\"--sort-severity:" + sortRanks.severity + ";--sort-alpha:" + sortRanks.alphabetical + "\"" : "";
        var filterAttrs = " data-status=\"" + VcfUpgradePrecheckUI.escapeHtml(result.status) + "\" data-blocking=\"" + (result.blocking ? "true" : "false") + "\" data-area=\"" + VcfUpgradePrecheckUI.escapeHtml(result.area) + "\" data-name=\"" + VcfUpgradePrecheckUI.escapeHtml(result.displayName || result.checkId) + "\"" + exportDomainAttr(result, domainIndexByKey);
        filterAttrs += Object.entries(VcfUpgradePrecheckUI.supervisorResultAttributes(result)).map(function ([name, value]) {
            return ' data-' + name + '="' + escape(String(value)) + '"';
        }).join("");
        var durationHtml = typeof result.durationMs === "number"
            ? "<div class=\"check-duration-badge\">" + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.formatCheckDuration(result.durationMs)) + "</div>"
            : "";
        var snapshot = result.interopSnapshot;
        var snapshotHtml = snapshot ? "<div class=\"interop-snapshot\">" + VcfUpgradePrecheckUI.escapeHtml(snapshot.label) +
            "<time datetime=\"" + VcfUpgradePrecheckUI.escapeHtml(snapshot.isoTime) + "\">" + VcfUpgradePrecheckUI.escapeHtml(snapshot.retrieved) +
            "</time>" + VcfUpgradePrecheckUI.escapeHtml(snapshot.age) + "</div>" : "";
        var footerHtml = snapshotHtml || durationHtml ? "<div class=\"check-result-footer\">" + snapshotHtml + durationHtml + "</div>" : "";
        var skipReasonHtml = result.status === "Skipped" && result.skipReasonTag
            ? " <span class=\"result-skip-reason\" title=\"" + VcfUpgradePrecheckUI.escapeHtml(result.detail || result.skipReasonTag) + "\">" + VcfUpgradePrecheckUI.escapeHtml(result.skipReasonTag) + "</span>"
            : "";
        return "<details class=\"result-row" + (result.checkId === "esx_maintenance_readiness" ? " maintenance-result" : "") + descriptionClass + "\"" + anchorId + filterAttrs + sortStyle + "><summary class=\"result-summary\">" + infoIconHtml +
            "<span class=\"" + escape(statusBadge.className) + "\"" + statusTitle + ">" + escape(statusBadge.label) + "</span>" +
            "<span class=\"result-name\"><span class=\"result-name-text\" title=\"" + VcfUpgradePrecheckUI.escapeHtml(result.displayName || result.checkId) + "\">" + VcfUpgradePrecheckUI.escapeHtml(result.displayName || result.checkId) + "</span>" +
            areaHtml + domainHtml + optionalDiagnosticHtml + skipReasonHtml + impactHtml + "</span>" +
            "<span class=\"result-chevron\">&#9660;</span></summary>" +
            "<template class=\"result-detail-template\"><dl class=\"result-detail open\">" + details + footerHtml + "</dl></template></details>";
    }

    // Search box for the exported HTML file; mirrors Format-VcfUpgradePrecheckHtmlSearch. The
    // embedded installReportSearch script hides result rows whose name lacks every typed term.
    function buildExportSearch() {
        return "<div class=\"result-search-group export-search-group\">" +
            "<input type=\"search\" id=\"report-search\" class=\"export-search-input\" placeholder=\"Search check names\" aria-label=\"Search check names\" autocomplete=\"off\">" +
            "<span id=\"report-search-count\" class=\"export-search-count\" aria-live=\"polite\"></span></div>";
    }

    function exportAreaSlug(area) {
        return String(area).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    }

    function exportDomainAttr(result, domainIndexByKey) {
        if (!domainIndexByKey) return "";
        var index = domainIndexByKey[VcfUpgradePrecheckUI.resultDomainKey(result)];
        return index == null ? "" : " data-domain=\"" + index + "\"";
    }

    function exportDomainIndexByKey(domainTiles) {
        var byKey = {};
        domainTiles.forEach(function (tile, index) { byKey[tile[0]] = index; });
        return byKey;
    }

    // Domain names are only known at export time, so the per-domain hide rules are generated
    // here; indexed ids and attributes keep report values out of the stylesheet.
    function buildExportDomainCss(domainTiles) {
        if (!domainTiles.length) return "";
        return domainTiles.map(function (tile, index) {
            return ".export-layout:has(#export-domain-" + index + ":not(:checked)) #results .result-row[data-domain=\"" + index + "\"]";
        }).join(",\n") + " { --report-filtered-out: 1; display: none; }\n";
    }

    function exportFilterTileHtml(id, classes, count, label, tooltip, unchecked) {
        return "<input type=\"checkbox\" class=\"export-filter-input\" id=\"" + id + "\"" + (unchecked ? "" : " checked") + ">" +
            "<label class=\"" + classes + "\" for=\"" + id + "\"" + (tooltip ? " title=\"" + VcfUpgradePrecheckUI.escapeHtml(tooltip) + "\"" : "") + "><span class=\"filter-check\"></span>" +
            "<span class=\"count\">" + count + "</span><span class=\"label\">" + VcfUpgradePrecheckUI.escapeHtml(label) + "</span></label>";
    }

    function buildExportTilesHtml(summary, results, excludedAreas, domainTiles) {
        var tilesHtml = VcfUpgradePrecheckUI.STATUS_FILTER_TILES.map(function (entry) {
            var key = entry[0], label = entry[1], isBlocking = entry[2];
            var count = summary && summary[key] != null ? summary[key] : 0;
            return exportFilterTileHtml("export-filter-" + key, "tile tile-" + key + " filter-tile" + (isBlocking ? " blocking" : ""), count, label, isBlocking ? VcfUpgradePrecheckUI.BLOCKING_FILTER_TITLE : null, isBlocking);
        }).join("");
        var areaCounts = VcfUpgradePrecheckUI.countResultsBy(results, function (result) { return result.area; });
        var areaTilesHtml = VcfUpgradePrecheckUI.AREA_FILTER_TILES.map(function (entry) {
            var key = entry[0], label = entry[1];
            var count = areaCounts.get(key) || 0;
            if (key === "Custom" && count === 0) return "";
            var exclusion = count === 0 ? VcfUpgradePrecheckUI.findScopeExclusion(excludedAreas, key) : null;
            if (exclusion) {
                return "<div class=\"tile tile-out-of-scope\" tabindex=\"0\" title=\"" + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.scopeExclusionTooltip(exclusion)) + "\">" +
                    "<div class=\"label\">" + VcfUpgradePrecheckUI.escapeHtml(label) + "</div>" +
                    "<div class=\"scope-state\">Not in scope</div>" +
                    "<div class=\"scope-reason\">" + VcfUpgradePrecheckUI.escapeHtml(exclusion.reason) + "</div></div>";
            }
            return exportFilterTileHtml("export-area-" + exportAreaSlug(key), "tile filter-tile", count, label);
        }).join("");
        var domainTilesHtml = "";
        if (domainTiles && domainTiles.length) {
            var domainCounts = VcfUpgradePrecheckUI.countResultsBy(results, VcfUpgradePrecheckUI.resultDomainKey);
            domainTilesHtml = domainTiles.map(function (entry, index) {
                var count = domainCounts.get(entry[0]) || 0;
                return exportFilterTileHtml("export-domain-" + index, "tile filter-tile", count, entry[1], entry[3]);
            }).join("");
        }
        var scopeLabel = domainTilesHtml ? "Filter by component or domain" : "Filter by component";
        var domainSectionHtml = domainTilesHtml
            ? "<div class=\"tiles-section\"><p class=\"tiles-section-label\">By domain</p>" +
              "<div class=\"tiles area-tiles\" id=\"domain-tiles\">" + domainTilesHtml + "</div></div>"
            : "";
        var totalResults = ["pass", "warning", "fail", "error", "skipped"].reduce(function (sum, key) {
            return sum + (summary && summary[key] ? summary[key] : 0);
        }, 0);
        var totalLabel = "<span class=\"tiles-total-count\">(" + totalResults + " result" + (totalResults === 1 ? "" : "s") + ")</span>";
        return "<div class=\"tiles-section\"><div class=\"tiles-section-heading\"><p class=\"tiles-section-label\">Filter by status " + totalLabel + "</p>" +
            "<button type=\"button\" class=\"result-sort-option\" id=\"show-all-statuses\">Show all</button></div>" +
            "<div class=\"tiles\" id=\"tiles\">" + tilesHtml + "</div>" +
            "</div>" +
            "<details class=\"report-scope-filters\" id=\"report-scope-filters\" open><summary class=\"result-sort-option\">" + scopeLabel + "<span class=\"report-scope-filter-state\">Active</span></summary>" +
            "<div class=\"tiles-section\"><p class=\"tiles-section-label\">By component</p>" +
            "<div class=\"tiles area-tiles\" id=\"area-tiles\">" + areaTilesHtml + "</div></div>" + domainSectionHtml + "</details><p id=\"status-filter-summary\" class=\"status-filter-summary\" role=\"status\"></p>";
    }

    // These functions cannot reference VcfUpgradePrecheckUI because the standalone report embeds them via toString().
    function buildExportChipFilterScript(nonce) {
        return "<script nonce=\"" + nonce + "\">(" + VcfUpgradePrecheckUI.groupSupervisorResults.toString() + ")(document.getElementById('results')," + VcfUpgradePrecheckUI.supervisorResultLabel.toString() + ");(" + VcfUpgradePrecheckUI.installStatusFilter.toString() + ")(document," + VcfUpgradePrecheckUI.skipGroupTitle.toString() + ");(" + VcfUpgradePrecheckUI.installSummaryChipFilter.toString() + ")(document);(" + VcfUpgradePrecheckUI.installReportSearch.toString() + ")(document);(" + VcfUpgradePrecheckUI.installExpandAllToggle.toString() + ")(document);(" + VcfUpgradePrecheckUI.installUpgradeCopy.toString() + ")(document);(" + VcfUpgradePrecheckUI.localizeInteropSnapshotTimes.toString() + ")(document);(" + VcfUpgradePrecheckUI.installBackupCheckLinks.toString() + ")(document);<\/script>";
    }

    function buildExportHeaderHtml(report) {
        var version = report.toolVersion ? "<span class=\"version-badge\">" + VcfUpgradePrecheckUI.escapeHtml(report.toolVersion) + "</span>" : "";
        return "<header><div class=\"header-title\"><h1>VCF Upgrade PreCheck</h1>" + version + "</div></header>";
    }

    function buildExportSortControlHtml(activeMode) {
        function option(mode, label, title) {
            return "<input type=\"radio\" class=\"export-sort-input\" name=\"export-sort\" id=\"export-sort-" + mode + "\"" + (activeMode === mode ? " checked" : "") + ">" +
                "<label class=\"result-sort-option\" for=\"export-sort-" + mode + "\" title=\"" + title + "\">" + label + "</label>";
        }
        var expandAllHtml = "<div class=\"result-sort-group export-sort-group\" role=\"group\" aria-label=\"Result details\">" +
            "<input type=\"checkbox\" class=\"export-sort-input\" id=\"export-expand-all\">" +
            "<label class=\"result-sort-option\" for=\"export-expand-all\" title=\"Open every result's details at once\">Expand all</label></div>";
        return expandAllHtml + "<div class=\"result-sort-group export-sort-group\" role=\"radiogroup\" aria-label=\"Sort results by\"><span>Sort by:</span>" +
            option("severity", "Severity", "Most serious statuses first: blocking failures, non-blocking failures, warnings, errors, passed checks, then skipped checks") +
            option("alphabetical", "Alphabetical", "Order check results by check name, A to Z") + "</div>";
    }

    function extensionDiagnosticsToHtml(diagnostics) {
        if (!Array.isArray(diagnostics) || !diagnostics.length) return "";
        var entries = diagnostics.map(function (diagnostic) {
            var issues = (diagnostic.issues || []).map(function (issue) {
                var location = [issue.sourceFile, issue.propertyPath].filter(Boolean).join(": ");
                var message = (location ? location + ": " : "") + (issue.message || "");
                return "<li>" + VcfUpgradePrecheckUI.escapeHtml(message) + "</li>";
            }).join("");
            return "<section><h3>" + VcfUpgradePrecheckUI.escapeHtml(diagnostic.id || diagnostic.packagePath || "Package") + "</h3><p>" +
                VcfUpgradePrecheckUI.escapeHtml(diagnostic.state || "InvalidPackage") + "</p><ul>" + issues + "</ul></section>";
        }).join("");
        return "<h2>Partner Extension Diagnostics</h2><div class=\"extension-diagnostics\">" + entries + "</div>";
    }

    function pad2(value) {
        return (value < 10 ? "0" : "") + value;
    }

    // Matches Format-VcfUpgradePrecheckLocalTimestamp: "yyyy-MM-dd HH-mm-ss UTC+hh:mm" in the viewer's local time zone.
    function formatExportLocalTimestamp(value) {
        var date = new Date(value);
        if (!value || isNaN(date.getTime())) return "";
        var offsetMinutes = -date.getTimezoneOffset();
        var offsetAbs = Math.abs(offsetMinutes);
        return date.getFullYear() + "-" + pad2(date.getMonth() + 1) + "-" + pad2(date.getDate()) + " " +
            pad2(date.getHours()) + "-" + pad2(date.getMinutes()) + "-" + pad2(date.getSeconds()) +
            " UTC" + (offsetMinutes < 0 ? "-" : "+") + pad2(Math.floor(offsetAbs / 60)) + ":" + pad2(offsetAbs % 60);
    }

    // Matches Format-VcfUpgradePrecheckElapsedTime: "0h 39m 12s".
    function formatExportElapsed(milliseconds) {
        var seconds = Math.round(milliseconds / 1000);
        return Math.floor(seconds / 3600) + "h " + Math.floor((seconds % 3600) / 60) + "m " + (seconds % 60) + "s";
    }

    function sortScanResourcesByName(resources) {
        return resources.slice().sort(function (left, right) {
            return String(left.name ?? "").localeCompare(String(right.name ?? ""), undefined, { sensitivity: "base" });
        });
    }

    function scanHostTable(hosts) {
        var el = VcfUpgradePrecheckUI.el;
        var connections = new Map([["connected", "Connected"], ["disconnected", "Disconnected"], ["notresponding", "Not responding"]]);
        var hostTypes = new Map([
            ["nested esxi", "Nested ESX"],
            ["virtual vsan witness", "Nested ESX (vSAN Witness)"],
            ["physical vsan witness", "Physical ESX (vSAN Witness)"]
        ]);
        return scanResourceTable(["Host", "Model", "Host type", "Connection", "Physical cores"], sortScanResourcesByName(hosts).map(function (host) {
            var state = String(host.connectionState || "").toLowerCase();
            var cores = String(host.physicalCores ?? "Unavailable");
            if (host.physicalCores != null && (state === "disconnected" || state === "notresponding")) cores += " (vCenter inventory)";
            if (host.included === false) cores += " (excluded)";
            var hostType = hostTypes.get(String(host.type).toLowerCase()) ?? host.type;
            if (host.servedClusters?.length) {
                var witness = "Serves " + sortScanResourcesByName(host.servedClusters).map(function (cluster) {
                    return cluster.name + " (" + cluster.architecture + ")";
                }).join(", ");
                if (host.witnessVirtual === true) {
                    witness += " · Deployment " + host.deploymentMode;
                    witness += host.backingVm
                        ? " · VM " + host.backingVm.name + " on " + host.backingVm.vCenter
                        : " · " + host.backingVmStatus;
                }
                var typeContent = document.createDocumentFragment();
                typeContent.append(hostType ?? "", el("br"), el("small", null, witness));
                hostType = typeContent;
            }
            return [host.name, host.model ?? "Unknown", hostType, connections.get(state) || "Unknown", cores];
        }), "No hosts in this group.");
    }

    function scanResourceTable(labels, rows, emptyText) {
        var el = VcfUpgradePrecheckUI.el;
        if (!rows.length) return el("p", null, emptyText);
        var table = el("table");
        var head = el("thead");
        var headings = el("tr");
        labels.forEach(function (label) {
            var heading = el("th", null, label);
            heading.setAttribute("scope", "col");
            headings.appendChild(heading);
        });
        head.appendChild(headings);
        table.appendChild(head);
        var body = el("tbody");
        rows.forEach(function (values) {
            var row = el("tr");
            values.forEach(function (value) {
                var cell = el("td");
                if (value instanceof Node) cell.appendChild(value);
                else if (value != null) cell.textContent = value;
                row.appendChild(cell);
            });
            body.appendChild(row);
        });
        table.appendChild(body);
        return table;
    }

    function scanHostCoreCount(hostCount, coreCount, partial) {
        var hosts = Number.isSafeInteger(hostCount) && hostCount >= 0
            ? hostCount + " host" + (hostCount === 1 ? "" : "s") : "";
        if (!Number.isSafeInteger(coreCount) || coreCount < 0) return hosts;
        var cores = coreCount + " physical core" + (coreCount === 1 ? "" : "s");
        if (hosts) return hosts + " (" + cores + " combined" + (partial ? ", partial" : "") + ")";
        return cores + (partial ? " (partial)" : "");
    }

    function countIncludedScanHosts(hosts) {
        return (hosts || []).filter(function (host) { return host.included !== false; }).length;
    }

    function scanCoreSubtotal(group, hostCount) {
        var text = scanHostCoreCount(hostCount, group.physicalCores, group.missingCoreCounts > 0);
        if (group.missingCoreCounts > 0) text += " · " + group.missingCoreCounts + " host(s) missing core counts";
        return text;
    }

    function scanResourceGroup(label) {
        var el = VcfUpgradePrecheckUI.el;
        var group = el("details", "scan-resource-group");
        group.appendChild(el("summary", null, label));
        group.appendChild(el("div", "scan-resource-children"));
        return group;
    }

    function buildScanResources(inventory, metrics, partialCores) {
        var el = VcfUpgradePrecheckUI.el;
        var details = el("details", "scan-resources");
        var summary = el("summary", null, "Scanned Resource Details ");
        var counts = metrics.filter(function ([key]) { return key !== "hosts"; }).map(function ([key, label]) {
            var count = inventory[key];
            return count + " " + label + (count === 1 ? "" : "s");
        });
        var hostCoreCount = scanHostCoreCount(inventory.hosts, inventory.physicalCores, partialCores);
        if (hostCoreCount) counts.push(hostCoreCount);
        var summaryText = counts.join(", ");
        if (inventory.excludedHosts > 0) summaryText += " · " + inventory.excludedHosts + " HCX excluded";
        if (inventory.missingCoreCounts > 0) summaryText += " · " + inventory.missingCoreCounts + " missing core counts";
        summary.appendChild(el("span", null, summaryText));
        details.appendChild(summary);
        var body = el("div", "scan-resource-body");
        body.appendChild(el("p", null, "Core counts use CPU topology from ESX hosts, including nested hosts. The totals exclude HCX Mobility Agents. Offline hosts may show core counts from the last vCenter inventory update."));
        sortScanResourcesByName(inventory.vCenterDetails).forEach(function (vcenter) {
            var clusters = sortScanResourcesByName(vcenter.clusters || []);
            var hostCount = vcenter.hosts ?? clusters.reduce(function (count, cluster) {
                return count + countIncludedScanHosts(cluster.hosts);
            }, countIncludedScanHosts(vcenter.standaloneHosts));
            var vcenterGroup = scanResourceGroup("vCenter FQDN: " + vcenter.name + " · " + scanCoreSubtotal(vcenter, hostCount));
            var children = vcenterGroup.lastElementChild;
            clusters.forEach(function (cluster) {
                var clusterGroup = scanResourceGroup("Cluster Name: " + cluster.name + " · " + scanCoreSubtotal(cluster, countIncludedScanHosts(cluster.hosts)));
                clusterGroup.lastElementChild.appendChild(scanHostTable(cluster.hosts || []));
                children.appendChild(clusterGroup);
            });
            if (vcenter.standaloneHosts?.length) {
                var standaloneGroup = scanResourceGroup("Standalone hosts");
                standaloneGroup.lastElementChild.appendChild(scanHostTable(vcenter.standaloneHosts));
                children.appendChild(standaloneGroup);
            }
            if (!children.childElementCount) children.appendChild(el("p", null, "No clusters or standalone hosts in this vCenter."));
            body.appendChild(vcenterGroup);
        });
        if (inventory.witnessVms?.length) {
            var witnessGroup = scanResourceGroup("Additional vSAN witness VMs");
            witnessGroup.lastElementChild.appendChild(scanResourceTable(["VM", "vCenter", "Deployment mode", "Assignment"], sortScanResourcesByName(inventory.witnessVms).map(function (vm) {
                return [vm.name, vm.vCenter, vm.deploymentMode, vm.assignment === "unassigned" ? "Unassigned" : "Assignment unverified"];
            })));
            body.appendChild(witnessGroup);
        }
        if (inventory.unavailableVCenters?.length) {
            body.appendChild(el("p", null, "Inventory unavailable for " + inventory.unavailableVCenters.join(", ") + "."));
        }
        if (inventory.witnessPartial === true) body.appendChild(el("p", null, "vSAN witness discovery is incomplete."));
        details.appendChild(body);
        return details;
    }

    // Mirrors Format-VcfUpgradePrecheckHtmlRunSummary in the PowerShell-generated report.
    VcfUpgradePrecheckUI.buildReportRunSummary = function (report) {
        var started = report.startedAt ? new Date(report.startedAt).getTime() : NaN;
        var completed = report.completedAt ? new Date(report.completedAt).getTime() : NaN;
        var elapsed = !isNaN(started) && !isNaN(completed) && completed >= started ? formatExportElapsed(completed - started) : "\u2014";
        var errorCount = Number((report.summary || {}).error || 0);
        var statusText = errorCount > 0
            ? "\u26A0 Completed with " + errorCount + " check error" + (errorCount === 1 ? "" : "s")
            : "Scan completed";
        var execution = report.execution || {};
        var incompleteExecution = execution.invalidResultCount || execution.incompleteEvidence || execution.invalidScope || ["cancelled", "failed", "running"].includes(execution.status) ||
            VcfUpgradePrecheckUI.unassessedCheckCount(execution) > 0;
        if (execution.status === "running") {
            statusText = "Scan in progress";
        } else if (execution.status === "cancelled") {
            statusText = "Cancelled - selected checks may remain unassessed";
        } else if (execution.invalidResultCount) {
            statusText = "Incomplete - findings have missing or invalid check IDs or verdicts";
        } else if (execution.incompleteEvidence) {
            statusText = "Incomplete - some finding details could not be displayed";
        } else if (execution.invalidScope) {
            statusText = "Incomplete - some scope exclusions could not be verified";
        } else if (incompleteExecution) {
            statusText = "Incomplete - selected checks remain unassessed";
        } else if (execution.status === "completed_with_errors" && (report.results || []).some(function (row) {
            return row.ProcessFailure === true;
        })) {
            statusText = "Completed after a process failure";
        }
        var inventory = report.scope && report.scope.inventory;
        var metrics = inventory ? [["vCenters", "vCenter"], ["clusters", "cluster"], ["hosts", "host"]]
            .filter(function (metric) { return Number.isSafeInteger(inventory[metric[0]]) && inventory[metric[0]] >= 0; }) : [];
        var counts = metrics.map(function ([key, label]) { return inventory[key] + " " + label + "(s)"; });
        var partialCores = inventory?.partial === true || inventory?.corePartial === true || inventory?.missingCoreCounts > 0;
        var scannedLabel = inventory && (inventory.partial === true || counts.length < 3) ? "Scanned (partial inventory)" : "Scanned";
        var isVCenterRun = !!report.vcenterFqdn;
        var managerLabel = isVCenterRun ? "vCenter" : "SDDC Manager";
        var managerText = (isVCenterRun ? report.vcenterFqdn : report.sddcManagerFqdn) || "";
        var managerVersion = isVCenterRun ? report.vcenterVersion : report.vcfVersion;
        var rows = [];
        if (report.operationsFqdn) {
            rows.push(["VCF Operations", report.operationsFqdn + (report.operationsVersion ? " (" + report.operationsVersion + ")" : "")]);
        }
        rows.push(
            [managerLabel, managerText + (managerVersion ? " (" + managerVersion + ")" : "")],
            ["VCF Upgrade PreCheck Version", report.toolVersion || ""],
            ["Started", formatExportLocalTimestamp(report.startedAt)],
            ["Completed", formatExportLocalTimestamp(report.completedAt)],
            ["Total Execution Time", elapsed]
        );
        if (counts.length) rows.push([scannedLabel, counts.join(", ")]);
        if (!counts.length && Array.isArray(inventory?.unavailableVCenters) && inventory.unavailableVCenters.length) {
            rows.push(["Scanned", "Inventory unavailable for " + inventory.unavailableVCenters.join(", ") + "."]);
            rows.push(["Total Physical Cores", "Unavailable"]);
        } else if (Number.isSafeInteger(inventory?.physicalCores) && inventory.physicalCores >= 0) {
            rows.push(["Total Physical Cores", inventory.physicalCores + (partialCores ? " (partial)" : "")]);
        } else if (!["running", "cancelled", "failed"].includes(execution.status) &&
            Array.isArray(report.checkIds) && !report.checkIds.includes("esx_host_connectivity")) {
            rows.push(["Total Physical Cores", "Unavailable. This run omitted ESX Host Connectivity. Select it and rerun to collect core counts."]);
        }
        rows.push(["Run Status", statusText, errorCount > 0 || incompleteExecution ? "var(--warning-text)" : "inherit"]);

        var el = VcfUpgradePrecheckUI.el;
        var table = el("table", "run-meta");
        var body = el("tbody");
        table.appendChild(body);
        rows.forEach(function ([label, value, color]) {
            var row = el("tr");
            var cell = el("td", null, value);
            if (color) {
                cell.style.color = color;
                cell.style.fontWeight = "bold";
            }
            row.appendChild(el("th", null, label));
            row.appendChild(cell);
            body.appendChild(row);
        });

        var sections = [el("h1", null, "VCF Upgrade PreCheck Report")];
        if (typeof report.environmentName === "string" && report.environmentName.trim()) {
            sections.push(el("p", "report-environment", "Environment: " + report.environmentName));
        }
        sections.push(table, el("p", "report-run-id", "Run ID: " + (report.runId || "")));
        if (Array.isArray(inventory?.vCenterDetails)) sections.push(buildScanResources(inventory, metrics, partialCores));
        return sections;
    };

    function buildExportTimingHtml(results) {
        var breakdown = VcfUpgradePrecheckUI.buildTimingBreakdown(results);
        if (breakdown.rows.length === 0) return "";
        var rowsHtml = breakdown.rows.map(function (row) {
            var label = row.count > 1 ? row.name + " (x" + row.count + ")" : row.name;
            var percent = row.percent > 0 && row.percent < 0.1 ? "<0.1%" : row.percent.toFixed(1) + "%";
            return "<tr><td>" + VcfUpgradePrecheckUI.escapeHtml(label) + "</td><td>" + VcfUpgradePrecheckUI.formatDurationCompact(row.totalMs) + "</td><td>" + VcfUpgradePrecheckUI.escapeHtml(percent) + "</td></tr>";
        }).join("");
        return "<details class=\"timing-breakdown\"><summary>Elapsed time per check</summary><table>" +
            "<thead><tr><th>Check</th><th>Time</th><th>% of check time</th></tr></thead><tbody>" + rowsHtml + "</tbody>" +
            "<tfoot><tr><td>Total check time</td><td>" + VcfUpgradePrecheckUI.formatDurationCompact(breakdown.totalMs) + "</td><td></td></tr></tfoot></table><p>Skipped checks are excluded.</p></details>";
    }

    function buildExportDomainScopeHtml(domainTiles) {
        var names = domainTiles.filter(function (tile) { return tile[0] !== VcfUpgradePrecheckUI.NON_DOMAIN_KEY; })
            .map(function (tile) { return tile[1]; });
        if (names.length === 0) return "";
        return "<div id=\"domain-scope-summary\" class=\"mb-4\"><div>Showing results for: " + VcfUpgradePrecheckUI.escapeHtml(names.join(", ")) + "</div></div>";
    }

    function buildExportReadinessHtml(evidence, resultIndexes, delta) {
        var safeSummary = evidence.summary || {};
        var verdict = VcfUpgradePrecheckUI.readinessVerdict(safeSummary, evidence.execution, evidence.isFleetHealth);
        var counts = VcfUpgradePrecheckUI.reportStatusCounts(safeSummary);
        var deltaHtml = delta ? '<p class="readiness-delta">' + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.readinessDeltaText(delta)) + '</p>' : "";
        return "<div class=\"readiness-summary readiness-" + verdict.level + "\" role=\"status\"><p class=\"readiness-verdict\">" +
            VcfUpgradePrecheckUI.escapeHtml(verdict.text) + "</p><p class=\"readiness-counts\">" + VcfUpgradePrecheckUI.escapeHtml(counts) +
            "</p>" + deltaHtml + VcfUpgradePrecheckUI.buildUpgradeReviewHtml(evidence.results, evidence.execution, resultIndexes, {
                isFleetHealth: evidence.isFleetHealth
            }) + "</div>";
    }

    function newExportNonce() {
        var bytes = new Uint8Array(16);
        window.crypto.getRandomValues(bytes);
        return btoa(String.fromCharCode.apply(null, bytes));
    }

    function buildNotesHtml(notes, reportRunId, onlyScan) {
        if (!notes || !notes.length) return "";
        var escape = VcfUpgradePrecheckUI.escapeHtml;
        var entries = notes.map(function (note) {
            var context = VcfUpgradePrecheckUI.notebookCheckLabel(note);
            var source = note.runId ? (note.runId === reportRunId ? "This scan · " : "Other scan · ") + note.runId
                : note.checkId ? "Source scan unavailable" : "General environment note";
            return '<article class="notebook-entry"><time datetime="' + escape(note.createdAt) + '">' +
                escape(new Date(note.createdAt).toLocaleString()) + '</time>' +
                (context ? '<p>' + escape(context) + '</p>' : '') +
                '<p>' + escape(source) + '</p>' +
                '<p class="notebook-text">' + escape(note.text) + '</p></article>';
        }).join("");
        return '<section class="notebook-entries mb-4" aria-labelledby="export-notebook-title">' +
            '<h2 id="export-notebook-title">Environment notes</h2><p>' +
            (onlyScan ? 'Saved notes linked to this scan at the time of export.' : 'Saved environment notes at the time of export.') +
            '</p>' + entries + '</section>';
    }

    function buildHtmlExportContent(report, notes, onlyScan, delta) {
        // Built entirely from the report's data with every value escaped - deliberately not
        // a serialization of the live DOM, since Detail/Exception/Remediation originate from
        // live infrastructure state and this is exactly the unescaped-interpolation shape
        // documented as the legacy tool's confirmed stored-XSS pattern (InternalDocs/architecture.md).
        var styleText = document.querySelector("style").textContent;
        var isLight = document.body.classList.contains("light");

        var evidence = VcfUpgradePrecheckUI.getReportEvidence(report);
        var normalizedResults = evidence.results;
        var results = VcfUpgradePrecheckUI.sortResultsForDisplay(normalizedResults, "severity");
        var resultIndexes = new Map(results.map(function (result, index) { return [result, index]; }));
        var alternateRanks = new Uint32Array(results.length);
        VcfUpgradePrecheckUI.sortResultsForDisplay(results, "alphabetical").forEach(function (result, index) {
            alternateRanks[resultIndexes.get(result)] = index;
        });
        var domainTiles = VcfUpgradePrecheckUI.buildDomainFilterTiles(results);
        var domainIndexByKey = exportDomainIndexByKey(domainTiles);
        var cards = [];
        var skipped = [];
        var skippedCards = [];
        results.forEach(function (result, index) {
            var card = resultToHtml(result, index, { severity: index, alphabetical: alternateRanks[index] }, domainIndexByKey);
            if (result.status === "Skipped") {
                skipped.push(result);
                skippedCards.push(card);
            } else {
                cards.push(card);
            }
        });
        if (skipped.length) {
            cards.push('<details class="result-row skip-group" style="--sort-severity:' + results.length + ';--sort-alpha:' + results.length +
                '"><summary class="result-summary"><span class="badge Skipped">Skipped</span>' +
                '<span class="result-name"><span class="result-name-text">' + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI.skipGroupTitle(skipped)) +
                '</span></span><span class="skip-group-count">' + skipped.length + ' check' + (skipped.length === 1 ? '' : 's') +
                '</span><span class="result-chevron">▼</span></summary><div class="skip-group-body">' + skippedCards.join("") + '</div></details>');
        }
        var nonce = newExportNonce();
        var policy = VcfUpgradePrecheckUI.REPORT_CSP_TEMPLATE.replace("{NONCE}", nonce);
        return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">" +
            "<meta http-equiv=\"Content-Security-Policy\" content=\"" + policy + "\">" +
            "<title>VCF Upgrade PreCheck - " + VcfUpgradePrecheckUI.escapeHtml(report.runId) + "</title>" +
            "<style>" + styleText + buildExportDomainCss(domainTiles) + "</style></head>" +
            "<body class=\"" + (isLight ? "light" : "") + "\">" + buildExportHeaderHtml(report) +
            "<div id=\"top\" class=\"export-layout\"><main>" +
            VcfUpgradePrecheckUI.buildReportRunSummary({
                ...report, summary: evidence.summary, execution: evidence.execution, results: evidence.rawResults
            }).map(function (section) { return section.outerHTML; }).join("") +
            buildExportTimingHtml(results) + buildExportDomainScopeHtml(domainTiles) + buildExportReadinessHtml(evidence, resultIndexes, delta) +
            buildNotesHtml(notes, report.runId, onlyScan) +
            buildExportTilesHtml(evidence.summary, results, (report.scope || {}).excludedAreas, domainTiles) +
            '<div class="results-toolbar">' + buildExportSortControlHtml("severity") + buildExportSearch() + '</div>' +
            '<details class="filter-hidden-summary" id="filter-hidden-summary" hidden><summary id="filter-hidden-summary-text"></summary>' +
            '<ul id="filter-hidden-summary-list"></ul></details>' +
            '<div id="results" data-vcenter="' + VcfUpgradePrecheckUI.escapeHtml(report.vcenterFqdn || "") +
            '" data-vcenter-version="' + VcfUpgradePrecheckUI.escapeHtml(report.vcenterVersion || "") +
            '" data-destination="' + VcfUpgradePrecheckUI.escapeHtml(report.scope?.requestedVcfDestinationRelease || "") + '">' +
            cards.join("") + "<div class=\"results-showing\">Showing " + results.length + " of " + results.length + " checks</div></div>" +
            extensionDiagnosticsToHtml(report.extensionDiagnostics) +
            "</main></div>" +
            buildExportChipFilterScript(nonce) + "</body></html>";
    }

    async function loadExportNotes(report, environmentId, options) {
        var notes = await VcfUpgradePrecheckUI.loadEnvironmentNotes(environmentId);
        return options.onlyScan ? (notes || []).filter(function (note) { return note.runId && note.runId === report.runId; }) : notes;
    }

    async function downloadReportHtml(report, environmentId, name, options) {
        var base = reportExportBasename(VcfUpgradePrecheckUI.formatTimestampForFilename(), environmentId, name, report.environmentName);
        var notes = null;
        if (options.includeNotes) {
            if (!await VcfUpgradePrecheckUI.confirmNotebookExport([{ environmentId: environmentId, runId: report.runId }], options.onlyScan)) return;
            notes = await loadExportNotes(report, environmentId, options);
        }
        var delta = await VcfUpgradePrecheckUI.getReportReadinessDelta(report, environmentId);
        VcfUpgradePrecheckUI.downloadBlob(buildHtmlExportContent(report, notes, options.onlyScan, delta), "text/html", base + ".html");
    }

    async function exportHtml() {
        var report = VcfUpgradePrecheckUI.currentReport;
        if (!report) return;
        try {
            await downloadReportHtml(report, VcfUpgradePrecheckUI.reportEnvironmentId, undefined, exportNoteOptions());
        } catch (error) {
            VcfUpgradePrecheckUI.showErrorNotification(error.message || "Report export failed.");
        }
    }

    async function fetchEnvironmentReport(item) {
        var query = item.environmentId ? "?environmentId=" + encodeURIComponent(item.environmentId) : "";
        var report = await VcfUpgradePrecheckUI.fetchJson("/api/runs/latest" + query, true);
        if (!report || (item.runId && report.runId !== item.runId)) {
            throw new Error("The scan report for " + item.name + " is unavailable.");
        }
        return report;
    }

    function exportPdf() {
        window.print();
    }

    var allReportsZipButton = document.getElementById("export-all-zip-button");
    var reportZipButton = document.getElementById("export-zip-button");

    function exportNoteOptions() {
        var scope = VcfUpgradePrecheckUI.reportExportNotes;
        return { includeNotes: scope !== "none", onlyScan: scope === "scan" };
    }

    var reportExportInFlight = false;
    var MAX_REPORT_EXPORT_ENTRY_BYTES = 128 * 1024 * 1024;

    async function reportExportRequest(url, options) {
        var response = await fetch(url, options).catch(function (error) {
            throw VcfUpgradePrecheckUI.toFriendlyFetchError(error);
        });
        if (response.ok) return response.json();
        var body = await response.json().catch(function () { return {}; });
        if (VcfUpgradePrecheckUI.isSessionRejection(response, body)) {
            throw new Error(VcfUpgradePrecheckUI.sessionExpiredMessage);
        }
        throw new Error(body.error || "Please try again.");
    }

    async function uploadReportContent(token, name, build) {
        var blob = new Blob([build()], { type: "application/octet-stream" });
        if (blob.size > MAX_REPORT_EXPORT_ENTRY_BYTES) throw new Error("A report export file exceeds the 128 MiB limit. Export fewer results.");
        await reportExportRequest("/api/export/reports/" + token + "?name=" + encodeURIComponent(name), { method: "POST", body: blob });
    }

    async function downloadReportZip(items, filename, singleReport, control, status, errorStatus) {
        if (items.length === 0) return;
        if (reportExportInFlight) {
            if (control.getAttribute("aria-busy") !== "true") errorStatus.textContent = "Another ZIP download is being prepared. Try again shortly.";
            return;
        }
        reportExportInFlight = true;
        errorStatus.textContent = "";
        control.setAttribute("aria-busy", "true");
        control.setAttribute("aria-disabled", "true");
        control.classList.add("is-busy");
        status.textContent = "Preparing ZIP…";
        var notesOptionsForExport = exportNoteOptions();
        var sizingEstimate = singleReport && VcfUpgradePrecheckUI.savedSizingEstimates.get(items[0].environmentId);
        var token = null;
        try {
            if (notesOptionsForExport.includeNotes && !await VcfUpgradePrecheckUI.confirmNotebookExport(items, notesOptionsForExport.onlyScan)) return;
            var created = await reportExportRequest("/api/export/reports", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: "{}"
            });
            token = created.token;
            var timestamp = VcfUpgradePrecheckUI.formatTimestampForFilename();
            var builders = [
                { extension: "json", build: buildJsonExportContent },
                { extension: "csv", build: buildCsvExportContent },
                { extension: "html", build: buildHtmlExportContent }
            ];
            var usedFolders = {};
            for (var index = 0; index < items.length; index++) {
                var item = items[index];
                var report = item.report || await fetchEnvironmentReport(item);
                var notes = notesOptionsForExport.includeNotes ? await loadExportNotes(report, item.environmentId, notesOptionsForExport) : null;
                var delta = await VcfUpgradePrecheckUI.getReportReadinessDelta(report, item.environmentId);
                var base = reportExportBasename(timestamp, item.environmentId, item.name, report.environmentName);
                var folder = base;
                for (var suffix = 2; usedFolders[folder]; suffix++) folder = base + "-" + suffix;
                usedFolders[folder] = true;
                for (var format = 0; format < builders.length; format++) {
                    var builder = builders[format];
                    var path = (singleReport ? "" : folder + "/") + base + "." + builder.extension;
                    await uploadReportContent(token, path, function () { return builder.build(report, notes, notesOptionsForExport.onlyScan, delta); });
                }
                report = null;
            }
            if (sizingEstimate) {
                await uploadReportContent(token, "resource-estimation.json", function () {
                    return JSON.stringify(sizingEstimate, null, 2);
                });
            }
            var link = document.createElement("a");
            link.href = "/api/export/reports/" + token + "?filename=" + encodeURIComponent(filename);
            link.download = filename;
            document.body.appendChild(link);
            link.click();
            link.remove();
            token = null;
        } catch (error) {
            errorStatus.textContent = "ZIP download failed. " + (error.message || "Please try again.");
        } finally {
            if (token) await fetch("/api/export/reports/" + token, { method: "DELETE" }).catch(function () {});
            reportExportInFlight = false;
            control.removeAttribute("aria-busy");
            control.removeAttribute("aria-disabled");
            control.classList.remove("is-busy");
            status.textContent = "";
        }
    }

    function exportZip() {
        var report = VcfUpgradePrecheckUI.currentReport;
        if (!report) return;
        var filename = reportExportBasename(VcfUpgradePrecheckUI.formatTimestampForFilename(), VcfUpgradePrecheckUI.reportEnvironmentId, "", report.environmentName) + ".zip";
        return downloadReportZip([{ report: report, runId: report.runId, environmentId: VcfUpgradePrecheckUI.reportEnvironmentId }], filename, true, reportZipButton,
            document.getElementById("export-zip-status"), document.getElementById("export-zip-error"));
    }

    VcfUpgradePrecheckUI.downloadEnvironmentReport = async function (item, format, control, status, errorStatus) {
        if (format === "ZIP") {
            var filename = reportExportBasename(VcfUpgradePrecheckUI.formatTimestampForFilename(), item.environmentId, item.name) + ".zip";
            return downloadReportZip([item], filename, true, control, status, errorStatus);
        }
        var options = exportNoteOptions();
        try {
            var report = await fetchEnvironmentReport(item);
            await downloadReportHtml(report, item.environmentId, item.name, options);
        } catch (error) {
            VcfUpgradePrecheckUI.showErrorNotification(error.message || "Report export failed.");
        }
    };

    function exportAllReportsZip() {
        var items = VcfUpgradePrecheckUI.lastQueue.filter(VcfUpgradePrecheckUI.hasScanReport);
        var filename = "vcf-upgrade-precheck-all-reports-" + VcfUpgradePrecheckUI.formatTimestampForFilename() + ".zip";
        return downloadReportZip(items, filename, false, allReportsZipButton,
            document.getElementById("scan-report-zip-status"), document.getElementById("scan-report-zip-error"));
    }

    VcfUpgradePrecheckUI.exportAllReportsZip = exportAllReportsZip;

    document.getElementById("export-html-button").addEventListener("click", exportHtml);
    document.getElementById("export-pdf-button").addEventListener("click", exportPdf);
    reportZipButton.addEventListener("click", exportZip);
    allReportsZipButton.addEventListener("click", exportAllReportsZip);


})();
