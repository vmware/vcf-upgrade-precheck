"use strict";

(function () {
    var environmentLoad = 0;

    VcfUpgradePrecheckUI.loadEnvironments = function (deferLastScan) {
        var load = ++environmentLoad;
        var isCurrent = function () { return load === environmentLoad; };
        var endpoint = deferLastScan ? "/api/environments?includeLastScan=false" : "/api/environments";
        return VcfUpgradePrecheckUI.fetchJson(endpoint, false, { retryIfBusy: deferLastScan }).then(function (data) {
            if (!isCurrent()) return;
            var environments = data.environments || [];
            VcfUpgradePrecheckUI.environments = environments;
            renderEnvironmentList();
            VcfUpgradePrecheckUI.renderRunScanEnvironmentList();
            VcfUpgradePrecheckUI.renderSizingEnvironmentSelect();
            updateEnvironmentsEmptyState();
            if (deferLastScan && environments.length) {
                VcfUpgradePrecheckUI.fetchJson("/api/environments", false, { retryIfBusy: true }).then(function (details) {
                    if (isCurrent()) {
                        VcfUpgradePrecheckUI.updateLastScanBadges(details.environments || []);
                    }
                }).catch(function () {});
            }
            return VcfUpgradePrecheckUI.loadDiscoveredDomains(isCurrent).catch(function () {});
        });
    }

    VcfUpgradePrecheckUI.completeFirstEnvironmentSetup = function () {
        document.getElementById("environments-card").classList.add("collapsed");
        VcfUpgradePrecheckUI.preselectSoleEnvironment();
        var password = document.querySelector("#run-scan-environment-list .run-scan-env-row .rs-password");
        var target = password || document.getElementById("health-check-button");
        target.scrollIntoView({ block: "center" });
        target.focus();
    }

    VcfUpgradePrecheckUI.preselectSoleEnvironment = function () {
        if (VcfUpgradePrecheckUI.environments.length !== 1) return;
        var checkbox = document.querySelector("#run-scan-environment-list .run-scan-env-row input[type=checkbox]");
        if (!checkbox || checkbox.checked) return;
        checkbox.click();
    }

    VcfUpgradePrecheckUI.applyInitialEnvironmentsCardState = function () {
        document.getElementById("environments-card").classList.toggle("collapsed", VcfUpgradePrecheckUI.environments.length > 0);
    }

    function updateEnvironmentsEmptyState() {
        var isEmpty = VcfUpgradePrecheckUI.environments.length === 0;
        document.getElementById("run-scan-section").classList.toggle("first-run", isEmpty);
        document.getElementById("run-scan-first-run-hint").classList.toggle("hidden", !isEmpty);
        document.getElementById("environments-card-hint").textContent = isEmpty
            ? "Step 1 of 2: add the environment you want to scan. Scan options can wait."
            : "Expand to add or modify environments, or configure optional scan settings";
        document.getElementById("add-environment-button").classList.toggle("hidden", isEmpty);
        document.getElementById("environment-search-row").classList.toggle("hidden", isEmpty);
        // With no environments yet, the Add form is shown in place of the button that would
        // otherwise open it, and there's no other environment view to "cancel" back to.
        document.getElementById("env-form-cancel-button").classList.toggle("hidden", isEmpty);
        if (isEmpty) {
            VcfUpgradePrecheckUI.openEnvironmentForm(null);
        }
    }

    function environmentMatchesSearch(environment, term) {
        if (!term) return true;
        var haystack = (environment.name + " " + VcfUpgradePrecheckUI.environmentEndpointRows(environment).map(function (row) { return row.fqdn; }).join(" ")).toLowerCase();
        return haystack.indexOf(term) !== -1;
    }

    function environmentSummaryTable(headings, entries) {
        var table = VcfUpgradePrecheckUI.el("table", "env-review-table");
        var header = VcfUpgradePrecheckUI.el("tr");
        headings.forEach(function (heading) {
            var cell = VcfUpgradePrecheckUI.el("th", null, heading);
            cell.scope = "col";
            header.appendChild(cell);
        });
        var thead = VcfUpgradePrecheckUI.el("thead");
        thead.appendChild(header);
        table.appendChild(thead);
        var tbody = VcfUpgradePrecheckUI.el("tbody");
        entries.forEach(function (entry) {
            var item = VcfUpgradePrecheckUI.el("tr");
            entry.forEach(function (value) {
                var cell = VcfUpgradePrecheckUI.el("td", null, value);
                item.appendChild(cell);
            });
            tbody.appendChild(item);
        });
        table.appendChild(tbody);
        return table;
    }
    VcfUpgradePrecheckUI.environmentSummaryTable = environmentSummaryTable;

    function guestOsChecksInfoIcon() {
        var icon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
        VcfUpgradePrecheckUI.setInlineSvg(icon, VcfUpgradePrecheckUI._INFO_ICON);
        icon.setAttribute("tabindex", "0");
        icon.setAttribute("data-tooltip", "These checks rely on VMware Tools and user-provided credentials to collect internal system details not exposed by the native vSphere API. They do not utilize SSH.");
        return icon;
    }

    function vcf9EnvironmentDetail(environment) {
        var columns = VcfUpgradePrecheckUI.el("div", "env-row-detail-columns");
        var connections = VcfUpgradePrecheckUI.el("section", "env-vcf9-detail-panel");
        connections.appendChild(VcfUpgradePrecheckUI.el("h4", null, "Configured connections"));
        connections.appendChild(environmentSummaryTable(["Connection", "FQDN", "Username"],
            VcfUpgradePrecheckUI.environmentEndpointRows(environment).map(function (endpoint) {
                var label = endpoint.label.replace(/ FQDN$/, "");
                if (endpoint.instanceName) label += " (" + endpoint.instanceName + ")";
                return [label, endpoint.fqdn, endpoint.username || "Not set"];
            }).sort(function (a, b) { return a[0].localeCompare(b[0], undefined, { sensitivity: "base", numeric: true }); })));
        var guestOsSetting = VcfUpgradePrecheckUI.el("p", "env-vcf9-detail-setting");
        guestOsSetting.appendChild(VcfUpgradePrecheckUI.el("strong", null, "Guest OS checks"));
        guestOsSetting.appendChild(guestOsChecksInfoIcon());
        guestOsSetting.appendChild(VcfUpgradePrecheckUI.el("span", "env-vcf9-detail-setting-value",
            environment.enableRootCredentialChecks ? "Enabled" : "Disabled"));
        connections.appendChild(guestOsSetting);
        columns.appendChild(connections);
        return columns;
    }

    function renderEnvironmentHeader(environment, index) {
        var header = VcfUpgradePrecheckUI.el("div", "env-row-header");

        var chevron = document.createElement("button");
        chevron.type = "button";
        chevron.className = "env-chevron";
        chevron.textContent = "▶";
        chevron.setAttribute("aria-label", "Show details for " + environment.name);
        chevron.setAttribute("aria-expanded", "false");
        chevron.setAttribute("aria-controls", "environment-detail-" + index);
        header.appendChild(chevron);

        header.appendChild(VcfUpgradePrecheckUI.el("span", "env-name", environment.name));
        header.appendChild(VcfUpgradePrecheckUI.environmentTypeBadge(environment));

        var actions = VcfUpgradePrecheckUI.el("div", "env-row-actions");
        var editButton = document.createElement("button");
        editButton.type = "button";
        editButton.id = "edit-environment-" + environment.id;
        editButton.className = "env-edit-btn";
        editButton.textContent = "Edit";
        editButton.disabled = !document.getElementById("environment-form-wrap").classList.contains("hidden");
        editButton.setAttribute("aria-describedby", "environment-draft-prerequisite");
        editButton.addEventListener("click", function () { VcfUpgradePrecheckUI.openEnvironmentForm(environment, this); });
        var deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.className = "danger";
        deleteButton.textContent = "Delete";
        deleteButton.addEventListener("click", function () { VcfUpgradePrecheckUI.deleteEnvironment(environment); });
        actions.appendChild(editButton);
        actions.appendChild(deleteButton);
        header.appendChild(actions);
        return { header: header, chevron: chevron };
    }

    function appendStandardEnvironmentDetails(columns, environment) {
        if (!VcfUpgradePrecheckUI.isVcfFleetEnvironment(environment.environmentType)) {
            var mainCol = VcfUpgradePrecheckUI.el("dl", "env-row-detail-col");
            if (environment.environmentType === "vSphere" && environment.migrationPath) {
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Upgrade path to VCF 9.1"));
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, environment.migrationPath));
            }
            VcfUpgradePrecheckUI.environmentEndpointRows(environment).forEach(function (endpointRow) {
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, endpointRow.label));
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.fqdn));
                if (endpointRow.instanceName) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Instance"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.instanceName));
                }
                if (endpointRow.username) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Username"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.username));
                }
                if (endpointRow.ssoDomains && endpointRow.ssoDomains.length > 0) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "SSO Domain(s)"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.ssoDomains.join(", ")));
                }
            });
            var guestOsChecksDt = VcfUpgradePrecheckUI.el("dt", null, "Guest OS checks");
            guestOsChecksDt.appendChild(guestOsChecksInfoIcon());
            mainCol.appendChild(guestOsChecksDt);
            mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, environment.enableRootCredentialChecks ? "Enabled" : "Disabled"));
            columns.appendChild(mainCol);
        }
    }

    function appendEnvironmentIntegrations(columns, environment) {
        var integrations = environment.integrations || [];
        if (integrations.length > 0) {
            var componentsCol = VcfUpgradePrecheckUI.el("dl", "env-row-detail-col");
            var componentsDt = VcfUpgradePrecheckUI.el("dt", null, "Aria Components");
            var componentsInfoIcon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
            VcfUpgradePrecheckUI.setInlineSvg(componentsInfoIcon, VcfUpgradePrecheckUI._INFO_ICON);
            componentsInfoIcon.setAttribute("tabindex", "0");
            componentsInfoIcon.setAttribute("data-tooltip", "Checked directly against each component's own API, independent of vRSLCM - whether or not that component is managed by vRSLCM, or vRSLCM is deployed at all.");
            componentsDt.appendChild(componentsInfoIcon);
            componentsCol.appendChild(componentsDt);
            integrations.forEach(function (integration) {
                var typeLabel = VcfUpgradePrecheckUI.integrationTypeDisplayName(integration.type);
                var vmCount = (integration.endpoints || []).reduce(function (count, endpoint) {
                    return count + (endpoint.vmNames || []).length;
                }, 0);
                var separatePasswords = environment.enableRootCredentialChecks && integration.enableGuestOsChecks &&
                    integration.perApplianceShellCredentials === true && vmCount > 1;
                (integration.endpoints || []).forEach(function (endpoint) {
                    var label = typeLabel + (endpoint.name ? " – " + endpoint.name : "") + " (" + endpoint.fqdn + ")";
                    if (separatePasswords) label += " · Separate Guest OS passwords";
                    componentsCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, label));
                });
            });
            columns.appendChild(componentsCol);
        }
    }

    function renderEnvironmentDetail(environment, index) {
        var detail = VcfUpgradePrecheckUI.el("div", "env-row-detail");
        detail.id = "environment-detail-" + index;
        var columns = VcfUpgradePrecheckUI.isVcfFleetEnvironment(environment.environmentType)
            ? vcf9EnvironmentDetail(environment) : VcfUpgradePrecheckUI.el("div", "env-row-detail-columns");
        appendStandardEnvironmentDetails(columns, environment);
        appendEnvironmentIntegrations(columns, environment);
        detail.appendChild(columns);
        return detail;
    }

    function renderEnvironmentRow(environment, index) {
        var row = VcfUpgradePrecheckUI.el("div", "env-row");
        var parts = renderEnvironmentHeader(environment, index);
        var detail = renderEnvironmentDetail(environment, index);
        parts.chevron.addEventListener("click", function () {
            parts.chevron.classList.toggle("open");
            detail.classList.toggle("open");
            parts.chevron.setAttribute("aria-expanded", detail.classList.contains("open") ? "true" : "false");
        });
        row.appendChild(parts.header);
        row.appendChild(detail);
        return row;
    }

    function renderEnvironmentList() {
        var container = document.getElementById("environment-list");
        var term = document.getElementById("environment-search-input").value.trim().toLowerCase();
        container.innerHTML = "";
        var visible = VcfUpgradePrecheckUI.environments.filter(function (env) { return environmentMatchesSearch(env, term); });
        if (visible.length === 0) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", VcfUpgradePrecheckUI.environments.length === 0 ? "empty-state-callout" : "checkbox-group-empty", VcfUpgradePrecheckUI.environments.length === 0 ? "No environments yet. Add an environment for upgrade readiness or to discover a VCF 9.1 fleet for post-upgrade health checks." : "No environments match your search."));
            return;
        }
        visible.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).forEach(function (environment, index) {
            container.appendChild(renderEnvironmentRow(environment, index));
        });
    }

    document.getElementById("environment-search-input").addEventListener("input", renderEnvironmentList);
    document.getElementById("clear-environment-search-button").addEventListener("click", function () {
        document.getElementById("environment-search-input").value = "";
        renderEnvironmentList();
    });
})();
