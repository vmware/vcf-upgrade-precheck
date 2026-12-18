"use strict";

(function () {

    var ARIA_SUBAREA_ORDER = ["Aria Components Common", "Aria Operations for Logs", "Aria Operations for Networks", "Aria Operations", "Aria Automation", "Aria Suite Lifecycle"];

    var scanChecksByArea = {};

    VcfUpgradePrecheckUI.loadChecks = function () {
        return VcfUpgradePrecheckUI.fetchJson("/api/checks").then(function (data) {
            VcfUpgradePrecheckUI.checksByArea = data.areas || {};
            scanChecksByArea = {};
            Object.keys(VcfUpgradePrecheckUI.checksByArea).forEach(function (area) {
                scanChecksByArea[area] = (VcfUpgradePrecheckUI.checksByArea[area] || []).filter(function (check) {
                    return check.id !== "fleet91_patch_readiness";
                });
            });
            oneTimeEnvironmentKey = null;
            var currentChecks = new Set(Object.values(scanChecksByArea).flat().map(function (check) { return check.id; }));
            oneTimeCheckIds.forEach(function (checkId) {
                if (!currentChecks.has(checkId)) oneTimeCheckIds.delete(checkId);
            });
            VcfUpgradePrecheckUI.rootCredentialCheckIds = data.rootCredentialCheckIds || [];
            VcfUpgradePrecheckUI.sddcManagerRootCredentialCheckIds = data.sddcManagerRootCredentialCheckIds || [];
            VcfUpgradePrecheckUI.renderRunScanEnvironmentList();
            VcfUpgradePrecheckUI.extensionDiagnostics = data.extensionDiagnostics || [];
            VcfUpgradePrecheckUI.extensionSettings = data.extensionSettings || { status: "Valid", issues: [] };
            VcfUpgradePrecheckUI.extensionValidatorError = data.extensionValidatorError || "";
            VcfUpgradePrecheckUI.extensionEnabledCheckIds = data.extensionEnabledCheckIds || [];
            if (VcfUpgradePrecheckUI.renderPartnerTrust) VcfUpgradePrecheckUI.renderPartnerTrust(data.extensionTrust);
            renderExtensionPackageGuidance(data);
            if (VcfUpgradePrecheckUI.renderExtensionParameters) VcfUpgradePrecheckUI.renderExtensionParameters();
            VcfUpgradePrecheckUI.renderExtensionDiagnostics();
            applySavedCheckDefaults();
            renderComponentCheckboxes();
        });
    }

    function totalCheckCount() {
        var count = 0;
        Object.keys(scanChecksByArea).forEach(function (area) {
            if (area !== "Custom") count += (scanChecksByArea[area] || []).length;
        });
        return count;
    }

    // Applies a saved "Save Defaults" selection (VcfUpgradePrecheckUI.savedDefaultCheckIds/savedDefaultAreaIds,
    // populated by loadSettings from /api/settings) to checkSelectionState before the first render, so
    // the UI opens with the user's customized subset instead of every check. Absent entirely (null) means
    // no defaults have ever been saved, so the full catalog stays selected as before. The hint is only
    // shown when the saved selection actually excludes checks, since selecting every check is equivalent
    // to having no saved override.
    //
    // VcfUpgradePrecheckUI.savedDefaultCheckCatalogIds is the set of check ids that existed at the time defaults
    // were last saved. A check id that isn't in savedCheckIds AND isn't in that catalog snapshot is one
    // added to the product after the user's last save, so it's selected by default rather than being
    // silently dropped by an intersection against a stale saved list. If the saved settings predate this
    // catalog snapshot entirely (savedDefaultCheckCatalogIds absent), there's no way to tell which checks
    // are new, so every check falls back to selected until the user saves defaults again.
    function applySavedCheckDefaults() {
        var hint = document.getElementById("checks-card-custom-defaults-hint");
        if (!Array.isArray(VcfUpgradePrecheckUI.savedDefaultCheckIds)) {
            hint.classList.add("hidden");
            return;
        }

        var savedCheckIds = {};
        VcfUpgradePrecheckUI.savedDefaultCheckIds.forEach(function (checkId) { savedCheckIds[checkId] = true; });
        var knownAtSave = Array.isArray(VcfUpgradePrecheckUI.savedDefaultCheckCatalogIds) ? {} : null;
        if (knownAtSave) {
            VcfUpgradePrecheckUI.savedDefaultCheckCatalogIds.forEach(function (checkId) { knownAtSave[checkId] = true; });
        }
        var checkCount = 0;
        var selectedCount = 0;
        Object.keys(scanChecksByArea).forEach(function (area) {
            (scanChecksByArea[area] || []).forEach(function (check) {
                var isNewSinceSave = knownAtSave ? !knownAtSave[check.id] : !savedCheckIds[check.id];
                var isSelected = area === "Custom" ? VcfUpgradePrecheckUI.extensionEnabledCheckIds.indexOf(check.id) !== -1 : (!!savedCheckIds[check.id] || (isNewSinceSave && !check.optionalDiagnostic));
                VcfUpgradePrecheckUI.checkSelectionState[check.id] = isSelected;
                if (area !== "Custom") {
                    checkCount++;
                    if (isSelected) selectedCount++;
                }
            });
        });

        var isFullCatalog = selectedCount >= checkCount;
        hint.classList.toggle("hidden", isFullCatalog);
        if (!isFullCatalog) {
            console.info("[VcfUpgradePrecheck] Loaded a customized default health check selection (" + selectedCount + " of " + checkCount + " checks) instead of the full catalog.");
        }
    }

    VcfUpgradePrecheckUI.checkedValues = function (containerId, scopeSelector) {
        var container = document.getElementById(containerId);
        return Array.prototype.slice.call(container.querySelectorAll((scopeSelector || "") + "input[type=checkbox]:checked"))
            .map(function (input) { return input.value; });
    }

    function renderComponentCheckboxes() {
        var container = document.getElementById("component-checkboxes");
        container.innerHTML = "";
        Object.keys(scanChecksByArea).sort().forEach(function (area) {
            var item = VcfUpgradePrecheckUI.el("label", "checkbox-group-item");
            var input = document.createElement("input");
            input.type = "checkbox";
            input.value = area;
            input.checked = Array.isArray(VcfUpgradePrecheckUI.savedDefaultAreaIds) ? VcfUpgradePrecheckUI.savedDefaultAreaIds.indexOf(area) !== -1 : true;
            input.addEventListener("change", VcfUpgradePrecheckUI.renderCheckCheckboxes);
            item.appendChild(input);
            item.appendChild(document.createTextNode(area));
            container.appendChild(item);
        });
        VcfUpgradePrecheckUI.renderCheckCheckboxes();
    }

    document.getElementById("select-all-areas-button").addEventListener("click", function () {
        setAreaCheckboxesChecked(true);
    });
    document.getElementById("select-no-areas-button").addEventListener("click", function () {
        setAreaCheckboxesChecked(false);
    });

    function setAreaCheckboxesChecked(checked) {
        Array.prototype.slice.call(document.getElementById("component-checkboxes").querySelectorAll("input[type=checkbox]"))
            .forEach(function (input) { input.checked = checked; });
        if (checked) clearCheckFilters();
        VcfUpgradePrecheckUI.renderCheckCheckboxes();
    }

    function clearCheckFilters() {
        document.getElementById("check-search-input").value = "";
        ["select-blocking-chip", "filter-root-chip", "filter-selected-chip"].forEach(function (id) {
            var chip = document.getElementById(id);
            chip.classList.remove("active");
            chip.setAttribute("aria-pressed", "false");
        });
        blockingOnlySelectionState = null;
    }

    // Domain filter: unlike Component (static, loaded once from /api/checks), the domain list is
    // only known once a live SDDC Manager connection succeeds - populated from the Discover
    // Workload Domains flow's response (see the credential-check-panel wiring below), not at page load.
    VcfUpgradePrecheckUI.knownDomains = []; // [{name, type}], accumulated (union by name) across tested environments

    VcfUpgradePrecheckUI.domainsByEnvironment = {}; // {environmentId: [domain names]} from the last successful discovery of each VCF 5 environment
    VcfUpgradePrecheckUI.domainsByManager = {}; // {environmentId: {manager fqdn (lowercase): [domain names]}} for VCF 9 environments

    VcfUpgradePrecheckUI.isManagerScopedDomain = function (domain) {
        return ["VCF9", "VCF9.1"].indexOf(domain.environmentType) !== -1 && !!domain.sddcManagerFqdn;
    }

    function domainManagerKey(domain) {
        return domain.sddcManagerFqdn.trim().toLowerCase().replace(/\.$/, "");
    }

    var domainRevision = 0;
    var domainLoad = 0;

    VcfUpgradePrecheckUI.recordEnvironmentDomains = function (environmentId, domains) {
        domainRevision++;
        var named = (domains || []).filter(function (domain) { return domain && domain.name; });
        delete VcfUpgradePrecheckUI.domainsByEnvironment[environmentId];
        delete VcfUpgradePrecheckUI.domainsByManager[environmentId];
        named.forEach(function (domain) {
            if (VcfUpgradePrecheckUI.isManagerScopedDomain(domain)) {
                var managers = VcfUpgradePrecheckUI.domainsByManager[environmentId] = VcfUpgradePrecheckUI.domainsByManager[environmentId] || {};
                var managerKey = domainManagerKey(domain);
                managers[managerKey] = (managers[managerKey] || []).concat(domain.name);
            } else {
                VcfUpgradePrecheckUI.domainsByEnvironment[environmentId] = (VcfUpgradePrecheckUI.domainsByEnvironment[environmentId] || []).concat(domain.name);
            }
        });
        if (named.length > 0 && !VcfUpgradePrecheckUI.domainsByEnvironment[environmentId] && !VcfUpgradePrecheckUI.domainsByManager[environmentId]) {
            VcfUpgradePrecheckUI.domainsByEnvironment[environmentId] = [];
        }
    }

    VcfUpgradePrecheckUI.renderDomainCheckboxes = function (domains) {
        VcfUpgradePrecheckUI.knownDomains = domains || [];
        var selectedEnvironmentIds = {};
        Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"))
            .forEach(function (checkbox) { selectedEnvironmentIds[checkbox.value] = true; });
        var visibleDomains = VcfUpgradePrecheckUI.knownDomains.filter(function (domain) { return !!selectedEnvironmentIds[domain.environmentId]; });
        var container = document.getElementById("domain-checkboxes");
        var uncheckedKeys = {};
        Array.prototype.slice.call(container.querySelectorAll("input[type=checkbox]")).forEach(function (input) {
            if (!input.checked) uncheckedKeys[input.dataset.domainKey] = true;
        });
        var actionsDiv = document.getElementById("domain-actions");
        container.innerHTML = "";
        if (visibleDomains.length === 0) {
            updateDomainScopeLabel();
            actionsDiv.style.display = "none";
            return;
        }
        actionsDiv.style.display = "inline";
        var groups = {};
        var groupOrder = [];
        visibleDomains.forEach(function (domain) {
            var groupKey = VcfUpgradePrecheckUI.domainGroupKey(domain);
            if (!groups[groupKey]) {
                var groupName = domain.environmentName || "";
                if (VcfUpgradePrecheckUI.isManagerScopedDomain(domain)) groupName += " \u203A " + (domain.sddcManagerName || domain.sddcManagerFqdn);
                groups[groupKey] = { name: groupName, domains: [] };
                groupOrder.push(groupKey);
            }
            groups[groupKey].domains.push(domain);
        });
        var showGroupHeaders = groupOrder.length > 1 || visibleDomains.some(VcfUpgradePrecheckUI.isManagerScopedDomain);
        groupOrder.sort(function (a, b) { return groups[a].name.localeCompare(groups[b].name); }).forEach(function (groupKey) {
            if (showGroupHeaders) container.appendChild(VcfUpgradePrecheckUI.el("div", "checkbox-group-heading", groups[groupKey].name || "Other"));
            groups[groupKey].domains.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).forEach(function (domain) {
                var item = VcfUpgradePrecheckUI.el("label", "checkbox-group-item");
                var input = document.createElement("input");
                input.type = "checkbox";
                input.value = domain.name;
                input.dataset.environmentId = domain.environmentId || "";
                input.dataset.managerFqdn = VcfUpgradePrecheckUI.isManagerScopedDomain(domain) ? domainManagerKey(domain) : "";
                input.dataset.domainKey = VcfUpgradePrecheckUI.domainKey(domain);
                input.checked = !uncheckedKeys[VcfUpgradePrecheckUI.domainKey(domain)];
                if (domain.sddcManagerFqdn) item.title = "SDDC Manager: " + domain.sddcManagerFqdn;
                item.appendChild(input);
                item.appendChild(document.createTextNode(domain.name + (domain.type ? " (" + domain.type + ")" : "")));
                container.appendChild(item);
            });
        });
        updateDomainScopeLabel();
    }

    // {environmentId: [checked domain names]} - the per-environment selection Run Check sends so
    // same-named domains in different environments are chosen independently. An environment with
    // every domain checked maps to null (no filter), so domains created after the last discovery
    // are still scanned.
    VcfUpgradePrecheckUI.selectedDomainsByEnvironment = function () {
        var selected = {};
        var allChecked = {};
        Array.prototype.slice.call(document.getElementById("domain-checkboxes").querySelectorAll("input[type=checkbox]"))
            .forEach(function (input) {
                var environmentId = input.dataset.environmentId;
                if (!environmentId || input.dataset.managerFqdn) return;
                selected[environmentId] = selected[environmentId] || [];
                allChecked[environmentId] = allChecked[environmentId] !== false && input.checked;
                if (input.checked) selected[environmentId].push(input.value);
            });
        Object.keys(selected).forEach(function (environmentId) {
            if (allChecked[environmentId]) selected[environmentId] = null;
        });
        return selected;
    }

    // {environmentId: {manager fqdn: [checked domain names] | null}} for VCF 9 environments, where each
    // SDDC Manager is scoped on its own. A manager with every domain checked maps to null (no filter).
    VcfUpgradePrecheckUI.selectedDomainsByManager = function () {
        var selected = {};
        var allChecked = {};
        Array.prototype.slice.call(document.getElementById("domain-checkboxes").querySelectorAll("input[type=checkbox]"))
            .forEach(function (input) {
                var environmentId = input.dataset.environmentId;
                var managerKey = input.dataset.managerFqdn;
                if (!environmentId || !managerKey) return;
                var managers = selected[environmentId] = selected[environmentId] || {};
                var flagKey = environmentId + "\u0000" + managerKey;
                managers[managerKey] = managers[managerKey] || [];
                allChecked[flagKey] = allChecked[flagKey] !== false && input.checked;
                if (input.checked) managers[managerKey].push(input.value);
            });
        Object.keys(selected).forEach(function (environmentId) {
            Object.keys(selected[environmentId]).forEach(function (managerKey) {
                if (allChecked[environmentId + "\u0000" + managerKey]) selected[environmentId][managerKey] = null;
            });
        });
        return selected;
    }

    // Domains remembered from each environment's last successful discovery, so the selector is
    // populated without re-authenticating. The cache is authoritative: it already includes every
    // discovery made this session, and the server drops entries for deleted or re-targeted environments.
    VcfUpgradePrecheckUI.loadDiscoveredDomains = function (isCurrent) {
        var load = ++domainLoad;
        var revision = domainRevision;
        return VcfUpgradePrecheckUI.fetchJson("/api/discovered-domains").then(function (data) {
            if (load !== domainLoad || (isCurrent && !isCurrent())) return;
            if (revision !== domainRevision) return VcfUpgradePrecheckUI.loadDiscoveredDomains(isCurrent);
            var cached = data.environments || {};
            var domains = [];
            VcfUpgradePrecheckUI.domainsByEnvironment = {};
            VcfUpgradePrecheckUI.domainsByManager = {};
            Object.keys(cached).forEach(function (environmentId) {
                var entryDomains = cached[environmentId].domains || [];
                VcfUpgradePrecheckUI.recordEnvironmentDomains(environmentId, entryDomains);
                domains = domains.concat(entryDomains);
            });
            VcfUpgradePrecheckUI.renderDomainCheckboxes(domains);
        });
    }

    VcfUpgradePrecheckUI.domainGroupKey = function (domain) {
        return (domain.environmentId || "") + (VcfUpgradePrecheckUI.isManagerScopedDomain(domain) ? "\u0001" + domainManagerKey(domain) : "");
    }

    VcfUpgradePrecheckUI.domainKey = function (domain) {
        return VcfUpgradePrecheckUI.domainGroupKey(domain) + "\u0000" + domain.name;
    }

    document.getElementById("select-all-domains-button").addEventListener("click", function () {
        setDomainCheckboxesChecked(true);
    });
    document.getElementById("select-no-domains-button").addEventListener("click", function () {
        setDomainCheckboxesChecked(false);
    });

    function updateDomainScopeLabel() {
        var inputs = Array.prototype.slice.call(document.querySelectorAll("#domain-checkboxes input[type=checkbox]"));
        var selected = inputs.filter(function (input) { return input.checked; }).length;
        document.getElementById("domain-scope-label").textContent = !inputs.length || selected === inputs.length
            ? "Scope: All domains" : "Scope: " + selected + " of " + inputs.length + " discovered domains";
        document.getElementById("domain-checkboxes").classList.toggle("hidden", !inputs.length);
        if (VcfUpgradePrecheckUI.refreshScanActionAvailability) VcfUpgradePrecheckUI.refreshScanActionAvailability();
    }
    document.getElementById("domain-checkboxes").addEventListener("change", updateDomainScopeLabel);

    function setDomainCheckboxesChecked(checked) {
        Array.prototype.slice.call(document.getElementById("domain-checkboxes").querySelectorAll("input[type=checkbox]"))
            .forEach(function (input) { input.checked = checked; });
        updateDomainScopeLabel();
    }

    function anyEnvironmentAllowsRootChecks() {
        return VcfUpgradePrecheckUI.environments.some(function (environment) { return !!(environment && environment.enableRootCredentialChecks); });
    }

    VcfUpgradePrecheckUI.checkSelectionState = VcfUpgradePrecheckUI.checkSelectionState || {};
    var blockingOnlySelectionState = null; // checkbox states captured when "Select Blocking Only Checks" is turned on, restored when turned off

    function selectedRunEnvironments() {
        var selectedIds = Array.prototype.slice.call(document.querySelectorAll(".run-scan-env-row"))
            .filter(function (row) { return row.querySelector("input[type=checkbox]").checked; })
            .map(function (row) { return row.dataset.environmentId; });
        return VcfUpgradePrecheckUI.environments.filter(function (environment) { return selectedIds.indexOf(environment.id) !== -1; });
    }

    function selectedRunEnvironmentTypes() {
        return selectedRunEnvironments().map(function (environment) { return environment.environmentType || "VCF5"; });
    }

    var ENVIRONMENT_TYPE_LABELS = { VCF5: "VCF 5.2", VCF9: "VCF 9.0", "VCF9.1": "VCF 9.1", vSphere: "vSphere 8.0" };

    function supportsSelectedVcf9Modes(check, modes) {
        if (modes.length === 0) return true;
        var supported = check.supportedEnvironmentTypes || [];
        return modes.some(function (mode) { return supported.indexOf(mode) !== -1; });
    }

    function partialEnvironmentLabel(check, modes) {
        var distinctModes = modes.filter(function (mode, index) { return modes.indexOf(mode) === index; });
        if (distinctModes.length < 2) return "";
        var supported = check.supportedEnvironmentTypes || [];
        var applicable = distinctModes.filter(function (mode) { return supported.indexOf(mode) !== -1; });
        if (applicable.length === 0 || applicable.length === distinctModes.length) return "";
        return applicable.map(function (mode) { return ENVIRONMENT_TYPE_LABELS[mode] || mode; }).join(" + ") + " only";
    }

    function subgroupKey(check, area) {
        return area === "Aria Suite" ? (check.subArea || "Aria Suite Lifecycle") : area;
    }

    function sharedScopeLabels(checks, area, modes) {
        var groups = {};
        checks.forEach(function (check) {
            var key = subgroupKey(check, area);
            var label = partialEnvironmentLabel(check, modes);
            var group = groups[key] || (groups[key] = { label: label, count: 0, mixed: false });
            group.count++;
            if (group.label !== label) group.mixed = true;
        });
        var result = {};
        Object.keys(groups).forEach(function (key) {
            result[key] = (!groups[key].mixed && groups[key].count > 1) ? groups[key].label : "";
        });
        return result;
    }

    function rowDisplayName(check, area) {
        var fullName = check.displayName || check.id;
        var prefix = area === "Aria Suite" ? (check.subArea || "") : "";
        if (prefix && fullName.indexOf(prefix + " ") === 0 && /^[A-Z0-9]/.test(fullName.slice(prefix.length + 1))) {
            return fullName.slice(prefix.length + 1);
        }
        return fullName;
    }

    function buildCheckTags(check, requiresRoot) {
        var tags = VcfUpgradePrecheckUI.el("span", "chk-item-tags");
        if (check.blocking) {
            var blockingTag = VcfUpgradePrecheckUI.el("span", "chk-tag chk-tag-blocking chk-tag-labeled", "Blocking");
            blockingTag.title = "A failed check blocks an upgrade step.";
            tags.appendChild(blockingTag);
        }
        if (check.optionalDiagnostic) {
            var optionalTag = VcfUpgradePrecheckUI.el("span", "chk-tag chk-tag-optional chk-tag-labeled", "Optional");
            optionalTag.title = "Optional diagnostic for troubleshooting or planning.";
            tags.appendChild(optionalTag);
        }
        if (requiresRoot) {
            var rootTag = VcfUpgradePrecheckUI.el("span", "chk-tag chk-tag-root chk-tag-labeled", "GuestOS");
            rootTag.title = "GuestOS: executed through Invoke-VMScript using VMware Tools and user-provided credentials, not the SSO administrative user login and not SSH.";
            tags.appendChild(rootTag);
        }
        return tags;
    }

    function syncSubgroupDividers(group) {
        var itemsContainer = group.querySelector(".chk-area-items");
        if (!itemsContainer) return;
        var divider = null;
        var dividerHasVisibleRow = false;
        Array.prototype.slice.call(itemsContainer.children).forEach(function (node) {
            if (node.classList.contains("chk-subgroup-divider")) {
                if (divider) divider.classList.toggle("hidden", !dividerHasVisibleRow);
                divider = node;
                dividerHasVisibleRow = false;
            } else if (!node.classList.contains("hidden")) {
                dividerHasVisibleRow = true;
            }
        });
        if (divider) divider.classList.toggle("hidden", !dividerHasVisibleRow);
    }

    function captureCheckSelectionState() {
        Array.prototype.slice.call(
            document.getElementById("check-checkboxes").querySelectorAll(".chk-area-items input[type=checkbox]")
        ).forEach(function (input) {
            if (input.dataset.modeUnavailable !== "1") VcfUpgradePrecheckUI.checkSelectionState[input.value] = input.checked;
        });
    }

    VcfUpgradePrecheckUI.renderCheckCheckboxes = function () {
        var selectedAreas = VcfUpgradePrecheckUI.checkedValues("component-checkboxes");
        var selectedModes = selectedRunEnvironmentTypes();
        var container = document.getElementById("check-checkboxes");
        var allowRootChecks = anyEnvironmentAllowsRootChecks();
        var hasRootChecks = selectedAreas.some(function (area) {
            return (scanChecksByArea[area] || []).some(function (check) {
                return VcfUpgradePrecheckUI.rootCredentialCheckIds.indexOf(check.id) !== -1;
            });
        });
        var hasSavedEnvironments = VcfUpgradePrecheckUI.environments.length > 0;
        var rootChecksUnavailable = !allowRootChecks && hasRootChecks;
        var rootChecksExcluded = hasSavedEnvironments && rootChecksUnavailable;
        document.getElementById("chk-root-hint").classList.toggle("hidden", !rootChecksUnavailable);
        document.getElementById("chk-root-hint-text").textContent =
            "No saved environment has guest OS checks enabled. Enable them in an environment to include guest OS checks.";
        document.getElementById("checks-card-root-hint").classList.toggle("hidden", !rootChecksExcluded);
        captureCheckSelectionState();
        container.innerHTML = "";

        if (selectedAreas.length === 0) {
            var empty = VcfUpgradePrecheckUI.el("div", "checkbox-group-empty", "No components selected. Select a component to search its checks. ");
            var searchAll = VcfUpgradePrecheckUI.el("button", "chk-mini-link one-time-search-all", "Search all checks for one run");
            searchAll.type = "button";
            searchAll.setAttribute("aria-controls", "one-time-checks-panel");
            searchAll.addEventListener("click", function () {
                openOneTimeChecks(searchAll, document.getElementById("check-search-input").value);
            });
            empty.appendChild(searchAll);
            container.appendChild(empty);
            applyCheckFilter();
            updateChecksCardSummary();
            return;
        }

        selectedAreas.slice().sort().forEach(function (area) {
            var checks = scanChecksByArea[area] || [];
            if (checks.length === 0) return;

            var isAriaSuiteArea = area === "Aria Suite";
            var sortedChecks = checks.slice().sort(function (a, b) {
                if (isAriaSuiteArea) {
                    var subAreaOrder = ARIA_SUBAREA_ORDER.indexOf(a.subArea || "") - ARIA_SUBAREA_ORDER.indexOf(b.subArea || "");
                    if (subAreaOrder !== 0) return subAreaOrder;
                }
                return (a.displayName || a.id).localeCompare(b.displayName || b.id, undefined, { sensitivity: "base" });
            });
            var sharedScopes = sharedScopeLabels(sortedChecks, area, selectedModes);

            var group = VcfUpgradePrecheckUI.el("div", "chk-area-group");
            group.dataset.area = area;
            if (VcfUpgradePrecheckUI.collapsedCheckAreas[area]) {
                group.classList.add("collapsed");
            }

            var header = VcfUpgradePrecheckUI.el("div", "chk-area-header");
            header.appendChild(VcfUpgradePrecheckUI.el("span", "chk-area-toggle", "▼"));
            var selectAllLabel = VcfUpgradePrecheckUI.el("label", "checkbox-group-item");
            var selectAllInput = document.createElement("input");
            selectAllInput.type = "checkbox";
            selectAllInput.className = "area-select-all";
            selectAllInput.disabled = checks.every(function (check) { return check.executionAvailable === false || !supportsSelectedVcf9Modes(check, selectedModes); });
            selectAllInput.addEventListener("change", function (event) {
                event.stopPropagation();
                setChecksInAreaChecked(area, selectAllInput.checked);
            });
            selectAllLabel.addEventListener("click", function (event) {
                event.stopPropagation();
            });
            selectAllLabel.appendChild(selectAllInput);
            selectAllLabel.appendChild(document.createTextNode(area));
            header.appendChild(selectAllLabel);
            if (!isAriaSuiteArea && sharedScopes[area]) {
                header.appendChild(VcfUpgradePrecheckUI.el("span", "chk-scope-note", sharedScopes[area]));
            }
            header.appendChild(VcfUpgradePrecheckUI.el("span", "chk-area-header-count"));
            header.addEventListener("click", function () {
                var collapsed = group.classList.toggle("collapsed");
                if (collapsed) {
                    VcfUpgradePrecheckUI.collapsedCheckAreas[area] = true;
                } else {
                    delete VcfUpgradePrecheckUI.collapsedCheckAreas[area];
                }
            });
            group.appendChild(header);

            var items = VcfUpgradePrecheckUI.el("div", "chk-area-items");
            var lastAriaSubgroup = null;
            sortedChecks.forEach(function (check) {
                var rowScope = sharedScopes[subgroupKey(check, area)];
                if (isAriaSuiteArea) {
                    var ariaSubgroup = subgroupKey(check, area);
                    if (ariaSubgroup !== lastAriaSubgroup) {
                        var divider = VcfUpgradePrecheckUI.el("div", "chk-subgroup-divider", ariaSubgroup + " Checks");
                        if (rowScope) divider.appendChild(VcfUpgradePrecheckUI.el("span", "chk-scope-note", rowScope));
                        items.appendChild(divider);
                        lastAriaSubgroup = ariaSubgroup;
                    }
                }
                var requiresRoot = VcfUpgradePrecheckUI.rootCredentialCheckIds.indexOf(check.id) !== -1;
                var row = VcfUpgradePrecheckUI.el("div", "chk-item-row");
                var item = VcfUpgradePrecheckUI.el("label", "checkbox-group-item");
                var input = document.createElement("input");
                input.type = "checkbox";
                input.value = check.id;
                var previouslySelected = VcfUpgradePrecheckUI.checkSelectionState[check.id];
                var modeUnavailable = !supportsSelectedVcf9Modes(check, selectedModes);
                input.dataset.modeUnavailable = modeUnavailable ? "1" : "0";
                input.disabled = check.executionAvailable === false || modeUnavailable;
                input.checked = !input.disabled && (previouslySelected !== undefined ? previouslySelected : (area === "Custom" ? VcfUpgradePrecheckUI.extensionEnabledCheckIds.indexOf(check.id) !== -1 : (!check.optionalDiagnostic && (allowRootChecks || !requiresRoot))));
                if (modeUnavailable) {
                    input.title = "Not applicable to your selected environment types.";
                } else if (input.disabled) {
                    input.title = "Cannot run in this tool.";
                }
                input.dataset.area = area;
                input.dataset.blocking = check.blocking ? "1" : "0";
                input.dataset.optionalDiagnostic = check.optionalDiagnostic ? "1" : "0";
                input.dataset.requiresRoot = requiresRoot ? "1" : "0";
                input.dataset.searchText = (check.displayName || check.id).toLowerCase() + " " + area.toLowerCase() + " " + (check.description || "").toLowerCase();
                input.addEventListener("change", function () {
                    VcfUpgradePrecheckUI.checkSelectionState[input.value] = input.checked;
                    updateChecksCardSummary();
                });
                item.appendChild(input);
                var shownName = rowDisplayName(check, area);
                item.appendChild(document.createTextNode(shownName));
                if (shownName !== (check.displayName || check.id)) item.title = check.displayName;
                var partialLabel = rowScope ? "" : partialEnvironmentLabel(check, selectedModes);
                if (partialLabel) {
                    var envTag = VcfUpgradePrecheckUI.el("span", "chk-tag chk-tag-env", partialLabel);
                    envTag.title = "Runs only against selected " + partialLabel.replace(" only", "") + " environments; other selected environments skip it.";
                    item.appendChild(envTag);
                }
                row.appendChild(item);
                if (input.disabled) row.appendChild(VcfUpgradePrecheckUI.el("span", "chk-item-description", input.title));
                row.appendChild(buildCheckTags(check, requiresRoot));
                if (check.blocking && Array.isArray(check.blockingComponent) && check.blockingComponent.length) {
                    var upgradeTargets = VcfUpgradePrecheckUI.formatUpgradeTargets(check.blockingComponent);
                    var impact = VcfUpgradePrecheckUI.el("span", "chk-item-description", "Blocks " + upgradeTargets + " if this check fails");
                    impact.id = "check-impact-" + check.id;
                    input.setAttribute("aria-describedby", impact.id);
                    row.appendChild(impact);
                }
                if (check.description) {
                    var descriptionSpan = VcfUpgradePrecheckUI.el("span", "chk-item-description", check.description);
                    descriptionSpan.title = check.description;
                    row.appendChild(descriptionSpan);
                }
                items.appendChild(row);
            });
            selectAllInput.checked = Array.prototype.slice.call(items.querySelectorAll("input[type=checkbox]"))
                .every(function (input) { return input.checked; });
            group.appendChild(items);
            container.appendChild(group);
        });

        applyCheckFilter();
        updateChecksCardSummary();
    }

    function setChecksInAreaChecked(area, checked) {
        Array.prototype.slice.call(
            document.getElementById("check-checkboxes").querySelectorAll('.chk-area-items input[data-area="' + area + '"]')
        ).forEach(function (input) {
            if (input.disabled) return;
            input.checked = checked;
            VcfUpgradePrecheckUI.checkSelectionState[input.value] = checked;
        });
        updateChecksCardSummary();
    }

    VcfUpgradePrecheckUI.recommendedScanCheckIds = function () {
        var modes = selectedRunEnvironmentTypes();
        var allowRoot = anyEnvironmentAllowsRootChecks();
        var recommended = [];
        Object.keys(scanChecksByArea).forEach(function (area) {
            (scanChecksByArea[area] || []).forEach(function (check) {
                if (check.executionAvailable === false || !supportsSelectedVcf9Modes(check, modes)) return;
                var enabled = !check.optionalDiagnostic && (allowRoot || VcfUpgradePrecheckUI.rootCredentialCheckIds.indexOf(check.id) === -1);
                if (enabled) recommended.push(check.id);
            });
        });
        return recommended;
    };

    VcfUpgradePrecheckUI.refreshScanActionPriority = function () {
        if (VcfUpgradePrecheckUI.scanActionsBusy()) return;
        var selected = VcfUpgradePrecheckUI.checkedValues("check-checkboxes", ".chk-area-items ").sort();
        var recommended = VcfUpgradePrecheckUI.recommendedScanCheckIds().sort();
        var customized = JSON.stringify(selected) !== JSON.stringify(recommended);
        var selectedButton = document.getElementById("health-check-button");
        var recommendedAction = document.getElementById("recommended-scan-action");
        var selectedAction = selectedButton.parentElement;
        selectedButton.classList.toggle("secondary", !customized);
        document.getElementById("run-recommended-scan-button").classList.toggle("secondary", customized);
        var actions = recommendedAction.parentElement;
        actions.insertBefore(customized ? selectedAction : recommendedAction, actions.firstElementChild);
    };

    function updateChecksCardSummary() {
        var container = document.getElementById("check-checkboxes");
        var allInputs = Array.prototype.slice.call(container.querySelectorAll(".chk-area-items input[type=checkbox]"));
        var selected = allInputs.filter(function (input) { return input.checked; }).length;
        var available = allInputs.filter(function (input) { return !input.disabled; }).length;
        var notApplicable = allInputs.filter(function (input) { return input.dataset.modeUnavailable === "1"; }).length;
        var cannotRun = allInputs.length - available - notApplicable;
        var summary = selected + " selected · " + available + " applicable · " + notApplicable + " not applicable";
        if (cannotRun) summary += " · " + cannotRun + " cannot run in this tool";
        document.getElementById("checks-card-summary").textContent = summary;
        updatePlacementFields();
        VcfUpgradePrecheckUI.refreshScanActionPriority();
        VcfUpgradePrecheckUI.refreshScanActionAvailability();
        VcfUpgradePrecheckUI.selectedChecksRunLabel = "Run Selected Checks (" + selected + ")";
        var runButton = document.getElementById("health-check-button");
        if (runButton.textContent.indexOf("Run Selected Checks") === 0) {
            runButton.textContent = VcfUpgradePrecheckUI.selectedChecksRunLabel;
        }
        var allowRootChecks = anyEnvironmentAllowsRootChecks();
        var optionalInputs = allInputs.filter(function (input) {
            return input.dataset.optionalDiagnostic === "1" && !input.disabled && (allowRootChecks || input.dataset.requiresRoot !== "1");
        });
        if (optionalInputs.length) {
            var optionalSelected = optionalInputs.filter(function (input) { return input.checked; }).length;
            var optionalControl = document.getElementById("include-optional-diagnostics");
            optionalControl.checked = optionalSelected === optionalInputs.length;
            optionalControl.indeterminate = optionalSelected > 0 && optionalSelected < optionalInputs.length;
        }

        Array.prototype.slice.call(container.querySelectorAll(".chk-area-group")).forEach(function (group) {
            var groupInputs = Array.prototype.slice.call(group.querySelectorAll(".chk-area-items input[type=checkbox]"))
                .filter(function (input) { return !input.disabled; });
            var groupSelected = groupInputs.filter(function (input) { return input.checked; }).length;
            var countSpan = group.querySelector(".chk-area-header-count");
            if (countSpan) countSpan.textContent = groupSelected + "/" + groupInputs.length + " selected";
            var selectAllInput = group.querySelector(".area-select-all");
            if (selectAllInput) selectAllInput.checked = groupInputs.length > 0 && groupSelected === groupInputs.length;
        });
    }

    var checksCard = document.getElementById("checks-card");
    var oneTimeOpenButton = document.getElementById("one-time-checks-open");
    var oneTimePanel = document.getElementById("one-time-checks-panel");
    var oneTimeSearch = document.getElementById("one-time-checks-search");
    var oneTimeList = document.getElementById("one-time-checks-list");
    var oneTimeSelectedButton = document.getElementById("one-time-checks-selected");
    var oneTimeRunButton = document.getElementById("one-time-checks-run");
    var oneTimeRunControl = document.getElementById("one-time-checks-run-control");
    var oneTimeCheckIds = new Set();
    var oneTimeOpen = false;
    var oneTimeTrigger = null;
    var oneTimeEnvironmentKey = null;
    var oneTimeHasEnvironment = false;

    function updatePlacementFields() {
        var placementId = "vcenter_adoption_appliance_placement";
        var regular = document.getElementById("check-checkboxes").querySelector('input[value="' + placementId + '"]:checked');
        var placementSelected = (regular && !regular.disabled) || (oneTimeOpen && oneTimeCheckIds.has(placementId));
        document.getElementById("run-scan-environment-list").querySelectorAll(".run-scan-import-destination").forEach(function (group) {
            group.classList.toggle("hidden", !placementSelected);
        });
    }

    function filterOneTimeChecks() {
        var search = oneTimeSearch.value.trim().toLowerCase();
        var selectedOnly = oneTimeSelectedButton.getAttribute("aria-pressed") === "true";
        var hasResults = false;
        oneTimeList.querySelectorAll(".chk-area-group").forEach(function (group) {
            var visible = false;
            group.querySelectorAll(".chk-item-row").forEach(function (row) {
                var input = row.querySelector("input");
                var matches = row.dataset.searchText.includes(search) && (!selectedOnly || input.checked);
                row.classList.toggle("hidden", !matches);
                visible = visible || matches;
            });
            group.classList.toggle("hidden", !visible);
            hasResults = hasResults || visible;
        });
        var empty = document.getElementById("one-time-checks-empty");
        empty.textContent = hasResults ? "" : (selectedOnly && !search ? "No checks selected." : "No checks match your search.");
        empty.classList.toggle("hidden", hasResults);
        oneTimeList.classList.toggle("hidden", !hasResults);
        var count = oneTimeCheckIds.size;
        document.getElementById("one-time-checks-count").textContent = count + " selected";
        oneTimeRunButton.disabled = count === 0 || !oneTimeHasEnvironment;
        oneTimeRunButton.textContent = count ? "Run " + count + (count === 1 ? " check once" : " checks once") : "Run checks once";
    }

    function oneTimeCheckRow(check, area, modes, guestModes) {
        var name = check.displayName || check.id;
        var requiresRoot = VcfUpgradePrecheckUI.rootCredentialCheckIds.includes(check.id);
        var reason = "";
        if (check.executionAvailable === false) reason = "Unavailable in VCF Upgrade PreCheck";
        else if (!supportsSelectedVcf9Modes(check, modes)) reason = "Doesn’t apply to the selected environments";
        else if (requiresRoot && modes.length && (!guestModes.length || !supportsSelectedVcf9Modes(check, guestModes))) {
            reason = "Enable Guest OS checks in an applicable environment";
        }
        var row = VcfUpgradePrecheckUI.el("div", "chk-item-row");
        row.dataset.searchText = [name, area, check.subArea || "", check.description || "", check.id].join(" ").toLowerCase();
        var label = VcfUpgradePrecheckUI.el("label", "checkbox-group-item");
        var input = document.createElement("input");
        input.type = "checkbox";
        input.value = check.id;
        input.disabled = Boolean(reason);
        if (input.disabled) oneTimeCheckIds.delete(check.id);
        input.checked = oneTimeCheckIds.has(check.id);
        label.appendChild(input);
        label.appendChild(document.createTextNode(name));
        row.appendChild(label);
        var descriptionIds = [];
        var detail = reason || partialEnvironmentLabel(check, modes);
        if (detail) {
            var scopeNote = VcfUpgradePrecheckUI.el("span", "chk-scope-note", detail);
            scopeNote.id = "one-time-check-detail-" + check.id;
            descriptionIds.push(scopeNote.id);
            row.appendChild(scopeNote);
        }
        if (check.description) {
            var description = VcfUpgradePrecheckUI.el("span", "chk-item-description", check.description);
            description.id = "one-time-check-description-" + check.id;
            descriptionIds.push(description.id);
            row.appendChild(description);
        }
        if (descriptionIds.length) input.setAttribute("aria-describedby", descriptionIds.join(" "));
        return row;
    }

    function renderOneTimeChecks(environments) {
        var modes = environments.map(function (env) { return env.environmentType || "VCF5"; });
        var guestModes = environments.filter(function (env) { return env.enableRootCredentialChecks; })
            .map(function (env) { return env.environmentType || "VCF5"; });
        var groups = Object.keys(scanChecksByArea).sort().map(function (area) {
            var group = VcfUpgradePrecheckUI.el("div", "chk-area-group");
            group.appendChild(VcfUpgradePrecheckUI.el("h4", "chk-subgroup-divider", area));
            scanChecksByArea[area].slice().sort(function (a, b) {
                return (a.displayName || a.id).localeCompare(b.displayName || b.id);
            }).forEach(function (check) {
                group.appendChild(oneTimeCheckRow(check, area, modes, guestModes));
            });
            return group;
        });
        oneTimeList.replaceChildren(...groups);
        filterOneTimeChecks();
        updatePlacementFields();
    }

    VcfUpgradePrecheckUI.refreshOneTimeChecks = function () {
        var environments = selectedRunEnvironments();
        var canOpen = VcfUpgradePrecheckUI.initialLoadComplete && !VcfUpgradePrecheckUI.skipAllChecks;
        var busy = VcfUpgradePrecheckUI.scanActionsBusy();
        var visible = canOpen && oneTimeOpen && !busy;
        oneTimeOpenButton.disabled = !canOpen || busy;
        oneTimeOpenButton.classList.toggle("hidden", Boolean(VcfUpgradePrecheckUI.skipAllChecks));
        oneTimeOpenButton.setAttribute("aria-expanded", String(visible));
        oneTimePanel.classList.toggle("hidden", !visible);
        checksCard.classList.toggle("one-time-picker-open", visible);
        checksCard.classList.toggle("one-time-picker-unavailable", !canOpen || busy);
        if (!visible) return;
        oneTimeHasEnvironment = environments.length > 0;
        var environmentKey = JSON.stringify(environments.map(function (env) {
            return [env.id, env.name, env.environmentType, env.enableRootCredentialChecks];
        }));
        if (environmentKey !== oneTimeEnvironmentKey) {
            oneTimeEnvironmentKey = environmentKey;
            renderOneTimeChecks(environments);
        }
        var scope = environments.map(function (env) { return env.name; }).join(", ");
        if (VcfUpgradePrecheckUI.hasSelectedDomainEnvironment()) {
            var domainScope = document.getElementById("domain-scope-label").textContent.replace(/^Scope: /, "");
            scope += " · " + (domainScope || "All domains");
        }
        var environmentRequired = oneTimeHasEnvironment ? "" : "Select an environment above to start the scan.";
        oneTimeRunControl.title = environmentRequired;
        document.getElementById("one-time-checks-scope").textContent = scope || environmentRequired;
        document.getElementById("one-time-checks-rerun").classList.toggle("hidden", !document.getElementById("rerun-issues").checked);
    };

    VcfUpgradePrecheckUI.closeOneTimeChecks = function () {
        oneTimeOpen = false;
        oneTimeTrigger = null;
        oneTimeCheckIds.clear();
        oneTimeEnvironmentKey = null;
        oneTimeSearch.value = "";
        oneTimeSelectedButton.setAttribute("aria-pressed", "false");
        oneTimeSelectedButton.classList.remove("active");
        oneTimeList.replaceChildren();
        VcfUpgradePrecheckUI.refreshOneTimeChecks();
        updatePlacementFields();
    };

    function openOneTimeChecks(trigger, search) {
        if (oneTimeOpenButton.disabled) return;
        oneTimeOpen = true;
        oneTimeTrigger = trigger;
        oneTimeSearch.value = search;
        VcfUpgradePrecheckUI.refreshOneTimeChecks();
        oneTimePanel.scrollIntoView({ block: "start" });
        oneTimeSearch.focus({ preventScroll: true });
    }
    oneTimeOpenButton.addEventListener("click", function (event) {
        event.stopPropagation();
        openOneTimeChecks(oneTimeOpenButton, "");
    });
    document.getElementById("one-time-checks-cancel").addEventListener("click", function () {
        var trigger = oneTimeTrigger;
        VcfUpgradePrecheckUI.closeOneTimeChecks();
        (trigger && trigger.isConnected ? trigger : oneTimeOpenButton).focus();
    });
    oneTimeSearch.addEventListener("input", function () {
        oneTimeList.scrollTop = 0;
        filterOneTimeChecks();
    });
    oneTimeSelectedButton.addEventListener("click", function () {
        var active = this.getAttribute("aria-pressed") !== "true";
        this.setAttribute("aria-pressed", String(active));
        this.classList.toggle("active", active);
        if (active) oneTimeSearch.value = "";
        filterOneTimeChecks();
    });
    oneTimeList.addEventListener("change", function (event) {
        var input = event.target;
        if (input.checked) oneTimeCheckIds.add(input.value);
        else oneTimeCheckIds.delete(input.value);
        filterOneTimeChecks();
        if (input.closest(".hidden")) oneTimeSelectedButton.focus();
        updatePlacementFields();
    });
    oneTimeRunButton.addEventListener("click", function () {
        VcfUpgradePrecheckUI.runOneTimeChecks(Array.from(oneTimeCheckIds));
        if (VcfUpgradePrecheckUI.scanActionsBusy()) {
            document.getElementById("health-check-button").focus();
        }
    });

    function applyCheckFilter() {
        var term = document.getElementById("check-search-input").value.trim().toLowerCase();
        var rootOnly = document.getElementById("filter-root-chip").classList.contains("active");
        var blockingOnly = document.getElementById("select-blocking-chip").classList.contains("active");
        var selectedOnly = document.getElementById("filter-selected-chip").classList.contains("active");
        var container = document.getElementById("check-checkboxes");
        var shown = 0;

        Array.prototype.slice.call(container.querySelectorAll(".chk-area-group")).forEach(function (group) {
            var groupHasVisibleRow = false;
            Array.prototype.slice.call(group.querySelectorAll(".chk-area-items .chk-item-row")).forEach(function (item) {
                var input = item.querySelector("input[type=checkbox]");
                var matchesTerm = !term || input.dataset.searchText.indexOf(term) !== -1;
                var matchesRoot = !rootOnly || input.dataset.requiresRoot === "1";
                var matchesBlocking = !blockingOnly || input.dataset.blocking === "1";
                var matchesSelected = !selectedOnly || input.checked;
                var visible = matchesTerm && matchesRoot && matchesBlocking && matchesSelected;
                item.classList.toggle("hidden", !visible);
                if (visible) {
                    groupHasVisibleRow = true;
                    shown++;
                }
            });
            group.classList.toggle("hidden", !groupHasVisibleRow);
            syncSubgroupDividers(group);
        });

        document.getElementById("check-filter-count").textContent = shown + " shown";
    }

    function toggleFilterChip(chip) {
        var active = !chip.classList.contains("active");
        chip.classList.toggle("active", active);
        chip.setAttribute("aria-pressed", String(active));
        applyCheckFilter();
    }

    document.getElementById("checks-card-header").addEventListener("click", function () {
        document.getElementById("checks-card").classList.toggle("collapsed");
        var expanded = !document.getElementById("checks-card").classList.contains("collapsed");
        document.getElementById("checks-card-toggle").setAttribute("aria-expanded", String(expanded));
        document.getElementById("customize-checks-link").setAttribute("aria-expanded", String(expanded));
    });
    document.getElementById("extension-package-tester-header").addEventListener("click", function () {
        document.getElementById("extension-package-tester").classList.toggle("collapsed");
    });
    document.getElementById("check-search-input").addEventListener("input", applyCheckFilter);
    document.getElementById("filter-root-chip").addEventListener("click", function () { toggleFilterChip(this); });
    document.getElementById("filter-selected-chip").addEventListener("click", function () { toggleFilterChip(this); });

    function toggleSelectBlockingOnly(chip) {
        var activating = !chip.classList.contains("active");
        chip.classList.toggle("active", activating);
        chip.setAttribute("aria-pressed", String(activating));

        var allowRootChecks = anyEnvironmentAllowsRootChecks();
        var checkboxes = Array.prototype.slice.call(
            document.getElementById("check-checkboxes").querySelectorAll(".chk-area-items input[type=checkbox]")
        );

        if (activating) {
            blockingOnlySelectionState = {};
            checkboxes.forEach(function (input) {
                blockingOnlySelectionState[input.value] = input.dataset.modeUnavailable === "1" ? VcfUpgradePrecheckUI.checkSelectionState[input.value] : input.checked;
            });
            checkboxes.forEach(function (input) {
                if (input.disabled) return;
                var checked = input.dataset.blocking === "1" && (allowRootChecks || input.dataset.requiresRoot !== "1");
                input.checked = checked;
                VcfUpgradePrecheckUI.checkSelectionState[input.value] = checked;
            });
        } else {
            checkboxes.forEach(function (input) {
                if (input.disabled) return;
                var checked = blockingOnlySelectionState ? !!blockingOnlySelectionState[input.value] : input.checked;
                input.checked = checked;
                VcfUpgradePrecheckUI.checkSelectionState[input.value] = checked;
            });
            blockingOnlySelectionState = null;
        }
        applyCheckFilter();
        updateChecksCardSummary();
    }
    document.getElementById("select-blocking-chip").addEventListener("click", function () { toggleSelectBlockingOnly(this); });
    document.getElementById("include-optional-diagnostics").addEventListener("change", function () {
        var checked = this.checked;
        var allowRootChecks = anyEnvironmentAllowsRootChecks();
        Object.keys(scanChecksByArea).forEach(function (area) {
            (scanChecksByArea[area] || []).forEach(function (check) {
                var requiresRoot = VcfUpgradePrecheckUI.rootCredentialCheckIds.indexOf(check.id) !== -1;
                if (!check.optionalDiagnostic || check.executionAvailable === false || (!allowRootChecks && requiresRoot)) return;
                VcfUpgradePrecheckUI.checkSelectionState[check.id] = checked;
                if (blockingOnlySelectionState) blockingOnlySelectionState[check.id] = checked;
            });
        });
        Array.prototype.slice.call(document.getElementById("check-checkboxes").querySelectorAll(".chk-area-items input[type=checkbox]"))
            .filter(function (input) {
                return input.dataset.optionalDiagnostic === "1" && !input.disabled &&
                    (allowRootChecks || input.dataset.requiresRoot !== "1");
            })
            .forEach(function (input) { input.checked = checked; });
        updateChecksCardSummary();
    });

    function clearFiltersAndSelectAll() {
        setAreaCheckboxesChecked(true);
        var allowRootChecks = anyEnvironmentAllowsRootChecks();
        Array.prototype.slice.call(
            document.getElementById("check-checkboxes").querySelectorAll(".chk-area-items input[type=checkbox]")
        ).forEach(function (input) {
            if (input.disabled) return;
            var checked = input.dataset.optionalDiagnostic !== "1" && (allowRootChecks || input.dataset.requiresRoot !== "1");
            input.checked = checked;
            VcfUpgradePrecheckUI.checkSelectionState[input.value] = checked;
        });
        applyCheckFilter();
        updateChecksCardSummary();
    }
    document.getElementById("clear-filters-button").addEventListener("click", clearFiltersAndSelectAll);
    VcfUpgradePrecheckUI.selectRecommendedChecks = clearFiltersAndSelectAll;

    document.getElementById("run-recommended-scan-button").addEventListener("click", function () {
        if (VcfUpgradePrecheckUI.isRunning) return;
        var wasFocused = this === document.activeElement;
        if (!VcfUpgradePrecheckUI.skipAllChecks) clearFiltersAndSelectAll();
        var scanButton = document.getElementById("health-check-button");
        if (wasFocused) scanButton.focus({ preventScroll: true });
        scanButton.click();
    });

    document.getElementById("customize-checks-link").addEventListener("click", function (event) {
        event.stopPropagation();
        var card = document.getElementById("checks-card");
        card.classList.remove("collapsed");
        document.getElementById("checks-card-toggle").setAttribute("aria-expanded", "true");
        this.setAttribute("aria-expanded", "true");
        card.scrollIntoView({ block: "start" });
    });

    function saveCheckDefaults() {
        var button = document.getElementById("save-check-defaults-button");
        var selectedAreaIds = VcfUpgradePrecheckUI.checkedValues("component-checkboxes");
        var selectedCheckIds = Object.keys(VcfUpgradePrecheckUI.checkSelectionState).filter(function (checkId) {
            return VcfUpgradePrecheckUI.checkSelectionState[checkId];
        });
        var catalogCheckIds = [];
        Object.keys(scanChecksByArea).forEach(function (area) {
            (scanChecksByArea[area] || []).forEach(function (check) { catalogCheckIds.push(check.id); });
        });

        VcfUpgradePrecheckUI.postJson("/api/settings", {
            defaultCheckIds: selectedCheckIds,
            defaultAreaIds: selectedAreaIds,
            defaultCheckCatalogIds: catalogCheckIds,
        }).then(function () {
            var partnerIds = selectedCheckIds.filter(function (id) { return id.indexOf("custom.") === 0; });
            var knownPartnerIds = (scanChecksByArea.Custom || []).map(function (check) { return check.id; });
            (VcfUpgradePrecheckUI.extensionEnabledCheckIds || []).forEach(function (id) {
                if (knownPartnerIds.indexOf(id) === -1 && partnerIds.indexOf(id) === -1) partnerIds.push(id);
            });
            return VcfUpgradePrecheckUI.postJson("/api/extensions/selection", { enabledCheckIds: partnerIds }).then(function () {
                VcfUpgradePrecheckUI.extensionEnabledCheckIds = partnerIds;
            });
        }).then(function () {
            VcfUpgradePrecheckUI.savedDefaultCheckIds = selectedCheckIds;
            VcfUpgradePrecheckUI.savedDefaultAreaIds = selectedAreaIds;
            VcfUpgradePrecheckUI.savedDefaultCheckCatalogIds = catalogCheckIds;
            document.getElementById("checks-card-custom-defaults-hint").classList.toggle("hidden", selectedCheckIds.filter(function (id) { return id.indexOf("custom.") !== 0; }).length >= totalCheckCount());
            var originalText = button.textContent;
            button.textContent = "Saved!";
            button.disabled = true;
            setTimeout(function () {
                button.textContent = originalText;
                button.disabled = false;
            }, 2000);
        }).catch(function (err) {
            VcfUpgradePrecheckUI.showErrorNotification(err.message || "Failed to save default health check selection.");
        });
    }
    document.getElementById("save-check-defaults-button").addEventListener("click", saveCheckDefaults);

    function restoreCheckDefaults() {
        if (!Array.isArray(VcfUpgradePrecheckUI.savedDefaultCheckIds)) {
            VcfUpgradePrecheckUI.showErrorNotification("No saved default health check selection to restore.");
            return;
        }
        applySavedCheckDefaults();
        Array.prototype.slice.call(document.getElementById("component-checkboxes").querySelectorAll("input[type=checkbox]")).forEach(function (input) {
            input.checked = Array.isArray(VcfUpgradePrecheckUI.savedDefaultAreaIds) ? VcfUpgradePrecheckUI.savedDefaultAreaIds.indexOf(input.value) !== -1 : true;
        });
        VcfUpgradePrecheckUI.renderCheckCheckboxes();
        applyCheckFilter();
        updateChecksCardSummary();
    }
    document.getElementById("restore-check-defaults-button").addEventListener("click", restoreCheckDefaults);

    VcfUpgradePrecheckUI.setExtensionTestStage = function (stage, status) {
        if (!VcfUpgradePrecheckUI.extensionTestId) return;
        VcfUpgradePrecheckUI.extensionTestStages = VcfUpgradePrecheckUI.extensionTestStages || {};
        VcfUpgradePrecheckUI.extensionTestStages[stage] = status;
        var container = document.getElementById("extension-run-stages");
        container.replaceChildren();
        ["Package validation", "Target/connection validation", "Check execution", "Result validation"].forEach(function (name) {
            container.appendChild(VcfUpgradePrecheckUI.el("p", null, name + ": " + (VcfUpgradePrecheckUI.extensionTestStages[name] || "pending")));
        });
    };

    function appendExtensionIssues(container, issues) {
        var list = VcfUpgradePrecheckUI.el("ul");
        (issues || []).forEach(function (issue) {
            var location = [issue.sourceFile, issue.propertyPath].filter(Boolean).join(": ");
            if (issue.line) location += ":" + issue.line + (issue.column ? ":" + issue.column : "");
            list.appendChild(VcfUpgradePrecheckUI.el("li", null, (location ? location + ": " : "") + issue.message));
        });
        container.appendChild(list);
    }

    function showExtensionDiagnostics() {
        var panel = document.getElementById("extension-diagnostics-panel");
        panel.classList.remove("hidden");
        panel.open = true;
        panel.scrollIntoView({ behavior: "smooth", block: "start" });
    }

    function setExtensionAttention(elementId, diagnostics) {
        var element = document.getElementById(elementId);
        element.replaceChildren();
        var count = diagnostics.length;
        element.classList.toggle("hidden", count === 0);
        if (!count) return;
        element.appendChild(document.createTextNode(count + " partner extension" + (count === 1 ? "" : "s") + " need attention. "));
        var button = VcfUpgradePrecheckUI.el("button", "chk-mini-link", "View diagnostics");
        button.type = "button";
        button.addEventListener("click", showExtensionDiagnostics);
        element.appendChild(button);
    }

    VcfUpgradePrecheckUI.renderExtensionReportDiagnostics = function (diagnostics) {
        VcfUpgradePrecheckUI.reportExtensionDiagnostics = diagnostics || [];
        setExtensionAttention("extension-attention-report", VcfUpgradePrecheckUI.reportExtensionDiagnostics);
        VcfUpgradePrecheckUI.renderExtensionDiagnostics();
    };

    function renderExtensionPackageGuidance(data) {
        var root = document.getElementById("extension-root-path");
        var hint = document.getElementById("extension-package-hint");
        var options = document.getElementById("extension-package-options");
        root.textContent = data.extensionRoot || "Unavailable until extension settings are valid";
        options.replaceChildren();
        (data.extensionPackagePaths || []).forEach(function (path) {
            var option = document.createElement("option");
            option.value = path;
            options.appendChild(option);
        });
        hint.textContent = options.children.length ?
            options.children.length + " package folders found. Choose one or enter its exact name. Use the folder name only, not its full path." :
            "No package folders found yet. Create one in the server extension root, then enter its folder name here.";
    }

    var extensionValidationRunning = false;
    VcfUpgradePrecheckUI.updateExtensionValidationAvailability = function () {
        document.getElementById("extension-validate-button").disabled = extensionValidationRunning ||
            !document.getElementById("extension-package-path").value.trim();
    };

    VcfUpgradePrecheckUI.renderExtensionDiagnostics = function () {
        var settings = VcfUpgradePrecheckUI.extensionSettings || { status: "Valid", issues: [] };
        var diagnostics = (VcfUpgradePrecheckUI.extensionDiagnostics || []).concat(VcfUpgradePrecheckUI.reportExtensionDiagnostics || []);
        var unique = {};
        diagnostics = diagnostics.filter(function (item) {
            var key = (item.id || "") + "|" + (item.packagePath || "") + "|" + item.state;
            if (unique[key]) return false;
            unique[key] = true;
            return true;
        });
        setExtensionAttention("extension-attention-setup", VcfUpgradePrecheckUI.extensionDiagnostics || []);
        if (!(VcfUpgradePrecheckUI.extensionDiagnostics || []).length && (settings.status !== "Valid" || VcfUpgradePrecheckUI.extensionValidatorError)) {
            var setupNotice = document.getElementById("extension-attention-setup");
            setupNotice.classList.remove("hidden");
            setupNotice.replaceChildren(document.createTextNode("Partner extension validation needs attention. "));
            var noticeButton = VcfUpgradePrecheckUI.el("button", "chk-mini-link", "View diagnostics");
            noticeButton.type = "button";
            noticeButton.addEventListener("click", showExtensionDiagnostics);
            setupNotice.appendChild(noticeButton);
        }
        var panel = document.getElementById("extension-diagnostics-panel");
        var list = document.getElementById("extension-diagnostics-list");
        list.replaceChildren();
        panel.classList.toggle("hidden", diagnostics.length === 0 && settings.status === "Valid" && !VcfUpgradePrecheckUI.extensionValidatorError);
        if (VcfUpgradePrecheckUI.extensionValidatorError) list.appendChild(VcfUpgradePrecheckUI.el("p", null, VcfUpgradePrecheckUI.extensionValidatorError));
        if (settings.status !== "Valid") appendExtensionIssues(list, settings.issues);
        diagnostics.forEach(function (item) {
            var entry = VcfUpgradePrecheckUI.el("section", "extension-diagnostic-entry");
            entry.appendChild(VcfUpgradePrecheckUI.el("h4", null, item.id || item.packagePath || "Package"));
            entry.appendChild(VcfUpgradePrecheckUI.el("p", null, item.state + (item.packagePath ? " · " + item.packagePath : "")));
            appendExtensionIssues(entry, item.issues);
            if (item.packagePath && VcfUpgradePrecheckUI.extensionBuilderEnabled) {
                var validateButton = VcfUpgradePrecheckUI.el("button", "secondary", "Validate package");
                validateButton.type = "button";
                validateButton.addEventListener("click", function () {
                    document.getElementById("extension-package-path").value = item.packagePath;
                    document.getElementById("partner-management").open = true;
                    document.getElementById("extension-package-tester").classList.remove("collapsed");
                    document.getElementById("extension-package-tester").scrollIntoView({ block: "start" });
                    VcfUpgradePrecheckUI.updateExtensionValidationAvailability();
                    validateExtensionPackage();
                });
                entry.appendChild(validateButton);
            }
            if (item.state === "MissingSelectedPackage" && item.id) {
                var clearButton = VcfUpgradePrecheckUI.el("button", "secondary", "Clear saved selection");
                clearButton.type = "button";
                clearButton.addEventListener("click", function () {
                    var nextIds = (VcfUpgradePrecheckUI.extensionEnabledCheckIds || []).filter(function (id) { return id !== item.id; });
                    VcfUpgradePrecheckUI.postJson("/api/extensions/selection", { enabledCheckIds: nextIds }).then(function () {
                        VcfUpgradePrecheckUI.extensionEnabledCheckIds = nextIds;
                        if (Array.isArray(VcfUpgradePrecheckUI.savedDefaultCheckIds) && VcfUpgradePrecheckUI.savedDefaultCheckIds.indexOf(item.id) !== -1) {
                            VcfUpgradePrecheckUI.savedDefaultCheckIds = VcfUpgradePrecheckUI.savedDefaultCheckIds.filter(function (id) { return id !== item.id; });
                            return VcfUpgradePrecheckUI.postJson("/api/settings", { defaultCheckIds: VcfUpgradePrecheckUI.savedDefaultCheckIds });
                        }
                    }).then(function () {
                        return VcfUpgradePrecheckUI.loadChecks();
                    }).catch(function (error) { VcfUpgradePrecheckUI.showErrorNotification(error.message); });
                });
                entry.appendChild(clearButton);
            }
            list.appendChild(entry);
        });
    };

    function showExtensionTestEnvironmentPrerequisite(message) {
        if (!VcfUpgradePrecheckUI.environments.length) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite", "Environment required",
                "Add an environment, select it in Run Scan, then validate this package again.",
                "Go to environment setup", VcfUpgradePrecheckUI.environmentSetupTarget);
            return;
        }
        VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite", "One environment required",
            message, "Go to Run Scan", function () {
                return document.querySelector("#run-scan-environment-list input:checked") ||
                    document.querySelector("#run-scan-environment-list input[type=checkbox]") ||
                    document.getElementById("run-scan-heading");
            });
    }

    var extensionPackageRevision = 0;
    function validateExtensionPackage() {
        var pathInput = document.getElementById("extension-package-path");
        var path = pathInput.value.trim();
        var revision = extensionPackageRevision;
        var isCurrent = function () { return revision === extensionPackageRevision && pathInput.value.trim() === path; };
        var result = document.getElementById("extension-validation-result");
        if (!path || extensionValidationRunning) return;
        result.replaceChildren();
        VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite");
        extensionValidationRunning = true;
        VcfUpgradePrecheckUI.updateExtensionValidationAvailability();
        result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Package validation: running"));
        VcfUpgradePrecheckUI.postJson("/api/extensions/validate", { packagePath: path }).then(function (response) {
            if (!isCurrent()) return;
            result.replaceChildren();
            if (response.settings.status !== "Valid") {
                result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Package validation: settings invalid"));
                appendExtensionIssues(result, response.settings.issues);
                return;
            }
            if (response.diagnostics.length) {
                result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Package validation: invalid"));
                response.diagnostics.forEach(function (diagnostic) { appendExtensionIssues(result, diagnostic.issues); });
                return;
            }
            var descriptor = response.validPackages[0];
            result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Package validation: valid · " + descriptor.id));
            var runnable = descriptor.engines.length === 1 && (
                (descriptor.targetType === "sddcManager" && ["sddcManagerSdk", "rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "vCenter" && ["vCenterSdk", "rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "ariaOperationsForNetworks" && ["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "ariaOperations" && descriptor.engines[0] === "ariaOperationsSdk") ||
                (descriptor.targetType === "nsxManager" && ["nsxSdk", "rest"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "ariaOperationsForLogs" && ["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "ariaAutomation" && ["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "vidm" && ["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) ||
                (descriptor.targetType === "ariaOperations" && ["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1)
            );
            if (!runnable) {
                result.appendChild(VcfUpgradePrecheckUI.el("p", null, "The runtime adapter for this target and engine is not available yet."));
                return;
            }
            var selectedEnvironments = Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"));
            if (selectedEnvironments.length !== 1) {
                showExtensionTestEnvironmentPrerequisite("Select one environment in Run Scan, then validate this package again to choose its endpoint.");
                return;
            }
            var selectedEnvironmentId = selectedEnvironments[0].value;
            result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Enter the selected environment's passwords in Run Scan, then choose one matching endpoint."));
            return VcfUpgradePrecheckUI.fetchJson("/api/extensions/test-targets?packagePath=" + encodeURIComponent(path)).then(function (targetResponse) {
                if (!isCurrent()) return;
                var current = document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked");
                if (current.length !== 1 || current[0].value !== selectedEnvironmentId) {
                    result.replaceChildren();
                    showExtensionTestEnvironmentPrerequisite("Select one environment in Run Scan, then validate this package again.");
                    return;
                }
                var targets = (targetResponse.targets || []).filter(function (item) { return item.environmentId === selectedEnvironmentId; });
                if (!targets.length) {
                    var selectedEnvironment = (VcfUpgradePrecheckUI.environments || []).filter(function (item) { return item.id === selectedEnvironmentId; })[0];
                    var reason = descriptor.targetType === "vCenter" && selectedEnvironment && (selectedEnvironment.environmentType || "VCF5") === "VCF5" ?
                        "Choose domains for this VCF 5 environment, then validate the package again to choose a vCenter." :
                        "This environment has no matching endpoint for the package target and mode.";
                    result.appendChild(VcfUpgradePrecheckUI.el("p", null, reason));
                    return;
                }
                var endpointLabel = VcfUpgradePrecheckUI.el("label", null, "Test endpoint");
                var endpointSelect = VcfUpgradePrecheckUI.el("select");
                targets.forEach(function (target) {
                    var option = VcfUpgradePrecheckUI.el("option", null, target.name + " (" + target.address + ")");
                    option.value = target.id;
                    endpointSelect.appendChild(option);
                });
                endpointLabel.appendChild(endpointSelect);
                result.appendChild(endpointLabel);
                var rawLabel = null;
                var rawCheckbox = null;
                if (["rest", "guestOs"].indexOf(descriptor.engines[0]) !== -1) {
                    rawLabel = VcfUpgradePrecheckUI.el("label");
                    rawCheckbox = VcfUpgradePrecheckUI.el("input");
                    rawCheckbox.type = "checkbox";
                    rawCheckbox.checked = false;
                    rawLabel.appendChild(rawCheckbox);
                    rawLabel.appendChild(document.createTextNode(" Show redacted engine output for this test"));
                    result.appendChild(rawLabel);
                }
                var selectButton = VcfUpgradePrecheckUI.el("button", "secondary", "Test this package");
                selectButton.type = "button";
                selectButton.addEventListener("click", function () {
                    if (!isCurrent()) return;
                    var currentEnvironments = Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"));
                    var stages = document.getElementById("extension-run-stages");
                    stages.replaceChildren();
                    VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite");
                    if (VcfUpgradePrecheckUI.scanActionsBusy()) {
                        stages.appendChild(VcfUpgradePrecheckUI.el("p", null, "Wait for the current run or credential check to finish."));
                        return;
                    }
                    if (currentEnvironments.length !== 1 || currentEnvironments[0].value !== selectedEnvironmentId) {
                        showExtensionTestEnvironmentPrerequisite("Select the same single environment in Run Scan, then validate the package again.");
                        return;
                    }
                    var missing = VcfUpgradePrecheckUI.missingScanPasswords([descriptor.id]);
                    if (missing.length) {
                        var first = missing.find(function (entry) { return entry.input; });
                        VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite", "Passwords required",
                            "Enter the required passwords in Run Scan, then try again.", "Go to missing password",
                            first && function () { return first.input; });
                        return;
                    }
                    var environment = (VcfUpgradePrecheckUI.environments || []).filter(function (item) { return item.id === selectedEnvironmentId; })[0];
                    if (!environment || descriptor.supportedEnvironmentTypes.indexOf(environment.environmentType || "VCF5") === -1) {
                        stages.appendChild(VcfUpgradePrecheckUI.el("p", null, "The selected environment mode is outside this package's supported modes."));
                        return;
                    }
                    document.getElementById("check-checkboxes").replaceChildren();
                    Object.keys(VcfUpgradePrecheckUI.checkSelectionState).forEach(function (id) { VcfUpgradePrecheckUI.checkSelectionState[id] = false; });
                    VcfUpgradePrecheckUI.checkSelectionState[descriptor.id] = true;
                    Array.prototype.slice.call(document.querySelectorAll("#component-checkboxes input[type=checkbox]")).forEach(function (input) {
                        input.checked = input.value === "Custom";
                    });
                    Array.prototype.slice.call(document.querySelectorAll("#domain-checkboxes input[type=checkbox]")).forEach(function (input) { input.checked = true; });
                    document.getElementById("rerun-issues").checked = false;
                    document.getElementById("rerun-skipped-hosts").checked = false;
                    VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
                    VcfUpgradePrecheckUI.renderCheckCheckboxes();
                    VcfUpgradePrecheckUI.extensionTestId = descriptor.id;
                    VcfUpgradePrecheckUI.extensionTestTarget = endpointSelect.value;
                    VcfUpgradePrecheckUI.extensionTestShowOutput = !!(rawCheckbox && rawCheckbox.checked);
                    VcfUpgradePrecheckUI.extensionTestOutputLoadedFor = null;
                    document.getElementById("extension-test-output").classList.add("hidden");
                    document.getElementById("extension-test-output").textContent = "";
                    VcfUpgradePrecheckUI.extensionTestStages = {};
                    VcfUpgradePrecheckUI.setExtensionTestStage("Package validation", "complete");
                    VcfUpgradePrecheckUI.setExtensionTestStage("Target/connection validation", "running");
                    document.getElementById("health-check-button").click();
                });
                result.appendChild(selectButton);
            }).catch(function (error) {
                if (isCurrent()) result.appendChild(VcfUpgradePrecheckUI.el("p", null, "Endpoint selection unavailable: " + error.message));
            });
        }).catch(function (error) {
            if (!isCurrent()) return;
            result.replaceChildren(VcfUpgradePrecheckUI.el("p", null, "Package validation unavailable: " + error.message));
        }).finally(function () {
            extensionValidationRunning = false;
            VcfUpgradePrecheckUI.updateExtensionValidationAvailability();
        });
    }
    document.getElementById("extension-package-path").addEventListener("input", function () {
        extensionPackageRevision++;
        document.getElementById("extension-validation-result").replaceChildren();
        VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-test-prerequisite");
        VcfUpgradePrecheckUI.updateExtensionValidationAvailability();
    });
    document.getElementById("extension-validate-button").addEventListener("click", validateExtensionPackage);
    document.getElementById("extension-refresh-button").addEventListener("click", function () {
        var button = this;
        button.disabled = true;
        VcfUpgradePrecheckUI.loadChecks().catch(function (error) { VcfUpgradePrecheckUI.showErrorNotification(error.message); }).finally(function () {
            button.disabled = false;
        });
    });
    VcfUpgradePrecheckUI.updateExtensionValidationAvailability();

    VcfUpgradePrecheckUI.renderExtensionTestResult = function (report) {
        if (!VcfUpgradePrecheckUI.extensionTestId) return;
        var result = (report.results || []).filter(function (item) {
            return item.CheckId === VcfUpgradePrecheckUI.extensionTestId &&
                (!VcfUpgradePrecheckUI.extensionTestTarget || (item.TargetComponent || "").toLowerCase() === VcfUpgradePrecheckUI.extensionTestTarget);
        })[0];
        var connectionError = (report.results || []).filter(function (item) { return item.CheckId === "sddc_manager_connection" && item.Status === "Error"; })[0];
        if (connectionError || !result) {
            var reason = connectionError ? (connectionError.Summary || connectionError.Detail || "Connection failed.") :
                "No result was returned for the selected package and endpoint.";
            VcfUpgradePrecheckUI.setExtensionTestStage("Target/connection validation", "failed · " + reason);
            VcfUpgradePrecheckUI.setExtensionTestStage("Check execution", "not started");
            VcfUpgradePrecheckUI.setExtensionTestStage("Result validation", "not started");
            return;
        }
        VcfUpgradePrecheckUI.setExtensionTestStage("Target/connection validation", "complete");
        VcfUpgradePrecheckUI.setExtensionTestStage("Check execution", "complete");
        VcfUpgradePrecheckUI.setExtensionTestStage("Result validation", result.Status + " · " + (result.Summary || result.Detail || "See the report result."));
        if (result && VcfUpgradePrecheckUI.extensionTestShowOutput && report.runId && VcfUpgradePrecheckUI.extensionTestOutputLoadedFor !== report.runId) {
            VcfUpgradePrecheckUI.fetchJson("/api/extensions/test-output?runId=" + encodeURIComponent(report.runId)).then(function (response) {
                if (!response.records.length) return;
                var output = document.getElementById("extension-test-output");
                output.textContent = JSON.stringify(response.records, null, 2);
                output.classList.remove("hidden");
                VcfUpgradePrecheckUI.extensionTestOutputLoadedFor = report.runId;
            }).catch(function () {});
        }
    };

})();
