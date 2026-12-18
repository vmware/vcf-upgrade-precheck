"use strict";

(function () {
    VcfUpgradePrecheckUI.deferAdvancedSettings = true;

    var DEFAULTS = {
        logViewLevel: "INFO",
        reportExportNotes: "all",
        vcfDestinationRelease: "latest",
        passwordWarningThresholdDays: 30,
        certificateWarningThresholdDays: 45,
        licenseWarningThresholdDays: 90,
        datastoreFreeThresholdPercent: 10,
        vsanDatastoreFreeThresholdPercent: 20,
        vmfsMinimumVersion: 5,
        memoryWarningThresholdPercent: 80,
        memoryCriticalThresholdPercent: 95,
        licenseUtilizationWarningPercent: 85,
        licenseUtilizationCriticalPercent: 95,
        snapshotSizeWarningGb: 5,
        snapshotSizeCriticalGb: 50,
        snapshotCountWarning: 3,
        snapshotCountCritical: 10,
        snapshotAgeWarningHours: 72,
        snapshotAgeCriticalHours: 168,
        tcpTimeoutSeconds: 30,
        credentialCheckTimeoutSeconds: 300,
        vsanHclMaxConcurrentHosts: 10,
        hardwareCollectionMode: "Automatic",
        scanMemoryLimitMiB: 3072,
        scanMemoryAutomatic: true,
        warnOnE1000Adapters: false,
        ariaOpsAlertLookbackDays: 30,
        healthSummaryMaxPollAttempts: 24,
        preUpgradeCheckSetMaxPollAttempts: 40,
        vsanHclAutoCheckForUpdates: false,
        telemetry: false,
        skipAllChecks: false
    };

    var INPUTS = {
        passwordWarningThresholdDays: "password-warning-threshold-days-input",
        certificateWarningThresholdDays: "certificate-warning-threshold-days-input",
        licenseWarningThresholdDays: "license-warning-threshold-days-input",
        datastoreFreeThresholdPercent: "datastore-free-threshold-percent-input",
        vsanDatastoreFreeThresholdPercent: "vsan-datastore-free-threshold-percent-input",
        vmfsMinimumVersion: "vmfs-minimum-version-input",
        memoryWarningThresholdPercent: "memory-warning-threshold-percent-input",
        memoryCriticalThresholdPercent: "memory-critical-threshold-percent-input",
        licenseUtilizationWarningPercent: "license-utilization-warning-percent-input",
        licenseUtilizationCriticalPercent: "license-utilization-critical-percent-input",
        snapshotSizeWarningGb: "snapshot-size-warning-input",
        snapshotSizeCriticalGb: "snapshot-size-critical-input",
        snapshotCountWarning: "snapshot-count-warning-input",
        snapshotCountCritical: "snapshot-count-critical-input",
        snapshotAgeWarningHours: "snapshot-age-warning-input",
        snapshotAgeCriticalHours: "snapshot-age-critical-input",
        tcpTimeoutSeconds: "tcp-timeout-input",
        credentialCheckTimeoutSeconds: "credential-check-timeout-input",
        vsanHclMaxConcurrentHosts: "vsan-hcl-max-concurrent-hosts-input",
        hardwareCollectionMode: "hardware-collection-mode-input",
        scanMemoryLimitMiB: "scan-memory-limit-mib-input",
        ariaOpsAlertLookbackDays: "aria-ops-alert-lookback-days-input",
        healthSummaryMaxPollAttempts: "health-summary-max-poll-attempts-select",
        preUpgradeCheckSetMaxPollAttempts: "pre-upgrade-check-set-max-poll-attempts-select"
    };

    var LABELS = {
        passwordWarningThresholdDays: "Password expiration warning",
        certificateWarningThresholdDays: "Certificate expiration warning",
        licenseWarningThresholdDays: "License expiration warning",
        datastoreFreeThresholdPercent: "Datastore minimum free",
        vsanDatastoreFreeThresholdPercent: "vSAN datastore minimum free",
        vmfsMinimumVersion: "Minimum VMFS version",
        memoryWarningThresholdPercent: "ESX memory warning",
        memoryCriticalThresholdPercent: "ESX memory critical",
        licenseUtilizationWarningPercent: "VCF 9 license utilization warning",
        licenseUtilizationCriticalPercent: "VCF 9 license utilization critical",
        snapshotSizeWarningGb: "Snapshot size warning",
        snapshotSizeCriticalGb: "Snapshot size critical",
        snapshotCountWarning: "Snapshot count warning",
        snapshotCountCritical: "Snapshot count critical",
        snapshotAgeWarningHours: "Snapshot age warning",
        snapshotAgeCriticalHours: "Snapshot age critical",
        tcpTimeoutSeconds: "TCP connection timeout",
        credentialCheckTimeoutSeconds: "Credential check timeout",
        vsanHclMaxConcurrentHosts: "Host scan parallelism",
        hardwareCollectionMode: "Hardware collection mode",
        scanMemoryLimitMiB: "Scan memory limit",
        ariaOpsAlertLookbackDays: "Alert and alarm window",
        healthSummaryMaxPollAttempts: "Health Summary wait budget",
        preUpgradeCheckSetMaxPollAttempts: "Pre-upgrade assessment wait budget"
    };

    var CHECKBOXES = {
        scanMemoryAutomatic: "scan-memory-automatic-checkbox",
        warnOnE1000Adapters: "warn-on-e1000-adapters-checkbox",
        vsanHclAutoCheckForUpdates: "vsan-hcl-auto-check-checkbox",
        telemetry: "telemetry-checkbox",
        skipAllChecks: "skip-all-checks-checkbox"
    };

    var GROUP_STATE_IDS = {
        expiration: "expiration-settings-state",
        utilization: "utilization-settings-state",
        licenseUtilization: "license-utilization-settings-state",
        snapshot: "snapshot-settings-state",
        vmHardware: "vm-hardware-settings-state",
        timeouts: "timeouts-settings-state",
        alertAlarm: "alert-alarm-settings-state",
        data: "data-settings-state",
        privacy: "privacy-settings-state",
        vmwareTools: "vmware-tools-settings-state"
    };
    var GROUP_KEYS = {
        expiration: ["passwordWarningThresholdDays", "certificateWarningThresholdDays", "licenseWarningThresholdDays"],
        utilization: ["datastoreFreeThresholdPercent", "vsanDatastoreFreeThresholdPercent", "vmfsMinimumVersion", "memoryWarningThresholdPercent", "memoryCriticalThresholdPercent"],
        licenseUtilization: ["licenseUtilizationWarningPercent", "licenseUtilizationCriticalPercent"],
        vmHardware: ["warnOnE1000Adapters"],
        alertAlarm: ["ariaOpsAlertLookbackDays"],
        data: ["vsanHclAutoCheckForUpdates"],
        privacy: ["skipAllChecks"]
    };
    var TIMEOUT_KEYS = [
        "tcpTimeoutSeconds", "credentialCheckTimeoutSeconds", "vsanHclMaxConcurrentHosts",
        "hardwareCollectionMode", "scanMemoryLimitMiB", "scanMemoryAutomatic",
        "healthSummaryMaxPollAttempts", "preUpgradeCheckSetMaxPollAttempts"
    ];

    function groupOf(key) {
        if (key.indexOf("snapshot") === 0) return "snapshot";
        if (TIMEOUT_KEYS.indexOf(key) !== -1) return "timeouts";
        return Object.keys(GROUP_KEYS).find(function (group) { return GROUP_KEYS[group].indexOf(key) !== -1; }) || null;
    }

    var toolsFields = ["11", "12", "13"].map(function (family) {
        var id = "vmware-tools-minimum-" + family;
        DEFAULTS[id] = "";
        return { key: id, id: id, checkbox: false, group: "vmwareTools", family: family };
    });

    var SETTING_FIELDS = Object.keys(INPUTS).map(function (key) { return { key: key, id: INPUTS[key], checkbox: false, group: groupOf(key) }; })
        .concat(Object.keys(CHECKBOXES).map(function (key) { return { key: key, id: CHECKBOXES[key], checkbox: true, group: groupOf(key) }; }))
        .concat([
            { key: "vmHardwareMinimumVersion", id: "vm-hardware-minimum", checkbox: false, group: "vmHardware" },
            { key: "vcfDestinationRelease", id: "vcf-destination-release-input", checkbox: false },
            { key: "logViewLevel", id: "log-view-level-select", checkbox: false },
            { key: "reportExportNotes", id: "report-export-notes-select", checkbox: false }
        ]).concat(toolsFields);

    var hasUnsavedChanges = false;
    var invalidFieldIds = [];
    var vmHardwareCatalog;
    var vmHardwareMinimum = element("vm-hardware-minimum");
    var vmHardwareCompareFrom = element("vm-hardware-compare-from");
    var vmHardwareCompareTo = element("vm-hardware-compare-to");

    function element(id) {
        return document.getElementById(id);
    }

    var advancedSettingsPanel = element("advanced-settings-panel");
    var toolsMinimumSection = element("vmware-tools-minimum");
    var toolsMinimumStatus = element("vmware-tools-minimum-status");
    var destinationSelect = element("vcf-destination-release-input");
    var toolsMinimumLoad;
    var savedToolsMinimums = {};

    function readToolsMinimums() {
        var floors = {};
        toolsFields.forEach(function (field) {
            var value = element(field.id).value;
            if (value) floors[field.family] = value;
        });
        return floors;
    }

    function renderToolsMinimumOptions(floors, versions) {
        toolsFields.forEach(function (field) {
            var select = element(field.id);
            var selected = floors[field.family] || "";
            select.replaceChildren(new Option("No minimum", ""));
            (versions || []).forEach(function (entry) {
                if (entry.version.startsWith(field.family + ".")) {
                    select.add(new Option(entry.version + (entry.tested ? "" : " (compatible, untested)"), entry.version));
                }
            });
            if (selected && !Array.from(select.options).some(function (option) { return option.value === selected; })) {
                var unavailable = new Option(selected + (versions ? " (unavailable)" : ""), selected);
                unavailable.disabled = true;
                select.add(unavailable);
            }
            select.value = selected;
            select.disabled = !versions;
        });
    }

    function showToolsMinimumOptions(floors, data) {
        renderToolsMinimumOptions(floors, data.versions);
        var unavailable = Object.values(floors).some(function (version) {
            return !data.versions.some(function (entry) { return entry.version === version; });
        });
        var targets = data.destinations;
        var message = data.versions.length ? "Destinations: ESX " + targets.ESX + " and vCenter " + targets.vCenter + "."
            : "No compatible minimum versions are available for the selected destinations.";
        toolsMinimumStatus.textContent = message + (unavailable ? " Review the selected minimum versions." : "");
    }

    function loadToolsMinimumOptions(floors) {
        var destination = destinationSelect.value || DEFAULTS.vcfDestinationRelease;
        if (toolsMinimumLoad?.destination === destination) {
            if (floors) {
                if (toolsMinimumLoad.data) showToolsMinimumOptions(floors, toolsMinimumLoad.data);
                else renderToolsMinimumOptions(floors);
            }
            return;
        }
        renderToolsMinimumOptions(floors || readToolsMinimums());
        if (!advancedSettingsPanel.open) return;

        toolsMinimumStatus.textContent = "Loading compatible versions…";
        var load = { destination: destination };
        toolsMinimumLoad = load;
        VcfUpgradePrecheckUI.fetchJson("/api/vmware-tools-floor-options?destination=" + encodeURIComponent(destination), true)
            .then(function (data) {
                if (toolsMinimumLoad !== load) return;
                showToolsMinimumOptions(readToolsMinimums(), data);
                load.data = data;
            }).catch(function () {
                if (toolsMinimumLoad !== load) return;
                toolsMinimumLoad = null;
                toolsMinimumStatus.textContent = "Could not load compatible versions. Reopen this section to retry.";
            });
    }

    VcfUpgradePrecheckUI.loadVmwareToolsSettings = function (floors) {
        savedToolsMinimums = floors || {};
        loadToolsMinimumOptions(savedToolsMinimums);
    };

    function hardwareVersionLabel(version) {
        return "Version " + version;
    }

    function esxReleaseLabel(release) {
        var parts = release.split(".");
        return "ESX " + parts.slice(0, 2).join(".") + (Number(parts[2]) ? " Update " + parts[2] : "");
    }

    function hardwareFeatureValue(value) {
        if (value === true) return "Supported";
        if (value === false) return "Unsupported";
        if (value === null) return "Unspecified";
        if (typeof value === "object") {
            return Object.entries(value).map(function (entry) {
                return entry[1] + " on " + esxReleaseLabel(entry[0]);
            }).join(" · ");
        }
        return String(value);
    }

    function renderVmHardwareComparison() {
        var table = element("vm-hardware-comparison-table");
        var status = element("vm-hardware-comparison-status");
        var notes = element("vm-hardware-comparison-notes");
        var first = vmHardwareCompareFrom.value;
        var second = vmHardwareCompareTo.value;
        table.replaceChildren();
        var comparison = element("vm-hardware-comparison-scroll");
        comparison.hidden = first === second;
        notes.hidden = true;
        if (comparison.hidden) {
            status.textContent = "Select two different versions to compare.";
            return;
        }

        var addRow = function (section, values, header) {
            var row = section.insertRow();
            values.forEach(function (value, index) {
                var cell = VcfUpgradePrecheckUI.el(header || index === 0 ? "th" : "td", null, value);
                if (header || index === 0) cell.scope = header ? "col" : "row";
                row.appendChild(cell);
            });
        };
        var level = function (version) {
            return vmHardwareCatalog.versions.find(function (entry) { return String(entry.version) === version; });
        };
        addRow(table.createTHead(), ["Feature", hardwareVersionLabel(first), hardwareVersionLabel(second)], true);
        var body = table.createTBody();
        addRow(body, ["Minimum ESX release", esxReleaseLabel(level(first).minimumEsx), esxReleaseLabel(level(second).minimumEsx)]);
        var changes = 0;
        var noteNumbers = new Set();
        vmHardwareCatalog.features.forEach(function (feature) {
            var left = hardwareFeatureValue(feature.values[first]);
            var right = hardwareFeatureValue(feature.values[second]);
            if (left === right) return;
            changes++;
            var references = (feature.notes || []).map(function (note) {
                noteNumbers.add(note);
                return "[" + note + "]";
            }).join(" ");
            addRow(body, [feature.name + (references ? " " + references : ""), left, right]);
        });
        status.textContent = changes === 1 ? "1 feature difference" : changes + " feature differences";
        var noteList = notes.querySelector("ul");
        noteList.replaceChildren();
        Array.from(noteNumbers).sort(function (a, b) { return a - b; }).forEach(function (number) {
            noteList.appendChild(VcfUpgradePrecheckUI.el("li", null, "[" + number + "] " + vmHardwareCatalog.notes[number]));
        });
        notes.hidden = !noteNumbers.size;
    }

    function renderVmHardwareMinimumHint() {
        if (!vmHardwareCatalog) return;
        var index = vmHardwareCatalog.versions.findIndex(function (entry) {
            return String(entry.version) === vmHardwareMinimum.value;
        });
        var level = vmHardwareCatalog.versions[index];
        var prior = vmHardwareCatalog.versions[index - 1];
        var hint = level.version === vmHardwareCatalog.defaultVersion
            ? "The check reports versions below " + level.version + " or above the recorded ESX host’s limit as Critical."
            : "The check warns when a supported hardware version falls below the scan minimum. Version "
                + level.version + " requires " + esxReleaseLabel(level.minimumEsx) + " or later.";
        if (prior && prior.minimumEsx.localeCompare(vmHardwareCatalog.minimumScanEsx, undefined, { numeric: true }) >= 0) {
            hint += " The check uses the highest supported version on older hosts. For example, it uses version "
                + prior.version + " on " + esxReleaseLabel(prior.minimumEsx) + " and reports the adjustment.";
        }
        element("vm-hardware-scan-hint").textContent = hint;
    }

    VcfUpgradePrecheckUI.loadVmHardwareSettings = function (catalog, selectedVersion) {
        vmHardwareCatalog = catalog;
        if (!catalog) {
            vmHardwareMinimum.replaceChildren();
            vmHardwareMinimum.disabled = true;
            element("vm-hardware-scan-hint").textContent = "The virtual hardware compatibility catalog is unavailable.";
            element("vm-hardware-comparison").hidden = true;
            element("vm-hardware-upgrade-guidance").hidden = true;
            return;
        }
        DEFAULTS.vmHardwareMinimumVersion = catalog.defaultVersion;
        var compareFrom = vmHardwareCompareFrom.value;
        var compareTo = vmHardwareCompareTo.value;
        var lastVersion = catalog.versions[catalog.versions.length - 1].version;
        [vmHardwareMinimum, vmHardwareCompareFrom, vmHardwareCompareTo].forEach(function (select) {
            select.replaceChildren();
            catalog.versions.forEach(function (level) {
                var label = hardwareVersionLabel(level.version);
                if (select === vmHardwareMinimum && level.version === catalog.defaultVersion) label += " (minimum supported by ESX 9.1)";
                select.add(new Option(label, level.version));
            });
        });
        vmHardwareMinimum.value = selectedVersion || catalog.defaultVersion;
        vmHardwareMinimum.disabled = false;
        vmHardwareCompareFrom.value = compareFrom || catalog.defaultVersion;
        vmHardwareCompareTo.value = compareTo || lastVersion;
        element("vm-hardware-source").href = catalog.source;
        element("vm-hardware-comparison").hidden = false;
        var guidance = element("vm-hardware-upgrade-guidance");
        var guidanceText = element("vm-hardware-upgrade-text");
        guidanceText.textContent = catalog.upgradeGuidance.text;
        catalog.upgradeGuidance.links.forEach(function (link) {
            var anchor = VcfUpgradePrecheckUI.el("a", null, link.label);
            anchor.href = link.url;
            anchor.target = "_blank";
            anchor.rel = "noopener noreferrer";
            guidanceText.append(" ", anchor, ".");
        });
        guidance.hidden = false;
        renderVmHardwareMinimumHint();
        renderVmHardwareComparison();
    };

    function isCustomized(field) {
        var control = element(field.id);
        if (field.checkbox) return control.checked !== DEFAULTS[field.key];
        if (["vcfDestinationRelease", "vmHardwareMinimumVersion"].includes(field.key) && !control.value) return false;
        return String(control.value) !== String(DEFAULTS[field.key]);
    }

    function defaultText(field) {
        if (field.checkbox) return DEFAULTS[field.key] ? "on" : "off";
        if (field.group === "vmwareTools") return "No minimum";
        if (field.key === "reportExportNotes") return element(field.id).options[0].text;
        if (field.key.endsWith("MaxPollAttempts")) return DEFAULTS[field.key] + " attempts";
        return String(DEFAULTS[field.key] ?? "");
    }

    function markCustomizedFields() {
        var groupCounts = {};
        Object.keys(GROUP_STATE_IDS).forEach(function (group) { groupCounts[group] = 0; });
        var total = 0;
        SETTING_FIELDS.forEach(function (field) {
            if (field.key === "telemetry") return;
            var customized = isCustomized(field);
            var label = document.querySelector('label[for="' + field.id + '"]');
            label.classList.toggle("is-customized", customized);
            label.setAttribute("data-default", defaultText(field));
            if (!customized) return;
            total++;
            if (field.group) groupCounts[field.group]++;
        });
        Object.keys(GROUP_STATE_IDS).forEach(function (group) {
            element(GROUP_STATE_IDS[group]).textContent = groupCounts[group] > 0 ? groupCounts[group] + " customized" : "";
        });
        return total;
    }

    function refreshState() {
        var automaticMemory = element(CHECKBOXES.scanMemoryAutomatic).checked;
        element(INPUTS.scanMemoryLimitMiB).disabled = automaticMemory;
        renderVmHardwareMinimumHint();
        var count = markCustomizedFields();
        var text = "defaults";
        if (hasUnsavedChanges) text = "unsaved changes";
        else if (count > 0) text = count + " customized";
        element("advanced-settings-state").textContent = text;
    }

    function validationError(message, fieldId) {
        var error = new Error(message);
        error.fieldId = fieldId;
        return error;
    }

    function clearFieldError(id) {
        var message = element(id + "-error");
        element(id).removeAttribute("aria-invalid");
        element(id).removeAttribute("aria-describedby");
        if (message) message.remove();
        invalidFieldIds = invalidFieldIds.filter(function (invalidId) { return invalidId !== id; });
    }

    function clearFieldErrors() {
        invalidFieldIds.slice().forEach(clearFieldError);
    }

    function openAncestorGroups(field) {
        for (var group = field.closest("details"); group; group = group.parentElement && group.parentElement.closest("details")) {
            group.open = true;
        }
    }

    function showFieldError(error) {
        setStatus(error.message, true);
        var field = error.fieldId ? element(error.fieldId) : null;
        if (!field) return;
        clearFieldErrors();
        var message = document.createElement("div");
        message.id = error.fieldId + "-error";
        message.className = "chk-count mt-1 field-hint-error";
        message.textContent = error.message;
        field.closest(".field").appendChild(message);
        field.setAttribute("aria-invalid", "true");
        field.setAttribute("aria-describedby", message.id);
        invalidFieldIds.push(error.fieldId);
        openAncestorGroups(field);
        field.focus();
    }

    function setStatus(message, isError) {
        var status = element("advanced-settings-status");
        status.textContent = message;
        status.classList.toggle("field-hint-error", !!isError);
        status.classList.toggle("field-hint-success", !isError);
    }

    function setDefaults() {
        if (vmHardwareCatalog) vmHardwareMinimum.value = vmHardwareCatalog.defaultVersion;
        destinationSelect.value = DEFAULTS.vcfDestinationRelease;
        toolsFields.forEach(function (field) { element(field.id).value = ""; });
        if (advancedSettingsPanel.open) loadToolsMinimumOptions({});
        element("log-view-level-select").value = DEFAULTS.logViewLevel;
        element("report-export-notes-select").value = DEFAULTS.reportExportNotes;
        Object.keys(INPUTS).forEach(function (key) {
            element(INPUTS[key]).value = DEFAULTS[key];
        });
        element("vsan-hcl-auto-check-checkbox").checked = DEFAULTS.vsanHclAutoCheckForUpdates;
        element("telemetry-checkbox").checked = DEFAULTS.telemetry;
        VcfUpgradePrecheckUI.previewVsanHclUpdateSetting();
        element("skip-all-checks-checkbox").checked = DEFAULTS.skipAllChecks;
        element(CHECKBOXES.scanMemoryAutomatic).checked = DEFAULTS.scanMemoryAutomatic;
        element(CHECKBOXES.warnOnE1000Adapters).checked = DEFAULTS.warnOnE1000Adapters;
        clearFieldErrors();
        hasUnsavedChanges = true;
        refreshState();
        VcfUpgradePrecheckUI.logViewLevel = DEFAULTS.logViewLevel;
        VcfUpgradePrecheckUI.renderFilteredLiveLog();
        setStatus("Defaults loaded. Logging action...", false);
        VcfUpgradePrecheckUI.postJson("/api/settings", { uiAction: "resetDefaults" })
            .then(function () {
                setStatus("Defaults loaded. Select Save to apply them.", false);
            })
            .catch(function () {
                setStatus("Defaults loaded, but the action could not be logged.", true);
            });
    }

    function formSnapshot() {
        return JSON.stringify(SETTING_FIELDS.map(function (field) {
            var control = element(field.id);
            return field.checkbox ? control.checked : control.value;
        }));
    }

    function integerSetting(key, minimum, maximum) {
        var raw = element(INPUTS[key]).value;
        var value = Number(raw);
        if (!/^\d+$/.test(raw) || !Number.isInteger(value) || value < minimum || value > maximum) {
            throw validationError(LABELS[key] + " must be between " + minimum + " and " + maximum + ".", INPUTS[key]);
        }
        return value;
    }

    function collectSettings() {
        var automaticMemory = element(CHECKBOXES.scanMemoryAutomatic).checked;
        var manualMemory = Number(element(INPUTS.scanMemoryLimitMiB).value);
        if (automaticMemory && (!Number.isInteger(manualMemory) || manualMemory < 1024 || manualMemory > 8192)) {
            manualMemory = DEFAULTS.scanMemoryLimitMiB;
            element(INPUTS.scanMemoryLimitMiB).value = manualMemory;
        }
        var settings = {
            vcfDestinationRelease: element("vcf-destination-release-input").value.trim(),
            logViewLevel: element("log-view-level-select").value,
            reportExportNotes: element("report-export-notes-select").value,
            tcpTimeoutSeconds: integerSetting("tcpTimeoutSeconds", 1, 300),
            credentialCheckTimeoutSeconds: integerSetting("credentialCheckTimeoutSeconds", 60, 1800),
            vsanHclMaxConcurrentHosts: integerSetting("vsanHclMaxConcurrentHosts", 1, 50),
            hardwareCollectionMode: element(INPUTS.hardwareCollectionMode).value,
            scanMemoryLimitMiB: integerSetting("scanMemoryLimitMiB", 1024, 8192),
            scanMemoryAutomatic: element(CHECKBOXES.scanMemoryAutomatic).checked,
            warnOnE1000Adapters: element(CHECKBOXES.warnOnE1000Adapters).checked,
            ariaOpsAlertLookbackDays: integerSetting("ariaOpsAlertLookbackDays", 1, 365),
            healthSummaryMaxPollAttempts: integerSetting("healthSummaryMaxPollAttempts", 12, 60),
            preUpgradeCheckSetMaxPollAttempts: integerSetting("preUpgradeCheckSetMaxPollAttempts", 20, 80),
            passwordWarningThresholdDays: integerSetting("passwordWarningThresholdDays", 1, 365),
            certificateWarningThresholdDays: integerSetting("certificateWarningThresholdDays", 31, 365),
            licenseWarningThresholdDays: integerSetting("licenseWarningThresholdDays", 90, 365),
            datastoreFreeThresholdPercent: integerSetting("datastoreFreeThresholdPercent", 1, 100),
            vsanDatastoreFreeThresholdPercent: integerSetting("vsanDatastoreFreeThresholdPercent", 1, 100),
            vmfsMinimumVersion: integerSetting("vmfsMinimumVersion", 5, 6),
            memoryWarningThresholdPercent: integerSetting("memoryWarningThresholdPercent", 1, 99),
            memoryCriticalThresholdPercent: integerSetting("memoryCriticalThresholdPercent", 2, 99),
            licenseUtilizationWarningPercent: integerSetting("licenseUtilizationWarningPercent", 1, 99),
            licenseUtilizationCriticalPercent: integerSetting("licenseUtilizationCriticalPercent", 2, 100),
            snapshotSizeWarningGb: integerSetting("snapshotSizeWarningGb", 1, 999),
            snapshotSizeCriticalGb: integerSetting("snapshotSizeCriticalGb", 1, 999),
            snapshotCountWarning: integerSetting("snapshotCountWarning", 1, 32),
            snapshotCountCritical: integerSetting("snapshotCountCritical", 1, 32),
            snapshotAgeWarningHours: integerSetting("snapshotAgeWarningHours", 1, 999),
            snapshotAgeCriticalHours: integerSetting("snapshotAgeCriticalHours", 1, 999),
            vsanHclAutoCheckForUpdates: element("vsan-hcl-auto-check-checkbox").checked,
            telemetry: element("telemetry-checkbox").checked,
            telemetryConsentVersion: VcfUpgradePrecheckUI.telemetryConsentVersion,
            skipAllChecks: element("skip-all-checks-checkbox").checked
        };
        if (vmHardwareMinimum.value) settings.vmHardwareMinimumVersion = Number(vmHardwareMinimum.value);
        var floors = readToolsMinimums();
        if (toolsFields.some(function (field) { return floors[field.family] !== savedToolsMinimums[field.family]; })) {
            settings.vmwareToolsMinimumVersions = floors;
        }
        if (["DEBUG", "INFO", "WARNING"].indexOf(settings.logViewLevel) === -1) {
            throw new Error("Live log detail must be DEBUG, INFO, or WARNING.");
        }
        if (["Automatic", "Isolated", "InProcess"].indexOf(settings.hardwareCollectionMode) === -1) {
            throw validationError("Choose a valid hardware collection mode.", INPUTS.hardwareCollectionMode);
        }
        if (settings.memoryWarningThresholdPercent >= settings.memoryCriticalThresholdPercent) {
            throw validationError("ESX memory warning must be lower than the critical threshold.", INPUTS.memoryWarningThresholdPercent);
        }
        if (settings.licenseUtilizationWarningPercent >= settings.licenseUtilizationCriticalPercent) {
            throw validationError("License utilization warning must be lower than the critical threshold.", INPUTS.licenseUtilizationWarningPercent);
        }
        ["Size", "Count", "Age"].forEach(function (measure) {
            var suffix = measure === "Size" ? "Gb" : (measure === "Age" ? "Hours" : "");
            var warningKey = "snapshot" + measure + "Warning" + suffix;
            if (settings[warningKey] >= settings["snapshot" + measure + "Critical" + suffix]) {
                throw validationError("Snapshot " + measure.toLowerCase() + " warning must be lower than its critical threshold.", INPUTS[warningKey]);
            }
        });
        return settings;
    }

    function saveSettings() {
        var settings;
        clearFieldErrors();
        try {
            settings = collectSettings();
        } catch (error) {
            showFieldError(error);
            return;
        }
        var saveButton = element("advanced-settings-save-button");
        var cancelButton = element("advanced-settings-cancel-button");
        var submittedForm = formSnapshot();
        saveButton.disabled = true;
        cancelButton.disabled = true;
        fetch("/api/settings", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(Object.assign({}, settings, {
                uiAction: "save", expectedSettingsRevision: VcfUpgradePrecheckUI.settingsRevision
            }))
        }).then(function (response) {
            return response.json().then(function (body) {
                if (!response.ok) throw new Error(body.error || "Settings could not be saved.");
                VcfUpgradePrecheckUI.settingsRevision = body.settingsRevision;
                VcfUpgradePrecheckUI.reportExportNotes = body.reportExportNotes;
                VcfUpgradePrecheckUI.skipAllChecks = body.skipAllChecks === true;
                if (VcfUpgradePrecheckUI.initialLoadComplete) VcfUpgradePrecheckUI.refreshScanActionAvailability();
                if (settings.vmwareToolsMinimumVersions) savedToolsMinimums = body.vmwareToolsMinimumVersions;
                VcfUpgradePrecheckUI.logViewLevel = settings.logViewLevel;
                VcfUpgradePrecheckUI.renderFilteredLiveLog();
                setStatus("Settings saved and active.", false);
                hasUnsavedChanges = formSnapshot() !== submittedForm;
                refreshState();
                if (!hasUnsavedChanges) VcfUpgradePrecheckUI.clearVsanHclUpdateDraft();
                if (settings.vsanHclAutoCheckForUpdates) {
                    return Promise.all([VcfUpgradePrecheckUI.checkVsanHclUpdateNow(), VcfUpgradePrecheckUI.checkInteropUpdateNow()]);
                }
                return Promise.all([VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus(0), VcfUpgradePrecheckUI.refreshInteropUpdateStatus()]);
            });
        }).catch(function (error) {
            setStatus(error.message || "Settings could not be saved.", true);
        }).then(function () {
            saveButton.disabled = false;
            cancelButton.disabled = false;
        });
    }

    element("advanced-settings-save-button").addEventListener("click", saveSettings);
    element("advanced-settings-cancel-button").addEventListener("click", function () {
        var before = formSnapshot();
        VcfUpgradePrecheckUI.loadSettings().then(function () {
            clearFieldErrors();
            hasUnsavedChanges = false;
            refreshState();
            VcfUpgradePrecheckUI.clearVsanHclUpdateDraft();
            VcfUpgradePrecheckUI.refreshVsanHclUpdateStatus(0);
            VcfUpgradePrecheckUI.refreshInteropUpdateStatus();
            setStatus(formSnapshot() === before ? "" : "Changes discarded.", false);
        }).catch(function () {
            setStatus("Saved settings could not be reloaded.", true);
        });
    });
    element("advanced-settings-reset-button").addEventListener("click", setDefaults);

    function onFieldEdited(event) {
        var id = event.target && event.target.id;
        if (!SETTING_FIELDS.some(function (field) { return field.id === id; })) return;
        if (invalidFieldIds.indexOf(id) !== -1) clearFieldError(id);
        hasUnsavedChanges = true;
        refreshState();
    }

    advancedSettingsPanel.addEventListener("toggle", function () {
        if (advancedSettingsPanel.open) loadToolsMinimumOptions();
        else toolsMinimumLoad = null;
    });
    toolsMinimumSection.addEventListener("toggle", function () {
        if (toolsMinimumSection.open) loadToolsMinimumOptions();
    });
    destinationSelect.addEventListener("change", function () { loadToolsMinimumOptions(); });
    vmHardwareCompareFrom.addEventListener("change", renderVmHardwareComparison);
    vmHardwareCompareTo.addEventListener("change", renderVmHardwareComparison);
    advancedSettingsPanel.addEventListener("input", onFieldEdited);
    advancedSettingsPanel.addEventListener("change", onFieldEdited);
    VcfUpgradePrecheckUI.refreshAdvancedSettingsState = refreshState;
    refreshState();
})();
