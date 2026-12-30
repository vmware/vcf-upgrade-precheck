"use strict";

(function () {
    // TEST-EXTRACT-FILTERS-START (see Tests/vcf-upgrade-precheck-ui.filters.test.js - keep this marker
    // pair around the filter-tile/isResultVisible block so the test can eval it verbatim)
    VcfUpgradePrecheckUI.STATUS_ORDER = { Fail: 0, Warning: 1, Error: 2, Pass: 3, Skipped: 4 };
    VcfUpgradePrecheckUI.statusLabel = function (status, blocking) {
        if (status === "Fail") return blocking ? "Blocking failure" : "Non-blocking failure";
        return status === "Pass" ? "Passed" : status;
    };
    VcfUpgradePrecheckUI.BLOCKING_FILTER_TITLE = "Show only blocking failures. The Failures filter includes both types.";
    VcfUpgradePrecheckUI.AREA_ORDER = { "Aria Suite": 0, "ESX": 1, "VCF Management Services": 2, "NSX": 3, "SDDC Manager": 4, "vCenter": 5, "vSAN": 6, "Custom": 7 };
    VcfUpgradePrecheckUI.CSV_COLUMNS = [
        "CheckId", "Area", "Domain", "Component", "DisplayName", "Status", "Blocking", "OptionalDiagnostic", "TargetComponent",
        "Destination", "Information", "Detail", "SkipReasonTag", "ValidationCriteria", "Remediation", "StartedAt", "CompletedAt", "DurationMs", "Exception"
    ];
    VcfUpgradePrecheckUI.EXPORT_BUTTON_IDS = ["export-html-button", "export-pdf-button", "export-zip-button"];

    VcfUpgradePrecheckUI.STATUS_FILTER_TILES = [
        ["blockingFailures", "Blocking failures only", true, function (r) { return r.status === "Fail" && !!r.blocking; }],
        ["fail", "Failures", false, function (r) { return r.status === "Fail"; }],
        ["warning", "Warnings", false, function (r) { return r.status === "Warning"; }],
        ["error", "Errors", false, function (r) { return r.status === "Error"; }],
        ["skipped", "Skipped", false, function (r) { return r.status === "Skipped"; }],
        ["pass", "Passed", false, function (r) { return r.status === "Pass"; }]
    ];
    VcfUpgradePrecheckUI.statusFilters = {};
    VcfUpgradePrecheckUI.STATUS_FILTER_TILES.forEach(function (tile) { VcfUpgradePrecheckUI.statusFilters[tile[0]] = !tile[2]; });

    // Component (area) filter tiles: [areaKey, label, predicate]. Independent of the status
    // filter row above - a result must match at least one active status filter AND at least
    // one active area filter to be visible.
    VcfUpgradePrecheckUI.AREA_TILE_LABELS = { "VCF Management Services": "VCF Fleet Components" };
    VcfUpgradePrecheckUI.AREA_FILTER_TILES = Object.keys(VcfUpgradePrecheckUI.AREA_ORDER).sort(function (a, b) { return VcfUpgradePrecheckUI.AREA_ORDER[a] - VcfUpgradePrecheckUI.AREA_ORDER[b]; })
        .map(function (area) {
            return [area, VcfUpgradePrecheckUI.AREA_TILE_LABELS[area] || area, function (r) { return r.area === area; }];
        });
    VcfUpgradePrecheckUI.areaFilters = {};
    VcfUpgradePrecheckUI.AREA_FILTER_TILES.forEach(function (tile) { VcfUpgradePrecheckUI.areaFilters[tile[0]] = true; });

    // Domain filter tiles: [domainKey, label, predicate, tooltip]. Built per report from the
    // domains the results carry, so the list is empty (row hidden, domain match treated as
    // true) when no result has a domain. Every result matches exactly one tile; results with
    // no domain fall into the Non-Domain Components tile.
    VcfUpgradePrecheckUI.NON_DOMAIN_KEY = "__non_domain__";
    VcfUpgradePrecheckUI.NON_DOMAIN_LABEL = "Non-Domain Components";
    VcfUpgradePrecheckUI.domainFilterTiles = [];
    VcfUpgradePrecheckUI.domainFilters = {};

    VcfUpgradePrecheckUI.resultDomainKey = function (result) {
        var domain = String(result.domain || "").trim().toLowerCase();
        if (!domain) { return VcfUpgradePrecheckUI.NON_DOMAIN_KEY; }
        var manager = typeof result.executionManager === "string" && result.executionManager.trim().replace(/\.$/, "").toLowerCase();
        var scope = manager || String(result.instanceName || "").toLowerCase();
        return "domain:" + scope + "\u001f" + domain;
    }

    VcfUpgradePrecheckUI.countResultsBy = function (results, keyFor) {
        var counts = new Map();
        results.forEach(function (result) {
            var key = keyFor(result);
            counts.set(key, (counts.get(key) || 0) + 1);
        });
        return counts;
    }

    VcfUpgradePrecheckUI.nonDomainTooltip = function (results) {
        var names = [];
        results.forEach(function (r) {
            if (VcfUpgradePrecheckUI.resultDomainKey(r) !== VcfUpgradePrecheckUI.NON_DOMAIN_KEY) { return; }
            var name = null;
            if (r.area === "Aria Suite") { name = "Aria"; }
            else if (r.area === "SDDC Manager") { name = "SDDC Manager"; }
            else if (r.area === "VCF Management Services" && r.component) { name = r.component.replace(/\s*\([^)]*\)\s*$/, "").replace(/^VCF Fleet Manager$/, "Fleet Manager"); }
            if (name && names.indexOf(name) === -1) { names.push(name); }
        });
        names.sort();
        return names.length ? "Includes: " + names.join(", ") : "Components that do not belong to a workload domain";
    }

    VcfUpgradePrecheckUI.buildDomainFilterTiles = function (results) {
        var byKey = new Map();
        var labelCounts = new Map();
        var hasNonDomain = false;
        results.forEach(function (r) {
            var key = VcfUpgradePrecheckUI.resultDomainKey(r);
            if (key === VcfUpgradePrecheckUI.NON_DOMAIN_KEY) { hasNonDomain = true; return; }
            if (!byKey.has(key)) {
                var manager = r.executionManager || "";
                var prefix = r.instanceName || manager;
                var label = prefix ? prefix + ": " + r.domain : r.domain;
                labelCounts.set(label, (labelCounts.get(label) || 0) + 1);
                byKey.set(key, { key: key, label: label, manager: manager, management: r.domainType === "MANAGEMENT" });
            }
        });
        var entries = Array.from(byKey.values());
        entries.forEach(function (entry) {
            if (entry.manager && labelCounts.get(entry.label) > 1) entry.label += " (" + entry.manager + ")";
        });
        if (!entries.length) { return []; }
        entries.sort(function (a, b) {
            if (a.management !== b.management) { return a.management ? -1 : 1; }
            return a.label < b.label ? -1 : (a.label > b.label ? 1 : 0);
        });
        var tiles = entries.map(function (e) {
            return [e.key, e.label, function (r) { return VcfUpgradePrecheckUI.resultDomainKey(r) === e.key; }, null];
        });
        if (hasNonDomain) {
            tiles.push([VcfUpgradePrecheckUI.NON_DOMAIN_KEY, VcfUpgradePrecheckUI.NON_DOMAIN_LABEL,
                function (r) { return VcfUpgradePrecheckUI.resultDomainKey(r) === VcfUpgradePrecheckUI.NON_DOMAIN_KEY; },
                VcfUpgradePrecheckUI.nonDomainTooltip(results)]);
        }
        return tiles;
    }

    VcfUpgradePrecheckUI.setDomainFilterTiles = function (results) {
        var previous = VcfUpgradePrecheckUI.domainFilters;
        VcfUpgradePrecheckUI.domainFilterTiles = VcfUpgradePrecheckUI.buildDomainFilterTiles(results);
        VcfUpgradePrecheckUI.domainFilters = {};
        VcfUpgradePrecheckUI.domainFilterTiles.forEach(function (tile) {
            VcfUpgradePrecheckUI.domainFilters[tile[0]] = previous[tile[0]] !== false;
        });
    }

    VcfUpgradePrecheckUI.isResultVisible = function (result) {
        var statusMatch = VcfUpgradePrecheckUI.STATUS_FILTER_TILES.some(function (tile) {
            return VcfUpgradePrecheckUI.statusFilters[tile[0]] && tile[3](result);
        });
        var areaFilters = VcfUpgradePrecheckUI.areaFilters;
        var areaMatch = !Object.hasOwn(areaFilters, result.area) || areaFilters[result.area];
        var domainMatch = VcfUpgradePrecheckUI.domainFilterTiles.length === 0;
        if (!domainMatch) {
            var domainKey = VcfUpgradePrecheckUI.resultDomainKey(result);
            var domainFilters = VcfUpgradePrecheckUI.domainFilters;
            domainMatch = Object.hasOwn(domainFilters, domainKey) && domainFilters[domainKey];
        }
        return statusMatch && areaMatch && domainMatch;
    }

    VcfUpgradePrecheckUI.matchesResultSearch = function (result, query) {
        var terms = String(query || "").toLowerCase().split(/\s+/).filter(Boolean);
        var name = String(result.displayName || result.checkId || "").toLowerCase();
        return terms.every(function (term) { return name.indexOf(term) !== -1; });
    }
    // TEST-EXTRACT-FILTERS-END

})();
