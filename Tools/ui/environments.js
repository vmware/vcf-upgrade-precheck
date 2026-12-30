"use strict";

(function () {
    // ---- Environments: Settings & Environments card (list/add/edit/delete) ----

    document.getElementById("environments-card-header").addEventListener("click", function () {
        document.getElementById("environments-card").classList.toggle("collapsed");
    });

    document.getElementById("live-log-header").addEventListener("click", function (event) {
        if (event.target.closest("#live-log-copy-button, #live-log-info-icon")) {
            return;
        }
        document.getElementById("live-log-wrap").classList.toggle("collapsed");
    });

    document.getElementById("live-log-copy-button").addEventListener("click", function (event) {
        event.stopPropagation();
        var button = this;
        navigator.clipboard.writeText(VcfUpgradePrecheckUI.liveLogRawText).then(function () {
            var original = button.textContent;
            button.textContent = "Copied";
            setTimeout(function () { button.textContent = original; }, 1800);
        });
    });

    VcfUpgradePrecheckUI.environmentTypes = {};

    VcfUpgradePrecheckUI.loadEnvironmentTypes = function () {
        return VcfUpgradePrecheckUI.fetchJson("/api/environment-types").then(function (data) {
            VcfUpgradePrecheckUI.environmentTypes = data.types || {};
            return VcfUpgradePrecheckUI.environmentTypes;
        });
    };

    var environmentInputId = 0;
    function associateEnvironmentInput(label, input) {
        input.id = "env-dynamic-input-" + (++environmentInputId);
        label.htmlFor = input.id;
    }

    // TEST-EXTRACT-ENVTYPES-START (see Tests/vcf-upgrade-precheck-ui.environment-types.test.js -
    // keep this block free of DOM access)
    function environmentTypeOptions(types) {
        return Object.keys(types).filter(function (key) {
            return types[key].supported;
        }).map(function (key) {
            return { key: key, label: types[key].label || key, disabled: false };
        }).sort(function (a, b) {
            return a.label.localeCompare(b.label, undefined, { sensitivity: "base", numeric: true });
        });
    }
    VcfUpgradePrecheckUI.environmentTypeOptions = environmentTypeOptions;

    VcfUpgradePrecheckUI.environmentTypeBadge = function (environment) {
        var typeKey = environment.environmentType || "VCF5";
        var definition = VcfUpgradePrecheckUI.environmentTypes[typeKey];
        return VcfUpgradePrecheckUI.el("span", "env-type-badge env-type-" + typeKey.toLowerCase().replace(".", "-"), (definition && definition.label) || typeKey);
    };

    function environmentRoleFields(types, typeKey) {
        var type = types[typeKey];
        if (!type || !type.endpoints) {
            return [];
        }
        return Object.keys(type.endpoints).map(function (role) {
            return {
                role: role,
                required: !!type.endpoints[role].required,
                list: !!type.endpoints[role].list,
                flat: type.flatEndpointRole === role,
                ssoDomains: !!type.endpoints[role].ssoDomains
            };
        });
    }
    VcfUpgradePrecheckUI.environmentRoleFields = environmentRoleFields;

    function parseDomainList(text) {
        return String(text || "").split(",").map(function (name) { return name.trim(); }).filter(Boolean);
    }
    VcfUpgradePrecheckUI.parseDomainList = parseDomainList;

    var ROLE_DISPLAY_NAMES = { vcenter: "vCenter", nsx_manager: "NSX Manager", sddc_manager: "SDDC Manager", vcf_ops: "VCF Operations", fleet_management: "VCF Fleet Manager", vcf_automation: "VCF Automation", vcf_ops_for_networks: "VCF Operations for Networks", import_destination: "Destination SDDC Manager" };

    function isVcfFleetEnvironment(typeKey) {
        return typeKey === "VCF9" || typeKey === "VCF9.1";
    }
    VcfUpgradePrecheckUI.isVcfFleetEnvironment = isVcfFleetEnvironment;

    function environmentRoleDisplayName(role, typeKey) {
        if (role === "fleet_management" && typeKey === "VCF9.1") return "VCF Fleet Lifecycle";
        if (ROLE_DISPLAY_NAMES[role]) {
            return ROLE_DISPLAY_NAMES[role];
        }
        return role.replace(/_/g, " ").replace(/\b\w/g, function (letter) { return letter.toUpperCase(); });
    }
    VcfUpgradePrecheckUI.environmentRoleDisplayName = environmentRoleDisplayName;

    var DEFAULT_SSO_DOMAIN = "vsphere.local";

    function blankEndpointEntry() {
        return { fqdn: "", username: "", ssoDomainsText: "" };
    }

    function endpointFormStateFromEnvironment(types, typeKey, endpoints) {
        var state = {};
        environmentRoleFields(types, typeKey).filter(function (field) { return !field.flat; }).forEach(function (field) {
            var saved = endpoints && endpoints[field.role];
            var entries = saved === undefined || saved === null ? [] : [].concat(saved);
            state[field.role] = entries.map(function (entry) {
                var item = { fqdn: entry.fqdn || "", username: entry.username || "", ssoDomainsText: (entry.ssoDomains || []).join(", ") };
                if (entry.instanceName) item.instanceName = entry.instanceName;
                return item;
            });
            if (state[field.role].length === 0 && field.required) {
                state[field.role].push(blankEndpointEntry());
            }
        });
        return state;
    }
    VcfUpgradePrecheckUI.endpointFormStateFromEnvironment = endpointFormStateFromEnvironment;

    function isBlankEndpointEntry(entry) {
        var domains = entry.ssoDomainsText.trim();
        return !entry.fqdn.trim() && !entry.username.trim() && (!domains || domains === DEFAULT_SSO_DOMAIN);
    }

    function endpointsFromFormState(types, typeKey, state) {
        var endpoints = {};
        environmentRoleFields(types, typeKey).filter(function (field) { return !field.flat; }).forEach(function (field) {
            var entries = (state[field.role] || []).filter(function (entry) { return !isBlankEndpointEntry(entry); }).map(function (entry) {
                var built = { fqdn: entry.fqdn.trim() };
                if (field.role !== "vcf_automation" || entry.username.trim()) built.username = entry.username.trim();
                if (field.role === "sddc_manager" && entry.instanceName) built.instanceName = entry.instanceName;
                if (field.ssoDomains) {
                    var domains = parseDomainList(entry.ssoDomainsText);
                    if (domains.length > 0) {
                        built.ssoDomains = domains;
                    }
                }
                return built;
            });
            if (entries.length > 0) {
                endpoints[field.role] = field.list ? entries : entries[0];
            }
        });
        return endpoints;
    }
    VcfUpgradePrecheckUI.endpointsFromFormState = endpointsFromFormState;

    function vcf9OperationsEndpointState(previous, result, typeKey) {
        var existing = (previous.sddc_manager || []);
        var managers = (result.SddcManagers || []).map(function (manager) {
            var match = existing.filter(function (entry) { return entry.fqdn.toLowerCase() === manager.Fqdn.toLowerCase(); })[0];
            return { fqdn: manager.Fqdn, username: match ? match.username : (manager.SuggestedUsername || ""),
                instanceName: manager.InstanceName || "", ssoDomainsText: "" };
        });
        var fleet = result.FleetManagement;
        var fleetEntries = typeKey === "VCF9.1" ? previous.fleet_management : [{ fqdn: fleet ? fleet.Fqdn : "",
            username: "admin@local", ssoDomainsText: "" }];
        if (typeKey === "VCF9.1" && fleet && fleet.Fqdn) {
            var savedFleet = (fleetEntries || [])[0];
            var savedUsername = savedFleet && savedFleet.fqdn.toLowerCase() === fleet.Fqdn.toLowerCase() ? savedFleet.username : "";
            fleetEntries = [{ fqdn: fleet.Fqdn, username: savedUsername || fleet.Username || "admin@vsp.local", ssoDomainsText: "" }];
        }
        return {
            vcf_ops: previous.vcf_ops,
            sddc_manager: managers,
            fleet_management: fleetEntries,
            vcf_automation: previous.vcf_automation,
            vcf_ops_for_networks: previous.vcf_ops_for_networks
        };
    }
    VcfUpgradePrecheckUI.vcf9OperationsEndpointState = vcf9OperationsEndpointState;

    function vcf9FleetEndpointState(previous, result) {
        var networks = (result.ManagementEndpoints || []).filter(function (entry) { return entry.Role === "vcf_ops_for_networks"; });
        if (result.ManagementEndpoints || result.Products) {
            previous.vcf_ops_for_networks = vcf9NetworksEndpointState(previous.vcf_ops_for_networks,
                networks.map(function (entry) { return entry.Fqdn; }));
        }
        var automation = (result.ManagementEndpoints || []).filter(function (entry) { return entry.Role === "vcf_automation"; })[0];
        if (!automation && !result.AutomationFqdn) return previous;
        var fqdn = automation ? automation.Fqdn : result.AutomationFqdn;
        var saved = (previous.vcf_automation || [])[0];
        previous.vcf_automation = [{ fqdn: fqdn,
            username: saved && saved.fqdn.toLowerCase() === fqdn.toLowerCase() ? saved.username : "",
            ssoDomainsText: "" }];
        return previous;
    }
    VcfUpgradePrecheckUI.vcf9FleetEndpointState = vcf9FleetEndpointState;

    function vcf9NetworksEndpointState(previous, addresses) {
        var key = function (address) { return String(address || "").trim().replace(/\.$/, "").toLowerCase(); };
        var entries = new Map();
        addresses.forEach(function (address) {
            var normalized = key(address);
            if (!normalized || entries.has(normalized)) return;
            var saved = (previous || []).find(function (entry) { return key(entry.fqdn) === normalized; });
            entries.set(normalized, { fqdn: address, username: saved ? saved.username : "", ssoDomainsText: "" });
        });
        return Array.from(entries.values());
    }

    function vcf9FleetComponentSummary(products, action, endpoints = {}) {
        var ordered = (products || []).slice().sort(function (left, right) {
            function priority(product) {
                var id = String(product.Id || product.id || "").toLowerCase();
                return id === "vrops" ? 0 : id === "vra" ? 1 : 2;
            }
            return priority(left) - priority(right) || String(left.Name || left.name || "").localeCompare(String(right.Name || right.name || ""));
        });
        var components = ordered.map(function (product) {
            var name = product.Name || product.name || product.Id || product.id || "Unknown component";
            var id = String(product.Id || product.id || "").toLowerCase();
            var status = id === "vrops" ? "already configured" : id === "vra" ? "shown below" : "not configured here";
            if (id === "vrni") {
                var address = String(product.Fqdn || product.fqdn || product.Address || product.address || "").trim().toLowerCase().replace(/\.$/, "");
                if (address && (endpoints.vcf_ops_for_networks || []).some(function (endpoint) {
                    return endpoint.fqdn.trim().toLowerCase().replace(/\.$/, "") === address;
                })) status = "shown below";
            }
            return name + " (" + status + ")";
        });
        if (!components.length) return "No management components were reported.";
        return (action || "Discovered") + " " + components.length + " component" + (components.length === 1 ? "" : "s") +
            ": " + components.join(", ") + ".";
    }
    VcfUpgradePrecheckUI.vcf9FleetComponentSummary = vcf9FleetComponentSummary;

    function vcf9ProductUsername(product, endpoints) {
        var id = String(product.id || product.Id || "").toLowerCase();
        if (id === "vrops") return ((endpoints.vcf_ops || {}).username || "").trim();
        if (id === "vrni") {
            var host = String(product.fqdn || product.Fqdn || product.address || product.Address || "").toLowerCase();
            var networks = (endpoints.vcf_ops_for_networks || []).find(function (entry) { return entry.fqdn.toLowerCase() === host; });
            return networks ? networks.username.trim() : "";
        }
        if (id !== "vra") return "";
        var automation = endpoints.vcf_automation || {};
        var productFqdn = String(product.fqdn || product.Fqdn || "").toLowerCase();
        return productFqdn && productFqdn === String(automation.fqdn || "").toLowerCase()
            ? String(automation.username || "").trim() : "";
    }
    VcfUpgradePrecheckUI.vcf9ProductUsername = vcf9ProductUsername;

    function vcf9ProductDisplayFqdn(product, endpoints) {
        var id = String(product.id || product.Id || "").toLowerCase();
        if (id === "vrops" && endpoints.vcf_ops && endpoints.vcf_ops.fqdn) {
            return endpoints.vcf_ops.fqdn;
        }
        var fqdn = product.fqdn || product.Fqdn;
        if (fqdn) return fqdn;
        var address = product.address || product.Address;
        return address ? address + " (no FQDN recorded)" : "No DNS address";
    }
    VcfUpgradePrecheckUI.vcf9ProductDisplayFqdn = vcf9ProductDisplayFqdn;

    function vcf9ProductIsDeployed(product) {
        var status = String(product.environmentStatus || product.EnvironmentStatus || "").toUpperCase();
        return !status || status === "COMPLETED";
    }
    VcfUpgradePrecheckUI.vcf9ProductIsDeployed = vcf9ProductIsDeployed;

    function vcf9FleetComponentReviewRows(products, endpoints) {
        var nameOf = function (product) { return product.name || product.id; };
        var counts = {};
        products.forEach(function (product) { counts[nameOf(product)] = (counts[nameOf(product)] || 0) + 1; });
        function table(group, withStatus) {
            var columns = ["Component", "FQDN", withStatus ? "Deployment status" : "Username"];
            return {
                columns: columns,
                description: withStatus ? "Deployment status reported by Fleet Manager."
                    : "These discovered components are not configured here.",
                entries: group.slice().sort(function (a, b) {
                    return nameOf(a).localeCompare(nameOf(b), undefined, { sensitivity: "base", numeric: true });
                }).map(function (product) {
                    var label = nameOf(product);
                    var environmentId = product.environmentId || product.EnvironmentId;
                    if (counts[label] > 1 && environmentId) label += " (" + environmentId + ")";
                    var status = String(product.environmentStatus || product.EnvironmentStatus || "").toUpperCase();
                    var statusLabel = status === "FAILED" ? "Deployment failed"
                        : status === "UI_INPROGRESS" ? "Setup in progress" : status.replace(/_/g, " ").toLowerCase();
                    return [label, vcf9ProductDisplayFqdn(product, endpoints),
                        withStatus ? statusLabel : "Not configured here"];
                })
            };
        }
        var deployed = products.filter(function (product) {
            return vcf9ProductIsDeployed(product) && !vcf9ProductUsername(product, endpoints);
        });
        var undeployed = products.filter(function (product) { return !vcf9ProductIsDeployed(product); });
        var rows = [];
        if (deployed.length) rows.push(["Additional fleet components (" + deployed.length + ")", table(deployed, false)]);
        if (undeployed.length) {
            rows.push(["Not Fully Deployed (" + undeployed.length + ")", table(undeployed, true)]);
        }
        return rows;
    }
    VcfUpgradePrecheckUI.vcf9FleetComponentReviewRows = vcf9FleetComponentReviewRows;

    function vcf9ConnectionReviewRows(types, state, typeKey = "VCF9") {
        var entries = [];
        environmentRoleFields(types, typeKey).forEach(function (field) {
            (state[field.role] || []).forEach(function (entry) {
                if (!entry.fqdn.trim()) return;
                var label = environmentRoleDisplayName(field.role, typeKey);
                if (entry.instanceName) label += " (" + entry.instanceName + ")";
                entries.push([label, entry.fqdn.trim(), entry.username.trim() || "Not set"]);
            });
        });
        return [["Configured connections", {
            columns: ["Connection", "FQDN", "Username"],
            description: (state.vcf_automation || []).some(function (entry) { return !!entry.fqdn.trim(); })
                ? "" : "VCF Automation was not discovered by " + (typeKey === "VCF9.1" ? "Fleet Lifecycle." : "Fleet Manager."),
            entries: entries.sort(function (a, b) {
                return a[0].localeCompare(b[0], undefined, { sensitivity: "base", numeric: true });
            })
        }]];
    }
    VcfUpgradePrecheckUI.vcf9ConnectionReviewRows = vcf9ConnectionReviewRows;

    function endpointFormError(types, typeKey, state) {
        var fields = environmentRoleFields(types, typeKey).filter(function (field) { return !field.flat; });
        for (var i = 0; i < fields.length; i++) {
            var field = fields[i];
            var name = environmentRoleDisplayName(field.role, typeKey);
            var entries = (state[field.role] || []).filter(function (entry) { return !isBlankEndpointEntry(entry); });
            if (entries.length === 0) {
                if (field.required) {
                    return name + " is required.";
                }
                continue;
            }
            for (var j = 0; j < entries.length; j++) {
                var missingDomain = field.ssoDomains && parseDomainList(entries[j].ssoDomainsText).length === 0;
                if (!entries[j].fqdn.trim() || !entries[j].username.trim() || missingDomain) {
                    return name + (field.ssoDomains ? ": enter an FQDN, a username and a local SSO domain."
                        : ": enter both an FQDN and a username.");
                }
                if (isVcfFleetEnvironment(typeKey) && field.role === "vcf_automation" &&
                    !/^.+@system$/i.test(entries[j].username.trim())) {
                    return name + ": enter a provider username ending in @system, such as admin@system or user@domain@system.";
                }
            }
        }
        return "";
    }
    VcfUpgradePrecheckUI.endpointFormError = endpointFormError;

    function environmentEndpointRows(environment) {
        if (!environment.endpoints) {
            return [{ label: "SDDC Manager FQDN", fqdn: environment.sddcManagerFqdn || "", username: environment.sddcManagerUser || "" }];
        }
        var rows = [];
        Object.keys(environment.endpoints).forEach(function (role) {
            [].concat(environment.endpoints[role]).forEach(function (entry) {
                var row = { label: environmentRoleDisplayName(role, environment.environmentType) + " FQDN", fqdn: entry.fqdn, username: entry.username,
                    ssoDomains: entry.ssoDomains || [] };
                if (entry.instanceName) row.instanceName = entry.instanceName;
                rows.push(row);
            });
        });
        return rows;
    }
    VcfUpgradePrecheckUI.environmentEndpointRows = environmentEndpointRows;

    function environmentRunTarget(environment) {
        if (environment.environmentType !== "vSphere") {
            return {
                isVSphere: false, componentLabel: "SDDC Manager",
                fqdn: environment.sddcManagerFqdn || "", username: environment.sddcManagerUser || "",
                nsxFqdn: "", nsxUsername: ""
            };
        }
        var endpoints = environment.endpoints || {};
        var vcenter = [].concat(endpoints.vcenter || [])[0] || {};
        var nsxManager = [].concat(endpoints.nsx_manager || [])[0] || {};
        return {
            isVSphere: true, componentLabel: "vCenter",
            fqdn: vcenter.fqdn || "", username: vcenter.username || "",
            nsxFqdn: nsxManager.fqdn || "", nsxUsername: nsxManager.username || ""
        };
    }
    VcfUpgradePrecheckUI.environmentRunTarget = environmentRunTarget;
    // TEST-EXTRACT-ENVTYPES-END

    // In-memory working copy of the environment being added/edited's Integrations list - kept
    // separate from VcfUpgradePrecheckUI.environments (the saved/rendered list) so edits in the form don't
    // take effect until Save. Re-rendered from scratch on every change (add/remove
    // integration/endpoint, toggle sharedCredentials) rather than patched incrementally - the
    // nested structure (integration -> endpoints) makes incremental DOM patching error-prone for
    // little benefit at this list size.
    var formIntegrations = [];
    var integrationValidationAttempted = false;
    var integrationFieldVisits = new WeakMap();
    var sharedAriaFieldOwner = {};

    function bindIntegrationValidation(input, owner, key, errorForValue, hint) {
        if (!integrationFieldVisits.has(owner)) integrationFieldVisits.set(owner, new Set());
        var visited = integrationFieldVisits.get(owner);
        function validate() {
            var error = visited.has(key) || integrationValidationAttempted ? errorForValue() : "";
            input.classList.toggle("field-input-invalid", Boolean(error));
            if (error) input.setAttribute("aria-invalid", "true");
            else input.removeAttribute("aria-invalid");
            if (hint) hint.textContent = error;
        }
        input.addEventListener("blur", function () { visited.add(key); validate(); });
        input.addEventListener("input", validate);
        input.addEventListener("validate-integration-field", validate);
        validate();
    }

    function bindIntegrationRequired(input, owner, key) {
        bindIntegrationValidation(input, owner, key, function () {
            return input.value.trim() ? "" : "This field is required.";
        });
    }

    function revealIntegrationValidation() {
        integrationValidationAttempted = true;
        document.querySelectorAll("#env-step-2 input").forEach(function (input) {
            input.dispatchEvent(new Event("validate-integration-field"));
        });
    }


    // Aria guest OS checks piggyback on the environment-wide "Enable guest OS
    // checks" checkbox (env-form-root-checks) rather than a separate per-component
    // opt-in - GuestOS checks are all-or-nothing for the environment. These three hold the single
    // shared-vCenter choice presented once above the component list; on Save their values are
    // copied onto every integration's own enableGuestOsChecks/ariaVCenterSharedAcrossEndpoints/
    // ariaVCenterFqdn/ariaVCenterUsername fields, which is what Get-VcfUpgradePrecheckEnvironmentAria*Endpoints
    // (AriaOpsHelpers.ps1 / AriaAutomationHelpers.ps1 / AriaOpsForLogsHelpers.ps1) still reads.
    var formAriaVCenterShared = true;
    var formAriaVCenterFqdn = "";
    var formAriaVCenterUsername = "";
    var formAriaUseEnvVCenter = true;
    var MANAGEMENT_VCENTER_REFERENCE = "@management-vcenter";

    // TEST-EXTRACT-ARIAENVVCENTER-START
    var ENVIRONMENT_VCENTER_SOURCE_LABELS = { vSphere: "source vCenter", VCF5: "management vCenter" };

    // Returns a vCenter reference for a supported type, or null when there is no source.
    function ariaEnvironmentVCenterSource(typeKey, endpointState) {
        var label = ENVIRONMENT_VCENTER_SOURCE_LABELS[typeKey];
        if (typeKey === "VCF5") return { label: label, fqdn: MANAGEMENT_VCENTER_REFERENCE, username: "" };
        var entry = endpointState && endpointState.vcenter && endpointState.vcenter[0];
        if (!label || !entry) return null;
        return { label: label, fqdn: String(entry.fqdn || "").trim(), username: String(entry.username || "").trim() };
    }

    function ariaSharedVCenterMatchesSource(source, fqdn, username) {
        if (!source || !source.fqdn || !String(fqdn || "").trim()) return false;
        return source.fqdn.toLowerCase() === String(fqdn).trim().toLowerCase() &&
            source.username.toLowerCase() === String(username || "").trim().toLowerCase();
    }
    // TEST-EXTRACT-ARIAENVVCENTER-END

    function resolvedAriaSharedVCenter() {
        var source = formAriaUseEnvVCenter ? ariaEnvironmentVCenterSource(formEnvironmentType, formEndpointState) : null;
        if (source && source.fqdn) {
            return { fqdn: source.fqdn, username: source.username };
        }
        return { fqdn: formAriaVCenterFqdn, username: formAriaVCenterUsername };
    }

    var INTEGRATION_TYPE_DISPLAY_NAMES = {
        AriaOperations: "Aria Operations",
        AriaAutomation: "Aria Automation",
        AriaOpsForLogs: "Aria Operations for Logs",
        AriaOpsForNetworks: "Aria Operations for Networks",
        Vidm: "VMware Identity Manager (vIDM)"
    };
    var INTEGRATION_USERNAME_EXAMPLES = {
        AriaOperations: "admin",
        AriaAutomation: "configadmin",
        AriaOpsForLogs: "admin",
        AriaOpsForNetworks: "admin@local",
        Vidm: "admin"
    };

    function integrationTypeDisplayName(type) {
        return INTEGRATION_TYPE_DISPLAY_NAMES[type] || type;
    }
    VcfUpgradePrecheckUI.integrationTypeDisplayName = integrationTypeDisplayName;

    // TEST-EXTRACT-ARIAENDPOINTFIELDSERROR-START
    function ariaEndpointFieldsError(integrations) {
        for (var i = 0; i < (integrations || []).length; i++) {
            var integration = integrations[i];
            var endpoints = integration.endpoints || [];
            for (var j = 0; j < endpoints.length; j++) {
                var endpoint = endpoints[j];
                var label = integrationTypeDisplayName(integration.type);
                if (!(endpoint.name || "").trim()) return label + ": Display Name is required.";
                if (!(endpoint.fqdn || "").trim()) return label + ": FQDN is required.";
                if (!(endpoint.username || "").trim()) return label + ": Username is required.";
            }
        }
        return "";
    }
    // TEST-EXTRACT-ARIAENDPOINTFIELDSERROR-END

    // TEST-EXTRACT-ARIAGUESTOSVMNAMESERROR-START
    var VM_NAME_COUNT_RULES = {
        AriaAutomation: [
            { key: "vmNamesApplicationNodes", label: "Application VM names", allowedCounts: [1, 3] }
        ],
        AriaOperations: [
            { key: "vmNamesClusterNodes", label: "Cluster VM names", max: 16 },
            { key: "vmNamesCloudProxies", label: "Cloud proxy VM names", max: 200, optional: true }
        ],
        AriaOpsForLogs: [
            { key: "vmNamesPrimaryWorkerNodes", label: "Primary and worker VM names", max: 18 },
            { key: "vmNamesLogForwarders", label: "Log forwarder VM names", max: 20, optional: true }
        ],
        AriaOpsForNetworks: [
            { key: "vmNamesPlatformAppliances", label: "Platform VM names", max: 15 },
            { key: "vmNamesCollectorAppliances", label: "Collector (proxy) VM names" }
        ],
        Vidm: [
            { key: "vmNamesApplianceNodes", label: "Appliance VM names", allowedCounts: [1, 3] }
        ]
    };

    var CERTIFICATE_FQDN_FIELDS = {
        AriaOperations: {
            heading: "Certificate validation hostnames",
            linkUrl: "https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/fleet-management/certificate-management-9-0.html#GUID-4231f819-c9c5-41b6-b9e9-f2481ea30694-en_id-269c947d-70ac-428c-b250-9730b46a9435",
            placeholder: "e.g. ops.example.com, ops-1.example.com, ops-2.example.com, ops-3.example.com"
        },
        AriaAutomation: {
            heading: "Certificate validation hostnames",
            linkUrl: "https://techdocs.broadcom.com/us/en/vmware-cis/vcf/vcf-9-0-and-later/9-1/deployment/upgrading-cloud-foundation/upgrade-backup-and-restore.html",
            placeholder: "e.g. automation.example.com, auto-1.example.com, auto-2.example.com, auto-3.example.com"
        },
        AriaOpsForNetworks: {
            heading: "Certificate validation hostnames and IP addresses",
            linkUrl: "https://knowledge.broadcom.com/external/article/440459",
            placeholder: "e.g. vrni-1.example.com, vrni-2.example.com, vrni-3.example.com, 192.0.2.11, 192.0.2.12, 192.0.2.13"
        }
    };

    // TEST-EXTRACT-ENDPOINTMODE-START
    var LOAD_BALANCER_NODE_KEYS = {
        AriaOperations: "vmNamesClusterNodes",
        AriaAutomation: "vmNamesApplicationNodes",
        AriaOpsForLogs: "vmNamesPrimaryWorkerNodes"
    };

    function endpointHasLoadBalancer(integrationType, endpoint) {
        var key = LOAD_BALANCER_NODE_KEYS[integrationType];
        return Boolean(key) && (endpoint[key] || []).length > 1;
    }

    function endpointShowsCertificateFqdns(integrationType, endpoint) {
        return !LOAD_BALANCER_NODE_KEYS[integrationType] || endpointHasLoadBalancer(integrationType, endpoint);
    }

    function endpointFqdnLabel(integrationType, typeDisplayName, endpoint) {
        if (integrationType === "AriaOpsForNetworks") return "Platform appliance FQDN";
        var key = LOAD_BALANCER_NODE_KEYS[integrationType];
        if (!key) return typeDisplayName + " FQDN";
        var nodeCount = (endpoint[key] || []).length;
        if (nodeCount > 1) return typeDisplayName + " load balancer FQDN";
        if (nodeCount === 1) return typeDisplayName + " node FQDN";
        return typeDisplayName + " FQDN";
    }
    // TEST-EXTRACT-ENDPOINTMODE-END

    function vmNameFieldError(rule, vmNames) {
        var count = (vmNames || []).length;
        if (count === 0 && rule.optional) return "";
        if (count === 0) return rule.label + " are required, even when guest OS checks are off.";
        if (rule.allowedCounts) {
            if (rule.allowedCounts.indexOf(count) === -1) {
                return "Enter " + rule.allowedCounts.join(" or ") + " VM name(s), separated by commas.";
            }
            return "";
        }
        if (rule.max && count > rule.max) return "Enter no more than " + rule.max + " VM names, separated by commas.";
        return "";
    }

    function vmNameCountError(integrationType, endpoint) {
        var rules = VM_NAME_COUNT_RULES[integrationType] || [];
        for (var i = 0; i < rules.length; i++) {
            var error = vmNameFieldError(rules[i], vmNamesForTier(endpoint, rules[i]));
            if (error) return error;
        }
        return "";
    }

    function vmNamesForTier(endpoint, rule) {
        var names = endpoint[rule.key];
        if (rule.key !== "vmNamesCloudProxies" && rule.key !== "vmNamesCollectorAppliances") return names;
        return (endpoint.proxyVCenterGroups || []).reduce(function (all, group) {
            return all.concat(group.vmNames || []);
        }, names || []);
    }

    function syncVmNames(integrationType, endpoint) {
        endpoint.vmNames = (VM_NAME_COUNT_RULES[integrationType] || []).reduce(function (names, rule) {
            (endpoint[rule.key] || []).forEach(function (name) {
                if (names.indexOf(name) === -1) names.push(name);
            });
            return names;
        }, []);
    }

    function ariaGuestOsVmNamesError(guestOsEnabled, integrations) {
        for (var i = 0; i < (integrations || []).length; i++) {
            var integration = integrations[i];
            var endpoints = integration.endpoints || [];
            for (var j = 0; j < endpoints.length; j++) {
                var endpoint = endpoints[j];
                var error = vmNameCountError(integration.type, endpoint);
                if (error) {
                    return (endpoint.name || integration.type) + ": " + error;
                }
            }
        }
        return "";
    }
    // TEST-EXTRACT-ARIAGUESTOSVMNAMESERROR-END

    // TEST-EXTRACT-ARIAGUESTOSVCENTERERROR-START
    // Returns an error message, or "" when the guestOS-check vCenter configuration is complete
    // enough to save. A missing FQDN/username here does not fail server-side validation (see
    // _validate_integrations's docstring in vcf_upgrade_precheck_server/environments.py) - it only causes that
    // component's guestOS checks to be silently skipped at scan time, which is confusing UX (the
    // Run Scan screen renders a credential row labeled "Aria Components vCenter ()"). Blocking the
    // save here catches the gap before it reaches Run Scan instead of after.
    function ariaGuestOsVCenterError(guestOsEnabled, shared, sharedFqdn, sharedUsername, integrations) {
        if (!guestOsEnabled) return "";
        if ((integrations || []).length === 0) return "";
        if (shared) {
            if (sharedFqdn === "@management-vcenter") return "";
            if (!String(sharedFqdn || "").trim() || !String(sharedUsername || "").trim()) {
                return "Enter the Aria Components vCenter FQDN and username, or clear \"Enable guest OS checks\".";
            }
            return "";
        }
        for (var i = 0; i < (integrations || []).length; i++) {
            var endpoints = integrations[i].endpoints || [];
            for (var j = 0; j < endpoints.length; j++) {
                var endpoint = endpoints[j];
                if (!String(endpoint.vCenterFqdn || "").trim() || !String(endpoint.vCenterUsername || "").trim()) {
                    return "Enter the vCenter FQDN and username for \"" + (endpoint.name || integrations[i].type) + "\", or clear \"Enable guest OS checks\".";
                }
            }
        }
        return "";
    }
    // TEST-EXTRACT-ARIAGUESTOSVCENTERERROR-END

    function appendAriaSharedVCenterFields(container) {
        var sharedVCenterRow = VcfUpgradePrecheckUI.el("div", "launcher-row integration-endpoint-row");

        var sharedFqdnField = VcfUpgradePrecheckUI.el("div", "field");
        var sharedFqdnLabel = document.createElement("label");
        sharedFqdnLabel.textContent = "vCenter FQDN";
        sharedFqdnLabel.textContent += " *";
        var sharedFqdnInput = document.createElement("input");
        associateEnvironmentInput(sharedFqdnLabel, sharedFqdnInput);
        sharedFqdnInput.type = "text";
        sharedFqdnInput.spellcheck = false;
        sharedFqdnInput.autocapitalize = "none";
        sharedFqdnInput.value = formAriaVCenterFqdn;
        sharedFqdnInput.addEventListener("input", VcfUpgradePrecheckUI.validateFqdnInput);
        sharedFqdnInput.addEventListener("input", function () {
            formAriaVCenterFqdn = sharedFqdnInput.value;
        });
        bindIntegrationRequired(sharedFqdnInput, sharedAriaFieldOwner, "fqdn");
        sharedFqdnField.appendChild(sharedFqdnLabel);
        sharedFqdnField.appendChild(sharedFqdnInput);
        sharedVCenterRow.appendChild(sharedFqdnField);

        var sharedUsernameField = VcfUpgradePrecheckUI.el("div", "field");
        var sharedUsernameLabel = document.createElement("label");
        sharedUsernameLabel.textContent = "vCenter Username *";
        var sharedUsernameInput = document.createElement("input");
        associateEnvironmentInput(sharedUsernameLabel, sharedUsernameInput);
        sharedUsernameInput.type = "text";
        sharedUsernameInput.required = true;
        sharedUsernameInput.value = formAriaVCenterUsername;
        sharedUsernameInput.addEventListener("input", function () {
            formAriaVCenterUsername = sharedUsernameInput.value;
        });
        bindIntegrationRequired(sharedUsernameInput, sharedAriaFieldOwner, "username");
        sharedUsernameField.appendChild(sharedUsernameLabel);
        sharedUsernameField.appendChild(sharedUsernameInput);
        sharedVCenterRow.appendChild(sharedUsernameField);

        container.appendChild(sharedVCenterRow);
        container.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count",
            "Enter the vCenter FQDN and username used for guest OS checks. The password is requested at scan time."));
    }

    function integrationSection(title, className) {
        var section = VcfUpgradePrecheckUI.el("fieldset", "integration-section " + (className || ""));
        section.appendChild(VcfUpgradePrecheckUI.el("legend", "", title));
        return section;
    }

    function appendIntegrationHelp(field, input, text) {
        var help = VcfUpgradePrecheckUI.el("div", "field-help", text);
        help.id = input.id + "-help";
        input.setAttribute("aria-describedby", help.id);
        field.appendChild(help);
        return help;
    }

    function appendAriaVCenterChoice(container, id, label, selected, disabled, onChange) {
        var row = VcfUpgradePrecheckUI.el("div", "checkbox-row");
        var input = document.createElement("input");
        input.type = "radio";
        input.name = "aria-vcenter-source";
        input.id = id;
        input.checked = selected;
        input.disabled = disabled;
        input.addEventListener("change", function () {
            if (!input.checked) return;
            onChange();
            renderAriaGuestOsControls();
            renderIntegrationsEditor();
            document.getElementById(id).focus();
        });
        var choiceLabel = VcfUpgradePrecheckUI.el("label", "", label);
        choiceLabel.htmlFor = id;
        row.appendChild(input);
        row.appendChild(choiceLabel);
        container.appendChild(row);
    }

    function renderAriaGuestOsControls() {
        var container = document.getElementById("env-form-aria-guestos-controls");
        container.innerHTML = "";
        var guestOsEnabled = document.getElementById("env-form-root-checks").checked;
        if (!guestOsEnabled) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count", "Enable guest OS checks on the Display Name & Type step to locate component VMs through vCenter."));
            return;
        }
        if (formIntegrations.length === 0) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count", "Add an Aria component below to configure the vCenter used for its guest OS checks."));
            return;
        }
        var section = integrationSection("vCenter hosting the Aria VMs", "aria-vcenter-settings");
        section.appendChild(VcfUpgradePrecheckUI.el("p", "field-help", "Guest OS checks use vCenter to find and access the appliance VMs."));
        var environmentVCenter = ariaEnvironmentVCenterSource(formEnvironmentType, formEndpointState);
        var useEnvironmentVCenter = formAriaVCenterShared && !!environmentVCenter && formAriaUseEnvVCenter && !!environmentVCenter.fqdn;
        if (environmentVCenter) {
            appendAriaVCenterChoice(section, "env-form-use-source-vcenter", "Use the " + environmentVCenter.label +
                (environmentVCenter.fqdn === MANAGEMENT_VCENTER_REFERENCE ? " (discovered from SDDC Manager)" :
                    environmentVCenter.fqdn ? ": " + environmentVCenter.fqdn : ": enter it in the vCenter step first"),
                useEnvironmentVCenter, !environmentVCenter.fqdn, function () {
                    formAriaVCenterShared = true;
                    formAriaUseEnvVCenter = true;
                });
        }
        appendAriaVCenterChoice(section, "env-form-use-custom-vcenter", "Use one other vCenter for all components",
            formAriaVCenterShared && !useEnvironmentVCenter, false, function () {
                formAriaVCenterShared = true;
                formAriaUseEnvVCenter = false;
            });
        appendAriaVCenterChoice(section, "env-form-use-individual-vcenters", "Choose a vCenter for each component",
            !formAriaVCenterShared, false, function () { formAriaVCenterShared = false; });
        if (environmentVCenter && environmentVCenter.fqdn && !useEnvironmentVCenter) {
            var warning = VcfUpgradePrecheckUI.el("div", "env-upgrade-warning",
                "For the VCF 9.1 upgrade, Aria component VMs other than proxies and collectors must reside on the management vCenter. You can scan them now, but migrate them there before starting the upgrade.");
            warning.id = "env-form-aria-upgrade-warning";
            warning.setAttribute("role", "status");
            section.appendChild(warning);
        }
        if (formAriaVCenterShared && !useEnvironmentVCenter) appendAriaSharedVCenterFields(section);
        container.appendChild(section);
    }

    function integrationIdentityRow(integration, endpoint, typeDisplayName) {
        var endpointRow = VcfUpgradePrecheckUI.el("div", "integration-endpoint-row");
        var connection = integrationSection("Connection");
        var connectionRow = VcfUpgradePrecheckUI.el("div", "launcher-row");

        var nameField = VcfUpgradePrecheckUI.el("div", "field");
        var nameLabel = document.createElement("label");
        nameLabel.textContent = "Display Name *";
        var nameInput = document.createElement("input");
        associateEnvironmentInput(nameLabel, nameInput);
        nameInput.type = "text";
        nameInput.required = true;
        nameInput.placeholder = "e.g. Production " + typeDisplayName;
        nameInput.value = endpoint.name || "";
        nameInput.addEventListener("input", function () {
            endpoint.name = nameInput.value;
        });
        bindIntegrationRequired(nameInput, endpoint, "name");
        nameField.appendChild(nameLabel);
        nameField.appendChild(nameInput);
        appendIntegrationHelp(nameField, nameInput, "A label to identify this component in scans and reports.");
        endpointRow.appendChild(nameField);

        var fqdnField = VcfUpgradePrecheckUI.el("div", "field");
        var fqdnLabel = document.createElement("label");
        fqdnLabel.textContent = endpointFqdnLabel(integration.type, typeDisplayName, endpoint) + " *";
        endpointRow.addEventListener("endpoint-nodes-changed", function () {
            fqdnLabel.textContent = endpointFqdnLabel(integration.type, typeDisplayName, endpoint) + " *";
        });
        var fqdnInput = document.createElement("input");
        associateEnvironmentInput(fqdnLabel, fqdnInput);
        fqdnInput.type = "text";
        fqdnInput.spellcheck = false;
        fqdnInput.autocapitalize = "none";
        fqdnInput.value = endpoint.fqdn || "";
        fqdnInput.addEventListener("input", VcfUpgradePrecheckUI.validateFqdnInput);
        fqdnInput.addEventListener("input", function () {
            endpoint.fqdn = fqdnInput.value;
        });
        bindIntegrationRequired(fqdnInput, endpoint, "fqdn");
        fqdnField.appendChild(fqdnLabel);
        fqdnField.appendChild(fqdnInput);
        fqdnInput.required = true;
        appendIntegrationHelp(fqdnField, fqdnInput, integration.type === "AriaOpsForNetworks"
            ? "Enter the platform appliance FQDN used for the API connection."
            : "Enter the node FQDN for a single-node deployment, or the load balancer FQDN for a cluster.");
        connectionRow.appendChild(fqdnField);

        var usernameField = VcfUpgradePrecheckUI.el("div", "field");
        var usernameLabel = document.createElement("label");
        usernameLabel.textContent = "Username *";
        var usernameInput = document.createElement("input");
        associateEnvironmentInput(usernameLabel, usernameInput);
        usernameInput.type = "text";
        usernameInput.placeholder = "e.g. " + INTEGRATION_USERNAME_EXAMPLES[integration.type];
        usernameInput.value = endpoint.username || "";
        usernameInput.addEventListener("input", function () {
            endpoint.username = usernameInput.value;
        });
        bindIntegrationRequired(usernameInput, endpoint, "username");
        usernameField.appendChild(usernameLabel);
        usernameField.appendChild(usernameInput);
        usernameInput.required = true;
        appendIntegrationHelp(usernameField, usernameInput, "The password is requested at scan time and never stored.");
        connectionRow.appendChild(usernameField);
        connection.appendChild(connectionRow);
        endpointRow.appendChild(connection);
        return endpointRow;
    }

    function proxyVCenterKey(fqdn) {
        return String(fqdn || "").trim().replace(/\.$/, "").toLowerCase();
    }

    function proxyVCenterError(group, groups, defaultFqdn) {
        var server = proxyVCenterKey(group.vCenterFqdn);
        if (!server || !group.vCenterUsername.trim()) return "Enter the vCenter FQDN and username.";
        if (server === proxyVCenterKey(defaultFqdn) || groups.some(function (other) {
            return other !== group && server === proxyVCenterKey(other.vCenterFqdn);
        })) return "List the VMs hosted by " + server + " together under that vCenter.";
        if (!group.vmNames.length) return "Enter the VM names hosted by " + server + ".";
        if (new Set(group.vmNames.map(function (name) { return name.toLowerCase(); })).size !== group.vmNames.length) {
            return "Each VM name must be unique on " + server + ".";
        }
        return "";
    }

    function appendProxyVCenterGroup(section, group, candidates, vmNameLabel, onRemove) {
        var row = VcfUpgradePrecheckUI.el("div", "launcher-row integration-proxy-vcenter");
        var userField = endpointInput("vCenter Username *", group.vCenterUsername, function (value) { group.vCenterUsername = value; });
        var fqdnField = endpointInput("vCenter FQDN *", group.vCenterFqdn, function (value) {
            group.vCenterFqdn = value;
            var configured = candidates.find(function (candidate) { return proxyVCenterKey(candidate.fqdn) === proxyVCenterKey(value); });
            if (configured && configured.username) {
                group.vCenterUsername = configured.username;
                userField.querySelector("input").value = configured.username;
            }
        }, true);
        var fqdnInput = fqdnField.querySelector("input");
        fqdnInput.dataset.proxyVcenter = "true";
        var suggestions = document.createElement("datalist");
        suggestions.id = fqdnInput.id + "-vcenters";
        fqdnInput.setAttribute("list", suggestions.id);
        Array.from(new Set(candidates.map(function (candidate) { return proxyVCenterKey(candidate.fqdn); }))).forEach(function (fqdn) {
            if (fqdn && fqdn !== "@management-vcenter") suggestions.appendChild(new Option(fqdn, fqdn));
        });
        fqdnField.appendChild(suggestions);
        var namesField = endpointInput(vmNameLabel + " *", group.vmNames.join(", "), function (value) {
            group.vmNames = value.split(",").map(function (name) { return name.trim(); }).filter(Boolean);
        }, false, "Enter names exactly as shown in this vCenter inventory, separated by commas.");
        row.append(fqdnField, userField, namesField);
        row.querySelectorAll("input").forEach(function (input) { input.required = true; });
        var remove = VcfUpgradePrecheckUI.el("button", "danger", "Remove vCenter");
        remove.type = "button";
        remove.addEventListener("click", onRemove);
        var actions = VcfUpgradePrecheckUI.el("div", "env-row-actions");
        actions.appendChild(remove);
        row.appendChild(actions);
        section.appendChild(row);
        return fqdnInput;
    }

    function appendProxyVCenterFields(section, endpoint, guestOsEnabled, isCollector) {
        var groups = endpoint.proxyVCenterGroups || [];
        if (!guestOsEnabled && !groups.length) return;
        var groupSection = integrationSection(isCollector ? "Collectors on other vCenters" : "Cloud proxies on other vCenters",
            "integration-proxy-vcenter-settings");
        var vmNameLabel = isCollector ? "Collector VM names" : "Cloud proxy VM names";
        var help = VcfUpgradePrecheckUI.el("p", "field-help", isCollector
            ? "If collector VMs run on a different vCenter from the platform VMs, add that vCenter and enter its collector VM names."
            : "If cloud proxy VMs run on a different vCenter from the cluster VMs, add that vCenter and enter its cloud proxy VM names.");
        var shared = resolvedAriaSharedVCenter();
        var candidates = [ariaEnvironmentVCenterSource(formEnvironmentType, formEndpointState), shared];
        formIntegrations.forEach(function (item) {
            (item.endpoints || []).forEach(function (entry) {
                candidates.push({ fqdn: entry.vCenterFqdn, username: entry.vCenterUsername });
                (entry.proxyVCenterGroups || []).forEach(function (group) {
                    candidates.push({ fqdn: group.vCenterFqdn, username: group.vCenterUsername });
                });
            });
        });
        candidates = candidates.filter(Boolean);
        var add = VcfUpgradePrecheckUI.el("button", "", isCollector ? "Add vCenter for collectors" : "Add vCenter for cloud proxies");
        add.type = "button";
        var groupRows = VcfUpgradePrecheckUI.el("div", "integration-proxy-vcenters");
        groupSection.append(help, groupRows, add);
        section.appendChild(groupSection);
        var renderGroup = function (group) {
            return appendProxyVCenterGroup(groupRows, group, candidates, vmNameLabel, function (event) {
                groups.splice(groups.indexOf(group), 1);
                event.currentTarget.closest(".launcher-row").remove();
                groupSection.dispatchEvent(new Event("input", { bubbles: true }));
                add.focus();
            });
        };
        groups.forEach(renderGroup);
        add.addEventListener("click", function () {
            var group = { vCenterFqdn: "", vCenterUsername: "", vmNames: [] };
            groups.push(group);
            endpoint.proxyVCenterGroups = groups;
            renderGroup(group).focus();
            groupSection.dispatchEvent(new Event("input", { bubbles: true }));
        });
        groupSection.addEventListener("input", function () {
            var defaultFqdn = formAriaVCenterShared ? resolvedAriaSharedVCenter().fqdn : endpoint.vCenterFqdn;
            groupRows.querySelectorAll(".launcher-row").forEach(function (row, index) {
                row.querySelector("input").setCustomValidity(proxyVCenterError(groups[index], groups, defaultFqdn));
            });
            var tier = isCollector ? "vmNamesCollectorAppliances" : "vmNamesCloudProxies";
            section.querySelector('[data-vm-tier="' + tier + '"]').dispatchEvent(new Event("input", { bubbles: true }));
        });
    }

    function appendIntegrationVmFields(endpointRow, integration, endpoint, guestOsEnabled) {
        var section = integrationSection("VM checks");
        var vmFields = VcfUpgradePrecheckUI.el("div", "launcher-row integration-vm-fields");
        (VM_NAME_COUNT_RULES[integration.type] || []).forEach(function (rule) {
            var vmNamesField = VcfUpgradePrecheckUI.el("div", "field");
            var vmNamesLabel = document.createElement("label");
            var isProxyTier = rule.key === "vmNamesCloudProxies" || rule.key === "vmNamesCollectorAppliances";
            vmNamesLabel.textContent = rule.label + (isProxyTier && (guestOsEnabled || (endpoint.proxyVCenterGroups || []).length) ?
                " on the default vCenter" : (rule.optional ? " (optional)" : " *"));
            var vmNamesInput = document.createElement("input");
            associateEnvironmentInput(vmNamesLabel, vmNamesInput);
            vmNamesInput.type = "text";
            vmNamesInput.dataset.vmTier = rule.key;
            vmNamesInput.placeholder = rule.optional ? "Optional" : "e.g. vm-node-a, vm-node-b";
            vmNamesInput.value = (endpoint[rule.key] || []).join(", ");
            var vmNamesHint = VcfUpgradePrecheckUI.el("div", "chk-count field-hint-error");
            vmNamesInput.addEventListener("input", function () {
                var names = vmNamesInput.value.split(",").map(function (name) { return name.trim(); }).filter(Boolean);
                endpoint[rule.key] = names.length || !rule.optional ? names : null;
                syncVmNames(integration.type, endpoint);
                endpointRow.dispatchEvent(new Event("endpoint-nodes-changed"));
            });
            bindIntegrationValidation(vmNamesInput, endpoint, rule.key, function () {
                return vmNameFieldError(rule, vmNamesForTier(endpoint, rule));
            }, vmNamesHint);
            vmNamesField.appendChild(vmNamesLabel);
            vmNamesField.appendChild(vmNamesInput);
            vmNamesInput.required = !rule.optional && !isProxyTier;
            var help = appendIntegrationHelp(vmNamesField, vmNamesInput, "Enter names exactly as shown in vCenter, separated by commas." +
                (rule.allowedCounts ? " Enter " + rule.allowedCounts.join(" or ") + " VM names." :
                    rule.max ? " Maximum: " + rule.max + "." : "") +
                (isProxyTier && (guestOsEnabled || (endpoint.proxyVCenterGroups || []).length) ? "" :
                    (rule.optional ? " Leave blank if none." : " Required even when guest OS checks are off.")));
            vmNamesHint.id = vmNamesInput.id + "-error";
            vmNamesInput.setAttribute("aria-describedby", help.id + " " + vmNamesHint.id);
            vmNamesField.appendChild(vmNamesHint);
            vmFields.appendChild(vmNamesField);
        });
        section.appendChild(vmFields);
        if (integration.type === "AriaOperations" || integration.type === "AriaOpsForNetworks") {
            appendProxyVCenterFields(section, endpoint, guestOsEnabled, integration.type === "AriaOpsForNetworks");
        }
        endpointRow.appendChild(section);
    }

    function syncCertificateFqdnsState(integrationType, endpoint, certificateRow, certificateInput, certificateHint) {
        var visible = endpointShowsCertificateFqdns(integrationType, endpoint);
        certificateRow.style.display = visible ? "" : "none";
        endpoint.certificateFqdns = visible ? VcfUpgradePrecheckUI.parseFqdnList(certificateInput.value) : [];
        var error = visible ? VcfUpgradePrecheckUI.fqdnListError(endpoint.certificateFqdns) : "";
        certificateHint.textContent = error;
        certificateInput.classList.toggle("field-input-invalid", Boolean(error));
    }

    function appendIntegrationCertificateFqdnField(endpointRow, integration, endpoint) {
        var config = CERTIFICATE_FQDN_FIELDS[integration.type];
        if (!config) return;
        var certificateRow = integrationSection("Certificate checks");
        var certificateField = VcfUpgradePrecheckUI.el("div", "field");
        var certificateLabel = document.createElement("label");
        certificateLabel.textContent = config.heading;
        var certificateInput = document.createElement("input");
        associateEnvironmentInput(certificateLabel, certificateInput);
        certificateInput.type = "text";
        certificateInput.spellcheck = false;
        certificateInput.autocapitalize = "none";
        certificateInput.dataset.certificateFqdns = "true";
        certificateInput.placeholder = config.placeholder;
        certificateInput.value = (endpoint.certificateFqdns || []).join(", ");
        var certificateHint = VcfUpgradePrecheckUI.el("div", "chk-count field-hint-error");
        var syncCertificateFqdns = function () {
            syncCertificateFqdnsState(integration.type, endpoint, certificateRow, certificateInput, certificateHint);
        };
        certificateInput.addEventListener("input", VcfUpgradePrecheckUI.sanitizeFqdnListInput);
        certificateInput.addEventListener("input", syncCertificateFqdns);
        certificateInput.addEventListener("blur", function () {
            VcfUpgradePrecheckUI.normalizeFqdnListInput(certificateInput);
            syncCertificateFqdns();
        });
        endpointRow.addEventListener("endpoint-nodes-changed", syncCertificateFqdns);
        syncCertificateFqdns();
        certificateField.appendChild(certificateLabel);
        certificateField.appendChild(certificateInput);
        var help = appendIntegrationHelp(certificateField, certificateInput,
            (integration.type === "AriaOpsForNetworks" ? "Include every platform appliance FQDN and IP address." :
                "Include the load balancer FQDN and each " + (integration.type === "AriaAutomation" ? "application" : "cluster") + " node FQDN.") +
            " Separate entries with commas. Required for certificate validation. ");
        var certificateLink = VcfUpgradePrecheckUI.el("a", "", "Certificate requirements (opens in a new tab)");
        certificateLink.href = config.linkUrl;
        certificateLink.target = "_blank";
        certificateLink.rel = "noopener noreferrer";
        help.appendChild(certificateLink);
        certificateHint.id = certificateInput.id + "-error";
        certificateInput.setAttribute("aria-describedby", help.id + " " + certificateHint.id);
        certificateField.appendChild(certificateHint);
        certificateRow.appendChild(certificateField);
        endpointRow.appendChild(certificateRow);
    }

    function appendIntegrationVCenterFields(endpointRow, endpoint, guestOsEnabled) {
        if (guestOsEnabled && !formAriaVCenterShared) {
            var section = integrationSection("vCenter for VM checks");
            var row = VcfUpgradePrecheckUI.el("div", "launcher-row");
            var endpointVCenterFqdnField = VcfUpgradePrecheckUI.el("div", "field");
            var endpointVCenterFqdnLabel = document.createElement("label");
            endpointVCenterFqdnLabel.textContent = "vCenter FQDN *";
            var endpointVCenterFqdnInput = document.createElement("input");
            associateEnvironmentInput(endpointVCenterFqdnLabel, endpointVCenterFqdnInput);
            endpointVCenterFqdnInput.type = "text";
            endpointVCenterFqdnInput.spellcheck = false;
            endpointVCenterFqdnInput.autocapitalize = "none";
            endpointVCenterFqdnInput.value = endpoint.vCenterFqdn || "";
            endpointVCenterFqdnInput.addEventListener("input", VcfUpgradePrecheckUI.validateFqdnInput);
            endpointVCenterFqdnInput.addEventListener("input", function () {
                endpoint.vCenterFqdn = endpointVCenterFqdnInput.value;
            });
            bindIntegrationRequired(endpointVCenterFqdnInput, endpoint, "vCenterFqdn");
            endpointVCenterFqdnField.appendChild(endpointVCenterFqdnLabel);
            endpointVCenterFqdnField.appendChild(endpointVCenterFqdnInput);
            row.appendChild(endpointVCenterFqdnField);

            var endpointVCenterUsernameField = VcfUpgradePrecheckUI.el("div", "field");
            var endpointVCenterUsernameLabel = document.createElement("label");
            endpointVCenterUsernameLabel.textContent = "vCenter Username *";
            var endpointVCenterUsernameInput = document.createElement("input");
            associateEnvironmentInput(endpointVCenterUsernameLabel, endpointVCenterUsernameInput);
            endpointVCenterUsernameInput.type = "text";
            endpointVCenterUsernameInput.required = true;
            endpointVCenterUsernameInput.value = endpoint.vCenterUsername || "";
            endpointVCenterUsernameInput.addEventListener("input", function () {
                endpoint.vCenterUsername = endpointVCenterUsernameInput.value;
            });
            bindIntegrationRequired(endpointVCenterUsernameInput, endpoint, "vCenterUsername");
            endpointVCenterUsernameField.appendChild(endpointVCenterUsernameLabel);
            endpointVCenterUsernameField.appendChild(endpointVCenterUsernameInput);
            row.appendChild(endpointVCenterUsernameField);
            section.appendChild(row);
            endpointRow.appendChild(section);
        }
    }

    function renderIntegrationEndpoint(integration, endpoint, endpointIndex, typeDisplayName, guestOsEnabled) {
        var endpointRow = integrationIdentityRow(integration, endpoint, typeDisplayName);
        appendIntegrationVmFields(endpointRow, integration, endpoint, guestOsEnabled);
        appendIntegrationCertificateFqdnField(endpointRow, integration, endpoint);
        appendIntegrationVCenterFields(endpointRow, endpoint, guestOsEnabled);
        if (integration.endpoints.length > 1) {
            var removeEndpointButton = document.createElement("button");
            removeEndpointButton.type = "button";
            removeEndpointButton.className = "danger";
            removeEndpointButton.textContent = "Remove component";
            removeEndpointButton.addEventListener("click", function () {
                integration.endpoints.splice(endpointIndex, 1);
                renderIntegrationsEditor();
            });
            var endpointActions = VcfUpgradePrecheckUI.el("div", "env-row-actions");
            endpointActions.appendChild(removeEndpointButton);
            endpointRow.appendChild(endpointActions);
        }
        return endpointRow;
    }

    function renderIntegrationCard(integration, integrationIndex, guestOsEnabled) {
        var typeDisplayName = integrationTypeDisplayName(integration.type);
        var card = VcfUpgradePrecheckUI.el("div", "env-row");
        var header = VcfUpgradePrecheckUI.el("div", "env-row-header");
        header.appendChild(VcfUpgradePrecheckUI.el("span", "env-name", typeDisplayName));

        var removeIntegrationButton = document.createElement("button");
        removeIntegrationButton.type = "button";
        removeIntegrationButton.className = "danger";
        removeIntegrationButton.textContent = "Remove";
        removeIntegrationButton.addEventListener("click", function () {
            formIntegrations.splice(integrationIndex, 1);
            renderAriaGuestOsControls();
            renderIntegrationsEditor();
        });
        var actions = VcfUpgradePrecheckUI.el("div", "env-row-actions");
        actions.appendChild(removeIntegrationButton);
        header.appendChild(actions);
        card.appendChild(header);

        var body = VcfUpgradePrecheckUI.el("div", "env-row-detail open");
        body.appendChild(VcfUpgradePrecheckUI.el("p", "integration-required-note", "* Required"));
        integration.endpoints.forEach(function (endpoint, endpointIndex) {
            body.appendChild(renderIntegrationEndpoint(integration, endpoint, endpointIndex, typeDisplayName, guestOsEnabled));
        });
        if (guestOsEnabled) {
            var shellSection = integrationSection("Shell credentials", "integration-shell-credentials");
            var shellAccount = VcfUpgradePrecheckUI.el("p", "integration-shell-account", "Shell account: ");
            shellAccount.appendChild(VcfUpgradePrecheckUI.el("strong", "", integration.type === "AriaOpsForNetworks" ? "support" : "root"));
            shellSection.appendChild(shellAccount);
            var shellLabel = VcfUpgradePrecheckUI.el("label", "integration-shell-choice");
            var shellToggle = document.createElement("input");
            shellToggle.type = "checkbox";
            shellToggle.checked = integration.perApplianceShellCredentials === true;
            shellToggle.dataset.shellPasswordOverride = integrationIndex;
            var shellHint = VcfUpgradePrecheckUI.el("p", "field-help integration-shell-hint",
                "You’ll enter a password for each named VM when starting a scan.");
            shellHint.id = "integration-shell-hint-" + integrationIndex;
            shellToggle.setAttribute("aria-describedby", shellHint.id);
            shellHint.classList.toggle("hidden", !shellToggle.checked);
            shellToggle.addEventListener("change", function () {
                integration.perApplianceShellCredentials = shellToggle.checked;
                shellHint.classList.toggle("hidden", !shellToggle.checked);
            });
            shellLabel.appendChild(shellToggle);
            shellLabel.appendChild(document.createTextNode("Appliances use different shell passwords"));
            shellSection.appendChild(shellLabel);
            shellSection.appendChild(shellHint);
            function updateShellSectionVisibility() {
                var vmCount = integration.endpoints.reduce(function (count, endpoint) {
                    return count + (endpoint.vmNames || []).length + (endpoint.proxyVCenterGroups || []).reduce(function (total, group) {
                        return total + group.vmNames.length;
                    }, 0);
                }, 0);
                shellSection.classList.toggle("hidden", vmCount < 2);
            }
            body.addEventListener("input", function (event) {
                if (event.target.dataset.vmTier) updateShellSectionVisibility();
            });
            updateShellSectionVisibility();
            body.appendChild(shellSection);
        }
        card.appendChild(body);
        return card;
    }

    function renderIntegrationsEditor() {
        var container = document.getElementById("env-form-integrations-list");
        container.innerHTML = "";
        var guestOsEnabled = document.getElementById("env-form-root-checks").checked;
        formIntegrations.forEach(function (integration, index) {
            container.appendChild(renderIntegrationCard(integration, index, guestOsEnabled));
        });
    }

    document.getElementById("env-form-add-integration-button").addEventListener("click", function () {
        var type = document.getElementById("env-form-integration-type-select").value;
        var endpoint = { name: "", fqdn: "", username: "", vmNames: [], vCenterFqdn: "", vCenterUsername: "" };
        (VM_NAME_COUNT_RULES[type] || []).forEach(function (rule) {
            endpoint[rule.key] = rule.optional ? null : [];
        });
        formIntegrations.push({
            type: type,
            endpoints: [endpoint]
        });
        renderAriaGuestOsControls();
        renderIntegrationsEditor();
    });

    document.getElementById("env-form-root-checks").addEventListener("change", function () {
        renderAriaGuestOsControls();
        renderIntegrationsEditor();
    });

    var formEnvironmentType = "VCF5";
    var formEndpointState = {};
    var formVcf9Products = [];
    var vcf9Discovery = { operations: false, fleet: false, fleetRefreshPending: false, running: null,
        passwords: {}, messages: {}, errors: {} };

    function updateEnvironmentPrimaryAction() {
        var button = document.getElementById("env-form-next-button");
        var step = environmentSteps()[formStep];
        var stage = isVcfFleetEnvironment(formEnvironmentType) && step && step.panel === 1
            ? (step.role === "vcf_ops" ? "operations" : step.role === "fleet_management" ? "fleet" : null) : null;
        button.disabled = !!vcf9Discovery.running;
        button.textContent = !stage ? "Next →" : vcf9Discovery.running
            ? "Discovering…" : !vcf9Discovery[stage]
            ? (vcf9Discovery.errors[stage] ? "Try again" : stage === "fleet" && vcf9Discovery.fleetRefreshPending
                ? "Discover appliances" : "Connect and discover")
            : stage === "operations" ? "Continue to SDDC Managers →" : "Continue to Review →";
        document.getElementById("env-form-cancel-button").textContent = isVcfFleetEnvironment(formEnvironmentType)
            ? (VcfUpgradePrecheckUI.editingEnvironmentId ? "Discard changes" : "Discard setup") : "✕ Cancel";
    }

    function selectedEnvironmentTypeDefinition() {
        return VcfUpgradePrecheckUI.environmentTypes[formEnvironmentType];
    }

    var IMPORT_DESTINATION_FIELD = { role: "import_destination", required: false };

    function isVsphereImport() {
        return formEnvironmentType === "vSphere" && document.getElementById("env-form-migration-path").value === "Import";
    }

    function environmentFormEndpointFields() {
        var fields = VcfUpgradePrecheckUI.environmentRoleFields(VcfUpgradePrecheckUI.environmentTypes, formEnvironmentType);
        if (isVsphereImport()) fields.push(IMPORT_DESTINATION_FIELD);
        return fields;
    }

    function cancelVcf9Discovery() {
        if (!vcf9Discovery.running) return;
        var running = vcf9Discovery.running;
        running.controller.abort();
        fetch("/api/vcf9/discover/cancel", { method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ requestId: running.id }) }).catch(function () {});
        vcf9Discovery.running = null;
        updateEnvironmentPrimaryAction();
    }

    function invalidateVcf9Stage(stage, group) {
        cancelVcf9Discovery();
        vcf9Discovery[stage] = false;
        vcf9Discovery.errors[stage] = "";
        if (stage === "operations") {
            vcf9Discovery.fleet = false;
            vcf9Discovery.fleetRefreshPending = false;
            formVcf9Products = [];
        }
        var summary = group.querySelector(".env-discovery-summary");
        if (summary) summary.remove();
        var error = group.querySelector(".env-discovery-error");
        if (error) error.remove();
        updateEnvironmentPrimaryAction();
    }

    function discoverVcf9Stage(stage, passwordInput) {
        if (vcf9Discovery.running) return;
        var role = stage === "operations" ? "vcf_ops" : "fleet_management";
        var entry = formEndpointState[role][0];
        var group = passwordInput.closest(".env-endpoint-role");
        if (stage === "fleet" && (!entry.fqdn.trim() || (formEnvironmentType === "VCF9.1" && !entry.username.trim()))) {
            setEnvironmentFormError("Go back to VCF Operations and discover the fleet connection again.");
            return;
        }
        if (!entry.fqdn.trim()) {
            setEnvironmentFormError("Enter the appliance FQDN.", group.querySelector("input[type=text]"));
            return;
        }
        if (stage === "operations" && !entry.username.trim()) {
            setEnvironmentFormError("Enter the VCF Operations username.", group.querySelectorAll("input[type=text]")[1]);
            return;
        }
        var password = passwordInput.value;
        if (!password) {
            setEnvironmentFormError("Enter the password.", passwordInput);
            return;
        }
        vcf9Discovery.passwords[stage] = password;
        var id = Array.from(crypto.getRandomValues(new Uint8Array(16))).map(function (byte) {
            return byte.toString(16).padStart(2, "0");
        }).join("");
        var controller = new AbortController();
        vcf9Discovery.running = { id: id, controller: controller, stage: stage };
        vcf9Discovery.errors[stage] = "";
        renderEnvironmentEndpoints();
        updateEnvironmentPrimaryAction();
        fetch("/api/vcf9/discover/" + stage, { method: "POST", headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ fqdn: entry.fqdn.trim(), username: stage === "operations" || formEnvironmentType === "VCF9.1" ? entry.username.trim() : undefined,
                environmentType: formEnvironmentType,
                password: password, requestId: id }), signal: controller.signal })
            .then(function (response) { return response.json(); })
            .then(function (data) {
                if (!vcf9Discovery.running || vcf9Discovery.running.id !== id) return;
                if (!data.success) throw new Error(data.error || "Discovery failed.");
                if (stage === "operations") {
                    var fleet = data.result.FleetManagement;
                    if (!fleet || !fleet.Fqdn) {
                        var fleetName = formEnvironmentType === "VCF9.1" ? "management VSP" : "Fleet Manager";
                        throw new Error("VCF Operations did not identify a " + fleetName + ". Check its inventory, then try again.");
                    }
                    var oldFqdns = (formEndpointState.sddc_manager || []).map(function (item) { return item.fqdn.toLowerCase(); }).filter(Boolean);
                    formEndpointState = vcf9OperationsEndpointState(formEndpointState, data.result, formEnvironmentType);
                    formVcf9Products = [];
                    var newFqdns = formEndpointState.sddc_manager.map(function (item) { return item.fqdn.toLowerCase(); });
                    var missing = oldFqdns.filter(function (fqdn) { return newFqdns.indexOf(fqdn) === -1; });
                    vcf9Discovery.operations = true;
                    vcf9Discovery.fleet = false;
                    vcf9Discovery.messages.operations = (data.result.OpsVersion || "VCF Operations") + " · " +
                        data.result.SddcManagers.length + " SDDC Manager" + (data.result.SddcManagers.length === 1 ? "" : "s") + " found" +
                        " · " + (formEnvironmentType === "VCF9.1" ? "Management VSP: " : "Fleet Manager: ") + fleet.Fqdn + ". " +
                        (missing.length ? "Previously saved endpoints missing: " + missing.join(", ") + ". " : "") +
                        (data.result.Warnings || []).join(" ");
                } else {
                    var savedAutomation = (formEndpointState.vcf_automation || [])[0];
                    formEndpointState = vcf9FleetEndpointState(formEndpointState, data.result);
                    if (formEnvironmentType === "VCF9.1") entry.username = data.result.FleetManagement.Username;
                    formVcf9Products = (data.result.Products || []).map(function (product) {
                        return { id: product.Id || "", name: product.Name || "", fqdn: product.Fqdn || "",
                            version: product.Version || "", address: product.Address || "",
                            environmentId: product.EnvironmentId || "", environmentStatus: product.EnvironmentStatus || "",
                            componentId: product.ComponentId, componentType: product.ComponentType };
                    });
                    vcf9Discovery.fleet = true;
                    vcf9Discovery.fleetRefreshPending = false;
                    vcf9Discovery.messages.fleet = vcf9FleetComponentSummary(data.result.Products, "Discovered", formEndpointState);
                    if (!data.result.AutomationFqdn && savedAutomation && savedAutomation.fqdn) {
                        vcf9Discovery.messages.fleet += " Automation was not found; the existing FQDN is retained for review.";
                    }
                    if (data.result.Warnings && data.result.Warnings.length) {
                        vcf9Discovery.messages.fleet += " " + data.result.Warnings.join(" ");
                    }
                }
                vcf9Discovery.passwords[stage] = "";
                setEnvironmentFormError(null);
            }).catch(function (error) {
                if (vcf9Discovery.running && vcf9Discovery.running.id === id && error.name !== "AbortError") {
                    vcf9Discovery.errors[stage] = error.message;
                }
            }).finally(function () {
                if (!vcf9Discovery.running || vcf9Discovery.running.id !== id) return;
                vcf9Discovery.running = null;
                renderEnvironmentEndpoints();
                updateEnvironmentPrimaryAction();
            });
    }

    function endpointInput(labelText, value, onInput, isFqdn, tooltip, placeholder) {
        var field = VcfUpgradePrecheckUI.el("div", "field");
        var label = document.createElement("label");
        var requiredMarker = / \*$/.test(labelText);
        if (requiredMarker) {
            label.appendChild(document.createTextNode(labelText.slice(0, -2) + " "));
            var marker = VcfUpgradePrecheckUI.el("span", "req-mark");
            marker.textContent = "*";
            label.appendChild(marker);
        } else {
            label.textContent = labelText;
        }
        if (tooltip) {
            var icon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
            icon.tabIndex = 0;
            icon.dataset.tooltip = tooltip;
            VcfUpgradePrecheckUI.setInlineSvg(icon, VcfUpgradePrecheckUI._INFO_ICON);
            label.appendChild(document.createTextNode(" "));
            label.appendChild(icon);
        }
        var input = document.createElement("input");
        associateEnvironmentInput(label, input);
        input.type = "text";
        input.value = value;
        if (placeholder) {
            input.placeholder = placeholder;
        }
        if (isFqdn) {
            input.spellcheck = false;
            input.autocapitalize = "none";
            input.addEventListener("input", VcfUpgradePrecheckUI.validateFqdnInput);
        }
        input.addEventListener("input", function () { onInput(input.value); });
        field.appendChild(label);
        field.appendChild(input);
        return field;
    }

    function discoveredEndpointField(label, value) {
        var field = VcfUpgradePrecheckUI.el("div", "field");
        field.appendChild(VcfUpgradePrecheckUI.el("div", "env-discovered-label", label));
        field.appendChild(VcfUpgradePrecheckUI.el("div", "env-discovered-fqdn", value));
        return field;
    }

    var SSO_DOMAINS_TOOLTIP = "The local SSO domain(s) of this vCenter (not LDAP/AD domains), used to build SSO administrator logins. The default is vsphere.local. Separate multiple domains with commas.";
    var VCENTER_USERNAME_TOOLTIP = "The user must have administrative privileges, but may use either a local or AD/LDAP identity source.";

    function renderVcf9DiscoverySuccess(container, group, stage, entry) {
        var summary = VcfUpgradePrecheckUI.el("div", "env-discovery-summary");
        summary.setAttribute("role", "status");
        var header = VcfUpgradePrecheckUI.el("div", "env-discovery-header");
        header.appendChild(VcfUpgradePrecheckUI.el("strong", "env-discovery-title", "✓ Connection verified"));
        if (stage !== "fleet" || VcfUpgradePrecheckUI.editingEnvironmentId) {
            var editButton = VcfUpgradePrecheckUI.el("button", "secondary env-discovery-edit",
                stage === "fleet" ? "Rediscover appliances" : "Edit connection");
            editButton.type = "button";
            editButton.addEventListener("click", function () {
                if (stage === "fleet") {
                    vcf9Discovery.fleetRefreshPending = true;
                    vcf9Discovery.savedFleetEntry = Object.assign({}, entry);
                }
                invalidateVcf9Stage(stage, group);
                renderEnvironmentEndpoints();
                document.getElementById("env-discovery-" + stage).focus();
            });
            header.appendChild(editButton);
        }
        summary.appendChild(header);
        summary.appendChild(VcfUpgradePrecheckUI.el("div", "env-discovery-connection",
            entry.fqdn + " · " + entry.username));
        summary.appendChild(VcfUpgradePrecheckUI.el("div", "env-discovery-result",
            vcf9Discovery.messages[stage] || "Saved discovery is ready for review."));
        group.appendChild(summary);
        container.appendChild(group);
    }

    function renderEndpointEntry(field, entry, index, entries, group, fqdnLabel, marker) {
        var row = VcfUpgradePrecheckUI.el("div", "launcher-row integration-endpoint-row");
        var isVCenter = field.role === "vcenter";
        var isDiscoveredSddc = isVcfFleetEnvironment(formEnvironmentType) && field.role === "sddc_manager";
        var isDiscoveredAutomation = isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_automation" && !!entry.fqdn;
        var isDiscoveredNetworks = isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_ops_for_networks";
        var isDiscoveredFleet = formEnvironmentType === "VCF9" && field.role === "fleet_management";
        var isManagementVsp = formEnvironmentType === "VCF9.1" && field.role === "fleet_management";
        if (isDiscoveredSddc) {
            var sddcLabel = "SDDC Manager FQDN" + (entry.instanceName ? " (" + entry.instanceName + ")" : "");
            row.appendChild(discoveredEndpointField(sddcLabel, entry.fqdn));
        } else if (isDiscoveredFleet || isDiscoveredAutomation || isDiscoveredNetworks || isManagementVsp) {
            row.appendChild(discoveredEndpointField(fqdnLabel, entry.fqdn));
        } else {
            row.appendChild(endpointInput(fqdnLabel + marker, entry.fqdn, function (value) {
                entry.fqdn = value;
                if (isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_ops") invalidateVcf9Stage("operations", group);
            }, true, null,
                isVCenter ? "e.g. vcenter.example.com" : field.role === "vcf_ops" ? "e.g. vcfops.example.com" : null));
        }
        if (isDiscoveredFleet || isManagementVsp) {
            if (isDiscoveredFleet) entry.username = "admin@local";
            row.appendChild(discoveredEndpointField("Username", entry.username));
        } else {
            var usernameField = endpointInput((isVCenter ? "vCenter Username (UPN)" : isDiscoveredAutomation ? "Provider Username" : "Username") + (field.role === "vcf_automation" || isDiscoveredNetworks ? " *" :
                field.ssoDomains || field.role === "vcf_ops" || field.role === "fleet_management" || isDiscoveredSddc ? marker : ""), entry.username, function (value) {
                entry.username = value;
                if (isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_ops") invalidateVcf9Stage("operations", group);
            }, false,
                isVCenter ? VCENTER_USERNAME_TOOLTIP : null,
                isVCenter || isDiscoveredSddc ? "e.g. administrator@vsphere.local" :
                    isDiscoveredAutomation ? "e.g. admin@system" : isDiscoveredNetworks ? "e.g. admin@local" :
                        field.role === "vcf_ops" ? "e.g. admin" : null);
            if (isDiscoveredAutomation) {
                var usernameInput = usernameField.querySelector("input");
                var examples = VcfUpgradePrecheckUI.el("div", "field-hint");
                examples.id = usernameInput.id + "-examples";
                examples.appendChild(VcfUpgradePrecheckUI.el("div", null, "Local account: admin@system"));
                examples.appendChild(VcfUpgradePrecheckUI.el("div", null, "LDAP account: user@domain@system"));
                usernameInput.setAttribute("aria-describedby", examples.id);
                usernameField.appendChild(examples);
            }
            row.appendChild(usernameField);
        }
        if (field.ssoDomains) {
            row.appendChild(endpointInput("Local vSphere SSO Domain(s)" + marker, entry.ssoDomainsText, function (value) { entry.ssoDomainsText = value; }, false, SSO_DOMAINS_TOOLTIP));
        }
        if (field.list && entries.length > 1 && !isDiscoveredSddc && !isDiscoveredNetworks) {
            var removeButton = document.createElement("button");
            removeButton.type = "button";
            removeButton.className = "danger";
            removeButton.textContent = "Remove";
            removeButton.addEventListener("click", function () {
                entries.splice(index, 1);
                renderEnvironmentEndpoints();
            });
            row.appendChild(removeButton);
        }
        return row;
    }

    function appendVcf9DiscoveryControls(group, field, discoveryFieldsRow) {
        if (isVcfFleetEnvironment(formEnvironmentType) && (field.role === "vcf_ops" || field.role === "fleet_management")) {
            var stage = field.role === "vcf_ops" ? "operations" : "fleet";
            var passwordField = VcfUpgradePrecheckUI.buildPasswordField("env-discovery-" + stage, "Password");
            passwordField.querySelector("label").appendChild(VcfUpgradePrecheckUI.el("span", "req-mark", " *"));
            var passwordInput = passwordField.querySelector("input");
            passwordInput.autocomplete = "new-password";
            passwordInput.value = vcf9Discovery.passwords[stage] || "";
            passwordInput.disabled = !!vcf9Discovery.running;
            passwordInput.addEventListener("input", function () { vcf9Discovery.passwords[stage] = passwordInput.value; });
            if (stage === "operations") discoveryFieldsRow.appendChild(passwordField);
            else group.querySelector(".integration-endpoint-row").appendChild(passwordField);
            if (vcf9Discovery.errors[stage]) {
                var discoveryError = VcfUpgradePrecheckUI.el("div", "env-discovery-error", vcf9Discovery.errors[stage]);
                discoveryError.setAttribute("role", "alert");
                group.appendChild(discoveryError);
            }
            if (stage === "fleet" && vcf9Discovery.fleetRefreshPending && !vcf9Discovery.running) {
                var keepButton = VcfUpgradePrecheckUI.el("button", "secondary env-discovery-keep", "Keep saved inventory");
                keepButton.type = "button";
                keepButton.addEventListener("click", function () {
                    formEndpointState.fleet_management[0] = vcf9Discovery.savedFleetEntry;
                    vcf9Discovery.passwords.fleet = "";
                    vcf9Discovery.fleet = true;
                    vcf9Discovery.fleetRefreshPending = false;
                    vcf9Discovery.errors.fleet = "";
                    renderEnvironmentEndpoints();
                    updateEnvironmentPrimaryAction();
                });
                group.appendChild(keepButton);
            }
        }
    }

    function renderEndpointRole(container, field) {
        var name = VcfUpgradePrecheckUI.environmentRoleDisplayName(field.role, formEnvironmentType);
        var entries = formEndpointState[field.role] || (formEndpointState[field.role] = []);
        var group = VcfUpgradePrecheckUI.el("div", "env-endpoint-role");
        group.dataset.role = field.role;
        if (entries.length === 0) {
            entries.push(blankEndpointEntry());
        }
        if (field.ssoDomains) {
            entries.forEach(function (entry) {
                if (isBlankEndpointEntry(entry)) {
                    entry.ssoDomainsText = DEFAULT_SSO_DOMAIN;
                }
            });
        }
        if (isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_automation" && entries[0].fqdn) {
            var providerHint = VcfUpgradePrecheckUI.el("div", "step-hint");
            providerHint.appendChild(document.createTextNode("Enter the VCF Automation provider username ending in "));
            providerHint.appendChild(VcfUpgradePrecheckUI.el("strong", null, "@system"));
            providerHint.appendChild(document.createTextNode(" to select the provider organization. The password is requested at scan time and is never saved."));
            group.appendChild(providerHint);
        }
        var marker = field.required ? " *" : " (optional)";
        var isVsp = formEnvironmentType === "VCF9.1" && field.role === "fleet_management";
        if (isVsp && !entries[0].fqdn && !entries[0].username) entries[0].username = "admin@vsp.local";
        var fqdnLabel = (isVsp ? "Management VSP" : name) + (field.role === "vcf_ops_for_networks" ? " address" : " FQDN");
        var discoveryFieldsRow = null;
        var discoveryStage = isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_ops" ? "operations"
            : isVcfFleetEnvironment(formEnvironmentType) && field.role === "fleet_management" ? "fleet" : null;
        if (discoveryStage && vcf9Discovery[discoveryStage] && !vcf9Discovery.running) {
            renderVcf9DiscoverySuccess(container, group, discoveryStage, entries[0]);
            return;
        }
        entries.forEach(function (entry, index) {
            var row = renderEndpointEntry(field, entry, index, entries, group, fqdnLabel, marker);
            if (isVcfFleetEnvironment(formEnvironmentType) && field.role === "vcf_ops") discoveryFieldsRow = row;
            group.appendChild(row);
        });
        if (field.list && !(isVcfFleetEnvironment(formEnvironmentType) && ["sddc_manager", "vcf_ops_for_networks"].includes(field.role))) {
            var addButton = document.createElement("button");
            addButton.type = "button";
            addButton.className = "secondary";
            addButton.textContent = "+ Add " + name;
            addButton.addEventListener("click", function () {
                entries.push({ fqdn: "", username: "", ssoDomainsText: "" });
                renderEnvironmentEndpoints();
            });
            group.appendChild(addButton);
        }
        appendVcf9DiscoveryControls(group, field, discoveryFieldsRow);
        container.appendChild(group);
    }

    function renderEnvironmentEndpoints() {
        var container = document.getElementById("env-form-endpoints");
        container.innerHTML = "";
        var typeDefinition = selectedEnvironmentTypeDefinition();
        var flat = !typeDefinition || !!typeDefinition.flatEndpointRole;
        ["env-form-fqdn-field", "env-form-username-field"].forEach(function (id) {
            document.getElementById(id).classList.toggle("hidden", !flat);
        });
        if (flat) {
            return;
        }
        environmentFormEndpointFields().forEach(function (field) {
            renderEndpointRole(container, field);
        });
        applyEndpointStepVisibility();
    }

    function renderEnvironmentTypeHelp() {
        var type = document.getElementById("env-form-type").value;
        var definition = VcfUpgradePrecheckUI.environmentTypes[type];
        var isFleetHealth = type === "VCF9.1";
        document.getElementById("env-form-type-help").textContent = (definition && definition.description) || "";
        document.getElementById("env-intro-heading").textContent = isFleetHealth
            ? "VCF 9.1 health checks." : "Describe the environment you run today.";
        document.getElementById("env-intro-description").textContent = isFleetHealth
            ? "Patch assessment requires a Fleet Lifecycle plan ID." : "Built-in checks assess upgrade readiness.";
    }

    function populateEnvironmentTypeSelect() {
        var select = document.getElementById("env-form-type");
        var options = VcfUpgradePrecheckUI.environmentTypeOptions(VcfUpgradePrecheckUI.environmentTypes);
        if (options.length === 0) {
            return;
        }
        select.innerHTML = "";
        options.forEach(function (option) {
            var element = document.createElement("option");
            element.value = option.key;
            element.textContent = option.disabled ? option.label + " (not yet supported)" : option.label;
            element.disabled = option.disabled;
            select.appendChild(element);
        });
        renderEnvironmentTypeHelp();
    }
    VcfUpgradePrecheckUI.populateEnvironmentTypeSelect = populateEnvironmentTypeSelect;

    document.getElementById("env-form-type").addEventListener("change", function () {
        cancelVcf9Discovery();
        formEnvironmentType = this.value;
        renderEnvironmentTypeHelp();
        vcf9Discovery = { operations: false, fleet: false, fleetRefreshPending: false, running: null,
            passwords: {}, messages: {}, errors: {} };
        formVcf9Products = [];
        var migrationPath = document.getElementById("env-form-migration-path");
        migrationPath.value = "";
        document.getElementById("env-form-migration-path-field").classList.toggle("hidden", formEnvironmentType !== "vSphere");
        formEndpointState = VcfUpgradePrecheckUI.endpointFormStateFromEnvironment(VcfUpgradePrecheckUI.environmentTypes, formEnvironmentType, null);
        renderEnvironmentEndpoints();
        renderEnvironmentStepper();
        updateEnvironmentPrimaryAction();
    });

    var environmentErrorField = null;

    function setEnvironmentFormError(message, field) {
        var errorEl = document.getElementById("env-form-error");
        var nameField = document.getElementById("env-form-name");
        var formActions = document.querySelector("#environment-form-wrap .step-nav");
        var endpointRole = field && field.closest(".env-endpoint-role");
        if (message && endpointRole && !field.getClientRects().length) {
            var stepIndex = environmentSteps().findIndex(function (step) { return step.role === endpointRole.dataset.role; });
            if (stepIndex !== -1) showEnvironmentStep(stepIndex);
        }
        if (environmentErrorField) {
            environmentErrorField.removeAttribute("aria-invalid");
            var descriptions = (environmentErrorField.getAttribute("aria-describedby") || "").split(/\s+/).filter(function (id) {
                return id && id !== "env-form-error";
            }).join(" ");
            if (descriptions) environmentErrorField.setAttribute("aria-describedby", descriptions);
            else environmentErrorField.removeAttribute("aria-describedby");
            environmentErrorField = null;
        }
        if (message && field === nameField) {
            nameField.parentElement.appendChild(errorEl);
        } else {
            formActions.parentElement.insertBefore(errorEl, formActions);
        }
        if (message) {
            errorEl.textContent = message;
            errorEl.style.display = "block";
            if (field && field.getClientRects().length) {
                environmentErrorField = field;
                field.setAttribute("aria-invalid", "true");
                field.setAttribute("aria-describedby", ((field.getAttribute("aria-describedby") || "") + " env-form-error").trim());
                field.focus();
            } else {
                errorEl.focus();
            }
        } else {
            errorEl.textContent = "";
            errorEl.style.display = "none";
        }
    }

    document.getElementById("environment-form-wrap").addEventListener("input", function (event) {
        if (event.target === environmentErrorField) setEnvironmentFormError(null);
    });
    document.getElementById("env-form-migration-path").addEventListener("change", function () {
        if (this === environmentErrorField) setEnvironmentFormError(null);
        renderEnvironmentEndpoints();
        renderEnvironmentStepper();
        updateEnvironmentPrimaryAction();
    });

    var UPGRADE_PATH_SCOPE = {
        Converge: "vCenter, NSX Manager (optional), Aria components (optional)",
        Import: "vCenter, NSX Manager (optional); Aria components are not included"
    };
    var formOriginalIntegrationCount = 0;
    var formExpectedUpdatedAt = null;

    var DEFAULT_NEW_ENVIRONMENT_TYPE = "vSphere";
    var formStep = 0;
    var environmentFormOpener = null;

    function environmentSteps() {
        var typeDefinition = selectedEnvironmentTypeDefinition();
        var steps = [{ panel: 0, label: "Display Name & Type" }];
        if (!typeDefinition || typeDefinition.flatEndpointRole) {
            steps.push({ panel: 1, label: "SDDC Manager" });
        } else {
            environmentFormEndpointFields().forEach(function (field) {
                if (isVcfFleetEnvironment(formEnvironmentType) && ["vcf_automation", "vcf_ops_for_networks"].includes(field.role)) return;
                steps.push({ panel: 1, role: field.role, label: isVcfFleetEnvironment(formEnvironmentType) && field.role === "sddc_manager"
                    ? "SDDC Managers" : VcfUpgradePrecheckUI.environmentRoleDisplayName(field.role, formEnvironmentType), required: field.required });
            });
        }
        var supportsAria = !isVcfFleetEnvironment(formEnvironmentType) && !isVsphereImport();
        if (supportsAria) steps.push({ panel: 2, label: "Aria Components" });
        steps.push({ panel: 3, label: "Review" });
        return steps;
    }

    document.getElementById("env-discovery-cancel").addEventListener("click", function () {
        var running = vcf9Discovery.running;
        if (!running) return;
        vcf9Discovery.errors[running.stage] = "Discovery canceled. Enter the password to try again.";
        cancelVcf9Discovery();
        renderEnvironmentEndpoints();
    });

    function applyEndpointStepVisibility() {
        var step = environmentSteps()[formStep];
        document.querySelectorAll("#env-form-endpoints .env-endpoint-role").forEach(function (group) {
            var role = group.dataset.role;
            var showDiscovered = isVcfFleetEnvironment(formEnvironmentType) && step && step.role === "fleet_management" &&
                vcf9Discovery.fleet && ["vcf_automation", "vcf_ops_for_networks"].includes(role) &&
                (formEndpointState[role] || []).some(function (entry) { return !!entry.fqdn; });
            group.classList.toggle("hidden", !showDiscovered && (!step || step.role !== role));
        });
        var running = vcf9Discovery.running;
        var hint = document.getElementById("env-endpoints-instructions");
        hint.classList.toggle("hidden", !!running);
        document.getElementById("env-discovery-spinner").classList.toggle("hidden", !running);
        document.getElementById("env-discovery-cancel").classList.toggle("hidden", !running);
        var status = document.getElementById("env-discovery-status");
        var message = !running ? "" : running.stage === "operations"
            ? (formEnvironmentType === "VCF9.1" ? "Discovering SDDC Managers and management VSP…" : "Discovering SDDC Managers and Fleet Manager…")
            : "Discovering management appliances…";
        if (status.textContent !== message) status.textContent = message;
        if (running) return;
        if (step && step.role) {
            hint.textContent = isVcfFleetEnvironment(formEnvironmentType) && step.role === "vcf_ops"
                ? (formEnvironmentType === "VCF9.1"
                    ? "Connect to VCF Operations 9.1 to discover your SDDC Managers and management VSP. The password is used once and not saved."
                    : "Connect to VCF Operations to discover your SDDC Managers and Fleet Manager. The password is used once and not saved.")
                : isVcfFleetEnvironment(formEnvironmentType) && step.role === "fleet_management"
                ? (formEnvironmentType === "VCF9.1"
                    ? "Enter the password for the management VSP account shown below to discover appliances through Fleet Lifecycle. The password is used once and not saved."
                    : vcf9Discovery.fleetRefreshPending
                    ? "Enter the Fleet Manager password to refresh appliances. Saved inventory stays until discovery succeeds."
                    : "Connect to the Fleet Manager to discover management appliances. The password is used once and not saved.")
                : isVcfFleetEnvironment(formEnvironmentType) && step.role === "sddc_manager"
                ? "Enter a username for each discovered SDDC Manager. Passwords are requested at scan time and never stored."
                : step.role === "import_destination"
                ? "Optionally enter the destination SDDC Manager FQDN and username to verify the source vCenter VM’s VM_MANAGEMENT port group. Enter the password when you run the scan."
                : step.required
                ? "Enter the " + step.label + " endpoint and username. The password is requested at scan time and never stored."
                : "The " + step.label + " server name and username are optional. To skip " + step.label + ", leave the server name blank.";
        } else {
            hint.textContent = "Enter the SDDC Manager endpoint and username. The password is requested at scan time and never stored.";
        }
    }

    function renderEnvironmentStepper() {
        var stepperEl = document.getElementById("env-form-stepper");
        stepperEl.innerHTML = "";
        var steps = environmentSteps();
        steps.forEach(function (stepInfo, i) {
            var label = stepInfo.label;
            var done = i < formStep;
            var active = i === formStep;
            var stepEl = VcfUpgradePrecheckUI.el("div", "s-step");
            stepEl.dataset.stepIndex = String(i);
            var dot = VcfUpgradePrecheckUI.el("button", done ? "s-dot done" : active ? "s-dot active" : "s-dot", done ? "\u2713" : String(i + 1));
            dot.type = "button";
            dot.disabled = !done;
            dot.setAttribute("aria-label", label + (active ? ", current step" : done ? ", completed step" : ", upcoming step"));
            if (active) dot.setAttribute("aria-current", "step");
            stepEl.appendChild(dot);
            stepEl.appendChild(VcfUpgradePrecheckUI.el("div", active ? "s-label active" : "s-label", label));
            stepperEl.appendChild(stepEl);
            if (i < steps.length - 1) {
                var connector = VcfUpgradePrecheckUI.el("div", "s-connector");
                connector.appendChild(VcfUpgradePrecheckUI.el("div", done ? "s-line done" : "s-line"));
                stepperEl.appendChild(connector);
            }
            if (done) {
                dot.addEventListener("click", function () { showEnvironmentStep(i); });
            }
        });
    }

    function environmentReviewRows() {
        var rows = [["Display Name", document.getElementById("env-form-name").value.trim()]];
        var typeDefinition = selectedEnvironmentTypeDefinition();
        rows.push(["Type", (typeDefinition && typeDefinition.label) || formEnvironmentType]);
        if (isVcfFleetEnvironment(formEnvironmentType)) {
            rows.push(["Guest OS checks", document.getElementById("env-form-root-checks").checked ? "Enabled" : "Disabled"]);
            rows = rows.concat(vcf9ConnectionReviewRows(VcfUpgradePrecheckUI.environmentTypes, formEndpointState, formEnvironmentType));
        }
        if (formEnvironmentType === "vSphere") {
            var reviewPath = document.getElementById("env-form-migration-path").value;
            rows.push(["Upgrade path to VCF 9.1", reviewPath]);
            if (UPGRADE_PATH_SCOPE[reviewPath]) rows.push(["Includes", UPGRADE_PATH_SCOPE[reviewPath]]);
        }
        if (!typeDefinition || typeDefinition.flatEndpointRole) {
            rows.push(["SDDC Manager", document.getElementById("env-form-fqdn").value.trim() +
                " (" + document.getElementById("env-form-username").value.trim() + ")"]);
        } else if (!isVcfFleetEnvironment(formEnvironmentType)) {
            environmentFormEndpointFields().forEach(function (field) {
                var configured = formEndpointState[field.role].filter(function (entry) { return entry.fqdn.trim(); });
                rows.push([VcfUpgradePrecheckUI.environmentRoleDisplayName(field.role), configured.length
                    ? configured.map(function (entry) {
                        var domains = field.ssoDomains ? parseDomainList(entry.ssoDomainsText).join(", ") : "";
                        return entry.fqdn.trim() + (entry.username.trim() ? " (" + entry.username.trim() + ")" : "") +
                            (entry.instanceName ? " · " + entry.instanceName : "") + (domains ? " \u00b7 SSO: " + domains : "");
                    }).join(", ")
                    : "Not configured"]);
            });
        }
        if (!environmentSteps().some(function (entry) { return entry.panel === 2; }) && formIntegrations.length) {
            rows.push(["Aria Components", formIntegrations.length + " configured component(s) will not be saved for Import"]);
        } else if (!isVcfFleetEnvironment(formEnvironmentType) || formIntegrations.length) {
            rows.push(["Aria Components", formIntegrations.length
                ? formIntegrations.map(function (integration) { return integration.type; }).join(", ")
                : "None"]);
        }
        if (isVcfFleetEnvironment(formEnvironmentType)) {
            var reviewEndpoints = {
                vcf_ops: (formEndpointState.vcf_ops || [])[0] || {},
                vcf_automation: (formEndpointState.vcf_automation || [])[0] || {},
                vcf_ops_for_networks: formEndpointState.vcf_ops_for_networks || []
            };
            vcf9FleetComponentReviewRows(formVcf9Products, reviewEndpoints).forEach(function (row) { rows.push(row); });
        }
        if (!isVcfFleetEnvironment(formEnvironmentType)) {
            rows.push(["Guest OS checks", document.getElementById("env-form-root-checks").checked ? "Enabled" : "Disabled"]);
        }
        var sharedVCenter = resolvedAriaSharedVCenter();
        if (formAriaUseEnvVCenter && formAriaVCenterShared && formIntegrations.length && sharedVCenter.fqdn &&
            document.getElementById("env-form-root-checks").checked) {
            rows.push(["Aria Components vCenter", sharedVCenter.fqdn === MANAGEMENT_VCENTER_REFERENCE
                ? "Management vCenter (discovered from SDDC Manager)"
                : sharedVCenter.fqdn + " (" + sharedVCenter.username + ") · same as environment"]);
        }
        return rows;
    }

    function renderEnvironmentReview() {
        var container = document.getElementById("env-form-review");
        container.innerHTML = "";
        var list = VcfUpgradePrecheckUI.el("dl", "env-review");
        container.appendChild(list);
        environmentReviewRows().forEach(function (row) {
            if (isVcfFleetEnvironment(formEnvironmentType) && typeof row[1] !== "string") {
                var section = VcfUpgradePrecheckUI.el("section", "env-review-section");
                section.appendChild(VcfUpgradePrecheckUI.el("h4", null, row[0]));
                if (row[1].description) section.appendChild(VcfUpgradePrecheckUI.el("p", "env-review-description", row[1].description));
                section.appendChild(VcfUpgradePrecheckUI.environmentSummaryTable(row[1].columns, row[1].entries));
                container.appendChild(section);
                return;
            }
            list.appendChild(VcfUpgradePrecheckUI.el("dt", null, row[0]));
            var detail = VcfUpgradePrecheckUI.el("dd");
            if (typeof row[1] === "string") {
                detail.textContent = row[1];
            } else {
                detail.appendChild(VcfUpgradePrecheckUI.environmentSummaryTable(row[1].columns, row[1].entries));
            }
            list.appendChild(detail);
        });
    }

    function focusEnvironmentStep(step) {
        var panel = document.getElementById("env-step-" + step.panel);
        panel.setAttribute("aria-label", step.label);
        panel.focus();
    }

    VcfUpgradePrecheckUI.environmentSetupTarget = function () {
        if (document.getElementById("environments-card").classList.contains("collapsed")) {
            document.getElementById("environments-card-toggle").click();
        }
        return document.getElementById("environment-form-wrap").classList.contains("hidden")
            ? document.getElementById("add-environment-button")
            : document.getElementById("env-step-" + environmentSteps()[formStep].panel);
    };

    function showEnvironmentStep(index, moveFocus) {
        var steps = environmentSteps();
        formStep = index;
        for (var i = 0; i < 4; i++) {
            document.getElementById("env-step-" + i).classList.toggle("hidden", i !== steps[index].panel);
        }
        var last = index === steps.length - 1;
        document.getElementById("env-form-back-button").classList.toggle("hidden", index === 0);
        document.getElementById("env-form-next-button").classList.toggle("hidden", last);
        document.getElementById("env-form-save-button").classList.toggle("hidden", !last);
        updateEnvironmentPrimaryAction();
        applyEndpointStepVisibility();
        renderAriaGuestOsControls();
        if (last) {
            renderEnvironmentReview();
        }
        setEnvironmentFormError(null);
        renderEnvironmentStepper();
        if (moveFocus !== false) focusEnvironmentStep(steps[index]);
    }

    function environmentStepFqdnError(stepInfo) {
        if (stepInfo.panel !== 1) return null;
        var typeDefinition = selectedEnvironmentTypeDefinition();
        if (!typeDefinition || typeDefinition.flatEndpointRole) {
            var flatValue = document.getElementById("env-form-fqdn").value.trim();
            var flatError = flatValue ? VcfUpgradePrecheckUI.fqdnListError([flatValue]) : "";
            return flatError ? "SDDC Manager FQDN: " + flatError : null;
        }
        var roles = [stepInfo.role];
        for (var i = 0; i < roles.length; i++) {
            var entries = formEndpointState[roles[i]] || [];
            for (var j = 0; j < entries.length; j++) {
                var value = (entries[j].fqdn || "").trim();
                var error = value ? VcfUpgradePrecheckUI.fqdnListError([value]) : "";
                if (error) return environmentRoleDisplayName(roles[i]) + ": " + error;
            }
        }
        return null;
    }

    function environmentStepError(stepInfo) {
        if (stepInfo.panel === 0) {
            if (!document.getElementById("env-form-name").value.trim()) return "Display Name is required.";
            if (formEnvironmentType === "vSphere" && !document.getElementById("env-form-migration-path").value) {
                return "Select an upgrade path to VCF 9.1.";
            }
            return null;
        }
        if (stepInfo.panel === 1) {
            var fqdnFormatError = environmentStepFqdnError(stepInfo);
            if (fqdnFormatError) return fqdnFormatError;
            if (isVcfFleetEnvironment(formEnvironmentType) && vcf9Discovery.running) {
                return "Wait for discovery to finish or cancel it before continuing.";
            }
            if (isVcfFleetEnvironment(formEnvironmentType) && stepInfo.role === "vcf_ops" && !vcf9Discovery.operations) {
                return "Authenticate to VCF Operations and discover its endpoints before continuing.";
            }
            if (isVcfFleetEnvironment(formEnvironmentType) && stepInfo.role === "fleet_management" && !vcf9Discovery.fleet) {
                return "Authenticate to " + environmentRoleDisplayName("fleet_management", formEnvironmentType) + " and discover its products before continuing.";
            }
            var typeDefinition = selectedEnvironmentTypeDefinition();
            if (!typeDefinition || typeDefinition.flatEndpointRole) {
                return document.getElementById("env-form-fqdn").value.trim() ? null : "SDDC Manager FQDN is required.";
            }
            var roleState = {};
            roleState[stepInfo.role] = formEndpointState[stepInfo.role];
            var roleTypes = {};
            roleTypes[formEnvironmentType] = {
                endpoints: {}
            };
            roleTypes[formEnvironmentType].endpoints[stepInfo.role] = stepInfo.role === "import_destination"
                ? IMPORT_DESTINATION_FIELD : typeDefinition.endpoints[stepInfo.role];
            if (isVcfFleetEnvironment(formEnvironmentType) && stepInfo.role === "fleet_management") {
                roleState.vcf_automation = formEndpointState.vcf_automation;
                roleTypes[formEnvironmentType].endpoints.vcf_automation = typeDefinition.endpoints.vcf_automation;
                if (typeDefinition.endpoints.vcf_ops_for_networks) {
                    roleState.vcf_ops_for_networks = formEndpointState.vcf_ops_for_networks;
                    roleTypes[formEnvironmentType].endpoints.vcf_ops_for_networks = typeDefinition.endpoints.vcf_ops_for_networks;
                }
            }
            var error = VcfUpgradePrecheckUI.endpointFormError(roleTypes, formEnvironmentType, roleState);
            return error;
        }
        if (stepInfo.panel === 2) {
            var guestOsEnabled = document.getElementById("env-form-root-checks").checked;
            var sharedVCenter = resolvedAriaSharedVCenter();
            return ariaEndpointFieldsError(formIntegrations) ||
                ariaGuestOsVCenterError(guestOsEnabled, formAriaVCenterShared, sharedVCenter.fqdn, sharedVCenter.username, formIntegrations) ||
                (ariaProxyVCenterErrorField() || {}).validationMessage ||
                ariaGuestOsVmNamesError(guestOsEnabled, formIntegrations) ||
                ariaCertificateFqdnsError(formIntegrations);
        }
        return null;
    }

    function endpointErrorField(stepInfo) {
        if (isVcfFleetEnvironment(formEnvironmentType) && stepInfo.role === "fleet_management") {
            var automation = (formEndpointState.vcf_automation || [])[0];
            if (automation && automation.fqdn && !/^.+@system$/i.test(automation.username.trim())) {
                return document.querySelector('.env-endpoint-role[data-role="vcf_automation"] input');
            }
            var index = (formEndpointState.vcf_ops_for_networks || []).findIndex(function (entry) { return entry.fqdn && !entry.username.trim(); });
            if (index !== -1) {
                return document.querySelectorAll('.env-endpoint-role[data-role="vcf_ops_for_networks"] input')[index];
            }
        }
        var group = document.querySelector('#env-form-endpoints .env-endpoint-role[data-role="' + stepInfo.role + '"]');
        if (!group) return null;
        var rows = group.querySelectorAll(".integration-endpoint-row");
        var entries = formEndpointState[stepInfo.role] || [];
        for (var i = 0; i < entries.length; i++) {
            var entry = entries[i];
            if (isBlankEndpointEntry(entry)) continue;
            var inputs = rows[i].querySelectorAll("input");
            var isDiscoveredSddc = isVcfFleetEnvironment(formEnvironmentType) && stepInfo.role === "sddc_manager";
            if (!entry.fqdn.trim()) return inputs[0];
            if (stepInfo.role !== "vcf_automation" && !entry.username.trim()) return inputs[isDiscoveredSddc ? 0 : 1];
            if (stepInfo.role === "vcenter" && !parseDomainList(entry.ssoDomainsText).length) return inputs[2];
        }
        return rows.length ? rows[0].querySelector("input") : null;
    }

    function integrationErrorField() {
        var cards = document.querySelectorAll("#env-form-integrations-list > .env-row");
        for (var i = 0; i < formIntegrations.length; i++) {
            var endpoints = formIntegrations[i].endpoints || [];
            var rows = cards[i].querySelectorAll(".integration-endpoint-row");
            for (var j = 0; j < endpoints.length; j++) {
                var inputs = rows[j].querySelectorAll("input");
                if (!String(endpoints[j].name || "").trim()) return inputs[0];
                if (!String(endpoints[j].fqdn || "").trim()) return inputs[1];
                if (!String(endpoints[j].username || "").trim()) return inputs[2];
            }
        }
        return null;
    }

    function ariaVCenterErrorField() {
        if (formAriaVCenterShared) {
            var source = formAriaUseEnvVCenter ? ariaEnvironmentVCenterSource(formEnvironmentType, formEndpointState) : null;
            if (source && source.fqdn && !source.username) {
                return document.querySelectorAll('#env-form-endpoints .env-endpoint-role[data-role="vcenter"] input')[1];
            }
            var shared = document.querySelectorAll("#env-form-aria-guestos-controls .integration-endpoint-row input");
            if (shared.length) return !formAriaVCenterFqdn.trim() ? shared[0] : shared[1];
            return document.querySelector("#env-form-aria-guestos-controls input[type=radio]");
        }
        var cards = document.querySelectorAll("#env-form-integrations-list > .env-row");
        for (var i = 0; i < formIntegrations.length; i++) {
            var endpoints = formIntegrations[i].endpoints || [];
            var rows = cards[i].querySelectorAll(".integration-endpoint-row");
            for (var j = 0; j < endpoints.length; j++) {
                var inputs = rows[j].querySelectorAll("input");
                if (!String(endpoints[j].vCenterFqdn || "").trim()) return inputs[inputs.length - 2];
                if (!String(endpoints[j].vCenterUsername || "").trim()) return inputs[inputs.length - 1];
            }
        }
        return null;
    }

    function ariaCertificateFqdnsError(integrations) {
        for (var i = 0; i < (integrations || []).length; i++) {
            var endpoints = integrations[i].endpoints || [];
            for (var j = 0; j < endpoints.length; j++) {
                var error = VcfUpgradePrecheckUI.fqdnListError(endpoints[j].certificateFqdns || []);
                if (error) return (endpoints[j].name || integrations[i].type) + ": " + error;
            }
        }
        return "";
    }

    function certificateFqdnsErrorField() {
        var inputs = document.querySelectorAll("#env-form-integrations-list [data-certificate-fqdns]");
        for (var i = 0; i < inputs.length; i++) {
            if (inputs[i].classList.contains("field-input-invalid")) return inputs[i];
        }
        return null;
    }

    function vmNamesErrorField() {
        var cards = document.querySelectorAll("#env-form-integrations-list > .env-row");
        for (var i = 0; i < formIntegrations.length; i++) {
            var endpoints = formIntegrations[i].endpoints || [];
            var rows = cards[i].querySelectorAll(".integration-endpoint-row");
            for (var j = 0; j < endpoints.length; j++) {
                var rules = VM_NAME_COUNT_RULES[formIntegrations[i].type] || [];
                for (var k = 0; k < rules.length; k++) {
                    if (vmNameFieldError(rules[k], vmNamesForTier(endpoints[j], rules[k]))) {
                        return rows[j].querySelector('[data-vm-tier="' + rules[k].key + '"]');
                    }
                }
            }
        }
        return null;
    }

    function ariaProxyVCenterErrorField() {
        var rows = document.querySelectorAll("#env-form-integrations-list .integration-endpoint-row");
        var shared = resolvedAriaSharedVCenter();
        var rowIndex = 0;
        for (var integration of formIntegrations) {
            for (var endpoint of integration.endpoints || []) {
                var inputs = rows[rowIndex++].querySelectorAll("[data-proxy-vcenter]");
                var groups = endpoint.proxyVCenterGroups || [];
                for (var index = 0; index < groups.length; index++) {
                    var fqdn = proxyVCenterKey(groups[index].vCenterFqdn);
                    var error = proxyVCenterError(groups[index], groups, formAriaVCenterShared ? shared.fqdn : endpoint.vCenterFqdn) ||
                        VcfUpgradePrecheckUI.fqdnListError([fqdn]);
                    inputs[index].setCustomValidity(error);
                    if (error) return inputs[index];
                }
            }
        }
        return null;
    }

    function environmentErrorFieldForStep(stepInfo) {
        if (stepInfo.panel === 0) return document.getElementById("env-form-name").value.trim()
            ? document.getElementById("env-form-migration-path") : document.getElementById("env-form-name");
        if (stepInfo.panel === 1) {
            var typeDefinition = selectedEnvironmentTypeDefinition();
            return !typeDefinition || typeDefinition.flatEndpointRole
                ? document.getElementById("env-form-fqdn") : endpointErrorField(stepInfo);
        }
        if (ariaEndpointFieldsError(formIntegrations)) return integrationErrorField();
        var guestOsEnabled = document.getElementById("env-form-root-checks").checked;
        var sharedVCenter = resolvedAriaSharedVCenter();
        if (ariaGuestOsVCenterError(guestOsEnabled, formAriaVCenterShared, sharedVCenter.fqdn, sharedVCenter.username, formIntegrations)) {
            return ariaVCenterErrorField();
        }
        return ariaProxyVCenterErrorField() || vmNamesErrorField() || certificateFqdnsErrorField();
    }

    function advanceEnvironmentStep() {
        var stepInfo = environmentSteps()[formStep];
        if (stepInfo.panel === 2) revealIntegrationValidation();
        var fqdnError = environmentStepFqdnError(stepInfo);
        if (fqdnError) {
            setEnvironmentFormError(fqdnError, environmentErrorFieldForStep(stepInfo));
            return;
        }
        if (isVcfFleetEnvironment(formEnvironmentType) && stepInfo.panel === 1) {
            var stage = stepInfo.role === "vcf_ops" ? "operations" : stepInfo.role === "fleet_management" ? "fleet" : null;
            if (stage && !vcf9Discovery[stage]) {
                discoverVcf9Stage(stage, document.getElementById("env-discovery-" + stage));
                return;
            }
        }
        var error = environmentStepError(stepInfo);
        if (error) {
            setEnvironmentFormError(error, environmentErrorFieldForStep(stepInfo));
            return;
        }
        showEnvironmentStep(formStep + 1);
    }

    document.getElementById("env-form-next-button").addEventListener("click", advanceEnvironmentStep);
    document.getElementById("env-form-back-button").addEventListener("click", function () {
        cancelVcf9Discovery();
        showEnvironmentStep(formStep - 1);
    });

    function defaultNewEnvironmentType() {
        var preferred = VcfUpgradePrecheckUI.environmentTypes[DEFAULT_NEW_ENVIRONMENT_TYPE];
        return preferred && preferred.supported ? DEFAULT_NEW_ENVIRONMENT_TYPE : "VCF5";
    }

    function openEnvironmentForm(environment, opener) {
        var form = document.getElementById("environment-form-wrap");
        if (!form.classList.contains("hidden")) {
            if (opener) focusEnvironmentStep(environmentSteps()[formStep]);
            return;
        }
        environmentFormOpener = opener || null;
        integrationValidationAttempted = false;
        integrationFieldVisits = new WeakMap();
        sharedAriaFieldOwner = {};
        cancelVcf9Discovery();
        VcfUpgradePrecheckUI.editingEnvironmentId = environment ? environment.id : null;
        formExpectedUpdatedAt = environment ? environment.updatedAt ?? null : null;
        document.getElementById("environment-form-title").textContent = environment ? "Edit Environment" : "Add Environment";
        document.getElementById("env-form-id").value = environment ? environment.id : "";
        document.getElementById("env-form-name").value = environment ? environment.name : "";
        document.getElementById("env-form-fqdn").value = environment ? environment.sddcManagerFqdn || "" : "";
        document.getElementById("env-form-username").value = environment ? environment.sddcManagerUser || "" : "";
        populateEnvironmentTypeSelect();
        formEnvironmentType = environment ? environment.environmentType || "VCF5" : defaultNewEnvironmentType();
        vcf9Discovery = { operations: !!environment && isVcfFleetEnvironment(formEnvironmentType),
            fleet: !!environment && isVcfFleetEnvironment(formEnvironmentType), fleetRefreshPending: false,
            running: null, passwords: {}, messages: {}, errors: {} };
        var typeSelect = document.getElementById("env-form-type");
        typeSelect.value = formEnvironmentType;
        typeSelect.disabled = !!environment;
        renderEnvironmentTypeHelp();
        document.getElementById("env-form-migration-path-field").classList.toggle("hidden", formEnvironmentType !== "vSphere");
        document.getElementById("env-form-migration-path").value = environment && environment.migrationPath || "";
        formEndpointState = VcfUpgradePrecheckUI.endpointFormStateFromEnvironment(
            VcfUpgradePrecheckUI.environmentTypes, formEnvironmentType, environment ? environment.endpoints : null);
        if (environment && environment.importDestination) {
            formEndpointState.import_destination = [Object.assign(blankEndpointEntry(), environment.importDestination)];
        }
        formVcf9Products = environment && environment.discoveredProducts ? JSON.parse(JSON.stringify(environment.discoveredProducts)) : [];
        if (environment && isVcfFleetEnvironment(formEnvironmentType)) {
            var managers = (formEndpointState.sddc_manager || []).filter(function (item) { return item.fqdn.trim(); });
            vcf9Discovery.messages.operations = "VCF Operations: " + (formEndpointState.vcf_ops[0] || {}).fqdn + " · " +
                managers.length + " SDDC Manager" + (managers.length === 1 ? "" : "s") + " · " +
                environmentRoleDisplayName("fleet_management", formEnvironmentType) + ": " + (formEndpointState.fleet_management[0] || {}).fqdn;
            vcf9Discovery.messages.fleet = vcf9FleetComponentSummary(formVcf9Products, "Saved", formEndpointState);
        }
        renderEnvironmentEndpoints();
        document.getElementById("env-form-root-checks").checked = environment ? !!environment.enableRootCredentialChecks : true;
        formIntegrations = environment && environment.integrations ? JSON.parse(JSON.stringify(environment.integrations)) : [];
        formOriginalIntegrationCount = formIntegrations.length;
        formIntegrations.forEach(function (integration) {
            (integration.endpoints || []).forEach(function (endpoint) {
                var rules = VM_NAME_COUNT_RULES[integration.type] || [];
                if (rules.length && !rules.some(function (rule) { return Object.prototype.hasOwnProperty.call(endpoint, rule.key); })) {
                    endpoint[rules[0].key] = endpoint.vmNames || [];
                }
                rules.forEach(function (rule) {
                    if (endpoint[rule.key] === undefined) endpoint[rule.key] = rule.optional ? null : [];
                });
                syncVmNames(integration.type, endpoint);
            });
            if (integration.sharedCredentials) {
                integration.endpoints.forEach(function (endpoint) {
                    if (!endpoint.username) endpoint.username = integration.username || "";
                });
            }
            delete integration.sharedCredentials;
            delete integration.username;
        });

        var ariaSourceIntegration = formIntegrations.filter(function (integration) { return integration.enableGuestOsChecks; })[0];
        formAriaVCenterShared = ariaSourceIntegration ? ariaSourceIntegration.ariaVCenterSharedAcrossEndpoints !== false : true;
        formAriaVCenterFqdn = (ariaSourceIntegration && ariaSourceIntegration.ariaVCenterFqdn) || "";
        formAriaVCenterUsername = (ariaSourceIntegration && ariaSourceIntegration.ariaVCenterUsername) || "";
        formAriaUseEnvVCenter = !environment || (formAriaVCenterShared && ariaSharedVCenterMatchesSource(
            ariaEnvironmentVCenterSource(formEnvironmentType, formEndpointState), formAriaVCenterFqdn, formAriaVCenterUsername));

        renderAriaGuestOsControls();
        renderIntegrationsEditor();
        setEnvironmentFormError(null);
        Array.from(document.querySelectorAll(".env-edit-btn")).forEach(function (btn) {
            btn.disabled = true;
        });
        form.classList.remove("hidden");
        if (VcfUpgradePrecheckUI.environments.length) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice("environment-draft-prerequisite", "Environment draft open",
                "Save or cancel the open draft to edit an environment.", "Go to open draft", function () {
                    return document.getElementById("env-step-" + environmentSteps()[formStep].panel);
                });
        }
        showEnvironmentStep(0, !!opener);
    }

    function closeEnvironmentForm() {
        cancelVcf9Discovery();
        vcf9Discovery.passwords = {};
        VcfUpgradePrecheckUI.editingEnvironmentId = null;
        formIntegrations = [];
        Array.from(document.querySelectorAll(".env-edit-btn")).forEach(function (btn) {
            btn.disabled = false;
        });
        document.getElementById("environment-form-wrap").classList.add("hidden");
        VcfUpgradePrecheckUI.setPrerequisiteNotice("environment-draft-prerequisite");
        if (environmentFormOpener) {
            var target = document.getElementById(environmentFormOpener.id) || document.getElementById("add-environment-button");
            environmentFormOpener = null;
            target.focus();
        }
    }

    function setEnvironmentFormSaving(saving) {
        var saveButton = document.getElementById("env-form-save-button");
        saveButton.textContent = saving ? "Saving..." : "Save";
        ["env-form-save-button", "env-form-back-button", "env-form-cancel-button"].forEach(function (id) {
            document.getElementById(id).disabled = saving;
        });
    }

    document.getElementById("add-environment-button").addEventListener("click", function () { openEnvironmentForm(null, this); });
    document.getElementById("env-form-cancel-button").addEventListener("click", closeEnvironmentForm);

    document.getElementById("env-form-save-button").addEventListener("click", function () {
        var guestOsEnabled = document.getElementById("env-form-root-checks").checked;

        var steps = environmentSteps();
        for (var step = 0; step < steps.length - 1; step++) {
            var stepError = environmentStepError(steps[step]);
            if (stepError) {
                if (steps[step].panel === 2) revealIntegrationValidation();
                showEnvironmentStep(step);
                setEnvironmentFormError(stepError, environmentErrorFieldForStep(steps[step]));
                return;
            }
        }

        var includesAria = steps.some(function (entry) { return entry.panel === 2; });
        if (!includesAria && VcfUpgradePrecheckUI.editingEnvironmentId && formOriginalIntegrationCount > 0 &&
            !window.confirm("Import does not include Aria components. Saving will remove this environment's " +
                formOriginalIntegrationCount + " saved Aria component(s). Continue?")) {
            return;
        }

        var sharedVCenter = resolvedAriaSharedVCenter();
        formIntegrations.forEach(function (integration) {
            integration.enableGuestOsChecks = guestOsEnabled;
            integration.ariaVCenterSharedAcrossEndpoints = formAriaVCenterShared;
            integration.ariaVCenterFqdn = sharedVCenter.fqdn;
            integration.ariaVCenterUsername = sharedVCenter.username;
            (integration.endpoints || []).forEach(function (endpoint) {
                (endpoint.proxyVCenterGroups || []).forEach(function (group) {
                    group.vCenterFqdn = proxyVCenterKey(group.vCenterFqdn);
                    group.vCenterUsername = group.vCenterUsername.trim();
                });
            });
        });

        var body = {
            name: document.getElementById("env-form-name").value.trim(),
            environmentType: formEnvironmentType,
            enableRootCredentialChecks: guestOsEnabled,
            integrations: includesAria ? formIntegrations : []
        };
        if (formEnvironmentType === "vSphere") {
            body.migrationPath = document.getElementById("env-form-migration-path").value;
        }
        if (isVsphereImport()) {
            var destination = formEndpointState.import_destination[0];
            body.importDestination = isBlankEndpointEntry(destination) ? null : {
                fqdn: destination.fqdn.trim(), username: destination.username.trim()
            };
        }
        var typeDefinition = selectedEnvironmentTypeDefinition();
        if (!typeDefinition || typeDefinition.flatEndpointRole) {
            body.sddcManagerFqdn = document.getElementById("env-form-fqdn").value.trim();
            body.sddcManagerUser = document.getElementById("env-form-username").value.trim();
        } else {
            body.endpoints = VcfUpgradePrecheckUI.endpointsFromFormState(VcfUpgradePrecheckUI.environmentTypes, formEnvironmentType, formEndpointState);
        }
        if (isVcfFleetEnvironment(formEnvironmentType)) body.discoveredProducts = formVcf9Products;
        if (VcfUpgradePrecheckUI.editingEnvironmentId) body.expectedUpdatedAt = formExpectedUpdatedAt;

        var request = VcfUpgradePrecheckUI.editingEnvironmentId
            ? VcfUpgradePrecheckUI.postJson("/api/environments/" + VcfUpgradePrecheckUI.editingEnvironmentId, body, "PUT")
            : VcfUpgradePrecheckUI.postJson("/api/environments", body, "POST");

        setEnvironmentFormSaving(true);
        var isFirstEnvironment = VcfUpgradePrecheckUI.environments.length === 0;
        request.then(function () {
            closeEnvironmentForm();
            return VcfUpgradePrecheckUI.loadEnvironments();
        }).then(function () {
            if (isFirstEnvironment) VcfUpgradePrecheckUI.completeFirstEnvironmentSetup();
        }).catch(function (err) {
            if (/already uses this name/i.test(err.message)) {
                showEnvironmentStep(0);
                setEnvironmentFormError(err.message, document.getElementById("env-form-name"));
            } else {
                setEnvironmentFormError(err.message);
            }
            if (err.status === 409) return VcfUpgradePrecheckUI.loadEnvironments().catch(function () {});
        }).then(function () {
            setEnvironmentFormSaving(false);
        });
    });

    function deleteEnvironment(environment) {
        if (!window.confirm("Delete environment \"" + environment.name + "\"? This removes its saved configuration only. Reports, logs, lookup files, downloads, and backups are retained.")) return;
        VcfUpgradePrecheckUI.deleteJson("/api/environments/" + environment.id).then(function () {
            if (VcfUpgradePrecheckUI.editingEnvironmentId === environment.id) closeEnvironmentForm();
            VcfUpgradePrecheckUI.loadEnvironments();
        }).catch(function (err) {
            window.alert("Could not delete environment: " + err.message);
        });
    }

    VcfUpgradePrecheckUI.openEnvironmentForm = openEnvironmentForm;
    VcfUpgradePrecheckUI.closeEnvironmentForm = closeEnvironmentForm;
    VcfUpgradePrecheckUI.deleteEnvironment = deleteEnvironment;

})();
