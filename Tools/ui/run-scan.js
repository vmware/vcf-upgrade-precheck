"use strict";

(function () {
    // ---- Run Scan: environment checkboxes + per-environment credential fields ----

    VcfUpgradePrecheckUI.buildLastScanBadges = function (lastScan) {
        if (!lastScan) return null;
        var completed = new Date(lastScan.completedAt);
        if (isNaN(completed.getTime())) return null;
        var wrapper = VcfUpgradePrecheckUI.el("div", "env-scan-badges");
        var dateBadge = VcfUpgradePrecheckUI.el("span", "env-scan-date-badge",
            "Last scanned: " + completed.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit", timeZoneName: "short" }));
        dateBadge.title = completed.toLocaleString();
        var allPassed = lastScan.pass === lastScan.total;
        var resultBadge = VcfUpgradePrecheckUI.el("span", allPassed ? "env-scan-ok-badge" : "env-scan-fail-badge",
            (allPassed ? "\u2713 " : "\u26A0 ") + lastScan.passPercent + "% checks passed");
        var skippedNote = lastScan.skipped > 0 ? " (" + lastScan.skipped + " skipped " + (lastScan.skipped === 1 ? "check" : "checks") + " not counted)" : "";
        resultBadge.title = lastScan.pass + " of " + lastScan.total + " checks passed" + skippedNote;
        wrapper.appendChild(dateBadge);
        wrapper.appendChild(resultBadge);
        var breakdown = VcfUpgradePrecheckUI.el("details", "env-scan-breakdown");
        breakdown.appendChild(VcfUpgradePrecheckUI.el("summary", null, lastScan.total + " checks performed"));
        var counts = VcfUpgradePrecheckUI.el("div", "env-scan-counts");
        [
            { status: "pass", label: "pass", className: "env-scan-pass-count-badge" },
            { status: "warning", label: "warning", className: "env-scan-warning-count-badge" },
            { status: "error", label: "error", className: "env-scan-error-count-badge" },
            { status: "fail", label: "failed", className: "env-scan-fail-count-badge" }
        ].forEach(function (count) {
            counts.appendChild(VcfUpgradePrecheckUI.el("span", count.className,
                (lastScan[count.status] || 0) + " " + count.label));
        });
        breakdown.appendChild(counts);
        wrapper.appendChild(breakdown);
        return wrapper;
    };

    VcfUpgradePrecheckUI.updateLastScanBadges = function (environments) {
        var details = new Map(environments.map(function (environment) { return [environment.id, environment]; }));
        var rows = new Map(Array.from(document.querySelectorAll("#run-scan-environment-list .run-scan-env-row"),
            function (row) { return [row.dataset.environmentId, row]; }));
        VcfUpgradePrecheckUI.environments.forEach(function (environment) {
            var updated = details.get(environment.id);
            var row = rows.get(environment.id);
            if (!updated || updated.name !== environment.name || !row) return;
            environment.lastScan = updated.lastScan;
            var badges = VcfUpgradePrecheckUI.buildLastScanBadges(environment.lastScan);
            if (badges) row.querySelector(".run-scan-env-row-main").after(badges);
        });
    };

    // TEST-EXTRACT-ARIAREUSE-START
    function ariaVCenterMatchesEnvironment(group, runTarget) {
        return runTarget.isVSphere &&
            group.fqdn.trim().replace(/\.$/, "").toLowerCase() === runTarget.fqdn.trim().replace(/\.$/, "").toLowerCase() &&
            group.username.trim().toLowerCase() === runTarget.username.trim().toLowerCase();
    }
    // TEST-EXTRACT-ARIAREUSE-END

    VcfUpgradePrecheckUI.hasSelectedDomainEnvironment = function () {
        return Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"))
            .some(function (checkbox) {
                var environment = VcfUpgradePrecheckUI.environments.filter(function (item) { return item.id === checkbox.value; })[0];
                return environment && ["VCF5", "VCF9", "VCF9.1"].indexOf(environment.environmentType || "VCF5") !== -1;
            });
    };

    VcfUpgradePrecheckUI.updateDomainControlsVisibility = function () {
        var showDomainControls = VcfUpgradePrecheckUI.hasSelectedDomainEnvironment() && !VcfUpgradePrecheckUI.isRunning;
        document.getElementById("domain-field").classList.toggle("hidden", !showDomainControls);
        VcfUpgradePrecheckUI.renderDomainCheckboxes(VcfUpgradePrecheckUI.knownDomains);
        document.getElementById("discover-workload-domains-button").classList.toggle("hidden", !showDomainControls);
    };

    function credentialComponentLabel(type, friendlyName) {
        var name = (friendlyName || "").trim();
        return name ? type + " (" + name + ")" : type;
    }

    function vcf9CredentialEndpoints(environment) {
        var endpoints = environment.endpoints || {};
        return [
            { role: "vcf_ops", label: "VCF Operations", entry: endpoints.vcf_ops },
            { role: "fleet_management", label: environment.environmentType === "VCF9.1" ? "Management VSP" : "VCF Fleet Manager", entry: endpoints.fleet_management }
        ].concat([].concat(endpoints.sddc_manager || []).map(function (entry) {
            return { role: "sddc_manager", label: "SDDC Manager", entry: entry };
        })).concat([].concat(endpoints.vcf_automation || []).filter(function (entry) {
            return entry && entry.fqdn && entry.username;
        }).map(function (entry) {
            return { role: "vcf_automation", label: "VCF Automation", entry: entry };
        })).concat((endpoints.vcf_ops_for_networks || []).map(function (entry) {
            return { role: "vcf_ops_for_networks", label: "VCF Operations for Networks", entry: entry };
        }));
    }

    function appendVcf9CredentialFields(row, environment, saved) {
        var credentialsRow = VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials hidden");
        credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials-heading",
            "Enter passwords for the configured fleet connections"));
        vcf9CredentialEndpoints(environment).forEach(function (connection, index) {
            var endpoint = connection.entry || {};
            var label = credentialComponentLabel(connection.label, endpoint.instanceName || endpoint.name);
            var field = VcfUpgradePrecheckUI.buildComponentPasswordField(
                "rs-vcf9-password-" + environment.id + "-" + index,
                label, endpoint.username || "", endpoint.fqdn
            );
            var input = field.querySelector("input");
            input.classList.add("rs-vcf9-password");
            input.dataset.role = connection.role;
            input.dataset.fqdn = endpoint.fqdn || "";
            var passwordKey = connection.role + "|" + (endpoint.fqdn || "").toLowerCase();
            if (saved && saved.vcf9Passwords && saved.vcf9Passwords[passwordKey]) {
                input.value = saved.vcf9Passwords[passwordKey];
            }
            VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, field);
            if (connection.role === "sddc_manager" && environment.enableRootCredentialChecks === true) {
                var rootField = VcfUpgradePrecheckUI.buildComponentPasswordField(
                    "rs-vcf9-root-" + environment.id + "-" + index,
                    label, "root", endpoint.fqdn
                );
                var rootInput = rootField.querySelector("input");
                rootInput.classList.add("rs-vcf9-root-password");
                rootInput.dataset.fqdn = endpoint.fqdn || "";
                rootInput.placeholder = "Required for GuestOS checks";
                if (saved && saved.vcf9RootPasswords) rootInput.value = saved.vcf9RootPasswords[(endpoint.fqdn || "").toLowerCase()] || "";
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, rootField);
            }
        });
        if (environment.environmentType === "VCF9.1") {
            var planField = VcfUpgradePrecheckUI.el("div", "field");
            var planInput = VcfUpgradePrecheckUI.el("input", "rs-fleet-plan-id");
            planInput.id = "rs-fleet-plan-id-" + environment.id;
            planInput.type = "text";
            planInput.autocomplete = "off";
            planInput.spellcheck = false;
            planInput.value = saved ? saved.fleetPlanId : "";
            var planLabel = VcfUpgradePrecheckUI.el("label", null, "Fleet Lifecycle upgrade plan ID (Optional)");
            planLabel.htmlFor = planInput.id;
            var planHelp = VcfUpgradePrecheckUI.el("small", "field-help",
                "This ID identifies a saved VCF 9.1 patch plan. Required only for VCF 9.1 Fleet Patch Readiness. ");
            var planApiLink = VcfUpgradePrecheckUI.el("a", null, "Get Upgrade Plans API");
            planApiLink.href = "https://developer.broadcom.com/xapis/vcf-fleet-lcm-service-apis/latest/fleet-lcm/v1/upgrade-plans/get/";
            planApiLink.target = "_blank";
            planApiLink.rel = "noopener noreferrer";
            planHelp.append("Copy the plan’s ", VcfUpgradePrecheckUI.el("code", null, "id"),
                " from the Management VSP using the ", planApiLink, ".");
            planHelp.id = planInput.id + "-help";
            planInput.setAttribute("aria-describedby", planHelp.id);
            planField.append(planLabel, planInput, planHelp);
            credentialsRow.appendChild(planField);
        }
        row.appendChild(credentialsRow);
        credentialsRow.addEventListener("input", function (event) {
            VcfUpgradePrecheckUI.clearRejectedCredentialInput(event.target);
            VcfUpgradePrecheckUI.discoveredDomainsSignature = null;
            VcfUpgradePrecheckUI.refreshDiscoverButtonState();
        });
        row.querySelector("input[type=checkbox]").addEventListener("change", function (event) {
            credentialsRow.classList.toggle("hidden", !event.target.checked);
            VcfUpgradePrecheckUI.renderCheckCheckboxes();
            VcfUpgradePrecheckUI.refreshDiscoverButtonState();
            VcfUpgradePrecheckUI.updateDomainControlsVisibility();
            VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
        });
        if (saved) {
            row.querySelector("input[type=checkbox]").checked = true;
            credentialsRow.classList.remove("hidden");
        }
    }

    function ariaPasswordStateKey(input) {
        if (input.dataset.vmName === undefined) return input.id;
        return JSON.stringify([input.id, input.dataset.integrationType, input.dataset.endpointFqdn,
            input.dataset.vCenterFqdn, input.dataset.vmName]);
    }

    function addAriaVCenterReference(input, reference) {
        var references = JSON.parse(input.dataset.ariaVCenterReferences || "[]");
        references.push(reference);
        input.dataset.ariaVCenterReferences = JSON.stringify(references);
    }

    function appendAriaProxyVCenterPasswords(container, environment, runTarget, credentialInputs, reused) {
        (environment.integrations || []).forEach(function (integration, integrationIndex) {
            if (!integration.enableGuestOsChecks) return;
            (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                (endpoint.proxyVCenterGroups || []).forEach(function (group, groupIndex) {
                    var key = ariaVCenterLoginKey(group.vCenterFqdn, group.vCenterUsername);
                    var reference = { integrationIndex: integrationIndex, endpointIndex: endpointIndex, proxyVCenterGroupIndex: groupIndex,
                        vCenterFqdn: group.vCenterFqdn, vCenterUsername: group.vCenterUsername };
                    if (ariaVCenterMatchesEnvironment({ fqdn: group.vCenterFqdn, username: group.vCenterUsername }, runTarget)) {
                        reused.push(reference);
                        return;
                    }
                    var input = credentialInputs.get(key);
                    if (!input) {
                        var label = "Aria Components vCenter (" + group.vCenterFqdn + ")";
                        var field = VcfUpgradePrecheckUI.buildComponentPasswordField(
                            "rs-proxy-vcenter-" + environment.id + "-" + encodeURIComponent(key),
                            "Aria Components vCenter", group.vCenterUsername, group.vCenterFqdn);
                        input = field.querySelector("input");
                        input.classList.add("rs-aria-vcenter-user-password");
                        input.dataset.label = label;
                        credentialInputs.set(key, input);
                        VcfUpgradePrecheckUI.appendComponentPasswordField(container, field);
                    }
                    addAriaVCenterReference(input, reference);
                });
            });
        });
    }

    function ariaVCenterLoginKey(fqdn, username) {
        return JSON.stringify([(fqdn || "").trim().replace(/\.$/, "").toLowerCase(), (username || "").trim().toLowerCase()]);
    }

    function appendImportDestinationPassword(container, environment, previous) {
        var destination = environment.importDestination;
        var field = VcfUpgradePrecheckUI.buildComponentPasswordField("rs-import-sddc-password-" + environment.id,
            "Destination SDDC Manager", destination.username, destination.fqdn);
        field.querySelector("label").append(" · optional");
        var input = field.querySelector("input");
        input.classList.add("rs-import-sddc-password");
        input.dataset.fqdn = destination.fqdn;
        input.dataset.username = destination.username;
        if (previous && previous.importDestination.fqdn === destination.fqdn &&
            previous.importDestination.username === destination.username) {
            input.value = previous.importSddcManagerPassword;
        }
        VcfUpgradePrecheckUI.appendComponentPasswordField(container, field);
        field.closest(".component-group").classList.add("run-scan-import-destination", "hidden");
    }

    function importDestinationCredentials(row) {
        var input = row && row.querySelector(".rs-import-sddc-password");
        return input && input.value ? {
            importDestination: { fqdn: input.dataset.fqdn, username: input.dataset.username },
            importSddcManagerPassword: input.value
        } : null;
    }

    VcfUpgradePrecheckUI.withImportDestination = function (items, checkIds, scopes) {
        if (checkIds.indexOf("vcenter_adoption_appliance_placement") === -1) return items;
        var eligible = scopes && new Set(scopes.filter(function (scope) {
            return scope.checks.some(function (check) { return check.id === "vcenter_adoption_appliance_placement"; });
        }).map(function (scope) { return scope.row.dataset.environmentId; }));
        var rows = new Map(Array.from(document.querySelectorAll("#run-scan-environment-list .run-scan-env-row"), function (row) {
            return [row.dataset.environmentId, row];
        }));
        return items.map(function (item) {
            if (eligible && !eligible.has(item.environmentId)) return item;
            var credentials = importDestinationCredentials(rows.get(item.environmentId));
            return credentials ? Object.assign({}, item, credentials) : item;
        });
    };

    VcfUpgradePrecheckUI.renderRunScanEnvironmentList = function () {
        var container = document.getElementById("run-scan-environment-list");
        // Preserve whatever is currently checked/typed across a re-render (e.g. after adding a
        // new environment while others are already selected mid-setup).
        var previousState = {};
        Array.prototype.slice.call(container.querySelectorAll(".run-scan-env-row")).forEach(function (row) {
            var checkbox = row.querySelector("input[type=checkbox]");
            if (!checkbox || !checkbox.checked) return;
            var integrationPasswords = {};
            Array.prototype.slice.call(row.querySelectorAll(".rs-integration-password")).forEach(function (input) {
                integrationPasswords[input.id] = input.value;
            });
            var ariaVCenterPasswords = {};
            Array.prototype.slice.call(row.querySelectorAll(".rs-aria-vcenter-user-password, .rs-aria-vcenter-root-password")).forEach(function (input) {
                ariaVCenterPasswords[ariaPasswordStateKey(input)] = input.value;
            });
            var vcf9Passwords = {};
            Array.prototype.slice.call(row.querySelectorAll(".rs-vcf9-password")).forEach(function (input) {
                vcf9Passwords[input.dataset.role + "|" + input.dataset.fqdn.toLowerCase()] = input.value;
            });
            var vcf9RootPasswords = {};
            Array.prototype.slice.call(row.querySelectorAll(".rs-vcf9-root-password")).forEach(function (input) {
                vcf9RootPasswords[input.dataset.fqdn.toLowerCase()] = input.value;
            });
            previousState[row.dataset.environmentId] = {
                checked: true,
                password: row.querySelector(".rs-password") ? row.querySelector(".rs-password").value : "",
                rootPassword: row.querySelector(".rs-root-password") ? row.querySelector(".rs-root-password").value : "",
                nsxPassword: row.querySelector(".rs-nsx-password") ? row.querySelector(".rs-nsx-password").value : "",
                importDestinationCredentials: importDestinationCredentials(row),
                integrationPasswords: integrationPasswords,
                ariaVCenterPasswords: ariaVCenterPasswords,
                vcf9Passwords: vcf9Passwords,
                vcf9RootPasswords: vcf9RootPasswords,
                fleetPlanId: row.querySelector(".rs-fleet-plan-id")?.value || ""
            };
        });

        var hasEnvironments = VcfUpgradePrecheckUI.environments.length > 0;
        document.getElementById("select-all-envs-button").disabled = !hasEnvironments;
        document.getElementById("clear-envs-button").disabled = !hasEnvironments;
        container.innerHTML = "";
        if (VcfUpgradePrecheckUI.environments.length === 0) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", "checkbox-group-empty", "No environments configured yet. Add one above."));
            VcfUpgradePrecheckUI.refreshDiscoverButtonState();
            return;
        }

        VcfUpgradePrecheckUI.environments.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).forEach(function (environment) {
            var row = VcfUpgradePrecheckUI.el("div", "run-scan-env-row");
            row.dataset.environmentId = environment.id;

            var main = VcfUpgradePrecheckUI.el("div", "run-scan-env-row-main");
            var checkbox = document.createElement("input");
            checkbox.type = "checkbox";
            checkbox.value = environment.id;
            main.appendChild(checkbox);
            main.appendChild(VcfUpgradePrecheckUI.el("span", "env-name", environment.name));
            main.appendChild(VcfUpgradePrecheckUI.environmentTypeBadge(environment));
            row.appendChild(main);

            var scanBadges = VcfUpgradePrecheckUI.buildLastScanBadges(environment.lastScan);
            if (scanBadges) row.appendChild(scanBadges);

            var saved = previousState[environment.id];
            if (["VCF9", "VCF9.1"].indexOf(environment.environmentType) !== -1) {
                appendVcf9CredentialFields(row, environment, saved);
                container.appendChild(row);
                return;
            }

            var runTarget = VcfUpgradePrecheckUI.environmentRunTarget(environment);
            var credentialsRow = VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials hidden");
            var passwordField = VcfUpgradePrecheckUI.buildComponentPasswordField("rs-password-" + environment.id,
                runTarget.componentLabel, runTarget.username, runTarget.fqdn);
            passwordField.querySelector("label").textContent = "Password for " + runTarget.username + " (API/UI)";
            passwordField.querySelector("input").classList.add("rs-password");
            VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, passwordField);
            if (environment.enableRootCredentialChecks || runTarget.isVSphere) {
                var rootField = VcfUpgradePrecheckUI.buildComponentPasswordField("rs-root-password-" + environment.id,
                    runTarget.componentLabel, "root", runTarget.fqdn);
                rootField.querySelector("input").classList.add("rs-root-password");
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, rootField);
            }
            if (runTarget.nsxFqdn) {
                var nsxField = VcfUpgradePrecheckUI.buildComponentPasswordField("rs-nsx-password-" + environment.id,
                    "NSX Manager", runTarget.nsxUsername, runTarget.nsxFqdn);
                nsxField.querySelector("label").textContent = "Password for NSX Manager user " + runTarget.nsxUsername + " (API/UI)";
                nsxField.querySelector("input").classList.add("rs-nsx-password");
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, nsxField);
            }
            if (runTarget.isVSphere && environment.migrationPath === "Import" && environment.importDestination) {
                appendImportDestinationPassword(credentialsRow, environment, saved && saved.importDestinationCredentials);
            }

            if ((environment.integrations || []).length > 0) {
                credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "run-scan-aria-heading", "Enter the password for configured Aria Components"));
            }

            // Aria components sharing one vCenter (the common case) log into the exact same FQDN
            // with the exact same SSO account, so render that connection once above the
            // per-component fields instead of once per integration. Each component's own guestOS
            // root password stays a sibling of its service-account field below, since - unlike the
            // vCenter connection - the appliance being targeted differs per component.
            var sharedAriaVCenterGroups = {};
            var ariaVCenterLoginInputs = new Map();
            var reusedAriaVCenterReferences = [];
            var hasSplitDeployments = (environment.integrations || []).some(function (integration) {
                return integration.enableGuestOsChecks && (integration.endpoints || []).some(function (endpoint) {
                    return (endpoint.proxyVCenterGroups || []).length > 0;
                });
            });
            var unconfiguredAriaVCenterTypes = [];
            var managementSummaryShown = false;
            (environment.integrations || []).forEach(function (integration, integrationIndex) {
                if (!integration.enableGuestOsChecks || !integration.ariaVCenterSharedAcrossEndpoints) return;
                var fqdn = (integration.ariaVCenterFqdn || "").trim();
                var username = (integration.ariaVCenterUsername || "").trim();
                if (fqdn === "@management-vcenter" && environment.environmentType === "VCF5") {
                    if (!managementSummaryShown) {
                        credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count",
                            "Aria GuestOS checks use the management vCenter discovered from SDDC Manager."));
                        managementSummaryShown = true;
                    }
                    return;
                }
                if (!fqdn || !username) {
                    // Saved without a vCenter FQDN/username (an environment created before this field
                    // was required, or edited outside validation) - the backend silently skips this
                    // component's guestOS checks rather than failing the scan, so surface that here
                    // instead of rendering a credential row with nothing to label it.
                    unconfiguredAriaVCenterTypes.push(VcfUpgradePrecheckUI.integrationTypeDisplayName(integration.type));
                    return;
                }
                var groupKey = fqdn + "|" + username;
                if (!sharedAriaVCenterGroups[groupKey]) {
                    sharedAriaVCenterGroups[groupKey] = {
                        fqdn: fqdn,
                        username: username,
                        integrationIndices: []
                    };
                }
                sharedAriaVCenterGroups[groupKey].integrationIndices.push(integrationIndex);
            });
            if (unconfiguredAriaVCenterTypes.length > 0) {
                credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count field-hint-error",
                    "GuestOS checks against the vCenter for " + unconfiguredAriaVCenterTypes.join(", ") +
                    " will be skipped - no vCenter FQDN/username is configured. Edit this environment to add one."));
            }
            var reusedAriaVCenterIndices = [];
            Object.keys(sharedAriaVCenterGroups).forEach(function (groupKey, groupIndex) {
                var group = sharedAriaVCenterGroups[groupKey];
                if (ariaVCenterMatchesEnvironment(group, runTarget)) {
                    reusedAriaVCenterIndices = reusedAriaVCenterIndices.concat(group.integrationIndices);
                    credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "chk-count",
                        "Aria Components vCenter (" + group.fqdn + ") uses the same account as this environment - the vCenter password above is reused."));
                    return;
                }
                var vCenterUserRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                    "rs-integration-aria-vcenter-" + environment.id + "-shared-" + groupIndex + "-user",
                    "Aria Components vCenter", group.username, group.fqdn
                );
                var vCenterUserInput = vCenterUserRow.querySelector("input");
                vCenterUserInput.classList.add("rs-aria-vcenter-user-password");
                vCenterUserInput.dataset.integrationIndices = group.integrationIndices.join(",");
                vCenterUserInput.dataset.label = "Aria Components vCenter (" + group.fqdn + ") user";
                ariaVCenterLoginInputs.set(ariaVCenterLoginKey(group.fqdn, group.username), vCenterUserInput);
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, vCenterUserRow);
            });

            (environment.integrations || []).forEach(function (integration, integrationIndex) {
                var typeLabel = VcfUpgradePrecheckUI.integrationTypeDisplayName(integration.type);

                var guestUsername = integration.type === "AriaOpsForNetworks" ? "support" : "root";

                var shellVmCount = (integration.endpoints || []).reduce(function (count, endpoint) {
                    return count + (endpoint.vmNames || []).length + (endpoint.proxyVCenterGroups || []).reduce(function (total, group) {
                        return total + group.vmNames.length;
                    }, 0);
                }, 0);
                var perApplianceShell = integration.perApplianceShellCredentials === true && shellVmCount > 1;

                function appendRootRow(componentLabel, endpointIndex, fqdns, diagnosticLabel) {
                    if (perApplianceShell) return;
                    var idSuffix = endpointIndex === null ? String(integrationIndex) : integrationIndex + "-" + endpointIndex;
                    var rootRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                        "rs-integration-aria-vcenter-" + environment.id + "-" + idSuffix + "-root",
                        componentLabel,
                        guestUsername, fqdns
                    );
                    var rootInput = rootRow.querySelector("input");
                    rootInput.classList.add("rs-aria-vcenter-root-password");
                    rootInput.dataset.integrationIndices = String(integrationIndex);
                    if (endpointIndex !== null) rootInput.dataset.endpointIndex = endpointIndex;
                    rootInput.dataset.label = diagnosticLabel + " " + guestUsername;
                    VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, rootRow);
                }

                if (integration.sharedCredentials) {
                    var sharedEndpoints = integration.endpoints || [];
                    var sharedFqdns = [...new Set(sharedEndpoints.map(function (endpoint) { return endpoint.fqdn; }))];
                    var sharedLabel = credentialComponentLabel(typeLabel, sharedEndpoints.length === 1 ? sharedEndpoints[0].name : "");
                    var sharedRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                        "rs-integration-password-" + environment.id + "-" + integrationIndex,
                        sharedLabel, integration.username || "", sharedFqdns
                    );
                    var sharedInput = sharedRow.querySelector("input");
                    sharedInput.classList.add("rs-integration-password");
                    sharedInput.dataset.integrationIndex = integrationIndex;
                    sharedInput.dataset.label = typeLabel;
                    VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, sharedRow);
                    if (integration.enableGuestOsChecks) appendRootRow(sharedLabel, null, sharedFqdns, typeLabel);
                } else {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        var componentLabel = credentialComponentLabel(typeLabel, endpoint.name);
                        var endpointRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                            "rs-integration-password-" + environment.id + "-" + integrationIndex + "-" + endpointIndex,
                            componentLabel, endpoint.username || "", endpoint.fqdn
                        );
                        var endpointInput = endpointRow.querySelector("input");
                        endpointInput.classList.add("rs-integration-password");
                        endpointInput.dataset.integrationIndex = integrationIndex;
                        endpointInput.dataset.endpointIndex = endpointIndex;
                        endpointInput.dataset.label = credentialComponentLabel(typeLabel, endpoint.name || endpoint.fqdn);
                        VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, endpointRow);
                        if (integration.enableGuestOsChecks) appendRootRow(componentLabel, endpointIndex, endpoint.fqdn, endpointInput.dataset.label);
                    });
                }

                if (integration.enableGuestOsChecks && perApplianceShell) {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        var defaultVcenter = integration.ariaVCenterSharedAcrossEndpoints !== false ? integration.ariaVCenterFqdn : endpoint.vCenterFqdn;
                        var groups = [{ vCenterFqdn: defaultVcenter, vmNames: endpoint.vmNames || [] }].concat(endpoint.proxyVCenterGroups || []);
                        groups.forEach(function (group, groupIndex) {
                            group.vmNames.forEach(function (vmName, vmIndex) {
                                var hostingLabel = group.vCenterFqdn === "@management-vcenter" ? "management vCenter" : group.vCenterFqdn;
                                var targetLabel = vmName + (groups.length > 1 ? " (" + hostingLabel + ")" : "");
                                var field = VcfUpgradePrecheckUI.buildComponentPasswordField(
                                    "rs-shell-" + environment.id + "-" + integrationIndex + "-" + endpointIndex + "-" + (groupIndex ? groupIndex + "-" : "") + vmIndex,
                                    credentialComponentLabel(typeLabel, endpoint.name) + " / " + targetLabel, guestUsername, endpoint.fqdn);
                                var input = field.querySelector("input");
                                input.classList.add("rs-aria-vcenter-root-password");
                                input.dataset.integrationIndices = String(integrationIndex);
                                input.dataset.endpointIndex = endpointIndex;
                                input.dataset.vmName = vmName;
                                input.dataset.endpointFqdn = endpoint.fqdn;
                                input.dataset.vCenterFqdn = group.vCenterFqdn;
                                input.dataset.integrationType = integration.type;
                                input.dataset.label = typeLabel + " / " + targetLabel + " / " + guestUsername;
                                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, field);
                            });
                        });
                    });
                }

                if (integration.enableGuestOsChecks && !integration.ariaVCenterSharedAcrossEndpoints) {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        var key = ariaVCenterLoginKey(endpoint.vCenterFqdn, endpoint.vCenterUsername);
                        var reference = { integrationIndex: integrationIndex, endpointIndex: endpointIndex };
                        if (hasSplitDeployments && ariaVCenterMatchesEnvironment({fqdn: endpoint.vCenterFqdn || "",
                            username: endpoint.vCenterUsername || ""}, runTarget)) {
                            reusedAriaVCenterReferences.push(reference);
                            return;
                        }
                        if (hasSplitDeployments && ariaVCenterLoginInputs.has(key)) {
                            addAriaVCenterReference(ariaVCenterLoginInputs.get(key), reference);
                            return;
                        }
                        var endpointVCenterLabel = (endpoint.name || endpoint.fqdn) + " vCenter (" + (endpoint.vCenterFqdn || "") + ")";
                        var endpointVCenterUserRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                            "rs-integration-aria-vcenter-" + environment.id + "-" + integrationIndex + "-" + endpointIndex + "-user",
                            credentialComponentLabel("Aria Components vCenter", endpoint.name),
                            endpoint.vCenterUsername || "", endpoint.vCenterFqdn
                        );
                        var endpointVCenterUserInput = endpointVCenterUserRow.querySelector("input");
                        endpointVCenterUserInput.classList.add("rs-aria-vcenter-user-password");
                        endpointVCenterUserInput.dataset.integrationIndices = String(integrationIndex);
                        endpointVCenterUserInput.dataset.endpointIndex = endpointIndex;
                        endpointVCenterUserInput.dataset.label = endpointVCenterLabel + " user";
                        ariaVCenterLoginInputs.set(key, endpointVCenterUserInput);
                        VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, endpointVCenterUserRow);
                    });
                }
            });
            appendAriaProxyVCenterPasswords(credentialsRow, environment, runTarget, ariaVCenterLoginInputs, reusedAriaVCenterReferences);
            credentialsRow.dataset.reusedAriaVCenterReferences = JSON.stringify(reusedAriaVCenterReferences);
            credentialsRow.dataset.reusedAriaVCenterIndices = reusedAriaVCenterIndices.join(",");
            row.appendChild(credentialsRow);

            // A password edit invalidates a prior Discover Workload Domains success even though
            // the environment selection itself hasn't changed - Run Check's skip-the-pre-flight
            // shortcut only holds while both the selection AND the credentials it validated are
            // unchanged.
            credentialsRow.addEventListener("input", function (event) {
                VcfUpgradePrecheckUI.clearRejectedCredentialInput(event.target);
                VcfUpgradePrecheckUI.discoveredDomainsSignature = null;
                VcfUpgradePrecheckUI.refreshDiscoverButtonState();
            });

            checkbox.addEventListener("change", function () {
                credentialsRow.classList.toggle("hidden", !checkbox.checked);
                VcfUpgradePrecheckUI.renderCheckCheckboxes();
                VcfUpgradePrecheckUI.refreshDiscoverButtonState();
                VcfUpgradePrecheckUI.updateDomainControlsVisibility();
                VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
            });

            if (saved) {
                checkbox.checked = true;
                credentialsRow.classList.remove("hidden");
                var passwordInput = credentialsRow.querySelector(".rs-password");
                if (passwordInput) passwordInput.value = saved.password;
                var rootInput = credentialsRow.querySelector(".rs-root-password");
                if (rootInput) rootInput.value = saved.rootPassword;
                var nsxInput = credentialsRow.querySelector(".rs-nsx-password");
                if (nsxInput) nsxInput.value = saved.nsxPassword || "";
                Array.prototype.slice.call(credentialsRow.querySelectorAll(".rs-integration-password")).forEach(function (input) {
                    if (saved.integrationPasswords && saved.integrationPasswords[input.id] !== undefined) {
                        input.value = saved.integrationPasswords[input.id];
                    }
                });
                Array.prototype.slice.call(credentialsRow.querySelectorAll(".rs-aria-vcenter-user-password, .rs-aria-vcenter-root-password")).forEach(function (input) {
                    if (saved.ariaVCenterPasswords && saved.ariaVCenterPasswords[ariaPasswordStateKey(input)] !== undefined) {
                        input.value = saved.ariaVCenterPasswords[ariaPasswordStateKey(input)];
                    }
                });
            }

            container.appendChild(row);
        });

        VcfUpgradePrecheckUI.renderCheckCheckboxes();
        VcfUpgradePrecheckUI.refreshDiscoverButtonState();
        VcfUpgradePrecheckUI.updateDomainControlsVisibility();
        VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
    }

    document.getElementById("select-all-envs-button").addEventListener("click", function () {
        Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]")).forEach(function (checkbox) {
            if (checkbox.disabled) return;
            checkbox.checked = true;
            checkbox.dispatchEvent(new Event("change"));
        });
    });
    document.getElementById("clear-envs-button").addEventListener("click", function () {
        Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]")).forEach(function (checkbox) {
            checkbox.checked = false;
            checkbox.dispatchEvent(new Event("change"));
        });
    });

    VcfUpgradePrecheckUI.previousRunByEnvironment = {};
    VcfUpgradePrecheckUI.skippedHostChecksByEnvironment = {};
    VcfUpgradePrecheckUI.issueChecksByEnvironment = {};

    VcfUpgradePrecheckUI.recordRerunReport = function (environmentId, report) {
        VcfUpgradePrecheckUI.previousRunByEnvironment[environmentId] = true;
        VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[environmentId] = report.skippedHostCheckIds || [];
        VcfUpgradePrecheckUI.issueChecksByEnvironment[environmentId] = report.issueCheckIds;
    };

    function environmentHasPreviousRun(environmentId) {
        if (Object.prototype.hasOwnProperty.call(VcfUpgradePrecheckUI.previousRunByEnvironment, environmentId)) {
            return Promise.resolve(VcfUpgradePrecheckUI.previousRunByEnvironment[environmentId]);
        }
        return VcfUpgradePrecheckUI.fetchJson("/api/runs/latest?environmentId=" + encodeURIComponent(environmentId), true).then(
            function (report) {
                VcfUpgradePrecheckUI.recordRerunReport(environmentId, report);
                return true;
            },
            function () {
                delete VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[environmentId];
                delete VcfUpgradePrecheckUI.issueChecksByEnvironment[environmentId];
                return false;
            }
        ).then(function (exists) {
            VcfUpgradePrecheckUI.previousRunByEnvironment[environmentId] = exists;
            return exists;
        });
    }

    VcfUpgradePrecheckUI.refreshRerunIssuesVisibility = function () {
        var field = document.querySelector(".rerun-issues-field");
        var checkbox = document.getElementById("rerun-issues");
        var environmentIds = Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list .run-scan-env-row"))
            .filter(function (row) { return row.querySelector("input[type=checkbox]").checked; })
            .map(function (row) { return row.dataset.environmentId; });
        var token = (VcfUpgradePrecheckUI.rerunVisibilityToken || 0) + 1;
        VcfUpgradePrecheckUI.rerunVisibilityToken = token;
        VcfUpgradePrecheckUI.rerunOptionsPending = environmentIds.some(function (id) {
            return !Object.prototype.hasOwnProperty.call(VcfUpgradePrecheckUI.previousRunByEnvironment, id);
        });
        if (checkbox.checked && VcfUpgradePrecheckUI.rerunOptionsPending) VcfUpgradePrecheckUI.refreshScanActionAvailability();
        return Promise.all(environmentIds.map(environmentHasPreviousRun)).then(function (found) {
            if (token !== VcfUpgradePrecheckUI.rerunVisibilityToken) return;
            VcfUpgradePrecheckUI.rerunOptionsPending = false;
            var available = found.some(Boolean);
            field.classList.toggle("rerun-unavailable", !available);
            if (!available) checkbox.checked = false;
            var hasSkippedHosts = environmentIds.some(function (id) {
                return (VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[id] || []).length > 0;
            });
            var showSkippedHosts = available && checkbox.checked && hasSkippedHosts;
            document.getElementById("rerun-skipped-hosts-field").classList.toggle("hidden", !showSkippedHosts);
            if (!showSkippedHosts) document.getElementById("rerun-skipped-hosts").checked = false;
            VcfUpgradePrecheckUI.refreshScanActionAvailability();
        });
    }
    document.getElementById("rerun-issues").addEventListener("change", function () {
        VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
    });
    document.getElementById("rerun-skipped-hosts").addEventListener("change", function () {
        VcfUpgradePrecheckUI.refreshScanActionAvailability();
    });

    function clearScanPasswordError(input) {
        var error = document.getElementById(input.id + "-error");
        if (!error || !error.classList.contains("scan-password-error")) return;
        error.remove();
        input.removeAttribute("aria-invalid");
        var descriptions = (input.getAttribute("aria-describedby") || "").split(" ").filter(function (id) { return id && id !== input.id + "-error"; });
        if (descriptions.length) input.setAttribute("aria-describedby", descriptions.join(" "));
        else input.removeAttribute("aria-describedby");
    }

    function markMissingScanPassword(input) {
        if (!input) return;
        var error = VcfUpgradePrecheckUI.el("div", "scan-password-error", "Enter this password before continuing.");
        error.id = input.id + "-error";
        input.closest(".pw-wrap").insertAdjacentElement("afterend", error);
        input.setAttribute("aria-invalid", "true");
        input.setAttribute("aria-describedby", ((input.getAttribute("aria-describedby") || "") + " " + error.id).trim());
    }
    document.getElementById("run-scan-environment-list").addEventListener("input", function (event) {
        if (event.target.getAttribute("aria-invalid") === "true") clearScanPasswordError(event.target);
    });

    function selectedEnvironmentRows() {
        return Array.from(document.querySelectorAll("#run-scan-environment-list .run-scan-env-row"))
            .filter(function (row) { return row.querySelector("input[type=checkbox]").checked; });
    }

    VcfUpgradePrecheckUI.scanCheckScopes = function (checkIds, forDiscovery, oneTime = false) {
        var selected = new Set(checkIds);
        var checks = Object.values(VcfUpgradePrecheckUI.checksByArea).flat().filter(function (check) {
            return selected.has(check.id);
        });
        var domains = VcfUpgradePrecheckUI.selectedDomainsByEnvironment();
        var managerDomains = VcfUpgradePrecheckUI.selectedDomainsByManager();
        var skipChecks = !forDiscovery && VcfUpgradePrecheckUI.skipAllChecks;
        var scopedScan = !forDiscovery && !skipChecks;
        var rerunIssues = scopedScan && !oneTime && document.getElementById("rerun-issues").checked;
        var rerunSkippedHosts = rerunIssues && document.getElementById("rerun-skipped-hosts").checked;
        return selectedEnvironmentRows().map(function (row) {
            var environment = VcfUpgradePrecheckUI.environments.find(function (env) { return env.id === row.dataset.environmentId; });
            var mode = environment ? environment.environmentType || "VCF5" : "VCF5";
            var isVcf9 = mode === "VCF9" || mode === "VCF9.1";
            var applicable = checks.filter(function (check) {
                return (check.supportedEnvironmentTypes || []).includes(mode);
            });
            var hasApplicable = applicable.length > 0;
            var legacyScope = domains[row.dataset.environmentId];
            var excluded = scopedScan && mode === "VCF5" && Array.isArray(legacyScope) && !legacyScope.length;
            var issueIds = VcfUpgradePrecheckUI.issueChecksByEnvironment[row.dataset.environmentId];
            if (rerunIssues && Array.isArray(issueIds)) {
                var eligible = new Set(issueIds);
                if (rerunSkippedHosts) {
                    (VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[row.dataset.environmentId] || [])
                        .forEach(function (id) { eligible.add(id); });
                }
                applicable = applicable.filter(function (check) { return eligible.has(check.id); });
            }
            if (scopedScan && isVcf9 && environment) {
                var managers = (environment.endpoints || {}).sddc_manager || [];
                var independent = applicable.filter(function (check) {
                    return (check.domainIndependentEnvironmentTypes || []).includes(mode);
                });
                if (independent.length && managers.length && managers.every(function (manager) {
                    return !managerInScanScope(managerDomains[environment.id], manager.fqdn);
                })) {
                    applicable = independent;
                }
            }
            var rerunBlock = null;
            if (rerunIssues && !excluded && hasApplicable) {
                if (VcfUpgradePrecheckUI.previousRunByEnvironment[row.dataset.environmentId] === false) {
                    rerunBlock = "missing-report";
                } else if (!applicable.length) {
                    rerunBlock = "no-matches";
                }
            }
            var integrationTypes = null;
            var integrationAccess = new Map();
            if (skipChecks || (scopedScan && applicable.length > 0 && applicable.every(function (check) {
                return (check.integrationIndependentEnvironmentTypes || []).includes(mode) || check.legacyIntegrationType;
            }))) {
                integrationTypes = new Set(skipChecks ? [] : applicable.map(function (check) { return check.legacyIntegrationType; }).filter(Boolean));
                integrationTypes.forEach(function (type) {
                    var access = new Set(applicable.filter(function (check) {
                        return check.legacyIntegrationType === type;
                    }).map(function (check) { return check.legacyIntegrationAccess; }));
                    if (access.size === 1 && !access.has(undefined)) integrationAccess.set(type, access.values().next().value);
                    if (access.has("guest") && access.has("guestOnly") && access.size === 2) integrationAccess.set(type, "guest");
                });
            }
            var omitNsx = mode === "vSphere" && (skipChecks || (scopedScan && applicable.length > 0 && applicable.every(function (check) {
                return check.vSphereOmitsNsx;
            })));
            var omitRoot = mode === "vSphere" && (skipChecks || (scopedScan && applicable.length > 0 && applicable.every(function (check) {
                return check.vSphereOmitsRoot;
            })));
            if (mode === "VCF5" && scopedScan && applicable.length > 0) {
                omitRoot = applicable.every(function (check) {
                    return !check.id.startsWith("custom.") && !VcfUpgradePrecheckUI.sddcManagerRootCredentialCheckIds.includes(check.id);
                });
            }
            return {row: row, environment: environment, mode: mode, isVcf9: isVcf9, checks: applicable,
                excluded: excluded, hasApplicable: hasApplicable, rerunBlock: rerunBlock,
                scopedScan: scopedScan, rerunScopeKnown: !rerunIssues || Array.isArray(issueIds),
                integrationTypes: integrationTypes, integrationAccess: integrationAccess,
                omitNsx: omitNsx, omitRoot: omitRoot, skipChecks: skipChecks};
        });
    };

    function credentialRows(scopes) {
        return scopes.filter(function (scope) {
            return !scope.excluded && !(scope.scopedScan && !scope.hasApplicable);
        }).map(function (scope) {
            var applicable = scope.checks;
            var environment = scope.environment;
            var roles = scope.isVcf9 && scope.skipChecks ? new Set(["sddc_manager"]) : null;
            if (scope.scopedScan && scope.isVcf9 && applicable.every(function (check) {
                return check.vcf9CredentialRoles && check.vcf9CredentialRoles[scope.mode];
            })) {
                roles = new Set(["sddc_manager", ...applicable.flatMap(function (check) { return check.vcf9CredentialRoles[scope.mode]; })]);
            }
            var managerRoot = !VcfUpgradePrecheckUI.skipAllChecks && environment && environment.enableRootCredentialChecks === true &&
                applicable.some(function (check) { return VcfUpgradePrecheckUI.sddcManagerRootCredentialCheckIds.includes(check.id); });
            var legacyRoot = scope.scopedScan && scope.mode === "VCF5" && applicable.length > 0 && applicable.every(function (check) {
                return VcfUpgradePrecheckUI.sddcManagerRootCredentialCheckIds.includes(check.id);
            });
            var scopedManagers = scope.scopedScan && scope.isVcf9 && scope.rerunScopeKnown && applicable.some(function (check) {
                return !(check.domainIndependentEnvironmentTypes || []).includes(scope.mode);
            });
            return Object.assign({}, scope, { roles: roles, managerRoot: managerRoot, legacyRoot: legacyRoot,
                scopedManagers: scopedManagers });
        });
    }

    function integrationPasswordInputs(entry) {
        return Array.from(entry.row.querySelectorAll(".rs-integration-password")).filter(function (input) {
            return integrationInScope(entry, input.dataset.integrationIndex, "api", input.dataset.endpointIndex);
        });
    }

    function integrationInScope(entry, index, access, endpointIndex) {
        if (!entry.integrationTypes) return true;
        var integration = ((entry.environment || {}).integrations || [])[index];
        if (!integration || !entry.integrationTypes.has(integration.type)) return false;
        var requiredAccess = entry.integrationAccess.get(integration.type);
        if (requiredAccess === "api") return access === "api";
        if (requiredAccess === "guestOnly") return access === "guest";
        if (requiredAccess === "guest" && access === "api") {
            var endpoints = integration.endpoints || [];
            if (!integration.enableGuestOsChecks) return true;
            if (integration.ariaVCenterSharedAcrossEndpoints !== false) return !integration.ariaVCenterFqdn;
            return endpointIndex === undefined ? endpoints.some(function (endpoint) { return !endpoint.vCenterFqdn; }) :
                !!endpoints[endpointIndex] && !endpoints[endpointIndex].vCenterFqdn;
        }
        return true;
    }

    function ariaGuestPasswordInputs(entry, selector) {
        return Array.from(entry.row.querySelectorAll(selector)).filter(function (input) {
            if (!entry.integrationTypes) return true;
            var indices = (input.dataset.integrationIndices || "").split(",").filter(Boolean);
            var references = JSON.parse(input.dataset.ariaVCenterReferences || "[]");
            return indices.concat(references.map(function (reference) { return reference.integrationIndex; })).some(function (index) {
                return integrationInScope(entry, index, "guest");
            });
        });
    }

    function vcf9PasswordInputs(entry, managerScopes) {
        return Array.from(entry.row.querySelectorAll(".rs-vcf9-password")).filter(function (input) {
            return (!entry.roles || entry.roles.has(input.dataset.role)) &&
                (!entry.scopedManagers || input.dataset.role !== "sddc_manager" ||
                    managerInScanScope(managerScopes[entry.environment.id], input.dataset.fqdn));
        });
    }

    function managerInScanScope(scopes, fqdn) {
        var domains = (scopes || {})[fqdn.trim().toLowerCase().replace(/\.$/, "")];
        return !Array.isArray(domains) || domains.length > 0;
    }

    function missingScanPasswords(rows, managerScopes, forDiscovery) {
        var missing = [];
        rows.forEach(function (entry) {
            var row = entry.row;
            var environment = entry.environment;
            var name = environment ? environment.name : row.dataset.environmentId;
            if (entry.isVcf9) {
                var fleetInputs = vcf9PasswordInputs(entry, managerScopes);
                if (!fleetInputs.length) missing.push({ label: name });
                fleetInputs.forEach(function (input) {
                    if (!input.value) missing.push({ input: input, label: name + " - " + input.dataset.fqdn });
                });
                if (!forDiscovery && entry.managerRoot) {
                    row.querySelectorAll(".rs-vcf9-root-password").forEach(function (input) {
                        if (!input.value && managerInScanScope(managerScopes[environment.id], input.dataset.fqdn)) {
                            missing.push({ input: input, label: name + " - SDDC Manager root (" + input.dataset.fqdn + ")", managerRoot: true });
                        }
                    });
                }
                return;
            }

            var password = row.querySelector(".rs-password");
            if (!password || !password.value) missing.push({ input: password, label: name });
            if (entry.mode === "vSphere" && !entry.omitRoot) {
                var root = row.querySelector(".rs-root-password");
                if (!root || !root.value) missing.push({ input: root, label: name + " - vCenter root" });
            } else if (entry.legacyRoot) {
                var managerRoot = row.querySelector(".rs-root-password");
                if (!managerRoot || !managerRoot.value) {
                    missing.push({ input: managerRoot, label: name + " - SDDC Manager root", managerRoot: true,
                        guestOsDisabledFor: managerRoot ? null : name });
                }
            }
            var nsxPasswords = entry.omitNsx ? [] : Array.from(row.querySelectorAll(".rs-nsx-password"));
            var guestPasswords = ariaGuestPasswordInputs(entry, ".rs-aria-vcenter-user-password, .rs-aria-vcenter-root-password");
            nsxPasswords.concat(guestPasswords, integrationPasswordInputs(entry)).forEach(function (input) {
                if (!input.value) missing.push({ input: input, label: name + " - " + (input.dataset.label || "NSX Manager") });
            });
        });
        return missing;
    }

    VcfUpgradePrecheckUI.missingScanPasswords = function (checkIds, scopes) {
        return missingScanPasswords(credentialRows(scopes || VcfUpgradePrecheckUI.scanCheckScopes(checkIds, false)),
            VcfUpgradePrecheckUI.selectedDomainsByManager(), false);
    };

    function ariaGuestCredentials(entry, password) {
        var row = entry.row;
        var ariaVCenterCredentials = [];
        var reusedIndices = (row.querySelector(".run-scan-env-credentials").dataset.reusedAriaVCenterIndices || "").split(",").filter(Boolean);
        reusedIndices.forEach(function (integrationIndex) {
            ariaVCenterCredentials.push({
                integrationIndex: Number(integrationIndex),
                endpointIndex: null,
                credentialType: "vCenterUser",
                password: password
            });
        });
        var reusedReferences = JSON.parse(row.querySelector(".run-scan-env-credentials").dataset.reusedAriaVCenterReferences || "[]");
        reusedReferences.forEach(function (reference) {
            ariaVCenterCredentials.push(Object.assign({ credentialType: "vCenterUser", password: password }, reference));
        });
        var ariaUserInputs = ariaGuestPasswordInputs(entry, ".rs-aria-vcenter-user-password");
        for (var u = 0; u < ariaUserInputs.length; u++) {
            var ariaUserInput = ariaUserInputs[u];
            (ariaUserInput.dataset.integrationIndices || "").split(",").filter(Boolean).forEach(function (integrationIndex) {
                ariaVCenterCredentials.push({
                    integrationIndex: Number(integrationIndex),
                    endpointIndex: ariaUserInput.dataset.endpointIndex !== undefined ? Number(ariaUserInput.dataset.endpointIndex) : null,
                    credentialType: "vCenterUser",
                    password: ariaUserInput.value
                });
            });
            JSON.parse(ariaUserInput.dataset.ariaVCenterReferences || "[]").forEach(function (reference) {
                ariaVCenterCredentials.push(Object.assign({ credentialType: "vCenterUser", password: ariaUserInput.value }, reference));
            });
        }
        var ariaRootInputs = ariaGuestPasswordInputs(entry, ".rs-aria-vcenter-root-password");
        for (var r = 0; r < ariaRootInputs.length; r++) {
            var ariaRootInput = ariaRootInputs[r];
            ariaRootInput.dataset.integrationIndices.split(",").forEach(function (integrationIndex) {
                ariaVCenterCredentials.push({
                    integrationIndex: Number(integrationIndex),
                    endpointIndex: ariaRootInput.dataset.endpointIndex !== undefined ? Number(ariaRootInput.dataset.endpointIndex) : null,
                    credentialType: "vCenterRoot",
                    ...(ariaRootInput.dataset.vmName !== undefined ? {
                        vmName: ariaRootInput.dataset.vmName,
                        endpointFqdn: ariaRootInput.dataset.endpointFqdn,
                        vCenterFqdn: ariaRootInput.dataset.vCenterFqdn,
                        integrationType: ariaRootInput.dataset.integrationType
                    } : {}),
                    password: ariaRootInput.value
                });
            });
        }
        return ariaVCenterCredentials.filter(function (credential) {
            return integrationInScope(entry, credential.integrationIndex, "guest");
        });
    }

    VcfUpgradePrecheckUI.getSelectedEnvironmentItems = function ({ forDiscovery = false, scopes } = {}) {
        document.querySelectorAll("#run-scan-environment-list input[aria-invalid='true']").forEach(clearScanPasswordError);
        var selectedChecks = VcfUpgradePrecheckUI.checkedValues("check-checkboxes", ".chk-area-items ");
        var rows = credentialRows(scopes || VcfUpgradePrecheckUI.scanCheckScopes(selectedChecks, forDiscovery));
        var managerScopes = VcfUpgradePrecheckUI.selectedDomainsByManager();
        var missing = missingScanPasswords(rows, managerScopes, forDiscovery);
        if (missing.length) {
            missing.forEach(function (entry) { markMissingScanPassword(entry.input); });
            var firstField = document.querySelector("#run-scan-environment-list .scan-password-error");
            if (firstField) firstField.previousElementSibling.querySelector("input").focus();
            throw new Error("Enter a password for \"" + missing[0].label + "\" before continuing.");
        }

        return rows.map(function (entry) {
            var row = entry.row;
            var environmentId = row.dataset.environmentId;
            if (entry.isVcf9) {
                var rootsByFqdn = new Map();
                if (entry.managerRoot) {
                    row.querySelectorAll(".rs-vcf9-root-password").forEach(function (input) {
                        if (managerInScanScope(managerScopes[environmentId], input.dataset.fqdn)) {
                            rootsByFqdn.set(input.dataset.fqdn.toLowerCase(), input.value);
                        }
                    });
                }
                var vcf9Credentials = vcf9PasswordInputs(entry, managerScopes).map(function (input) {
                    var credential = { role: input.dataset.role, fqdn: input.dataset.fqdn, password: input.value };
                    var rootPassword = rootsByFqdn.get(input.dataset.fqdn.toLowerCase());
                    if (input.dataset.role === "sddc_manager" && rootPassword) credential.rootPassword = rootPassword;
                    return credential;
                });
                var item = { environmentId: environmentId, credentials: vcf9Credentials };
                if (!forDiscovery && entry.checks.some(function (check) { return check.id === "fleet91_patch_readiness"; })) {
                    var plan = row.querySelector(".rs-fleet-plan-id");
                    var planId = plan && plan.value.trim();
                    if (!planId || !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(planId) ||
                        planId === "00000000-0000-0000-0000-000000000000") {
                        if (plan) plan.focus();
                        throw new Error("Enter a valid Fleet Lifecycle upgrade plan ID for " + entry.environment.name + ".");
                    }
                    item.fleetPlanId = planId;
                }
                return item;
            }
            var passwordInput = row.querySelector(".rs-password");
            var rootInput = row.querySelector(".rs-root-password");
            var nsxInput = row.querySelector(".rs-nsx-password");
            var password = passwordInput.value;

            var integrationCredentials = [];
            var integrationInputs = integrationPasswordInputs(entry);
            for (var i = 0; i < integrationInputs.length; i++) {
                var integrationInput = integrationInputs[i];
                integrationCredentials.push({
                    integrationIndex: Number(integrationInput.dataset.integrationIndex),
                    endpointIndex: integrationInput.dataset.endpointIndex !== undefined ? Number(integrationInput.dataset.endpointIndex) : null,
                    password: integrationInput.value
                });
            }

            var ariaVCenterCredentials = ariaGuestCredentials(entry, password);

            return {
                environmentId: environmentId,
                password: password,
                rootPassword: rootInput && !entry.omitRoot && !(entry.skipChecks && entry.mode === "VCF5") ? rootInput.value : "",
                nsxPassword: nsxInput && !entry.omitNsx ? nsxInput.value : "",
                integrationCredentials: integrationCredentials,
                ariaVCenterCredentials: ariaVCenterCredentials
            };
        });
    }


})();
