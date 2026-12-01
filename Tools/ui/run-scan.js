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
            group.fqdn.trim().toLowerCase() === runTarget.fqdn.trim().toLowerCase() &&
            group.username.trim().toLowerCase() === runTarget.username.trim().toLowerCase();
    }
    // TEST-EXTRACT-ARIAREUSE-END

    VcfUpgradePrecheckUI.hasSelectedDomainEnvironment = function () {
        return Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[type=checkbox]:checked"))
            .some(function (checkbox) {
                var environment = VcfUpgradePrecheckUI.environments.filter(function (item) { return item.id === checkbox.value; })[0];
                return environment && ["VCF5", "VCF9"].indexOf(environment.environmentType || "VCF5") !== -1;
            });
    };

    VcfUpgradePrecheckUI.updateDomainControlsVisibility = function () {
        var showDomainControls = VcfUpgradePrecheckUI.hasSelectedDomainEnvironment() && !VcfUpgradePrecheckUI.isRunning;
        document.getElementById("domain-field").classList.toggle("hidden", !showDomainControls);
        VcfUpgradePrecheckUI.renderDomainCheckboxes(VcfUpgradePrecheckUI.knownDomains);
        document.getElementById("discover-workload-domains-button").classList.toggle("hidden", !showDomainControls);
    };

    function vcf9CredentialEndpoints(environment) {
        var endpoints = environment.endpoints || {};
        return [
            { role: "vcf_ops", label: "VCF Operations", entry: endpoints.vcf_ops },
            { role: "fleet_management", label: "VCF Fleet Manager", entry: endpoints.fleet_management }
        ].concat([].concat(endpoints.sddc_manager || []).map(function (entry) {
            return { role: "sddc_manager", label: "SDDC Manager" + (entry.instanceName ? " (" + entry.instanceName + ")" : ""), entry: entry };
        })).concat([].concat(endpoints.vcf_automation || []).filter(function (entry) {
            return entry && entry.fqdn && entry.username;
        }).map(function (entry) {
            return { role: "vcf_automation", label: "VCF Automation", entry: entry };
        }));
    }

    function appendVcf9CredentialFields(row, environment, saved) {
        var credentialsRow = VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials hidden");
        credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials-heading",
            "Enter passwords for the configured VCF 9.0 connections"));
        vcf9CredentialEndpoints(environment).forEach(function (connection, index) {
            var endpoint = connection.entry || {};
            var field = VcfUpgradePrecheckUI.buildComponentPasswordField(
                "rs-vcf9-password-" + environment.id + "-" + index,
                connection.label + " (" + (endpoint.fqdn || "") + ")", endpoint.username || ""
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
                    connection.label + " (" + (endpoint.fqdn || "") + ")", "root"
                );
                var rootInput = rootField.querySelector("input");
                rootInput.classList.add("rs-vcf9-root-password");
                rootInput.dataset.fqdn = endpoint.fqdn || "";
                rootInput.placeholder = "Required for GuestOS checks";
                if (saved && saved.vcf9RootPasswords) rootInput.value = saved.vcf9RootPasswords[(endpoint.fqdn || "").toLowerCase()] || "";
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, rootField);
            }
        });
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
                integrationPasswords: integrationPasswords,
                ariaVCenterPasswords: ariaVCenterPasswords,
                vcf9Passwords: vcf9Passwords,
                vcf9RootPasswords: vcf9RootPasswords
            };
        });

        var hasEnvironments = VcfUpgradePrecheckUI.environments.length > 0;
        document.getElementById("health-check-button").disabled = !hasEnvironments && !VcfUpgradePrecheckUI.isRunning;
        document.getElementById("run-recommended-scan-button").disabled = !hasEnvironments;
        document.getElementById("select-all-envs-button").disabled = !hasEnvironments;
        document.getElementById("clear-envs-button").disabled = !hasEnvironments;
        VcfUpgradePrecheckUI.refreshDiscoverButtonState();

        container.innerHTML = "";
        if (VcfUpgradePrecheckUI.environments.length === 0) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", "checkbox-group-empty", "No environments configured yet. Add one above."));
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
            if (environment.environmentType === "VCF9") {
                appendVcf9CredentialFields(row, environment, saved);
                container.appendChild(row);
                return;
            }

            var runTarget = VcfUpgradePrecheckUI.environmentRunTarget(environment);
            var credentialsRow = VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials hidden");
            credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "run-scan-env-credentials-heading", "Enter the passwords for " + runTarget.componentLabel));

            var sddcRow = VcfUpgradePrecheckUI.el("div", "run-scan-sddc-row");
            var passwordField = VcfUpgradePrecheckUI.buildPasswordField("rs-password-" + environment.id, "Password for " + runTarget.username + " (API/UI)");
            passwordField.querySelector("input").classList.add("rs-password");
            sddcRow.appendChild(passwordField);
            if (environment.enableRootCredentialChecks || runTarget.isVSphere) {
                var rootField = VcfUpgradePrecheckUI.buildPasswordField("rs-root-password-" + environment.id, "Password for root (shell)");
                rootField.querySelector("input").classList.add("rs-root-password");
                sddcRow.appendChild(rootField);
            }
            if (runTarget.nsxFqdn) {
                var nsxField = VcfUpgradePrecheckUI.buildPasswordField("rs-nsx-password-" + environment.id, "Password for NSX Manager user " + runTarget.nsxUsername + " (API/UI)");
                nsxField.querySelector("input").classList.add("rs-nsx-password");
                sddcRow.appendChild(nsxField);
            }
            credentialsRow.appendChild(sddcRow);

            if ((environment.integrations || []).length > 0) {
                credentialsRow.appendChild(VcfUpgradePrecheckUI.el("div", "run-scan-aria-heading", "Enter the password for configured Aria Components"));
            }

            // Aria components sharing one vCenter (the common case) log into the exact same FQDN
            // with the exact same SSO account, so render that connection once above the
            // per-component fields instead of once per integration. Each component's own guestOS
            // root password stays a sibling of its service-account field below, since - unlike the
            // vCenter connection - the appliance being targeted differs per component.
            var sharedAriaVCenterGroups = {};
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
                    "Aria Components vCenter (" + group.fqdn + ")",
                    group.username
                );
                var vCenterUserInput = vCenterUserRow.querySelector("input");
                vCenterUserInput.classList.add("rs-aria-vcenter-user-password");
                vCenterUserInput.dataset.integrationIndices = group.integrationIndices.join(",");
                vCenterUserInput.dataset.label = "Aria Components vCenter (" + group.fqdn + ") user";
                VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, vCenterUserRow);
            });

            (environment.integrations || []).forEach(function (integration, integrationIndex) {
                var typeLabel = VcfUpgradePrecheckUI.integrationTypeDisplayName(integration.type);

                var guestUsername = integration.type === "AriaOpsForNetworks" ? "support" : "root";

                var shellVmCount = (integration.endpoints || []).reduce(function (count, endpoint) {
                    return count + (endpoint.vmNames || []).length;
                }, 0);
                var perApplianceShell = integration.perApplianceShellCredentials === true && shellVmCount > 1;

                function appendRootRow(componentLabel, endpointIndex) {
                    if (perApplianceShell) return;
                    var idSuffix = endpointIndex === null ? String(integrationIndex) : integrationIndex + "-" + endpointIndex;
                    var rootRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                        "rs-integration-aria-vcenter-" + environment.id + "-" + idSuffix + "-root",
                        componentLabel,
                        guestUsername
                    );
                    var rootInput = rootRow.querySelector("input");
                    rootInput.classList.add("rs-aria-vcenter-root-password");
                    rootInput.dataset.integrationIndices = String(integrationIndex);
                    if (endpointIndex !== null) rootInput.dataset.endpointIndex = endpointIndex;
                    rootInput.dataset.label = componentLabel + " " + guestUsername;
                    VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, rootRow);
                }

                if (integration.sharedCredentials) {
                    var sharedRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                        "rs-integration-password-" + environment.id + "-" + integrationIndex,
                        typeLabel,
                        integration.username || ""
                    );
                    var sharedInput = sharedRow.querySelector("input");
                    sharedInput.classList.add("rs-integration-password");
                    sharedInput.dataset.integrationIndex = integrationIndex;
                    sharedInput.dataset.label = typeLabel;
                    VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, sharedRow);
                    if (integration.enableGuestOsChecks) appendRootRow(typeLabel, null);
                } else {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        var componentLabel = typeLabel + " (" + (endpoint.name || endpoint.fqdn) + ")";
                        var endpointRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                            "rs-integration-password-" + environment.id + "-" + integrationIndex + "-" + endpointIndex,
                            componentLabel,
                            endpoint.username || ""
                        );
                        var endpointInput = endpointRow.querySelector("input");
                        endpointInput.classList.add("rs-integration-password");
                        endpointInput.dataset.integrationIndex = integrationIndex;
                        endpointInput.dataset.endpointIndex = endpointIndex;
                        endpointInput.dataset.label = componentLabel;
                        VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, endpointRow);
                        if (integration.enableGuestOsChecks) appendRootRow(componentLabel, endpointIndex);
                    });
                }

                if (integration.enableGuestOsChecks && perApplianceShell) {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        (endpoint.vmNames || []).forEach(function (vmName, vmIndex) {
                            var field = VcfUpgradePrecheckUI.buildComponentPasswordField(
                                "rs-shell-" + environment.id + "-" + integrationIndex + "-" + endpointIndex + "-" + vmIndex,
                                typeLabel + " (" + (endpoint.name || endpoint.fqdn) + ") / " + vmName, guestUsername);
                            var input = field.querySelector("input");
                            input.classList.add("rs-aria-vcenter-root-password");
                            input.dataset.integrationIndices = String(integrationIndex);
                            input.dataset.endpointIndex = endpointIndex;
                            input.dataset.vmName = vmName;
                            input.dataset.endpointFqdn = endpoint.fqdn;
                            input.dataset.vCenterFqdn = integration.ariaVCenterSharedAcrossEndpoints !== false ? integration.ariaVCenterFqdn : endpoint.vCenterFqdn;
                            input.dataset.integrationType = integration.type;
                            input.dataset.label = typeLabel + " / " + vmName + " / " + guestUsername;
                            VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, field);
                        });
                    });
                }

                if (integration.enableGuestOsChecks && !integration.ariaVCenterSharedAcrossEndpoints) {
                    (integration.endpoints || []).forEach(function (endpoint, endpointIndex) {
                        var endpointVCenterLabel = (endpoint.name || endpoint.fqdn) + " vCenter (" + (endpoint.vCenterFqdn || "") + ")";
                        var endpointVCenterUserRow = VcfUpgradePrecheckUI.buildComponentPasswordField(
                            "rs-integration-aria-vcenter-" + environment.id + "-" + integrationIndex + "-" + endpointIndex + "-user",
                            endpointVCenterLabel,
                            endpoint.vCenterUsername || ""
                        );
                        var endpointVCenterUserInput = endpointVCenterUserRow.querySelector("input");
                        endpointVCenterUserInput.classList.add("rs-aria-vcenter-user-password");
                        endpointVCenterUserInput.dataset.integrationIndices = String(integrationIndex);
                        endpointVCenterUserInput.dataset.endpointIndex = endpointIndex;
                        endpointVCenterUserInput.dataset.label = endpointVCenterLabel + " user";
                        VcfUpgradePrecheckUI.appendComponentPasswordField(credentialsRow, endpointVCenterUserRow);
                    });
                }
            });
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

    function environmentHasPreviousRun(environmentId) {
        if (Object.prototype.hasOwnProperty.call(VcfUpgradePrecheckUI.previousRunByEnvironment, environmentId)) {
            return Promise.resolve(VcfUpgradePrecheckUI.previousRunByEnvironment[environmentId]);
        }
        return VcfUpgradePrecheckUI.fetchJson("/api/runs/latest?environmentId=" + encodeURIComponent(environmentId), true).then(
            function (report) {
                VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[environmentId] = report.skippedHostCheckIds || [];
                return true;
            },
            function () {
                delete VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[environmentId];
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
        return Promise.all(environmentIds.map(environmentHasPreviousRun)).then(function (found) {
            if (token !== VcfUpgradePrecheckUI.rerunVisibilityToken) return;
            var available = found.some(Boolean);
            field.classList.toggle("rerun-unavailable", !available);
            if (!available) checkbox.checked = false;
            var hasSkippedHosts = environmentIds.some(function (id) {
                return (VcfUpgradePrecheckUI.skippedHostChecksByEnvironment[id] || []).length > 0;
            });
            var showSkippedHosts = available && checkbox.checked && hasSkippedHosts;
            document.getElementById("rerun-skipped-hosts-field").classList.toggle("hidden", !showSkippedHosts);
            if (!showSkippedHosts) document.getElementById("rerun-skipped-hosts").checked = false;
        });
    }
    document.getElementById("rerun-issues").addEventListener("change", function () {
        VcfUpgradePrecheckUI.refreshRerunIssuesVisibility();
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

    function missingScanPassword(input, label) {
        if (!input) return label;
        clearScanPasswordError(input);
        var error = VcfUpgradePrecheckUI.el("div", "scan-password-error", "Enter this password before continuing.");
        error.id = input.id + "-error";
        input.closest(".pw-wrap").insertAdjacentElement("afterend", error);
        input.setAttribute("aria-invalid", "true");
        input.setAttribute("aria-describedby", ((input.getAttribute("aria-describedby") || "") + " " + error.id).trim());
        return label;
    }
    document.getElementById("run-scan-environment-list").addEventListener("input", function (event) {
        if (event.target.getAttribute("aria-invalid") === "true") clearScanPasswordError(event.target);
    });

    VcfUpgradePrecheckUI.getSelectedEnvironmentItems = function () {
        Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list input[aria-invalid='true']")).forEach(clearScanPasswordError);
        var rows = Array.prototype.slice.call(document.querySelectorAll("#run-scan-environment-list .run-scan-env-row"));
        var items = [];
        var missingPassword = null;
        var selectedChecks = VcfUpgradePrecheckUI.checkedValues("check-checkboxes", ".chk-area-items ");

        rows.forEach(function (row) {
            var checkbox = row.querySelector("input[type=checkbox]");
            if (!checkbox.checked) return;
            var environmentId = row.dataset.environmentId;
            var environment = VcfUpgradePrecheckUI.environments.filter(function (env) { return env.id === environmentId; })[0];
            if (environment && environment.environmentType === "VCF9") {
                var vcf9Credentials = [];
                var needsManagerRoot = environment.enableRootCredentialChecks === true && selectedChecks.some(function (id) {
                    return (VcfUpgradePrecheckUI.sddcManagerRootCredentialCheckIds || []).indexOf(id) !== -1;
                });
                Array.prototype.slice.call(row.querySelectorAll(".rs-vcf9-password")).forEach(function (input) {
                    if (!input.value) missingPassword = missingScanPassword(input, environment.name + " - " + input.dataset.fqdn);
                    var credential = { role: input.dataset.role, fqdn: input.dataset.fqdn, password: input.value };
                    if (needsManagerRoot && input.dataset.role === "sddc_manager") {
                        var roots = Array.prototype.slice.call(row.querySelectorAll(".rs-vcf9-root-password"));
                        var root = roots.filter(function (field) { return field.dataset.fqdn.toLowerCase() === input.dataset.fqdn.toLowerCase(); })[0];
                        if (!root || !root.value) missingPassword = missingScanPassword(root, environment.name + " - SDDC Manager root (" + input.dataset.fqdn + ")");
                        else credential.rootPassword = root.value;
                    }
                    vcf9Credentials.push(credential);
                });
                if (!vcf9Credentials.length) missingPassword = environment.name;
                items.push({ environmentId: environmentId, credentials: vcf9Credentials });
                return;
            }
            var passwordInput = row.querySelector(".rs-password");
            var rootInput = row.querySelector(".rs-root-password");
            var nsxInput = row.querySelector(".rs-nsx-password");
            var password = passwordInput ? passwordInput.value : "";
            if (!password) {
                missingPassword = missingScanPassword(passwordInput, environment ? environment.name : environmentId);
                return;
            }
            if (environment && environment.environmentType === "vSphere" && !(rootInput && rootInput.value)) {
                missingPassword = missingScanPassword(rootInput, environment.name + " - vCenter root");
                return;
            }
            if (nsxInput && !nsxInput.value) {
                missingPassword = missingScanPassword(nsxInput, environment.name + " - NSX Manager");
                return;
            }

            var integrationCredentials = [];
            var integrationInputs = Array.prototype.slice.call(row.querySelectorAll(".rs-integration-password"));
            for (var i = 0; i < integrationInputs.length; i++) {
                var integrationInput = integrationInputs[i];
                if (!integrationInput.value) {
                    missingPassword = missingScanPassword(integrationInput, (environment ? environment.name : environmentId) + " - " + integrationInput.dataset.label);
                    return;
                }
                integrationCredentials.push({
                    integrationIndex: Number(integrationInput.dataset.integrationIndex),
                    endpointIndex: integrationInput.dataset.endpointIndex !== undefined ? Number(integrationInput.dataset.endpointIndex) : null,
                    password: integrationInput.value
                });
            }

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
            var ariaUserInputs = Array.prototype.slice.call(row.querySelectorAll(".rs-aria-vcenter-user-password"));
            for (var u = 0; u < ariaUserInputs.length; u++) {
                var ariaUserInput = ariaUserInputs[u];
                if (!ariaUserInput.value) {
                    missingPassword = missingScanPassword(ariaUserInput, (environment ? environment.name : environmentId) + " - " + ariaUserInput.dataset.label);
                    return;
                }
                ariaUserInput.dataset.integrationIndices.split(",").forEach(function (integrationIndex) {
                    ariaVCenterCredentials.push({
                        integrationIndex: Number(integrationIndex),
                        endpointIndex: ariaUserInput.dataset.endpointIndex !== undefined ? Number(ariaUserInput.dataset.endpointIndex) : null,
                        credentialType: "vCenterUser",
                        password: ariaUserInput.value
                    });
                });
            }
            var ariaRootInputs = Array.prototype.slice.call(row.querySelectorAll(".rs-aria-vcenter-root-password"));
            for (var r = 0; r < ariaRootInputs.length; r++) {
                var ariaRootInput = ariaRootInputs[r];
                if (!ariaRootInput.value) {
                    missingPassword = missingScanPassword(ariaRootInput, (environment ? environment.name : environmentId) + " - " + ariaRootInput.dataset.label);
                    return;
                }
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

            items.push({
                environmentId: environmentId,
                password: password,
                rootPassword: rootInput ? rootInput.value : "",
                nsxPassword: nsxInput ? nsxInput.value : "",
                integrationCredentials: integrationCredentials,
                ariaVCenterCredentials: ariaVCenterCredentials
            });
        });

        if (missingPassword) {
            var firstError = document.querySelector("#run-scan-environment-list .scan-password-error");
            if (firstError) firstError.previousElementSibling.querySelector("input").focus();
            throw new Error("Enter a password for \"" + missingPassword + "\" before continuing.");
        }
        return items;
    }


})();
