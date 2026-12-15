"use strict";

(function () {
    // ---- Upgrade Resource Estimator: more/platform services step, gates, option loading, environment select, and connect/detect ----

    VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel = function (sizeKey) {
        return VcfUpgradePrecheckUI._sizing.SIZING_TIER_LABELS[sizeKey.toLowerCase().replace(/-/g, "")] || sizeKey.charAt(0).toUpperCase() + sizeKey.slice(1);
    }

    VcfUpgradePrecheckUI._sizing.getSizingPlatformDomainEntries = function () {
        var managementSnapshot = VcfUpgradePrecheckUI._sizing.sizingDetectedData.managementDomainVCenter || null;
        var entries = [{
            domainKey: "m01",
            displayName: "Management Domain" + (managementSnapshot && managementSnapshot.domainName ? " (" + managementSnapshot.domainName + ")" : ""),
            supervisorPresent: !!(managementSnapshot && managementSnapshot.supervisorPresent)
        }];
        (VcfUpgradePrecheckUI._sizing.sizingDetectedData.workloadDomainVCenters || []).forEach(function (snapshot) {
            entries.push({
                domainKey: "w-" + snapshot.domainName,
                displayName: "Workload Domain (" + snapshot.domainName + ")",
                supervisorPresent: !!snapshot.supervisorPresent
            });
        });
        return entries;
    }

    VcfUpgradePrecheckUI._sizing.buildSizingTierSelect = function (sizeOptions, includeExclude) {
        var select = document.createElement("select");
        (includeExclude ? ["exclude"].concat(sizeOptions) : sizeOptions).forEach(function (sizeKey) {
            var option = document.createElement("option");
            option.value = sizeKey;
            option.textContent = sizeKey === "exclude" ? "Exclude" : VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel(sizeKey);
            select.appendChild(option);
        });
        return select;
    }

    VcfUpgradePrecheckUI._sizing.buildSizingIncludeExcludeSelect = function () {
        var select = document.createElement("select");
        [["exclude", "Exclude"], ["include", "Include"]].forEach(function (pair) {
            var option = document.createElement("option");
            option.value = pair[0];
            option.textContent = pair[1];
            select.appendChild(option);
        });
        return select;
    }

    VcfUpgradePrecheckUI._sizing.buildSizingField = function (labelText, select) {
        var field = document.createElement("div");
        field.className = "field";
        var label = document.createElement("label");
        label.textContent = labelText;
        if (select.id) label.htmlFor = select.id;
        else select.setAttribute("aria-label", labelText);
        field.appendChild(label);
        field.appendChild(select);
        return field;
    }

    // AVI Load Balancer and Security Services Platform, and Supervisor are each deployed
    // per domain (not once for the whole environment), so this renders one card per domain
    // detected by the Scan button rather than a single flat checkbox list - AVI LB always
    // deploys as a 3-node cluster (workbook "Management Domain Sizing" J14/J20), and
    // Security Services Platform's per-size totals already cover its worker/controller
    // nodes as a single figure, with the SSPI installer VM sized and added separately
    // (workbook rows G15/G21 vs. G16 - SSPI is a distinct line item summed alongside SSP,
    // not folded into it).
    VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows = {};
    VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows = {};
    VcfUpgradePrecheckUI._sizing.collapsedSizingPlatformDomains = {}; // domainKey -> false, for a domain the user expanded (default collapsed)

    VcfUpgradePrecheckUI._sizing.renderSizingMoreBreakdown = function () {
        var breakdownBox = document.getElementById("sizing-more-breakdown");
        if (!breakdownBox) {
            return;
        }
        var rows = [].concat.apply([], Object.keys(VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows).map(function (key) {
            return VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows[key];
        })).concat(Object.keys(VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows).map(function (key) {
            return VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows[key];
        }));

        VcfUpgradePrecheckUI._sizing.renderSizingBreakdownBox(breakdownBox, rows, ["", "vCPU", "RAM (GB)", "Disk (GB)"]);
    }

    VcfUpgradePrecheckUI._sizing.renderSizingPlatformServicesStep = function () {
        var container = document.getElementById("sizing-platform-list");
        if (!container) {
            return;
        }
        container.innerHTML = "";
        VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows = {};

        var aviRef = VcfUpgradePrecheckUI._sizing.sizingReferenceData.aviLoadBalancer || {};
        var sspRef = VcfUpgradePrecheckUI._sizing.sizingReferenceData.securityServicesPlatform || {};
        var supervisorRef = VcfUpgradePrecheckUI._sizing.sizingReferenceData.supervisor || {};

        VcfUpgradePrecheckUI._sizing.getSizingPlatformDomainEntries().forEach(function (domain, index) {
            var card = document.createElement("div");
            card.className = "chk-area-group sizing-vcenter-block";
            card.style.marginBottom = "20px";
            var body = VcfUpgradePrecheckUI.el("div", "chk-area-items");
            body.id = "sizing-platform-domain-" + index;
            VcfUpgradePrecheckUI._sizing.buildSizingDisclosure(card, body, domain.displayName,
                VcfUpgradePrecheckUI._sizing.collapsedSizingPlatformDomains[domain.domainKey] !== false, function (collapsed) {
                    VcfUpgradePrecheckUI._sizing.collapsedSizingPlatformDomains[domain.domainKey] = collapsed;
                });

            var hint = document.createElement("p");
            hint.className = "chk-count";
            hint.style.marginTop = "0";
            hint.textContent = "Expand this domain to include AVI Load Balancer, Security Services Platform, or Supervisor for " + domain.displayName + ".";
            body.appendChild(hint);

            var aviRow = document.createElement("div");
            aviRow.className = "launcher-row";
            aviRow.style.flexWrap = "wrap";
            var aviSelect = VcfUpgradePrecheckUI._sizing.buildSizingIncludeExcludeSelect();
            var aviSizeSelect = VcfUpgradePrecheckUI._sizing.buildSizingTierSelect(VcfUpgradePrecheckUI._sizing.SIZING_AVI_LB_SIZE_OPTIONS, false);
            aviRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("AVI Load Balancer", aviSelect));
            aviRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("AVI Load Balancer Size", aviSizeSelect));
            body.appendChild(aviRow);

            var sspRow = document.createElement("div");
            sspRow.className = "launcher-row";
            sspRow.style.flexWrap = "wrap";
            var sspSelect = VcfUpgradePrecheckUI._sizing.buildSizingIncludeExcludeSelect();
            var sspSizeSelect = VcfUpgradePrecheckUI._sizing.buildSizingTierSelect(VcfUpgradePrecheckUI._sizing.SIZING_SSP_SIZE_OPTIONS, false);
            sspRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("Security Services Platform", sspSelect));
            sspRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("Security Services Platform Size", sspSizeSelect));
            body.appendChild(sspRow);

            var supervisorRow = document.createElement("div");
            supervisorRow.className = "launcher-row";
            supervisorRow.style.flexWrap = "wrap";
            var supervisorModeSelect = VcfUpgradePrecheckUI._sizing.buildSizingIncludeExcludeSelect();
            var supervisorAvailabilitySelect = document.createElement("select");
            [["simple", "Simple"], ["highavailability", "High Availability"]].forEach(function (pair) {
                var option = document.createElement("option");
                option.value = pair[0];
                option.textContent = pair[1];
                supervisorAvailabilitySelect.appendChild(option);
            });
            var supervisorSizeSelect = VcfUpgradePrecheckUI._sizing.buildSizingTierSelect(VcfUpgradePrecheckUI._sizing.SIZING_SUPERVISOR_SIZE_OPTIONS, false);
            supervisorRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("Supervisor", supervisorModeSelect));
            supervisorRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("Availability Model", supervisorAvailabilitySelect));
            supervisorRow.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingField("Supervisor Size", supervisorSizeSelect));
            body.appendChild(supervisorRow);

            if (domain.supervisorPresent) {
                var supervisorNote = document.createElement("p");
                supervisorNote.className = "chk-count";
                supervisorNote.style.marginTop = "8px";
                supervisorNote.textContent = "Supervisor is already deployed on this domain - it upgrades in place with no net-new resource footprint. Only choose a mode above if you also plan to resize it as part of this upgrade.";
                body.appendChild(supervisorNote);
            } else {
                supervisorModeSelect.value = "exclude";
            }

            function applyDomainSelection() {
                var domainRows = [];

                var aviKey = "aviLoadBalancer-" + domain.domainKey;
                aviSizeSelect.closest(".field").classList.toggle("hidden", aviSelect.value === "exclude");
                if (aviSelect.value === "exclude") {
                    VcfUpgradePrecheckUI._sizing.clearSizingSelection(aviKey);
                } else {
                    var aviSize = aviSizeSelect.value;
                    var aviVCpu = ((aviRef.cpuCores || {})[aviSize] || 0) * 3;
                    var aviMemoryGb = ((aviRef.memoryGb || {})[aviSize] || 0) * 3;
                    var aviStorageGb = ((aviRef.storageGb || {})[aviSize] || 0) * 3;
                    VcfUpgradePrecheckUI._sizing.setSizingSelection(aviKey, "AVI Load Balancer (" + domain.displayName + ")", aviVCpu, aviMemoryGb, aviStorageGb, false, undefined, undefined, undefined,
                        VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel(aviSize) + " size, 3-node cluster");
                    domainRows.push(["AVI Load Balancer (" + domain.displayName + ")", aviVCpu, aviMemoryGb, aviStorageGb]);
                }

                var sspKey = "securityServicesPlatform-" + domain.domainKey;
                sspSizeSelect.closest(".field").classList.toggle("hidden", sspSelect.value === "exclude");
                if (sspSelect.value === "exclude") {
                    VcfUpgradePrecheckUI._sizing.clearSizingSelection(sspKey);
                } else {
                    var sspSize = sspSizeSelect.value;
                    var sspVCpu = (sspRef.cpuCores || {})[sspSize] || 0;
                    var sspMemoryGb = (sspRef.memoryGb || {})[sspSize] || 0;
                    var sspStorageGb = (sspRef.storageGb || {})[sspSize] || 0;
                    var sspiVCpu = (sspRef.sspiCpuCores || {})[sspSize] || 0;
                    var sspiMemoryGb = (sspRef.sspiMemoryGb || {})[sspSize] || 0;
                    var sspiStorageGb = (sspRef.sspiStorageGb || {})[sspSize] || 0;
                    VcfUpgradePrecheckUI._sizing.setSizingSelection(sspKey, "Security Services Platform (" + domain.displayName + ")", sspVCpu + sspiVCpu, sspMemoryGb + sspiMemoryGb, sspStorageGb + sspiStorageGb, false, undefined, undefined, undefined,
                        VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel(sspSize) + " size");
                    domainRows.push(["Security Services Platform (" + domain.displayName + ")", sspVCpu + sspiVCpu, sspMemoryGb + sspiMemoryGb, sspStorageGb + sspiStorageGb]);
                }

                var supervisorKey = "supervisor-" + domain.domainKey;
                var supervisorExcluded = supervisorModeSelect.value === "exclude";
                supervisorAvailabilitySelect.closest(".field").classList.toggle("hidden", supervisorExcluded);
                supervisorSizeSelect.closest(".field").classList.toggle("hidden", supervisorExcluded);
                if (supervisorExcluded) {
                    VcfUpgradePrecheckUI._sizing.clearSizingSelection(supervisorKey);
                } else {
                    var nodeCount = supervisorAvailabilitySelect.value === "highavailability" ? 3 : 1;
                    var supervisorSize = supervisorSizeSelect.value;
                    var supervisorVCpu = ((supervisorRef.cpuCores || {})[supervisorSize] || 0) * nodeCount;
                    var supervisorMemoryGb = ((supervisorRef.memoryGb || {})[supervisorSize] || 0) * nodeCount;
                    var supervisorStorageGb = ((supervisorRef.storageGb || {})[supervisorSize] || 0) * nodeCount;
                    VcfUpgradePrecheckUI._sizing.setSizingSelection(supervisorKey, "Supervisor (" + domain.displayName + ")", supervisorVCpu, supervisorMemoryGb, supervisorStorageGb, false, undefined, undefined, undefined,
                        VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel(supervisorSize) + " size, " + VcfUpgradePrecheckUI._sizing.humanizeSizingAvailabilityLabel(supervisorAvailabilitySelect.value) + " availability (" + nodeCount + " node" + (nodeCount > 1 ? "s" : "") + ")");
                    domainRows.push(["Supervisor (" + domain.displayName + ")", supervisorVCpu, supervisorMemoryGb, supervisorStorageGb]);
                }

                VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows[domain.domainKey] = domainRows;
                VcfUpgradePrecheckUI._sizing.renderSizingMoreBreakdown();
            }

            aviSelect.onchange = applyDomainSelection;
            aviSizeSelect.onchange = applyDomainSelection;
            sspSelect.onchange = applyDomainSelection;
            sspSizeSelect.onchange = applyDomainSelection;
            supervisorModeSelect.onchange = applyDomainSelection;
            supervisorAvailabilitySelect.onchange = applyDomainSelection;
            supervisorSizeSelect.onchange = applyDomainSelection;
            applyDomainSelection();

            container.appendChild(card);
        });
    }

    VcfUpgradePrecheckUI._sizing.showSizingScanPrerequisite = function () {
        var status = "sizing-not-evaluated";
        var scan = document.getElementById("sizing-detect-button");
        var password = document.getElementById("sizing-detect-password");
        if (scan.classList.contains("is-busy")) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice(status);
        } else if (!document.getElementById("sizing-detect-environment").value) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice(status, "VCF 5.2 environment required",
                "Add a VCF 5.2 environment to use the Management Resources Upgrade Estimator.",
                "Go to environment setup", function () { return VcfUpgradePrecheckUI.environmentSetupTarget(); });
        } else if (!password.value) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice(status, "Inventory scan required",
                "Enter the environment password and select Scan to enable Next.",
                "Go to password", function () { return password; });
        } else {
            VcfUpgradePrecheckUI.setPrerequisiteNotice(status, "Inventory scan required",
                "Scan the selected environment to collect inventory and enable Next.",
                "Go to Scan", function () { return scan; });
        }
    };

    VcfUpgradePrecheckUI._sizing.updateSizingGateState = function () {
        var detectRow = document.getElementById("sizing-detect-row");
        var rowsContainer = document.getElementById("sizing-form-rows");
        var detectButton = document.getElementById("sizing-detect-button");
        var eligible = Boolean(document.getElementById("sizing-detect-environment").value);
        VcfUpgradePrecheckUI._sizing.updateSizingNextButton();
        detectButton.disabled = !eligible || VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated || detectButton.classList.contains("is-busy");
        detectRow.classList.toggle("hidden", !eligible);
        if (!VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated && !detectButton.classList.contains("is-busy")) {
            rowsContainer.replaceChildren();
        }
    }

    VcfUpgradePrecheckUI._sizing.humanizeSizingComponentKey = function (key) {
        var displayName = (VcfUpgradePrecheckUI._sizing.sizingComponentsByKey[key] || {}).displayName;
        if (displayName) {
            return displayName;
        }
        return key.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, function (c) { return c.toUpperCase(); });
    }

    VcfUpgradePrecheckUI._sizing.humanizeSizingSizeKey = function (sizeKey) {
        return VcfUpgradePrecheckUI._sizing.humanizeSizingTierLabel(sizeKey.replace(/_/g, "-"));
    }

    function loadSizingOptions(generation) {
        var rowsContainer = document.getElementById("sizing-form-rows");
        return VcfUpgradePrecheckUI.fetchJson("/api/sizing/options", true).then(function (data) {
            if (generation !== VcfUpgradePrecheckUI._sizing.sizingGeneration) return;
            var components = data.components || {};
            var reference = data.reference || {};
            var vcenter = reference.vcenter || {};
            if (!Object.keys(components).length || !Object.keys(vcenter.cpuCores || {}).length || !Object.keys(vcenter.storageGb || {}).length) {
                throw new Error("Sizing reference data is unavailable. Restore the sizing data files and try again.");
            }
            VcfUpgradePrecheckUI._sizing.sizingComponentsByKey = components;
            VcfUpgradePrecheckUI._sizing.sizingReferenceData = reference;
            rowsContainer.innerHTML = "";
            Object.keys(components).sort().forEach(function (componentKey) {
                var componentInfo = components[componentKey];
                if (componentInfo.treatment === "excluded" || componentInfo.derivedFrom || VcfUpgradePrecheckUI._sizing.SIZING_FLEET_COMPONENT_KEYS.indexOf(componentKey) !== -1 || VcfUpgradePrecheckUI._sizing.SIZING_COMPONENT_KEYS_HANDLED_ELSEWHERE.indexOf(componentKey) !== -1) {
                    return;
                }
                var row = document.createElement("div");
                row.className = "launcher-row";
                row.style.alignItems = "center";

                var checkbox = document.createElement("input");
                checkbox.type = "checkbox";
                checkbox.className = "sizing-include-checkbox";
                checkbox.dataset.componentKey = componentKey;
                checkbox.addEventListener("change", VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate);

                var label = document.createElement("label");
                label.style.flex = "1";
                label.textContent = VcfUpgradePrecheckUI._sizing.humanizeSizingComponentKey(componentKey);
                label.prepend(checkbox);

                row.appendChild(label);

                if (componentInfo.treatment === "temporaryDouble") {
                    var temporaryDoubleIcon = document.createElement("span");
                    temporaryDoubleIcon.className = "result-info-icon";
                    temporaryDoubleIcon.setAttribute("data-tooltip", "Sized twice: the existing vCenter keeps running alongside a temporary replacement during the upgrade, so both are counted until the old one is decommissioned.");
                    VcfUpgradePrecheckUI.setInlineSvg(temporaryDoubleIcon, VcfUpgradePrecheckUI._INFO_ICON);
                    row.appendChild(temporaryDoubleIcon);
                }

                if (componentInfo.referenceDataMissing) {
                    checkbox.disabled = true;
                    var missingNote = document.createElement("span");
                    missingNote.className = "chk-count";
                    missingNote.textContent = "No sizing data available yet";
                    row.appendChild(missingNote);
                } else {
                    var referenceKey = componentInfo.referenceKey || componentKey;
                    var sizeOptions = Object.keys((reference[referenceKey] || {}).cpuCores || {});
                    var isDerivedFromLiveInventory = componentInfo.sizeConstraint === "derivedFromLiveInventoryCount";
                    if (sizeOptions.length === 0) {
                        checkbox.disabled = true;
                    } else if (isDerivedFromLiveInventory) {
                        // No installer screen exists ahead of the real upgrade wizard to read the
                        // tier off of, so this estimator prompts for the counts itself (manually,
                        // or prefilled by the Scan button above) and derives the tier - see
                        // Get-VcfUpgradePrecheckVCenterSizeTier / ComponentUpgradeCoexistence.json's notes
                        // on managementDomainVcenter/workloadDomainVcenter.
                        var hostCountInput = document.createElement("input");
                        hostCountInput.type = "number";
                        hostCountInput.min = "0";
                        hostCountInput.className = "sizing-hostcount-input";
                        hostCountInput.dataset.componentKey = componentKey;
                        hostCountInput.placeholder = "Host count (suggested)";
                        hostCountInput.title = "A suggestion based on live detection - adjust if you expect to grow.";
                        hostCountInput.style.width = "150px";
                        hostCountInput.addEventListener("input", VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate);
                        row.appendChild(hostCountInput);

                        var vmCountInput = document.createElement("input");
                        vmCountInput.type = "number";
                        vmCountInput.min = "0";
                        vmCountInput.className = "sizing-vmcount-input";
                        vmCountInput.dataset.componentKey = componentKey;
                        vmCountInput.placeholder = "VM count (suggested)";
                        vmCountInput.title = "A suggestion based on live detection - adjust if you expect to grow.";
                        vmCountInput.style.width = "150px";
                        vmCountInput.addEventListener("input", VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate);
                        row.appendChild(vmCountInput);

                        var select = document.createElement("select");
                        select.className = "sizing-size-select";
                        select.dataset.componentKey = componentKey;
                        select.classList.add("hidden");
                        select.addEventListener("change", VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate);
                        sizeOptions.forEach(function (sizeKey, sizeIndex) {
                            var option = document.createElement("option");
                            option.value = sizeKey;
                            option.dataset.sizeIndex = String(sizeIndex);
                            option.textContent = VcfUpgradePrecheckUI._sizing.humanizeSizingSizeKey(sizeKey);
                            select.appendChild(option);
                        });
                        row.appendChild(select);

                        var customSizedLabel = document.createElement("label");
                        var customSizedCheckbox = document.createElement("input");
                        customSizedCheckbox.type = "checkbox";
                        customSizedCheckbox.className = "sizing-customsized-checkbox";
                        customSizedCheckbox.dataset.componentKey = componentKey;
                        customSizedCheckbox.title = "Choose a size yourself instead of deriving it from the host/VM counts.";
                        customSizedCheckbox.addEventListener("change", function () {
                            select.classList.toggle("hidden", !customSizedCheckbox.checked);
                            VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate();
                        });
                        customSizedLabel.appendChild(customSizedCheckbox);
                        customSizedLabel.appendChild(document.createTextNode(" Custom sized"));
                        row.appendChild(customSizedLabel);
                    } else if (sizeOptions.length === 1) {
                        var fixedSizeLabel = document.createElement("span");
                        fixedSizeLabel.className = "sizing-size-fixed";
                        fixedSizeLabel.dataset.componentKey = componentKey;
                        fixedSizeLabel.dataset.sizeKey = sizeOptions[0];
                        fixedSizeLabel.textContent = VcfUpgradePrecheckUI._sizing.humanizeSizingSizeKey(sizeOptions[0]);
                        row.appendChild(fixedSizeLabel);
                    } else {
                        var select = document.createElement("select");
                        select.className = "sizing-size-select";
                        select.dataset.componentKey = componentKey;
                        select.addEventListener("change", VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate);
                        sizeOptions.forEach(function (sizeKey) {
                            var option = document.createElement("option");
                            option.value = sizeKey;
                            option.textContent = VcfUpgradePrecheckUI._sizing.humanizeSizingSizeKey(sizeKey);
                            select.appendChild(option);
                        });
                        row.appendChild(select);
                    }
                }

                if (componentInfo.detection) {
                    row.dataset.detectionCheckId = componentInfo.detection.checkId || "";
                    checkbox.classList.add("sizing-detection-checkbox");
                }

                rowsContainer.appendChild(row);
            });
        });
    }

    VcfUpgradePrecheckUI._sizing.sizingComponentEstimateDebounce = null;
    var componentEstimateRevision = 0;

    VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate = function () {
        componentEstimateRevision++;
        if (VcfUpgradePrecheckUI._sizing.sizingComponentEstimateDebounce) {
            clearTimeout(VcfUpgradePrecheckUI._sizing.sizingComponentEstimateDebounce);
        }
        VcfUpgradePrecheckUI._sizing.sizingComponentEstimateDebounce = setTimeout(VcfUpgradePrecheckUI._sizing.refreshSizingComponentEstimate, 300);
    }

    // Mirrors the per-domain applyDomainSelection pattern in VcfUpgradePrecheckUI._sizing.renderSizingPlatformServicesStep,
    // but the vCPU/RAM/disk for host/VM-count-derived components can only be computed server-side,
    // so this calls /api/sizing/estimate and feeds the result into the shared running-total sidebar
    // instead of computing sizes locally.
    VcfUpgradePrecheckUI._sizing.refreshSizingComponentEstimate = function () {
        var generation = VcfUpgradePrecheckUI._sizing.sizingGeneration;
        var revision = componentEstimateRevision;
        var errorBox = document.getElementById("sizing-error");
        errorBox.textContent = "";

        var allComponentKeys = [];
        var selections = [];
        document.querySelectorAll(".sizing-include-checkbox").forEach(function (checkbox) {
            var componentKey = checkbox.dataset.componentKey;
            allComponentKeys.push(componentKey);
            if (!checkbox.checked) {
                return;
            }
            var customSizedCheckbox = document.querySelector(".sizing-customsized-checkbox[data-component-key=\"" + componentKey + "\"]");
            if (customSizedCheckbox && !customSizedCheckbox.checked) {
                var hostCountInput = document.querySelector(".sizing-hostcount-input[data-component-key=\"" + componentKey + "\"]");
                var vmCountInput = document.querySelector(".sizing-vmcount-input[data-component-key=\"" + componentKey + "\"]");
                selections.push({
                    ComponentKey: componentKey,
                    HostCount: parseInt(hostCountInput.value, 10) || 0,
                    VirtualMachineCount: parseInt(vmCountInput.value, 10) || 0
                });
                return;
            }
            var select = document.querySelector(".sizing-size-select[data-component-key=\"" + componentKey + "\"]");
            var fixedSizeLabel = document.querySelector(".sizing-size-fixed[data-component-key=\"" + componentKey + "\"]");
            var sizeKey = select ? select.value : (fixedSizeLabel ? fixedSizeLabel.dataset.sizeKey : "");
            selections.push({ ComponentKey: componentKey, SizeKey: sizeKey });
        });

        var includedKeys = selections.map(function (selection) { return selection.ComponentKey; });
        allComponentKeys.forEach(function (componentKey) {
            if (includedKeys.indexOf(componentKey) === -1) {
                VcfUpgradePrecheckUI._sizing.clearSizingSelection(componentKey);
                delete VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows[componentKey];
            }
        });
        VcfUpgradePrecheckUI._sizing.renderSizingMoreBreakdown();

        if (selections.length === 0) {
            return;
        }

        fetch("/api/sizing/estimate", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ selections: selections })
        }).then(function (response) {
            return response.json().then(function (data) {
                if (!response.ok) {
                    throw new Error(data.error || "Sizing estimate failed");
                }
                return data;
            });
        }).then(function (estimate) {
            if (generation !== VcfUpgradePrecheckUI._sizing.sizingGeneration || revision !== componentEstimateRevision) return;
            (estimate.Components || []).forEach(function (row) {
                var displayName = VcfUpgradePrecheckUI._sizing.humanizeSizingComponentKey(row.ComponentKey);
                var selection = selections.filter(function (s) { return s.ComponentKey === row.ComponentKey; })[0];
                VcfUpgradePrecheckUI._sizing.setSizingSelection(row.ComponentKey, displayName, row.VCpu, row.MemoryGb, row.StorageGb, false, undefined, undefined, undefined,
                    selection && selection.SizeKey ? VcfUpgradePrecheckUI._sizing.humanizeSizingSizeKey(selection.SizeKey) + " size" : "");
                VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows[row.ComponentKey] = [displayName, row.VCpu, row.MemoryGb, row.StorageGb];
            });
            VcfUpgradePrecheckUI._sizing.renderSizingMoreBreakdown();
        }).catch(function (error) {
            if (generation === VcfUpgradePrecheckUI._sizing.sizingGeneration && revision === componentEstimateRevision) {
                errorBox.textContent = error.message || String(error);
            }
        });
    }

    var sizingEnvironmentSelect = document.getElementById("sizing-detect-environment");
    var sizingTargetKey = "";

    VcfUpgradePrecheckUI.renderSizingEnvironmentSelect = function () {
        var previousValue = sizingEnvironmentSelect.value;
        var eligible = VcfUpgradePrecheckUI.environments.filter(function (environment) {
            return environment.environmentType === undefined || environment.environmentType === "VCF5";
        }).sort(function (a, b) {
            return a.name.localeCompare(b.name);
        });
        sizingEnvironmentSelect.replaceChildren(...eligible.map(function (environment) {
            var option = document.createElement("option");
            option.value = environment.id;
            option.textContent = environment.name;
            return option;
        }));
        if (eligible.some(function (environment) { return environment.id === previousValue; })) sizingEnvironmentSelect.value = previousValue;
        updateSizingTarget();
    };

    VcfUpgradePrecheckUI._sizing.sizingDetectPasswordField = VcfUpgradePrecheckUI.buildPasswordField("sizing-detect-password", "Password");
    VcfUpgradePrecheckUI._sizing.sizingDetectPasswordField.style.minWidth = "160px";
    document.getElementById("sizing-detect-password-wrap").appendChild(VcfUpgradePrecheckUI._sizing.sizingDetectPasswordField);

    function updateSizingTarget() {
        var environment = VcfUpgradePrecheckUI.environments.find(function (entry) { return entry.id === sizingEnvironmentSelect.value; });
        var target = environment ? VcfUpgradePrecheckUI.environmentRunTarget(environment) : null;
        var key = target ? JSON.stringify([environment.id, target.fqdn, target.username]) : "";
        if (key !== sizingTargetKey) {
            sizingTargetKey = key;
            VcfUpgradePrecheckUI._sizing.resetSizingWizard();
        }
        VcfUpgradePrecheckUI._sizing.updateSizingGateState();
        var label = VcfUpgradePrecheckUI._sizing.sizingDetectPasswordField.querySelector("label");
        label.textContent = target ? "Password for " + target.username + " (API/UI)" : "Password";
    }

    // The detected current tier is only a floor driven by today's live host/VM count, not a hard
    // minimum - the destination vCenter size is a free choice, so this only pre-selects the
    // detected tier as a sensible default rather than disabling anything smaller.
    VcfUpgradePrecheckUI._sizing.applyDetectedVCenterSizeTier = function (data) {
        if (!data.currentSizeTier) {
            return;
        }
        document.querySelectorAll(".sizing-size-select[data-component-key]").forEach(function (select) {
            if (!select.classList.contains("sizing-size-select") || select.closest === undefined) {
                return;
            }
            var isVCenterSelect = document.querySelector(".sizing-hostcount-input[data-component-key=\"" + select.dataset.componentKey + "\"]");
            if (!isVCenterSelect) {
                return;
            }
            var currentTierOption = select.querySelector("option[value=\"" + data.currentSizeTier.toLowerCase() + "\"]");
            if (currentTierOption) {
                select.value = currentTierOption.value;
            }
        });
    }

    function applySizingDetection(snapshot) {
        document.querySelectorAll(".sizing-hostcount-input").forEach(function (input) { input.value = snapshot.hostCount; });
        document.querySelectorAll(".sizing-vmcount-input").forEach(function (input) { input.value = snapshot.virtualMachineCount; });
        document.querySelectorAll(".sizing-detection-checkbox").forEach(function (checkbox) { checkbox.checked = !!snapshot.supervisorPresent; });
        VcfUpgradePrecheckUI._sizing.applyDetectedVCenterSizeTier(snapshot);
        VcfUpgradePrecheckUI._sizing.scheduleSizingComponentEstimate();
    }

    VcfUpgradePrecheckUI._sizing.detectSizingValues = async function () {
        var errorBox = document.getElementById("sizing-detect-error");
        var environmentId = sizingEnvironmentSelect.value;
        var passwordField = document.getElementById("sizing-detect-password");
        var detectButton = document.getElementById("sizing-detect-button");
        if (detectButton.disabled) return;
        errorBox.textContent = "";

        if (!passwordField.value) {
            errorBox.textContent = "Enter the environment’s password to start the scan.";
            passwordField.focus();
            return;
        }

        var generation = VcfUpgradePrecheckUI._sizing.sizingGeneration;
        var statusBox = document.getElementById("sizing-detect-status");
        detectButton.disabled = true;
        detectButton.classList.add("is-busy");
        VcfUpgradePrecheckUI._sizing.updateSizingNextButton();
        statusBox.textContent = "Elapsed time 0s";
        statusBox.classList.remove("hidden");
        var detectStartTime = Date.now();
        var detectTimer = setInterval(function () {
            var runningSeconds = Math.floor((Date.now() - detectStartTime) / 1000);
            statusBox.textContent = "Elapsed time " + runningSeconds + "s";
        }, 1000);
        VcfUpgradePrecheckUI._sizing.sizingDetectTimer = detectTimer;

        try {
            var response = await fetch("/api/sizing/detect", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ environmentId: environmentId, password: passwordField.value })
            });
            var data = await response.json();
            if (generation !== VcfUpgradePrecheckUI._sizing.sizingGeneration) return;
            if (!response.ok) throw new Error(data.error || "Sizing detection failed");
            await loadSizingOptions(generation);
            if (generation !== VcfUpgradePrecheckUI._sizing.sizingGeneration) return;
            applySizingDetection(data.managementDomainVCenter || {});
            VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated = true;
            VcfUpgradePrecheckUI._sizing.sizingEnvironmentId = environmentId;
            VcfUpgradePrecheckUI._sizing.sizingDetectedData = data;
            VcfUpgradePrecheckUI._sizing.renderSizingStepper();
            var elapsedSeconds = ((Date.now() - detectStartTime) / 1000).toFixed(1);
            statusBox.textContent = "Scan completed in " + elapsedSeconds + "s";
        } catch (error) {
            if (generation === VcfUpgradePrecheckUI._sizing.sizingGeneration) {
                statusBox.classList.add("hidden");
                errorBox.textContent = error.message || String(error);
            }
        } finally {
            clearInterval(detectTimer);
            if (generation === VcfUpgradePrecheckUI._sizing.sizingGeneration) {
                detectButton.classList.remove("is-busy");
                VcfUpgradePrecheckUI._sizing.updateSizingGateState();
            }
        }
    }

    document.getElementById("sizing-card-header").addEventListener("click", function () {
        document.getElementById("sizing-card").classList.toggle("collapsed");
    });
    document.getElementById("sizingCancelButton").addEventListener("click", function () {
        var message = VcfUpgradePrecheckUI._sizing.sizingHasUnsavedEstimate()
            ? "You haven't saved this resource estimate. Are you sure you want to cancel without saving?"
            : "Cancel this estimate? Your progress will be lost.";
        if (window.confirm(message)) {
            VcfUpgradePrecheckUI._sizing.resetSizingWizard();
        }
    });
    window.addEventListener("beforeunload", function (event) {
        if (!VcfUpgradePrecheckUI._sizing.sizingHasUnsavedEstimate()) {
            return;
        }
        event.preventDefault();
        event.returnValue = "";
    });
    document.getElementById("sizing-detect-button").addEventListener("click", VcfUpgradePrecheckUI._sizing.detectSizingValues);
    document.getElementById("sizing-detect-password").addEventListener("input", VcfUpgradePrecheckUI._sizing.updateSizingNextButton);
    sizingEnvironmentSelect.addEventListener("change", updateSizingTarget);
    document.getElementById("sizingNextButton").addEventListener("click", function () {
        VcfUpgradePrecheckUI._sizing.showSizingStep(Math.min(VcfUpgradePrecheckUI._sizing.sizingStepIndex + 1, VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1));
    });
    document.getElementById("sizingBackButton").addEventListener("click", function () {
        VcfUpgradePrecheckUI._sizing.showSizingStep(Math.max(VcfUpgradePrecheckUI._sizing.sizingStepIndex - 1, 0));
    });
    VcfUpgradePrecheckUI._sizing.updateSizingGateState();
    VcfUpgradePrecheckUI._sizing.renderSizingStepper();
    VcfUpgradePrecheckUI._sizing.showSizingStep(0);


})();
