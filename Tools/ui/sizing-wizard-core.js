"use strict";

(function () {
    // ---- Upgrade Resource Estimator: shared state, wizard navigation, totals/breakdown, refine step, save/export ----

    VcfUpgradePrecheckUI._sizing.sizingComponentsByKey = {};
    VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated = false;
    VcfUpgradePrecheckUI._sizing.sizingReferenceData = {};
    VcfUpgradePrecheckUI._sizing.sizingDetectedData = {};
    VcfUpgradePrecheckUI._sizing.sizingSelections = {};
    VcfUpgradePrecheckUI._sizing.SIZING_STEPS = ["connect", "vcenter", "runtime", "mgmtservices", "fleet", "more", "refine"];
    VcfUpgradePrecheckUI._sizing.SIZING_STEP_LABELS = ["Connect", "vCenter", "Services Runtime", "VCF Management Services", "VCF Fleet Components", "More Components", "Refinement"];
    VcfUpgradePrecheckUI._sizing.sizingStepIndex = 0;
    VcfUpgradePrecheckUI._sizing.sizingMaxStepReached = 0;
    VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio = 1;
    VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio = 1;
    VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters = 1;
    VcfUpgradePrecheckUI._sizing.sizingEnvironmentId = "";
    VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = false;
    VcfUpgradePrecheckUI._sizing.sizingGeneration = 0;
    VcfUpgradePrecheckUI._sizing.sizingVCenterTargets = new Map();

    VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget = function () {
        return Array.from(VcfUpgradePrecheckUI._sizing.sizingVCenterTargets.values()).some(function (target) {
            return !target.storagePreset;
        });
    };

    VcfUpgradePrecheckUI._sizing.updateSizingNextButton = function () {
        var scanRequired = !VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated;
        var invalidSize = VcfUpgradePrecheckUI._sizing.sizingStepIndex === 1 &&
            VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget();
        document.getElementById("sizingNextButton").disabled = scanRequired || invalidSize;
        if (invalidSize) {
            VcfUpgradePrecheckUI.setPrerequisiteNotice("sizing-not-evaluated", "Compatible vCenter storage required",
                "Choose a vCenter size with a storage preset that fits the current disk to continue.",
                "Go to vCenter size", function () {
                    var target = document.querySelector('#sizing-vcenter-list select[aria-invalid="true"]');
                    if (!target) return null;
                    var group = target.closest(".sizing-vcenter-block.collapsed");
                    if (group) group.querySelector(".card-header-toggle").click();
                    var options = target.closest(".sizing-advanced-options");
                    if (options) options.open = true;
                    return target;
                });
        } else if (scanRequired) {
            VcfUpgradePrecheckUI._sizing.showSizingScanPrerequisite();
        } else {
            VcfUpgradePrecheckUI.setPrerequisiteNotice("sizing-not-evaluated");
        }
    };

    VcfUpgradePrecheckUI._sizing.buildSizingDisclosure = function (group, body, label, collapsed, onToggle) {
        var header = VcfUpgradePrecheckUI.el("button", "chk-area-header card-header-toggle");
        var chevron = VcfUpgradePrecheckUI.el("span", "chk-area-toggle", "▼");
        chevron.setAttribute("aria-hidden", "true");
        header.type = "button";
        header.setAttribute("aria-controls", body.id);
        header.setAttribute("aria-expanded", String(!collapsed));
        header.append(chevron, VcfUpgradePrecheckUI.el("span", null, label));
        group.classList.toggle("collapsed", collapsed);
        header.addEventListener("click", function () {
            var isCollapsed = group.classList.toggle("collapsed");
            header.setAttribute("aria-expanded", String(!isCollapsed));
            onToggle(isCollapsed);
        });
        group.append(header, body);
    };

    VcfUpgradePrecheckUI._sizing.renderSizingStepper = function () {
        var stepperEl = document.getElementById("sizingStepper");
        var invalidVCenterTarget = VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget();
        stepperEl.innerHTML = "";
        VcfUpgradePrecheckUI._sizing.SIZING_STEPS.forEach(function (step, i) {
            var done = i < VcfUpgradePrecheckUI._sizing.sizingStepIndex;
            var active = i === VcfUpgradePrecheckUI._sizing.sizingStepIndex;
            var reachable = i <= VcfUpgradePrecheckUI._sizing.sizingMaxStepReached &&
                (i === 0 || VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated) && (i <= 1 || !invalidVCenterTarget);
            var dotCls = done ? "s-dot done" : active ? "s-dot active" : "s-dot";
            if (reachable && !active) {
                dotCls += " reachable";
            }
            var lblCls = active ? "s-label active" : "s-label";

            var stepEl = document.createElement("div");
            stepEl.className = "s-step";
            stepEl.dataset.stepIndex = String(i);

            var dot = document.createElement("button");
            dot.type = "button";
            dot.className = dotCls;
            dot.textContent = done ? "✓" : String(i + 1);
            dot.disabled = !reachable || active;
            dot.setAttribute("aria-label", VcfUpgradePrecheckUI._sizing.SIZING_STEP_LABELS[i] + (active ? ", current step" : done ? ", completed step" : ", upcoming step"));
            if (active) dot.setAttribute("aria-current", "step");
            stepEl.appendChild(dot);

            var lbl = document.createElement("div");
            lbl.className = lblCls;
            lbl.textContent = VcfUpgradePrecheckUI._sizing.SIZING_STEP_LABELS[i];
            stepEl.appendChild(lbl);

            stepperEl.appendChild(stepEl);

            if (i < VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1) {
                var connector = document.createElement("div");
                connector.className = "s-connector";
                var line = document.createElement("div");
                line.className = "s-line" + (done ? " done" : "");
                connector.appendChild(line);
                stepperEl.appendChild(connector);
            }
        });
        stepperEl.querySelectorAll(".s-dot.reachable").forEach(function (dot) {
            dot.addEventListener("click", function () {
                var step = dot.closest(".s-step");
                var targetIndex = parseInt(step.dataset.stepIndex, 10);
                VcfUpgradePrecheckUI._sizing.showSizingStep(targetIndex);
            });
        });
    }

    VcfUpgradePrecheckUI._sizing.resetSizingWizard = function () {
        VcfUpgradePrecheckUI._sizing.sizingGeneration++;
        clearInterval(VcfUpgradePrecheckUI._sizing.sizingDetectTimer);
        clearTimeout(VcfUpgradePrecheckUI._sizing.sizingComponentEstimateDebounce);
        VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated = false;
        VcfUpgradePrecheckUI._sizing.sizingComponentsByKey = {};
        VcfUpgradePrecheckUI._sizing.sizingReferenceData = {};
        VcfUpgradePrecheckUI._sizing.sizingDetectedData = {};
        VcfUpgradePrecheckUI._sizing.sizingSelections = {};
        VcfUpgradePrecheckUI._sizing.sizingStepIndex = 0;
        VcfUpgradePrecheckUI._sizing.sizingMaxStepReached = 0;
        VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio = 1;
        VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio = 1;
        VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters = 1;
        VcfUpgradePrecheckUI._sizing.sizingEnvironmentId = "";
        VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = false;
        VcfUpgradePrecheckUI._sizing.sizingVCenterTargets.clear();
        VcfUpgradePrecheckUI._sizing.sizingMorePlatformRows = {};
        VcfUpgradePrecheckUI._sizing.sizingMoreGenericRows = {};
        VcfUpgradePrecheckUI._sizing.collapsedSizingDomains = {};
        VcfUpgradePrecheckUI._sizing.collapsedSizingPlatformDomains = {};
        VcfUpgradePrecheckUI._sizing.sizingApplyRuntimeSelectionFn = null;
        VcfUpgradePrecheckUI._sizing.sizingLogMgmtContribution = null;
        VcfUpgradePrecheckUI._sizing.sizingRealtimeContribution = null;
        VcfUpgradePrecheckUI._sizing.sizingMgmtLastDepotValue = "include";
        VcfUpgradePrecheckUI._sizing.sizingMgmtLastIdBrokerValue = "include";
        document.getElementById("sizing-detect-password").value = "";
        document.querySelectorAll(".sizing-step-panel select").forEach(function (select) {
            if (select.id === "sizing-detect-environment") {
                return;
            }
            var defaultOption = Array.prototype.find.call(select.options, function (opt) { return opt.defaultSelected; });
            select.selectedIndex = defaultOption ? defaultOption.index : 0;
        });
        document.querySelectorAll(".sizing-step-panel input[type=number]").forEach(function (input) {
            input.value = input.defaultValue;
        });
        document.getElementById("sizing-detect-button").classList.remove("is-busy");
        document.getElementById("sizing-detect-error").textContent = "";
        document.getElementById("sizing-error").textContent = "";
        document.getElementById("sizing-vcenter-list").replaceChildren();
        document.getElementById("sizing-platform-list").replaceChildren();
        document.getElementById("sizing-detect-status").classList.add("hidden");
        VcfUpgradePrecheckUI._sizing.updateSizingGateState();
        VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal();
        VcfUpgradePrecheckUI._sizing.renderSizingMoreBreakdown();
        VcfUpgradePrecheckUI._sizing.showSizingStep(0);
    }

    VcfUpgradePrecheckUI._sizing.showSizingStep = function (index) {
        if (index > 0 && !VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated) {
            // Scanning an Environment is required before anything past Connect.
            index = 0;
        }
        if (index > 1 && VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget()) index = 1;
        VcfUpgradePrecheckUI._sizing.sizingStepIndex = index;
        VcfUpgradePrecheckUI._sizing.sizingMaxStepReached = Math.max(VcfUpgradePrecheckUI._sizing.sizingMaxStepReached, index);
        document.querySelectorAll(".sizing-step-panel").forEach(function (panel, i) {
            panel.classList.toggle("active", i === index);
        });
        VcfUpgradePrecheckUI._sizing.renderSizingStepper();
        document.getElementById("sizingSidebar").classList.toggle("hidden", index === 0);
        document.getElementById("sizingBackButton").classList.toggle("hidden", index === 0);
        document.getElementById("sizingNextButton").classList.toggle("hidden", index === VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1);
        VcfUpgradePrecheckUI._sizing.updateSizingNextButton();
        document.getElementById("sizingSaveButton").classList.toggle("hidden", index !== VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1);
        document.getElementById("sizingDownloadButton").classList.toggle("hidden", index !== VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1);
        if (index === 1) {
            VcfUpgradePrecheckUI._sizing.renderSizingVCenterStep();
        } else if (index === 2) {
            VcfUpgradePrecheckUI._sizing.renderSizingRuntimeStep();
        } else if (index === 3) {
            VcfUpgradePrecheckUI._sizing.renderSizingMgmtServicesStep();
        } else if (index === 4) {
            VcfUpgradePrecheckUI._sizing.renderSizingFleetStep();
        } else if (index === 5) {
            VcfUpgradePrecheckUI._sizing.renderSizingPlatformServicesStep();
        } else if (index === 6) {
            VcfUpgradePrecheckUI._sizing.renderSizingRefineStep();
        }
    }

    // True only on the Refinement step (the final step, where Save lives) with changes made
    // since the last successful save - everywhere else, leaving is non-destructive.
    VcfUpgradePrecheckUI._sizing.sizingHasUnsavedEstimate = function () {
        return VcfUpgradePrecheckUI._sizing.sizingStepIndex === VcfUpgradePrecheckUI._sizing.SIZING_STEPS.length - 1 && VcfUpgradePrecheckUI._sizing.sizingEstimateDirty && Object.keys(VcfUpgradePrecheckUI._sizing.sizingSelections).length > 0;
    }

    VcfUpgradePrecheckUI._sizing.humanizeSizingLabel = function (text) {
        return text.replace(/([a-z])([A-Z])/g, "$1 $2").replace(/^./, function (c) { return c.toUpperCase(); });
    }

    // VcfUpgradePrecheckUI._sizing.humanizeSizingLabel() only splits words at a lowercase->uppercase boundary, so raw select
    // values that are already all-lowercase (e.g. "firstinstance", "highavailability") pass
    // through with no space inserted. These two values have no camelCase boundary to exploit,
    // so they need an explicit lookup instead.
    VcfUpgradePrecheckUI._sizing.SIZING_INSTANCE_LABELS = { firstinstance: "First Instance", additionalinstance: "Additional Instance" };
    VcfUpgradePrecheckUI._sizing.SIZING_AVAILABILITY_LABELS = { simple: "Simple", highavailability: "High Availability" };

    VcfUpgradePrecheckUI._sizing.humanizeSizingInstanceLabel = function (instance) {
        return VcfUpgradePrecheckUI._sizing.SIZING_INSTANCE_LABELS[instance] || VcfUpgradePrecheckUI._sizing.humanizeSizingLabel(instance);
    }

    VcfUpgradePrecheckUI._sizing.humanizeSizingAvailabilityLabel = function (availability) {
        return VcfUpgradePrecheckUI._sizing.SIZING_AVAILABILITY_LABELS[availability] || VcfUpgradePrecheckUI._sizing.humanizeSizingLabel(availability);
    }

    VcfUpgradePrecheckUI._sizing.setSizingSelection = function (componentKey, displayName, vCpu, memoryGb, storageGb, isDelta, peakVCpu, peakMemoryGb, peakStorageGb, configSummary, services) {
        VcfUpgradePrecheckUI._sizing.sizingSelections[componentKey] = {
            displayName: displayName,
            vCpu: vCpu,
            memoryGb: memoryGb,
            storageGb: storageGb,
            isDelta: !!isDelta,
            // Human-readable recipe of the wizard selections that produced this row (e.g.
            // "Small size, Standard storage") so the saved report can be used to reproduce the
            // configuration without re-deriving it from raw vCPU/RAM/disk numbers.
            configSummary: configSummary || "",
            // For a "net change" row, the old appliance is still running (and already accounted
            // for in the environment's current capacity) while the new one is deployed alongside
            // it, so the temporary swing capacity needed is the new appliance's full footprint,
            // not the smaller net change. Non-delta rows have no swing period, so peak == steady state.
            peakVCpu: isDelta ? peakVCpu : vCpu,
            peakMemoryGb: isDelta ? peakMemoryGb : memoryGb,
            peakStorageGb: isDelta ? peakStorageGb : storageGb,
            // Services that run inside this component's footprint rather than as their own
            // appliance (e.g. Log Management inside the Services Runtime Worker Nodes pool) -
            // already counted in the vCpu/memoryGb/storageGb above, listed here only so the
            // report can surface them in its own "Service Configuration" section.
            services: services || []
        };
        VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = true;
        VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal();
    }

    VcfUpgradePrecheckUI._sizing.formatSizingNumber = function (value, isDelta) {
        if (isDelta && value > 0) {
            return "+" + value;
        }
        return String(value);
    }

    VcfUpgradePrecheckUI._sizing.isSizingVCenterComponentKey = function (key) {
        return key === "managementDomainVcenter" || key.indexOf("workloadDomainVcenter-") === 0;
    }

    // Shared by VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal() (rendering) and VcfUpgradePrecheckUI._sizing.saveSizingEstimate() (the JSON file
    // written on Save), so the two never drift apart.
    VcfUpgradePrecheckUI._sizing.computeSizingTotals = function () {
        var totalVCpu = 0, totalMemoryGb = 0, totalStorageGb = 0;
        var nonVCenterPeakVCpu = 0, nonVCenterPeakMemoryGb = 0, nonVCenterPeakStorageGb = 0;
        var vCenterPeaks = [];
        var anyDelta = false;
        var rows = Object.keys(VcfUpgradePrecheckUI._sizing.sizingSelections).map(function (key) {
            var s = VcfUpgradePrecheckUI._sizing.sizingSelections[key];
            totalVCpu += s.vCpu;
            totalMemoryGb += s.memoryGb;
            totalStorageGb += s.storageGb;
            if (s.isDelta && VcfUpgradePrecheckUI._sizing.isSizingVCenterComponentKey(key)) {
                vCenterPeaks.push({ displayName: s.displayName, peakVCpu: s.peakVCpu, peakMemoryGb: s.peakMemoryGb, peakStorageGb: s.peakStorageGb });
            } else {
                nonVCenterPeakVCpu += s.peakVCpu;
                nonVCenterPeakMemoryGb += s.peakMemoryGb;
                nonVCenterPeakStorageGb += s.peakStorageGb;
            }
            anyDelta = anyDelta || s.isDelta;
            return { componentKey: key, displayName: s.displayName, vCpu: s.vCpu, memoryGb: s.memoryGb, storageGb: s.storageGb, isDelta: s.isDelta, configSummary: s.configSummary, services: s.services || [] };
        });

        // Flattened across all components, so the report can render a single "Service
        // Configuration" section for services that don't have a 1:1 relationship with a
        // component (e.g. Log Management running inside the Worker Nodes pool) without the
        // reader having to infer that from the component rows' vCPU/RAM/disk totals.
        var services = [];
        rows.forEach(function (row) {
            row.services.forEach(function (service) {
                services.push({
                    name: service.name,
                    hostComponent: row.displayName,
                    vCpu: service.vCpu,
                    memoryGb: service.memoryGb,
                    storageGb: service.storageGb,
                    configSummary: service.configSummary || ""
                });
            });
        });

        // vCenter swing space only needs to cover as many vCenters as are upgraded at once,
        // not every vCenter's peak added together - the rest queue behind the concurrency limit.
        // Worst case is the N largest appliances running concurrently, so sum the top
        // `concurrentVCenters` peaks per metric rather than averaging across all of them.
        var concurrentVCenters = Math.min(VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters, vCenterPeaks.length) || vCenterPeaks.length;
        var sumTopPeaks = function (metric) {
            return vCenterPeaks.map(function (p) { return p[metric]; })
                .sort(function (a, b) { return b - a; })
                .slice(0, concurrentVCenters)
                .reduce(function (sum, v) { return sum + v; }, 0);
        };
        var vCenterPeakShareVCpu = sumTopPeaks("peakVCpu");
        var vCenterPeakShareMemoryGb = sumTopPeaks("peakMemoryGb");
        var vCenterPeakShareStorageGb = sumTopPeaks("peakStorageGb");
        return {
            rows: rows,
            services: services,
            anyDelta: anyDelta,
            totalVCpu: totalVCpu,
            totalMemoryGb: totalMemoryGb,
            totalStorageGb: totalStorageGb,
            concurrentVCenters: concurrentVCenters,
            vCenterCount: vCenterPeaks.length,
            vCenterPeaks: vCenterPeaks,
            peakTotalVCpu: nonVCenterPeakVCpu + vCenterPeakShareVCpu,
            peakTotalMemoryGb: nonVCenterPeakMemoryGb + vCenterPeakShareMemoryGb,
            peakTotalStorageGb: nonVCenterPeakStorageGb + vCenterPeakShareStorageGb,
            physicalVCpu: totalVCpu / VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio,
            physicalMemoryGb: totalMemoryGb / VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio
        };
    }

    VcfUpgradePrecheckUI._sizing.buildSizingRowsTable = function (headers, rows) {
        var table = document.createElement("table");
        table.className = "rows-table";
        var thead = document.createElement("thead");
        var headRow = document.createElement("tr");
        headers.forEach(function (headerText) {
            var th = document.createElement("th");
            th.textContent = headerText;
            headRow.appendChild(th);
        });
        thead.appendChild(headRow);
        table.appendChild(thead);
        var tbody = document.createElement("tbody");
        rows.forEach(function (cells) {
            var tr = document.createElement("tr");
            cells.forEach(function (cellValue) {
                var td = document.createElement("td");
                td.textContent = cellValue;
                tr.appendChild(td);
            });
            tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        return table;
    }

    VcfUpgradePrecheckUI._sizing.renderSizingBreakdownBox = function (box, rows, headers, includedNoteText) {
        box.innerHTML = "";
        if (rows.length === 0) {
            return;
        }
        if (includedNoteText) {
            var note = document.createElement("p");
            note.className = "chk-count included-in-pool-note";
            note.textContent = includedNoteText;
            box.appendChild(note);
        }
        box.appendChild(VcfUpgradePrecheckUI._sizing.buildSizingRowsTable(headers, rows));
    }

    VcfUpgradePrecheckUI._sizing.sizingRowCell = function (text, opts) {
        var td = document.createElement("td");
        if (opts && opts.numeric) {
            td.className = "num";
        }
        if (opts && opts.title) {
            td.title = opts.title;
        }
        td.textContent = text;
        return td;
    }

    VcfUpgradePrecheckUI._sizing.sizingRow = function (cells, rowClass) {
        var tr = document.createElement("tr");
        if (rowClass) {
            tr.className = rowClass;
        }
        cells.forEach(function (cell) {
            tr.appendChild(cell);
        });
        return tr;
    }

    VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal = function () {
        var box = document.getElementById("sizing-running-total");
        var noteBox = document.getElementById("sizing-running-total-note");
        var totals = VcfUpgradePrecheckUI._sizing.computeSizingTotals();

        box.innerHTML = "";
        totals.rows.forEach(function (row) {
            var label = row.displayName + (row.isDelta ? " (net change)" : "");
            box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
                VcfUpgradePrecheckUI._sizing.sizingRowCell(label, { title: row.configSummary || "" }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(row.vCpu, row.isDelta), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(row.memoryGb, row.isDelta), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(row.storageGb, row.isDelta), { numeric: true })
            ]));
        });
        box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
            VcfUpgradePrecheckUI._sizing.sizingRowCell("Total (steady state)"),
            VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(totals.totalVCpu, totals.anyDelta), { numeric: true }),
            VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(totals.totalMemoryGb, totals.anyDelta), { numeric: true }),
            VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(totals.totalStorageGb, totals.anyDelta), { numeric: true })
        ], "sizing-totals-row"));
        if (totals.anyDelta) {
            totals.vCenterPeaks.forEach(function (peak) {
                box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
                    VcfUpgradePrecheckUI._sizing.sizingRowCell(peak.displayName + " peak swing capacity (old + new side by side)"),
                    VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(peak.peakVCpu)), { numeric: true }),
                    VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(peak.peakMemoryGb)), { numeric: true }),
                    VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(peak.peakStorageGb)), { numeric: true })
                ], "sizing-peak-row"));
            });
            var peakLabel = totals.vCenterCount > 0 && totals.concurrentVCenters === totals.vCenterCount ?
                "Total peak swing capacity (upgrading all " + totals.vCenterCount + " vCenter" + (totals.vCenterCount === 1 ? "" : "s") + " at once)" :
                "Total peak swing capacity (upgrading " + totals.concurrentVCenters + " of " + totals.vCenterCount + " vCenters at once - see \"vCenters upgraded concurrently\" above)";
            box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
                VcfUpgradePrecheckUI._sizing.sizingRowCell(peakLabel),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(totals.peakTotalVCpu)), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(totals.peakTotalMemoryGb)), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.round(totals.peakTotalStorageGb)), { numeric: true })
            ], "sizing-totals-row sizing-peak-row"));
        }
        // Omitted at the 1:1 default since it would just duplicate the steady-state row above;
        // shown only once overcommitment makes the physical footprint genuinely different.
        if (VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio !== 1 || VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio !== 1) {
            box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
                VcfUpgradePrecheckUI._sizing.sizingRowCell("Physical resources needed (at " + VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio + ":1 CPU, " + VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio + ":1 memory)"),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.ceil(totals.physicalVCpu)), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(String(Math.ceil(totals.physicalMemoryGb)), { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(VcfUpgradePrecheckUI._sizing.formatSizingNumber(totals.totalStorageGb, totals.anyDelta), { numeric: true })
            ], "sizing-totals-row sizing-peak-row"));
        }
        if (noteBox) {
            var notes = [];
            if (totals.anyDelta) {
                notes.push("\"Net change\" rows are the delta versus what's running today. \"Peak swing capacity\" is the extra vCPU/RAM/disk needed while old and new appliances run side by side; the total scales to how many vCenters you upgrade at once (set on the vCenter step, or later on Refinement).");
            }
            notes.push("\"Physical resources needed\" applies the overcommitment ratios from the Refinement step (default 1:1) to estimate physical host CPU cores and RAM required.");
            noteBox.textContent = notes.join(" ");
        }
        VcfUpgradePrecheckUI._sizing.renderSizingServiceConfigTable(totals.services);
    }

    VcfUpgradePrecheckUI._sizing.renderSizingServiceConfigTable = function (services) {
        var box = document.getElementById("sizing-running-total-services");
        if (!box) {
            return;
        }
        var section = box.closest(".sizing-service-config-section");
        if (section) {
            section.classList.toggle("hidden", services.length === 0);
        }
        box.innerHTML = "";
        services.forEach(function (service) {
            box.appendChild(VcfUpgradePrecheckUI._sizing.sizingRow([
                VcfUpgradePrecheckUI._sizing.sizingRowCell(service.name),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(service.hostComponent),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(service.vCpu, { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(service.memoryGb, { numeric: true }),
                VcfUpgradePrecheckUI._sizing.sizingRowCell(service.storageGb, { numeric: true })
            ]));
        });
    }

    VcfUpgradePrecheckUI.savedSizingEstimates = new Map();

    VcfUpgradePrecheckUI._sizing.buildSizingEstimatePayload = function () {
        var totals = VcfUpgradePrecheckUI._sizing.computeSizingTotals();
        return {
            savedAt: new Date().toISOString(),
            environmentId: VcfUpgradePrecheckUI._sizing.sizingEnvironmentId,
            cpuOvercommitRatio: VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio,
            memOvercommitRatio: VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio,
            concurrentVCenters: VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters,
            components: totals.rows,
            services: totals.services,
            totals: {
                vCpu: totals.totalVCpu,
                memoryGb: totals.totalMemoryGb,
                storageGb: totals.totalStorageGb,
                peakVCpu: totals.peakTotalVCpu,
                peakMemoryGb: totals.peakTotalMemoryGb,
                peakStorageGb: totals.peakTotalStorageGb,
                physicalVCpu: totals.physicalVCpu,
                physicalMemoryGb: totals.physicalMemoryGb
            }
        };
    }

    VcfUpgradePrecheckUI._sizing.saveSizingEstimate = function () {
        if (!VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated || VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget()) return;
        var btn = document.getElementById("sizingSaveButton");
        var payload = VcfUpgradePrecheckUI._sizing.buildSizingEstimatePayload();
        var generation = VcfUpgradePrecheckUI._sizing.sizingGeneration;
        btn.disabled = true;
        btn.textContent = "Saving…";
        VcfUpgradePrecheckUI.postJson("/api/sizing/save-estimate", { environmentId: payload.environmentId, estimate: payload }).then(function () {
            VcfUpgradePrecheckUI.savedSizingEstimates.set(payload.environmentId, payload);
            if (generation !== VcfUpgradePrecheckUI._sizing.sizingGeneration) return;
            VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = false;
            document.getElementById("sizing-card").classList.add("collapsed");
        }).catch(function (err) {
            if (generation === VcfUpgradePrecheckUI._sizing.sizingGeneration) {
                VcfUpgradePrecheckUI.showErrorNotification(err.message || "Failed to save the resource estimate.");
            }
        }).finally(function () {
            btn.disabled = false;
            btn.textContent = "Save";
        });
    }

    VcfUpgradePrecheckUI._sizing.buildSizingEstimateHtmlDocument = function () {
        var payload = VcfUpgradePrecheckUI._sizing.buildSizingEstimatePayload();
        var totalsTable = document.querySelector("#sizingSidebar .sizing-totals-table").outerHTML;
        var serviceSection = document.querySelector(".sizing-service-config-section");
        var serviceTable = (serviceSection && !serviceSection.classList.contains("hidden")) ? serviceSection.outerHTML : "";
        return "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Management Resources Upgrade Estimate</title>" +
            "<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;} table{border-collapse:collapse;width:100%;} " +
            "th,td{padding:6px 10px;text-align:right;border-bottom:1px solid #ddd;} th:first-child,td:first-child{text-align:left;}</style></head><body>" +
            "<h2>Management Resources Upgrade Estimate</h2>" +
            "<p>Environment: " + VcfUpgradePrecheckUI.escapeHtml(VcfUpgradePrecheckUI._sizing.sizingEnvironmentId || "") + "<br>Saved at: " + VcfUpgradePrecheckUI.escapeHtml(payload.savedAt) + "</p>" +
            totalsTable + serviceTable + "</body></html>";
    }

    VcfUpgradePrecheckUI._sizing.downloadSizingEstimateHtml = function () {
        if (!VcfUpgradePrecheckUI._sizing.sizingEnvironmentEvaluated || VcfUpgradePrecheckUI._sizing.sizingHasInvalidVCenterTarget()) return;
        var blob = new Blob([VcfUpgradePrecheckUI._sizing.buildSizingEstimateHtmlDocument()], { type: "text/html" });
        var url = URL.createObjectURL(blob);
        var link = document.createElement("a");
        link.href = url;
        link.download = "resource-estimation-" + (VcfUpgradePrecheckUI._sizing.sizingEnvironmentId || "estimate") + ".html";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        URL.revokeObjectURL(url);
    }

    document.getElementById("sizingSaveButton").addEventListener("click", VcfUpgradePrecheckUI._sizing.saveSizingEstimate);
    document.getElementById("sizingDownloadButton").addEventListener("click", VcfUpgradePrecheckUI._sizing.downloadSizingEstimateHtml);

    // Both the vCenter step and the Refinement step expose a "vCenters upgraded concurrently"
    // control over the same VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters state, so the setting is visible where
    // the peak swing capacity total is first shown, not just buried in Refinement. Shared here
    // so the two selects stay in sync with each other and with the vCenter count from Scan.
    VcfUpgradePrecheckUI._sizing.CONCURRENT_VCENTER_SELECT_IDS = ["sizing-vcenter-concurrent", "sizing-refine-concurrent-vcenters"];

    VcfUpgradePrecheckUI._sizing.syncConcurrentVCenterSelects = function () {
        var totalVCenters = VcfUpgradePrecheckUI._sizing.getSizingVCenterEntries().length;
        var optionCount = Math.max(totalVCenters, 1);
        if (VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters > optionCount) {
            VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters = optionCount;
        }
        VcfUpgradePrecheckUI._sizing.CONCURRENT_VCENTER_SELECT_IDS.forEach(function (selectId) {
            var select = document.getElementById(selectId);
            if (!select) {
                return;
            }
            if (parseInt(select.dataset.optionCount, 10) !== optionCount) {
                select.dataset.optionCount = String(optionCount);
                select.innerHTML = "";
                for (var optionIndex = 1; optionIndex <= optionCount; optionIndex++) {
                    var option = document.createElement("option");
                    option.value = String(optionIndex);
                    option.textContent = String(optionIndex);
                    select.appendChild(option);
                }
            }
            select.value = String(VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters);
            if (!select.dataset.wired) {
                select.dataset.wired = "1";
                select.addEventListener("change", function () {
                    VcfUpgradePrecheckUI._sizing.sizingConcurrentVCenters = parseInt(select.value, 10) || 1;
                    VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = true;
                    VcfUpgradePrecheckUI._sizing.syncConcurrentVCenterSelects();
                    VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal();
                });
            }
        });
        var vcenterHint = document.getElementById("sizing-vcenter-concurrent-hint");
        if (vcenterHint) {
            vcenterHint.textContent = totalVCenters + " vCenter(s) detected. This sets how much temporary swing capacity the peak total below assumes - raise it if you'll upgrade more than one vCenter at the same time (can also be changed later on the Refinement step).";
        }
        return totalVCenters;
    }

    VcfUpgradePrecheckUI._sizing.renderSizingRefineStep = function () {
        var cpuInput = document.getElementById("sizing-refine-cpu-ratio");
        var memInput = document.getElementById("sizing-refine-mem-ratio");
        var hintBox = document.getElementById("sizing-refine-hint");
        var totalVCenters = VcfUpgradePrecheckUI._sizing.syncConcurrentVCenterSelects();
        hintBox.textContent = totalVCenters + " vCenter(s) detected. Overcommitment ratios default to 1:1 (no overcommit) - set them to match your cluster's actual CPU/memory overcommitment (see the linked guidance above) to see the physical host resources required.";
        if (!cpuInput.dataset.wired) {
            cpuInput.dataset.wired = "1";
            memInput.dataset.wired = "1";
            cpuInput.addEventListener("input", function () {
                VcfUpgradePrecheckUI._sizing.sizingCpuOvercommitRatio = parseFloat(cpuInput.value) || 1;
                VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = true;
                VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal();
            });
            memInput.addEventListener("input", function () {
                VcfUpgradePrecheckUI._sizing.sizingMemOvercommitRatio = parseFloat(memInput.value) || 1;
                VcfUpgradePrecheckUI._sizing.sizingEstimateDirty = true;
                VcfUpgradePrecheckUI._sizing.updateSizingRunningTotal();
            });
        }
    }


})();
