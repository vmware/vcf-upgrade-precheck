"use strict";

(function () {
    var targetLabels = {
        sddcManager: "SDDC Manager", vCenter: "vCenter", nsxManager: "NSX Manager",
        ariaAutomation: "Aria Automation", ariaOperations: "Aria Operations",
        ariaOperationsForLogs: "Aria Operations for Logs", ariaOperationsForNetworks: "Aria Operations for Networks",
        vidm: "VMware Identity Manager (vIDM)",
        vcfOperations: "VCF Operations (VCF 9)", fleetManager: "VCF Fleet Manager (VCF 9)"
    };
    var vcf9OnlyTargets = ["vcfOperations", "fleetManager"];
    var engineLabels = {
        sddcManagerSdk: "SDDC Manager SDK", vCenterSdk: "vCenter SDK", nsxSdk: "NSX SDK",
        ariaOperationsSdk: "Aria Operations SDK", vcfOperationsSdk: "VCF Operations SDK", rest: "REST", guestOs: "GuestOS"
    };
    var engineHelp = {
        sddcManagerSdk: "Find a PowerCLI cmdlet first. For SDK operations, search with Get-VcfSddcManagerOperation, then use Get-Help <CmdletName> -Full.",
        vCenterSdk: "Find a PowerCLI cmdlet first. For SDK operations, search with Get-vSphereOperation, then use Get-Help <CmdletName> -Full.",
        nsxSdk: "Find a PowerCLI cmdlet first. For SDK operations, search with Get-NsxOperation, then use Get-Help <CmdletName> -Full.",
        ariaOperationsSdk: "Find a PowerCLI cmdlet first. For SDK operations, search with Get-VcfOpsOperation, then use Get-Help <CmdletName> -Full.",
        vcfOperationsSdk: "Find a PowerCLI cmdlet first. For SDK operations, search with Get-VcfOpsOperation, then use Get-Help <CmdletName> -Full.",
        rest: "Call authenticated product APIs through the REST helper.",
        guestOs: "Run a command on preflighted appliance VMs through VMware Tools."
    };
    var criteriaExamples = {
        rest: "Every node reports HEALTHY.", guestOs: "The guest command finds no failed bundles.",
        sdk: "Every required service account is connected."
    };
    var authoringGuidance = {
        sddcManagerSdk: {
            title: "Find a PowerCLI cmdlet · SDDC Manager",
            command: "Get-VcfSddcManagerOperation -Path '/v1/domains' -Method GET\nGet-Help Invoke-VcfGetDomains -Full",
            detail: "Use an existing high-level cmdlet when it covers the operation. Otherwise search the SDK by API path and method, then inspect the returned binding."
        },
        vCenterSdk: {
            title: "Find a PowerCLI cmdlet · vCenter",
            command: "Get-vSphereOperation -Path '/vCenter/VM' -Method POST\nGet-Help Invoke-CreateVM -Full",
            detail: "Use an existing high-level cmdlet when it covers the operation. Otherwise search the SDK by API path and method; Initialize-* cmdlets prepare request bodies."
        },
        nsxSdk: {
            title: "Find a PowerCLI cmdlet · NSX Manager",
            command: "Get-NsxOperation -Path '/cluster/api-service' -Method GET\nInvoke-GetApiServiceConfig -Server $Invocation.target.address",
            detail: "Find the SDK binding by API path and method, then inspect it with Get-Help <CmdletName> -Full. Pass the selected Manager address as -Server."
        },
        ariaOperationsSdk: {
            title: "Find a PowerCLI cmdlet · Aria Operations",
            command: "Get-VcfOpsOperation -Path '<API path>' -Method GET\nInvoke-VcfUpgradePrecheckExtensionAriaOpsSdkCommand -EndpointId $Invocation.target.endpointId -CommandName Invoke-VcfOpsGetCollectors -Parameters @{}",
            detail: "Find the SDK binding by API path, then call it through the helper so VCF Upgrade PreCheck supplies the selected endpoint's connection. Inspect parameters with Get-Help <CmdletName> -Full."
        },
        vcfOperationsSdk: {
            title: "Find a PowerCLI cmdlet · VCF Operations",
            command: "Get-VcfOpsOperation -Path '<API path>' -Method GET\nInvoke-VcfUpgradePrecheckExtensionAriaOpsSdkCommand -EndpointId $Invocation.target.endpointId -CommandName Invoke-VcfOpsGetCollectors -Parameters @{}",
            detail: "Find the SDK binding by API path, then call it through the helper so VCF Upgrade PreCheck supplies the VCF Operations connection. Inspect parameters with Get-Help <CmdletName> -Full."
        },
        rest: {
            title: "Authenticated REST helper",
            command: "Invoke-VcfUpgradePrecheckExtensionRestRequest -EndpointId $Invocation.target.endpointId -Method GET -Path '/api/your-resource'",
            detail: "Replace the API path and inspect statusCode, contentType, rawBody, or json. See Examples/Extensions/aria-network-node-health/check.ps1."
        },
        guestOs: {
            title: "Preflighted GuestOS helper",
            command: "Invoke-VcfUpgradePrecheckExtensionGuestOsCommand -EndpointId $Invocation.target.endpointId -NodeName $nodeName -ScriptText $command",
            detail: "Use a node from $Invocation.guestOsNodes and inspect Succeeded, ExitCode, StdOut, and ErrorDetails. See Examples/Extensions/sddc-lcm-bundles/check.ps1."
        }
    };
    var fieldKeys = {
        "extension-builder-publisher": "publisher", "extension-builder-name": "id",
        "extension-builder-display-name": "displayName", "extension-builder-version": "packageVersion",
        "extension-builder-target": "targetType", "extension-builder-criteria": "validationCriteria",
        "extension-builder-remediation-label": "remediation-label", "extension-builder-remediation-url": "remediation-url"
    };
    var issueFields = {
        id: "id", displayName: "displayName", packageVersion: "packageVersion",
        targetType: "targetType", engines: "engines", validationCriteria: "validationCriteria",
        supportedEnvironmentTypes: "supportedEnvironmentTypes", remediation: "remediation-label",
        "remediation.label": "remediation-label", "remediation.url": "remediation-url"
    };
    var errorKeys = Object.keys(issueFields).map(function (path) { return issueFields[path]; }).concat(["publisher"]);
    var matrix = {};
    var touched = {};
    var lastIssues = [];
    var sequence = 0;
    var timer = null;
    var validatedManifest = null;
    var $ = function (id) { return document.getElementById(id); };
    var target = $("extension-builder-target");
    var createButton = $("extension-builder-create");

    function selectedModes() {
        if (vcf9OnlyTargets.indexOf(target.value) !== -1) return ["VCF9"];
        return Array.prototype.slice.call(document.querySelectorAll(".extension-builder-mode:checked")).map(function (input) { return input.value; });
    }

    function manifestFromFields() {
        var manifest = {
            schemaVersion: 1,
            extensionApiVersion: 2,
            packageVersion: $("extension-builder-version").value.trim(),
            id: "custom." + $("extension-builder-publisher").value.trim() + "." + $("extension-builder-name").value.trim(),
            displayName: $("extension-builder-display-name").value.trim(),
            targetType: target.value,
            engines: Array.prototype.slice.call(document.querySelectorAll(".extension-builder-engine:checked")).map(function (input) { return input.value; }),
            validationCriteria: $("extension-builder-criteria").value.trim(),
            supportedEnvironmentTypes: selectedModes(),
            blocking: $("extension-builder-blocking").checked
        };
        if ($("extension-builder-remediation").checked) {
            manifest.remediation = {
                label: $("extension-builder-remediation-label").value.trim(),
                url: $("extension-builder-remediation-url").value.trim()
            };
        }
        return manifest;
    }

    function fieldKeyFor(element) {
        if (!element) return null;
        if (element.classList && element.classList.contains && element.classList.contains("extension-builder-engine")) return "engines";
        if (element.classList && element.classList.contains && element.classList.contains("extension-builder-mode")) return "supportedEnvironmentTypes";
        return fieldKeys[element.id] || null;
    }

    function markTouched(event) {
        var key = event && fieldKeyFor(event.target);
        if (!key) return;
        touched[key] = true;
    }

    function missingItems(manifest) {
        return [
            { present: $("extension-builder-publisher").value.trim(), label: "publisher namespace", selector: "#extension-builder-publisher" },
            { present: $("extension-builder-name").value.trim(), label: "check name", selector: "#extension-builder-name" },
            { present: manifest.displayName, label: "display name", selector: "#extension-builder-display-name" },
            { present: manifest.engines.length, label: "at least one engine", selector: ".extension-builder-engine" },
            { present: manifest.supportedEnvironmentTypes.length, label: "at least one environment mode", selector: ".extension-builder-mode" },
            { present: manifest.validationCriteria, label: "what must be true to pass", selector: "#extension-builder-criteria" },
            { present: !manifest.remediation || manifest.remediation.label, label: "remediation link label", selector: "#extension-builder-remediation-label" },
            { present: !manifest.remediation || manifest.remediation.url, label: "remediation URL", selector: "#extension-builder-remediation-url" }
        ].filter(function (field) { return !field.present; });
    }

    function friendlyIssue(issue, manifest) {
        var path = issue.propertyPath;
        var key = issueFields[path];
        var message = issue.message;
        if (path === "id" && !$("extension-builder-publisher").value.trim()) {
            return { key: "publisher", message: "Enter a publisher namespace, such as rainpole." };
        }
        if (path === "id" && !$("extension-builder-name").value.trim()) message = "Enter a check name, such as node-health.";
        else if (path === "displayName" && !manifest.displayName) message = "Enter a display name, such as Node health.";
        else if (path === "engines" && !manifest.engines.length) message = "Select at least one engine.";
        else if (path === "supportedEnvironmentTypes" && !manifest.supportedEnvironmentTypes.length) message = "Select at least one environment mode.";
        else if (path === "validationCriteria" && !manifest.validationCriteria) message = "Describe what must be true for the check to pass.";
        return { key: key, message: message };
    }

    function renderEngines() {
        var container = $("extension-builder-engines");
        var previous = Array.prototype.slice.call(container.querySelectorAll("input:checked")).map(function (input) { return input.value; });
        container.replaceChildren();
        (matrix[target.value] || []).forEach(function (engine) {
            var label = document.createElement("label");
            var input = document.createElement("input");
            input.type = "checkbox";
            input.className = "extension-builder-engine";
            input.value = engine;
            input.checked = previous.indexOf(engine) !== -1;
            input.title = engineHelp[engine] || engine;
            label.appendChild(input);
            label.appendChild(document.createTextNode(" " + (engineLabels[engine] || engine)));
            container.appendChild(label);
        });
        container.appendChild(document.createTextNode(""));
        var selected = document.querySelector(".extension-builder-engine:checked");
        var kind = selected ? selected.value : "sdk";
        $("extension-builder-criteria-example").textContent = "Example: " + (criteriaExamples[kind] || criteriaExamples.sdk);
        $("extension-builder-engine-help").textContent = "Choose at least one. Prefer a software development kit (SDK) engine when it covers the API. Use REST for anything the SDK doesn't expose. Use GuestOS only to run a command on the appliance. " + ((selected ? engineHelp[selected.value] : engineHelp[(matrix[target.value] || [])[0]]) || "");
    }

    function collectIssues(response) {
        var issues = [];
        if (response.settings && response.settings.issues) issues = issues.concat(response.settings.issues);
        (response.diagnostics || []).forEach(function (diagnostic) { issues = issues.concat(diagnostic.issues || []); });
        return issues;
    }

    function renderIssues(manifest) {
        var container = $("extension-builder-issues");
        container.replaceChildren();
        var messages = {};
        errorKeys.forEach(function (key) { $("extension-builder-error-" + key).textContent = ""; });
        lastIssues.forEach(function (issue) {
            if (!issueFields[issue.propertyPath]) {
                container.appendChild(VcfUpgradePrecheckUI.el("p", null, (issue.propertyPath ? issue.propertyPath + ": " : "") + issue.message));
                return;
            }
            var friendly = friendlyIssue(issue, manifest);
            if (!touched[friendly.key]) return;
            messages[friendly.key] = (messages[friendly.key] ? messages[friendly.key] + " " : "") + friendly.message;
        });
        Object.keys(messages).forEach(function (key) { $("extension-builder-error-" + key).textContent = messages[key]; });
    }

    function renderAuthoringGuidance() {
        var container = $("extension-builder-authoring");
        container.replaceChildren();
        var engines = Array.prototype.slice.call(document.querySelectorAll(".extension-builder-engine:checked"));
        engines.forEach(function (engine) {
            var guidance = authoringGuidance[engine.value];
            if (!guidance) return;
            var section = VcfUpgradePrecheckUI.el("section");
            section.appendChild(VcfUpgradePrecheckUI.el("h4", null, guidance.title));
            section.appendChild(VcfUpgradePrecheckUI.el("p", null, guidance.detail));
            section.appendChild(VcfUpgradePrecheckUI.el("pre", null, guidance.command));
            container.appendChild(section);
        });
    }

    function updatePreview() {
        var manifest = manifestFromFields();
        var publisher = $("extension-builder-publisher").value.trim() || "<publisher>";
        var checkName = $("extension-builder-name").value.trim() || "<check-name>";
        $("extension-builder-id").textContent = "custom." + publisher + "." + checkName;
        var missing = missingItems(manifest);
        if (missing.length) {
            var labels = missing.map(function (field) { return field.label; });
            VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-builder-needed", "Required package fields",
                "Still needed: " + labels.join(", ") + ".", "Go to first required field",
                function () { return document.querySelector(missing[0].selector); });
        } else {
            VcfUpgradePrecheckUI.setPrerequisiteNotice("extension-builder-needed");
        }
        $("extension-builder-preview").textContent = JSON.stringify(manifest, null, 2);
        $("extension-builder-criteria-count").textContent = $("extension-builder-criteria").value.length;
        renderAuthoringGuidance();
        $("extension-builder-remediation-fields").classList.toggle("hidden", !$("extension-builder-remediation").checked);
        var selected = document.querySelector(".extension-builder-engine:checked");
        var kind = selected ? selected.value : "sdk";
        $("extension-builder-criteria-example").textContent = "Example: " + (criteriaExamples[kind] || criteriaExamples.sdk);
        createButton.disabled = true;
        validatedManifest = null;
        clearTimeout(timer);
        var requestNumber = ++sequence;
        timer = setTimeout(function () {
            VcfUpgradePrecheckUI.postJson("/api/extensions/builder/validate", { manifest: manifest }).then(function (response) {
                if (requestNumber !== sequence) return;
                lastIssues = collectIssues(response);
                renderIssues(manifest);
                var valid = response.settings.status === "Valid" && response.validPackages.length === 1 && response.diagnostics.length === 0;
                if (valid) {
                    validatedManifest = manifest;
                    createButton.disabled = false;
                }
                var root = response.extensionRoot || "";
                var separator = root.indexOf("\\") !== -1 ? "\\" : "/";
                var destination = root ? root.replace(/\//g, separator).replace(/[\\/]+$/, "") + separator + manifest.id : "configured extension root / " + manifest.id;
                $("extension-builder-summary").textContent = (valid ? "Ready to create: " : "Draft destination: ") + destination;
            }).catch(function (error) {
                if (requestNumber === sequence) $("extension-builder-issues").textContent = error.message;
            });
        }, 450);
    }

    function showCreated(response) {
        var container = $("extension-builder-created");
        container.replaceChildren();
        container.appendChild(VcfUpgradePrecheckUI.el("p", null, "Package created at " + response.path + ". Edit check.ps1 in your PowerShell editor, then validate the package."));
        var copyButton = VcfUpgradePrecheckUI.el("button", "secondary", "Copy path");
        copyButton.type = "button";
        copyButton.addEventListener("click", function () {
            navigator.clipboard.writeText(response.path).then(function () { copyButton.textContent = "Copied"; });
        });
        container.appendChild(copyButton);
        var validateButton = VcfUpgradePrecheckUI.el("button", "secondary", "Validate package");
        validateButton.type = "button";
        validateButton.addEventListener("click", function () {
            $("partner-management").open = true;
            $("extension-package-tester").classList.remove("collapsed");
            $("extension-package-tester").scrollIntoView({ block: "start" });
            $("extension-validate-button").click();
        });
        container.appendChild(validateButton);
        $("extension-package-path").value = response.packagePath;
        VcfUpgradePrecheckUI.updateExtensionValidationAvailability();
        VcfUpgradePrecheckUI.loadChecks();
    }

    function initializeBuilder() {
        $("developer-documentation-button").addEventListener("click", function () {
            VcfUpgradePrecheckUI.openLocalPage("/docs/developer");
        });
        createButton.addEventListener("click", function () {
            if (!validatedManifest) return;
            createButton.disabled = true;
            $("extension-builder-created").textContent = "Creating package…";
            VcfUpgradePrecheckUI.postJson("/api/extensions/builder/create", { manifest: validatedManifest }).then(function (response) {
                showCreated(response);
                validatedManifest = null;
            }).catch(function (error) {
                $("extension-builder-created").textContent = error.message;
                updatePreview();
            });
        });

        $("extension-builder").addEventListener("input", function (event) { markTouched(event); updatePreview(); });
        $("extension-builder").addEventListener("change", markTouched);
        $("extension-builder").addEventListener("focusout", function (event) {
            markTouched(event);
            renderIssues(manifestFromFields());
        });
        target.addEventListener("change", function () { renderEngines(); updatePreview(); });
        $("extension-builder-remediation").addEventListener("change", updatePreview);
        $("extension-builder-remember-publisher").addEventListener("change", function () {
            if (this.checked) localStorage.setItem("vcf-upgrade-precheck-extension-publisher", $("extension-builder-publisher").value.trim());
            else localStorage.removeItem("vcf-upgrade-precheck-extension-publisher");
        });
        $("extension-builder-publisher").addEventListener("input", function () {
            if ($("extension-builder-remember-publisher").checked) localStorage.setItem("vcf-upgrade-precheck-extension-publisher", this.value.trim());
        });
        var remembered = localStorage.getItem("vcf-upgrade-precheck-extension-publisher");
        if (remembered) {
            $("extension-builder-publisher").value = remembered;
            $("extension-builder-remember-publisher").checked = true;
        }
        VcfUpgradePrecheckUI.postJson("/api/extensions/builder/validate", { manifest: {} }).then(function (response) {
            matrix = response.builderOptions || {};
            Object.keys(targetLabels).forEach(function (id) {
                if (!matrix[id]) return;
                var option = document.createElement("option");
                option.value = id;
                option.textContent = targetLabels[id];
                target.appendChild(option);
            });
            renderEngines();
            updatePreview();
        }).catch(function (error) { $("extension-builder-issues").textContent = error.message; });
    }
    VcfUpgradePrecheckUI.fetchJson("/api/extensions/builder/availability").then(function (response) {
        if (!response.enabled) return;
        VcfUpgradePrecheckUI.extensionBuilderEnabled = true;
        $("extension-package-section").classList.remove("hidden");
        VcfUpgradePrecheckUI.renderExtensionDiagnostics();
        $("extension-builder").classList.remove("hidden");
        initializeBuilder();
    }).catch(function () {});
})();
