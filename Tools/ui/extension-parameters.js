"use strict";

(function () {
    function parameterInput(definition, value, id) {
        var input = document.createElement("input");
        input.id = id;
        input.dataset.name = definition.name;
        input.dataset.type = definition.type;
        if (definition.type === "boolean") {
            input.type = "checkbox";
            input.checked = value === true;
        } else if (definition.type === "integer") {
            input.type = "number";
            input.step = "1";
            input.min = definition.minimum;
            input.max = definition.maximum;
            input.value = value;
        } else {
            input.type = "text";
            input.maxLength = 256;
            input.value = value;
            input.autocomplete = "off";
        }
        return input;
    }

    function readValues(form) {
        var values = {};
        Array.prototype.forEach.call(form.querySelectorAll("input[data-name]"), function (input) {
            if (input.dataset.type === "boolean") {
                values[input.dataset.name] = input.checked;
            } else if (input.dataset.type === "integer") {
                values[input.dataset.name] = input.value.trim() === "" ? null : Number(input.value);
            } else {
                values[input.dataset.name] = input.value;
            }
        });
        return values;
    }

    function setStatus(status, message, isError) {
        status.textContent = message;
        status.classList.toggle("error", !!isError);
    }

    function save(check, form, status, values) {
        setStatus(status, "Saving…", false);
        return VcfUpgradePrecheckUI.postJson("/api/extensions/parameters", { checkId: check.id, values: values }).then(function (response) {
            check.parameterValues = response.parameterValues;
            renderCheck(form.parentNode, check, form);
            return true;
        }).catch(function (error) {
            setStatus(status, error.message, true);
            return false;
        });
    }

    function renderCheck(container, check, replaceTarget) {
        var form = VcfUpgradePrecheckUI.el("form", "extension-parameter-check");
        form.dataset.checkId = check.id;
        form.noValidate = true;
        form.appendChild(VcfUpgradePrecheckUI.el("h4", null, check.displayName || check.id));
        var environments = (check.supportedEnvironmentTypes || []).join(", ");
        if (environments) form.appendChild(VcfUpgradePrecheckUI.el("p", "chk-count extension-parameter-scope", "Applies to " + environments + " scans of every environment."));
        var values = check.parameterValues || {};
        check.parameters.forEach(function (definition, index) {
            var id = "extension-parameter-" + check.id.replace(/[^a-z0-9]/g, "-") + "-" + index;
            var field = VcfUpgradePrecheckUI.el("div", "field");
            var label = VcfUpgradePrecheckUI.el("label", null, definition.name);
            label.htmlFor = id;
            field.appendChild(label);
            var current = Object.prototype.hasOwnProperty.call(values, definition.name) ? values[definition.name] : definition.default;
            field.appendChild(parameterInput(definition, current, id));
            var hint = definition.description;
            if (definition.type === "integer") hint += " (" + definition.minimum + "–" + definition.maximum + ", default " + definition.default + ")";
            else hint += " (default " + (definition.type === "boolean" ? (definition.default ? "on" : "off") : '"' + definition.default + '"') + ")";
            field.appendChild(VcfUpgradePrecheckUI.el("small", null, hint));
            form.appendChild(field);
        });
        var status = VcfUpgradePrecheckUI.el("p", "extension-parameter-status");
        status.setAttribute("role", "status");
        var actions = VcfUpgradePrecheckUI.el("div", "extension-parameter-actions");
        var saveButton = VcfUpgradePrecheckUI.el("button", null, "Save settings");
        saveButton.type = "submit";
        var resetButton = VcfUpgradePrecheckUI.el("button", "secondary", "Reset to defaults");
        resetButton.type = "button";
        actions.appendChild(saveButton);
        actions.appendChild(resetButton);
        form.appendChild(actions);
        form.appendChild(status);
        form.addEventListener("submit", function (event) {
            event.preventDefault();
            save(check, form, status, readValues(form)).then(function (saved) {
                if (saved) setStatusAfterRender(check.id, "Saved. Applies to the next scan.");
            });
        });
        resetButton.addEventListener("click", function () {
            save(check, form, status, {}).then(function (saved) {
                if (saved) setStatusAfterRender(check.id, "Defaults restored.");
            });
        });
        if (replaceTarget) container.replaceChild(form, replaceTarget);
        else container.appendChild(form);
    }

    function repairableDiagnostics() {
        return (VcfUpgradePrecheckUI.extensionDiagnostics || []).filter(function (diagnostic) {
            if (!diagnostic.id || diagnostic.state !== "InvalidPackage" || !(diagnostic.issues || []).length) return false;
            var prefix = "parameterValues." + diagnostic.id + ".";
            return diagnostic.issues.every(function (issue) {
                return issue.sourceFile === "extensions.json" && String(issue.propertyPath || "").indexOf(prefix) === 0;
            });
        });
    }

    function renderRepair(container, diagnostic) {
        var form = VcfUpgradePrecheckUI.el("form", "extension-parameter-check extension-parameter-repair");
        form.dataset.checkId = diagnostic.id;
        form.appendChild(VcfUpgradePrecheckUI.el("h4", null, diagnostic.id));
        form.appendChild(VcfUpgradePrecheckUI.el("p", "chk-count", "This partner check is disabled because a saved setting is no longer valid:"));
        var list = VcfUpgradePrecheckUI.el("ul", null);
        diagnostic.issues.forEach(function (issue) { list.appendChild(VcfUpgradePrecheckUI.el("li", null, issue.message)); });
        form.appendChild(list);
        var status = VcfUpgradePrecheckUI.el("p", "extension-parameter-status");
        status.setAttribute("role", "status");
        var actions = VcfUpgradePrecheckUI.el("div", "extension-parameter-actions");
        var resetButton = VcfUpgradePrecheckUI.el("button", null, "Reset to defaults");
        resetButton.type = "submit";
        actions.appendChild(resetButton);
        form.appendChild(actions);
        form.appendChild(status);
        form.addEventListener("submit", function (event) {
            event.preventDefault();
            setStatus(status, "Resetting…", false);
            VcfUpgradePrecheckUI.postJson("/api/extensions/parameters", { checkId: diagnostic.id, values: {} }).then(function () {
                return VcfUpgradePrecheckUI.loadChecks();
            }).catch(function (error) {
                setStatus(status, error.message, true);
            });
        });
        container.appendChild(form);
    }

    function setStatusAfterRender(checkId, message) {
        var forms = document.querySelectorAll("#extension-parameters-list form");
        Array.prototype.forEach.call(forms, function (form) {
            if (form.dataset.checkId === checkId) setStatus(form.querySelector(".extension-parameter-status"), message, false);
        });
    }

    VcfUpgradePrecheckUI.renderExtensionParameters = function () {
        var list = document.getElementById("extension-parameters-list");
        var section = document.getElementById("extension-parameters-section");
        list.replaceChildren();
        var checks = ((VcfUpgradePrecheckUI.checksByArea || {}).Custom || []).filter(function (check) {
            return Array.isArray(check.parameters) && check.parameters.length > 0;
        });
        var repairs = repairableDiagnostics();
        var hasContent = checks.length > 0 || repairs.length > 0;
        section.classList.toggle("hidden", !hasContent);
        if (hasContent) document.getElementById("extension-package-section").classList.remove("hidden");
        repairs.forEach(function (diagnostic) { renderRepair(list, diagnostic); });
        checks.forEach(function (check) { renderCheck(list, check, null); });
    };
})();
