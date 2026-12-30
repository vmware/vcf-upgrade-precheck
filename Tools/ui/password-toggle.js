"use strict";

(function () {
    // ---- Password show/hide (attached per-field at creation time, since environment/run-scan
    // password inputs are all created dynamically rather than existing statically in the DOM) ----

    VcfUpgradePrecheckUI._INFO_ICON = '<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><line x1="12" y1="11" x2="12" y2="16"/><circle cx="12" cy="7.5" r="1.3" fill="currentColor" stroke="none"/></svg>';
    var _EYE_SHOW ='<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>';
    var _EYE_HIDE = '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>';

    function togglePasswordVisibility(input, button) {
        var revealing = input.type === "password";
        input.type = revealing ? "text" : "password";
        VcfUpgradePrecheckUI.setInlineSvg(button, revealing ? _EYE_HIDE : _EYE_SHOW);
        button.setAttribute("aria-pressed", String(revealing));
        button.title = revealing ? "Hide password" : "Show password";
    }

    function resetPasswordEyePosition(wrap) {
        wrap.style.removeProperty("--pw-eye-shift");
        wrap.style.removeProperty("--pw-overlay-clearance");
    }

    function updatePasswordEyePosition() {
        var input = document.activeElement;
        if (!input || !input.matches(".pw-wrap > input")) return;
        var wrap = input.parentElement;
        var inlineButton = document.querySelector("body > com-1password-button");
        if (!inlineButton) {
            resetPasswordEyePosition(wrap);
            return;
        }
        if (wrap.style.getPropertyValue("--pw-eye-shift")) return;
        var bounds = wrap.querySelector(".pw-eye").getBoundingClientRect();
        var field = input.getBoundingClientRect();
        var style = getComputedStyle(input);
        var controlGap = parseFloat(style.getPropertyValue("--pw-eye-control-gap"));
        var controlsLeft = Math.max(field.left, field.right - 2 * bounds.width);
        var y = bounds.top + bounds.height / 2;
        var x = bounds.right - 0.5;
        while (x >= controlsLeft && !document.elementsFromPoint(x, y).includes(inlineButton)) x--;
        if (x < controlsLeft) return;
        var eyeAfterOverlay = x + 1 + controlGap + bounds.width;
        while (x > field.left && document.elementsFromPoint(x, y).includes(inlineButton)) x--;
        var eyeRight = eyeAfterOverlay <= field.right - controlGap / 2 ? eyeAfterOverlay : x - controlGap;
        wrap.style.setProperty("--pw-eye-shift", (bounds.right - eyeRight) + "px");
        wrap.style.setProperty("--pw-overlay-clearance", (field.right - x) + "px");
    }

    new MutationObserver(updatePasswordEyePosition).observe(document.body, { childList: true });

    function buildPasswordControl(inputId, wrapClass) {
        var wrap = VcfUpgradePrecheckUI.el("div", wrapClass);
        var input = document.createElement("input");
        input.type = "password";
        input.id = inputId;
        input.autocomplete = "off";
        var eyeButton = document.createElement("button");
        eyeButton.type = "button";
        eyeButton.className = "pw-eye";
        VcfUpgradePrecheckUI.setInlineSvg(eyeButton, _EYE_SHOW);
        eyeButton.title = "Show password";
        eyeButton.setAttribute("aria-pressed", "false");
        eyeButton.addEventListener("click", function () { togglePasswordVisibility(input, eyeButton); });
        eyeButton.addEventListener("mousedown", function (event) {
            if (event.button !== 0 || !wrap.style.getPropertyValue("--pw-eye-shift")) return;
            event.preventDefault();
            eyeButton.focus();
        });
        input.addEventListener("focus", updatePasswordEyePosition);
        wrap.addEventListener("focusout", function (event) {
            if (!wrap.contains(event.relatedTarget)) resetPasswordEyePosition(wrap);
        });
        wrap.appendChild(input);
        wrap.appendChild(eyeButton);
        var control = document.createElement("div");
        control.appendChild(wrap);
        return control;
    }

    VcfUpgradePrecheckUI.buildPasswordField = function (inputId, labelText) {
        var field = VcfUpgradePrecheckUI.el("div", "field");
        field.style.minWidth = Math.max(200, labelText.length * 7.5) + "px";
        var label = VcfUpgradePrecheckUI.el("label", null, labelText);
        label.setAttribute("for", inputId);
        field.appendChild(label);
        field.appendChild(buildPasswordControl(inputId, "pw-wrap"));
        return field;
    }

    VcfUpgradePrecheckUI.buildComponentPasswordField = function (inputId, componentLabel, username, fqdns) {
        var row = VcfUpgradePrecheckUI.el("div", "component-password-row");
        row.dataset.component = componentLabel;
        row.dataset.componentFqdns = JSON.stringify([].concat(fqdns || []).filter(Boolean));
        var label = VcfUpgradePrecheckUI.el("label", null, "Password for " + username + ((username === "root" || username === "support") ? " (shell)" : " (API/UI)"));
        label.setAttribute("for", inputId);
        row.appendChild(label);
        row.appendChild(buildPasswordControl(inputId, "pw-wrap component-pw-wrap"));
        return row;
    }

    VcfUpgradePrecheckUI.appendComponentPasswordField = function (container, field) {
        var componentLabel = field.dataset.component;
        var componentFqdns = field.dataset.componentFqdns;
        var group = Array.prototype.find.call(container.children, function (child) {
            return child.classList.contains("component-group") && child.dataset.component === componentLabel &&
                child.dataset.componentFqdns === componentFqdns;
        });
        if (!group) {
            group = VcfUpgradePrecheckUI.el("fieldset", "component-group");
            group.dataset.component = componentLabel;
            group.dataset.componentFqdns = componentFqdns;
            var heading = VcfUpgradePrecheckUI.el("legend", "component-group-heading");
            heading.appendChild(VcfUpgradePrecheckUI.el("span", "component-group-title", componentLabel));
            JSON.parse(componentFqdns).forEach(function (fqdn) {
                heading.appendChild(VcfUpgradePrecheckUI.el("span", "component-group-fqdn", fqdn));
            });
            group.appendChild(heading);
            group.appendChild(VcfUpgradePrecheckUI.el("div", "component-group-fields"));
            container.appendChild(group);
        }
        group.querySelector(".component-group-fields").appendChild(field);
    }

})();
