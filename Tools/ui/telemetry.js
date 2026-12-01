(function () {
    "use strict";

    var saving = false;
    function element(id) { return document.getElementById(id); }

    VcfUpgradePrecheckUI.applyTelemetrySettings = function (data) {
        VcfUpgradePrecheckUI.telemetryConsentVersion = data.telemetryConsentVersion;
        element("telemetry-checkbox").checked = data.telemetry === true;
        var disabled = data.telemetryEnvironmentDisabled === true || data.telemetryConfigurationValid === false;
        var invalidConfiguration = data.telemetryConfigurationValid === false;
        element("telemetry-checkbox").disabled = disabled;
        element("telemetry-environment-hint").textContent = invalidConfiguration
            ? "Telemetry is disabled because its destination configuration is invalid."
            : "Telemetry is disabled by the server environment.";
        element("telemetry-environment-hint").classList.toggle("hidden", !disabled);
        element("telemetry-consent-environment-hint").textContent = invalidConfiguration
            ? "Sharing is unavailable because the server configuration is invalid. Your preference will take effect when the configuration is corrected."
            : "Sharing is disabled on this server. Your preference will take effect when the server permits sharing.";
        element("telemetry-consent-environment-hint").classList.toggle("hidden", !disabled);
        var dialog = element("telemetry-consent-dialog");
        if (data.telemetryConsentRequired === true && !dialog.open) {
            var checkbox = element("telemetry-consent-checkbox");
            checkbox.checked = checkbox.defaultChecked;
            dialog.showModal();
        }
    };

    function saveConsent() {
        if (saving) return;
        saving = true;
        var dialog = element("telemetry-consent-dialog");
        var checkbox = element("telemetry-consent-checkbox");
        var continueButton = element("telemetry-consent-continue");
        dialog.setAttribute("aria-busy", "true");
        checkbox.disabled = true;
        continueButton.disabled = true;
        element("telemetry-consent-error").classList.add("hidden");
        VcfUpgradePrecheckUI.postJson("/api/settings", {
            telemetry: checkbox.checked,
            telemetryConsentVersion: VcfUpgradePrecheckUI.telemetryConsentVersion
        }).then(function (data) {
            dialog.close();
            VcfUpgradePrecheckUI.applyTelemetrySettings(data);
            VcfUpgradePrecheckUI.refreshAdvancedSettingsState();
        }).catch(function () {
            element("telemetry-consent-error").classList.remove("hidden");
        }).finally(function () {
            saving = false;
            dialog.removeAttribute("aria-busy");
            checkbox.disabled = false;
            continueButton.disabled = false;
        });
    }

    element("telemetry-consent-continue").addEventListener("click", saveConsent);
    element("telemetry-consent-dialog").addEventListener("cancel", function (event) {
        event.preventDefault();
    });
})();
