"use strict";

(function () {
    var currentTrust = null;
    var promptedFingerprint = null;
    var saving = false;
    var previousFocus = null;
    var reviewFingerprint = null;
    var dialog = document.getElementById("partner-trust-dialog");
    var banner = document.getElementById("partner-update-banner");
    var review = document.getElementById("partner-update-review");
    var yes = document.getElementById("partner-trust-yes");
    var no = document.getElementById("partner-trust-no");
    var error = document.getElementById("partner-trust-error");

    function openReview() {
        if (!currentTrust || dialog.open) return;
        previousFocus = document.activeElement;
        reviewFingerprint = currentTrust.fingerprint;
        error.textContent = "";
        dialog.showModal();
        no.focus();
    }

    VcfUpgradePrecheckUI.renderPartnerTrust = function (trust) {
        currentTrust = trust || {};
        banner.classList.toggle("hidden", !currentTrust.detected);
        document.getElementById("partner-update-message").textContent = currentTrust.reviewRequired ?
            "New partner update detected. Third-party updates are disabled until you review and accept them." :
            "Third-party updates are " + (currentTrust.enabled ? "enabled." : "disabled.");
        review.textContent = currentTrust.reviewRequired ? "Review partner updates" : "Change trust setting";
        if (currentTrust.reviewRequired && promptedFingerprint !== currentTrust.fingerprint) {
            promptedFingerprint = currentTrust.fingerprint;
            openReview();
        }
    };

    function saveDecision(enabled) {
        if (saving || !currentTrust) return;
        saving = true;
        yes.disabled = true;
        no.disabled = true;
        VcfUpgradePrecheckUI.postJson("/api/extensions/trust", {
            enabled: enabled, fingerprint: reviewFingerprint
        }).then(function () {
            dialog.close();
            if (previousFocus && previousFocus.isConnected) previousFocus.focus();
            return VcfUpgradePrecheckUI.loadChecks();
        }).catch(function (failure) {
            error.textContent = failure.message;
        }).finally(function () {
            saving = false;
            yes.disabled = false;
            no.disabled = false;
        });
    }

    review.addEventListener("click", openReview);
    yes.addEventListener("click", function () { saveDecision(true); });
    no.addEventListener("click", function () { saveDecision(false); });
    dialog.addEventListener("cancel", function (event) {
        event.preventDefault();
        saveDecision(false);
    });

    var checking = false;
    function checkForPartnerUpdates() {
        if (document.hidden || checking || saving || dialog.open) return;
        checking = true;
        VcfUpgradePrecheckUI.fetchJson("/api/checks").then(function (data) {
            VcfUpgradePrecheckUI.renderPartnerTrust(data.extensionTrust);
        }).catch(function () {
            // Run requests revalidate trust if discovery is temporarily unavailable.
        }).finally(function () { checking = false; });
    }
    window.addEventListener("focus", checkForPartnerUpdates);
    window.setInterval(checkForPartnerUpdates, 60000);
}());
