"use strict";

(function () {
    VcfUpgradePrecheckUI.currentReport = null;
    VcfUpgradePrecheckUI.reportCacheKey = null;
    VcfUpgradePrecheckUI.currentNormalizedResults = [];
    VcfUpgradePrecheckUI.currentScopeExclusions = [];
    VcfUpgradePrecheckUI.environments = [];
    VcfUpgradePrecheckUI.editingEnvironmentId = null;
    VcfUpgradePrecheckUI.checksByArea = {};
    VcfUpgradePrecheckUI.rootCredentialCheckIds = [];
    VcfUpgradePrecheckUI.collapsedCheckAreas = {}; // area name -> true, for advanced check picker categories collapsed by the user (default open)
    VcfUpgradePrecheckUI.pollTimer = null;
    VcfUpgradePrecheckUI.isRunning = false;
    VcfUpgradePrecheckUI.logOffset = 0;
    VcfUpgradePrecheckUI.scanEpoch = 0;
    VcfUpgradePrecheckUI.lastQueue = [];
    // Internal namespace for the sizing wizard's own state and helpers, shared across
    // sizing-wizard-core.js/-steps.js/-detect.js. Everything under it is private to those
    // three files - the wizard's only public entry point is VcfUpgradePrecheckUI.renderSizingEnvironmentSelect.
    VcfUpgradePrecheckUI._sizing = {};

})();
