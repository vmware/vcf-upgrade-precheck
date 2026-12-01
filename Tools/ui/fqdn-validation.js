"use strict";

(function () {
    // ---- FQDN/IP input validation (alphanumeric, period, hyphen, colon only) ----

    function validateFqdnInput(event) {
        var input = event.target;
        var validChars = /[^a-zA-Z0-9.\-:]/g;
        if (validChars.test(input.value)) {
            input.value = input.value.replace(validChars, '');
        }
    }
    // ---- Comma-separated FQDN/IP list validation (certificate name fields) ----

    var MAX_FQDN_LIST_ENTRIES = 32;
    var HOST_LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
    var IPV4_SHAPE = /^\d+(\.\d+){3}$/;

    function isValidIpv4(token) {
        return token.split(".").every(function (octet) {
            return octet.length <= 3 && Number(octet) <= 255;
        });
    }

    function isValidIpv6(token) {
        var groups = token.split(":");
        return groups.length >= 3 && groups.length <= 8 && token.indexOf(":::") === -1 &&
            token.split("::").length <= 2 && groups.every(function (group) { return /^[0-9a-f]{0,4}$/.test(group); });
    }

    function isValidHostOrIp(token) {
        var value = token.toLowerCase();
        if (value.indexOf(":") !== -1) return isValidIpv6(value);
        if (IPV4_SHAPE.test(value)) return isValidIpv4(value);
        return value.length <= 253 && value.split(".").every(function (label) { return HOST_LABEL.test(label); });
    }

    function parseFqdnList(text) {
        return text.split(",").map(function (name) { return name.trim(); }).filter(Boolean);
    }

    function fqdnListError(names) {
        if (names.length > MAX_FQDN_LIST_ENTRIES) return "Enter no more than " + MAX_FQDN_LIST_ENTRIES + " names.";
        for (var i = 0; i < names.length; i++) {
            if (!isValidHostOrIp(names[i])) return "\"" + names[i] + "\" is not a valid FQDN or IP address.";
        }
        return "";
    }

    function sanitizeFqdnListInput(event) {
        var input = event.target;
        var cleaned = input.value.replace(/[;\r\n\t]+/g, ",").replace(/[^a-zA-Z0-9.\-:, ]/g, "");
        if (cleaned !== input.value) input.value = cleaned;
    }

    function normalizeFqdnListInput(input) {
        var seen = {};
        var names = parseFqdnList(input.value).map(function (name) { return name.toLowerCase(); })
            .filter(function (name) { return seen[name] ? false : (seen[name] = true); });
        input.value = names.join(", ");
        return names;
    }

    document.getElementById("env-form-fqdn").addEventListener("input", validateFqdnInput);

    VcfUpgradePrecheckUI.validateFqdnInput = validateFqdnInput;
    VcfUpgradePrecheckUI.parseFqdnList = parseFqdnList;
    VcfUpgradePrecheckUI.fqdnListError = fqdnListError;
    VcfUpgradePrecheckUI.sanitizeFqdnListInput = sanitizeFqdnListInput;
    VcfUpgradePrecheckUI.normalizeFqdnListInput = normalizeFqdnListInput;

})();
