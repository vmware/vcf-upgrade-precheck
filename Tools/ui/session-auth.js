// Copyright (c) 2026 Broadcom. All Rights Reserved.
// Broadcom Confidential. The term "Broadcom" refers to Broadcom Inc.
// and/or its subsidiaries.
//
// =============================================================================
//
// SOFTWARE LICENSE AGREEMENT
//
// Copyright (c) CA, Inc. All rights reserved.
//
// You are hereby granted a non-exclusive, worldwide, royalty-free license
// under CA, Inc.'s copyrights to use, copy, modify, and distribute this
// software in source code or binary form for use in connection with CA, Inc.
// products.
//
// This copyright notice shall be included in all copies or substantial
// portions of the software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
// FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
// IN THE SOFTWARE.
//
"use strict";
(function () {
    if (!window.vcfAuthenticatedFetch) {
        var nativeFetch = window.fetch.bind(window);
        window.fetch = function (input, init) {
            var request = new Request(input, init);
            if (new URL(request.url).origin === window.location.origin) {
                var token = sessionStorage.getItem("vcf-session-token");
                if (token && !request.headers.has("Authorization")) request.headers.set("Authorization", "Bearer " + token);
            }
            return nativeFetch(request);
        };
        window.vcfAuthenticatedFetch = true;
    }
    window.VcfUpgradePrecheckUI = window.VcfUpgradePrecheckUI || {};
    window.VcfUpgradePrecheckUI.openLocalPage = function (path) {
        var url = new URL(path, window.location.href);
        if (url.origin !== window.location.origin) throw new TypeError("Only local documentation can use this session");
        var child = window.open(url.href, "_blank");
        if (!child) return;
        var token = sessionStorage.getItem("vcf-session-token");
        if (token) child.sessionStorage.setItem("vcf-session-token", token);
        child.opener = null;
    };
    function showApiResponse(text) {
        var content = document.createElement("pre");
        content.textContent = text;
        document.body.style.display = "block";
        document.body.replaceChildren(content);
    }

    if (document.querySelector('meta[name="vcf-session-bootstrap"]') && sessionStorage.getItem("vcf-session-token")) {
        var isApiPage = window.location.pathname.startsWith("/api/");
        fetch(window.location.href).then(function (response) {
            if (response.status === 401) {
                sessionStorage.removeItem("vcf-session-token");
                return null;
            }
            if (isApiPage) {
                return response.text().then(function (body) {
                    var status = [response.status, response.statusText].filter(Boolean).join(" ");
                    showApiResponse(response.ok ? body : [status, body].filter(Boolean).join("\n"));
                    return null;
                });
            }
            return response.ok ? response.text() : null;
        }).then(function (markup) {
            if (markup === null) return;
            document.open();
            document.write(markup);
            document.close();
        }).catch(function () {
            if (isApiPage) showApiResponse("Could not load the API response.");
        });
    }
})();
