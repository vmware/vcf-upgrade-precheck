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
    var isIE = !!document.documentMode || /Trident\/|MSIE /.test(navigator.userAgent);
    if (isIE) {
        document.open();
        document.write(
            "<!DOCTYPE html><html><head><meta charset=\"UTF-8\">" +
            "<title>VcfUpgradePrecheck Report - Unsupported Browser</title></head>" +
            "<body style=\"font-family: sans-serif; background: #0f1115; color: #e6e8eb; padding: 48px; text-align: center;\">" +
            "<h1>Unsupported Browser</h1>" +
            "<p>VCF Upgrade PreCheck does not support Internet Explorer.</p>" +
            "<p>Open this page in Chrome, Edge, or Firefox.</p>" +
            "</body></html>"
        );
        document.close();
        throw new Error("Unsupported browser: Internet Explorer");
    }
})();

(function () {
    var cachedTheme = localStorage.getItem("vcfUpgradePrecheckTheme");
    if (cachedTheme !== "dark") {
        document.body.classList.add("light");
    }
    var magnification = localStorage.getItem("vcfUpgradePrecheckMagnification");
    document.body.style.zoom = (["75", "90", "100", "110", "125", "150", "200", "250", "300"].indexOf(magnification) !== -1
        ? magnification : "100") + "%";
})();
