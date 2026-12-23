"use strict";

(function () {
    var environmentLoad = 0;
    var notebook = document.getElementById("environment-notebook");
    var notebookTitle = document.getElementById("notebook-title");
    var notebookForm = document.getElementById("notebook-form");
    var notebookText = document.getElementById("notebook-text");
    var notebookStatus = document.getElementById("notebook-status");
    var notebookError = document.getElementById("notebook-error");
    var notebookEntries = document.getElementById("notebook-entries");
    var notebookAdd = document.getElementById("notebook-add");
    var notebookSave = document.getElementById("notebook-save");
    var reportNotesButton = document.getElementById("environment-notebook-button");
    var notesTooltip = "Add environment notes and review notes saved from checks and findings.";
    var notebookState;

    VcfUpgradePrecheckUI.hasEnvironmentNotebook = function (environmentId) {
        return typeof environmentId === "string" && /^[0-9a-f]{12}$/.test(environmentId);
    };

    async function requestNotebook(environmentId, change) {
        var options = change ? {
            method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(change)
        } : undefined;
        var response = await fetch("/api/environments/" + encodeURIComponent(environmentId) + "/notes", options).catch(function (error) {
            throw VcfUpgradePrecheckUI.toFriendlyFetchError(error);
        });
        var data = await response.json();
        if (response.status === 404 && !change) return null;
        if (!response.ok) {
            throw new Error(VcfUpgradePrecheckUI.isSessionRejection(response, data)
                ? VcfUpgradePrecheckUI.sessionExpiredMessage : data.error || "Notes are unavailable. Try again.");
        }
        return data.notes;
    }

    VcfUpgradePrecheckUI.loadEnvironmentNotes = function (environmentId) {
        return VcfUpgradePrecheckUI.hasEnvironmentNotebook(environmentId) ? requestNotebook(environmentId) : Promise.resolve(null);
    };

    VcfUpgradePrecheckUI.notebookCheckLabel = function (note) {
        return [note.checkName || note.checkId, note.checkScope, note.finding].filter(Boolean).join(" · ");
    };

    function environmentNotebookName(environmentId) {
        var environment = VcfUpgradePrecheckUI.environments.find(function (item) { return item.id === environmentId; });
        return environment ? environment.name : "Environment " + environmentId;
    }

    function showNoteEditor(note) {
        notebookState.note = note;
        notebookText.value = note ? note.text : "";
        document.getElementById("notebook-text-label").textContent = note ? "Edit note" : "New note";
        var check = document.getElementById("notebook-check");
        check.textContent = VcfUpgradePrecheckUI.notebookCheckLabel(note || notebookState.context || {});
        check.hidden = !check.textContent;
        notebookForm.hidden = false;
        notebookAdd.hidden = true;
        notebookEntries.inert = true;
        notebookError.textContent = "";
        notebookText.focus();
    }

    function renderNotebookEntries(notes) {
        notebookForm.hidden = true;
        notebookAdd.hidden = false;
        notebookEntries.inert = false;
        notebookEntries.replaceChildren();
        if (notebookState.context) {
            notes = notes.filter(function (note) { return note.checkId === notebookState.context.checkId; });
        }
        notes.forEach(function (note) {
            var entry = VcfUpgradePrecheckUI.el("article", "notebook-entry");
            var timestamp = VcfUpgradePrecheckUI.el("time", null, new Date(note.createdAt).toLocaleString());
            timestamp.dateTime = note.createdAt;
            entry.appendChild(timestamp);
            var context = VcfUpgradePrecheckUI.notebookCheckLabel(note);
            if (context) entry.appendChild(VcfUpgradePrecheckUI.el("p", null, context));
            if (note.runId) entry.appendChild(VcfUpgradePrecheckUI.el("p", null, "Source scan " + note.runId));
            entry.appendChild(VcfUpgradePrecheckUI.el("p", "notebook-text", note.text));
            var actions = VcfUpgradePrecheckUI.el("div", "notebook-entry-actions");
            var edit = VcfUpgradePrecheckUI.el("button", "secondary", "Edit");
            edit.type = "button";
            edit.addEventListener("click", function () { showNoteEditor(note); });
            var remove = VcfUpgradePrecheckUI.el("button", "secondary", "Delete");
            remove.type = "button";
            remove.addEventListener("click", function () {
                if (window.confirm("Delete this note?")) {
                    saveNotebookChange({ action: "delete", id: note.id, updatedAt: note.updatedAt });
                }
            });
            actions.append(edit, remove);
            entry.appendChild(actions);
            notebookEntries.appendChild(entry);
        });
    }

    async function saveNotebookChange(change) {
        if (notebookState.saving) return;
        notebookState.saving = true;
        notebookEntries.inert = true;
        notebookAdd.disabled = notebookSave.disabled = notebookText.readOnly = true;
        notebookError.textContent = "";
        notebookStatus.textContent = change.action === "delete" ? "Deleting note…" : "Saving note…";
        try {
            notebookState.pending = requestNotebook(notebookState.environmentId, change);
            var notes = await notebookState.pending;
            VcfUpgradePrecheckUI.updateReportNoteCounts(notebookState.environmentId, notes);
            renderNotebookEntries(notes);
            notebookStatus.textContent = change.action === "delete" ? "Note deleted." : "Note saved.";
        } catch (error) {
            notebookStatus.textContent = "";
            notebookError.textContent = error.message;
        } finally {
            notebookState.pending = null;
            notebookState.saving = false;
            notebookEntries.inert = !notebookForm.hidden;
            notebookAdd.disabled = notebookSave.disabled = notebookText.readOnly = false;
            if (notebookForm.hidden && !notebookError.textContent) notebookAdd.focus();
        }
    }

    VcfUpgradePrecheckUI.openEnvironmentNotebook = async function (environmentId, trigger, context) {
        if (notebook.open || !VcfUpgradePrecheckUI.hasEnvironmentNotebook(environmentId)) return;
        var state = { environmentId: environmentId, trigger: trigger, context: context };
        notebookState = state;
        notebookTitle.textContent = context ? "Notes for " + (context.checkName || context.checkId) : "Notes";
        document.getElementById("notebook-environment").textContent = environmentNotebookName(environmentId);
        notebookEntries.replaceChildren();
        notebookForm.hidden = notebookAdd.hidden = true;
        notebookError.textContent = "";
        notebookStatus.textContent = "Loading notes…";
        notebook.showModal();
        notebookTitle.focus();
        try {
            var notes = await requestNotebook(environmentId);
            if (!notebook.open || notebookState !== state) return;
            if (notes === null) throw new Error("This environment no longer exists.");
            VcfUpgradePrecheckUI.updateReportNoteCounts(environmentId, notes);
            renderNotebookEntries(notes);
            notebookStatus.textContent = notebookEntries.childElementCount ? "" : context ? "No notes for this check." : "No notes yet.";
        } catch (error) {
            if (!notebook.open || notebookState !== state) return;
            notebookStatus.textContent = "";
            notebookError.textContent = error.message;
        }
    };

    function canDismissNoteEditor() {
        return !notebookState.saving && (notebookForm.hidden || notebookText.value === (notebookState.note?.text || "") ||
            window.confirm("Discard your unsaved changes to this note?"));
    }

    notebookAdd.addEventListener("click", function () { showNoteEditor(null); });
    notebookForm.addEventListener("submit", function (event) {
        event.preventDefault();
        if (!notebookText.value.trim()) {
            notebookError.textContent = "Enter a note before saving.";
            notebookText.focus();
            return;
        }
        var note = notebookState.note;
        var change = note ? { action: "edit", id: note.id, updatedAt: note.updatedAt } : { action: "add", ...notebookState.context };
        change.text = notebookText.value;
        saveNotebookChange(change);
    });
    document.getElementById("notebook-cancel").addEventListener("click", function () {
        if (!canDismissNoteEditor()) return;
        notebookForm.hidden = true;
        notebookAdd.hidden = false;
        notebookEntries.inert = false;
        notebookError.textContent = "";
        notebookAdd.focus();
    });
    document.getElementById("notebook-close").addEventListener("click", function () {
        if (canDismissNoteEditor()) notebook.close();
    });
    notebook.addEventListener("cancel", function (event) {
        if (!canDismissNoteEditor()) event.preventDefault();
    });
    notebook.addEventListener("close", function () {
        if (notebook.open) return;
        var trigger = notebookState.trigger;
        var focusTarget = trigger.hidden ? trigger.parentElement.querySelector(":scope > .result-summary") : trigger;
        (focusTarget?.isConnected ? focusTarget : reportNotesButton).focus();
    });
    reportNotesButton.title = notesTooltip;
    reportNotesButton.addEventListener("click", function () {
        VcfUpgradePrecheckUI.openEnvironmentNotebook(VcfUpgradePrecheckUI.reportEnvironmentId, this);
    });

    var composer = document.getElementById("check-note-composer");
    var composerText = document.getElementById("check-note-text");
    var composerStatus = document.getElementById("check-note-status");
    var composerError = document.getElementById("check-note-error");
    var composerSave = document.getElementById("check-note-save");
    var discardDraft = document.getElementById("check-note-discard");
    var draftStatus = document.getElementById("check-note-draft-status");
    var draftsPanel = document.getElementById("check-note-drafts");
    var draftList = document.getElementById("check-note-draft-list");
    var draftStoragePrefix = "vcf-upgrade-precheck-check-note-draft:";
    var composerState;
    var drafts = readCheckNoteDrafts();
    var unstoredDrafts = new Set();
    var displayedDraftEnvironment;

    function readCheckNoteDrafts() {
        var stored = new Map();
        try {
            Object.keys(localStorage).filter(function (key) { return key.startsWith(draftStoragePrefix); }).forEach(function (key) {
                var draft = decodeCheckNoteDraft(localStorage.getItem(key));
                if (draft) stored.set(key.slice(draftStoragePrefix.length), draft);
            });
        } catch {
            return stored;
        }
        return stored;
    }

    function decodeCheckNoteDraft(value) {
        try {
            var draft = JSON.parse(value);
            return typeof draft?.text === "string" && draft.context && VcfUpgradePrecheckUI.hasEnvironmentNotebook(draft.environmentId) ? draft : null;
        } catch {
            return null;
        }
    }

    function updateCheckNoteDraft(text) {
        var present = drafts.has(composerState.key);
        var hasText = Boolean(text.trim());
        var item = { environmentId: composerState.environmentId, context: composerState.context, text: text };
        if (hasText) drafts.set(composerState.key, item);
        else drafts.delete(composerState.key);
        try {
            var storageKey = draftStoragePrefix + composerState.key;
            if (hasText) localStorage.setItem(storageKey, JSON.stringify(item));
            else localStorage.removeItem(storageKey);
            unstoredDrafts.delete(composerState.key);
        } catch {
            if (hasText) unstoredDrafts.add(composerState.key);
            else unstoredDrafts.delete(composerState.key);
        }
        discardDraft.hidden = !hasText;
        if (present !== hasText) renderCheckNoteDrafts(VcfUpgradePrecheckUI.reportEnvironmentId, true);
    }

    function renderCheckNoteDrafts(environmentId, refresh) {
        if (!refresh && displayedDraftEnvironment === environmentId) return;
        displayedDraftEnvironment = environmentId;
        draftList.replaceChildren();
        drafts.forEach(function (draft) {
            if (draft.environmentId !== environmentId) return;
            var entry = VcfUpgradePrecheckUI.el("li");
            var label = [VcfUpgradePrecheckUI.notebookCheckLabel(draft.context), draft.context.runId].filter(Boolean).join(" · ");
            var button = VcfUpgradePrecheckUI.el("button", "result-sort-option", "Resume note for " + label);
            button.type = "button";
            button.addEventListener("click", function () { VcfUpgradePrecheckUI.openCheckNote(environmentId, this, draft.context); });
            entry.appendChild(button);
            draftList.appendChild(entry);
        });
        draftsPanel.hidden = !draftList.childElementCount;
    }

    VcfUpgradePrecheckUI.openCheckNote = function (environmentId, trigger, context) {
        if (composerState?.saving) return;
        var key = JSON.stringify([environmentId, context.runId, context.checkId, context.checkScope, context.finding]);
        if (composer.open && composerState.key === key) {
            composerText.focus();
            return;
        }
        composerState = {
            environmentId: environmentId, trigger: trigger, context: context, key: key,
            viewingEnvironmentId: VcfUpgradePrecheckUI.reportEnvironmentId, viewingRunId: VcfUpgradePrecheckUI.currentReport?.runId
        };
        var draft = drafts.get(key);
        document.getElementById("check-note-context").textContent =
            [environmentNotebookName(environmentId), VcfUpgradePrecheckUI.notebookCheckLabel(context),
                context.runId ? "Scan " + context.runId : ""].filter(Boolean).join(" · ");
        composerText.value = draft?.text || "";
        discardDraft.hidden = !draft;
        composerStatus.textContent = draft ? "Draft restored." : "";
        composerError.textContent = draftStatus.textContent = "";
        if (!composer.open) composer.show();
        if (window.matchMedia("(max-width: 74.99rem)").matches) {
            trigger.scrollIntoView({ block: "nearest" });
            composer.scrollIntoView({ block: "nearest" });
        }
        composerText.focus({ preventScroll: true });
    };

    VcfUpgradePrecheckUI.closeCheckNoteOnReportChange = function (environmentId, runId) {
        renderCheckNoteDrafts(environmentId);
        if (!composer.open || (composerState.viewingEnvironmentId === environmentId && composerState.viewingRunId === runId)) return;
        if (composerText.value.trim()) draftStatus.textContent = composerState.environmentId === environmentId
            ? "Draft kept. Use Check note drafts to resume it." : "Draft kept. Return to its environment to resume it.";
        composer.close();
    };

    composerText.addEventListener("input", function () { updateCheckNoteDraft(composerText.value); });

    document.getElementById("check-note-form").addEventListener("submit", async function (event) {
        event.preventDefault();
        if (composerState.saving) return;
        if (!composerText.value.trim()) {
            composerError.textContent = "Enter a note before saving.";
            composerText.focus();
            return;
        }
        composerState.saving = composerSave.disabled = composerText.readOnly = true;
        composerError.textContent = "";
        composerStatus.textContent = "Saving note…";
        var submittedText = composerText.value;
        try {
            composerState.pending = requestNotebook(composerState.environmentId, { action: "add", ...composerState.context, text: submittedText });
            var notes = await composerState.pending;
            VcfUpgradePrecheckUI.updateReportNoteCounts(composerState.environmentId, notes);
            composerText.value = "";
            var currentDraft = drafts.get(composerState.key);
            if (!currentDraft || currentDraft.text === submittedText) updateCheckNoteDraft("");
            discardDraft.hidden = true;
            composerStatus.textContent = "Note saved.";
        } catch (error) {
            composerStatus.textContent = "";
            composerError.textContent = error.message;
        } finally {
            composerState.pending = null;
            composerState.saving = composerSave.disabled = composerText.readOnly = false;
        }
    });

    function closeCheckNote() {
        if (composerState.saving) return;
        if (composerText.value.trim()) draftStatus.textContent = "Draft kept. Use Check note drafts to resume it.";
        composer.close();
        var trigger = composerState.trigger;
        if (trigger.getClientRects().length) trigger.focus();
        else reportNotesButton.focus();
    }

    document.getElementById("check-note-close").addEventListener("click", closeCheckNote);
    discardDraft.addEventListener("click", function () {
        if (composerState.saving || !window.confirm("Discard this check note draft?")) return;
        composerText.value = "";
        updateCheckNoteDraft("");
        closeCheckNote();
    });
    composer.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
            event.preventDefault();
            closeCheckNote();
        }
    });

    window.addEventListener("beforeunload", function (event) {
        if (!unstoredDrafts.size && (notebookForm.hidden || !notebook.open || notebookText.value === (notebookState.note?.text || ""))) return;
        event.preventDefault();
        event.returnValue = "";
    });

    window.addEventListener("storage", function (event) {
        if (!event.key?.startsWith(draftStoragePrefix)) return;
        var key = event.key.slice(draftStoragePrefix.length);
        var draft = decodeCheckNoteDraft(event.newValue);
        if (draft) drafts.set(key, draft);
        else drafts.delete(key);
        renderCheckNoteDrafts(VcfUpgradePrecheckUI.reportEnvironmentId, true);
    });

    VcfUpgradePrecheckUI.confirmNotebookExport = async function (items, onlyScan) {
        var includes = function (environmentId, runId) {
            return items.some(function (item) { return item.environmentId === environmentId && (!onlyScan || (runId && (!item.runId || item.runId === runId))); });
        };
        var pending = [];
        if (composerState?.pending && includes(composerState.environmentId, composerState.context.runId)) pending.push(composerState.pending);
        if (notebookState?.pending && includes(notebookState.environmentId, notebookState.note?.runId)) pending.push(notebookState.pending);
        await Promise.allSettled(pending);
        var hasDraft = Array.from(drafts.values()).some(function (draft) { return includes(draft.environmentId, draft.context.runId); });
        var hasOpenDraft = composer.open && composerText.value.trim() && includes(composerState.environmentId, composerState.context.runId);
        var hasNotebookDraft = notebook.open && !notebookForm.hidden && notebookText.value !== (notebookState.note?.text || "") &&
            includes(notebookState.environmentId, notebookState.note?.runId);
        return !(hasDraft || hasOpenDraft || hasNotebookDraft) || window.confirm("This export includes saved notes only. Continue with unsaved note drafts?");
    };

    VcfUpgradePrecheckUI.loadEnvironments = function (deferLastScan) {
        var load = ++environmentLoad;
        var isCurrent = function () { return load === environmentLoad; };
        var endpoint = deferLastScan ? "/api/environments?includeLastScan=false" : "/api/environments";
        return VcfUpgradePrecheckUI.fetchJson(endpoint, false, { retryIfBusy: deferLastScan }).then(function (data) {
            if (!isCurrent()) return;
            var environments = data.environments || [];
            VcfUpgradePrecheckUI.environments = environments;
            renderEnvironmentList();
            VcfUpgradePrecheckUI.renderRunScanEnvironmentList();
            VcfUpgradePrecheckUI.renderSizingEnvironmentSelect();
            updateEnvironmentsEmptyState();
            if (deferLastScan && environments.length) {
                VcfUpgradePrecheckUI.fetchJson("/api/environments", false, { retryIfBusy: true }).then(function (details) {
                    if (isCurrent()) {
                        VcfUpgradePrecheckUI.updateLastScanBadges(details.environments || []);
                    }
                }).catch(function () {});
            }
            return VcfUpgradePrecheckUI.loadDiscoveredDomains(isCurrent).catch(function () {});
        });
    }

    VcfUpgradePrecheckUI.completeFirstEnvironmentSetup = function () {
        document.getElementById("environments-card").classList.add("collapsed");
        VcfUpgradePrecheckUI.preselectSoleEnvironment();
        var password = document.querySelector("#run-scan-environment-list .run-scan-env-row .rs-password");
        var target = password || document.getElementById("health-check-button");
        target.scrollIntoView({ block: "center" });
        target.focus();
    }

    VcfUpgradePrecheckUI.preselectSoleEnvironment = function () {
        if (VcfUpgradePrecheckUI.environments.length !== 1) return;
        var checkbox = document.querySelector("#run-scan-environment-list .run-scan-env-row input[type=checkbox]");
        if (!checkbox || checkbox.checked) return;
        checkbox.click();
    }

    VcfUpgradePrecheckUI.applyInitialEnvironmentsCardState = function () {
        document.getElementById("environments-card").classList.toggle("collapsed", VcfUpgradePrecheckUI.environments.length > 0);
    }

    function updateEnvironmentsEmptyState() {
        var isEmpty = VcfUpgradePrecheckUI.environments.length === 0;
        document.getElementById("run-scan-section").classList.toggle("first-run", isEmpty);
        document.getElementById("run-scan-first-run-hint").classList.toggle("hidden", !isEmpty);
        document.getElementById("environments-card-hint").textContent = isEmpty
            ? "Step 1 of 2: add the environment you want to scan. Scan options can wait."
            : "Expand to add or modify environments, or configure optional scan settings";
        document.getElementById("add-environment-button").classList.toggle("hidden", isEmpty);
        document.getElementById("environment-search-row").classList.toggle("hidden", isEmpty);
        // With no environments yet, the Add form is shown in place of the button that would
        // otherwise open it, and there's no other environment view to "cancel" back to.
        document.getElementById("env-form-cancel-button").classList.toggle("hidden", isEmpty);
        if (isEmpty) {
            VcfUpgradePrecheckUI.openEnvironmentForm(null);
        }
    }

    function environmentMatchesSearch(environment, term) {
        if (!term) return true;
        var haystack = (environment.name + " " + VcfUpgradePrecheckUI.environmentEndpointRows(environment).map(function (row) { return row.fqdn; }).join(" ")).toLowerCase();
        return haystack.indexOf(term) !== -1;
    }

    function environmentSummaryTable(headings, entries) {
        var table = VcfUpgradePrecheckUI.el("table", "env-review-table");
        var header = VcfUpgradePrecheckUI.el("tr");
        headings.forEach(function (heading) {
            var cell = VcfUpgradePrecheckUI.el("th", null, heading);
            cell.scope = "col";
            header.appendChild(cell);
        });
        var thead = VcfUpgradePrecheckUI.el("thead");
        thead.appendChild(header);
        table.appendChild(thead);
        var tbody = VcfUpgradePrecheckUI.el("tbody");
        entries.forEach(function (entry) {
            var item = VcfUpgradePrecheckUI.el("tr");
            entry.forEach(function (value) {
                var cell = VcfUpgradePrecheckUI.el("td", null, value);
                item.appendChild(cell);
            });
            tbody.appendChild(item);
        });
        table.appendChild(tbody);
        return table;
    }
    VcfUpgradePrecheckUI.environmentSummaryTable = environmentSummaryTable;

    function guestOsChecksInfoIcon() {
        var icon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
        VcfUpgradePrecheckUI.setInlineSvg(icon, VcfUpgradePrecheckUI._INFO_ICON);
        icon.setAttribute("tabindex", "0");
        icon.setAttribute("data-tooltip", "These checks rely on VMware Tools and user-provided credentials to collect internal system details not exposed by the native vSphere API. They do not utilize SSH.");
        return icon;
    }

    function vcf9EnvironmentDetail(environment) {
        var columns = VcfUpgradePrecheckUI.el("div", "env-row-detail-columns");
        var connections = VcfUpgradePrecheckUI.el("section", "env-vcf9-detail-panel");
        connections.appendChild(VcfUpgradePrecheckUI.el("h4", null, "Configured connections"));
        connections.appendChild(environmentSummaryTable(["Connection", "FQDN", "Username"],
            VcfUpgradePrecheckUI.environmentEndpointRows(environment).map(function (endpoint) {
                var label = endpoint.label.replace(/ FQDN$/, "");
                if (endpoint.instanceName) label += " (" + endpoint.instanceName + ")";
                return [label, endpoint.fqdn, endpoint.username || "Not set"];
            }).sort(function (a, b) { return a[0].localeCompare(b[0], undefined, { sensitivity: "base", numeric: true }); })));
        var guestOsSetting = VcfUpgradePrecheckUI.el("p", "env-vcf9-detail-setting");
        guestOsSetting.appendChild(VcfUpgradePrecheckUI.el("strong", null, "Guest OS checks"));
        guestOsSetting.appendChild(guestOsChecksInfoIcon());
        guestOsSetting.appendChild(VcfUpgradePrecheckUI.el("span", "env-vcf9-detail-setting-value",
            environment.enableRootCredentialChecks ? "Enabled" : "Disabled"));
        connections.appendChild(guestOsSetting);
        columns.appendChild(connections);
        return columns;
    }

    function renderEnvironmentHeader(environment, index) {
        var header = VcfUpgradePrecheckUI.el("div", "env-row-header");

        var chevron = document.createElement("button");
        chevron.type = "button";
        chevron.className = "env-chevron";
        chevron.textContent = "▶";
        chevron.setAttribute("aria-label", "Show details for " + environment.name);
        chevron.setAttribute("aria-expanded", "false");
        chevron.setAttribute("aria-controls", "environment-detail-" + index);
        header.appendChild(chevron);

        header.appendChild(VcfUpgradePrecheckUI.el("span", "env-name", environment.name));
        header.appendChild(VcfUpgradePrecheckUI.environmentTypeBadge(environment));

        var actions = VcfUpgradePrecheckUI.el("div", "env-row-actions");
        var notesButton = VcfUpgradePrecheckUI.el("button", "secondary", "Notes");
        notesButton.type = "button";
        notesButton.title = notesTooltip;
        notesButton.addEventListener("click", function () { VcfUpgradePrecheckUI.openEnvironmentNotebook(environment.id, this); });
        actions.appendChild(notesButton);
        var editButton = document.createElement("button");
        editButton.type = "button";
        editButton.id = "edit-environment-" + environment.id;
        editButton.className = "env-edit-btn";
        editButton.textContent = "Edit";
        editButton.disabled = !document.getElementById("environment-form-wrap").classList.contains("hidden");
        editButton.setAttribute("aria-describedby", "environment-draft-prerequisite");
        editButton.addEventListener("click", function () { VcfUpgradePrecheckUI.openEnvironmentForm(environment, this); });
        var deleteButton = document.createElement("button");
        deleteButton.type = "button";
        deleteButton.className = "danger";
        deleteButton.textContent = "Delete";
        deleteButton.addEventListener("click", function () { VcfUpgradePrecheckUI.deleteEnvironment(environment); });
        actions.appendChild(editButton);
        actions.appendChild(deleteButton);
        header.appendChild(actions);
        return { header: header, chevron: chevron };
    }

    function appendStandardEnvironmentDetails(columns, environment) {
        if (!VcfUpgradePrecheckUI.isVcfFleetEnvironment(environment.environmentType)) {
            var mainCol = VcfUpgradePrecheckUI.el("dl", "env-row-detail-col");
            if (environment.environmentType === "vSphere" && environment.migrationPath) {
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Upgrade path to VCF 9.1"));
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, environment.migrationPath));
            }
            VcfUpgradePrecheckUI.environmentEndpointRows(environment).forEach(function (endpointRow) {
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, endpointRow.label));
                mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.fqdn));
                if (endpointRow.instanceName) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Instance"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.instanceName));
                }
                if (endpointRow.username) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "Username"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.username));
                }
                if (endpointRow.ssoDomains && endpointRow.ssoDomains.length > 0) {
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dt", null, "SSO Domain(s)"));
                    mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, endpointRow.ssoDomains.join(", ")));
                }
            });
            var guestOsChecksDt = VcfUpgradePrecheckUI.el("dt", null, "Guest OS checks");
            guestOsChecksDt.appendChild(guestOsChecksInfoIcon());
            mainCol.appendChild(guestOsChecksDt);
            mainCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, environment.enableRootCredentialChecks ? "Enabled" : "Disabled"));
            columns.appendChild(mainCol);
        }
    }

    function appendEnvironmentIntegrations(columns, environment) {
        var integrations = environment.integrations || [];
        if (integrations.length > 0) {
            var componentsCol = VcfUpgradePrecheckUI.el("dl", "env-row-detail-col");
            var componentsDt = VcfUpgradePrecheckUI.el("dt", null, "Aria Components");
            var componentsInfoIcon = VcfUpgradePrecheckUI.el("span", "result-info-icon");
            VcfUpgradePrecheckUI.setInlineSvg(componentsInfoIcon, VcfUpgradePrecheckUI._INFO_ICON);
            componentsInfoIcon.setAttribute("tabindex", "0");
            componentsInfoIcon.setAttribute("data-tooltip", "Checked directly against each component's own API, independent of vRSLCM - whether or not that component is managed by vRSLCM, or vRSLCM is deployed at all.");
            componentsDt.appendChild(componentsInfoIcon);
            componentsCol.appendChild(componentsDt);
            integrations.forEach(function (integration) {
                var typeLabel = VcfUpgradePrecheckUI.integrationTypeDisplayName(integration.type);
                var vmCount = (integration.endpoints || []).reduce(function (count, endpoint) {
                    return count + (endpoint.vmNames || []).length;
                }, 0);
                var separatePasswords = environment.enableRootCredentialChecks && integration.enableGuestOsChecks &&
                    integration.perApplianceShellCredentials === true && vmCount > 1;
                (integration.endpoints || []).forEach(function (endpoint) {
                    var label = typeLabel + (endpoint.name ? " – " + endpoint.name : "") + " (" + endpoint.fqdn + ")";
                    if (separatePasswords) label += " · Separate Guest OS passwords";
                    componentsCol.appendChild(VcfUpgradePrecheckUI.el("dd", null, label));
                });
            });
            columns.appendChild(componentsCol);
        }
    }

    function renderEnvironmentDetail(environment, index) {
        var detail = VcfUpgradePrecheckUI.el("div", "env-row-detail");
        detail.id = "environment-detail-" + index;
        var columns = VcfUpgradePrecheckUI.isVcfFleetEnvironment(environment.environmentType)
            ? vcf9EnvironmentDetail(environment) : VcfUpgradePrecheckUI.el("div", "env-row-detail-columns");
        appendStandardEnvironmentDetails(columns, environment);
        appendEnvironmentIntegrations(columns, environment);
        detail.appendChild(columns);
        return detail;
    }

    function renderEnvironmentRow(environment, index) {
        var row = VcfUpgradePrecheckUI.el("div", "env-row");
        var parts = renderEnvironmentHeader(environment, index);
        var detail = renderEnvironmentDetail(environment, index);
        parts.chevron.addEventListener("click", function () {
            parts.chevron.classList.toggle("open");
            detail.classList.toggle("open");
            parts.chevron.setAttribute("aria-expanded", detail.classList.contains("open") ? "true" : "false");
        });
        row.appendChild(parts.header);
        row.appendChild(detail);
        return row;
    }

    function renderEnvironmentList() {
        var container = document.getElementById("environment-list");
        var term = document.getElementById("environment-search-input").value.trim().toLowerCase();
        container.innerHTML = "";
        var visible = VcfUpgradePrecheckUI.environments.filter(function (env) { return environmentMatchesSearch(env, term); });
        if (visible.length === 0) {
            container.appendChild(VcfUpgradePrecheckUI.el("div", VcfUpgradePrecheckUI.environments.length === 0 ? "empty-state-callout" : "checkbox-group-empty", VcfUpgradePrecheckUI.environments.length === 0 ? "No environments yet. Add an environment for upgrade readiness or to discover a VCF 9.1 fleet for post-upgrade health checks." : "No environments match your search."));
            return;
        }
        visible.slice().sort(function (a, b) { return a.name.localeCompare(b.name); }).forEach(function (environment, index) {
            container.appendChild(renderEnvironmentRow(environment, index));
        });
    }

    document.getElementById("environment-search-input").addEventListener("input", renderEnvironmentList);
    document.getElementById("clear-environment-search-button").addEventListener("click", function () {
        document.getElementById("environment-search-input").value = "";
        renderEnvironmentList();
    });
})();
