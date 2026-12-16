/*
 * Accept a risk, from the Findings page.
 *
 * The button lives here rather than inside riskability_grid because that
 * component is on five dashboards and only this one can accept a risk. The
 * grid publishes its selection as a DOM event; this listens.
 *
 * Everything it writes goes through /services/riskability/exceptions, which is
 * checks creation and management permissions separately. It never touches the KV
 * Store directly: a collection ACL cannot express "the holder of this
 * capability", so authorising in the browser would be authorising nothing.
 */
(function () {
    "use strict";

    var SELECTION_EVENT = "riskability-grid-selection";
    var CREATE_CONCURRENCY = 3;
    var REASON_OPTIONS = [
        ["compensating_control", "A compensating control is in place"],
        ["risk_accepted", "Risk accepted without further control"],
        ["false_positive", "We believe the finding is wrong"]
    ];
    var VALID_REASONS = {
        compensating_control: true,
        risk_accepted: true,
        false_positive: true
    };

    // Findings selected on the Findings page.
    var selection = [];
    // Exception rows selected on the register page. Two grids there, so the
    // selection is tracked per grid: choosing a row in one must not leave a
    // stale selection arming the other one's buttons.
    var regSelection = [];
    var expSelection = [];
    var permissions = null;

    // Active modal teardown and focus restoration state.
    var activeCleanup = null;
    var autoCloseTimer = null;

    function splunkRoot() {
        var path = window.location.pathname;
        var i = path.indexOf("/app/");
        return i < 0 ? "" : path.slice(0, i);
    }

    function endpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/exceptions";
    }

    function csrfToken() {
        var m = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : "";
    }

    function makeRequestError(message, status, uncertain, alreadyAccepted) {
        var err = new Error(message);
        if (status !== undefined && status !== null) { err.status = status; }
        err.uncertain = !!uncertain;
        err.alreadyAccepted = !!alreadyAccepted;
        return err;
    }

    function parseReply(r, text) {
        var data = null;
        var parsed = false;
        if (text) {
            try {
                data = JSON.parse(text);
                parsed = data && typeof data === "object";
            } catch (e) {
                parsed = false;
            }
        }
        if (!r.ok) {
            if (r.status === 403) {
                throw makeRequestError(
                    "You do not have permission for this exception action. Reload the page to check your access.",
                    403, false, false);
            }
            var definite = r.status >= 400 && r.status < 500;
            var msg = (parsed && data.error)
                ? String(data.error)
                : ("HTTP " + r.status + (definite ? "" : " (server response uncertain)"));
            var dup = definite && /already accepted/i.test(msg);
            throw makeRequestError(msg, r.status, !definite, dup);
        }
        if (!parsed) {
            throw makeRequestError(
                "Received an unexpected non-JSON reply from the server (outcome uncertain).",
                r.status, true, false);
        }
        if (data.error) {
            var dupErr = /already accepted/i.test(String(data.error));
            throw makeRequestError(String(data.error), r.status, false, dupErr);
        }
        return data;
    }

    function post(body) {
        return fetch(endpoint(), {
            method: "POST",
            credentials: "same-origin",
            headers: {
                "X-Splunk-Form-Key": csrfToken(),
                "X-Requested-With": "XMLHttpRequest",
                "Content-Type": "application/json",
            },
            body: JSON.stringify(body),
        }).then(function (r) {
            return r.text().then(function (text) {
                return parseReply(r, text);
            });
        }, function (err) {
            throw makeRequestError(
                (err && err.message) ? err.message : "Network error while contacting server",
                0, true, false);
        });
    }

    function getRegister(permissionsOnly) {
        return fetch(endpoint() + (permissionsOnly ? "?permissions=1" : ""), {
            method: "GET",
            cache: "no-store",
            credentials: "same-origin",
            headers: {
                "X-Splunk-Form-Key": csrfToken(),
                "X-Requested-With": "XMLHttpRequest",
            },
        }).then(function (r) {
            return r.text().then(function (text) {
                return parseReply(r, text);
            });
        }, function (err) {
            throw makeRequestError(
                (err && err.message) ? err.message : "Network error while reading register",
                0, true, false);
        });
    }

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) { e.className = cls; }
        if (text !== undefined) { e.textContent = text; }
        return e;
    }

    /* Distinct values of one column across the selection. */
    function distinct(rows, field) {
        var seen = {}, out = [];
        rows.forEach(function (r) {
            var v = r[field];
            if (v === undefined || v === null || v === "") { return; }
            if (!(v in seen)) { seen[v] = true; out.push(v); }
        });
        return out;
    }

    function isAcceptedRow(r) {
        return String((r && r.Accepted) || "").toLowerCase() === "accepted";
    }

    function hasVerifiedCve(r) {
        return /^CVE-/i.test(String((r && r.CVE) || "").trim());
    }

    function matchKeyFor(target, cve) {
        var upperCve = String(cve || "").toUpperCase();
        if (target.scope_kind === "finding") {
            return "find|" + (target.finding_key || "");
        }
        if (target.scope_kind === "host_cve") {
            return "host|" + (target.hostname || "") + "|" + upperCve;
        }
        return "fleet|" + upperCve;
    }

    function pad2(n) {
        return n < 10 ? "0" + n : String(n);
    }

    function formatLocalDateTime(d) {
        return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) +
            "T" + pad2(d.getHours()) + ":" + pad2(d.getMinutes());
    }

    function defaultExpiryInputValue() {
        return formatLocalDateTime(new Date(Date.now() + 90 * 86400000));
    }

    /* Parse the stored expiry from a register row without silently defaulting
     * to 90 days. Prefers the raw epoch in ExpiresAt / expires_at so permanent
     * status, second precision and timezone are preserved across edits. */
    function parseExistingExpiry(existing) {
        if (!existing) {
            return { kind: "unknown", inputValue: "", rawEpoch: undefined };
        }
        var raw = existing.ExpiresAt !== undefined ? existing.ExpiresAt : existing.expires_at;
        var label = String(existing["Review by"] || "").trim();

        if (raw !== undefined && raw !== null) {
            var rawStr = String(raw).trim();
            if (rawStr === "" || rawStr.toLowerCase() === "never") {
                return { kind: "permanent", inputValue: "", rawEpoch: null };
            }
            var num = Number(rawStr);
            if (isFinite(num) && num > 0) {
                var epochInt = Math.floor(num);
                return {
                    kind: "epoch",
                    inputValue: formatLocalDateTime(new Date(epochInt * 1000)),
                    rawEpoch: epochInt
                };
            }
        }

        if (label.toLowerCase() === "permanent") {
            return { kind: "permanent", inputValue: "", rawEpoch: null };
        }
        if (/^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}/.test(label)) {
            return {
                kind: "label_only",
                inputValue: label.slice(0, 16).replace(" ", "T"),
                rawEpoch: undefined
            };
        }
        return { kind: "unknown", inputValue: "", rawEpoch: undefined };
    }

    function resolveReason(existing) {
        if (!existing) { return "compensating_control"; }
        var r = String(existing.Reason || existing.reason_kind || "").trim();
        return VALID_REASONS[r] ? r : "compensating_control";
    }

    /* Bounded worker pool that settles every item without short-circuiting on
     * the first error. Calls onProgress after each item settles. */
    function runBounded(items, concurrency, worker, onProgress) {
        if (!items.length) { return Promise.resolve([]); }
        var limit = Math.max(1, Math.min(concurrency || 1, items.length));
        var results = new Array(items.length);
        var nextIndex = 0;
        var settled = 0;

        return new Promise(function (resolve) {
            function launch() {
                if (nextIndex >= items.length) { return; }
                var idx = nextIndex++;
                var item = items[idx];
                Promise.resolve().then(function () {
                    return worker(item, idx);
                }).then(function (outcome) {
                    results[idx] = outcome;
                    settled += 1;
                    if (onProgress) { onProgress(settled, items.length, outcome); }
                    if (settled >= items.length) {
                        resolve(results);
                    } else {
                        launch();
                    }
                });
            }
            for (var i = 0; i < limit; i++) {
                launch();
            }
        });
    }

    // ---- selection state ---------------------------------------------------

    function accessHint(id, allowed) {
        var toolbar = document.getElementById(id);
        var hint = toolbar && toolbar.querySelector(".rk-exc-hint");
        if (!hint || !permissions) { return; }
        if (!allowed) {
            hint.textContent = permissions.failed
                ? "Could not verify exception permissions. Reload the page to try again."
                : id === "rk-exc-toolbar"
                    ? "Read only. Ask a Splunk administrator for the riskability_exception_creator role to add exceptions."
                    : "Read only. Managing existing exceptions requires riskability_accept_risk.";
        } else if (permissions.is_free && !hint.dataset.freeWarning) {
            hint.dataset.freeWarning = "1";
            hint.appendChild(el("span", "rk-exc-free",
                "Splunk Free gives every visitor administrator access. Individual exception roles require authenticated Splunk."));
        }
    }

    function summarise() {
        var summary = document.getElementById("rk-exc-summary");
        var button = document.getElementById("rk-exc-accept");
        if (!summary || !button) { return; }
        summary.setAttribute("role", "status");
        summary.setAttribute("aria-live", "polite");
        var allowed = permissions && permissions.can_create === true;
        accessHint("rk-exc-toolbar", allowed);
        if (!allowed) {
            button.disabled = true;
            summary.textContent = permissions ? "" : "Checking permissions…";
            return;
        }

        if (!selection.length) {
            summary.textContent = "";
            summary.className = "rk-exc-summary";
            button.disabled = true;
            return;
        }

        var withoutCve = selection.filter(function (r) { return !hasVerifiedCve(r); });
        if (withoutCve.length) {
            summary.textContent = withoutCve.length + " selected row" +
                (withoutCve.length === 1 ? "" : "s") +
                " lack a verified CVE identifier and cannot be accepted here.";
            summary.className = "rk-exc-summary rk-exc-bad";
            button.disabled = true;
            return;
        }

        var cves = distinct(selection, "CVE");

        // Rows the Findings table already marks as accepted. Offering to accept
        // them again produces a second register entry covering the same
        // finding, which is not a stricter decision -- it is two people's
        // justifications for one thing, and withdrawing either leaves the
        // finding still suppressed by the other with no visible reason why.
        var already = selection.filter(isAcceptedRow);

        if (already.length === selection.length) {
            summary.textContent = selection.length === 1
                ? "This finding is already accepted. Change or withdraw that decision on the "
                  + "Risk exceptions page - accepting it twice records one decision twice."
                : "All " + selection.length + " selected findings are already accepted. "
                  + "Manage them on the Risk exceptions page.";
            summary.className = "rk-exc-summary rk-exc-bad";
            button.disabled = true;
            return;
        }

        if (cves.length > 1) {
            // Refused rather than silently split into several exceptions. One
            // justification covering several unrelated vulnerabilities is how
            // a pile of things gets accepted that nobody actually assessed.
            summary.textContent = selection.length + " rows selected across " + cves.length +
                " different CVEs. Narrow it to one CVE - a single justification cannot " +
                "honestly cover several vulnerabilities.";
            summary.className = "rk-exc-summary rk-exc-bad";
            button.disabled = true;
            return;
        }

        var eligible = selection.filter(function (r) { return !isAcceptedRow(r); });
        var eligibleHosts = distinct(eligible, "Host");

        summary.textContent = eligible.length + " finding" + (eligible.length === 1 ? "" : "s") +
            " \u00b7 " + cves[0] + " \u00b7 " + eligibleHosts.length + " host" +
            (eligibleHosts.length === 1 ? "" : "s") +
            (already.length ? " \u00b7 " + already.length + " already accepted, will be skipped" : "");
        summary.className = "rk-exc-summary rk-exc-ok";
        button.disabled = false;
    }

    function summariseRegister(rows, summaryId, buttonIds, verb) {
        var summary = document.getElementById(summaryId);
        if (!summary) { return; }
        summary.setAttribute("role", "status");
        summary.setAttribute("aria-live", "polite");
        var allowed = permissions && permissions.can_manage === true;
        accessHint(summaryId === "rk-exc-reg-summary" ? "rk-exc-reg-toolbar" : "rk-exc-exp-toolbar", allowed);
        if (!allowed) { rows = []; }
        var ok = rows.length === 1;
        summary.textContent = !rows.length ? ""
            : (ok ? rows[0].CVE + " \u00b7 " + (rows[0]["Applies to"] || "")
                  : rows.length + " selected - " + verb + " one at a time, so each keeps its own justification.");
        summary.className = "rk-exc-summary " + (ok ? "rk-exc-ok" : (rows.length ? "rk-exc-bad" : ""));
        buttonIds.forEach(function (id) {
            var b = document.getElementById(id);
            if (b) { b.disabled = !ok; }
        });
    }

    document.addEventListener(SELECTION_EVENT, function (e) {
        var detail = e.detail || {};
        var rows = detail.rows || [];
        // Attribute the event by its COLUMNS, not by its rows. An empty
        // selection carries no rows to inspect, and that is exactly the case
        // that has to be handled: deselecting the last row is what clears the
        // buttons. Identifying the grid from row contents meant an empty
        // selection could not be attributed at all, so nothing was cleared and
        // the toolbar kept offering to edit a row that was no longer selected.
        var columns = detail.columns || (rows.length ? Object.keys(rows[0]) : []);
        var onRegisterPage = !!document.getElementById("rk-exc-reg-toolbar");

        if (!onRegisterPage) {
            selection = rows;
            summarise();
            return;
        }
        if (columns.indexOf("Applies to") === -1) { return; }
        if (columns.indexOf("State") !== -1) {
            expSelection = rows;
            summariseRegister(rows, "rk-exc-exp-summary", ["rk-exc-exp-reaccept"], "re-accept");
        } else {
            regSelection = rows;
            summariseRegister(rows, "rk-exc-reg-summary",
                              ["rk-exc-reg-edit", "rk-exc-reg-revoke"], "edit");
        }
    });

    // ---- modal dialog infrastructure ---------------------------------------

    function getFocusable(container) {
        var nodes = container.querySelectorAll(
            'button:not([disabled]), input:not([disabled]), select:not([disabled]), ' +
            'textarea:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'
        );
        var out = [];
        for (var i = 0; i < nodes.length; i++) {
            var n = nodes[i];
            if (!n.hidden && (!n.style || n.style.display !== "none")) {
                out.push(n);
            }
        }
        return out;
    }

    function closeDialog() {
        if (autoCloseTimer) {
            clearTimeout(autoCloseTimer);
            autoCloseTimer = null;
        }
        var cleanup = activeCleanup;
        activeCleanup = null;
        var d = document.getElementById("rk-exc-dialog");
        if (d && d.parentNode) { d.parentNode.removeChild(d); }
        if (cleanup) { cleanup(); }
    }

    function mountModal(overlay, box, initialFocusEl) {
        var opener = document.activeElement;

        function onKeyDown(e) {
            if (!overlay.parentNode) { return; }
            if (e.key === "Escape" || e.key === "Esc") {
                if (!overlay.dataset.busy) {
                    e.preventDefault();
                    closeDialog();
                } else {
                    e.preventDefault();
                }
                return;
            }
            if (e.key === "Tab") {
                var focusables = getFocusable(box);
                if (!focusables.length) {
                    e.preventDefault();
                    box.focus();
                    return;
                }
                var first = focusables[0];
                var last = focusables[focusables.length - 1];
                var active = document.activeElement;
                if (e.shiftKey) {
                    if (active === first || active === box || !box.contains(active)) {
                        e.preventDefault();
                        last.focus();
                    }
                } else {
                    if (active === last || !box.contains(active)) {
                        e.preventDefault();
                        first.focus();
                    }
                }
            }
        }

        document.addEventListener("keydown", onKeyDown);
        activeCleanup = function () {
            document.removeEventListener("keydown", onKeyDown);
            if (opener && typeof opener.focus === "function" &&
                document.body && document.body.contains(opener) && !opener.disabled) {
                opener.focus();
            }
        };

        overlay.appendChild(box);
        overlay.addEventListener("click", function (e) {
            if (e.target === overlay && !overlay.dataset.busy) { closeDialog(); }
        });
        document.body.appendChild(overlay);
        if (initialFocusEl && typeof initialFocusEl.focus === "function" && !initialFocusEl.disabled) {
            initialFocusEl.focus();
        } else {
            box.focus();
        }
    }

    // Put a dialog into "working" and take it out again.
    //
    // Accepting a risk is one REST call per target, and each one rewrites every
    // finding it covers, so several seconds is normal rather than a sign of
    // trouble. Everything locks until every request settles and any uncertain
    // outcomes have been reconciled, and the live region reports progress.
    function busyState(overlay, box) {
        return function setBusy(on, label) {
            overlay.dataset.busy = on ? "1" : "";
            box.classList.toggle("rk-exc-busy", !!on);
            box.setAttribute("aria-busy", on ? "true" : "false");
            var controls = box.querySelectorAll("input, select, textarea, button");
            for (var i = 0; i < controls.length; i++) {
                var c = controls[i];
                if (on) {
                    if (c.disabled) { c.dataset.wasDisabled = "1"; }
                    c.disabled = true;
                } else {
                    if (c.dataset.wasDisabled === "1") {
                        delete c.dataset.wasDisabled;
                    } else if (c.dataset.locked !== "1") {
                        c.disabled = false;
                    }
                }
            }
            var bar = box.querySelector(".rk-exc-working");
            if (on) {
                if (!bar) {
                    bar = el("div", "rk-exc-working");
                    bar.setAttribute("role", "status");
                    bar.setAttribute("aria-live", "polite");
                    bar.setAttribute("aria-atomic", "true");
                    var spin = el("span", "rk-exc-spinner");
                    spin.setAttribute("aria-hidden", "true");
                    bar.appendChild(spin);
                    bar.appendChild(el("span", "rk-exc-working-text"));
                    box.appendChild(bar);
                }
                bar.querySelector(".rk-exc-working-text").textContent = label ||
                    "Working\u2026 this can take a few seconds. Do not close this window.";
            } else if (bar && bar.parentNode) {
                bar.parentNode.removeChild(bar);
            }
        };
    }

    function field(parent, labelText, control, help, id) {
        var wrap = el("div", "rk-exc-field");
        if (id) { control.id = id; }
        var label = el("label", null, labelText);
        if (control.id) {
            label.htmlFor = control.id;
            label.setAttribute("for", control.id);
        }
        wrap.appendChild(label);
        wrap.appendChild(control);
        if (help) {
            var helpEl = el("div", "rk-exc-help", help);
            if (control.id) {
                helpEl.id = control.id + "-help";
                control.setAttribute("aria-describedby", helpEl.id);
            }
            wrap.appendChild(helpEl);
        }
        parent.appendChild(wrap);
        return control;
    }

    function renderOutcomeList(container, records) {
        container.textContent = "";
        if (!records || !records.length) {
            container.hidden = true;
            return;
        }
        var ok = records.filter(function (r) { return r.state === "ok" || r.state === "reconciled_ok"; });
        var failed = records.filter(function (r) { return r.state === "failed"; });
        var uncertain = records.filter(function (r) { return r.state === "uncertain"; });

        container.hidden = false;
        container.appendChild(el("div", "rk-exc-outcomes-summary",
            "Completed: " + ok.length +
            " \u00b7 Failed: " + failed.length +
            " \u00b7 Uncertain: " + uncertain.length));

        var list = el("ul", "rk-exc-outcomes-list");
        records.forEach(function (rec) {
            var li = el("li", "rk-exc-outcome-item");
            var badgeCls = "rk-exc-badge ";
            var badgeText = "";
            var detail = "";
            if (rec.state === "ok") {
                badgeCls += "rk-exc-badge-ok";
                badgeText = "Recorded";
                var n = (rec.data && rec.data.findings_affected) || 0;
                detail = n + " finding" + (n === 1 ? "" : "s") + " covered";
            } else if (rec.state === "reconciled_ok") {
                badgeCls += "rk-exc-badge-ok";
                badgeText = "Confirmed";
                detail = rec.note || "Found active in register";
            } else if (rec.state === "uncertain") {
                badgeCls += "rk-exc-badge-uncertain";
                badgeText = "Uncertain";
                detail = rec.error || "Outcome unknown - check register before retrying";
            } else {
                badgeCls += "rk-exc-badge-fail";
                badgeText = "Failed";
                detail = rec.error || "Rejected";
                if (rec.note) { detail += " (" + rec.note + ")"; }
            }
            li.appendChild(el("span", badgeCls, badgeText));
            li.appendChild(el("span", null, rec.label + " \u2014 " + detail));
            list.appendChild(li);
        });
        container.appendChild(list);
    }

    function reconcileUncertain(records) {
        var uncertain = records.filter(function (r) { return r.state === "uncertain"; });
        if (!uncertain.length) {
            return Promise.resolve({ reconciled: true, remainingUncertain: 0 });
        }
        return getRegister().then(function (data) {
            var activeKeys = {};
            var list = (data && data.exceptions) || [];
            list.forEach(function (row) {
                var active = row.state === "active" || !!row.active_match_key;
                if (active && row.match_key) {
                    activeKeys[row.match_key] = row;
                }
            });
            uncertain.forEach(function (rec) {
                if (activeKeys[rec.matchKey]) {
                    rec.state = "reconciled_ok";
                    rec.note = "Confirmed active in register";
                    rec.error = "";
                } else {
                    rec.state = "failed";
                    rec.note = "Confirmed not recorded in register; safe to retry";
                }
            });
            return { reconciled: true, remainingUncertain: 0 };
        }).catch(function (err) {
            return {
                reconciled: false,
                remainingUncertain: uncertain.length,
                error: String((err && err.message) || err)
            };
        });
    }

    /* mode: "create" from Findings, or "edit"/"reactivate" from the register. */
    function openDialog(mode, existing) {
        closeDialog();
        mode = mode || "create";
        var editing = mode !== "create";
        if (editing && !existing) { return; }

        // On create, exclude already-accepted rows and deduplicate by Key so
        // mixed selections do not submit duplicate requests that fail against
        // the server's active-scope check.
        var eligible = [];
        var skippedCount = 0;
        if (!editing) {
            var seenKeys = {};
            selection.forEach(function (r) {
                if (isAcceptedRow(r)) {
                    skippedCount += 1;
                    return;
                }
                if (!hasVerifiedCve(r)) { return; }
                var k = r.Key || "";
                if (k && seenKeys[k]) { return; }
                if (k) { seenKeys[k] = true; }
                eligible.push(r);
            });
            if (!eligible.length) { return; }
        }

        var cve = editing ? existing.CVE : distinct(eligible, "CVE")[0];
        var hosts = editing ? [] : distinct(eligible, "Host");
        var kev = !editing && eligible.some(function (r) {
            return String(r.KEV || "").toLowerCase() === "yes";
        });

        var overlay = el("div", "rk-exc-overlay");
        overlay.id = "rk-exc-dialog";
        var box = el("div", "rk-exc-dialog");
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "rk-exc-dialog-title");
        box.tabIndex = -1;

        var heading = el("h3", null,
            (mode === "create" ? "Accept risk - " :
             mode === "reactivate" ? "Re-accept - " : "Edit exception - ") + cve);
        heading.id = "rk-exc-dialog-title";
        box.appendChild(heading);

        if (editing) {
            var ctx = el("div", "rk-exc-help");
            ctx.id = "rk-exc-dialog-desc";
            ctx.style.marginBottom = "12px";
            ctx.textContent = "Applies to " + (existing["Applies to"] || "") +
                ". Created by " + (existing.By || "unknown") + ". Editing keeps one record " +
                "for this decision; the change is recorded in the audit trail.";
            box.appendChild(ctx);
            box.setAttribute("aria-describedby", ctx.id);
        }

        if (kev) {
            // Allowed, but never by accident. A KEV finding is one CISA says is
            // being exploited right now, and accepting it also stops the KEV
            // alert paging anyone.
            var warn = el("div", "rk-exc-warn");
            warn.appendChild(el("b", null, "This is on the CISA known-exploited list."));
            warn.appendChild(el("span", null,
                " It is being exploited in the wild. Accepting it removes it from the KEV " +
                "panel and stops the known-exploited alert firing for it. That may be exactly " +
                "what you intend; it should not be a surprise."));
            box.appendChild(warn);
        }

        var scopeSel = el("select", "rk-exc-input");
        if (editing) {
            scopeSel.disabled = true;
            scopeSel.dataset.locked = "1";
        }
        var scopeOpts = [
            ["finding", "Only the " + eligible.length + " selected finding" +
                        (eligible.length === 1 ? "" : "s") + " - this exact path"],
            ["host_cve", "This CVE on " +
                         (hosts.length === 1 ? hosts[0] : hosts.length + " selected hosts") +
                         " - every path"],
            ["fleet_cve", "This CVE on EVERY host, including ones added later"],
        ];
        scopeOpts.forEach(function (o) {
            var opt = el("option", null, o[1]);
            opt.value = o[0];
            scopeSel.appendChild(opt);
        });

        // Preview of what the chosen scope will actually create and cover.
        var scopePreview = el("div", "rk-exc-preview");
        scopePreview.setAttribute("role", "status");
        scopePreview.setAttribute("aria-live", "polite");
        var scopeNote = el("div", "rk-exc-scopewarn");
        scopeNote.setAttribute("role", "status");
        scopeNote.setAttribute("aria-live", "polite");

        var previewData = null;
        var userChangedScope = false;

        function updateScopePreview() {
            if (editing) { return; }
            var choice = scopeSel.value;
            var skipNote = skippedCount > 0
                ? (" (" + skippedCount + " already-accepted finding" +
                   (skippedCount === 1 ? "" : "s") + " excluded)")
                : "";
            if (choice === "finding") {
                var fCount = previewData ? previewData.finding : eligible.length;
                scopePreview.textContent = "Preview: will record " + eligible.length +
                    " per-finding entr" + (eligible.length === 1 ? "y" : "ies") +
                    " covering " + fCount + " selected finding" + (fCount === 1 ? "" : "s") +
                    skipNote + ".";
            } else if (choice === "host_cve") {
                var hCount = (previewData && previewData.host_cve >= 0) ? previewData.host_cve : null;
                scopePreview.textContent = "Preview: will record " + hosts.length +
                    " host-wide entr" + (hosts.length === 1 ? "y" : "ies") +
                    (hCount !== null
                        ? (" covering " + hCount + " open finding" + (hCount === 1 ? "" : "s") +
                           " across " + hosts.length + " host" + (hosts.length === 1 ? "" : "s"))
                        : (" across " + hosts.length + " host" + (hosts.length === 1 ? "" : "s"))) +
                    skipNote + ".";
            } else {
                var flCount = (previewData && previewData.fleet_cve >= 0) ? previewData.fleet_cve : null;
                var flHosts = previewData ? previewData.fleet_hosts : null;
                scopePreview.textContent = "Preview: will record 1 fleet-wide entry" +
                    (flCount !== null
                        ? (" covering " + flCount + " open finding" + (flCount === 1 ? "" : "s") +
                           " across " + flHosts + " host" + (flHosts === 1 ? "" : "s") +
                           ", plus future hosts")
                        : " covering every host, now and in future") + ".";
            }
        }

        if (!editing) {
            scopeSel.addEventListener("change", function () {
                userChangedScope = true;
                updateScopePreview();
            });
            updateScopePreview();
            post({
                action: "preview",
                cve_id: cve,
                hostnames: hosts,
                finding_keys: eligible.map(function (r) { return r.Key; }),
            }).then(function (c) {
                if (!overlay.parentNode) { return; }
                previewData = c;
                scopeSel.options[0].textContent =
                    "Only the selected finding" + (c.finding === 1 ? "" : "s") +
                    " - this exact path (" + c.finding + ")";
                if (c.host_cve >= 0) {
                    scopeSel.options[1].textContent =
                        "This CVE on " + (hosts.length === 1 ? hosts[0] : hosts.length + " hosts") +
                        " - every path (" + c.host_cve + ")";
                }
                if (c.fleet_cve >= 0) {
                    scopeSel.options[2].textContent =
                        "This CVE on EVERY host, now and in future (" + c.fleet_cve +
                        " across " + c.fleet_hosts + " host" + (c.fleet_hosts === 1 ? "" : "s") + ")";
                }

                if (c.host_cve > c.finding) {
                    // The common case, not an edge case: the same CVE usually
                    // appears at several paths on one host, and one copy being
                    // unreachable says nothing about the others.
                    scopeNote.textContent =
                        "This CVE appears " + c.host_cve + " times on " +
                        (hosts.length === 1 ? "this host" : "these hosts") + ", at different " +
                        "paths. You selected " + c.finding + ". Accepting it host-wide also " +
                        "accepts the " + (c.host_cve - c.finding) + " you did not look at - " +
                        "a copy inside an unused container base says nothing about the copy " +
                        "the service actually loads.";
                    scopeNote.className = "rk-exc-scopewarn rk-exc-scopewarn-on";
                    if (!userChangedScope) {
                        scopeSel.value = "finding";
                    }
                }
                updateScopePreview();
            }).catch(function () {
                if (!overlay.parentNode) { return; }
                scopeNote.textContent = "Could not check how many findings each choice covers.";
                scopeNote.className = "rk-exc-scopewarn rk-exc-scopewarn-on";
            });
        }
        if (editing) {
            var fixed = el("option", null, existing["Applies to"] || existing.Scope || "");
            fixed.value = existing.Scope || "host_cve";
            scopeSel.innerHTML = "";
            scopeSel.appendChild(fixed);
        }
        if (!editing) {
            box.appendChild(scopePreview);
        }
        box.appendChild(scopeNote);
        field(box, "What is being accepted", scopeSel,
              editing
                ? "Fixed. Changing what an exception covers is a different decision - withdraw " +
                  "this one and accept the new scope, so the trail shows both."
                : "Per-path is the safe default when a CVE appears more than once on a host: " +
                  "each copy is judged on its own. Host-wide is fewer entries and survives a " +
                  "rebuild that moves the package, but it accepts every copy - including ones " +
                  "you have not looked at.",
              "rk-exc-field-scope");

        var reasonSel = el("select", "rk-exc-input");
        REASON_OPTIONS.forEach(function (o) {
            var opt = el("option", null, o[1]);
            opt.value = o[0];
            reasonSel.appendChild(opt);
        });
        if (editing) {
            reasonSel.value = resolveReason(existing);
        }
        field(box, "Why", reasonSel,
              "If most entries end up as \u201cthe finding is wrong\u201d, that is a matcher " +
              "problem worth reporting rather than a register of accepted risk.",
              "rk-exc-field-reason");

        var control = el("textarea", "rk-exc-input rk-exc-area");
        control.rows = 3;
        control.required = true;
        control.setAttribute("aria-required", "true");
        if (editing) { control.value = existing["Control in place"] || ""; }
        control.placeholder = "e.g. Host is on an isolated VLAN with no inbound 443, and the " +
                              "service is not reachable from user networks.";
        field(box, "What is in place instead (required)", control,
              "Written down because in six months nobody remembers, and an auditor will ask.",
              "rk-exc-field-control");

        var expiry = el("input", "rk-exc-input");
        expiry.type = "datetime-local";
        var parsedExpiry = null;
        var initialExpiryInput = "";
        var expiryDirty = false;
        if (mode === "edit") {
            parsedExpiry = parseExistingExpiry(existing);
            expiry.value = parsedExpiry.inputValue;
            initialExpiryInput = expiry.value;
        } else if (mode === "reactivate") {
            parsedExpiry = parseExistingExpiry(existing);
            if (String(existing.State || "").toLowerCase() === "revoked" &&
                parsedExpiry.kind === "permanent") {
                expiry.value = "";
            } else {
                expiry.value = defaultExpiryInputValue();
            }
            initialExpiryInput = expiry.value;
        } else {
            expiry.value = defaultExpiryInputValue();
            initialExpiryInput = expiry.value;
        }
        expiry.addEventListener("input", function () { expiryDirty = true; });
        expiry.addEventListener("change", function () { expiryDirty = true; });

        field(box, "Review by", expiry,
              mode === "edit"
                ? (parsedExpiry && parsedExpiry.kind === "permanent"
                    ? "Currently permanent. Leave empty to keep it permanent, or choose a review date."
                    : "Current review deadline is preserved unless you change it. Clear the field to make it permanent.")
                : "Defaults to 90 days. After this the finding returns to the pool automatically, " +
                  "and you can re-accept it from the Risk exceptions page. Clear the field to make " +
                  "it permanent.",
              "rk-exc-field-expiry");

        var notes = el("textarea", "rk-exc-input rk-exc-area");
        notes.rows = 2;
        if (editing) { notes.value = existing.Notes || ""; }
        notes.placeholder = "Ticket reference, who agreed it, anything else worth keeping.";
        field(box, "Notes", notes, null, "rk-exc-field-notes");

        var msg = el("div", "rk-exc-msg");
        msg.setAttribute("role", "status");
        msg.setAttribute("aria-live", "polite");
        box.appendChild(msg);

        var outcomeBox = el("div", "rk-exc-outcomes");
        outcomeBox.setAttribute("role", "status");
        outcomeBox.setAttribute("aria-live", "polite");
        outcomeBox.hidden = true;
        box.appendChild(outcomeBox);

        var actions = el("div", "rk-exc-actions");
        var setBusy = busyState(overlay, box);
        var cancel = el("button", "rk-exc-btn", "Cancel");
        cancel.type = "button";
        cancel.addEventListener("click", function () {
            if (!overlay.dataset.busy) { closeDialog(); }
        });

        var reconcileBtn = el("button", "rk-exc-btn", "Check register");
        reconcileBtn.type = "button";
        reconcileBtn.hidden = true;

        var submit = el("button", "rk-exc-btn rk-exc-btn-primary",
            mode === "create" ? "Accept risk" : mode === "reactivate" ? "Re-accept" : "Save changes");
        submit.type = "button";

        actions.appendChild(cancel);
        actions.appendChild(reconcileBtn);
        actions.appendChild(submit);
        box.appendChild(actions);

        // State for multi-target create batches (preserved across retries).
        var batchRecords = null;

        function lockFormFields() {
            [scopeSel, reasonSel, control, expiry, notes].forEach(function (c) {
                c.disabled = true;
                c.dataset.locked = "1";
            });
        }

        function computeExpiryPayload() {
            if (mode === "edit" && !expiryDirty && expiry.value === initialExpiryInput) {
                if (parsedExpiry && parsedExpiry.kind === "permanent") {
                    return { include: true, value: null };
                }
                if (parsedExpiry && parsedExpiry.kind === "epoch") {
                    return { include: true, value: parsedExpiry.rawEpoch };
                }
                // Original row had no raw epoch (label_only / unknown) and user
                // did not touch the field: omit expires_at so the server keeps
                // its stored epoch, precision and timezone untouched.
                return { include: false };
            }
            if (!expiry.value) {
                return { include: true, value: null };
            }
            var ts = new Date(expiry.value).getTime();
            if (!isFinite(ts)) {
                return { invalid: true };
            }
            return { include: true, value: Math.floor(ts / 1000) };
        }

        function updateBatchControls(reconcileErr) {
            var completed = batchRecords.filter(function (r) {
                return r.state === "ok" || r.state === "reconciled_ok";
            });
            var failed = batchRecords.filter(function (r) { return r.state === "failed"; });
            var uncertain = batchRecords.filter(function (r) { return r.state === "uncertain"; });

            renderOutcomeList(outcomeBox, batchRecords);

            if (!failed.length && !uncertain.length) {
                var covered = completed.reduce(function (a, r) {
                    return a + ((r.data && r.data.findings_affected) || 0);
                }, 0);
                msg.textContent = "Accepted. " + completed.length + " entr" +
                    (completed.length === 1 ? "y" : "ies") + " recorded" +
                    (covered ? (", covering " + covered + " finding" + (covered === 1 ? "" : "s")) : "") +
                    ". They disappear from the risk numbers within the hour, once the reconciler runs.";
                msg.className = "rk-exc-msg rk-exc-ok";
                reconcileBtn.hidden = true;
                submit.disabled = true;
                submit.dataset.locked = "1";
                cancel.textContent = "Close";
                cancel.disabled = true;
                cancel.dataset.locked = "1";
                autoCloseTimer = setTimeout(closeDialog, 4000);
                return;
            }

            // Partial or full failure: lock the form fields if any target was
            // recorded or remains uncertain so retries stay consistent.
            if (completed.length || uncertain.length) {
                lockFormFields();
                cancel.textContent = "Close";
            }

            if (uncertain.length) {
                msg.textContent = completed.length + " completed, " + failed.length + " failed, " +
                    uncertain.length + " uncertain." +
                    (reconcileErr ? (" Could not reach register to verify: " + reconcileErr + ".") : "") +
                    " Retry stays locked until uncertain outcomes are checked against the register.";
                msg.className = "rk-exc-msg rk-exc-bad";
                submit.disabled = true;
                submit.dataset.locked = "1";
                submit.textContent = "Retry locked (reconcile first)";
                reconcileBtn.hidden = false;
                reconcileBtn.disabled = false;
            } else {
                msg.textContent = (completed.length
                    ? (completed.length + " recorded, " + failed.length + " failed. ")
                    : ("All " + failed.length + " target" + (failed.length === 1 ? "" : "s") + " failed. ")) +
                    "Completed entries are already in the register; retrying will only send the failed target" +
                    (failed.length === 1 ? "" : "s") + ".";
                msg.className = "rk-exc-msg rk-exc-bad";
                reconcileBtn.hidden = true;
                delete submit.dataset.locked;
                submit.disabled = false;
                submit.textContent = "Retry failed (" + failed.length + ")";
            }
        }

        reconcileBtn.addEventListener("click", function () {
            if (!batchRecords || overlay.dataset.busy) { return; }
            setBusy(true, "Checking the exception register for uncertain entries\u2026");
            reconcileUncertain(batchRecords).then(function (recRes) {
                setBusy(false);
                updateBatchControls(recRes.reconciled ? "" : recRes.error);
            });
        });

        submit.addEventListener("click", function () {
            if (overlay.dataset.busy) { return; }
            if (!control.value.trim()) {
                msg.textContent = "Say what is in place instead. An entry with no justification " +
                                  "is indistinguishable from hiding the number.";
                msg.className = "rk-exc-msg rk-exc-bad";
                control.focus();
                return;
            }

            var expInfo = computeExpiryPayload();
            if (expInfo.invalid) {
                msg.textContent = "Review date is not a valid date and time.";
                msg.className = "rk-exc-msg rk-exc-bad";
                expiry.focus();
                return;
            }

            msg.textContent = "";
            msg.className = "rk-exc-msg";

            if (editing) {
                setBusy(true, "Saving the change and reapplying it. This can take a few seconds. "
                    + "Do not close this window.");
                // One record per decision. Editing and re-accepting both update
                // the row that already exists, so the history of a decision
                // stays on one line rather than becoming a pile of near
                // duplicates nobody can follow.
                var editBody = {
                    action: mode === "reactivate" ? "reactivate" : "update",
                    exception_key: existing.Key,
                    // scope_kind, cve_id, hostname and finding_key are not sent:
                    // the endpoint takes them from the stored record, so what an
                    // exception covers cannot be changed by an edit.
                    reason_kind: reasonSel.value,
                    control: control.value.trim(),
                    notes: notes.value.trim(),
                };
                if (expInfo.include) {
                    editBody.expires_at = expInfo.value;
                }
                post(editBody).then(function (r) {
                    msg.textContent = mode === "reactivate"
                        ? "Back in force. It covers " + r.findings_affected +
                          " finding" + (r.findings_affected === 1 ? "" : "s") +
                          "; they leave the risk numbers within the hour."
                        : "Saved. The change is in the audit trail below.";
                    msg.className = "rk-exc-msg rk-exc-ok";
                    setBusy(false);
                    submit.disabled = true;
                    cancel.disabled = true;
                    autoCloseTimer = setTimeout(function () {
                        closeDialog();
                        window.location.reload();
                    }, 2500);
                }).catch(function (err) {
                    msg.textContent = String((err && err.message) || err);
                    msg.className = "rk-exc-msg rk-exc-bad";
                    setBusy(false);
                });
                return;
            }

            // Build targets once on initial submit; retries only re-send failed targets.
            if (!batchRecords) {
                var scope = scopeSel.value;
                var targets;
                if (scope === "fleet_cve") {
                    targets = [{
                        target: { scope_kind: "fleet_cve" },
                        label: "All hosts (" + cve + ")"
                    }];
                } else if (scope === "finding") {
                    targets = eligible.map(function (r) {
                        var where = r["Found at"] ? (" \u00b7 " + r["Found at"]) : "";
                        return {
                            target: { scope_kind: "finding", hostname: r.Host, finding_key: r.Key },
                            label: (r.Host || "unknown host") + where
                        };
                    });
                } else {
                    targets = hosts.map(function (h) {
                        return {
                            target: { scope_kind: "host_cve", hostname: h },
                            label: h
                        };
                    });
                }

                batchRecords = targets.map(function (entry) {
                    var payload = Object.assign({
                        action: "create",
                        cve_id: cve,
                        reason_kind: reasonSel.value,
                        control: control.value.trim(),
                        notes: notes.value.trim(),
                        expires_at: expInfo.value,
                    }, entry.target);
                    return {
                        target: entry.target,
                        label: entry.label,
                        matchKey: matchKeyFor(entry.target, cve),
                        payload: payload,
                        state: "pending",
                        data: null,
                        error: "",
                        note: ""
                    };
                });
            }

            var toRun = batchRecords.filter(function (r) {
                return r.state === "pending" || r.state === "failed";
            });
            if (!toRun.length) { return; }

            // Refresh payload text fields if retrying before any entry succeeded.
            toRun.forEach(function (rec) {
                rec.state = "pending";
                rec.error = "";
                rec.note = "";
                if (!control.dataset.locked) {
                    rec.payload.reason_kind = reasonSel.value;
                    rec.payload.control = control.value.trim();
                    rec.payload.notes = notes.value.trim();
                    rec.payload.expires_at = expInfo.value;
                }
            });

            setBusy(true,
                "Recording 0 of " + toRun.length + " decision" +
                (toRun.length === 1 ? "" : "s") +
                ". This can take a few seconds. Do not close this window.");

            runBounded(toRun, CREATE_CONCURRENCY, function (rec) {
                return post(rec.payload).then(function (data) {
                    rec.state = "ok";
                    rec.data = data;
                    rec.error = "";
                    return rec;
                }).catch(function (err) {
                    rec.error = String((err && err.message) || err);
                    rec.state = (err && err.uncertain) ? "uncertain" : "failed";
                    return rec;
                });
            }, function (settled, total) {
                setBusy(true,
                    "Recording " + settled + " of " + total + " decision" +
                    (total === 1 ? "" : "s") +
                    ". Waiting for every request to settle. Do not close this window.");
            }).then(function () {
                var hasUncertain = batchRecords.some(function (r) { return r.state === "uncertain"; });
                if (!hasUncertain) {
                    setBusy(false);
                    updateBatchControls("");
                    return;
                }
                setBusy(true, "Some responses were uncertain. Checking the exception register to see what was recorded\u2026");
                return reconcileUncertain(batchRecords).then(function (recRes) {
                    setBusy(false);
                    updateBatchControls(recRes.reconciled ? "" : recRes.error);
                });
            });
        });

        mountModal(overlay, box, control);
    }

    function confirmRevoke() {
        var row = regSelection[0];
        if (!row) { return; }
        closeDialog();
        var overlay = el("div", "rk-exc-overlay");
        overlay.id = "rk-exc-dialog";
        var box = el("div", "rk-exc-dialog");
        box.setAttribute("role", "dialog");
        box.setAttribute("aria-modal", "true");
        box.setAttribute("aria-labelledby", "rk-exc-dialog-title");
        box.setAttribute("aria-describedby", "rk-exc-dialog-desc");
        box.tabIndex = -1;

        var title = el("h3", null, "Return to the risk pool - " + row.CVE);
        title.id = "rk-exc-dialog-title";
        box.appendChild(title);

        var desc = el("div", "rk-exc-help",
            "The findings this covers start counting again immediately, and will reappear in " +
            "every risk number within the hour. The record is kept and marked withdrawn, not " +
            "deleted, so the trail still shows it was once accepted and by whom.");
        desc.id = "rk-exc-dialog-desc";
        box.appendChild(desc);

        var msg = el("div", "rk-exc-msg");
        msg.setAttribute("role", "status");
        msg.setAttribute("aria-live", "polite");
        box.appendChild(msg);

        var actions = el("div", "rk-exc-actions");
        var setBusy = busyState(overlay, box);
        var cancel = el("button", "rk-exc-btn", "Cancel");
        cancel.type = "button";
        cancel.addEventListener("click", function () {
            if (!overlay.dataset.busy) { closeDialog(); }
        });
        var go = el("button", "rk-exc-btn rk-exc-btn-primary", "Return to risk pool");
        go.type = "button";
        go.addEventListener("click", function () {
            if (overlay.dataset.busy) { return; }
            msg.textContent = "";
            msg.className = "rk-exc-msg";
            setBusy(true, "Withdrawing the exception and returning its findings to the risk "
                        + "pool. This can take a few seconds. Do not close this window.");
            post({ action: "revoke", exception_key: row.Key }).then(function () {
                msg.textContent = "Withdrawn.";
                msg.className = "rk-exc-msg rk-exc-ok";
                setBusy(false);
                go.disabled = true;
                cancel.disabled = true;
                autoCloseTimer = setTimeout(function () {
                    closeDialog();
                    window.location.reload();
                }, 1800);
            }).catch(function (err) {
                msg.textContent = String((err && err.message) || err);
                msg.className = "rk-exc-msg rk-exc-bad";
                setBusy(false);
            });
        });
        actions.appendChild(cancel);
        actions.appendChild(go);
        box.appendChild(actions);

        mountModal(overlay, box, cancel);
    }

    function bind(id, handler) {
        var b = document.getElementById(id);
        if (!b || b.dataset.rkWired) { return false; }
        b.dataset.rkWired = "1";
        b.addEventListener("click", handler);
        return true;
    }

    function wire() {
        var any = false;
        any = bind("rk-exc-accept", function () { openDialog("create"); }) || any;
        any = bind("rk-exc-reg-edit", function () { openDialog("edit", regSelection[0]); }) || any;
        any = bind("rk-exc-reg-revoke", confirmRevoke) || any;
        any = bind("rk-exc-exp-reaccept", function () {
            openDialog("reactivate", expSelection[0]);
        }) || any;
        if (any) { refreshActions(); }
        return any;
    }

    function refreshActions() {
        summarise();
        summariseRegister(regSelection, "rk-exc-reg-summary",
                          ["rk-exc-reg-edit", "rk-exc-reg-revoke"], "edit");
        summariseRegister(expSelection, "rk-exc-exp-summary", ["rk-exc-exp-reaccept"], "re-accept");
    }

    getRegister(true).then(function (data) {
        permissions = typeof data.can_create === "boolean" && typeof data.can_manage === "boolean"
            ? data : { failed: true };
        refreshActions();
    }, function (err) {
        permissions = { failed: err.status !== 403 };
        refreshActions();
    });

    // Splunk renders html panels after this script runs, and the register page
    // has three buttons across two panels that appear at different moments, so
    // the observer keeps binding rather than disconnecting on the first hit.
    wire();
    if (typeof MutationObserver === "function" && document.body) {
        var observer = new MutationObserver(wire);
        observer.observe(document.body, { childList: true, subtree: true });
    }
})();
