/*
 * Escalation rules: the list, and the switch.
 *
 * Reads /riskability/escalations for the rules as the search head sees them
 * (the conf, parsed by the same validator the engine uses) and whether the
 * compiled macro is in force. A toggle POSTs the one field this endpoint will
 * change. Everything else about a rule is read-only here on purpose.
 */
(function () {
    "use strict";

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text !== undefined && text !== null) n.textContent = String(text);
        return n;
    }
    function splunkRoot() {
        var i = window.location.pathname.indexOf("/app/");
        return i < 0 ? "" : window.location.pathname.slice(0, i);
    }
    function endpoint() { return splunkRoot() + "/splunkd/__raw/services/riskability/escalations"; }
    function csrf() {
        var m = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : "";
    }
    function call(method, body) {
        var opts = {method: method, credentials: "same-origin",
                    headers: {"X-Splunk-Form-Key": csrf(), "X-Requested-With": "XMLHttpRequest"}};
        if (body) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
        return fetch(endpoint(), opts).then(function (r) {
            return r.text().then(function (text) {
                var j = null;
                var parsed = false;
                if (text) {
                    try {
                        j = JSON.parse(text);
                        parsed = j && typeof j === "object";
                    } catch (e) {
                        parsed = false;
                    }
                }
                if (!r.ok) {
                    if (r.status === 403) {
                        throw new Error("Permission denied (HTTP 403). This page requires riskability_escalations_admin.");
                    }
                    throw new Error((parsed && j.error) ? j.error : ("HTTP " + r.status));
                }
                if (!parsed) {
                    throw new Error("Unexpected non-JSON response from server (HTTP " + r.status + ").");
                }
                if (j.error) {
                    throw new Error(j.error);
                }
                return j;
            });
        });
    }

    var root = document.getElementById("riskability-escalation-rules");
    if (!root) return;

    var pendingNotice = null;
    var restoreRuleFocus = null;

    function statusBox(kind, title, text) {
        var box = el("div", "rk-status rk-status-live " + kind);
        box.appendChild(el("b", null, title));
        box.appendChild(el("span", null, text));
        return box;
    }

    function render(data) {
        root.textContent = "";

        var noticeHost = el("div", "rk-esc-notice");
        noticeHost.setAttribute("role", "status");
        noticeHost.setAttribute("aria-live", "polite");
        if (pendingNotice) {
            noticeHost.appendChild(statusBox(pendingNotice.kind, pendingNotice.title, pendingNotice.text));
            pendingNotice = null;
        }
        root.appendChild(noticeHost);

        if (!data.in_force) {
            root.appendChild(statusBox("rk-bad",
                "The compiled rule set is not what the conf says.",
                "Somebody changed riskability_escalations.conf "
                + "without recompiling, so the evaluation search is running a stale set. "
                + "Flipping any switch below recompiles it from the conf as it stands."));
        }
        var problems = {};
        (data.problems || []).forEach(function (p) { problems[p.rule] = p; });
        // A rule the validator refused is still a rule somebody wrote, and an
        // operator looking for it must find it here with the reason, not
        // conclude it was never shipped. It gets a row and a locked switch.
        var listed = {};
        (data.rules || []).forEach(function (r) { listed[r.name] = true; });
        var rows = (data.rules || []).slice();
        (data.problems || []).forEach(function (p) {
            if (!listed[p.rule]) {
                listed[p.rule] = true;
                rows.push({name: p.rule, description: p.description || "", when: p.when || "",
                           bump: p.bump || "", enabled: false, refused: true});
            }
        });

        var tbl = el("table", "rk-table rk-esc-table");
        var head = el("tr");
        ["Rule", "On", "Bump", "Condition", "Why it exists"].forEach(function (h) { head.appendChild(el("th", null, h)); });
        tbl.appendChild(head);

        var switches = [];
        function setAllBusy(busy) {
            switches.forEach(function (entry) {
                if (entry.locked) { return; }
                entry.btn.disabled = busy;
            });
        }

        rows.forEach(function (r, idx) {
            var tr = el("tr");
            tr.appendChild(el("td", "rk-esc-name", r.name));

            var td = el("td");
            var problem = problems[r.name];
            var locked = !!(problem && (problem.kind === "unproduced" || r.refused));
            var sw = el("button", "rk-esc-switch " + (r.enabled ? "is-on" : ""), r.enabled ? "on" : "off");
            sw.type = "button";
            sw.dataset.rule = r.name;
            sw.setAttribute("role", "switch");
            sw.setAttribute("aria-checked", r.enabled ? "true" : "false");
            var swEntry = { btn: sw, locked: locked, rule: r.name };
            switches.push(swEntry);

            if (locked) {
                sw.disabled = true;
                sw.title = "Cannot be switched on: " + problem.detail;
                sw.setAttribute("aria-label", r.name + " (cannot be switched on)");
            } else {
                var actionLabel = (r.enabled ? "Switch off " : "Switch on ") + r.name;
                sw.title = actionLabel;
                sw.setAttribute("aria-label", actionLabel);
                sw.addEventListener("click", function () {
                    var nextEnabled = !r.enabled;
                    setAllBusy(true);
                    sw.textContent = "\u2026";
                    noticeHost.textContent = "";
                    call("POST", {rule: r.name, enabled: nextEnabled}).then(function () {
                        pendingNotice = {
                            kind: "rk-good",
                            title: "Saved.",
                            text: "Rule " + r.name + " is now " + (nextEnabled ? "on" : "off") +
                                " and the evaluation macro was recompiled."
                        };
                        restoreRuleFocus = r.name;
                        return load();
                    }).catch(function (e) {
                        setAllBusy(false);
                        sw.textContent = r.enabled ? "on" : "off";
                        noticeHost.textContent = "";
                        noticeHost.appendChild(statusBox("rk-bad", "Not changed.", e.message));
                    });
                });
            }
            td.appendChild(sw);
            if (problem) {
                var probEl = el("div", "rk-dim rk-esc-problem", problem.detail);
                probEl.id = "rk-esc-prob-" + idx;
                sw.setAttribute("aria-describedby", probEl.id);
                td.appendChild(probEl);
            }
            tr.appendChild(td);

            tr.appendChild(el("td", "rk-num", r.bump));
            tr.appendChild(el("td", "rk-esc-when", r.when));
            tr.appendChild(el("td", "rk-esc-desc", r.description));
            tbl.appendChild(tr);
        });
        root.appendChild(tbl);

        if (restoreRuleFocus) {
            var wanted = restoreRuleFocus;
            restoreRuleFocus = null;
            for (var i = 0; i < switches.length; i++) {
                if (switches[i].rule === wanted && !switches[i].btn.disabled) {
                    switches[i].btn.focus();
                    break;
                }
            }
        }
    }

    function load() {
        return call("GET").then(render).catch(function (e) {
            root.textContent = "";
            root.appendChild(statusBox("rk-bad", "The escalation rules could not be read.", e.message));
        });
    }
    load();
})();
