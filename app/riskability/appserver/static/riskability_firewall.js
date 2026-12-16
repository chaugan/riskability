/*
 * Firewall data source settings.
 *
 * One form, three buttons. Test and preview run bounded 24-hour validation
 * checks (with row and time caps and no 90-day fallback) without saving
 * anything. Save writes the settings (including collection scale options) to
 * riskability_firewall.conf and regenerates the riskability_fw_* macros.
 * The state line at the top says whether the pipeline is configured at all,
 * which collection mode is active, and whether the macros on this search head
 * match the settings, which is how a hand-edited macro shows up.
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
    function endpoint() { return splunkRoot() + "/splunkd/__raw/services/riskability/firewall"; }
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
                        throw new Error("Permission denied (HTTP 403). This page requires riskability_firewall_admin.");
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

    var root = document.getElementById("riskability-firewall-admin");
    if (!root) return;

    // Fields are grouped by which source mode reads them. The mode dropdown
    // shows one group at a time, so an administrator on a data model never
    // sees an index box and wonders whether to fill it in. Both groups are
    // saved regardless; the mode decides which one the macro is generated
    // from, and switching back later finds the old values still there.
    var MODE = ["mode", "Source", "", "select",
                [["index", "Index (raw events)"], ["datamodel", "Accelerated data model (tstats)"]]];
    var INDEX_FIELDS = [
        ["index", "Index", "The index holding the firewall's flow events. Empty = not configured.", "text"],
        ["sourcetype", "Sourcetype (optional)", "Restrict to one sourcetype, for example pan:traffic.", "text"],
        ["extra_filter", "Extra filter (optional)", "Search terms ANDed in, for example dvc=edge-fw-1. A filter, not a search.", "text"],
        ["src_field", "Source address field", "CIM default src_ip.", "text"],
        ["dest_field", "Destination address field", "CIM default dest_ip.", "text"],
        ["port_field", "Destination port field", "CIM default dest_port.", "text"],
        ["proto_field", "Protocol field", "CIM default transport.", "text"],
        ["action_field", "Action field", "Only permitted flows are edges. Empty skips the filter.", "text"]
    ];
    var DM_FIELDS = [
        ["datamodel", "Data model", "Enable acceleration for the full lookback. Tests, previews and snapshots use only accelerated summaries. Incremental jobs can also read unsummarized events for the selected hours.", "text"],
        ["dm_object", "Dataset", "The dataset within the model. CIM default All_Traffic.", "text"],
        ["dm_src_field", "Source address field", "As the model exposes it, dataset-prefixed. CIM default All_Traffic.src.", "text"],
        ["dm_dest_field", "Destination address field", "CIM default All_Traffic.dest.", "text"],
        ["dm_port_field", "Destination port field", "CIM default All_Traffic.dest_port.", "text"],
        ["dm_proto_field", "Protocol field", "CIM default All_Traffic.transport.", "text"],
        ["dm_action_field", "Action field", "Only permitted flows are edges. Empty skips the filter. CIM default All_Traffic.action.", "text"],
        ["dm_where", "Extra WHERE (optional)", "Extra tstats WHERE terms, for example All_Traffic.dvc=\"edge-fw-1\". A filter, not a search.", "text"]
    ];
    var COLLECTION_MODE = [
        "collection_mode", "Collection mode",
        "Snapshot runs one search over the full lookback window each schedule (default, preserves existing installs). Incremental collects hourly partitions into a dedicated summary index so enterprise volumes stay within search budget.",
        "select",
        [["snapshot", "Snapshot (single-pass lookback)"],
         ["incremental", "Incremental (hourly summary partitions)"]]
    ];
    var LOOKBACK = [
        "lookback_days", "Lookback window",
        "Days of permitted-flow history included in the edge graph. Wider windows increase snapshot search load or summary index retention.",
        "select",
        [["1", "1 day"], ["3", "3 days"], ["7", "7 days"], ["14", "14 days"],
         ["30", "30 days (default)"], ["60", "60 days"], ["90", "90 days"]]
    ];
    var INCREMENTAL_FIELDS = [
        ["summary_index", "Summary index",
         "Dedicated index for hourly partitions. Strictly literal lowercase Splunk index name (a-z, 0-9, _, -, starting with a letter or digit, no wildcards); must exist on indexers and must not overlap the source index.",
         "text"],
        ["repair_hours", "Repair window (hours)",
         "Recent completed hours (1\u201348) re-evaluated on each scheduled run to absorb late-arriving firewall events and data model acceleration lag. Default 2.",
         "number", null, 1, 48]
    ];
    var COMMON_FIELDS = [
        ["action_allowed", "Value meaning permitted", "For example allowed, or allow. Used by both modes.", "text"],
        ["entry_points", "Entry points", "One per line: cidr | name | constant or occasional. Only a constant entry point can produce \"not observed\". Do not declare 0.0.0.0/0 unless internal ranges really are the internet to you: containment is all a range means.", "textarea"],
        ["fresh_days", "Fresh for (days)", "An edge newer than this grades confirmed observed.", "number", null, 1, 3650],
        ["stale_days", "Feed stale after (days)", "No edge newer than this and the whole feed is stale.", "number", null, 1, 3650],
        ["identity_grace_days", "Identity grace (days)", "Widest gap in a host's hold on an address that still counts as continuous.", "number", null, 1, 3650]
    ];

    var FALLBACK_DEFAULTS = {
        mode: "index",
        collection_mode: "snapshot",
        lookback_days: "30",
        summary_index: "riskability_firewall_summary",
        repair_hours: "2"
    };

    var inputs = {};
    var pendingNotice = null;
    var restoreFocusId = null;

    function values() {
        var out = {};
        Object.keys(inputs).forEach(function (k) { out[k] = inputs[k].value; });
        return out;
    }

    function status(kind, title, text) {
        var box = el("div", "rk-status rk-status-live " + kind);
        box.appendChild(el("b", null, title));
        box.appendChild(el("span", null, text));
        return box;
    }

    function render(data) {
        inputs = {};
        root.textContent = "";
        var cfg = data.config || {};
        var defs = data.defaults || {};
        var macros = data.macros || {};
        var stale = Object.keys(macros).filter(function (k) { return macros[k] === false; });

        if (data.view_sync_pending) {
            root.appendChild(status("rk-warn", "Page permissions differ from the saved settings.",
                "Allow time for replication. Save again if the difference persists."));
        }
        if (!data.configured) {
            root.appendChild(status("rk-warn", "Not configured.",
                "Choose a firewall index or data model, test the mapping, then save. Until then, network evidence is unknown."));
        } else if (stale.length) {
            root.appendChild(status("rk-bad", "The macros on this search head are not what these settings generate.",
                "Out of step: " + stale.join(", ") + ". Check configuration replication and any local overrides. "
                + "Saving regenerates the macros from the settings."));
        } else {
            var collMode = cfg.collection_mode || defs.collection_mode || FALLBACK_DEFAULTS.collection_mode;
            var lbDays = cfg.lookback_days || defs.lookback_days || FALLBACK_DEFAULTS.lookback_days;
            var sumIdx = cfg.summary_index || defs.summary_index || FALLBACK_DEFAULTS.summary_index;
            var repHrs = cfg.repair_hours || defs.repair_hours || FALLBACK_DEFAULTS.repair_hours;
            var collSummary = collMode === "incremental"
                ? (" Incremental collection over " + lbDays + " days via summary index "
                   + sumIdx + " (" + repHrs + "h repair window).")
                : (" Snapshot collection over " + lbDays + " days.");
            root.appendChild(status("rk-good", "Configured.",
                (cfg.mode === "datamodel"
                    ? "Traffic source is " + cfg.datamodel + "." + cfg.dm_object + ". Check acceleration coverage in Firewall capacity."
                    : "Edges are read from index " + cfg.index + (cfg.sourcetype ? ", sourcetype " + cfg.sourcetype : "") + ".")
                + collSummary
                + " The macros match these settings."));
        }

        function field(f, into) {
            var key = f[0], label = f[1], help = f[2], type = f[3], choices = f[4],
                minVal = f[5], maxVal = f[6];
            var row = el("div", "rk-fw-row" + (type === "textarea" ? " rk-fw-wide" : ""));
            var lab = el("label", "rk-fw-label", label);
            var val = (cfg[key] !== undefined && cfg[key] !== null)
                ? cfg[key]
                : (defs[key] !== undefined && defs[key] !== null
                    ? defs[key]
                    : (FALLBACK_DEFAULTS[key] !== undefined ? FALLBACK_DEFAULTS[key] : ""));
            var input;
            if (type === "select") {
                input = el("select", "rk-fw-input");
                var hasVal = false;
                choices.forEach(function (c) {
                    var o = el("option", null, c[1]); o.value = c[0]; input.appendChild(o);
                    if (String(c[0]) === String(val)) hasVal = true;
                });
                if (val !== "" && !hasVal) {
                    var extra = el("option", null, String(val) + " (invalid)");
                    extra.value = String(val);
                    input.appendChild(extra);
                }
            } else if (type === "textarea") {
                input = el("textarea", "rk-fw-input"); input.rows = 5;
            } else {
                input = el("input", "rk-fw-input"); input.type = type;
                if (type === "number") {
                    input.min = minVal !== undefined ? minVal : 1;
                    input.max = maxVal !== undefined ? maxVal : 3650;
                }
            }
            input.value = String(val);
            input.id = "rk-fw-" + key;
            lab.htmlFor = input.id;
            lab.setAttribute("for", input.id);
            var helpEl = el("div", "rk-dim rk-fw-help", help);
            helpEl.id = "rk-fw-help-" + key;
            input.setAttribute("aria-describedby", helpEl.id);
            inputs[key] = input;
            row.appendChild(lab);
            row.appendChild(input);
            row.appendChild(helpEl);
            into.appendChild(row);
            return input;
        }

        var modeForm = el("div", "rk-fw-form");
        var modeInput = field(MODE, modeForm);
        root.appendChild(modeForm);
        var sourceHelp = document.getElementById(modeInput.getAttribute("aria-describedby"));
        sourceHelp.setAttribute("aria-live", "polite");

        var indexGroup = el("div", "rk-fw-form rk-fw-group");
        indexGroup.id = "rk-fw-group-index";
        INDEX_FIELDS.forEach(function (f) { field(f, indexGroup); });
        var dmGroup = el("div", "rk-fw-form rk-fw-group");
        dmGroup.id = "rk-fw-group-datamodel";
        DM_FIELDS.forEach(function (f) { field(f, dmGroup); });
        root.appendChild(indexGroup);
        root.appendChild(dmGroup);

        function showMode() {
            var dm = modeInput.value === "datamodel";
            sourceHelp.textContent = dm
                ? "The standard Network_Traffic.All_Traffic dataset requires the Splunk Common Information Model (CIM) add-on and mapped firewall events. A compatible custom model works without CIM."
                : "No CIM add-on or model acceleration required. Map your raw firewall fields below. Both Snapshot and Incremental support this source.";
            indexGroup.hidden = dm;
            dmGroup.hidden = !dm;
        }
        modeInput.addEventListener("change", showMode);
        showMode();

        var scaleSection = el("div", "rk-fw-group");
        scaleSection.id = "rk-fw-section-scale";
        scaleSection.appendChild(el("div", "rk-fw-section-title", "Collection and scale"));
        var scaleForm = el("div", "rk-fw-form");
        var collModeInput = field(COLLECTION_MODE, scaleForm);
        field(LOOKBACK, scaleForm);
        scaleSection.appendChild(scaleForm);

        var incGroup = el("div", "rk-fw-form rk-fw-sub");
        incGroup.id = "rk-fw-group-incremental";
        INCREMENTAL_FIELDS.forEach(function (f) { field(f, incGroup); });
        scaleSection.appendChild(incGroup);
        root.appendChild(scaleSection);

        function showCollectionMode() {
            var inc = collModeInput.value === "incremental";
            incGroup.hidden = !inc;
        }
        collModeInput.addEventListener("change", showCollectionMode);
        showCollectionMode();

        var common = el("div", "rk-fw-form rk-fw-group");
        COMMON_FIELDS.forEach(function (f) { field(f, common); });
        root.appendChild(common);

        var bar = el("div", "rk-fw-actions");
        var preview = el("button", "rk-fw-btn", "Show top 100 edges");
        preview.id = "rk-fw-preview";
        preview.type = "button";
        preview.title = "Run a bounded 24-hour sample and list up to 100 busiest edges, without saving";
        var test = el("button", "rk-fw-btn", "Test source");
        test.id = "rk-fw-test";
        test.type = "button";
        test.title = "Run a bounded 24-hour check of the edge reduction, without saving (no 90-day fallback)";
        var save = el("button", "rk-fw-btn rk-fw-primary", "Save");
        save.id = "rk-fw-save";
        save.type = "button";
        var out = el("div", "rk-fw-result");
        out.setAttribute("role", "status");
        out.setAttribute("aria-live", "polite");

        if (pendingNotice) {
            out.appendChild(status(pendingNotice.kind, pendingNotice.title, pendingNotice.text));
            pendingNotice = null;
        }

        function setBusy(busy) {
            test.disabled = busy;
            preview.disabled = busy;
            save.disabled = busy;
        }

        test.addEventListener("click", function () {
            setBusy(true); test.textContent = "Testing\u2026"; out.textContent = "";
            call("POST", {action: "test", config: values()}).then(function (r) {
                var win = r.window_hours
                    ? ("last " + r.window_hours + " hours")
                    : ("last " + r.window_days + " days");
                var kind = r.edges ? "rk-good" : "rk-bad";
                var title = r.edges
                    ? r.edges + " permitted edges in the " + win + ", from " + r.sources + " sources to " + r.destinations + " destinations."
                    : "No permitted edges found in the " + win + ".";
                out.appendChild(status(kind, title, r.verdict));
                var q = el("pre", "rk-fw-query", r.query);
                out.appendChild(q);
            }).catch(function (e) {
                out.appendChild(status("rk-bad", "The test could not run.", e.message));
            }).then(function () { setBusy(false); test.textContent = "Test source"; });
        });
        preview.addEventListener("click", function () {
            setBusy(true); preview.textContent = "Running\u2026"; out.textContent = "";
            call("POST", {action: "preview", config: values(), limit: 100}).then(function (r) {
                var win = r.window_hours
                    ? ("last " + r.window_hours + " hours")
                    : ("last " + r.window_days + " days");
                if (!r.rows.length) {
                    out.appendChild(status("rk-warn", "No edges in the " + win + ".",
                        "The bounded validation preview ran and produced no permitted edges in that window. "
                        + "Check the source, action value, field names, or data model acceleration coverage; no 90-day fallback is run."));
                    return;
                }
                out.appendChild(status("rk-good", r.returned + " busiest edges from the bounded " + win + " sample, as the app will read them.",
                    "Read the columns, not just the count: a port column holding source ports, or addresses that are host names, "
                    + "means the field mapping is wrong even though the count looks healthy. Nothing has been saved."));
                var tbl = el("table", "rk-table rk-fw-preview");
                var head = el("tr");
                ["Source", "Destination", "Port", "Protocol", "Sessions", "First seen", "Last seen"].forEach(function (x) { head.appendChild(el("th", null, x)); });
                tbl.appendChild(head);
                r.rows.forEach(function (row) {
                    var tr = el("tr");
                    [row.src_ip, row.dest_ip, row.port, row.protocol, row.sessions, row.first_seen, row.last_seen]
                        .forEach(function (v, i) { tr.appendChild(el("td", i === 2 || i === 4 ? "rk-num" : null, v === null || v === undefined ? "" : v)); });
                    tbl.appendChild(tr);
                });
                var wrap = el("div", "rk-fw-preview-wrap"); wrap.appendChild(tbl); out.appendChild(wrap);
                out.appendChild(el("pre", "rk-fw-query", r.query));
            }).catch(function (e) {
                out.appendChild(status("rk-bad", "The preview could not run.", e.message));
            }).then(function () { setBusy(false); preview.textContent = "Show top 100 edges"; });
        });
        save.addEventListener("click", function () {
            setBusy(true); save.textContent = "Saving\u2026"; out.textContent = "";
            call("POST", {action: "set", config: values()}).then(function () {
                pendingNotice = {
                    kind: "rk-good",
                    title: "Saved.",
                    text: "Firewall settings written and the riskability_fw_* macros regenerated."
                };
                restoreFocusId = "rk-fw-save";
                return load();
            }).catch(function (e) {
                out.appendChild(status("rk-bad", "Not saved.", e.message));
                setBusy(false); save.textContent = "Save";
            });
        });
        bar.appendChild(test); bar.appendChild(preview); bar.appendChild(save);
        root.appendChild(bar);
        root.appendChild(out);

        if (restoreFocusId) {
            var target = document.getElementById(restoreFocusId);
            restoreFocusId = null;
            if (target && typeof target.focus === "function" && !target.disabled) {
                target.focus();
            }
        }
    }

    function load() {
        return call("GET").then(render).catch(function (e) {
            root.textContent = "";
            root.appendChild(status("rk-bad", "The firewall settings could not be read.", e.message));
        });
    }
    load();
})();
