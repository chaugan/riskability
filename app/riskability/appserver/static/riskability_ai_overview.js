/*
 * AI prioritization overview -- the user-facing page of the analysis pipeline.
 *
 * Reads entirely from precomputed KV (verdicts cache + current per-finding
 * scores + summary), served by the status handler in under a second. No
 * searches on page load.
 *
 * Features:
 * - Freshness-aware summary & coverage tiles (valid, expired >7d, pending,
 *   last model analysis distinct from last expansion)
 * - Highest-scoring current finding per CVE merged with cached rationale/metadata
 * - Single sea chart instance with proper resize listener and teardown lifecycle
 * - Accessible chart data table and keyboard CVE filter links
 * - Accessible tier filter, connected search label, keyboard-sortable headers,
 *   live status announcements and focus preservation
 * - Async, pollable on-demand deep explanation per row with distinct error,
 *   stale, unsaved and saved states, preserving saved answers on failure
 * - Self-hiding when AI is switched off
 */
(function () {
    "use strict";

    var state = null;       // the status endpoint reply
    var tierFilter = "all"; // current filter selection
    var cveFilter = null;   // set by clicking a stem in the sea chart or alt link
    var page = 0;           // zero based page index into the filtered rows
    var pageSize = 25;
    // Sort and text filter over the loaded verdicts, client side, on top of
    // the tier filter and the pager. Score descending is the queue's natural
    // order and stays the default; a click on a header sorts by it, a second
    // click reverses, and the filter box matches any word against the CVE,
    // title, software, vendor, action and rationale of every loaded row.
    var sortKey = "priority_score";
    var sortDir = -1;
    var textFilter = "";

    // Chart and async timer lifecycle handles. Kept module-scoped so table
    // interactions never recreate the chart or stack resize listeners, and
    // everything disposes cleanly on teardown.
    var seaChart = null;
    var seaResizeHandler = null;
    var filterTimer = null;
    var activePollTimers = [];
    var tornDown = false;

    // Persistent DOM regions built once per data load; table interactions
    // refresh only the queue results region and active button states.
    var tierButtons = {};
    var stemButtons = {};
    var cveFilterHost = null;
    var filterInputEl = null;
    var filterClearBtn = null;
    var queueResultsHost = null;
    var liveRegion = null;
    var rowIdSeq = 0;

    // Why this table is paged rather than long. Every analysed CVE used to be
    // written into the DOM at once: on the fleet this was built against that
    // is 5,753 rows, each carrying a rationale, a mitigation list and an
    // explain button, and the page measured over a million pixels tall.
    var PAGE_SIZES = [25, 50, 100];
    var MAX_EXPLAIN_POLL_MS = 180000;
    var DEFAULT_POLL_MS = 1500;
    var VERDICT_TTL_SECONDS = 7 * 86400;

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function splunkRoot() {
        var path = window.location.pathname || "";
        var i = path.indexOf("/app/");
        if (i < 0) return "";
        return path.slice(0, i);
    }

    function statusEndpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/ai_status";
    }

    function explainEndpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/ai_explain";
    }

    function csrfToken() {
        var m = (document.cookie || "").match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : "";
    }

    function makeApiError(kind, message, status) {
        var err = new Error(message || "Request failed");
        err.kind = kind || "error";
        if (status !== undefined) err.status = status;
        return err;
    }

    // Check HTTP status and content type BEFORE attempting JSON parsing.
    // Prevents gateway/proxy HTML 504/502/403 pages from surfacing as
    // "Unexpected token '<'" and preserves distinct timeout, denial,
    // malformed and server-error classifications.
    function parseApiResponse(r) {
        var status = r && typeof r.status === "number" ? r.status : 0;
        var ok = !!(r && r.ok);
        var ct = "";
        try {
            if (r && r.headers && typeof r.headers.get === "function") {
                ct = String(r.headers.get("content-type") || "").toLowerCase();
            }
        } catch (e) {
            ct = "";
        }
        return r.text().then(function (raw) {
            var text = String(raw === undefined || raw === null ? "" : raw);
            var trimmed = text.trim();
            var looksHtml = ct.indexOf("text/html") >= 0 || /^<!doctype|^<html|^</i.test(trimmed);
            var looksJson = ct.indexOf("json") >= 0 || /^[\[{]/.test(trimmed);
            var parsed = null;

            if (looksJson && trimmed && !looksHtml) {
                try {
                    var candidate = JSON.parse(trimmed);
                    if (candidate && typeof candidate === "object") {
                        parsed = candidate;
                    }
                } catch (e) {
                    parsed = null;
                }
            }

            if (!ok) {
                var srvErr = parsed && parsed.error ? String(parsed.error) : "";
                var srvKind = parsed && parsed.error_kind ? String(parsed.error_kind) : "";
                if (status === 408 || status === 504 || srvKind === "timeout") {
                    throw makeApiError(
                        "timeout",
                        srvErr || ("The request timed out before the model answered (HTTP " + status + ")."),
                        status
                    );
                }
                if (status === 401 || status === 403 || srvKind === "denied") {
                    throw makeApiError(
                        "denied",
                        srvErr || ("Access denied (HTTP " + status + "). Asking the model requires the riskability_ai_explain capability."),
                        status
                    );
                }
                if (status === 409 || srvKind === "disabled") {
                    throw makeApiError(
                        "disabled",
                        srvErr || "AI analysis is switched off.",
                        status
                    );
                }
                if (status === 404 || srvKind === "not_found") {
                    throw makeApiError(
                        "not_found",
                        srvErr || "No analysis is available for this CVE yet.",
                        status
                    );
                }
                if (status === 502 || status === 503 || srvKind === "endpoint") {
                    throw makeApiError(
                        "endpoint",
                        srvErr || ("The model endpoint or Splunk proxy did not answer (HTTP " + status + ")."),
                        status
                    );
                }
                throw makeApiError(
                    srvKind || "http",
                    srvErr || ("Server answered HTTP " + status + (looksHtml ? " (HTML error page)." : ".")),
                    status
                );
            }

            if (!parsed) {
                throw makeApiError(
                    "malformed",
                    "The server returned an unexpected non-JSON response (HTTP " + status + ").",
                    status
                );
            }
            return { status: status, data: parsed };
        });
    }

    function postExplain(payload) {
        return fetch(explainEndpoint(), {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-Splunk-Form-Key": csrfToken(),
                "X-Requested-With": "XMLHttpRequest"
            },
            credentials: "same-origin",
            body: JSON.stringify(payload)
        }).then(parseApiResponse);
    }

    function schedulePoll(fn, delayMs) {
        var handle = null;
        handle = setTimeout(function () {
            var idx = activePollTimers.indexOf(handle);
            if (idx >= 0) activePollTimers.splice(idx, 1);
            if (tornDown) return;
            fn();
        }, delayMs);
        activePollTimers.push(handle);
        return handle;
    }

    function explainCve(cveId, force, onProgress) {
        var startedAt = Date.now();

        function handleJobReply(res) {
            var data = res.data || {};
            if (data.status === "failed") {
                throw makeApiError(
                    data.error_kind || "endpoint",
                    data.error || "The model could not produce an explanation.",
                    res.status
                );
            }
            if (data.status === "running" || (res.status === 202 && data.job_id)) {
                if (!data.job_id) {
                    throw makeApiError(
                        "malformed",
                        "The server accepted the request without returning a job ID.",
                        res.status
                    );
                }
                if (Date.now() - startedAt >= MAX_EXPLAIN_POLL_MS) {
                    throw makeApiError(
                        "timeout",
                        "Still waiting for the model after " + Math.round(MAX_EXPLAIN_POLL_MS / 1000)
                        + " seconds. Try again later to check for a saved answer.",
                        504
                    );
                }
                if (typeof onProgress === "function") {
                    onProgress(data.deduplicated
                        ? "Joining an explanation already in progress\u2026"
                        : "Waiting for the model\u2026");
                }
                var waitMs = Number(data.poll_after_ms);
                if (!isFinite(waitMs) || waitMs <= 0) waitMs = DEFAULT_POLL_MS;
                else if (waitMs < 50) waitMs = 50;
                else if (waitMs > 5000) waitMs = 5000;
                return new Promise(function (resolve, reject) {
                    schedulePoll(function () {
                        postExplain({ action: "status", job_id: data.job_id })
                            .then(handleJobReply)
                            .then(resolve, reject);
                    }, waitMs);
                });
            }
            return data;
        }

        return postExplain({ cve_id: cveId, force: force ? "1" : "0" })
            .then(handleJobReply);
    }

    function hideNavItem() {
        try {
            document.querySelectorAll('a[href$="riskability_ai"]').forEach(function (a) {
                var item = a.closest("li") || a.parentElement;
                if (item) item.style.display = "none";
            });
        } catch (e) {}
    }

    function humanAge(epochSeconds) {
        if (!epochSeconds || Number(epochSeconds) <= 0) return "never";
        var secs = Math.floor(Date.now() / 1000) - Number(epochSeconds);
        if (secs < 0) secs = 0;
        if (secs < 3600) return Math.max(0, Math.floor(secs / 60)) + " min ago";
        if (secs < 86400) return Math.floor(secs / 3600) + " h ago";
        return Math.floor(secs / 86400) + " d ago";
    }

    function announce(message) {
        if (liveRegion && message) {
            liveRegion.textContent = "";
            liveRegion.textContent = String(message);
        }
    }

    function disposeSeaChart() {
        if (seaResizeHandler) {
            try { window.removeEventListener("resize", seaResizeHandler); } catch (e) {}
            seaResizeHandler = null;
        }
        if (seaChart) {
            try {
                if (typeof seaChart.dispose === "function") seaChart.dispose();
            } catch (e) {}
            seaChart = null;
        }
    }

    function teardown() {
        tornDown = true;
        disposeSeaChart();
        if (filterTimer) {
            clearTimeout(filterTimer);
            filterTimer = null;
        }
        activePollTimers.forEach(function (h) { clearTimeout(h); });
        activePollTimers = [];
        try { window.removeEventListener("pagehide", teardown); } catch (e) {}
        try { window.removeEventListener("beforeunload", teardown); } catch (e) {}
    }

    window.addEventListener("pagehide", teardown);
    window.addEventListener("beforeunload", teardown);
    window.RiskabilityAIOverview = {
        teardown: teardown,
        parseApiResponse: parseApiResponse
    };

    var TIER_CLASS = { "P0": "rk-ai-p0", "P1": "rk-ai-p1", "P2": "rk-ai-p2", "P3": "rk-ai-p3", "P4": "rk-ai-p4" };
    var TIERS = ["P0", "P1", "P2", "P3", "P4"];
    var SEA_BANDS = [
        { key: "0", label: "<1% EPSS" },
        { key: "1", label: "1\u20135% EPSS" },
        { key: "2", label: "5\u201320% EPSS" },
        { key: "3", label: "20\u201350% EPSS" },
        { key: "4", label: ">50% EPSS" }
    ];

    function tierBadge(tier) {
        return el("span", "rk-ai-tier " + (TIER_CLASS[tier] || "rk-ai-p4"), tier || "?");
    }

    var root = document.getElementById("riskability-ai-overview");
    if (!root) return;

    fetch(statusEndpoint(), {
        method: "GET",
        headers: { "X-Splunk-Form-Key": csrfToken(), "X-Requested-With": "XMLHttpRequest" },
        credentials: "same-origin"
    }).then(parseApiResponse).then(function (res) {
        var s = res.data;
        if (!s || s.enabled !== true) {
            hideNavItem();
            renderDisabled();
            return;
        }
        state = s;
        mountShell(state.overview || {});
    }).catch(function () {
        hideNavItem();
        renderUnreachable();
    });

    function notice(title, body, cls) {
        disposeSeaChart();
        var box = el("div", "rk-status " + (cls || ""));
        box.setAttribute("role", cls === "rk-bad" ? "alert" : "status");
        box.appendChild(el("b", null, title));
        box.appendChild(el("span", null, body));
        root.textContent = "";
        root.appendChild(box);
    }

    function renderDisabled() {
        notice("AI analysis is currently switched off by an administrator.",
               "Nothing on this page runs and no data is sent to a model endpoint "
               + "while it is off. An administrator can switch it on under "
               + "Administration, AI analysis. Priorities elsewhere in "
               + "the app are unaffected: they are computed from measured facts, "
               + "not from the model.", "rk-warn");
    }

    function renderUnreachable() {
        notice("The AI status endpoint did not answer.",
               "This page could not find out whether AI analysis is switched on. "
               + "That is a search head problem rather than a model problem: the "
               + "endpoint is local to Splunk and makes no outbound call. Reload, "
               + "and if it persists check splunkd's log for riskability_ai_status.",
               "rk-bad");
    }

    function preserveScroll(fn) {
        var y = window.scrollY || window.pageYOffset || 0;
        fn();
        if (typeof window.scrollTo === "function") {
            window.scrollTo(0, y);
            if (window.requestAnimationFrame) {
                window.requestAnimationFrame(function () { window.scrollTo(0, y); });
            }
        }
    }

    // Build the page shell ONCE per data load. Paging, sorting, tier filters,
    // text search and chart stem picks call renderQueue() so the sea chart,
    // its single resize handler, the method accordions and the filter input
    // stay mounted and intact.
    function mountShell(ov) {
        tornDown = false;
        disposeSeaChart();
        root.textContent = "";
        tierButtons = {};
        stemButtons = {};

        buildSummary(ov);
        buildCoverage(ov);
        buildAnswerQuality(ov);
        buildMethod();
        buildSea(ov);
        buildQueueShell(ov);
        renderQueue();
    }

    function liftedForChart(results) {
        return (results || []).filter(function (r) {
            return r.priority_tier === "P0" || r.priority_tier === "P1";
        }).sort(function (x, y) {
            var byScore = Number(y.priority_score || 0) - Number(x.priority_score || 0);
            if (byScore) return byScore;
            var byEpss = Number(y.epss || 0) - Number(x.epss || 0);
            if (byEpss) return byEpss;
            var byKev = (y.kev === "true" ? 1 : 0) - (x.kev === "true" ? 1 : 0);
            if (byKev) return byKev;
            return String(x.cve_id || "").localeCompare(String(y.cve_id || ""));
        }).slice(0, 30);
    }

    function toggleCveFilter(cveId, source) {
        cveFilter = (cveFilter === cveId) ? null : cveId;
        page = 0;
        renderQueue({
            announceText: cveFilter
                ? "Filtered prioritized CVEs to " + cveFilter + "."
                : "Cleared CVE filter.",
            focusSelector: source === "stem-btn" ? ('button.rk-ai-stem-btn[data-cve="' + cveId + '"]') : null
        });
    }

    // The sea, and what rises out of it. Mounted once per load with one chart
    // instance and one resize handler, plus an accessible data table and
    // keyboard-focusable CVE filter buttons mirroring the canvas stems.
    function buildSea(ov) {
        var bands = {};
        var seaTotal = 0;
        ["0", "1", "2", "3", "4"].forEach(function (b) {
            bands[b] = Number(ov["sea_" + b] || 0);
            seaTotal += bands[b];
        });
        var lifted = liftedForChart(ov.results || []);

        var card = el("section", "rk-card");
        card.setAttribute("aria-label", "Exploit likelihood overview chart");
        card.appendChild(el("h3", null, "The sea, and what rises out of it"));
        card.appendChild(el("p", "rk-dim",
            "Every open CVE in the fleet, banded by exploit likelihood. The few "
            + "the pipeline lifted above the waterline are drawn as stems. Hover "
            + "one for the reasoning, click it to filter the table below, or use "
            + "the keyboard-accessible chart data and CVE filter list underneath."));

        if (typeof window.RiskabilityAIChart !== "undefined") {
            var host = el("div", "rk-ai-sea");
            host.setAttribute("role", "img");
            host.setAttribute("aria-label",
                "Exploit likelihood overview chart: " + seaTotal + " open CVEs across five EPSS bands, "
                + lifted.length + " top P0/P1 CVEs shown above the waterline.");
            card.appendChild(host);
            root.appendChild(card);
            try {
                seaChart = window.RiskabilityAIChart.render(
                    host, { seaBands: bands, results: ov.results || [] },
                    function (cveId) {
                        toggleCveFilter(cveId, "canvas");
                    });
                seaResizeHandler = function () {
                    if (seaChart && typeof seaChart.resize === "function") {
                        try { seaChart.resize(); } catch (e) {}
                    }
                };
                window.addEventListener("resize", seaResizeHandler);
            } catch (e) {
                disposeSeaChart();
                if (host.parentNode) host.parentNode.removeChild(host);
                card.appendChild(el("p", "rk-dim", "The overview chart could not be drawn."));
            }
        } else {
            root.appendChild(card);
        }

        // Keyboard and screen-reader equivalent for canvas chart data + stem clicks.
        var alt = el("details", "rk-ai-sea-alt");
        alt.appendChild(el("summary", null,
            "Chart data and keyboard CVE filter (" + lifted.length + " lifted above waterline)"));

        var bandTable = el("table", "rk-table rk-ai-sea-table");
        bandTable.appendChild(el("caption", "rk-sr-only", "Open CVEs by exploit likelihood band"));
        var bHead = el("tr");
        var thBand = el("th", null, "Exploit likelihood band");
        thBand.scope = "col";
        var thCount = el("th", "rk-num", "Open CVEs");
        thCount.scope = "col";
        bHead.appendChild(thBand);
        bHead.appendChild(thCount);
        bandTable.appendChild(bHead);
        SEA_BANDS.forEach(function (b) {
            var tr = el("tr");
            tr.appendChild(el("td", null, b.label));
            tr.appendChild(el("td", "rk-num", bands[b.key] || 0));
            bandTable.appendChild(tr);
        });
        alt.appendChild(bandTable);

        if (lifted.length) {
            alt.appendChild(el("p", "rk-dim",
                "Select a lifted CVE to filter the table below (same action as clicking a stem on the chart):"));
            var list = el("div", "rk-ai-stem-list");
            list.setAttribute("role", "group");
            list.setAttribute("aria-label", "Filter table by lifted CVE");
            lifted.forEach(function (r) {
                var btn = el("button", "rk-ai-stem-btn " + (TIER_CLASS[r.priority_tier] || ""),
                    r.cve_id + " \u00b7 " + r.priority_tier + " (" + r.priority_score + ")");
                btn.type = "button";
                btn.setAttribute("data-cve", r.cve_id);
                btn.setAttribute("aria-pressed", cveFilter === r.cve_id ? "true" : "false");
                btn.addEventListener("click", function () {
                    toggleCveFilter(r.cve_id, "stem-btn");
                });
                stemButtons[r.cve_id] = btn;
                list.appendChild(btn);
            });
            alt.appendChild(list);
        } else {
            alt.appendChild(el("p", "rk-dim", "No P0 or P1 CVEs are currently above the waterline."));
        }
        card.appendChild(alt);
    }

    // The weights, repeated here so a reader can check the arithmetic against
    // the number in front of them.
    //
    // THESE MUST MATCH ai_config.py. They are duplicated rather than served,
    // because the status endpoint returns verdicts and not the scoring table,
    // and a second endpoint for six constants is not worth the moving part.
    // tools/test_ai_mod.py fails if these drift from the Python, which is the
    // only reason it is safe to write them twice.
    var SCORE_ROWS = [
        ["On CISA KEV", "+45", "known exploited in the wild, so the largest single term"],
        ["EPSS \u2265 50%", "+40", "exploit likelihood in the next 30 days"],
        ["EPSS 20\u201350%", "+30", ""],
        ["EPSS 5\u201320%", "+20", ""],
        ["EPSS 1\u20135%", "+8", ""],
        ["EPSS < 1%", "0", ""],
        ["CVSS \u2265 9", "+22", "severity, banded so ordinary rescoring does not churn"],
        ["CVSS 7\u20139", "+16", ""],
        ["CVSS 4\u20137", "+8", ""],
        ["CVSS < 4, or none", "0", ""],
        ["Internet-facing", "+25", "measured from how the process bound its socket"],
        ["Internal", "+8", ""],
        ["Exposure unknown", "+4", "not assessed is not the same as safe"],
        ["Isolated", "0", ""],
        ["Version confirmed vulnerable", "+22", "the installed version is in the affected range"],
        ["Version unknown", "+4", ""],
        ["Version confirmed NOT vulnerable", "\u221225", "the only negative term on the page"]
    ];

    var TIER_ROWS = [
        ["P0", "85\u2013100", "patch now"],
        ["P1", "65\u201384", "urgent"],
        ["P2", "45\u201364", "planned"],
        ["P3", "25\u201344", "routine"],
        ["P4", "0\u201324", "backlog"]
    ];

    function methodSection(title, open) {
        var d = el("details", "rk-ai-method");
        if (open) d.open = true;
        d.appendChild(el("summary", null, title));
        return d;
    }

    function buildMethod() {
        var card = el("div", "rk-card rk-ai-method-card");
        card.appendChild(el("h3", null, "How this page works"));

        var what = methodSection("What you are looking at", true);
        var p1 = el("p", null,
            "Every open CVE in the fleet is scored from measured facts, and the "
            + "few that score highest are sent to a language model for reasoning. "
            + "The chart shows the whole sea of CVEs banded by exploit "
            + "likelihood; the stems are the ones lifted above the waterline. "
            + "The table shows the current highest-scoring finding per CVE, in score order.");
        what.appendChild(p1);
        what.appendChild(el("p", "rk-dim",
            "A tier is advice about the order of work, not a measurement. Nothing "
            + "here is a statement that a vulnerability is or is not exploitable "
            + "on your estate."));
        card.appendChild(what);

        var sent = methodSection("What is sent to the model", false);
        sent.appendChild(el("p", null,
            "One request per finding. Everything the model is given about your "
            + "estate is on this list, and nothing else leaves:"));
        var ul0 = el("ul", "rk-ai-method-list");
        [["From the CVE feed", "the CVE id, the CWE id, the CVSS vector with "
          + "its base score and severity, the EPSS score, whether it is on "
          + "CISA KEV, the advisory description, and the affected product and "
          + "version."],
         ["From your inventory", "the process name, its version and path, the "
          + "ports it listens on, the asset id and its criticality, the "
          + "exposure zone, and whether the installed version matches the "
          + "affected range."],
         ["Nothing else", "no host names, no addresses, no file contents, no "
          + "user or account data, and no other finding. The model sees one "
          + "finding at a time and never the fleet."]
        ].forEach(function (pair) {
            var li = el("li");
            li.appendChild(el("b", null, pair[0] + ": "));
            li.appendChild(document.createTextNode(pair[1]));
            ul0.appendChild(li);
        });
        sent.appendChild(ul0);
        sent.appendChild(el("p", "rk-dim",
            "The model is told it has never heard of this CVE and must reason "
            + "from the vector, the CWE and the description it was given, "
            + "because in six months that will be true of most of them and a "
            + "confident sentence about a CVE it was not told about is "
            + "indistinguishable from a correct one."));
        card.appendChild(sent);

        var got = methodSection("What comes back, and how each answer is used", false);
        got.appendChild(el("p", null,
            "One JSON object per finding, against a fixed schema. This is where "
            + "each field ends up:"));
        var t3 = el("table", "rk-table rk-ai-weights");
        t3.appendChild(el("caption", "rk-sr-only", "Model output fields and how they are used"));
        var h3 = el("tr");
        ["The model returns", "Where it is used"].forEach(function (x) {
            var th = el("th", null, x);
            th.scope = "col";
            h3.appendChild(th);
        });
        t3.appendChild(h3);
        [["rationale", "the Why column, on this page and on every finding the "
          + "verdict is expanded to"],
         ["recommended_action", "the Action column"],
         ["recommended_mitigations", "the bullets under Why"],
         ["attck_techniques", "the ATT&CK line under Why"],
         ["confidence", "the conf figure under each score, and carried onto "
          + "each expanded finding"],
         ["priority_score, priority_tier", "not used to order anything. The "
          + "priority is computed by this app from measured facts; asking the "
          + "model to commit to a ranking is what makes its rationale worth "
          + "reading, and its answer is kept so the two can be compared"],
         ["exploitability_signal", "shown beside the CVE with severity, KEV "
          + "and EPSS. It is the one judgement here the app cannot measure "
          + "for itself"],
         ["exposure_signal, process_match_confidence", "checked against what "
          + "the app measured. They repeat facts the payload already carried, "
          + "so they are worth nothing as answers and everything as a check: "
          + "when one contradicts the measurement, that row is marked and the "
          + "rate is reported above"]
        ].forEach(function (r) {
            var tr = el("tr");
            tr.appendChild(el("td", "rk-ai-schema", r[0]));
            tr.appendChild(el("td", null, r[1]));
            t3.appendChild(tr);
        });
        got.appendChild(t3);
        got.appendChild(el("p", "rk-dim",
            "So the model writes what you read and this app decides what you "
            + "read first. That split is deliberate: no prompt, no advisory "
            + "wording and no future model swap can move a finding up the "
            + "queue."));
        card.appendChild(got);

        var src = methodSection("Not every row went to the model (T0 and T2)", false);
        src.appendChild(el("p", null,
            "Each row records which pass produced it, next to its age."));
        var ul2 = el("ul", "rk-ai-method-list");
        [["T0", "answered by deterministic rules without calling the model at "
          + "all, at both ends of the range: known-exploited and "
          + "internet-facing with the version confirmed, or low CVSS with "
          + "negligible EPSS, no KEV entry and the version confirmed NOT "
          + "affected. The rationale on a T0 row was written by this app, not "
          + "by a model. It costs nothing and cannot hallucinate."],
         ["T2", "sent to the model. Everything the rules do not settle, in "
          + "score order, until the analysis budget runs out."]
        ].forEach(function (pair) {
            var li = el("li");
            li.appendChild(el("b", null, pair[0] + ": "));
            li.appendChild(document.createTextNode(pair[1]));
            ul2.appendChild(li);
        });
        src.appendChild(ul2);
        src.appendChild(el("p", "rk-dim",
            "ATT&CK technique ids come from a small BERT classifier when an "
            + "administrator has configured one, and are asked of the model "
            + "otherwise, which is slightly less precise. Which one answered is "
            + "not recorded per row."));
        card.appendChild(src);

        var how = methodSection("How the score is calculated", false);
        how.appendChild(el("p", null,
            "Each term below is added once. The total is clamped to 0\u2013100 and "
            + "then read off the tier table."));
        var t = el("table", "rk-table rk-ai-weights");
        t.appendChild(el("caption", "rk-sr-only", "Priority score weights"));
        var h = el("tr");
        ["Signal", "Weight", "Why it is there"].forEach(function (x) {
            var th = el("th", null, x);
            th.scope = "col";
            h.appendChild(th);
        });
        t.appendChild(h);
        SCORE_ROWS.forEach(function (r) {
            var tr = el("tr");
            tr.appendChild(el("td", null, r[0]));
            tr.appendChild(el("td", "rk-num rk-ai-weight", r[1]));
            tr.appendChild(el("td", "rk-dim", r[2]));
            t.appendChild(tr);
        });
        how.appendChild(t);

        var t2 = el("table", "rk-table rk-ai-tiers");
        t2.appendChild(el("caption", "rk-sr-only", "Priority tier thresholds"));
        var h2 = el("tr");
        ["Tier", "Score", "Means"].forEach(function (x) {
            var th = el("th", null, x);
            th.scope = "col";
            h2.appendChild(th);
        });
        t2.appendChild(h2);
        TIER_ROWS.forEach(function (r) {
            var tr = el("tr");
            var td = el("td");
            td.appendChild(tierBadge(r[0]));
            tr.appendChild(td);
            tr.appendChild(el("td", "rk-num", r[1]));
            tr.appendChild(el("td", "rk-dim", r[2]));
            t2.appendChild(tr);
        });
        how.appendChild(t2);
        how.appendChild(el("p", "rk-dim",
            "A row's own signals are listed under its CVE id. CVSS band and "
            + "version evidence are inputs to the score but are not stored on the "
            + "cached verdict, so they are not repeated per row: the score was "
            + "computed from them at analysis time."));
        card.appendChild(how);

        var conf = methodSection("Confidence, freshness and what is missing", false);
        conf.appendChild(el("p", null,
            "The confidence under each score is the model's own reported "
            + "confidence in its reasoning. It is deliberately not multiplied "
            + "into the score: a weak explanation of a KEV-listed, "
            + "internet-facing flaw is still that flaw."));
        conf.appendChild(el("p", "rk-dim",
            "Each row records which pass produced it and how long ago. Cached "
            + "model verdicts expire after 7 days and are renewed on schedule "
            + "or sooner when the facts behind a CVE move. Expired verdicts are "
            + "counted separately above and excluded from the active queue until "
            + "renewed."));
        conf.appendChild(el("p", "rk-dim",
            "CVEs beyond the analysis budget are counted as pending above and "
            + "are absent from this table rather than shown as low priority. "
            + "Not yet analysed is not the same as not important."));
        card.appendChild(conf);

        root.appendChild(card);
    }

    // Markdown to DOM, for the explanation. Built with createElement and
    // textContent throughout, so nothing the model writes is ever parsed as
    // HTML: a model answer is untrusted text that happens to have structure.
    function renderMarkdown(text, into) {
        var src = String(text || "").replace(/\r\n?/g, "\n");
        if (src.indexOf("```") < 0) {
            src = src.replace(/[ \t]{2,}/g, "\n\n");
            src = src.replace(/(^|[^\n])\s+-\s+(?=\*\*)/g, "$1\n- ");
            src = src.replace(/(^|[^\n])\s+(\d{1,2})[.)]\s+(?=\*\*)/g, "$1\n$2. ");
        }
        var lines = src.split("\n");
        var i = 0, para = [];

        function inline(str, parent) {
            var re = /(`[^`]+`|\*\*[^*]+\*\*|__[^_]+__|\*[^*\n]+\*|_[^_\n]+_)/g;
            var last = 0, m;
            while ((m = re.exec(str)) !== null) {
                if (m.index > last) parent.appendChild(document.createTextNode(str.slice(last, m.index)));
                var tok = m[0], node;
                if (tok[0] === "`") { node = el("code", null, tok.slice(1, -1)); }
                else if (tok.slice(0, 2) === "**" || tok.slice(0, 2) === "__") { node = el("strong", null, tok.slice(2, -2)); }
                else { node = el("em", null, tok.slice(1, -1)); }
                parent.appendChild(node);
                last = m.index + tok.length;
            }
            if (last < str.length) parent.appendChild(document.createTextNode(str.slice(last)));
        }
        function flush() {
            if (!para.length) return;
            var joined = para.join(" ");
            var label = /^\*\*([^*]{2,80})\*\*:?$/.exec(joined.trim());
            var pnode = el(label ? "h4" : "p");
            if (label) { pnode.textContent = label[1]; }
            else { inline(joined, pnode); }
            into.appendChild(pnode);
            para = [];
        }
        while (i < lines.length) {
            var line = lines[i];
            var h = /^(#{1,6})\s+(.*)$/.exec(line);
            var fence = /^```/.test(line);
            var bullet = /^\s*[-*+]\s+(.*)$/.exec(line);
            var number = /^\s*\d+[.)]\s+(.*)$/.exec(line);
            if (fence) {
                flush();
                var code = [];
                i += 1;
                while (i < lines.length && !/^```/.test(lines[i])) { code.push(lines[i]); i += 1; }
                var pre = el("pre"); pre.appendChild(el("code", null, code.join("\n")));
                into.appendChild(pre);
                i += 1; continue;
            }
            if (h) {
                flush();
                var level = Math.min(6, h[1].length + 2);
                var hn = el("h" + level); inline(h[2], hn); into.appendChild(hn);
                i += 1; continue;
            }
            if (bullet || number) {
                flush();
                var list = el(number ? "ol" : "ul");
                while (i < lines.length) {
                    var b = /^\s*[-*+]\s+(.*)$/.exec(lines[i]);
                    var n = /^\s*\d+[.)]\s+(.*)$/.exec(lines[i]);
                    var item = number ? n : b;
                    if (!item) break;
                    var li = el("li"); inline(item[1], li); list.appendChild(li);
                    i += 1;
                }
                into.appendChild(list);
                continue;
            }
            if (!line.trim()) { flush(); i += 1; continue; }
            para.push(line.trim());
            i += 1;
        }
        flush();
    }

    function tile(value, label, cls) {
        var t = el("div", "rk-ai-tile " + (cls || ""));
        t.appendChild(el("div", "rk-ai-num", value));
        t.appendChild(el("div", "rk-ai-label", label));
        return t;
    }

    function buildSummary(ov) {
        var tc = ov.tier_counts || {};
        var validCount = ov.valid_cves !== undefined ? Number(ov.valid_cves || 0) : Number(ov.analyzed_cves || 0);
        var modelAt = ov.last_analysis_at !== undefined ? Number(ov.last_analysis_at || 0) : Number(ov.latest_at || 0);
        var expansionAt = Number(ov.last_expansion_at || ov.computed_at || 0);
        var ttl = Number(ov.verdict_ttl_seconds || VERDICT_TTL_SECONDS);
        var nowSec = Math.floor(Date.now() / 1000);
        var modelStale = modelAt > 0 && (nowSec - modelAt) > ttl;

        var strip = el("div", "rk-ai-summary");
        strip.setAttribute("role", "region");
        strip.setAttribute("aria-label", "AI prioritization summary");
        strip.appendChild(tile(tc.P0 || 0, "P0, patch now", "rk-ai-p0"));
        strip.appendChild(tile(tc.P1 || 0, "P1, urgent", "rk-ai-p1"));
        strip.appendChild(tile(validCount, "valid verdicts"));
        strip.appendChild(tile(humanAge(modelAt), "last model analysis", modelStale ? "rk-ai-tile-warn" : ""));
        strip.appendChild(tile(humanAge(expansionAt), "last expansion"));
        root.appendChild(strip);
        root.appendChild(el("p", "rk-dim",
            "Priorities are computed from Riskability's own measurements: reach, version evidence, " +
            "EPSS, CVSS and KEV. The model writes the reasoning you read beside each one and does " +
            "not decide the order. A tier is advice about order of work, not a measurement."));
    }

    function buildAnswerQuality(ov) {
        var checked = Number(ov.grounding_checked || 0);
        var flagged = Number(ov.grounding_flagged || 0);
        if (!checked || !flagged) { return; }
        var validCount = ov.valid_cves !== undefined ? Number(ov.valid_cves || 0) : Number(ov.analyzed_cves || 0);
        var pct = Math.round(flagged * 1000 / checked) / 10;
        var line = el("p", "rk-dim rk-ai-quality");
        line.appendChild(el("b", null, flagged + " of the " + checked
                            + " answers checked so far (" + pct + "%) "));
        line.appendChild(document.createTextNode(
            "contradict evidence the app measured and gave to the model. Those "
            + "rows are marked in the table. The priority is unaffected: it is "
            + "computed from the measurement, not from the answer."));
        if (checked < validCount) {
            line.appendChild(el("span", "rk-dim",
                " Answers written before this check existed are in neither "
                + "half of that figure, so it covers " + checked + " of "
                + validCount + " valid verdicts and grows as the fleet is "
                + "re-analysed."));
        }
        root.appendChild(line);
    }

    function buildCoverage(ov) {
        var openCves = Number(ov.open_cves || 0);
        var validCves = ov.valid_cves !== undefined ? Number(ov.valid_cves || 0) : Number(ov.analyzed_cves || 0);
        var expiredCves = Number(ov.expired_cves || 0);
        var pendingCves = ov.pending_cves !== undefined
            ? Number(ov.pending_cves || 0)
            : Math.max(0, openCves - validCves - expiredCves);

        var strip = el("div", "rk-ai-summary");
        strip.setAttribute("role", "region");
        strip.setAttribute("aria-label", "AI coverage and freshness");
        if (openCves > 0) strip.appendChild(tile(openCves, "open CVEs in fleet"));
        if (expiredCves > 0 || openCves > 0) {
            strip.appendChild(tile(expiredCves, "expired verdicts (>7d)", expiredCves > 0 ? "rk-ai-tile-warn" : ""));
        }
        if (pendingCves > 0 || openCves > 0) {
            strip.appendChild(tile(pendingCves, "pending analysis"));
        }
        if (strip.children.length > 0) root.appendChild(strip);

        // Live operational warning: uses its own class (not .rk-status) so
        // toggling Panel notes off never hides stale-verdict data quality alerts.
        if (expiredCves > 0) {
            var warn = el("div", "rk-ai-freshness-warn");
            warn.setAttribute("role", "status");
            warn.appendChild(el("b", null,
                expiredCves + (expiredCves === 1 ? " cached verdict has" : " cached verdicts have")
                + " expired (>7 days old). "));
            warn.appendChild(document.createTextNode(
                "Expired verdicts are excluded from the active queue until renewed by the model "
                + "analysis pipeline. Last model analysis: "
                + humanAge(ov.last_analysis_at || 0) + "; last expansion: "
                + humanAge(ov.last_expansion_at || ov.computed_at || 0) + "."));
            root.appendChild(warn);
        }
    }

    function buildQueueShell(ov) {
        var tc = ov.tier_counts || {};
        var all = (ov.results || []).length;

        // Tier filter bar (kept mounted; buttons update in place to preserve focus).
        var bar = el("div", "rk-ai-filter-bar");
        bar.setAttribute("role", "group");
        bar.setAttribute("aria-label", "Filter by priority tier");

        function makeTierBtn(tier, label, count, cls) {
            var b = el("button", "rk-ai-filter-btn " + (cls || "") +
                       (tierFilter === tier ? " rk-ai-filter-active" : ""),
                       label + " (" + count + ")");
            b.type = "button";
            b.setAttribute("aria-pressed", tierFilter === tier ? "true" : "false");
            b.addEventListener("click", function () {
                tierFilter = tier;
                page = 0;
                renderQueue({
                    announceText: "Showing " + (tier === "all" ? "all tiers" : "tier " + tier) + "."
                });
            });
            tierButtons[tier] = b;
            return b;
        }

        bar.appendChild(makeTierBtn("all", "All", all, ""));
        TIERS.forEach(function (t) {
            bar.appendChild(makeTierBtn(t, t, tc[t] || 0, TIER_CLASS[t]));
        });
        root.appendChild(bar);

        var card = el("section", "rk-card");
        card.setAttribute("aria-label", "Prioritized CVEs");
        card.appendChild(el("h3", null, "Prioritized CVEs"));
        card.appendChild(el("p", "rk-dim",
            "Sorted by current highest finding score per CVE. Open a CVE for its advisory or jump directly to open findings."));

        cveFilterHost = el("div", "rk-ai-cve-filter-host");
        card.appendChild(cveFilterHost);

        // Connected label + persistent search input: stays mounted across renders
        // so typing never discards focus or cursor selection.
        var filterRow = el("div", "rk-ai-filter-row");
        var filterLabel = el("label", "rk-sr-only", "Filter prioritized CVEs");
        filterLabel.setAttribute("for", "rk-ai-filter-input");
        filterRow.appendChild(filterLabel);

        filterInputEl = el("input", "rk-ai-filter-input");
        filterInputEl.id = "rk-ai-filter-input";
        filterInputEl.type = "search";
        filterInputEl.placeholder = "Filter these " + all + " rows: CVE, software, vendor, host, action, words in the reasoning";
        filterInputEl.value = textFilter;
        filterInputEl.addEventListener("input", function () {
            var v = filterInputEl.value;
            clearTimeout(filterTimer);
            filterTimer = setTimeout(function () {
                textFilter = v;
                page = 0;
                renderQueue();
            }, 180);
        });
        filterInputEl.addEventListener("keydown", function (ev) {
            if (ev.key === "Escape" && filterInputEl.value) {
                clearTimeout(filterTimer);
                filterInputEl.value = "";
                textFilter = "";
                page = 0;
                renderQueue({ announceText: "Cleared text filter." });
            }
        });
        filterRow.appendChild(filterInputEl);

        filterClearBtn = el("button", "rk-ai-pager-btn", "Clear filter");
        filterClearBtn.type = "button";
        filterClearBtn.hidden = !textFilter.trim();
        filterClearBtn.addEventListener("click", function () {
            clearTimeout(filterTimer);
            textFilter = "";
            if (filterInputEl) {
                filterInputEl.value = "";
                filterInputEl.focus();
            }
            page = 0;
            renderQueue({ announceText: "Cleared text filter." });
        });
        filterRow.appendChild(filterClearBtn);
        card.appendChild(filterRow);

        liveRegion = el("div", "rk-sr-only");
        liveRegion.setAttribute("role", "status");
        liveRegion.setAttribute("aria-live", "polite");
        card.appendChild(liveRegion);

        queueResultsHost = el("div", "rk-ai-queue-results");
        card.appendChild(queueResultsHost);
        root.appendChild(card);
    }

    function syncControlStates(tierMatchedCount) {
        Object.keys(tierButtons).forEach(function (t) {
            var b = tierButtons[t];
            var active = (tierFilter === t);
            b.setAttribute("aria-pressed", active ? "true" : "false");
            var base = "rk-ai-filter-btn " + (t === "all" ? "" : (TIER_CLASS[t] || ""));
            b.className = active ? (base + " rk-ai-filter-active") : base.trim();
        });
        Object.keys(stemButtons).forEach(function (cid) {
            var sb = stemButtons[cid];
            var active = (cveFilter === cid);
            sb.setAttribute("aria-pressed", active ? "true" : "false");
            sb.className = "rk-ai-stem-btn " + (sb.className.match(/rk-ai-p\d/) || [""])[0]
                + (active ? " rk-ai-filter-active" : "");
        });
        if (filterInputEl) {
            filterInputEl.placeholder = "Filter these " + tierMatchedCount
                + " rows: CVE, software, vendor, host, action, words in the reasoning";
        }
        if (filterClearBtn) {
            filterClearBtn.hidden = !textFilter.trim();
        }
        if (cveFilterHost) {
            cveFilterHost.textContent = "";
            if (cveFilter) {
                var clear = el("button", "rk-ai-filter-btn rk-ai-filter-active",
                    "Showing " + cveFilter + " \u2014 clear filter");
                clear.type = "button";
                clear.addEventListener("click", function () {
                    cveFilter = null;
                    page = 0;
                    renderQueue({ announceText: "Cleared CVE filter." });
                });
                cveFilterHost.appendChild(clear);
            }
        }
    }

    function renderQueue(options) {
        var opts = options || {};
        preserveScroll(function () {
            renderQueueNow(opts);
        });
    }

    function renderQueueNow(opts) {
        if (!state || !queueResultsHost) return;
        var ov = state.overview || {};
        var rows = ov.results || [];
        var filtered = tierFilter === "all" ? rows : rows.filter(function (r) {
            return r.priority_tier === tierFilter;
        });
        if (cveFilter) {
            filtered = filtered.filter(function (r) { return r.cve_id === cveFilter; });
        }
        syncControlStates(filtered.length);

        var needle = textFilter.trim().toLowerCase();
        if (needle) {
            var words = needle.split(/\s+/);
            filtered = filtered.filter(function (r) {
                var hay = [r.cve_id, r.title, r.package, r.vendor, r.installed_version,
                           r.asset_id, r.recommended_action, r.rationale, r.priority_tier,
                           r.exploitability_signal, r.exposure_zone]
                    .join(" ").toLowerCase();
                return words.every(function (w) { return hay.indexOf(w) >= 0; });
            });
        }
        filtered = sorted(filtered);

        queueResultsHost.textContent = "";

        if (!filtered.length) {
            var emptyMsg = needle ? ("Nothing matches \u201c" + textFilter.trim() + "\u201d in this tier.")
                : rows.length ? ("No " + (cveFilter || tierFilter) + " findings. Try another filter.")
                : (Number(ov.expired_cves || 0) > 0
                    ? "All cached verdicts are older than 7 days and awaiting renewal."
                    : "No valid analysis results yet. The first run happens after the queue "
                      + "search completes and the GPU server works through it.");
            queueResultsHost.appendChild(el("p", "rk-dim", emptyMsg));
            announce(opts.announceText || emptyMsg);
            return;
        }

        var pageCount = Math.max(1, Math.ceil(filtered.length / pageSize));
        if (page > pageCount - 1) page = pageCount - 1;
        if (page < 0) page = 0;
        var start = page * pageSize;
        var pageRows = filtered.slice(start, start + pageSize);

        queueResultsHost.appendChild(pager(filtered.length, pageCount, start, pageRows.length, "top"));

        var tbl = el("table", "rk-table rk-ai-table");
        tbl.appendChild(el("caption", "rk-sr-only", "Prioritized CVEs work queue"));
        var thead = el("thead");
        var head = el("tr");
        [["Tier", "priority_score"], ["Score", "priority_score"], ["CVE / Advisory", "cve_id"],
         ["Software", "package"], ["Action", "recommended_action"], ["Why", null]].forEach(function (h, colIdx) {
            var th = el("th");
            th.scope = "col";
            if (h[1]) {
                var isSorted = (sortKey === h[1]);
                th.setAttribute("aria-sort", isSorted ? (sortDir < 0 ? "descending" : "ascending") : "none");
                var sortBtn = el("button", "rk-ai-sort-btn" + (isSorted ? " rk-ai-sorted" : ""), h[0]);
                sortBtn.type = "button";
                sortBtn.setAttribute("data-sort-col", String(colIdx));
                sortBtn.title = "Sort by " + h[0];
                if (isSorted) {
                    var arrow = el("span", "rk-ai-sort-arrow", sortDir < 0 ? " \u25be" : " \u25b4");
                    arrow.setAttribute("aria-hidden", "true");
                    sortBtn.appendChild(arrow);
                }
                sortBtn.addEventListener("click", function () {
                    if (sortKey === h[1]) { sortDir = -sortDir; }
                    else { sortKey = h[1]; sortDir = (h[1] === "priority_score") ? -1 : 1; }
                    page = 0;
                    renderQueue({
                        focusSelector: 'button.rk-ai-sort-btn[data-sort-col="' + colIdx + '"]',
                        announceText: "Sorted by " + h[0] + (sortDir < 0 ? " descending." : " ascending.")
                    });
                });
                th.appendChild(sortBtn);
            } else {
                th.textContent = h[0];
            }
            head.appendChild(th);
        });
        thead.appendChild(head);
        tbl.appendChild(thead);

        var tbody = el("tbody");
        pageRows.forEach(function (row) {
            tbody.appendChild(buildTableRow(row));
        });
        tbl.appendChild(tbody);

        var wrap = el("div", "rk-ai-table-wrap");
        wrap.appendChild(tbl);
        queueResultsHost.appendChild(wrap);
        if (pageCount > 1) {
            queueResultsHost.appendChild(pager(filtered.length, pageCount, start, pageRows.length, "bottom"));
        }

        if (opts.focusSelector) {
            try {
                var target = root.querySelector(opts.focusSelector);
                if (target && !target.disabled && typeof target.focus === "function") {
                    target.focus();
                }
            } catch (e) {}
        }
        if (opts.announceText) {
            announce(opts.announceText);
        } else {
            announce("Showing " + (start + 1) + " to " + (start + pageRows.length)
                + " of " + filtered.length + " prioritized CVEs.");
        }
    }

    function buildTableRow(row) {
        var tr = el("tr");

        var tier = el("td");
        tier.appendChild(tierBadge(row.priority_tier));
        tr.appendChild(tier);

        var score = el("td", "rk-num");
        score.appendChild(el("b", null, row.priority_score));
        score.appendChild(el("div", "rk-dim", "conf " + (row.confidence !== undefined && row.confidence !== "" ? row.confidence : "?")));
        tr.appendChild(score);

        var cveCell = el("td", "rk-ai-cve");
        var linkRow = el("div", "rk-ai-cve-links");
        var link = el("a", null, row.cve_id);
        link.href = splunkRoot() + "/app/riskability/riskability_cve?form.cve_tok="
            + encodeURIComponent(row.cve_id || "");
        link.setAttribute("aria-label", "Read advisory for " + (row.cve_id || ""));
        linkRow.appendChild(link);

        if (row.cve_id) {
            var findLink = el("a", "rk-ai-findings-link", "View findings");
            findLink.href = splunkRoot() + "/app/riskability/riskability_findings?form.cve_tok="
                + encodeURIComponent(row.cve_id) + "&form.confidence_tok=*&form.accepted_tok=hide";
            findLink.setAttribute("aria-label", "View open findings for " + row.cve_id);
            linkRow.appendChild(findLink);
        }
        cveCell.appendChild(linkRow);

        if (row.title) {
            cveCell.appendChild(el("div", "rk-ai-title", String(row.title)));
        }
        var signals = [];
        if (row.severity) signals.push(row.severity);
        if (row.kev === "true") signals.push("KEV");
        if (row.exploitability_signal && row.exploitability_signal !== "none") {
            signals.push(row.exploitability_signal);
        }
        if (row.epss && row.epss !== "" && row.epss !== "0") signals.push("EPSS " + row.epss);
        if (row.exposure_zone) signals.push(row.exposure_zone);
        if (signals.length) {
            cveCell.appendChild(el("div", "rk-ai-signals", signals.join(" \u00b7 ")));
        }
        tr.appendChild(cveCell);

        var sw = el("td", "rk-ai-sw");
        if (row.package) {
            sw.appendChild(el("div", "rk-ai-pkg", row.package));
        } else {
            sw.appendChild(el("div", "rk-dim", "not identified"));
        }
        if (row.vendor) {
            sw.appendChild(el("div", "rk-dim", row.vendor));
        }
        if (row.installed_version) {
            sw.appendChild(el("div", "rk-dim", "installed " + row.installed_version));
        }
        if (row.asset_id) {
            var hostNote = "highest on " + row.asset_id;
            if (Number(row.asset_count || 0) > 1) {
                hostNote += " (" + row.asset_count + " hosts)";
            }
            sw.appendChild(el("div", "rk-dim rk-ai-asset", hostNote));
        }
        tr.appendChild(sw);

        tr.appendChild(el("td", null, row.recommended_action));

        var why = el("td", "rk-ai-why");
        why.appendChild(el("div", null, row.rationale || ""));
        var ground = [].concat(row.grounding || []).filter(Boolean);
        if (ground.length) {
            var warn = el("div", "rk-ai-ungrounded");
            warn.appendChild(el("b", null, "Check this against the evidence: "));
            warn.appendChild(document.createTextNode(ground.join("; ") + "."));
            why.appendChild(warn);
        }
        var mits = [].concat(row.recommended_mitigations || []).filter(Boolean);
        if (mits.length) {
            var ul = el("ul", "rk-ai-mit");
            mits.forEach(function (m) { ul.appendChild(el("li", null, m)); });
            why.appendChild(ul);
        }
        var tech = [].concat(row.attck_techniques || []).filter(Boolean);
        if (tech.length) {
            why.appendChild(el("div", "rk-dim", "ATT&CK " + tech.join(", ")));
        }
        why.appendChild(el("div", "rk-dim",
            (row.analysis_source || "") + " \u00b7 " + humanAge(row.analysed_at)));

        attachExplainControls(why, row);
        tr.appendChild(why);
        return tr;
    }

    function attachExplainControls(why, row) {
        rowIdSeq += 1;
        var outId = "rk-ai-exp-" + rowIdSeq;
        var out = el("div", "rk-ai-explanation");
        out.id = outId;
        out.hidden = true;

        var statusBox = el("div", "rk-ai-explain-status");
        statusBox.setAttribute("role", "status");
        statusBox.setAttribute("aria-live", "polite");
        statusBox.hidden = true;

        var explain = el("button", "rk-ai-explain", "Explain in depth");
        explain.type = "button";
        explain.setAttribute("aria-controls", outId);
        explain.setAttribute("aria-expanded", "false");

        var meta = el("div", "rk-dim rk-ai-explain-meta");
        var rerun = el("button", "rk-ai-explain rk-ai-rerun", "Re-run");
        rerun.type = "button";
        rerun.title = "Ask the model again and replace the saved answer";
        rerun.hidden = true;

        var shown = false;
        var saved = null;        // {text, when} — ONLY populated for genuine saved answers
        var displayed = null;    // {text, when, mode: "saved" | "stale" | "unsaved"}

        function showAnswer(entry) {
            displayed = entry;
            out.textContent = "";
            renderMarkdown(entry.text, out);
            out.hidden = false;
            shown = true;
            explain.setAttribute("aria-expanded", "true");
            explain.textContent = "Hide explanation";
            explain.className = "rk-ai-explain";
            rerun.hidden = !!(state && state.can_explain === false);

            if (entry.mode === "stale") {
                meta.className = "rk-ai-explain-meta rk-ai-explain-warn";
                meta.textContent = "Stale (not saved): the verdict changed while this explanation "
                    + "was being generated. Reload the page for the updated verdict."
                    + (saved ? " Previous saved explanation is still preserved." : "");
            } else if (entry.mode === "unsaved") {
                meta.className = "rk-ai-explain-meta rk-ai-explain-warn";
                meta.textContent = "Not saved"
                    + (entry.when ? " (generated " + humanAge(entry.when) + ")" : "")
                    + ": this answer could not be written to the cache, so the next reader will ask again.";
            } else {
                meta.className = "rk-dim rk-ai-explain-meta";
                meta.textContent = "Saved" + (entry.when ? ", " + humanAge(entry.when) : "")
                    + ". Re-run asks the model again and replaces it.";
            }
        }

        function hideAnswer() {
            out.hidden = true;
            shown = false;
            meta.textContent = "";
            meta.className = "rk-dim rk-ai-explain-meta";
            explain.setAttribute("aria-expanded", "false");
            if (saved) {
                explain.textContent = "Saved explanation available";
                explain.className = "rk-ai-explain rk-ai-saved";
            } else if (displayed) {
                explain.textContent = displayed.mode === "stale"
                    ? "Show stale explanation"
                    : "Show unsaved explanation";
                explain.className = "rk-ai-explain";
            } else {
                explain.textContent = "Explain in depth";
                explain.className = "rk-ai-explain";
            }
            rerun.hidden = true;
        }

        function setStatus(kind, msg) {
            if (!msg) {
                statusBox.textContent = "";
                statusBox.hidden = true;
                statusBox.className = "rk-ai-explain-status";
                return;
            }
            var cls = "rk-ai-explain-status";
            if (kind === "error") cls += " rk-ai-explain-error";
            else if (kind === "warn") cls += " rk-ai-explain-warn";
            statusBox.className = cls;
            statusBox.textContent = msg;
            statusBox.hidden = false;
        }

        function formatError(e) {
            var kind = (e && e.kind) || "error";
            var msg = (e && e.message) ? String(e.message) : "Unknown error.";
            var prefix = "Could not explain: ";
            if (kind === "timeout") prefix = "Request timed out: ";
            else if (kind === "denied") prefix = "Access denied: ";
            else if (kind === "disabled") prefix = "AI disabled: ";
            else if (kind === "malformed") prefix = "Unexpected server response: ";
            var suffix = "";
            if (saved) {
                suffix = shown
                    ? " Showing the previous saved explanation."
                    : " The previous saved explanation is preserved.";
            }
            return prefix + msg + suffix;
        }

        function ask(force) {
            explain.disabled = true;
            rerun.disabled = true;
            explain.textContent = force ? "Re-running\u2026" : "Asking the model\u2026";
            setStatus("info", force ? "Requesting a fresh explanation from the model\u2026" : "Asking the model\u2026");

            explainCve(row.cve_id, force, function (progressText) {
                explain.textContent = progressText;
                setStatus("info", progressText);
            }).then(function (res) {
                var text = res.explanation || "";
                if (res.stale === true) {
                    showAnswer({ text: text, when: res.explained_at, mode: "stale" });
                    setStatus("warn", "Verdict changed during the request; this answer is stale and was not saved.");
                } else if (res.stored === false) {
                    showAnswer({ text: text, when: res.explained_at, mode: "unsaved" });
                    setStatus("warn", "Explanation was produced but could not be saved to the cache.");
                } else {
                    saved = { text: text, when: res.explained_at };
                    row.explanation = saved.text;
                    row.explained_at = saved.when;
                    showAnswer({ text: saved.text, when: saved.when, mode: "saved" });
                    setStatus("", "");
                }
            }).catch(function (e) {
                // Preserve any existing saved explanation in `out` when a
                // replacement fails; report the error in the live status box.
                setStatus("error", formatError(e));
                if (saved) {
                    if (shown) {
                        showAnswer({ text: saved.text, when: saved.when, mode: "saved" });
                    } else {
                        hideAnswer();
                    }
                } else if (displayed && shown) {
                    explain.textContent = "Hide explanation";
                } else if (e && e.kind === "denied") {
                    explain.textContent = "Explain in depth (access denied)";
                    explain.disabled = true;
                    return;
                } else {
                    explain.textContent = "Try again";
                }
            }).then(function () {
                if (!(state && state.can_explain === false && !saved)) {
                    if (explain.textContent !== "Explain in depth (access denied)") {
                        explain.disabled = false;
                    }
                }
                rerun.disabled = !!(state && state.can_explain === false);
            });
        }

        explain.addEventListener("click", function () {
            if (shown) { hideAnswer(); }
            else if (saved) { showAnswer({ text: saved.text, when: saved.when, mode: "saved" }); }
            else if (displayed) { showAnswer(displayed); }
            else { ask(false); }
        });
        rerun.addEventListener("click", function () { ask(true); });

        if (row.explanation) {
            saved = { text: row.explanation, when: row.explained_at };
            hideAnswer();
        }
        if (row.has_verdict === false && !saved) {
            explain.disabled = true;
            explain.textContent = "Deterministic rule (no model verdict)";
            explain.title = "This CVE was decided by deterministic T0 rules without a cached model verdict.";
            rerun.hidden = true;
            rerun.disabled = true;
        } else if (state && state.can_explain === false) {
            rerun.hidden = true;
            rerun.disabled = true;
            if (!saved) {
                explain.disabled = true;
                explain.textContent = "Explain in depth (administrators)";
                explain.title = "Asking the model to explain a CVE needs the "
                    + "riskability_ai_explain capability, which an administrator "
                    + "grants. An explanation an administrator has asked for shows "
                    + "here for everyone.";
            }
        }

        var controls = el("div", "rk-ai-explain-controls");
        controls.appendChild(explain);
        controls.appendChild(rerun);
        why.appendChild(controls);
        why.appendChild(statusBox);
        why.appendChild(meta);
        why.appendChild(out);
    }

    function sorted(rows) {
        var key = sortKey, dir = sortDir;
        var out = rows.slice();
        out.sort(function (a, b) {
            var x = a[key], y = b[key];
            if (key === "priority_score") { x = Number(x) || 0; y = Number(y) || 0; }
            else { x = String(x || "").toLowerCase(); y = String(y || "").toLowerCase(); }
            if (x < y) return -1 * dir;
            if (x > y) return 1 * dir;
            return (Number(b.priority_score) || 0) - (Number(a.priority_score) || 0);
        });
        return out;
    }

    function pager(total, pageCount, start, shown, slot) {
        var bar = el("nav", "rk-ai-pager");
        bar.setAttribute("aria-label", "Prioritized CVEs pagination" + (slot === "bottom" ? " (bottom)" : ""));

        var count = el("span", "rk-ai-pager-count");
        if (total === 0) {
            count.textContent = "nothing to show";
        } else {
            count.textContent = "showing " + (start + 1) + "\u2013" + (start + shown) +
                                " of " + total + (total === 1 ? " CVE" : " CVEs");
        }
        bar.appendChild(count);

        if (pageCount > 1) {
            var nav = el("span", "rk-ai-pager-nav");
            function step(label, target, enabled, title, idKey) {
                var b = el("button", "rk-ai-pager-btn", label);
                b.type = "button";
                if (title) {
                    b.title = title;
                    b.setAttribute("aria-label", title);
                }
                b.setAttribute("data-pager-btn", slot + "-" + idKey);
                b.disabled = !enabled;
                if (enabled) {
                    b.addEventListener("click", function () {
                        page = target;
                        renderQueue({
                            focusSelector: 'button[data-pager-btn="' + slot + '-' + idKey + '"]',
                            announceText: "Page " + (page + 1) + " of " + pageCount + "."
                        });
                    });
                }
                return b;
            }
            nav.appendChild(step("\u00ab first", 0, page > 0, "First page", "first"));
            nav.appendChild(step("\u2039 prev", page - 1, page > 0, "Previous page", "prev"));
            nav.appendChild(el("span", "rk-ai-pager-page",
                               "page " + (page + 1) + " of " + pageCount));
            nav.appendChild(step("next \u203a", page + 1, page < pageCount - 1, "Next page", "next"));
            nav.appendChild(step("last \u00bb", pageCount - 1, page < pageCount - 1, "Last page", "last"));
            bar.appendChild(nav);
        }

        var sizes = el("span", "rk-ai-pager-size");
        sizes.setAttribute("role", "group");
        sizes.setAttribute("aria-label", "Rows per page");
        sizes.appendChild(el("span", "rk-dim", "rows "));
        PAGE_SIZES.forEach(function (n) {
            var active = (n === pageSize);
            var b = el("button", "rk-ai-pager-btn" + (active ? " rk-ai-pager-active" : ""), String(n));
            b.type = "button";
            b.setAttribute("aria-pressed", active ? "true" : "false");
            b.setAttribute("data-page-size", slot + "-" + n);
            b.addEventListener("click", function () {
                var anchor = page * pageSize;
                pageSize = n;
                page = Math.floor(anchor / pageSize);
                renderQueue({
                    focusSelector: 'button[data-page-size="' + slot + '-' + n + '"]',
                    announceText: "Showing " + n + " rows per page."
                });
            });
            sizes.appendChild(b);
        });
        bar.appendChild(sizes);
        return bar;
    }
})();
