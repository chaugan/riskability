/*
 * Data sources administration page.
 *
 * Manages external inventory and evidence sources through /riskability/sources.
 * Supports file, index, api, directory, and push transports.
 * GET returns profiles, revision, configured sources with health and samples,
 * audit entries, and upload/inbox limits. POST sends a form field named payload
 * containing a JSON object for preview, apply, run, pause, and resume actions.
 */
(function () {
    "use strict";

    var DEFAULT_PROFILES = {
        generic: "Generic field mapping",
        defender: "Microsoft Defender software inventory",
        intune: "Microsoft Intune AppInvRawData",
        sccm: "Microsoft Configuration Manager (SCCM)",
        crowdstrike: "CrowdStrike Falcon Discover",
        tenable: "Tenable asset and vulnerability export",
        qualys: "Qualys asset and vulnerability export",
        servicenow: "ServiceNow CMDB",
        osquery: "osquery packages and host tables",
        tanium: "Tanium Asset and Interact",
        cyclonedx: "CycloneDX SBOM",
        spdx: "SPDX SBOM",
        cim_inventory: "Splunk CIM Inventory",
        cim_ports: "Splunk CIM Endpoint Ports",
        cim_network: "Splunk CIM Network Traffic",
        cim_vulnerabilities: "Splunk CIM Vulnerabilities",
        swinv: "Native swinv pass-through"
    };

    // Match the fields arriving at the search head, even when an upstream
    // collector has already converted a vendor export to Splunk CIM.
    var PROFILE_EXAMPLES = {
        generic: "For custom columns, use Field mapping below. For example, map device_id to MachineId, name to Product and version to InstalledVersion. Set kind to =software if every row is software.",
        defender: "Defender uses DeviceId or MachineId to identify the device. SoftwareName and SoftwareVersion become the product name and installed version.",
        intune: "For Intune app inventory, DeviceId links ApplicationName and ApplicationVersion to a device. A managed device list alone gives you devices without their apps.",
        sccm: "For Configuration Manager, ProductName0 and ProductVersion0 identify installed software. Use SMS_Unique_Identifier0 when combining sites because ResourceID is local to one site.",
        crowdstrike: "Use Falcon Discover application or host records. The sensor ID in host.aid links an application to its host. An alert feed alone cannot supply an inventory.",
        tanium: "Use Tanium Asset or Interact exports. Computer ID links installed applications, open ports or patches to the endpoint.",
        servicenow: "Use ServiceNow CMDB computers or software installations. Keep the installed_on reference ID so Riskability can link each installation to the right computer.",
        tenable: "Use Tenable asset or vulnerability records. The asset UUID links scanner findings to a device. Scanner findings stay separate from installed software.",
        qualys: "Use Qualys CSAM for installed software or VMDR for scanner findings. Include a stable identifier such as AGENT_ID or HOST_ID.",
        osquery: "For osquery results, hostIdentifier links rows such as installed packages or listening ports to a device. Use a stable ID for each host.",
        cyclonedx: "Use a CycloneDX JSON bill of materials. Riskability reads the components list. If the document lacks a device ID, supply device_id in Field mapping.",
        spdx: "Use an SPDX 2.2 or 2.3 JSON bill of materials. Riskability reads the packages list. Supply device_id in Field mapping if the document lacks one.",
        cim_inventory: "Use Splunk Common Information Model (CIM) Inventory fields for software, operating systems or updates. Include a stable device ID such as dvc_id.",
        cim_ports: "Use Splunk CIM Endpoint.Ports fields for listening sockets. Include a stable device ID. Established TCP connections belong in network traffic data.",
        cim_network: "Use Splunk CIM Network Traffic fields for observed connections. Riskability reads src_ip, dest_ip, dest_port and action. Both addresses must be IP addresses.",
        cim_vulnerabilities: "Use Splunk CIM Vulnerabilities fields for scanner results. A device ID such as dvc_id links each reported CVE to the affected device.",
        swinv: "Use this for a separate swinv export or scan report. The normal swinv collection already runs automatically and needs no source here."
    };

    var CANONICAL_FIELDS = [
        "kind",
        "device_id",
        "hostname",
        "name",
        "version",
        "type",
        "purl",
        "cpes",
        "path",
        "observed_at",
        "record_id",
        "vendor",
        "ecosystem",
        "os",
        "arch",
        "root",
        "install_id",
        "source_package",
        "ip",
        "port",
        "protocol",
        "process",
        "advisory_id",
        "status"
    ];

    var CORE_SAMPLE_COLUMNS = [
        { key: "kind", alt: "evidence_kind", label: "Kind", mono: true },
        { key: "device_id", label: "Device ID", mono: true },
        { key: "hostname", label: "Hostname", mono: true },
        { key: "name", label: "Name", mono: false },
        { key: "version", label: "Version", mono: true },
        { key: "type", label: "Type", mono: true },
        { key: "purl", label: "PURL", mono: true, wrap: true },
        { key: "cpes", alt: "cpe_list", label: "CPEs", mono: true, wrap: true },
        { key: "path", label: "Path", mono: true, wrap: true },
        { key: "observed_at", label: "Observed", mono: true },
        { key: "record_id", label: "Record ID", mono: true }
    ];

    var ALWAYS_VISIBLE_SAMPLE_KEYS = {
        kind: true,
        device_id: true,
        hostname: true,
        name: true,
        version: true
    };

    var CORE_SAMPLE_KEY_SET = {};
    CORE_SAMPLE_COLUMNS.forEach(function (col) {
        CORE_SAMPLE_KEY_SET[col.key] = true;
        if (col.alt) {
            CORE_SAMPLE_KEY_SET[col.alt] = true;
        }
    });

    var VALID_TRANSPORTS = {
        file: true,
        index: true,
        api: true,
        directory: true,
        push: true
    };

    var SCHEDULED_TRANSPORTS = {
        index: true,
        api: true,
        directory: true
    };

    var TRANSPORT_LABELS = {
        file: "File export",
        index: "Index delta",
        api: "HTTPS API",
        directory: "Directory dropbox",
        push: "HTTP push"
    };

    var API_AUTH_TYPES = ["none", "bearer", "basic", "oauth2", "header", "tenable"];
    var API_PAGINATIONS = ["auto", "link", "offset", "page", "cursor", "none"];

    var API_AUTH_COPY = {
        none: {
            secretLabel: "Credential secret",
            userLabel: "Username",
            userPlaceholder: "",
            userHelp: ""
        },
        bearer: {
            secretLabel: "Bearer token",
            userLabel: "Username",
            userPlaceholder: "",
            userHelp: ""
        },
        basic: {
            secretLabel: "Password",
            userLabel: "Username",
            userPlaceholder: "api-reader",
            userHelp: "HTTP Basic username paired with the password below."
        },
        oauth2: {
            secretLabel: "OAuth client secret",
            userLabel: "OAuth client ID",
            userPlaceholder: "client-id-123",
            userHelp: "OAuth 2.0 client identifier sent to the token endpoint."
        },
        header: {
            secretLabel: "Header secret value",
            userLabel: "Custom header name",
            userPlaceholder: "X-API-Key",
            userHelp: "HTTP request header name carrying the secret value below."
        },
        tenable: {
            secretLabel: "Tenable secret key",
            userLabel: "Tenable access key",
            userPlaceholder: "tenable-access-key",
            userHelp: "Tenable API access key sent alongside the Tenable secret key."
        }
    };

    var HEALTH_META = {
        healthy: { label: "Healthy", cls: "rk-src-badge-good" },
        waiting: { label: "Waiting", cls: "rk-src-badge-info" },
        paused: { label: "Paused", cls: "rk-src-badge-paused" },
        stale: { label: "Stale", cls: "rk-src-badge-warn" },
        overdue: { label: "Overdue", cls: "rk-src-badge-warn" },
        error: { label: "Error", cls: "rk-src-badge-bad" }
    };

    var SLUG_RE = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/;
    var SOURCETYPE_RE = /^[A-Za-z0-9][\w.:/-]{0,127}$/;
    var HEADER_NAME_RE = /^[A-Za-z0-9-]+$/;
    var HTTPS_URL_RE = /^https:\/\/([A-Za-z0-9._~:\[\]-]+)(?::\d{1,5})?(?:[/?#][^\s]*)?$/i;
    var INLINE_FILE_EDIT_LIMIT = 262144;
    var REQUEST_TIMEOUT_MS = 120000;
    var DEFAULT_INBOX_ROOT = "$SPLUNK_HOME/var/lib/riskability/inbox";
    var PUSH_INGEST_PATH = "/services/riskability/ingest";

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) {
            node.className = className;
        }
        if (text !== undefined && text !== null) {
            node.textContent = String(text);
        }
        return node;
    }

    function splunkRoot() {
        var path = (window.location && window.location.pathname) ? window.location.pathname : "";
        var idx = path.indexOf("/app/");
        return idx < 0 ? "" : path.slice(0, idx);
    }

    function endpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/sources";
    }

    function csrfToken() {
        var raw = (document && document.cookie) ? document.cookie : "";
        var match = raw.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return match ? decodeURIComponent(match[1]) : "";
    }

    function request(method, payloadObj, deadline) {
        deadline = deadline || Date.now() + 1800000;
        var controller = typeof AbortController === "function" ? new AbortController() : null;
        var timer = controller ? setTimeout(function () { controller.abort(); }, REQUEST_TIMEOUT_MS) : null;
        var headers = {
            "X-Splunk-Form-Key": csrfToken(),
            "X-Requested-With": "XMLHttpRequest"
        };
        var opts = {
            method: method,
            headers: headers,
            credentials: "same-origin"
        };
        if (controller) {
            opts.signal = controller.signal;
        }
        if (method === "POST") {
            if (["preview", "apply", "run"].indexOf(payloadObj.action) >= 0) {
                payloadObj.background = true;
            }
            headers["Content-Type"] = "application/x-www-form-urlencoded; charset=UTF-8";
            opts.body = "payload=" + encodeURIComponent(JSON.stringify(payloadObj || {}));
        }
        return fetch(endpoint(), opts).then(function (resp) {
            if (timer) {
                clearTimeout(timer);
            }
            return resp.text().then(function (text) {
                var data = null;
                var parsed = false;
                if (text) {
                    try {
                        data = JSON.parse(text);
                        parsed = !!(data && typeof data === "object");
                    } catch (e) {
                        parsed = false;
                    }
                }
                if (!resp.ok) {
                    if (resp.status === 403) {
                        throw new Error("Permission denied (HTTP 403). Your account needs permission to administer data sources.");
                    }
                    if (parsed && data.error) {
                        throw new Error(String(data.error));
                    }
                    throw new Error("Server returned HTTP " + resp.status + ".");
                }
                if (!parsed) {
                    throw new Error("Server returned a non-JSON response (HTTP " + resp.status + ").");
                }
                if (data.ok === false || data.error) {
                    throw new Error(String(data.error || "The request could not be completed."));
                }
                if (data.running && data.job_id) {
                    if (Date.now() >= deadline) {
                        throw new Error("This job has expired. Check source health and audit before retrying.");
                    }
                    return new Promise(function (resolve) {
                        setTimeout(resolve, 1500);
                    }).then(function () {
                        return request("POST", {action: "status", job_id: data.job_id}, deadline);
                    });
                }
                return data;
            });
        }).catch(function (err) {
            if (timer) {
                clearTimeout(timer);
            }
            if (err && err.name === "AbortError") {
                throw new Error("The request timed out after 120 seconds. Reload the page and check splunkd health before retrying.");
            }
            throw err;
        });
    }

    function utf8Bytes(str) {
        if (!str) {
            return 0;
        }
        if (typeof TextEncoder === "function") {
            return new TextEncoder().encode(str).length;
        }
        return unescape(encodeURIComponent(str)).length;
    }

    function humanBytes(n) {
        if (n === null || n === undefined || isNaN(Number(n))) {
            return "unknown";
        }
        var value = Number(n);
        var units = ["B", "KB", "MB", "GB"];
        var idx = 0;
        while (value >= 1024 && idx < units.length - 1) {
            value /= 1024;
            idx += 1;
        }
        return (idx === 0 ? Math.round(value) : value.toFixed(1)) + " " + units[idx];
    }

    function pad2(n) {
        return n < 10 ? "0" + n : String(n);
    }

    function formatUtc(epochSeconds) {
        if (epochSeconds === null || epochSeconds === undefined || epochSeconds === "") {
            return "Never";
        }
        var num = Number(epochSeconds);
        if (!isFinite(num) || num <= 0) {
            return "Never";
        }
        var d = new Date(num * 1000);
        if (isNaN(d.getTime())) {
            return String(epochSeconds);
        }
        return d.getUTCFullYear() + "-" + pad2(d.getUTCMonth() + 1) + "-" + pad2(d.getUTCDate())
            + " " + pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes()) + " UTC";
    }

    function formatDurationAbs(secs) {
        var s = Math.max(0, Math.floor(secs));
        if (s < 60) {
            return "under 1 minute";
        }
        if (s < 3600) {
            var mins = Math.floor(s / 60);
            return mins + (mins === 1 ? " minute" : " minutes");
        }
        if (s < 86400) {
            var hrs = Math.floor(s / 3600);
            return hrs + (hrs === 1 ? " hour" : " hours");
        }
        var days = Math.floor(s / 86400);
        return days + (days === 1 ? " day" : " days");
    }

    function formatAge(epochSeconds) {
        var num = Number(epochSeconds);
        if (!isFinite(num) || num <= 0) {
            return "never";
        }
        var secs = Math.floor(Date.now() / 1000) - Math.floor(num);
        if (secs < 60) {
            return "just now";
        }
        return formatDurationAbs(secs) + " ago";
    }

    function formatNextRun(epochSeconds) {
        var num = Number(epochSeconds);
        if (!isFinite(num) || num <= 0) {
            return "";
        }
        var diff = Math.floor(num) - Math.floor(Date.now() / 1000);
        if (diff <= -60) {
            return "overdue by " + formatDurationAbs(-diff) + " (" + formatUtc(num) + ")";
        }
        if (diff <= 0) {
            return "due now (" + formatUtc(num) + ")";
        }
        return "in " + formatDurationAbs(diff) + " (" + formatUtc(num) + ")";
    }

    function formatInterval(minutes) {
        var m = Number(minutes);
        if (!isFinite(m) || m <= 0) {
            return "";
        }
        if (m % 1440 === 0) {
            var d = m / 1440;
            return "Every " + formatNum(d) + (d === 1 ? " day" : " days");
        }
        if (m % 60 === 0) {
            var h = m / 60;
            return "Every " + formatNum(h) + (h === 1 ? " hour" : " hours");
        }
        return "Every " + formatNum(m) + " min";
    }

    function formatNum(v) {
        if (v === null || v === undefined || v === "") {
            return "0";
        }
        var n = Number(v);
        if (!isFinite(n)) {
            return String(v);
        }
        return n.toLocaleString ? n.toLocaleString("en-US") : String(n);
    }

    function nowEpoch() {
        return Math.floor(Date.now() / 1000);
    }

    function normalizeTransport(val) {
        return (val && VALID_TRANSPORTS[val]) ? val : "file";
    }

    function isScheduledTransport(transport) {
        return !!SCHEDULED_TRANSPORTS[transport];
    }

    function hasControlChars(str) {
        return /[\x00-\x1f\x7f]/.test(str);
    }

    function isHttpsUrl(val) {
        if (!val || typeof val !== "string" || hasControlChars(val) || /\s/.test(val)) {
            return false;
        }
        var m = HTTPS_URL_RE.exec(val);
        if (!m) {
            return false;
        }
        var host = m[1];
        if (!host || host.indexOf("@") >= 0 || host.charAt(0) === "." || host.charAt(host.length - 1) === ".") {
            return false;
        }
        return true;
    }

    function isValidDotPath(val) {
        if (!val || typeof val !== "string" || hasControlChars(val) || /\s/.test(val)) {
            return false;
        }
        if (val.charAt(0) === "." || val.charAt(val.length - 1) === "." || val.indexOf("..") >= 0) {
            return false;
        }
        return true;
    }

    function isValidQueryParam(val) {
        if (!val || typeof val !== "string" || hasControlChars(val)) {
            return false;
        }
        return !/[\s?&=#\x27\x22]/.test(val);
    }

    function generatePushSecretHex() {
        var cryptoObj = (typeof window !== "undefined" && window.crypto) ? window.crypto
            : (typeof crypto !== "undefined" ? crypto : null);
        if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
            throw new Error("Secure random generator crypto.getRandomValues is unavailable in this browser.");
        }
        var bytes = new Uint8Array(32);
        cryptoObj.getRandomValues(bytes);
        var hex = "";
        for (var i = 0; i < bytes.length; i += 1) {
            hex += (bytes[i] < 16 ? "0" : "") + bytes[i].toString(16);
        }
        return hex;
    }

    function copyTextToClipboard(text) {
        if (!text) {
            return Promise.resolve(false);
        }
        var nav = typeof navigator !== "undefined" ? navigator : null;
        if (nav && nav.clipboard && typeof nav.clipboard.writeText === "function") {
            return Promise.resolve(nav.clipboard.writeText(text)).then(function () {
                return true;
            }).catch(function () {
                return false;
            });
        }
        if (typeof document.execCommand === "function") {
            try {
                var ta = document.createElement("textarea");
                ta.value = text;
                ta.setAttribute("readonly", "readonly");
                ta.style.position = "fixed";
                ta.style.opacity = "0";
                document.body.appendChild(ta);
                if (typeof ta.select === "function") {
                    ta.select();
                }
                var copied = document.execCommand("copy");
                if (ta.parentNode && typeof ta.parentNode.removeChild === "function") {
                    ta.parentNode.removeChild(ta);
                }
                return Promise.resolve(!!copied);
            } catch (e) {
                return Promise.resolve(false);
            }
        }
        return Promise.resolve(false);
    }

    function makeBatchId(sourceId) {
        var prefix = (sourceId && SLUG_RE.test(sourceId)) ? sourceId : "batch";
        var d = new Date();
        var stamp = d.getUTCFullYear()
            + pad2(d.getUTCMonth() + 1)
            + pad2(d.getUTCDate())
            + "T"
            + pad2(d.getUTCHours())
            + pad2(d.getUTCMinutes())
            + pad2(d.getUTCSeconds())
            + "Z";
        return prefix + "-" + stamp;
    }

    function isSourcePaused(src) {
        if (!src) {
            return false;
        }
        var cfg = src.config || {};
        var st = src.stats || {};
        if (src.paused === true || cfg.paused === true || st.paused === true) {
            return true;
        }
        if (cfg.enabled === false) {
            return true;
        }
        if (typeof st.health === "string" && st.health.toLowerCase() === "paused") {
            return true;
        }
        if (typeof st.status === "string" && st.status.toLowerCase() === "paused") {
            return true;
        }
        return false;
    }

    function resolveSourceHealth(src) {
        var st = (src && src.stats) ? src.stats : {};
        if (typeof st.health === "string") {
            var h = st.health.toLowerCase();
            if (HEALTH_META[h]) {
                return h;
            }
        }
        if (isSourcePaused(src)) {
            return "paused";
        }
        if (st.error) {
            return "error";
        }
        if (st.stale) {
            return "stale";
        }
        if (!st.last_success && !st.last_contact && !st.last_data) {
            return "waiting";
        }
        return "healthy";
    }

    function estimateLineCount(text) {
        if (!text) {
            return 0;
        }
        var lines = text.split(/\r?\n/);
        var count = 0;
        for (var i = 0; i < lines.length; i += 1) {
            if (lines[i].trim() !== "") {
                count += 1;
            }
        }
        return count;
    }

    function formatSampleValue(key, val) {
        if (val === null || val === undefined || val === "") {
            return "";
        }
        if (key === "observed_at" && typeof val === "number" && isFinite(val) && val > 0) {
            return formatUtc(val);
        }
        if (Array.isArray(val)) {
            return val.map(function (item) {
                if (item && typeof item === "object") {
                    return JSON.stringify(item);
                }
                return String(item);
            }).join(", ");
        }
        if (typeof val === "object") {
            return JSON.stringify(val);
        }
        return String(val);
    }

    function extractOptionalEvidence(record) {
        var entries = [];
        if (!record || typeof record !== "object") {
            return entries;
        }
        Object.keys(record).sort().forEach(function (k) {
            if (CORE_SAMPLE_KEY_SET[k]) {
                return;
            }
            var val = record[k];
            if (val === null || val === undefined || val === "") {
                return;
            }
            if (Array.isArray(val) && val.length === 0) {
                return;
            }
            if (k === "evidence" && val && typeof val === "object" && !Array.isArray(val)) {
                Object.keys(val).sort().forEach(function (ek) {
                    var ev = val[ek];
                    if (ev !== null && ev !== undefined && ev !== "") {
                        entries.push([ek, formatSampleValue(ek, ev)]);
                    }
                });
                return;
            }
            entries.push([k, formatSampleValue(k, val)]);
        });
        return entries;
    }

    // Panel notes follow the shared browser preference, including after a
    // refresh. Never put live feedback, controls or safety checks inside one.
    function panelNote(title, text) {
        var note = el("div", "rk-src-note rk-help-note");
        note.setAttribute("role", "note");
        note.appendChild(el("strong", null, title));
        note.appendChild(el("span", null, text));
        return note;
    }

    function makeStatusBox(kind, title, lines, role) {
        var box = el("div", "rk-status rk-status-live " + (kind || ""));
        if (role) {
            box.setAttribute("role", role);
        }
        if (title) {
            box.appendChild(el("b", null, title));
        }
        (lines || []).forEach(function (line) {
            if (line) {
                box.appendChild(el("span", null, line));
            }
        });
        return box;
    }

    function sampleColValue(rec, col) {
        if (!rec) {
            return "";
        }
        var v = rec[col.key];
        if ((v === null || v === undefined || v === "") && col.alt) {
            v = rec[col.alt];
        }
        return v;
    }

    function renderSampleTable(records, emptyMessage) {
        var list = Array.isArray(records) ? records : [];
        if (!list.length) {
            return el("div", "rk-src-empty", emptyMessage || "No sample normalized records are available.");
        }

        var visibleCols = CORE_SAMPLE_COLUMNS.filter(function (col) {
            if (ALWAYS_VISIBLE_SAMPLE_KEYS[col.key]) {
                return true;
            }
            for (var i = 0; i < list.length; i += 1) {
                var v = sampleColValue(list[i], col);
                if (v !== null && v !== undefined && v !== "" && !(Array.isArray(v) && v.length === 0)) {
                    return true;
                }
            }
            return false;
        });

        var hasOptional = false;
        var optionalByRow = list.map(function (rec) {
            var ev = extractOptionalEvidence(rec);
            if (ev.length) {
                hasOptional = true;
            }
            return ev;
        });

        var wrap = el("div", "rk-src-table-wrap rk-src-sample-wrap");
        var tbl = el("table", "rk-src-table rk-src-sample-table");
        var thead = el("thead");
        var headRow = el("tr");
        visibleCols.forEach(function (col) {
            var th = el("th", null, col.label);
            th.setAttribute("scope", "col");
            headRow.appendChild(th);
        });
        var evTh = el("th", null, "Optional evidence");
        evTh.setAttribute("scope", "col");
        headRow.appendChild(evTh);
        thead.appendChild(headRow);
        tbl.appendChild(thead);

        var tbody = el("tbody");
        list.forEach(function (rec, idx) {
            var tr = el("tr");
            visibleCols.forEach(function (col) {
                var rawVal = sampleColValue(rec, col);
                var formatted = formatSampleValue(col.key, rawVal);
                var cls = [];
                if (col.mono) {
                    cls.push("rk-mono");
                }
                if (col.wrap) {
                    cls.push("rk-src-wrap-cell");
                }
                var td = el("td", cls.join(" "), formatted);
                if (col.key === "observed_at" && rawVal) {
                    td.title = "Epoch " + String(rawVal);
                }
                tr.appendChild(td);
            });

            var evCell = el("td", "rk-src-wrap-cell");
            var evItems = optionalByRow[idx];
            if (evItems.length) {
                var chipList = el("div", "rk-src-ev-list");
                evItems.forEach(function (pair) {
                    var chip = el("span", "rk-src-ev-chip");
                    chip.appendChild(el("span", "rk-src-ev-k", pair[0]));
                    chip.appendChild(el("span", "rk-src-ev-v", pair[1]));
                    chipList.appendChild(chip);
                });
                evCell.appendChild(chipList);
            } else {
                evCell.appendChild(el("span", "rk-dim", hasOptional ? "None" : "None in sample"));
            }
            tr.appendChild(evCell);
            tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        return wrap;
    }

    var root = document.getElementById("riskability-sources-admin");
    if (!root) {
        return;
    }

    var state = {
        loaded: false,
        busy: false,
        revision: "",
        profiles: {},
        sources: [],
        audit: [],
        limits: { max_bytes: 0, max_records: 0, inbox_root: "" },
        editingSourceId: "",
        editingHasSecret: false,
        editingOriginalTransport: "",
        editingOriginalUrl: "",
        editingOriginalTokenUrl: "",
        editingOriginalAuthType: "",
        selectedSampleSourceId: "",
        stagedPreview: null,
        draftVersion: 0,
        previewInvalidated: false,
        loadedFileName: "",
        loadedFileBytes: 0,
        loadedFileText: null,
        restoreFocusId: null
    };

    var ui = {};
    var fieldInputs = {};
    var fieldErrors = {};
    var mappingRows = [];
    var identityRows = [];

    function inboxRoot() {
        var configured = state.limits && state.limits.inbox_root ? String(state.limits.inbox_root).trim() : "";
        return (configured || DEFAULT_INBOX_ROOT).replace(/\/+$/, "");
    }

    function directoryPathFor(sourceId) {
        var sid = (sourceId && String(sourceId).trim()) ? String(sourceId).trim() : "<source_id>";
        return inboxRoot() + "/" + sid + "/";
    }

    function allProfiles() {
        var out = {};
        var serverProfiles = state.profiles || {};
        var serverKeys = Object.keys(serverProfiles);
        if (serverKeys.length > 0) {
            serverKeys.forEach(function (k) {
                out[k] = serverProfiles[k];
            });
        } else {
            Object.keys(DEFAULT_PROFILES).forEach(function (k) {
                out[k] = DEFAULT_PROFILES[k];
            });
        }
        return out;
    }

    function profileLabel(id) {
        if (!id) {
            return "";
        }
        if (state.profiles && state.profiles[id]) {
            return state.profiles[id];
        }
        if (DEFAULT_PROFILES[id]) {
            return DEFAULT_PROFILES[id];
        }
        return id;
    }

    function findSource(sourceId) {
        for (var i = 0; i < state.sources.length; i += 1) {
            var cfg = state.sources[i] && state.sources[i].config;
            if (cfg && cfg.source_id === sourceId) {
                return state.sources[i];
            }
        }
        return null;
    }

    function setLiveNotice(kind, title, lines) {
        if (!ui.liveNotice) {
            return;
        }
        ui.liveNotice.textContent = "";
        if (!title && (!lines || !lines.length)) {
            return;
        }
        ui.liveNotice.appendChild(makeStatusBox(kind, title, lines));
    }

    function setFatalError(title, message) {
        if (!ui.globalError) {
            return;
        }
        ui.globalError.textContent = "";
        if (!title) {
            return;
        }
        var box = makeStatusBox("rk-bad", title, [message], "alert");
        var retryBtn = el("button", "rk-src-btn", "Retry loading");
        retryBtn.type = "button";
        retryBtn.id = "rk-src-retry";
        retryBtn.style.marginTop = "8px";
        retryBtn.addEventListener("click", function () {
            refreshData(true);
        });
        box.appendChild(retryBtn);
        ui.globalError.appendChild(box);
    }

    function clearFieldErrors() {
        Object.keys(fieldErrors).forEach(function (k) {
            fieldErrors[k].textContent = "";
        });
        Object.keys(fieldInputs).forEach(function (k) {
            fieldInputs[k].removeAttribute("aria-invalid");
        });
        if (ui.validationSummary) {
            ui.validationSummary.textContent = "";
        }
    }

    function showValidationErrors(errors) {
        clearFieldErrors();
        if (!errors.length) {
            return;
        }
        var box = el("div", "rk-status rk-status-live rk-bad");
        box.setAttribute("role", "alert");
        box.appendChild(el("b", null, "Fix the highlighted fields before running preview"));
        var ul = el("ul");
        errors.forEach(function (err) {
            ul.appendChild(el("li", null, err.message));
            if (err.field && fieldErrors[err.field]) {
                fieldErrors[err.field].textContent = err.message;
            }
            if (err.field && fieldInputs[err.field]) {
                fieldInputs[err.field].setAttribute("aria-invalid", "true");
            }
        });
        box.appendChild(ul);
        ui.validationSummary.appendChild(box);

        var firstTarget = null;
        for (var i = 0; i < errors.length; i += 1) {
            if (errors[i].element && typeof errors[i].element.focus === "function") {
                firstTarget = errors[i].element;
                break;
            }
            if (errors[i].field && fieldInputs[errors[i].field]) {
                firstTarget = fieldInputs[errors[i].field];
                break;
            }
        }
        if (firstTarget) {
            firstTarget.focus();
        }
    }

    function invalidatePreview() {
        state.draftVersion += 1;
        if (state.stagedPreview) {
            state.stagedPreview = null;
            state.previewInvalidated = true;
            renderPreviewRegion();
        }
    }

    function currentBatchText() {
        if (state.loadedFileText !== null) {
            return state.loadedFileText;
        }
        return fieldInputs.data ? fieldInputs.data.value : "";
    }

    function updateDataMeter() {
        if (!ui.dataMeter) {
            return;
        }
        var text = currentBatchText();
        var bytes = state.loadedFileText !== null ? state.loadedFileBytes : utf8Bytes(text);
        var lines = estimateLineCount(text);
        var maxBytes = state.limits && state.limits.max_bytes ? Number(state.limits.max_bytes) : 0;
        var maxRecords = state.limits && state.limits.max_records ? Number(state.limits.max_records) : 0;
        var overBytes = maxBytes > 0 && bytes > maxBytes;

        ui.dataMeter.textContent = "";
        ui.dataMeter.className = "rk-src-meter" + (overBytes ? " is-over" : "");

        var leftText = "Current size " + humanBytes(bytes) + " across " + formatNum(lines) + " non-empty lines";
        if (overBytes) {
            leftText += " (exceeds " + humanBytes(maxBytes) + " limit)";
        }
        ui.dataMeter.appendChild(el("span", null, leftText));

        var limitParts = [];
        if (maxBytes > 0) {
            limitParts.push("Max payload " + humanBytes(maxBytes));
        }
        if (maxRecords > 0) {
            limitParts.push("Max records " + formatNum(maxRecords));
        }
        if (limitParts.length) {
            ui.dataMeter.appendChild(el("span", null, limitParts.join(" / ")));
        }

        if (ui.detectedCountHint) {
            ui.detectedCountHint.textContent = "Detected " + formatNum(lines) + " non-empty lines in current input.";
        }
    }

    function updateObservedHint() {
        if (!ui.observedHint || !fieldInputs.observed_at) {
            return;
        }
        var raw = fieldInputs.observed_at.value.trim();
        var num = Number(raw);
        if (raw && isFinite(num) && num > 0) {
            ui.observedHint.textContent = "UTC time " + formatUtc(num) + ".";
        } else {
            ui.observedHint.textContent = "Enter Unix epoch seconds or click Use current time.";
        }
    }

    function isEditingSameSource(expectedTransport) {
        if (!state.editingSourceId || !fieldInputs.source_id) {
            return false;
        }
        if (fieldInputs.source_id.value.trim() !== state.editingSourceId) {
            return false;
        }
        if (expectedTransport && state.editingOriginalTransport !== expectedTransport) {
            return false;
        }
        return true;
    }

    function apiEndpointChanged() {
        if (!isEditingSameSource("api")) {
            return false;
        }
        var curUrl = fieldInputs.url ? fieldInputs.url.value.trim() : "";
        if (curUrl !== state.editingOriginalUrl) {
            return true;
        }
        var auth = fieldInputs.auth_type ? fieldInputs.auth_type.value : "none";
        if (auth === "oauth2") {
            var curTokUrl = fieldInputs.token_url ? fieldInputs.token_url.value.trim() : "";
            if (curTokUrl !== state.editingOriginalTokenUrl) {
                return true;
            }
        }
        return false;
    }

    function apiAuthChanged() {
        if (!isEditingSameSource("api")) {
            return false;
        }
        var auth = fieldInputs.auth_type ? fieldInputs.auth_type.value : "none";
        var original = findSource(state.editingSourceId);
        var cfg = original && original.config;
        if (cfg && auth === "oauth2" && fieldInputs.scope_oauth.value.trim() !== (cfg.scope_oauth || "")) {
            return true;
        }
        if (cfg && ["basic", "oauth2", "tenable", "header"].indexOf(auth) >= 0 &&
                fieldInputs.username.value.trim() !== (cfg.username || "")) {
            return true;
        }
        return auth !== state.editingOriginalAuthType;
    }

    function canRetainApiSecret() {
        return isEditingSameSource("api") && state.editingHasSecret && !apiEndpointChanged() && !apiAuthChanged();
    }

    function canRetainPushSecret() {
        return isEditingSameSource("push") && state.editingHasSecret;
    }

    function updateSecretStatus() {
        if (ui.apiSecretStatus) {
            var auth = fieldInputs.auth_type ? fieldInputs.auth_type.value : "none";
            if (auth === "none") {
                ui.apiSecretStatus.textContent = "";
                ui.apiSecretStatus.className = "rk-src-secret-status";
            } else if (canRetainApiSecret()) {
                ui.apiSecretStatus.textContent = "Stored credential on file for this endpoint. Leave blank to retain it, or enter a new secret to rotate.";
                ui.apiSecretStatus.className = "rk-src-secret-status is-stored";
            } else if (isEditingSameSource("api") && state.editingHasSecret && apiEndpointChanged()) {
                ui.apiSecretStatus.textContent = "Endpoint changed. Re-enter the credential to authenticate against the updated endpoint.";
                ui.apiSecretStatus.className = "rk-src-secret-status is-warn";
            } else if (isEditingSameSource("api") && state.editingHasSecret && apiAuthChanged()) {
                ui.apiSecretStatus.textContent = "Authentication settings changed. Enter the credential for the new settings.";
                ui.apiSecretStatus.className = "rk-src-secret-status is-warn";
            } else {
                ui.apiSecretStatus.textContent = "Submitted outside stored configuration and never shown again after apply.";
                ui.apiSecretStatus.className = "rk-src-secret-status";
            }
            if (ui.apiSecretReqMark) {
                ui.apiSecretReqMark.hidden = (auth === "none") || canRetainApiSecret();
            }
        }

        if (ui.pushSecretStatus) {
            if (canRetainPushSecret()) {
                ui.pushSecretStatus.textContent = "Push token is stored on the server. Leave blank to keep the current token, or generate or enter a new token to rotate via preview.";
                ui.pushSecretStatus.className = "rk-src-secret-status is-stored";
            } else {
                ui.pushSecretStatus.textContent = "Generate a random 32-byte hex token and copy it before applying. Stored outside configuration and never shown again after apply.";
                ui.pushSecretStatus.className = "rk-src-secret-status";
            }
            if (ui.pushSecretReqMark) {
                ui.pushSecretReqMark.hidden = canRetainPushSecret();
            }
        }

        if (ui.pushCopyBtn && fieldInputs.push_secret) {
            ui.pushCopyBtn.disabled = !fieldInputs.push_secret.value.trim();
        }
    }

    function updateDirectoryGuide() {
        var sid = fieldInputs.source_id ? fieldInputs.source_id.value.trim() : "";
        var pathText = directoryPathFor(sid);
        if (ui.dirPathValue) {
            ui.dirPathValue.textContent = pathText;
        }
        if (ui.dirManifestExample) {
            var exampleId = (sid && SLUG_RE.test(sid)) ? sid : "my-dropbox";
            var manifestSample = {
                file: "inventory.csv",
                sha256: "<64 hex characters computed from inventory.csv>",
                format: "csv",
                mode: "snapshot",
                batch_id: exampleId + "-20261215T200000Z",
                sequence: 1,
                observed_at: nowEpoch(),
                complete: true,
                expected_count: 250
            };
            ui.dirManifestExample.textContent = JSON.stringify(manifestSample, null, 2);
        }
    }

    function updatePushGuide() {
        if (!ui.pushPayloadExample) {
            return;
        }
        var sid = fieldInputs.source_id ? fieldInputs.source_id.value.trim() : "";
        var exampleId = (sid && SLUG_RE.test(sid)) ? sid : "my-push-source";
        var pushSample = {
            source_id: exampleId,
            token: "<copied-source-push-token>",
            batch: {
                mode: "delta",
                batch_id: exampleId + "-20261215T200000Z",
                sequence: 1,
                observed_at: nowEpoch(),
                format: "json",
                data: "[{\"kind\":\"software\",\"device_id\":\"dev-1\",\"name\":\"openssl\",\"version\":\"3.0.12\"}]"
            }
        };
        ui.pushPayloadExample.textContent = JSON.stringify(pushSample, null, 2);
    }

    function syncRemovalFuseVisibility() {
        var transport = normalizeTransport(fieldInputs.transport ? fieldInputs.transport.value : "file");
        var apiSnap = !!(fieldInputs.snapshot && fieldInputs.snapshot.checked);
        var showFuse = (transport === "directory" || transport === "push" || (transport === "api" && apiSnap));
        if (ui.removalFuseGroup) {
            ui.removalFuseGroup.hidden = !showFuse;
        }
    }

    function syncApiVisibility() {
        var auth = fieldInputs.auth_type ? fieldInputs.auth_type.value : "none";
        var pag = fieldInputs.pagination ? fieldInputs.pagination.value : "auto";
        if (ui.apiHelp) {
            var profile = fieldInputs.profile.value;
            var details = {
                defender: "Use SoftwareInventoryByMachine with OAuth client credentials. Complete file exports can also be delivered through a monitored directory.",
                intune: "Use managedDevices for assets or detectedApps with fully expanded managedDevices for software. Use the sender for AppInvRawData exports.",
                sccm: "Use AdminService OData. Map the returned device and product fields for your site.",
                servicenow: "Use the Table API with durable reference IDs. Include the installed_on field for software.",
                crowdstrike: "Use a Falcon Discover combined endpoint that returns full host or application records.",
                tanium: "Use the Asset REST inventory reader with the session header and automatic pagination.",
                tenable: "Use a synchronous JSON endpoint. Deliver bulk exports through a monitored directory or push.",
                qualys: "Use the Qualys gateway ending in /rest/2.0/search/am/asset with automatic pagination and a blank records path. Select Basic to exchange a username and password for a JWT at /auth or supply a bearer token. CSAM uses read-only POST searches.",
                osquery: "For osquery use a Splunk index, monitored directory or push. Use the generic profile for a JSON inventory service."
            };
            ui.apiHelp.textContent = details[profile] || (profile.indexOf("cim_") === 0
                ? "Choose Splunk index to read extracted CIM fields."
                : "Select the response format and pagination supported by the inventory service. Generic snapshots require a server count or an explicit completion flag.");
        }
        var copy = API_AUTH_COPY[auth] || API_AUTH_COPY.none;
        var needUser = (auth === "basic" || auth === "oauth2" || auth === "header" || auth === "tenable");
        var isOAuth = (auth === "oauth2");
        var needSecret = (auth !== "none");

        if (ui.apiUsernameWrap) {
            ui.apiUsernameWrap.hidden = !needUser;
        }
        if (ui.apiUsernameLabelText) {
            ui.apiUsernameLabelText.textContent = copy.userLabel;
        }
        if (fieldInputs.username) {
            fieldInputs.username.placeholder = copy.userPlaceholder;
        }
        if (ui.apiUsernameHelp) {
            ui.apiUsernameHelp.textContent = copy.userHelp;
        }
        if (ui.apiTokenUrlWrap) {
            ui.apiTokenUrlWrap.hidden = !isOAuth;
        }
        if (ui.apiScopeOAuthWrap) {
            ui.apiScopeOAuthWrap.hidden = !isOAuth;
        }
        if (ui.apiSecretWrap) {
            ui.apiSecretWrap.hidden = !needSecret;
        }
        if (ui.apiSecretLabelText) {
            ui.apiSecretLabelText.textContent = copy.secretLabel;
        }

        if (ui.apiPageSizeWrap) {
            ui.apiPageSizeWrap.hidden = (pag === "none");
        }
        if (ui.apiCursorFieldWrap) {
            ui.apiCursorFieldWrap.hidden = (pag !== "cursor");
        }
        if (ui.apiCursorParamWrap) {
            ui.apiCursorParamWrap.hidden = (pag !== "cursor");
        }
        if (ui.apiOffsetParamWrap) {
            ui.apiOffsetParamWrap.hidden = (pag !== "offset");
        }
        if (ui.apiPageParamWrap) {
            ui.apiPageParamWrap.hidden = (pag !== "page");
        }
        if (ui.apiSnapshotNote) {
            ui.apiSnapshotNote.hidden = !(fieldInputs.snapshot && fieldInputs.snapshot.checked);
        }

        syncRemovalFuseVisibility();
        updateSecretStatus();
    }

    function syncProfileExample() {
        var id = fieldInputs.profile.value;
        var example = Object.prototype.hasOwnProperty.call(PROFILE_EXAMPLES, id)
            ? PROFILE_EXAMPLES[id]
            : "Compare the source fields with the sample records in Preview impact. Use Field mapping to supply any missing fields.";
        if (id.indexOf("cim_") === 0) {
            example += " This profile reads existing fields without the CIM add-on or model acceleration.";
            if (id === "cim_network") {
                example += " For Routes, configure Firewall data source separately.";
            }
        }
        if (ui.profileExample.textContent !== example) {
            ui.profileExample.textContent = example;
        }
    }

    function syncTransportVisibility() {
        var transport = normalizeTransport(fieldInputs.transport ? fieldInputs.transport.value : "file");
        if (ui.indexGroup) {
            ui.indexGroup.hidden = (transport !== "index");
        }
        if (ui.fileGroup) {
            ui.fileGroup.hidden = (transport !== "file");
        }
        if (ui.apiGroup) {
            ui.apiGroup.hidden = (transport !== "api");
        }
        if (ui.directoryGroup) {
            ui.directoryGroup.hidden = (transport !== "directory");
        }
        if (ui.pushGroup) {
            ui.pushGroup.hidden = (transport !== "push");
        }
        if (ui.scheduleGroup) {
            ui.scheduleGroup.hidden = !isScheduledTransport(transport);
        }
        if (ui.batchMetaGroup) {
            ui.batchMetaGroup.hidden = (transport === "directory" || transport === "push");
        }
        syncProfileExample();
        syncFileModeVisibility();
        syncApiVisibility();
        syncRemovalFuseVisibility();
        updateSecretStatus();
        updateDirectoryGuide();
        updatePushGuide();
    }

    function syncFileModeVisibility() {
        var transport = normalizeTransport(fieldInputs.transport ? fieldInputs.transport.value : "file");
        var mode = fieldInputs.mode ? fieldInputs.mode.value : "delta";
        var isFile = transport === "file";
        var isSnapshot = isFile && mode === "snapshot";
        var isHeartbeat = isFile && mode === "heartbeat";

        if (ui.snapshotBox) {
            ui.snapshotBox.hidden = !isSnapshot;
        }
        if (ui.heartbeatNote) {
            ui.heartbeatNote.hidden = !isHeartbeat;
        }
        if (ui.expectedCountRow) {
            var completeChecked = !!(fieldInputs.complete && fieldInputs.complete.checked);
            ui.expectedCountRow.hidden = !isSnapshot;
            if (ui.expectedReqMark) {
                ui.expectedReqMark.hidden = !completeChecked;
            }
        }
    }

    function syncProfileOptions() {
        var sel = fieldInputs.profile;
        if (!sel) {
            return;
        }
        var current = sel.value || "generic";
        var profiles = allProfiles();
        var keys = Object.keys(profiles);
        if (current && !profiles[current]) {
            keys.push(current);
        }
        sel.textContent = "";
        keys.forEach(function (pid) {
            var opt = el("option", null, profiles[pid] ? (profiles[pid] + " (" + pid + ")") : pid);
            opt.value = pid;
            sel.appendChild(opt);
        });
        sel.value = current;
    }

    function renderKvRows(kind) {
        var rows = kind === "mapping" ? mappingRows : identityRows;
        var host = kind === "mapping" ? ui.mappingList : ui.identityList;
        if (!host) {
            return;
        }
        host.textContent = "";
        if (!rows.length) {
            host.appendChild(el("div", "rk-src-kv-empty",
                kind === "mapping"
                    ? "No custom field overrides added. Profile defaults will be used."
                    : "No identity crosswalk entries added. Native device IDs stay scoped to this source."));
            return;
        }

        var head = el("div", "rk-src-kv-head");
        head.appendChild(el("span", null, kind === "mapping" ? "Canonical field" : "Native device ID"));
        head.appendChild(el("span", null, kind === "mapping" ? "Source field or =literal" : "Shared Riskability asset alias"));
        head.appendChild(el("span", "rk-sr-only", "Remove"));
        host.appendChild(head);

        rows.forEach(function (entry, idx) {
            var row = el("div", "rk-src-kv-row");
            var keyInput = el("input", "rk-src-input");
            keyInput.type = "text";
            keyInput.value = entry.key;
            keyInput.placeholder = kind === "mapping" ? "e.g. device_id" : "e.g. defender-dev-104";
            keyInput.setAttribute("aria-label", (kind === "mapping" ? "Canonical field row " : "Native device ID row ") + (idx + 1));
            if (kind === "mapping") {
                keyInput.setAttribute("list", "rk-src-canonical-fields");
            }
            keyInput.addEventListener("input", function () {
                entry.key = keyInput.value;
                invalidatePreview();
            });

            var valInput = el("input", "rk-src-input");
            valInput.type = "text";
            valInput.value = entry.value;
            valInput.placeholder = kind === "mapping" ? "e.g. DeviceId or =software" : "e.g. asset-win-01";
            valInput.setAttribute("aria-label", (kind === "mapping" ? "Source field or literal row " : "Shared asset alias row ") + (idx + 1));
            valInput.addEventListener("input", function () {
                entry.value = valInput.value;
                invalidatePreview();
            });

            var rmBtn = el("button", "rk-src-btn rk-src-btn-sm", "Remove");
            rmBtn.type = "button";
            rmBtn.setAttribute("aria-label", "Remove " + (kind === "mapping" ? "mapping" : "crosswalk") + " row " + (idx + 1));
            rmBtn.addEventListener("click", function () {
                rows.splice(idx, 1);
                renderKvRows(kind);
                invalidatePreview();
            });

            entry._keyEl = keyInput;
            entry._valEl = valInput;
            row.appendChild(keyInput);
            row.appendChild(valInput);
            row.appendChild(rmBtn);
            host.appendChild(row);
        });
    }

    function setKvFromObject(kind, obj) {
        var target = [];
        if (obj && typeof obj === "object") {
            Object.keys(obj).sort().forEach(function (k) {
                target.push({ key: String(k), value: obj[k] === null || obj[k] === undefined ? "" : String(obj[k]) });
            });
        }
        if (kind === "mapping") {
            mappingRows = target;
        } else {
            identityRows = target;
        }
        renderKvRows(kind);
    }

    function clearLoadedFile() {
        state.loadedFileName = "";
        state.loadedFileBytes = 0;
        state.loadedFileText = null;
        if (ui.fileInput) {
            ui.fileInput.value = "";
        }
        if (ui.fileMeta) {
            ui.fileMeta.textContent = "No file selected.";
        }
        if (ui.clearFileBtn) {
            ui.clearFileBtn.hidden = true;
        }
        if (fieldInputs.data) {
            fieldInputs.data.disabled = false;
            fieldInputs.data.placeholder = "Paste CSV, JSON, or NDJSON export rows here, or select a file above.";
        }
        updateDataMeter();
    }

    function clearSecretInputs() {
        if (fieldInputs.api_secret) {
            fieldInputs.api_secret.value = "";
        }
        if (fieldInputs.push_secret) {
            fieldInputs.push_secret.value = "";
            fieldInputs.push_secret.type = "password";
        }
        if (ui.pushToggleVisBtn) {
            ui.pushToggleVisBtn.textContent = "Show";
            ui.pushToggleVisBtn.setAttribute("aria-pressed", "false");
        }
        if (ui.pushCopyStatus) {
            ui.pushCopyStatus.textContent = "";
        }
        updateSecretStatus();
    }

    function handleFileSelected(file) {
        clearFieldErrors();
        invalidatePreview();
        if (!file) {
            clearLoadedFile();
            return;
        }
        var maxBytes = state.limits && state.limits.max_bytes ? Number(state.limits.max_bytes) : 0;
        if (maxBytes > 0 && file.size > maxBytes) {
            clearLoadedFile();
            showValidationErrors([{
                field: "data",
                message: "Selected file " + file.name + " (" + humanBytes(file.size) + ") exceeds the server limit of " + humanBytes(maxBytes) + "."
            }]);
            return;
        }
        if (typeof FileReader !== "function") {
            showValidationErrors([{
                field: "data",
                message: "This browser does not support reading local files. Paste the export content directly below."
            }]);
            return;
        }
        var reader = new FileReader();
        reader.onload = function () {
            var text = typeof reader.result === "string" ? reader.result : "";
            state.loadedFileName = file.name;
            state.loadedFileBytes = file.size || utf8Bytes(text);
            if (text.length <= INLINE_FILE_EDIT_LIMIT) {
                state.loadedFileText = null;
                fieldInputs.data.disabled = false;
                fieldInputs.data.value = text;
                ui.fileMeta.textContent = "Loaded " + file.name + " (" + humanBytes(state.loadedFileBytes) + ") into the export box.";
            } else {
                state.loadedFileText = text;
                fieldInputs.data.value = "";
                fieldInputs.data.disabled = true;
                fieldInputs.data.placeholder = "Large file loaded in memory. Clear the selected file to paste text instead.";
                ui.fileMeta.textContent = "Loaded large file " + file.name + " (" + humanBytes(state.loadedFileBytes) + ") ready for preview.";
            }
            ui.clearFileBtn.hidden = false;
            updateDataMeter();
        };
        reader.onerror = function () {
            clearLoadedFile();
            showValidationErrors([{
                field: "data",
                message: "The selected file could not be read. Check file permissions or paste the content directly."
            }]);
        };
        reader.readAsText(file);
    }

    function resetFormToNew() {
        state.editingSourceId = "";
        state.editingHasSecret = false;
        state.editingOriginalTransport = "";
        state.editingOriginalUrl = "";
        state.editingOriginalTokenUrl = "";
        state.editingOriginalAuthType = "";
        state.stagedPreview = null;
        state.previewInvalidated = false;
        clearFieldErrors();
        clearLoadedFile();
        clearSecretInputs();

        fieldInputs.source_id.value = "";
        fieldInputs.label.value = "";
        syncProfileOptions();
        fieldInputs.profile.value = "generic";
        fieldInputs.scope.value = "default";
        fieldInputs.priority.value = "50";
        fieldInputs.stale_hours.value = "48";
        fieldInputs.transport.value = "file";
        fieldInputs.interval_minutes.value = "60";
        fieldInputs.max_removal_percent.value = "20";

        fieldInputs.index.value = "";
        fieldInputs.sourcetype.value = "";
        fieldInputs.lookback_days.value = "7";
        fieldInputs.reconcile.checked = false;

        fieldInputs.url.value = "";
        fieldInputs.auth_type.value = "none";
        fieldInputs.username.value = "";
        fieldInputs.token_url.value = "";
        fieldInputs.scope_oauth.value = "";
        fieldInputs.pagination.value = "auto";
        fieldInputs.records_path.value = "";
        fieldInputs.page_size.value = "100";
        fieldInputs.cursor_field.value = "";
        fieldInputs.cursor_param.value = "cursor";
        fieldInputs.offset_param.value = "offset";
        fieldInputs.page_param.value = "page";
        fieldInputs.snapshot.checked = false;

        fieldInputs.mode.value = "delta";
        fieldInputs.format.value = "auto";
        fieldInputs.batch_id.value = makeBatchId("source");
        fieldInputs.sequence.value = "1";
        fieldInputs.observed_at.value = String(nowEpoch());
        fieldInputs.complete.checked = false;
        fieldInputs.expected_count.value = "";
        fieldInputs.data.value = "";

        setKvFromObject("mapping", {});
        setKvFromObject("identities", {});

        updateDraftHeader();
        syncTransportVisibility();
        updateObservedHint();
        updateDataMeter();
        renderSourcesRegion();
        renderPreviewRegion();
    }

    function loadSourceIntoForm(src, opts) {
        if (!src || !src.config) {
            return;
        }
        var cfg = src.config;
        var st = src.stats || {};
        var options = opts || {};
        var transport = normalizeTransport(cfg.transport);

        state.editingSourceId = cfg.source_id || "";
        state.editingHasSecret = cfg.has_secret === true;
        state.editingOriginalTransport = transport;
        state.editingOriginalUrl = cfg.url || "";
        state.editingOriginalTokenUrl = cfg.token_url || "";
        state.editingOriginalAuthType = cfg.auth_type || "none";
        state.stagedPreview = null;
        state.previewInvalidated = false;
        clearFieldErrors();
        clearLoadedFile();
        clearSecretInputs();

        fieldInputs.source_id.value = cfg.source_id || "";
        fieldInputs.label.value = cfg.label || "";
        syncProfileOptions();
        if (cfg.profile) {
            var found = false;
            for (var i = 0; i < fieldInputs.profile.options.length; i += 1) {
                if (fieldInputs.profile.options[i].value === cfg.profile) {
                    found = true;
                    break;
                }
            }
            if (!found) {
                var extra = el("option", null, cfg.profile);
                extra.value = cfg.profile;
                fieldInputs.profile.appendChild(extra);
            }
            fieldInputs.profile.value = cfg.profile;
        }
        fieldInputs.scope.value = cfg.scope || "default";
        fieldInputs.priority.value = cfg.priority !== undefined && cfg.priority !== null ? String(cfg.priority) : "50";
        fieldInputs.stale_hours.value = cfg.stale_hours !== undefined && cfg.stale_hours !== null ? String(cfg.stale_hours) : "48";
        fieldInputs.transport.value = transport;
        fieldInputs.interval_minutes.value = cfg.interval_minutes !== undefined && cfg.interval_minutes !== null ? String(cfg.interval_minutes) : "60";
        fieldInputs.max_removal_percent.value = cfg.max_removal_percent !== undefined && cfg.max_removal_percent !== null ? String(cfg.max_removal_percent) : "20";

        fieldInputs.index.value = cfg.index || "";
        fieldInputs.sourcetype.value = cfg.sourcetype || "";
        fieldInputs.lookback_days.value = cfg.lookback_days !== undefined && cfg.lookback_days !== null ? String(cfg.lookback_days) : "7";
        fieldInputs.reconcile.checked = !!options.reconcile;

        fieldInputs.url.value = cfg.url || "";
        fieldInputs.auth_type.value = API_AUTH_TYPES.indexOf(cfg.auth_type) >= 0 ? cfg.auth_type : "none";
        fieldInputs.username.value = cfg.username || "";
        fieldInputs.token_url.value = cfg.token_url || "";
        fieldInputs.scope_oauth.value = cfg.scope_oauth || "";
        fieldInputs.pagination.value = API_PAGINATIONS.indexOf(cfg.pagination) >= 0 ? cfg.pagination : "auto";
        fieldInputs.records_path.value = cfg.records_path || "";
        fieldInputs.page_size.value = cfg.page_size !== undefined && cfg.page_size !== null ? String(cfg.page_size) : "100";
        fieldInputs.cursor_field.value = cfg.cursor_field || "";
        fieldInputs.cursor_param.value = cfg.cursor_param !== undefined && cfg.cursor_param !== null ? String(cfg.cursor_param) : "cursor";
        fieldInputs.offset_param.value = cfg.offset_param !== undefined && cfg.offset_param !== null ? String(cfg.offset_param) : "offset";
        fieldInputs.page_param.value = cfg.page_param !== undefined && cfg.page_param !== null ? String(cfg.page_param) : "page";
        fieldInputs.snapshot.checked = cfg.snapshot === true;

        fieldInputs.mode.value = "delta";
        fieldInputs.format.value = "auto";
        fieldInputs.batch_id.value = makeBatchId(cfg.source_id || "source");
        var prevSeq = Number(st.sequence);
        fieldInputs.sequence.value = String((isFinite(prevSeq) && prevSeq >= 0) ? (Math.floor(prevSeq) + 1) : 1);
        fieldInputs.observed_at.value = String(nowEpoch());
        fieldInputs.complete.checked = false;
        fieldInputs.expected_count.value = "";
        fieldInputs.data.value = "";

        setKvFromObject("mapping", cfg.mapping || {});
        setKvFromObject("identities", cfg.identities || {});

        updateDraftHeader();
        syncTransportVisibility();
        updateObservedHint();
        updateDataMeter();
        renderSourcesRegion();
        renderPreviewRegion();
    }

    function updateDraftHeader() {
        if (!ui.editorTitle || !ui.editorSubtitle) {
            return;
        }
        if (state.editingSourceId) {
            var existing = findSource(state.editingSourceId);
            ui.editorTitle.textContent = "Configure source " + state.editingSourceId;
            ui.editorSubtitle.textContent = (existing && isSourcePaused(existing))
                ? "This source is currently paused. Resume it before importing a new batch. Use a new source ID to change profile, scope, transport, index, or sourcetype."
                : "Editing an existing source. Unsaved changes stay in this form across refreshes. Use a new source ID to change profile, scope, transport, index, or sourcetype.";
        } else {
            ui.editorTitle.textContent = "Add or configure a data source";
            ui.editorSubtitle.textContent = "";
        }
    }

    function parseBulkCrosswalk(rawText) {
        var lines = String(rawText || "").split(/\r?\n/);
        var added = 0;
        var existing = {};
        identityRows.forEach(function (r) {
            if (r.key.trim()) {
                existing[r.key.trim()] = r;
            }
        });
        lines.forEach(function (line) {
            var trimmed = line.trim();
            if (!trimmed || trimmed.charAt(0) === "#") {
                return;
            }
            var parts = null;
            if (trimmed.indexOf("=") >= 0) {
                var eq = trimmed.indexOf("=");
                parts = [trimmed.slice(0, eq), trimmed.slice(eq + 1)];
            } else if (trimmed.indexOf(",") >= 0) {
                var comma = trimmed.indexOf(",");
                parts = [trimmed.slice(0, comma), trimmed.slice(comma + 1)];
            } else if (trimmed.indexOf("\t") >= 0) {
                var tab = trimmed.indexOf("\t");
                parts = [trimmed.slice(0, tab), trimmed.slice(tab + 1)];
            }
            if (!parts) {
                return;
            }
            var k = parts[0].trim();
            var v = parts[1].trim();
            if (!k || !v) {
                return;
            }
            if (existing[k]) {
                existing[k].value = v;
            } else {
                var row = { key: k, value: v };
                identityRows.push(row);
                existing[k] = row;
            }
            added += 1;
        });
        renderKvRows("identities");
        invalidatePreview();
        return added;
    }

    function collectAndValidatePayload() {
        var errors = [];
        var sourceId = fieldInputs.source_id.value.trim();
        var label = fieldInputs.label.value.trim();
        var profile = fieldInputs.profile.value.trim();
        var scope = fieldInputs.scope.value.trim();
        var priorityRaw = fieldInputs.priority.value.trim();
        var priorityNum = Number(priorityRaw);
        var staleRaw = fieldInputs.stale_hours.value.trim();
        var staleHoursNum = Number(staleRaw);
        var transport = normalizeTransport(fieldInputs.transport.value);

        var intervalRaw = fieldInputs.interval_minutes.value.trim();
        var intervalNum = Number(intervalRaw);
        var maxRemovalRaw = fieldInputs.max_removal_percent.value.trim();
        var maxRemovalNum = Number(maxRemovalRaw);

        var indexName = fieldInputs.index.value.trim();
        var sourcetype = fieldInputs.sourcetype.value.trim();
        var lookbackRaw = fieldInputs.lookback_days.value.trim();
        var lookbackNum = Number(lookbackRaw);

        var apiUrl = fieldInputs.url.value.trim();
        var authType = fieldInputs.auth_type.value;
        var apiUsername = fieldInputs.username.value.trim();
        var apiTokenUrl = fieldInputs.token_url.value.trim();
        var apiScopeOauth = fieldInputs.scope_oauth.value.trim();
        var apiSecret = fieldInputs.api_secret.value;
        var pagination = fieldInputs.pagination.value;
        var recordsPath = fieldInputs.records_path.value.trim();
        var pageSizeRaw = fieldInputs.page_size.value.trim();
        var pageSizeNum = Number(pageSizeRaw);
        var cursorField = fieldInputs.cursor_field.value.trim();
        var cursorParam = fieldInputs.cursor_param.value.trim();
        var offsetParam = fieldInputs.offset_param.value.trim();
        var pageParam = fieldInputs.page_param.value.trim();
        var apiSnapshot = !!(fieldInputs.snapshot && fieldInputs.snapshot.checked);

        var pushSecret = fieldInputs.push_secret.value.trim();

        if (!sourceId || !SLUG_RE.test(sourceId)) {
            errors.push({
                field: "source_id",
                message: "Source ID must be a slug starting with a letter or digit using letters, digits, dots, hyphens, or underscores."
            });
        } else if (sourceId.toLowerCase() === "native-swinv") {
            errors.push({
                field: "source_id",
                message: "The source ID native-swinv is reserved for automatic swinv collection."
            });
        }
        if (!label) {
            errors.push({
                field: "label",
                message: "Display label is required."
            });
        }
        if (!profile) {
            errors.push({
                field: "profile",
                message: "Select a source profile."
            });
        }
        if (!scope || !SLUG_RE.test(scope)) {
            errors.push({
                field: "scope",
                message: "Scope must be a slug starting with a letter or digit using letters, digits, dots, hyphens, or underscores."
            });
        }
        if (!priorityRaw || !Number.isInteger(priorityNum) || priorityNum < 1 || priorityNum > 100) {
            errors.push({
                field: "priority",
                message: "Priority must be a whole number from 1 to 100."
            });
        }
        if (!staleRaw || !Number.isInteger(staleHoursNum) || staleHoursNum < 1 || staleHoursNum > 8760) {
            errors.push({
                field: "stale_hours",
                message: "Stale window must be a whole number from 1 to 8760 hours."
            });
        }

        if (isScheduledTransport(transport)) {
            if (!intervalRaw || !Number.isInteger(intervalNum) || intervalNum < 5 || intervalNum > 10080 || intervalNum % 5 !== 0) {
                errors.push({
                    field: "interval_minutes",
                    message: "Run interval must be a multiple of 5 minutes from 5 to 10080."
                });
            }
        }

        if (transport === "directory" || transport === "push" || (transport === "api" && apiSnapshot)) {
            if (maxRemovalRaw === "" || !Number.isInteger(maxRemovalNum) || maxRemovalNum < 0 || maxRemovalNum > 100) {
                errors.push({
                    field: "max_removal_percent",
                    message: "Maximum removal percent must be a whole number from 0 to 100."
                });
            }
        } else if (transport === "api") {
            if (maxRemovalRaw === "" || !Number.isInteger(maxRemovalNum) || maxRemovalNum < 0 || maxRemovalNum > 100) {
                maxRemovalNum = 20;
            }
        }

        if (transport === "index") {
            if (!indexName || !SLUG_RE.test(indexName)) {
                errors.push({
                    field: "index",
                    message: "Splunk index must be a single literal index name with no spaces or wildcards."
                });
            } else if (indexName.toLowerCase().indexOf("riskability_") === 0) {
                errors.push({
                    field: "index",
                    message: "Riskability output indexes cannot be configured as an external source."
                });
            }
            if (!sourcetype || !SOURCETYPE_RE.test(sourcetype)) {
                errors.push({
                    field: "sourcetype",
                    message: "Sourcetype is required for index transport and must be a single literal sourcetype name."
                });
            }
            if (!lookbackRaw || !Number.isInteger(lookbackNum) || lookbackNum < 1 || lookbackNum > 365) {
                errors.push({
                    field: "lookback_days",
                    message: "Lookback window must be a whole number from 1 to 365 days."
                });
            }
        } else {
            if (!lookbackRaw || !Number.isInteger(lookbackNum) || lookbackNum < 1 || lookbackNum > 365) {
                lookbackNum = 7;
            }
        }

        if (transport === "api") {
            if (!isHttpsUrl(apiUrl)) {
                errors.push({
                    field: "url",
                    message: "API URL must be a complete HTTPS endpoint URL starting with https://."
                });
            }
            if (API_AUTH_TYPES.indexOf(authType) < 0) {
                errors.push({
                    field: "auth_type",
                    message: "Select a supported API authentication type."
                });
            }
            var authCopy = API_AUTH_COPY[authType] || API_AUTH_COPY.none;
            if (authType === "basic" || authType === "oauth2" || authType === "header" || authType === "tenable") {
                if (!apiUsername || hasControlChars(apiUsername)) {
                    errors.push({
                        field: "username",
                        message: authCopy.userLabel + " is required for the selected authentication type."
                    });
                } else if (authType === "header" && !HEADER_NAME_RE.test(apiUsername)) {
                    errors.push({
                        field: "username",
                        message: "Custom header name may only contain letters, digits, and hyphens."
                    });
                }
            }
            if (authType === "oauth2") {
                if (!isHttpsUrl(apiTokenUrl)) {
                    errors.push({
                        field: "token_url",
                        message: "OAuth token URL must be a complete HTTPS URL starting with https://."
                    });
                }
                if (apiScopeOauth && hasControlChars(apiScopeOauth)) {
                    errors.push({
                        field: "scope_oauth",
                        message: "OAuth scope cannot contain control characters."
                    });
                }
            }
            if (authType !== "none") {
                if (!apiSecret.trim() && !canRetainApiSecret()) {
                    var secretMsg = authCopy.secretLabel + " is required for the selected authentication type.";
                    if (isEditingSameSource("api") && state.editingHasSecret && apiEndpointChanged()) {
                        secretMsg = "Changing the API or OAuth token URL requires re-entering " + authCopy.secretLabel.toLowerCase() + ".";
                    } else if (isEditingSameSource("api") && state.editingHasSecret && apiAuthChanged()) {
                        secretMsg = "Changing authentication type requires entering " + authCopy.secretLabel.toLowerCase() + ".";
                    }
                    errors.push({
                        field: "api_secret",
                        message: secretMsg
                    });
                }
            }
            if (API_PAGINATIONS.indexOf(pagination) < 0) {
                errors.push({
                    field: "pagination",
                    message: "Select a supported pagination mode."
                });
            }
            if (recordsPath && !isValidDotPath(recordsPath)) {
                errors.push({
                    field: "records_path",
                    message: "Records path must be a valid dot-separated path without spaces or leading/trailing dots."
                });
            }
            if (pagination !== "none") {
                if (!pageSizeRaw || !Number.isInteger(pageSizeNum) || pageSizeNum < 1 || pageSizeNum > 10000) {
                    errors.push({
                        field: "page_size",
                        message: "Page size must be a whole number from 1 to 10000."
                    });
                }
            } else if (!pageSizeRaw || !Number.isInteger(pageSizeNum) || pageSizeNum < 1 || pageSizeNum > 10000) {
                pageSizeNum = 100;
            }
            if (pagination === "cursor") {
                if (!isValidDotPath(cursorField)) {
                    errors.push({
                        field: "cursor_field",
                        message: "Cursor field must be a valid dot-separated path when using cursor pagination."
                    });
                }
                if (cursorParam && !isValidQueryParam(cursorParam)) {
                    errors.push({
                        field: "cursor_param",
                        message: "Cursor query parameter cannot contain spaces or URL delimiter characters."
                    });
                }
            }
            if (pagination === "offset" && offsetParam && !isValidQueryParam(offsetParam)) {
                errors.push({
                    field: "offset_param",
                    message: "Offset query parameter cannot contain spaces or URL delimiter characters."
                });
            }
            if (pagination === "page" && pageParam && !isValidQueryParam(pageParam)) {
                errors.push({
                    field: "page_param",
                    message: "Page query parameter cannot contain spaces or URL delimiter characters."
                });
            }
        }

        if (transport === "push") {
            if (!pushSecret && !canRetainPushSecret()) {
                errors.push({
                    field: "push_secret",
                    message: "Generate or enter a push token before previewing a new HTTP push source."
                });
            } else if (pushSecret && hasControlChars(pushSecret)) {
                errors.push({
                    field: "push_secret",
                    message: "Push token cannot contain control characters."
                });
            }
        }

        var mappingObj = {};
        mappingRows.forEach(function (row, idx) {
            var k = row.key.trim();
            var v = row.value.trim();
            if (!k && !v) {
                return;
            }
            if (!k || !v) {
                errors.push({
                    element: !k ? row._keyEl : row._valEl,
                    message: "Field mapping row " + (idx + 1) + " requires both a canonical field name and a source field or =literal value."
                });
                return;
            }
            if (Object.prototype.hasOwnProperty.call(mappingObj, k)) {
                errors.push({
                    element: row._keyEl,
                    message: "Duplicate field mapping entry for " + k + "."
                });
                return;
            }
            mappingObj[k] = v;
        });

        var identitiesObj = {};
        var seenAliases = {};
        identityRows.forEach(function (row, idx) {
            var k = row.key.trim();
            var v = row.value.trim();
            if (!k && !v) {
                return;
            }
            if (!k || !v) {
                errors.push({
                    element: !k ? row._keyEl : row._valEl,
                    message: "Identity crosswalk row " + (idx + 1) + " requires both a native device ID and a shared Riskability asset alias."
                });
                return;
            }
            if (Object.prototype.hasOwnProperty.call(identitiesObj, k)) {
                errors.push({
                    element: row._keyEl,
                    message: "Duplicate identity crosswalk entry for native device ID " + k + "."
                });
                return;
            }
            var aliasKey = v.toLowerCase();
            if (Object.prototype.hasOwnProperty.call(seenAliases, aliasKey)) {
                errors.push({
                    element: row._valEl,
                    message: "Two devices in one source cannot share asset alias " + v + "."
                });
                return;
            }
            seenAliases[aliasKey] = true;
            identitiesObj[k] = v;
        });

        var needsBatchMeta = (transport === "file" || transport === "index" || transport === "api");
        var batchId = fieldInputs.batch_id.value.trim();
        var seqRaw = fieldInputs.sequence.value.trim();
        var seqNum = Number(seqRaw);
        var obsRaw = fieldInputs.observed_at.value.trim();
        var observedNum = Number(obsRaw);

        if (needsBatchMeta) {
            if (!batchId) {
                errors.push({
                    field: "batch_id",
                    message: "Batch ID is required."
                });
            }
            if (!seqRaw || !Number.isInteger(seqNum) || seqNum < 1) {
                errors.push({
                    field: "sequence",
                    message: "Sequence must be a positive whole number."
                });
            }
            if (!obsRaw || !Number.isInteger(observedNum) || observedNum < 1) {
                errors.push({
                    field: "observed_at",
                    message: "Observed time must be a positive Unix epoch timestamp in seconds."
                });
            }
        }

        var mode = transport === "file" ? fieldInputs.mode.value : "delta";
        var format = transport === "file" ? fieldInputs.format.value : "auto";
        var dataText = transport === "file" ? currentBatchText() : "";
        var complete = transport === "file" && mode === "snapshot" && fieldInputs.complete.checked;
        var reconcile = transport === "index" && fieldInputs.reconcile.checked;
        var expectedCount = null;

        if (transport === "file") {
            var maxBytes = state.limits && state.limits.max_bytes ? Number(state.limits.max_bytes) : 0;
            var byteLen = state.loadedFileText !== null ? state.loadedFileBytes : utf8Bytes(dataText);
            if (maxBytes > 0 && byteLen > maxBytes) {
                errors.push({
                    field: "data",
                    message: "Export data (" + humanBytes(byteLen) + ") exceeds the maximum allowed size of " + humanBytes(maxBytes) + "."
                });
            }
            if (mode === "snapshot" && complete) {
                var expRaw = fieldInputs.expected_count.value.trim();
                var expVal = Number(expRaw);
                if (expRaw === "" || !Number.isInteger(expVal) || expVal < 0) {
                    errors.push({
                        field: "expected_count",
                        message: "Expected input row count is required as a whole number (0 or greater) when confirming a complete snapshot."
                    });
                } else {
                    expectedCount = expVal;
                }
                if (expectedCount !== null && expectedCount > 0 && !dataText.trim()) {
                    errors.push({
                        field: "data",
                        message: "Select a file or paste export rows matching the expected row count."
                    });
                }
            } else if (mode !== "heartbeat" && !dataText.trim()) {
                errors.push({
                    field: "data",
                    message: "Select a file or paste export data, or switch batch mode to Heartbeat to update contact time without rows."
                });
            }
        }

        if (errors.length) {
            return { ok: false, errors: errors };
        }

        var config = {
            source_id: sourceId,
            label: label,
            profile: profile,
            scope: scope,
            priority: priorityNum,
            stale_hours: staleHoursNum,
            mapping: mappingObj,
            identities: identitiesObj,
            transport: transport
        };

        if (transport === "file" || transport === "index") {
            config.index = transport === "index" ? indexName : "";
            config.sourcetype = transport === "index" ? sourcetype : "";
            config.lookback_days = lookbackNum;
        }
        if (isScheduledTransport(transport)) {
            config.interval_minutes = intervalNum;
        }
        if (transport === "api") {
            config.url = apiUrl;
            config.auth_type = authType;
            config.username = (authType === "basic" || authType === "oauth2" || authType === "header" || authType === "tenable") ? apiUsername : "";
            config.token_url = authType === "oauth2" ? apiTokenUrl : "";
            config.scope_oauth = authType === "oauth2" ? apiScopeOauth : "";
            config.pagination = pagination;
            config.records_path = recordsPath;
            config.page_size = pageSizeNum;
            config.cursor_field = pagination === "cursor" ? cursorField : "";
            config.cursor_param = pagination === "cursor" ? cursorParam : "";
            config.offset_param = pagination === "offset" ? offsetParam : "";
            config.page_param = pagination === "page" ? pageParam : "";
            config.snapshot = apiSnapshot;
            config.max_removal_percent = maxRemovalNum;
        } else if (transport === "directory" || transport === "push") {
            config.max_removal_percent = maxRemovalNum;
        }

        var batch;
        if (transport === "directory" || transport === "push") {
            batch = { mode: "configure" };
        } else if (transport === "api") {
            batch = {
                mode: apiSnapshot ? "snapshot" : "delta",
                batch_id: batchId,
                sequence: seqNum,
                observed_at: observedNum
            };
        } else {
            batch = {
                mode: mode,
                batch_id: batchId,
                sequence: seqNum,
                observed_at: observedNum,
                format: format,
                data: dataText,
                complete: complete,
                reconcile: reconcile
            };
            if (complete && expectedCount !== null) {
                batch.expected_count = expectedCount;
            }
        }

        var payload = {
            action: "preview",
            revision: state.revision,
            config: config,
            batch: batch
        };

        var secretProvided = false;
        if (transport === "api" && authType !== "none" && apiSecret.trim()) {
            payload.secret = apiSecret;
            secretProvided = true;
        } else if (transport === "push" && pushSecret) {
            payload.secret = pushSecret;
            secretProvided = true;
        }

        return {
            ok: true,
            payload: payload,
            secretProvided: secretProvided
        };
    }

    function setBusy(busy) {
        state.busy = !!busy;
        if (ui.form) {
            ui.form.inert = !!busy;
            ui.form.setAttribute("aria-busy", busy ? "true" : "false");
        }
        if (ui.refreshBtn) {
            ui.refreshBtn.disabled = busy;
        }
        if (ui.previewBtn) {
            ui.previewBtn.disabled = busy;
        }
        if (ui.resetBtn) {
            ui.resetBtn.disabled = busy;
        }
        if (ui.applyBtn) {
            ui.applyBtn.disabled = busy || !state.stagedPreview || !(ui.confirmCheck && ui.confirmCheck.checked);
        }
        if (ui.discardBtn) {
            ui.discardBtn.disabled = busy;
        }
        var rowBtns = root.querySelectorAll(".rk-src-row-action-btn");
        for (var i = 0; i < rowBtns.length; i += 1) {
            rowBtns[i].disabled = busy || rowBtns[i].getAttribute("data-paused-disabled") === "true";
        }
    }

    function runPreview(triggerFocusId) {
        clearFieldErrors();
        var checked = collectAndValidatePayload();
        if (!checked.ok) {
            showValidationErrors(checked.errors);
            return Promise.resolve();
        }
        var version = state.draftVersion;
        var isApi = checked.payload.config.transport === "api";
        setBusy(true);
        if (ui.previewBtn) {
            ui.previewBtn.textContent = isApi ? "Fetching API preview..." : "Previewing...";
        }
        setLiveNotice("", "", []);

        return request("POST", checked.payload).then(function (resp) {
            if (version !== state.draftVersion) {
                throw new Error("The draft changed during preview. Preview your latest changes before applying.");
            }
            if (!resp.preview || !resp.preview.token) {
                throw new Error("Server preview response did not include a confirmation token.");
            }
            state.stagedPreview = {
                preview: resp.preview,
                config: checked.payload.config,
                batch: checked.payload.batch,
                secretProvided: !!checked.secretProvided
            };
            state.previewInvalidated = false;
            renderPreviewRegion();
            setLiveNotice("rk-good", "Preview ready for " + checked.payload.config.source_id, [
                checked.payload.batch.mode === "configure"
                    ? "Review configuration settings and warnings below before confirming apply."
                    : "Review impact counts, warnings, and sample normalized records below before confirming apply."
            ]);
            if (ui.previewHeading && typeof ui.previewHeading.focus === "function") {
                ui.previewHeading.focus();
            }
        }).catch(function (err) {
            setLiveNotice("rk-bad", "Preview failed", [err.message]);
            if (triggerFocusId) {
                var target = document.getElementById(triggerFocusId);
                if (target && typeof target.focus === "function") {
                    target.focus();
                }
            }
        }).then(function () {
            if (ui.previewBtn) {
                ui.previewBtn.textContent = "Preview impact";
            }
            setBusy(false);
        });
    }

    function runApply() {
        if (!state.stagedPreview || !state.stagedPreview.preview || !state.stagedPreview.preview.token) {
            return Promise.resolve();
        }
        if (!ui.confirmCheck || !ui.confirmCheck.checked) {
            setLiveNotice("rk-warn", "Confirmation required before apply", [
                "Check the confirmation box in the preview impact panel before applying."
            ]);
            if (ui.confirmCheck && typeof ui.confirmCheck.focus === "function") {
                ui.confirmCheck.focus();
            }
            return Promise.resolve();
        }

        var staged = state.stagedPreview;
        var appliedCfg = staged.config;
        var appliedSourceId = appliedCfg.source_id;
        var appliedSeq = staged.batch ? staged.batch.sequence : null;
        var wasConfigure = staged.batch && staged.batch.mode === "configure";
        var secretWasProvided = !!staged.secretProvided;

        setBusy(true);
        if (ui.applyBtn) {
            ui.applyBtn.textContent = "Applying...";
        }

        return request("POST", {
            action: "apply",
            revision: state.revision,
            token: staged.preview.token
        }).then(function () {
            state.stagedPreview = null;
            state.previewInvalidated = false;
            state.editingSourceId = appliedSourceId;
            state.editingOriginalTransport = appliedCfg.transport;
            state.editingOriginalUrl = appliedCfg.url || "";
            state.editingOriginalTokenUrl = appliedCfg.token_url || "";
            state.editingOriginalAuthType = appliedCfg.auth_type || "none";
            if (secretWasProvided) {
                state.editingHasSecret = true;
            }
            clearLoadedFile();
            clearSecretInputs();
            fieldInputs.data.value = "";
            fieldInputs.complete.checked = false;
            fieldInputs.expected_count.value = "";
            fieldInputs.reconcile.checked = false;
            if (typeof appliedSeq === "number" && isFinite(appliedSeq)) {
                fieldInputs.sequence.value = String(appliedSeq + 1);
            }
            fieldInputs.batch_id.value = makeBatchId(appliedSourceId);
            fieldInputs.observed_at.value = String(nowEpoch());
            updateDraftHeader();
            syncTransportVisibility();
            updateObservedHint();
            updateDataMeter();
            renderPreviewRegion();
            setLiveNotice("rk-good", "Applied changes for " + appliedSourceId, [
                wasConfigure
                    ? "Source configuration was applied. Refreshing current source health and audit log."
                    : "Source configuration and staged batch were applied. Refreshing current source health and audit log."
            ]);
            state.restoreFocusId = "rk-src-preview-btn";
            return refreshData(false);
        }).catch(function (err) {
            setLiveNotice("rk-bad", "Apply failed", [err.message]);
            setBusy(false);
            if (ui.applyBtn) {
                ui.applyBtn.textContent = "Apply staged preview";
            }
        });
    }

    function runPauseOrResume(sourceId, action, focusId) {
        setBusy(true);
        return request("POST", {
            action: action,
            source_id: sourceId,
            revision: state.revision
        }).then(function () {
            state.restoreFocusId = focusId;
            setLiveNotice(
                "rk-good",
                action === "pause" ? ("Paused " + sourceId) : ("Resumed " + sourceId),
                [action === "pause"
                    ? "Imports are stopped for this source and its last valid data is retained."
                    : "Scheduled and manual imports are active again for this source."]
            );
            return refreshData(false);
        }).catch(function (err) {
            setLiveNotice("rk-bad", (action === "pause" ? "Pause failed for " : "Resume failed for ") + sourceId, [err.message]);
            setBusy(false);
        });
    }

    function runNow(sourceId, focusId) {
        setBusy(true);
        setLiveNotice("rk-warn", "Running source " + sourceId, [
            "Executing an immediate collection run. Your form draft stays intact."
        ]);
        return request("POST", {
            action: "run",
            source_id: sourceId,
            revision: state.revision
        }).then(function (resp) {
            state.restoreFocusId = focusId;
            var detail = "Completed immediate run for " + sourceId + ". Refreshing current source health and audit log.";
            if (resp && resp.records !== undefined && resp.records !== null) {
                detail = "Completed immediate run for " + sourceId + " (" + formatNum(resp.records) + " records). Refreshing current source health and audit log.";
            } else if (resp && resp.message) {
                detail = String(resp.message);
            }
            setLiveNotice("rk-good", "Ran " + sourceId, [detail]);
            return refreshData(false);
        }).catch(function (err) {
            setLiveNotice("rk-bad", "Run now failed for " + sourceId, [err.message]);
            setBusy(false);
            var target = focusId ? document.getElementById(focusId) : null;
            if (target && typeof target.focus === "function" && !target.disabled) {
                target.focus();
            }
        });
    }

    function renderOverviewRegion() {
        var host = ui.overviewRegion;
        host.textContent = "";

        var card = el("section", "rk-card");
        card.setAttribute("aria-labelledby", "rk-src-overview-heading");

        var head = el("div", "rk-src-card-head");
        var h3 = el("h3", null, "Source health summary");
        h3.id = "rk-src-overview-heading";
        head.appendChild(h3);

        var meta = el("div", "rk-src-card-meta");
        if (state.revision) {
            meta.appendChild(el("span", "rk-mono", "Revision " + state.revision));
        }
        if (state.limits && state.limits.max_bytes) {
            meta.appendChild(el("span", null, "Max upload " + humanBytes(state.limits.max_bytes)));
        }
        if (state.limits && state.limits.max_records) {
            meta.appendChild(el("span", null, "Max batch records " + formatNum(state.limits.max_records)));
        }
        var kit = el("a", "rk-src-btn rk-src-btn-sm", "Download sender and guides");
        kit.href = splunkRoot() + "/static/app/riskability/scripts/riskability-sources.zip?v=" + Date.now();
        kit.setAttribute("download", "riskability-sources.zip");
        meta.appendChild(kit);
        var refreshBtn = el("button", "rk-src-btn rk-src-btn-sm", "Refresh");
        refreshBtn.type = "button";
        refreshBtn.id = "rk-src-refresh-btn";
        refreshBtn.disabled = state.busy;
        refreshBtn.addEventListener("click", function () {
            state.restoreFocusId = "rk-src-refresh-btn";
            refreshData(true);
        });
        ui.refreshBtn = refreshBtn;
        meta.appendChild(refreshBtn);
        head.appendChild(meta);
        card.appendChild(head);

        var activeCount = 0;
        var pausedCount = 0;
        var staleCount = 0;
        var overdueCount = 0;
        var errorCount = 0;
        var totalRecords = 0;
        var totalGaps = 0;
        var totalConflicts = 0;
        var errorSources = [];
        var overdueSources = [];
        var staleSources = [];

        state.sources.forEach(function (src) {
            var cfg = src.config || {};
            var st = src.stats || {};
            var sid = cfg.source_id || "unknown";
            var health = resolveSourceHealth(src);

            if (health === "paused" || isSourcePaused(src)) {
                pausedCount += 1;
            } else {
                activeCount += 1;
            }
            if (health === "error") {
                errorCount += 1;
                errorSources.push(sid);
            } else if (health === "overdue") {
                overdueCount += 1;
                overdueSources.push(sid);
            } else if (health === "stale") {
                staleCount += 1;
                staleSources.push(sid);
            } else {
                if (st.stale) {
                    staleCount += 1;
                    staleSources.push(sid);
                }
                if (st.error) {
                    errorCount += 1;
                    errorSources.push(sid);
                }
            }
            totalRecords += Number(st.records) || 0;
            totalGaps += Number(st.gaps) || 0;
            totalConflicts += Number(st.conflicts) || 0;
        });

        var metrics = el("div", "rk-src-metrics");
        [
            ["Configured sources", formatNum(state.sources.length), ""],
            ["Active", formatNum(activeCount), activeCount > 0 ? "is-good" : ""],
            ["Paused", formatNum(pausedCount), ""],
            ["Stale", formatNum(staleCount), staleCount > 0 ? "is-warn" : ""],
            ["Overdue", formatNum(overdueCount), overdueCount > 0 ? "is-warn" : ""],
            ["With errors", formatNum(errorCount), errorCount > 0 ? "is-bad" : ""],
            ["Total records", formatNum(totalRecords), ""],
            ["Coverage gaps", formatNum(totalGaps), totalGaps > 0 ? "is-warn" : ""],
            ["Conflicts", formatNum(totalConflicts), totalConflicts > 0 ? "is-warn" : ""]
        ].forEach(function (item) {
            var tile = el("div", "rk-src-metric" + (item[2] ? " " + item[2] : ""));
            tile.appendChild(el("span", "rk-src-metric-label", item[0]));
            tile.appendChild(el("span", "rk-src-metric-value", item[1]));
            metrics.appendChild(tile);
        });
        card.appendChild(metrics);

        if (state.sources.length) {
            card.appendChild(panelNote("Check when inventory last changed",
                "Last success can mean a check found no updates. Compare Last data with the collector’s export schedule. Stale means the data is old. Overdue means a scheduled check is late. A failed check keeps the last valid inventory."));
        }

        var alertLines = [];
        if (errorSources.length) {
            alertLines.push(formatNum(errorSources.length) + (errorSources.length === 1 ? " source has errors (" : " sources have errors (") + errorSources.join(", ") + ").");
        }
        if (overdueSources.length) {
            alertLines.push(formatNum(overdueSources.length) + (overdueSources.length === 1 ? " scheduled source is overdue (" : " scheduled sources are overdue (") + overdueSources.join(", ") + ").");
        }
        if (staleSources.length) {
            alertLines.push(formatNum(staleSources.length) + (staleSources.length === 1 ? " source is stale (" : " sources are stale (") + staleSources.join(", ") + ").");
        }
        if (alertLines.length) {
            var totalAlerts = errorSources.length + overdueSources.length + staleSources.length;
            var alertBox = makeStatusBox(
                errorSources.length ? "rk-bad" : "rk-warn",
                "Source health alerts (" + formatNum(totalAlerts) + ")",
                alertLines,
                errorSources.length ? "alert" : "status"
            );
            alertBox.id = "rk-src-health-alert";
            alertBox.className += " rk-src-health-alert";
            card.appendChild(alertBox);
        }

        host.appendChild(card);
    }

    function renderSourcesRegion() {
        var host = ui.sourcesRegion;
        host.textContent = "";

        var card = el("section", "rk-card");
        card.setAttribute("aria-labelledby", "rk-src-list-heading");

        var head = el("div", "rk-src-card-head");
        var h3 = el("h3", null, "Configured external sources");
        h3.id = "rk-src-list-heading";
        head.appendChild(h3);

        var newBtn = el("button", "rk-src-btn rk-src-btn-sm", "New source draft");
        newBtn.type = "button";
        newBtn.id = "rk-src-new-btn";
        newBtn.addEventListener("click", function () {
            resetFormToNew();
            if (fieldInputs.source_id && typeof fieldInputs.source_id.focus === "function") {
                fieldInputs.source_id.focus();
            }
        });
        head.appendChild(newBtn);
        card.appendChild(head);

        if (!state.sources.length) {
            card.appendChild(el("div", "rk-src-empty",
                "No external sources are configured yet. Native swinv continues running automatically."));
            host.appendChild(card);
            return;
        }

        card.appendChild(panelNote("Choose how to recover a missed update",
            "Run now checks a scheduled source immediately. For indexed events, Reconcile previews the full lookback window. Pause stops new deliveries and keeps the existing data. Resume when the source is ready."));
        var wrap = el("div", "rk-src-table-wrap");
        var tbl = el("table", "rk-src-table");
        var thead = el("thead");
        var hr = el("tr");
        [
            ["Source", false],
            ["Transport and scope", false],
            ["Health", false],
            ["Priority", true],
            ["Records", true],
            ["Assets", true],
            ["Software", true],
            ["Gaps", true],
            ["Conflicts", true],
            ["Freshness and schedule", false],
            ["Actions", false]
        ].forEach(function (col) {
            var th = el("th", col[1] ? "rk-num" : null, col[0]);
            th.setAttribute("scope", "col");
            hr.appendChild(th);
        });
        thead.appendChild(hr);
        tbl.appendChild(thead);

        var tbody = el("tbody");
        state.sources.forEach(function (src) {
            var cfg = src.config || {};
            var st = src.stats || {};
            var sid = cfg.source_id || "";
            var transport = normalizeTransport(cfg.transport);
            var paused = isSourcePaused(src);
            var healthKey = resolveSourceHealth(src);
            var healthInfo = HEALTH_META[healthKey] || HEALTH_META.healthy;

            var tr = el("tr", state.editingSourceId === sid ? "is-editing" : "");

            // Source identity
            var tdSrc = el("td");
            tdSrc.appendChild(el("div", "rk-src-name", cfg.label || sid));
            tdSrc.appendChild(el("div", "rk-mono", sid));
            tdSrc.appendChild(el("div", "rk-src-sub", profileLabel(cfg.profile)));
            if (cfg.has_secret) {
                tdSrc.appendChild(el("div", "rk-src-sub",
                    transport === "push" ? "Push token stored" : "Credential stored"));
            }
            tr.appendChild(tdSrc);

            // Transport & scope
            var tdTr = el("td");
            tdTr.appendChild(el("span", "rk-src-badge rk-src-badge-transport", TRANSPORT_LABELS[transport] || transport));
            tdTr.appendChild(el("div", "rk-src-sub", "Scope " + (cfg.scope || "default")));
            if (transport === "index") {
                var idxDetail = "Index " + (cfg.index || "unset");
                if (cfg.sourcetype) {
                    idxDetail += " / " + cfg.sourcetype;
                }
                tdTr.appendChild(el("div", "rk-src-sub rk-mono", idxDetail));
                tdTr.appendChild(el("div", "rk-src-sub", "Lookback " + formatNum(cfg.lookback_days || 7) + " days"));
                if (cfg.interval_minutes) {
                    tdTr.appendChild(el("div", "rk-src-sub", formatInterval(cfg.interval_minutes)));
                }
            } else if (transport === "api") {
                if (cfg.url) {
                    tdTr.appendChild(el("div", "rk-src-sub rk-mono rk-src-sub-wrap", cfg.url));
                }
                var apiSummary = (cfg.snapshot ? "Snapshot" : "Delta") + " / auth " + (cfg.auth_type || "none");
                tdTr.appendChild(el("div", "rk-src-sub", apiSummary));
                if (cfg.interval_minutes) {
                    tdTr.appendChild(el("div", "rk-src-sub", formatInterval(cfg.interval_minutes)));
                }
            } else if (transport === "directory") {
                tdTr.appendChild(el("div", "rk-src-sub rk-mono rk-src-sub-wrap", directoryPathFor(sid)));
                if (cfg.interval_minutes) {
                    tdTr.appendChild(el("div", "rk-src-sub", formatInterval(cfg.interval_minutes)));
                }
                if (cfg.max_removal_percent !== undefined && cfg.max_removal_percent !== null) {
                    tdTr.appendChild(el("div", "rk-src-sub", "Removal fuse " + formatNum(cfg.max_removal_percent) + "%"));
                }
            } else if (transport === "push") {
                tdTr.appendChild(el("div", "rk-src-sub rk-mono", PUSH_INGEST_PATH));
                if (cfg.max_removal_percent !== undefined && cfg.max_removal_percent !== null) {
                    tdTr.appendChild(el("div", "rk-src-sub", "Removal fuse " + formatNum(cfg.max_removal_percent) + "%"));
                }
            } else {
                tdTr.appendChild(el("div", "rk-src-sub", "Sequence " + formatNum(st.sequence || 0)));
            }
            tr.appendChild(tdTr);

            // Health
            var tdHealth = el("td");
            var badge = el("span", "rk-src-badge " + healthInfo.cls, healthInfo.label);
            badge.id = "rk-src-health-" + sid;
            tdHealth.appendChild(badge);
            tdHealth.appendChild(el("div", "rk-src-sub", "Stale after " + formatNum(cfg.stale_hours || 48) + " h"));
            var failCount = Number(st.failures) || 0;
            if (failCount > 0) {
                tdHealth.appendChild(el("div", "rk-src-fail-line",
                    formatNum(failCount) + (failCount === 1 ? " consecutive failure" : " consecutive failures")));
            }
            if (st.error) {
                tdHealth.appendChild(el("div", "rk-src-error-line", st.error));
            }
            tr.appendChild(tdHealth);

            // Numeric stats
            tr.appendChild(el("td", "rk-num", formatNum(cfg.priority)));
            tr.appendChild(el("td", "rk-num", formatNum(st.records)));
            tr.appendChild(el("td", "rk-num", formatNum(st.assets)));
            tr.appendChild(el("td", "rk-num", formatNum(st.software)));
            tr.appendChild(el("td", "rk-num", formatNum(st.gaps)));
            tr.appendChild(el("td", "rk-num", formatNum(st.conflicts)));

            // Freshness & schedule
            var tdFresh = el("td");
            if (st.last_data) {
                tdFresh.appendChild(el("div", "rk-src-sub", "Last data " + formatAge(st.last_data) + " (" + formatUtc(st.last_data) + ")"));
            }
            var lastOk = st.last_success ? (formatAge(st.last_success) + " (" + formatUtc(st.last_success) + ")") : "Never";
            tdFresh.appendChild(el("div", "rk-src-sub", "Last success " + lastOk));
            if (st.last_attempt) {
                tdFresh.appendChild(el("div", "rk-src-sub", "Last attempt " + formatAge(st.last_attempt) + " (" + formatUtc(st.last_attempt) + ")"));
            }
            if (st.last_contact && !st.last_data) {
                tdFresh.appendChild(el("div", "rk-src-sub", "Last contact " + formatAge(st.last_contact) + " (" + formatUtc(st.last_contact) + ")"));
            }
            if (!paused && st.next_run) {
                var nextText = formatNextRun(st.next_run);
                if (nextText) {
                    tdFresh.appendChild(el("div", "rk-src-sub", "Next run " + nextText));
                }
            }
            tr.appendChild(tdFresh);

            // Actions
            var tdAct = el("td");
            var actWrap = el("div", "rk-src-row-actions");

            var editBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-row-action-btn", "Edit");
            editBtn.type = "button";
            editBtn.id = "rk-src-edit-" + sid;
            editBtn.disabled = state.busy;
            editBtn.setAttribute("aria-label", "Edit source " + sid);
            editBtn.addEventListener("click", function () {
                loadSourceIntoForm(src, { reconcile: false });
                if (fieldInputs.label && typeof fieldInputs.label.focus === "function") {
                    fieldInputs.label.focus();
                }
            });
            actWrap.appendChild(editBtn);

            var sampleBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-row-action-btn", "Sample");
            sampleBtn.type = "button";
            sampleBtn.id = "rk-src-sample-" + sid;
            sampleBtn.disabled = state.busy;
            sampleBtn.setAttribute("aria-expanded", state.selectedSampleSourceId === sid ? "true" : "false");
            sampleBtn.setAttribute("aria-label", "View sample normalized records for " + sid);
            sampleBtn.addEventListener("click", function () {
                state.selectedSampleSourceId = state.selectedSampleSourceId === sid ? "" : sid;
                renderSourcesRegion();
                renderSourceSampleRegion();
            });
            actWrap.appendChild(sampleBtn);

            if (isScheduledTransport(transport)) {
                var runBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-btn-primary rk-src-row-action-btn", "Run now");
                runBtn.type = "button";
                runBtn.id = "rk-src-run-" + sid;
                if (paused) {
                    runBtn.setAttribute("data-paused-disabled", "true");
                    runBtn.title = "Resume this source before running";
                }
                runBtn.disabled = state.busy || paused;
                runBtn.setAttribute("aria-label", "Run source " + sid + " now");
                runBtn.addEventListener("click", function () {
                    runNow(sid, "rk-src-run-" + sid);
                });
                actWrap.appendChild(runBtn);
            }

            if (transport === "index") {
                var recBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-btn-warn rk-src-row-action-btn", "Reconcile");
                recBtn.type = "button";
                recBtn.id = "rk-src-reconcile-" + sid;
                recBtn.disabled = state.busy;
                recBtn.setAttribute("aria-label", "Preview reconcile for indexed source " + sid);
                recBtn.addEventListener("click", function () {
                    loadSourceIntoForm(src, { reconcile: true });
                    runPreview("rk-src-reconcile-" + sid);
                });
                actWrap.appendChild(recBtn);
            }

            var toggleAction = paused ? "resume" : "pause";
            var toggleBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-row-action-btn", paused ? "Resume" : "Pause");
            toggleBtn.type = "button";
            toggleBtn.id = "rk-src-toggle-" + sid;
            toggleBtn.disabled = state.busy;
            toggleBtn.setAttribute("aria-label", (paused ? "Resume " : "Pause ") + sid);
            toggleBtn.addEventListener("click", function () {
                runPauseOrResume(sid, toggleAction, "rk-src-toggle-" + sid);
            });
            actWrap.appendChild(toggleBtn);

            tdAct.appendChild(actWrap);
            tr.appendChild(tdAct);
            tbody.appendChild(tr);
        });

        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        card.appendChild(wrap);
        host.appendChild(card);
    }

    function renderSourceSampleRegion() {
        var host = ui.sourceSampleRegion;
        host.textContent = "";
        if (!state.selectedSampleSourceId) {
            return;
        }
        var src = findSource(state.selectedSampleSourceId);
        if (!src) {
            state.selectedSampleSourceId = "";
            return;
        }
        var cfg = src.config || {};
        var card = el("section", "rk-card");
        card.setAttribute("aria-labelledby", "rk-src-sample-heading");

        var head = el("div", "rk-src-card-head");
        var h3 = el("h3", null, "Sample normalized data for " + (cfg.label || cfg.source_id));
        h3.id = "rk-src-sample-heading";
        head.appendChild(h3);

        var closeBtn = el("button", "rk-src-btn rk-src-btn-sm", "Hide sample");
        closeBtn.type = "button";
        closeBtn.addEventListener("click", function () {
            var backId = "rk-src-sample-" + cfg.source_id;
            state.selectedSampleSourceId = "";
            renderSourcesRegion();
            renderSourceSampleRegion();
            var btn = document.getElementById(backId);
            if (btn && typeof btn.focus === "function") {
                btn.focus();
            }
        });
        head.appendChild(closeBtn);
        card.appendChild(head);

        card.appendChild(el("div", "rk-dim",
            "Normalized records currently stored for source " + cfg.source_id + " in scope " + (cfg.scope || "default") + "."));
        card.appendChild(panelNote("Compare a familiar device with the original export",
            "Check its device ID, package name and version. If a column is missing, review the profile and field mapping. Use Hosts → Collector evidence to see which source supplies the published records."));
        card.appendChild(renderSampleTable(src.sample || [],
            "No sample records have been recorded for this source yet."));
        host.appendChild(card);
    }

    function previewBadgeText(cfg, batch) {
        if (cfg.transport === "index") {
            return batch.reconcile ? "Index reconcile delta" : "Index delta";
        }
        if (cfg.transport === "api") {
            return cfg.snapshot ? "API snapshot" : "API delta";
        }
        if (cfg.transport === "directory") {
            return "Directory configuration";
        }
        if (cfg.transport === "push") {
            return "Push configuration";
        }
        return "File " + batch.mode + (batch.complete ? " complete" : "");
    }

    function renderPreviewRegion() {
        var host = ui.previewRegion;
        host.textContent = "";
        ui.confirmCheck = null;
        ui.applyBtn = null;
        ui.discardBtn = null;
        ui.previewHeading = null;

        if (!state.stagedPreview) {
            if (state.previewInvalidated) {
                host.appendChild(makeStatusBox(
                    "rk-warn",
                    "Previous preview cleared",
                    ["Form settings or batch input changed after your last preview. Run Preview impact again before applying."],
                    "status"
                ));
            }
            return;
        }

        var pv = state.stagedPreview.preview;
        var cfg = state.stagedPreview.config;
        var batch = state.stagedPreview.batch;
        var isConfigure = batch && batch.mode === "configure";

        var card = el("section", "rk-card rk-src-preview-card");
        card.setAttribute("aria-labelledby", "rk-src-preview-heading");

        var head = el("div", "rk-src-card-head");
        var h3 = el("h3", null, "Staged preview impact for " + cfg.source_id);
        h3.id = "rk-src-preview-heading";
        h3.tabIndex = -1;
        ui.previewHeading = h3;
        head.appendChild(h3);

        var meta = el("div", "rk-src-card-meta");
        meta.appendChild(el("span", "rk-src-badge rk-src-badge-transport", previewBadgeText(cfg, batch)));
        meta.appendChild(el("span", "rk-mono", "Scope " + cfg.scope));
        if (!isConfigure && batch && batch.sequence) {
            meta.appendChild(el("span", "rk-mono", "Seq " + formatNum(batch.sequence)));
        }
        if (state.stagedPreview.secretProvided) {
            meta.appendChild(el("span", "rk-src-badge rk-src-badge-info",
                cfg.transport === "push" ? "Push token staged" : "Credential staged"));
        }
        head.appendChild(meta);
        card.appendChild(head);

        if (isConfigure) {
            var cfgLines = cfg.transport === "directory"
                ? [
                    "Applying saves source configuration without importing data rows yet.",
                    "Drop export files and a *.ready.json manifest into " + directoryPathFor(cfg.source_id) + " to ingest producer batches."
                ]
                : [
                    "Applying saves source configuration without importing data rows yet.",
                    "Producers send snapshot, delta, or heartbeat batches to " + PUSH_INGEST_PATH + " with Splunk auth and the source push token."
                ];
            if (state.stagedPreview.secretProvided && cfg.transport === "push") {
                cfgLines.push("Make sure you copied the push token above before applying because it will be cleared from the page on save.");
            }
            card.appendChild(makeStatusBox("", "Configuration-only preview", cfgLines));
        }

        var closures = Number(pv.potential_closures) || 0;
        var removed = Number(pv.removed) || 0;
        var gaps = Number(pv.gaps) || 0;
        var conflicts = Number(pv.conflicts) || 0;

        var metrics = el("div", "rk-src-metrics");
        [
            ["Normalized records", formatNum(pv.records), ""],
            ["Assets", formatNum(pv.assets), ""],
            ["Software rows", formatNum(pv.software), ""],
            ["Added", formatNum(pv.added), (Number(pv.added) || 0) > 0 ? "is-good" : ""],
            ["Updated", formatNum(pv.updated), ""],
            ["Removed", formatNum(removed), removed > 0 ? "is-warn" : ""],
            ["Coverage gaps", formatNum(gaps), gaps > 0 ? "is-warn" : ""],
            ["Conflicts", formatNum(conflicts), conflicts > 0 ? "is-warn" : ""],
            ["Potential closures", formatNum(closures), closures > 0 ? "is-bad" : ""]
        ].forEach(function (item) {
            var tile = el("div", "rk-src-metric" + (item[2] ? " " + item[2] : ""));
            tile.appendChild(el("span", "rk-src-metric-label", item[0]));
            tile.appendChild(el("span", "rk-src-metric-value", item[1]));
            metrics.appendChild(tile);
        });
        card.appendChild(metrics);

        if (!isConfigure) {
            card.appendChild(panelNote("Check the impact before confirming",
                "Compare the asset and software counts with your collector. Check gaps for missing package identifiers and conflicts for competing sources. Investigate unexpected removals. Potential closures are estimates until matching runs."));
        } else {
            card.appendChild(panelNote("Verify the first delivery",
                "After applying, send one batch and refresh Source health. Waiting means the source has no inventory yet. Check Last data and inspect the sample before scheduling regular exports."));
        }

        var warnings = Array.isArray(pv.warnings) ? pv.warnings : [];
        if (warnings.length) {
            var warnBox = el("div", "rk-status rk-status-live rk-warn");
            warnBox.style.marginTop = "12px";
            warnBox.appendChild(el("b", null, "Preview warnings (" + formatNum(warnings.length) + ")"));
            var ul = el("ul", "rk-src-warning-list");
            warnings.forEach(function (w) {
                ul.appendChild(el("li", null, String(w)));
            });
            warnBox.appendChild(ul);
            card.appendChild(warnBox);
        }

        if (closures > 0 || removed > 0) {
            card.appendChild(makeStatusBox(
                closures > 0 ? "rk-bad" : "rk-warn",
                "Removal and closure check",
                [
                    "Applying this staged preview removes " + formatNum(removed) + " existing records and could close " + formatNum(closures) + " open findings within source " + cfg.source_id + " and scope " + cfg.scope + ".",
                    "Verify the export is complete and properly scoped before confirming."
                ]
            ));
        }

        if (!isConfigure || (Array.isArray(pv.sample) && pv.sample.length > 0)) {
            card.appendChild(el("h4", null, "Sample normalized records from preview"));
            card.appendChild(renderSampleTable(pv.sample || [],
                "The preview returned no sample records for this batch."));
        }

        // Explicit confirmation step before apply
        var confirmBox = el("div", "rk-src-confirm-box" + ((closures > 0 || removed > 0 || warnings.length > 0) ? " is-danger" : ""));
        var checkLabel = el("label", "rk-src-check");
        var checkInput = document.createElement("input");
        checkInput.type = "checkbox";
        checkInput.id = "rk-src-confirm-apply";
        ui.confirmCheck = checkInput;

        var confirmText = isConfigure
            ? ("I reviewed the configuration settings and warnings for " + cfg.source_id + " and want to apply this staged configuration.")
            : ("I reviewed the preview impact, warnings, and sample normalized records for " + cfg.source_id + " and want to apply this staged preview.");
        if (closures > 0 || removed > 0) {
            confirmText = "I verified " + formatNum(removed) + " removed records and " + formatNum(closures) + " potential finding closures for " + cfg.source_id + " and confirm applying this staged preview.";
        }
        checkLabel.appendChild(checkInput);
        checkLabel.appendChild(el("span", null, confirmText));
        confirmBox.appendChild(checkLabel);

        var actBar = el("div", "rk-src-actions");
        var applyBtn = el("button", "rk-src-btn rk-src-btn-apply", "Apply staged preview");
        applyBtn.type = "button";
        applyBtn.id = "rk-src-apply-btn";
        applyBtn.disabled = true;
        ui.applyBtn = applyBtn;

        checkInput.addEventListener("change", function () {
            applyBtn.disabled = state.busy || !checkInput.checked;
        });

        applyBtn.addEventListener("click", function () {
            runApply();
        });

        var discardBtn = el("button", "rk-src-btn", "Discard preview");
        discardBtn.type = "button";
        discardBtn.id = "rk-src-discard-btn";
        discardBtn.disabled = state.busy;
        ui.discardBtn = discardBtn;
        discardBtn.addEventListener("click", function () {
            state.stagedPreview = null;
            state.previewInvalidated = false;
            renderPreviewRegion();
            if (ui.previewBtn && typeof ui.previewBtn.focus === "function") {
                ui.previewBtn.focus();
            }
        });

        actBar.appendChild(applyBtn);
        actBar.appendChild(discardBtn);
        confirmBox.appendChild(actBar);
        card.appendChild(confirmBox);

        host.appendChild(card);
    }

    function renderAuditRegion() {
        var host = ui.auditRegion;
        host.textContent = "";

        var card = el("section", "rk-card");
        card.setAttribute("aria-labelledby", "rk-src-audit-heading");
        var h3 = el("h3", null, "Recent audit activity");
        h3.id = "rk-src-audit-heading";
        card.appendChild(h3);

        var rows = Array.isArray(state.audit) ? state.audit : [];
        if (!rows.length) {
            card.appendChild(el("div", "rk-src-empty", "No data source audit events have been recorded yet."));
            host.appendChild(card);
            return;
        }

        card.appendChild(panelNote("Trace a change",
            "Match the source ID and UTC time to the collector’s delivery log. Use the actor and action to distinguish an operator change from a scheduled update."));
        var wrap = el("div", "rk-src-table-wrap");
        var tbl = el("table", "rk-src-table");
        var thead = el("thead");
        var hr = el("tr");
        [
            ["Time (UTC)", false],
            ["Actor", false],
            ["Action", false],
            ["Source ID", false],
            ["Records", true]
        ].forEach(function (col) {
            var th = el("th", col[1] ? "rk-num" : null, col[0]);
            th.setAttribute("scope", "col");
            hr.appendChild(th);
        });
        thead.appendChild(hr);
        tbl.appendChild(thead);

        var tbody = el("tbody");
        rows.forEach(function (entry) {
            var tr = el("tr");
            var timeText = entry.at ? (formatUtc(entry.at) + " (" + formatAge(entry.at) + ")") : "Unknown";
            tr.appendChild(el("td", "rk-mono", timeText));
            tr.appendChild(el("td", null, entry.actor || "system"));
            tr.appendChild(el("td", null, entry.action || ""));
            tr.appendChild(el("td", "rk-mono", entry.source_id || ""));
            tr.appendChild(el("td", "rk-num", formatNum(entry.records)));
            tbody.appendChild(tr);
        });

        tbl.appendChild(tbody);
        wrap.appendChild(tbl);
        card.appendChild(wrap);
        host.appendChild(card);
    }

    function makeField(parent, opts) {
        var wrap = el("div", "rk-src-field" + (opts.wide ? " rk-src-field-wide" : ""));
        var id = "rk-src-field-" + opts.key;
        var helpId = "rk-src-help-" + opts.key;
        var errId = "rk-src-err-" + opts.key;

        var label = el("label", "rk-src-label");
        label.htmlFor = id;
        label.setAttribute("for", id);
        var labelText = el("span", null, opts.label);
        label.appendChild(labelText);
        var reqMark = null;
        if (opts.required || opts.dynamicRequired) {
            reqMark = el("span", "rk-src-req", "*");
            reqMark.setAttribute("aria-hidden", "true");
            if (opts.dynamicRequired && !opts.required) {
                reqMark.hidden = true;
            }
            label.appendChild(reqMark);
        }
        wrap.appendChild(label);

        var input;
        if (opts.type === "select") {
            input = el("select", "rk-src-select");
            (opts.choices || []).forEach(function (c) {
                var o = el("option", null, c[1]);
                o.value = c[0];
                input.appendChild(o);
            });
        } else if (opts.type === "textarea") {
            input = el("textarea", "rk-src-textarea");
            if (opts.rows) {
                input.rows = opts.rows;
            }
        } else {
            input = el("input", "rk-src-input");
            input.type = opts.type || "text";
            if (opts.min !== undefined) {
                input.min = String(opts.min);
            }
            if (opts.max !== undefined) {
                input.max = String(opts.max);
            }
            if (opts.step !== undefined) {
                input.step = String(opts.step);
            }
            if (opts.autocomplete) {
                input.setAttribute("autocomplete", opts.autocomplete);
            }
        }

        input.id = id;
        if (opts.placeholder) {
            input.placeholder = opts.placeholder;
        }
        if (opts.defaultValue !== undefined) {
            input.value = String(opts.defaultValue);
        }
        input.setAttribute("aria-describedby", helpId + " " + errId);
        input.addEventListener(opts.type === "select" ? "change" : "input", function () {
            invalidatePreview();
        });

        fieldInputs[opts.key] = input;

        if (opts.inlineButtons && opts.inlineButtons.length) {
            var rowMulti = el("div", "rk-src-inline-row");
            rowMulti.appendChild(input);
            opts.inlineButtons.forEach(function (btn) {
                rowMulti.appendChild(btn);
            });
            wrap.appendChild(rowMulti);
        } else if (opts.inlineButton) {
            var row = el("div", "rk-src-inline-row");
            row.appendChild(input);
            row.appendChild(opts.inlineButton);
            wrap.appendChild(row);
        } else {
            wrap.appendChild(input);
        }

        var help = el("div", "rk-src-help", opts.help || "");
        help.id = helpId;
        wrap.appendChild(help);

        var err = el("div", "rk-src-field-error", "");
        err.id = errId;
        err.setAttribute("role", "alert");
        fieldErrors[opts.key] = err;
        wrap.appendChild(err);

        parent.appendChild(wrap);
        return { wrap: wrap, input: input, labelText: labelText, reqMark: reqMark, help: help, err: err };
    }

    function buildEditorCard() {
        var card = el("section", "rk-card");
        card.setAttribute("aria-labelledby", "rk-src-editor-heading");

        var head = el("div", "rk-src-card-head");
        var headText = el("div");
        var h3 = el("h3", null, "Add or configure a data source");
        h3.id = "rk-src-editor-heading";
        ui.editorTitle = h3;
        headText.appendChild(h3);
        var sub = el("div", "rk-dim", "");
        ui.editorSubtitle = sub;
        headText.appendChild(sub);
        head.appendChild(headText);
        card.appendChild(head);

        var valSummary = el("div", "rk-src-validation-summary");
        ui.validationSummary = valSummary;
        card.appendChild(valSummary);

        // Shared datalist for canonical fields
        var dl = document.createElement("datalist");
        dl.id = "rk-src-canonical-fields";
        CANONICAL_FIELDS.forEach(function (name) {
            var opt = document.createElement("option");
            opt.value = name;
            dl.appendChild(opt);
        });
        card.appendChild(dl);

        var form = document.createElement("form");
        ui.form = form;
        form.setAttribute("novalidate", "novalidate");
        form.addEventListener("submit", function (e) {
            e.preventDefault();
            runPreview("rk-src-preview-btn");
        });

        // Fieldset 1 - Source identity & authority
        var fsIdentity = el("fieldset", "rk-src-fieldset");
        fsIdentity.appendChild(el("legend", null, "Source identity and authority"));
        fsIdentity.appendChild(panelNote("1. Identify the collector and the devices it covers",
            "Choose the profile that matches the fields you receive. If Splunk already converted Defender data to CIM Inventory fields, choose CIM Inventory. If it kept the Defender fields, choose Defender. Changing the profile, scope or transport after saving requires a new source ID."));
        var grid1 = el("div", "rk-src-grid");

        makeField(grid1, {
            key: "source_id",
            label: "Source ID",
            required: true,
            placeholder: "defender-win-prod",
            help: "Lowercase slug using letters, digits, hyphens, or underscores."
        });
        fieldInputs.source_id.addEventListener("input", function () {
            updateSecretStatus();
            updateDirectoryGuide();
            updatePushGuide();
        });

        makeField(grid1, {
            key: "label",
            label: "Display label",
            required: true,
            placeholder: "Microsoft Defender Windows inventory",
            help: "Readable label shown in source health and audit logs."
        });
        var profileField = makeField(grid1, {
            key: "profile",
            label: "Adapter profile",
            type: "select",
            required: true,
            choices: [],
            help: "A profile tells Riskability which fields contain the device ID, software name, version or other evidence. Choose Generic if no preset matches your data."
        });
        ui.profileExample = el("div", "rk-src-profile-example rk-help-note");
        ui.profileExample.id = "rk-src-profile-example";
        ui.profileExample.setAttribute("aria-live", "polite");
        profileField.help.appendChild(ui.profileExample);
        profileField.input.addEventListener("change", syncProfileExample);
        makeField(grid1, {
            key: "scope",
            label: "Coverage scope",
            required: true,
            defaultValue: "default",
            placeholder: "windows-workstations",
            help: "Lowercase slug naming the population this source covers. Complete snapshots replace only this source and scope."
        });
        makeField(grid1, {
            key: "priority",
            label: "Authority priority (1 to 100)",
            type: "number",
            required: true,
            min: 1,
            max: 100,
            defaultValue: "50",
            help: "Higher numbers win per asset and record kind when multiple sources report the same item."
        });
        makeField(grid1, {
            key: "stale_hours",
            label: "Stale threshold (hours)",
            type: "number",
            required: true,
            min: 1,
            max: 8760,
            defaultValue: "48",
            help: "Hours without new data before the source is marked stale. A successful poll can return no new data."
        });
        makeField(grid1, {
            key: "transport",
            label: "Transport",
            type: "select",
            required: true,
            choices: [
                ["file", "File or pasted export (manual upload or paste)"],
                ["index", "Splunk index (scheduled incremental delta)"],
                ["api", "HTTPS API (scheduled collection)"],
                ["directory", "Directory dropbox (scheduled inbox folder)"],
                ["push", "HTTP push (producer-initiated ingest endpoint)"]
            ],
            help: "Transport controls how the data arrives. The same Defender profile can read an uploaded export or a scheduled API response."
        });
        fieldInputs.transport.addEventListener("change", function () {
            syncTransportVisibility();
            invalidatePreview();
        });

        fsIdentity.appendChild(grid1);
        form.appendChild(fsIdentity);

        // Fieldset 2 - Transport & batch controls
        var fsBatch = el("fieldset", "rk-src-fieldset");
        fsBatch.appendChild(el("legend", null, "Transport and batch settings"));

        // Index transport group
        var indexGroup = el("div", "rk-src-grid");
        indexGroup.id = "rk-src-group-index";
        ui.indexGroup = indexGroup;

        indexGroup.appendChild(panelNote("2. Read events already collected by Splunk",
            "Use the index and sourcetype from a known event. Confirm the device and software fields are extracted. The first run reads the lookback window. Later runs read new events. An uninstall needs an explicit removal event."));

        makeField(indexGroup, {
            key: "index",
            label: "Splunk index",
            required: true,
            placeholder: "ep_inventory",
            help: "Existing Splunk index containing events for this source."
        });
        makeField(indexGroup, {
            key: "sourcetype",
            label: "Sourcetype",
            required: true,
            placeholder: "ms:defender:software",
            help: "Single literal sourcetype inside the named index."
        });
        makeField(indexGroup, {
            key: "lookback_days",
            label: "Lookback window (days)",
            type: "number",
            required: true,
            min: 1,
            max: 365,
            defaultValue: "7",
            help: "Number of days (1 to 365) read during initial load or reconcile."
        });

        var recWrap = el("div", "rk-src-field rk-src-field-wide");
        var recLabel = el("label", "rk-src-check");
        var recCheck = document.createElement("input");
        recCheck.type = "checkbox";
        recCheck.id = "rk-src-field-reconcile";
        recCheck.addEventListener("change", invalidatePreview);
        fieldInputs.reconcile = recCheck;
        recLabel.appendChild(recCheck);
        recLabel.appendChild(el("span", null, "Reconcile existing indexed data across the configured lookback window on this preview and apply"));
        recWrap.appendChild(recLabel);
        indexGroup.appendChild(recWrap);
        fsBatch.appendChild(indexGroup);

        // API transport group
        var apiGroup = el("div", "rk-src-grid");
        apiGroup.id = "rk-src-group-api";
        apiGroup.hidden = true;
        ui.apiGroup = apiGroup;

        var apiNoticeWrap = el("div", "rk-src-field rk-src-field-wide");
        apiNoticeWrap.appendChild(makeStatusBox(
            "",
            "API preview fetches the configured HTTPS endpoint",
            ["Previewing an HTTPS API source contacts the provider over HTTPS and normalizes the response before anything is saved. Credentials are sent separately from stored configuration."]
        ));
        var providerNote = panelNote("2. Choose the inventory endpoint for this profile", "");
        ui.apiHelp = providerNote.querySelector("span");
        apiNoticeWrap.appendChild(providerNote);
        fieldInputs.profile.addEventListener("change", syncApiVisibility);
        apiGroup.appendChild(apiNoticeWrap);

        makeField(apiGroup, {
            key: "url",
            label: "HTTPS API URL",
            type: "url",
            required: true,
            placeholder: "https://api.example.com/v1/inventory/software",
            help: "Use the full endpoint URL for a JSON response. Keep credentials out of the URL. See the downloaded API guide for each provider."
        });
        fieldInputs.url.addEventListener("input", updateSecretStatus);

        makeField(apiGroup, {
            key: "auth_type",
            label: "Authentication type",
            type: "select",
            required: true,
            choices: [
                ["none", "None (unauthenticated HTTPS GET)"],
                ["bearer", "Bearer token (Authorization header)"],
                ["basic", "HTTP Basic (username and password)"],
                ["oauth2", "OAuth 2.0 client credentials"],
                ["header", "Custom request header (header name and secret)"],
                ["tenable", "Tenable API keys (access key and secret key)"]
            ],
            help: "Select the authentication mechanism required by the API endpoint."
        });
        fieldInputs.auth_type.addEventListener("change", function () {
            syncApiVisibility();
            invalidatePreview();
        });

        var apiUserField = makeField(apiGroup, {
            key: "username",
            label: "Username",
            required: true,
            placeholder: "api-reader",
            help: "HTTP Basic username paired with the password below."
        });
        apiUserField.wrap.hidden = true;
        ui.apiUsernameWrap = apiUserField.wrap;
        ui.apiUsernameLabelText = apiUserField.labelText;
        ui.apiUsernameHelp = apiUserField.help;

        var apiTokenUrlField = makeField(apiGroup, {
            key: "token_url",
            label: "OAuth token URL",
            type: "url",
            required: true,
            placeholder: "https://auth.example.com/oauth2/token",
            help: "HTTPS endpoint used to obtain an OAuth 2.0 access token."
        });
        apiTokenUrlField.wrap.hidden = true;
        ui.apiTokenUrlWrap = apiTokenUrlField.wrap;
        fieldInputs.token_url.addEventListener("input", updateSecretStatus);

        var apiScopeOauthField = makeField(apiGroup, {
            key: "scope_oauth",
            label: "OAuth scope",
            placeholder: "inventory.read",
            help: "Optional space-delimited OAuth scopes requested from the token endpoint."
        });
        apiScopeOauthField.wrap.hidden = true;
        ui.apiScopeOAuthWrap = apiScopeOauthField.wrap;

        var apiSecretField = makeField(apiGroup, {
            key: "api_secret",
            label: "Credential secret",
            type: "password",
            dynamicRequired: true,
            autocomplete: "new-password",
            placeholder: "Enter credential secret",
            help: "Stored in Splunk password storage. Leave blank to reuse the current credential when editing the same endpoint."
        });
        apiSecretField.wrap.hidden = true;
        ui.apiSecretWrap = apiSecretField.wrap;
        ui.apiSecretLabelText = apiSecretField.labelText;
        ui.apiSecretReqMark = apiSecretField.reqMark;

        var apiSecretStatus = el("div", "rk-src-secret-status", "");
        apiSecretStatus.id = "rk-src-api-secret-status";
        ui.apiSecretStatus = apiSecretStatus;
        apiSecretField.wrap.insertBefore(apiSecretStatus, apiSecretField.help);

        apiGroup.appendChild(panelNote("Check that every page is included",
            "Start with automatic pagination. If the response nests rows under data then items, enter data.items as the records path. Compare the preview with the provider’s total. Leave snapshot off for filtered or incremental feeds."));
        makeField(apiGroup, {
            key: "pagination",
            label: "Pagination mode",
            type: "select",
            required: true,
            choices: [
                ["auto", "Auto-detect (Link header or cursor)"],
                ["link", "Link header (RFC 5988 next link)"],
                ["offset", "Offset and limit query parameters"],
                ["page", "Page number and size query parameters"],
                ["cursor", "Response cursor field and query parameter"],
                ["none", "None (single request)"]
            ],
            help: "Choose how Riskability pages through multi-page API responses."
        });
        fieldInputs.pagination.addEventListener("change", function () {
            syncApiVisibility();
            invalidatePreview();
        });

        makeField(apiGroup, {
            key: "records_path",
            label: "Records path (dot path)",
            placeholder: "data.items",
            help: "Optional dot-separated path to the record array in a JSON object response. Leave blank for top-level arrays."
        });

        var pageSizeField = makeField(apiGroup, {
            key: "page_size",
            label: "Page size (1 to 10000)",
            type: "number",
            required: true,
            min: 1,
            max: 10000,
            defaultValue: "100",
            help: "Number of records requested per page (1 to 10000)."
        });
        ui.apiPageSizeWrap = pageSizeField.wrap;

        var cursorFieldObj = makeField(apiGroup, {
            key: "cursor_field",
            label: "Cursor response field (dot path)",
            required: true,
            placeholder: "meta.next_cursor",
            help: "Dot-separated path to the next-page cursor token inside the JSON response."
        });
        cursorFieldObj.wrap.hidden = true;
        ui.apiCursorFieldWrap = cursorFieldObj.wrap;

        var cursorParamObj = makeField(apiGroup, {
            key: "cursor_param",
            label: "Cursor query parameter",
            defaultValue: "cursor",
            placeholder: "cursor",
            help: "Query parameter name carrying the cursor value on subsequent page requests."
        });
        cursorParamObj.wrap.hidden = true;
        ui.apiCursorParamWrap = cursorParamObj.wrap;

        var offsetParamObj = makeField(apiGroup, {
            key: "offset_param",
            label: "Offset query parameter",
            defaultValue: "offset",
            placeholder: "offset",
            help: "Query parameter name carrying the record offset on paginated requests."
        });
        offsetParamObj.wrap.hidden = true;
        ui.apiOffsetParamWrap = offsetParamObj.wrap;

        var pageParamObj = makeField(apiGroup, {
            key: "page_param",
            label: "Page query parameter",
            defaultValue: "page",
            placeholder: "page",
            help: "Query parameter name carrying the 1-based page number on paginated requests."
        });
        pageParamObj.wrap.hidden = true;
        ui.apiPageParamWrap = pageParamObj.wrap;

        var apiSnapWrap = el("div", "rk-src-field rk-src-field-wide");
        var apiSnapLabel = el("label", "rk-src-check");
        var apiSnapCheck = document.createElement("input");
        apiSnapCheck.type = "checkbox";
        apiSnapCheck.id = "rk-src-field-snapshot";
        apiSnapCheck.addEventListener("change", function () {
            syncApiVisibility();
            invalidatePreview();
        });
        fieldInputs.snapshot = apiSnapCheck;
        apiSnapLabel.appendChild(apiSnapCheck);
        apiSnapLabel.appendChild(el("span", null, "Treat each API pull as a full snapshot (replaces absent records for this source and scope)"));
        apiSnapWrap.appendChild(apiSnapLabel);

        var apiSnapNote = el("div", "rk-src-group-gap");
        apiSnapNote.appendChild(makeStatusBox(
            "rk-warn",
            "Automatic snapshot removal limit enabled",
            ["Snapshot pulls replace records owned by this source and scope subject to the maximum removal percentage below. Empty snapshots are always rejected."]
        ));
        apiSnapNote.hidden = true;
        ui.apiSnapshotNote = apiSnapNote;
        apiSnapWrap.appendChild(apiSnapNote);
        apiGroup.appendChild(apiSnapWrap);

        fsBatch.appendChild(apiGroup);

        // Directory dropbox transport group
        var directoryGroup = el("div", "rk-src-grid");
        directoryGroup.id = "rk-src-group-directory";
        directoryGroup.hidden = true;
        ui.directoryGroup = directoryGroup;

        var dirNoticeWrap = el("div", "rk-src-field rk-src-field-wide");
        dirNoticeWrap.appendChild(makeStatusBox(
            "",
            "Configuration-only setup for fixed inbox dropbox",
            ["Preview and apply create the source configuration without uploading a file. Producers place CSV, JSON, or NDJSON exports in the fixed inbox directory and drop a *.ready.json manifest declaring snapshot, delta, or heartbeat mode."]
        ));
        directoryGroup.appendChild(dirNoticeWrap);
        directoryGroup.appendChild(panelNote("2. Schedule the export on the collector",
            "Run riskability-send file after each successful export. It writes the data before the ready manifest. The poller waits for the next sequence. If a file is skipped, check the sequence and checksum before retrying."));

        var dirPathWrap = el("div", "rk-src-field rk-src-field-wide");
        dirPathWrap.appendChild(el("span", "rk-src-label", "Fixed inbox directory"));
        var dirPathBox = el("div", "rk-src-path-box");
        var dirPathVal = el("span", null, directoryPathFor(""));
        dirPathVal.id = "rk-src-dir-path";
        ui.dirPathValue = dirPathVal;
        dirPathBox.appendChild(dirPathVal);

        var dirCopyStatus = el("span", "rk-src-copy-status", "");
        dirCopyStatus.setAttribute("role", "status");
        dirCopyStatus.setAttribute("aria-live", "polite");
        var dirCopyBtn = el("button", "rk-src-btn rk-src-btn-sm", "Copy path");
        dirCopyBtn.type = "button";
        dirCopyBtn.id = "rk-src-dir-copy-btn";
        dirCopyBtn.addEventListener("click", function () {
            copyTextToClipboard(dirPathVal.textContent).then(function (ok) {
                dirCopyStatus.textContent = ok ? "Inbox path copied." : "Select and copy the path above.";
            });
        });
        dirPathBox.appendChild(dirCopyBtn);
        dirPathWrap.appendChild(dirPathBox);
        dirPathWrap.appendChild(dirCopyStatus);
        dirPathWrap.appendChild(el("div", "rk-src-help",
            "Write the export first. Publish the matching <sequence>.ready.json manifest last, with the SHA-256 digest and verified row count. The downloadable sender does both steps."));

        var dirDetails = el("details", "rk-src-details");
        dirDetails.appendChild(el("summary", "rk-src-summary", "Example *.ready.json manifest format"));
        var dirPre = el("pre", "rk-src-code", "");
        dirPre.id = "rk-src-dir-manifest-example";
        ui.dirManifestExample = dirPre;
        dirDetails.appendChild(dirPre);
        dirPathWrap.appendChild(dirDetails);
        directoryGroup.appendChild(dirPathWrap);

        fsBatch.appendChild(directoryGroup);

        // HTTP push transport group
        var pushGroup = el("div", "rk-src-grid");
        pushGroup.id = "rk-src-group-push";
        pushGroup.hidden = true;
        ui.pushGroup = pushGroup;

        var pushNoticeWrap = el("div", "rk-src-field rk-src-field-wide");
        pushNoticeWrap.appendChild(makeStatusBox(
            "",
            "Configuration-only setup for HTTP push ingest",
            ["Preview and apply create the source configuration and store its source-scoped token without importing rows. Producers authenticate to Splunk and POST JSON containing source_id, token, and batch (snapshot, delta, or heartbeat) to " + PUSH_INGEST_PATH + "."]
        ));
        pushGroup.appendChild(pushNoticeWrap);
        pushGroup.appendChild(panelNote("2. Prepare the sending system",
            "Copy the token into the producer’s secret store before applying. Schedule riskability-send push after each successful export. The sender needs both the source token and authenticated Splunk access with riskability_ingest. Update the producer when rotating the token."));

        var pushGenBtn = el("button", "rk-src-btn rk-src-btn-sm rk-src-btn-primary", "Generate random token");
        pushGenBtn.type = "button";
        pushGenBtn.id = "rk-src-push-generate-btn";

        var pushCopyBtn = el("button", "rk-src-btn rk-src-btn-sm", "Copy token");
        pushCopyBtn.type = "button";
        pushCopyBtn.id = "rk-src-push-copy-btn";
        pushCopyBtn.disabled = true;
        ui.pushCopyBtn = pushCopyBtn;

        var pushToggleVisBtn = el("button", "rk-src-btn rk-src-btn-sm", "Show");
        pushToggleVisBtn.type = "button";
        pushToggleVisBtn.id = "rk-src-push-toggle-vis-btn";
        pushToggleVisBtn.setAttribute("aria-pressed", "false");
        ui.pushToggleVisBtn = pushToggleVisBtn;

        var pushSecretField = makeField(pushGroup, {
            key: "push_secret",
            label: "Source-scoped push token",
            type: "password",
            wide: true,
            dynamicRequired: true,
            autocomplete: "new-password",
            placeholder: "Click Generate random token or paste a strong secret",
            inlineButtons: [pushGenBtn, pushCopyBtn, pushToggleVisBtn],
            help: "Copy the token before applying. You cannot retrieve it later. Leave blank to keep an existing token."
        });
        ui.pushSecretReqMark = pushSecretField.reqMark;

        var pushSecretStatus = el("div", "rk-src-secret-status", "");
        pushSecretStatus.id = "rk-src-push-secret-status";
        ui.pushSecretStatus = pushSecretStatus;
        pushSecretField.wrap.insertBefore(pushSecretStatus, pushSecretField.help);

        var pushCopyStatus = el("div", "rk-src-copy-status", "");
        pushCopyStatus.id = "rk-src-push-copy-status";
        pushCopyStatus.setAttribute("role", "status");
        pushCopyStatus.setAttribute("aria-live", "polite");
        ui.pushCopyStatus = pushCopyStatus;
        pushSecretField.wrap.insertBefore(pushCopyStatus, pushSecretField.help);

        fieldInputs.push_secret.addEventListener("input", function () {
            pushCopyStatus.textContent = "";
            updateSecretStatus();
        });

        pushGenBtn.addEventListener("click", function () {
            clearFieldErrors();
            try {
                var hex = generatePushSecretHex();
                fieldInputs.push_secret.value = hex;
                fieldInputs.push_secret.type = "text";
                pushToggleVisBtn.textContent = "Hide";
                pushToggleVisBtn.setAttribute("aria-pressed", "true");
                pushCopyStatus.textContent = "Generated a 32-byte random hex token. Copy it now before applying.";
                updateSecretStatus();
                invalidatePreview();
            } catch (err) {
                showValidationErrors([{ field: "push_secret", message: err.message }]);
            }
        });

        pushCopyBtn.addEventListener("click", function () {
            var val = fieldInputs.push_secret.value.trim();
            if (!val) {
                return;
            }
            copyTextToClipboard(val).then(function (ok) {
                pushCopyStatus.textContent = ok
                    ? "Push token copied to clipboard."
                    : "Clipboard access unavailable. Show and copy the token from the input field.";
            });
        });

        pushToggleVisBtn.addEventListener("click", function () {
            var showing = fieldInputs.push_secret.type === "text";
            fieldInputs.push_secret.type = showing ? "password" : "text";
            pushToggleVisBtn.textContent = showing ? "Show" : "Hide";
            pushToggleVisBtn.setAttribute("aria-pressed", showing ? "false" : "true");
        });

        var pushDetailsWrap = el("div", "rk-src-field rk-src-field-wide");
        var pushDetails = el("details", "rk-src-details");
        pushDetails.appendChild(el("summary", "rk-src-summary", "Example POST body for " + PUSH_INGEST_PATH));
        var pushPre = el("pre", "rk-src-code", "");
        pushPre.id = "rk-src-push-payload-example";
        ui.pushPayloadExample = pushPre;
        pushDetails.appendChild(pushPre);
        pushDetailsWrap.appendChild(pushDetails);
        pushGroup.appendChild(pushDetailsWrap);

        fsBatch.appendChild(pushGroup);

        // Shared schedule group (interval_minutes for index, api, directory)
        var scheduleGroup = el("div", "rk-src-grid rk-src-group-gap");
        scheduleGroup.id = "rk-src-group-schedule";
        scheduleGroup.hidden = true;
        ui.scheduleGroup = scheduleGroup;
        scheduleGroup.appendChild(panelNote("Match the schedule to the collector",
            "For an hourly export, start with a 60-minute interval and a stale threshold above one hour to allow for delays. Polling more often cannot make the collector produce fresher data."));

        makeField(scheduleGroup, {
            key: "interval_minutes",
            label: "Run interval (minutes)",
            type: "number",
            required: true,
            min: 5,
            max: 10080,
            step: 5,
            defaultValue: "60",
            help: "Scheduled poll cadence in minutes (5 to 10080 in multiples of 5, default 60)."
        });
        fsBatch.appendChild(scheduleGroup);

        // Shared removal fuse group (max_removal_percent for api snapshot, directory, push)
        var removalFuseGroup = el("div", "rk-src-grid rk-src-group-gap");
        removalFuseGroup.id = "rk-src-group-removal-fuse";
        removalFuseGroup.hidden = true;
        ui.removalFuseGroup = removalFuseGroup;
        removalFuseGroup.appendChild(panelNote("Set a limit for unexpected removals",
            "With 100 software records and a 20 percent limit, a snapshot missing 21 would be rejected. Check the export scope and page count before raising the limit. Set it to zero to block all removals by absence."));

        makeField(removalFuseGroup, {
            key: "max_removal_percent",
            label: "Snapshot removal limit (max percent 0 to 100)",
            type: "number",
            required: true,
            min: 0,
            max: 100,
            defaultValue: "20",
            help: "Limits automatic removals per evidence type. Default 20 percent. Empty snapshots and loss of the entire software section require explicit removals."
        });
        fsBatch.appendChild(removalFuseGroup);

        // File transport group
        var fileGroup = el("div", "rk-src-grid");
        fileGroup.id = "rk-src-group-file";
        ui.fileGroup = fileGroup;
        fileGroup.appendChild(panelNote("2. Import one export at a time",
            "Choose Delta for changes only. Use Snapshot for a complete replacement and Heartbeat to report contact without refreshing inventory. For recurring files, select Directory dropbox instead."));

        makeField(fileGroup, {
            key: "mode",
            label: "Batch mode",
            type: "select",
            required: true,
            choices: [
                ["delta", "Delta (incremental additions, updates, explicit removals)"],
                ["snapshot", "Snapshot (replace this source and scope when verified complete)"],
                ["heartbeat", "Heartbeat (advance contact time without changing records)"]
            ],
            help: "Delta updates by stable identity. Snapshot replaces this source and scope only when completeness is verified."
        });
        fieldInputs.mode.addEventListener("change", function () {
            syncFileModeVisibility();
            invalidatePreview();
        });

        makeField(fileGroup, {
            key: "format",
            label: "Input format",
            type: "select",
            required: true,
            choices: [
                ["auto", "Auto-detect"],
                ["csv", "CSV"],
                ["json", "JSON"],
                ["ndjson", "NDJSON (one JSON object per line)"]
            ],
            help: "Leave on Auto-detect or choose CSV, JSON, or NDJSON explicitly."
        });

        var hbNote = el("div", "rk-src-field rk-src-field-wide");
        hbNote.appendChild(makeStatusBox(
            "",
            "Heartbeat mode keeps existing inventory intact",
            ["Heartbeat advances last contact time for this source without adding, replacing, or removing records. File or pasted data is optional."]
        ));
        hbNote.hidden = true;
        ui.heartbeatNote = hbNote;
        fileGroup.appendChild(hbNote);

        // Snapshot completeness box
        var snapBox = el("div", "rk-src-snapshot-box");
        snapBox.hidden = true;
        ui.snapshotBox = snapBox;
        snapBox.appendChild(panelNote("Count the input records",
            "Use the collector’s total before normalization. Exclude the CSV header. A JSON array of 50 objects counts as 50 even on one line. A single SBOM document counts as one. Check the detected line count before using it."));

        snapBox.appendChild(makeStatusBox(
            "rk-warn",
            "Verified completeness required before replacing scope",
            ["A snapshot replaces only records owned by this source and scope, and only when you explicitly confirm completeness with the expected input row count. Unverified snapshots never retire records."]
        ));

        var compLabel = el("label", "rk-src-check");
        var compCheck = document.createElement("input");
        compCheck.type = "checkbox";
        compCheck.id = "rk-src-field-complete";
        compCheck.addEventListener("change", function () {
            syncFileModeVisibility();
            invalidatePreview();
        });
        fieldInputs.complete = compCheck;
        compLabel.appendChild(compCheck);
        compLabel.appendChild(el("span", null, "Confirm this snapshot is complete for the declared source and scope"));
        snapBox.appendChild(compLabel);

        var useCountBtn = el("button", "rk-src-btn rk-src-btn-sm", "Use detected line count");
        useCountBtn.type = "button";
        useCountBtn.addEventListener("click", function () {
            var count = estimateLineCount(currentBatchText());
            fieldInputs.expected_count.value = String(count);
            invalidatePreview();
        });

        var expField = makeField(snapBox, {
            key: "expected_count",
            label: "Expected input row count",
            type: "number",
            min: 0,
            dynamicRequired: true,
            placeholder: "e.g. 1250",
            inlineButton: useCountBtn,
            help: "Required on a complete snapshot. The server checks this count against parsed input rows before allowing scope replacement."
        });
        ui.expectedCountRow = expField.wrap;
        ui.expectedReqMark = expField.reqMark;

        var detectedHint = el("div", "rk-src-help", "");
        ui.detectedCountHint = detectedHint;
        snapBox.appendChild(detectedHint);

        fileGroup.appendChild(snapBox);

        // File selector + paste box
        var filePickerWrap = el("div", "rk-src-field rk-src-field-wide");
        var fileLabel = el("label", "rk-src-label", "Select export file");
        fileLabel.htmlFor = "rk-src-file-input";
        fileLabel.setAttribute("for", "rk-src-file-input");
        filePickerWrap.appendChild(fileLabel);

        var fileBar = el("div", "rk-src-file-bar");
        var fileInput = document.createElement("input");
        fileInput.type = "file";
        fileInput.id = "rk-src-file-input";
        fileInput.className = "rk-src-file-input";
        fileInput.accept = ".csv,.json,.ndjson,.jsonl,.txt";
        fileInput.addEventListener("change", function () {
            var f = fileInput.files && fileInput.files[0] ? fileInput.files[0] : null;
            handleFileSelected(f);
        });
        ui.fileInput = fileInput;
        fileBar.appendChild(fileInput);

        var fileMeta = el("span", "rk-src-file-meta", "No file selected.");
        ui.fileMeta = fileMeta;
        fileBar.appendChild(fileMeta);

        var clearFileBtn = el("button", "rk-src-btn rk-src-btn-sm", "Clear file");
        clearFileBtn.type = "button";
        clearFileBtn.hidden = true;
        clearFileBtn.addEventListener("click", function () {
            clearLoadedFile();
            invalidatePreview();
        });
        ui.clearFileBtn = clearFileBtn;
        fileBar.appendChild(clearFileBtn);

        filePickerWrap.appendChild(fileBar);
        fileGroup.appendChild(filePickerWrap);

        var dataField = makeField(fileGroup, {
            key: "data",
            label: "Paste export data (CSV, JSON, or NDJSON)",
            type: "textarea",
            rows: 7,
            wide: true,
            placeholder: "Paste CSV, JSON, or NDJSON export rows here, or select a file above.",
            help: "Export text is normalized on this search head during preview and never sent to external hosts."
        });
        dataField.input.addEventListener("input", updateDataMeter);

        var meter = el("div", "rk-src-meter");
        ui.dataMeter = meter;
        dataField.wrap.insertBefore(meter, dataField.help);

        fsBatch.appendChild(fileGroup);

        // Shared batch metadata row (batch_id, sequence, observed_at) for file, index, api
        var batchMetaGrid = el("div", "rk-src-grid rk-src-group-gap");
        batchMetaGrid.id = "rk-src-group-batch-meta";
        ui.batchMetaGroup = batchMetaGrid;
        batchMetaGrid.appendChild(panelNote("Keep deliveries in order",
            "Each new batch needs a unique ID and the next sequence number. If a preview is rejected, correct the same batch before advancing. For an older file, set Observed at to the original collection time so the upload does not make old data look fresh."));

        var genBatchBtn = el("button", "rk-src-btn rk-src-btn-sm", "Generate ID");
        genBatchBtn.type = "button";
        genBatchBtn.addEventListener("click", function () {
            fieldInputs.batch_id.value = makeBatchId(fieldInputs.source_id.value.trim());
            invalidatePreview();
        });
        makeField(batchMetaGrid, {
            key: "batch_id",
            label: "Batch ID",
            required: true,
            defaultValue: makeBatchId("source"),
            inlineButton: genBatchBtn,
            help: "Unique identifier recorded in batch state and audit history."
        });

        makeField(batchMetaGrid, {
            key: "sequence",
            label: "Batch sequence",
            type: "number",
            required: true,
            min: 1,
            defaultValue: "1",
            help: "Positive whole number. Defaults to previous sequence plus 1 when editing an existing source."
        });

        var nowBtn = el("button", "rk-src-btn rk-src-btn-sm", "Use current time");
        nowBtn.type = "button";
        nowBtn.addEventListener("click", function () {
            fieldInputs.observed_at.value = String(nowEpoch());
            updateObservedHint();
            invalidatePreview();
        });
        var obsField = makeField(batchMetaGrid, {
            key: "observed_at",
            label: "Observed time (epoch seconds)",
            type: "number",
            required: true,
            min: 1,
            defaultValue: String(nowEpoch()),
            inlineButton: nowBtn,
            help: "Observation timestamp in Unix epoch seconds."
        });
        ui.observedHint = obsField.help;
        obsField.input.addEventListener("input", updateObservedHint);

        fsBatch.appendChild(batchMetaGrid);
        form.appendChild(fsBatch);

        // Fieldset 3 - Field mapping
        var fsMapping = el("fieldset", "rk-src-fieldset");
        fsMapping.appendChild(el("legend", null, "Field mapping"));
        fsMapping.appendChild(panelNote("3. Map fields only when the profile needs help",
            "Try the profile defaults first. If your export calls the device ID MachineId, enter device_id on the left and MachineId on the right. Map version to InstalledVersion the same way. Use =software for kind only when every row describes software."));

        var mappingList = el("div", "rk-src-kv-list");
        ui.mappingList = mappingList;
        fsMapping.appendChild(mappingList);

        var mapActions = el("div", "rk-src-kv-actions");
        var addMapBtn = el("button", "rk-src-btn rk-src-btn-sm", "Add mapping row");
        addMapBtn.type = "button";
        addMapBtn.id = "rk-src-add-mapping";
        addMapBtn.addEventListener("click", function () {
            mappingRows.push({ key: "", value: "" });
            renderKvRows("mapping");
            var last = mappingRows[mappingRows.length - 1];
            if (last && last._keyEl && typeof last._keyEl.focus === "function") {
                last._keyEl.focus();
            }
            invalidatePreview();
        });
        mapActions.appendChild(addMapBtn);
        fsMapping.appendChild(mapActions);
        form.appendChild(fsMapping);

        // Fieldset 4 - Identity crosswalk
        var fsIdent = el("fieldset", "rk-src-fieldset");
        fsIdent.appendChild(el("legend", null, "Identity crosswalk"));
        fsIdent.appendChild(panelNote("4. Link devices across collectors only when you can verify the match",
            "Leave this empty for a standalone source. If Defender device A17 and CMDB device B92 are the same laptop, map each ID to laptop-42 in its own source. Verify the device first. Names and IP addresses can be reused, and saved links are pinned."));

        var identList = el("div", "rk-src-kv-list");
        ui.identityList = identList;
        fsIdent.appendChild(identList);

        var identActions = el("div", "rk-src-kv-actions");
        var addIdentBtn = el("button", "rk-src-btn rk-src-btn-sm", "Add crosswalk row");
        addIdentBtn.type = "button";
        addIdentBtn.id = "rk-src-add-identity";
        addIdentBtn.addEventListener("click", function () {
            identityRows.push({ key: "", value: "" });
            renderKvRows("identities");
            var last = identityRows[identityRows.length - 1];
            if (last && last._keyEl && typeof last._keyEl.focus === "function") {
                last._keyEl.focus();
            }
            invalidatePreview();
        });
        identActions.appendChild(addIdentBtn);
        fsIdent.appendChild(identActions);

        var bulkDetails = el("details", "rk-src-details");
        bulkDetails.appendChild(el("summary", "rk-src-summary", "Bulk paste crosswalk pairs"));
        var bulkBox = el("div", "rk-src-bulk-box");
        bulkBox.appendChild(el("div", "rk-dim",
            "Enter one pair per line using native_device_id=shared_asset_alias or native_device_id,shared_asset_alias."));
        var bulkArea = el("textarea", "rk-src-textarea");
        bulkArea.rows = 4;
        bulkArea.id = "rk-src-bulk-identities";
        bulkArea.setAttribute("aria-label", "Bulk identity crosswalk pairs");
        bulkArea.placeholder = "defender-dev-001=asset-corp-web-01\ndefender-dev-002=asset-corp-db-01";
        bulkBox.appendChild(bulkArea);

        var bulkRow = el("div", "rk-src-kv-actions");
        var parseBulkBtn = el("button", "rk-src-btn rk-src-btn-sm", "Add pasted pairs");
        parseBulkBtn.type = "button";
        var bulkStatus = el("span", "rk-dim", "");
        parseBulkBtn.addEventListener("click", function () {
            var count = parseBulkCrosswalk(bulkArea.value);
            bulkStatus.textContent = count > 0
                ? ("Loaded " + formatNum(count) + " crosswalk pairs.")
                : "No valid pairs found. Use native_id=shared_alias per line.";
            if (count > 0) {
                bulkArea.value = "";
            }
        });
        bulkRow.appendChild(parseBulkBtn);
        bulkRow.appendChild(bulkStatus);
        bulkBox.appendChild(bulkRow);
        bulkDetails.appendChild(bulkBox);
        fsIdent.appendChild(bulkDetails);
        form.appendChild(fsIdent);

        // Primary form action bar
        form.appendChild(panelNote("5. Preview, confirm and verify",
            "Preview impact shows what would change. Editing the form clears the preview. Confirm and apply within 30 minutes, then check Hosts → Collector evidence. The next match updates Findings."));
        var bar = el("div", "rk-src-actions");
        var previewBtn = el("button", "rk-src-btn rk-src-btn-primary", "Preview impact");
        previewBtn.type = "submit";
        previewBtn.id = "rk-src-preview-btn";
        ui.previewBtn = previewBtn;

        var resetBtn = el("button", "rk-src-btn", "Reset form");
        resetBtn.type = "button";
        resetBtn.id = "rk-src-reset-btn";
        resetBtn.addEventListener("click", function () {
            resetFormToNew();
            setLiveNotice("", "", []);
            if (fieldInputs.source_id && typeof fieldInputs.source_id.focus === "function") {
                fieldInputs.source_id.focus();
            }
        });
        ui.resetBtn = resetBtn;

        bar.appendChild(previewBtn);
        bar.appendChild(resetBtn);
        form.appendChild(bar);
        card.appendChild(form);

        return card;
    }

    function buildLayout() {
        root.textContent = "";

        var liveNotice = el("div", "rk-src-live-region");
        liveNotice.setAttribute("role", "status");
        liveNotice.setAttribute("aria-live", "polite");
        ui.liveNotice = liveNotice;
        root.appendChild(liveNotice);

        var globalError = el("div", "rk-src-live-region");
        ui.globalError = globalError;
        root.appendChild(globalError);

        var overviewRegion = el("div", "rk-src-region");
        overviewRegion.appendChild(el("div", "rk-loading", "Loading configured sources..."));
        ui.overviewRegion = overviewRegion;
        root.appendChild(overviewRegion);

        var sourcesRegion = el("div", "rk-src-region");
        ui.sourcesRegion = sourcesRegion;
        root.appendChild(sourcesRegion);

        var sourceSampleRegion = el("div", "rk-src-region");
        ui.sourceSampleRegion = sourceSampleRegion;
        root.appendChild(sourceSampleRegion);

        var editorCard = buildEditorCard();
        ui.editorCard = editorCard;
        root.appendChild(editorCard);

        var previewRegion = el("div", "rk-src-region");
        previewRegion.setAttribute("aria-live", "polite");
        ui.previewRegion = previewRegion;
        root.appendChild(previewRegion);

        var auditRegion = el("div", "rk-src-region");
        ui.auditRegion = auditRegion;
        root.appendChild(auditRegion);

        fieldInputs.username.addEventListener("input", updateSecretStatus);
        fieldInputs.scope_oauth.addEventListener("input", updateSecretStatus);
        syncProfileOptions();
        renderKvRows("mapping");
        renderKvRows("identities");
        updateDraftHeader();
        syncTransportVisibility();
        updateObservedHint();
        updateDataMeter();
    }

    function refreshData(announceRefresh) {
        setBusy(true);
        return request("GET").then(function (data) {
            if (state.stagedPreview && state.revision !== String(data.revision)) {
                invalidatePreview();
            }
            state.loaded = true;
            state.revision = data.revision !== undefined && data.revision !== null ? String(data.revision) : "";
            state.profiles = (data.profiles && typeof data.profiles === "object") ? data.profiles : {};
            state.sources = Array.isArray(data.sources) ? data.sources : [];
            state.audit = Array.isArray(data.audit) ? data.audit : [];
            state.limits = (data.limits && typeof data.limits === "object") ? data.limits : { max_bytes: 0, max_records: 0, inbox_root: "" };

            if (state.editingSourceId) {
                var refreshed = findSource(state.editingSourceId);
                if (refreshed && refreshed.config) {
                    state.editingHasSecret = refreshed.config.has_secret === true;
                }
            }

            setFatalError("", "");
            syncProfileOptions();
            renderOverviewRegion();
            renderSourcesRegion();
            renderSourceSampleRegion();
            renderAuditRegion();
            updateDataMeter();
            updateSecretStatus();
            updateDirectoryGuide();

            if (announceRefresh) {
                setLiveNotice("rk-good", "Data sources refreshed", [
                    "Loaded " + formatNum(state.sources.length) + " configured sources at revision " + (state.revision || "current") + ". Your form draft was preserved."
                ]);
            }
        }).catch(function (err) {
            if (!state.loaded) {
                setFatalError("Data sources could not be loaded", err.message);
            } else {
                setLiveNotice("rk-bad", "Refresh failed", [err.message]);
            }
        }).then(function () {
            setBusy(false);
            if (state.restoreFocusId) {
                var fid = state.restoreFocusId;
                state.restoreFocusId = null;
                var target = document.getElementById(fid);
                if (target && typeof target.focus === "function" && !target.disabled) {
                    target.focus();
                }
            }
        });
    }

    buildLayout();
    refreshData(false);
})();
