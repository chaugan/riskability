/*
 * Feed administration page.
 *
 * Talks to the app's own REST endpoint through Splunk Web's splunkd proxy. Two
 * things about that are easy to get wrong and are handled explicitly here:
 *
 *  - The proxy requires a CSRF token, taken from the splunkweb_csrf_token_<port>
 *    cookie and sent as X-Splunk-Form-Key. Without it every POST is a 401 that
 *    looks like a permissions problem.
 *  - URLs must be built relative to the Splunk root endpoint. This instance may
 *    be served under a path prefix by a reverse proxy, so anything hard-coded to
 *    start with /en-US/ breaks the moment it is.
 */
(function () {
    "use strict";

    // Everything from the server is treated as text, never as markup: advisory
    // titles and source names come from third-party feeds.
    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    // Static assets are served from the app's own namespace, and like every
    // other URL here it must be built relative to the Splunk root endpoint so
    // it survives being served under a reverse-proxy path prefix.
    function staticUrl(rel) {
        // The feed builder zip ships with the main riskability app, and this
        // page now lives in the configuration app, so the path names the app
        // it belongs to rather than assuming its own. Splunk serves static
        // files per app under /static/app/<app>/, across app boundaries.
        return splunkRoot() + "/static/app/riskability/" + rel;
    }

    function splunkRoot() {
        // .../app/riskability/riskability_admin -> everything before /app/
        var path = window.location.pathname;
        var i = path.indexOf("/app/");
        if (i < 0) return "";
        return path.slice(0, i);
    }

    function endpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/feed";
    }

    function csrfToken() {
        var m = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : "";
    }

    function request(method, body) {
        var headers = { "X-Splunk-Form-Key": csrfToken(), "X-Requested-With": "XMLHttpRequest" };
        var opts = { method: method, headers: headers, credentials: "same-origin" };
        if (body !== undefined) {
            headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(body);
        }
        return fetch(endpoint(), opts).then(function (r) {
            return r.text().then(function (text) {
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
                        throw new Error("Permission denied (HTTP 403). This action requires admin_all_objects.");
                    }
                    throw new Error((parsed && data.error) ? data.error : ("HTTP " + r.status));
                }
                if (!parsed) {
                    throw new Error("Unexpected non-JSON response from server (HTTP " + r.status + ").");
                }
                if (data.error) {
                    throw new Error(data.error);
                }
                return data;
            });
        });
    }

    function humanBytes(n) {
        if (n === null || n === undefined) return "unknown";
        var units = ["B", "KB", "MB", "GB"], i = 0;
        while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
        return (i === 0 ? n : n.toFixed(1)) + " " + units[i];
    }

    function humanAge(epochSeconds) {
        if (!epochSeconds) return "never";
        var secs = Math.floor(Date.now() / 1000) - epochSeconds;
        if (secs < 3600) return Math.max(0, Math.floor(secs / 60)) + " minutes ago";
        if (secs < 86400) return Math.floor(secs / 3600) + " hours ago";
        return Math.floor(secs / 86400) + " days ago";
    }

    function ageClass(epochSeconds) {
        if (!epochSeconds) return "rk-bad";
        var days = (Date.now() / 1000 - epochSeconds) / 86400;
        if (days > 30) return "rk-bad";
        if (days > 7) return "rk-warn";
        return "rk-good";
    }

    function pad2(n) {
        return n < 10 ? "0" + n : String(n);
    }

    function formatClock(d) {
        return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) +
            " " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()) + ":" + pad2(d.getSeconds());
    }

    function isBusyState(st) {
        return ["queued", "importing", "cleaning", "fetching"].indexOf(st && st.state) >= 0;
    }

    var root = document.getElementById("riskability-admin");
    if (!root) return;

    // Persistent UI references so 3-second polling only refreshes status and
    // staged-list regions instead of discarding unsaved inputs, file picks,
    // checkboxes, or keyboard focus.
    var ui = null;
    var onlineState = null;
    var onlineCheckedAt = null;
    var lastStagedKey = null;

    function buildSkeleton(state) {
        root.textContent = "";

        // ---- poll error region (shown only when a background poll fails) ----
        var pollErr = el("div", "rk-poll-error");
        pollErr.setAttribute("role", "status");
        pollErr.setAttribute("aria-live", "polite");
        root.appendChild(pollErr);

        // ---- active feed card ----------------------------------------------
        var feedCard = el("div", "rk-card");
        feedCard.appendChild(el("h3", null, "Active vulnerability feed"));
        var feedProgress = el("div", "rk-feed-progress");
        feedProgress.setAttribute("role", "status");
        feedProgress.setAttribute("aria-live", "polite");
        var feedBody = el("div", "rk-feed-body");
        feedCard.appendChild(feedProgress);
        feedCard.appendChild(feedBody);
        root.appendChild(feedCard);

        // ---- index names card (built once; edits survive polls) ------------
        var idx = buildIndexCard(state);
        root.appendChild(idx.card);

        // ---- staged bundles + upload card ----------------------------------
        var stagedCard = el("div", "rk-card");
        stagedCard.appendChild(el("h3", null, "Staged bundles"));
        var dir = el("p", "rk-dim");
        var dirCode = el("code", null, state.incoming_dir || "");
        dir.appendChild(document.createTextNode("Copy bundles to "));
        dir.appendChild(dirCode);
        dir.appendChild(document.createTextNode(" on this search head, or upload one below."));
        stagedCard.appendChild(dir);

        var stagedList = el("div", "rk-staged-list");
        stagedCard.appendChild(stagedList);

        var upload = buildUploadSection();
        stagedCard.appendChild(upload.wrap);
        root.appendChild(stagedCard);

        // ---- build scripts card (static; built once) -----------------------
        root.appendChild(buildScriptsCard());

        // ---- online fetch card (built once; never auto-probes) -------------
        var online = buildOnlineCard();
        root.appendChild(online.card);

        ui = {
            pollErr: pollErr,
            feedProgress: feedProgress,
            feedBody: feedBody,
            idx: idx,
            dirCode: dirCode,
            stagedList: stagedList,
            upload: upload,
            online: online
        };
    }

    function updateFeedCard(state) {
        var feed = state.feed;
        var st = state.status || {};

        ui.feedProgress.textContent = "";
        if (["queued", "importing", "cleaning"].indexOf(st.state) >= 0) {
            var prog = el("div", "rk-status rk-warn rk-status-live");
            // Ranges and advisories together: the advisories load after the
            // ranges, and a percentage of ranges alone sat at 99% for the
            // whole advisory phase, which looked like a hang.
            var lr = st.loaded_ranges || 0, er = st.expected_ranges || 0;
            var la = st.loaded_advisories || 0, ea = st.expected_advisories || 0;
            var loaded = lr + la, want = er + ea;
            var pct = want ? Math.min(99, Math.round(loaded * 100 / want)) : 0;
            prog.appendChild(el("b", null,
                st.state === "queued"
                    ? "Queued - the feed worker starts within a minute"
                    : st.state === "cleaning"
                        ? "Import complete - removing the previous feed\u2026"
                        : "Importing " + (st.bundle_version || "") + " - " + pct + "%"));
            prog.appendChild(el("span", null,
                " The feed below stays live and searchable until this finishes. " +
                "The import continues on the server whether or not this page is open."));
            if (want) {
                prog.appendChild(el("div", "rk-dim",
                    lr.toLocaleString() + " of " + er.toLocaleString() + " ranges, " +
                    la.toLocaleString() + " of " + ea.toLocaleString() + " advisories loaded"));
            }
            ui.feedProgress.appendChild(prog);
        } else if (st.state === "failed") {
            var bad = el("div", "rk-status rk-bad rk-status-live");
            bad.appendChild(el("b", null, "The last import failed."));
            bad.appendChild(el("span", null,
                " " + (st.error || "") + " The previous feed is still live and intact."));
            ui.feedProgress.appendChild(bad);
        }

        ui.feedBody.textContent = "";

        // A truncated collection must never look like a healthy feed.
        var v = state.verify;
        if (v && v.consistent === false) {
            var warn = el("div", "rk-status rk-bad rk-status-live");
            warn.appendChild(el("b", null, "The stored feed does not match what was imported."));
            warn.appendChild(el("span", null,
                " Searches will under-report until this is corrected. Re-import the bundle."));
            warn.appendChild(el("div", "rk-dim", v.reason || ""));
            ui.feedBody.appendChild(warn);
        }

        if (!feed) {
            var none = el("div", "rk-status rk-bad rk-status-live");
            none.appendChild(el("b", null, "No feed imported."));
            none.appendChild(el("span", null,
                " Riskability cannot report any vulnerability until a bundle is imported. " +
                "Dashboards will show zero findings, which means \u201cno data\u201d, not \u201cno risk\u201d."));
            ui.feedBody.appendChild(none);
            return;
        }

        var age = el("div", "rk-status rk-status-live " + ageClass(feed.imported_at));
        age.appendChild(el("b", null, "Imported " + humanAge(feed.imported_at)));
        age.appendChild(el("span", null,
            " - an offline feed is only as current as its last import, so this number " +
            "bounds how much the findings below can be trusted."));
        ui.feedBody.appendChild(age);

        // A bundle built while a source was unreachable is not obviously
        // different from a complete one -- it just silently lacks, say,
        // every known-exploited flag. The build host recorded what it
        // could not reach; this is the only place anyone will read it.
        if (feed.warnings && feed.warnings.length) {
            var inc = el("div", "rk-status rk-warn rk-status-live");
            inc.appendChild(el("b", null, "This bundle is incomplete."));
            inc.appendChild(el("span", null,
                " The machine that built it could not reach every source, so findings "
                + "may be missing enrichment or whole ecosystems: "
                + feed.warnings.join("; ")
                + ". Rebuild it on a host that can reach those sources."));
            ui.feedBody.appendChild(inc);
        }

        var dl = el("dl", "rk-facts");
        [["Bundle", feed.bundle_version || feed.bundle_id],
         ["Bundle id", feed.bundle_id],
         ["Imported by", feed.imported_by || "unknown"],
         ["Advisories", (feed.advisory_count || 0).toLocaleString()],
         ["Affected ranges", (feed.range_count || 0).toLocaleString()],
         ["Vendor \u201cnot affected\u201d", (feed.notaffected_count || 0).toLocaleString()],
         ["Support lifecycles", (feed.lifecycle_count || 0).toLocaleString()],
         ["CWE \u2192 ATT&CK mappings", (feed.attack_count || 0).toLocaleString()],
         ["\u2026with a tactic", (feed.attack_with_tactics || 0).toLocaleString()]
        ].forEach(function (pair) {
            dl.appendChild(el("dt", null, pair[0]));
            dl.appendChild(el("dd", null, pair[1]));
        });
        ui.feedBody.appendChild(dl);

        if ((feed.attack_count || 0) > 0 && !(feed.attack_with_tactics || 0)) {
            var noTac = el("div", "rk-status rk-warn rk-status-live");
            noTac.appendChild(el("b", null,
                "This bundle has no ATT&CK tactic mapping."));
            noTac.appendChild(el("span", null,
                "The " + (feed.attack_count || 0).toLocaleString() + " CWE-to-technique " +
                "mappings are here, so the technique panels work, but nothing says which " +
                "tactic each technique belongs to - so the ATT&CK matrix on the MITRE " +
                "page is blank. That is a gap in the bundle, not an absence of exposure. " +
                "It happens when the build host could not reach the ATT&CK STIX data; " +
                "rebuild the bundle on a host that can and import it again."));
            ui.feedBody.appendChild(noTac);
        }

        if (feed.sources && feed.sources.length) {
            ui.feedBody.appendChild(el("h4", null, "Sources in this bundle"));
            var tbl = el("table", "rk-table");
            var thead = el("tr");
            ["Source", "Records", "Fetched", "Licence"].forEach(function (h) {
                thead.appendChild(el("th", null, h));
            });
            tbl.appendChild(thead);
            feed.sources.forEach(function (s) {
                var tr = el("tr");
                tr.appendChild(el("td", null, s.name));
                tr.appendChild(el("td", "rk-num", (s.records || 0).toLocaleString()));
                tr.appendChild(el("td", null, humanAge(s.fetched_at)));
                tr.appendChild(el("td", "rk-licence", s.licence || ""));
                tbl.appendChild(tr);
            });
            ui.feedBody.appendChild(tbl);
        }
    }

    // ---- index names -------------------------------------------------------

    function buildIndexCard(state) {
        var idx = el("div", "rk-card");
        idx.appendChild(el("h3", null, "Index names"));
        idx.appendChild(el("p", "rk-dim",
            "Change these if your site has its own naming scheme. Everything the app " +
            "searches follows from here. Two things do not, because they are not this " +
            "app's to change: the indexes have to exist on your indexers, and the " +
            "forwarder has to send inventory to the name you choose."));

        var idxInputs = {};
        var idxTbl = el("table", "rk-table");

        function addRow(row) {
            var tr = el("tr");
            var labTd = el("td");
            var inputId = "rk-idx-" + row.macro;
            var lab = el("label", "rk-field-label", row.description);
            lab.htmlFor = inputId;
            lab.setAttribute("for", inputId);
            labTd.appendChild(lab);
            var defNote = el("div", "rk-dim");
            defNote.textContent = row.value !== row.default ? ("ships as " + row.default) : "";
            defNote.hidden = row.value === row.default;
            labTd.appendChild(defNote);
            tr.appendChild(labTd);

            var td = el("td");
            var input = el("input", "rk-input");
            input.id = inputId;
            input.type = "text";
            input.value = row.value;
            input.spellcheck = false;
            input.dataset.dirty = "";
            input.dataset.serverValue = row.value;
            input.addEventListener("input", function () {
                input.dataset.dirty = (input.value !== input.dataset.serverValue) ? "1" : "";
            });
            idxInputs[row.macro] = { input: input, defNote: defNote, def: row.default };
            td.appendChild(input);
            tr.appendChild(td);
            idxTbl.appendChild(tr);
        }

        (state.indexes || []).forEach(addRow);
        idx.appendChild(idxTbl);

        var idxMsg = el("div", "rk-status rk-status-live");
        idxMsg.setAttribute("role", "status");
        idxMsg.setAttribute("aria-live", "polite");
        idxMsg.style.display = "none";
        var idxBtn = el("button", "rk-btn", "Save index names");
        idxBtn.type = "button";
        idxBtn.addEventListener("click", function () {
            var body = {};
            Object.keys(idxInputs).forEach(function (k) { body[k] = idxInputs[k].input.value; });
            idxBtn.disabled = true;
            idxMsg.style.display = "";
            idxMsg.className = "rk-status rk-status-live";
            idxMsg.textContent = "Saving\u2026";
            request("POST", { action: "set_indexes", indexes: body }).then(function (r) {
                Object.keys(idxInputs).forEach(function (k) {
                    var entry = idxInputs[k];
                    entry.input.dataset.serverValue = entry.input.value;
                    entry.input.dataset.dirty = "";
                    entry.defNote.textContent = entry.input.value !== entry.def
                        ? ("ships as " + entry.def) : "";
                    entry.defNote.hidden = entry.input.value === entry.def;
                });
                idxMsg.className = "rk-status rk-status-live " +
                    (r.changed && r.changed.length ? "rk-warn" : "rk-good");
                idxMsg.textContent = "";
                idxMsg.appendChild(el("b", null,
                    r.changed && r.changed.length
                        ? "Saved. " + r.changed.length + " name" +
                          (r.changed.length === 1 ? "" : "s") + " changed."
                        : "Saved. Nothing changed."));
                (r.reminder || []).forEach(function (line) {
                    idxMsg.appendChild(el("span", null, line));
                });
                idxBtn.disabled = false;
            }).catch(function (err) {
                idxMsg.className = "rk-status rk-bad rk-status-live";
                idxMsg.textContent = "";
                idxMsg.appendChild(el("b", null, "Not saved."));
                idxMsg.appendChild(el("span", null, String((err && err.message) || err)));
                idxBtn.disabled = false;
            });
        });
        idx.appendChild(idxBtn);
        idx.appendChild(idxMsg);

        return {
            card: idx,
            sync: function (rows) {
                (rows || []).forEach(function (row) {
                    var entry = idxInputs[row.macro];
                    if (!entry) {
                        addRow(row);
                        return;
                    }
                    entry.input.dataset.serverValue = row.value;
                    // Never overwrite an input the operator has edited or is focused in.
                    if (entry.input.dataset.dirty !== "1" && document.activeElement !== entry.input) {
                        entry.input.value = row.value;
                    }
                    entry.defNote.textContent = row.value !== row.default
                        ? ("ships as " + row.default) : "";
                    entry.defNote.hidden = row.value === row.default;
                });
            }
        };
    }

    // ---- staged bundles list -----------------------------------------------

    function updateStagedList(state) {
        var st = state.status || {};
        var busy = isBusyState(st);
        var incoming = state.incoming || [];
        var key = JSON.stringify({
            busy: busy,
            state: st.state || "",
            filename: st.filename || "",
            incoming: incoming
        });
        if (key === lastStagedKey) { return; }
        lastStagedKey = key;

        ui.stagedList.textContent = "";
        if (!incoming.length) {
            ui.stagedList.appendChild(el("p", "rk-dim", "Nothing staged."));
            return;
        }

        incoming.forEach(function (item) {
            var row = el("div", "rk-staged");
            var info = el("div", "rk-staged-info");
            info.appendChild(el("div", "rk-staged-name", item.filename));
            if (item.error) {
                info.appendChild(el("div", "rk-bad-text", "Unreadable: " + item.error));
            } else if (item.manifest) {
                var m = item.manifest;
                var counts = m.counts || {};
                info.appendChild(el("div", "rk-dim",
                    humanBytes(item.size_bytes) + " \u00b7 " +
                    (counts.advisories || 0).toLocaleString() + " advisories \u00b7 " +
                    (counts.ranges || 0).toLocaleString() + " ranges \u00b7 built " +
                    humanAge(m.created_at)));
                info.appendChild(el("div", "rk-dim",
                    "sources: " + (m.sources || []).join(", ")));
            }
            row.appendChild(info);

            var actions = el("div", "rk-staged-actions");
            var mine = busy && st.filename === item.filename;
            if (mine) {
                actions.appendChild(el("span", "rk-dim",
                    st.state === "cleaning" ? "Imported - removing the previous feed, see above"
                        : "Importing - see progress above"));
            } else if (!item.error) {
                var imp = el("button", "rk-btn rk-btn-primary", "Import");
                imp.type = "button";
                if (busy) {
                    imp.disabled = true;
                    imp.title = "Another import is running; this one can start when it finishes.";
                }
                imp.addEventListener("click", function () {
                    if (!window.confirm(
                        "Import " + item.filename + "?\n\n" +
                        "This replaces the active feed. Searches keep using the current " +
                        "feed until the import completes, and the import continues even " +
                        "if you close this page.")) return;
                    actions.textContent = "";
                    actions.appendChild(el("span", "rk-dim", "Starting\u2026"));
                    request("POST", { action: "import", filename: item.filename })
                        .then(function () { poll(); })
                        .catch(function (e) { fail(e, actions); });
                });
                actions.appendChild(imp);
            }
            var del = el("button", "rk-btn", "Delete");
            del.type = "button";
            if (mine) {
                del.disabled = true;
                del.title = "This bundle is being imported.";
            }
            del.addEventListener("click", function () {
                if (!window.confirm("Delete the staged file " + item.filename + "?")) return;
                del.disabled = true;
                request("POST", { action: "delete", filename: item.filename })
                    .then(load)
                    .catch(function (e) { fail(e, actions); });
            });
            actions.appendChild(del);
            row.appendChild(actions);
            ui.stagedList.appendChild(row);
        });
    }

    // ---- bundle upload (built once; file selection survives polls) ---------

    function buildUploadSection() {
        var wrap = el("div", "rk-upload-wrap");
        wrap.appendChild(el("h4", null, "Upload a bundle"));
        var up = el("div", "rk-upload");
        var fileLabel = el("label", "rk-sr-only", "Vulnerability feed bundle file (.tar.gz)");
        fileLabel.htmlFor = "rk-admin-upload-file";
        fileLabel.setAttribute("for", "rk-admin-upload-file");
        var file = el("input");
        file.id = "rk-admin-upload-file";
        file.type = "file";
        file.accept = ".gz,.tar.gz";
        up.appendChild(fileLabel);
        up.appendChild(file);
        var btn = el("button", "rk-btn rk-btn-primary", "Upload and import");
        btn.type = "button";
        var msg = el("div", "rk-dim");
        msg.setAttribute("role", "status");
        msg.setAttribute("aria-live", "polite");

        var CHUNK = 8 * 1024 * 1024;
        var uploading = false;
        var serverBusy = false;

        function syncUploadButton() {
            btn.disabled = uploading || serverBusy;
            if (serverBusy && !uploading) {
                btn.title = "Another import is running; wait for it to finish before uploading and importing.";
            } else {
                btn.title = "";
            }
        }

        function readSlice(blob) {
            return new Promise(function (resolve, reject) {
                var reader = new FileReader();
                reader.onload = function () {
                    resolve(String(reader.result).split(",")[1] || "");
                };
                reader.onerror = function () { reject(new Error("could not read that file")); };
                reader.readAsDataURL(blob);
            });
        }

        function sendFrom(f, offset) {
            var end = Math.min(offset + CHUNK, f.size);
            var last = end >= f.size;
            return readSlice(f.slice(offset, end)).then(function (b64) {
                return request("POST", {
                    action: "upload", filename: f.name, data: b64,
                    offset: offset, final: last,
                    // Importing from the request that completes the upload is
                    // the only way to be sure the import runs on the member
                    // that holds the file. A separate click goes back through
                    // the load balancer and may land elsewhere.
                    import_now: last
                });
            }).then(function (res) {
                // The last chunk's reply carries the import outcome, so it has
                // to travel back up rather than be discarded.
                if (last) return res;
                msg.textContent = "Uploading " + humanBytes(end) + " of " +
                    humanBytes(f.size) + " \u2026";
                return sendFrom(f, end);
            });
        }

        btn.addEventListener("click", function () {
            var f = file.files && file.files[0];
            if (!f) { msg.textContent = "Choose a file first."; file.focus(); return; }
            uploading = true;
            syncUploadButton();
            msg.textContent = "Uploading " + humanBytes(f.size) + " \u2026";
            sendFrom(f, 0)
                .then(function (r) {
                    uploading = false;
                    msg.textContent = (r && r.message) ? r.message
                        : "Uploaded. Import queued.";
                    syncUploadButton();
                    load();
                })
                .catch(function (e) {
                    uploading = false;
                    msg.textContent = "Upload failed: " + e.message;
                    syncUploadButton();
                });
        });

        up.appendChild(btn);
        wrap.appendChild(up);
        wrap.appendChild(msg);

        return {
            wrap: wrap,
            setBusy: function (busy) {
                serverBusy = !!busy;
                syncUploadButton();
            }
        };
    }

    // ---- build scripts --------------------------------------------------

    function buildScriptsCard() {
        var card = el("div", "rk-card");
        card.appendChild(el("h3", null, "Build a bundle on a connected machine"));
        card.appendChild(el("p", "rk-dim",
            "One archive holding the builder and a wrapper script for each platform. "
            + "Unpack it on a machine that has internet access, run the wrapper for that "
            + "platform, then bring the resulting .tar.gz back here and upload it above. "
            + "Python 3.8 or later is the only requirement, and there is nothing to install."));

        var row = el("div", "rk-scripts");
        var box = el("div", "rk-script");
        var a = el("a", "rk-btn rk-btn-primary", "Download riskability-feedbuilder.zip");
        a.href = staticUrl("scripts/riskability-feedbuilder.zip")
                 + "?v=" + Date.now();
        a.setAttribute("download", "riskability-feedbuilder.zip");
        box.appendChild(a);
        box.appendChild(el("div", "rk-dim",
            "Linux and macOS: ./build-feed.sh \u00b7 Windows: .\\build-feed.ps1"));
        row.appendChild(box);
        card.appendChild(row);

        card.appendChild(el("h4", null, "Choosing what goes in the bundle"));

        var tbl = el("table", "rk-table");
        var head = el("tr");
        ["Profile", "Linux / macOS", "Windows", "What it fetches"].forEach(function (h) {
            head.appendChild(el("th", null, h));
        });
        tbl.appendChild(head);
        [["Linux (default on the .sh)",
          "./build-feed.sh",
          ".\\build-feed.ps1 -FeedProfile Linux",
          "Ubuntu, Debian, Alpine, npm, PyPI, Go, Maven, plus KEV, EPSS and the MITRE mapping"],
         ["Windows (default on the .ps1)",
          "./build-feed.sh --windows",
          ".\\build-feed.ps1",
          "The above plus NVD CPE data for 2015-2026, which is the only source that can assess Windows software"],
         ["Everything",
          "./build-feed.sh --everything",
          ".\\build-feed.ps1 -FeedProfile Everything",
          "Every distribution and ecosystem, and all NVD years. Much larger and much slower"]
        ].forEach(function (rowData) {
            var tr = el("tr");
            tr.appendChild(el("td", null, rowData[0]));
            tr.appendChild(el("td", "rk-mono", rowData[1]));
            tr.appendChild(el("td", "rk-mono", rowData[2]));
            tr.appendChild(el("td", "rk-dim", rowData[3]));
            tbl.appendChild(tr);
        });
        card.appendChild(tbl);

        var opts = el("div", "rk-dim");
        opts.style.marginTop = "10px";
        opts.appendChild(el("b", null, "Other options"));
        var ul = el("ul");
        [["-OutDir <path>", "PowerShell only. Where to write the bundle. Defaults to the current directory."],
         ["Driving the builder directly",
          "Both wrappers are convenience over one command. For a bundle covering only what you "
          + "run, call it yourself: python3 riskability-feed.pyz build --out feed.tar.gz "
          + "--ecosystem Ubuntu --ecosystem npm --kev --epss --mitre --lifecycle --nvd 2020-2026"],
         ["Sources fetched by hand",
          "Any source that a build host cannot reach can be downloaded elsewhere and passed in: "
          + "--kev-file, --epss-file, --cve-list-file and --lifecycle-file each take a path to a "
          + "copy you saved yourself."],
         ["Listing the sources", "python3 riskability-feed.pyz sources  (add --check to query live download sizes)"]
        ].forEach(function (o) {
            var li = el("li");
            li.appendChild(el("code", null, o[0]));
            li.appendChild(document.createTextNode(" - " + o[1]));
            ul.appendChild(li);
        });
        opts.appendChild(ul);
        card.appendChild(opts);

        var note = el("div", "rk-status rk-warn rk-help-note");
        note.style.marginTop = "10px";
        note.appendChild(el("b", null, "Windows estates need the Windows profile."));
        note.appendChild(el("span", null,
            "Windows software is not installed by a package manager, so it carries no PURL "
            + "and only NVD's CPE data can assess it. Findings reached that way are always "
            + "reported at low confidence, because the product identity is inferred from a "
            + "display name rather than read from a package record. Trim the ecosystem list "
            + "to what your fleet actually runs: every entry is a download, and a feed you "
            + "do not need is only bulk to carry across the air gap."));
        card.appendChild(note);
        return card;
    }

    // ---- online fetch (explicit click only; never auto-probes on load) ----

    var REMEDY = {
        kev: {
            text: "download known_exploited_vulnerabilities.json from cisa.gov " +
                  "on any machine that can reach it, then ",
            flag: "--kev-file <path>",
            psFlag: "-KevFile <path>",
        },
        epss: {
            text: "download the EPSS csv or csv.gz from first.org on any " +
                  "machine that can reach it, then ",
            flag: "--epss-file <path>",
            psFlag: "-EpssFile <path>",
        },
        lifecycle: {
            text: "save https://endoflife.date/api/v1/products/full on any " +
                  "machine that can reach it, then ",
            flag: "--lifecycle-file <path>",
            psFlag: "-LifecycleFile <path>",
        },
    };

    function buildOnlineCard() {
        var card = el("div", "rk-card");
        card.appendChild(el("h3", null, "Fetch directly (needs internet access)"));
        card.appendChild(el("p", "rk-dim",
            "Riskability never reaches the network on its own. If this search head does have "
            + "outbound access, it can download and import a feed in one step instead of you "
            + "carrying a file. Nothing here is scheduled and nothing runs at install time."));

        var fetchProgress = el("div", "rk-online-progress");
        fetchProgress.setAttribute("role", "status");
        fetchProgress.setAttribute("aria-live", "polite");
        card.appendChild(fetchProgress);

        var controlsWrap = el("div", "rk-online-controls");
        var checkRow = el("div", "rk-upload");
        var checkBtn = el("button", "rk-btn", "Check connectivity");
        checkBtn.type = "button";
        var checkMsg = el("div", "rk-dim",
            "Not checked. Press Check connectivity to test whether this search head can reach " +
            "upstream feed hosts. No outbound request is made until you click it.");
        checkMsg.setAttribute("role", "status");
        checkMsg.setAttribute("aria-live", "polite");

        var reachHost = el("div", "rk-reach-host");
        var goBtnRef = null;
        var serverBusy = false;

        function syncOnlineBusy() {
            if (goBtnRef) {
                goBtnRef.disabled = serverBusy;
                goBtnRef.title = serverBusy
                    ? "Another import or fetch is running; wait for it to finish."
                    : "";
            }
        }

        checkBtn.addEventListener("click", function () {
            checkBtn.disabled = true;
            checkMsg.textContent = "Checking which sources this search head can reach\u2026";
            request("POST", { action: "online_check" }).then(function (r) {
                checkBtn.disabled = false;
                onlineState = r;
                onlineCheckedAt = new Date();
                checkMsg.textContent = "Last checked: " + formatClock(onlineCheckedAt);
                goBtnRef = renderReachability(reachHost, r);
                syncOnlineBusy();
            }).catch(function (e) {
                checkBtn.disabled = false;
                checkMsg.textContent = "Check failed (" + formatClock(new Date()) + "): " + e.message;
            });
        });

        checkRow.appendChild(checkBtn);
        controlsWrap.appendChild(checkRow);
        controlsWrap.appendChild(checkMsg);
        controlsWrap.appendChild(reachHost);
        card.appendChild(controlsWrap);

        if (onlineState) {
            if (onlineCheckedAt) {
                checkMsg.textContent = "Last checked: " + formatClock(onlineCheckedAt);
            }
            goBtnRef = renderReachability(reachHost, onlineState);
        }

        return {
            card: card,
            syncStatus: function (st) {
                serverBusy = isBusyState(st);
                fetchProgress.textContent = "";
                if (st && st.state === "fetching") {
                    var prog = el("div", "rk-status rk-warn rk-status-live");
                    prog.appendChild(el("b", null, "Fetching feeds\u2026"));
                    prog.appendChild(el("span", null, " " + (st.message || "")));
                    prog.appendChild(el("div", "rk-dim",
                        "The current feed stays live until the download completes and imports."));
                    fetchProgress.appendChild(prog);
                }
                syncOnlineBusy();
            }
        };
    }

    function renderReachability(container, r) {
        container.textContent = "";
        var wrap = el("div", "rk-reach");

        var tbl = el("table", "rk-table");
        var head = el("tr");
        ["Source", "Reachable", "Detail"].forEach(function (h) { head.appendChild(el("th", null, h)); });
        tbl.appendChild(head);
        var any = false;
        Object.keys(r.reachable || {}).forEach(function (k) {
            var res = r.reachable[k] || {};
            var ok = (typeof res === "object") ? !!res.ok : !!res;
            var detail = (typeof res === "object") ? (res.detail || "") : "";
            if (ok) any = true;
            var tr = el("tr");
            tr.appendChild(el("td", null, k));
            tr.appendChild(el("td", ok ? "rk-good-text" : "rk-bad-text", ok ? "yes" : "no"));
            var cell = el("td", "rk-dim");
            if (!ok) {
                cell.appendChild(document.createTextNode(detail));
                var fix = REMEDY[k];
                if (fix) {
                    var note = el("div", "rk-remedy");
                    note.appendChild(el("b", null, "Workaround: "));
                    note.appendChild(document.createTextNode(fix.text + "pass it to the builder: "));
                    note.appendChild(el("code", null, "./build-feed.sh " + fix.flag));
                    note.appendChild(document.createTextNode(" on Linux, or "));
                    note.appendChild(el("code", null, ".\\build-feed.ps1 " + fix.psFlag));
                    note.appendChild(document.createTextNode(
                        " on Windows. The bundle then carries it exactly as if it "
                        + "had been fetched. If everything else here is reachable, "
                        + "there is no need to rebuild offline at all: hand the file "
                        + "over under \u201ca source this host cannot reach\u201d below "
                        + "and fetch as normal."));
                    cell.appendChild(note);
                }
            }
            tr.appendChild(cell);
            tbl.appendChild(tr);
        });
        wrap.appendChild(tbl);
        wrap.appendChild(el("div", "rk-dim",
            "Allow outbound HTTPS to: " + (r.hosts || []).join(", ")));

        if (!any) {
            var none = el("div", "rk-status rk-bad rk-status-live");
            none.appendChild(el("b", null, "No upstream source is reachable."));
            none.appendChild(el("span", null,
                " This search head is offline, which is the expected case. Build a bundle "
                + "elsewhere with one of the scripts above and import it."));
            wrap.appendChild(none);
            container.appendChild(wrap);
            return null;
        }

        wrap.appendChild(el("h4", null, "What to fetch"));
        var picks = el("div", "rk-picks");
        var chosen = {};
        ["Ubuntu", "Debian", "Alpine", "Red Hat", "npm", "PyPI", "Go", "Maven"].forEach(function (eco) {
            var lab = el("label", "rk-pick");
            var cb = el("input");
            cb.type = "checkbox";
            cb.checked = ["Ubuntu", "Debian", "npm", "PyPI", "Go"].indexOf(eco) >= 0;
            chosen[eco] = cb;
            lab.appendChild(cb);
            lab.appendChild(document.createTextNode(" " + eco));
            picks.appendChild(lab);
        });
        wrap.appendChild(picks);

        var extras = el("div", "rk-picks");
        var nvdCb = el("input"); nvdCb.type = "checkbox";
        var nvdLab = el("label", "rk-pick");
        nvdLab.appendChild(nvdCb);
        nvdLab.appendChild(document.createTextNode(" NVD CPE data (needed for Windows)"));
        extras.appendChild(nvdLab);

        var mitreCb = el("input"); mitreCb.type = "checkbox"; mitreCb.checked = true;
        var mitreLab = el("label", "rk-pick");
        mitreLab.appendChild(mitreCb);
        mitreLab.appendChild(document.createTextNode(" MITRE ATT&CK mapping"));
        extras.appendChild(mitreLab);

        var winCb = el("input"); winCb.type = "checkbox"; winCb.checked = true;
        var winLab = el("label", "rk-pick");
        winLab.appendChild(winCb);
        winLab.appendChild(document.createTextNode(
            " Windows update history, for build level (small)"));
        extras.appendChild(winLab);

        var overlayCb = el("input"); overlayCb.type = "checkbox"; overlayCb.checked = true;
        var overlayLab = el("label", "rk-pick");
        overlayLab.appendChild(overlayCb);
        overlayLab.appendChild(document.createTextNode(" KEV and EPSS"));
        extras.appendChild(overlayLab);

        var eolCb = el("input"); eolCb.type = "checkbox"; eolCb.checked = true;
        var eolLab = el("label", "rk-pick");
        eolLab.appendChild(eolCb);
        eolLab.appendChild(document.createTextNode(
            " Support lifecycles, for end of support (small)"));
        extras.appendChild(eolLab);

        var cveCb = el("input"); cveCb.type = "checkbox"; cveCb.checked = false;
        var cveLab = el("label", "rk-pick");
        cveLab.appendChild(cveCb);
        cveLab.appendChild(document.createTextNode(
            " CVE Program catalogue, for the encyclopaedia (about 600 MB)"));
        extras.appendChild(cveLab);
        wrap.appendChild(extras);

        var staged = {};
        var SUPPLY = [
            ["kev_file", "CISA KEV", "known_exploited_vulnerabilities.json"],
            ["epss_file", "EPSS scores", "the EPSS csv or csv.gz"],
            ["lifecycle_file", "Support lifecycles", "the endoflife.date products/full json"],
            ["cve_list_file", "CVE Program catalogue", "the cvelistV5 release zip"]
        ];
        var supplyWrap = el("div", "rk-supply");
        supplyWrap.appendChild(el("h4", null, "A source this host cannot reach"));
        supplyWrap.appendChild(el("p", "rk-dim",
            "Download it on a machine that can, then hand it over here. The fetch "
            + "below then uses your file for that source and downloads the rest as "
            + "usual, so one blocked source does not cost you the whole bundle. "
            + "This supplements a fetch; it is not an import on its own, because a "
            + "bundle replaces the feed rather than merging into it."));

        var pickLabel = el("label", "rk-sr-only", "Blocked upstream source");
        pickLabel.htmlFor = "rk-supply-kind";
        pickLabel.setAttribute("for", "rk-supply-kind");
        var pick = el("select", "rk-select");
        pick.id = "rk-supply-kind";
        SUPPLY.forEach(function (o) {
            var opt = el("option", null, o[1] + "  (" + o[2] + ")");
            opt.value = o[0];
            pick.appendChild(opt);
        });
        var fileLabel = el("label", "rk-sr-only", "Source file to upload");
        fileLabel.htmlFor = "rk-supply-file";
        fileLabel.setAttribute("for", "rk-supply-file");
        var file = el("input");
        file.id = "rk-supply-file";
        file.type = "file";
        var supplyMsg = el("div", "rk-dim", "");
        supplyMsg.setAttribute("role", "status");
        supplyMsg.setAttribute("aria-live", "polite");

        function sendSource(f, offset) {
            var CH = 8 * 1024 * 1024;
            var end = Math.min(offset + CH, f.size);
            var last = end >= f.size;
            return new Promise(function (resolve, reject) {
                var reader = new FileReader();
                reader.onload = function () { resolve(String(reader.result).split(",")[1] || ""); };
                reader.onerror = function () { reject(new Error("could not read that file")); };
                reader.readAsDataURL(f.slice(offset, end));
            }).then(function (b64) {
                return request("POST", {
                    action: "upload", filename: f.name, data: b64,
                    offset: offset, final: last, import_now: false
                });
            }).then(function () {
                if (last) { return true; }
                supplyMsg.textContent = "Sending " + humanBytes(end) + " of "
                    + humanBytes(f.size) + " \u2026";
                return sendSource(f, end);
            });
        }

        file.addEventListener("change", function () {
            var f = file.files && file.files[0];
            if (!f) { return; }
            var key = pick.value;
            supplyMsg.textContent = "Sending " + f.name + " \u2026";
            sendSource(f, 0).then(function () {
                staged[key] = f.name;
                supplyMsg.textContent = f.name + " will be used for "
                    + SUPPLY.filter(function (o) { return o[0] === key; })[0][1]
                    + ". It is not imported on its own; the fetch below uses it.";
            }).catch(function (e) {
                supplyMsg.textContent = "Failed: " + e.message;
            });
        });
        var supplyRow = el("div", "rk-upload");
        supplyRow.appendChild(pickLabel);
        supplyRow.appendChild(pick);
        supplyRow.appendChild(fileLabel);
        supplyRow.appendChild(file);
        supplyWrap.appendChild(supplyRow);
        supplyWrap.appendChild(supplyMsg);
        wrap.appendChild(supplyWrap);

        var go = el("button", "rk-btn rk-btn-primary", "Fetch and import now");
        go.type = "button";
        var goMsg = el("div", "rk-dim", "");
        goMsg.setAttribute("role", "status");
        goMsg.setAttribute("aria-live", "polite");
        go.addEventListener("click", function () {
            var ecosystems = Object.keys(chosen).filter(function (k) { return chosen[k].checked; });
            if (!window.confirm(
                "Download the selected feeds and import them?\n\n"
                + "This contacts the hosts listed above. With NVD selected it can take "
                + "several minutes, and with the CVE Program catalogue considerably longer: "
                + "that source alone is about 600 MB. The current feed stays live until it "
                + "finishes.")) return;
            go.disabled = true;
            goMsg.textContent = "Starting\u2026";
            request("POST", {
                action: "fetch",
                ecosystems: ecosystems,
                nvd: nvdCb.checked ? "2015-2026" : "",
                mitre: mitreCb.checked,
                windows_updates: winCb.checked ? 24 : 0,
                kev: overlayCb.checked,
                epss: overlayCb.checked,
                lifecycle: eolCb.checked,
                cve_list: cveCb.checked,
                kev_file: staged.kev_file || "",
                epss_file: staged.epss_file || "",
                lifecycle_file: staged.lifecycle_file || "",
                cve_list_file: staged.cve_list_file || ""
            }).then(function () {
                goMsg.textContent = "Fetch started. Progress appears above.";
                poll();
            }).catch(function (e) {
                go.disabled = false;
                goMsg.textContent = "Failed: " + e.message;
            });
        });
        wrap.appendChild(go);
        wrap.appendChild(goMsg);
        container.appendChild(wrap);
        return go;
    }

    function render(state) {
        if (!ui) {
            buildSkeleton(state);
        } else {
            ui.pollErr.textContent = "";
            ui.idx.sync(state.indexes);
            ui.dirCode.textContent = state.incoming_dir || "";
        }
        updateFeedCard(state);
        updateStagedList(state);
        ui.upload.setBusy(isBusyState(state.status));
        ui.online.syncStatus(state.status);
    }

    function fail(err, container) {
        var box = el("div", "rk-status rk-bad rk-status-live");
        box.setAttribute("role", "status");
        box.setAttribute("aria-live", "polite");
        box.appendChild(el("b", null, "Failed. "));
        box.appendChild(el("span", null, err.message));
        if (container) { container.textContent = ""; container.appendChild(box); }
        else { root.appendChild(box); }
    }

    // While an import runs, refresh often enough to look alive without
    // hammering an endpoint that counts KV Store rows.
    var pollTimer = null;
    function poll() {
        if (pollTimer) clearTimeout(pollTimer);
        pollTimer = setTimeout(load, 3000);
    }

    function load() {
        request("GET").then(function (state) {
            render(state);
            if (isBusyState(state.status)) poll();
        }).catch(function (err) {
            if (ui) {
                // Keep the mounted form and any unsaved edits intact when a
                // background poll fails.
                ui.pollErr.textContent = "";
                var banner = el("div", "rk-status rk-bad rk-status-live");
                banner.appendChild(el("b", null, "Could not refresh feed state. "));
                banner.appendChild(el("span", null, err.message));
                var retry = el("button", "rk-btn", "Retry now");
                retry.type = "button";
                retry.style.marginTop = "8px";
                retry.addEventListener("click", load);
                banner.appendChild(retry);
                ui.pollErr.appendChild(banner);
                return;
            }
            root.textContent = "";
            var box = el("div", "rk-status rk-bad rk-status-live");
            box.appendChild(el("b", null, "Could not read feed state. "));
            box.appendChild(el("span", null, err.message));
            box.appendChild(el("div", "rk-dim",
                "This page needs the admin_all_objects capability, and the KV Store must be " +
                "running - check 'splunk show kvstore-status' if this persists."));
            root.appendChild(box);
        });
    }

    load();
})();
