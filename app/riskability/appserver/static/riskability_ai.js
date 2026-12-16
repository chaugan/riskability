/*
 * AI analysis administration page.
 *
 * Talks to /riskability/ai (capability riskability_ai_admin) through Splunk
 * Web's splunkd proxy, with the same CSRF and relative-URL handling as the
 * feed page: the proxy wants X-Splunk-Form-Key on every POST, and URLs are
 * built relative to the Splunk root so a reverse-proxy path prefix survives.
 *
 * One rule governs the form: the password field never receives the stored
 * secret back. The server replies with password_set only; a typed password
 * replaces the stored one on save, an empty field leaves it alone. Test
 * buttons send the typed value (or the stored one, server-side) so an admin
 * can validate a change before saving it.
 *
 * Opening this page never triggers an outbound probe: /v1/models and test
 * completions run only when the operator clicks an explicit button.
 */
(function () {
    "use strict";

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function splunkRoot() {
        var path = window.location.pathname;
        var i = path.indexOf("/app/");
        if (i < 0) return "";
        return path.slice(0, i);
    }

    function endpoint() {
        return splunkRoot() + "/splunkd/__raw/services/riskability/ai";
    }

    function csrfToken() {
        var m = document.cookie.match(/splunkweb_csrf_token_\d+=([^;]+)/);
        return m ? decodeURIComponent(m[1]) : "";
    }

    function request(method, body) {
        // Bounded: a request that never answers would leave a button spinning
        // forever with no way to know whether anything happened. 180s fits
        // the slowest legal call (Test analysis on a loaded small GPU at the
        // default timeout), and an abort becomes an explicit message rather
        // than an eternal spinner.
        var controller = typeof AbortController === "function" ? new AbortController() : null;
        var timer = controller ? setTimeout(function () { controller.abort(); }, 180000) : null;
        var headers = { "X-Splunk-Form-Key": csrfToken(), "X-Requested-With": "XMLHttpRequest" };
        var opts = { method: method, headers: headers, credentials: "same-origin" };
        if (controller) { opts.signal = controller.signal; }
        if (body !== undefined) {
            headers["Content-Type"] = "application/json";
            opts.body = JSON.stringify(body);
        }
        return fetch(endpoint(), opts).then(function (r) {
            if (timer) clearTimeout(timer);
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
                        throw new Error("Permission denied (HTTP 403). This page requires riskability_ai_admin.");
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
        }).catch(function (err) {
            if (timer) clearTimeout(timer);
            if (err && err.name === "AbortError") {
                throw new Error("no answer after 180 seconds - reload the page "
                    + "and check splunkd's health before retrying");
            }
            throw err;
        });
    }

    var root = document.getElementById("riskability-ai-admin");
    if (!root) return;

    // The fields of [connection], split by the card they render on. Every
    // entry here MUST have a matching input created in renderConnection or
    // renderHardware — formValues() reads them all.
    var CONNECTION_FIELDS = [
        ["endpoint_url", "Endpoint URL (OpenAI-compatible, no /v1)", "https://gpu-cve-01.internal:8000"],
        ["model", "Model name, as /v1/models reports it (Fetch models lists them)", "foundation-sec-8b"]
    ];
    var PIPELINE_FIELDS = [
        ["request_timeout", "Request timeout (seconds)", "120"],
        ["t2_concurrency", "Concurrent bulk analyses (T2)", "8"],
        ["t2_max_tokens", "Bulk answer length, max tokens (T2)", "400"],
        ["candidate_cap", "Largest queue sent per run (findings)", "5000"]
    ];
    var ALL_FIELDS = CONNECTION_FIELDS.concat(PIPELINE_FIELDS);

    var state = null;          // the GET reply
    var form = {};             // input elements by field name
    var pendingNotice = null;  // survives reload after Save / Switch / Clear
    var cachedModels = null;   // { endpoint: str, models: [...] } from explicit click
    var restoreFocusId = null;

    function inputFor(name) { return form[name]; }

    function formValues() {
        var out = {};
        ALL_FIELDS.forEach(function (f) {
            out[f[0]] = inputFor(f[0]).value;
        });
        out.auth_type = form.auth_type.value;
        out.username = form.username.value;
        out.bert_url = form.bert_url.value;
        out.verify_tls = form.verify_tls.checked ? "1" : "0";
        return out;
    }

    function typedPassword() {
        return form.password.value;
    }

    function buildNoticeBox(notice) {
        var box = el("div", "rk-status rk-status-live rk-ai-notice " + (notice.kind || "rk-good"));
        box.setAttribute("role", "status");
        box.setAttribute("aria-live", "polite");
        box.appendChild(el("b", null, notice.title));
        (notice.lines || []).forEach(function (line) {
            if (line) { box.appendChild(el("span", null, line)); }
        });
        return box;
    }

    function renderStatus(card) {
        var cfg = state.config;
        var on = cfg.enabled === "1";
        var st = el("div", "rk-status rk-status-live " + (on ? "rk-good" : "rk-warn"));
        st.appendChild(el("b", null, on
            ? "AI analysis is switched ON."
            : "AI analysis is switched off."));
        st.appendChild(el("span", null, on
            ? " The AI prioritization page is visible to users, and the candidate queue "
              + "search is scheduled. Findings metadata is sent to the endpoint below; "
              + "switching off hides the page again and stops every schedule."
            : " The user-facing app shows no AI page at all, the queue search is "
              + "disabled, and nothing leaves this instance. Configure the connection, "
              + "run the tests, then switch it on."));
        if (state.view_sync_pending) {
            st.className = "rk-status rk-status-live rk-warn";
            st.textContent = "AI page permissions differ from the saved settings. Allow time for replication. Save again if the difference persists.";
        }
        card.appendChild(st);

        var dl = el("dl", "rk-facts");
        [["Endpoint", cfg.endpoint_url || "not set"],
         ["Auth", cfg.auth_type + (cfg.auth_type === "basic" ? " (" + (cfg.username || "no username") + ")" : "")],
         ["Secret", state.password_set ? "stored in Splunk's encrypted password store" : "not set"],
         ["Model", cfg.model],
         ["Classifier (optional)", cfg.bert_url || "not configured"],
         ["TLS verification", cfg.verify_tls === "1" ? "on" : "OFF \u2014 set only for a self-signed certificate"],
         ["Queue search", state.searches["Riskability AI - generate candidate queue"]
             && !state.searches["Riskability AI - generate candidate queue"].disabled
             ? "scheduled (hourly at :50)" : "disabled"],
         ["Run health watch", state.searches["Riskability AI - results stopped arriving"]
             && !state.searches["Riskability AI - results stopped arriving"].disabled
             ? "armed (daily)" : "disabled"],
         ["Last test", cfg.last_test || "never run"]
        ].forEach(function (pair) {
            dl.appendChild(el("dt", null, pair[0]));
            dl.appendChild(el("dd", null, pair[1]));
        });
        card.appendChild(dl);
    }

    function renderConnection(card) {
        card.appendChild(el("h4", null, "Connection"));
        var cfg = state.config;

        var grid = el("div", "rk-ai-grid");

        function addText(name, labelText, placeholder) {
            var wrap = el("div", "rk-ai-field");
            var id = "rk-ai-" + name;
            var lab = el("label", null, labelText);
            lab.htmlFor = id;
            lab.setAttribute("for", id);
            var input = el("input", "rk-input");
            input.id = id;
            input.type = "text";
            input.value = cfg[name] || "";
            input.placeholder = placeholder || "";
            input.spellcheck = false;
            form[name] = input;
            wrap.appendChild(lab);
            wrap.appendChild(input);
            grid.appendChild(wrap);
            return input;
        }

        CONNECTION_FIELDS.forEach(function (f) { addText(f[0], f[1], f[2]); });

        // Fetch models asks the endpoint (only on explicit button press) for
        // /v1/models and offers the answer as a list. Never called on load.
        var pickWrap = el("div", "rk-ai-field rk-ai-modelpick");
        var pickRow = el("div", "rk-ai-modelpick-row");
        var fetchBtn = el("button", "rk-btn", "Fetch models");
        fetchBtn.id = "rk-ai-fetch-models";
        fetchBtn.type = "button";
        var pick = el("select", "rk-select");
        pick.id = "rk-ai-model-pick";
        pick.setAttribute("aria-label", "Available models listed by the endpoint");
        pick.hidden = true;
        var pickMsg = el("span", "rk-dim");
        pickMsg.setAttribute("role", "status");
        pickMsg.setAttribute("aria-live", "polite");
        pickRow.appendChild(fetchBtn);
        pickRow.appendChild(pick);
        pickWrap.appendChild(pickRow);
        pickWrap.appendChild(pickMsg);
        grid.appendChild(pickWrap);

        function offerModels(models) {
            while (pick.firstChild) pick.removeChild(pick.firstChild);
            var current = (form.model.value || "").trim();
            if (!models.length) {
                pick.hidden = true;
                pickMsg.textContent = "The endpoint lists no models; type the name by hand.";
                return;
            }
            var head = el("option", null, "Choose a model (" + models.length + " listed)\u2026");
            head.value = "";
            pick.appendChild(head);
            var listed = false;
            models.forEach(function (m) {
                var opt = el("option", null, m);
                opt.value = m;
                if (m === current) { opt.selected = true; listed = true; }
                pick.appendChild(opt);
            });
            pick.hidden = false;
            if (!current && models.length === 1) {
                form.model.value = models[0];
                pick.value = models[0];
                pickMsg.textContent = "Only one model is served; it has been filled in. Save to keep it.";
            } else if (current && !listed) {
                pickMsg.textContent = "\u201c" + current + "\u201d is not among the models the endpoint lists. "
                    + "Pick one, or serve the model under that name.";
            } else {
                pickMsg.textContent = "Pick one to fill in the model name, then Save.";
            }
        }
        pick.addEventListener("change", function () {
            if (pick.value) {
                form.model.value = pick.value;
                pickMsg.textContent = "Model name set to " + pick.value + ". Save to keep it.";
            }
        });
        fetchBtn.addEventListener("click", function () {
            if (!(form.endpoint_url.value || "").trim()) {
                pickMsg.textContent = "Enter an endpoint URL before fetching models.";
                form.endpoint_url.focus();
                return;
            }
            fetchBtn.disabled = true;
            pickMsg.textContent = "Asking the endpoint for /v1/models\u2026";
            request("POST", { action: "test_connection", config: formValues(),
                              password: typedPassword() })
                .then(function (r) {
                    fetchBtn.disabled = false;
                    var models = r.models || [];
                    cachedModels = { endpoint: (form.endpoint_url.value || "").trim(), models: models };
                    offerModels(models);
                })
                .catch(function (e) {
                    fetchBtn.disabled = false;
                    pick.hidden = true;
                    pickMsg.textContent = "Could not list models: " + e.message;
                });
        });
        form._offerModels = offerModels;

        // No automatic probe on load: show either cached models from this
        // session (if the user already clicked Fetch models) or an honest
        // "Not checked" / last-test note.
        var configuredUrl = (cfg.endpoint_url || "").trim();
        if (cachedModels && cachedModels.endpoint === configuredUrl && configuredUrl) {
            offerModels(cachedModels.models);
        } else if (configuredUrl) {
            pickMsg.textContent = cfg.last_test
                ? ("Not checked this session (last test: " + cfg.last_test +
                   "). Press Fetch models to query /v1/models.")
                : "Not checked. Press Fetch models to query /v1/models on the configured endpoint.";
        } else {
            pickMsg.textContent = "Enter an endpoint URL, then press Fetch models to list available models.";
        }

        var authWrap = el("div", "rk-ai-field");
        var authLab = el("label", null, "Authentication");
        authLab.htmlFor = "rk-ai-auth_type";
        authLab.setAttribute("for", "rk-ai-auth_type");
        var auth = el("select", "rk-select");
        auth.id = "rk-ai-auth_type";
        [["none", "None"], ["bearer", "Bearer token (vLLM --api-key)"],
         ["basic", "Basic (username + password)"]].forEach(function (o) {
            var opt = el("option", null, o[1]);
            opt.value = o[0];
            if (cfg.auth_type === o[0]) opt.selected = true;
            auth.appendChild(opt);
        });
        form.auth_type = auth;
        authWrap.appendChild(authLab);
        authWrap.appendChild(auth);
        grid.appendChild(authWrap);

        var userInput = addText("username", "Username (basic auth only)", "");

        var pwWrap = el("div", "rk-ai-field");
        var pwLab = el("label", null,
            state.password_set ? "Secret (stored \u2014 type to replace)" : "Secret (API key or password)");
        pwLab.htmlFor = "rk-ai-password";
        pwLab.setAttribute("for", "rk-ai-password");
        var pw = el("input", "rk-input");
        pw.id = "rk-ai-password";
        pw.type = "password";
        pw.autocomplete = "new-password";
        pw.placeholder = state.password_set ? "leave empty to keep the stored secret" : "";
        form.password = pw;
        pwWrap.appendChild(pwLab);
        pwWrap.appendChild(pw);
        grid.appendChild(pwWrap);

        function syncAuthControls() {
            var mode = auth.value;
            userInput.disabled = (mode !== "basic");
            userInput.title = mode !== "basic" ? "Used only when Authentication is set to Basic." : "";
            pw.disabled = (mode === "none");
            pw.title = mode === "none" ? "No secret is sent when Authentication is None." : "";
        }
        auth.addEventListener("change", syncAuthControls);
        syncAuthControls();

        var tlsWrap = el("label", "rk-ai-field rk-ai-check");
        tlsWrap.htmlFor = "rk-ai-verify_tls";
        tlsWrap.setAttribute("for", "rk-ai-verify_tls");
        var tls = el("input");
        tls.id = "rk-ai-verify_tls";
        tls.type = "checkbox";
        tls.checked = cfg.verify_tls === "1";
        form.verify_tls = tls;
        tlsWrap.appendChild(tls);
        tlsWrap.appendChild(el("span", null,
            "Verify TLS certificate (uncheck only for a self-signed certificate)"));
        grid.appendChild(tlsWrap);

        card.appendChild(grid);

        var btns = el("div", "rk-upload");
        var saveMsg = el("div", "rk-dim");
        saveMsg.setAttribute("role", "status");
        saveMsg.setAttribute("aria-live", "polite");
        var noticeHost = el("div", "rk-ai-conn-notice");

        var save = el("button", "rk-btn rk-btn-primary", "Save connection");
        save.id = "rk-ai-save";
        save.type = "button";
        var test = el("button", "rk-btn", "Test connection");
        test.id = "rk-ai-test-conn";
        test.type = "button";
        var analyze = el("button", "rk-btn", "Test analysis");
        analyze.id = "rk-ai-test-analysis";
        analyze.type = "button";
        var clear = el("button", "rk-btn", "Remove stored secret");
        clear.id = "rk-ai-clear-secret";
        clear.type = "button";
        if (!state.password_set) {
            clear.disabled = true;
            clear.title = "No secret is currently stored.";
        }

        function setConnBusy(busy) {
            save.disabled = busy;
            test.disabled = busy;
            analyze.disabled = busy;
            fetchBtn.disabled = busy;
            clear.disabled = busy || !state.password_set;
        }

        save.addEventListener("click", function () {
            setConnBusy(true);
            noticeHost.textContent = "";
            saveMsg.textContent = "Saving\u2026";
            var body = { action: "set", config: formValues() };
            if (typedPassword()) body.password = typedPassword();
            request("POST", body).then(function (r) {
                var lines = [];
                if (r.password_message) lines.push(r.password_message);
                (r.reminders || []).forEach(function (line) { lines.push(line); });
                pendingNotice = {
                    section: "connection",
                    kind: "rk-good",
                    title: "Saved.",
                    lines: lines.length ? lines : ["Connection and pipeline settings updated."]
                };
                restoreFocusId = "rk-ai-save";
                form.password.value = "";
                load();
            }).catch(function (e) {
                setConnBusy(false);
                saveMsg.textContent = "";
                noticeHost.textContent = "";
                noticeHost.appendChild(buildNoticeBox({
                    kind: "rk-bad",
                    title: "Not saved.",
                    lines: [e.message]
                }));
            });
        });
        btns.appendChild(save);

        test.addEventListener("click", function () {
            if (!(form.endpoint_url.value || "").trim()) {
                saveMsg.textContent = "Enter an endpoint URL before testing the connection.";
                form.endpoint_url.focus();
                return;
            }
            test.disabled = true;
            noticeHost.textContent = "";
            saveMsg.textContent = "Testing\u2026";
            request("POST", { action: "test_connection", config: formValues(),
                              password: typedPassword() })
                .then(function (r) {
                    test.disabled = false;
                    var models = r.models || [];
                    cachedModels = { endpoint: (form.endpoint_url.value || "").trim(), models: models };
                    saveMsg.textContent = "Reachable in " + r.latency_ms + " ms. Models: " +
                        (models.join(", ") || "none listed");
                    // The same answer fills the picker beside the model field.
                    if (form._offerModels) form._offerModels(r.models || []);
                })
                .catch(function (e) {
                    test.disabled = false;
                    saveMsg.textContent = "Failed: " + e.message;
                });
        });
        btns.appendChild(test);

        analyze.addEventListener("click", function () {
            if (!(form.endpoint_url.value || "").trim()) {
                saveMsg.textContent = "Enter an endpoint URL before testing analysis.";
                form.endpoint_url.focus();
                return;
            }
            analyze.disabled = true;
            noticeHost.textContent = "";
            saveMsg.textContent = "Analyzing a synthetic finding \u2014 a small GPU card can take a minute\u2026";
            request("POST", { action: "test_completion", config: formValues(),
                              password: typedPassword() })
                .then(function (r) {
                    analyze.disabled = false;
                    if (r.ok) {
                        var res = r.result;
                        saveMsg.textContent = "Valid result in " + r.latency_ms + " ms: the model said " +
                            res.model_tier + ", score " + res.model_score +
                            " (" + res.recommended_action + "); the app computes the priority itself. " + res.rationale;
                    } else {
                        saveMsg.textContent = "The endpoint answered but the result was rejected: " +
                            (r.validation_error || "unknown reason");
                    }
                })
                .catch(function (e) {
                    analyze.disabled = false;
                    saveMsg.textContent = "Failed: " + e.message;
                });
        });
        btns.appendChild(analyze);

        clear.addEventListener("click", function () {
            if (!window.confirm("Remove the stored secret? The pipeline cannot "
                    + "authenticate until a new one is saved.")) return;
            setConnBusy(true);
            noticeHost.textContent = "";
            saveMsg.textContent = "Removing stored secret\u2026";
            request("POST", { action: "clear_password" }).then(function () {
                pendingNotice = {
                    section: "connection",
                    kind: "rk-warn",
                    title: "Stored secret removed.",
                    lines: ["Save a new secret before running authenticated requests."]
                };
                restoreFocusId = "rk-ai-password";
                load();
            }).catch(function (e) {
                setConnBusy(false);
                saveMsg.textContent = "";
                noticeHost.textContent = "";
                noticeHost.appendChild(buildNoticeBox({
                    kind: "rk-bad",
                    title: "Could not remove secret.",
                    lines: [e.message]
                }));
            });
        });
        btns.appendChild(clear);

        card.appendChild(btns);
        card.appendChild(saveMsg);
        if (pendingNotice && pendingNotice.section === "connection") {
            noticeHost.appendChild(buildNoticeBox(pendingNotice));
        }
        card.appendChild(noticeHost);
    }

    function renderClassifier(card) {
        card.appendChild(el("h4", null, "ATT&CK tactic classifier (optional)"));
        card.appendChild(el("p", "rk-dim",
            "A small BERT sidecar that pre-tags each finding with MITRE ATT&CK tactics "
            + "before the model reasons about it. The GPU build runs one on port 8001. "
            + "Without it the pipeline still works; the model is asked for techniques "
            + "itself, which is slightly less precise."));
        var cfg = state.config;
        var fieldWrap = el("div", "rk-ai-field");
        var lab = el("label", null, "Classifier URL (optional)");
        lab.htmlFor = "rk-ai-bert_url";
        lab.setAttribute("for", "rk-ai-bert_url");
        fieldWrap.appendChild(lab);

        var row = el("div", "rk-upload");
        var input = el("input", "rk-input");
        input.id = "rk-ai-bert_url";
        input.type = "text";
        input.value = cfg.bert_url || "";
        input.placeholder = "http://gpu-cve-01.internal:8001";
        input.style.minWidth = "340px";
        form.bert_url = input;
        row.appendChild(input);
        var test = el("button", "rk-btn", "Test classifier");
        test.type = "button";
        var msg = el("div", "rk-dim");
        msg.setAttribute("role", "status");
        msg.setAttribute("aria-live", "polite");
        test.addEventListener("click", function () {
            if (!(form.bert_url.value || "").trim()) {
                msg.textContent = "Enter a classifier URL first.";
                form.bert_url.focus();
                return;
            }
            test.disabled = true;
            msg.textContent = "Testing\u2026";
            request("POST", { action: "test_bert", config: formValues() })
                .then(function (r) {
                    test.disabled = false;
                    msg.textContent = r.ok
                        ? "Classified sample tactics: " + (r.tactics.join(", ") || "none")
                        : "Failed: " + r.error;
                })
                .catch(function (e) {
                    test.disabled = false;
                    msg.textContent = "Failed: " + e.message;
                });
        });
        row.appendChild(test);
        fieldWrap.appendChild(row);
        card.appendChild(fieldWrap);
        card.appendChild(msg);
    }

    function matchingPresetKey(cfg, presets) {
        var keys = Object.keys(presets || {});
        for (var i = 0; i < keys.length; i++) {
            var k = keys[i];
            var vals = presets[k].values || {};
            var match = Object.keys(vals).every(function (field) {
                return String(cfg[field] || "") === String(vals[field]);
            });
            if (match) return k;
        }
        return "";
    }

    function renderHardware(card) {
        card.appendChild(el("h4", null, "Hardware profile"));
        card.appendChild(el("p", "rk-dim",
            "The pipeline is identical on every card; these numbers are how fast it runs. "
            + "A preset fills the fields and you can edit anything afterwards. The same "
            + "numbers must be set on the GPU box's orchestrator (T2_CONCURRENCY and "
            + "friends) \u2014 the save confirmation spells them out."));

        var presetWrap = el("div", "rk-ai-field");
        var presetLab = el("label", null, "Preset");
        presetLab.htmlFor = "rk-ai-preset";
        presetLab.setAttribute("for", "rk-ai-preset");
        presetWrap.appendChild(presetLab);

        var row = el("div", "rk-upload");
        var pick = el("select", "rk-select");
        pick.id = "rk-ai-preset";
        var customOpt = el("option", null, "Custom / choose a preset to fill\u2026");
        customOpt.value = "";
        pick.appendChild(customOpt);
        Object.keys(state.presets || {}).forEach(function (key) {
            var opt = el("option", null, state.presets[key].label);
            opt.value = key;
            pick.appendChild(opt);
        });
        pick.value = matchingPresetKey(state.config, state.presets);
        pick.addEventListener("change", function () {
            var preset = state.presets && state.presets[pick.value];
            if (!preset) return;
            Object.keys(preset.values).forEach(function (k) {
                if (form[k]) form[k].value = preset.values[k];
            });
        });
        row.appendChild(pick);
        presetWrap.appendChild(row);
        card.appendChild(presetWrap);

        var grid = el("div", "rk-ai-grid");
        PIPELINE_FIELDS.forEach(function (f) {
            var wrap = el("div", "rk-ai-field");
            var id = "rk-ai-" + f[0];
            var lab = el("label", null, f[1]);
            lab.htmlFor = id;
            lab.setAttribute("for", id);
            var input = el("input", "rk-input");
            input.id = id;
            input.type = "text";
            input.value = state.config[f[0]] || "";
            input.spellcheck = false;
            form[f[0]] = input;
            wrap.appendChild(lab);
            wrap.appendChild(input);
            grid.appendChild(wrap);
        });
        card.appendChild(grid);
    }

    function renderSwitch(card) {
        card.appendChild(el("h4", null, "Master switch"));
        var on = state.config.enabled === "1";
        var btn = el("button", "rk-btn rk-btn-primary",
                     on ? "Switch AI analysis OFF" : "Switch AI analysis ON");
        btn.id = "rk-ai-master-switch";
        btn.type = "button";
        var msg = el("div", "rk-dim");
        msg.setAttribute("role", "status");
        msg.setAttribute("aria-live", "polite");
        var noticeHost = el("div", "rk-ai-switch-notice");

        btn.addEventListener("click", function () {
            var cfg = formValues();
            if (!on) {
                if (!(cfg.endpoint_url || "").trim()) {
                    msg.textContent = "Set the endpoint URL and save the connection first.";
                    form.endpoint_url.focus();
                    return;
                }
                if (!window.confirm(
                        "Switch AI analysis on?\n\n"
                        + "The candidate queue search becomes scheduled and sends open "
                        + "findings metadata (CVE ids, packages, hosts, reach and exploit "
                        + "signals) to the configured endpoint for analysis. Make sure the "
                        + "endpoint is one your organisation has approved for that data, "
                        + "and run 'Test analysis' first.")) return;
            } else if (!window.confirm(
                    "Switch AI analysis off?\n\nThe AI page disappears for every user, "
                    + "the queue search and the run-health watch are disabled, and no "
                    + "further data is sent. Existing results stay in their index.")) return;
            btn.disabled = true;
            noticeHost.textContent = "";
            msg.textContent = "Saving\u2026";
            var nextOn = !on;
            var body = { action: "set", config: Object.assign(cfg, { enabled: nextOn ? "1" : "0" }) };
            if (typedPassword()) body.password = typedPassword();
            request("POST", body)
                .then(function (r) {
                    pendingNotice = {
                        section: "switch",
                        kind: nextOn ? "rk-good" : "rk-warn",
                        title: nextOn ? "Saved. AI analysis is now ON." : "Saved. AI analysis is now OFF.",
                        lines: (r.reminders || [])
                    };
                    restoreFocusId = "rk-ai-master-switch";
                    load();
                })
                .catch(function (e) {
                    btn.disabled = false;
                    msg.textContent = "";
                    noticeHost.textContent = "";
                    noticeHost.appendChild(buildNoticeBox({
                        kind: "rk-bad",
                        title: "Not changed.",
                        lines: [e.message]
                    }));
                });
        });
        card.appendChild(btn);
        card.appendChild(msg);
        if (pendingNotice && pendingNotice.section === "switch") {
            noticeHost.appendChild(buildNoticeBox(pendingNotice));
        }
        card.appendChild(noticeHost);
    }

    function renderContract(card) {
        card.appendChild(el("h4", null, "What the GPU box reads and writes"));
        var c = state.contract;
        var dl = el("dl", "rk-facts");
        [["Queue index", c.candidates_index_macro + " \u2192 " + c.candidate_sourcetype],
         ["Results index", c.prioritized_index_macro + " \u2192 " + c.prioritized_sourcetype],
         ["Alerts index", c.alerts_index_macro + " \u2192 " + c.alerts_sourcetype]
        ].forEach(function (pair) {
            dl.appendChild(el("dt", null, pair[0]));
            dl.appendChild(el("dd", null, pair[1]));
        });
        card.appendChild(dl);
        card.appendChild(el("p", "rk-dim",
            "Created by TA-riskability-ai on the indexers. The orchestrator on the GPU "
            + "box reads the queue over Splunk REST with a service account and writes "
            + "results back over HEC with a token allowed into those indexes."));
    }

    function renderHubs(card) {
        card.appendChild(el("h4", null, "No GPU box yet? Test against a hosted endpoint"));
        card.appendChild(el("p", "rk-dim",
            "The connection and tests here speak the OpenAI chat-completions dialect, so "
            + "they work unchanged against hosted inference before any hardware exists. "
            + "Set the hub's base URL, Bearer auth, and the hub's model id:"));
        var ul = el("ul", "rk-ai-hubs");
        [
            ["Hugging Face Inference Providers", "https://router.huggingface.co/v1",
             "fdtn-ai/Foundation-Sec-8B and the MITRE BERT classifier live on Hugging Face; "
             + "an HF token is the bearer secret"],
            ["OpenRouter", "https://openrouter.ai/api/v1",
             "open-weight models such as DeepSeek-R1-Distill-Qwen-7B for pipeline testing"],
            ["Together AI", "https://api.together.xyz/v1",
             "hosted Qwen and DeepSeek open-weight models"],
            ["Ollama, local", "http://127.0.0.1:11434/v1",
             "any GGUF model pulled locally \u2014 a laptop can stand in for the GPU box at "
             + "small scale"]
        ].forEach(function (hub) {
            var li = el("li");
            li.appendChild(el("b", null, hub[0] + " \u2014 "));
            li.appendChild(el("code", null, hub[1]));
            li.appendChild(document.createTextNode(" \u00b7 " + hub[2]));
            ul.appendChild(li);
        });
        card.appendChild(ul);
        card.appendChild(el("p", "rk-dim",
            "A hosted model answers with its own judgement; the schema and the test "
            + "buttons are the same ones a real run uses, so everything except GPU "
            + "throughput can be validated before the hardware arrives. Remember this "
            + "sends findings metadata off-box: use synthetic or non-sensitive data "
            + "until the endpoint is approved."));
    }

    function render() {
        form = {};
        root.textContent = "";
        var status = el("div", "rk-card");
        status.appendChild(el("h3", null, "AI analysis pipeline"));
        renderStatus(status);
        root.appendChild(status);

        var conn = el("div", "rk-card");
        conn.appendChild(el("h3", null, "GPU connection"));
        renderConnection(conn);
        renderClassifier(conn);
        root.appendChild(conn);

        var hw = el("div", "rk-card");
        hw.appendChild(el("h3", null, "Hardware profile"));
        renderHardware(hw);
        root.appendChild(hw);

        var dispatch = el("div", "rk-card");
        dispatch.appendChild(el("h3", null, "Master switch and schedules"));
        renderSwitch(dispatch);
        renderContract(dispatch);
        root.appendChild(dispatch);

        var hubs = el("div", "rk-card");
        hubs.appendChild(el("h3", null, "Testing without the GPU box"));
        renderHubs(hubs);
        root.appendChild(hubs);

        pendingNotice = null;
        if (restoreFocusId) {
            var target = document.getElementById(restoreFocusId);
            restoreFocusId = null;
            if (target && typeof target.focus === "function" && !target.disabled) {
                target.focus();
            }
        }
    }

    function load() {
        request("GET").then(function (s) {
            state = s;
            render();
        }).catch(function (err) {
            root.textContent = "";
            var box = el("div", "rk-status rk-bad rk-status-live");
            box.setAttribute("role", "status");
            box.setAttribute("aria-live", "polite");
            box.appendChild(el("b", null, "Could not read the AI configuration. "));
            box.appendChild(el("span", null, err.message));
            box.appendChild(el("div", "rk-dim",
                "This page needs the riskability_ai_admin capability."));
            root.appendChild(box);
        });
    }

    load();
})();
