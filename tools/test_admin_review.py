#!/usr/bin/env python3
"""Regression tests for admin, setup, exceptions, firewall, and escalations UI/REST fixes.

Covers review findings 12, 14 (exception modal & admin forms), 15, 16, 22
(admin polling), disabled states, save confirmations, non-JSON error handling,
and operational status visibility.

Executes the real shipped JavaScript files in Node with a lightweight mock DOM
and mock fetch/timer harness, plus direct Python tests for
riskability_exceptions_rest.py and static checks on views and CSS.

Run:
  python3 tools/test_admin_review.py
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "riskability" / "appserver" / "static"
VIEWS = ROOT / "app" / "riskability" / "default" / "data" / "ui" / "views"
BIN = ROOT / "app" / "riskability" / "bin"

FAILURES = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if ok:
        print("  ok   %s" % name)
    else:
        FAILURES.append(name)
        print("  FAIL %s%s" % (name, (" -- " + str(detail)) if detail else ""))


# ---------------------------------------------------------------------------
# Node mock DOM harness for executing real browser JS scripts
# ---------------------------------------------------------------------------

NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");

function createMockEnv(initialHtmlSpec, fetchImpl, rights = {can_create: true, can_manage: true}) {
    let activeElement = null;
    const timers = [];
    let nextTimerId = 1;

    class MockClassList {
        constructor(el) { this.el = el; }
        _list() { return String(this.el.className || "").trim().split(/\s+/).filter(Boolean); }
        contains(c) { return this._list().includes(c); }
        add(...cs) {
            const set = new Set(this._list());
            cs.forEach(c => set.add(c));
            this.el.className = Array.from(set).join(" ");
        }
        remove(...cs) {
            const set = new Set(this._list());
            cs.forEach(c => set.delete(c));
            this.el.className = Array.from(set).join(" ");
        }
        toggle(c, force) {
            const has = this.contains(c);
            const want = force === undefined ? !has : !!force;
            if (want) this.add(c); else this.remove(c);
            return want;
        }
    }

    class MockNode {
        constructor(nodeType, text) {
            this.nodeType = nodeType;
            this.parentNode = null;
            this.childNodes = [];
            this._text = text || "";
        }
        get textContent() {
            if (this.nodeType === 3) return this._text;
            return this.childNodes.map(c => c.textContent).join("");
        }
        set textContent(v) {
            if (this.nodeType === 3) {
                this._text = String(v);
                return;
            }
            this.childNodes.forEach(c => { c.parentNode = null; });
            this.childNodes = [];
            if (v !== "" && v !== null && v !== undefined) {
                const t = new MockNode(3, String(v));
                t.parentNode = this;
                this.childNodes.push(t);
            }
        }
        get firstChild() { return this.childNodes[0] || null; }
        get nextSibling() {
            if (!this.parentNode) return null;
            const i = this.parentNode.childNodes.indexOf(this);
            return i >= 0 ? (this.parentNode.childNodes[i + 1] || null) : null;
        }
        appendChild(child) {
            if (child.parentNode) child.parentNode.removeChild(child);
            child.parentNode = this;
            this.childNodes.push(child);
            return child;
        }
        insertBefore(child, ref) {
            if (!ref) return this.appendChild(child);
            if (child.parentNode) child.parentNode.removeChild(child);
            const idx = this.childNodes.indexOf(ref);
            child.parentNode = this;
            if (idx < 0) this.childNodes.push(child);
            else this.childNodes.splice(idx, 0, child);
            return child;
        }
        removeChild(child) {
            const idx = this.childNodes.indexOf(child);
            if (idx >= 0) {
                this.childNodes.splice(idx, 1);
                child.parentNode = null;
            }
            return child;
        }
        remove() {
            if (this.parentNode) this.parentNode.removeChild(this);
        }
        contains(other) {
            let cur = other;
            while (cur) {
                if (cur === this) return true;
                cur = cur.parentNode;
            }
            return false;
        }
    }

    function matchesSimpleSelector(el, sel) {
        if (el.nodeType !== 1) return false;
        sel = sel.trim();
        if (!sel) return false;
        // Handle comma-separated selectors
        if (sel.includes(",")) {
            return sel.split(",").some(part => matchesSimpleSelector(el, part));
        }
        // Handle descendant combinators (simple space-separated)
        if (/\s+/.test(sel)) {
            const parts = sel.split(/\s+/);
            const last = parts[parts.length - 1];
            if (!matchesSimpleSelector(el, last)) return false;
            let anc = el.parentNode;
            for (let i = parts.length - 2; i >= 0; i--) {
                let matched = false;
                while (anc) {
                    if (matchesSimpleSelector(anc, parts[i])) { matched = true; anc = anc.parentNode; break; }
                    anc = anc.parentNode;
                }
                if (!matched) return false;
            }
            return true;
        }
        // Parse :not(...)
        let rest = sel;
        const notClauses = [];
        rest = rest.replace(/:not\(([^)]+)\)/g, (_, inner) => {
            notClauses.push(inner.trim());
            return "";
        });
        for (const nc of notClauses) {
            if (matchesSimpleSelector(el, nc)) return false;
        }
        // Parse attribute selectors [...]
        const attrs = [];
        rest = rest.replace(/\[([^\]]+)\]/g, (_, inner) => {
            attrs.push(inner.trim());
            return "";
        });
        for (const a of attrs) {
            const eq = a.indexOf("=");
            if (eq < 0) {
                if (a === "disabled") { if (!el.disabled) return false; }
                else if (a === "href") { if (!el.href && !el.getAttribute("href")) return false; }
                else if (a === "tabindex") { if (el.tabIndex === undefined && el.getAttribute("tabindex") === null) return false; }
                else if (el.getAttribute(a) === null) return false;
            } else {
                const k = a.slice(0, eq).trim();
                const v = a.slice(eq + 1).trim().replace(/^["']|["']$/g, "");
                const actual = (k === "tabindex") ? String(el.tabIndex !== undefined ? el.tabIndex : el.getAttribute("tabindex"))
                               : (k === "type") ? String(el.type || el.getAttribute("type") || "")
                               : String(el.getAttribute(k) || "");
                if (actual !== v) return false;
            }
        }
        // Parse #id, .class, tag
        const idMatch = rest.match(/#([A-Za-z0-9_-]+)/);
        if (idMatch) {
            if (el.id !== idMatch[1]) return false;
            rest = rest.replace(idMatch[0], "");
        }
        const classMatches = rest.match(/\.[A-Za-z0-9_-]+/g) || [];
        for (const cm of classMatches) {
            if (!el.classList.contains(cm.slice(1))) return false;
            rest = rest.replace(cm, "");
        }
        const tag = rest.trim().toLowerCase();
        if (tag && el.tagName.toLowerCase() !== tag) return false;
        return true;
    }

    class MockElement extends MockNode {
        constructor(tag) {
            super(1, "");
            this.tagName = String(tag).toUpperCase();
            this.id = "";
            this.className = "";
            this.classList = new MockClassList(this);
            this.attrs = {};
            this.dataset = {};
            this.style = {};
            this.listeners = {};
            this.disabled = false;
            this.hidden = false;
            this.checked = false;
            this._value = "";
            this.type = "";
            this.htmlFor = "";
            this.title = "";
            this.placeholder = "";
            this.rows = 0;
            this.files = [];
            this.tabIndex = undefined;
        }
        get value() {
            if (this.tagName === "SELECT") {
                const opts = this.options;
                const sel = opts.find(o => o.selected);
                if (sel) return sel.value;
                return this._value || (opts[0] ? opts[0].value : "");
            }
            return this._value;
        }
        set value(v) {
            this._value = String(v === undefined || v === null ? "" : v);
            if (this.tagName === "SELECT") {
                this.options.forEach(o => { o.selected = (o.value === this._value); });
            }
        }
        get options() {
            return this.childNodes.filter(c => c.nodeType === 1 && c.tagName === "OPTION");
        }
        set innerHTML(v) {
            this.textContent = "";
            if (v) this._rawHtml = String(v);
        }
        get innerHTML() { return this._rawHtml || this.textContent; }
        setAttribute(k, v) {
            this.attrs[k] = String(v);
            if (k === "id") this.id = String(v);
            if (k === "class") this.className = String(v);
            if (k === "for") this.htmlFor = String(v);
            if (k === "disabled") this.disabled = true;
            if (k === "tabindex") this.tabIndex = Number(v);
        }
        getAttribute(k) {
            if (k === "id" && this.id) return this.id;
            if (k === "for" && this.htmlFor) return this.htmlFor;
            return k in this.attrs ? this.attrs[k] : null;
        }
        addEventListener(type, fn) {
            if (!this.listeners[type]) this.listeners[type] = [];
            this.listeners[type].push(fn);
        }
        removeEventListener(type, fn) {
            if (!this.listeners[type]) return;
            this.listeners[type] = this.listeners[type].filter(f => f !== fn);
        }
        dispatchEvent(ev) {
            ev.target = ev.target || this;
            ev.preventDefault = ev.preventDefault || (() => { ev.defaultPrevented = true; });
            const fns = (this.listeners[ev.type] || []).slice();
            fns.forEach(fn => fn.call(this, ev));
            if (ev.bubbles && this.parentNode && this.parentNode.dispatchEvent) {
                this.parentNode.dispatchEvent(ev);
            }
        }
        click() {
            if (this.disabled) return;
            this.dispatchEvent({ type: "click", target: this });
        }
        focus() {
            activeElement = this;
        }
        querySelectorAll(sel) {
            const out = [];
            function walk(node) {
                for (const c of node.childNodes) {
                    if (c.nodeType === 1) {
                        if (matchesSimpleSelector(c, sel)) out.push(c);
                        walk(c);
                    }
                }
            }
            walk(this);
            return out;
        }
        querySelector(sel) {
            return this.querySelectorAll(sel)[0] || null;
        }
    }

    const body = new MockElement("body");
    const docListeners = {};
    const document = {
        body,
        cookie: "splunkweb_csrf_token_8000=testcsrf",
        get activeElement() { return activeElement; },
        createElement(tag) { return new MockElement(tag); },
        createTextNode(t) { return new MockNode(3, t); },
        getElementById(id) {
            return body.querySelector("#" + id);
        },
        querySelector(sel) { return body.querySelector(sel); },
        querySelectorAll(sel) { return body.querySelectorAll(sel); },
        addEventListener(type, fn) {
            if (!docListeners[type]) docListeners[type] = [];
            docListeners[type].push(fn);
        },
        removeEventListener(type, fn) {
            if (!docListeners[type]) return;
            docListeners[type] = docListeners[type].filter(f => f !== fn);
        },
        dispatchEvent(ev) {
            ev.preventDefault = ev.preventDefault || (() => { ev.defaultPrevented = true; });
            const fns = (docListeners[ev.type] || []).slice();
            fns.forEach(fn => fn.call(document, ev));
        },
        _listenerCount(type) { return (docListeners[type] || []).length; }
    };

    (initialHtmlSpec || []).forEach(spec => {
        const node = document.createElement(spec.tag || "div");
        if (spec.id) node.id = spec.id;
        if (spec.cls) node.className = spec.cls;
        if (spec.disabled) node.disabled = true;
        body.appendChild(node);
    });

    const reloadCalls = [];
    const confirmCalls = [];
    let confirmReturn = true;

    const windowObj = {
        location: {
            pathname: "/en-US/app/riskability/test_view",
            reload() { reloadCalls.push(true); }
        },
        confirm(msg) {
            confirmCalls.push(msg);
            return confirmReturn;
        },
        document,
        setConfirmReturn(v) { confirmReturn = v; }
    };

    function mockSetTimeout(fn, ms) {
        const id = nextTimerId++;
        timers.push({ id, fn, ms, cleared: false, fired: false });
        return id;
    }
    function mockClearTimeout(id) {
        const t = timers.find(x => x.id === id);
        if (t) t.cleared = true;
    }
    function runPendingTimers(filterMs) {
        const pending = timers.filter(t => !t.cleared && !t.fired && (filterMs === undefined || t.ms === filterMs));
        pending.forEach(t => { t.fired = true; t.fn(); });
        return pending.length;
    }

    function flushMicrotasks(n = 15) {
        let p = Promise.resolve();
        for (let i = 0; i < n; i++) p = p.then(() => {});
        return p;
    }

    class MockAbortController {
        constructor() { this.signal = { aborted: false }; }
        abort() { this.signal.aborted = true; }
    }

    const sandbox = {
        window: windowObj,
        document,
        fetch: (url, opts) => url.endsWith("/exceptions?permissions=1")
            ? Promise.resolve(makeResponse(rights.status || 200, rights))
            : fetchImpl(url, opts),
        setTimeout: mockSetTimeout,
        clearTimeout: mockClearTimeout,
        AbortController: MockAbortController,
        MutationObserver: undefined,
        CustomEvent: function (type, opts) { return Object.assign({ type }, opts || {}); },
        console,
        Date,
        Math,
        JSON,
        Promise,
        Error,
        Object,
        Array,
        String,
        Number,
        Boolean,
        RegExp,
        decodeURIComponent,
        isFinite,
    };
    windowObj.fetch = fetchImpl;
    const ctx = vm.createContext(sandbox);

    return {
        ctx,
        document,
        window: windowObj,
        timers,
        runPendingTimers,
        flushMicrotasks,
        reloadCalls,
        confirmCalls,
        loadScript(filePath) {
            const src = fs.readFileSync(filePath, "utf8");
            vm.runInContext(src, ctx, { filename: filePath });
        }
    };
}

function makeResponse(status, body) {
    const text = typeof body === "string" ? body : JSON.stringify(body);
    return {
        ok: status >= 200 && status < 300,
        status,
        text: () => Promise.resolve(text),
        json: () => Promise.resolve(JSON.parse(text)),
    };
}
"""


def run_node_test(scenario_js: str) -> dict:
    full = NODE_HARNESS + "\n(async () => {\n" + scenario_js + "\n})().then(r => {\n" \
        "  process.stdout.write(JSON.stringify(r));\n" \
        "}).catch(err => {\n" \
        "  console.error(err && err.stack ? err.stack : String(err));\n" \
        "  process.exit(1);\n" \
        "});\n"
    proc = subprocess.run(
        ["node", "-e", full],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise RuntimeError("Node script failed:\nSTDOUT: %s\nSTDERR: %s" % (proc.stdout, proc.stderr))
    return json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# Issue 12: Safe multi-host partial acceptance, bounded concurrency, reconciliation
# ---------------------------------------------------------------------------

def test_issue_12_partial_acceptance():
    print("issue 12 · multi-host partial acceptance, bounded concurrency, reconciliation:")
    exc_js = str(STATIC / "riskability_exceptions.js")

    # 12a: One success, one definite rejection, one late success -> stays locked until all settle,
    # reports completed & failed accurately, and retries ONLY the failed target.
    res = run_node_test(f"""
        const calls = [];
        let resolveLateHost;
        let resolveRetry;
        let retryMode = false;

        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-toolbar" }},
            {{ tag: "span", id: "rk-exc-summary" }},
            {{ tag: "button", id: "rk-exc-accept", disabled: true }},
        ], (url, opts) => {{
            const body = opts.body ? JSON.parse(opts.body) : null;
            calls.push({{ method: opts.method, body }});
            if (body && body.action === "preview") {{
                return Promise.resolve(makeResponse(200, {{
                    cve_id: "CVE-2025-1111", selected: 3, finding: 3,
                    host_cve: 3, fleet_cve: 5, hosts: 3, fleet_hosts: 4
                }}));
            }}
            if (body && body.action === "create") {{
                if (body.hostname === "host-a") {{
                    return Promise.resolve(makeResponse(200, {{ ok: true, exception_key: "k-a", findings_affected: 1 }}));
                }}
                if (body.hostname === "host-b") {{
                    if (!retryMode) {{
                        return Promise.resolve(makeResponse(400, {{ error: "host-b rejected" }}));
                    }}
                    return new Promise(r => {{ resolveRetry = r; }});
                }}
                if (body.hostname === "host-c") {{
                    return new Promise(r => {{ resolveLateHost = r; }});
                }}
            }}
            return Promise.resolve(makeResponse(200, {{ ok: true }}));
        }});

        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();
        const acceptBtn = env.document.getElementById("rk-exc-accept");
        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{
                columns: ["CVE", "Host", "Key", "Accepted"],
                rows: [
                    {{ CVE: "CVE-2025-1111", Host: "host-a", Key: "f1", Accepted: "" }},
                    {{ CVE: "CVE-2025-1111", Host: "host-b", Key: "f2", Accepted: "" }},
                    {{ CVE: "CVE-2025-1111", Host: "host-c", Key: "f3", Accepted: "" }},
                ]
            }}
        }});
        acceptBtn.focus();
        acceptBtn.click();
        await env.flushMicrotasks();

        const overlay = env.document.getElementById("rk-exc-dialog");
        const scopeSel = env.document.getElementById("rk-exc-field-scope");
        const control = env.document.getElementById("rk-exc-field-control");
        scopeSel.value = "host_cve";
        control.value = "Compensating firewall rule";
        const submit = overlay.querySelector(".rk-exc-btn-primary");

        submit.click();
        await env.flushMicrotasks();

        // host-a succeeded and host-b rejected, but host-c is still in flight!
        const busyWhileLateInFlight = overlay.dataset.busy === "1";
        const submitDisabledWhileInFlight = submit.disabled;
        // Pressing Escape while in flight must NOT close the dialog
        env.document.dispatchEvent({{ type: "keydown", key: "Escape" }});
        const stillOpenAfterEscapeWhileBusy = !!env.document.getElementById("rk-exc-dialog");

        // Now host-c succeeds late!
        resolveLateHost(makeResponse(200, {{ ok: true, exception_key: "k-c", findings_affected: 1 }}));
        await env.flushMicrotasks();

        const busyAfterAllSettled = overlay.dataset.busy === "1";
        const outcomesText = overlay.querySelector(".rk-exc-outcomes").textContent;
        const retryLabel = submit.textContent;
        const retryEnabled = !submit.disabled;

        // Now retry: MUST ONLY send host-b, never host-a or host-c!
        const createCountBeforeRetry = calls.filter(c => c.body && c.body.action === "create").length;
        retryMode = true;
        submit.click();
        await env.flushMicrotasks();
        resolveRetry(makeResponse(200, {{ ok: true, exception_key: "k-b", findings_affected: 1 }}));
        await env.flushMicrotasks();

        const createCallsAfterRetry = calls.filter(c => c.body && c.body.action === "create").slice(createCountBeforeRetry);
        const finalMsg = overlay.querySelector(".rk-exc-msg").textContent;

        return {{
            busyWhileLateInFlight,
            submitDisabledWhileInFlight,
            stillOpenAfterEscapeWhileBusy,
            busyAfterAllSettled,
            outcomesText,
            retryLabel,
            retryEnabled,
            retriedHosts: createCallsAfterRetry.map(c => c.body.hostname),
            finalMsg,
        }};
    """)
    check("stays busy while late request is still in flight after earlier rejection",
          res["busyWhileLateInFlight"] and res["submitDisabledWhileInFlight"], str(res))
    check("Escape does not close dialog while requests are in flight",
          res["stillOpenAfterEscapeWhileBusy"])
    check("unlocks once every request settles and reports 2 completed, 1 failed, 0 uncertain",
          (not res["busyAfterAllSettled"])
          and "Completed: 2" in res["outcomesText"]
          and "Failed: 1" in res["outcomesText"]
          and "Uncertain: 0" in res["outcomesText"]
          and "host-c" in res["outcomesText"],
          res["outcomesText"])
    check("retry button offers Retry failed (1) and only resends host-b",
          res["retryEnabled"] and "Retry failed (1)" in res["retryLabel"]
          and res["retriedHosts"] == ["host-b"],
          str(res))
    check("final message reports all 3 entries accepted after retry",
          "Accepted. 3 entries recorded" in res["finalMsg"], res["finalMsg"])

    # 12b: Bounded concurrency (7 hosts -> max in-flight <= 3)
    res_conc = run_node_test(f"""
        let inFlight = 0;
        let maxInFlight = 0;
        const pending = [];
        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-toolbar" }},
            {{ tag: "span", id: "rk-exc-summary" }},
            {{ tag: "button", id: "rk-exc-accept", disabled: true }},
        ], (url, opts) => {{
            const body = opts.body ? JSON.parse(opts.body) : null;
            if (body && body.action === "preview") {{
                return Promise.resolve(makeResponse(200, {{
                    cve_id: "CVE-2025-2222", selected: 7, finding: 7,
                    host_cve: 7, fleet_cve: 7, hosts: 7, fleet_hosts: 7
                }}));
            }}
            inFlight += 1;
            if (inFlight > maxInFlight) maxInFlight = inFlight;
            return new Promise(resolve => {{
                pending.push(() => {{
                    inFlight -= 1;
                    resolve(makeResponse(200, {{ ok: true, findings_affected: 1 }}));
                }});
            }});
        }});
        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();
        const rows = [];
        for (let i = 1; i <= 7; i++) {{
            rows.push({{ CVE: "CVE-2025-2222", Host: "h" + i, Key: "k" + i, Accepted: "" }});
        }}
        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{ columns: ["CVE", "Host", "Key", "Accepted"], rows }}
        }});
        env.document.getElementById("rk-exc-accept").click();
        await env.flushMicrotasks();
        const overlay = env.document.getElementById("rk-exc-dialog");
        env.document.getElementById("rk-exc-field-scope").value = "host_cve";
        env.document.getElementById("rk-exc-field-control").value = "Control text";
        overlay.querySelector(".rk-exc-btn-primary").click();
        await env.flushMicrotasks();

        const initialPending = pending.length;
        while (pending.length) {{
            const fn = pending.shift();
            fn();
            await env.flushMicrotasks();
        }}
        return {{ maxInFlight, initialPending, finalMsg: overlay.querySelector(".rk-exc-msg").textContent }};
    """)
    check("create requests use bounded concurrency (<= 3 in flight for 7 hosts)",
          res_conc["maxInFlight"] <= 3 and res_conc["initialPending"] <= 3
          and "7 entries recorded" in res_conc["finalMsg"],
          str(res_conc))

    # 12c: Uncertain 504 HTML outcome triggers register reconciliation; failed GET keeps retry locked
    res_unc = run_node_test(f"""
        let getCount = 0;
        let getShouldFail = true;
        let activeInRegister = false;
        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-toolbar" }},
            {{ tag: "span", id: "rk-exc-summary" }},
            {{ tag: "button", id: "rk-exc-accept", disabled: true }},
        ], (url, opts) => {{
            if (opts.method === "GET") {{
                getCount += 1;
                if (getShouldFail) return Promise.resolve(makeResponse(503, "<html>down</html>"));
                return Promise.resolve(makeResponse(200, {{
                    exceptions: activeInRegister ? [
                        {{ match_key: "host|host-2|CVE-2025-3333", state: "active", active_match_key: "host|host-2|CVE-2025-3333" }}
                    ] : []
                }}));
            }}
            const body = JSON.parse(opts.body);
            if (body.action === "preview") {{
                return Promise.resolve(makeResponse(200, {{
                    cve_id: "CVE-2025-3333", selected: 2, finding: 2,
                    host_cve: 2, fleet_cve: 2, hosts: 2, fleet_hosts: 2
                }}));
            }}
            if (body.hostname === "host-1") {{
                return Promise.resolve(makeResponse(200, {{ ok: true, findings_affected: 1 }}));
            }}
            return Promise.resolve(makeResponse(504, "<html><body>504 Gateway Timeout</body></html>"));
        }});
        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();
        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{
                columns: ["CVE", "Host", "Key", "Accepted"],
                rows: [
                    {{ CVE: "CVE-2025-3333", Host: "host-1", Key: "k1", Accepted: "" }},
                    {{ CVE: "CVE-2025-3333", Host: "host-2", Key: "k2", Accepted: "" }},
                ]
            }}
        }});
        env.document.getElementById("rk-exc-accept").click();
        await env.flushMicrotasks();
        const overlay = env.document.getElementById("rk-exc-dialog");
        env.document.getElementById("rk-exc-field-scope").value = "host_cve";
        env.document.getElementById("rk-exc-field-control").value = "Mitigation";
        const submit = overlay.querySelector(".rk-exc-btn-primary");
        submit.click();
        await env.flushMicrotasks();

        const getCalledAuto = getCount === 1;
        const retryLockedWhileUncertain = submit.disabled;
        const buttons = overlay.querySelectorAll("button");
        const reconcileBtn = buttons.find(b => b.textContent === "Check register");
        const reconcileVisible = !!reconcileBtn && !reconcileBtn.hidden;
        const outcomesUncertain = overlay.querySelector(".rk-exc-outcomes").textContent;

        // Now register is reachable and confirms host-2 WAS recorded!
        getShouldFail = false;
        activeInRegister = true;
        reconcileBtn.click();
        await env.flushMicrotasks();

        const outcomesAfterReconcile = overlay.querySelector(".rk-exc-outcomes").textContent;
        const finalMsg = overlay.querySelector(".rk-exc-msg").textContent;
        return {{
            getCalledAuto,
            retryLockedWhileUncertain,
            reconcileVisible,
            outcomesUncertain,
            outcomesAfterReconcile,
            finalMsg
        }};
    """)
    check("504 HTML timeout marks target uncertain, auto-queries register, and locks retry if register check fails",
          res_unc["getCalledAuto"] and res_unc["retryLockedWhileUncertain"]
          and res_unc["reconcileVisible"] and "Uncertain: 1" in res_unc["outcomesUncertain"]
          and "<html>" not in res_unc["outcomesUncertain"],
          str(res_unc))
    check("manual Check register reconciles uncertain target as Confirmed when present in register",
          "Completed: 2" in res_unc["outcomesAfterReconcile"]
          and "Uncertain: 0" in res_unc["outcomesAfterReconcile"]
          and "Accepted. 2 entries recorded" in res_unc["finalMsg"],
          str(res_unc))


# ---------------------------------------------------------------------------
# Issue 16: Edit preservation & mixed per-finding filtering & preview
# ---------------------------------------------------------------------------

def test_issue_16_edit_preservation_and_mixed_selection():
    print("issue 16 · edit preservation, mixed selection filtering, preview:")
    exc_js = str(STATIC / "riskability_exceptions.js")

    # 16a & 16b & 16c: Test all 3 reason kinds with permanent, raw-epoch (with :45s), and legacy label-only rows
    res = run_node_test(f"""
        const posts = [];
        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-reg-toolbar" }},
            {{ tag: "span", id: "rk-exc-reg-summary" }},
            {{ tag: "button", id: "rk-exc-reg-edit", disabled: true }},
            {{ tag: "button", id: "rk-exc-reg-revoke", disabled: true }},
        ], (url, opts) => {{
            posts.push(JSON.parse(opts.body));
            return Promise.resolve(makeResponse(200, {{ ok: true, findings_affected: 1 }}));
        }});
        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();

        async function runNotesOnlyEdit(row) {{
            env.document.dispatchEvent({{
                type: "riskability-grid-selection",
                detail: {{ columns: ["CVE", "Applies to", "Scope", "Reason", "Control in place", "Review by", "ExpiresAt", "By", "Notes", "Key"], rows: [row] }}
            }});
            env.document.getElementById("rk-exc-reg-edit").click();
            await env.flushMicrotasks();
            const reasonVal = env.document.getElementById("rk-exc-field-reason").value;
            const expiryVal = env.document.getElementById("rk-exc-field-expiry").value;
            const notes = env.document.getElementById("rk-exc-field-notes");
            notes.value = "Updated note only";
            const submit = env.document.getElementById("rk-exc-dialog").querySelector(".rk-exc-btn-primary");
            const beforeLen = posts.length;
            submit.click();
            await env.flushMicrotasks();
            return {{ reasonVal, expiryVal, sent: posts[beforeLen] }};
        }}

        const permFP = await runNotesOnlyEdit({{
            CVE: "CVE-2025-4001", "Applies to": "web-1", Scope: "host_cve",
            Reason: "false_positive", "Control in place": "Backported fix",
            "Review by": "permanent", ExpiresAt: "", By: "alice", Notes: "orig", Key: "ek-1"
        }});

        const permLegacy = await runNotesOnlyEdit({{
            CVE: "CVE-2025-4002", "Applies to": "web-1", Scope: "host_cve",
            Reason: "false_positive", "Control in place": "Backported fix",
            "Review by": "permanent", By: "alice", Notes: "orig", Key: "ek-2"
        }});

        const timedRA = await runNotesOnlyEdit({{
            CVE: "CVE-2025-4003", "Applies to": "web-2", Scope: "host_cve",
            Reason: "risk_accepted", "Control in place": "Accepted by CISO",
            "Review by": "2027-03-15 12:00", ExpiresAt: "1805112045", By: "bob", Notes: "orig", Key: "ek-3"
        }});

        const timedCC = await runNotesOnlyEdit({{
            CVE: "CVE-2025-4004", "Applies to": "web-3", Scope: "host_cve",
            Reason: "compensating_control", "Control in place": "Isolated VLAN",
            "Review by": "2027-06-01 09:30", ExpiresAt: "1811842219", By: "bob", Notes: "orig", Key: "ek-4"
        }});

        const legacyLabelOnly = await runNotesOnlyEdit({{
            CVE: "CVE-2025-4005", "Applies to": "web-4", Scope: "host_cve",
            Reason: "risk_accepted", "Control in place": "Legacy row",
            "Review by": "2027-03-15 12:00", By: "bob", Notes: "orig", Key: "ek-5"
        }});

        return {{ permFP, permLegacy, timedRA, timedCC, legacyLabelOnly }};
    """)
    check("permanent false_positive notes-only edit preserves reason and permanent status (null expires_at)",
          res["permFP"]["reasonVal"] == "false_positive"
          and res["permFP"]["expiryVal"] == ""
          and res["permFP"]["sent"]["reason_kind"] == "false_positive"
          and res["permFP"]["sent"]["expires_at"] is None
          and res["permFP"]["sent"]["notes"] == "Updated note only",
          str(res["permFP"]))
    check("legacy permanent fixture without ExpiresAt column still preserves permanent status",
          res["permLegacy"]["expiryVal"] == ""
          and res["permLegacy"]["sent"]["reason_kind"] == "false_positive"
          and res["permLegacy"]["sent"]["expires_at"] is None,
          str(res["permLegacy"]))
    check("time-limited risk_accepted notes-only edit preserves exact epoch including :45s precision",
          res["timedRA"]["reasonVal"] == "risk_accepted"
          and res["timedRA"]["expiryVal"] != ""
          and res["timedRA"]["sent"]["reason_kind"] == "risk_accepted"
          and res["timedRA"]["sent"]["expires_at"] == 1805112045,
          str(res["timedRA"]))
    check("time-limited compensating_control notes-only edit preserves exact epoch including :19s precision",
          res["timedCC"]["reasonVal"] == "compensating_control"
          and res["timedCC"]["sent"]["reason_kind"] == "compensating_control"
          and res["timedCC"]["sent"]["expires_at"] == 1811842219,
          str(res["timedCC"]))
    check("legacy label-only time-limited edit omits expires_at so server preserves exact stored timestamp",
          res["legacyLabelOnly"]["sent"]["reason_kind"] == "risk_accepted"
          and "expires_at" not in res["legacyLabelOnly"]["sent"],
          str(res["legacyLabelOnly"]))

    # 16d & 16e: Mixed per-finding selection skips already-accepted rows in both preview and create;
    # rows without CVE disable accept.
    res_mix = run_node_test(f"""
        const posts = [];
        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-toolbar" }},
            {{ tag: "span", id: "rk-exc-summary" }},
            {{ tag: "button", id: "rk-exc-accept", disabled: true }},
        ], (url, opts) => {{
            const body = JSON.parse(opts.body);
            posts.push(body);
            if (body.action === "preview") {{
                return Promise.resolve(makeResponse(200, {{
                    cve_id: "CVE-2025-5000", selected: body.finding_keys.length,
                    finding: body.finding_keys.length, host_cve: 5, fleet_cve: 9,
                    hosts: body.hostnames.length, fleet_hosts: 3
                }}));
            }}
            return Promise.resolve(makeResponse(200, {{ ok: true, findings_affected: 1 }}));
        }});
        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();

        // First test missing CVE row disables Accept button
        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{
                columns: ["CVE", "Host", "Key", "Accepted"],
                rows: [{{ CVE: "", Host: "h1", Key: "k0", Accepted: "" }}]
            }}
        }});
        const missingCveDisabled = env.document.getElementById("rk-exc-accept").disabled;

        // Now mixed selection: 2 unaccepted + 1 already accepted
        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{
                columns: ["CVE", "Host", "Key", "Accepted", "Found at"],
                rows: [
                    {{ CVE: "CVE-2025-5000", Host: "h1", Key: "f1", Accepted: "", "Found at": "/a" }},
                    {{ CVE: "CVE-2025-5000", Host: "h1", Key: "f2", Accepted: "accepted", "Found at": "/b" }},
                    {{ CVE: "CVE-2025-5000", Host: "h2", Key: "f3", Accepted: "", "Found at": "/c" }},
                ]
            }}
        }});
        const mixedEnabled = !env.document.getElementById("rk-exc-accept").disabled;
        env.document.getElementById("rk-exc-accept").click();
        await env.flushMicrotasks();

        const overlay = env.document.getElementById("rk-exc-dialog");
        const previewText = overlay.querySelector(".rk-exc-preview").textContent;
        env.document.getElementById("rk-exc-field-control").value = "Verified unreachable";
        overlay.querySelector(".rk-exc-btn-primary").click();
        await env.flushMicrotasks();

        const previewPost = posts.find(p => p.action === "preview");
        const createPosts = posts.filter(p => p.action === "create");
        return {{
            missingCveDisabled,
            mixedEnabled,
            previewKeys: previewPost.finding_keys,
            previewText,
            createdKeys: createPosts.map(p => p.finding_key),
        }};
    """)
    check("rows without a verified CVE disable Accept risk", res_mix["missingCveDisabled"])
    check("mixed selection filters already-accepted rows from preview and create",
          res_mix["mixedEnabled"]
          and res_mix["previewKeys"] == ["f1", "f3"]
          and res_mix["createdKeys"] == ["f1", "f3"]
          and "1 already-accepted finding excluded" in res_mix["previewText"],
          str(res_mix))

    # 16f: Verify riskability_exceptions_rest.py preserves reason_kind & expires_at on partial update
    # and handles preview query errors safely.
    orig_splunk = sys.modules.get("splunk")
    orig_persist = sys.modules.get("splunk.persistconn")
    orig_app = sys.modules.get("splunk.persistconn.application")
    orig_splunklib = sys.modules.get("splunklib")
    try:
        splunk_mod = types.ModuleType("splunk")
        persist_mod = types.ModuleType("splunk.persistconn")
        app_mod = types.ModuleType("splunk.persistconn.application")
        class _Base:
            pass
        app_mod.PersistentServerConnectionApplication = _Base
        splunklib_mod = types.ModuleType("splunklib")
        splunklib_mod.client = types.SimpleNamespace(connect=lambda **kw: None)
        sys.modules["splunk"] = splunk_mod
        sys.modules["splunk.persistconn"] = persist_mod
        sys.modules["splunk.persistconn.application"] = app_mod
        sys.modules["splunklib"] = splunklib_mod

        sys.path.insert(0, str(BIN))
        import importlib
        import riskability_exceptions_rest as rest_mod
        importlib.reload(rest_mod)

        saved_docs = {}
        stored = {
            "_key": "ek-perm",
            "exception_key": "ek-perm",
            "scope_kind": "host_cve",
            "hostname": "host-1",
            "cve_id": "CVE-2025-9999",
            "finding_key": "",
            "reason_kind": "false_positive",
            "control": "Backported",
            "notes": "old",
            "expires_at": "1805112045",
            "created_by": "alice",
            "created_at": "1700000000",
            "revoked_at": "",
            "revoked_by": "",
            "match_key": "host|host-1|CVE-2025-9999",
            "active_match_key": "host|host-1|CVE-2025-9999",
        }
        class FakeExcData:
            def query(self, query="{}", limit=100, **kwargs):
                q = json.loads(query)
                if q.get("_key") == "ek-perm":
                    return [dict(stored)]
                return []
            def update(self, key, body):
                saved_docs[key] = json.loads(body)
        class FakeFindingsData:
            def query(self, query="{}", limit=100, **kwargs):
                q = json.loads(query)
                if q.get("cve_id") == "CVE-2025-8888":
                    raise RuntimeError("kv error")
                return [{"hostname": q.get("hostname", "host-1"), "status": "open", "_key": "f1"}]
        fake_service = types.SimpleNamespace(
            kvstore={
                "riskability_exceptions": types.SimpleNamespace(data=FakeExcData()),
                "riskability_findings_state": types.SimpleNamespace(data=FakeFindingsData()),
            },
            post=lambda *args, **kwargs: None,
            confs={"macros": {}},
        )
        h = rest_mod.ExceptionsHandler()
        # Exercise the actual dispatch boundary, including the distinction
        # between the session making the decision and the protected writer.
        access = {"capabilities": ["riskability_create_exception"], "isFree": False}
        caller = types.SimpleNamespace(get=lambda *a, **kw: types.SimpleNamespace(
            body=types.SimpleNamespace(read=lambda: json.dumps({"entry": [{"content": access}]}))))
        grants = []
        def service_for(token, port):
            grants.append(token)
            return caller if token == "session" else fake_service
        handler = rest_mod.ExceptionsHandler()
        handler._service = service_for
        handler._post = lambda service, req, action, payload: handler._reply(
            200, {"writer": service is fake_service, "actor": handler._user(req)})
        def submit(action, system="protected"):
            return handler.handle(json.dumps({
                "method": "POST", "session": {"authtoken": "session", "user": "author"},
                "system_authtoken": system,
                "payload": json.dumps({"action": action, "created_by": "admin", "can_manage": True}),
            }))
        check("creator cannot change existing decisions or acquire a writer for denied actions",
              all(submit(a)["status"] == 403 for a in ("update", "reactivate", "revoke"))
              and "protected" not in grants)
        check("creator uses a protected writer with the authenticated actor",
              json.loads(submit("create")["payload"]) == {"writer": True, "actor": "author"})
        check("no fallback to caller grants for missing system token", submit("create", None)["status"] == 503)
        access["capabilities"] = ["riskability_accept_risk"]
        check("existing manager can create and manage",
              all(submit(a)["status"] == 200 for a in ("create", "update", "reactivate", "revoke")))
        access["capabilities"] = []
        check("empty grants on authenticated Splunk deny creation", submit("create")["status"] == 403)
        access["isFree"] = True
        check("confirmed Free instance preserves implicit admin", submit("create")["status"] == 200)
        access.clear()
        check("unavailable permissions fail closed", submit("create")["status"] == 503)
        reply = h._post(fake_service, {"session": {"user": "editor"}}, "update", {
            "exception_key": "ek-perm",
            "control": "Backported",
            "notes": "new note",
        })
        check("REST partial update omitting reason_kind and expires_at preserves both",
              reply["status"] == 200
              and saved_docs["ek-perm"]["reason_kind"] == "false_positive"
              and saved_docs["ek-perm"]["expires_at"] == "1805112045"
              and saved_docs["ek-perm"]["notes"] == "new note",
              str(saved_docs.get("ek-perm")))

        prev = h._preview(fake_service, {
            "cve_id": "CVE-2025-8888",
            "hostnames": ["host-1", "bad-host", "host-1"],
            "finding_keys": ["f1", "f1"],
        })
        check("REST preview deduplicates inputs and signals -1/partial_error rather than corrupting sum",
              prev["finding"] == 1 and prev["hosts"] == 2
              and prev["host_cve"] == -1 and prev.get("partial_error") is True,
              str(prev))
        class PagedFindings:
            def query(self, query, limit, fields, sort):
                after = int(json.loads(query).get("_key", {}).get("$gt", "-1"))
                return [dict(_key=str(i).zfill(6), hostname="host-"+str(i%3))
                        for i in range(after+1, min(10002,after+1+limit))]
        fake_service.kvstore["riskability_findings_state"].data = PagedFindings()
        counts = h._preview(fake_service, dict(cve_id="CVE-2025-9999",hostnames=["host-1","host-1"]))
        check("preview includes every KV page and counts selected hosts only once",
              counts["fleet_cve"] == 10002 and counts["fleet_hosts"] == 3 and counts["host_cve"] == 3334)
    finally:
        for mod_name, orig in [
            ("splunk", orig_splunk),
            ("splunk.persistconn", orig_persist),
            ("splunk.persistconn.application", orig_app),
            ("splunklib", orig_splunklib),
        ]:
            if orig is None:
                sys.modules.pop(mod_name, None)
            else:
                sys.modules[mod_name] = orig

    # 16g: XML exposes ExpiresAt and hides it
    exc_xml = (VIEWS / "riskability_exceptions.xml").read_text(encoding="utf-8")
    check("riskability_exceptions.xml supplies hidden ExpiresAt column on both register grids",
          'expires_at AS "ExpiresAt"' in exc_xml
          and ">Key,ExpiresAt<" in exc_xml
          and ">Key,Scope,ExpiresAt<" in exc_xml)


# ---------------------------------------------------------------------------
# Issue 14: Modal semantics, connected labels, focus trap, Escape, focus restore
# ---------------------------------------------------------------------------

def test_issue_14_keyboard_and_a11y():
    print("issue 14 · modal semantics, connected labels, focus trap, Escape, focus restore:")
    exc_js = str(STATIC / "riskability_exceptions.js")

    res = run_node_test(f"""
        const env = createMockEnv([
            {{ tag: "div", id: "rk-exc-reg-toolbar" }},
            {{ tag: "span", id: "rk-exc-reg-summary" }},
            {{ tag: "button", id: "rk-exc-reg-edit", disabled: true }},
            {{ tag: "button", id: "rk-exc-reg-revoke", disabled: true }},
        ], () => Promise.resolve(makeResponse(200, {{ ok: true, findings_affected: 1 }})));
        env.loadScript({json.dumps(exc_js)});
        await env.flushMicrotasks();

        env.document.dispatchEvent({{
            type: "riskability-grid-selection",
            detail: {{
                columns: ["CVE", "Applies to", "Scope", "Reason", "Control in place", "Review by", "ExpiresAt", "By", "Notes", "Key"],
                rows: [{{
                    CVE: "CVE-2025-6000", "Applies to": "host-x", Scope: "host_cve",
                    Reason: "risk_accepted", "Control in place": "Isolated",
                    "Review by": "permanent", ExpiresAt: "", By: "alice", Notes: "", Key: "k-x"
                }}]
            }}
        }});

        const editBtn = env.document.getElementById("rk-exc-reg-edit");
        editBtn.focus();
        editBtn.click();
        await env.flushMicrotasks();

        const box = env.document.querySelector(".rk-exc-dialog");
        const role = box.getAttribute("role");
        const modal = box.getAttribute("aria-modal");
        const labelledBy = box.getAttribute("aria-labelledby");
        const titleNode = labelledBy ? env.document.getElementById(labelledBy) : null;

        // Every label in the dialog must connect via `for` to an existing control id
        const labels = box.querySelectorAll("label");
        const unconnected = labels.filter(l => !l.htmlFor || !env.document.getElementById(l.htmlFor));
        const initialFocusId = env.document.activeElement ? env.document.activeElement.id : "";

        // Focus trap: Shift+Tab on first focusable wraps to last; Tab on last wraps to first
        const focusables = box.querySelectorAll("button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled])");
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        first.focus();
        env.document.dispatchEvent({{ type: "keydown", key: "Tab", shiftKey: true }});
        const wrappedToLast = env.document.activeElement === last;
        env.document.dispatchEvent({{ type: "keydown", key: "Tab", shiftKey: false }});
        const wrappedToFirst = env.document.activeElement === first;

        // Escape closes when idle and restores focus to opener
        env.document.dispatchEvent({{ type: "keydown", key: "Escape" }});
        const closedOnEsc = !env.document.getElementById("rk-exc-dialog");
        const focusRestoredEdit = env.document.activeElement === editBtn;
        const listenersCleaned = env.document._listenerCount("keydown") === 0;

        // Now test withdraw dialog semantics + initial focus on Cancel + Escape restore
        const revokeBtn = env.document.getElementById("rk-exc-reg-revoke");
        revokeBtn.focus();
        revokeBtn.click();
        const revBox = env.document.querySelector(".rk-exc-dialog");
        const revRole = revBox.getAttribute("role");
        const revModal = revBox.getAttribute("aria-modal");
        const revFocusText = env.document.activeElement ? env.document.activeElement.textContent : "";
        env.document.dispatchEvent({{ type: "keydown", key: "Escape" }});
        const revFocusRestored = env.document.activeElement === revokeBtn;

        return {{
            role, modal, hasTitle: !!titleNode,
            labelCount: labels.length, unconnectedCount: unconnected.length,
            initialFocusId, wrappedToLast, wrappedToFirst,
            closedOnEsc, focusRestoredEdit, listenersCleaned,
            revRole, revModal, revFocusText, revFocusRestored
        }};
    """)
    check("edit modal has role=dialog, aria-modal=true, and valid aria-labelledby",
          res["role"] == "dialog" and res["modal"] == "true" and res["hasTitle"], str(res))
    check("every form label in exception dialog is connected to its control via for/id",
          res["labelCount"] >= 5 and res["unconnectedCount"] == 0, str(res))
    check("focus trap wraps Tab and Shift+Tab inside dialog",
          res["wrappedToLast"] and res["wrappedToFirst"] and res["initialFocusId"] == "rk-exc-field-control",
          str(res))
    check("Escape closes idle dialog, cleans up keydown listener, and restores focus to opener",
          res["closedOnEsc"] and res["focusRestoredEdit"] and res["listenersCleaned"], str(res))
    check("withdraw dialog has modal semantics, focuses Cancel on open, and restores focus on Escape",
          res["revRole"] == "dialog" and res["revModal"] == "true"
          and res["revFocusText"] == "Cancel" and res["revFocusRestored"], str(res))


# ---------------------------------------------------------------------------
# Issue 15 & Issue 22: No egress on load + Admin polling preserves user inputs
# ---------------------------------------------------------------------------

def test_issue_15_and_22_admin_and_ai():
    print("issue 15 & 22 · no egress on load & admin polling preserves inputs:")
    admin_js = str(STATIC / "riskability_admin.js")
    ai_js = str(STATIC / "riskability_ai.js")

    # Feed admin & Setup: zero online_check on load or across polls; edits/files/checkboxes/focus survive polls;
    # explicit click starts one check with timestamp.
    res_admin = run_node_test(f"""
        const calls = [];
        let pollStep = 0;
        const env = createMockEnv([
            {{ tag: "div", id: "riskability-admin" }},
        ], (url, opts) => {{
            const body = opts.body ? JSON.parse(opts.body) : null;
            calls.push({{ method: opts.method, body }});
            if (opts.method === "GET") {{
                pollStep += 1;
                if (pollStep === 4) {{
                    return Promise.resolve(makeResponse(503, "<html>temporary error</html>"));
                }}
                return Promise.resolve(makeResponse(200, {{
                    feed: {{ bundle_version: "2026-12-01", bundle_id: "b1", imported_at: Math.floor(Date.now()/1000) - 3600, advisory_count: 100, range_count: 200 }},
                    status: {{
                        state: pollStep < 5 ? "importing" : "done",
                        bundle_version: "2026-12-15",
                        filename: "new.tar.gz",
                        loaded_ranges: pollStep * 100,
                        expected_ranges: 500,
                        loaded_advisories: pollStep * 20,
                        expected_advisories: 100
                    }},
                    incoming: [{{ filename: "new.tar.gz", size_bytes: 1024 }}],
                    incoming_dir: "/opt/splunk/var/riskability/incoming",
                    indexes: [
                        {{ macro: "riskability_index_inventory", description: "Inventory index", value: "riskability_inv", default: "riskability_inv" }},
                        {{ macro: "riskability_index_audit", description: "Audit index", value: "riskability_audit", default: "riskability_audit" }}
                    ]
                }}));
            }}
            if (body && body.action === "online_check") {{
                return Promise.resolve(makeResponse(200, {{
                    ok: true,
                    reachable: {{ osv: {{ ok: true, detail: "" }}, kev: {{ ok: false, detail: "blocked" }} }},
                    hosts: ["osv.dev", "cisa.gov"]
                }}));
            }}
            return Promise.resolve(makeResponse(200, {{ ok: true, changed: ["riskability_index_inventory"], reminder: ["Create the index."] }}));
        }});

        env.loadScript({json.dumps(admin_js)});
        await env.flushMicrotasks();

        const postsOnLoad = calls.filter(c => c.method === "POST");
        const initialOnlineText = env.document.querySelector(".rk-online-controls").textContent;
        const idxInput = env.document.getElementById("rk-idx-riskability_index_inventory");
        const idxLabel = env.document.querySelector('label[for="rk-idx-riskability_index_inventory"]');
        const uploadInput = env.document.getElementById("rk-admin-upload-file");
        const uploadLabel = env.document.querySelector('label[for="rk-admin-upload-file"]');

        // Simulate user typing into index input, keeping focus, and picking a file
        idxInput.focus();
        idxInput.value = "corp_inventory_prod";
        idxInput.dispatchEvent({{ type: "input" }});
        uploadInput.files = [{{ name: "bundle.tar.gz", size: 4096 }}];

        // Run poll #2 and poll #3 (3-second timers)
        env.runPendingTimers(3000);
        await env.flushMicrotasks();
        env.runPendingTimers(3000);
        await env.flushMicrotasks();

        const postsAfterPolls = calls.filter(c => c.method === "POST");
        const sameInputNode = env.document.getElementById("rk-idx-riskability_index_inventory") === idxInput;
        const valueSurvived = idxInput.value === "corp_inventory_prod";
        const focusSurvived = env.document.activeElement === idxInput;
        const fileSurvived = env.document.getElementById("rk-admin-upload-file") === uploadInput
                             && uploadInput.files.length === 1 && uploadInput.files[0].name === "bundle.tar.gz";
        const progressUpdated = env.document.querySelector(".rk-feed-progress").textContent;
        const progressLiveClass = !!env.document.querySelector(".rk-feed-progress .rk-status-live");

        // Now user explicitly clicks Check connectivity
        const checkBtn = env.document.querySelector(".rk-online-controls button");
        checkBtn.click();
        await env.flushMicrotasks();
        const onlineCheckPosts = calls.filter(c => c.body && c.body.action === "online_check").length;
        const onlineAfterClick = env.document.querySelector(".rk-online-controls").textContent;

        // Toggle NVD checkbox and trigger poll #4 (which fails with 503 HTML!)
        const cbs = env.document.querySelectorAll('.rk-picks input[type="checkbox"]');
        const nvdCb = cbs.find(c => c.parentNode.textContent.includes("NVD CPE"));
        nvdCb.checked = true;

        env.runPendingTimers(3000);
        await env.flushMicrotasks();

        const valueSurvivedPollError = env.document.getElementById("rk-idx-riskability_index_inventory").value === "corp_inventory_prod";
        const nvdSurvivedPollError = nvdCb.checked === true;
        const pollErrText = env.document.querySelector(".rk-poll-error").textContent;

        return {{
            postsOnLoadCount: postsOnLoad.length,
            postsAfterPollsCount: postsAfterPolls.length,
            initialOnlineText,
            hasConnectedLabels: !!idxLabel && !!uploadLabel,
            sameInputNode, valueSurvived, focusSurvived, fileSurvived,
            progressUpdated, progressLiveClass,
            onlineCheckPosts, onlineAfterClick,
            valueSurvivedPollError, nvdSurvivedPollError, pollErrText
        }};
    """)
    check("Feed admin/Setup triggers zero POST / online_check probes on load and across polls",
          res_admin["postsOnLoadCount"] == 0 and res_admin["postsAfterPollsCount"] == 0
          and "Not checked" in res_admin["initialOnlineText"],
          str(res_admin))
    check("explicit click on Check connectivity starts exactly one online_check and shows timestamp",
          res_admin["onlineCheckPosts"] == 1 and "Last checked:" in res_admin["onlineAfterClick"],
          str(res_admin["onlineAfterClick"]))
    check("3-second polls preserve edited index input, focus, selected file, and live progress updates",
          res_admin["sameInputNode"] and res_admin["valueSurvived"]
          and res_admin["focusSurvived"] and res_admin["fileSurvived"]
          and "300 of 500 ranges" in res_admin["progressUpdated"]
          and res_admin["progressLiveClass"],
          str(res_admin))
    check("background poll error preserves unsaved inputs & checkboxes and shows clean HTTP 503 banner",
          res_admin["valueSurvivedPollError"] and res_admin["nvdSurvivedPollError"]
          and "HTTP 503" in res_admin["pollErrText"] and "<html>" not in res_admin["pollErrText"],
          str(res_admin["pollErrText"]))
    check("Feed admin form inputs have connected labels", res_admin["hasConnectedLabels"])

    # AI settings: zero test_connection on load (even when endpoint_url is configured and timers flush);
    # explicit Fetch models sends one probe; Save persists confirmation + reminders across reload.
    res_ai = run_node_test(f"""
        const calls = [];
        let cfgEnabled = "0";
        const env = createMockEnv([
            {{ tag: "div", id: "riskability-ai-admin" }},
        ], (url, opts) => {{
            const body = opts.body ? JSON.parse(opts.body) : null;
            calls.push({{ method: opts.method, body }});
            if (opts.method === "GET") {{
                return Promise.resolve(makeResponse(200, {{
                    config: {{
                        enabled: cfgEnabled,
                        endpoint_url: "https://gpu.internal:8000",
                        model: "foundation-sec-8b",
                        auth_type: "none",
                        username: "",
                        bert_url: "",
                        verify_tls: "1",
                        request_timeout: "120",
                        t2_concurrency: "4",
                        t2_max_tokens: "400",
                        candidate_cap: "5000",
                        last_test: ""
                    }},
                    password_set: false,
                    searches: {{}},
                    presets: {{ rtx3060: {{ label: "RTX 3060", values: {{ t2_concurrency: "4", request_timeout: "120", t2_max_tokens: "400", candidate_cap: "5000" }} }} }},
                    contract: {{ candidates_index_macro: "a", candidate_sourcetype: "b", prioritized_index_macro: "c", prioritized_sourcetype: "d", alerts_index_macro: "e", alerts_sourcetype: "f" }}
                }}));
            }}
            if (body && body.action === "test_connection") {{
                return Promise.resolve(makeResponse(200, {{ ok: true, latency_ms: 42, models: ["foundation-sec-8b", "qwen-7b"] }}));
            }}
            if (body && body.action === "set") {{
                if (body.config && body.config.enabled !== undefined) cfgEnabled = body.config.enabled;
                return Promise.resolve(makeResponse(200, {{ ok: true, password_message: "Secret unchanged.", reminders: ["Check concurrency."] }}));
            }}
            return Promise.resolve(makeResponse(504, "<html>timeout</html>"));
        }});

        env.loadScript({json.dumps(ai_js)});
        await env.flushMicrotasks();
        // Flush any deferred setTimeout(..., 0) timers to prove none schedule test_connection
        env.runPendingTimers(0);
        await env.flushMicrotasks();

        const postsOnLoad = calls.filter(c => c.method === "POST").length;
        const clearBtnDisabled = env.document.getElementById("rk-ai-clear-secret").disabled;
        const usernameDisabledForNone = env.document.getElementById("rk-ai-username").disabled;
        const pwDisabledForNone = env.document.getElementById("rk-ai-password").disabled;
        const hasBertLabel = !!env.document.querySelector('label[for="rk-ai-bert_url"]');
        const hasPresetLabel = !!env.document.querySelector('label[for="rk-ai-preset"]');
        const statusHasLiveClass = !!env.document.querySelector(".rk-status.rk-status-live");
        const initialPickMsg = env.document.querySelector(".rk-ai-modelpick").textContent;

        // Explicit click on Fetch models triggers exactly one test_connection
        env.document.getElementById("rk-ai-fetch-models").click();
        await env.flushMicrotasks();
        const fetchModelPosts = calls.filter(c => c.body && c.body.action === "test_connection").length;
        const modelPickVisible = !env.document.getElementById("rk-ai-model-pick").hidden;

        // Save connection persists notice across load() and restores focus to Save button
        env.document.getElementById("rk-ai-save").click();
        await env.flushMicrotasks();
        const noticeAfterSave = env.document.querySelector(".rk-ai-conn-notice").textContent;
        const focusAfterSave = env.document.activeElement ? env.document.activeElement.id : "";
        const modelPickPreservedAfterSave = !env.document.getElementById("rk-ai-model-pick").hidden;

        return {{
            postsOnLoad, clearBtnDisabled, usernameDisabledForNone, pwDisabledForNone,
            hasBertLabel, hasPresetLabel, statusHasLiveClass, initialPickMsg,
            fetchModelPosts, modelPickVisible, noticeAfterSave, focusAfterSave,
            modelPickPreservedAfterSave
        }};
    """)
    check("AI settings triggers zero test_connection probes on load even with configured endpoint",
          res_ai["postsOnLoad"] == 0 and "Not checked" in res_ai["initialPickMsg"],
          str(res_ai))
    check("AI settings explicit Fetch models starts one test_connection and populates picker",
          res_ai["fetchModelPosts"] == 1 and res_ai["modelPickVisible"], str(res_ai))
    check("AI settings Save connection persists confirmation & reminders across reload and restores focus",
          "Saved." in res_ai["noticeAfterSave"]
          and "Check concurrency." in res_ai["noticeAfterSave"]
          and res_ai["focusAfterSave"] == "rk-ai-save"
          and res_ai["modelPickPreservedAfterSave"],
          str(res_ai))
    check("AI settings disables unused auth/secret controls, connects labels, and marks status live",
          res_ai["clearBtnDisabled"] and res_ai["usernameDisabledForNone"]
          and res_ai["pwDisabledForNone"] and res_ai["hasBertLabel"]
          and res_ai["hasPresetLabel"] and res_ai["statusHasLiveClass"],
          str(res_ai))


# ---------------------------------------------------------------------------
# Firewall & Escalations: Save status, disabled states, non-JSON errors, a11y
# ---------------------------------------------------------------------------

def test_firewall_and_escalations():
    print("firewall & escalations · save status, disabled states, error handling, keyboard:")
    fw_js = str(STATIC / "riskability_firewall.js")
    esc_js = str(STATIC / "riskability_escalations.js")

    res_fw = run_node_test(f"""
        let failNext = false;
        let resolveTest;
        const env = createMockEnv([
            {{ tag: "div", id: "riskability-firewall-admin" }},
        ], (url, opts) => {{
            if (opts.method === "GET") {{
                return Promise.resolve(makeResponse(200, {{
                    configured: true,
                    config: {{ mode: "index", index: "fw", fresh_days: "7", stale_days: "2", identity_grace_days: "5" }},
                    macros: {{ riskability_fw_edges: true }}
                }}));
            }}
            const body = JSON.parse(opts.body);
            if (failNext) return Promise.resolve(makeResponse(504, "<html>Gateway Timeout</html>"));
            if (body.action === "test") return new Promise(r => {{ resolveTest = r; }});
            return Promise.resolve(makeResponse(200, {{ ok: true }}));
        }});
        env.loadScript({json.dumps(fw_js)});
        await env.flushMicrotasks();

        const mode = env.document.getElementById("rk-fw-mode");
        const guidance = env.document.getElementById(mode.getAttribute("aria-describedby"));
        const rawHelp = guidance.textContent;
        mode.value = "datamodel";
        mode.dispatchEvent({{type: "change", target: mode}});
        const modelHelp = guidance.textContent;
        mode.value = "index";
        mode.dispatchEvent({{type: "change", target: mode}});
        const cimGuidance = rawHelp.includes("No CIM add-on") &&
            modelHelp.includes("Network_Traffic.All_Traffic") &&
            modelHelp.includes("requires the Splunk Common Information Model") &&
            modelHelp.includes("custom model works without CIM") &&
            guidance.textContent === rawHelp && guidance.getAttribute("aria-live") === "polite" &&
            !guidance.className.includes("rk-help-note");

        // Clicking Test disables all 3 action buttons while in flight
        env.document.getElementById("rk-fw-test").click();
        const allDisabledDuringTest =
            env.document.getElementById("rk-fw-test").disabled &&
            env.document.getElementById("rk-fw-preview").disabled &&
            env.document.getElementById("rk-fw-save").disabled;
        resolveTest(makeResponse(200, {{ edges: 10, window_days: 7, sources: 2, destinations: 3, verdict: "ok", query: "search index=fw" }}));
        await env.flushMicrotasks();

        // Save persists confirmation across load() and restores focus to Save button
        env.document.getElementById("rk-fw-save").click();
        await env.flushMicrotasks();
        const saveText = env.document.querySelector(".rk-fw-result").textContent;
        const focusAfterSave = env.document.activeElement ? env.document.activeElement.id : "";
        const describedBy = env.document.getElementById("rk-fw-index").getAttribute("aria-describedby");

        // Non-JSON 504 HTML response reports clean HTTP 504 instead of JSON parse error
        failNext = true;
        env.document.getElementById("rk-fw-save").click();
        await env.flushMicrotasks();
        const errText = env.document.querySelector(".rk-fw-result").textContent;

        return {{
            cimGuidance,
            allDisabledDuringTest,
            saveText,
            focusAfterSave,
            hasDescribedBy: !!describedBy && !!env.document.getElementById(describedBy),
            errText,
            hasLiveStatus: !!env.document.querySelector(".rk-status.rk-status-live"),
        }};
    """)
    check("Firewall describes CIM requirements for both source modes with panel notes off",
          res_fw["cimGuidance"])
    check("Firewall disables all action buttons while a request is in flight",
          res_fw["allDisabledDuringTest"])
    check("Firewall Save displays persistent confirmation after reload and restores focus",
          "Saved." in res_fw["saveText"] and res_fw["focusAfterSave"] == "rk-fw-save",
          str(res_fw))
    check("Firewall handles 504 HTML cleanly without JSON parse error",
          "HTTP 504" in res_fw["errText"] and "Unexpected token" not in res_fw["errText"]
          and "<html>" not in res_fw["errText"],
          res_fw["errText"])
    check("Firewall connects help text via aria-describedby and marks status live",
          res_fw["hasDescribedBy"] and res_fw["hasLiveStatus"])

    res_esc = run_node_test(f"""
        let r1Enabled = false;
        let failNext = false;
        let resolvePost;
        const env = createMockEnv([
            {{ tag: "div", id: "riskability-escalation-rules" }},
        ], (url, opts) => {{
            if (opts.method === "GET") {{
                return Promise.resolve(makeResponse(200, {{
                    in_force: true,
                    rules: [
                        {{ name: "rule_one", enabled: r1Enabled, bump: 1, when: "rk_esc_has_fix = 0", description: "First" }},
                        {{ name: "rule_two", enabled: false, bump: 1, when: "rk_esc_has_fix = 0", description: "Second" }}
                    ],
                    problems: []
                }}));
            }}
            if (failNext) return Promise.resolve(makeResponse(502, "<html>Bad Gateway</html>"));
            const body = JSON.parse(opts.body);
            r1Enabled = body.enabled;
            return new Promise(r => {{ resolvePost = r; }});
        }});
        env.loadScript({json.dumps(esc_js)});
        await env.flushMicrotasks();

        const switches = env.document.querySelectorAll(".rk-esc-switch");
        const ariaLabel1 = switches[0].getAttribute("aria-label");
        switches[0].click();
        const allLockedDuringPost = switches.every(s => s.disabled);

        resolvePost(makeResponse(200, {{ ok: true }}));
        await env.flushMicrotasks();

        const noticeText = env.document.querySelector(".rk-esc-notice").textContent;
        const focusedRule = env.document.activeElement ? env.document.activeElement.dataset.rule : "";

        // Trigger two 502 errors in a row -> must not stack duplicate banners and must not throw JSON error
        failNext = true;
        env.document.querySelectorAll(".rk-esc-switch")[0].click();
        await env.flushMicrotasks();
        env.document.querySelectorAll(".rk-esc-switch")[0].click();
        await env.flushMicrotasks();
        const errBanners = env.document.querySelectorAll(".rk-esc-notice .rk-status");
        const errText = env.document.querySelector(".rk-esc-notice").textContent;

        return {{
            ariaLabel1, allLockedDuringPost, noticeText, focusedRule,
            errBannerCount: errBanners.length, errText
        }};
    """)
    check("Escalations switches carry rule-specific aria-label and lock all switches during POST",
          "rule_one" in (res_esc["ariaLabel1"] or "") and res_esc["allLockedDuringPost"],
          str(res_esc))
    check("Escalations toggle shows Saved confirmation and restores keyboard focus to the rule switch",
          "Saved." in res_esc["noticeText"] and "rule_one" in res_esc["noticeText"]
          and res_esc["focusedRule"] == "rule_one",
          str(res_esc))
    check("Escalations handles 502 HTML cleanly without stacking error banners",
          res_esc["errBannerCount"] == 1 and "HTTP 502" in res_esc["errText"]
          and "<html>" not in res_esc["errText"],
          str(res_esc))


# ---------------------------------------------------------------------------
# CSS & View checks (disabled states, focus-visible, live status survival)
# ---------------------------------------------------------------------------

def test_css_and_views():
    print("css & views · disabled states, focus-visible, operational visibility:")
    admin_css = (STATIC / "riskability_admin.css").read_text(encoding="utf-8")
    check("riskability_admin.css preserves .rk-status.rk-status-live when rk-help-off is active",
          "body.rk-help-off .rk-status.rk-status-live" in admin_css)
    check("riskability_admin.css styles .rk-btn:disabled and focus-visible",
          ".rk-btn:disabled" in admin_css and ":focus-visible" in admin_css)

    for css_name in ("riskability_exceptions.css", "riskability_firewall.css", "riskability_escalations.css"):
        txt = (STATIC / css_name).read_text(encoding="utf-8")
        check("%s defines :focus-visible and :disabled styles" % css_name,
              ":focus-visible" in txt and ":disabled" in txt)

    admin_xml = (VIEWS / "riskability_admin.xml").read_text(encoding="utf-8")
    setup_xml = (VIEWS / "riskability_setup.xml").read_text(encoding="utf-8")
    check("riskability_admin.xml and riskability_setup.xml both mount #riskability-admin with live loading status",
          'id="riskability-admin"' in admin_xml and 'aria-live="polite"' in admin_xml
          and 'id="riskability-admin"' in setup_xml and 'aria-live="polite"' in setup_xml)


def test_exception_roles():
    script = json.dumps(str(STATIC / "riskability_exceptions.js"))
    checks = run_node_test("""
        let result = [];
        for (const rights of [{can_create: true, can_manage: false}, {status: 403}, {}, {can_create: true, can_manage: true}]) {
            const buttons = ["rk-exc-accept", "rk-exc-reg-edit", "rk-exc-reg-revoke", "rk-exc-exp-reaccept"];
            const env = createMockEnv([
                ...buttons.map(id => ({tag:"button", id, disabled:true})),
                ...["rk-exc-summary","rk-exc-reg-summary","rk-exc-exp-summary"].map(id => ({tag:"span",id})),
            ], () => { throw Error("unexpected write"); }, rights);
            env.loadScript(""" + script + """);
            const select = row => env.document.dispatchEvent({type:"riskability-grid-selection", detail:{rows:[row]}});
            select({CVE:"CVE-2025-1111", Host:"a", Key:"a"});
            if (!env.document.getElementById("rk-exc-accept").disabled) throw Error("unverified access");
            await env.flushMicrotasks();
            const div = env.document.createElement("div");
            div.id="rk-exc-reg-toolbar";
            env.document.body.appendChild(div);
            select({CVE:"CVE-2025-1111", "Applies to":"a"});
            select({CVE:"CVE-2025-1111", "Applies to":"a", State:"expired"});
            result.push(buttons.map(id => !env.document.getElementById(id).disabled));
        }
        return result;
    """)
    check("creator can only accept new risks, missing grants fail closed, managers retain full access",
          checks == [[True, False, False, False], [False]*4, [False]*4, [True]*4], str(checks))


def main() -> int:
    test_exception_roles()
    test_issue_12_partial_acceptance()
    test_issue_16_edit_preservation_and_mixed_selection()
    test_issue_14_keyboard_and_a11y()
    test_issue_15_and_22_admin_and_ai()
    test_firewall_and_escalations()
    test_css_and_views()

    print()
    if FAILURES:
        print("FAILED (%d): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("All admin/exceptions review checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
