#!/usr/bin/env python3
"""Static and behavioral tests for the Data sources admin page.

    python3 tools/test_sources_ui.py

Verifies XML view structure, CSS rules, JS safety and contract compliance,
prose rules (no beta, no semicolons or explanatory colons), and end-to-end
browser-free DOM and fetch behavior through Node across file, index, api,
directory, and push transports.
"""
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VIEW_PATH = ROOT / "app" / "riskability" / "default" / "data" / "ui" / "views" / "riskability_sources.xml"
JS_PATH = ROOT / "app" / "riskability" / "appserver" / "static" / "riskability_sources.js"
CSS_PATH = ROOT / "app" / "riskability" / "appserver" / "static" / "riskability_sources.css"

PROFILES = [
    "generic", "defender", "intune", "sccm", "crowdstrike", "tenable",
    "qualys", "servicenow", "osquery", "tanium", "cyclonedx", "spdx",
    "cim_inventory", "cim_ports", "cim_network", "cim_vulnerabilities", "swinv",
]

CANONICAL_FIELDS = [
    "kind", "device_id", "hostname", "name", "version", "type",
    "purl", "cpes", "path", "observed_at", "record_id",
]

FAILURES = []


def check(name, ok, detail=""):
    tag = "ok  " if ok else "FAIL"
    suffix = (" " + str(detail)) if (detail and not ok) else ""
    print("  %s %s%s" % (tag, name, suffix))
    if not ok:
        FAILURES.append(name + (": " + str(detail) if detail else ""))


def check_prose_no_forbidden_punct(label, texts):
    bad_semi = []
    bad_colon = []
    # Explanatory colon in prose: word followed by colon and space, excluding clock HH:MM or sourcetypes like ms:defender
    colon_re = re.compile(r"[A-Za-z0-9)\]]\s*:\s+")
    for t in texts:
        s = " ".join(t.split())
        if not s:
            continue
        if ";" in s:
            bad_semi.append(s[:100])
        if colon_re.search(s):
            bad_colon.append(s[:100])
    check("%s has no semicolons in prose" % label, not bad_semi, bad_semi[:3])
    check("%s has no explanatory colons in prose" % label, not bad_colon, bad_colon[:3])


def run_static_checks():
    print("Static checks")
    check("view XML exists", VIEW_PATH.is_file())
    check("JS file exists", JS_PATH.is_file())
    check("CSS file exists", CSS_PATH.is_file())
    if not (VIEW_PATH.is_file() and JS_PATH.is_file() and CSS_PATH.is_file()):
        return

    xml_text = VIEW_PATH.read_text(encoding="utf-8")
    js_text = JS_PATH.read_text(encoding="utf-8")
    css_text = CSS_PATH.read_text(encoding="utf-8")

    # 1. XML structure and Splunk view wiring
    try:
        doc = ET.fromstring(xml_text)
        xml_ok = True
    except ET.ParseError as exc:
        doc = None
        xml_ok = False
        check("view XML parses cleanly", False, str(exc))
    if xml_ok:
        check("view XML parses cleanly", True)
        check("dashboard is version 1.1 dark theme",
              doc.tag == "dashboard" and doc.attrib.get("version") == "1.1" and doc.attrib.get("theme") == "dark")
        scripts = [s.strip() for s in doc.attrib.get("script", "").split(",") if s.strip()]
        styles = [s.strip() for s in doc.attrib.get("stylesheet", "").split(",") if s.strip()]
        check("view loads riskability_help.js and riskability_sources.js",
              "riskability_help.js" in scripts and "riskability_sources.js" in scripts)
        check("view loads application.css, riskability_admin.css, and riskability_sources.css",
              all(x in styles for x in ("application.css", "riskability_admin.css", "riskability_sources.css")))
        check("mount point #riskability-sources-admin present",
              'id="riskability-sources-admin"' in xml_text)
        check("no inline script or on* attributes in XML",
              "<script" not in xml_text.lower() and re.search(r"\bon[a-z]+\s*=", xml_text.lower()) is None)
        check("XML explains automatic separate swinv",
              "swinv" in xml_text and "automatic" in xml_text.lower() and "do not need to onboard swinv" in xml_text.lower())
        check("XML includes plain instructions for all five transports",
              "Loading file and pasted exports" in xml_text
              and "Connecting indexed Splunk sources" in xml_text
              and "Connecting HTTPS API sources" in xml_text
              and "Using the directory dropbox" in xml_text
              and "Sending HTTP push batches" in xml_text)
        check("XML documents push ingest endpoint and dropbox manifest path",
              "/services/riskability/ingest" in xml_text
              and "*.ready.json" in xml_text
              and "$SPLUNK_HOME/var/lib/riskability/inbox/" in xml_text)
        check("transport chooser and reference guide follow Panel notes",
              all(any(name in elem.get("class", "").split() and "rk-help-note" in elem.get("class", "").split()
                      for elem in doc.iter("div")) for name in ("rk-src-intro", "rk-src-guide")))
        check("XML has no beta wording", re.search(r"\bbeta\b", xml_text, re.I) is None)

        xml_prose = [t.strip() for t in doc.itertext() if t and t.strip()]
        check_prose_no_forbidden_punct("XML prose", xml_prose)

    # 2. CSS checks
    check("CSS braces are balanced", css_text.count("{") == css_text.count("}"))
    check("CSS has focus-visible outlines", ":focus-visible" in css_text)
    check("CSS has responsive media query", "@media (max-width:" in css_text)
    check("CSS respects prefers-reduced-motion", "prefers-reduced-motion" in css_text)
    check("CSS styles aria-invalid fields", '[aria-invalid="true"]' in css_text)
    check("Hidden transport and batch fields override grid and flex display",
          re.search(r"#riskability-sources-admin \[hidden\]\s*\{\s*display:\s*none\s*!important", css_text) is not None)
    check("CSS wraps long labels cleanly",
          re.search(r"\.rk-src-label\s*\{[^}]*overflow-wrap:\s*break-word", css_text, re.S) is not None)
    check("CSS spans wide dropdown and URL fields on desktop",
          "#rk-src-field-transport" in css_text and "#rk-src-field-url" in css_text)
    check("CSS has no beta wording", re.search(r"\bbeta\b", css_text, re.I) is None)

    # 3. JS security, contract, and copy checks
    unsafe_patterns = [
        r"\.innerHTML\b",
        r"\.outerHTML\b",
        r"\.insertAdjacentHTML\b",
        r"\bdocument\.write\b",
        r"\beval\s*\(",
        r"\bnew\s+Function\b",
    ]
    for pat in unsafe_patterns:
        check("JS avoids unsafe sink %s" % pat, re.search(pat, js_text) is None)

    check("JS uses strict mode", '"use strict";' in js_text)
    check("JS has no beta wording", re.search(r"\bbeta\b", js_text, re.I) is None)
    check("JS has no api_headers UI", "api_headers" not in js_text)
    check("JS uses crypto.getRandomValues for push secret generation",
          "getRandomValues" in js_text and "Math.random" not in js_text)
    check("JS targets /splunkd/__raw/services/riskability/sources",
          '"/splunkd/__raw/services/riskability/sources"' in js_text)
    check("JS documents /services/riskability/ingest for push",
          '"/services/riskability/ingest"' in js_text)
    check("JS sends Splunk CSRF header", '"X-Splunk-Form-Key"' in js_text)
    check("JS POSTs form field payload",
          '"application/x-www-form-urlencoded; charset=UTF-8"' in js_text
          and '"payload=" + encodeURIComponent(JSON.stringify(' in js_text)

    for prof in PROFILES:
        check("JS includes profile %s" % prof, re.search(r"\b%s\s*:" % re.escape(prof), js_text) is not None)

    for fld in CANONICAL_FIELDS:
        check("JS references canonical field %s" % fld, ('"%s"' % fld) in js_text)

    # Extract string literals from JS (excluding CSS/header tokens) to check prose punctuation
    js_strings = re.findall(r'"((?:[^"\\]|\\.)*)"', js_text)
    prose_strings = [
        s for s in js_strings
        if " " in s
        and not s.startswith("application/")
        and "UTC" not in s
        and not s.startswith("rk-")
    ]
    check_prose_no_forbidden_punct("JS UI strings", prose_strings)


NODE_HARNESS = r"""
const fs = require("fs");
const vm = require("vm");
const assert = require("assert");

const jsPath = process.argv[process.argv.length - 1];
const code = fs.readFileSync(jsPath, "utf8");

class MockElement {
    constructor(tagName) {
        this.tagName = String(tagName || "div").toUpperCase();
        this.id = "";
        this.className = "";
        this.children = [];
        this.parentNode = null;
        this.attributes = {};
        this.listeners = {};
        this.style = {};
        this.value = "";
        this.checked = false;
        this.disabled = false;
        this.hidden = false;
        this.type = "";
        this.files = [];
        this.title = "";
        this.placeholder = "";
        this.tabIndex = 0;
        this._textContent = "";
    }
    get textContent() {
        if (this.children.length === 0) return this._textContent;
        return this._textContent + this.children.map(c => c.textContent).join("");
    }
    set textContent(v) {
        this._textContent = v === null || v === undefined ? "" : String(v);
        this.children = [];
    }
    get options() {
        return this.children.filter(c => c.tagName === "OPTION");
    }
    appendChild(child) {
        if (child.parentNode) {
            const idx = child.parentNode.children.indexOf(child);
            if (idx >= 0) child.parentNode.children.splice(idx, 1);
        }
        child.parentNode = this;
        this.children.push(child);
        if (this.tagName === "SELECT" && child.tagName === "OPTION" && this.children.length === 1 && !this.value) {
            this.value = child.value;
        }
        return child;
    }
    insertBefore(newNode, refNode) {
        if (!refNode) return this.appendChild(newNode);
        const idx = this.children.indexOf(refNode);
        if (idx < 0) return this.appendChild(newNode);
        newNode.parentNode = this;
        this.children.splice(idx, 0, newNode);
        return newNode;
    }
    removeChild(child) {
        const idx = this.children.indexOf(child);
        if (idx >= 0) {
            this.children.splice(idx, 1);
            child.parentNode = null;
        }
        return child;
    }
    setAttribute(name, val) {
        this.attributes[name] = String(val);
        if (name === "id") this.id = String(val);
        if (name === "class") this.className = String(val);
    }
    getAttribute(name) {
        return Object.prototype.hasOwnProperty.call(this.attributes, name) ? this.attributes[name] : null;
    }
    removeAttribute(name) {
        delete this.attributes[name];
    }
    addEventListener(type, fn) {
        if (!this.listeners[type]) this.listeners[type] = [];
        this.listeners[type].push(fn);
    }
    dispatchEvent(type, extra) {
        const ev = Object.assign({ type, prevented: false, preventDefault() { this.prevented = true; } }, extra || {});
        const list = (this.listeners[type] || []).slice();
        for (const fn of list) fn(ev);
        return ev;
    }
    click() {
        if (this.disabled) return;
        if (this.tagName === "INPUT" && this.type === "checkbox") {
            this.checked = !this.checked;
            this.dispatchEvent("change");
            return;
        }
        this.dispatchEvent("click");
        if (this.tagName === "BUTTON" && this.type === "submit") {
            let p = this.parentNode;
            while (p && p.tagName !== "FORM") p = p.parentNode;
            if (p) p.dispatchEvent("submit");
        }
    }
    focus() {
        mockDoc.activeElement = this;
    }
    _matches(sel) {
        if (sel.startsWith("#")) return this.id === sel.slice(1);
        if (sel.startsWith(".")) {
            const cls = sel.slice(1);
            return this.className.split(/\s+/).includes(cls);
        }
        return this.tagName === sel.toUpperCase();
    }
    querySelectorAll(sel) {
        const out = [];
        const walk = (node) => {
            for (const c of node.children) {
                if (c._matches(sel)) out.push(c);
                walk(c);
            }
        };
        walk(this);
        return out;
    }
    querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
    }
}

const rootEl = new MockElement("div");
rootEl.id = "riskability-sources-admin";
const bodyEl = new MockElement("body");
bodyEl.appendChild(rootEl);

const mockDoc = {
    body: bodyEl,
    cookie: "splunkweb_csrf_token_8000=test-csrf-token-123",
    activeElement: null,
    createElement(tag) { return new MockElement(tag); },
    getElementById(id) {
        if (rootEl.id === id) return rootEl;
        return bodyEl.querySelector("#" + id);
    },
    querySelector(sel) { return bodyEl.querySelector(sel); },
    querySelectorAll(sel) { return bodyEl.querySelectorAll(sel); }
};

class MockFileReader {
    readAsText(file) {
        this.result = file._content;
        if (typeof this.onload === "function") this.onload();
    }
}

let copiedTexts = [];
let randomSeed = 1;
const mockCrypto = {
    getRandomValues(arr) {
        for (let i = 0; i < arr.length; i += 1) {
            arr[i] = (i * 7 + randomSeed) & 255;
        }
        randomSeed += 1;
        return arr;
    }
};
const mockNavigator = {
    clipboard: {
        writeText(str) {
            copiedTexts.push(str);
            return Promise.resolve();
        }
    }
};

function isVisible(node) {
    let cur = node;
    while (cur) {
        if (cur.hidden) return false;
        cur = cur.parentNode;
    }
    return true;
}

const nowSec = Math.floor(Date.now() / 1000);
let serverRev = 1;
const serverSources = [
    {
        config: {
            source_id: "defender-win",
            label: "Defender Windows <script>bad</script>",
            profile: "defender",
            scope: "win-corp",
            priority: 80,
            stale_hours: 48,
            mapping: { name: "SoftwareName", kind: "=software" },
            identities: { "def-100": "asset-win-01" },
            transport: "file",
            index: "",
            sourcetype: "",
            lookback_days: 7,
            paused: false
        },
        stats: {
            health: "healthy",
            records: 120,
            assets: 25,
            software: 95,
            gaps: 3,
            conflicts: 1,
            last_contact: nowSec - 600,
            last_success: nowSec - 600,
            last_data: nowSec - 600,
            stale: false,
            error: "",
            failures: 0,
            sequence: 4
        },
        sample: [
            {
                kind: "software",
                device_id: "def-100",
                hostname: "win-web-01",
                name: "OpenSSL",
                version: "3.0.12",
                type: "windows",
                purl: "",
                cpes: ["cpe:2.3:a:openssl:openssl:3.0.12:*:*:*:*:*:*:*"],
                path: "C:\\Program Files\\OpenSSL",
                observed_at: 1765800000,
                record_id: "rec-1",
                vendor: "OpenSSL Project",
                evidence: { port: 443, protocol: "tcp" }
            }
        ]
    },
    {
        config: {
            source_id: "cim-ports-prod",
            label: "CIM Endpoint Ports",
            profile: "cim_ports",
            scope: "prod-net",
            priority: 65,
            stale_hours: 24,
            interval_minutes: 30,
            mapping: {},
            identities: {},
            transport: "index",
            index: "ep_ports",
            sourcetype: "cim:ports",
            lookback_days: 14,
            paused: true
        },
        stats: {
            health: "paused",
            records: 40,
            assets: 12,
            software: 0,
            gaps: 0,
            conflicts: 0,
            last_contact: nowSec - 86400,
            last_success: nowSec - 86400,
            last_data: nowSec - 86400,
            stale: true,
            error: "",
            failures: 0,
            sequence: 9
        },
        sample: []
    },
    {
        config: {
            source_id: "crowdstrike-api",
            label: "CrowdStrike Falcon API",
            profile: "crowdstrike",
            scope: "fleet-edr",
            priority: 85,
            stale_hours: 12,
            interval_minutes: 30,
            transport: "api",
            url: "https://api.crowdstrike.example/devices/entities/devices/v2",
            auth_type: "oauth2",
            username: "cs-client-id-01",
            token_url: "https://api.crowdstrike.example/oauth2/token",
            scope_oauth: "hosts:read",
            pagination: "offset",
            records_path: "resources",
            page_size: 250,
            cursor_field: "",
            cursor_param: "",
            offset_param: "skip",
            page_param: "",
            snapshot: true,
            max_removal_percent: 15,
            has_secret: true,
            mapping: {},
            identities: {},
            paused: false
        },
        stats: {
            health: "error",
            records: 500,
            assets: 500,
            software: 0,
            gaps: 0,
            conflicts: 0,
            last_attempt: nowSec - 120,
            last_success: nowSec - 7200,
            last_data: nowSec - 7200,
            next_run: nowSec + 1800,
            stale: false,
            error: "HTTP 502 from upstream API",
            failures: 3,
            sequence: 11
        },
        sample: []
    },
    {
        config: {
            source_id: "sbom-dropbox",
            label: "Nightly SBOM Dropbox",
            profile: "cyclonedx",
            scope: "containers-prod",
            priority: 70,
            stale_hours: 36,
            interval_minutes: 15,
            transport: "directory",
            max_removal_percent: 25,
            mapping: {},
            identities: {},
            paused: false
        },
        stats: {
            health: "overdue",
            records: 310,
            assets: 14,
            software: 310,
            gaps: 2,
            conflicts: 0,
            last_attempt: nowSec - 3600,
            last_success: nowSec - 3600,
            last_data: nowSec - 3600,
            next_run: nowSec - 900,
            stale: false,
            error: "",
            failures: 0,
            sequence: 6
        },
        sample: []
    },
    {
        config: {
            source_id: "edr-push",
            label: "CI Pipeline Push",
            profile: "spdx",
            scope: "ci-builds",
            priority: 60,
            stale_hours: 24,
            transport: "push",
            max_removal_percent: 0,
            has_secret: true,
            mapping: {},
            identities: {},
            paused: false
        },
        stats: {
            health: "waiting",
            records: 0,
            assets: 0,
            software: 0,
            gaps: 0,
            conflicts: 0,
            last_attempt: 0,
            last_success: 0,
            last_data: 0,
            stale: false,
            error: "",
            failures: 0,
            sequence: 0
        },
        sample: []
    },
    {
        config: {
            source_id: "legacy-stale",
            label: "Legacy Stale File",
            profile: "generic",
            scope: "legacy-dc",
            priority: 40,
            stale_hours: 24,
            transport: "file",
            mapping: {},
            identities: {},
            paused: false
        },
        stats: {
            health: "stale",
            records: 15,
            assets: 3,
            software: 15,
            gaps: 0,
            conflicts: 0,
            last_contact: nowSec - 200000,
            last_success: nowSec - 200000,
            last_data: nowSec - 200000,
            stale: true,
            error: "",
            failures: 0,
            sequence: 2
        },
        sample: []
    }
];

const serverAudit = [
    { at: 1765800000, actor: "admin", action: "apply", source_id: "defender-win", records: 120 }
];

const fetchCalls = [];
let nextPreviewShouldFail = false;

function parseFormPayload(body) {
    assert(typeof body === "string" && body.startsWith("payload="), "POST body must be form field payload=...");
    return JSON.parse(decodeURIComponent(body.slice("payload=".length)));
}

function mockFetch(url, opts) {
    fetchCalls.push({ url, method: opts.method, headers: opts.headers, body: opts.body });
    assert.strictEqual(url, "/en-US/splunkd/__raw/services/riskability/sources");
    assert.strictEqual(opts.headers["X-Splunk-Form-Key"], "test-csrf-token-123");
    assert.strictEqual(opts.headers["X-Requested-With"], "XMLHttpRequest");

    if (opts.method === "GET") {
        const reply = {
            ok: true,
            profiles: {
                generic: "Generic field mapping",
                defender: "Microsoft Defender software inventory",
                intune: "Microsoft Intune AppInvRawData",
                sccm: "Microsoft Configuration Manager",
                crowdstrike: "CrowdStrike Falcon Discover",
                tenable: "Tenable export",
                qualys: "Qualys export",
                servicenow: "ServiceNow CMDB",
                osquery: "osquery tables",
                tanium: "Tanium Asset",
                cyclonedx: "CycloneDX SBOM",
                spdx: "SPDX SBOM",
                cim_inventory: "CIM Inventory",
                cim_ports: "CIM Endpoint Ports",
                cim_network: "CIM Network Traffic",
                cim_vulnerabilities: "CIM Vulnerabilities",
                swinv: "Native swinv"
            },
            revision: "rev-" + serverRev,
            sources: JSON.parse(JSON.stringify(serverSources)),
            audit: JSON.parse(JSON.stringify(serverAudit)),
            limits: {
                max_bytes: 1024,
                max_records: 5000,
                inbox_root: "/opt/splunk/var/lib/riskability/inbox"
            }
        };
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify(reply)) });
    }

    assert.strictEqual(opts.method, "POST");
    assert.strictEqual(opts.headers["Content-Type"], "application/x-www-form-urlencoded; charset=UTF-8");
    const payload = parseFormPayload(opts.body);

    if (payload.action === "pause" || payload.action === "resume") {
        const target = serverSources.find(s => s.config.source_id === payload.source_id);
        assert(target, "Target source must exist for pause/resume");
        assert.strictEqual(payload.revision, "rev-" + serverRev);
        target.config.paused = payload.action === "pause";
        target.stats.health = target.config.paused ? "paused" : "healthy";
        serverRev += 1;
        serverAudit.unshift({ at: 1765810000, actor: "admin", action: payload.action, source_id: payload.source_id, records: 0 });
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify({ ok: true })) });
    }

    if (payload.action === "run") {
        const target = serverSources.find(s => s.config.source_id === payload.source_id);
        assert(target, "Target source must exist for run");
        assert.strictEqual(payload.revision, "rev-" + serverRev);
        assert(["index", "api", "directory"].includes(target.config.transport), "Run only valid for scheduled transports");
        target.stats.health = "healthy";
        target.stats.error = "";
        target.stats.failures = 0;
        target.stats.last_attempt = nowSec;
        target.stats.last_success = nowSec;
        target.stats.next_run = nowSec + (target.config.interval_minutes || 60) * 60;
        serverRev += 1;
        serverAudit.unshift({ at: nowSec, actor: "admin", action: "run", source_id: payload.source_id, records: target.stats.records });
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify({ ok: true, records: target.stats.records })) });
    }

    if (payload.action === "preview") {
        if (nextPreviewShouldFail) {
            nextPreviewShouldFail = false;
            return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify({ ok: false, error: "Revision mismatch on preview." })) });
        }
        assert.strictEqual(payload.revision, "rev-" + serverRev);
        assert(!Object.prototype.hasOwnProperty.call(payload.config, "secret"), "Secret must NEVER be inside config");
        assert(!Object.prototype.hasOwnProperty.call(payload.config, "has_secret"), "has_secret must NOT be sent in config");
        const seqPart = payload.batch && payload.batch.sequence ? payload.batch.sequence : "cfg";
        const token = "tok-" + payload.config.source_id + "-" + seqPart;
        const isConfigOnly = payload.batch && payload.batch.mode === "configure";
        const reply = {
            ok: true,
            preview: {
                token,
                records: isConfigOnly ? 0 : 2,
                assets: isConfigOnly ? 0 : 1,
                software: isConfigOnly ? 0 : 2,
                gaps: isConfigOnly ? 0 : 1,
                conflicts: isConfigOnly ? 0 : 1,
                added: isConfigOnly ? 0 : 1,
                updated: isConfigOnly ? 0 : 1,
                removed: isConfigOnly ? 0 : 2,
                potential_closures: isConfigOnly ? 0 : 3,
                warnings: isConfigOnly ? [] : ["Two records missing PURL <img src=x>"],
                sample: isConfigOnly ? [] : [
                    {
                        evidence_kind: "software",
                        device_id: "def-200",
                        hostname: "win-app-02",
                        name: "7-Zip",
                        version: "24.08",
                        type: "windows",
                        cpe_list: "cpe:2.3:a:igor_pavlov:7-zip:24.08:*:*:*:*:*:*:*",
                        path: "C:\\Program Files\\7-Zip",
                        observed_at: payload.batch.observed_at || nowSec,
                        record_id: "r-99",
                        vendor: "Igor Pavlov"
                    }
                ]
            }
        };
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify(reply)) });
    }

    if (payload.action === "apply") {
        assert.strictEqual(payload.revision, "rev-" + serverRev);
        assert(payload.token && payload.token.startsWith("tok-"));
        serverRev += 1;
        serverAudit.unshift({ at: 1765820000, actor: "admin", action: "apply", source_id: "custom-snap", records: 2 });
        return Promise.resolve({ ok: true, status: 200, text: () => Promise.resolve(JSON.stringify({ ok: true })) });
    }

    throw new Error("Unexpected action: " + payload.action);
}

const sandbox = {
    window: {
        location: { pathname: "/en-US/app/riskability/riskability_sources" },
        crypto: mockCrypto
    },
    crypto: mockCrypto,
    navigator: mockNavigator,
    document: mockDoc,
    fetch: mockFetch,
    FileReader: MockFileReader,
    AbortController: typeof AbortController !== "undefined" ? AbortController : undefined,
    TextEncoder: typeof TextEncoder !== "undefined" ? TextEncoder : undefined,
    Uint8Array,
    setTimeout,
    clearTimeout,
    console,
    Date,
    Math,
    Number,
    String,
    Object,
    Array,
    JSON,
    Promise,
    Error,
    RegExp,
    encodeURIComponent,
    decodeURIComponent,
    isFinite,
    isNaN
};

const flush = () => new Promise(r => setTimeout(r, 20));

async function runTests() {
    vm.runInNewContext(code, sandbox, { filename: "riskability_sources.js" });
    await flush();

    // 1. Initial GET rendered all 6 health states, alert banner, inbox_root, and escaped HTML safely
    assert.strictEqual(fetchCalls.length, 1);
    assert.strictEqual(fetchCalls[0].method, "GET");
    const profileSelect = mockDoc.getElementById("rk-src-field-profile");
    const profileHelp = mockDoc.getElementById("rk-src-help-profile");
    const example = mockDoc.getElementById("rk-src-profile-example");
    assert(profileSelect.getAttribute("aria-describedby").includes(profileHelp.id));
    assert(profileHelp.textContent.includes("A profile tells Riskability"));
    assert(!profileHelp.className.includes("rk-help-note"), "Definition stays visible with notes off");
    assert(example.className.includes("rk-help-note") && example.getAttribute("aria-live") === "polite");
    assert(example.textContent.includes("MachineId"));
    const examples = new Set();
    for (const option of profileSelect.options) {
        profileSelect.value = option.value;
        profileSelect.dispatchEvent("change");
        assert(example.textContent && !example.textContent.includes("Compare the source fields"));
        assert.strictEqual(example.textContent.includes("without the CIM add-on"), option.value.startsWith("cim_"));
        assert.strictEqual(example.textContent.includes("configure Firewall data source separately"), option.value === "cim_network");
        examples.add(example.textContent);
    }
    assert.strictEqual(examples.size, 17, "Each supported profile has its own example");
    profileSelect.value = "defender";
    profileSelect.dispatchEvent("change");
    assert(example.textContent.includes("SoftwareVersion"));
    mockDoc.getElementById("rk-src-reset-btn").click();
    assert(example.textContent.includes("MachineId"), "Reset restores Generic guidance");
    assert.strictEqual(fetchCalls.length, 1, "Selecting a profile makes no requests");
    assert(rootEl.textContent.includes("Defender Windows <script>bad</script>"));
    assert.strictEqual(rootEl.querySelectorAll("script").length, 0, "No script tags may be created from untrusted data");
    assert(rootEl.textContent.includes("CIM Endpoint Ports"));
    assert(rootEl.textContent.includes("Revision rev-1"));
    assert(rootEl.textContent.includes("Max upload 1.0 KB"));
    assert(rootEl.textContent.includes("/opt/splunk/var/lib/riskability/inbox/sbom-dropbox/"), "inbox_root from GET used in directory row");
    assert(rootEl.textContent.includes("3 consecutive failures"), "Consecutive failure count displayed");
    assert(rootEl.textContent.includes("HTTP 502 from upstream API"), "Error message displayed");
    assert(rootEl.textContent.includes("Last attempt"), "Last attempt displayed");
    assert(rootEl.textContent.includes("Last data"), "Last data displayed");
    assert(rootEl.textContent.includes("Next run"), "Next run displayed");

    // Verify all 6 health badges rendered accurately
    assert.strictEqual(mockDoc.getElementById("rk-src-health-defender-win").textContent, "Healthy");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-cim-ports-prod").textContent, "Paused");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-crowdstrike-api").textContent, "Error");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-sbom-dropbox").textContent, "Overdue");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-edr-push").textContent, "Waiting");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-legacy-stale").textContent, "Stale");

    // Verify alert banner for error/overdue/stale
    const healthAlert = mockDoc.getElementById("rk-src-health-alert");
    assert(healthAlert, "Overview health alert banner renders when sources have error/overdue/stale");
    assert.strictEqual(healthAlert.getAttribute("role"), "alert", "Error health alert uses role=alert");
    assert(healthAlert.textContent.includes("crowdstrike-api"), "Alert names error source");
    assert(healthAlert.textContent.includes("sbom-dropbox"), "Alert names overdue source");
    assert(healthAlert.textContent.includes("legacy-stale"), "Alert names stale source");

    // Verify Run now button availability (index, api, directory ONLY; disabled when paused)
    assert.strictEqual(mockDoc.getElementById("rk-src-run-defender-win"), null, "File source has no Run now");
    assert.strictEqual(mockDoc.getElementById("rk-src-run-edr-push"), null, "Push source has no Run now");
    assert(mockDoc.getElementById("rk-src-run-crowdstrike-api"), "API source has Run now");
    assert(mockDoc.getElementById("rk-src-run-sbom-dropbox"), "Directory source has Run now");
    const pausedRunBtn = mockDoc.getElementById("rk-src-run-cim-ports-prod");
    assert(pausedRunBtn, "Index source has Run now");
    assert.strictEqual(pausedRunBtn.disabled, true, "Paused source disables Run now");

    // 2. Sample normalized data viewer with optional evidence
    const sampleBtn = mockDoc.getElementById("rk-src-sample-defender-win");
    assert(sampleBtn, "Sample button exists for defender-win");
    sampleBtn.click();
    assert(rootEl.textContent.includes("OpenSSL"));
    assert(rootEl.textContent.includes("OpenSSL Project"));
    assert(rootEl.textContent.includes("443"));

    // 3. Form preservation across Pause, Resume, and Run now
    const sidInput = mockDoc.getElementById("rk-src-field-source_id");
    const labelInput = mockDoc.getElementById("rk-src-field-label");
    const dataInput = mockDoc.getElementById("rk-src-field-data");
    sidInput.value = "unsaved-draft";
    sidInput.dispatchEvent("input");
    labelInput.value = "My Unsaved Draft";
    labelInput.dispatchEvent("input");
    dataInput.value = "device_id,name,version\ndev-1,curl,8.5.0";
    dataInput.dispatchEvent("input");

    mockDoc.getElementById("rk-src-add-mapping").click();
    mockDoc.getElementById("rk-src-add-identity").click();

    const pauseBtn = mockDoc.getElementById("rk-src-toggle-defender-win");
    assert.strictEqual(pauseBtn.textContent, "Pause");
    pauseBtn.click();
    await flush();

    const pauseCall = fetchCalls[1];
    assert.strictEqual(pauseCall.method, "POST");
    assert.deepStrictEqual(parseFormPayload(pauseCall.body), {
        action: "pause",
        source_id: "defender-win",
        revision: "rev-1"
    });
    assert.strictEqual(fetchCalls[2].method, "GET", "Pause triggers GET refresh");
    assert.strictEqual(mockDoc.getElementById("rk-src-toggle-defender-win").textContent, "Resume");
    assert.strictEqual(mockDoc.activeElement.id, "rk-src-toggle-defender-win", "Focus restored to toggle button");
    assert.strictEqual(sidInput.value, "unsaved-draft", "Form source_id preserved across refresh");
    assert.strictEqual(labelInput.value, "My Unsaved Draft", "Form label preserved across refresh");
    assert(dataInput.value.includes("curl,8.5.0"), "Form pasted data preserved across refresh");

    // Resume the paused indexed source -> Run now becomes enabled
    const resumeBtn = mockDoc.getElementById("rk-src-toggle-cim-ports-prod");
    assert.strictEqual(resumeBtn.textContent, "Resume");
    resumeBtn.click();
    await flush();
    assert.deepStrictEqual(parseFormPayload(fetchCalls[3].body), {
        action: "resume",
        source_id: "cim-ports-prod",
        revision: "rev-2"
    });
    assert.strictEqual(fetchCalls[4].method, "GET", "Resume triggers GET refresh");
    assert.strictEqual(mockDoc.getElementById("rk-src-run-cim-ports-prod").disabled, false, "Run now enabled after resume");

    // Run now on crowdstrike-api clears error -> alert banner transitions from role=alert to role=status
    const runApiBtn = mockDoc.getElementById("rk-src-run-crowdstrike-api");
    runApiBtn.click();
    await flush();
    const runApiCall = fetchCalls[fetchCalls.length - 2];
    assert.deepStrictEqual(parseFormPayload(runApiCall.body), {
        action: "run",
        background: true,
        source_id: "crowdstrike-api",
        revision: "rev-3"
    });
    assert.strictEqual(fetchCalls[fetchCalls.length - 1].method, "GET", "Run now triggers GET refresh");
    assert.strictEqual(mockDoc.activeElement.id, "rk-src-run-crowdstrike-api", "Focus restored to Run now button");
    assert.strictEqual(sidInput.value, "unsaved-draft", "Form draft preserved across Run now");
    assert.strictEqual(mockDoc.getElementById("rk-src-health-crowdstrike-api").textContent, "Healthy");
    const warnAlert = mockDoc.getElementById("rk-src-health-alert");
    assert(warnAlert && warnAlert.getAttribute("role") === "status", "With errors cleared and overdue/stale remaining, alert uses role=status");

    // Run now on directory source
    const runDirBtn = mockDoc.getElementById("rk-src-run-sbom-dropbox");
    runDirBtn.click();
    await flush();
    assert.deepStrictEqual(parseFormPayload(fetchCalls[fetchCalls.length - 2].body), {
        action: "run",
        background: true,
        source_id: "sbom-dropbox",
        revision: "rev-4"
    });
    assert.strictEqual(mockDoc.getElementById("rk-src-health-sbom-dropbox").textContent, "Healthy");

    // 4. Client validation and focus on invalid fields
    mockDoc.getElementById("rk-src-reset-btn").click();
    sidInput.value = "INVALID SLUG";
    labelInput.value = "";
    const previewBtn = mockDoc.getElementById("rk-src-preview-btn");
    const callsBeforeInvalid = fetchCalls.length;
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeInvalid, "Invalid form must not POST");
    assert.strictEqual(sidInput.getAttribute("aria-invalid"), "true");
    assert.strictEqual(mockDoc.activeElement, sidInput, "Focus moves to first invalid input");

    // 5. File select limit enforcement + valid file load + complete snapshot preview -> invalidate -> re-preview -> confirm -> apply
    mockDoc.getElementById("rk-src-reset-btn").click();
    const fileInput = mockDoc.getElementById("rk-src-file-input");
    fileInput.files = [{ name: "huge.csv", size: 2048, _content: "x".repeat(2048) }];
    fileInput.dispatchEvent("change");
    assert(rootEl.textContent.includes("exceeds the server limit"), "Oversized file rejected client-side");

    fileInput.files = [{ name: "snap.csv", size: 52, _content: "DeviceId,SoftwareName,SoftwareVersion\ndev-1,7-Zip,24.08" }];
    fileInput.dispatchEvent("change");
    assert(dataInput.value.includes("7-Zip,24.08"), "FileReader populates export textarea");

    sidInput.value = "custom-snap";
    labelInput.value = "Custom Snapshot";
    mockDoc.getElementById("rk-src-field-profile").value = "defender";
    mockDoc.getElementById("rk-src-field-scope").value = "win-servers";
    mockDoc.getElementById("rk-src-field-priority").value = "75";
    mockDoc.getElementById("rk-src-field-stale_hours").value = "72";
    const modeSel = mockDoc.getElementById("rk-src-field-mode");
    modeSel.value = "snapshot";
    modeSel.dispatchEvent("change");
    const compCheck = mockDoc.getElementById("rk-src-field-complete");
    compCheck.checked = true;
    compCheck.dispatchEvent("change");

    // Missing expected_count on complete snapshot must fail validation
    const callsBeforeExp = fetchCalls.length;
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeExp, "Complete snapshot requires expected_count");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-expected_count").getAttribute("aria-invalid"), "true");

    mockDoc.getElementById("rk-src-field-expected_count").value = "1";
    mockDoc.getElementById("rk-src-add-mapping").click();
    const kvInputs = rootEl.querySelectorAll(".rk-src-kv-row");
    const mapInputs = kvInputs[0].querySelectorAll("input");
    mapInputs[0].value = "kind"; mapInputs[0].dispatchEvent("input");
    mapInputs[1].value = "=software"; mapInputs[1].dispatchEvent("input");

    // Bulk paste crosswalk
    const bulkArea = mockDoc.getElementById("rk-src-bulk-identities");
    bulkArea.value = "def-200=asset-shared-200\n# comment\ndef-201,asset-shared-201";
    const bulkBtn = bulkArea.parentNode.querySelector("button");
    bulkBtn.click();

    // Preview succeeds
    previewBtn.click();
    await flush();
    const pvCall = fetchCalls[fetchCalls.length - 1];
    const pvPayload = parseFormPayload(pvCall.body);
    assert.strictEqual(pvPayload.action, "preview");
    assert.strictEqual(pvPayload.config.source_id, "custom-snap");
    assert.strictEqual(pvPayload.config.priority, 75);
    assert.deepStrictEqual(pvPayload.config.mapping, { kind: "=software" });
    assert.deepStrictEqual(pvPayload.config.identities, { "def-200": "asset-shared-200", "def-201": "asset-shared-201" });
    assert.strictEqual(pvPayload.batch.mode, "snapshot");
    assert.strictEqual(pvPayload.batch.complete, true);
    assert.strictEqual(pvPayload.batch.expected_count, 1);
    assert.strictEqual(pvPayload.batch.reconcile, false);

    // Apply button locked until confirmation checked
    const applyBtn = mockDoc.getElementById("rk-src-apply-btn");
    const confirmBox = mockDoc.getElementById("rk-src-confirm-apply");
    assert(rootEl.querySelectorAll(".rk-src-note").some(n => n.textContent.includes("Potential closures")));
    for (const note of rootEl.querySelectorAll(".rk-src-note")) {
        assert(note.className.includes("rk-help-note"));
        for (const selector of ["button","input","select","textarea",".rk-status-live",".rk-src-field-error"]) {
            assert(!note.querySelector(selector), "Notes must never contain " + selector);
        }
    }
    assert(applyBtn && confirmBox, "Preview renders confirmation checkbox and Apply button");
    assert.strictEqual(applyBtn.disabled, true, "Apply disabled before confirmation");
    assert(rootEl.textContent.includes("potential finding closures"));
    assert(rootEl.textContent.includes("Igor Pavlov"), "Preview sample renders optional evidence");

    // Editing a field invalidates staged preview
    labelInput.value = "Custom Snapshot Edited";
    labelInput.dispatchEvent("input");
    assert.strictEqual(mockDoc.getElementById("rk-src-apply-btn"), null, "Editing form clears staged preview");
    assert(rootEl.textContent.includes("Previous preview cleared"));

    // Re-preview, confirm, and apply
    previewBtn.click();
    await flush();
    const confirm2 = mockDoc.getElementById("rk-src-confirm-apply");
    const apply2 = mockDoc.getElementById("rk-src-apply-btn");
    confirm2.click();
    assert.strictEqual(apply2.disabled, false, "Apply enabled after checking confirmation");
    apply2.click();
    await flush();

    const applyCall = fetchCalls[fetchCalls.length - 2];
    const afterApplyGet = fetchCalls[fetchCalls.length - 1];
    assert.deepStrictEqual(parseFormPayload(applyCall.body), {
        action: "apply",
        background: true,
        revision: "rev-5",
        token: "tok-custom-snap-1"
    });
    assert.strictEqual(afterApplyGet.method, "GET", "Apply triggers GET refresh");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-sequence").value, "2", "Sequence advances after apply");

    // 6. Reconcile indexed source action preserves interval_minutes
    const recBtn = mockDoc.getElementById("rk-src-reconcile-cim-ports-prod");
    assert(recBtn, "Indexed source has Reconcile action");
    assert.strictEqual(mockDoc.getElementById("rk-src-reconcile-defender-win"), null, "File source has no Reconcile action");
    recBtn.click();
    await flush();
    const recPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(recPayload.action, "preview");
    assert.strictEqual(recPayload.config.transport, "index");
    assert.strictEqual(recPayload.config.index, "ep_ports");
    assert.strictEqual(recPayload.config.lookback_days, 14);
    assert.strictEqual(recPayload.config.interval_minutes, 30);
    assert.strictEqual(recPayload.batch.mode, "delta");
    assert.strictEqual(recPayload.batch.reconcile, true);
    assert.strictEqual(recPayload.batch.complete, false);
    assert.strictEqual(recPayload.batch.data, "");
    assert.strictEqual(recPayload.batch.sequence, 10, "Sequence defaults to previous+1 (9+1)");

    // 7. Server error handling preserves form data
    nextPreviewShouldFail = true;
    previewBtn.click();
    await flush();
    assert(rootEl.textContent.includes("Revision mismatch on preview."));
    assert.strictEqual(mockDoc.getElementById("rk-src-field-source_id").value, "cim-ports-prod", "Form preserved on error");

    // 8. Reserved native-swinv and index sourcetype + interval validation
    mockDoc.getElementById("rk-src-reset-btn").click();
    sidInput.value = "native-swinv";
    labelInput.value = "Should Reject";
    dataInput.value = "device_id,name\nd1,curl";
    const callsBeforeReserved = fetchCalls.length;
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeReserved, "Reserved native-swinv must be rejected client-side");
    assert(rootEl.textContent.includes("reserved for automatic swinv"));

    sidInput.value = "idx-test";
    const trSel = mockDoc.getElementById("rk-src-field-transport");
    trSel.value = "index";
    trSel.dispatchEvent("change");
    mockDoc.getElementById("rk-src-field-index").value = "ep_inv";
    mockDoc.getElementById("rk-src-field-sourcetype").value = "";
    mockDoc.getElementById("rk-src-field-interval_minutes").value = "7";
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeReserved, "Index transport requires sourcetype and valid interval");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-sourcetype").getAttribute("aria-invalid"), "true");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-interval_minutes").getAttribute("aria-invalid"), "true");

    // 9. Field visibility checks across all 5 transports, API auth types, and API pagination modes
    mockDoc.getElementById("rk-src-reset-btn").click();
    const gFile = mockDoc.getElementById("rk-src-group-file");
    const gIndex = mockDoc.getElementById("rk-src-group-index");
    const gApi = mockDoc.getElementById("rk-src-group-api");
    const gDir = mockDoc.getElementById("rk-src-group-directory");
    const gPush = mockDoc.getElementById("rk-src-group-push");
    const gSched = mockDoc.getElementById("rk-src-group-schedule");
    const gFuse = mockDoc.getElementById("rk-src-group-removal-fuse");
    const gBatchMeta = mockDoc.getElementById("rk-src-group-batch-meta");

    // file default
    assert(isVisible(gFile) && isVisible(gBatchMeta), "file shows fileGroup and batchMeta");
    assert(!isVisible(gIndex) && !isVisible(gApi) && !isVisible(gDir) && !isVisible(gPush) && !isVisible(gSched) && !isVisible(gFuse));

    // index
    trSel.value = "index"; trSel.dispatchEvent("change");
    assert(isVisible(gIndex) && isVisible(gSched) && isVisible(gBatchMeta), "index shows index, schedule, batchMeta");
    assert(!isVisible(gFile) && !isVisible(gApi) && !isVisible(gDir) && !isVisible(gPush) && !isVisible(gFuse));

    // directory
    trSel.value = "directory"; trSel.dispatchEvent("change");
    assert(isVisible(gDir) && isVisible(gSched) && isVisible(gFuse), "directory shows directory, schedule, removal fuse");
    assert(!isVisible(gFile) && !isVisible(gIndex) && !isVisible(gApi) && !isVisible(gPush) && !isVisible(gBatchMeta), "directory hides file and batchMeta");

    // push
    trSel.value = "push"; trSel.dispatchEvent("change");
    assert(isVisible(gPush) && isVisible(gFuse), "push shows push and removal fuse");
    assert(!isVisible(gFile) && !isVisible(gIndex) && !isVisible(gApi) && !isVisible(gDir) && !isVisible(gSched) && !isVisible(gBatchMeta), "push hides schedule, file, batchMeta");

    // api + auth_type + pagination + snapshot toggle
    trSel.value = "api"; trSel.dispatchEvent("change");
    assert(isVisible(gApi) && isVisible(gSched) && isVisible(gBatchMeta), "api shows api, schedule, batchMeta");
    assert(!isVisible(gFile) && !isVisible(gIndex) && !isVisible(gDir) && !isVisible(gPush) && !isVisible(gFuse), "api delta hides removal fuse");
    for (const g of [gFile, gIndex, gApi, gDir, gPush]) {
        const note = g.querySelector(".rk-src-note");
        assert(note && note.textContent.includes("2. "), "Each transport has specific step 2 instructions");
        assert.strictEqual(isVisible(note), g === gApi);
    }
    assert.strictEqual(mockDoc.getElementById("rk-src-field-api_headers"), null, "No api_headers UI exists");

    const authSel = mockDoc.getElementById("rk-src-field-auth_type");
    const userField = mockDoc.getElementById("rk-src-field-username");
    const tokUrlField = mockDoc.getElementById("rk-src-field-token_url");
    const scopeOauthField = mockDoc.getElementById("rk-src-field-scope_oauth");
    const apiSecretField = mockDoc.getElementById("rk-src-field-api_secret");

    authSel.value = "none"; authSel.dispatchEvent("change");
    assert(!isVisible(userField) && !isVisible(tokUrlField) && !isVisible(scopeOauthField) && !isVisible(apiSecretField), "auth=none hides all credentials");
    authSel.value = "bearer"; authSel.dispatchEvent("change");
    assert(!isVisible(userField) && !isVisible(tokUrlField) && !isVisible(scopeOauthField) && isVisible(apiSecretField), "auth=bearer shows only secret");
    authSel.value = "basic"; authSel.dispatchEvent("change");
    assert(isVisible(userField) && !isVisible(tokUrlField) && !isVisible(scopeOauthField) && isVisible(apiSecretField), "auth=basic shows username and secret");
    authSel.value = "oauth2"; authSel.dispatchEvent("change");
    assert(isVisible(userField) && isVisible(tokUrlField) && isVisible(scopeOauthField) && isVisible(apiSecretField), "auth=oauth2 shows client ID, token URL, scope, secret");
    authSel.value = "header"; authSel.dispatchEvent("change");
    assert(isVisible(userField) && !isVisible(tokUrlField) && !isVisible(scopeOauthField) && isVisible(apiSecretField), "auth=header shows header name and secret");
    authSel.value = "tenable"; authSel.dispatchEvent("change");
    assert(isVisible(userField) && !isVisible(tokUrlField) && !isVisible(scopeOauthField) && isVisible(apiSecretField), "auth=tenable shows access key and secret key");

    const pagSel = mockDoc.getElementById("rk-src-field-pagination");
    const pageSizeField = mockDoc.getElementById("rk-src-field-page_size");
    const cursorField = mockDoc.getElementById("rk-src-field-cursor_field");
    const cursorParam = mockDoc.getElementById("rk-src-field-cursor_param");
    const offsetParam = mockDoc.getElementById("rk-src-field-offset_param");
    const pageParam = mockDoc.getElementById("rk-src-field-page_param");

    pagSel.value = "none"; pagSel.dispatchEvent("change");
    assert(!isVisible(pageSizeField) && !isVisible(cursorField) && !isVisible(cursorParam) && !isVisible(offsetParam) && !isVisible(pageParam));
    pagSel.value = "auto"; pagSel.dispatchEvent("change");
    assert(isVisible(pageSizeField) && !isVisible(cursorField) && !isVisible(offsetParam) && !isVisible(pageParam));
    pagSel.value = "link"; pagSel.dispatchEvent("change");
    assert(isVisible(pageSizeField) && !isVisible(cursorField) && !isVisible(offsetParam) && !isVisible(pageParam));
    pagSel.value = "cursor"; pagSel.dispatchEvent("change");
    assert(isVisible(pageSizeField) && isVisible(cursorField) && isVisible(cursorParam) && !isVisible(offsetParam) && !isVisible(pageParam));
    pagSel.value = "offset"; pagSel.dispatchEvent("change");
    assert(isVisible(pageSizeField) && isVisible(offsetParam) && !isVisible(cursorField) && !isVisible(pageParam));
    pagSel.value = "page"; pagSel.dispatchEvent("change");
    assert(isVisible(pageSizeField) && isVisible(pageParam) && !isVisible(cursorField) && !isVisible(offsetParam));

    const snapCheck = mockDoc.getElementById("rk-src-field-snapshot");
    snapCheck.checked = true; snapCheck.dispatchEvent("change");
    assert(isVisible(gFuse), "api snapshot reveals removal fuse");

    // 10. API create preview & apply (snapshot + delta) + secret safety
    sidInput.value = "tenable-cloud";
    labelInput.value = "Tenable Cloud API";
    mockDoc.getElementById("rk-src-field-profile").value = "tenable";
    mockDoc.getElementById("rk-src-field-scope").value = "cloud-assets";
    mockDoc.getElementById("rk-src-field-url").value = "http://insecure.example/assets";
    authSel.value = "tenable"; authSel.dispatchEvent("change");
    userField.value = "ten-access-1";
    apiSecretField.value = "";
    pagSel.value = "cursor"; pagSel.dispatchEvent("change");
    cursorField.value = "pagination.next";
    cursorParam.value = "after";
    mockDoc.getElementById("rk-src-field-records_path").value = "assets";
    pageSizeField.value = "500";
    mockDoc.getElementById("rk-src-field-interval_minutes").value = "15";
    mockDoc.getElementById("rk-src-field-max_removal_percent").value = "100";

    const callsBeforeBadApi = fetchCalls.length;
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeBadApi, "Non-HTTPS URL and missing secret rejected");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-url").getAttribute("aria-invalid"), "true");
    assert.strictEqual(apiSecretField.getAttribute("aria-invalid"), "true");

    mockDoc.getElementById("rk-src-field-url").value = "https://cloud.tenable.example/assets/v2";
    const apiSecretVal = "super-secret-tenable-key-999";
    apiSecretField.value = apiSecretVal;
    previewBtn.click();
    await flush();

    const apiPvPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(apiPvPayload.action, "preview");
    assert.strictEqual(apiPvPayload.secret, apiSecretVal, "API secret sent at top-level body.secret");
    assert(!Object.prototype.hasOwnProperty.call(apiPvPayload.config, "secret"), "API secret NOT in config");
    assert.strictEqual(apiPvPayload.config.transport, "api");
    assert.strictEqual(apiPvPayload.config.url, "https://cloud.tenable.example/assets/v2");
    assert.strictEqual(apiPvPayload.config.auth_type, "tenable");
    assert.strictEqual(apiPvPayload.config.username, "ten-access-1");
    assert.strictEqual(apiPvPayload.config.pagination, "cursor");
    assert.strictEqual(apiPvPayload.config.records_path, "assets");
    assert.strictEqual(apiPvPayload.config.page_size, 500);
    assert.strictEqual(apiPvPayload.config.cursor_field, "pagination.next");
    assert.strictEqual(apiPvPayload.config.cursor_param, "after");
    assert.strictEqual(apiPvPayload.config.snapshot, true);
    assert.strictEqual(apiPvPayload.config.max_removal_percent, 100);
    assert.strictEqual(apiPvPayload.config.interval_minutes, 15);
    assert.strictEqual(apiPvPayload.batch.mode, "snapshot", "API snapshot uses batch.mode=snapshot");
    assert(apiPvPayload.batch.batch_id && apiPvPayload.batch.sequence === 1 && apiPvPayload.batch.observed_at > 0);
    assert(!rootEl.textContent.includes(apiSecretVal), "API secret never rendered into DOM textContent");

    // Apply clears secret input
    mockDoc.getElementById("rk-src-confirm-apply").click();
    mockDoc.getElementById("rk-src-apply-btn").click();
    await flush();
    assert.strictEqual(apiSecretField.value, "", "API secret cleared from input after apply");

    // API delta mode check
    snapCheck.checked = false; snapCheck.dispatchEvent("change");
    previewBtn.click();
    await flush();
    const apiDeltaPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(apiDeltaPayload.batch.mode, "delta", "API with snapshot=false uses batch.mode=delta");
    assert.strictEqual(apiDeltaPayload.config.snapshot, false);
    assert(!Object.prototype.hasOwnProperty.call(apiDeltaPayload, "secret"), "Blank secret retains credential for same endpoint after apply");

    // 11. Edit preservation & endpoint-change credential guard on existing API source
    mockDoc.getElementById("rk-src-edit-crowdstrike-api").click();
    assert(example.textContent.includes("host.aid"), "Editing restores the saved profile example");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-transport").value, "api");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-url").value, "https://api.crowdstrike.example/devices/entities/devices/v2");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-auth_type").value, "oauth2");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-username").value, "cs-client-id-01");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-token_url").value, "https://api.crowdstrike.example/oauth2/token");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-scope_oauth").value, "hosts:read");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-pagination").value, "offset");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-offset_param").value, "skip");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-records_path").value, "resources");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-page_size").value, "250");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-interval_minutes").value, "30");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-snapshot").checked, true);
    assert.strictEqual(mockDoc.getElementById("rk-src-field-max_removal_percent").value, "15");
    assert.strictEqual(apiSecretField.value, "", "Edit never populates a secret value");

    // Preview with blank secret on SAME endpoint succeeds without top-level secret
    previewBtn.click();
    await flush();
    const csRetainPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert(!Object.prototype.hasOwnProperty.call(csRetainPayload, "secret"), "Blank secret omits top-level secret to retain stored credential");
    assert.strictEqual(csRetainPayload.config.offset_param, "skip");
    assert.strictEqual(csRetainPayload.config.scope_oauth, "hosts:read");
    assert.strictEqual(csRetainPayload.config.max_removal_percent, 15);

    // Changing URL on existing API source blocks blank secret retention
    const callsBeforeUrlChange = fetchCalls.length;
    mockDoc.getElementById("rk-src-field-url").value = "https://other.example/devices";
    mockDoc.getElementById("rk-src-field-url").dispatchEvent("input");
    assert(mockDoc.getElementById("rk-src-api-secret-status").textContent.includes("Endpoint changed"));
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforeUrlChange, "Changed endpoint requires re-entering secret");
    assert.strictEqual(apiSecretField.getAttribute("aria-invalid"), "true");

    // 12. Directory dropbox create preview & apply (configure only, no file inputs)
    mockDoc.getElementById("rk-src-reset-btn").click();
    sidInput.value = "corp-dropbox";
    sidInput.dispatchEvent("input");
    labelInput.value = "Corporate Dropbox";
    trSel.value = "directory"; trSel.dispatchEvent("change");
    assert.strictEqual(
        mockDoc.getElementById("rk-src-dir-path").textContent,
        "/opt/splunk/var/lib/riskability/inbox/corp-dropbox/",
        "Directory inbox path updates dynamically with limits.inbox_root and source_id"
    );
    mockDoc.getElementById("rk-src-field-interval_minutes").value = "20";
    mockDoc.getElementById("rk-src-field-max_removal_percent").value = "35";
    previewBtn.click();
    await flush();
    const dirPvPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(dirPvPayload.config.transport, "directory");
    assert.strictEqual(dirPvPayload.config.interval_minutes, 20);
    assert.strictEqual(dirPvPayload.config.max_removal_percent, 35);
    assert.deepStrictEqual(dirPvPayload.batch, { mode: "configure" }, "Directory preview uses configure batch mode");
    mockDoc.getElementById("rk-src-confirm-apply").click();
    mockDoc.getElementById("rk-src-apply-btn").click();
    await flush();
    assert.strictEqual(mockDoc.getElementById("rk-src-field-sequence").value, "1", "Configure apply does not corrupt sequence to NaN");

    // 13. HTTP push create, 32-byte crypto.getRandomValues hex generation, copy, secret safety, edit preservation (0%), and rotation
    mockDoc.getElementById("rk-src-reset-btn").click();
    sidInput.value = "ci-sbom-push";
    sidInput.dispatchEvent("input");
    labelInput.value = "CI SBOM Push";
    trSel.value = "push"; trSel.dispatchEvent("change");
    mockDoc.getElementById("rk-src-field-max_removal_percent").value = "0";

    const pushSecretInput = mockDoc.getElementById("rk-src-field-push_secret");
    const pushCopyBtn = mockDoc.getElementById("rk-src-push-copy-btn");
    assert.strictEqual(pushCopyBtn.disabled, true, "Copy disabled until token exists");

    // New push source without token must fail validation
    const callsBeforePushNoTok = fetchCalls.length;
    previewBtn.click();
    await flush();
    assert.strictEqual(fetchCalls.length, callsBeforePushNoTok, "New push source requires token");
    assert.strictEqual(pushSecretInput.getAttribute("aria-invalid"), "true");

    // Generate 32-byte hex token and copy on creation
    mockDoc.getElementById("rk-src-push-generate-btn").click();
    const genToken = pushSecretInput.value;
    assert(/^[0-9a-f]{64}$/.test(genToken), "Generated push secret must be 32 bytes as 64 lowercase hex chars");
    assert.strictEqual(pushCopyBtn.disabled, false, "Copy enabled after generation");
    pushCopyBtn.click();
    await flush();
    assert.strictEqual(copiedTexts[copiedTexts.length - 1], genToken, "Copy button copies generated token to clipboard");
    assert(!rootEl.textContent.includes(genToken), "Generated push token never leaked into DOM textContent");

    previewBtn.click();
    await flush();
    const pushPvPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(pushPvPayload.config.transport, "push");
    assert.strictEqual(pushPvPayload.config.max_removal_percent, 0, "0% removal fuse sent accurately");
    assert.deepStrictEqual(pushPvPayload.batch, { mode: "configure" }, "Push preview uses configure batch mode");
    assert.strictEqual(pushPvPayload.secret, genToken, "Push secret sent at top-level body.secret");
    assert(!Object.prototype.hasOwnProperty.call(pushPvPayload.config, "secret"), "Push secret NOT in config");
    assert(!rootEl.textContent.includes(genToken), "Preview DOM never leaks push token");

    mockDoc.getElementById("rk-src-confirm-apply").click();
    mockDoc.getElementById("rk-src-apply-btn").click();
    await flush();
    assert.strictEqual(pushSecretInput.value, "", "Push secret cleared after apply");

    // Edit existing push source preserves max_removal_percent=0, retains blank token, and supports rotation via preview
    mockDoc.getElementById("rk-src-edit-edr-push").click();
    assert.strictEqual(mockDoc.getElementById("rk-src-field-transport").value, "push");
    assert.strictEqual(mockDoc.getElementById("rk-src-field-max_removal_percent").value, "0", "Edit preserves max_removal_percent=0");
    assert.strictEqual(pushSecretInput.value, "", "Edit leaves push secret blank");

    // Preview without secret retains current push token
    previewBtn.click();
    await flush();
    const pushRetainPayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert(!Object.prototype.hasOwnProperty.call(pushRetainPayload, "secret"), "Blank push secret retains existing token");
    assert.strictEqual(pushRetainPayload.config.max_removal_percent, 0);

    // Rotate push token via preview
    mockDoc.getElementById("rk-src-push-generate-btn").click();
    const rotatedToken = pushSecretInput.value;
    assert(/^[0-9a-f]{64}$/.test(rotatedToken) && rotatedToken !== genToken, "Rotation generates a distinct 64-char hex token");
    previewBtn.click();
    await flush();
    const pushRotatePayload = parseFormPayload(fetchCalls[fetchCalls.length - 1].body);
    assert.strictEqual(pushRotatePayload.secret, rotatedToken, "Rotation sends new top-level body.secret");
    assert(!Object.prototype.hasOwnProperty.call(pushRotatePayload.config, "secret"), "Rotated secret NOT in config");
    mockDoc.getElementById("rk-src-confirm-apply").click();
    mockDoc.getElementById("rk-src-apply-btn").click();
    await flush();
    assert.strictEqual(pushSecretInput.value, "", "Rotated push secret cleared after apply");

    console.log("NODE_TESTS_OK");
}

runTests().catch(err => {
    console.error(err && err.stack ? err.stack : String(err));
    process.exit(1);
});
"""


def run_node_checks():
    print("\nJavaScript syntax and behavioral checks")
    node = shutil.which("node")
    if not node:
        check("node binary available for JS checks", False, "node not found on PATH")
        return

    syn = subprocess.run([node, "--check", str(JS_PATH)], capture_output=True, text=True)
    check("riskability_sources.js passes node --check", syn.returncode == 0, syn.stderr.strip())

    run = subprocess.run(
        [node, "-e", NODE_HARNESS, str(JS_PATH)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    ok = run.returncode == 0 and "NODE_TESTS_OK" in run.stdout
    detail = (run.stderr or run.stdout).strip()
    check(
        "behavioral DOM, transports, field visibility, alerts, Run now, edit preservation, and secret safety tests pass",
        ok,
        detail,
    )


def main():
    run_static_checks()
    run_node_checks()
    print()
    if FAILURES:
        print("FAILED (%d):" % len(FAILURES))
        for item in FAILURES:
            print("  - %s" % item)
        return 1
    print("All Data sources UI checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
