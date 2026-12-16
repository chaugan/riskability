#!/usr/bin/env python3
"""Regression checks for the Riskability dashboard review fixes.

Covers issues 2, 8, 11, 13, 14 (chart/grid keyboard & access), 17-21, plus the
associated design priorities across views, navigation, shared CSS/JS and
visualization source files.

Run:  python3 tools/test_dashboard_review.py
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP = ROOT / "app" / "riskability"
VIEWS = APP / "default" / "data" / "ui" / "views"
NAV = APP / "default" / "data" / "ui" / "nav" / "default.xml"
APP_CSS = APP / "appserver" / "static" / "application.css"
HELP_JS = APP / "appserver" / "static" / "riskability_help.js"
CHART_JS = APP / "appserver" / "static" / "visualizations" / "riskability_chart" / "src" / "visualization_source.js"
CHART_CSS = APP / "appserver" / "static" / "visualizations" / "riskability_chart" / "visualization.css"
GRID_JS = APP / "appserver" / "static" / "visualizations" / "riskability_grid" / "src" / "visualization_source.js"
GRID_CSS = APP / "appserver" / "static" / "visualizations" / "riskability_grid" / "overrides.css"

EXCLUDED_VIEWS = {
    "riskability_exceptions.xml",
    "riskability_ai.xml",
    "riskability_ai_settings.xml",
    "riskability_admin.xml",
    "riskability_setup.xml",
    "riskability_escalations.xml",
    "riskability_sources.xml",
}

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    if ok:
        print(f"  ok   {name}")
    else:
        msg = f"{name} :: {detail}" if detail else name
        print(f"  FAIL {msg}")
        FAILURES.append(msg)


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def owned_views() -> list[Path]:
    return sorted(
        Path(p) for p in glob.glob(str(VIEWS / "*.xml"))
        if os.path.basename(p) not in EXCLUDED_VIEWS
    )


def test_xml_wellformed() -> None:
    print("XML well-formedness")
    for p in sorted(VIEWS.glob("*.xml")) + [NAV]:
        try:
            ET.parse(p)
            check(f"valid XML: {p.name}", True)
        except ET.ParseError as exc:
            check(f"valid XML: {p.name}", False, str(exc))


def test_issue_2_findings() -> None:
    print("\nIssue 2: Findings optional fields, totals, paging and export")
    raw = read_text(VIEWS / "riskability_findings.xml")
    tree = ET.parse(VIEWS / "riskability_findings.xml")
    root = tree.getroot()

    conf_in = root.find(".//input[@token='confidence_tok']")
    check("confidence_tok initialValue is bare 'high'",
          conf_in is not None and (conf_in.findtext("initialValue") or "").strip() == "high")

    check("no raw path=$path_tok|s$ dropping missing paths",
          "| search path=$path_tok|s$" not in raw)
    check("unrestricted path uses rk_path_any=1 guard",
          "rk_path_any = if(rk_path_q=\"\" OR rk_path_q=\"*\", 1, 0)" in raw
          and "| search rk_path_any=1 OR rk_path_clean=$path_tok|s$" in raw)
    check("missing path displays 'path unavailable'", '"path unavailable"' in raw)
    check("missing identifier displays 'identifier unavailable'", '"identifier unavailable"' in raw)
    check("host root labelled explicitly as 'host'",
          'if(isnull(scope_id) OR scope_id="" OR scope_id="/", "host", scope_id)' in raw)

    check("accurate matched total summary search present",
          'id="rk_findings_summary"' in raw and "stats count AS matched" in raw)
    check("server-side page selector present",
          root.find(".//input[@token='page_tok']") is not None
          and "sort 0 - priority_score - rk_observed - rk_epss_sort" in raw
          and "sort 50000" not in raw)
    check("full filtered Search export link present",
          '/app/riskability/search?q=$f_export_q|u$' in raw)
    check("grid passes totalCount, pageRange, detailColumns, requireVerifiedId",
          'name="riskability.riskability_grid.totalCount">$f_matched$<' in raw
          and 'name="riskability.riskability_grid.pageRange">$f_page_range$<' in raw
          and 'name="riskability.riskability_grid.detailColumns">Found at,Summary' in raw
          and 'name="riskability.riskability_grid.requireVerifiedId">yes<' in raw)
    check("legacy inbound scope_tok values stay compatible",
          'rk_scope_want IN ("all", "*", "", "scope=*")' in raw
          and 'rk_scope_want IN ("host", "scope=host")' in raw
          and 'rk_scope_want IN ("snap", "scope=snap")' in raw
          and 'scope=container OR scope=\\"nested-root\\"' in raw)


def test_issue_8_overview_links() -> None:
    print("\nIssue 8: Fleet overview KEV link, accepted filter and separate targets")
    ov = read_text(VIEWS / "riskability_overview.xml")
    check("KEV drilldown uses $row.CVE|u$ instead of missing $row.cve_id$",
          "$row.cve_id$" not in ov and "form.cve_tok=$row.CVE|u$" in ov)
    check("KEV drilldown passes form.accepted_tok=hide",
          "form.cve_tok=$row.CVE|u$" in ov and "form.accepted_tok=hide" in ov.split("form.cve_tok=$row.CVE|u$", 1)[1][:200])
    check("package treemap drilldown passes form.accepted_tok=hide",
          "form.package_tok=$row.package|u$" in ov
          and "form.accepted_tok=hide" in ov.split("form.package_tok=$row.package|u$", 1)[1][:200])
    check("confidence bar drilldown passes form.accepted_tok=hide",
          "form.confidence_tok=$row.confidence|u$" in ov
          and "form.accepted_tok=hide" in ov.split("form.confidence_tok=$row.confidence|u$", 1)[1][:200])
    check("KEV table provides explicit separate Actions column with cveActionLinks",
          'rk_actions AS "Actions"' in ov
          and 'name="riskability.riskability_grid.cveActionLinks">yes<' in ov)


def test_issue_11_start_and_nav() -> None:
    print("\nIssue 11 & design priorities: Start here first screen, color consistency and nav")
    st = read_text(VIEWS / "riskability_start.xml")
    ov = read_text(VIEWS / "riskability_overview.xml")
    nav = read_text(NAV)

    pos_open = st.index("<title>Open findings</title>")
    pos_new = st.index("<title>New findings</title>")
    pos_acc = st.index("<title>Accepted risks</title>")
    pos_cycle = st.index("<title>The Riskability Cycle</title>")
    pos_how = st.index("<title>How a finding is made</title>")
    check("Open, New and Accepted counts sit above Cycle and 'How a finding is made'",
          pos_open < pos_new < pos_acc < pos_cycle < pos_how)
    check("Start here action row tiles have explicit keyboard-accessible links",
          "View open findings" in st
          and "View new findings" in st
          and "Review risk exceptions" in st
          and "Check coverage" in st)

    # Consistent neutral colour on Open findings across Start here and Fleet overview
    ov_open_panel = ov[ov.index("<title>Open findings</title>"):ov.index("<title>Accepted risks</title>")]
    st_open_panel = st[st.index("<title>Open findings</title>"):st.index("<title>New findings</title>")]
    check("Open findings uses consistent neutral color on Overview and Start here",
          '<option name="riskability.riskability_chart.metricScale">neutral</option>' in ov_open_panel
          and '<option name="riskability.riskability_chart.metricScale">neutral</option>' in st_open_panel
          and "0xdc4e41" not in ov_open_panel)

    metrics = []
    for path in VIEWS.glob("riskability_*.xml"):
        root = ET.parse(path).getroot()
        check(f"{path.stem} loads shared dashboard styling",
              "application.css" in root.get("stylesheet", "").split(",")
              and "riskability_help.js" in root.get("script", "").split(","))
        for panel in root.iter("panel"):
            for viz in panel.findall('viz[@type="riskability.riskability_chart"]'):
                cfg = {opt.get("name").split(".")[-1]: opt.text for opt in viz.findall("option")}
                if cfg.get("chartType") != "metric":
                    continue
                metrics.append(cfg)
                check(f"{path.stem} {panel.findtext('title')} has a named, labelled value and matching action",
                      cfg.get("valueLabel") and cfg.get("metricName") == panel.findtext("title")
                      and cfg.get("drilldown") == ("enabled" if viz.find("drilldown/link") is not None else "disabled")
                      and viz.find("search/query") is not None)
    check("All headline metrics and drilldowns are accounted for",
          len(metrics) == 26 and sum(m["drilldown"] == "enabled" for m in metrics) == 8)

    guide = st[st.index("<title>Where to go</title>"):st.index("<title>Words this app uses</title>")]
    check("'Where to go' is actionable with real links and includes Executive summary",
          'href="riskability_executive"' in guide
          and 'href="riskability_findings"' in guide
          and 'href="riskability_overview"' in guide
          and 'href="riskability_host"' in guide)

    check("Navigation keeps primary views prominent and groups secondary views",
          '<view name="riskability_start" default="true"/>' in nav
          and '<view name="riskability_overview"/>\n  <view name="riskability_executive"/>' in nav
          and '<view name="riskability_findings"/>' in nav
          and '<collection label="Prioritize &amp; track">' in nav
          and '<collection label="Reference">' in nav)
    check("Administration nav includes riskability_sources for stage 2 UI",
          '<collection label="Administration">' in nav
          and '<view name="riskability_sources"/>' in nav.split('<collection label="Administration">', 1)[1])


def test_issue_13_panel_notes() -> None:
    print("\nIssue 13: Panel notes toggle preserves live operational warnings")
    css = read_text(APP_CSS)
    check("application.css hides only explicit .rk-help-note, not .rk-status:not(.rk-bad)",
          "body.rk-help-off .rk-help-note" in css
          and "body.rk-help-off .rk-status:not(.rk-bad)" not in css)
    check("application.css restores .rk-help-note in print media",
          "@media print" in css and "body.rk-help-off .rk-help-note" in css.split("@media print", 1)[1])

    # Every live operational warning block must NOT carry rk-help-note
    live_checks = [
        ("riskability_start.xml", 'depends="$no_feed$"'),
        ("riskability_start.xml", 'depends="$feed_stale$"'),
        ("riskability_start.xml", 'depends="$pipeline_stale$"'),
        ("riskability_overview.xml", 'depends="$rollup_stale$"'),
        ("riskability_overview.xml", 'depends="$kev_accepted$"'),
        ("riskability_overview.xml", 'depends="$pipeline_stale$"'),
        ("riskability_executive.xml", 'id="rk_exec_banner_feed"'),
        ("riskability_executive.xml", 'id="rk_exec_banner_rollup"'),
        ("riskability_executive.xml", 'id="rk_exec_banner_disagree"'),
        ("riskability_executive.xml", 'id="rk_exec_banner_feedstale"'),
        ("riskability_cve.xml", 'depends="$cat_absent$"'),
        ("riskability_host.xml", 'depends="$host_late$"'),
        ("riskability_findings.xml", 'depends="$f_gaps_any$"'),
        ("riskability_mitre.xml", 'depends="$kev_conf_hidden$"'),
        ("riskability_mitre.xml", 'depends="$matrix_truncated$"'),
        ("riskability_routes.xml", 'depends="$fw_unconfigured$"'),
        ("riskability_routes.xml", 'depends="$fw_empty$"'),
        ("riskability_routes.xml", 'depends="$paths_truncated$"'),
    ]
    for fname, marker in live_checks:
        txt = read_text(VIEWS / fname)
        pos = txt.index(marker)
        snippet = txt[pos:pos + 450]
        check(f"{fname} live banner ({marker}) stays visible with Panel notes off",
              "rk-status" in snippet and "rk-help-note" not in snippet,
              snippet[:180])

    # Verify explanatory notes DO carry rk-help-note
    for fname in ("riskability_overview.xml", "riskability_executive.xml",
                  "riskability_findings.xml", "riskability_host.xml",
                  "riskability_exposure.xml", "riskability_remediation.xml",
                  "riskability_coverage.xml", "riskability_cve.xml",
                  "riskability_netevidence.xml", "riskability_mitre.xml"):
        txt = read_text(VIEWS / fname)
        check(f"{fname} marks static explanatory notes with rk-help-note",
              "rk-help-note" in txt)


def test_issue_14_accessibility() -> None:
    print("\nIssue 14: Chart and grid keyboard/screen-reader support")
    cjs = read_text(CHART_JS)
    ccss = read_text(CHART_CSS)
    gjs = read_text(GRID_JS)
    gcss = read_text(GRID_CSS)

    check("chart canvas declares role=img and aria-label",
          "setAttribute('role', 'img')" in cjs and "setAttribute('aria-label'" in cjs)
    check("chart builds keyboard-accessible data & actions table via shared _emitDrilldown",
          "_renderAccessibleTable" in cjs and "_emitDrilldown" in cjs
          and "rk-viz-a11y-btn" in cjs and "rk-viz-a11y-action" in cjs
          and "aria-expanded" in cjs and "aria-controls" in cjs)
    check("chart CSS provides focus-visible and hides a11y drawer in print",
          ":focus-visible" in ccss and "@media print" in ccss and ".rk-viz-a11y-wrap" in ccss)

    check("grid announces counts via aria-live=polite and supports keyboard row drilldown",
          "setAttribute('aria-live', 'polite')" in gjs
          and "setAttribute('tabindex', '0')" in gjs
          and "ev.key !== 'Enter' && ev.key !== ' '" in gjs)
    check("grid CSS provides focus-visible rings for controls, links and rows",
          ".rk-grid-action-link:focus-visible" in gcss
          and ".rk-grid-host-link:focus-visible" in gcss
          and ".tabulator-row:focus-visible" in gcss)


def test_issue_17_hosts_double_count() -> None:
    print("\nIssue 17: Host overview excludes synthetic __fleet__ aggregate")
    hosts = read_text(VIEWS / "riskability_hosts.xml")
    block = hosts[hosts.index("<title>Components by ecosystem</title>"):hosts.index("<title>Findings by root</title>")]
    check("Components by ecosystem excludes both __meta and __fleet__",
          'hostname!="__meta" AND hostname!="__fleet__"' in block)


def test_issue_18_exposure_and_host() -> None:
    print("\nIssue 18: Exposure loaded-library fields/confidence & Host detail listeners")
    exp = read_text(VIEWS / "riskability_exposure.xml")
    lib_chart = exp[exp.index("<title>Which open findings are on a library"):exp.index("<title>Open findings on a library")]
    lib_tbl = exp[exp.index("<title>Open findings on a library"):exp.index("<title>Was anything measured about what these hosts load")]
    check("library-load bar chart honours Match confidence selector",
          'riskability_open_findings_hc("*", $conf_tok|s$)' in lib_chart)
    check("loaded-library table honours Match confidence selector",
          'riskability_open_findings_hc("*", $conf_tok|s$)' in lib_tbl)
    check("loaded-library table aliases installed_version from last_version",
          "installed_version = coalesce(last_version" in lib_tbl)
    check("loaded-library table resolves CVSS from advisory lookup and marks missing as 'not scored'",
          "lookup riskability_advisory_lookup cve_id OUTPUT cvss_score" in lib_tbl
          and '"not scored"' in lib_tbl
          and "rk_cvss_sort" in lib_tbl)

    host = read_text(VIEWS / "riskability_host.xml")
    listeners = host[host.index("<title>What answers the network</title>"):host.index("<title>Windows patch level</title>")]
    check("Host detail listener table maps canonical wildcard/specific/link-local/loopback labels",
          'IN ("wildcard", "any"), "answers any address"' in listeners
          and 'IN ("specific", "one"), "answers one address"' in listeners
          and 'IN ("link-local", "link_local"), "link-local only"' in listeners
          and '== "loopback", "loopback only"' in listeners)
    check("Host detail listener table sorts by explicit - reach_rank, not raw bind_scope string",
          "sort 5000 - reach_rank, rk_port_num" in listeners
          and "sort 5000 bind_scope" not in listeners)
    check("Host detail listener table reads container_name/container_id",
          "coalesce(container_name, container_id" in listeners)


def test_issue_19_remediation_boxplot() -> None:
    print("\nIssue 19: Remediation age boxplot unit, palette and host scope")
    rem = read_text(VIEWS / "riskability_remediation.xml")
    mitre = read_text(VIEWS / "riskability_mitre.xml")
    check("Remediation age boxplot explicitly uses colorScale=severity and valueUnit=days",
          'name="riskability.riskability_chart.colorScale">severity<' in rem
          and 'name="riskability.riskability_chart.valueUnit">days<' in rem)
    check("Remediation age boxplot branches for host filter vs fleet-wide rollup",
          'depends="$rem_age_fleet$"' in rem and 'depends="$rem_age_host$"' in rem
          and "($rem_age_scope$)" in rem)
    check("MITRE EPSS boxplot explicitly uses colorScale=epss and valueUnit=%",
          'name="riskability.riskability_chart.colorScale">epss<' in mitre
          and 'name="riskability.riskability_chart.valueUnit">%<' in mitre)


def test_issue_20_drilldowns_and_coverage() -> None:
    print("\nIssue 20: Stable identities in drilldowns, grouped actions and Coverage title")
    exp = read_text(VIEWS / "riskability_exposure.xml")
    check("Exposure chain marks grouped CVE summary nodes with target_kind=cve-group",
          'target_kind = "cve-group"' in exp)
    check("Exposure detail splits host suffix separately and handles grouped CVE nodes",
          'rk_is_group = if(rk_sel_kind == "cve-group"' in exp
          and 'rk_id_host_want' in exp
          and 'hostname == rk_id_host_want' in exp
          and 'rk_is_group == 1, package == rk_grp_pkg' in exp)

    hosts = read_text(VIEWS / "riskability_hosts.xml")
    root_chart = hosts[hosts.index("<title>Findings by root</title>"):hosts.index("<title>Severity against ecosystem</title>")]
    detail = hosts[hosts.index("<title>Open findings $host_drill_label$</title>"):]
    check("Host overview 'Findings by root' passes both $row.root$ and $row.sev$",
          '<set token="root_tok">$row.root$</set>' in root_chart
          and '<set token="sev_tok">$row.sev$</set>' in root_chart)
    check("Host overview detail handles exact root and rolled-up 'N more roots' bar",
          'match(rk_root_want, "^\\d+ more roots$") AND rk_root_rank &gt; 12' in detail
          and 'root == rk_root_want' in detail)

    cov = read_text(VIEWS / "riskability_coverage.xml")
    check("EOL filter compares selected product values directly, including All products",
          'rk_prods_raw == "" OR rk_prods == "*" OR rk_prods == product_line' in cov
          and "mvfilter(rk_prods" not in cov)
    check("Exposure host and node filters avoid multi-field mvfilter expressions",
          exp.count('rk_hosts_sel == "*" OR rk_hosts_sel == hostname') == exp.count("rk_hosts_sel = split(") > 0
          and all(f"{field} == rk_id_val" in exp and f"mvfilter({field}" not in exp
                  for field in ("rk_ports_mv", "rk_list_mv", "rk_ctr_mv")))
    check("Coverage retitles open-findings root table honestly",
          "<title>Components by filesystem root</title>" not in cov
          and "<title>Open findings by filesystem root</title>" in cov
          and "clean filesystem root" in cov)


def test_issue_21_search_inputs() -> None:
    print("\nIssue 21: Consistent handling of search inputs as values")
    unescaped: list[str] = []
    for p in owned_views():
        tree = ET.parse(p)
        for q in tree.findall(".//query"):
            txt = (q.text or "").replace("$$", "")
            for m in re.finditer(r"\$([A-Za-z0-9_.|]+)\$", txt):
                tok = m.group(1)
                if not tok.endswith("|s"):
                    unescaped.append(f"{p.name}:${tok}$")
    check("zero unescaped search tokens across all 14 owned views",
          not unescaped, ", ".join(unescaped[:10]))

    cve = read_text(VIEWS / "riskability_cve.xml")
    check("CVE phrase search uses $q_tok|s$ and split() instead of raw *$q_tok$*",
          "*$q_tok$*" not in cve and "lower(trim($q_tok|s$))" in cve and "split(rk_d, rk_q)" in cve)
    check("CVE identifier lookups pass $cve_tok|s$ and reject empty string",
          '"$cve_tok$"' not in cve and "riskability_cve_facts($cve_tok|s$)" in cve
          and 'where trim($cve_tok|s$) != ""' in cve)

    net = read_text(VIEWS / "riskability_netevidence.xml")
    check("Network evidence Grade dropdown uses bare values and fixed predicate map",
          'value="observed_grade=*"' not in net and 'value="all"' in net
          and "rk_grade_want IN" in net)
    check("Network evidence treats blank host_filter as unrestricted",
          'rk_hany = if(rk_hq="" OR rk_hq="*", 1, 0)' in net)

    cov = read_text(VIEWS / "riskability_coverage.xml")
    check("Coverage validates eol_horizon numeric range",
          "rk_horizon_n = tonumber($eol_horizon|s$)" in cov
          and "rk_horizon_n &gt;= 1 AND rk_horizon_n &lt;= 120" in cov)


def test_design_priorities_palette_and_epss() -> None:
    print("\nDesign priorities: Confidence palette, EPSS % and Host detail links")
    gjs = read_text(GRID_JS)
    cjs = read_text(CHART_JS)
    ov = read_text(VIEWS / "riskability_overview.xml")

    check("grid defines separate CONFIDENCE_COLOR where high != severity red",
          "var CONFIDENCE_COLOR =" in gjs
          and re.search(r"CONFIDENCE_COLOR\s*=\s*\{[^}]*high:\s*'#4a9fd8'", gjs) is not None)
    check("chart defines separate CONFIDENCE_COLOR and Overview confidence chart uses it",
          "var CONFIDENCE_COLOR =" in cjs
          and '<option name="riskability.riskability_chart.colorScale">confidence</option>' in ov)
    check("grid builds direct Host detail links beside Host cells",
          "function hostDetailHref" in gjs and "rk-grid-host-link" in gjs)

    raw_epss_cols: list[str] = []
    for p in owned_views():
        txt = read_text(p)
        if re.search(r'\bAS\s+"(?:Peak )?EPSS"', txt):
            raw_epss_cols.append(p.name)
    check("all owned views standardize EPSS column headers to EPSS %",
          not raw_epss_cols, ", ".join(raw_epss_cols))


def test_js_runtime_behavior() -> None:
    print("\nJS behavioral checks via Node.js (boxplot age vs EPSS, confidence palette, verified IDs, links)")
    node = shutil.which("node")
    if not node:
        check("node available for JS behavioral checks", False, "node binary not found")
        return

    script = r"""
const fs = require('fs');
const vm = require('vm');

function loadModuleBody(filePath, exportsExpr) {
    let src = fs.readFileSync(filePath, 'utf8');
    // Stub named ES imports as dummy tokens so echarts.use([...]) /
    // Tabulator.registerModule([...]) run cleanly in vm without webpack.
    src = src.replace(/^\s*import\s+\{([\s\S]*?)\}\s+from\s+['"][^'"]+['"];\s*$/gm, (_, names) => {
        const ids = names.replace(/\/\/[^\n]*/g, '').split(',').map(s => s.trim()).filter(Boolean)
            .map(s => s.split(/\s+as\s+/).pop().trim());
        return ids.filter(id => id !== 'Tabulator').map(id => `var ${id} = {};`).join(' ') + '\n';
    });
    src = src.replace(/^\s*import\s+[\s\S]*?from\s+['"][^'"]+['"];\s*$/gm, '');
    src = src.replace(/export\s+default\s+/, 'const _ExportedViz = ');
    const sandbox = {
        console,
        Math, Number, String, Array, Object, RegExp, Date, isNaN, isFinite,
        encodeURIComponent, parseInt, parseFloat,
        echarts: { use: () => {}, init: () => ({ setOption: () => {}, on: () => {}, dispose: () => {}, getOption: () => ({ xAxis: [{ data: [] }], yAxis: [{ data: [] }] }) }) },
        Tabulator: { registerModule: () => {} },
        SplunkVisualizationBase: {
            ROW_MAJOR_OUTPUT_MODE: 'row_major',
            FIELD_VALUE_DRILLDOWN: 'field_value',
            extend: (proto) => proto,
            prototype: { initialize: () => {} },
        },
        vizUtils: { getCurrentTheme: () => 'dark' },
        window: { location: { pathname: '/en-US/app/riskability/riskability_overview' }, addEventListener: () => {} },
        document: {
            createElement: (tag) => ({
                tagName: tag.toUpperCase(),
                style: {},
                children: [],
                attrs: {},
                className: '',
                textContent: '',
                hidden: false,
                setAttribute(k, v) { this.attrs[k] = v; },
                getAttribute(k) { return this.attrs[k]; },
                appendChild(c) { this.children.push(c); return c; },
                addEventListener(ev, fn) { this._listeners = this._listeners || {}; this._listeners[ev] = fn; },
            }),
        },
    };
    vm.createContext(sandbox);
    vm.runInContext(src + '\n;globalThis.__out = ' + exportsExpr + ';', sandbox, { filename: filePath });
    return sandbox.__out;
}

const chart = loadModuleBody(
    process.argv[1],
    '{ metricValue, buildBoxplot, buildStackedBar, CONFIDENCE_COLOR, CATEGORY_COLOR, DARK, viz: _ExportedViz }'
);
const grid = loadModuleBody(
    process.argv[2],
    '{ isVerifiedAdvisory, isSingleHostname, cveHref, cveFindingsHref, hostDetailHref, CONFIDENCE_COLOR, VALUE_COLOR }'
);

const results = [];
const assert = (name, cond, detail) => results.push({ name, ok: !!cond, detail: detail || '' });

// 1. Issue 19: Age boxplot (days) vs EPSS boxplot (%)
const ageOpt = chart.buildBoxplot(
    [['low', '1', '5', '12', '24', '45'], ['critical', '2', '10', '20', '35', '90']],
    chart.DARK,
    { colorScale: 'severity', valueUnit: 'days', valueLabel: 'days open' }
);
assert('age boxplot does not colour low severity as EPSS red',
    ageOpt.series[0].data[0].itemStyle.borderColor === chart.CATEGORY_COLOR.low,
    ageOpt.series[0].data[0].itemStyle.borderColor);
const ageTip = ageOpt.tooltip.formatter({ name: 'low', value: [0, 1, 5, 12, 24, 45] });
assert('age boxplot tooltip shows days and zero EPSS wording',
    ageTip.includes('45 days') && ageTip.includes('12 days') && !/most likely|chance|epss/i.test(ageTip),
    ageTip);

const epssOpt = chart.buildBoxplot(
    [['T1190', '0.01', '0.05', '0.12', '0.28', '0.62']],
    chart.DARK,
    { colorScale: 'epss', valueUnit: '%', valueLabel: 'EPSS %' }
);
assert('EPSS boxplot colours 0.62 whisker top in 50%+ band',
    epssOpt.series[0].data[0].itemStyle.borderColor === '#dc4e41',
    epssOpt.series[0].data[0].itemStyle.borderColor);
const epssTip = epssOpt.tooltip.formatter({ name: 'T1190', value: [0, 0.01, 0.05, 0.12, 0.28, 0.62] });
assert('EPSS boxplot tooltip shows likelihood band and percentage values',
    epssTip.includes('most likely: 50%+ chance') && epssTip.includes('62%'),
    epssTip);

const neutralOpt = chart.buildBoxplot(
    [['web', '2', '4', '6', '8', '10']],
    chart.DARK,
    { valueLabel: 'hours' }
);
const neutralTip = neutralOpt.tooltip.formatter({ name: 'web', value: [0, 2, 4, 6, 8, 10] });
assert('non-EPSS boxplot without explicit colorScale defaults neutral, never EPSS',
    neutralOpt.series[0].data[0].itemStyle.borderColor === '#4a7fa5' && !/most likely|chance/i.test(neutralTip),
    neutralTip);

// 2. Design priority: Confidence evidence palette differs from severity high red
const confBar = chart.buildStackedBar(
    [['high', 'high', '120'], ['low', 'low', '30']],
    chart.DARK,
    { colorScale: 'confidence' }
);
assert('confidence stackedbar uses blue evidence colour, not severity red',
    confBar.series[0].itemStyle.color === chart.CONFIDENCE_COLOR.high &&
    confBar.series[0].itemStyle.color !== chart.CATEGORY_COLOR.high,
    confBar.series[0].itemStyle.color);
assert('grid CONFIDENCE_COLOR.high differs from severity VALUE_COLOR.high',
    grid.CONFIDENCE_COLOR.high !== grid.VALUE_COLOR.high,
    grid.CONFIDENCE_COLOR.high + ' vs ' + grid.VALUE_COLOR.high);

// A metric is drawn from the existing result and emits the same raw value.
const metric = chart.metricValue;
assert('CVSS boundaries, precision and bounded EPSS meters',
    [3.9,4,7,9].map(n => metric(n, 'cvss').tone).join() === 'good,warning,high,danger' &&
    metric('7','cvss').share === 70 && metric('2.5%','epss').share === 2.5 &&
    metric('unscored','epss').share === null && metric('101%','epss').share === null);
assert('Feed age, textual KEV and neutral counts retain their meanings',
    [7,7.1,30,30.1].map(n => metric(n,'feed').tone).join() === 'good,warning,warning,danger' &&
    metric('none of 2','kev').tone === 'plain' && metric('1 of 2','kev').tone === 'danger' &&
    metric(9000000,'neutral').share === null && metric('','issues').missing);
function renderMetric(rows, click) {
    const view = Object.create(chart.viz);
    view.el = { children: [], classList: { toggle() {} }, appendChild(child) { this.children.push(child); } };
    view.drilldown = ev => view.action = ev;
    const prefix = 'display.visualizations.custom.riskability.riskability_chart.';
    view.updateView({ rows, fields: [{ name: 'n' }] }, {
        [prefix+'chartType']: 'metric', [prefix+'drilldown']: click ? 'enabled' : 'disabled',
        [prefix+'valueLabel']: 'in seven days', [prefix+'metricName']: 'New findings'
    });
    return view;
}
const zero = renderMetric([[0]], true);
const button = zero.el.children[0];
button._listeners.click({});
assert('Zero remains a keyboard button with accessible name and unformatted drilldown value',
    button.tagName === 'BUTTON' && button.getAttribute('aria-label') === 'New findings, 0' &&
    zero.action.data['row.n'] === 0 && zero.action.data['click.value'] === 0);
assert('Missing and read-only metrics cannot trigger searches',
    renderMetric([],true).el.children[0].textContent === 'Unavailable' &&
    renderMetric([[null]],true).el.children[0].tagName === 'STRONG' &&
    renderMetric([['<tag>']],false).el.children[0].textContent === '<tag>');

// 3. Issue 2 & 8: Verified identifiers, KEV Findings vs Advisory links, Host detail links
assert('verified CVE and GHSA pass isVerifiedAdvisory',
    grid.isVerifiedAdvisory('CVE-2024-12345') && grid.isVerifiedAdvisory('GHSA-537c-gmf6-5ccf'));
assert('placeholder and blank fail isVerifiedAdvisory',
    !grid.isVerifiedAdvisory('identifier unavailable') && !grid.isVerifiedAdvisory('') && !grid.isVerifiedAdvisory(null));
const fHref = grid.cveFindingsHref('CVE-2024-12345');
const aHref = grid.cveHref('CVE-2024-12345');
assert('cveFindingsHref sets accepted_tok=hide and scope_tok=all, separate from cveHref',
    fHref.includes('/riskability_findings?') && fHref.includes('form.cve_tok=CVE-2024-12345') &&
    fHref.includes('form.accepted_tok=hide') && fHref.includes('form.scope_tok=all') &&
    aHref.includes('/riskability_cve?form.cve_tok=CVE-2024-12345'),
    fHref + ' | ' + aHref);
const hHref = grid.hostDetailHref('web-01');
assert('hostDetailHref targets riskability_host and filters reserved/multi hostnames',
    hHref.includes('/riskability_host?form.hostname=web-01&form.conf_tok=high') &&
    grid.isSingleHostname('web-01') && !grid.isSingleHostname('__fleet__') &&
    !grid.isSingleHostname('a, b'),
    hHref);

// 4. Issue 14: Accessible chart table button triggers _emitDrilldown with same payload
let emitted = null;
const mockPanel = {
    el: { children: [], appendChild(c) { this.children.push(c); } },
    _emitDrilldown(ct, f, vals) { emitted = { ct, f, vals }; },
    _renderAccessibleTable: chart.viz._renderAccessibleTable,
};
mockPanel._renderAccessibleTable('treemap', [{ name: 'package' }, { name: 'cves' }], [['openssl', '14']], null, true);
const wrap = mockPanel.el.children[1];
const actionBtn = wrap.children[0].children[1].children[0].children[2].children[0];
actionBtn._listeners.click({});
assert('chart accessible table action invokes _emitDrilldown with exact item value',
    emitted && emitted.ct === 'treemap' && emitted.vals[0] === 'openssl',
    JSON.stringify(emitted));

console.log(JSON.stringify(results));
"""
    proc = subprocess.run(
        [node, "-e", script, str(CHART_JS), str(GRID_JS)],
        capture_output=True, text=True
    )
    if proc.returncode != 0:
        check("Node.js behavioral runner succeeded", False, proc.stderr.strip() or proc.stdout.strip())
        return
    for item in json.loads(proc.stdout.strip()):
        check(item["name"], item["ok"], item.get("detail", ""))


def main() -> int:
    for fn in (
        test_xml_wellformed,
        test_issue_2_findings,
        test_issue_8_overview_links,
        test_issue_11_start_and_nav,
        test_issue_13_panel_notes,
        test_issue_14_accessibility,
        test_issue_17_hosts_double_count,
        test_issue_18_exposure_and_host,
        test_issue_19_remediation_boxplot,
        test_issue_20_drilldowns_and_coverage,
        test_issue_21_search_inputs,
        test_design_priorities_palette_and_epss,
        test_js_runtime_behavior,
    ):
        fn()
    print()
    if FAILURES:
        print(f"FAILED ({len(FAILURES)}): " + "; ".join(FAILURES))
        return 1
    print("All dashboard review checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
