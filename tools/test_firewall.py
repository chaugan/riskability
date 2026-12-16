#!/usr/bin/env python3
"""The firewall settings module: what it refuses, and the SPL it writes.

No Splunk here. riskability.firewall is pure so the reduction a site's
firewall index goes through can be checked on any machine, before an
administrator saves it into six macros that every network evidence grade
depends on.
"""
import json
import re
import sys
import types
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "app" / "riskability" / "bin"))

from riskability import firewall  # noqa: E402

FAILURES = []


def check(name, ok, detail=""):
    print("  %s %s%s" % ("ok  " if ok else "FAIL", name, (" " + str(detail)) if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def refuses(config, why):
    try:
        firewall.validate(config)
    except firewall.SettingsError as exc:
        check("refuses %s" % why, True)
        return str(exc)
    check("refuses %s" % why, False, "accepted")
    return ""


def main():
    # --- unconfigured is the honest default -----------------------------------
    d = firewall.validate({})
    check("defaults are not 'configured'", not firewall.configured(d))
    m = firewall.macros(d)
    check("unconfigured edges macro yields nothing", "where 1=0" in m["riskability_fw_edges"])
    check("unconfigured entry macro yields nothing", "where 1=0" in m["riskability_fw_entry_points"])
    check("day macros are plain integers", m["riskability_fw_fresh_days"] == "7"
          and m["riskability_fw_stale_days"] == "2")

    # --- what is refused --------------------------------------------------------
    refuses({"index": "fw", "extra_filter": "src=1 | delete"}, "a pipe in the filter")
    refuses({"index": "fw", "extra_filter": "[search x]"}, "a subsearch in the filter")
    refuses({"index": "fw", "extra_filter": "`macro`"}, "a backtick in the filter")
    refuses({"index": "fw; rm"}, "an index name that is not a name")
    refuses({"index": "fw", "src_field": "src ip"}, "a field name with a space")
    refuses({"index": "fw", "fresh_days": "0"}, "zero days")
    refuses({"index": "fw", "fresh_days": "1", "stale_days": "5"}, "stale beyond fresh")
    refuses({"index": "fw", "entry_points": "not-an-address|x|constant"}, "a bad CIDR")
    refuses({"index": "fw", "entry_points": "10.0.0.0/8|dc|always"}, "an unknown pressure")
    refuses({"index": "fw", "action_allowed": 'allowed" OR 1=1'}, "a quote in the action value")

    # --- what is generated ------------------------------------------------------
    s = firewall.validate({
        "index": "firewall", "sourcetype": "pan:traffic", "extra_filter": "dvc=edge-fw-1",
        "src_field": "src_ip", "dest_field": "dest_ip", "port_field": "dest_port",
        "proto_field": "transport", "action_field": "action", "action_allowed": "allowed",
        "entry_points": "0.0.0.0/0 | internet | constant\n10.9.0.5 | jump host\n# comment\n",
        "fresh_days": "10", "stale_days": "3", "identity_grace_days": "7",
    })
    check("a named index is 'configured'", firewall.configured(s))
    edges = firewall.macros(s)["riskability_fw_edges"]
    for want in ("index=firewall", 'sourcetype="pan:traffic"', 'action="allowed"',
                 "(dvc=edge-fw-1)", "BY src_ip, dest_ip, port, protocol",
                 "fields src_ip, dest_ip, port, protocol, sessions, edge_first_seen, edge_last_seen"):
        check("edges macro carries %s" % want, want in edges)
    check("edges macro is a generating search with no leading pipe",
          edges.startswith("search ") and not edges.startswith("|"))
    check("only permitted flows are counted", "action=" in edges)
    check("denied flows are not edges when no action field is named",
          "action=" not in firewall.edges_definition(dict(s, action_field="")))

    entries = firewall.parse_entries(s["entry_points"])
    check("bare address becomes /32", ("10.9.0.5/32", "jump host", "occasional") in entries)
    check("pressure defaults to the weaker claim", entries[1][2] == "occasional")
    check("comments and blank lines are ignored", len(entries) == 2)
    ep = firewall.macros(s)["riskability_fw_entry_points"]
    check("entry macro sets cidr, name and pressure per row",
          'entry_cidr = "0.0.0.0/0", entry_name = "internet", entry_scan_pressure = "constant"' in ep)
    check("entry macro has no leading pipe", ep.startswith("makeresults"))
    check("entry macro never uses mvappend (invalid with one argument)", "mvappend" not in ep)
    one = firewall.validate({"index": "fw", "entry_points": "10.0.45.0/24"})
    ep1 = firewall.macros(one)["riskability_fw_entry_points"]
    check("a single entry point generates a valid macro",
          ep1.startswith("makeresults | eval entry_cidr = \"10.0.45.0/24\"") and "append" not in ep1)
    check("saved entry text is readable and a blank name stays blank",
          one["entry_points"] == "10.0.45.0/24 |  | occasional", repr(one["entry_points"]))
    check("saved entry text keeps a given name",
          s["entry_points"].splitlines()[0] == "0.0.0.0/0 | internet | constant", repr(s["entry_points"]))
    three = firewall.validate({"index": "fw", "entry_points": "1.1.1.0/24|a|constant\n2.2.2.0/24|b\n3.3.3.0/24"})
    check("three entries append two rows",
          firewall.macros(three)["riskability_fw_entry_points"].count("| append [|") == 2)
    check("days pass through as integers",
          firewall.macros(s)["riskability_fw_fresh_days"] == "10")

    # --- data model mode ----------------------------------------------------------
    refuses({"mode": "tstats"}, "an unknown mode")
    refuses({"mode": "datamodel", "dm_src_field": "src"}, "an unprefixed data model field")
    refuses({"mode": "datamodel", "dm_src_field": 'All_Traffic.src" OR 1=1'}, "a quote in a data model field")
    refuses({"mode": "datamodel", "dm_where": "x | delete"}, "a pipe in the data model where")
    dm = firewall.validate({"mode": "datamodel"})
    check("data model mode with defaults is configured (CIM Network_Traffic)", firewall.configured(dm))
    check("index mode with defaults is still not configured", not firewall.configured(firewall.validate({"mode": "index"})))
    e = firewall.macros(dm)["riskability_fw_edges"]
    for want in ("tstats summariesonly=true", "FROM datamodel=Network_Traffic.All_Traffic",
                 'WHERE All_Traffic.action="allowed"',
                 "BY All_Traffic.src, All_Traffic.dest, All_Traffic.dest_port, All_Traffic.transport",
                 "rename All_Traffic.src AS src_ip", "sum(sessions) AS sessions",
                 "fields src_ip, dest_ip, port, protocol, sessions, edge_first_seen, edge_last_seen"):
        check("tstats macro carries %s" % want, want in e)
    check("tstats macro is a generating search with no leading pipe",
          e.startswith("tstats ") and not e.startswith("|"))
    custom = firewall.validate({"mode": "datamodel", "datamodel": "Site_FW", "dm_object": "Flows",
                                "dm_src_field": "Flows.s", "dm_dest_field": "Flows.d",
                                "dm_port_field": "Flows.p", "dm_proto_field": "Flows.t",
                                "dm_action_field": "", "dm_where": 'Flows.dvc="fw1"'})
    e2 = firewall.macros(custom)["riskability_fw_edges"]
    check("a site model and its fields are used verbatim",
          "FROM datamodel=Site_FW.Flows" in e2 and "BY Flows.s, Flows.d, Flows.p, Flows.t" in e2)
    check("no action term when no action field is named, but the where survives",
          "action" not in e2 and 'WHERE (Flows.dvc="fw1")' in e2)
    check("index settings do not leak into the tstats macro",
          "index=" not in e and "sourcetype" not in e)
    check("the test search works for tstats too",
          firewall.test_search(dm).startswith("| tstats "))

    # --- the preview reads the same reduction and is bounded ----------------------
    pv = firewall.preview_search(s, 100)
    check("preview starts from the same reduction", pv.startswith("| search index=firewall"))
    check("preview is bounded in input rows", "| head %d" % firewall.VALIDATION_MAX_ROWS in pv)
    check("preview is bounded and sorted busiest first", "| sort 100 - sessions" in pv)
    check("preview clamps oversized limit safely",
          "| sort %d - sessions" % firewall.PREVIEW_MAX_LIMIT in firewall.preview_search(s, 9999))
    check("preview clamps non-positive limit safely",
          "| sort 1 - sessions" in firewall.preview_search(s, 0))
    check("preview returns the seven edge columns",
          "table src_ip, dest_ip, port, protocol, sessions, first_seen, last_seen" in pv)
    pv_dm = firewall.preview_search(dm, 50)
    check("preview works for tstats too", pv_dm.startswith("| tstats "))
    check("tstats preview is bounded in input rows",
          "| head %d | rename " % firewall.VALIDATION_MAX_ROWS in pv_dm)

    # --- the test search is bounded and reads the same reduction ------------------
    t = firewall.test_search(s)
    check("test search starts with a pipe and ends in a stats", t.startswith("| search ")
          and "stats count AS edges" in t)
    check("test search bounds input rows for large sites",
          "| head %d | eval " % firewall.VALIDATION_MAX_ROWS in t)
    check("edges_definition itself is never head-capped (for scheduled collection)",
          "| head " not in firewall.edges_definition(s)
          and "| head " not in firewall.edges_definition(dm))

    # --- enterprise scale settings: defaults, validation, macro stability ---------
    check("default collection_mode is snapshot (preserves installations)",
          d["collection_mode"] == "snapshot")
    check("default lookback_days is 30", d["lookback_days"] == "30")
    check("default summary_index is riskability_firewall_summary",
          d["summary_index"] == "riskability_firewall_summary")
    check("default repair_hours is 2", d["repair_hours"] == "2")
    check("macros() still generates the six settings macros",
          set(m.keys()) == {
              "riskability_fw_edges",
              "riskability_fw_entry_points",
              "riskability_fw_fresh_days",
              "riskability_fw_stale_days",
              "riskability_fw_lookback_days",
              "riskability_fw_identity_grace_days",
          })

    for lb in ("1", "3", "7", "14", "30", "60", "90"):
        check("accepts lookback_days=%s" % lb,
              firewall.validate({"lookback_days": lb})["lookback_days"] == lb)
    check("accepts integer lookback_days",
          firewall.validate({"lookback_days": 14})["lookback_days"] == "14")
    for bad_lb in ("0", "-1", "2", "15", "45", "180", "365", "", "30d"):
        refuses({"lookback_days": bad_lb}, "lookback_days=%r" % bad_lb)

    for cm in ("snapshot", "incremental"):
        check("accepts collection_mode=%s" % cm,
              firewall.validate({"collection_mode": cm})["collection_mode"] == cm)
    for bad_cm in ("", "Snapshot", "streaming", "hybrid"):
        refuses({"collection_mode": bad_cm}, "collection_mode=%r" % bad_cm)

    for good_si in ("riskability_firewall_summary", "fw_summary", "fw-summary-01", "0summary"):
        check("accepts summary_index=%s" % good_si,
              firewall.validate({"summary_index": good_si})["summary_index"] == good_si)
    for bad_si in ("", "*", "fw_*", "riskability_*", "Riskability_Summary",
                   "_internal", "_summary", "-summary", "fw.summary",
                   "fw summary", "fw;rm", "my_kvstore_idx", "a" * 81):
        refuses({"summary_index": bad_si}, "summary_index=%r" % bad_si)

    refuses({"mode": "index", "index": "firewall", "collection_mode": "incremental",
             "summary_index": "firewall"},
            "summary_index equal to raw source index in incremental mode")
    refuses({"mode": "index", "index": "riskability_*", "collection_mode": "incremental",
             "summary_index": "riskability_firewall_summary"},
            "summary_index matched by wildcard raw source index in incremental mode")
    inc_ok = firewall.validate({
        "mode": "index", "index": "firewall*", "collection_mode": "incremental",
        "lookback_days": "60", "summary_index": "riskability_firewall_summary",
        "repair_hours": "6",
    })
    check("incremental mode with distinct summary_index validates cleanly",
          inc_ok["collection_mode"] == "incremental" and inc_ok["lookback_days"] == "60"
          and inc_ok["repair_hours"] == "6")
    check("edges_definition(settings) works unchanged in incremental mode",
          firewall.edges_definition(inc_ok).startswith("search index=firewall*"))

    for good_rh, want_rh in ((1, "1"), ("2", "2"), ("02", "2"), (24, "24"), ("48", "48")):
        check("accepts repair_hours=%r" % (good_rh,),
              firewall.validate({"repair_hours": good_rh})["repair_hours"] == want_rh)
    for bad_rh in ("0", "-1", "49", "100", "2.5", "abc", "", "\u00b2"):
        refuses({"repair_hours": bad_rh}, "repair_hours=%r" % bad_rh)

    # --- the shipped stub macros are exactly what an empty config generates -----
    macros = (ROOT / "app" / "riskability" / "default" / "macros.conf").read_text()
    def shipped(name):
        m2 = re.search(r"^\[%s\]\ndefinition = (.*?)^iseval" % re.escape(name), macros, re.S | re.M)
        return " ".join(m2.group(1).replace("\\\n", " ").split()) if m2 else None
    for name in ("riskability_fw_fresh_days", "riskability_fw_stale_days",
                 "riskability_fw_identity_grace_days"):
        check("shipped %s equals the default" % name, shipped(name) == firewall.macros(d)[name],
              "%r vs %r" % (shipped(name), firewall.macros(d)[name]))

    # --- wiring ------------------------------------------------------------------
    conf = (ROOT / "app" / "riskability" / "default").read_text if False else None
    restmap = (ROOT / "app" / "riskability" / "default" / "restmap.conf").read_text()
    web = (ROOT / "app" / "riskability" / "default" / "web.conf").read_text()
    auth = (ROOT / "app" / "riskability" / "default" / "authorize.conf").read_text()
    check("restmap routes /riskability/firewall", "match = /riskability/firewall" in restmap)
    check("web.conf exposes it", "pattern = riskability/firewall" in web)
    check("capability granted to admin and sc_admin",
          auth.count("riskability_firewall_admin = enabled") == 2)
    default_conf = (ROOT / "app" / "riskability" / "default" / "riskability_firewall.conf").read_text()
    check("the default conf exists with the settings stanza", "[settings]" in default_conf)
    for k, v in (("collection_mode", "snapshot"), ("lookback_days", "30"),
                 ("summary_index", "riskability_firewall_summary"), ("repair_hours", "2")):
        check("default conf sets %s = %s" % (k, v),
              re.search(r"^%s\s*=\s*%s\s*$" % (re.escape(k), re.escape(v)), default_conf, re.M) is not None)
    check("the spec documents every field",
          all(("%s =" % k) in (ROOT / "app" / "riskability" / "README" / "riskability_firewall.conf.spec").read_text()
              for k in firewall.FIELDS))

    # --- XML panel notes cover all enterprise-scale trade-offs --------------------
    view_xml = (ROOT / "app" / "riskability" / "default" / "data" / "ui" / "views" / "riskability_firewall.xml").read_text()
    xml_ok = False
    try:
        ET.fromstring(view_xml)
        xml_ok = True
    except ET.ParseError as exc:
        check("riskability_firewall.xml parses as valid XML", False, str(exc))
    if xml_ok:
        check("riskability_firewall.xml parses as valid XML", True)
    lower_xml = view_xml.lower()
    for topic, needle in (
        ("SHC", "shc"),
        ("manual backfill", "manual backfill"),
        ("late events", "late events"),
        ("accelerated coverage", "accelerated coverage"),
        ("credentials", "credentials"),
        ("snapshot budget", "snapshot budget"),
        ("role", "role"),
    ):
        check("panel notes explain %s" % topic,
              "rk-help-note" in view_xml and needle in lower_xml)

    # --- JS and CSS controls ------------------------------------------------------
    fw_js = (ROOT / "app" / "riskability" / "appserver" / "static" / "riskability_firewall.js").read_text()
    for key in ("collection_mode", "lookback_days", "summary_index", "repair_hours"):
        check("UI JS defines control for %s" % key, ('"%s"' % key) in fw_js)
    check("UI JS has no 90d fallback branch", "edges_90d" not in fw_js)
    fw_css = (ROOT / "app" / "riskability" / "appserver" / "static" / "riskability_firewall.css").read_text()
    check("CSS hides [hidden] groups cleanly", ".rk-fw-group[hidden]" in fw_css)

    # --- the Network analysis menu follows the settings ---------------------------
    meta = (ROOT / "app" / "riskability" / "metadata" / "default.meta").read_text()
    for view in ("riskability_netevidence", "riskability_routes"):
        check("%s ships admin-only, to be opened by the settings" % view,
              re.search(r"\[views/%s\]\s*\naccess = read : \[ admin, sc_admin \]" % view, meta) is not None)
    handler = (ROOT / "app" / "riskability" / "bin" / "riskability_firewall_rest.py").read_text()
    mirror = handler.split("def _mirror_configured", 1)[1].split("def _get", 1)[0]
    check("the ACL write uses an absolute path and sends the fields as the body",
          '"/servicesNS/nobody/riskability/data/ui/views/%s/acl"' in mirror and 'body={"perms.read"' in mirror
          and '"sharing": "app"' in mirror)
    check("save mirrors configured() into the ACLs",
          "self._mirror_configured(service, firewall.configured(clean))" in handler.split("def _set", 1)[1].split("def _test", 1)[0])
    check("admin reads only report stale ACLs",
          "view_sync_pending" in handler and "_mirror_configured(" not in handler.split("def _get", 1)[1].split("def _set", 1)[0])
    check("REST handler never runs a -90d fallback", '"-90d"' not in handler and "edges_90d" not in handler)
    check("REST handler never edits savedsearches", "savedsearches" not in handler)

    # --- offline REST handler round-trip tests (mocked splunkd, no network) -------
    _test_rest_handler_offline()

    print()
    if FAILURES:
        print("FAILED (%d): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("All checks passed.")
    return 0


def _test_rest_handler_offline():
    # Stub Splunk's persistconn base class so the REST handler can be exercised
    # completely offline without Splunk or any network calls.
    if "splunk" not in sys.modules:
        sp = types.ModuleType("splunk")
        pc = types.ModuleType("splunk.persistconn")
        app_mod = types.ModuleType("splunk.persistconn.application")

        class _StubBase:
            def __init__(self, *args, **kwargs):
                pass

        app_mod.PersistentServerConnectionApplication = _StubBase
        sys.modules["splunk"] = sp
        sys.modules["splunk.persistconn"] = pc
        sys.modules["splunk.persistconn.application"] = app_mod

    import riskability_firewall_rest as rest_mod  # noqa: E402

    class _Stanza:
        def __init__(self, content):
            self.content = dict(content)

        def update(self, **kwargs):
            self.content.update(kwargs)

    class _Job:
        def __init__(self, rows):
            self._rows = rows

        def results(self, **kwargs):
            payload = json.dumps({"results": self._rows}).encode("utf-8")
            import io
            return io.BytesIO(payload)

    class _Jobs:
        def __init__(self, rows=None):
            self.calls = []
            self._rows = rows or []

        def create(self, query, **kwargs):
            self.calls.append((query, kwargs))
            return _Job(self._rows)

    class _Resp:
        def __init__(self, obj):
            import io
            self.body = io.BytesIO(json.dumps(obj).encode("utf-8"))

    class _Service:
        def __init__(self, settings_content, job_rows=None):
            self.confs = {
                "riskability_firewall": {"settings": _Stanza(settings_content)},
                "macros": {k: _Stanza({"definition": v})
                           for k, v in firewall.macros(firewall.defaults()).items()},
            }
            self.jobs = _Jobs(job_rows)
            self.acl_posts = []

        def get(self, path, **kwargs):
            return _Resp({"entry": [{"acl": {"perms": {"read": ["admin", "sc_admin"]}}}]})

        def post(self, path, **kwargs):
            self.acl_posts.append((path, kwargs))
            return _Resp({})

    h = rest_mod.FirewallHandler()

    # 1. GET on an existing installation stanza without the 4 new keys gets clean defaults.
    svc_old = _Service({"mode": "index", "index": "fw_prod", "action_field": None})
    r_get = h._get(svc_old)
    body_get = json.loads(r_get["payload"])
    check("REST GET returns 200 on legacy conf without new keys", r_get["status"] == 200)
    check("REST GET fills default scale settings cleanly",
          body_get["config"]["collection_mode"] == "snapshot"
          and body_get["config"]["lookback_days"] == "30"
          and body_get["config"]["summary_index"] == "riskability_firewall_summary"
          and body_get["config"]["repair_hours"] == "2"
          and body_get["config"]["action_field"] == "")
    check("REST GET reports only the six macros", len(body_get["macros"]) == 6)

    # 2. POST set saves clean incremental settings and updates only the six macros.
    svc_set = _Service(firewall.defaults())
    r_set = h._set(svc_set, {
        "mode": "datamodel",
        "collection_mode": "incremental",
        "lookback_days": 90,
        "summary_index": "fw_edge_summary",
        "repair_hours": "06",
        "fresh_days": "14",
        "stale_days": "3",
    })
    body_set = json.loads(r_set["payload"])
    saved = svc_set.confs["riskability_firewall"]["settings"].content
    check("REST SET saves validated incremental settings",
          r_set["status"] == 200
          and saved["collection_mode"] == "incremental"
          and saved["lookback_days"] == "90"
          and saved["summary_index"] == "fw_edge_summary"
          and saved["repair_hours"] == "6"
          and body_set["configured"] is True
          and all(body_set["macros"].values()))
    check("REST SET writes only the six settings macros",
          len(svc_set.confs["macros"]) == 6)

    # 3. POST test runs exactly ONE bounded 24h job even when 0 edges found (no 90d fallback).
    svc_test = _Service(firewall.defaults(), job_rows=[{"edges": "0", "sources": "0", "destinations": "0"}])
    r_test = h._test(svc_test, {"mode": "index", "index": "fw", "stale_days": "30", "fresh_days": "60"})
    body_test = json.loads(r_test["payload"])
    check("REST TEST with 0 edges runs exactly one search (no 90d fallback)",
          r_test["status"] == 200 and len(svc_test.jobs.calls) == 1)
    q_test, kw_test = svc_test.jobs.calls[0]
    check("REST TEST uses bounded -24h window and max_time cap",
          kw_test.get("earliest_time") == "-24h"
          and kw_test.get("max_time") == firewall.VALIDATION_MAX_TIME
          and kw_test.get("auto_cancel") == firewall.VALIDATION_MAX_TIME * 2
          and ("| head %d" % firewall.VALIDATION_MAX_ROWS) in q_test)
    check("REST TEST response has no edges_90d and marks bounded=True",
          "edges_90d" not in body_test and body_test.get("bounded") is True
          and body_test.get("window_hours") == 24 and body_test.get("window_days") == 1)

    # 4. POST preview clamps limit safely and uses bounded -24h + max_time.
    svc_pv = _Service(firewall.defaults(), job_rows=[
        {"src_ip": "1.2.3.4", "dest_ip": "10.0.0.5", "port": "443", "protocol": "tcp",
         "sessions": "12", "first_seen": "2026-12-15 10:00", "last_seen": "2026-12-16 06:00"}
    ])
    r_pv = h._preview(svc_pv, {"mode": "datamodel", "stale_days": "30", "fresh_days": "60"}, 5000)
    body_pv = json.loads(r_pv["payload"])
    q_pv, kw_pv = svc_pv.jobs.calls[0]
    check("REST PREVIEW clamps oversized limit to PREVIEW_MAX_LIMIT",
          r_pv["status"] == 200 and body_pv["limit"] == firewall.PREVIEW_MAX_LIMIT
          and kw_pv.get("max_count") == firewall.PREVIEW_MAX_LIMIT
          and ("| sort %d - sessions" % firewall.PREVIEW_MAX_LIMIT) in q_pv)
    check("REST PREVIEW uses bounded -24h window, row cap, and max_time",
          kw_pv.get("earliest_time") == "-24h"
          and kw_pv.get("max_time") == firewall.VALIDATION_MAX_TIME
          and ("| head %d" % firewall.VALIDATION_MAX_ROWS) in q_pv
          and body_pv.get("bounded") is True
          and body_pv.get("returned") == 1)

    # 5. Invalid config via handle() returns HTTP 400 without touching conf.
    svc_bad = _Service(firewall.defaults())
    h._service = lambda _req: svc_bad
    r_bad = h.handle(json.dumps({
        "method": "POST",
        "payload": json.dumps({"action": "set", "config": {
            "mode": "index", "index": "fw", "collection_mode": "incremental",
            "summary_index": "fw_*"
        }})
    }))
    check("REST handle() returns 400 on invalid summary_index wildcard",
          r_bad["status"] == 400 and "summary_index" in json.loads(r_bad["payload"])["error"])


if __name__ == "__main__":
    sys.exit(main())
