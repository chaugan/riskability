#!/usr/bin/env python3
"""Local tests for review issues 4, 9, 14 and 22 on the AI surface.

    python3 tools/test_ai_review.py

Runs completely offline with no live Splunk instance and no live model server:
- Issue 9: async/pollable/KV-deduplicated explain endpoint, mid-call verdict
  change (stale), unsaved write failure, timeout/endpoint classification,
  egress policy and client-side HTML/malformed/retry/preservation handling.
- Issue 4: 7-day freshness boundary (days 6, 7, 8), valid/expired/pending
  counters, latest successful model analysis distinct from expansion and
  deterministic T0 runs, and riskability_aicurrent highest-scoring finding
  per CVE merged with cached verdict metadata.
- Issue 22: AI overview single-chart lifecycle, single resize listener across
  paging/sorting/filtering, persistent filter input, and dispose on teardown.
- Issue 14: keyboard and screen-reader support across chart alternative table
  and stem buttons, sortable header buttons with aria-sort, connected filter
  label, live status regions, aria-pressed/aria-expanded, and CSS focus styles.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import threading
import time
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
BIN_DIR = ROOT / "app" / "riskability" / "bin"
STATIC_DIR = ROOT / "app" / "riskability" / "appserver" / "static"

sys.path.insert(0, str(BIN_DIR))

FAILURES = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print("  ok   %s" % name)
    else:
        FAILURES.append(name)
        print("  FAIL %s %s" % (name, detail))


# ---------------------------------------------------------------------------
# Lightweight Splunk / KV Store test doubles (thread-safe)
# ---------------------------------------------------------------------------

def _install_splunk_stubs() -> None:
    if "splunk" not in sys.modules:
        splunk_mod = types.ModuleType("splunk")
        persistconn = types.ModuleType("splunk.persistconn")
        app_mod = types.ModuleType("splunk.persistconn.application")

        class PersistentServerConnectionApplication:
            def __init__(self, *args, **kwargs):
                pass

        app_mod.PersistentServerConnectionApplication = PersistentServerConnectionApplication
        persistconn.application = app_mod
        splunk_mod.persistconn = persistconn
        sys.modules["splunk"] = splunk_mod
        sys.modules["splunk.persistconn"] = persistconn
        sys.modules["splunk.persistconn.application"] = app_mod


class FakeHTTPError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__("HTTP %s: %s" % (status, message))
        self.status = status


class FakeKVData:
    def __init__(self, name: str, initial=None, fail_batch_save: bool = False):
        self.name = name
        self._lock = threading.Lock()
        self._rows: dict[str, dict] = {}
        self.fail_batch_save = fail_batch_save
        for idx, row in enumerate(initial or []):
            doc = copy.deepcopy(row)
            key = str(doc.get("_key") or ("auto-%d" % idx))
            doc["_key"] = key
            self._rows[key] = doc

    def _matches(self, doc: dict, spec: dict) -> bool:
        for k, v in spec.items():
            actual = doc.get(k)
            if isinstance(v, dict) and "$in" in v:
                if actual not in v["$in"]:
                    return False
            elif actual != v:
                return False
        return True

    def query(self, **kwargs):
        raw = kwargs.get("query")
        spec = json.loads(raw) if isinstance(raw, str) else (raw or {})
        with self._lock:
            return [copy.deepcopy(d) for d in self._rows.values()
                    if self._matches(d, spec)]

    def insert(self, data):
        doc = json.loads(data) if isinstance(data, str) else copy.deepcopy(data)
        key = str(doc.get("_key") or "")
        if not key:
            key = "gen-%d" % (len(self._rows) + 1)
            doc["_key"] = key
        with self._lock:
            if key in self._rows:
                raise FakeHTTPError(409, "document with _key %s already exists" % key)
            self._rows[key] = copy.deepcopy(doc)
        return {"_key": key}

    def batch_save(self, *docs):
        if self.fail_batch_save:
            raise PermissionError("write denied for collection %s" % self.name)
        with self._lock:
            for item in docs:
                doc = copy.deepcopy(item)
                key = str(doc.get("_key") or "")
                if not key:
                    key = "gen-%d" % (len(self._rows) + 1)
                    doc["_key"] = key
                self._rows[key] = doc
        return [d.get("_key") for d in docs]

    def delete_by_id(self, key: str):
        with self._lock:
            if key not in self._rows:
                raise FakeHTTPError(404, "not found")
            del self._rows[key]


class FakeKVCollection:
    def __init__(self, data: FakeKVData):
        self.data = data


class FakeKVStore:
    def __init__(self, collections: dict[str, FakeKVData]):
        self._cols = {k: FakeKVCollection(v) for k, v in collections.items()}

    def __getitem__(self, name: str):
        if name not in self._cols:
            raise KeyError("collection %s not found" % name)
        return self._cols[name]


class FakeStanza:
    def __init__(self, content: dict):
        self.content = dict(content)


class FakeService:
    def __init__(self, collections: dict[str, FakeKVData],
                 ai_conf: dict | None = None,
                 secret: str = "test-secret",
                 caps: list[str] | None = None):
        self.kvstore = FakeKVStore(collections)
        self.confs = {
            "riskability_ai": {
                "connection": FakeStanza(ai_conf or {
                    "enabled": "1",
                    "endpoint_url": "https://secret-gpu.internal:8443",
                    "auth_type": "bearer",
                    "username": "",
                    "model": "foundation-sec-8b",
                    "verify_tls": "1",
                    "request_timeout": "60",
                })
            }
        }
        self._caps = ["search", "riskability_ai_explain"] if caps is None else caps
        self.storage_passwords = [
            FakeStanza({
                "realm": "riskability",
                "username": "riskability_ai",
                "clear_password": secret,
            })
        ]

    def get(self, path, **kwargs):
        if path.endswith("current-context"):
            content = {"capabilities": self._caps}
        else:
            content = {"isFree": False}
        blob = json.dumps({"entry": [{"content": content}]}).encode("utf-8")
        return types.SimpleNamespace(body=types.SimpleNamespace(read=lambda: blob))


# ---------------------------------------------------------------------------
# Issue 9: Async, pollable, KV-deduplicated explain endpoint tests
# ---------------------------------------------------------------------------

def test_explain_async_and_dedupe():
    print("issue 9 (explain REST async, dedupe, stale, errors, policy):")
    _install_splunk_stubs()
    import riskability_ai_explain_rest as explain_mod
    from riskability import ai_config

    orig_explain = ai_config.explain_finding

    class TestExplainHandler(explain_mod.AIExplainHandler):
        INLINE_WAIT_SECONDS = 0.05

        def __init__(self, service):
            super().__init__()
            self._fake_service = service

        def _system_service(self, request):
            return self._fake_service

    def post(handler, payload: dict, method: str = "POST"):
        req = {
            "method": method,
            "system_authtoken": "sys-tok",
            "session": {"authtoken": "user-tok"},
            "payload": json.dumps(payload),
        }
        res = handler.handle(json.dumps(req))
        return res["status"], json.loads(res["payload"])

    try:
        # 1. Method / validation / egress policy checks
        verdicts_kv = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-3094",
                "cve_id": "CVE-2024-3094",
                "sig": "sig-1",
                "priority_tier": "P0",
                "priority_score": 95,
                "rationale": "cached rationale",
                "explanation": "Already cached answer.",
                "explanation_sig": "sig-1",
                "explained_at": 1700000000,
            }
        ])
        jobs_kv = FakeKVData("riskability_explain_jobs")
        svc = FakeService({
            "riskability_aiverdicts": verdicts_kv,
            "riskability_explain_jobs": jobs_kv,
        })
        h = TestExplainHandler(svc)

        calls = []

        def stub_never_called(*args, **kwargs):
            calls.append(args)
            return {"ok": True, "text": "unexpected", "latency_ms": 10}

        ai_config.explain_finding = stub_never_called

        st, body = post(h, {"cve_id": "CVE-2024-3094"}, method="GET")
        check("GET rejected with 405", st == 405, str((st, body)))

        st, body = post(h, {"cve_id": "not-a-cve"})
        check("invalid CVE rejected with 400", st == 400, str((st, body)))

        st, body = post(h, {"action": "status", "job_id": "bad"})
        check("invalid job_id rejected with 400", st == 400, str((st, body)))

        st, body = post(h, {"cve_id": "CVE-2024-9999"})
        check("unanalysed CVE rejected with 404 (no egress)", st == 404 and len(calls) == 0,
              str((st, body)))

        st, body = post(h, {"cve_id": "CVE-2024-3094"})
        check("cache hit returns 200 immediately without model call",
              st == 200 and body.get("cached") is True and body.get("stored") is True
              and body.get("stale") is False and body.get("status") == "done"
              and len(calls) == 0,
              str((st, body)))

        # Disabled AI blocks both start and poll
        off_svc = FakeService(
            {"riskability_aiverdicts": verdicts_kv, "riskability_explain_jobs": jobs_kv},
            ai_conf={"enabled": "0", "endpoint_url": "https://secret-gpu.internal:8443",
                     "auth_type": "none", "username": "", "model": "m",
                     "verify_tls": "1", "request_timeout": "60"},
        )
        h_off = TestExplainHandler(off_svc)
        st, body = post(h_off, {"cve_id": "CVE-2024-3094"})
        check("disabled AI blocks explain with 409", st == 409 and body.get("error_kind") == "disabled")
        fake_jid = "a" * 32 + "-" + "b" * 12
        st, body = post(h_off, {"action": "status", "job_id": fake_jid})
        check("disabled AI blocks poll with 409", st == 409 and body.get("error_kind") == "disabled")

        # 2. Slow async request + cross-handler KV deduplication + cross-handler polling
        verdicts_kv2 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5001",
                "cve_id": "CVE-2024-5001",
                "sig": "sig-alpha",
                "priority_tier": "P1",
                "priority_score": 78,
                "rationale": "needs deep explanation",
            }
        ])
        jobs_kv2 = FakeKVData("riskability_explain_jobs")
        svc2 = FakeService({
            "riskability_aiverdicts": verdicts_kv2,
            "riskability_explain_jobs": jobs_kv2,
        })
        handler_a = TestExplainHandler(svc2)
        handler_b = TestExplainHandler(svc2)  # distinct handler instance!

        gate = threading.Event()
        entered = threading.Event()
        model_calls = []

        def slow_model(*args, **kwargs):
            model_calls.append(1)
            entered.set()
            gate.wait(timeout=5)
            return {"ok": True, "text": "**What the evidence establishes**\n\nAsync prose.", "latency_ms": 234}

        ai_config.explain_finding = slow_model

        st1, body1 = post(handler_a, {"cve_id": "CVE-2024-5001"})
        entered.wait(timeout=2)
        check("slow explain returns 202 running with job_id",
              st1 == 202 and body1.get("status") == "running" and bool(body1.get("job_id"))
              and body1.get("deduplicated") is False,
              str((st1, body1)))

        # Second distinct handler instance requests same CVE+sig while running
        st2, body2 = post(handler_b, {"cve_id": "CVE-2024-5001"})
        check("second handler deduplicates via KV and shares job_id",
              st2 == 202 and body2.get("status") == "running"
              and body2.get("job_id") == body1.get("job_id")
              and body2.get("deduplicated") is True
              and len(model_calls) == 1,
              str((st2, body2, len(model_calls))))

        # Poll from handler_b while still running
        stp, bodyp = post(handler_b, {"action": "status", "job_id": body1["job_id"]})
        check("polling while running returns 202 running",
              stp == 202 and bodyp.get("status") == "running",
              str((stp, bodyp)))

        # Finish model call and poll from handler_b
        gate.set()
        done_body = None
        for _ in range(40):
            stp, bodyp = post(handler_b, {"action": "status", "job_id": body1["job_id"]})
            if stp == 200 and bodyp.get("status") == "done":
                done_body = bodyp
                break
            time.sleep(0.02)
        check("cross-handler poll observes completion and caches verdict",
              done_body is not None and done_body.get("stored") is True
              and done_body.get("stale") is False
              and "Async prose." in done_body.get("explanation", "")
              and len(model_calls) == 1,
              str(done_body))
        saved_row = verdicts_kv2.query(query={"cve_id": "CVE-2024-5001"})[0]
        check("verdict KV row updated with explanation and sig",
              saved_row.get("explanation_sig") == "sig-alpha"
              and "Async prose." in saved_row.get("explanation", ""))

        # 3. Mid-call verdict signature change -> stale=True, stored=False, verdict untouched
        verdicts_kv3 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5002",
                "cve_id": "CVE-2024-5002",
                "sig": "sig-old",
                "priority_tier": "P2",
                "priority_score": 55,
                "rationale": "old rationale",
            }
        ])
        jobs_kv3 = FakeKVData("riskability_explain_jobs")
        svc3 = FakeService({
            "riskability_aiverdicts": verdicts_kv3,
            "riskability_explain_jobs": jobs_kv3,
        })
        h3 = TestExplainHandler(svc3)
        gate3 = threading.Event()
        entered3 = threading.Event()

        def slow_stale(*args, **kwargs):
            entered3.set()
            gate3.wait(timeout=5)
            return {"ok": True, "text": "Explanation for old inputs.", "latency_ms": 111}

        ai_config.explain_finding = slow_stale
        st3, body3 = post(h3, {"cve_id": "CVE-2024-5002"})
        entered3.wait(timeout=2)
        # Scheduled pipeline upgrades the verdict mid-call
        verdicts_kv3.batch_save({
            "_key": "CVE-2024-5002",
            "cve_id": "CVE-2024-5002",
            "sig": "sig-new",
            "priority_tier": "P0",
            "priority_score": 95,
            "rationale": "upgraded to KEV",
        })
        gate3.set()
        stale_res = None
        for _ in range(40):
            stp, bodyp = post(h3, {"action": "status", "job_id": body3["job_id"]})
            if stp == 200 and bodyp.get("status") == "done":
                stale_res = bodyp
                break
            time.sleep(0.02)
        cur_row = verdicts_kv3.query(query={"cve_id": "CVE-2024-5002"})[0]
        check("mid-call verdict change returns stale=True stored=False and never reverts tier",
              stale_res is not None and stale_res.get("stale") is True
              and stale_res.get("stored") is False
              and cur_row.get("priority_tier") == "P0"
              and "explanation" not in cur_row,
              str((stale_res, cur_row)))

        # 4. Model timeout classification without leaking endpoint URL
        verdicts_kv4 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5003",
                "cve_id": "CVE-2024-5003",
                "sig": "sig-timeout",
                "priority_tier": "P1",
                "priority_score": 70,
            }
        ])
        jobs_kv4 = FakeKVData("riskability_explain_jobs")
        svc4 = FakeService({
            "riskability_aiverdicts": verdicts_kv4,
            "riskability_explain_jobs": jobs_kv4,
        })
        h4 = TestExplainHandler(svc4)

        def timeout_model(*args, **kwargs):
            time.sleep(0.08)
            return {
                "ok": False,
                "latency_ms": 60000,
                "error": "no answer from https://secret-gpu.internal:8443/v1/chat/completions within 60 seconds.",
            }

        ai_config.explain_finding = timeout_model
        st4, body4 = post(h4, {"cve_id": "CVE-2024-5003"})
        fail_res = None
        for _ in range(40):
            stp, bodyp = post(h4, {"action": "status", "job_id": body4["job_id"]})
            if stp == 200 and bodyp.get("status") == "failed":
                fail_res = bodyp
                break
            time.sleep(0.02)
        check("timeout classified as error_kind=timeout with no URL leak",
              fail_res is not None and fail_res.get("error_kind") == "timeout"
              and "secret-gpu.internal" not in fail_res.get("error", ""),
              str(fail_res))

        # 5. Unsaved verdict cache write failure (stored=False, stale=False)
        verdicts_kv5 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5004",
                "cve_id": "CVE-2024-5004",
                "sig": "sig-ro",
                "priority_tier": "P1",
                "priority_score": 71,
            }
        ], fail_batch_save=True)
        jobs_kv5 = FakeKVData("riskability_explain_jobs")
        svc5 = FakeService({
            "riskability_aiverdicts": verdicts_kv5,
            "riskability_explain_jobs": jobs_kv5,
        })
        h5 = TestExplainHandler(svc5)
        h5.INLINE_WAIT_SECONDS = 2.0
        ai_config.explain_finding = lambda *a, **kw: {"ok": True, "text": "Good prose.", "latency_ms": 5}
        st5, body5 = post(h5, {"cve_id": "CVE-2024-5004"})
        check("cache write denial reports stored=False stale=False",
              st5 == 200 and body5.get("status") == "done"
              and body5.get("stored") is False and body5.get("stale") is False
              and body5.get("explanation") == "Good prose.",
              str((st5, body5)))

        # 6. Abandoned/expired running job is marked timeout on poll and reclaimable
        verdicts_kv6 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5005",
                "cve_id": "CVE-2024-5005",
                "sig": "sig-abandoned",
                "priority_tier": "P2",
                "priority_score": 50,
            }
        ])
        dkey = explain_mod._dedupe_key("CVE-2024-5005", "sig-abandoned")
        abandoned_jid = "%s-%s" % (dkey, "111111111111")
        jobs_kv6 = FakeKVData("riskability_explain_jobs", [
            {
                "_key": dkey,
                "job_id": abandoned_jid,
                "cve_id": "CVE-2024-5005",
                "sig": "sig-abandoned",
                "status": "running",
                "started_at": int(time.time()) - 500,
                "updated_at": int(time.time()) - 500,
                "expires_at": int(time.time()) - 10,
            }
        ])
        svc6 = FakeService({
            "riskability_aiverdicts": verdicts_kv6,
            "riskability_explain_jobs": jobs_kv6,
        })
        h6 = TestExplainHandler(svc6)
        h6.INLINE_WAIT_SECONDS = 2.0
        stp, bodyp = post(h6, {"action": "status", "job_id": abandoned_jid})
        check("expired running job reports timeout on poll",
              stp == 200 and bodyp.get("status") == "failed" and bodyp.get("error_kind") == "timeout",
              str((stp, bodyp)))
        st6, body6 = post(h6, {"cve_id": "CVE-2024-5005"})
        check("expired job is reclaimed by a new explain request",
              st6 == 200 and body6.get("status") == "done" and body6.get("stored") is True,
              str((st6, body6)))

        # 7. Graceful fallback if riskability_explain_jobs collection is missing
        verdicts_kv7 = FakeKVData("riskability_aiverdicts", [
            {
                "_key": "CVE-2024-5006",
                "cve_id": "CVE-2024-5006",
                "sig": "sig-nocoll",
                "priority_tier": "P2",
                "priority_score": 52,
            }
        ])
        svc7 = FakeService({"riskability_aiverdicts": verdicts_kv7})
        h7 = TestExplainHandler(svc7)
        h7.INLINE_WAIT_SECONDS = 2.0
        st7, body7 = post(h7, {"cve_id": "CVE-2024-5006"})
        check("missing riskability_explain_jobs falls back cleanly without 500",
              st7 == 200 and body7.get("status") == "done" and body7.get("stored") is True,
              str((st7, body7)))
    finally:
        ai_config.explain_finding = orig_explain


# ---------------------------------------------------------------------------
# Issue 4 & riskability_aicurrent: Status endpoint tests
# ---------------------------------------------------------------------------

def test_status_freshness_and_current_merge():
    print("issue 4 & current merge (status REST freshness, timestamps, aicurrent):")
    _install_splunk_stubs()
    import riskability_ai_status_rest as status_mod

    now = 1_765_000_000
    day = 86400

    # 1. Days 6, 7, 8 freshness + valid/expired/pending counters
    state_kv = FakeKVData("riskability_aistate", [
        {
            "_key": "overview",
            "computed_at": now - 120,
            "latest_at": now - 120,
            "open_cves": 10,
            "cves": 2,
            "findings": 15,
            "assets": 4,
            "sea_0": 6, "sea_1": 2, "sea_2": 1, "sea_3": 1, "sea_4": 0,
            "run_id": "EXP-1",
        }
    ])
    verdicts_kv = FakeKVData("riskability_aiverdicts", [
        {
            "_key": "CVE-2024-0006", "cve_id": "CVE-2024-0006", "sig": "s6",
            "priority_tier": "P1", "priority_score": 72, "analysis_source": "T2",
            "analysed_at": now - 6 * day, "title": "Day 6 advisory",
            "rationale": "fresh at day 6", "grounding": [],
        },
        {
            "_key": "CVE-2024-0007", "cve_id": "CVE-2024-0007", "sig": "s7",
            "priority_tier": "P2", "priority_score": 55, "analysis_source": "T2",
            "analysed_at": now - 7 * day, "title": "Day 7 boundary advisory",
            "rationale": "at 7d boundary", "grounding": ["exposure_prose"],
        },
        {
            "_key": "CVE-2024-0008", "cve_id": "CVE-2024-0008", "sig": "s8",
            "priority_tier": "P0", "priority_score": 90, "analysis_source": "T2",
            "analysed_at": now - 8 * day, "title": "Day 8 expired advisory",
            "rationale": "expired at day 8", "grounding": ["kev_overclaim"],
        },
    ])
    # No riskability_aicurrent yet -> fallback to fresh verdicts
    svc = FakeService({
        "riskability_aistate": state_kv,
        "riskability_aiverdicts": verdicts_kv,
    })
    ov = status_mod._overview_from_kv(svc, now=now)
    cves_returned = [r["cve_id"] for r in ov["results"]]
    check("day 6 and exact day 7 valid; day 8 expired and excluded",
          cves_returned == ["CVE-2024-0006", "CVE-2024-0007"]
          and ov["valid_cves"] == 2 and ov["expired_cves"] == 1
          and ov["pending_cves"] == 7 and ov["open_cves"] == 10,
          str((cves_returned, ov["valid_cves"], ov["expired_cves"], ov["pending_cves"])))
    check("expired P0 does not inflate active p0 count",
          ov["p0"] == 0 and ov["p1"] == 1 and ov["tier_counts"]["P0"] == 0,
          str(ov["tier_counts"]))
    check("grounding quality counts valid verdicts only",
          ov["grounding_checked"] == 2 and ov["grounding_flagged"] == 1,
          str((ov["grounding_checked"], ov["grounding_flagged"])))
    check("last_analysis_at distinct from last_expansion_at",
          ov["last_analysis_at"] == now - 6 * day
          and ov["last_expansion_at"] == now - 120
          and ov["computed_at"] == now - 120,
          str((ov["last_analysis_at"], ov["last_expansion_at"])))

    # 2. Run where ONLY deterministic T0 rows succeed + expired model verdict
    t0_state_kv = FakeKVData("riskability_aistate", [
        {
            "_key": "overview",
            "computed_at": now - 60,
            "latest_at": now - 60,  # expansion timestamp advanced from T0 row!
            "open_cves": 5,
            "cves": 1,
        }
    ])
    t0_verdicts_kv = FakeKVData("riskability_aiverdicts", [
        {
            "_key": "CVE-2024-1001", "cve_id": "CVE-2024-1001", "sig": "s1",
            "priority_tier": "P1", "priority_score": 70, "analysis_source": "T2",
            "analysed_at": now - 8 * day, "title": "Old model verdict",
        }
    ])
    t0_current_kv = FakeKVData("riskability_aicurrent", [
        {
            "_key": "fk-t0", "cve_id": "CVE-2024-1002", "exposure_zone": "internet-facing",
            "asset_id": "web-01", "finding_key": "fk-t0", "package": "nginx",
            "priority_score": 95, "priority_tier": "P0",
            "analysis_source": "T0", "analysed_at": now - 60,
        }
    ])
    svc_t0 = FakeService({
        "riskability_aistate": t0_state_kv,
        "riskability_aiverdicts": t0_verdicts_kv,
        "riskability_aicurrent": t0_current_kv,
    })
    ov_t0 = status_mod._overview_from_kv(svc_t0, now=now)
    check("deterministic T0 run advances expansion but NOT last_analysis_at",
          ov_t0["last_expansion_at"] == now - 60
          and ov_t0["last_analysis_at"] == now - 8 * day,
          str((ov_t0["last_expansion_at"], ov_t0["last_analysis_at"])))
    check("T0-only active result counted alongside expired model verdict and pending",
          ov_t0["valid_cves"] == 1 and ov_t0["expired_cves"] == 1
          and ov_t0["pending_cves"] == 3
          and len(ov_t0["results"]) == 1
          and ov_t0["results"][0]["cve_id"] == "CVE-2024-1002"
          and ov_t0["results"][0]["has_verdict"] is False,
          str((ov_t0["valid_cves"], ov_t0["expired_cves"], ov_t0["pending_cves"], ov_t0["results"])))

    # 3. riskability_aicurrent highest-scoring finding per CVE + cache preservation + order independence
    current_rows = [
        {
            "_key": "f1", "cve_id": "CVE-2024-2001", "exposure_zone": "isolated",
            "asset_id": "host-c", "finding_key": "fk-c", "package": "libssl-old",
            "priority_score": 38, "priority_tier": "P3",
            "analysis_source": "T2", "analysed_at": now - 2 * day,
        },
        {
            "_key": "f2", "cve_id": "CVE-2024-2001", "exposure_zone": "internet-facing",
            "asset_id": "host-b", "finding_key": "fk-b", "package": "openssl-server",
            "priority_score": 89, "priority_tier": "P0",
            "analysis_source": "T2", "analysed_at": now - 2 * day,
        },
        {
            "_key": "f3", "cve_id": "CVE-2024-2001", "exposure_zone": "internet-facing",
            "asset_id": "host-a", "finding_key": "fk-a", "package": "openssl-edge",
            "priority_score": 89, "priority_tier": "P0",
            "analysis_source": "T2", "analysed_at": now - 2 * day,
        },
    ]
    cached_verdict = {
        "_key": "CVE-2024-2001", "cve_id": "CVE-2024-2001", "sig": "sig-2001",
        "priority_tier": "P2", "priority_score": 58, "confidence": 0.85,
        "rationale": "Preserved model rationale.",
        "recommended_action": "patch-now",
        "recommended_mitigations": ["Upgrade package", "Restrict port 443"],
        "attck_techniques": ["T1190", "T1059"],
        "exploitability_signal": "active-exploit",
        "analysis_source": "T2", "analysed_at": now - 2 * day,
        "title": "Preserved CVE Advisory Title",
        "package": "openssl", "vendor": "OpenSSL Project",
        "installed_version": "3.0.2", "severity": "Critical",
        "epss": "0.62", "kev": "true", "exposure_zone": "internal",
        "cwe_id": "CWE-787", "grounding": [],
        "explanation": "Saved deep explanation.",
        "explanation_sig": "sig-2001", "explained_at": now - 3600,
    }

    def run_merge(rows):
        s = FakeService({
            "riskability_aistate": FakeKVData("riskability_aistate", [
                {"_key": "overview", "computed_at": now - 30, "open_cves": 4, "cves": 1}
            ]),
            "riskability_aiverdicts": FakeKVData("riskability_aiverdicts", [cached_verdict]),
            "riskability_aicurrent": FakeKVData("riskability_aicurrent", rows),
        })
        return status_mod._overview_from_kv(s, now=now)

    ov_fwd = run_merge(current_rows)
    ov_rev = run_merge(list(reversed(current_rows)))
    r_fwd = ov_fwd["results"][0]
    r_rev = ov_rev["results"][0]
    check("highest-scoring finding wins deterministically regardless of input order",
          r_fwd == r_rev
          and r_fwd["priority_score"] == 89 and r_fwd["priority_tier"] == "P0"
          and r_fwd["asset_id"] == "host-a" and r_fwd["finding_key"] == "fk-a"
          and r_fwd["package"] == "openssl-edge"
          and r_fwd["exposure_zone"] == "internet-facing"
          and r_fwd["asset_count"] == 3 and r_fwd["finding_count"] == 3,
          str((r_fwd, r_rev)))
    check("cached metadata, prose, lists and valid explanation preserved on merged row",
          r_fwd["title"] == "Preserved CVE Advisory Title"
          and r_fwd["vendor"] == "OpenSSL Project"
          and r_fwd["installed_version"] == "3.0.2"
          and r_fwd["rationale"] == "Preserved model rationale."
          and r_fwd["recommended_mitigations"] == ["Upgrade package", "Restrict port 443"]
          and r_fwd["attck_techniques"] == ["T1190", "T1059"]
          and r_fwd["explanation"] == "Saved deep explanation."
          and r_fwd["has_verdict"] is True,
          str(r_fwd))
    check("tier_counts and p0 reflect merged current tier (P0) instead of cached P2",
          ov_fwd["p0"] == 1 and ov_fwd["tier_counts"]["P0"] == 1
          and ov_fwd["tier_counts"]["P2"] == 0,
          str(ov_fwd["tier_counts"]))


# ---------------------------------------------------------------------------
# Issues 9, 22, 14, 4: Client-side JS + CSS tests via Node.js DOM harness
# ---------------------------------------------------------------------------

NODE_HARNESS = r"""
"use strict";
const fs = require("fs");
const vm = require("vm");

const jsPath = process.argv[process.argv.length - 1];
const jsCode = fs.readFileSync(jsPath, "utf8");

class MockNode {
    constructor(tag) {
        this.tagName = String(tag || "").toUpperCase();
        this.nodeType = 1;
        this.children = [];
        this.parentNode = null;
        this.attributes = Object.create(null);
        this.listeners = Object.create(null);
        this.style = {};
        this._text = "";
        this.className = "";
        this.id = "";
        this.type = "";
        this.value = "";
        this.placeholder = "";
        this.title = "";
        this.href = "";
        this.scope = "";
        this.hidden = false;
        this.disabled = false;
        this.open = false;
    }
    get textContent() {
        if (this.children.length === 0) return this._text;
        return this._text + this.children.map(c => c.textContent).join("");
    }
    set textContent(v) {
        this._text = String(v === undefined || v === null ? "" : v);
        this.children = [];
    }
    appendChild(child) {
        child.parentNode = this;
        this.children.push(child);
        return child;
    }
    removeChild(child) {
        const i = this.children.indexOf(child);
        if (i >= 0) { this.children.splice(i, 1); child.parentNode = null; }
        return child;
    }
    setAttribute(k, v) {
        this.attributes[k] = String(v);
        if (k === "id") this.id = String(v);
        if (k === "class") this.className = String(v);
    }
    getAttribute(k) {
        if (k === "id" && this.id) return this.id;
        return Object.prototype.hasOwnProperty.call(this.attributes, k) ? this.attributes[k] : null;
    }
    addEventListener(ev, fn) {
        (this.listeners[ev] = this.listeners[ev] || []).push(fn);
    }
    dispatchEvent(evObj) {
        const list = (this.listeners[evObj.type] || []).slice();
        list.forEach(fn => fn.call(this, evObj));
    }
    click() {
        if (this.disabled) return;
        this.dispatchEvent({ type: "click", target: this });
    }
    focus() {
        this._ownerDoc.activeElement = this;
    }
    setSelectionRange() {}
    matchesSelector(sel) {
        // Minimal CSS selector matcher supporting tag, #id, .class, [attr="val"]
        const parts = sel.match(/([#.[]?[^#.[\]]+\]?)/g) || [];
        for (const p of parts) {
            if (p[0] === "#") {
                if (this.id !== p.slice(1)) return false;
            } else if (p[0] === ".") {
                const cls = this.className.split(/\s+/).filter(Boolean);
                if (!cls.includes(p.slice(1))) return false;
            } else if (p[0] === "[") {
                const m = /^\[([^=\]]+)(?:="([^"]*)")?\]$/.exec(p);
                if (!m) return false;
                const val = this.getAttribute(m[1]);
                if (m[2] !== undefined) {
                    if (val !== m[2]) return false;
                } else if (val === null) return false;
            } else {
                if (this.tagName !== p.toUpperCase()) return false;
            }
        }
        return true;
    }
    querySelectorAll(sel) {
        const steps = sel.trim().split(/\s+/);
        let current = [this];
        for (const step of steps) {
            const next = [];
            const seen = new Set();
            const walk = (n) => {
                for (const c of n.children) {
                    if (c.nodeType === 1) {
                        if (c.matchesSelector(step) && !seen.has(c)) {
                            seen.add(c);
                            next.push(c);
                        }
                        walk(c);
                    }
                }
            };
            current.forEach(walk);
            current = next;
        }
        return current;
    }
    querySelector(sel) {
        return this.querySelectorAll(sel)[0] || null;
    }
}

function makeTextNode(text) {
    return { nodeType: 3, textContent: String(text === undefined || text === null ? "" : text), children: [] };
}

function makeResp(status, body, contentType) {
    return {
        status,
        ok: status >= 200 && status < 300,
        headers: { get: (k) => (String(k).toLowerCase() === "content-type" ? (contentType || "") : "") },
        text: () => Promise.resolve(typeof body === "string" ? body : JSON.stringify(body)),
        json: () => Promise.resolve(typeof body === "string" ? JSON.parse(body) : body),
    };
}

function flush(ms) {
    return new Promise(r => setTimeout(r, ms || 25));
}

async function runTests() {
    const results = [];
    const assert = (name, cond, detail) => {
        results.push({ name, ok: !!cond, detail: detail || "" });
    };

    // Build synthetic overview payload with 30 rows (2 pages at 25/page)
    const nowSec = Math.floor(Date.now() / 1000);
    const rows = [];
    for (let i = 0; i < 30; i++) {
        const cve = "CVE-2024-" + String(1000 + i);
        rows.push({
            cve_id: cve,
            priority_tier: i < 2 ? "P0" : (i < 5 ? "P1" : "P2"),
            priority_score: 95 - i,
            confidence: 0.85,
            title: "Advisory title for " + cve,
            package: "pkg-" + i,
            vendor: "Vendor " + i,
            installed_version: "1.0." + i,
            severity: i < 5 ? "Critical" : "High",
            epss: i < 2 ? "0.75" : "0.15",
            kev: i === 0 ? "true" : "false",
            exposure_zone: i < 2 ? "internet-facing" : "internal",
            asset_id: "srv-" + i,
            asset_count: i === 0 ? 4 : 1,
            rationale: "Rationale for " + cve,
            recommended_action: "patch-now",
            recommended_mitigations: ["Patch it"],
            attck_techniques: ["T1190"],
            analysis_source: "T2",
            analysed_at: nowSec - 86400,
            has_verdict: true,
            explanation: i === 0 ? "Original saved prose for CVE-2024-1000." : "",
            explained_at: i === 0 ? (nowSec - 1800) : 0,
        });
    }

    const statusPayload = {
        enabled: true,
        can_explain: true,
        overview: {
            computed_at: nowSec - 60,
            last_expansion_at: nowSec - 60,
            last_analysis_at: nowSec - 8 * 86400,
            verdict_ttl_seconds: 7 * 86400,
            open_cves: 100,
            valid_cves: 30,
            analyzed_cves: 30,
            expired_cves: 12,
            pending_cves: 58,
            p0: 2, p1: 3,
            tier_counts: { P0: 2, P1: 3, P2: 25, P3: 0, P4: 0 },
            sea_0: 50, sea_1: 20, sea_2: 15, sea_3: 10, sea_4: 5,
            results: rows,
        },
    };

    const doc = {
        cookie: "splunkweb_csrf_token_8000=tok123",
        activeElement: null,
        createElement(tag) {
            const n = new MockNode(tag);
            n._ownerDoc = doc;
            return n;
        },
        createTextNode(t) { return makeTextNode(t); },
        getElementById(id) { return id === "riskability-ai-overview" ? root : null; },
        querySelectorAll(sel) { return root.querySelectorAll(sel); },
        querySelector(sel) { return root.querySelector(sel); },
    };
    const root = doc.createElement("div");
    root.id = "riskability-ai-overview";

    const winListeners = Object.create(null);
    let chartRenderCount = 0;
    let chartDisposeCount = 0;
    let chartResizeCount = 0;
    let lastChartOnPick = null;

    let explainHandler = () => makeResp(200, { status: "done", explanation: "ok", stored: true, stale: false }, "application/json");

    const sandbox = {
        document: doc,
        console,
        setTimeout,
        clearTimeout,
        Promise,
        Date,
        Number,
        String,
        Math,
        Array,
        Object,
        RegExp,
        Error,
        JSON,
        isFinite,
        encodeURIComponent,
        decodeURIComponent,
        fetch(url, opts) {
            if (url.endsWith("/ai_status")) {
                return Promise.resolve(makeResp(200, statusPayload, "application/json"));
            }
            if (url.endsWith("/ai_explain")) {
                const body = JSON.parse(opts.body || "{}");
                return Promise.resolve(explainHandler(body));
            }
            return Promise.resolve(makeResp(404, "not found", "text/plain"));
        },
    };
    sandbox.window = {
        location: { pathname: "/en-US/app/riskability/riskability_ai" },
        scrollY: 0,
        scrollTo() {},
        requestAnimationFrame: null,
        addEventListener(ev, fn) {
            (winListeners[ev] = winListeners[ev] || []).push(fn);
        },
        removeEventListener(ev, fn) {
            const arr = winListeners[ev] || [];
            const idx = arr.indexOf(fn);
            if (idx >= 0) arr.splice(idx, 1);
        },
        RiskabilityAIChart: {
            render(host, payload, onPick) {
                chartRenderCount += 1;
                lastChartOnPick = onPick;
                return {
                    resize() { chartResizeCount += 1; },
                    dispose() { chartDisposeCount += 1; },
                };
            },
        },
    };
    sandbox.self = sandbox.window;

    vm.runInNewContext(jsCode, sandbox);
    await flush(30);

    // --- Issue 4 UI checks: tiles & freshness warning & current asset ---
    const tiles = root.querySelectorAll(".rk-ai-tile").map(t => t.textContent);
    assert("summary shows distinct last model analysis (8 d ago) and last expansion (min ago)",
           tiles.some(t => t.includes("last model analysis") && t.includes("8 d ago"))
           && tiles.some(t => t.includes("last expansion") && t.includes("min ago")),
           JSON.stringify(tiles));
    assert("coverage shows valid, expired (>7d) and pending counters",
           tiles.some(t => t.includes("30") && t.includes("valid verdicts"))
           && tiles.some(t => t.includes("12") && t.includes("expired verdicts"))
           && tiles.some(t => t.includes("58") && t.includes("pending analysis")),
           JSON.stringify(tiles));
    const freshnessWarn = root.querySelector(".rk-ai-freshness-warn");
    assert("freshness warning rendered outside .rk-status so panel notes toggle cannot hide it",
           freshnessWarn !== null && !freshnessWarn.className.includes("rk-status")
           && freshnessWarn.textContent.includes("12 cached verdicts have expired"),
           freshnessWarn ? freshnessWarn.textContent : "missing");
    const assetDiv = root.querySelector(".rk-ai-asset");
    assert("row shows current highest-scoring host context",
           assetDiv !== null && assetDiv.textContent.includes("highest on srv-0 (4 hosts)"),
           assetDiv ? assetDiv.textContent : "missing");

    // --- Issue 22 checks: chart lifecycle & resize listener stability ---
    const initialInput = root.querySelector("#rk-ai-filter-input");
    const methodDetails = root.querySelectorAll("details.rk-ai-method");
    methodDetails[1].open = true; // open a collapsed section

    assert("initial render creates exactly 1 chart and 1 resize listener",
           chartRenderCount === 1 && (winListeners.resize || []).length === 1,
           `charts=${chartRenderCount} resize=${(winListeners.resize || []).length}`);

    // Trigger resize once
    winListeners.resize[0]();
    assert("resize listener delegates to chart.resize()", chartResizeCount === 1);

    // Perform paging, tier filtering, sorting, text filtering, stem filtering
    const nextBtn = root.querySelector('button[data-pager-btn="top-next"]');
    nextBtn.click();
    const prevBtn = root.querySelector('button[data-pager-btn="top-prev"]');
    prevBtn.click();
    const p0Btn = root.querySelectorAll(".rk-ai-filter-btn").find(b => b.textContent.startsWith("P0 "));
    p0Btn.click();
    const allBtn = root.querySelectorAll(".rk-ai-filter-btn").find(b => b.textContent.startsWith("All "));
    allBtn.click();
    const cveSortBtn = root.querySelector('button.rk-ai-sort-btn[data-sort-col="2"]');
    cveSortBtn.click();
    const scoreSortBtn = root.querySelector('button.rk-ai-sort-btn[data-sort-col="1"]');
    scoreSortBtn.click();
    // Stem click from chart
    lastChartOnPick("CVE-2024-1000");
    lastChartOnPick("CVE-2024-1000"); // toggle off

    assert("table interactions do NOT rebuild chart or add resize listeners",
           chartRenderCount === 1 && (winListeners.resize || []).length === 1,
           `charts=${chartRenderCount} resize=${(winListeners.resize || []).length}`);
    assert("filter input stays mounted (same DOM node) and method accordion state survives",
           root.querySelector("#rk-ai-filter-input") === initialInput && methodDetails[1].open === true);

    // --- Issue 14 checks: accessibility ---
    const seaHost = root.querySelector(".rk-ai-sea");
    assert("chart host has role=img and descriptive aria-label",
           seaHost && seaHost.getAttribute("role") === "img"
           && (seaHost.getAttribute("aria-label") || "").includes("100 open CVEs"));
    const seaAlt = root.querySelector("details.rk-ai-sea-alt");
    const stemBtns = seaAlt ? seaAlt.querySelectorAll("button.rk-ai-stem-btn") : [];
    assert("keyboard chart alternative renders band table and 5 lifted P0/P1 CVE buttons",
           seaAlt !== null && seaAlt.querySelectorAll(".rk-ai-sea-table tr").length === 6
           && stemBtns.length === 5,
           `stems=${stemBtns.length}`);
    // Click keyboard stem button and verify aria-pressed & table filter
    stemBtns[0].click();
    const visibleCvesAfterStem = root.querySelectorAll(".rk-ai-table tbody tr").length;
    assert("keyboard stem button filters table and sets aria-pressed=true",
           stemBtns[0].getAttribute("aria-pressed") === "true" && visibleCvesAfterStem === 1,
           `pressed=${stemBtns[0].getAttribute("aria-pressed")} rows=${visibleCvesAfterStem}`);
    stemBtns[0].click(); // clear

    const filterLabel = root.querySelector("label");
    assert("filter input has connected label[for=rk-ai-filter-input]",
           filterLabel && filterLabel.getAttribute("for") === "rk-ai-filter-input");
    const sortHeaders = root.querySelectorAll(".rk-ai-table thead th");
    assert("sortable columns use native buttons inside th[scope=col][aria-sort]",
           sortHeaders.length === 6
           && sortHeaders[0].scope === "col"
           && sortHeaders[0].getAttribute("aria-sort") === "descending"
           && sortHeaders[0].querySelector("button.rk-ai-sort-btn") !== null);
    const findingsLinks = root.querySelectorAll("a.rk-ai-findings-link");
    assert("rows include keyboard-accessible View findings links hiding accepted risks",
           findingsLinks.length === 25 && findingsLinks[0].href.includes("form.accepted_tok=hide"));

    // --- Issue 9 UI checks: HTML 504, malformed 200, async poll, stale, unsaved, preserve saved ---
    // Row 0 has a saved explanation: open it, then trigger Re-run that gets HTML 504
    const firstRow = root.querySelectorAll(".rk-ai-table tbody tr")[0];
    const row0Btns = firstRow.querySelectorAll("button.rk-ai-explain");
    const row0ExplainBtn = row0Btns[0];
    const row0RerunBtn = row0Btns[1];
    const row0Out = firstRow.querySelector(".rk-ai-explanation");
    const row0Status = firstRow.querySelector(".rk-ai-explain-status");
    const row0Meta = firstRow.querySelector(".rk-ai-explain-meta");

    row0ExplainBtn.click(); // open saved explanation
    assert("saved explanation opens and sets aria-expanded=true",
           row0Out.hidden === false
           && row0Out.textContent.includes("Original saved prose for CVE-2024-1000.")
           && row0ExplainBtn.getAttribute("aria-expanded") === "true");

    // Re-run fails with HTTP 504 HTML body
    explainHandler = () => makeResp(504, "<html><body><h1>504 Gateway Time-out</h1></body></html>", "text/html");
    row0RerunBtn.click();
    await flush(30);
    assert("HTML 504 does not show JSON syntax error and preserves existing saved explanation",
           row0Out.textContent.includes("Original saved prose for CVE-2024-1000.")
           && row0Status.hidden === false
           && row0Status.textContent.includes("Request timed out")
           && !row0Status.textContent.includes("Unexpected token")
           && row0Status.textContent.includes("Showing the previous saved explanation"),
           `out=${row0Out.textContent} status=${row0Status.textContent}`);

    // Re-run returns stale=true (verdict changed mid-call) -> must NOT say "Saved"
    explainHandler = () => makeResp(200, {
        status: "done", cve_id: "CVE-2024-1000",
        explanation: "Stale answer for superseded verdict.",
        cached: false, stored: false, stale: true, explained_at: nowSec
    }, "application/json");
    row0RerunBtn.click();
    await flush(30);
    assert("stale response is labeled Stale (not saved) rather than Saved",
           row0Meta.textContent.includes("Stale (not saved)")
           && !row0Meta.textContent.startsWith("Saved")
           && row0Status.textContent.includes("stale"),
           `meta=${row0Meta.textContent} status=${row0Status.textContent}`);

    // Row 1 (no saved explanation): test slow async polling -> 202 -> 202 -> 200 done
    const row1 = root.querySelectorAll(".rk-ai-table tbody tr")[1];
    const row1ExplainBtn = row1.querySelectorAll("button.rk-ai-explain")[0];
    const row1Out = row1.querySelector(".rk-ai-explanation");
    const row1Meta = row1.querySelector(".rk-ai-explain-meta");
    const row1Status = row1.querySelector(".rk-ai-explain-status");
    let pollStep = 0;
    explainHandler = (body) => {
        pollStep += 1;
        if (pollStep === 1) {
            return makeResp(202, { status: "running", job_id: "a".repeat(32) + "-" + "1".repeat(12), poll_after_ms: 50, deduplicated: false }, "application/json");
        }
        if (pollStep === 2) {
            return makeResp(202, { status: "running", job_id: body.job_id, poll_after_ms: 50 }, "application/json");
        }
        return makeResp(200, { status: "done", cve_id: "CVE-2024-1001", explanation: "Async polled explanation.", cached: false, stored: true, stale: false, explained_at: nowSec }, "application/json");
    };
    row1ExplainBtn.click();
    await flush(250);
    assert("async 202 job polls to completion and renders Saved answer",
           pollStep === 3
           && row1Out.textContent.includes("Async polled explanation.")
           && row1Meta.textContent.startsWith("Saved"),
           `steps=${pollStep} out=${row1Out.textContent} meta=${row1Meta.textContent}`);

    // Row 2: malformed 200 HTML reply -> distinct malformed error
    const row2 = root.querySelectorAll(".rk-ai-table tbody tr")[2];
    const row2ExplainBtn = row2.querySelectorAll("button.rk-ai-explain")[0];
    const row2Status = row2.querySelector(".rk-ai-explain-status");
    explainHandler = () => makeResp(200, "<html>login redirect</html>", "text/html");
    row2ExplainBtn.click();
    await flush(30);
    assert("malformed 200 HTML response reports Unexpected server response",
           row2Status.textContent.includes("Unexpected server response")
           && !row2Status.textContent.includes("Unexpected token"),
           row2Status.textContent);

    // Row 3: HTTP 403 access denial -> distinct denied state
    const row3 = root.querySelectorAll(".rk-ai-table tbody tr")[3];
    const row3ExplainBtn = row3.querySelectorAll("button.rk-ai-explain")[0];
    const row3Status = row3.querySelector(".rk-ai-explain-status");
    explainHandler = () => makeResp(403, "<html>Forbidden</html>", "text/html");
    row3ExplainBtn.click();
    await flush(30);
    assert("HTTP 403 reports distinct Access denied state",
           row3Status.textContent.includes("Access denied") && row3ExplainBtn.disabled === true,
           row3Status.textContent);

    // Row 4: stored=false (not stale) -> distinct Not saved state
    const row4 = root.querySelectorAll(".rk-ai-table tbody tr")[4];
    const row4ExplainBtn = row4.querySelectorAll("button.rk-ai-explain")[0];
    const row4Meta = row4.querySelector(".rk-ai-explain-meta");
    explainHandler = () => makeResp(200, { status: "done", explanation: "Temporary answer.", stored: false, stale: false, explained_at: nowSec }, "application/json");
    row4ExplainBtn.click();
    await flush(30);
    assert("unsaved response is labeled Not saved (distinct from Saved and Stale)",
           row4Meta.textContent.startsWith("Not saved") && !row4Meta.textContent.includes("Stale"),
           row4Meta.textContent);

    // Teardown disposes chart and removes resize listener (Issue 22)
    (winListeners.pagehide || []).slice().forEach(fn => fn());
    assert("teardown disposes chart and removes resize listener",
           chartDisposeCount === 1 && (winListeners.resize || []).length === 0,
           `dispose=${chartDisposeCount} resize=${(winListeners.resize || []).length}`);

    process.stdout.write(JSON.stringify(results));
}

runTests().catch(err => {
    console.error(err && err.stack || String(err));
    process.exit(1);
});
"""


def test_client_js_and_css():
    print("issues 4, 9, 14, 22 (client JS DOM harness & CSS):")
    js_path = STATIC_DIR / "riskability_ai_overview.js"
    css_path = STATIC_DIR / "riskability_ai_overview.css"

    proc = subprocess.run(
        ["node", "-e", NODE_HARNESS, str(js_path)],
        capture_output=True, text=True, timeout=30,
    )
    if proc.returncode != 0:
        check("node harness executed cleanly", False, proc.stderr or proc.stdout)
        return
    try:
        items = json.loads(proc.stdout)
    except Exception as exc:
        check("node harness returned JSON results", False, "%s: %s" % (exc, proc.stdout[:300]))
        return
    for item in items:
        check(item["name"], bool(item["ok"]), item.get("detail", ""))

    css = css_path.read_text(encoding="utf-8")
    check("CSS defines sr-only utility class", ".rk-sr-only" in css)
    check("CSS defines visible :focus-visible outline for AI controls",
          ":focus-visible" in css and "outline: none" not in css)
    check("CSS defines freshness warning and explain error/warn styles",
          ".rk-ai-freshness-warn" in css and ".rk-ai-explain-error" in css
          and ".rk-ai-explain-warn" in css and ".rk-ai-sort-btn" in css)


def main() -> int:
    test_explain_async_and_dedupe()
    test_status_freshness_and_current_merge()
    test_client_js_and_css()

    print()
    if FAILURES:
        print("FAILED (%d): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
