#!/usr/bin/env python3
"""Offline unit and concurrency tests for SHC-safe feed import coordination.

No Splunk, Docker, or network required. Uses a thread-safe in-memory KV Store
simulator that enforces real Splunk KV Store semantics:
  - ``insert`` is atomic create-if-not-exists (raises ConflictError if ``_key`` exists)
  - ``batch_save`` is atomic upsert per ``_key`` (never deletes before inserting)
  - ``delete(query=...)`` is atomic conditional delete matching all query fields
  - records an operation log so tests can prove zero delete-then-insert on
    ``current``, ``import_status``, or ``import_request`` state transitions.
"""

from __future__ import annotations

import base64
import copy
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BIN = ROOT / "app" / "riskability" / "bin"
if str(BIN) not in sys.path:
    sys.path.insert(0, str(BIN))


def _install_splunk_persist_stub():
    if "splunk.persistconn.application" in sys.modules:
        return
    splunk_mod = sys.modules.setdefault("splunk", types.ModuleType("splunk"))
    pc_mod = types.ModuleType("splunk.persistconn")
    app_mod = types.ModuleType("splunk.persistconn.application")

    class PersistentServerConnectionApplication:
        def __init__(self, *args, **kwargs):
            pass

    app_mod.PersistentServerConnectionApplication = PersistentServerConnectionApplication
    splunk_mod.persistconn = pc_mod
    pc_mod.application = app_mod
    sys.modules["splunk.persistconn"] = pc_mod
    sys.modules["splunk.persistconn.application"] = app_mod


_install_splunk_persist_stub()

from riskability import build as buildlib  # noqa: E402
from riskability import feed as feedlib  # noqa: E402
from riskability import importer  # noqa: E402
import riskability_feed_rest as feed_rest  # noqa: E402
import riskability_feedworker as feed_worker  # noqa: E402


class ConflictError(RuntimeError):
    """Simulated HTTP 409 Conflict from Splunk KV Store insert."""


def _matches(doc: dict, selector: dict) -> bool:
    for k, want in selector.items():
        if isinstance(want, dict):
            has = k in doc
            val = doc.get(k)
            for op, target in want.items():
                if op == "$ne":
                    if val == target:
                        return False
                elif op == "$lt":
                    if not has or val is None or not (val < target):
                        return False
                elif op == "$lte":
                    if not has or val is None or not (val <= target):
                        return False
                elif op == "$gt":
                    if not has or val is None or not (val > target):
                        return False
                elif op == "$gte":
                    if not has or val is None or not (val >= target):
                        return False
                else:
                    raise ValueError(f"unsupported operator {op!r}")
        else:
            if want is None:
                if doc.get(k) is not None:
                    return False
            elif doc.get(k) != want:
                return False
    return True


class FakeCollectionData:
    def __init__(self, name: str, store: "FakeKVStore"):
        self.name = name
        self._store = store
        self._docs: dict[str, dict] = {}
        self._seq = 0
        self.before_batch_save = None
        self.after_batch_save = None

    def _parse(self, raw):
        if raw is None:
            return {}
        if isinstance(raw, str):
            return json.loads(raw)
        return dict(raw)

    def query(self, **params):
        selector = self._parse(params.get("query"))
        limit = params.get("limit")
        with self._store.lock:
            self._store.ops.append(("query", self.name, copy.deepcopy(selector)))
            out = [copy.deepcopy(d) for d in self._docs.values()
                   if _matches(d, selector)]
            if limit is not None:
                out = out[: int(limit)]
            return out

    def insert(self, data):
        doc = self._parse(data)
        with self._store.lock:
            key = doc.get("_key")
            if not key:
                self._seq += 1
                key = f"auto_{self._seq}"
                doc["_key"] = key
            if key in self._docs:
                self._store.ops.append(("insert_conflict", self.name, key))
                raise ConflictError(f"409 Conflict: duplicate _key {key!r}")
            self._docs[key] = copy.deepcopy(doc)
            self._store.ops.append(("insert", self.name, key))
            return {"_key": key}

    def batch_save(self, *documents):
        if self.before_batch_save is not None:
            self.before_batch_save(self.name, documents)
        saved_keys = []
        with self._store.lock:
            for raw in documents:
                doc = copy.deepcopy(raw)
                key = doc.get("_key")
                if not key:
                    self._seq += 1
                    key = f"auto_{self._seq}"
                    doc["_key"] = key
                self._docs[key] = doc
                saved_keys.append(key)
            self._store.ops.append(("batch_save", self.name, tuple(saved_keys)))
        if self.after_batch_save is not None:
            self.after_batch_save(self.name, documents)
        return saved_keys

    def delete(self, query=None):
        selector = self._parse(query) if query else {}
        with self._store.lock:
            to_del = [k for k, d in self._docs.items() if _matches(d, selector)]
            for k in to_del:
                del self._docs[k]
            self._store.ops.append(("delete", self.name, copy.deepcopy(selector), len(to_del)))
            return {"deleted": len(to_del)}

    def count(self) -> int:
        with self._store.lock:
            return len(self._docs)

    def all_docs(self) -> list[dict]:
        with self._store.lock:
            return [copy.deepcopy(d) for d in self._docs.values()]


class FakeCollection:
    def __init__(self, name: str, store: "FakeKVStore"):
        self.name = name
        self.data = FakeCollectionData(name, store)


class FakeKVStore:
    def __init__(self):
        self.lock = threading.RLock()
        self.ops: list[tuple] = []
        self._cols: dict[str, FakeCollection] = {}

    def __getitem__(self, name: str) -> FakeCollection:
        with self.lock:
            if name not in self._cols:
                self._cols[name] = FakeCollection(name, self)
            return self._cols[name]


class FakeStanza:
    def __init__(self, content: dict):
        self.content = dict(content)

    def update(self, **kwargs):
        self.content.update(kwargs)


class FakeConf:
    def __init__(self, stanzas: dict[str, dict]):
        self._stanzas = {k: FakeStanza(v) for k, v in stanzas.items()}

    def __contains__(self, name: str) -> bool:
        return name in self._stanzas

    def __getitem__(self, name: str) -> FakeStanza:
        return self._stanzas[name]

    def create(self, name: str, **kwargs):
        self._stanzas[name] = FakeStanza(kwargs)


class FakeApp:
    def __init__(self, configured: str = "0"):
        self.content = {"configured": configured}


class FakeService:
    def __init__(self, kvstore: FakeKVStore, *, member: str = "sh1", clustered: bool = True):
        self.kvstore = kvstore
        self.info = {"guid": member, "serverName": member, "host": member} if member else {}
        self.confs = {
            "server": FakeConf({"shclustering": {"disabled": "0" if clustered else "1"}}),
            "macros": FakeConf({}),
        }
        self.apps = {"riskability": FakeApp("0")}
        self.posts: list[tuple] = []

    def post(self, path, **kwargs):
        self.posts.append((path, kwargs))
        if path.endswith("/apps/local/riskability") and kwargs.get("configured"):
            self.apps["riskability"].content["configured"] = "1"


class FakeEventWriter:
    def __init__(self):
        self.logs: list[tuple[str, str]] = []

    def log(self, level: str, message: str):
        self.logs.append((level, message))


def make_bundle(
    path: Path,
    *,
    version: str = "2026-01-01",
    n_ranges: int = 3,
    n_advisories: int = 2,
    include_lifecycle: bool = True,
    include_cvedetail: bool = True,
) -> dict:
    w = feedlib.BundleWriter(
        str(path),
        sources=[{"name": "test-osv", "records": n_advisories, "fetched_at": int(time.time())}],
    )
    for i in range(n_advisories):
        w.add_advisory({
            "advisory_id": f"GHSA-{version}-{i:04d}",
            "cve_id": f"CVE-2026-{i:04d}",
            "severity": "high",
            "title": f"Advisory {i}",
        })
    for i in range(n_ranges):
        w.add_range({
            "ecosystem": "PyPI",
            "package": f"pkg-{i}",
            "advisory_id": f"GHSA-{version}-{i % max(1, n_advisories):04d}",
            "cve_id": f"CVE-2026-{i % max(1, n_advisories):04d}",
            "introduced": "0",
            "fixed": "2.0.0",
        })
    w.add_attack({
        "cwe": "CWE-79",
        "technique": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactics": "execution",
    })
    w.add_tactic({"tactic": "execution", "tactic_name": "Execution", "tactic_order": 2})
    if include_lifecycle:
        w.add_lifecycle({
            "_key": "python|3.11",
            "product": "python",
            "cycle": "3.11",
            "eol_from": "2027-10-31",
        })
    if include_cvedetail:
        w.write(feedlib.CVEDETAIL_MEMBER, {
            "_key": "CVE-2026-0000",
            "cve_id": "CVE-2026-0000",
            "description": "Test vulnerability detail",
        })
    return w.close(bundle_version=version)


def make_worker(service: FakeService, incoming_dir: Path) -> feed_worker.FeedWorker:
    w = feed_worker.FeedWorker()
    w.incoming_dir = str(incoming_dir)
    w._connect = lambda: service
    return w


def make_handler(service: FakeService, incoming_dir: Path) -> feed_rest.FeedAdminHandler:
    h = feed_rest.FeedAdminHandler()
    h.incoming_dir = str(incoming_dir)
    h._service = lambda meta: service
    return h


def rest_post(handler: feed_rest.FeedAdminHandler, body: dict, user: str = "admin") -> tuple[int, dict]:
    resp = handler.handle(json.dumps({
        "method": "POST",
        "payload": json.dumps(body),
        "session": {"authtoken": "tok", "user": user},
        "server": {"hostname": "localhost", "port": 8089},
    }))
    return resp["status"], json.loads(resp["payload"])


def rest_get(handler: feed_rest.FeedAdminHandler) -> tuple[int, dict]:
    resp = handler.handle(json.dumps({
        "method": "GET",
        "session": {"authtoken": "tok", "user": "admin"},
        "server": {"hostname": "localhost", "port": 8089},
    }))
    return resp["status"], json.loads(resp["payload"])


class TestSHCFeedCoordination(unittest.TestCase):

    # ------------------------------------------------------------------
    # 1. No delete-then-insert & continuous live visibility
    # ------------------------------------------------------------------

    def test_no_delete_then_insert_on_current_or_status_and_readers_never_see_gap(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1.tar.gz"
            b2 = Path(td) / "b2.tar.gz"
            make_bundle(b1, version="v1", n_ranges=20, n_advisories=10)
            make_bundle(b2, version="v2", n_ranges=25, n_advisories=12)

            s1 = importer.import_bundle(str(b1), kv, imported_by="alice", keepalive_every=60)
            self.assertEqual(s1["generation"], 1)
            self.assertEqual(importer.live_generation(kv), 1)

            # Poll live_generation concurrently while importing gen 2.
            stop = threading.Event()
            observed_gens: list[int] = []

            def reader():
                while not stop.is_set():
                    observed_gens.append(importer.live_generation(kv))

            t = threading.Thread(target=reader)
            t.start()
            try:
                s2 = importer.import_bundle(str(b2), kv, imported_by="bob", keepalive_every=60)
            finally:
                stop.set()
                t.join(timeout=5)

            self.assertEqual(s2["generation"], 2)
            self.assertTrue(observed_gens, "reader should have polled during import")
            self.assertTrue(
                all(g in (1, 2) for g in observed_gens),
                f"reader observed missing/zero generation during flip: {set(observed_gens)}",
            )

            # Prove riskability_feedstate NEVER had a delete on current or import_status.
            state_deletes = [
                op for op in kv.ops
                if op[0] == "delete" and op[1] == importer.STATE_COLLECTION
            ]
            for _, _, selector, _ in state_deletes:
                self.assertNotEqual(selector.get("_key"), importer.STATE_KEY)
                self.assertNotEqual(selector.get("_key"), importer.STATUS_KEY)

            # Lease must be cleanly released after standalone import_bundle.
            self.assertIsNone(importer.read_lease(kv))
            self.assertEqual(importer.import_status(kv)["state"], "done")

    # ------------------------------------------------------------------
    # 2. Idempotent batch_save retries & preserved lookup _keys
    # ------------------------------------------------------------------

    def test_batch_retry_is_idempotent_and_preserves_explicit_keys(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "b1.tar.gz"
            make_bundle(bundle, version="v1", n_ranges=5, n_advisories=4)

            # Simulate an ambiguous failure AFTER batch_save already persisted rows
            # on the first write to riskability_ranges and riskability_advisories.
            failed_once = {"ranges": False, "advisories": False}

            def flaky_after(name, _docs):
                if name == "riskability_ranges" and not failed_once["ranges"]:
                    failed_once["ranges"] = True
                    raise ConnectionError("socket closed after server commit")
                if name == "riskability_advisories" and not failed_once["advisories"]:
                    failed_once["advisories"] = True
                    raise ConnectionError("empty reply after server commit")

            kv["riskability_ranges"].data.after_batch_save = flaky_after
            kv["riskability_advisories"].data.after_batch_save = flaky_after

            with mock.patch.object(importer, "BATCH_BACKOFF", 0.0):
                state = importer.import_bundle(str(bundle), kv, imported_by="admin")

            self.assertTrue(failed_once["ranges"] and failed_once["advisories"])
            self.assertEqual(state["range_count"], 5)
            self.assertEqual(state["advisory_count"], 4)
            # Zero duplicate rows despite server-side commit before retry!
            self.assertEqual(kv["riskability_ranges"].data.count(), 5)
            self.assertEqual(kv["riskability_advisories"].data.count(), 4)
            # Deterministic generation-scoped keys on unkeyed collections.
            range_keys = {d["_key"] for d in kv["riskability_ranges"].data.all_docs()}
            self.assertEqual(range_keys, {f"g1:{i}" for i in range(5)})
            # Explicit lookup keys preserved on lifecycle and cvedetail.
            lc_keys = {d["_key"] for d in kv["riskability_lifecycle"].data.all_docs()}
            self.assertEqual(lc_keys, {"python|3.11"})
            cd_keys = {d["_key"] for d in kv["riskability_cvedetail"].data.all_docs()}
            self.assertEqual(cd_keys, {"CVE-2026-0000"})

    # ------------------------------------------------------------------
    # 3. Atomic single-writer lease contention, expiry, renewal safety
    # ------------------------------------------------------------------

    def test_atomic_lease_contention_single_winner(self):
        kv = FakeKVStore()
        n_threads = 8
        barrier = threading.Barrier(n_threads)
        winners: list[str] = []
        busy: list[str] = []
        lock = threading.Lock()

        def contend(i: int):
            barrier.wait()
            try:
                lease = importer.acquire_lease(kv, owner=f"sh{i}", job_id=f"j{i}", ttl=60)
                with lock:
                    winners.append(lease.owner)
            except importer.LeaseBusyError:
                with lock:
                    busy.append(f"sh{i}")

        threads = [threading.Thread(target=contend, args=(i,)) for i in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)

        self.assertEqual(len(winners), 1)
        self.assertEqual(len(busy), n_threads - 1)
        active = importer.read_lease(kv)
        self.assertIsNotNone(active)
        self.assertEqual(active["owner"], winners[0])

    def test_expired_lease_eviction_is_conditional_and_safe_against_renewal(self):
        kv = FakeKVStore()
        now = time.time()
        # Plant an expired lease snapshot that member B reads.
        stale_snapshot = {
            "_key": importer.LEASE_KEY,
            "kind": "lease",
            "lease": "tok-A",
            "owner": "sh1",
            "until": int(now) - 10,
        }
        kv[importer.STATE_COLLECTION].data.insert(stale_snapshot)

        # Before member B evicts, member A renews tok-A to a future timestamp.
        renewed = dict(stale_snapshot, until=int(now) + 300)
        kv[importer.STATE_COLLECTION].data.batch_save(renewed)

        # Member B runs conditional eviction using the old expired snapshot ->
        # must delete 0 rows because until no longer matches!
        importer.evict_expired_lease(kv, stale_snapshot, now=now)
        current = importer.read_lease(kv)
        self.assertIsNotNone(current)
        self.assertEqual(current["lease"], "tok-A")
        self.assertEqual(current["until"], int(now) + 300)

    def test_lease_renewal_refuses_to_clobber_successor_and_release_is_conditional(self):
        kv = FakeKVStore()
        lease_a = importer.acquire_lease(kv, owner="sh1", job_id="j1", ttl=100, margin=20)
        # Simulate member A's lease expiring and member B taking over.
        kv[importer.STATE_COLLECTION].data.batch_save({
            "_key": importer.LEASE_KEY,
            "kind": "lease",
            "lease": "tok-B",
            "owner": "sh2",
            "job_id": "j2",
            "until": int(time.time()) + 300,
        })

        with self.assertRaises(importer.LeaseLostError):
            lease_a.renew()
        self.assertTrue(lease_a.lost)
        # Member B's lease must still be intact.
        self.assertEqual(importer.read_lease(kv)["lease"], "tok-B")

        # Member A's release must NOT delete member B's lease.
        lease_a.release()
        self.assertEqual(importer.read_lease(kv)["lease"], "tok-B")

    def test_lease_renewal_stops_before_local_monotonic_deadline_margin(self):
        kv = FakeKVStore()
        lease_a = importer.acquire_lease(kv, owner="sh1", job_id="j1", ttl=100, margin=30)
        # Force local deadline to be within margin (simulating frozen process).
        lease_a._local_deadline = time.monotonic() + 5
        with self.assertRaises(importer.LeaseLostError):
            lease_a.renew()
        self.assertTrue(lease_a.lost)

    # ------------------------------------------------------------------
    # 4. Lease fencing during import_bundle
    # ------------------------------------------------------------------

    def test_fenced_importer_aborts_before_flip_and_does_not_clobber_successor(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1.tar.gz"
            b2 = Path(td) / "b2.tar.gz"
            make_bundle(b1, version="v1", n_ranges=3, n_advisories=2)
            make_bundle(b2, version="v2", n_ranges=4, n_advisories=2)
            importer.import_bundle(str(b1), kv, imported_by="init")
            self.assertEqual(importer.live_generation(kv), 1)

            lease_a = importer.acquire_lease(kv, owner="sh1", job_id="job-a", ttl=120)
            hijacked = {"done": False}

            def hijack_on_advisories(name, _docs):
                if name == "riskability_advisories" and not hijacked["done"]:
                    hijacked["done"] = True
                    # Simulate member B taking over lease + writing its own status.
                    kv[importer.STATE_COLLECTION].data.batch_save({
                        "_key": importer.LEASE_KEY,
                        "kind": "lease",
                        "lease": "tok-B",
                        "owner": "sh2",
                        "job_id": "job-b",
                        "until": int(time.time()) + 300,
                    })
                    kv[importer.STATE_COLLECTION].data.batch_save({
                        "_key": importer.STATUS_KEY,
                        "state": "importing",
                        "job_id": "job-b",
                        "owner": "sh2",
                        "lease": "tok-B",
                        "updated_at": int(time.time()),
                    })

            kv["riskability_advisories"].data.after_batch_save = hijack_on_advisories

            with self.assertRaises(importer.LeaseLostError):
                importer.import_bundle(
                    str(b2), kv, imported_by="alice",
                    lease=lease_a, job_id="job-a", owner="sh1", keepalive_every=60,
                )

            # Live feed stayed on gen 1 (v1); never flipped to v2!
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(importer.current_state(kv)["bundle_version"], "v1")
            # Successor sh2's lease and status were NOT overwritten or cleared!
            self.assertEqual(importer.read_lease(kv)["lease"], "tok-B")
            st = importer.import_status(kv)
            self.assertEqual(st["job_id"], "job-b")
            self.assertEqual(st["state"], "importing")
            lease_a.release()
            self.assertEqual(importer.read_lease(kv)["lease"], "tok-B")

    # ------------------------------------------------------------------
    # 5. Status & KeepAlive race immunity
    # ------------------------------------------------------------------

    def test_keepalive_never_regresses_done_or_clobbers_foreign_status(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            bundle = Path(td) / "b1.tar.gz"
            make_bundle(bundle, version="v1", n_ranges=20, n_advisories=10)
            # Aggressive 10ms keepalive during import.
            importer.import_bundle(str(bundle), kv, imported_by="admin", keepalive_every=0.01)

            st = importer.import_status(kv)
            self.assertEqual(st["state"], "done")
            self.assertEqual(st["generation"], 1)

            # A stray beat_once after terminal "done" must be a complete no-op.
            ka = importer._KeepAlive(kv, every=1, job_id="j1")
            ka.beat_once()
            self.assertEqual(importer.import_status(kv)["state"], "done")

            # A keepalive for j1 must never touch an active status belonging to j2.
            importer._write_status(kv, state="importing", job_id="j2", updated_at=100)
            ka_j1 = importer._KeepAlive(kv, every=1, job_id="j1")
            ka_j1.beat_once()
            self.assertEqual(importer.import_status(kv)["job_id"], "j2")
            self.assertEqual(importer.import_status(kv)["updated_at"], 100)

    def test_late_rest_queued_status_never_regresses_started_job(self):
        kv = FakeKVStore()
        # Worker already started job-1 and wrote importing.
        importer._write_status(kv, state="importing", job_id="job-1", generation=2)
        # REST handler's queued write arrives late for the SAME job_id.
        wrote = importer._write_status(kv, state="queued", job_id="job-1",
                                       message="waiting for the feed worker")
        self.assertFalse(wrote)
        self.assertEqual(importer.import_status(kv)["state"], "importing")

    # ------------------------------------------------------------------
    # 6. Concurrent REST queueing across SHC members
    # ------------------------------------------------------------------

    def test_concurrent_rest_import_requests_atomic_single_queue_winner(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            make_bundle(d1 / "a.tar.gz", version="a")
            make_bundle(d2 / "b.tar.gz", version="b")

            h1 = make_handler(FakeService(kv, member="sh1", clustered=True), d1)
            h2 = make_handler(FakeService(kv, member="sh2", clustered=True), d2)

            barrier = threading.Barrier(2)
            results: list[tuple[str, int, dict]] = []
            lock = threading.Lock()

            def submit(name, handler, fname):
                barrier.wait()
                code, body = rest_post(handler, {"action": "import", "filename": fname})
                with lock:
                    results.append((name, code, body))

            t1 = threading.Thread(target=submit, args=("sh1", h1, "a.tar.gz"))
            t2 = threading.Thread(target=submit, args=("sh2", h2, "b.tar.gz"))
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)

            codes = sorted(r[1] for r in results)
            self.assertEqual(codes, [202, 400], f"expected one 202 and one 400, got {results}")
            winner = next(r for r in results if r[1] == 202)
            req = feed_worker.read_request(kv)
            self.assertEqual(req["job_id"], winner[2]["job_id"])
            self.assertEqual(req["owner"], winner[0])

    def test_upload_import_now_reports_honest_200_if_concurrent_queue_wins(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1 = Path(td) / "sh1"
            d1.mkdir()
            src = Path(td) / "upload.tar.gz"
            make_bundle(src, version="up1")
            raw = src.read_bytes()
            mid = len(raw) // 2

            svc1 = FakeService(kv, member="sh1", clustered=True)
            h1 = make_handler(svc1, d1)

            # Chunk 1 succeeds while idle.
            c1, b1 = rest_post(h1, {
                "action": "upload",
                "filename": "upload.tar.gz",
                "data": base64.b64encode(raw[:mid]).decode("ascii"),
                "offset": 0,
                "final": False,
                "import_now": True,
            })
            self.assertEqual(c1, 200)
            self.assertFalse(b1["final"])

            # On the final chunk, another member wins the atomic insert right
            # after _refuse_if_busy passes!
            orig_refuse = h1._refuse_if_busy

            def race_refuse(service):
                orig_refuse(service)
                kv[importer.STATE_COLLECTION].data.insert({
                    "_key": importer.REQUEST_KEY,
                    "job_id": "winner-sh2",
                    "owner": "sh2",
                    "state": "pending",
                    "requested_at": int(time.time()),
                })

            h1._refuse_if_busy = race_refuse
            c2, b2 = rest_post(h1, {
                "action": "upload",
                "filename": "upload.tar.gz",
                "data": base64.b64encode(raw[mid:]).decode("ascii"),
                "offset": mid,
                "final": True,
                "import_now": True,
            })
            self.assertEqual(c2, 200)
            self.assertTrue(b2["ok"])
            self.assertFalse(b2["queued"])
            self.assertTrue((d1 / "upload.tar.gz").is_file())
            self.assertEqual(feed_worker.read_request(kv)["job_id"], "winner-sh2")

    def test_concurrent_rest_reap_of_expired_lease_never_clobbers_new_job(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            make_bundle(d1 / "a.tar.gz", version="a")
            make_bundle(d2 / "b.tar.gz", version="b")

            # Seed an expired lease + dead running request + importing status.
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.LEASE_KEY,
                "kind": "lease",
                "lease": "dead-lease",
                "owner": "sh3",
                "job_id": "dead-job",
                "until": int(time.time()) - 30,
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.REQUEST_KEY,
                "job_id": "dead-job",
                "owner": "sh3",
                "lease": "dead-lease",
                "state": "running",
                "requested_at": int(time.time()) - 600,
            })
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATUS_KEY,
                "state": "importing",
                "job_id": "dead-job",
                "owner": "sh3",
                "updated_at": int(time.time()) - 600,
            })

            h1 = make_handler(FakeService(kv, member="sh1", clustered=True), d1)
            h2 = make_handler(FakeService(kv, member="sh2", clustered=True), d2)

            barrier = threading.Barrier(2)
            results: list[tuple[str, int, dict]] = []
            lock = threading.Lock()

            def submit(name, handler, fname):
                barrier.wait()
                code, body = rest_post(handler, {"action": "import", "filename": fname})
                with lock:
                    results.append((name, code, body))

            t1 = threading.Thread(target=submit, args=("sh1", h1, "a.tar.gz"))
            t2 = threading.Thread(target=submit, args=("sh2", h2, "b.tar.gz"))
            t1.start()
            t2.start()
            t1.join(timeout=5)
            t2.join(timeout=5)

            codes = sorted(r[1] for r in results)
            self.assertEqual(codes, [202, 400], f"expected one 202 and one 400, got {results}")
            winner = next(r for r in results if r[1] == 202)
            req = feed_worker.read_request(kv)
            self.assertEqual(req["job_id"], winner[2]["job_id"])
            st = importer.import_status(kv)
            self.assertEqual(st["state"], "queued")
            self.assertEqual(st["job_id"], winner[2]["job_id"])

    # ------------------------------------------------------------------
    # 7. Multiple worker selection & staged local file availability
    # ------------------------------------------------------------------

    def test_shc_member_without_archive_never_consumes_owned_pending_import(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            make_bundle(d1 / "feed.tar.gz", version="v-sh1")

            svc1 = FakeService(kv, member="sh1", clustered=True)
            svc2 = FakeService(kv, member="sh2", clustered=True)
            h1 = make_handler(svc1, d1)
            w1 = make_worker(svc1, d1)
            w2 = make_worker(svc2, d2)
            ew = FakeEventWriter()

            code, body = rest_post(h1, {"action": "import", "filename": "feed.tar.gz"})
            self.assertEqual(code, 202)
            job_id = body["job_id"]

            # SH2 lacks feed.tar.gz and ticks repeatedly -> MUST NOT consume or fail it!
            for _ in range(3):
                w2._run_once("main", {}, ew)
            req = feed_worker.read_request(kv)
            self.assertIsNotNone(req)
            self.assertEqual(req["state"], "pending")
            self.assertEqual(req["job_id"], job_id)
            self.assertEqual(importer.import_status(kv)["state"], "queued")
            self.assertIsNone(importer.read_lease(kv))

            # SH1 holds feed.tar.gz and ticks -> imports cleanly!
            w1._run_once("main", {}, ew)
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(importer.current_state(kv)["bundle_version"], "v-sh1")
            self.assertEqual(importer.current_state(kv)["job_id"], job_id)
            self.assertEqual(importer.import_status(kv)["state"], "done")

            # Verify no delete-then-insert happened on import_request during pending->running.
            req_deletes = [
                op for op in kv.ops
                if op[0] == "delete"
                and op[1] == importer.STATE_COLLECTION
                and op[2].get("_key") == importer.REQUEST_KEY
            ]
            # Only ONE delete at the very end, and it was conditional on job_id + lease!
            self.assertEqual(len(req_deletes), 1)
            self.assertEqual(req_deletes[0][2].get("job_id"), job_id)
            self.assertIn("lease", req_deletes[0][2])

    def test_shc_member_without_archive_never_consumes_unowned_pending_import(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            make_bundle(d1 / "legacy.tar.gz", version="v-legacy")

            # Legacy / unowned queued request (owner == "") on a cluster.
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.REQUEST_KEY,
                "action": "import",
                "filename": "legacy.tar.gz",
                "owner": "",
                "requested_by": "admin",
                "requested_at": int(time.time()),
                "state": "pending",
            })
            importer._write_status(kv, state="queued", message="waiting")

            w1 = make_worker(FakeService(kv, member="sh1", clustered=True), d1)
            w2 = make_worker(FakeService(kv, member="sh2", clustered=True), d2)
            ew = FakeEventWriter()

            # SH2 lacks legacy.tar.gz -> MUST NOT consume or fail!
            w2._run_once("main", {}, ew)
            req = feed_worker.read_request(kv)
            self.assertIsNotNone(req)
            self.assertEqual(req["state"], "pending")
            self.assertEqual(importer.import_status(kv)["state"], "queued")

            # SH1 has legacy.tar.gz -> imports cleanly!
            w1._run_once("main", {}, ew)
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(importer.current_state(kv)["bundle_version"], "v-legacy")
            self.assertIsNone(feed_worker.read_request(kv))

    def test_shc_member_with_stale_same_filename_does_not_steal_newer_bundle(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            # SH2 has an OLD bundle with the exact same filename.
            make_bundle(d2 / "feed.tar.gz", version="old-v1", n_ranges=2, n_advisories=1)
            # SH1 has the NEW bundle queued by the operator.
            make_bundle(d1 / "feed.tar.gz", version="new-v2", n_ranges=6, n_advisories=3)

            svc1 = FakeService(kv, member="sh1", clustered=True)
            svc2 = FakeService(kv, member="sh2", clustered=True)
            h1 = make_handler(svc1, d1)
            w1 = make_worker(svc1, d1)
            w2 = make_worker(svc2, d2)
            ew = FakeEventWriter()

            code, _ = rest_post(h1, {"action": "import", "filename": "feed.tar.gz"})
            self.assertEqual(code, 202)

            # SH2 ticks first -> sees mismatched bundle_id / size -> MUST skip!
            w2._run_once("main", {}, ew)
            self.assertEqual(feed_worker.read_request(kv)["state"], "pending")
            self.assertEqual(importer.live_generation(kv), 0)

            # SH1 ticks -> imports new-v2!
            w1._run_once("main", {}, ew)
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(importer.current_state(kv)["bundle_version"], "new-v2")
            self.assertEqual(importer.current_state(kv)["range_count"], 6)

    def test_two_workers_with_shared_archive_compete_atomically_single_import(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            shared = Path(td) / "shared"
            shared.mkdir()
            make_bundle(shared / "shared.tar.gz", version="v-shared", n_ranges=10, n_advisories=5)

            svc1 = FakeService(kv, member="sh1", clustered=True)
            svc2 = FakeService(kv, member="sh2", clustered=True)
            h1 = make_handler(svc1, shared)
            w1 = make_worker(svc1, shared)
            w2 = make_worker(svc2, shared)

            code, _ = rest_post(h1, {"action": "import", "filename": "shared.tar.gz"})
            self.assertEqual(code, 202)

            import_calls = []
            orig_import = importer.import_bundle
            barrier = threading.Barrier(2)

            def wrapped_import(*args, **kwargs):
                import_calls.append(kwargs.get("owner"))
                return orig_import(*args, **kwargs)

            def run_worker(worker):
                barrier.wait()
                worker._run_once("main", {}, FakeEventWriter())

            with mock.patch.object(importer, "import_bundle", side_effect=wrapped_import):
                t1 = threading.Thread(target=run_worker, args=(w1,))
                t2 = threading.Thread(target=run_worker, args=(w2,))
                t1.start()
                t2.start()
                t1.join(timeout=10)
                t2.join(timeout=10)

            # Exactly ONE worker ran the import!
            self.assertEqual(len(import_calls), 1)
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(kv["riskability_ranges"].data.count(), 10)
            self.assertEqual(importer.import_status(kv)["state"], "done")
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))

    def test_fetch_with_staged_local_source_file_not_consumed_by_other_member(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1, d2 = Path(td) / "sh1", Path(td) / "sh2"
            d1.mkdir()
            d2.mkdir()
            (d1 / "kev.json").write_text('{"vulnerabilities": []}', encoding="utf-8")

            svc1 = FakeService(kv, member="sh1", clustered=True)
            svc2 = FakeService(kv, member="sh2", clustered=True)
            h1 = make_handler(svc1, d1)
            w1 = make_worker(svc1, d1)
            w2 = make_worker(svc2, d2)
            ew = FakeEventWriter()

            code, body = rest_post(h1, {"action": "fetch", "kev_file": "kev.json"})
            self.assertEqual(code, 202)
            req = feed_worker.read_request(kv)
            # Stored as basename, not leaking local path!
            self.assertEqual(req["kev_file"], "kev.json")

            # Also test unowned fetch with local kev_file: SH2 must still skip!
            unowned_req = dict(req, owner="")
            kv[importer.STATE_COLLECTION].data.batch_save(unowned_req)
            w2._run_once("main", {}, ew)
            self.assertEqual(feed_worker.read_request(kv)["state"], "pending")

            # Restore owner="sh1", verify SH2 still skips.
            kv[importer.STATE_COLLECTION].data.batch_save(req)
            w2._run_once("main", {}, ew)
            self.assertEqual(feed_worker.read_request(kv)["state"], "pending")

            # SH1 runs fetch with mocked build_bundle (offline!).
            captured_kev = []

            def fake_build(out_path, **kwargs):
                captured_kev.append(kwargs.get("kev_file"))
                if kwargs.get("log"):
                    kwargs["log"]("building test bundle")
                make_bundle(Path(out_path), version=kwargs.get("version", "online"))

            with mock.patch.object(buildlib, "build_bundle", side_effect=fake_build):
                w1._run_once("main", {}, ew)

            self.assertEqual(len(captured_kev), 1)
            self.assertEqual(Path(captured_kev[0]).resolve(), (d1 / "kev.json").resolve())
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(importer.import_status(kv)["state"], "done")
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))

    # ------------------------------------------------------------------
    # 8. Orphan / expired lease recovery & idempotency
    # ------------------------------------------------------------------

    def test_expired_lease_recovery_after_flip_marks_done_and_cleans_old_gen(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            b1 = Path(td) / "b1.tar.gz"
            b2 = Path(td) / "b2.tar.gz"
            make_bundle(b1, version="v1", n_ranges=2, n_advisories=2)
            make_bundle(b2, version="v2", n_ranges=3, n_advisories=2)
            importer.import_bundle(str(b1), kv, imported_by="init")

            # Seed gen 2 rows + flipped current with job_id="job-2" while leaving
            # gen 1 rows behind and simulating crash during cleaning.
            kv["riskability_advisories"].data.batch_save(
                {"_key": "g1:leftover", "gen": 1, "advisory_id": "OLD-1"}
            )
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATE_KEY,
                "generation": 2,
                "job_id": "job-2",
                "bundle_version": "v2",
                "imported_at": int(time.time()),
            })
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATUS_KEY,
                "state": "cleaning",
                "generation": 2,
                "job_id": "job-2",
                "owner": "sh1",
                "updated_at": int(time.time()) - 400,
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.REQUEST_KEY,
                "job_id": "job-2",
                "action": "import",
                "owner": "sh1",
                "lease": "dead-tok",
                "state": "running",
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.LEASE_KEY,
                "kind": "lease",
                "lease": "dead-tok",
                "owner": "sh1",
                "job_id": "job-2",
                "until": int(time.time()) - 5,
            })

            w2 = make_worker(FakeService(kv, member="sh2", clustered=True), Path(td))
            w2._run_once("main", {}, FakeEventWriter())

            self.assertEqual(importer.import_status(kv)["state"], "done")
            self.assertEqual(importer.import_status(kv)["generation"], 2)
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))
            # Stale gen 1 row was cleaned up!
            gen1 = kv["riskability_advisories"].data.query(query=json.dumps({"gen": 1}))
            self.assertEqual(gen1, [])

    def test_expired_lease_recovery_before_flip_marks_failed_and_clears_request(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATUS_KEY,
                "state": "importing",
                "generation": 1,
                "job_id": "job-dead",
                "owner": "sh1",
                "updated_at": int(time.time()) - 400,
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.REQUEST_KEY,
                "job_id": "job-dead",
                "action": "import",
                "owner": "sh1",
                "lease": "dead-tok",
                "state": "running",
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.LEASE_KEY,
                "kind": "lease",
                "lease": "dead-tok",
                "owner": "sh1",
                "job_id": "job-dead",
                "until": int(time.time()) - 5,
            })

            w2 = make_worker(FakeService(kv, member="sh2", clustered=True), Path(td))
            w2._run_once("main", {}, FakeEventWriter())

            self.assertEqual(importer.import_status(kv)["state"], "failed")
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))

    def test_idempotent_pending_request_already_live_does_not_reimport(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            d1 = Path(td) / "sh1"
            d1.mkdir()
            make_bundle(d1 / "b.tar.gz", version="v1")
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATE_KEY,
                "generation": 3,
                "job_id": "already-done-job",
                "bundle_version": "v1",
                "imported_at": int(time.time()),
            })
            kv[importer.STATE_COLLECTION].data.insert({
                "_key": importer.REQUEST_KEY,
                "job_id": "already-done-job",
                "action": "import",
                "filename": "b.tar.gz",
                "owner": "sh1",
                "requested_at": int(time.time()),
                "state": "pending",
            })

            w1 = make_worker(FakeService(kv, member="sh1", clustered=True), d1)
            with mock.patch.object(importer, "import_bundle",
                                   side_effect=AssertionError("must not re-import")):
                w1._run_once("main", {}, FakeEventWriter())

            self.assertEqual(importer.live_generation(kv), 3)
            self.assertEqual(importer.import_status(kv)["state"], "done")
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))

    # ------------------------------------------------------------------
    # 9. Standalone preservation & REST GET / busy / stale-sweep checks
    # ------------------------------------------------------------------

    def test_standalone_end_to_end_and_missing_file_fails_cleanly(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            inc = Path(td) / "incoming"
            inc.mkdir()
            make_bundle(inc / "solo.tar.gz", version="solo-1", n_ranges=4, n_advisories=2)

            svc = FakeService(kv, member="standalone-sh", clustered=False)
            h = make_handler(svc, inc)
            w = make_worker(svc, inc)
            ew = FakeEventWriter()

            # Queue & run on standalone.
            code, body = rest_post(h, {"action": "import", "filename": "solo.tar.gz"})
            self.assertEqual(code, 202)
            self.assertTrue(body["queued"])

            w._run_once("main", {}, ew)
            self.assertEqual(importer.live_generation(kv), 1)
            self.assertEqual(svc.apps["riskability"].content["configured"], "1")

            # GET /riskability/feed returns expected payload + verify when idle.
            gcode, gbody = rest_get(h)
            self.assertEqual(gcode, 200)
            self.assertEqual(gbody["feed"]["generation"], 1)
            self.assertTrue(gbody["verify"]["consistent"])

            # GET omits verify while an active writer lease is held.
            active_lease = importer.acquire_lease(kv, owner="standalone-sh", ttl=60)
            try:
                gcode2, gbody2 = rest_get(h)
                self.assertEqual(gcode2, 200)
                self.assertNotIn("verify", gbody2)
                # And POST refuses while lease is active!
                pcode, _ = rest_post(h, {"action": "import", "filename": "solo.tar.gz"})
                self.assertEqual(pcode, 400)
            finally:
                active_lease.release()

            # On standalone, if the staged file disappears after queueing, the
            # owner fails the job cleanly rather than leaving it wedged forever.
            code3, _ = rest_post(h, {"action": "import", "filename": "solo.tar.gz"})
            self.assertEqual(code3, 202)
            (inc / "solo.tar.gz").unlink()
            w._run_once("main", {}, ew)
            self.assertEqual(importer.import_status(kv)["state"], "failed")
            self.assertIsNone(feed_worker.read_request(kv))
            self.assertIsNone(importer.read_lease(kv))

    def test_idle_stale_generation_sweep_respects_active_lease(self):
        kv = FakeKVStore()
        with tempfile.TemporaryDirectory() as td:
            kv[importer.STATE_COLLECTION].data.batch_save({
                "_key": importer.STATE_KEY,
                "generation": 2,
                "imported_at": int(time.time()),
            })
            kv["riskability_advisories"].data.batch_save(
                {"_key": "g1:0", "gen": 1, "advisory_id": "OLD"},
                {"_key": "g2:0", "gen": 2, "advisory_id": "NEW"},
            )
            w = make_worker(FakeService(kv, member="sh1", clustered=True), Path(td))

            # While a writer lease is active, idle tick must NOT sweep.
            active = importer.acquire_lease(kv, owner="sh2", ttl=60)
            try:
                w._run_once("main", {}, FakeEventWriter())
                self.assertEqual(kv["riskability_advisories"].data.count(), 2)
            finally:
                active.release()

            # Once lease is free, idle tick acquires lease, removes gen 1, keeps gen 2.
            w._run_once("main", {}, FakeEventWriter())
            remaining = kv["riskability_advisories"].data.all_docs()
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["gen"], 2)
            self.assertIsNone(importer.read_lease(kv))


if __name__ == "__main__":
    unittest.main(verbosity=2)
