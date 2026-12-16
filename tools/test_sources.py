"""State, publication and cross-source acceptance tests without a Splunk instance."""

import json
import sys
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(
    0, str(Path(__file__).resolve().parents[1] / "app" / "riskability" / "bin")
)
from riskability import match, sources
from riskability.source_store import SourceStore

NOW = int(time.time()) - 600
CFG = dict(
    source_id="one",
    label="First",
    transport="file",
    scope="workstations",
    profile="generic",
)
PKG = dict(
    kind="software",
    device_id="device-a",
    hostname="web.example",
    name="demo",
    type="npm",
    version="1.0",
    record_id="pkg",
)
ASSET = dict(kind="asset", device_id="device-a", hostname="web.example", os_id="linux")


def batch(rows, seq=1, mode="snapshot", **kwargs):
    base = dict(
        mode=mode,
        batch_id=f"batch-{seq}",
        sequence=seq,
        data=json.dumps(rows),
        format="json",
        complete=True,
        expected_count=len(rows),
        observed_at=NOW + seq,
    )
    base.update(kwargs)
    return base


class Collection:
    def __init__(self):
        self.rows = {}
        self.partial = False

    def query(self, query, skip=0, limit=1000, **kwargs):
        return [
            r
            for r in self.rows.values()
            if all(r.get(k) == v for k, v in query.items())
        ][skip : skip + limit]

    def insert(self, row):
        if row["_key"] in self.rows:
            raise RuntimeError("duplicate key")
        self.rows[row["_key"]] = row

    def batch_save(self, *rows):
        for row in rows:
            self.rows[row["_key"]] = row
            if self.partial:
                return

    def delete(self, query):
        match = json.loads(query)
        key = match["_key"]
        if self.rows.get(key, {}).get("lease") == match.get("lease"):
            self.rows.pop(key, None)


class State(unittest.TestCase):
    def setUp(self):
        self.cfg = sources.configuration(CFG)
        self.old, self.info, _ = sources.changes(
            self.cfg, batch([PKG, ASSET]), {}, {}, NOW + 100
        )

    def update(self, rows, seq=2, mode="snapshot", **kwargs):
        return sources.changes(
            self.cfg, batch(rows, seq, mode, **kwargs), self.old, self.info, NOW + 100
        )

    def test_partial_or_ambiguous_never_replaces(self):
        for opts in [
            dict(complete=False),
            dict(expected_count=3),
            dict(observed_at=NOW),
            dict(seq=3),
            dict(batch_id="batch-1"),
        ]:
            with self.subTest(opts), self.assertRaises(ValueError):
                self.update([PKG], **opts)
        for rows in (
            [ASSET],
            [PKG, dict(PKG, version="2")],
            [dict(PKG, device_id="")],
            [dict(PKG, version="")],
            [dict(PKG, observed_at=NOW - 1000)],
        ):
            with self.assertRaises(ValueError):
                self.update(rows)
        self.assertEqual(len(self.old), 2)
        with self.assertRaises(ValueError):
            self.update(
                [dict(PKG, operation="remove", record_id="missing")], mode="delta"
            )

    def test_explicit_delete_tombstone_and_replay(self):
        state, info, impact = self.update(
            [
                dict(
                    kind="software",
                    device_id="device-a",
                    operation="remove",
                    record_id="pkg",
                )
            ],
            mode="delta",
        )
        self.assertEqual((impact["removed"], info["software"]), (1, 0))
        records, _ = sources.resolve({"one": state}, {"one": self.cfg})
        self.assertEqual(
            {r["evidence_kind"] for r in records}, {"empty", "summary", "asset"}
        )
        with self.assertRaises(ValueError):
            sources.changes(
                self.cfg,
                batch([dict(PKG, observed_at=NOW)], 3, "delta"),
                state,
                info,
                NOW + 100,
            )

    def test_heartbeat_cannot_advance_inventory(self):
        state, info, impact = self.update([], mode="heartbeat", data="")
        self.assertEqual(state, self.old)
        self.assertEqual(info["last_data"], self.info["last_data"])
        self.assertGreater(info["last_contact"], self.info["last_contact"])
        self.assertEqual(sum(impact.values()), 0)

    def test_conflicts_and_authority(self):
        cfg2 = sources.configuration(dict(CFG, source_id="two", priority=80))
        other, _, _ = sources.changes(
            cfg2, batch([dict(PKG, version="2.0")]), {}, {}, NOW + 100
        )
        configs = {"one": self.cfg, "two": cfg2}
        docs, conflicts = sources.resolve({"one": self.old, "two": other}, configs)
        self.assertEqual(len([r for r in docs if r["evidence_kind"] == "software"]), 2)
        self.assertGreater(conflicts["one"], 0)
        cfg2["identities"] = {"device-a": sources.identity(self.cfg, "device-a")}
        other, _, _ = sources.changes(
            cfg2, batch([dict(PKG, version="2.0")]), {}, {}, NOW + 100
        )
        docs, conflicts = sources.resolve({"one": self.old, "two": other}, configs)
        apps = [r for r in docs if r["evidence_kind"] == "software"]
        self.assertEqual(len(apps), 1)
        self.assertEqual(
            (apps[0]["version"], apps[0]["os_id"], apps[0]["provenance"]),
            ("2.0", "linux", "one two"),
        )

    def test_keys_and_installation_identity(self):
        self.assertEqual(
            match.finding_key(PKG, "test"),
            match.finding_key(dict(PKG, version="2.0"), "test"),
        )
        self.assertNotEqual(
            match.finding_key(PKG, "test"),
            match.finding_key(dict(PKG, installation_id="other"), "test"),
        )
        state, _, _ = self.update([PKG, dict(PKG, record_id="other")])
        with self.assertRaises(ValueError):
            sources.resolve({"one": state}, {"one": self.cfg})

    def test_explicit_permit_and_scanner_separation(self):
        row = dict(
            kind="flow",
            src_ip="192.0.2.1",
            dest_ip="192.0.2.2",
            port=8080,
            protocol="tcp",
        )
        scanner = dict(
            kind="external_finding",
            device_id="device-a",
            finding_id="scanner-1",
            advisory_id="CVE-2025-1111",
            status="open",
        )
        for action, expected in [("deny", 0), ("allowed", 1), ("", 0)]:
            state, _, _ = self.update([dict(row, action=action), scanner], mode="delta")
            docs, _ = sources.resolve({"one": state}, {"one": self.cfg})
            self.assertEqual(sum(r["evidence_kind"] == "flow" for r in docs), expected)
            self.assertEqual(
                sum(r["evidence_kind"] == "external_finding" for r in docs), 1
            )
            self.assertEqual(sum(r["evidence_kind"] == "software" for r in docs), 1)

    def test_scope_and_index_literals(self):
        for field in ("index", "sourcetype", "scope", "source_id"):
            cfg = dict(
                CFG, transport="index", index="devices", sourcetype="endpoint:inventory"
            )
            cfg[field] = "not a literal"
            with self.assertRaises(ValueError):
                sources.configuration(cfg)


class Publication(unittest.TestCase):
    def setUp(self):
        names = (
            "sourcehead",
            "sourcecontrol",
            "sourcestate",
            "sourcecurrent",
            "findings_state",
        )
        self.service = SimpleNamespace(
            kvstore={
                "riskability_" + n: SimpleNamespace(data=Collection()) for n in names
            }
        )
        self.store = SourceStore(self.service, "admin")

    def draft(self, rows=None):
        request = dict(
            action="preview",
            revision="0",
            config=CFG,
            batch=batch(rows or [PKG, ASSET]),
        )
        return self.store.post(request)["preview"]["token"]

    def test_private_stage_race_and_failed_write(self):
        first = self.draft()
        second = self.draft()
        self.assertEqual(self.store.revision(), "0")
        self.assertFalse(self.store.current.rows)
        with self.assertRaises(ValueError):
            SourceStore(self.service, "someone-else").apply("0", first)
        self.store.current.partial = True
        with self.assertRaises(ValueError):
            self.store.apply("0", first)
        self.assertEqual(self.store.revision(), "0")
        self.store.current.partial = False
        self.store.apply("0", second)
        with self.assertRaises(ValueError):
            self.store.apply("0", first)
        self.assertEqual(self.store.revision(), second)
        self.assertEqual(self.store.status()["sources"][0]["stats"]["records"], 2)

    def test_page_boundary_pause_and_resume(self):
        rows = [dict(PKG, name=f"pkg{i}", record_id=str(i)) for i in range(1001)]
        token = self.draft(rows)
        self.store.apply("0", token)
        for action, paused in [("pause", True), ("resume", False)]:
            self.store.post(
                dict(action=action, source_id="one", revision=self.store.revision())
            )
            saved = self.store.status()["sources"][0]
            self.assertEqual(saved["config"]["paused"], paused)
            self.assertEqual(saved["stats"]["records"], 1001)
        self.assertEqual(len(self.store.status()["audit"]), 3)

    def test_staged_expiry(self):
        token = self.draft()
        with (
            patch("riskability.source_store.time.time", return_value=NOW + 10000),
            self.assertRaises(ValueError),
        ):
            self.store.apply("0", token)
        self.assertEqual(self.store.revision(), "0")


if __name__ == "__main__":
    unittest.main()
