"""Integration tests for managed collection without network or live credentials."""

import json
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from test_sources import Collection, CFG, PKG, batch, SourceStore, sources
from riskability import source_automation as auto

TOKEN = "abcdef01" * 8
API = dict(
    CFG,
    url="https://inventory.example.org/assets",
    auth_type="bearer",
    transport="api",
    interval_minutes=15,
    snapshot=True,
)
PUSH = dict(CFG, transport="push")
DIRECTORY = dict(CFG, transport="directory", interval_minutes=5)
OTHER = dict(PKG, device_id="d2", hostname="web2.example")


class Vault(list):
    def create(self, secret, name, realm):
        self.append(
            SimpleNamespace(
                content=dict(realm=realm, username=name, clear_password=secret)
            )
        )


class Automation(unittest.TestCase):
    def setUp(self):
        names = (
            "sourcehead",
            "sourcecontrol",
            "sourcestate",
            "sourcecurrent",
            "findings_state",
            "sourcehealth",
        )
        self.service = SimpleNamespace(
            storage_passwords=Vault(),
            kvstore={
                "riskability_" + n: SimpleNamespace(data=Collection()) for n in names
            },
        )
        self.store = SourceStore(self.service, "admin")
        self.scheduler = SourceStore(self.service, "scheduled", scheduled=True)
        self.push = SourceStore(self.service, "push/producer")

    def commit(self, cfg=PUSH, secret=TOKEN, data=None):
        rev = self.store.revision()
        staged = self.store.preview(rev, cfg, data or {"mode": "configure"}, secret)[
            "preview"
        ]
        self.store.apply(rev, staged["token"])
        return staged

    def send(self, data, sid="one", token=TOKEN):
        return self.push.ingest(dict(source_id=sid, token=token, batch=data))

    def entry(self):
        return self.store.status()["sources"][0]

    def test_scoped_delivery_and_no_returned_secrets(self):
        self.commit()
        self.assertEqual(self.entry()["stats"]["health"], "waiting")
        for sid, token in [("two", TOKEN), ("one", "x" * 64), ("one", None)]:
            with self.assertRaises(PermissionError):
                self.send(batch([PKG]), sid, token)
        first = self.send(batch([PKG]))
        self.assertFalse(first["duplicate"])
        self.assertTrue(self.send(batch([PKG]))["duplicate"])
        self.assertEqual(self.store.revision(), first["revision"])
        self.assertEqual(self.entry()["stats"]["health"], "healthy")
        self.assertNotIn(TOKEN, str(self.store.control.rows))
        for key in ["token_hash", "credential_ref", "delivery_hash", TOKEN]:
            self.assertNotIn(key, str(self.store.status()))
        with self.assertRaisesRegex(ValueError, "different payload"):
            self.send(batch([OTHER]))
        self.assertEqual(self.entry()["stats"]["health"], "error")
        self.assertEqual(self.store.revision(), first["revision"])
        self.send(batch([PKG], 2))
        self.assertEqual(self.entry()["stats"]["health"], "healthy")

    def test_rotation_only_on_apply_and_pause_blocks(self):
        self.commit()
        current = self.store.revision()
        staged = self.store.preview(current, PUSH, {"mode": "configure"}, "z" * 64)
        with self.assertRaises(PermissionError):
            self.send(batch([PKG]), token="z" * 64)
        self.store.apply(current, staged["preview"]["token"])
        with self.assertRaises(PermissionError):
            self.send(batch([PKG]))
        self.store.post(
            dict(revision=self.store.revision(), action="pause", source_id="one")
        )
        with self.assertRaisesRegex(ValueError, "paused"):
            self.send(batch([PKG]), token="z" * 64)
        self.assertEqual(self.entry()["stats"]["health"], "paused")
        self.store.post(
            dict(revision=self.store.revision(), action="resume", source_id="one")
        )
        self.send(batch([PKG]), token="z" * 64)

    def test_snapshot_limit_and_verified_removals(self):
        self.commit()
        self.send(batch([PKG, OTHER]))
        rev = self.store.revision()
        for data in [
            batch([OTHER], 2),
            batch([OTHER], 2, complete=False),
            batch([OTHER], 2, expected_count=2),
            batch([], 2),
            batch([OTHER], 3),
        ]:
            with self.assertRaises(ValueError):
                self.send(data)
            self.assertEqual(rev, self.store.revision())
        self.commit(dict(PUSH, max_removal_percent=50), secret="")
        self.assertEqual(self.send(batch([OTHER], 2))["records"], 1)
        self.assertEqual(self.entry()["stats"]["sequence"], 2)
        self.assertEqual(self.entry()["stats"]["failures"], 0)
        self.assertEqual(
            self.send(batch([dict(OTHER, version="2")], 3, "delta"))["records"], 1
        )
        self.assertEqual(self.entry()["sample"][0]["version"], "2")
        before = self.entry()["stats"]["last_data"]
        self.send(batch([], 4, "heartbeat", data=""))
        self.assertEqual(self.entry()["stats"]["last_data"], before)

    def test_timing_and_health(self):
        for minutes in (0, -1, 6, 10081, "5m"):
            with self.assertRaises(ValueError):
                sources.configuration(dict(DIRECTORY, interval_minutes=minutes))
        cfg = sources.configuration(dict(DIRECTORY, stale_hours=1))
        base = auto.empty_stats(6000)
        self.assertEqual(auto.health(cfg, base, None, None, 6001)["health"], "waiting")
        poll = {"at": 6003, "sequence": 0}
        self.assertEqual(auto.health(cfg, base, poll, None, 6003)["next_run"], 6300)
        self.assertEqual(auto.health(cfg, base, poll, None, 6610)["health"], "overdue")
        self.assertEqual(
            auto.health(cfg, base, dict(poll, at=9900), None, 9901)["health"], "stale"
        )
        self.assertEqual(
            auto.health(dict(cfg, paused=True), base, poll, None, 9999)["next_run"], 0
        )

    def test_directory_order_recovery_and_poll(self):
        with patch("riskability.source_inbox.ensure_inbox") as create:
            self.commit(DIRECTORY, "")
            create.assert_called_once_with("one")
        with (
            patch(
                "riskability.source_inbox.read_next",
                side_effect=[batch([PKG]), batch([OTHER], 2, "delta"), None],
            ) as read,
            patch("riskability.source_inbox.acknowledge") as done,
        ):
            results = list(self.scheduler.refresh())
            self.assertEqual(results[0]["records"], 2)
            self.assertEqual(done.call_count, 2)
            self.assertEqual(read.call_count, 3)
            self.assertEqual(list(self.scheduler.refresh()), [])
        rev = self.store.revision()
        with patch(
            "riskability.source_inbox.read_next",
            side_effect=ValueError("Invalid checksum"),
        ):
            with self.assertRaisesRegex(ValueError, "checksum"):
                self.store.run("one", rev)
        self.assertEqual(rev, self.store.revision())
        self.assertEqual(self.entry()["stats"]["failures"], 1)
        with (
            patch("riskability.source_inbox.read_next", return_value=None),
            patch("time.time", return_value=time.time() + 360),
        ):
            list(self.scheduler.refresh())
            self.assertEqual(self.entry()["stats"]["health"], "healthy")

    def test_vault_change_and_secret_binding(self):
        now = int(time.time())
        with patch("riskability.source_api.fetch_api", return_value=[PKG]) as fetch:
            self.commit(API, "vendor-key", batch([PKG]))
            self.assertEqual(fetch.call_args.args[1], "vendor-key")
            self.assertNotIn("vendor-key", str(self.store.control.rows))
            self.assertNotIn("credential_ref", str(self.store.status()))
            self.assertTrue(self.entry()["config"]["has_secret"])
            with self.assertRaisesRegex(ValueError, "credential"):
                self.commit(
                    dict(API, url="https://other.example.org/assets"),
                    "",
                    batch([PKG], 2),
                )
            self.assertEqual(fetch.call_count, 1)
            with patch("time.time", return_value=now + 1200):
                self.assertEqual(list(self.scheduler.refresh())[0]["status"], "ok")
                self.assertEqual(fetch.call_args.args[1], "vendor-key")
                self.assertEqual(self.entry()["stats"]["sequence"], 2)
                self.assertFalse(list(self.scheduler.refresh()))
        rev = self.store.revision()
        with patch("riskability.source_api.fetch_api", return_value=[]):
            with self.assertRaisesRegex(ValueError, "No API records"):
                self.store.run("one", rev)
        self.assertEqual(self.store.revision(), rev)

    def test_index_and_directory_are_independent(self):
        cfg = dict(
            CFG,
            transport="index",
            index="workstations",
            sourcetype="endpoint:sw",
            interval_minutes=30,
        )
        with patch(
            "riskability.source_store.read_events",
            return_value=[dict(PKG, _time=int(time.time()) - 5)],
        ):
            self.commit(cfg, "", batch([PKG], 1, "delta"))
        with patch("riskability.source_inbox.ensure_inbox"):
            self.commit(dict(DIRECTORY, source_id="two"), "")
        with (
            patch(
                "riskability.source_inbox.read_next",
                side_effect=ValueError("bad manifest"),
            ),
            patch("riskability.source_store.read_events", return_value=[]) as index,
        ):
            self.assertEqual(list(self.scheduler.refresh())[0]["status"], "failed")
            index.assert_not_called()
            with patch("time.time", return_value=time.time() + 2000):
                self.assertEqual(
                    {row["status"] for row in self.scheduler.refresh()},
                    {"ok", "failed"},
                )
                index.assert_called_once()
        self.assertEqual(self.entry()["stats"]["records"], 1)


if __name__ == "__main__":
    unittest.main()
