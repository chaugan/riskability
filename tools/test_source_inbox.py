"""Unit, security, and end-to-end tests for source_inbox and riskability-send.

Runs completely offline with Python 3.9+ stdlib only (no Splunk instance, no
external network requests, no third-party dependencies).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.server
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
BIN_DIR = REPO_ROOT / "app" / "riskability" / "bin"
SEND_PATH = REPO_ROOT / "tools" / "riskability-send"

sys.path.insert(0, str(BIN_DIR))
from riskability import source_inbox, sources  # noqa: E402


def _load_send_module():
    loader = importlib.machinery.SourceFileLoader("riskability_send_mod", str(SEND_PATH))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    assert spec is not None
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


send_cli = _load_send_module()

NOW = int(time.time()) - 60

SAMPLE_CFG = sources.configuration(
    {
        "source_id": "cmdb-west",
        "label": "CMDB West",
        "transport": "file",
        "scope": "workstations",
        "profile": "generic",
    }
)

SAMPLE_CSV = (
    "kind,device_id,hostname,record_id,type,name,version,purl,path,os_id,os_version_id\n"
    "asset,dev-1,ws-01,os,,,,,,ubuntu,24.04\n"
    "software,dev-1,ws-01,pkg-1,deb,openssl,3.0.13,pkg:deb/ubuntu/openssl@3.0.13,/usr/bin/openssl,ubuntu,24.04\n"
)

SAMPLE_DELTA_JSON = json.dumps(
    [
        {
            "kind": "software",
            "operation": "remove",
            "device_id": "dev-1",
            "record_id": "pkg-1",
        }
    ]
)

SAMPLE_NDJSON = (
    json.dumps({"kind": "asset", "device_id": "dev-2", "hostname": "ws-02", "os_id": "debian"})
    + "\n"
    + json.dumps(
        {
            "kind": "software",
            "device_id": "dev-2",
            "hostname": "ws-02",
            "record_id": "pkg-2",
            "type": "npm",
            "name": "express",
            "version": "4.19.2",
        }
    )
    + "\n"
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_manifest_and_data(
    source_dir: str,
    *,
    sequence: int,
    mode: str = "snapshot",
    fmt: str = "csv",
    data_name: str = "1.csv",
    data_bytes: bytes = SAMPLE_CSV.encode("utf-8"),
    manifest_overrides: dict | None = None,
    manifest_name: str | None = None,
) -> tuple[str, str | None]:
    data_path: str | None = None
    manifest: dict = {
        "schema_version": 1,
        "source_id": os.path.basename(source_dir),
        "sequence": sequence,
        "batch_id": f"batch-{sequence}",
        "mode": mode,
        "observed_at": NOW + sequence,
    }
    if mode != "heartbeat":
        data_path = os.path.join(source_dir, data_name)
        with open(data_path, "wb") as fh:
            fh.write(data_bytes)
        manifest["format"] = fmt
        manifest["file"] = data_name
        manifest["sha256"] = _sha256_bytes(data_bytes)
        manifest["size_bytes"] = len(data_bytes)
        if mode == "snapshot":
            manifest["complete"] = True
            manifest["expected_count"] = 2
    if manifest_overrides:
        for k, v in manifest_overrides.items():
            if v is _DELETE:
                manifest.pop(k, None)
            else:
                manifest[k] = v
    m_name = manifest_name or f"{sequence}.ready.json"
    m_path = os.path.join(source_dir, m_name)
    with open(m_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh)
    return m_path, data_path


_DELETE = object()


class SourceInboxTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.splunk_home = os.path.join(self.tmp.name, "splunk")
        os.makedirs(self.splunk_home, mode=0o750)
        self.env_patch = patch.dict(os.environ, {"SPLUNK_HOME": self.splunk_home})
        self.env_patch.start()

    def tearDown(self):
        self.env_patch.stop()
        self.tmp.cleanup()

    def test_inbox_root_env_and_validation(self):
        self.assertEqual(
            source_inbox.inbox_root(),
            os.path.join(self.splunk_home, "var", "lib", "riskability", "inbox"),
        )
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(
                source_inbox.inbox_root(),
                os.path.join("/opt/splunk", "var", "lib", "riskability", "inbox"),
            )
        with patch.dict(os.environ, {"SPLUNK_HOME": "relative/path"}):
            with self.assertRaises(ValueError):
                source_inbox.inbox_root()
        with patch.dict(os.environ, {"SPLUNK_HOME": "/opt/splunk\nnewline"}):
            with self.assertRaises(ValueError):
                source_inbox.inbox_root()

    def test_ensure_inbox_creates_secure_dirs_and_rejects_bad_ids(self):
        sdir = source_inbox.ensure_inbox("cmdb-west")
        self.assertEqual(sdir, os.path.join(source_inbox.inbox_root(), "cmdb-west"))
        self.assertTrue(os.path.isdir(sdir))
        self.assertTrue(os.path.isdir(os.path.join(sdir, "processed")))
        if os.name == "posix":
            mode = stat.S_IMODE(os.lstat(sdir).st_mode)
            self.assertEqual(mode & 0o007, 0)
        # Idempotent second call.
        self.assertEqual(source_inbox.ensure_inbox("cmdb-west"), sdir)

        for bad_id in (
            "",
            ".",
            "..",
            "../etc",
            "a/b",
            "a\\b",
            ".hidden",
            "has space",
            "native-swinv",
            "a" * 97,
            "bad\x00id",
        ):
            with self.subTest(bad_id=bad_id), self.assertRaises(ValueError):
                source_inbox.ensure_inbox(bad_id)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink/permission checks")
    def test_ensure_inbox_rejects_symlinks_and_world_writable(self):
        outside = os.path.join(self.tmp.name, "outside")
        os.makedirs(outside, mode=0o750)
        parent = os.path.join(self.splunk_home, "var", "lib", "riskability")
        os.makedirs(parent, mode=0o750)

        # Symlink at inbox root.
        os.symlink(outside, os.path.join(parent, "inbox"))
        with self.assertRaises(ValueError):
            source_inbox.ensure_inbox("cmdb-west")
        os.unlink(os.path.join(parent, "inbox"))

        # Symlink at source_id dir.
        os.makedirs(os.path.join(parent, "inbox"), mode=0o750)
        os.symlink(outside, os.path.join(parent, "inbox", "cmdb-west"))
        with self.assertRaises(ValueError):
            source_inbox.ensure_inbox("cmdb-west")
        os.unlink(os.path.join(parent, "inbox", "cmdb-west"))

        # Regular file occupying source_id dir.
        with open(os.path.join(parent, "inbox", "cmdb-west"), "w", encoding="utf-8") as fh:
            fh.write("x")
        with self.assertRaises(ValueError):
            source_inbox.ensure_inbox("cmdb-west")
        os.unlink(os.path.join(parent, "inbox", "cmdb-west"))

        # World-writable source dir.
        sdir = source_inbox.ensure_inbox("cmdb-west")
        os.chmod(sdir, 0o777)
        try:
            with self.assertRaises(ValueError):
                source_inbox.read_next("cmdb-west", 1)
        finally:
            os.chmod(sdir, 0o750)

        # Symlink at processed dir.
        os.rmdir(os.path.join(sdir, "processed"))
        os.symlink(outside, os.path.join(sdir, "processed"))
        with self.assertRaises(ValueError):
            source_inbox.ensure_inbox("cmdb-west")

    def test_read_next_empty_and_temp_files_returns_none(self):
        # Registered sources must distinguish a missing mount from an idle inbox.
        with self.assertRaisesRegex(ValueError, "shared mount"):
            source_inbox.read_next("cmdb-west", 1, require_directory=True)
        # Missing directory returns None cleanly for discovery callers.
        self.assertIsNone(source_inbox.read_next("cmdb-west", 1))
        sdir = source_inbox.ensure_inbox("cmdb-west")
        self.assertIsNone(source_inbox.read_next("cmdb-west", 1))
        # Staging temp files and unreferenced data files are ignored.
        with open(os.path.join(sdir, ".tmp.1.ready.json"), "w", encoding="utf-8") as fh:
            fh.write("{}")
        with open(os.path.join(sdir, "1.csv"), "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CSV)
        self.assertIsNone(source_inbox.read_next("cmdb-west", 1))

    def test_full_lifecycle_snapshot_delta_heartbeat_with_sources_changes(self):
        sdir = source_inbox.ensure_inbox("cmdb-west")
        # 1. CSV snapshot
        _write_manifest_and_data(sdir, sequence=1, mode="snapshot", fmt="csv", data_name="1.csv")
        b1 = source_inbox.read_next("cmdb-west", 1)
        self.assertIsNotNone(b1)
        assert b1 is not None
        self.assertEqual(b1["sequence"], 1)
        self.assertEqual(b1["mode"], "snapshot")
        self.assertEqual(b1["format"], "csv")
        self.assertTrue(b1["complete"])
        self.assertEqual(b1["expected_count"], 2)

        state, info, diff = sources.changes(SAMPLE_CFG, b1, {}, {}, NOW + 100)
        self.assertEqual(info["sequence"], 1)
        self.assertEqual(info["records"], 2)
        self.assertEqual(diff["added"], 2)

        ack1 = source_inbox.acknowledge("cmdb-west", b1)
        self.assertTrue(ack1["archived"])
        self.assertFalse(os.path.exists(os.path.join(sdir, "1.ready.json")))
        self.assertFalse(os.path.exists(os.path.join(sdir, "1.csv")))
        self.assertTrue(os.path.exists(os.path.join(sdir, "processed", "1.ready.json")))
        self.assertTrue(os.path.exists(os.path.join(sdir, "processed", "1.csv")))

        # 2. JSON delta removal
        _write_manifest_and_data(
            sdir,
            sequence=2,
            mode="delta",
            fmt="json",
            data_name="2.json",
            data_bytes=SAMPLE_DELTA_JSON.encode("utf-8"),
        )
        b2 = source_inbox.read_next("cmdb-west", 2)
        assert b2 is not None
        state, info, diff = sources.changes(SAMPLE_CFG, b2, state, info, NOW + 100)
        self.assertEqual((info["sequence"], diff["removed"], info["software"]), (2, 1, 0))
        source_inbox.acknowledge("cmdb-west", b2)

        # 3. Heartbeat (no data file)
        _write_manifest_and_data(sdir, sequence=3, mode="heartbeat")
        b3 = source_inbox.read_next("cmdb-west", 3)
        assert b3 is not None
        self.assertEqual(b3["data"], "")
        state, info, diff = sources.changes(SAMPLE_CFG, b3, state, info, NOW + 100)
        self.assertEqual(info["sequence"], 3)
        self.assertEqual(sum(diff.values()), 0)
        ack3 = source_inbox.acknowledge("cmdb-west", b3)
        self.assertTrue(ack3["archived"])
        self.assertIsNone(ack3["data"])
        self.assertTrue(os.path.exists(os.path.join(sdir, "processed", "3.ready.json")))

        # 4. NDJSON snapshot replacement
        _write_manifest_and_data(
            sdir,
            sequence=4,
            mode="snapshot",
            fmt="ndjson",
            data_name="4.ndjson",
            data_bytes=SAMPLE_NDJSON.encode("utf-8"),
        )
        b4 = source_inbox.read_next("cmdb-west", 4)
        assert b4 is not None
        state, info, diff = sources.changes(SAMPLE_CFG, b4, state, info, NOW + 100)
        self.assertEqual((info["sequence"], info["records"], info["software"]), (4, 2, 1))
        source_inbox.acknowledge("cmdb-west", b4)

    def test_sequence_gap_and_crash_recovery_old_sequences(self):
        sdir = source_inbox.ensure_inbox("cmdb-west")
        # Gap: sequence 2 present when expecting 1 -> ValueError.
        _write_manifest_and_data(
            sdir,
            sequence=2,
            mode="delta",
            fmt="json",
            data_name="2.json",
            data_bytes=SAMPLE_DELTA_JSON.encode("utf-8"),
        )
        with self.assertRaisesRegex(ValueError, "Sequence gap"):
            source_inbox.read_next("cmdb-west", 1)

        # Now place sequence 1 as well; read_next(1) succeeds while 2 waits in queue.
        _write_manifest_and_data(sdir, sequence=1, mode="snapshot", fmt="csv", data_name="1.csv")
        b1 = source_inbox.read_next("cmdb-west", 1)
        assert b1 is not None
        self.assertEqual(b1["sequence"], 1)

        # Simulate CRASH between commit and archive: do NOT acknowledge 1.
        # Next run expects sequence 2 -> ignores unarchived 1.ready.json and reads 2!
        b2 = source_inbox.read_next("cmdb-west", 2)
        assert b2 is not None
        self.assertEqual(b2["sequence"], 2)
        source_inbox.acknowledge("cmdb-west", b2)

        # Now 1.ready.json is still in inbox, 2 is archived, 3 does not exist.
        # Expecting sequence 3 -> ignores old 1.ready.json and returns None!
        self.assertIsNone(source_inbox.read_next("cmdb-west", 3))

        # Gap after old unarchived 1.ready.json: 4 exists while 3 missing -> ValueError.
        _write_manifest_and_data(sdir, sequence=4, mode="heartbeat")
        with self.assertRaisesRegex(ValueError, "Sequence gap"):
            source_inbox.read_next("cmdb-west", 3)

    def test_acknowledge_idempotent_and_mid_archive_crash_recovery(self):
        sdir = source_inbox.ensure_inbox("cmdb-west")
        _write_manifest_and_data(
            sdir, sequence=1, mode="snapshot", fmt="csv", data_name="export.csv"
        )
        b1 = source_inbox.read_next("cmdb-west", 1)
        assert b1 is not None

        # Simulate crash after moving data file to processed/ but before moving manifest.
        os.replace(
            os.path.join(sdir, "export.csv"),
            os.path.join(sdir, "processed", "1.export.csv"),
        )
        ack = source_inbox.acknowledge("cmdb-west", b1)
        self.assertTrue(ack["archived"])
        self.assertFalse(os.path.exists(os.path.join(sdir, "1.ready.json")))
        self.assertTrue(os.path.exists(os.path.join(sdir, "processed", "1.ready.json")))
        self.assertEqual(ack["data"], os.path.join(sdir, "processed", "1.export.csv"))

        # Second acknowledge call is idempotent.
        ack_again = source_inbox.acknowledge("cmdb-west", b1)
        self.assertFalse(ack_again["archived"])

    def test_acknowledge_rejects_mismatched_batch_id(self):
        sdir = source_inbox.ensure_inbox("cmdb-west")
        _write_manifest_and_data(sdir, sequence=1, mode="heartbeat")
        with self.assertRaisesRegex(ValueError, "batch_id"):
            source_inbox.acknowledge("cmdb-west", {"sequence": 1, "batch_id": "different"})

    def test_integrity_and_completeness_rejections(self):
        cases = [
            ("wrong_manifest_seq", {"sequence": 2}, {}),
            ("wrong_source_id", {"source_id": "other-source"}, {}),
            ("bad_schema_version", {"schema_version": 2}, {}),
            ("unknown_key", {"extra_field": "nope"}, {}),
            ("inline_data_forbidden", {"data": "inline"}, {}),
            ("missing_complete", {"complete": _DELETE}, {}),
            ("complete_false", {"complete": False}, {}),
            ("missing_expected_count", {"expected_count": _DELETE}, {}),
            ("wrong_expected_count", {"expected_count": 3}, {}),
            ("bad_sha256_value", {"sha256": "0" * 64}, {}),
            ("bad_sha256_format", {"sha256": "not-a-hash"}, {}),
            ("wrong_size_bytes", {"size_bytes": 1}, {}),
            ("unsupported_format_auto", {"format": "auto"}, {}),
            ("unsupported_format_xml", {"format": "xml"}, {}),
            ("future_observed_at", {"observed_at": int(time.time()) + 3600}, {}),
            ("bool_observed_at", {"observed_at": True}, {}),
            ("missing_batch_id", {"batch_id": _DELETE}, {}),
            ("control_char_batch_id", {"batch_id": "bad\nid"}, {}),
        ]
        for label, overrides, kw in cases:
            with self.subTest(label=label):
                sid = f"src-{label.replace('_', '-')}"
                sdir = source_inbox.ensure_inbox(sid)
                _write_manifest_and_data(
                    sdir, sequence=1, manifest_overrides=overrides, **kw
                )
                with self.assertRaises(ValueError):
                    source_inbox.read_next(sid, 1)

    def test_heartbeat_and_delta_integrity_rejections(self):
        sdir = source_inbox.ensure_inbox("hb-bad")
        _write_manifest_and_data(
            sdir,
            sequence=1,
            mode="heartbeat",
            manifest_overrides={"file": "1.csv"},
        )
        with self.assertRaises(ValueError):
            source_inbox.read_next("hb-bad", 1)

        sdir2 = source_inbox.ensure_inbox("delta-bad")
        _write_manifest_and_data(
            sdir2,
            sequence=1,
            mode="delta",
            fmt="json",
            data_name="1.json",
            data_bytes=SAMPLE_DELTA_JSON.encode("utf-8"),
            manifest_overrides={"complete": False},
        )
        with self.assertRaises(ValueError):
            source_inbox.read_next("delta-bad", 1)

    def test_malformed_manifest_names_and_json(self):
        for bad_name in ("0.ready.json", "01.ready.json", "abc.ready.json", "-1.ready.json"):
            with self.subTest(bad_name=bad_name):
                sid = f"nm-{abs(hash(bad_name)) % 10000}"
                sdir = source_inbox.ensure_inbox(sid)
                with open(os.path.join(sdir, bad_name), "w", encoding="utf-8") as fh:
                    fh.write("{}")
                with self.assertRaises(ValueError):
                    source_inbox.read_next(sid, 1)

        # Duplicate JSON key in manifest
        sdir = source_inbox.ensure_inbox("dupe-json")
        with open(os.path.join(sdir, "1.ready.json"), "w", encoding="utf-8") as fh:
            fh.write(
                '{"sequence":1,"sequence":1,"batch_id":"b1","mode":"heartbeat","observed_at":'
                + str(NOW)
                + "}"
            )
        with self.assertRaisesRegex(ValueError, "Duplicate JSON key"):
            source_inbox.read_next("dupe-json", 1)

        # NaN constant in manifest
        sdir2 = source_inbox.ensure_inbox("nan-json")
        with open(os.path.join(sdir2, "1.ready.json"), "w", encoding="utf-8") as fh:
            fh.write(
                '{"sequence":1,"batch_id":"b1","mode":"heartbeat","observed_at":NaN}'
            )
        with self.assertRaises(ValueError):
            source_inbox.read_next("nan-json", 1)

        # Invalid sequence arg
        for bad_seq in (0, -1, True, "1", source_inbox.MAX_SEQUENCE + 1):
            with self.subTest(bad_seq=bad_seq), self.assertRaises(ValueError):
                source_inbox.read_next("cmdb-west", bad_seq)  # type: ignore[arg-type]

    def test_path_traversal_and_external_file_references_rejected(self):
        outside_file = os.path.join(self.tmp.name, "secret.csv")
        with open(outside_file, "wb") as fh:
            fh.write(SAMPLE_CSV.encode("utf-8"))

        for bad_ref in (
            "../secret.csv",
            outside_file,
            "/etc/passwd",
            "sub/1.csv",
            "sub\\1.csv",
            ".hidden.csv",
            "1.ready.json",
            "C:1.csv",
        ):
            with self.subTest(bad_ref=bad_ref):
                sid = f"trav-{abs(hash(bad_ref)) % 100000}"
                sdir = source_inbox.ensure_inbox(sid)
                m = {
                    "sequence": 1,
                    "batch_id": "b1",
                    "mode": "snapshot",
                    "observed_at": NOW,
                    "format": "csv",
                    "file": bad_ref,
                    "sha256": _sha256_bytes(SAMPLE_CSV.encode("utf-8")),
                    "complete": True,
                    "expected_count": 2,
                }
                with open(os.path.join(sdir, "1.ready.json"), "w", encoding="utf-8") as fh:
                    json.dump(m, fh)
                with self.assertRaises(ValueError):
                    source_inbox.read_next(sid, 1)

    @unittest.skipUnless(os.name == "posix", "POSIX symlink/hardlink/FIFO checks")
    def test_symlink_hardlink_fifo_and_dir_attacks_rejected(self):
        outside_data = os.path.join(self.tmp.name, "outside.csv")
        with open(outside_data, "wb") as fh:
            fh.write(SAMPLE_CSV.encode("utf-8"))

        # 1. Symlink as data file
        sdir = source_inbox.ensure_inbox("sym-data")
        os.symlink(outside_data, os.path.join(sdir, "1.csv"))
        with open(os.path.join(sdir, "1.ready.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "sequence": 1,
                    "batch_id": "b1",
                    "mode": "snapshot",
                    "observed_at": NOW,
                    "format": "csv",
                    "file": "1.csv",
                    "sha256": _sha256_bytes(SAMPLE_CSV.encode("utf-8")),
                    "complete": True,
                    "expected_count": 2,
                },
                fh,
            )
        with self.assertRaises(ValueError):
            source_inbox.read_next("sym-data", 1)

        # 2. Symlink as manifest
        sdir2 = source_inbox.ensure_inbox("sym-manifest")
        outside_manifest = os.path.join(self.tmp.name, "outside.ready.json")
        with open(outside_manifest, "w", encoding="utf-8") as fh:
            json.dump(
                {"sequence": 1, "batch_id": "b1", "mode": "heartbeat", "observed_at": NOW},
                fh,
            )
        os.symlink(outside_manifest, os.path.join(sdir2, "1.ready.json"))
        with self.assertRaises(ValueError):
            source_inbox.read_next("sym-manifest", 1)

        # 3. Hardlink as data file (st_nlink > 1)
        sdir3 = source_inbox.ensure_inbox("hardlink-data")
        os.link(outside_data, os.path.join(sdir3, "1.csv"))
        with open(os.path.join(sdir3, "1.ready.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "sequence": 1,
                    "batch_id": "b1",
                    "mode": "snapshot",
                    "observed_at": NOW,
                    "format": "csv",
                    "file": "1.csv",
                    "sha256": _sha256_bytes(SAMPLE_CSV.encode("utf-8")),
                    "complete": True,
                    "expected_count": 2,
                },
                fh,
            )
        with self.assertRaisesRegex(ValueError, "Hardlink"):
            source_inbox.read_next("hardlink-data", 1)

        # 4. FIFO (named pipe) as manifest — must fail immediately without blocking!
        sdir4 = source_inbox.ensure_inbox("fifo-manifest")
        os.mkfifo(os.path.join(sdir4, "1.ready.json"))
        with self.assertRaisesRegex(ValueError, "regular files"):
            source_inbox.read_next("fifo-manifest", 1)

        # 5. FIFO as data file — must fail immediately without blocking!
        sdir5 = source_inbox.ensure_inbox("fifo-data")
        os.mkfifo(os.path.join(sdir5, "1.csv"))
        with open(os.path.join(sdir5, "1.ready.json"), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "sequence": 1,
                    "batch_id": "b1",
                    "mode": "snapshot",
                    "observed_at": NOW,
                    "format": "csv",
                    "file": "1.csv",
                    "sha256": "a" * 64,
                    "complete": True,
                    "expected_count": 1,
                },
                fh,
            )
        with self.assertRaisesRegex(ValueError, "regular files"):
            source_inbox.read_next("fifo-data", 1)

        # 6. Directory named 1.ready.json
        sdir6 = source_inbox.ensure_inbox("dir-manifest")
        os.mkdir(os.path.join(sdir6, "1.ready.json"), 0o750)
        with self.assertRaisesRegex(ValueError, "regular files"):
            source_inbox.read_next("dir-manifest", 1)

    def test_bounded_reads_and_entry_limit(self):
        sdir = source_inbox.ensure_inbox("bounds")
        _write_manifest_and_data(sdir, sequence=1, mode="snapshot", fmt="csv", data_name="1.csv")
        # Oversized size_bytes rejected during manifest validation.
        with patch.object(source_inbox, "MAX_BYTES", 32):
            with self.assertRaisesRegex(ValueError, "size_bytes"):
                source_inbox.read_next("bounds", 1)
        # Oversized data file without size_bytes rejected during bounded file read.
        sdir2 = source_inbox.ensure_inbox("bounds-raw")
        _write_manifest_and_data(
            sdir2,
            sequence=1,
            mode="snapshot",
            fmt="csv",
            data_name="1.csv",
            manifest_overrides={"size_bytes": _DELETE},
        )
        with patch.object(source_inbox, "MAX_BYTES", 32):
            with self.assertRaisesRegex(ValueError, "maximum size"):
                source_inbox.read_next("bounds-raw", 1)
        # Oversized manifest (via patched MAX_MANIFEST_BYTES)
        with patch.object(source_inbox, "MAX_MANIFEST_BYTES", 16):
            with self.assertRaisesRegex(ValueError, "maximum size"):
                source_inbox.read_next("bounds", 1)
        # Directory entry cap
        with patch.object(source_inbox, "MAX_DIR_ENTRIES", 1):
            with self.assertRaisesRegex(ValueError, "entry limit"):
                source_inbox.read_next("bounds", 1)


class SendCliFileModeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.splunk_home = os.path.join(self.tmp.name, "splunk")
        os.makedirs(self.splunk_home, mode=0o750)
        self.csv_path = os.path.join(self.tmp.name, "export.csv")
        with open(self.csv_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CSV)
        self.delta_path = os.path.join(self.tmp.name, "delta.json")
        with open(self.delta_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_DELTA_JSON)
        self.ndjson_path = os.path.join(self.tmp.name, "snap.ndjson")
        with open(self.ndjson_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_NDJSON)

    def tearDown(self):
        self.tmp.cleanup()

    def _run_cli(self, *args: str, extra_env: dict | None = None) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        env["SPLUNK_HOME"] = self.splunk_home
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, str(SEND_PATH), *args],
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )

    def test_cli_file_end_to_end_all_modes(self):
        with patch.dict(os.environ, {"SPLUNK_HOME": self.splunk_home}):
            # 1. Snapshot (CSV)
            r1 = self._run_cli(
                "file",
                "--source-id", "cmdb-west",
                "--mode", "snapshot",
                "--sequence", "1",
                "--input", self.csv_path,
                "--complete",
                "--expected-count", "2",
                "--batch-id", "snap-001",
                "--observed-at", str(NOW + 1),
            )
            self.assertEqual(r1.returncode, 0, msg=r1.stderr)
            out1 = json.loads(r1.stdout)
            self.assertTrue(out1["ok"])
            self.assertEqual(out1["records"], 2)

            b1 = source_inbox.read_next("cmdb-west", 1)
            assert b1 is not None
            state, info, _ = sources.changes(SAMPLE_CFG, b1, {}, {}, NOW + 100)
            self.assertEqual(info["records"], 2)
            source_inbox.acknowledge("cmdb-west", b1)

            # 2. Delta (JSON)
            r2 = self._run_cli(
                "file",
                "--source-id", "cmdb-west",
                "--mode", "delta",
                "--sequence", "2",
                "--input", self.delta_path,
                "--observed-at", str(NOW + 2),
            )
            self.assertEqual(r2.returncode, 0, msg=r2.stderr)
            b2 = source_inbox.read_next("cmdb-west", 2)
            assert b2 is not None
            state, info, diff = sources.changes(SAMPLE_CFG, b2, state, info, NOW + 100)
            self.assertEqual((diff["removed"], info["software"]), (1, 0))
            source_inbox.acknowledge("cmdb-west", b2)

            # 3. Heartbeat
            r3 = self._run_cli(
                "file",
                "--source-id", "cmdb-west",
                "--mode", "heartbeat",
                "--sequence", "3",
                "--observed-at", "2026-12-15T20:20:00Z",
            )
            self.assertEqual(r3.returncode, 0, msg=r3.stderr)
            b3 = source_inbox.read_next("cmdb-west", 3)
            assert b3 is not None
            state, info, _ = sources.changes(SAMPLE_CFG, b3, state, info, NOW + 100)
            self.assertEqual(info["sequence"], 3)
            source_inbox.acknowledge("cmdb-west", b3)

            # 4. NDJSON snapshot + immutability check (refuse duplicate placement)
            r4 = self._run_cli(
                "file",
                "--source-id", "cmdb-west",
                "--mode", "snapshot",
                "--sequence", "4",
                "--input", self.ndjson_path,
                "--complete",
                "--expected-count", "2",
                "--observed-at", str(NOW + 4),
            )
            self.assertEqual(r4.returncode, 0, msg=r4.stderr)

            # Placing sequence 4 again must fail (manifest immutable) and leave no .tmp files.
            r4_dup = self._run_cli(
                "file",
                "--source-id", "cmdb-west",
                "--mode", "snapshot",
                "--sequence", "4",
                "--input", self.ndjson_path,
                "--complete",
                "--expected-count", "2",
                "--observed-at", str(NOW + 4),
            )
            self.assertEqual(r4_dup.returncode, 2)
            self.assertIn("already exists", r4_dup.stderr)
            sdir = os.path.join(source_inbox.inbox_root(), "cmdb-west")
            self.assertEqual([n for n in os.listdir(sdir) if n.startswith(".tmp.")], [])

    def test_cli_file_validation_and_dry_run(self):
        # Snapshot without --complete fails.
        r = self._run_cli(
            "file",
            "--source-id", "cmdb-west",
            "--mode", "snapshot",
            "--sequence", "1",
            "--input", self.csv_path,
            "--expected-count", "2",
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("--complete", r.stderr)

        # Snapshot with wrong --expected-count fails.
        r = self._run_cli(
            "file",
            "--source-id", "cmdb-west",
            "--mode", "snapshot",
            "--sequence", "1",
            "--input", self.csv_path,
            "--complete",
            "--expected-count", "99",
        )
        self.assertEqual(r.returncode, 2)
        self.assertIn("does not match", r.stderr)

        # Dry run succeeds without creating files.
        r = self._run_cli(
            "file",
            "--source-id", "cmdb-west",
            "--mode", "snapshot",
            "--sequence", "1",
            "--input", self.csv_path,
            "--complete",
            "--expected-count", "2",
            "--dry-run",
        )
        self.assertEqual(r.returncode, 0, msg=r.stderr)
        doc = json.loads(r.stdout)
        self.assertTrue(doc["dry_run"])
        self.assertFalse(os.path.exists(doc["manifest"]))


class _FakeHTTPResponse:
    def __init__(self, status: int, body: bytes):
        self.status = status
        self._body = body

    def read(self, amt: int | None = None) -> bytes:
        if amt is None:
            return self._body
        return self._body[:amt]


class SendCliPushMockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.csv_path = os.path.join(self.tmp.name, "export.csv")
        with open(self.csv_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CSV)
        self.token_file = os.path.join(self.tmp.name, "ingest.token")
        with open(self.token_file, "w", encoding="utf-8") as fh:
            fh.write("super-secret-ingest-token-XYZ\n")

    def tearDown(self):
        self.tmp.cleanup()

    def _run_main(self, argv: list[str], env: dict[str, str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = send_cli.main(argv, env=env)
        return code, out.getvalue(), err.getvalue()

    def test_push_sends_expected_envelope_and_auth_headers(self):
        captured: list[dict] = []

        class FakeConn:
            def __init__(self, host, port, timeout=None, context=None):
                captured.append(
                    {"host": host, "port": port, "timeout": timeout, "context": context}
                )

            def request(self, method, path, body=None, headers=None):
                captured[-1].update(
                    {"method": method, "path": path, "body": body, "headers": headers}
                )

            def getresponse(self):
                sent = json.loads(captured[-1]["body"].decode("utf-8"))
                seq = sent["batch"]["sequence"]
                resp = {
                    "ok": True,
                    "revision": "rev-abc123",
                    "sequence": seq,
                    "records": 2,
                    "duplicate": seq == 1 and sent["batch"]["batch_id"] == "dup-1",
                }
                return _FakeHTTPResponse(200, json.dumps(resp).encode("utf-8"))

            def close(self):
                pass

        with patch.object(send_cli.http.client, "HTTPSConnection", FakeConn):
            # 1. Bearer token + env ingest token (snapshot)
            code, stdout, stderr = self._run_main(
                [
                    "push",
                    "--url", "https://splunk.example:8089",
                    "--source-id", "cmdb-west",
                    "--mode", "snapshot",
                    "--sequence", "1",
                    "--input", self.csv_path,
                    "--complete",
                    "--expected-count", "2",
                    "--batch-id", "snap-1",
                    "--observed-at", str(NOW),
                ],
                env={
                    "RISKABILITY_INGEST_TOKEN": "tok-env-123456",
                    "RISKABILITY_SPLUNK_TOKEN": "splunk-bearer-secret-999",
                },
            )
            self.assertEqual(code, 0, msg=stderr)
            res = json.loads(stdout)
            self.assertEqual(
                res,
                {
                    "ok": True,
                    "revision": "rev-abc123",
                    "sequence": 1,
                    "records": 2,
                    "duplicate": False,
                },
            )
            self.assertNotIn("tok-env-123456", stdout + stderr)
            self.assertNotIn("splunk-bearer-secret-999", stdout + stderr)

            req = captured[-1]
            self.assertEqual((req["host"], req["port"], req["method"], req["path"]), ("splunk.example", 8089, "POST", "/services/riskability/ingest"))
            self.assertEqual(req["headers"]["Authorization"], "Bearer splunk-bearer-secret-999")
            self.assertEqual(req["context"].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(req["context"].check_hostname)

            body_doc = json.loads(req["body"].decode("utf-8"))
            self.assertEqual(body_doc["source_id"], "cmdb-west")
            self.assertEqual(body_doc["token"], "tok-env-123456")
            self.assertEqual(body_doc["batch"]["mode"], "snapshot")
            self.assertTrue(body_doc["batch"]["complete"])
            self.assertEqual(body_doc["batch"]["expected_count"], 2)

            # 2. Basic auth + --token-file + duplicate=true response
            code, stdout, stderr = self._run_main(
                [
                    "push",
                    "--url", "https://splunk.example:8089/services/riskability/ingest",
                    "--source-id", "cmdb-west",
                    "--mode", "heartbeat",
                    "--sequence", "1",
                    "--batch-id", "dup-1",
                    "--token-file", self.token_file,
                ],
                env={
                    "RISKABILITY_SPLUNK_USER": "svc_ingest",
                    "RISKABILITY_SPLUNK_PASSWORD": "ultra-secret-password!",
                },
            )
            self.assertEqual(code, 0, msg=stderr)
            res2 = json.loads(stdout)
            self.assertTrue(res2["duplicate"])
            expected_basic = base64.b64encode(b"svc_ingest:ultra-secret-password!").decode("ascii")
            self.assertEqual(captured[-1]["headers"]["Authorization"], f"Basic {expected_basic}")
            body2 = json.loads(captured[-1]["body"].decode("utf-8"))
            self.assertEqual(body2["token"], "super-secret-ingest-token-XYZ")
            self.assertEqual(body2["batch"]["data"], "")

            # 3. Splunk session key auth
            code, stdout, stderr = self._run_main(
                [
                    "push",
                    "--url", "https://splunk.example:8089",
                    "--source-id", "cmdb-west",
                    "--mode", "heartbeat",
                    "--sequence", "2",
                ],
                env={
                    "RISKABILITY_INGEST_TOKEN": "tok-env-123456",
                    "RISKABILITY_SPLUNK_SESSION_KEY": "sess-key-777",
                },
            )
            self.assertEqual(code, 0, msg=stderr)
            self.assertEqual(captured[-1]["headers"]["Authorization"], "Splunk sess-key-777")

    def test_push_refuses_redirects_and_redacts_secrets_on_error(self):
        secret_tok = "INGEST_SECRET_TOKEN_98765"
        secret_pass = "SPLUNK_PASS_SECRET_54321"
        basic_b64 = base64.b64encode(f"svc:{secret_pass}".encode()).decode()

        # Redirects (301, 302, 307, 308) must be rejected without following.
        for status in (301, 302, 307, 308):
            class RedirectConn:
                def __init__(self, *a, **kw):
                    pass

                def request(self, *a, **kw):
                    pass

                def getresponse(self):
                    return _FakeHTTPResponse(status, b"")

                def close(self):
                    pass

            with self.subTest(status=status), patch.object(
                send_cli.http.client, "HTTPSConnection", RedirectConn
            ):
                code, stdout, stderr = self._run_main(
                    [
                        "push",
                        "--url", "https://splunk.example:8089",
                        "--source-id", "cmdb-west",
                        "--mode", "heartbeat",
                        "--sequence", "1",
                    ],
                    env={
                        "RISKABILITY_INGEST_TOKEN": secret_tok,
                        "RISKABILITY_SPLUNK_USER": "svc",
                        "RISKABILITY_SPLUNK_PASSWORD": secret_pass,
                    },
                )
                self.assertEqual(code, 1)
                self.assertIn("redirect", stderr.lower())
                self.assertNotIn(secret_tok, stdout + stderr)
                self.assertNotIn(secret_pass, stdout + stderr)
                self.assertNotIn(basic_b64, stdout + stderr)

        # Server error echoing secrets must be redacted before logging.
        class EchoSecretErrorConn:
            def __init__(self, *a, **kw):
                pass

            def request(self, *a, **kw):
                pass

            def getresponse(self):
                err = json.dumps(
                    {
                        "ok": False,
                        "error": f"bad auth {secret_tok} {secret_pass} {basic_b64}",
                    }
                ).encode("utf-8")
                return _FakeHTTPResponse(401, err)

            def close(self):
                pass

        with patch.object(send_cli.http.client, "HTTPSConnection", EchoSecretErrorConn):
            code, stdout, stderr = self._run_main(
                [
                    "push",
                    "--url", "https://splunk.example:8089",
                    "--source-id", "cmdb-west",
                    "--mode", "heartbeat",
                    "--sequence", "1",
                ],
                env={
                    "RISKABILITY_INGEST_TOKEN": secret_tok,
                    "RISKABILITY_SPLUNK_USER": "svc",
                    "RISKABILITY_SPLUNK_PASSWORD": secret_pass,
                },
            )
            self.assertEqual(code, 1)
            self.assertIn("[REDACTED]", stderr)
            self.assertNotIn(secret_tok, stdout + stderr)
            self.assertNotIn(secret_pass, stdout + stderr)
            self.assertNotIn(basic_b64, stdout + stderr)

    def test_push_url_and_response_validation(self):
        base_env = {
            "RISKABILITY_INGEST_TOKEN": "tok-123",
            "RISKABILITY_SPLUNK_TOKEN": "splunk-123",
        }
        for bad_url in (
            "http://splunk.example:8089",
            "https://user:pass@splunk.example:8089",
            "https://splunk.example:8089/services/other",
            "https://splunk.example:8089/services/riskability/ingest?foo=1",
        ):
            with self.subTest(bad_url=bad_url):
                code, _, stderr = self._run_main(
                    [
                        "push",
                        "--url", bad_url,
                        "--source-id", "cmdb-west",
                        "--mode", "heartbeat",
                        "--sequence", "1",
                    ],
                    env=base_env,
                )
                self.assertEqual(code, 2, msg=stderr)

        # Missing auth env fails with exit code 2.
        code, _, stderr = self._run_main(
            [
                "push",
                "--url", "https://splunk.example:8089",
                "--source-id", "cmdb-west",
                "--mode", "heartbeat",
                "--sequence", "1",
            ],
            env={"RISKABILITY_INGEST_TOKEN": "tok-123"},
        )
        self.assertEqual(code, 2)
        self.assertIn("Missing Splunk authentication", stderr)

        # Bad server response (sequence mismatch / missing duplicate) fails with exit code 1.
        for bad_body in (
            {"ok": True, "revision": "r1", "sequence": 99, "records": 0, "duplicate": False},
            {"ok": True, "revision": "r1", "sequence": 1, "records": 0},
            {"ok": False, "error": "rejected"},
        ):
            with self.subTest(bad_body=bad_body):
                with self.assertRaises(send_cli.DeliveryError):
                    send_cli.validate_push_response(json.dumps(bad_body).encode(), 1)


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI required for loopback TLS test")
class SendCliLoopbackTlsTests(unittest.TestCase):
    """Real loopback HTTPS tests verifying --ca-file trust and redirect refusal."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        d = cls.tmp.name
        cls.ca_key = os.path.join(d, "ca.key")
        cls.ca_crt = os.path.join(d, "ca.crt")
        cls.wrong_ca_crt = os.path.join(d, "wrong-ca.crt")
        cls.srv_key = os.path.join(d, "srv.key")
        cls.srv_csr = os.path.join(d, "srv.csr")
        cls.srv_crt = os.path.join(d, "srv.crt")
        cls.ext_cfg = os.path.join(d, "ext.cnf")
        with open(cls.ext_cfg, "w", encoding="utf-8") as fh:
            fh.write("subjectAltName=DNS:localhost,IP:127.0.0.1\n")

        def run_ossl(*args: str) -> None:
            subprocess.run(
                ["openssl", *args], check=True, capture_output=True, text=True
            )

        # Generate test CA + localhost server cert + unrelated untrusted CA.
        ca_exts = [
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]
        run_ossl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cls.ca_key, "-out", cls.ca_crt,
            "-days", "1", "-subj", "/CN=RiskabilityTestCA",
            *ca_exts,
        )
        run_ossl(
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", os.path.join(d, "wrong-ca.key"), "-out", cls.wrong_ca_crt,
            "-days", "1", "-subj", "/CN=UntrustedTestCA",
            *ca_exts,
        )
        run_ossl(
            "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", cls.srv_key, "-out", cls.srv_csr,
            "-subj", "/CN=localhost",
        )
        run_ossl(
            "x509", "-req", "-in", cls.srv_csr,
            "-CA", cls.ca_crt, "-CAkey", cls.ca_key, "-CAcreateserial",
            "-out", cls.srv_crt, "-days", "1", "-extfile", cls.ext_cfg,
        )

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def _start_tls_server(self, handler_cls):
        srv = http.server.HTTPServer(("127.0.0.1", 0), handler_cls)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=self.srv_crt, keyfile=self.srv_key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        return srv, thread

    def test_loopback_https_trusted_ca_untrusted_ca_and_no_redirect(self):
        seen_requests: list[dict] = []
        redirect_hits: list[str] = []

        class TargetHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                redirect_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def log_message(self, fmt, *args):
                pass

        target_srv, _ = self._start_tls_server(TargetHandler)
        target_port = target_srv.server_address[1]
        mode_flag = {"redirect": False}

        class IngestHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                if mode_flag["redirect"]:
                    self.send_response(307)
                    self.send_header(
                        "Location", f"https://localhost:{target_port}/services/riskability/ingest"
                    )
                    self.end_headers()
                    return
                doc = json.loads(raw.decode("utf-8"))
                seen_requests.append(
                    {
                        "path": self.path,
                        "auth": self.headers.get("Authorization"),
                        "body": doc,
                    }
                )
                resp = json.dumps(
                    {
                        "ok": True,
                        "revision": "rev-tls-1",
                        "sequence": doc["batch"]["sequence"],
                        "records": 2,
                        "duplicate": False,
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, fmt, *args):
                pass

        ingest_srv, _ = self._start_tls_server(IngestHandler)
        port = ingest_srv.server_address[1]
        csv_path = os.path.join(self.tmp.name, "loop.csv")
        with open(csv_path, "w", encoding="utf-8") as fh:
            fh.write(SAMPLE_CSV)

        try:
            env = dict(os.environ)
            env["RISKABILITY_INGEST_TOKEN"] = "tls-ingest-secret"
            env["RISKABILITY_SPLUNK_TOKEN"] = "tls-splunk-secret"

            # 1. Succeeds with trusted --ca-file.
            r_ok = subprocess.run(
                [
                    sys.executable, str(SEND_PATH), "push",
                    "--url", f"https://localhost:{port}",
                    "--ca-file", self.ca_crt,
                    "--source-id", "cmdb-west",
                    "--mode", "snapshot",
                    "--sequence", "1",
                    "--input", csv_path,
                    "--complete",
                    "--expected-count", "2",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
            self.assertEqual(r_ok.returncode, 0, msg=r_ok.stderr)
            self.assertEqual(json.loads(r_ok.stdout)["revision"], "rev-tls-1")
            self.assertEqual(len(seen_requests), 1)
            self.assertEqual(seen_requests[0]["auth"], "Bearer tls-splunk-secret")
            self.assertEqual(seen_requests[0]["body"]["token"], "tls-ingest-secret")

            # 2. Fails TLS verification with untrusted CA.
            r_bad_ca = subprocess.run(
                [
                    sys.executable, str(SEND_PATH), "push",
                    "--url", f"https://localhost:{port}",
                    "--ca-file", self.wrong_ca_crt,
                    "--source-id", "cmdb-west",
                    "--mode", "heartbeat",
                    "--sequence", "2",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
            self.assertEqual(r_bad_ca.returncode, 1)
            self.assertIn("TLS verification failed", r_bad_ca.stderr)
            self.assertNotIn("tls-ingest-secret", r_bad_ca.stderr)
            self.assertNotIn("tls-splunk-secret", r_bad_ca.stderr)

            # 3. Refuses 307 redirect without contacting redirect target.
            mode_flag["redirect"] = True
            r_redir = subprocess.run(
                [
                    sys.executable, str(SEND_PATH), "push",
                    "--url", f"https://localhost:{port}",
                    "--ca-file", self.ca_crt,
                    "--source-id", "cmdb-west",
                    "--mode", "heartbeat",
                    "--sequence", "2",
                ],
                capture_output=True,
                text=True,
                env=env,
                timeout=20,
            )
            self.assertEqual(r_redir.returncode, 1)
            self.assertIn("redirect", r_redir.stderr.lower())
            self.assertEqual(redirect_hits, [])
        finally:
            ingest_srv.shutdown()
            ingest_srv.server_close()
            target_srv.shutdown()
            target_srv.server_close()


if __name__ == "__main__":
    unittest.main()
