"""Transactional publication and automated ingestion on a Splunk search head."""

from __future__ import annotations

import json
import time
import uuid

from splunklib import results
from . import sources as core
from . import source_automation as auto
from .sources import require, packed

PAGE = 1000
PREVIEW_TTL = 1800


def read_all(collection, query, fields=None):
    skip = 0
    while True:
        params = dict(query=query, sort="_key:1", limit=PAGE, skip=skip)
        if fields:
            params["fields"] = fields
        page = collection.query(**params)
        yield from page
        if len(page) < PAGE:
            break
        skip += len(page)


def chunks(rows):
    batch, size = [], 0
    for row in rows:
        n = len(packed(row).encode())
        if batch and (len(batch) == 500 or size + n > 3_000_000):
            yield batch
            batch, size = [], 0
        batch.append(row)
        size += n
    if batch:
        yield batch


def read_events(service, config, start, end):
    """Only literal validated index and sourcetype values reach SPL."""
    # A final count row distinguishes a complete stream from a transport cutoff.
    query = (
        'search index="{index}" sourcetype="{sourcetype}" '.format(**config)
        + f"_index_earliest={int(start)} _index_latest={int(end)} "
        + "| head %d | eval rk_timestamp=tonumber(_time) " % (core.MAX_RECORDS + 1)
        + "| fields - _raw rk_batch_total | appendpipe [ stats count AS rk_batch_total ]"
    )
    stream = service.jobs.export(
        query,
        earliest_time="0",
        latest_time=str(end + 301),
        output_mode="json",
        preview="false",
    )
    events, count = [], None
    for row in results.JSONResultsReader(stream):
        if isinstance(row, results.Message):
            require(
                str(row.type).upper() == "INFO",
                "Splunk reported an incomplete search. Check the source and search permissions",
            )
            continue
        if "rk_batch_total" in row:
            count = int(row["rk_batch_total"])
            continue
        require(
            count is None and len(events) < core.MAX_RECORDS,
            "Index window too large. Reduce the lookback or split the source",
        )
        row["_time"] = row.pop("rk_timestamp")
        events.append(row)
    require(count == len(events), "The index search was interrupted")
    return events


class SourceStore:
    """Immutable rows, an actor-bound staged preview and a single publication pointer."""

    def __init__(self, service, actor, scheduled=False):
        self.scheduled = scheduled
        self.service = service
        self.actor = actor
        self.head = service.kvstore["riskability_sourcehead"].data
        self.private = service.kvstore["riskability_sourcestate"].data
        self.current = service.kvstore["riskability_sourcecurrent"].data
        self.control = service.kvstore["riskability_sourcecontrol"].data

    def _one(self, collection, key):
        return next(iter(collection.query(query={"_key": key}, limit=1)), None)

    def revision(self):
        return (self._one(self.head, "live") or {}).get("generation", "0")

    def manifest(self, rev):
        if rev == "0":
            return {"sources": {}, "audit": []}
        doc = self._one(self.control, rev)
        require(doc, "Source metadata unavailable. No changes were made")
        return json.loads(doc["manifest"])

    def _health(self, sid, entry, now):
        return auto.health(
            entry["config"],
            entry["stats"],
            self._one(self.control, "poll-" + sid),
            self._one(self.control, "error-" + sid),
            now,
        )

    def status(self):
        from .source_inbox import inbox_root

        rev = self.revision()
        manifest = self.manifest(rev)
        now = time.time()
        sources = []
        for sid, entry in sorted(manifest["sources"].items()):
            sources.append(
                dict(
                    config=auto.public_config(entry["config"]),
                    stats=self._health(sid, entry, now),
                    sample=entry["sample"],
                )
            )
        return dict(
            ok=True,
            profiles=core.adapters.PROFILES,
            revision=rev,
            sources=sources,
            audit=manifest["audit"],
            limits=dict(
                max_bytes=core.MAX_BYTES,
                max_records=core.MAX_RECORDS,
                inbox_root=str(inbox_root()),
            ),
        )

    def publish_health(self):
        # Only operational timestamps and counts are readable by analysts.
        # Configuration, errors, payloads and endpoint URLs stay private.
        latest = self.manifest(self.revision())
        if not latest["sources"]:
            return
        now = int(time.time())
        rows = []
        for sid, entry in latest["sources"].items():
            stats = self._health(sid, entry, now)
            cfg = entry["config"]
            rows.append(
                dict(
                    _key=core.digest(sid),
                    source_id=sid,
                    transport=cfg["transport"],
                    health=stats["health"],
                    records=stats["records"],
                    checked_at=now,
                    last_data=stats["last_data"],
                    last_success=stats["last_success"],
                    failures=stats["failures"],
                    next_run=stats["next_run"],
                    stale_at=(stats["last_data"] or stats.get("configured_at", now))
                    + cfg["stale_hours"] * 3600,
                )
            )
        health = self.service.kvstore["riskability_sourcehealth"].data
        for items in chunks(rows):
            health.batch_save(*items)

    def _sync_health(self):
        try:
            self.publish_health()
        except Exception:
            # Retried by the scheduler. A committed delivery must never be
            # reported as rejected because a secondary lookup was unavailable.
            return False
        return True

    def load(self, rev, manifest):
        states = {key: {} for key in manifest["sources"]}
        if rev != "0":
            for doc in read_all(self.private, {"generation": rev}):
                row = json.loads(doc["record"])
                states[row["source_id"]][row["uid"]] = row
            require(
                sum(map(len, states.values())) == manifest["row_count"],
                "Source generation is incomplete",
            )
        return states

    def _write(self, collection, rev, rows, now):
        for batch in chunks(
            dict(row, _key=rev + "-" + str(i), generation=rev, written_at=now)
            for i, row in enumerate(rows)
        ):
            collection.batch_save(*batch)
        seen = sum(1 for _ in read_all(collection, {"generation": rev}, "_key"))
        require(
            seen == len(rows),
            "Incomplete KV Store write. The previous revision remains active",
        )

    def _closures(self, before, after):
        # Affected open keys are a conservative upper bound until the matcher runs.
        def packages(rows):
            return {
                (r["hostname"], r["name"], r.get("path", ""), r["version"])
                for r in rows
                if r["evidence_kind"] == "software"
            }

        retired = packages(before) - packages(after)
        if not retired:
            return 0
        findings = self.service.kvstore["riskability_findings_state"].data
        return sum(
            (
                r.get("hostname"),
                r.get("package"),
                r.get("path") or "",
                r.get("last_version"),
            )
            in retired
            for r in read_all(
                findings, {"status": "open"}, "hostname,package,path,last_version"
            )
        )

    def preview(self, rev, raw, batch, secret="", *, delivery=False):
        require(isinstance(batch, dict), "Provide a batch")
        cfg = core.configuration(raw)
        sid = cfg["source_id"]
        now = int(time.time())
        manifest = self.manifest(rev)
        sources = manifest["sources"]
        states = self.load(rev, manifest)
        configs = {k: v["config"] for k, v in sources.items()}
        previous = configs.get(sid)
        stats = sources.get(sid, {}).get("stats", {})
        configure = cfg["transport"] in core.DELIVERY and not delivery
        require(
            not delivery or (previous and cfg["transport"] in core.DELIVERY),
            "Register the delivery source before sending inventory",
        )
        if delivery:
            cfg = previous.copy()
        if previous:
            require(not previous.get("paused"), "Resume this source before importing")
            for key in ("profile", "scope", "transport", "index", "sourcetype"):
                require(
                    cfg.get(key) == previous.get(key),
                    "Use a new source ID to change " + key,
                )
            if cfg["mapping"] != previous["mapping"] and states[sid]:
                require(
                    (cfg["transport"] == "file" and batch.get("mode") == "snapshot")
                    or (cfg["transport"] == "api" and cfg["snapshot"])
                    or (cfg["transport"] == "index" and batch.get("reconcile") is True),
                    "Preview a full snapshot or reconcile the lookback before changing a mapping",
                )
            for record in states[sid].values():
                require(
                    core.identity(cfg, record["device_id"]) == record["hostname"],
                    "Existing identity links are pinned. A new alias would orphan findings and exceptions",
                )
        # Only an interactive preview needs the retired-package estimate.
        before = None if self.scheduled or delivery else core.resolve(states, configs)[0]
        indexed = None
        if configure:
            require(
                batch.get("mode") == "configure",
                "Use the delivery endpoint to send data",
            )
            if cfg["transport"] == "push":
                cfg["token_hash"] = (
                    auto.token_digest(sid, secret)
                    if secret
                    else (previous or {}).get("token_hash")
                )
                require(cfg["token_hash"], "Generate a random source token first")
        if cfg["transport"] == "api":
            from .source_vendor import fetch_api

            credential = auto.api_secret(self.service, cfg, previous, secret)
            try:
                indexed = fetch_api(cfg, credential)
            except ValueError as exc:
                message = str(exc)
                if credential:
                    message = message.replace(credential, "[redacted]")
                raise ValueError(message[:300]) from None
            require(
                isinstance(indexed, list) and indexed,
                "No API records received. The existing inventory was retained",
            )
            # Only the trusted reader can assert completion, after every page.
            batch = dict(
                batch,
                mode="snapshot" if cfg["snapshot"] else "delta",
                observed_at=now,
                complete=cfg["snapshot"],
                expected_count=len(indexed),
            )
        if cfg["transport"] == "index":
            start = now - 86400 * cfg["lookback_days"]
            if stats.get("cursor") and not batch.get("reconcile"):
                checkpoint = self._one(self.control, "poll-" + sid)
                start = stats["cursor"] - 300
                if checkpoint and checkpoint.get("sequence") == stats["sequence"]:
                    start = max(start, checkpoint["at"] - 300)
            indexed = read_events(self.service, cfg, start, now)
            require(
                indexed or previous,
                "No indexed records found. Check the lookback, permissions and field extractions",
            )
        # No data and repeated overlap events do not need a new copy of
        # the fleet. Only advance the source-specific poll cursor.
        if self.scheduled and cfg["transport"] == "index" and not indexed:
            return self._unchanged(sid, stats, now)
        if configure:
            state = states.get(sid, {})
            info = dict(stats) if previous else auto.empty_stats(now)
            diff = dict(added=0, updated=0, removed=0)
        else:
            state, info, diff = core.changes(
                cfg, batch, states.get(sid, {}), stats, now, indexed
            )
            if delivery:
                info["delivery_hash"] = core.digest(batch)
            if cfg["transport"] == "index":
                if self.scheduled and states.get(sid) == state:
                    return self._unchanged(sid, stats, now)
                info["cursor"] = now
        info["configured_at"] = stats.get("configured_at", now)
        # Priority and expiry also apply to retained delta records immediately.
        for row in state.values():
            row["source_priority"] = cfg["priority"]
            row["stale_after"] = row["observed_at"] + cfg["stale_hours"] * 3600
        configs[sid] = cfg
        states[sid] = state
        published, conflicts = core.resolve(states, configs)
        cfg["paused"] = False
        sample = []
        for r in state.values():
            if r["operation"] != "remove":
                sample.append(
                    {k: v for k, v in r.items() if k not in ("uid", "operation")}
                )
                if len(sample) == 10:
                    break
        sources[sid] = dict(config=cfg, stats=info, sample=sample)
        for key in sources:
            sources[key]["stats"]["conflicts"] = conflicts[key]
        warnings = []
        if info["gaps"]:
            warnings.append(
                "Some records lack identity, ownership or explicit permission. Review coverage before use."
            )
        if sum(conflicts.values()):
            warnings.append(
                "Overlapping authorities or reused names detected. Higher priority wins per asset and evidence type. Native swinv retains its inventory."
            )
        if not info["software"] and previous and diff["removed"]:
            warnings.append(
                "This batch removes the last software records in this scope."
            )
        if cfg["transport"] == "index":
            warnings.append(
                f"Applying enables incremental collection every {cfg['interval_minutes']} minutes. Missing events never remove records."
            )
        elif cfg["transport"] == "api":
            if cfg["snapshot"]:
                warnings.append(
                    "Each complete API response may retire absent records within the configured removal limit."
                )
            else:
                warnings.append(
                    "This API supplies incremental updates. Missing records are retained."
                )
            if secret:
                cfg["credential_ref"] = auto.store_secret(
                    self.service, self.control, secret
                )
        elif configure:
            warnings.append(
                "Applying registers the source. It accepts sequenced deliveries starting at batch %d."
                % (info["sequence"] + 1)
            )
        preview = dict(
            diff,
            **{
                k: info[k]
                for k in ("records", "assets", "software", "gaps", "conflicts")
            },
            warnings=warnings,
            potential_closures=None if before is None else self._closures(before, published),
            sample=sample,
        )
        preview["token"] = self.stage(rev, manifest, states, sid, batch["mode"], now)
        return dict(ok=True, preview=preview)

    def stage(self, rev, manifest, states, sid, action, now):
        token = uuid.uuid4().hex
        rows = [
            dict(record=packed(row))
            for state in states.values()
            for row in state.values()
        ]
        manifest["row_count"] = len(rows)
        history = dict(
            at=now,
            actor=self.actor,
            action=action,
            source_id=sid,
            records=manifest["sources"][sid]["stats"]["records"],
        )
        manifest["audit"] = ([history] + manifest["audit"])[:200]
        body = packed(manifest)
        require(
            len(body.encode()) < 12_000_000,
            "Source metadata exceeds the KV document limit",
        )
        self._write(self.private, token, rows, now)
        self.control.insert(
            dict(
                _key=token,
                manifest=body,
                actor=self.actor,
                base=rev,
                created=now,
                kind="stage",
            )
        )
        return token

    def apply(self, rev, token):
        require(
            isinstance(token, str) and len(token) == 32 and token.isalnum(),
            "Invalid preview token",
        )
        stage = self._one(self.control, token)
        require(
            stage
            and stage.get("actor") == self.actor
            and stage["base"] == rev
            and stage["created"] >= time.time() - PREVIEW_TTL,
            "Preview expired or belongs to a different revision or user",
        )
        manifest = json.loads(stage["manifest"])
        states = self.load(token, manifest)
        configs = {k: v["config"] for k, v in manifest["sources"].items()}
        published, _ = core.resolve(states, configs)
        self._write(self.current, token, published, int(time.time()))
        # Serialize just the final compare and switch. The unique lock document
        # is shared by all handler processes, CLI imports and scheduled jobs.
        lease = uuid.uuid4().hex
        self.control.delete(
            query=packed({"_key": "writer", "until": {"$lt": time.time()}})
        )
        try:
            self.control.insert(
                dict(_key="writer", lease=lease, until=time.time() + 120)
            )
        except Exception:
            raise ValueError(
                "A source update is in progress. Refresh the source list"
            ) from None
        try:
            require(
                rev == self.revision(),
                "A source changed after preview. Refresh and preview again",
            )
            require(
                self._one(self.control, "writer")["lease"] == lease,
                "Publication lock expired",
            )
            # Create directories only for a confirmed configuration.
            latest = manifest["audit"][0]
            if (
                latest["action"] == "configure"
                and configs[latest["source_id"]]["transport"] == "directory"
            ):
                from .source_inbox import ensure_inbox

                ensure_inbox(latest["source_id"])
            self.head.batch_save(
                dict(
                    _key="live",
                    generation=token,
                    published_at=int(time.time()),
                    rows=len(published),
                )
            )
        finally:
            self.control.delete(query=packed({"_key": "writer", "lease": lease}))
        if not self.scheduled:
            self._sync_health()
        return dict(ok=True, revision=token, records=len(published))

    def post(self, body):
        require(isinstance(body, dict), "Invalid request")
        rev = self.revision()
        require(
            body.get("revision") == rev,
            "The source list changed. Refresh before continuing",
        )
        action = body.get("action")
        if action == "preview":
            return self.preview(
                rev, body.get("config"), body.get("batch"), body.get("secret", "")
            )
        if action == "apply":
            return self.apply(rev, body.get("token"))
        if action == "run":
            sid = body.get("source_id")
            try:
                result = self.run(sid, rev)
            finally:
                self._sync_health()
            return dict(ok=True, revision=self.revision(), **result)
        require(action in ("pause", "resume"), "Unknown source action")
        manifest = self.manifest(rev)
        sid = body.get("source_id")
        require(sid in manifest["sources"], "Unknown source")
        manifest["sources"][sid]["config"]["paused"] = action == "pause"
        token = self.stage(
            rev, manifest, self.load(rev, manifest), sid, action, int(time.time())
        )
        return self.apply(rev, token)

    def _unchanged(self, sid, stats, now):
        self.control.batch_save(
            dict(_key="poll-" + sid, at=now, sequence=stats["sequence"])
        )
        return {"ok": True, "preview": {"records": stats["records"]}}

    def _failed(self, sid, entry, exc):
        now = int(time.time())
        error = (
            str(exc)[:300]
            if isinstance(exc, ValueError)
            else "Collection or storage failed. Check source access and Splunk logs"
        )
        last = self._health(sid, entry, now)
        self.control.batch_save(
            dict(
                _key="error-" + sid,
                at=now,
                error=error,
                failures=last["failures"] + 1,
                sequence=entry["stats"]["sequence"],
            )
        )
        return error

    def _deliver(self, rev, entry, batch):
        require(isinstance(batch, dict), "Provide a batch object")
        stats = entry["stats"]
        require(not entry["config"].get("paused"), "Source paused")
        if stats["sequence"] and batch.get("sequence") == stats["sequence"]:
            require(
                stats.get("delivery_hash") == core.digest(batch),
                "Sequence already accepted with a different payload",
            )
            return dict(
                ok=True,
                revision=rev,
                sequence=stats["sequence"],
                duplicate=True,
                records=stats["records"],
            )
        result = self.preview(rev, entry["config"], batch, delivery=True)["preview"]
        sent = self.apply(rev, result["token"])
        return dict(
            ok=True,
            revision=sent["revision"],
            records=result["records"],
            sequence=stats["sequence"] + 1,
            duplicate=False,
        )

    def ingest(self, body):
        require(isinstance(body, dict), "Provide a delivery object")
        rev = self.revision()
        sid = core.string(body.get("source_id"), "source ID", 96)
        entry = self.manifest(rev)["sources"].get(sid, {})
        auto.verify_token(sid, entry.get("config", {}), body.get("token"))
        try:
            return self._deliver(rev, entry, body.get("batch"))
        except Exception as exc:
            self._failed(sid, entry, exc)
            self._sync_health()
            raise

    def run(self, sid, rev):
        entry = self.manifest(rev)["sources"].get(sid)
        require(entry, "Unknown source")
        cfg, stats = entry["config"], entry["stats"]
        require(
            not cfg.get("paused") and cfg["transport"] in core.POLLING,
            "Choose an active scheduled source",
        )
        lease = uuid.uuid4().hex
        key = "running-" + sid
        self.control.delete(query=packed({"_key": key, "until": {"$lt": time.time()}}))
        try:
            self.control.insert(dict(_key=key, lease=lease, until=time.time() + 1800))
        except Exception:
            raise ValueError("This source already has a running collection") from None
        try:
            require(self.revision() == rev, "Configuration changed. Refresh first")
            records = stats["records"]
            if cfg["transport"] == "directory":
                from .source_inbox import read_next, acknowledge

                for _ in range(10):
                    batch = read_next(sid, stats["sequence"] + 1, require_directory=True)
                    if batch is None:
                        self._unchanged(sid, stats, int(time.time()))
                        break
                    done = self._deliver(rev, entry, batch)
                    rev = done["revision"]
                    records = done["records"]
                    entry = self.manifest(rev)["sources"][sid]
                    stats = entry["stats"]
                    acknowledge(sid, batch)
            else:
                batch = dict(
                    batch_id=uuid.uuid4().hex,
                    mode="delta",
                    observed_at=int(time.time()),
                    sequence=stats["sequence"] + 1,
                )
                result = self.preview(rev, cfg, batch)["preview"]
                if result.get("token"):
                    self.apply(rev, result["token"])
                records = result["records"]
            return dict(source_id=sid, status="ok", records=records)
        except Exception as exc:
            message = self._failed(sid, entry, exc)
            raise ValueError(message) from None
        finally:
            self.control.delete(query=packed({"_key": key, "lease": lease}))

    def refresh(self):
        for sid in self.manifest(self.revision())["sources"]:
            try:
                rev = self.revision()
                fresh = self.manifest(rev)["sources"].get(sid)
                if not fresh:
                    continue
                now = int(time.time())
                due = self._health(sid, fresh, now)["next_run"]
                if due and now >= due:
                    yield self.run(sid, rev)
            except Exception:
                # The job result is visible outside the admin-only source view.
                yield dict(
                    source_id=sid, status="failed", error="See Data sources for details"
                )
        self.publish_health()

    def clean(self):
        # Retain old generations long enough for concurrent searches and imports.
        active = self.revision()
        cutoff = int(time.time()) - 3 * 3600
        # Tokens are single-use references. A credential older than the
        # staging window cannot be newly referenced by an uncommitted draft.
        for row in read_all(
            self.control, {"kind": "vault", "created": {"$lt": cutoff}}
        ):
            ref = row["ref"]
            if any(
                e["config"].get("credential_ref") == ref
                for e in self.manifest(self.revision())["sources"].values()
            ):
                continue
            if not auto.credentials(self.service, ref):
                # The password may still be replicating to this member.
                continue
            self.service.storage_passwords.delete(ref, realm=auto.REALM)
            self.control.delete(query=packed({"_key": row["_key"]}))
        for collection in (self.private, self.current):
            collection.delete(
                query=packed(
                    {"generation": {"$ne": active}, "written_at": {"$lt": cutoff}}
                )
            )
        self.control.delete(
            query=packed(
                {"kind": "stage", "_key": {"$ne": active}, "created": {"$lt": cutoff}}
            )
        )
        self.control.delete(query=packed({"kind": "job", "created": {"$lt": cutoff}}))
        self.service.kvstore["riskability_explain_jobs"].data.delete(
            query=packed({"expires_at": {"$lt": cutoff}})
        )
