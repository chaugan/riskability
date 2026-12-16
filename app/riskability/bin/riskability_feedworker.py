#!/usr/bin/env python
"""Modular input that performs feed imports and online fetches.

Why this exists rather than doing the work in the REST handler:

Importing a full bundle takes minutes. The first implementation ran it on a
background thread inside the persistent REST handler, which fails in a way that
is easy to miss -- splunkd owns that process's lifecycle and shuts down the
``PersistentScriptPool`` when it goes idle, taking the thread with it. Observed
directly: an import stopped at 804,000 of 3,323,891 rows with no error anywhere
except a "Connection closed by peer" on the status write, and the generation it
was building simply stopped growing.

A modular input is the mechanism Splunk provides for long-running work. splunkd
keeps it alive, restarts it if it dies, and runs it on the schedule in
inputs.conf. So the REST handler now only *records* a request, and this worker
picks it up and does the work.

Because imports are generation-tagged, a worker killed mid-import is harmless:
the live feed is untouched and the partial generation is cleaned up by the next
successful import.
"""

from __future__ import annotations

import json
import os
import sys
import time
import traceback
import uuid
from typing import Optional

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

from splunklib import client  # noqa: E402
from splunklib.modularinput import Scheme, Script  # noqa: E402

from riskability import build as buildlib  # noqa: E402
from riskability import feed as feedlib  # noqa: E402
from riskability import importer  # noqa: E402

REQUEST_KEY = importer.REQUEST_KEY

# How long an in-flight operation may go without a progress write before it is
# assumed dead. Comfortably above the importer's progress interval.
# Matches STALE_AFTER_SECONDS in the REST handler, so the endpoint and the
# worker cannot disagree about whether an operation is still alive. Generous
# above the worst observed gap between progress writes on a 3.3M row import.
ORPHAN_AFTER_SECONDS = 900

# A member that genuinely dies mid import must not wedge the feed forever, so
# another member may step in eventually. Far above the window a member uses for
# its own work, because the cost of being wrong differs sharply by direction:
# reaping late wastes time, reaping a healthy import throws away an hour of
# work and tells the operator something untrue.
ORPHAN_FOREIGN_AFTER_SECONDS = 4 * ORPHAN_AFTER_SECONDS
STATE_COLLECTION = importer.STATE_COLLECTION
FINDINGS_STATE_COLLECTION = "riskability_findings_state"
SOURCE_FILE_KEYS = ("kev_file", "epss_file", "cve_list_file", "lifecycle_file")

SPLUNK_HOME = os.environ.get("SPLUNK_HOME", "/opt/splunk")
INCOMING_DIR = os.path.join(SPLUNK_HOME, "var", "run", "riskability", "incoming")


def read_request(kvstore):
    try:
        rows = kvstore[STATE_COLLECTION].data.query(
            query=json.dumps({"_key": REQUEST_KEY}))
    except Exception:
        return None
    return rows[0] if rows else None


def write_request(kvstore, row) -> None:
    """Atomically upsert the request row, or clear it when row is None.

    Never deletes before inserting: a live request must stay continuously
    visible across search head cluster members during state transitions.
    """
    if row is None:
        clear_request(kvstore)
        return
    doc = dict(row)
    doc["_key"] = REQUEST_KEY
    importer._upsert_state(kvstore, doc)


def clear_request(
    kvstore,
    *,
    job_id: Optional[str] = None,
    lease: Optional[str] = None,
    expected_state: Optional[str] = None,
) -> None:
    """Conditionally delete the request row when it still matches our job."""
    selector = {"_key": REQUEST_KEY}
    if job_id:
        selector["job_id"] = job_id
    if lease:
        selector["lease"] = lease
    if expected_state:
        selector["state"] = expected_state
    try:
        kvstore[STATE_COLLECTION].data.delete(query=json.dumps(selector))
    except Exception:
        pass


class FeedWorker(Script):
    def get_scheme(self):
        scheme = Scheme("Riskability feed worker")
        scheme.description = (
            "Performs vulnerability feed imports and online fetches requested "
            "from the Riskability admin page. Long-running work cannot live in "
            "a REST handler, whose process splunkd recycles when idle.")
        scheme.use_external_validation = False
        scheme.use_single_instance = False
        # Deliberately no arguments. "interval" in particular must NOT be
        # declared: Splunk handles it internally and refuses to initialise a
        # modular input that defines it via introspection ("Endpoint argument
        # 'interval' is an internal argument ... should not be defined").
        return scheme

    def validate_input(self, definition):
        return

    def stream_events(self, inputs, ew):
        for name, item in inputs.inputs.items():
            try:
                self._run_once(name, item, ew)
            except Exception:
                ew.log("ERROR", "riskability feed worker failed: "
                                + traceback.format_exc(limit=6).replace("\n", " | "))

    def _connect(self):
        return client.connect(
            token=self.service.token,
            owner="nobody",
            app="riskability",
            host=self.service.host,
            port=self.service.port,
            scheme=self.service.scheme,
        )

    def _recover_abandoned(self, kv, ew, *, my_id: str, dead_lease, request,
                           status) -> bool:
        """Acquire a single-writer recovery lease and settle an interrupted job.

        Returns True if an abandoned operation was recovered (or another member
        is actively recovering it), False if only a stale lease existed with no
        in-flight job to settle.
        """
        try:
            recovery_lease = importer.acquire_lease(
                kv, owner=my_id, job_id="reap", action="reap")
        except importer.LeaseBusyError:
            return True

        try:
            with recovery_lease:
                fresh_req = read_request(kv)
                fresh_status = importer.import_status(kv) or {}
                in_flight = fresh_status.get("state") in (
                    "importing", "cleaning", "fetching")
                running_req = bool(
                    fresh_req and fresh_req.get("state") == "running")
                if not in_flight and not running_req:
                    return False

                dead_job_id = (
                    (dead_lease or {}).get("job_id")
                    or (fresh_req or {}).get("job_id")
                    or fresh_status.get("job_id")
                    or ""
                )
                target = 0
                try:
                    target = int(fresh_status.get("generation") or 0)
                except (TypeError, ValueError):
                    pass
                live_state = importer.current_state(kv) or {}
                live = importer.live_generation(kv)
                already_flipped = (
                    (bool(dead_job_id) and live_state.get("job_id") == dead_job_id)
                    or (target > 0 and live >= target)
                )

                if already_flipped:
                    importer._write_status(
                        kv, lease=recovery_lease, state="done", generation=live,
                        error="", finished_at=int(time.time()),
                        message="completed; the previous feed's cleanup was "
                                "interrupted and will finish on the next import")
                    ew.log("INFO", "riskability: operation had already completed "
                                   "before the interruption; marked done")
                    for gen in range(0, live):
                        importer._delete_generation(kv, gen, lease=recovery_lease)
                else:
                    importer._write_status(
                        kv, lease=recovery_lease, state="failed",
                        error="the worker running this operation was interrupted "
                              "(usually a Splunk restart). The live feed was not "
                              "affected; start the import again.")
                    ew.log("WARN", "riskability: cleared an orphaned feed operation")

                if running_req:
                    clear_request(
                        kv,
                        job_id=fresh_req.get("job_id"),
                        lease=fresh_req.get("lease"),
                        expected_state="running",
                    )
                return True
        except importer.LeaseLostError:
            return True

    def _check_local_bundle(self, request):
        """Return (ready, path_or_reason) for a queued import archive."""
        try:
            full = self._staged_path(request.get("filename", ""))
        except ValueError as exc:
            return False, str(exc)

        expected_size = request.get("file_size")
        if expected_size:
            try:
                if os.path.getsize(full) != int(expected_size):
                    return False, (
                        f"staged bundle {os.path.basename(full)!r} on this member "
                        "does not match the queued file size")
            except (OSError, TypeError, ValueError) as exc:
                return False, str(exc)

        expected_bid = (request.get("bundle_id") or "").strip()
        if expected_bid:
            try:
                local_bid = (feedlib.read_manifest(full).get("bundle_id") or "").strip()
            except Exception as exc:
                return False, str(exc)
            if local_bid != expected_bid:
                return False, (
                    f"staged bundle {os.path.basename(full)!r} on this member "
                    "does not match the queued bundle_id")

        return True, full

    def _check_local_fetch_files(self, request):
        """Return (ready, resolved_map, reason) for staged fetch override files."""
        resolved = {}
        for key in SOURCE_FILE_KEYS:
            raw = (request.get(key) or "").strip()
            if not raw:
                continue
            try:
                resolved[key] = self._staged_path(raw)
            except ValueError as exc:
                return False, {}, str(exc)
        return True, resolved, ""

    def _evaluate_pending(self, service, request, my_id: str):
        """Decide whether this member should run, fail, or skip a pending job.

        Returns ``("run", info)``, ``("fail", reason)``, or ``("skip", reason)``.
        A member that does not hold the staged archive (or staged fetch source
        files) must never consume or fail another member's pending job.
        """
        action = request.get("action")
        owner = (request.get("owner") or "").strip()
        is_owner = bool(owner and my_id and owner == my_id)
        foreign_owner = bool(owner and owner != my_id)
        clustered = importer.is_clustered(service)

        pending_age = 0
        try:
            req_at = int(request.get("requested_at") or 0)
            if req_at > 0:
                pending_age = max(0, int(time.time()) - req_at)
        except (TypeError, ValueError):
            req_at = 0
        pending_expired = bool(req_at > 0 and pending_age > ORPHAN_FOREIGN_AFTER_SECONDS)

        if action == "import":
            ready, detail = self._check_local_bundle(request)
            if ready:
                return "run", {"path": detail}
            if is_owner or (not owner and not clustered):
                return "fail", detail
            if pending_expired:
                return "fail", (
                    f"queued import for member {owner or 'unknown'} expired after "
                    f"{pending_age // 60} minutes without being picked up. "
                    "Upload and start the import again.")
            return "skip", (
                f"leaving import queued; local archive unavailable on this member "
                f"(owner={owner or 'any'}): {detail}")

        if action == "fetch":
            has_local_files = any((request.get(k) or "").strip() for k in SOURCE_FILE_KEYS)
            if has_local_files:
                ready, resolved_files, detail = self._check_local_fetch_files(request)
                if ready:
                    if foreign_owner and not pending_expired:
                        return "skip", f"leaving fetch queued for member {owner}"
                    return "run", {"source_files": resolved_files}
                if is_owner or (not owner and not clustered):
                    return "fail", detail
                if pending_expired:
                    return "fail", (
                        f"queued fetch for member {owner or 'unknown'} expired after "
                        f"{pending_age // 60} minutes without being picked up.")
                return "skip", (
                    f"leaving fetch queued; staged source file(s) unavailable on "
                    f"this member (owner={owner or 'any'}): {detail}")
            if foreign_owner:
                if pending_expired:
                    return "fail", (
                        f"queued fetch for member {owner} expired after "
                        f"{pending_age // 60} minutes without being picked up.")
                return "skip", f"leaving fetch queued for member {owner}"
            return "run", {"source_files": {}}

        if foreign_owner and not pending_expired:
            return "skip", f"leaving {action} queued for member {owner}"
        return "fail", f"unknown action {action!r}"

    def _run_once(self, name, item, ew):
        service = self._connect()
        kv = service.kvstore
        my_id = importer.member_id(service)

        lease = importer.read_lease(kv)
        if importer.lease_active(lease):
            return

        request = read_request(kv)
        status = importer.import_status(kv) or {}
        in_flight = status.get("state") in ("importing", "cleaning", "fetching")
        try:
            quiet_for = int(time.time()) - int(status.get("updated_at") or 0)
        except (TypeError, ValueError):
            quiet_for = 0

        # Self-heal an abandoned operation when either its writer lease expired
        # or (for legacy lease-less runs) its status has gone quiet past the
        # orphan threshold. Recovery itself runs under an atomic writer lease so
        # only one SHC member can reap.
        lease_expired = bool(lease and not importer.lease_active(lease))
        running_req = bool(request and request.get("state") == "running")
        reaper_owner = (request or {}).get("owner") or status.get("owner") or ""
        mine = (not reaper_owner) or (bool(my_id) and reaper_owner == my_id)
        if not mine and quiet_for > ORPHAN_FOREIGN_AFTER_SECONDS:
            ew.log("WARN", f"riskability: member {reaper_owner} has been silent "
                           f"for {quiet_for}s; clearing its operation")
            mine = True

        legacy_abandoned = (
            not lease
            and mine
            and in_flight
            and quiet_for > ORPHAN_AFTER_SECONDS
            and (running_req or not request)
        )

        if lease_expired or legacy_abandoned:
            if self._recover_abandoned(kv, ew, my_id=my_id, dead_lease=lease,
                                       request=request, status=status):
                return
            # Expired lease belonged to idle maintenance; re-read fresh state.
            request = read_request(kv)
            status = importer.import_status(kv) or {}

        if not request or request.get("state") != "pending":
            # Nothing queued: use the tick to finish any cleanup a previous run
            # was interrupted during. A stale generation is not merely wasted
            # space -- the advisory enrichment lookup matches on cve_id without
            # a generation filter, so a leftover row can be returned in place of
            # the live one.
            if status.get("state") not in ("importing", "cleaning", "fetching"):
                self._sweep_stale_generations(kv, ew, owner=my_id)
                self._reconcile_configured(service, kv, ew)
                self._expire_archived_findings(kv, ew)
            return

        # Decide eligibility and check local archive availability BEFORE
        # acquiring the writer lease or touching the queued request.
        decision, info = self._evaluate_pending(service, request, my_id)
        if decision == "skip":
            ew.log("DEBUG", f"riskability: {info}")
            return

        action = request.get("action")
        req_job_id = (request.get("job_id") or "").strip()

        # Acquire the single-writer lease via atomic KV insert before mutating
        # import_request or writing any feed generation. If another member wins
        # the insert concurrently, back off cleanly without touching shared state.
        try:
            writer_lease = importer.acquire_lease(
                kv, owner=my_id, job_id=req_job_id, action=str(action or ""))
        except importer.LeaseBusyError:
            ew.log("DEBUG", "riskability: another worker holds the feed writer lease")
            return

        claimed_job_id = req_job_id
        claimed = False
        try:
            # Re-read under the lease to confirm this exact job is still pending
            # (idempotent guard against another member claiming & finishing it
            # just before we acquired the lease).
            fresh_req = read_request(kv)
            if (not fresh_req
                    or fresh_req.get("state") != "pending"
                    or (req_job_id and fresh_req.get("job_id") != req_job_id)):
                return
            if not req_job_id:
                decision, info = self._evaluate_pending(service, fresh_req, my_id)
                if decision == "skip":
                    return
                action = fresh_req.get("action")

            claimed_job_id = (fresh_req.get("job_id") or "").strip() or uuid.uuid4().hex
            writer_lease.job_id = claimed_job_id
            user = fresh_req.get("requested_by") or ""

            # Idempotency: if this exact job_id already flipped current before
            # an interruption, mark done and clean up instead of re-importing.
            live_state = importer.current_state(kv) or {}
            if claimed_job_id and live_state.get("job_id") == claimed_job_id:
                live = importer.live_generation(kv)
                importer._write_status(
                    kv, lease=writer_lease, state="done", generation=live,
                    error="", finished_at=int(time.time()),
                    job_id=claimed_job_id, owner=my_id,
                    message="completed; already live")
                for gen in range(0, live):
                    importer._delete_generation(kv, gen, lease=writer_lease)
                clear_request(kv, job_id=fresh_req.get("job_id"),
                              expected_state="pending")
                return

            # Transition pending -> running via atomic upsert (never delete+insert)
            # and stamp our lease token so conditional cleanup matches only us.
            running_doc = dict(fresh_req)
            running_doc["job_id"] = claimed_job_id
            running_doc["state"] = "running"
            running_doc["claimed_at"] = int(time.time())
            running_doc["claimed_by"] = my_id
            running_doc["lease"] = writer_lease.token
            write_request(kv, running_doc)
            claimed = True

            if decision == "fail":
                raise ValueError(info)

            if action == "import":
                path = info["path"]
                ew.log("INFO", f"riskability: importing {os.path.basename(path)}")
                importer.import_bundle(
                    path, kv, imported_by=user,
                    lease=writer_lease, job_id=claimed_job_id, owner=my_id)

            elif action == "fetch":
                stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                inc_dir = self._incoming_dir()
                out = os.path.join(inc_dir,
                                   f"riskability-feed-online-{stamp}.tar.gz")
                os.makedirs(inc_dir, exist_ok=True)
                ew.log("INFO", "riskability: fetching feeds from upstream")

                source_files = info.get("source_files") or {}

                def say(msg):
                    writer_lease.check_local()
                    importer._write_status(
                        kv, lease=writer_lease, state="fetching", message=msg,
                        job_id=claimed_job_id, owner=my_id)

                fetch_keepalive = importer._KeepAlive(
                    kv, lease=writer_lease, job_id=claimed_job_id).start()
                try:
                    importer._write_status(
                        kv, lease=writer_lease, state="fetching",
                        message="fetching feeds from upstream",
                        job_id=claimed_job_id, owner=my_id)
                    buildlib.build_bundle(
                        out,
                        ecosystems=fresh_req.get("ecosystems") or [],
                        nvd=fresh_req.get("nvd") or "",
                        mitre=bool(fresh_req.get("mitre")),
                        kev=bool(fresh_req.get("kev")),
                        epss=bool(fresh_req.get("epss")),
                        lifecycle=bool(fresh_req.get("lifecycle")),
                        cve_list=bool(fresh_req.get("cve_list")),
                        # A source the search head could not reach, uploaded by
                        # hand and named in the request. The builder treats a file
                        # exactly as if it had fetched it.
                        kev_file=source_files.get("kev_file", ""),
                        epss_file=source_files.get("epss_file", ""),
                        cve_list_file=source_files.get("cve_list_file", ""),
                        lifecycle_file=source_files.get("lifecycle_file", ""),
                        windows_updates=int(fresh_req.get("windows_updates") or 0),
                        version=f"online-{stamp}",
                        log=say,
                    )
                finally:
                    fetch_keepalive.stop()

                writer_lease.verify()
                importer.import_bundle(
                    out, kv, imported_by=user,
                    lease=writer_lease, job_id=claimed_job_id, owner=my_id)

            else:
                raise ValueError(f"unknown action {action!r}")

            self._mark_configured(service, ew)
            ew.log("INFO", "riskability: feed operation complete")

        except importer.LeaseLostError as exc:
            # Another member may now own the lease and shared state; never
            # overwrite import_status or clear import_request after lease loss.
            ew.log("WARN", f"riskability: lost feed writer lease during "
                           f"{action}: {exc}")
        except Exception as exc:
            if writer_lease.is_valid():
                importer._write_status(
                    kv, lease=writer_lease, state="failed", error=str(exc),
                    job_id=claimed_job_id, owner=my_id)
            ew.log("ERROR", f"riskability: feed operation failed: {exc}")
        finally:
            if claimed and not writer_lease.lost:
                clear_request(kv, job_id=claimed_job_id, lease=writer_lease.token)
            writer_lease.release()

    def _reconcile_configured(self, service, kv, ew) -> None:
        """Keep Splunk's setup gate in step with whether a feed actually exists.

        app.conf ships is_configured=0 so a fresh install lands the admin on the
        feed page instead of on dashboards that can only show zeroes. Clearing
        that writes to local/app.conf -- which a reinstall or an upgrade
        replaces, leaving Splunk insisting the app "has not been fully
        configured yet" while the KV Store holds half a million advisories.

        The flag should describe the current state rather than remember a past
        event, so it is recomputed here: a feed present means configured.
        """
        if importer.live_generation(kv) <= 0:
            return
        try:
            app = service.apps["riskability"]
            if str(app.content.get("configured", "0")).lower() in ("1", "true"):
                return
        except Exception:
            return
        try:
            service.post("/servicesNS/nobody/riskability/apps/local/riskability",
                         configured=1)
            ew.log("INFO", "riskability: a feed is present; cleared the setup gate")
        except Exception as exc:
            ew.log("WARN", f"riskability: a feed is imported but the setup gate could "
                           f"not be cleared ({exc}). The app directory is probably not "
                           "writable by the user splunkd runs as; fix with: "
                           "chown -R splunk:splunk $SPLUNK_HOME/etc/apps/riskability")

    def _expire_archived_findings(self, kv, ew) -> None:
        """Delete state rows that have already been written to the archive.

        Deletion, not the decision to delete. A scheduled search decides what
        has aged out, writes it to the archive index and stamps the row; this
        only removes rows carrying that stamp. Splitting it that way means a
        failed archive leaves the row in place rather than losing it, which is
        the right direction for the failure to go.

        It is here rather than in SPL because removing rows from a KV Store
        collection with outputlookup means rewriting the whole collection --
        and while that rewrite is in flight, dashboards read a partial or empty
        result. On a vulnerability dashboard that renders as "no findings",
        which is the most dangerous wrong answer this app can give. A delete by
        query touches only the rows concerned and is invisible to readers.
        """
        try:
            data = kv[FINDINGS_STATE_COLLECTION].data
        except Exception:
            return
        # "$ne": null, not "$exists". Splunk's KV Store accepts only a subset of
        # MongoDB's query operators and rejects $exists outright with "The
        # provided query was invalid" -- and the worker swallowed that, so
        # nothing was ever deleted and nothing was ever logged. $gt: 0 is no
        # good either: SPL writes the timestamp as a string, so a numeric
        # comparison matches nothing.
        selector = json.dumps({"archived": {"$ne": None}})
        try:
            pending = data.query(query=selector, limit=1)
        except Exception as exc:
            ew.log("WARN", f"riskability: could not look for archived findings: {exc}")
            return
        if not pending:
            return
        try:
            data.delete(query=selector)
            ew.log("INFO", "riskability: removed archived findings from the "
                           "state collection")
        except Exception as exc:
            # Not fatal: the rows stay, the archive already has them, and the
            # next tick tries again. Better a collection that is briefly larger
            # than one that is briefly wrong.
            ew.log("WARN", f"riskability: could not expire archived findings: {exc}")

    def _sweep_stale_generations(self, kv, ew, owner: str = "") -> None:
        live = importer.live_generation(kv)
        if live <= 0:
            return
        stale_gens = []
        for gen in range(0, live):
            try:
                rows = kv[importer.COLLECTIONS["advisories"]].data.query(
                    query=json.dumps({"gen": gen}), limit=1)
            except Exception:
                continue
            if rows:
                stale_gens.append(gen)

        need_ungen = False
        try:
            probe = kv[importer.COLLECTIONS["advisories"]].data.query(
                query=json.dumps({"gen": None}), limit=1)
            need_ungen = bool(probe)
        except Exception as exc:
            ew.log("WARN", f"riskability: could not look for ungenerationed rows: {exc}")

        if not stale_gens and not need_ungen:
            return

        # Acquire the single-writer lease before deleting stale generations so
        # multiple SHC members do not fire redundant bulk deletes simultaneously
        # or overlap with an import starting concurrently.
        try:
            sweep_lease = importer.acquire_lease(
                kv, owner=owner, job_id="sweep", action="sweep")
        except importer.LeaseBusyError:
            return

        try:
            with sweep_lease:
                status = importer.import_status(kv) or {}
                if status.get("state") in ("importing", "cleaning", "fetching"):
                    return
                live = importer.live_generation(kv)
                removed = []
                for gen in stale_gens:
                    if gen < live:
                        importer._delete_generation(kv, gen, lease=sweep_lease)
                        removed.append(gen)
                if removed:
                    ew.log("INFO", "riskability: removed stale feed generation(s) "
                                   + ",".join(str(g) for g in removed))
                if need_ungen:
                    importer.sweep_ungenerationed(kv, lease=sweep_lease)
                    ew.log("INFO", "riskability: removed feed rows that carried no generation")
        except importer.LeaseLostError:
            ew.log("WARN", "riskability: lost feed writer lease during stale generation sweep")

    def _incoming_dir(self) -> str:
        return getattr(self, "incoming_dir", None) or INCOMING_DIR

    def _staged_path(self, filename: str) -> str:
        name = os.path.basename(filename or "")
        if not name or name in (".", ".."):
            raise ValueError(f"invalid staged filename {filename!r}")
        inc_dir = self._incoming_dir()
        root = os.path.realpath(inc_dir)
        full = os.path.realpath(os.path.join(inc_dir, name))
        if not full.startswith(root + os.sep):
            raise ValueError(f"invalid staged filename {filename!r}")
        if not os.path.isfile(full):
            raise ValueError(f"no staged bundle named {name!r}")
        return full

    def _mark_configured(self, service, ew=None):
        """Clear Splunk's first-run setup gate now that a feed exists.

        Reports a failure rather than swallowing it. The usual cause is that
        the app directory is not writable by the user splunkd runs as, which is
        what installing by untarring the package as root leaves behind. The
        symptom is that "this app has not been fully configured yet" keeps
        interrupting every navigation forever, with a fully imported feed
        sitting behind it and nothing anywhere saying why -- and Splunk's own
        answer to the write, "Could not find writer for .../is_configured", is
        invisible unless somebody is watching this log.
        """
        try:
            service.post("/servicesNS/nobody/riskability/apps/local/riskability",
                         configured=1)
        except Exception as exc:
            if ew is not None:
                ew.log("WARN", f"riskability: could not clear the setup gate ({exc}). "
                               "The app directory is probably not writable by the user "
                               "splunkd runs as; fix with: chown -R splunk:splunk "
                               "$SPLUNK_HOME/etc/apps/riskability")


if __name__ == "__main__":
    sys.exit(FeedWorker().run(sys.argv))
