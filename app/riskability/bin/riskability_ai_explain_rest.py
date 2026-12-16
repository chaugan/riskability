#!/usr/bin/env python
"""On-demand deep explanation for one CVE a person actually opened.

    POST /riskability/ai_explain  {"cve_id": "CVE-2024-3094"}
    POST /riskability/ai_explain  {"action": "status", "job_id": "..."}

This is the only path in the app where a NON-ADMIN can cause the search head to
call the model endpoint, so the reasoning for that is written down here rather
than assumed.

Why it exists at all. The pipeline's scheduled pass answers a closed schema in
400 tokens, which is the right budget for ranking thousands of CVEs and the
wrong budget for the one an analyst has stopped on. The settings this replaces
(t3_max_tokens, t3_deep_threshold) promised a "deep reasoning" second tier for
every high scorer and were wired to nothing at all: they rendered as live
controls on the admin page while no code read them. A batch second pass was the
wrong answer anyway. The same model with three times the tokens re-rolls the
same dice more verbosely; it cannot add a schema field and it cannot override
the deterministic rules. What genuinely was missing is the case where a human
is looking at one row and wants the reasoning spelled out. That is this.

Who may call it. Anyone holding riskability_ai_explain, which ships granted
to user, power, admin and sc_admin: this is the analyst-facing button. The
handler does its reading with the system token splunkd passes it (restmap
passSystemAuth), so the caller's own rights do not have to cover the stored
secret or the admin-write verdict cache. An earlier version read the secret
on the caller's session, which quietly limited the button to admins; a site
that wants it narrower removes the capability from a role in authorize.conf.

Async execution and cross-handler deduplication. Model calls for 1,200 tokens
can exceed Splunk Web's proxy timeout, which turned slow answers into HTML 504
pages and blocked splunkd worker threads. Cache hits still return HTTP 200
immediately. Cache misses (and force re-runs) claim an atomic per-(cve_id, sig)
record in the admin-only KV collection ``riskability_explain_jobs`` via
``insert`` (409 Conflict deduplicates concurrent clicks across handler
processes and search head cluster members), run the model call in a bounded
background worker, and return HTTP 202 with a ``job_id`` if the model does not
finish within a brief inline grace window. Clients poll completion via POST
``{"action": "status", "job_id": "..."}`` so the existing POST-only capability
and web.conf exposure remain unchanged.

What this endpoint deliberately cannot do:

* It cannot change a priority. It re-reads the verdict immediately before
  writing and abandons the write if the signature moved, so a scheduled run
  that landed during the model call is never reverted. It adds two keys and
  preserves the rest of the document as it stood at that moment. An earlier
  version wrote back the copy it had read minutes earlier, which could and
  would restore a superseded tier onto the whole fleet.
* It cannot analyse a CVE the pipeline has not already analysed. No cached
  verdict, no explanation: this is not a way to make the scheduled budget,
  the candidate cap or the master switch irrelevant by clicking.
* It cannot run while AI analysis is switched off, and it re-reads that from
  the conf file rather than the mirrored KV row, because the conf is the
  authority and the row is a convenience for the page.
* It is shared. The answer is written with the system token (restmap
  passSystemAuth), so the reader who asked first pays the model call and
  every later reader of that CVE, admin or analyst, gets the stored answer.
  force=1 asks for a fresh answer and overwrites the stored one; it is
  honoured only when there is a stored answer to replace.
* It is not replayed for free WHEN the cache write succeeds. An explanation is
  stored against the verdict's signature, so a second click on an unchanged
  CVE costs no model call. When the write is denied the reply says
  "stored": false rather than looking identical to a success, because a
  permanent denial means every click is a fresh call and that should be
  visible rather than inferred.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import threading
import time
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))

from splunklib import client  # noqa: E402

from splunk.persistconn.application import PersistentServerConnectionApplication  # noqa: E402

from riskability import ai_config, ai_settings  # noqa: E402

VERDICTS_COLLECTION = "riskability_aiverdicts"
JOBS_COLLECTION = "riskability_explain_jobs"

# The one place a longer answer is worth paying for. Not a setting: a knob here
# would be the T3 threshold again, a control whose effect nobody can see.
EXPLAIN_MAX_TOKENS = 1200

# Upper bound for one explanation model call. Async execution keeps splunkd
# HTTP workers free, so a loaded GPU can take up to two minutes without causing
# a proxy 504 while still bounding stuck sockets.
EXPLAIN_TIMEOUT = 120

# Brief window to return fast answers inline in one round-trip before handing
# back HTTP 202 + job_id for polling. Short enough to never approach proxy
# timeouts.
INLINE_WAIT_SECONDS = 1.0

# Suggested client polling interval in milliseconds.
POLL_AFTER_MS = 1500

# Extra grace past the model timeout before a running KV job record is treated
# as abandoned (e.g. worker crash or splunkd restart) and reclaimable.
JOB_STALE_GRACE = 30

# How long completed/failed job results remain readable in KV for pollers.
JOB_RESULT_TTL = 600

# Maximum concurrent in-flight explanation model calls per handler process.
MAX_CONCURRENT_JOBS = 4

# A CVE id and nothing else. The value is interpolated into a KV query and
# rendered in a browser, and "it comes from our own dashboard" is not an
# argument that survives anyone typing a URL.
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
JOB_ID_RE = re.compile(r"^[a-f0-9]{32}-[a-f0-9]{12}$")

# Process-local fallback used ONLY if riskability_explain_jobs does not exist
# yet in collections.conf (e.g., partial upgrade). When the KV collection
# exists, all locking and polling happen through Splunk KV so deduplication
# works across persistent handler processes and search head cluster members.
_FALLBACK_LOCK = threading.Lock()
_FALLBACK_JOBS: dict = {}

SYSTEM_PROMPT_EXPLAIN = """You are a vulnerability analyst writing for a colleague who has opened one
finding and wants to understand it.

YOU HAVE NEVER HEARD OF THIS CVE. Assume it was published after your training
ended, because in six months that will be true of most of them. Do not recall
anything about it. Do not infer from the identifier. Everything you write must
come from the evidence block below.

Write for a person, not JSON. Use light markdown and nothing more: one bold
label line for each of the four parts below (for example **What the evidence
establishes**), short paragraphs under it, and a bulleted list where you are
listing checks or steps. No top-level headings, no tables, no code fences
unless quoting a command. The four parts, in this order:
- what the evidence establishes about the vulnerability. If a description is
  given, work from it. If none is given, say so, and read the CVSS vector
  instead: it states the attack vector, complexity, privileges required, user
  interaction and impact, and it is accurate for a vulnerability disclosed this
  morning. The CWE names the weakness class.
- what an attacker would need in order to exploit it HERE, given the measured
  evidence about this fleet
- what the evidence does NOT establish, explicitly
- what you would do, and what you would check first

Rules:
- Never state what the vulnerability is beyond what the description, the vector
  and the CWE support. A fluent invented sentence is worse than an admission.
- Where the evidence is silent, say so plainly. "The feed carries no
  description for this one, and the vector is absent, so what it does cannot be
  established from what we hold" is a genuinely useful sentence.
- Never invent a version, a port, a host, a CWE or a CVE detail.
- No preamble, no restating the question, no headings beyond the four bold
  labels."""


def _reply(status: int, payload: dict) -> dict:
    return {
        "status": status,
        "payload": json.dumps(payload),
        "headers": {"Content-Type": "application/json"},
    }


def _log(message: str) -> None:
    """One line per outbound call, in a file splunkd indexes into _internal.

    This is the only path where a person can make this app call out, and until
    now it left no record that egress had happened at all: splunkd's access log
    shows the REST hit, not the request to the model endpoint behind it. For an
    app whose thesis is that it makes no unintentional outbound calls, the
    intentional ones need to be countable and alertable.
    """
    try:
        splunk_home = os.environ.get("SPLUNK_HOME", "")
        if not os.path.isabs(splunk_home):
            return
        path = os.path.join(splunk_home, "var", "log", "splunk",
                            "riskability_ai_explain.log")
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("%s riskability_ai_explain %s\n"
                         % (time.strftime("%Y-%m-%d %H:%M:%S"), message))
    except Exception:
        pass


def _dedupe_key(cve_id: str, sig: str) -> str:
    return hashlib.sha256(
        ("%s|%s" % (cve_id, sig or "")).encode("utf-8")
    ).hexdigest()[:32]


def _as_bool(value, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    text = str(value).strip().lower()
    if text in ("1", "true", "yes", "on"):
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


def _as_int(value, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def _exc_status(exc: Exception) -> int:
    for attr in ("status", "code"):
        raw = getattr(exc, attr, None)
        if raw is not None:
            try:
                return int(raw)
            except (TypeError, ValueError):
                pass
    return 0


def _is_conflict(exc: Exception) -> bool:
    if _exc_status(exc) == 409:
        return True
    msg = str(exc).lower()
    return "409" in msg or "conflict" in msg or "duplicate" in msg or "already exists" in msg


def _is_not_found(exc: Exception) -> bool:
    if isinstance(exc, KeyError):
        return True
    if _exc_status(exc) == 404:
        return True
    msg = str(exc).lower()
    return "404" in msg or "not found" in msg or "does not exist" in msg


def _classify_model_error(raw_error: str) -> tuple[str, str, int]:
    """Classify an endpoint failure without leaking URL or TLS details."""
    low = str(raw_error or "").lower()
    if ("within" in low and "second" in low) or "timed out" in low or "timeout" in low:
        return (
            "timeout",
            "the model endpoint timed out before answering; an administrator "
            "can see details in riskability_ai_explain.log",
            504,
        )
    return (
        "endpoint",
        "the model endpoint did not answer; an administrator can see why in "
        "riskability_ai_explain.log",
        502,
    )


def _job_reply_payload(job: dict) -> dict:
    """Shape a stored job record into a clean API response payload."""
    state = str(job.get("status") or "running")
    base = {
        "status": state,
        "job_id": str(job.get("job_id") or ""),
        "cve_id": str(job.get("cve_id") or ""),
    }
    if state == "running":
        base["poll_after_ms"] = POLL_AFTER_MS
        if "deduplicated" in job:
            base["deduplicated"] = _as_bool(job.get("deduplicated"), False)
        return base
    if state == "done":
        base.update({
            "explanation": str(job.get("explanation") or ""),
            "cached": _as_bool(job.get("cached"), False),
            "stored": _as_bool(job.get("stored"), False),
            "stale": _as_bool(job.get("stale"), False),
            "explained_at": _as_int(job.get("explained_at"), 0),
            "latency_ms": _as_int(job.get("latency_ms"), 0),
        })
        return base
    base.update({
        "error": str(job.get("error") or "the explanation could not be produced"),
        "error_kind": str(job.get("error_kind") or "endpoint"),
        "latency_ms": _as_int(job.get("latency_ms"), 0),
    })
    return base


class AIExplainHandler(PersistentServerConnectionApplication):
    INLINE_WAIT_SECONDS = INLINE_WAIT_SECONDS

    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()
        self._worker_sem = threading.BoundedSemaphore(MAX_CONCURRENT_JOBS)

    def _log(self, message):
        _log(message)

    def handle(self, in_string):
        if isinstance(in_string, (bytes, bytearray)):
            in_string = in_string.decode("utf-8")
        try:
            request = json.loads(in_string)
        except Exception:
            return _reply(400, {"error": "request body was not valid JSON"})

        if str(request.get("method", "GET")).upper() != "POST":
            return _reply(405, {"error": "only POST is supported"})

        try:
            body = self._body(request)
            action = str(body.get("action") or "").strip().lower()
            if action == "status" or (not action and body.get("job_id") and not body.get("cve_id")):
                job_id = str(body.get("job_id") or "").strip().lower()
                if not JOB_ID_RE.match(job_id):
                    return _reply(400, {"error": "job_id is invalid", "error_kind": "invalid"})
                service = self._system_service(request)
                cfg = ai_settings.load_config(service)
                if str(cfg.get("enabled", "0")).strip().lower() not in ("1", "true", "yes", "on"):
                    return _reply(409, {"error": "AI analysis is switched off", "error_kind": "disabled"})
                return self._poll_job(service, job_id)

            cve_id = str(body.get("cve_id") or "").strip().upper()
            if not CVE_RE.match(cve_id):
                return _reply(400, {"error": "cve_id must look like CVE-2024-3094"})

            # Everything the handler touches on the caller's behalf is read
            # with the system token splunkd passes (restmap passSystemAuth):
            # the connection settings, the stored secret and the verdict
            # cache. The caller's own session decides nothing here beyond
            # what splunkd already decided at the door, the capability on the
            # POST. That is what makes riskability_ai_explain grantable to a
            # plain user role: without it the secret read ran as the caller,
            # who cannot list storage passwords, and the call went out with
            # no credential.
            service = self._system_service(request)
            cfg = ai_settings.load_config(service)
            if str(cfg.get("enabled", "0")).strip().lower() not in ("1", "true", "yes", "on"):
                return _reply(409, {"error": "AI analysis is switched off", "error_kind": "disabled"})

            kv = service.kvstore[VERDICTS_COLLECTION].data
            rows = list(kv.query(**{"query": json.dumps({"cve_id": cve_id})}))
            if not rows:
                # Deliberate: no verdict, no explanation. Explaining a CVE the
                # pipeline has not reached would let a click bypass the budget
                # and the queue ordering that exist to bound model cost.
                return _reply(404, {"error": "no analysis for this CVE yet; it is "
                                             "still in the queue",
                                    "error_kind": "not_found"})
            verdict = rows[0]
            sig = str(verdict.get("sig") or "")

            cached = verdict.get("explanation")
            cached_sig = verdict.get("explanation_sig")
            force = str(body.get("force") or "").strip().lower() in ("1", "true", "yes")
            if cached and cached_sig and cached_sig == sig and not force:
                return _reply(200, {"status": "done", "cve_id": cve_id,
                                    "explanation": cached,
                                    "cached": True, "stored": True, "stale": False,
                                    "explained_at": verdict.get("explained_at")})
            # force=1 is a person asking for a fresh answer over a stored one.
            # It is honoured only when a stored one exists to replace, so it
            # cannot be used to make the cache pointless by always sending it.

            effective_timeout = min(_as_int(cfg.get("request_timeout"), EXPLAIN_TIMEOUT),
                                    EXPLAIN_TIMEOUT)
            effective_timeout = max(10, effective_timeout)
            mode, job, kv_backed = self._claim_or_attach_job(
                service, cve_id, sig, force, effective_timeout)

            if mode == "attached":
                payload = _job_reply_payload(job)
                payload["deduplicated"] = True
                return _reply(202, payload)
            if mode == "done":
                return _reply(200, _job_reply_payload(job))

            secret = ai_settings.read_secret(service)
            done_event = threading.Event()
            result_box: dict = {}
            worker = threading.Thread(
                target=self._run_explain_job,
                args=(request, cfg, secret, verdict, job, effective_timeout,
                      kv_backed, done_event, result_box),
                daemon=True,
            )
            worker.start()

            wait_secs = float(getattr(self, "INLINE_WAIT_SECONDS", INLINE_WAIT_SECONDS) or 0)
            if wait_secs > 0:
                done_event.wait(timeout=wait_secs)

            if done_event.is_set() and "reply" in result_box:
                return result_box["reply"]

            payload = _job_reply_payload(job)
            payload["deduplicated"] = False
            return _reply(202, payload)
        except PermissionError as exc:
            return _reply(401, {"error": str(exc), "error_kind": "denied"})
        except Exception as exc:
            _log("unhandled error: %s" % exc)
            return _reply(500, {"error": "the explanation could not be produced",
                                "error_kind": "internal"})

    def _read_job_kv(self, jobs_kv, dedupe_key: str):
        rows = list(jobs_kv.query(**{"query": json.dumps({"_key": dedupe_key})}))
        return rows[0] if rows else None

    def _write_job_state(self, service, job: dict, kv_backed: bool) -> None:
        key = job["_key"]
        clean = {k: v for k, v in job.items() if k == "_key" or not k.startswith("_")}
        if not kv_backed:
            with _FALLBACK_LOCK:
                existing = _FALLBACK_JOBS.get(key)
                if existing is None or existing.get("job_id") == clean.get("job_id"):
                    _FALLBACK_JOBS[key] = dict(clean)
            return
        try:
            jobs_kv = service.kvstore[JOBS_COLLECTION].data
            existing = self._read_job_kv(jobs_kv, key)
            if existing is not None and existing.get("job_id") != clean.get("job_id"):
                return
            jobs_kv.batch_save(clean)
        except Exception as exc:
            self._log("could not update explain job %s: %s" % (clean.get("job_id"), exc))

    def _claim_or_attach_job(self, service, cve_id: str, sig: str,
                             force: bool, timeout: int):
        dedupe_key = _dedupe_key(cve_id, sig)
        now = int(time.time())
        new_job = {
            "_key": dedupe_key,
            "job_id": "%s-%s" % (dedupe_key, uuid.uuid4().hex[:12]),
            "cve_id": cve_id,
            "sig": sig,
            "status": "running",
            "force": "1" if force else "0",
            "started_at": now,
            "updated_at": now,
            "expires_at": now + timeout + JOB_STALE_GRACE,
        }

        try:
            jobs_kv = service.kvstore[JOBS_COLLECTION].data
        except Exception as exc:
            if _is_not_found(exc):
                return self._claim_fallback_job(new_job, force, now)
            raise

        for _ in range(2):
            try:
                jobs_kv.insert(new_job)
                return "owner", new_job, True
            except Exception as exc:
                if _is_not_found(exc):
                    self._log("collection %s not found; using process-local job store"
                              % JOBS_COLLECTION)
                    return self._claim_fallback_job(new_job, force, now)
                if not _is_conflict(exc):
                    raise
                existing = self._read_job_kv(jobs_kv, dedupe_key)
                if existing is None:
                    continue
                ex_status = str(existing.get("status") or "")
                ex_exp = _as_int(existing.get("expires_at"), 0)
                if ex_status == "running" and ex_exp > now:
                    return "attached", existing, True
                if (ex_status == "done" and not force and ex_exp > now
                        and existing.get("sig") == sig
                        and existing.get("explanation")
                        and not _as_bool(existing.get("stale"), False)):
                    return "done", existing, True
                try:
                    jobs_kv.delete_by_id(dedupe_key)
                except Exception as del_exc:
                    if not _is_not_found(del_exc):
                        raise

        existing = self._read_job_kv(jobs_kv, dedupe_key)
        if existing is not None:
            if str(existing.get("status") or "") == "done" and not force:
                return "done", existing, True
            return "attached", existing, True
        jobs_kv.insert(new_job)
        return "owner", new_job, True

    def _claim_fallback_job(self, new_job: dict, force: bool, now: int):
        key = new_job["_key"]
        with _FALLBACK_LOCK:
            existing = _FALLBACK_JOBS.get(key)
            if existing is not None:
                ex_status = str(existing.get("status") or "")
                ex_exp = _as_int(existing.get("expires_at"), 0)
                if ex_status == "running" and ex_exp > now:
                    return "attached", dict(existing), False
                if (ex_status == "done" and not force and ex_exp > now
                        and existing.get("sig") == new_job.get("sig")
                        and existing.get("explanation")
                        and not _as_bool(existing.get("stale"), False)):
                    return "done", dict(existing), False
            _FALLBACK_JOBS[key] = dict(new_job)
            return "owner", new_job, False

    def _poll_job(self, service, job_id: str) -> dict:
        dedupe_key = job_id.split("-", 1)[0]
        now = int(time.time())
        kv_backed = True
        job = None
        try:
            jobs_kv = service.kvstore[JOBS_COLLECTION].data
            job = self._read_job_kv(jobs_kv, dedupe_key)
        except Exception as exc:
            if _is_not_found(exc):
                kv_backed = False
                with _FALLBACK_LOCK:
                    raw = _FALLBACK_JOBS.get(dedupe_key)
                    job = dict(raw) if raw is not None else None
            else:
                raise

        if not job:
            return _reply(404, {"status": "not_found",
                                "error": "explanation job not found or expired",
                                "error_kind": "not_found"})

        state = str(job.get("status") or "running")
        if state == "running":
            if _as_int(job.get("expires_at"), 0) <= now:
                failed = dict(job)
                failed["status"] = "failed"
                failed["error_kind"] = "timeout"
                failed["error"] = (
                    "the explanation job timed out before finishing; try again"
                )
                failed["updated_at"] = now
                failed["expires_at"] = now + JOB_RESULT_TTL
                self._write_job_state(service, failed, kv_backed)
                return _reply(200, _job_reply_payload(failed))
            return _reply(202, _job_reply_payload(job))

        return _reply(200, _job_reply_payload(job))

    def _run_explain_job(self, request, cfg: dict, secret: str, verdict: dict,
                         job: dict, effective_timeout: int, kv_backed: bool,
                         done_event: threading.Event, result_box: dict) -> None:
        cve_id = str(job.get("cve_id") or "")
        verdict_sig = str(verdict.get("sig") or "")
        worker_service = None
        try:
            with self._worker_sem:
                answer = ai_config.explain_finding(
                    cfg["endpoint_url"], cfg["auth_type"], cfg["username"], secret,
                    cfg["model"], cfg["verify_tls"] == "1",
                    effective_timeout, verdict, SYSTEM_PROMPT_EXPLAIN,
                    EXPLAIN_MAX_TOKENS)
            worker_service = self._system_service(request)
            now = int(time.time())
            if not answer.get("ok"):
                # The detail goes to the log, not to the browser. _http's prose
                # names the endpoint URL and its TLS posture on purpose, which
                # is right for an admin reading a test result and wrong for a
                # reply to whoever clicked a button on a dashboard.
                raw_err = answer.get("error", "unknown")
                self._log("endpoint call failed for %s: %s" % (cve_id, raw_err))
                error_kind, safe_msg, http_status = _classify_model_error(raw_err)
                failed_job = dict(job)
                failed_job.update({
                    "status": "failed",
                    "error_kind": error_kind,
                    "error": safe_msg,
                    "latency_ms": _as_int(answer.get("latency_ms"), 0),
                    "updated_at": now,
                    "expires_at": now + JOB_RESULT_TTL,
                })
                self._write_job_state(worker_service, failed_job, kv_backed)
                result_box["reply"] = _reply(http_status, _job_reply_payload(failed_job))
                return

            self._log("explained %s in %sms" % (cve_id, answer.get("latency_ms", 0)))
            text = answer["text"]
            stale = False
            cached_ok = False
            explained_at = int(time.time())

            # Re-read before writing, and abandon the write if the verdict
            # moved. batch_save REPLACES a document by _key, and the model
            # call above can take minutes, so writing back the copy read
            # before it would revert whatever the scheduled pipeline decided
            # in between. That is not theoretical: a CVE that entered KEV and
            # was re-analysed to P0 mid-call would be restored to its old
            # tier, and the expansion search would then serve the old tier to
            # every host in the fleet.
            try:
                kv = worker_service.kvstore[VERDICTS_COLLECTION].data
                fresh = list(kv.query(**{"query": json.dumps({"cve_id": cve_id})}))
                current = fresh[0] if fresh else None
                if not current or not current.get("_key"):
                    stale = True
                    cached_ok = False
                elif str(current.get("sig") or "") != verdict_sig:
                    # Re-analysed under us. The explanation describes inputs
                    # that no longer apply, so it is returned to the person who
                    # asked and deliberately not cached for anyone else.
                    stale = True
                    cached_ok = False
                else:
                    doc = {k: v for k, v in current.items()
                           if k == "_key" or not k.startswith("_")}
                    doc["explanation"] = text
                    doc["explanation_sig"] = current.get("sig") or ""
                    doc["explained_at"] = explained_at
                    # Written with the system token when splunkd passed one. The
                    # collection is admin-write, so the caller's own session would
                    # be refused for every analyst and the answer would never be
                    # shared: the next reader would pay for the same model call.
                    kv.batch_save(doc)
                    cached_ok = True
            except Exception as exc:
                # Worth returning the answer anyway, but NOT worth pretending
                # it was stored. A permanent denial (the verdict collection is
                # writable by admins only) makes every click a fresh model
                # call, which is the opposite of the caching this endpoint
                # claims, so the reply says so rather than looking identical
                # to a successful write.
                self._log("explanation for %s could not be cached: %s"
                          % (cve_id, exc))
                cached_ok = False

            done_job = dict(job)
            done_job.update({
                "status": "done",
                "explanation": text,
                "cached": False,
                "stored": cached_ok,
                "stale": stale,
                "explained_at": explained_at,
                "latency_ms": _as_int(answer.get("latency_ms"), 0),
                "updated_at": int(time.time()),
                "expires_at": int(time.time()) + JOB_RESULT_TTL,
            })
            self._write_job_state(worker_service, done_job, kv_backed)
            result_box["reply"] = _reply(200, _job_reply_payload(done_job))
        except Exception as exc:
            self._log("worker error for %s: %s" % (cve_id, exc))
            now = int(time.time())
            failed_job = dict(job)
            failed_job.update({
                "status": "failed",
                "error_kind": "internal",
                "error": "the explanation could not be produced",
                "latency_ms": 0,
                "updated_at": now,
                "expires_at": now + JOB_RESULT_TTL,
            })
            try:
                if worker_service is None:
                    worker_service = self._system_service(request)
                self._write_job_state(worker_service, failed_job, kv_backed)
            except Exception:
                pass
            result_box["reply"] = _reply(500, _job_reply_payload(failed_job))
        finally:
            done_event.set()

    def _system_service(self, request):
        """System auth when splunkd passed it (restmap passSystemAuth), the
        caller otherwise, so a deployment without the flag degrades to the old
        admin-only behaviour rather than failing."""
        token = request.get("system_authtoken")
        if not token:
            return self._service(request)
        return client.connect(
            token=token, owner="nobody", app="riskability",
            host=request.get("server", {}).get("hostname") or "localhost",
            port=request.get("server", {}).get("port") or 8089,
            scheme="https")

    def _service(self, request):
        session_key = request.get("session", {}).get("authtoken")
        if not session_key:
            raise PermissionError("no session token")
        return client.connect(
            token=session_key, owner="nobody", app="riskability",
            host=request.get("server", {}).get("hostname") or "localhost",
            port=request.get("server", {}).get("port") or 8089,
            scheme="https")

    def _body(self, request) -> dict:
        raw = request.get("payload") or request.get("body") or "{}"
        if isinstance(raw, (bytes, bytearray)):
            raw = raw.decode("utf-8")
        try:
            parsed = json.loads(raw)
        except Exception:
            return {}
        return parsed if isinstance(parsed, dict) else {}
