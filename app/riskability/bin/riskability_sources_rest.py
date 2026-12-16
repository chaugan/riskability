"""Administrator-only source management. GET never initiates a search or import."""

import json
import os
import sys
import threading
import time
import uuid
from urllib.parse import parse_qs

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunk.persistconn.application import PersistentServerConnectionApplication
from splunklib import client
from riskability.source_store import SourceStore
from riskability.sources import MAX_BYTES


def reply(http_status, **body):
    return {
        "status": http_status,
        "payload": json.dumps(body),
        "headers": {"Content-Type": "application/json", "Cache-Control": "no-store"},
    }


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("Duplicate delivery or configuration field")
        out[key] = value
    return out


def _invalid_constant(_):
    raise ValueError("Invalid numeric value")


def body_of(request):
    payload = request.get("payload") or request.get("body") or ""
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8")
    if len(payload) > 4 * MAX_BYTES:
        raise ValueError("Request exceeds upload limit")
    if not payload:
        payload = dict(request.get("form") or []).get("payload", "")
    elif not payload.lstrip().startswith("{"):
        payload = parse_qs(payload, max_num_fields=4).get("payload", [""])[0]
    if len(payload.encode("utf-8")) > 4 * MAX_BYTES:
        raise ValueError("Request exceeds upload limit")
    return json.loads(
        payload, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant
    )


# Browser requests may cross a web proxy with a shorter deadline than a
# paginated fetch or a KV publication. Keep the payload in process memory.
# Only the actor and the eventual response go into private KV.
SLOTS = threading.BoundedSemaphore(3)
JOB_TTL = 1800


def job_status(store, key):
    if not isinstance(key, str) or len(key) != 32 or not key.isalnum():
        raise ValueError("Invalid collection job")
    job = store._one(store.control, "job-" + key)
    if (
        not job
        or job["actor"] != store.actor
        or job["created"] + JOB_TTL <= time.time()
    ):
        raise ValueError(
            "This job is unavailable or expired. Refresh source health before retrying"
        )
    if "response" in job:
        return reply(job["code"], **json.loads(job["response"]))
    return reply(202, ok=True, running=True, job_id=key)


def start_job(store, body):
    if not SLOTS.acquire(blocking=False):
        return reply(429, ok=False, error="Other imports are running. Retry shortly")
    key = uuid.uuid4().hex
    job = dict(
        _key="job-" + key, kind="job", actor=store.actor, created=int(time.time())
    )

    def worker():
        try:
            try:
                code, response = 200, store.post(body)
            except ValueError as exc:
                code, response = 400, dict(ok=False, error=str(exc)[:500])
            except Exception:
                code, response = (
                    503,
                    dict(
                        ok=False,
                        error="Job interrupted. Check source health and audit before retrying",
                    ),
                )
            store.control.batch_save(
                dict(job, code=code, response=json.dumps(response))
            )
        finally:
            SLOTS.release()

    try:
        store.control.insert(job)
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
    except Exception:
        SLOTS.release()
        raise
    thread.join(timeout=1.0)
    return job_status(store, key)


class SourcesHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()

    def handle(self, in_string):
        try:
            request = json.loads(in_string)
            session = request.get("session") or {}
            if not session.get("authtoken") or not session.get("user"):
                return reply(
                    403, ok=False, error="Authenticated administrator required"
                )
            service = client.connect(
                token=session["authtoken"],
                owner="nobody",
                app="riskability",
                host="localhost",
                port=request.get("server", {}).get("port") or 8089,
                scheme="https",
            )
            store = SourceStore(service, session["user"])
            method = request.get("method", "").upper()
            if method == "GET":
                return reply(200, **store.status())
            if method == "POST":
                body = body_of(request)
                if isinstance(body, dict):
                    if body.get("action") == "status":
                        return job_status(store, body.get("job_id"))
                    if body.get("background") is True and body.get("action") in (
                        "preview",
                        "run",
                        "apply",
                    ):
                        return start_job(store, body)
                return reply(200, **store.post(body))
            return reply(405, ok=False, error="Use GET or POST")
        except ValueError as exc:
            return reply(400, ok=False, error=str(exc)[:500])
        except Exception:
            return reply(
                503,
                ok=False,
                error="Unable to complete the source request. Check KV Store and search access, then refresh.",
            )
