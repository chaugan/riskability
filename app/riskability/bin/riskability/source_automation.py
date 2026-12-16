"""Schedule and credential policy for unattended source updates."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
import uuid

from . import sources as core
from .sources import require

REALM = "riskability-source-api"
AUTH_FIELDS = ("url", "auth_type", "username", "token_url", "scope_oauth")
MAX_FAILURE_DELAY = 3600


def credentials(service, ref):
    for entry in service.storage_passwords:
        if entry.content.get("realm") == REALM and entry.content.get("username") == ref:
            return entry.content.get("clear_password") or ""
    return ""


def api_secret(service, cfg, previous, supplied):
    if cfg["auth_type"] == "none":
        require(not supplied, "Choose an authentication method to supply a credential")
        return ""
    if supplied:
        require(
            isinstance(supplied, str)
            and len(supplied) <= 8192
            and not re.search(r"[\x00-\x1f\x7f]", supplied),
            "Provide a valid API credential",
        )
        return supplied
    require(
        previous
        and previous.get("credential_ref")
        and all(cfg.get(k) == previous.get(k) for k in AUTH_FIELDS),
        "Enter a new credential for this API or authentication change",
    )
    cfg["credential_ref"] = previous["credential_ref"]
    secret = credentials(service, cfg["credential_ref"])
    require(secret, "The API credential is unavailable. Re-enter it in Data sources")
    return secret


def store_secret(service, control, secret):
    # A preview must not replace the live credential. Store a new version,
    # publish its reference with the revision, and reclaim unreferenced versions.
    ref = uuid.uuid4().hex
    control.insert(
        dict(_key="vault-" + ref, kind="vault", created=int(time.time()), ref=ref)
    )
    try:
        service.storage_passwords.create(secret, ref, realm=REALM)
        require(credentials(service, ref) == secret, "Credential readback failed")
    except Exception:
        raise ValueError(
            "Could not save this API credential in Splunk password storage"
        ) from None
    return ref


def token_digest(sid, token):
    require(
        isinstance(token, str)
        and 32 <= len(token) <= 512
        and token.isascii()
        and token.isprintable()
        and token.strip() == token,
        "Provide a random source token of at least 32 characters",
    )
    return hashlib.sha256((sid + "\0" + token).encode()).hexdigest()


def verify_token(sid, cfg, token):
    try:
        supplied = token_digest(sid, token)
    except ValueError:
        supplied = ""
    if (
        not hmac.compare_digest(cfg.get("token_hash") or "-", supplied)
        or cfg.get("transport") != "push"
    ):
        raise PermissionError("Invalid source or token")


def public_config(cfg):
    safe = {k: v for k, v in cfg.items() if k not in ("token_hash", "credential_ref")}
    safe["has_secret"] = bool(cfg.get("token_hash") or cfg.get("credential_ref"))
    return safe


def empty_stats(now):
    return dict(
        records=0,
        assets=0,
        software=0,
        gaps=0,
        conflicts=0,
        last_contact=0,
        last_success=0,
        last_data=0,
        sequence=0,
        error="",
        recent_batches=[],
        configured_at=now,
    )


def health(cfg, stats, poll, failure, now):
    info = dict(stats)
    info.pop("recent_batches", None)
    info.pop("delivery_hash", None)
    seq = info["sequence"]
    if poll and poll["sequence"] == seq:
        info["last_success"] = max(info["last_success"], poll["at"])
    success = info["last_success"]
    info.update(last_attempt=success, failures=0, next_run=0, error="")
    start = info.get("configured_at", success)
    if (
        failure
        and failure.get("sequence", seq) == seq
        and failure["at"] >= success
        and failure["at"] >= start
    ):
        info.update(
            error=failure["error"],
            last_attempt=failure["at"],
            failures=failure.get("failures", 1),
        )
    if cfg["transport"] in core.POLLING and not cfg.get("paused"):
        interval = cfg.get("interval_minutes", 60) * 60
        # A newly configured directory should be checked on the next tick.
        due = success + interval if success else start
        if info["failures"]:
            delay = min(
                interval, MAX_FAILURE_DELAY, 300 * 2 ** min(info["failures"] - 1, 4)
            )
            due = info["last_attempt"] + delay
        info["next_run"] = (int(due) // 300) * 300
    info["stale"] = now >= (info["last_data"] or start) + cfg["stale_hours"] * 3600
    info["health"] = (
        "paused"
        if cfg.get("paused")
        else "error"
        if info["error"]
        else "stale"
        if info["stale"]
        else "overdue"
        if info["next_run"] and now > info["next_run"] + 300
        else "waiting"
        if not info["last_data"]
        else "healthy"
    )
    return info
