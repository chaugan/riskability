"""Receive one authenticated delivery for a previously approved push source."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from splunk.persistconn.application import PersistentServerConnectionApplication
from splunklib import client
from riskability.source_store import SourceStore
from riskability_sources_rest import body_of, reply


class IngestHandler(PersistentServerConnectionApplication):
    def __init__(self, _command_line=None, _command_arg=None):
        super().__init__()

    def handle(self, in_string):
        try:
            request = json.loads(in_string)
            if request.get("method", "").upper() != "POST":
                return reply(405, ok=False, error="Use POST")
            session = request.get("session") or {}
            token = request.get("system_authtoken")
            if not token or not session.get("user"):
                return reply(403, ok=False, error="Authenticated delivery required")
            # This route cannot manage sources. The service token is only used
            # after Splunk's capability gate. SourceStore checks the additional
            # per-source token before allowing a change to any record.
            service = client.connect(
                token=token,
                owner="nobody",
                app="riskability",
                host="localhost",
                port=request.get("server", {}).get("port") or 8089,
                scheme="https",
            )
            store = SourceStore(service, "push/" + session["user"])
            result = store.ingest(body_of(request))
            return reply(200, **result)
        except PermissionError:
            return reply(403, ok=False, error="Invalid source or token")
        except ValueError as exc:
            return reply(400, ok=False, error=str(exc)[:500])
        except Exception:
            return reply(
                503, ok=False, error="Delivery interrupted. Retry the identical batch"
            )
