"""Vendor protocols that need more than a paginated GET."""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit

from . import source_api as api
from .sources import require

QUALYS_PATH = "/rest/2.0/search/am/asset"


def validate_api(cfg):
    for key in ("url", "token_url"):
        query = urlsplit(cfg.get(key, "")).query
        for param, _ in parse_qsl(query, keep_blank_values=True, max_num_fields=100):
            normalized = re.sub(r"[^a-z0-9]", "", param.casefold())
            require(
                normalized
                not in {
                    "token",
                    "accesstoken",
                    "apikey",
                    "key",
                    "password",
                    "secret",
                    "clientsecret",
                    "auth",
                    "authorization",
                    "sig",
                    "signature",
                    "xamzsignature",
                    "xgoogsignature",
                    "subscriptionkey",
                    "accesskey",
                },
                "Use the credential field. Do not include secrets in the URL",
            )
    if cfg["profile"] != "qualys":
        return api.validate_api(cfg)
    _, url, _ = api._validate_https_url(cfg["url"], "Qualys API")
    require(
        url.path == QUALYS_PATH and not url.query,
        "Use the Qualys gateway URL ending in " + QUALYS_PATH,
    )
    require(
        cfg["auth_type"] in ("bearer", "basic"),
        "Use a Qualys bearer token or a username and password",
    )
    require(
        cfg["auth_type"] != "basic" or cfg.get("username"), "Enter the Qualys username"
    )
    require(
        cfg["pagination"] == "auto" and not cfg.get("records_path"),
        "Use automatic pagination and leave the records path blank for Qualys CSAM",
    )


def _qualys(cfg, secret):
    # The only non-GET paths are the documented gateway login and the
    # read-only CSAM asset search on the same origin. Neither follows redirects.
    url = cfg["url"]
    opener = api._build_opener(api._create_ssl_context())
    deadline = api._monotonic() + api.MAX_TOTAL_SECONDS
    token = secret
    if cfg["auth_type"] == "basic":
        auth = urlsplit(url)._replace(path="/auth").geturl()
        form = urlencode(
            dict(username=cfg["username"], password=secret, token="true")
        ).encode()
        code, _, raw = api._http_request(
            opener,
            auth,
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form,
            max_bytes=api.MAX_TOKEN_BYTES,
            deadline=deadline,
            secrets=[secret],
        )
        require(code == 200, "Qualys authentication failed")
        token = raw.decode("ascii", errors="replace").strip()
    require(re.fullmatch(r"[a-zA-Z0-9_.=+/-]{1,16384}", token), "Invalid Qualys token")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Authorization": "Bearer " + token,
    }
    rows, seen, size, cursor = [], set(), 0, 0
    for _ in range(api.MAX_PAGES):
        endpoint = url + ("?lastSeenAssetId=" + str(cursor) if cursor else "")
        code, head, raw = api._http_request(
            opener,
            endpoint,
            method="POST",
            headers=headers,
            body=b"",
            max_bytes=api.MAX_PAGE_BYTES,
            deadline=deadline,
            secrets=[token, secret],
        )
        size += len(raw)
        require(
            code == 200 and size <= api.MAX_TOTAL_BYTES,
            "Qualys returned an incomplete or oversized response",
        )
        api._validate_json_content_type(head, "Qualys")
        doc = api._decode_strict_json(raw, "Qualys")
        require(
            isinstance(doc, dict) and doc.get("responseCode") == "SUCCESS",
            "Qualys did not report success",
        )
        envelope = doc.get("assetListData")
        items = envelope.get("asset") if isinstance(envelope, dict) else None
        require(
            isinstance(items, list) and str(doc.get("count")) == str(len(items)),
            "Missing Qualys asset list or inconsistent page count",
        )
        for item in items:
            require(
                isinstance(item, dict) and str(item.get("assetId", "")).isdigit(),
                "Missing Qualys asset ID",
            )
            asset = int(item["assetId"])
            require(
                asset > cursor and asset not in seen,
                "Duplicate or out-of-order Qualys asset",
            )
            seen.add(asset)
            software = item.get("softwareListData")
            require(
                isinstance(software, dict)
                and isinstance(software.get("software"), list),
                "Qualys response omitted software. Verify inventory coverage before importing",
            )
            require(
                all(
                    isinstance(sw, dict)
                    and (sw.get("name") or sw.get("productName") or sw.get("fullName"))
                    for sw in software["software"]
                ),
                "Incomplete Qualys software entry",
            )
            data = dict(
                item,
                hostname=item.get("dnsName") or item.get("assetName"),
                softwareList=[
                    dict(
                        sw,
                        name=sw.get("name")
                        or sw.get("productName")
                        or sw.get("fullName"),
                    )
                    for sw in software["software"]
                ],
            )
            if isinstance(data.get("operatingSystem"), dict):
                data["operatingSystem"] = data["operatingSystem"].get("productName")
            rows.append(data)
            require(len(rows) <= api.MAX_RECORDS, "Too many Qualys assets")
        more = str(doc.get("hasMore"))
        require(more in ("0", "1"), "Qualys pagination is missing its completion flag")
        if more == "0":
            return rows
        require(
            items
            and str(doc.get("lastSeenAssetId"))
            == str(max(int(r["assetId"]) for r in items)),
            "Missing or inconsistent Qualys page cursor",
        )
        cursor = int(doc["lastSeenAssetId"])
    raise ValueError("Qualys pagination limit reached")


def _intune(records):
    """Expand Graph detectedApps with fully returned managedDevices relationships."""
    rows = []
    for app in records:
        if "managedDevices" not in app:
            rows.append(app)
            continue
        devices = app.get("managedDevices")
        require(
            isinstance(devices, list)
            and not app.get("managedDevices@odata.nextLink")
            and str(app.get("deviceCount")) == str(len(devices)),
            "Incomplete Intune device relationship. Deliver a complete AppInvRawData export instead",
        )
        require(app.get("id") and app.get("displayName"), "Missing Intune app identity")
        seen = set()
        for device in devices:
            require(
                isinstance(device, dict)
                and device.get("id")
                and device["id"] not in seen,
                "Missing or duplicate managed device in Intune application inventory",
            )
            seen.add(device["id"])
            rows.append(
                dict(
                    DeviceId=device["id"],
                    DeviceName=device.get("deviceName"),
                    ApplicationId=app["id"],
                    ApplicationName=app["displayName"],
                    ApplicationVersion=app.get("version"),
                    Publisher=app.get("publisher"),
                    Platform=device.get("operatingSystem"),
                    OSVersion=device.get("osVersion"),
                    LastSyncDateTime=device.get("lastSyncDateTime"),
                )
            )
            require(len(rows) <= api.MAX_RECORDS, "Too many Intune installations")
    return rows


def fetch_api(cfg, secret):
    validate_api(cfg)
    if cfg["profile"] == "qualys":
        return _qualys(cfg, secret)
    rows = api.fetch_api(cfg, secret)
    if cfg["profile"] == "intune":
        return _intune(rows)
    return rows
