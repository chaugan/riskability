"""Authenticated CSAM pagination and expanded Intune device relationships."""

import json
import unittest
from unittest.mock import patch
from test_sources import CFG, sources
from riskability import source_vendor as vendor

CONFIG = dict(
    CFG,
    profile="qualys",
    transport="api",
    auth_type="basic",
    username="reader",
    url="https://inventory.example.org/rest/2.0/search/am/asset",
    snapshot=True,
)
ASSET = dict(
    assetId=3,
    assetName="device-3",
    operatingSystem=dict(productName="Windows 11"),
    softwareListData=dict(
        software=[dict(productName="example", publisher="publisher", version="1.0")]
    ),
)


def response(items, more=0, cursor=3, count=None):
    doc = dict(
        responseCode="SUCCESS",
        assetListData=dict(asset=items),
        count=len(items) if count is None else count,
        hasMore=more,
        lastSeenAssetId=cursor,
    )
    return 200, {"Content-Type": "application/json"}, json.dumps(doc).encode()


class Vendor(unittest.TestCase):
    def test_gateway(self):
        cfg = sources.configuration(CONFIG)
        calls = [
            (200, {}, b"fake.jwt.token"),
            response([ASSET], 1),
            response([dict(ASSET, assetId=4)], 0, 4),
        ]
        with patch.object(vendor.api, "_http_request", side_effect=calls) as request:
            rows = vendor.fetch_api(cfg, "test-credential")
        self.assertEqual(len(rows), 2)
        auth, first, second = request.call_args_list
        self.assertTrue(auth.args[1].endswith("/auth"))
        self.assertTrue(second.args[1].endswith("?lastSeenAssetId=3"))
        self.assertEqual(
            first.kwargs["headers"]["Authorization"], "Bearer fake.jwt.token"
        )
        self.assertEqual(first.kwargs["method"], "POST")
        self.assertNotIn("test-credential", repr(first.kwargs["headers"]))
        records = sources.adapters.adapt("qualys", rows[0])
        self.assertEqual(records[1]["name"], "example")
        self.assertEqual(records[1]["version"], "1.0")

    def test_bad_qualys_page(self):
        cfg = sources.configuration(dict(CONFIG, auth_type="bearer"))
        for page in [
            response([ASSET], count=2),
            response([ASSET, ASSET]),
            response([dict(assetId=1)]),
            response([ASSET], 1, cursor=4),
            response([ASSET], more=None),
        ]:
            with (
                patch.object(vendor.api, "_http_request", return_value=page),
                self.assertRaises(ValueError),
            ):
                vendor.fetch_api(cfg, "test")
        for url in [
            "https://example.org/other",
            "https://example.org/rest/2.0/search/am/asset?lastSeenAssetId=2",
        ]:
            with self.assertRaises(ValueError):
                sources.configuration(dict(CONFIG, url=url))

    def test_intune(self):
        cfg = sources.configuration(
            dict(
                CFG,
                transport="api",
                profile="intune",
                url="https://graph.microsoft.com/v1.0/deviceManagement/detectedApps?$expand=managedDevices",
            )
        )
        app = dict(
            id="app-id",
            version="2",
            displayName="Office",
            deviceCount=2,
            managedDevices=[
                {"id": "d1", "deviceName": "desktop01"},
                {"id": "d2", "deviceName": "desktop02"},
            ],
        )
        with patch.object(vendor.api, "fetch_api", return_value=[app]):
            items = vendor.fetch_api(cfg, "")
        self.assertEqual(
            [sources.adapters.adapt("intune", i)[0]["device_id"] for i in items],
            ["d1", "d2"],
        )
        for bad in [
            dict(app, deviceCount=3),
            dict(app, **{"managedDevices@odata.nextLink": "https://example.org"}),
            dict(app, managedDevices=[{"id": "d1"}, {"id": "d1"}]),
        ]:
            with self.assertRaises(ValueError):
                vendor._intune([bad])

    def test_no_query_secrets(self):
        for key in ["api_key", "access_token", "CLIENT_SECRET", "signature"]:
            with self.assertRaisesRegex(ValueError, "credential"):
                sources.configuration(
                    dict(
                        CFG,
                        transport="api",
                        url="https://test.example.org/?" + key + "=example",
                    )
                )


if __name__ == "__main__":
    unittest.main()
