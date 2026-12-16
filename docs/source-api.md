# Direct Vendor API Collection Reference

In **Administration → Data sources**, select the provider profile and **HTTPS API**. Start with delta mode. Preview performs an actual provider read. Confirm and apply to enable polling. Use the operator-approved search head and a read-only account restricted to the intended scope. API access is optional and disabled until configured.

The app calls `riskability.source_vendor` for the vendor-specific protocol and `riskability.source_api` for verified HTTPS, authentication and JSON pagination. The coordinator in `source_store.py` owns credential references, schedules, previews and reconciliation. The tests use vendor-shaped fixtures and private HTTPS services. Validate the preview against your tenant before enabling automatic removal.

For private PKI, an operator can install a PEM bundle of trusted issuing CAs at `$SPLUNK_HOME/etc/auth/riskability-sources-ca.pem` on each collecting search head. Limit write access to administrators. It supplements the roots available to Splunk's embedded Python. Leave this file absent when the existing trust store suffices. Credentials cannot be supplied in URL query parameters.

A generic snapshot must provide a total record count, a total page count or a final affirmative `complete` or `is_complete` flag. For vendor profiles, use snapshot mode only when the endpoint returns the whole selected population. Select delta for time-filtered feeds. Use a monitored directory or authenticated push when an export requires asynchronous vendor processing or several separate systems must be joined.

## Client interface

| Symbol | Signature | Behavior |
|---|---|---|
| `validate_api` | `validate_api(cfg) -> None` | Validates flat API configuration, URL/host safety, auth settings, reserved headers, pagination parameters, snapshot starting constraints, and profile/endpoint support. Returns `None` or raises `ValueError`. |
| `fetch_api` | `fetch_api(cfg, secret=None) -> list[dict]` | Calls `validate_api(cfg)`, validates `secret` for `auth_type`, executes bounded HTTPS GET pagination (with optional OAuth 2.0 `client_credentials` token acquisition), and returns raw record dicts ready for `source_adapters.adapt(profile, row, mapping)`. Raises `ValueError` on any transport, TLS, redirect, origin, truncation, error, or limit failure. |

Extra unrelated source-level fields in `cfg` (such as `source_id`, `scope`, `transport`, `priority`, `mapping`, or `identities`) are ignored cleanly so callers can pass a flat source configuration dict directly.

### Flat `cfg` Fields

| Field | Type | Default | Description |
|---|---|---|---|
| `profile` | `str` | Required | Lowercase profile ID from `source_adapters.PROFILES`. Unsupported profiles fail closed. |
| `url` | `str` | Required | Initial `https://` endpoint URL (no embedded credentials, no fragment, max 2048 chars). |
| `auth_type` | `str` | `"none"` | One of `none`, `bearer`, `basic`, `oauth2`, `header`, `tenable`. |
| `username` | `str` | `""` | Basic username (no `:`), OAuth 2.0 `client_id`, custom HTTP header name (`auth_type="header"`), or Tenable access key (`auth_type="tenable"`). |
| `token_url` | `str` | `""` | OAuth 2.0 token endpoint `https://` URL. Required when `auth_type="oauth2"`; rejected otherwise. |
| `scope_oauth` | `str` | `""` | Optional OAuth 2.0 `scope` form parameter. Only valid when `auth_type="oauth2"`. |
| `pagination` | `str` | `"auto"` | One of `auto`, `link`, `offset`, `page`, `cursor`, `none`. |
| `records_path` | `str` | `""` | Optional dot-separated path to the JSON record array (for example `value`, `result`, `resources`, `data.items`). Overrides vendor preset default when set. |
| `page_size` | `int` or `None` | `None` | Optional integer (`1`–`10000`). Injected using the vendor limit parameter when not already present in `url`. |
| `cursor_field` | `str` | `""` | Dot-separated path to the next-page cursor in response JSON (for example `meta.pagination.after`). |
| `cursor_param` | `str` | `""` | Query parameter name used to send the cursor on subsequent GET requests. |
| `offset_param` | `str` | `""` | Query parameter name used for offset pagination (for example `sysparm_offset`, `$skip`, `offset`). |
| `page_param` | `str` | `""` | Query parameter name used for page-number pagination (for example `page`). |
| `api_headers` | `dict[str, str]` | `{}` | Library only. Data sources accepts named authentication settings and rejects arbitrary headers. |
| `snapshot` | `bool` | `False` | Enables strict full-snapshot guards (must start at offset 0 / page 1 / no mid-stream cursor; rejects declared total count drift or exact-count mismatch). |

## Authentication and Secret Hygiene

`secret` is held only as a plain string in memory during `fetch_api()` and is scrubbed from any raised `ValueError` message.

| `auth_type` | `username` meaning | `secret` meaning | Wire behavior |
|---|---|---|---|
| `none` | Unused | `None` or `""` | Sends no authentication header. |
| `bearer` | Unused | Bearer token | `Authorization: Bearer <secret>` |
| `basic` | Username (no `:`) | Password | `Authorization: Basic <base64(username:secret)>` |
| `oauth2` | `client_id` | `client_secret` | `POST token_url` (`application/x-www-form-urlencoded`, `grant_type=client_credentials`, optional `scope`). Accepts HTTP `200` (RFC 6749) and `201` (CrowdStrike). Sends `Authorization: Bearer <access_token>` only to `url`'s origin, never `client_secret`. Proactively refreshes before `expires_in` up to `MAX_TOKEN_REFRESHES` (3). |
| `header` | Custom header name (for example `X-Api-Key`, `session`) | Header value | `<username>: <secret>` (cannot use reserved transport headers or collide with `api_headers`). |
| `tenable` | Tenable access key | Tenable secret key | `X-ApiKeys: accessKey=<username>; secretKey=<secret>` |

## Security Controls and Operational Bounds

- **HTTPS and TLS verification.** Only `https://` is accepted. TLS verification (`ssl.CERT_REQUIRED`, `check_hostname=True`, TLS 1.2+ minimum) is always enforced using the system trust store (`ssl.create_default_context()`). There is no option to disable TLS verification.
- **Internal enterprise HTTPS allowed; local/metadata SSRF blocked.** Enterprise RFC 1918 private IPs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), IPv6 ULA, and internal hostnames (`.local`, `.internal`, `.corp`) are permitted when backed by a certificate trusted by the host CA store. Loopback (`127.0.0.0/8`, `::1`, `localhost`, `*.localhost`), link-local / cloud metadata (`169.254.0.0/16`, `fe80::/10`, `fd00:ec2::254`, `metadata.google.internal`, `metadata.goog`), unspecified (`0.0.0.0`, `::`), multicast, and IPv4-mapped IPv6 equivalents are blocked both in URL validation and on every DNS-resolved IP before opening a TCP socket (blocking DNS rebinding).
- **No redirects and strict origin pinning.** A custom `urllib.request.OpenerDirector` registers HTTPS only, disables environment proxies (`ProxyHandler({})`), and refuses all `3xx` redirects so credentials never leak to redirect targets. Every pagination link (`@odata.nextLink`, HTTP `Link`, JSON `next`) is resolved against the current URL and rejected before connecting if its `(scheme, host, port)` origin differs from the initial `url`.
- **Reserved headers.** `api_headers` rejects framing, transport, proxy, identity, and credential headers (`Host`, `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Upgrade`, `Content-Type`, `Content-Encoding`, `Accept-Encoding`, `User-Agent`, `Origin`, `Referer`, `Forwarded`, `X-Forwarded-*`, `Via`, `Range`, `Expect`, `X-ApiKeys`, `X-Api-Key`, `API-Key`, `session`, `X-Auth-Token`, `X-Access-Token`, `X-Secret-Key`, `X-Token`, `PRIVATE-TOKEN`), duplicate case-insensitive keys, and CR/LF/control characters.
- **Bounded resource consumption.**
  - `DEFAULT_TIMEOUT_SECONDS = 30.0` per request; `MAX_TOTAL_SECONDS = 180.0` wall-clock cap per `fetch_api()` call.
  - `MAX_PAGE_BYTES = 16 MiB` per page response; `MAX_TOTAL_BYTES = 64 MiB` cumulative across all pages; `MAX_TOKEN_BYTES = 256 KiB` for OAuth 2.0 token responses.
  - Requests send `Accept-Encoding: identity`; if a server still sends `gzip` or `deflate`, decompression is strictly capped at `MAX_PAGE_BYTES` to stop decompression bombs, and unsupported encodings (such as `br`) are rejected.
  - `MAX_PAGES = 500` and `MAX_RECORDS = 100,000`. Hitting either limit before completion fails closed rather than returning a partial dataset.
  - Transient `429 Too Many Requests` and `503 Service Unavailable` responses retry up to `MAX_RETRIES = 3` times respecting `Retry-After` up to `MAX_RETRY_AFTER_SECONDS = 15.0` within the total deadline; client/auth/server errors (`400`, `401`, `403`, `404`, `500`, `206`, `204`) never retry and abort the whole batch.
- **Completeness and snapshot integrity.** Any HTTP status other than `200`, `Content-Length` mismatch, premature EOF, XML/HTML response, duplicate JSON key, non-finite JSON number, non-empty `errors`/`error`, truncation flag (`truncated`, `partial`, `incomplete`, `limit_reached`, `complete: false`), pagination loop (repeated URL, repeated cursor, or identical consecutive offset/page payload), or unresolved continuation flag (`has_more: true`, `endOfReader: false`, unconfigured cursor) fails closed. When `snapshot=True`, the initial URL must start at the beginning of the collection, declared total counts (`X-Total-Count`, `@odata.count`, `meta.pagination.total`, `total`) must remain constant across pages, and the collected record count must equal the declared total exactly.

## Pagination Modes

| Mode | Behavior |
|---|---|
| `auto` | Checks HTTP `Link` (`rel="next"`, RFC 8288 parser preserving commas inside `<...>` URIs), JSON next links (`@odata.nextLink`, `next_link`, `_links.next.href`, etc.), configured or preset cursor (`cursor_field`/`cursor_param`), then explicit or URL-present `offset_param` / `page_param`. Fails closed if any unhandled continuation cursor, `has_more`, `endOfReader: false`, `total_pages`, or `total` remains unsatisfied. |
| `link` | Follows HTTP `Link` `rel="next"` or JSON next-link fields on the same origin until absent. |
| `cursor` | Extracts `cursor_field` from each JSON response and sends it via `cursor_param` until empty/null (or Tanium `meta.endOfReader == true`). |
| `offset` | Advances `offset_param` by returned page record count; handles servers that cap returned page sizes below requested `page_size` when `total` or `has_more` indicates remaining rows; detects servers ignoring `offset_param` via page-digest comparison. |
| `page` | Increments `page_param` from its initial value (default `1`) until `total_pages` is reached or a final short/empty page completes the collection. |
| `none` | Fetches the initial URL once and fails closed if any link, cursor, `has_more`, `endOfReader: false`, `total_pages > 1`, or `total > len(rows)` indicates additional data. |

## Vendor Capabilities, Presets, and Honest Limits

### Summary Matrix

| Profile | Direct API Status | Preset `records_path` | Preset Pagination | Key Limits / Notes |
|---|---|---|---|---|
| `generic` | Supported | Auto-unwrap or top-level array | `auto` (`limit`, `offset`, `page`) | Configure `records_path` / cursor params for non-standard envelopes. |
| `defender` | Supported (OData GET) | `value` | OData `@odata.nextLink` (`pagesize` on `SoftwareInventory*`, `$top` otherwise) | File-export endpoints (`/SoftwareInventoryExport*`) fail closed. Best under 100k devices. |
| `intune` | Supported (Graph OData GET) | `value` | OData `@odata.nextLink` (`$top`) | Async `/reports/exportJobs` (`AppInvRawData`) fails closed; `managedDevices` provides assets only. |
| `sccm` | Supported (AdminService OData GET) | `value` | OData `@odata.nextLink` (`$top`) | Requires HTTPS with Bearer/OAuth2/Basic (Kerberos/NTLM unsupported); WMI columns need `mapping`. |
| `servicenow` | Supported (Table API GET) | `result` | HTTP `Link` `rel="next"` or `sysparm_offset` (`sysparm_limit`) | `sysparm_display_value=true` rejected. Unwraps `sysparm_display_value=all` scalar fields while preserving references. |
| `crowdstrike` | Supported (Discover Combined GET) | `resources` | Cursor `meta.pagination.after` -> `after` (`limit`) | `/queries/` ID-only URLs fail closed. OAuth2 `201 Created` supported. |
| `tanium` | Supported (Asset REST v1 GET) | `data` | Cursor `meta.nextAssetId` -> `minimumAssetId` + `meta.endOfReader` (`limit`) | Gateway `/graphql` (POST) fails closed. Use `auth_type="header"`, `username="session"`. |
| `tenable` | Supported (GET JSON only) | Auto (`assets`, `vulnerabilities`, array) | `auto` / `offset` / `none` (`limit`) | Async POST `/vulns/export`, `/assets/export`, `/assets/v2/export` fail closed; GET `/assets` 5,000-record cap detected via `total` and fails closed when truncated. |
| `cyclonedx` | Supported (Single JSON SBOM GET) | Single document `[doc]` | `none` or `auto` only | XML rejected; standalone app SBOMs still need `mapping={"device_id": "=<id>"}`. |
| `spdx` | Supported (Single JSON SBOM GET) | Single document `[doc]` | `none` or `auto` only | Tag-value and RDF/XML rejected. |
| `swinv` | Supported (JSON report or array GET) | Single report `[doc]` or array | `auto` / `none` / standard | `scan.incomplete == true` rejected. |
| `qualys` | CSAM asset search via POST | `assetListData.asset` | `lastSeenAssetId` and `hasMore` | Requires software inventory for each asset. Convert VMDR XML upstream. |
| `osquery` | **Unsupported (Fail closed)** | — | — | Local host daemon with no pull REST API. Use file or index transport (or `generic` for a custom JSON service). |
| `cim_inventory`, `cim_ports`, `cim_network`, `cim_vulnerabilities` | **Unsupported (Fail closed)** | — | — | Splunk CIM data models require Splunk `index` transport. |

### Vendor Configuration Examples and Details

#### Microsoft Defender for Endpoint (`defender`)

Supported official OData GET endpoints (regional hosts such as `api.security.microsoft.com`, `api-us.security.microsoft.com`, `api-eu.security.microsoft.com`):
- `GET /api/machines/SoftwareInventoryByMachine` (requires Entra ID permission `Software.Read.All`)
- `GET /api/machines/SoftwareInventoryMissingCpeByMachine`
- `GET /api/machines`
- `GET /api/vulnerabilities/machinesVulnerabilities`

```python
cfg = {
    "profile": "defender",
    "url": "https://api.security.microsoft.com/api/machines/SoftwareInventoryByMachine",
    "auth_type": "oauth2",
    "username": "<entra-client-id>",
    "token_url": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
    "scope_oauth": "https://api.security.microsoft.com/.default",
    "pagination": "auto",
    "page_size": 5000,
    "snapshot": True,
}
```

**Limits:** Microsoft recommends inline JSON `SoftwareInventoryByMachine` for tenants under 100,000 devices; larger estates must use Defender's asynchronous file-export endpoints (`/SoftwareInventoryExport`, which issue cross-origin Azure Blob Storage SAS URLs and are intentionally rejected here) and ingest via file transport. Defender enforces strict API rate limits (`429`); keep `page_size` high (for example `5000`) and partition large fleets.

#### Microsoft Intune (`intune`)

When the tenant returns [detected applications and their managed devices](https://learn.microsoft.com/en-us/graph/api/resources/intune-devices-detectedapp?view=graph-rest-1.0), use the `detectedApps` collection with `$expand=managedDevices`. Each application must include the complete relationship and matching `deviceCount`. A partial or paginated nested relationship rejects the batch. Where expansion is unavailable or limited, deliver complete AppInvRawData exports by directory or push.


Supported official Microsoft Graph OData GET endpoints:
- `GET https://graph.microsoft.com/v1.0/deviceManagement/managedDevices` (emits `asset` records)
- `GET https://graph.microsoft.com/beta/deviceManagement/managedDevices/{id}/detectedApps` (single-device `software` rows when mapped with `device_id`)

```python
cfg = {
    "profile": "intune",
    "url": "https://graph.microsoft.com/v1.0/deviceManagement/managedDevices",
    "auth_type": "oauth2",
    "username": "<entra-client-id>",
    "token_url": "https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token",
    "scope_oauth": "https://graph.microsoft.com/.default",
    "pagination": "auto",
    "page_size": 500,
    "api_headers": {"ConsistencyLevel": "eventual"},
    "snapshot": True,
}
```

**Limits:** Tenant-wide `GET /deviceManagement/detectedApps` aggregates applications without per-device IDs and cannot satisfy `source_adapters.adapt("intune", ...)` durable device ID requirements. Bulk per-device `AppInvRawData` requires Intune's asynchronous `POST /beta/deviceManagement/reports/exportJobs` -> poll -> external ZIP/CSV download workflow, which fails closed here; use file transport for `AppInvRawData`.

#### Microsoft Configuration Manager / SCCM (`sccm`)

Supported official OData v4 GET endpoints via ConfigMgr AdminService (when fronted by HTTPS with Bearer/OAuth2 or Basic authentication):
- `GET https://<sms-provider>/AdminService/wmi/SMS_G_System_INSTALLED_SOFTWARE`
- `GET https://<sms-provider>/AdminService/v1.0/Device`

```python
cfg = {
    "profile": "sccm",
    "url": "https://sccm01.corp.local/AdminService/wmi/SMS_G_System_INSTALLED_SOFTWARE",
    "auth_type": "bearer",
    "pagination": "auto",
    "page_size": 1000,
}
```

**Limits:** Python stdlib `urllib` does not support Windows Integrated Authentication (Kerberos/Negotiate/NTLM). Direct AdminService collection requires Entra ID / Bearer / OAuth2 or Basic auth through an enterprise gateway with a trusted TLS certificate; otherwise export SQL views (`v_GS_INSTALLED_SOFTWARE`) via DB Connect or file transport. AdminService WMI property names omit the SQL trailing `0` (`ProductName`, `ProductVersion`, `Publisher`, `InstalledLocation`), so pass a `mapping` (`{"name": "ProductName", "version": "ProductVersion", "vendor": "Publisher", "path": "InstalledLocation"}`) to `source_adapters.adapt("sccm", row, mapping)`.

#### ServiceNow Table API (`servicenow`)

Supported official GET endpoints:
- `GET https://<instance>.service-now.com/api/now/table/cmdb_sam_sw_install`
- `GET https://<instance>.service-now.com/api/now/table/cmdb_ci_computer` / `cmdb_ci_server`

```python
cfg = {
    "profile": "servicenow",
    "url": (
        "https://acme.service-now.com/api/now/table/cmdb_sam_sw_install"
        "?sysparm_display_value=all"
        "&sysparm_fields=sys_id,display_name,version,installed_on,publisher,install_directory,sys_updated_on"
        "&sysparm_query=ORDERBYsys_id"
    ),
    "auth_type": "basic",
    "username": "svc_riskability",
    "pagination": "auto",
    "page_size": 1000,
    "snapshot": True,
}
```

**Limits:** URLs specifying `sysparm_display_value=true` are rejected because ServiceNow drops durable reference `sys_id` values. Both `sysparm_display_value=false` (default) and `sysparm_display_value=all` are supported; for `sysparm_display_value=all`, `source_api` unwraps non-reference scalar `{"value", "display_value"}` objects to their `value` while keeping reference fields (`installed_on`, `publisher`, `software`, `os`, `manufacturer`, `model_id`) intact for `source_adapters`. Always include `ORDERBYsys_id` in `sysparm_query` to prevent row drift across pages. Setting `sysparm_no_count=true` disables `X-Total-Count` server-side count verification.

#### CrowdStrike Falcon Discover (`crowdstrike`)

Supported official combined GET endpoints (adjust regional host: `api.crowdstrike.com`, `api.us-2.crowdstrike.com`, `api.eu-1.crowdstrike.com`, `api.laggar.gcw.crowdstrike.com`):
- `GET https://api.crowdstrike.com/discover/combined/applications/v1`
- `GET https://api.crowdstrike.com/discover/combined/hosts/v1`

```python
cfg = {
    "profile": "crowdstrike",
    "url": "https://api.crowdstrike.com/discover/combined/applications/v1",
    "auth_type": "oauth2",
    "username": "<falcon-client-id>",
    "token_url": "https://api.crowdstrike.com/oauth2/token",
    "pagination": "auto",
    "page_size": 500,
    "snapshot": True,
}
```

**Limits:** CrowdStrike `/queries/` endpoints return string ID lists and require a second batched `/entities/` call; they fail closed in `validate_api()`. Falcon OAuth2 returns HTTP `201 Created` and omits `scope`, both handled natively. When CrowdStrike returns `meta.pagination.total: null`, completion relies on `meta.pagination.after` exhaustion and an empty `errors` array.

#### Tanium Asset REST API v1 (`tanium`)

Supported official GET endpoint:
- `GET https://<tanium-server>/plugin/products/asset/v1/assets?viewId=<id>&minimumAssetId=1`

```python
cfg = {
    "profile": "tanium",
    "url": "https://tanium.corp.local/plugin/products/asset/v1/assets?viewId=2&minimumAssetId=1",
    "auth_type": "header",
    "username": "session",
    "api_headers": {"tanium_server": "tanium.corp.local"},
    "pagination": "auto",
    "page_size": 500,
    "snapshot": True,
}
```

**Limits:** Pagination follows `meta.nextAssetId` into `minimumAssetId` until `meta.endOfReader` is `true` (and fails closed if `endOfReader` is `false` without `nextAssetId`). Tanium Gateway GraphQL (`/plugin/products/gateway/graphql`) requires HTTP POST and fails closed.

#### Tenable Vulnerability Management / Security Center (`tenable`)

Supported synchronous GET JSON endpoints:
- `GET https://cloud.tenable.com/assets` (for small fleets under Tenable's 5,000-asset API cap)
- `GET https://cloud.tenable.com/workbenches/assets` (same 5,000-record API cap)
- `GET https://cloud.tenable.com/assets/export/{uuid}/chunks/{chunk_id}` or `GET .../vulns/export/{uuid}/chunks/{chunk_id}` (`snapshot=False` only)
- Synchronous Tenable Security Center JSON GET endpoints (with explicit `records_path` if needed)

```python
cfg = {
    "profile": "tenable",
    "url": "https://cloud.tenable.com/assets",
    "auth_type": "tenable",
    "username": "<tenable-access-key>",
    "pagination": "none",
    "snapshot": True,
}
```

**Limits:** Tenable's recommended bulk export APIs (`POST /vulns/export`, `POST /assets/export`, `POST /assets/v2/export`) are asynchronous POST -> status poll -> multi-chunk download jobs and fail closed in `validate_api()`. Synchronous `GET /assets` and `GET /workbenches/assets` are capped at 5,000 assets by Tenable without pagination; if `total` exceeds the returned array length, `fetch_api()` fails closed rather than returning a silently truncated fleet. Use external export + file transport for fleets above 5,000 assets or bulk vulnerability exports.

#### CycloneDX, SPDX, and `swinv` (`cyclonedx`, `spdx`, `swinv`)

Supported single-document HTTPS GET JSON endpoints (for example Dependency-Track `GET https://<host>/api/v1/bom/cyclonedx/project/<uuid>` with `auth_type="header"`, `username="X-Api-Key"`, or internal `swinv` JSON artifact endpoints). `cyclonedx` and `spdx` require `pagination` in `("none", "auto")` and return `[doc]` for `source_adapters.adapt()`. XML, SPDX tag-value, and incomplete scan documents fail closed.

#### Qualys CSAM (`qualys`)

Use your gateway URL ending in `/rest/2.0/search/am/asset`, with no query string. Choose **Basic** for the gateway username and password. Riskability exchanges them for a short-lived JWT via the same gateway's [authentication endpoint](https://docs.qualys.com/en/csam/api/get_started/API_Authentication.htm). A supplied bearer token also works until it expires. Choose automatic pagination and leave the records path blank. The [CSAM asset search](https://docs.qualys.com/en/csam/api/asset_host_data/get_host_details_of_all_assets.htm) uses read-only POST requests. The client follows the asset cursor until the completion flag is zero and validates page counts. It rejects missing software sections and repeated IDs. Use an upstream XML conversion for VMDR.

#### Profiles requiring upstream collection

- **`osquery`**: Local endpoint agent without a pull HTTP API. Use file or Splunk index transport, or `generic` for a custom management JSON REST endpoint.
- **`cim_inventory`, `cim_ports`, `cim_network`, `cim_vulnerabilities`**: Splunk CIM data model profiles intended for Splunk `index` transport only.
