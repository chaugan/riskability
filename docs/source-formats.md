# Source Formats and Adapter Reference

This document describes the input formats, field mappings, validation rules, and known limitations of `riskability.source_adapters` (`app/riskability/bin/riskability/source_adapters.py`). Every claim here matches behavior covered by `tools/test_source_adapters.py`. Untested vendor API variants or unverified Splunk add-on field rewrites are not assumed to work without an explicit field mapping.

## Public API

The module exposes three public entry points using Python 3.9+ standard library modules only.

| Symbol | Purpose |
|---|---|
| `PROFILES` | Dictionary mapping each lowercase profile identifier to a human-readable label |
| `parse_payload(text, format="auto")` | Parses CSV, JSON, or NDJSON text into raw record dicts while rejecting malformed, truncated, overflowing, or partial exports |
| `adapt(profile, row, mapping=None)` | Normalizes one raw record or structured document into a list of canonical record dicts, raising `ValueError` on invalid input |

### Mapping Syntax

The optional `mapping` argument is a dict of `canonical_field` to source specification string.

- A bare field name reads that top-level key directly from `row`.
- A dotted path such as `host.aid` or `All_Traffic.dest_port` checks for a literal dotted key first and then traverses nested dicts and numeric list indices such as `locations.0`.
- A string starting with `=` supplies a literal value such as `=software` or `=host-uuid-01`.

For `generic`, `mapping` defines how raw columns map into canonical fields, with fallback to keys that already carry canonical names. For named profiles, `mapping` overrides or supplies fields when a site renames columns in Splunk or attaches an external `device_id` to an SBOM.

## Payload Parsing and Completeness Rules

`parse_payload(text, format="auto")` accepts `auto`, `csv`, `json`, and `ndjson`. It refuses any payload that cannot be trusted as a complete, unambiguous batch.

- **XML and HTML rejection.** Payloads starting with XML declarations, HTML doctypes, or opening element tags (including Qualys XML, Nessus `.nessus`, CycloneDX XML, and HTML error pages) raise `ValueError` in every format mode. Convert XML exports to JSON, NDJSON, or CSV before parsing.
- **Duplicate keys and headers.** Duplicate keys at any depth in JSON or NDJSON raise `ValueError`. Duplicate CSV headers (exact, whitespace-trimmed, or case-folded) and blank CSV headers raise `ValueError`.
- **Non-finite JSON and overflow guards.** `NaN`, `Infinity`, `-Infinity`, overflowing floats such as `1e500`, integers longer than `MAX_INT_DIGITS` (30 digits), JSON nesting deeper than `MAX_JSON_DEPTH` (64 levels), strings longer than `MAX_FIELD_LENGTH` (1 MiB), CSV headers wider than `MAX_COLUMNS` (512), batches exceeding `MAX_ROWS` (250,000), and payloads exceeding `MAX_PAYLOAD_BYTES` (64 MiB) raise `ValueError`.
- **Ambiguous and truncated CSV.** Only RFC 4180 comma-delimited CSV with at least two header columns is accepted. Semicolon, tab, pipe, mixed-delimiter headers, single-column text, unterminated quotes at EOF, and rows whose column count differs from the header raise `ValueError`. Data cells may contain semicolons or quoted JSON arrays without triggering delimiter rejection.
- **Truncated JSON and NDJSON.** Unterminated JSON documents, truncated trailing NDJSON lines, and non-object NDJSON lines raise `ValueError`.
- **Pagination and completeness checks.** The parser never silently unwraps a partial export as complete. It rejects non-empty next-page links or cursors (`@odata.nextLink`, `next_link`, `next_cursor`, `next_page_token`, `continuation_token`, `scroll_id`, `links.next`, `meta.pagination.after`, Qualys `WARNING.URL`), truthy partial flags (`truncated`, `incomplete`, `has_more`, `partial`, `limit_reached`), falsy completion flags (`complete`, `is_complete`), total counts exceeding returned items (`@odata.count`, `total`, `total_count`), multi-page responses (`total_pages > 1`, `page > 1`), non-zero start offsets (except single-page responses where `offset == total == len(items)`), non-empty API `errors` arrays, incomplete wrapper statuses (`partial`, `running`, `failed`), `swinv` reports with `scan.incomplete` set to `true`, and CycloneDX documents with `swinv:scan:incomplete` set to `"true"`.

## Canonical Vocabulary

Every dict returned by `adapt()` uses a strict subset of canonical kinds and omits null or empty fields.

| Field | Applies to | Notes |
|---|---|---|
| `kind` | All records | One of `asset`, `software`, `listener`, `address`, `container`, `library`, `patch`, `config`, `flow`, `external_finding`, `heartbeat` |
| `device_id` | All except `flow` | Durable native device identifier, never inferred from hostname, FQDN, IP address, or placeholder firmware strings such as all-zero UUIDs |
| `operation` | All records | Defaults to `upsert`, accepts `remove` for explicit removals |
| `hostname` | Optional | Preserved when supplied and not a placeholder |
| `observed_at` | Optional | Finite epoch seconds (int or float) or validated ISO8601 string |
| `record_id` | Optional | Native row, finding, or installation record identifier |
| `machine_id`, `os_id`, `os_version_id`, `architecture` | Host context | Preserved when supplied |

### Kind-Specific Conventions

- **`software`** carries `name`, `version`, `type`, `purl`, `cpes` (always a list of strings when present), `path`, `vendor`, `root`, and `installation_id`, plus optional `swinv` fields (`locations`, `source_package`, `namespace`, `language`, `licenses`, `found_by`, `sha256`, `owned_by`, `attributes`). Non-package-manager software uses `type` equal to `binary`. Incomplete product identity (such as missing version, vendor, path, PURL, or CPE) is accepted so coverage reporting surfaces real source gaps, while rows with no product evidence at all raise `ValueError`.
- **`listener`** carries `protocol`, `port` (1 to 65535), `address`, `bind_scope` (`wildcard`, `loopback`, `link_local`, or `specific`), `executable`, and `purl`. A listener carries `purl` only when package ownership is explicitly verified (`confidence` equal to `high` or `verified`, or `ownership_verified` equal to `true`). Unverified `purl` values are stripped and never synthesized.
- **`flow`** carries `src_ip`, `dest_ip`, `port` (0 to 65535), `protocol`, `action`, and `sessions`. Both IP fields must parse as IP literals. `device_id` is optional.
- **`external_finding`** carries `advisory_id`, `finding_id`, `name`, `status`, and `scanner`, plus optional `severity`, `cvss`, `port`, `protocol`, `cpes`, `first_seen`, `last_seen`, and `output`. External scanner assertions remain strictly separate from `software` records and Riskability matches. Multi-CVE scanner findings expand into one `external_finding` per CVE so downstream joins remain flat.
- **`address`, `container`, `library`, `patch`, `config`, `asset`, and `heartbeat`** follow `swinv` naming where available. `config` records store the inner configuration type under `config_kind` so it does not collide with canonical `kind`.

## Supported Profiles

### `generic`

Maps arbitrary CSV, JSON, or NDJSON rows into any of the 11 canonical kinds using `mapping` and canonical pass-through keys. Requires `kind` and, for every kind except `flow`, a durable `device_id`.

### `defender`

Covers Microsoft Defender for Endpoint per-device software inventory exports (`SoftwareInventoryByMachine` and Advanced Hunting `DeviceTvmSoftwareInventory`), the complementary missing-CPE export (`SoftwareInventoryMissingCpeByMachine`), `/api/machines` device rows, and `DeviceTvmSoftwareVulnerabilities` rows.

- **Durable identity.** Uses `DeviceId` or `MachineId` (and `id` on `/api/machines` asset rows only). Preserves `AadDeviceId` as `azure_ad_device_id`. Never falls back to `DeviceName` or `ComputerDnsName`.
- **Fields and paths.** Maps `SoftwareName`, `SoftwareVersion`, `SoftwareVendor`, `OSPlatform`, `OSVersion`, `OSArchitecture`, and `DiskPaths`. In CSV exports, `DiskPaths` may be a JSON-encoded array string and is decoded into `path` (first entry) and `locations` (when multiple paths are present).
- **Limitations.** Microsoft separates software lacking CPE mappings into a second export. Rows from that export carry `missing_cpe` set to `true` when `MissingCpe`, `HasCpe`, or `CpeStatus` indicates it, and CPEs are never fabricated. On `/api/machines` rows, `lastIpAddress` emits an `address` record while `lastExternalIpAddress` is ignored because it frequently reflects NAT egress rather than a host interface.

### `intune`

Covers Microsoft Intune `AppInvRawData` CSV/JSON exports and `/deviceManagement/managedDevices` records.

- **Durable identity.** Uses `DeviceId` or `ManagedDeviceId` (and `id` on managed device asset rows). Preserves `AzureADDeviceId` as `azure_ad_device_id` and `SerialNumber` as `product_serial`.
- **Fields.** Maps `ApplicationName` / `DisplayName`, `ApplicationVersion` / `Version`, `ApplicationPublisher` / `Publisher`, and `ApplicationId` / `AppId` (`installation_id`). Sets `type` to `msix` when `ApplicationType` explicitly identifies MSIX/UWP/AppX, otherwise `binary`.
- **Limitations.** `AppInvRawData` does not report disk paths, PURLs, or CPEs. Those fields remain absent so coverage reports reflect the gap.

### `sccm`

Covers Microsoft Configuration Manager (SCCM/MECM) hardware and software inventory views (`v_GS_INSTALLED_SOFTWARE`, `v_GS_ADD_REMOVE_PROGRAMS`, `v_GS_ADD_REMOVE_PROGRAMS_64`, `v_GS_QUICK_FIX_ENGINEERING`, and `v_R_System`).

- **Durable identity.** Prefers globally unique `SMS_Unique_Identifier0` when present and falls back to site-scoped `ResourceID` / `MachineID`. When both are present, `ResourceID` is retained in `sccm_resource_id`. Never infers `device_id` from `Netbios_Name0` or `Name0`.
- **Fields.** Maps `ProductName0` / `ARPDisplayName0` / `DisplayName0`, `ProductVersion0` / `Version0`, `Publisher0`, `InstalledLocation0` / `InstallLocation0`, and `SoftwareCode0` / `ProductID0` / `ProdID0` (`installation_id`). `HotFixID0` emits `patch`. `v_R_System` emits `asset` plus `address` records for valid IP literals in `IP_Addresses0`.
- **Limitations.** `ResourceID` is only unique within a single Configuration Manager site. Multi-site environments should include `SMS_Unique_Identifier0` in their SQL query or DB Connect export.

### `crowdstrike`

Covers CrowdStrike Falcon Discover `/discover/entities/applications/v1` and `/discover/entities/hosts/v1` JSON or flattened exports.

- **Durable identity.** Prefers Falcon sensor `host.aid` / `aid` and falls back to Discover entity `host.id` / `host_id`. Preserves the Discover host entity ID in `discover_host_id` when both exist.
- **Fields.** Maps application `name`, `version`, `vendor`, `installation_paths`, `architectures`, and `id` (`installation_id` and `record_id`). On host entities, emits `asset` plus `address` records for `network_interfaces[].local_ip`.
- **Limitations.** Falcon Discover applications do not supply PURLs or CPEs, so `type` defaults to `binary`. Ensure the feed exports Discover applications rather than Falcon alert streams alone.

### `tanium`

Covers Tanium Interact Installed Applications CSV exports, Tanium Asset endpoint JSON with nested `installed_applications`, Tanium Open Ports sensor rows, and Tanium Patch rows.

- **Durable identity.** Uses `Computer ID` / `computer_id`, `EID` / `eid`, `tanium_client_id`, or `asset_id`. Never falls back to `Computer Name`.
- **Limitations.** Tanium Open Ports reports listening sockets and process paths without verifying package database ownership, so emitted `listener` records never include `purl`.

### `servicenow`

Covers ServiceNow Table API exports from `cmdb_sam_sw_install` (SAM software installations) and `cmdb_ci_computer` / `cmdb_ci_server` (CMDB configuration items).

- **Durable identity.** On `cmdb_sam_sw_install`, uses `installed_on.sys_id`, `ci_sys_id`, or `installed_on.value` when `sysparm_display_value=all` returns reference objects. On CMDB CI rows, uses `sys_id`.
- **Limitations.** Exports run with `sysparm_display_value=true` replace reference `sys_id` values with display hostnames and drop the durable key. Operators must export with `sysparm_display_value=false` or `sysparm_display_value=all`, or include `installed_on.sys_id` explicitly. Reference objects with an empty `value` and only `display_value` are rejected.

### `tenable`

Covers Tenable Vulnerability Management and Security Center `/vulns/export` findings and `/assets/export` asset records.

- **Durable identity.** Uses `asset.uuid`, `asset.agent_uuid`, `asset_uuid`, `host_uuid`, or `agent_uuid` on findings, and `id` / `uuid` on assets. Never falls back to `asset.hostname` or `asset.ipv4`.
- **External findings.** Emits `external_finding` records with `scanner` equal to `tenable`, expanding multi-CVE plugins into one record per CVE and normalizing `state` (`OPEN`, `REOPENED`, `FIXED`). Plugins without CVEs emit one record carrying `finding_id` and `name` with `advisory_id` omitted.
- **Limitations.** Tenable `/assets/export` `installed_software` entries are CPE strings without file paths or package manager provenance. They are emitted as `software` records carrying `cpes`, structured `vendor`, `name`, and `version` extracted directly from the CPE string when present, and `type` equal to `binary`.

### `qualys`

Covers Qualys VMDR Host List Detection JSON/CSV exports (including nested `HOST_LIST_VM_DETECTION_OUTPUT` JSON) and Qualys CSAM/GAV software inventory.

- **Durable identity.** Uses `AGENT_ID`, `QG_HOSTID`, `HOST_ID`, `ASSET_ID`, or `ID`. Never falls back to `IP`, `DNS`, or `NETBIOS`.
- **Separation of findings and software.** VMDR detections always emit `external_finding` records (`scanner` equal to `qualys`, `finding_id` from `UNIQUE_VULN_ID` or `QID`), while CSAM `softwareList` rows emit separate `software` records.
- **Limitations.** Native Qualys XML exports are rejected by `parse_payload()` and must be converted to JSON or CSV before ingestion. Paginated responses containing `WARNING.URL` are rejected as partial exports.

### `osquery`

Covers osquery differential and snapshot query logs (`columns` + `decorations` wrapper or flat rows) across `deb_packages`, `rpm_packages`, `apk_packages`, `programs`, `apps`, `homebrew_packages`, `python_packages`, `npm_packages`, `chocolatey_packages`, `listening_ports`, `interface_addresses`, `patches`, `docker_containers`, `process_memory_map`, and `system_info`.

- **Durable identity.** Uses `hostIdentifier`, `decorations.host_uuid`, or `columns.uuid`. Rejects placeholder UUIDs and never falls back to `hostname`.
- **Conventions.** Differential `action` equal to `removed` sets `operation` to `remove`. On `rpm_packages`, `epoch`, `version`, and `release` are assembled into RPM EVR form so downstream version comparison matches native RPM ordering. On `listening_ports`, numeric IANA protocol values (`6`, `17`, `132`) normalize to `tcp`, `udp`, and `sctp`.
- **Limitations.** osquery `listening_ports` does not prove package file-list ownership, so emitted `listener` records never include `purl`.

### `cyclonedx`

Covers CycloneDX JSON SBOM documents (1.4, 1.5, and 1.6), including `swinv` CycloneDX output and optional `vulnerabilities` VEX entries.

- **Durable identity.** Checks `mapping["device_id"]`, then explicit host identity properties (`riskability:device_id`, `device_id`, `swinv:host:machine_id`, `machine_id`), then `metadata.component.serialNumber` on `device` components. Static refs such as `swinv:host` and component names are never accepted as `device_id`. Standalone application SBOMs require `mapping={"device_id": "=<id>"}`.
- **Fields.** Extracts nested components, derives `type` from PURL or `swinv:component:type` / `syft:package:type`, combines `cpe` with `swinv:component:cpe` and `syft:cpe23` properties into `cpes`, reads `evidence.occurrences[].location`, reads distro context from `operating-system` components, and emits VEX entries as separate `external_finding` records.
- **Limitations.** CycloneDX XML is rejected. Components lacking PURL and ecosystem metadata default to `type` equal to `binary`.

### `spdx`

Covers SPDX 2.2 and 2.3 JSON SBOM documents.

- **Durable identity.** Checks `mapping["device_id"]`, top-level `device_id` / `machine_id`, and `annotations[].comment` entries containing `device_id=<id>` or `machine_id=<id>`. Never infers `device_id` from document `name` or `documentNamespace`.
- **Fields.** Reads `packages[]`, strips `NOASSERTION` and `NONE` placeholders, strips `Organization:` / `Person:` prefixes from `supplier` and `originator`, and extracts `purl` and `cpe23Type` / `cpe22Type` from `externalRefs[]`.
- **Limitations.** SPDX tag-value and RDF/XML formats are rejected. Most SPDX documents lack file install paths and endpoint device identifiers unless attached by the ingestion wrapper via `mapping`.

### `cim_inventory`

Covers Splunk CIM `Inventory` data model rows (both flat field names and `All_Inventory.*`, `OS.*`, `Network.*`, `Installed_Software.*`, and `Installed_Updates.*` dotted names).

- **Durable identity.** Requires `dvc_id`, `dest_id`, `asset_id`, `device_id`, or `object_id` (or explicit `mapping["device_id"]`).
- **Limitations.** Standard Splunk CIM `Inventory` often populates only `dest` or `dvc` (hostnames or IPs). Because hostname and IP alone cannot merge assets safely, rows without a durable identifier are rejected unless mapped to one.

### `cim_ports`

Covers Splunk CIM `Endpoint.Ports` data model rows (`Ports.*` or flat fields).

- **Durable identity.** Requires `dvc_id`, `dest_id`, `asset_id`, or `device_id` (never inferred from `dest` or `dest_ip`).
- **Limitations.** Non-listening TCP states such as `ESTABLISHED`, `TIME_WAIT`, and `SYN_SENT` are rejected. CIM `Endpoint.Ports` provides no verified package ownership, so `purl` is never emitted.

### `cim_network`

Covers Splunk CIM `Network_Traffic.All_Traffic` events and `tstats` summaries (`All_Traffic.*` or flat fields).

- **Fields.** Maps `src_ip` / `src`, `dest_ip` / `dest`, `dest_port` / `port`, `transport` / `protocol`, `action`, and `sessions`. `device_id` is optional for `flow` records.
- **Limitations.** `src_ip` and `dest_ip` must be IP literals. Rows containing unresolved hostnames in address fields are rejected.

### `cim_vulnerabilities`

Covers Splunk CIM `Vulnerabilities` data model rows (`Vulnerabilities.*` or flat fields).

- **Durable identity.** Requires `dvc_id`, `dest_id`, `asset_id`, or `device_id` (never inferred from `dest`).
- **External findings.** Emits `external_finding` records with `scanner` from `vendor_product` (defaulting to `cim_vulnerabilities`), expanding multivalue `cve` lists into one record per CVE.

### `swinv`

Pass-through adapter for Riskability's `swinv` collector across NDJSON streams, 20-column CSV exports, and full JSON scan reports.

- **Record kinds.** NDJSON lines without `record_type` and CSV rows emit `software` (setting `operation` to `remove` when `change` is `removed`). `heartbeat` emits `heartbeat`, `exposure` emits `listener`, `container` emits `container`, `link` emits `library`, `config` emits `config` (mapping inner `kind` to `config_kind`), and `address` emits `address`. Full JSON reports emit `asset`, `address`, `software`, `listener`, and `container` records in one call.
- **Verified listener ownership.** `exposure` records retain `purl` only when `confidence` is `high` (package database file-list ownership). Medium-confidence and low-confidence listeners strip `purl`.
- **Limitations.** Older `swinv` NDJSON `exposure`, `container`, `link`, and `config` lines repeat `hostname` without `machine_id`. Callers streaming those lines must pass `mapping={"device_id": "=<machine_id>"}` from the stream's `heartbeat` record because `device_id` is never inferred from `hostname`. Full JSON reports with `scan.incomplete` set to `true` are rejected.
