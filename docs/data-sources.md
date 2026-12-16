# Use existing inventory in Riskability

Open **Administration → Data sources**. The first decision is how inventory will arrive. Choose the transport independently of its format. A collector that only sends alerts cannot supply installed software.

| Transport | How updates arrive | How missing items are handled |
|---|---|---|
| Splunk index | Periodic search of an existing index and sourcetype | Requires explicit removal events |
| HTTPS API | [Scheduled HTTPS reads](source-api.md) with the selected authentication and pagination settings | Delta by default. Choose snapshot only for a complete population |
| Monitored directory | [Producer writes a file and ready manifest](source-delivery.md) to the source inbox | Snapshot, delta or heartbeat, chosen per delivery |
| Push | [Producer posts a batch](source-delivery.md) to the management API | Snapshot, delta or heartbeat, chosen per delivery |
| File or pasted export | The operator imports one export each time | Operator verifies a complete snapshot or submits a delta |

Only the API transport initiates connections to an inventory provider. API preview performs a real read. Confirm and apply to start scheduled collection. Keep the upstream collector operating at its normal cadence. For directory and push, schedule the included Python sender after each successful export. The search head never needs an endpoint agent for these transports.

Native swinv collection continues automatically. Install the Riskability search-head app and its required indexes, enable KV Store, and load a vulnerability feed as usual. Source management requires the `riskability_sources_admin` capability and access to the private source collections. The shipped roles are admin and sc_admin. Restrict access to Splunk Free itself because it has no role isolation. Use a protected management network and authenticated Splunk deployment for third-party producers. Grant only the riskability_ingest capability for delivery. Each source also requires its own random token. The administration API remains separate.

## Choosing an adapter profile

CIM profiles read records that already use Splunk Common Information Model field names. They need no CIM add-on or data model acceleration. For Routes, configure **Administration → Firewall data source** separately. The standard Network Traffic model requires the CIM add-on. Direct index collection works without it.

An **adapter profile** is a set of rules for reading the fields in your data. For example, the Defender profile reads `DeviceId` as the device ID, `SoftwareName` as the product name and `SoftwareVersion` as the installed version. **Transport** controls how those records arrive. **Input format** describes how a file is encoded, such as CSV or JSON.

| What the incoming records look like | Adapter profile | Transport |
|---|---|---|
| An uploaded CSV with Defender software inventory fields | Microsoft Defender | File or pasted export |
| The same Defender fields in an existing Splunk index | Microsoft Defender | Splunk index |
| Events already converted to Splunk Common Information Model inventory fields | Splunk CIM Inventory | Splunk index |
| A custom table with columns such as `MachineId`, `Product` and `InstalledVersion` | Generic, with Field mapping | Whichever method delivers the table |

Choosing a profile makes no connection to the vendor. Check a familiar device and its software version in **Preview impact**. For directory and push sources, inspect the sample after the first delivery. If a column was renamed, use **Field mapping** to override just that field.

## First import

1. Choose **New source draft**. Give each independent population a unique source ID. Use a scope such as `windows-west`. Keep that scope fixed for the life of the source.
2. Select the profile and a transport. Use **File** for CSV, JSON, NDJSON or an SBOM. For **Index**, supply one literal index and sourcetype with extracted fields. A CIM profile maps fields from the indexed events. It does not require accelerated data models. The scheduled job needs search access to the same data.
3. For API access, enter the endpoint and authentication details. Supply credentials in the secret field only. For directory or push, register the source first and follow the delivery guide. Map missing columns and device identities. An explicit stable device ID is required for every record except a flow. See the [adapter reference](source-formats.md) for all 17 profiles, aliases and validation rules.
4. For a full snapshot, verify the upstream export completed and enter the expected number of input rows, excluding a CSV header. A single SBOM counts as one input document. Finish pagination upstream. A row count alone cannot detect an export scoped to the wrong population.
5. Preview. A directory or push preview registers the configuration without reading any files. For data previews check names, normalized records, conflicts, gaps, records being retired and possible closures. This last number is an estimate based on affected open installations. Actual closure requires a completed match. Confirm and apply within 30 minutes. Concurrent changes invalidate a preview. Refresh and preview again if another writer committed first.
6. Review **Hosts → Collector evidence** for the selected providers, stale records, missing identity and scanner reports. **Findings** shows the collector and the reason for an escalation in row details. Publication is immediate. The normal matching and exposure schedules update downstream views.

### Try a generic file

Use a distinct test scope, profile `generic`, format CSV, and an expected row count of two. Supply the actual collection time in the form. A finding requires an applicable advisory in the imported feed.

```csv
kind,device_id,hostname,record_id,type,name,version,purl,path,os_id,os_version_id
asset,device-47,store-01,os,,,,,,ubuntu,24.04
software,device-47,store-01,app-1,deb,example,1.0,pkg:deb/ubuntu/example@1.0,/usr/bin/example,ubuntu,24.04
```

For a subsequent delta, use a later observation time and the next sequence. This example removes just that installation.

```json
[{"kind":"software","operation":"remove","device_id":"device-47","record_id":"app-1"}]
```

For indexed inventory, the generic adapter can map `kind` to `=software`, `device_id` to `DeviceId`, `name` to `SoftwareName`, `version` to `SoftwareVersion`, and `record_id` to an installation ID. Include the ecosystem or verified package identity if available. A vendor product name with no defensible package or CPE identity stays visible as a coverage gap. No CPE is manufactured.

## How identity and state work

- **Asset identity** comes from the source ID and device ID. Riskability shows the reported name separately. A common alias in two crosswalks connects their records. A new source can also target an existing generated `rk-…` asset ID. Use `swinv:hostname` to supply supplemental evidence for a native host. Native software keeps its original keys. Do not assign multiple devices in one source the same alias. Existing assignments are pinned to avoid orphaning findings and exceptions.
- **Authority** is per asset and record kind. Higher priority wins. A tie uses source ID order. A software source must describe the entire intended software scope of its assets. A secondary provider can corroborate an asset or supply other kinds. It cannot silently fill individual gaps in the selected software list. If the primary becomes silent, its records remain visible with their age. Reprioritize explicitly after reviewing coverage.
- **Installations** retain root, path, version, architecture, original vendor, package URL and supplied installation ID. Distinct installations need distinct paths or stable installation IDs. The matcher excludes the version from finding identity. Keep installation identifiers stable across upgrades.
- **Updates** require consecutive sequences. The importer rejects conflicts at one timestamp. Earlier indexed events cannot overwrite newer records. Removals use the original stable ID, or a software identity with its exact installed version. Tombstones retain ordering information. A source heartbeat updates collector contact only. An endpoint heartbeat can also report device contact. Neither refreshes software observations. A complete replacement may retire absent records within its scope. An outage, an incomplete batch or pausing a source leaves the prior state in service.
- **External findings** are scanner assertions. The evidence view counts related open findings using the same linked host and advisory. The operator must compare the affected products. Scanner status never closes an internal finding.
- **Network evidence** requires a permitted flow, uniquely attributed addresses at the observation time, a matching protocol, port, address binding and verified host package version. Log post-translation destination information when NAT is involved. Ambiguous owners, unsupported protocols, unverified listeners and container ownership gaps do not raise priority. Repeated address observations establish the ownership interval. Configure entry ranges under Firewall settings for entry traffic. Known host-to-host traffic can qualify independently.

## Operations and recovery

The saved search **Riskability - update indexed data sources** checks due work every five minutes. Index, directory and API sources have independent schedules from five minutes to seven days, in five-minute steps. The default interval is 60 minutes. The first directory poll is due on the next tick. **Run now** triggers an immediate check. **Pause** retains the published data and blocks deliveries. **Resume** permits the next run. Failed polls retry after five minutes, then ten, doubling up to the configured interval or one hour, whichever comes first. The scheduled job must run where the directory and credentials are available.

For a Splunk index, Riskability reads ingestion time with a five-minute overlap and preserves observation time. **Reconcile** rereads the configured lookback. Both paths apply deltas. A missing event cannot delete a product. For systems that regularly replace a complete inventory without reporting uninstall events, use an API with verified pagination and a full snapshot, or send complete exports through a directory or push source.

### Automatic reconciliation

A snapshot describes the whole configured source and scope. Check upstream filtering, pagination and observation times before enabling it. An explicit producer count and completion flag are required for directory and push snapshots. The API reader must finish pagination. Empty, incomplete, out-of-order or conflicting snapshots cannot replace the last valid revision. A snapshot lacking its software section cannot remove all software. Use explicit removals for that case. The default unattended limit blocks loss of more than 20 percent of any one evidence type in a single snapshot. A value of zero blocks all removals by absence. Only raise the threshold after verifying an expected change of scope or population. A rejected delivery leaves the sequence available for correction. An exact replay of the most recently accepted push returns a duplicate acknowledgement.

### Monitoring and recovery

**Start here** flags collection problems. **Hosts → Collector evidence** lists operational health and counts. **Data sources** includes failure detail, the next poll and recent administrative actions. A waiting source has no inventory yet. A stale source has gone beyond its freshness window without new inventory. A successful empty poll or heartbeat is evidence of contact only. An overdue poll means the scheduler is behind. Check the scheduled search and its permissions. For an error, inspect the source message and correct the delivery, mapping or credentials. Automatic directory reads process up to ten ready batches per check, in strict sequence. Keep retention limits for processed exports on the producer or storage system.

API credentials use versioned entries in Splunk password storage. Applying a change activates the new reference. A credential cannot be reused when the endpoint or authentication identity changes. Rotation and failed previews leave prior versions eligible for scheduled cleanup once they are unreferenced and older than three hours. Push tokens are stored as source-bound hashes. Keep the original in the producer's secret store. A newly applied token replaces the old token immediately.

The UI and REST limits are 16 MiB per file, 100,000 input rows and 100,000 expanded records per batch. A source supports up to 200,000 stored identities including removals. Partition larger populations into disjoint sources. The web proxy or local search limits may impose smaller bounds. Preview and publication reconcile the full managed population in memory. Capacity planning should include private staging, the published projection and older generations retained for concurrent searches. Test representative data sizes on the intended search head.

The private collections `riskability_sourcecontrol` and `riskability_sourcestate` hold configuration, drafts, canonical state, tombstones and the latest 200 audit entries. The current projection and its generation pointer are `riskability_sourcecurrent` and `riskability_sourcehead`. Only normalized permitted fields enter the projection. Anyone with app data access can inspect projected evidence, including identifiers, addresses, paths and prior retained generations. Review customer data permissions before onboarding. Use the `riskability_published_evidence` macro for current records. The scheduled job removes old generations after three hours. Include all four collections, local settings and Splunk encrypted credentials in consistent backups. The riskability_sourcehealth collection is a rebuildable projection of timestamps, states and counts.

The REST entry point is `/services/riskability/sources`. GET lists profiles, limits, revision, sources and audit history. POST accepts a JSON body or a form field named `payload`. Send `action=preview` with the current revision, config and batch. POST `action=apply` with the same revision and the returned preview token from the same user. The server verifies staged row counts and switches one pointer. If the response is interrupted, read the current revision before retrying. Failed writes leave the previous pointer in place. A paused or failed source can be investigated under **Data sources**. Correct the input or permissions and reconcile. To restore earlier content, reimport the verified records as a new, reviewed batch.

On upgrades, keep site-specific local settings. Check for local overrides of saved searches and macros, especially `riskability_escalation_rules`. Reapply the intended switches through **Administration → Escalation rules** where a locally compiled rule set predates the new service rule. The new matcher version queues a fresh match. Legacy receipts cannot authorize a new closure. The AI reasoning signature also changes, so renewal proceeds within the configured budget.
