# Riskability operator guide

Riskability correlates software inventory with vulnerability definitions inside Splunk Enterprise. You can use existing collectors, native [swinv](https://github.com/chaugan/swinv) reports or both. The core matcher works with locally imported feeds. HTTPS inventory sources, online feed operations and AI endpoints are optional.

## Installation

Use Splunk Enterprise 9.0 or later with KV Store running and a supported embedded Python runtime. Keep the packages on the same release.

| Deployment tier | Package | What to configure |
|---|---|---|
| Single instance | `riskability` | Install through **Manage Apps → Install app from file**. The app includes all nine index definitions and native inventory parsing. |
| Distributed indexing tier | `TA-riskability-indexes` | Deploy the six core and firewall indexes with their parsing and routing files. For clustered indexers, use the cluster manager bundle. |
| Indexers using AI | `TA-riskability-ai` | Add the three AI indexes if using AI prioritization. |
| Search heads | `riskability` | Use the deployer for a search head cluster. Verify KV Store health, scheduled search permissions and forwarding to shared indexers. |
| Forwarders reading swinv | `TA-riskability` | Enable the local input and verify the receiving and forwarding configuration. |

On a standalone instance you can also run `splunk install app riskability-<version>.tar.gz` and restart Splunk. If you extract an archive manually, ensure the Splunk service account can read the files and write local configuration. Preserve site settings in `local/` during upgrades.

For clusters, read `enterprise-deployment.md` included in the search app archive or the [online deployment guide](https://github.com/chaugan/riskability/blob/main/docs/enterprise-deployment.md). Verify session affinity during uploads, shared source inboxes and access to credentials on each eligible member. Include KV Store and local settings in backups.

## When do I need Splunk CIM?

Inventory matching, Findings and Routes work without the Splunk Common Information Model (CIM) add-on. CIM adapter profiles in **Data sources** read existing fields and require no data model or acceleration. Configure permitted traffic separately under **Administration → Firewall data source** for Routes, Network evidence and traffic-based prioritization.

- **Index (raw events)** works without CIM or model acceleration. Map your address, destination port, protocol and action fields.
- **Accelerated data model (tstats)** defaults to `Network_Traffic.All_Traffic`. The standard model requires the [Splunk CIM add-on](https://splunkbase.splunk.com/app/1621). Map firewall events into Network Traffic and enable acceleration. A compatible custom model can be used without the CIM add-on by specifying its dataset and fields.

In model mode, tests, previews and snapshots use only accelerated summaries. Check that acceleration covers the lookback and that recent events appear. Incremental model collection can also read unsummarized events for the hours being processed. Incremental collection requires a dedicated summary index with either source.

## Load vulnerability definitions

A fresh installation opens **Setup**. Return through **Administration → Feed administration** for updates. No vulnerability data ships with the app.

1. For an offline deployment, download the feed builder from the page. Run it on a connected machine and transfer the bundle to the Splunk environment. The following example uses the repository copy.
2. Select the ecosystems and optional enrichment sources you need. Include the distribution for packages managed by the operating system.
3. Upload the bundle or place it in the displayed staging directory with suitable permissions. Start the import and watch the job status. Verify the active generation, date and source counts before relying on findings.

```sh
tools/riskability-feed sources
tools/riskability-feed build --out riskability-feed.tar.gz \
    --ecosystem Ubuntu --ecosystem npm --ecosystem PyPI \
    --ecosystem Go --ecosystem crates.io \
    --kev --epss --mitre
```

An import replaces the active generation. Include all the sources you want to keep. A worker stages the new generation while searches use the previous one. Cluster members coordinate through a shared writer lease. KV Store replication does not copy local staging files.

Use `tools/riskability-feed build --help` for feed options, including `--nvd` for CPE coverage and `--windows-updates` for Microsoft cumulative build data. Windows patch level on **Coverage** and **Host detail** compares OS builds. It does not resolve every installed hotfix into per-CVE findings. Review attribution and redistribution terms for each selected data source separately from the app licence.

For a connected installation, an administrator can also check connectivity and request a download from **Feed administration**. Avoid those actions on an isolated search head.

## Existing collectors

Open **Administration → Data sources**. The transport controls delivery. The profile maps fields from the collector into device, software and other evidence records. Choose a stable device ID and a scope that identifies the population. Use identity mappings for sources that name the same device differently.

- **Splunk index** reads existing events periodically. Send explicit removals for retired records.
- **HTTPS API** reads the provider during preview. Confirm the preview to enable scheduling. Use a scoped read-only account.
- **Monitored directory** and **Push** let an external producer send batches. Download the delivery kit from the page for the sender and examples.
- **File or pasted export** loads one submission. Use a scheduled source or a producer for recurring updates.

Use delta mode for partial updates. Claim a complete snapshot only when the export covers the entire scope. Review proposed removals before applying. The scheduler checks for due sources every five minutes. Review last success, last data and errors separately. A failed delivery can leave older evidence visible.

## Native swinv collection

Use this section only on hosts reporting through the native swinv forwarder input. Schedule scans at an interval that reflects how often the software changes. Choose an output directory the forwarder can read.

**Linux**

```sh
sudo swinv --out /var/lib/swinv \
           --format ndjson \
           --ndjson-include all \
           --heartbeat \
           --output-mode overwrite \
           --latest-symlink=false
```

**Windows PowerShell**

```powershell
swinv.exe --out C:\ProgramData\swinv `
          --format ndjson `
          --ndjson-include all `
          --heartbeat `
          --output-mode overwrite `
          --latest-symlink=false
```

The native input expects one JSON object per line. Include exposure, container, link and configuration records to populate those views. Heartbeats establish contact and supply scan counts. The matcher computes its digest from the component rows it can read. A heartbeat alone cannot verify that a complete inventory arrived.

Install `TA-riskability` on the forwarder. The packaged monitor is disabled. To enable the default path, create `local/inputs.conf` in that add-on.

```ini
[monitor:///var/lib/swinv/*.ndjson]
disabled = 0
```

For a different directory, create a matching stanza and include the settings below. Replace the example path with the actual directory.

```ini
[monitor://C:\ProgramData\swinv\*.ndjson]
disabled = 0
index = riskability_inventory
sourcetype = riskability:swinv
crcSalt = <SOURCE>
blacklist = -latest\.ndjson$
```

Keep the add-on's `props.conf` and `transforms.conf` together. `force_local_processing = true` applies line breaking and timestamp extraction on the forwarder. The routing transform sends `heartbeat`, `exposure`, `container`, `link` and `config` records to `riskability_meta`. Components stay in `riskability_inventory`.

The blacklist excludes the optional latest-file symlink. `crcSalt` distinguishes different paths. When the same path is overwritten, the scan timestamp near the start of the file changes its fingerprint. Verify successive scans in Splunk and compare the scan manifest with received records.

Restart the forwarder after changing parsing. Confirm the receiving tier is configured and the forwarder has an active destination. If data is missing, check file permissions, `splunk btool inputs list --debug` and `splunk list forward-server` on the forwarder. Compare counts in Splunk with a recent scan.

```spl
(index=riskability_inventory OR index=riskability_meta) sourcetype=riskability:swinv earliest=-24h
| eval kind=coalesce(record_type,"component")
| stats count max(_time) AS last_seen BY hostname index kind
| convert ctime(last_seen)
```

## Indexes and retention

These are the packaged age limits. Storage limits and site policy can expire data sooner.

| Index | Purpose | Age limit |
|---|---|---|
| `riskability_inventory` | Native components | 30 days |
| `riskability_meta` | Host and scan evidence | 365 days |
| `riskability_findings` | Matcher output | 365 days |
| `riskability_findings_archive` | Historical findings | 730 days |
| `riskability_audit` | Risk decisions | 5 years |
| `riskability_firewall_summary` | Hourly firewall groups and completion markers | 100 days |
| `riskability_ai_candidates` | Analysis candidates | 7 days |
| `riskability_ai_prioritized` | Prioritized results | About 14 days |
| `riskability_ai_alerts` | Alert events | 365 days |

**Feed administration** exposes the inventory, findings, archive and audit index names. Check `riskability_index_meta` and the `riskability_index_ai_*` macros separately. Set the summary index under **Administration → Firewall data source**. A renamed index also requires the physical index, role access, forwarder inputs and routing transforms to agree. Check the `FORMAT` of `riskability_route_meta` wherever parsing occurs.

## Verify the first match

Check the feed age, inventory age and last match on **Start here**. Look up a known host under **Hosts → Host detail**. Inspect **Hosts → Collector evidence** for normalized records and **Reference → Coverage** for scan gaps. Give scheduled jobs time to process the new inventory and check for skipped or failed searches. A quiet dashboard with no completed match cannot establish that the fleet is clean.

Inventory changes, a new feed generation or a matcher version change can queue another match. The default `riskability_host_retire_days` is 180. Review this setting for intermittently connected hosts. Retention and retirement are separate policies.

## Access and risk decisions

On authenticated Splunk, use **Settings → Users** or your group mapping to assign roles alongside existing search permissions. Check inherited capabilities and sign in again after a role change. Splunk Free offers no individual role isolation.

| Grant | Scope |
|---|---|
| `riskability_exception_creator` role | Grants `riskability_create_exception`. The user can preview and create exceptions from **Findings → Accept risk**, including permanent and fleet-wide decisions. |
| `riskability_accept_risk` capability | Also permits editing, withdrawing and reactivating exceptions. The audit trail records the signed-in user. |
| `riskability_route_analyst` role | Permits reading the underlying compressed IP pairs and timestamps for subnet analysis. |
| `riskability_sources_admin` capability | Source configuration and operation. The administrator also needs private source collection access. |
| `riskability_ingest` capability | Producer delivery with Splunk authentication and a separate per-source token. |
| `riskability_firewall_admin`, `riskability_escalations_admin` and `riskability_ai_admin` capabilities | Manage the corresponding settings with the required configuration and collection permissions. |
| `riskability_ai_explain` capability | Request explanations when AI is enabled. Included for user and power roles by default. |

Review **Administration → Escalation rules** after an upgrade, especially if local overrides exist. The default confirmed-traffic rule can raise an eligible finding by one tier toward P1 even with AI disabled. Configure an index or accelerated data model and verify **Firewall capacity** before relying on network evidence.

[Support and issues](https://github.com/chaugan/riskability/issues) · Apache 2.0
