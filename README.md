<img src="docs/riskability-logo.png" alt="Riskability" width="100%">

# Riskability for Splunk Enterprise

Riskability helps you decide which vulnerable software to fix first. It matches installed package versions against vulnerability advisories, then shows which services listen on the network and where firewalls have recorded permitted traffic.

Bring inventory from tools you already run, or use [swinv](https://github.com/chaugan/swinv). The matching engine runs inside Splunk and can work offline with imported vulnerability feeds.

[Install](#install-and-verify) · [Connect inventory](docs/data-sources.md) · [Review network evidence](#network-evidence-and-routes) · [Deploy on a cluster](docs/enterprise-deployment.md) · [PowerPoint](docs/presentations/Riskability.pptx) · [PDF](docs/presentations/Riskability.pdf)

![Routes map showing three entry networks, seven hosts and the selected connection in the service inspector](docs/screenshots/build-208/routes.png)

*Routes in Splunk Web. Select a connection to see its service, observation time and related findings. All screenshots here use a demo fleet on build 208. The presentation includes an offline dashboard tour.*

## From a fleet overview to a patch decision

**Start here** shows the age of the feed, inventory and last match. Check those timestamps first. Select the seven-day count to open recent findings, or open **Executive summary** to compare known exploitation with listener evidence.

![Executive summary matrix with four known-exploited findings on wildcard listeners, seven on specific addresses and 49 without a listener](docs/screenshots/build-208/executive-summary.png)

In this snapshot, 11 of the 60 findings in the Known Exploited Vulnerabilities (KEV) column have a listener on a wildcard or specific address. Those 11 are a useful place to start checking network evidence. The other 49 still need review, especially for software that processes files or runs as a client.

In **Findings**, filter by host, package, CVE, confidence or filesystem scope. Expand a row to compare the installed and fixed versions, advisory source and affected path. Follow the host link to check what the collector last saw.

![Findings with a Tomcat row expanded to show the package path and vulnerability details](docs/screenshots/build-208/findings.png)

Riskability gives distribution advisories precedence over upstream version ranges and generic CPE matches. That matters when a distribution backports a fix while retaining an older upstream version. The matcher uses package-specific version rules and preserves confidence so reviewers can distinguish weaker matches.

| Question | Where to look |
|---|---|
| Which packages or hosts account for the most work? | **Fleet overview** and **Prioritize & track → Remediation** |
| Does this package own a listener or supply a library to one? | **Prioritize & track → Exposure** and **Hosts → Host detail** |
| Are records missing, stale or outside the last scan? | **Hosts → Collector evidence** and **Reference → Coverage** |
| What does the advisory say? | **Reference → CVE encyclopaedia** |
| Who accepted a risk and when does the decision expire? | **Prioritize & track → Risk exceptions** |

## Install and verify

**Do I need Splunk CIM?** Inventory matching, Findings and Routes work without the Splunk Common Information Model (CIM) add-on. Routes needs permitted firewall traffic. You can read it directly from an index. The [standard Network Traffic model](#choosing-a-firewall-source) requires the CIM add-on.

1. **Get the package.** Download a published version from [GitHub Releases](https://github.com/chaugan/riskability/releases) or [Splunkbase](https://splunkbase.splunk.com/app/9583). For the exact source shown here, [build the packages](#build-and-test). Published versions can differ from this branch.
2. **Install the app.** On a single Splunk Enterprise instance with KV Store running, open **Manage Apps → Install app from file** and choose `riskability-<version>.spl`. For distributed deployments, [configure the indexing tier and search heads first](docs/enterprise-deployment.md).
3. **Load definitions.** Use **Setup** on first launch and **Administration → Feed administration** for updates. The app ships without vulnerability definitions. For an offline installation, download the feed builder, run it on a connected machine and import the resulting bundle. [Feed and installation instructions](app/riskability/README.md)
4. **Connect one inventory source.** Verify a known device, package and version before applying an import. Native swinv users can follow the [forwarder setup](app/riskability/README.md#native-swinv-collection).
5. **Check the first run.** Confirm the active feed in **Feed administration**, inspect the host in **Collector evidence** and check the last match on **Start here** after the scheduled jobs run. An empty findings table alone cannot establish that the fleet was assessed.

## Connect existing inventory

Open **Administration → Data sources**. The **transport** determines how updates arrive. The **adapter profile** tells Riskability how to read the fields. For example, the Defender profile maps `DeviceId`, `SoftwareName` and `SoftwareVersion` whether the records arrive as an export or through Splunk.

![Data sources editor with a Microsoft Defender profile, source ID, coverage scope and scheduled HTTPS collection](docs/screenshots/build-208/data-sources.png)

| If you already have… | Choose | How it stays current |
|---|---|---|
| Inventory events in Splunk | Splunk index | Scheduled searches read the selected index and sourcetype. |
| A supported vendor endpoint | HTTPS API | Preview reads the provider immediately. Applying the source enables scheduled reads. |
| Recurring exports | Monitored directory | A producer delivers a file and ready manifest for each batch. |
| An integration that can send batches | Push | The producer uses authenticated delivery and a per-source token. |
| A single export to inspect | File or pasted export | Each import covers one submission. Repeat it manually or select an automated transport. |

The 17 profiles cover vendor records, Splunk CIM fields, SBOMs and custom mappings. **CIM profiles** read records that already have matching fields. They work without the add-on or model acceleration. Selecting a profile leaves your firewall source unchanged.

Direct API support varies by endpoint. Verify a stable device ID and check the preview before applying. Use a complete snapshot only when the export covers the entire declared scope. Missing rows in a delta leave previous records in place.

[Onboarding and identity mapping](docs/data-sources.md) · [Formats and fields](docs/source-formats.md) · [Vendor API support](docs/source-api.md#summary-matrix) · [Directory and push delivery](docs/source-delivery.md)

## Network evidence and Routes

**Network analysis → Network evidence** shows where a firewall logged permitted traffic and how confidently it can be attributed to a host. A wildcard listener alone only tells you how a service bound its socket.

A separate check matches fresh permitted traffic to the destination address, protocol, port, package and installed version. The default [escalation rule](docs/AI-ESCALATION.md#what-ships) can raise an eligible finding one tier toward P1 in Findings and Routes, even with AI disabled. Review all five rules under **Administration → Escalation rules**. Missing or ambiguous evidence never lowers priority.

Use **Network analysis → Routes** to review the observations behind a decision.

| View | What it answers |
|---|---|
| **Find connections** | Which connections in the current map match the selected host, software, service or time filter? |
| **Build route** | Did the firewall record traffic for each connection in an ordered list of up to 12 hops? Choose **Any port** or a specific port per host hop. |
| **Subnet check** | How many distinct destination addresses match between two networks? Set a limit of 1–16 hops and choose a listener CVE requirement. The check uses the underlying IP pairs independently of the display limits. |
| **Review route findings** | Which findings apply across the selected connections? Switch to **Service only** to review one port. |

![Route builder displaying an observed first connection on a specific port and a second connection with no traffic recorded on any port](docs/screenshots/build-208/route-builder.png)

In this example, the first connection has traffic on port 443. The second has no recorded traffic even with **Any port** selected. Check the collection window and log coverage before concluding that a network control blocked it.

<details>
<summary>Review a whole destination subnet</summary>

Choose **Use whole subnet** for the final destination. The last connection covers all ports and counts distinct destination IPs. Earlier host connections keep their port selections. Multiple matching destination addresses contribute at most one hop to the listener requirement.

![Whole-subnet result showing three distinct destination addresses with observed traffic](docs/screenshots/build-208/subnet-destination.png)

</details>

**How to read the result.** A hop represents an observation within the time window. Separate observations can occur in any order. The network exposure filter excludes local-only CVEs. Neither the CVE classification nor permitted traffic establishes a successful login, remote control or a continuous session. [Evidence, attribution and limits](docs/ROUTE-EVIDENCE.md)

### Choosing a firewall source

Open **Administration → Firewall data source**. This choice applies to Network evidence, Routes and traffic-based prioritization.

| Source | CIM add-on required? | What to configure |
|---|---|---|
| **Index (raw events)** | No | Select the firewall index and map source, destination, destination port, protocol and the permitted action. No model acceleration is needed. |
| **Accelerated data model (tstats)** with the standard `Network_Traffic.All_Traffic` dataset | Yes | Install the [Splunk CIM add-on](https://splunkbase.splunk.com/app/1621) if absent, map firewall events into Network Traffic and enable acceleration. |
| **Accelerated data model (tstats)** with a compatible custom model | No | Enter the model, dataset and corresponding field names. Enable acceleration on that model. |

Both source types support **Snapshot** and **Incremental** collection. In data model mode, **Test source**, **Show top 100 edges** and scheduled snapshots read only accelerated summaries. Cover the full lookback and check freshness before relying on empty results. Incremental model jobs can also read unsummarized events for the hours they process.

### Firewall capacity

The default collection mode is **Snapshot** with a **30-day lookback**. Available windows are 1, 3, 7, 14, 30, 60 and 90 days. **Incremental** collection stores hourly groups and revisits recent hours for late arrivals. It needs a dedicated summary index for either source.

![Firewall capacity showing 11,636 permitted events grouped into 104 services and 67 IP pairs, alongside a separate acceleration check](docs/screenshots/build-208/firewall-capacity.png)

**Administration → Firewall capacity** separates the published snapshot from the last acceleration check. A count match applies only to the checked interval. Check missing hours, data age and job duration before relying on the result. The demo counts illustrate aggregation and say nothing about production throughput. [Cluster setup, verification, storage limits and recovery](docs/enterprise-deployment.md)

## Permissions and outbound connections

- **Risk exceptions.** On authenticated Splunk, add `riskability_exception_creator` alongside a user's search role to allow creation, including permanent and fleet-wide exceptions. Editing, withdrawing and reactivating require `riskability_accept_risk`, which also allows creation. Review inherited permissions. Splunk Free cannot separate users by role.
- **Network data.** Grant `riskability_route_analyst` only to users authorized to read underlying IP pairs and timestamps for subnet checks.
- **Inventory.** Source administration uses `riskability_sources_admin`. Push producers need `riskability_ingest` and a source token. Restrict access to imported inventory and backups.
- **Offline operation.** Use local feeds and local inventory delivery. Online feed checks and downloads, HTTPS source previews and polling, and optional AI connections can contact external services. Review endpoint and data policies before enabling them.
- **AI prioritization.** Disabled by default. Review the [analysis design](docs/AI-MOD.md), [model selection](docs/MODEL-SELECTION.md) and [endpoint setup](docs/GPU-ENDPOINT-SETUP.md) before configuring **Administration → AI analysis**.

## Build and test

Build the search app and tier-specific add-ons in a fresh directory under `dist/`. Choose a new directory name for each build.

```sh
RISKABILITY_BUILD_DIR=local-check tools/package.sh --verify
python3 tools/conf_lint.py
for suite in tools/test_*.py; do python3 "$suite" || exit 1; done
```

The verification pass checks archive contents and runs SLIM validation when the development Splunk container is available. The [operator guide](app/riskability/README.md) lists the packages for each tier. To check matching locally with a native JSON inventory and a prepared feed, run `tools/riskability-scan inventory.json riskability-feed.tar.gz`.

[Report an issue](https://github.com/chaugan/riskability/issues) · [Apache 2.0 licence](LICENSE)
