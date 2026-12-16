# Riskability on clustered Splunk Enterprise

**Splunk CIM is optional.** Raw firewall indexes support Routes and both collection modes without model acceleration. To use the standard `Network_Traffic.All_Traffic` dataset, deploy the [Splunk Common Information Model add-on](https://splunkbase.splunk.com/app/1621), map the permitted events and enable acceleration across the lookback. A compatible custom model with its own dataset and field mapping can also supply the data without CIM.

For large volumes, consider pairing an accelerated model with **Incremental** collection. **Snapshot** remains the default. Changing this setting can start a large historical collection, so plan the change for an approved window.

## Deploy in dependency order

| Tier | Package or setting | Verify before continuing |
| --- | --- | --- |
| Indexer cluster | Deploy `TA-riskability-indexes` through the cluster manager. Add `TA-riskability-ai` for AI. | Validate the bundle. Check index names, retention, parsing and the site's replication and search factors on every site. |
| Forwarders | Use `TA-riskability` for native inventory. Existing vendor collectors can keep their existing integrations. | Confirm package and host metadata land in the intended indexes. Check queues and forwarding destinations. |
| Search head cluster | Install `riskability` through the deployer. Keep all members on the same app build and supported Python runtime. | Verify captain and KV Store health, time synchronization, scheduler capacity, distributed search peers and configuration replication. |
| Load balancer and storage | Use session affinity for multi-request uploads. Mount the same protected directory inbox on each eligible search head when using monitored exports. | Verify equal permissions and identical paths. A member missing a registered directory reports an error. Empty local directories cannot prove shared storage is mounted. |
| Service accounts | Keep the packaged administrative jobs under an authorized owner. Confirm access to the configured source, CIM dataset, lookups, summary index, search commands and summary collection. | Check effective access on each member. Restrict summary events, KV data and their backups as sensitive network metadata. |

The peer packages opt each index into cluster replication with `repFactor = auto`. The cluster manager controls the actual number and distribution of copies. Review existing buckets, disk limits and any local overrides before upgrading. Follow [Splunk's peer index configuration guidance](https://help.splunk.com/en/data-management/manage-splunk-enterprise-indexers/9.2/configure-the-peers/configure-the-peer-indexes-in-an-indexer-cluster).

Configure every search head to [forward its own events to the indexing tier](https://help.splunk.com/en/splunk-enterprise/administer/distributed-search/9.4/deploy-distributed-search/best-practice-forward-search-head-data-to-the-indexer-layer). Check an ordinary summary and an audit event from a different member. The search app includes local index definitions for single-instance installs. They do not configure forwarding. Avoid duplicate local indexing on distributed systems.

Search head clustering coordinates scheduled dispatch. Check concurrent search capacity for both parent commands and their child export searches. The traffic page collections use `replicate = false` to avoid copying them to indexer knowledge bundles. They rely on [KV Store replication within the search head cluster](https://help.splunk.com/en/splunk-enterprise/rest-api-reference/10.6/kv-store-endpoints/kv-store-endpoint-descriptions). Back up KV Store separately from indexed data.

Feed workers compete for a shared writer lease. A member can claim a staged import only if the matching archive is available there. For recovery on another member, make the identical staged files available on that member. KV replication alone cannot move local files. Verify access to encrypted source credentials on every eligible member. A settings read reports a view permission mismatch. Re-save from a current member only if the mismatch persists after replication.

## Enable collection

1. Save the previous settings and review local overrides. Scheduled collection reads `riskability_firewall.conf` directly. Migrate custom firewall macro logic into supported settings or a normalized upstream dataset before switching versions.
2. In **Administration → Firewall data source**, select the index or accelerated data model. The default model is `Network_Traffic.All_Traffic`. Verify source, destination, destination port, transport and the action value against the customer's permitted traffic. Exclude the summary index from upstream input. Use a separate literal summary index with at least the chosen retention plus a margin. The packaged index has a 100-day time limit. A size limit can expire buckets sooner.
3. Test the mapping. The probe covers the past 24 hours with a 30-second search limit and up to 50,000 rows before final reduction. In model mode the cap applies after the initial grouped tstats operation. A successful sample does not certify coverage or throughput.
4. Under **Collection and scale**, choose a lookback of 1, 3, 7, 14, 30, 60 or 90 days. The default is 30. Choose **Incremental** after the summary index and forwarding have been verified. Set late-event repair to 1–48 hours, initially 2. Increase it only for measured arrival delays. Save and allow settings to replicate.
5. Check **Administration → Firewall capacity**. Confirm that missing hours decline, successful refresh and projection have current timestamps, and job duration and storage stay within the site's budgets. Verify the latest configuration and time range. The page includes job history for seven days, including prior configurations. Review Scheduler activity separately for jobs that never started.

### Verify a data model before switching sources

An administrator can run the following in the Riskability search context.

```spl
| riskabilitytraffic mode=verify model=Network_Traffic
```

This command uses the saved dataset and action filters. It compares two counts over the last 48 complete UTC hours, or 24 for a one-day setting. One search reads accelerated summaries exclusively. The other can also read unsummarized data. Allow for that cost before running the check. The result appears under **Firewall capacity** as a separate manual check. It leaves the scheduled source, published snapshot and settings unchanged. A quiet interval cannot verify acceleration. Compare the mapped source and destination, service, protocol and event times against raw logs before switching. The **Refresh** button reads existing receipts only.

### Acceleration and completeness

Snapshot mode queries the full window every hour. Its data model searches and the administration probes use `summariesonly=true`. Traffic outside the available acceleration summaries can be omitted. Maintain an acceleration range covering the lookback and check its actual freshness.

Incremental model collection uses [tstats with summariesonly=false](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/tstats) within each bounded capture or repair. Splunk can include unsummarized time. Two additional counts compare acceleration-only matches with the fallback-inclusive count. A difference may reflect lag or arrivals between searches. Equal counts cannot detect events missing from the source, unmapped fields or inaccessible indexes.

| Minute past each hour | Stage | Work |
| --- | --- | --- |
| 04 | Capture | Re-read the latest completed repair interval. Store one group per hour, source, destination, port and protocol via [collect](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/9.4/search-commands/collect). |
| 12, 27, 42, 57 | Backfill | Find the newest contiguous gap. Repair up to 12 hours per dispatch. |
| 19 | Refresh | Require all hours in the window. Merge the selected revisions, verify per-hour groups and event counts and add current imported observations once. |
| 41 | Project | Associate a committed service snapshot with the listener and address lookups. Publish compressed IP pairs. |

Each interval is half-open and uses UTC epoch hours. A zero-event marker distinguishes a successful quiet hour from a missing hour. A marker also needs a successful dispatch receipt. Replay selects one revision per hour. Partially indexed groups fail verification. An interrupted writer leaves uncommitted pages invisible. A read pins one committed version and verifies page checksums. If the matching snapshot is missing or over two hours old, treat evidence as unavailable. Older dashboard rollups can remain visible. Review their timestamps.

For a late interval outside automatic repair, an administrator can run the following in the Riskability search context after substituting whole-hour UTC epoch seconds. Use at most 48 hours inside the current lookback. Allow time for indexing, then verify the next refresh.

```spl
| riskabilitytraffic mode=repair begin=<inclusive_epoch> end=<exclusive_epoch>
```

A different source definition starts a new history. Changing only the lookback can reuse matching hourly summaries. Readers require a publication matching the current settings. Plan for a gap during warm-up. Backfill can request up to 48 hours of history per wall-clock hour. A 30-day window contains 720 hours, so allow roughly 15 hours at that rate and longer for contention, replication delays and skipped dispatches. This is schedule arithmetic, not measured throughput.

## Size from existing observations

For 100 million permitted events in 30 days, uniform arrival would average about 139,000 events per hour. A two-hour rolling capture covers about 278,000 events per run before model count checks. At 100 million **per day**, the same interval covers about 8.33 million. Bursts, late events and the initial backfill change these numbers. No elapsed time follows from the event count alone.

Use existing job receipts and index metrics to size the system. Keep separate budgets for indexed summaries, acceleration, search dispatch disk and KV replicas. The hourly merge still reads the selected groups for the full lookback. If almost every event has a unique tuple, hourly grouping can save little. Restrict collection to relevant datasets or partition upstream before increasing the window. Repair replays add physical index data even when logical counts stay constant.

Each service or pair generation has a limit of 1 GiB encoded and 65,536 blocks. Each read fetches up to 12 blocks plus an overflow check. Cleanup normally runs hourly and removes data older than four hours. Allow space for overlapping generations, retries, indexes, replica copies and stalled cleanup. Storage limits and processing limits are independent. Listener and address correlation allows 500,000 keys. A subnet check has limits of 500,000 addresses, five million pair records, 20 million edge visits and 150,000 active states, with a soft 30-second processing budget. Partial results are lower bounds.

## Acceptance and rollback

Use an approved staging cluster and existing telemetry. Compare a closed interval with the authoritative customer source under the same permissions. Check counts again after replay. Verify shared publication visibility on another member. During planned failover exercises, verify a captain change, interrupted writer, unavailable indexer peer, KV recovery and a missing inbox mount. Confirm that an incomplete refresh cannot replace a complete one. Check scheduler skips and job messages, including upstream truncation. Test a feed import across a member change and verify one live generation. Validate exception audit delivery from each site.

If collection cannot keep up, revert the settings to a verified configuration with a manageable window. Snapshot mode resumes full-window reads, which may be expensive. Preserve summary data and KV backups. Wait for a successful refresh and projection, then compare timestamps and counts again. For a build rollback use the previous deployer bundle and the site's coordinated KV restore procedure. Do not remove indexes or delete historical buckets as part of rollback.
