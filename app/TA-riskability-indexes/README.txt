Riskability Indexes (TA-riskability-indexes)
============================================

What it does
------------
Deploy this package to distributed indexers. It defines the five core
indexes and the incremental firewall summary index. Add TA-riskability-ai
on the indexing tier when using AI analysis. The single-instance search
app already includes all nine definitions.

Parsing
-------
  [riskability:swinv]   one NDJSON component per line, timestamped from the
                        scanned_at field, no line merging, no truncation

Keep props.conf and transforms.conf together for inputs parsed here.
TA-riskability handles local parsing for native forwarder inputs.

Indexes created
---------------
  riskability_inventory        software inventory from the swinv collector
  riskability_findings         findings the matcher produces, and per-host receipts
  riskability_findings_archive findings retired out of the live state collection
  riskability_audit            who accepted which risk, when, and what they said

  riskability_meta             scan and host evidence
  riskability_firewall_summary hourly firewall aggregates for incremental mode

All six use $SPLUNK_DB, explicit retention and repFactor = auto. Validate
the cluster manager bundle and check available capacity against the site's
replication and search factors. The summary index retains 100 days by time.
Size limits may roll data earlier.
Adjust retention to your own policy before you rely on it: the archive and audit
indexes are the ones that answer "what did we know, and when", so a short
retention there quietly removes your evidence.

Version support
---------------
Splunk Enterprise 9.0 or later. Platform independent.

System requirements
-------------------
Indexer, indexer cluster peer, or single instance. On an indexer cluster,
deploy through the cluster manager's configuration bundle rather than installing
directly on peers.

Installation
------------
  1. Apps > Manage Apps > Install app from file, or unpack the archive into
     $SPLUNK_HOME/etc/apps.
  2. Restart Splunk.

On an indexer cluster, place it in the master's manager-apps (or master-apps)
directory and apply the bundle instead.

Configuration
-------------
Use local/indexes.conf for site retention settings. If index names change,
update search macros, role access, forwarder inputs and routing transforms
where applicable. Feed administration handles inventory, findings, archive
and audit names. Check riskability_index_meta and the riskability_route_meta
transform separately. Configure the summary index in Firewall data source.

Troubleshooting
---------------
"Index not found" in the app:
  - This add-on is not installed on the indexers, or the bundle was not applied.

Data is being forwarded but is not searchable:
  - Confirm the index exists on the indexers: ./splunk btool indexes list
  - Confirm the name matches what the add-on's inputs.conf sends to.

Support
-------
Issues and questions: https://github.com/chaugan/riskability/issues

Licence
-------
Apache License 2.0. The full text ships in the LICENSE file alongside this one.
