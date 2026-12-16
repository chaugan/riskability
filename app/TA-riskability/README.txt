Riskability Add-on (TA-riskability)
===================================

This add-on reads native swinv NDJSON on a Splunk forwarder. Use it with
Splunk Enterprise 9.0 or later. It has no Python dependency. Existing
collectors configured through Data sources can use their own delivery method.

Installation
------------

1. Confirm the receiving tier has the inventory and metadata indexes.
   On distributed deployments use TA-riskability-indexes on the indexers.
   A single instance running the search app includes the index definitions.
2. Install TA-riskability on the forwarder with inputs.conf, props.conf and
   transforms.conf together. The packaged monitor is disabled.
3. For the default path, create local/inputs.conf in this add-on with

   [monitor:///var/lib/swinv/*.ndjson]
   disabled = 0

   For another directory, copy the full monitor stanza from default/inputs.conf
   to local/inputs.conf, change its path and enable it. A different stanza
   does not inherit the original index, sourcetype, blacklist or crcSalt.
4. Verify the service account can read the directory, configure forwarding
   to the indexing tier and restart the forwarder. Check two successive scans.

Parsing and troubleshooting
---------------------------

The riskability:swinv sourcetype uses force_local_processing to split events
on the forwarder and extract scanned_at. The transform routes heartbeat,
exposure, container, link and config records to riskability_meta. Component
records remain in riskability_inventory. Keep the corresponding parsing on
indexers for other ingestion paths.

If files are missing, check permissions, splunk btool inputs list --debug
and splunk list forward-server. For incorrect timestamps or merged records,
check splunk btool props list riskability:swinv --debug on the parsing tier
and verify the routing transform. Compare received counts with the scan
manifest in Coverage. Confirm the active feed and last completed match
before interpreting empty findings.

Collector     https://github.com/chaugan/swinv
Support       https://github.com/chaugan/riskability/issues
Licence       Apache License 2.0
