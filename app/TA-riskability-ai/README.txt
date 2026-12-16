TA-riskability-ai
=================

Deploy this add-on to the indexing tier when using Riskability AI analysis
with distributed search. Use the same release as the search app. A single
instance running the search app already has these index definitions.

The search head runs riskabilityaianalyze and its scheduled searches write
results to Splunk. Configure the model endpoint under Administration > AI
analysis on the search app. AI analysis is disabled by default.

Index                         Purpose                        Age limit
riskability_ai_candidates     Analysis queue                 7 days
riskability_ai_prioritized    Prioritization results         About 14 days
riskability_ai_alerts         P0 and P1 alerts               365 days

Size limits can expire events earlier. On an indexer cluster, deploy the
bundle through the cluster manager and check replication and search factors.
Verify forwarding from every search head to the shared indexing tier.
See docs/AI-MOD.md and docs/enterprise-deployment.md in the repository.
