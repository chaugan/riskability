# Observed permitted traffic evidence

## Reading network evidence

A wildcard listener tells you how a process bound its socket. A firewall
observation records traffic that an enforcement point allowed during the
selected window. Those facts answer different questions. Neither establishes
that a service responded or that someone obtained access.

**Network evidence** grades the observations for a host and port. **Routes**
helps review related observations across hosts or subnets. The separate
[service check](#how-service-evidence-changes-priority) can raise the priority
of a finding when the traffic matches the installed software and its listener.
Missing observations never lower priority.

[Configure collection and check coverage](enterprise-deployment.md) ·
[Review the map and subnet checks](#routes-and-subnet-checks)

## What a permitted edge is, and what it proves

The input is a set of unique permitted edges, reduced from a firewall index:

```
index=<fw> action=allowed
  | stats count AS sessions, min(_time) AS edge_first_seen,
          max(_time) AS edge_last_seen BY src_ip, dest_ip, port
```

One row means: at some time inside the searched window, at least one flow from
`src_ip` to `dest_ip` on `port` traversed an enforcement point that logs to this
index, and that enforcement point permitted it.

**That is the whole of it.** Written out, the row proves:

* a flow was permitted, at some time T inside the window
* the device that logged it was in the path at T
* the device was configured, at T, to allow that tuple

It does **not** prove:

* **that the rule is still in place.** The window may be a month wide. Rules
  change, and no edge disappears retroactively when one does.
* **that the path is bidirectional.** A permitted SYN says nothing about whether
  anything came back.
* **that a service answered.** Layer 3 and layer 4 permission is not a layer 7
  response. A permitted flow to a closed port is still a permitted flow, and it
  is still logged as allowed by a device that allows it.
* **that the host still holds that address.** See *Identity drift* below, which
  is the longest section here for a reason.
* **that anything was exploitable.** A firewall log records addresses, ports and
  a verdict. It records no credential, no privilege and no trust relationship.

## Why the term is never "reachability"

The term used throughout the app and this document is **observed permitted
traffic evidence**. Never "reachability", never "reachable", never
"exposed" on its own.

The distinction is load bearing rather than fussy. "Reachable" is a claim about
the present tense and about the world: it says that if you tried this now, you
would get through. Nothing in a log can support a present-tense claim. What the
log supports is a past-tense observation: something got through once, and it was
permitted when it did.

Every word in the term is doing work.

* **Observed**: it happened and was recorded. Not inferred, not modelled, not
  read out of a rule base nobody exported.
* **Permitted**: the enforcement point allowed it. Not that it succeeded, not
  that it was answered.
* **Traffic**: a flow, at layer 3 and 4. Not a service, not an application, not
  a session that completed.
* **Evidence**: something attached to a finding to help a person judge it. Not a
  verdict, and not a number that reorders a queue on its own.

The vocabulary is enforced in the one place that decides a grade: no function in
`bin/riskability/route.py` returns a boolean a caller could mistake for
reachability, and the four grade strings are constants rather than literals
scattered through SPL. If a panel, a field name or a piece of prose in this app
ever shortens the term to "reachable", that is a defect, because the shortened
form is the claim the evidence cannot carry.

---

## The error direction flips, and the new direction is worse

This is the single most important thing to understand before trusting the
feature, and it is not intuitive.

**The old label over-claims.** A wildcard bind becomes `internet-facing`
regardless of five layers of network control in front of it. The failure mode is
a finding that looks more urgent than it is. Somebody patches something that did
not need patching first. That is waste, and waste is visible: the person doing
the work notices.

**An observed-edge graph under-claims, and it does so systematically.** A
firewall rule that permits traffic nobody has sent generates no log line, so it
generates no edge. The evidence then says "no observed edge" for a path that is
wide open and merely untried. The failure mode is a finding that looks safer
than it is.

Under-claiming produces false reassurance, and false reassurance in this product
is worse than noise. A person who is told a service is noisy checks it. A person
who is told a service was never reached stops looking. The evidence quietly
argues for doing nothing, and nothing is exactly what an attacker needs from the
defender.

So the absence of an edge is never rendered as safety. It is rendered as
absence, and it is graded rather than counted.

### The evidence is strongest at the boundary and degrades inward

There is one nuance that makes the under-claim uneven rather than uniform, and
the app encodes it rather than glossing it.

**Internet scan pressure is constant.** Anything permitted from an internet
entry point to a listening port gets touched, usually within hours, by
somebody's scanner. So at the boundary hop, the absence of an edge is
comparatively informative: if the segment is covered by logging, the feed is
current, and nothing has ever been permitted inbound to that address and port,
that absence means something.

**Inward, it means very little.** East-west traffic is driven by what the estate
happens to do. A permitted path from one internal segment to another that no
application has ever used produces no edge for years, and "nobody tried yet" is
the ordinary state of most internal permitted paths rather than an exception.

Three mechanisms carry that asymmetry rather than averaging it away.

* A site declares each entry point's **scan pressure** as `constant` or
  `occasional`. Only a constant pressure entry point, which is true of the
  internet and of very little else, produces an informative absence.
* Confidence in a positive **decays per hop** away from the entry point.
* Confidence in an absence is **materially lower for an internal entry point**
  than for a public one, and the reason string on the row says so in words.

---

## The four grades

The term is graded, and it is never a boolean. Four states, and the vocabulary
is fixed in `route.py` so that panels, fields, escalation rules and prose all
use the same words.

| Grade | Means | Typical cause |
|---|---|---|
| `confirmed observed` | A permitted flow to this host's address and port was logged within the freshness window, from a declared entry point | Anything reachable from the internet edge, and most things actually used internally |
| `historically observed` | Such a flow was logged, but not within the freshness window | A path used once during a migration, or a service that has since gone quiet |
| `unknown` | The question could not be answered | No firewall data, coverage of the segment incomplete, the feed itself stale or empty, or the address could not be tied to exactly one host |
| `not observed` | The segment is covered, the feed is current, and no permitted flow to this host and port has been logged from the declared entry point | A genuinely quiet path, subject to everything in the section above |

Three rules govern the grades.

**`unknown` never collapses to `not observed`.** They are different answers to
different questions. `not observed` says the app looked at data that could have
contained an edge and found none. `unknown` says the app could not look. Any
code, panel or export that treats a missing value as `not observed` has erased
the distinction the whole feature exists to preserve, and any grouping that
sorts them together is wrong even when the counts look tidier. The floor is
applied in the macro that attaches evidence to findings: a row with no evidence
becomes `unknown`, so a missing lookup, an empty collection or a host the join
has never reached cannot present as `not observed`.

**A coverage gap is asymmetric, and the code says so on one line.** An
incomplete feed cannot invent an edge, so it does not weaken an edge that was
seen. What it destroys is the ability to say an edge was *not* seen. So partial
coverage leaves a positive alone and turns every negative into `unknown`.

**Every grade carries its reason.** A grade on its own is not evidence. Each row
records why it got the grade it did: which entry point, how many sessions, when
the edge was last seen, how many hops, how the address resolved to this host,
and, when the answer is `unknown`, which cause applied. A person should be able
to disagree with the grade by reading the reason, without querying the firewall
index themselves. A `unknown` row that does not say why it is unknown is a bug.

### Confidence is separate from the grade

A grade says which of the four sentences is true. A confidence says how much
weight the sentence carries, and it moves with things the grade cannot express:
how many sessions were behind the edge, how many hops from the entry point, and
whether an absence was observed at a boundary under constant scan pressure or on
an internal path where absence is close to worthless. A positive never falls to
zero confidence however far away it was seen, because a positive is never worth
nothing.

---

## Missing firewall data reduces confidence, never the score

Most sites will not have firewall logs onboarded into this Splunk instance.
Several will have them for one perimeter and not for the internal fabric. That
is the normal case, not a misconfiguration.

**A host must never be reported as unexposed because the customer did not send
data.** Absence of evidence is not evidence of absence. This is not a new
position for this app: the retire gate on every per-host rollup already passes a
host that has no row in `riskability_hoststate`, deliberately, so that an empty
or broken host state cannot empty a downstream collection. The same direction of
failure applies here. When the evidence layer knows nothing, it says so, and
everything downstream behaves as it did before the layer existed.

Concretely:

* **No firewall data configured.** Every finding grades `unknown`, with a reason
  that says nothing is known about permitted traffic to this host and that this
  is not evidence that nothing can reach it. Priorities, tiers and scores are
  byte for byte what they were.
* **Coverage incomplete.** Findings on covered segments grade normally.
  Elsewhere the grade is `unknown`, because a permitted path could exist through
  an enforcement point that does not log here.
* **The feed has stopped.** If the newest edge anywhere in the feed is older
  than the staleness threshold, every negative collapses to `unknown`: the
  absence of an edge is a broken forwarder until proven otherwise. This is a
  feed health check rather than a per host one, because the newest edge anywhere
  is the clock on the ingestion pipeline.
* **The feed is present but empty.** Also `unknown`. Silence from a feed that
  has produced no events at all cannot be read as quiet.

An empty result set and an unconfigured feature look identical in SPL, and this
is where that fact bites hardest. A search that returns nothing must be
distinguishable from a search that could not run, which is why coverage is
recorded separately rather than inferred from the edges that happened to turn
up, and why an unrecognised coverage value raises rather than defaulting: a
config typo that defaulted to full coverage would turn into a fleet reported as
unexposed.

---

## Identity drift, the failure this join introduces

Neither app has this problem alone. The join manufactures it.

A firewall log records that `10.2.3.4:445` was permitted at time T1. swinv
records that host `A` holds `10.2.3.4` at time T2. Joined on the address, the
system concludes that host `A`'s vulnerable SMB service was reached from
outside. Both records are correct. The conclusion can be entirely false, because
nothing in either record says the address meant the same machine at T1 and T2.

One reviewer called it identity laundering, and the name is fair: a weak,
time-bound association is passed through a join and comes out the other side
looking like a fact about a host, silently, at scale, with a confident label on
the front.

### The worked example

A site scans with swinv nightly at 02:00 and sends the results to Splunk.

* **13:40**, Tuesday. The DHCP lease on `10.2.3.4` expires. The desktop that
  held it, a laptop that has gone home, does not renew.
* **13:50**. The address is handed to a different machine, a contractor's laptop
  that has just joined the wireless network.
* **14:02**. The perimeter firewall logs a permitted inbound flow to
  `10.2.3.4:445`. It is a scanner, and the enforcement point allowed it.
* **22:15**. The contractor leaves. The address goes back into the pool.
* **02:00**, Wednesday. swinv runs on `fileserver-07`, which was given
  `10.2.3.4` overnight. The scan reports `fileserver-07` holding `10.2.3.4`.
* Riskability matches `fileserver-07` against the feed and finds a critical SMB
  vulnerability.

Joined naively, the app now reports that a critical SMB vulnerability on
`fileserver-07` was reached from the internet, and puts it at the top of
somebody's queue. Nothing in that sentence is true. The flow at 14:02 reached a
contractor's laptop, which does not run SMB, and `fileserver-07` did not hold
the address until twelve hours later.

DHCP is the easiest version to narrate. The same manufacture happens with:

* **NAT.** The address in the log is a translated one. It belongs to a mapping,
  not to a machine, and the mapping is a configuration that changes.
* **Virtual addresses and clusters.** The address moves between nodes on
  failover. Both nodes report it, at different times, quite correctly.
* **Load balancer front ends.** The address belongs to the balancer. The hosts
  behind it never hold it and never report it.
* **Containers and bridges.** A container address is reused constantly by
  whatever the runtime scheduled next, and `172.17.0.2` belongs to a different
  container on every host in the fleet.
* **Any address the estate reuses on purpose.** Test benches, imaging VLANs,
  build agents.

### The time window, and why it cannot be tightened away

The obvious guard is to join a firewall edge only to a host observation that is
close to it in time. That is the right guard, and it is weaker than it looks,
because of what swinv actually records.

**swinv has no first-seen or last-seen for an address.** There is no per
address, per interface or per MAC timestamp anywhere in the collector's output.
The only clock near host identity is the scan itself. A host's address is
therefore a **point observation**, not an interval. The app knows the host held
that address at the instant of the scan and nothing else.

**The `--since` delta does not help.** It diffs components only. A host changing
its IP address, its MAC set or its whole interface inventory produces no delta
entry and no warning at all.

So the interval this app holds is an **observation bound**, and the app calls it
that rather than calling it a lease. An address seen on two scans may have changed hands between them.
More frequent scans narrow that uncertainty. Compare address history with
lease or asset records when a decision depends on ownership.

Because the bound is an observation and not a fact, the resolver's tolerance
defaults to **zero**. Widening a claim window is the caller asserting that an
address did not move between two scans, and that assertion is not in the data.
It is a number a site has to type rather than one it inherits, and an edge that
falls just outside a bound is treated as unresolved rather than as a match or a
miss.

### A refusal to resolve is a first class answer

When the address cannot be tied to exactly one host at the moment the flow was
observed, the result is a refusal, recorded with its reason, and that is a
**complete and correct answer** rather than a gap to be filled in later by a
heuristic.

This is the rule that keeps the whole feature honest, so it is stated as plainly
as possible: **the app would rather say nothing about a host than say something
about the wrong host.** A best guess here is not a smaller version of the right
answer. It is a different host's evidence, attached to this host's finding, with
the app's own credibility lent to it.

Asking who held an address requires saying when, so the observation time is a
mandatory argument rather than a convenience: the version of the question
without a time has no true answer, only a plausible one. Six outcomes come back
in the same shape, and only one of them is a host:

| Outcome | What it means |
|---|---|
| `resolved` | Exactly one host held the address across the observation. The only outcome that names a host |
| `shared` | Two or more hosts held it at the same time, so it is a shared address, a virtual address or a NAT mapping rather than one machine |
| `reassigned` | Several hosts have held it at different times and none held it at the observation, so the flow cannot be attributed |
| `stale` | The only host that ever claimed it did not hold it at the observation, so the inventory is too old or too young to say |
| `outside estate` | No host in the inventory ever claimed it. This is the **expected** answer for an internet entry point and not a failure, which is the case that shows the shape is right |
| `malformed address` | Not an address, so no host can be held to it |

Even a `resolved` answer carries a confidence that falls when the evidence for
it is thin: when the observation sits in the tolerance rather than inside the
window, when the claim is open at the end so holding it is an extrapolation past
the last scan, when the address has been held by several hosts over time and so
demonstrably moves, and when some claim on the address could not be read, which
means another host may have held it unseen. A claim with no readable bound
counts its host as a claimant and never as a holder, so an unreadable record can
only ever push the answer towards a refusal.

### Where the addresses come from

The native `riskability_host_addresses` macro uses specific listener binds.
A host with only wildcard listeners can therefore have no known addresses.
Published address records from [other collectors](data-sources.md) can supply
additional claims, including their validity intervals. Inspect provenance,
observation gaps and overlapping claims before relying on host attribution.

Three exclusions in the default definition are identity guards rather than
tidiness:

* **Wildcard and loopback binds.** `0.0.0.0` and `127.0.0.1` are not addresses
  anybody routes to.
* **Link-local addresses.** An `fe80::` address is not unique across hosts, so
  joining on one would merge unrelated machines.
* **Container binds.** An address inside a container's network namespace belongs
  to the container, not to the host. Attributing one to the host is precisely
  the false entity equivalence this whole section exists to prevent.

---

## Configure the source

Use **Administration → Firewall data source**. The scheduled collector reads
`riskability_firewall.conf`. Sites with custom legacy macros should migrate the
mapping to these settings or normalize the data upstream. Choose the permitted
action, map both addresses, destination port and protocol, and verify the
time range. Configure entry networks for the entry map. Without an entry
network, the ledger cannot establish a negative observation from that network.

The default lookback is 30 days. Freshness is a separate threshold. The
packaged values are seven days for fresh observations and two days for a
stale feed. Check the lookback, the age of the newest event and the last
successful publication separately. See [collection and recovery](enterprise-deployment.md)
for incremental summaries, accelerated CIM coverage and storage limits.

## Routes and subnet checks

The map groups observed connections from entry networks and places each host
at its shortest displayed distance. The scheduled walk covers up to ten hops.
Its sample retains up to 2,000 route summaries with up to eight onward
connections per branch. Display caps and view filters can hide observations.
Use the inventory search or subnet check for questions outside the map.

**Build route** supports up to 12 connections. Start with a host or entry
network, add hosts in order and select any port or a specific port per host
connection. You can also paste an ordered list. A missing observation stays
visible as a gap. Saved selections belong to the current browser and user.

For a whole destination network, enter a CIDR with host bits cleared in
**Subnet or IP** and select **Use whole subnet**. The final check counts
distinct destination IPs observed directly from the last source across all
ports. Earlier port selections still apply. The last connection can contribute
at most one hop to the listener requirement.

**Subnet check** compares two non-overlapping networks or IPs over a window
within the configured lookback. The default limit is ten hops, adjustable
from 1 to 16. The result groups destination addresses by shortest qualifying
distance. A hop is an observed IP pair. The check stops on first arrival in
the target network and keeps separate interfaces distinct. It reads compact
IP pairs independently of the displayed map. A partial result is a lower bound.

**Open CVE on listener** can be optional, required on a minimum number of hops
or required on every hop. Several qualifying CVEs on a single connection
count once. A host listener must match the installed package version, binding,
port and transport. Network exposure requires a network vector with high
confidentiality or integrity impact and no recorded privilege, interaction or
additional attack requirement. Local, adjacent, conditional and unrated findings
do not qualify. Accepted findings can still be open. Current inventory does
not establish which version was installed at the time of an older observation.

**Review route findings** covers the highlighted connections and groups repeated
findings with their matching hops and ports. Use **Service only** to limit
review to the selected service. Inspect the time range and source coverage.
Separate observations can occur in any order, and a quiet connection may
simply have gone unused.

Administrators can grant `riskability_route_analyst` alongside existing search
permissions for subnet checks. This grants access to the underlying IP pairs
and timestamps. Account for that access when reviewing role assignments.
The scheduled compact grade omits legacy per-entry arrays. Custom searches
that require those fields can run `riskabilitywalk mode=grade max_hops=10 compact=false`
on the port inventory, with additional processing and storage costs.

## How service evidence changes priority

The host and port ledger supplies network context. The separate service job
requires exact protocol, destination binding, host package and installed version.
It checks both address ownership intervals for lateral flows. It records source
zones independently, seeds a quiet baseline, and raises a first-observation or
reappearance alert for qualifying open findings. A repeated event retains its
transition timestamp so scheduled alert suppression can identify retries.

The default [escalation rule](AI-ESCALATION.md) moves an eligible finding one
tier toward P1. A wildcard alone establishes potential exposure. A permitted
flow cannot prove that the application responded, a user authenticated or a
compromise occurred. Missing logs never lower priority.
