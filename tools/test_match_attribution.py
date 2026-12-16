#!/usr/bin/env python3
"""The three guards against a fresh install reporting an empty fleet.

All three came out of one clean-install run, on an instance that had never held
the app: 45 scheduled searches all succeeded, no alert fired, the watchdog
reported nothing wrong, and the fleet showed zero findings while an identical
fleet with the identical feed held 13,330. The cause was one field stamped from
the wrong clock, and nothing in the app could see it.

  1. The matcher records the feed generation IN FORCE WHEN IT RAN, and the
     checkpoint stamps that value rather than whatever generation exists when
     the checkpoint itself runs later.
  2. The app ships configured, because Splunk's setup gate stood in front of the
     only page that could clear it.
  3. The watchdog notices a host checkpointed against a feed imported after that
     host's last match, which is arithmetically impossible and means the host
     will never be re-matched.

Checks the actual matcher across protocol chunks and verifies the shipped SPL contracts.
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP = os.path.join(ROOT, "app", "riskability")

FAILURES = []


def check(name, ok, detail=""):
    print("  %s %s%s" % ("ok  " if ok else "FAIL", name, (" " + str(detail)) if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)


def stanza(text, name):
    """One savedsearches stanza, continuations joined, as a single string."""
    m = re.search(r"^\[%s\]\n(.*?)(?=^\[)" % re.escape(name), text, re.S | re.M)
    if not m:
        return ""
    return m.group(1).replace("\\\n", " ")


def norm(s):
    return " ".join(s.split())


# --------------------------------------------------------------------------
def exercise_chunks():
    sys.path.insert(0, os.path.join(APP, "bin"))
    from riskability_match import RiskabilityMatchCommand

    def command(generation):
        cmd = RiskabilityMatchCommand()
        cmd.emit_receipts = True
        cmd._generation = generation
        cmd.gen_record = lambda **row: row
        cmd._candidates = lambda wanted: None
        return cmd

    row = dict(hostname="a", name="demo", type="npm", version="1", digest="D",
               matcher_version="M", components_expected="2", input_digest="S")
    initial = command(7)
    chunk = list(initial.transform([row, dict(row, hostname="b", components_expected="1")]))
    check("only the complete host is acknowledged", [r["hostname"] for r in chunk] == ["b"])
    final = list(initial.transform([dict(row, name="second")]))[0]
    check("complete zero-finding receipt counts all protocol chunks",
          final["components_matched"] == 2 and final["findings_produced"] == 0
          and final["match_feed_gen"] == 7 and final["match_digest"] == "D"
          and final["input_digest"] == "S" and final["match_id"] == chunk[0]["match_id"])
    check("no generation, no receipt", not list(command(0).transform([row,row])))
    interrupted = command(7)
    check("missing last chunk holds closure", not list(interrupted.transform([row])))
    try:
        list(interrupted.transform([dict(row,digest="changed")]))
    except ValueError:
        check("mixed input rejected",True)
    else:
        check("mixed input rejected",False)


def main():
    exercise_chunks()
    saved = open(os.path.join(APP, "default", "savedsearches.conf"), encoding="utf-8").read()
    matcher = open(os.path.join(APP, "bin", "riskability_match.py"), encoding="utf-8").read()
    macros = open(os.path.join(APP, "default", "macros.conf"), encoding="utf-8").read()
    mat = norm(stanza(saved, "Riskability - materialise findings"))
    chk = norm(stanza(saved, "Riskability - checkpoint matched hosts"))
    ack = norm(stanza(saved, "Riskability - acknowledge folded matches"))
    check("command stamps its pinned generation and inventory",
          'match_feed_gen=self._gen()' in matcher and 'match_digest=row["digest"]' in matcher)
    check("a partial chunk or absent feed grants no receipt", "total != expected or not self._gen()" in matcher)
    check("no late reads of a moving generation",
          all("riskability_feedstate_lookup" not in q for q in (mat,chk)))
    check("checkpoint uses complete receipts only",
          "riskability_complete_receipts" in chk and "feed_gen=match_feed_gen" in chk
          and "digest=match_digest" in chk and "append=true" in chk)
    check("both folds use distinct persisted keys for the exact run",
          saved.count("`riskability_apply_fold`")==2 and
          "dc(finding_key) AS rows_at_run BY hostname last_match_run match_id" in macros)
    check("acknowledgement binds the exact receipt and count",
          all(term in ack for term in ("state_id==match_id","match_id==checkpoint_id",
              "tonumber(rows_at_run)==tonumber(findings_produced)","findings_produced==0","digest_changed_at")))

    # --- 3. the watchdog can see the impossible state -----------------------
    print("\nFix 3: the watchdog notices a match that predates its own feed")
    dog = norm(stanza(saved, "Riskability - pipeline did not complete"))
    check("it still checks the original condition (findings produced, never folded)",
          "where findings_produced > 0" in dog and "acknowledged == 0" in dog)
    check("it also reads the checkpoint and the feed's import time",
          "inputlookup riskability_matchstate_lookup" in dog
          and "OUTPUT generation AS current_gen, imported_at AS feed_imported_at" in dog)
    check("it only judges hosts claiming the current generation",
          'where coalesce(feed_gen, "none") == current_gen' in dog)
    check("it fires when the recorded match predates that feed",
          "where tonumber(matched_at) < tonumber(feed_imported_at) - 300" in dog)
    check("it tolerates clock jitter rather than a real gap", "- 300" in dog)
    check("both conditions reach the same alert",
          dog.count("table hostname, match_run, findings_produced, folded_run, problem") == 2)

    # --- 4. the setup gate has an exit --------------------------------------
    print("\nFix 2: a first run is not locked out of its own configuration page")
    app_conf = open(os.path.join(APP, "default", "app.conf"), encoding="utf-8").read()
    # Splunk Cloud vetting fails is_configured = 1
    # (check_that_setup_has_not_been_performed), so the gate cannot be switched
    # off. It is made to lead somewhere useful instead: the setup view imports a
    # feed, and importing a feed is what clears the flag.
    check("the app ships unconfigured, as Cloud vetting requires",
          re.search(r"^is_configured\s*=\s*0\s*$", app_conf, re.M) is not None)
    check("the setup view is declared",
          re.search(r"^setup_view\s*=\s*riskability_setup\s*$", app_conf, re.M) is not None)
    setup = open(os.path.join(APP, "default", "data", "ui", "views",
                              "riskability_setup.xml"), encoding="utf-8").read()
    check("the setup view can actually perform the setup, not just describe it",
          'id="riskability-admin"' in setup and "riskability_admin.js" in setup)
    check("it mounts the same control the Administration page uses, not a second copy",
          setup.count('id="riskability-admin"') == 1)
    triggers = app_conf.split("[triggers]", 1)[1]
    for conf in ("riskability_ai", "riskability_escalations", "riskability_firewall"):
        check("%s.conf has a reload trigger, so no restart is demanded" % conf,
              ("reload.%s = simple" % conf) in triggers)
    check("no reload trigger names a conf the app does not ship",
          "reload.riskability_feeds" not in triggers and "reload.collections" not in triggers)
    restmap_all = open(os.path.join(APP, "default", "restmap.conf"), encoding="utf-8").read()
    check("every python.version is paired with python.required",
          restmap_all.count("python.version = python3") == restmap_all.count("python.required = 3.9, 3.13"))
    server = open(os.path.join(APP, "default", "server.conf"), encoding="utf-8").read()
    check("a search head cluster replicates the three confs a person edits",
          all(("conf_replication_include.%s = true" % c) in server
              for c in ("riskability_ai", "riskability_escalations", "riskability_firewall")))
    start = open(os.path.join(APP, "default", "data", "ui", "views", "riskability_start.xml"),
                 encoding="utf-8").read()
    check("the landing page decides for itself whether a feed exists",
          "inputlookup riskability_feedstate_lookup" in start and 'set token="no_feed"' in start)
    check("it says so, in a row that only appears when there is none",
          'depends="$no_feed$"' in start
          and "No vulnerability feed has been imported yet" in start)
    check("and it names the page that fixes it",
          "Feed administration" in start)

    print("\nFix 2: the landing page shows numbers on a first run, not token names")
    # stats returns its one row carrying only count when the input is empty:
    # sum() over nothing produces no field, so a token set from it renders as
    # the literal "$result.late$" until some host reports.
    fleet = start.split('<search id="fleetstate">', 1)[1].split("</search>", 1)[0]
    check("the fleet-state counters default to zero when no host has reported",
          "fillnull value=0 late on_schedule unlearned total" in fleet)
    check("the fillnull happens before anything reads those fields",
          fleet.index("fillnull") < fleet.index("eval state = case"))
    off = start.split('<search id="offhour">', 1)[1].split("</search>", 1)[0]
    check("the off-hour line survives having nothing to list",
          "stats count AS n, values(one) AS parts" in off and "if(n = 0," in off)
    # Every field a done handler turns into a token must be one the search
    # guarantees on EVERY input, including none at all. That is the whole bug:
    # the fields were listed, but sum() had not produced them.
    guaranteed = set(re.findall(r"[|] fillnull value=0 ([a-z_ ]+)", fleet)[0].split()) \
        | set(re.findall(r"[|] eval (\w+) =", fleet)) \
        | {"total"}
    wanted = set(re.findall(r"<set token=\"\w+\">\$result\.(\w+)\$</set>",
                            start.split('<search id="fleetstate">', 1)[1].split("</search>", 1)[0]))
    check("every fleet-state token is fed by a field the search always produces",
          wanted <= guaranteed, "unguaranteed: %s" % sorted(wanted - guaranteed))

    # The same defect on two other pages, found by walking every view on an
    # install with no feed, no forwarder and no host: ten tokens reached the
    # page as their own names. stats returns NO row at all when it carries only
    # aggregates and its input is empty, so the done handler never fires.
    views = os.path.join(APP, "default", "data", "ui", "views")
    overview = open(os.path.join(views, "riskability_overview.xml"), encoding="utf-8").read()
    check("the roll-up age survives having never rolled up",
          "| stats count AS rk_rows, max(rolled_at) AS rolled" in overview)
    mitre = open(os.path.join(views, "riskability_mitre.xml"), encoding="utf-8").read()
    check("the ATT&CK legend counters survive an empty ledger",
          "| stats count AS rk_rows, sum(total_open_cves) AS t" in mitre
          and "fillnull value=0 t p c i v o n u" in mitre)
    macros = open(os.path.join(APP, "default", "macros.conf"), encoding="utf-8").read()
    check("the platform macro returns a row before any host has reported",
          "| stats count AS rk_hosts, values(rk_fam) AS rk_fams" in macros)

    print()
    if FAILURES:
        print("FAILED (%d): %s" % (len(FAILURES), ", ".join(FAILURES)))
        return 1
    print("All checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
