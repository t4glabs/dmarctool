"""
Chronic transient bounces -- addresses stuck "temporarily" failing forever.

A permanent bounce ("no such user") is unambiguous and already gets pruned by
hand from Mailgun/SES's own suppression exports. A TRANSIENT bounce (mailbox
full, greylisted, temporary server error) is supposed to be self-healing --
the next send should just go through. In practice, some addresses never
recover: the same inbox has been "temporarily" full for months, or a spam
filter has been "temporarily" rejecting every send since spring. Nothing else
in this tool ever notices, because nothing about a single transient bounce
looks wrong -- it's only wrong in aggregate, over time, which is exactly what
neither Mailgun's nor SES's own suppression list tracks (each treats every
transient bounce as independent and keeps retrying forever).

Surfaced from data already collected, no new integration:
  - SES: ses_suppressions (SES's own Permanent/Transient/Undetermined
    classification, authoritative) joined against ses_campaign_recipients
    (a real per-campaign bounce log, kept indefinitely) for an occurrence
    count across distinct sends.
  - Mailgun: mailgun_suppressions (date span only), plus, since 2026-11-11,
    mailgun_failure_log -- a persistent per-event log of permanent failures,
    which is what catches full inboxes Mailgun never suppresses
    (_mailgun_repeat_soft).

Deliberately excludes anything already categorised as a definitive permanent
failure (app.bounce_reasons.PERMANENT_CATEGORIES) -- this check exists
specifically for the gap in the operator's own stated workflow: "we only
delete permanent / user-not-exist, transient bounces are not that often
checked."
"""

import datetime
import email.utils

from app.analysis import all_domains, upsert_system_action
from app.bounce_reasons import PERMANENT_CATEGORIES, categorize_bounce

MAX_EXAMPLES = 5


def _chronic_watermark(conn, domain_id: int):
    """The last time the operator marked this domain's chronic-transient
    reminder done -- i.e. "I've reviewed and pruned this batch." Only usable
    as acknowledgment memory where a date only moves on a fresh failure
    (_mailgun_chronic uses Mailgun's own bounce date): SES's last_seen_at only moves when a genuinely
    NEW bounce/complaint EVENT arrives for that address, so an address that
    was actually removed from the sending list simply stops generating new
    events and its last_seen_at freezes at its pre-acknowledgment value --
    correctly dropping it from the list on the next check. One still
    actively bouncing (never removed) gets a fresh event and reappears,
    which is exactly the intended "keep nagging until truly fixed" behaviour."""
    return conn.execute(
        """SELECT MAX(resolved_at) m FROM action_items
           WHERE domain_id=? AND category='chronic_transient_bounce' AND status IN ('done','dismissed')""",
        (domain_id,),
    ).fetchone()["m"]


def _ses_chronic(conn, domain_id: int, min_occurrences: int, min_days: int, watermark):
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(days=min_days)).strftime("%Y-%m-%d %H:%M:%S")
    rows = conn.execute(
        """SELECT s.email, s.first_seen_at, s.last_seen_at, s.reason, s.bounce_type,
                  (SELECT COUNT(DISTINCT scr.campaign_id) FROM ses_campaign_recipients scr
                     WHERE scr.domain_id = s.domain_id AND scr.email = s.email AND scr.bounced = 1) AS occurrences
           FROM ses_suppressions s
           WHERE s.domain_id = ? AND s.kind = 'bounce' AND s.bounce_type IN ('Transient', 'Undetermined')""",
        (domain_id,),
    ).fetchall()
    out = []
    for r in rows:
        occurrences = r["occurrences"] or 0
        chronic = occurrences >= min_occurrences or r["first_seen_at"] <= cutoff
        if not chronic:
            continue
        if watermark and r["last_seen_at"] <= watermark:
            continue  # acknowledged, and nothing genuinely new since -- treat as handled
        category = categorize_bounce(r["reason"], r["bounce_type"])
        if category in PERMANENT_CATEGORIES:
            continue  # SES's own classification says transient, but the text reads permanent -- let that path handle it
        out.append({
            "email": r["email"], "source": "SES", "occurrences": occurrences,
            "first_seen": r["first_seen_at"], "last_seen": r["last_seen_at"], "category": category,
        })
    return out


def _mailgun_bounce_date(r):
    """When Mailgun recorded the bounce (suppressed_at, "Mon, 02 Jun 2025
    10:30:58 UTC"), in this module's timestamp format; Vigil's first sync
    date if it's missing."""
    try:
        return email.utils.parsedate_to_datetime(r["suppressed_at"]).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return r["first_seen_at"]


def _mailgun_chronic(conn, domain_id: int, min_days: int, watermark):
    """Addresses on Mailgun's own bounce list whose reason doesn't read as
    permanent. Mailgun never mails a listed address again, so its bounce date
    (suppressed_at) only changes if the address was taken off the list and
    bounced again: that's the acknowledgment memory, like SES's last_seen_at.
    last_checked_at can't be (it's touched on every sync while Mailgun still
    lists the address). Until 2026-12-05 this had no memory at all, and
    aikyamjobs.org's reminder came back after every mark-done for two
    addresses Mailgun had suppressed in 2025, on a Mailgun domain since
    deleted."""
    cutoff = (datetime.datetime.utcnow() - datetime.timedelta(days=min_days)).strftime("%Y-%m-%d %H:%M:%S")
    rows = conn.execute(
        """SELECT email, first_seen_at, last_checked_at, reason, suppressed_at
           FROM mailgun_suppressions
           WHERE domain_id = ? AND kind = 'bounce' AND first_seen_at <= ?""",
        (domain_id, cutoff),
    ).fetchall()
    out = []
    for r in rows:
        category = categorize_bounce(r["reason"], None)
        if category in PERMANENT_CATEGORIES:
            continue
        bounced = _mailgun_bounce_date(r)
        if watermark and bounced <= watermark:
            continue  # acknowledged, and Mailgun hasn't recorded a bounce since
        out.append({
            "email": r["email"], "source": "Mailgun", "occurrences": None,
            "first_seen": bounced, "last_seen": r["last_checked_at"], "category": category,
        })
    return out


def _mailgun_repeat_soft(conn, domain_id: int, min_occurrences: int, watermark):
    """Full inboxes that stay full: Mailgun gives up on these at once (reason
    'overquota', bounce type 'soft') but never adds them to its bounce list, so
    every newsletter tries again and fails again -- theigniteindia.com lost ~49
    readers per send this way with nothing to download. From mailgun_failure_log
    (kept past Mailgun's 5-day log), so unlike _mailgun_chronic above this has
    an occurrence count; like it, acknowledgment memory: a marked-done address only
    comes back if it fails again after that."""
    rows = conn.execute(
        """SELECT f.recipient AS email, MIN(f.occurred_at) AS first_seen, MAX(f.occurred_at) AS last_seen,
                  COUNT(DISTINCT substr(f.occurred_at, 1, 10)) AS occurrences,
                  (SELECT category FROM mailgun_failure_log l WHERE l.domain_id = f.domain_id
                     AND l.recipient = f.recipient ORDER BY l.occurred_at DESC LIMIT 1) AS category
           FROM mailgun_failure_log f
           WHERE f.domain_id = ? AND f.bounce_kind = 'soft'
             AND f.recipient NOT IN (SELECT lower(email) FROM mailgun_suppressions WHERE domain_id = ?)
           GROUP BY f.recipient
           HAVING occurrences >= ?""",
        (domain_id, domain_id, min_occurrences),
    ).fetchall()
    return [{"email": r["email"], "source": "Mailgun", "occurrences": r["occurrences"],
             "first_seen": r["first_seen"], "last_seen": r["last_seen"], "category": r["category"]}
            for r in rows if not (watermark and r["last_seen"] <= watermark)]


def chronic_transient_bounces(conn, domain_id: int, min_occurrences: int, min_days: int):
    """Every address for this domain that's been failing "temporarily" for
    longer than a fresh recovery would take, or across enough distinct sends
    that it plainly isn't a one-off -- i.e. actually dead in practice, just
    never escalated to a permanent bounce by the ESP itself. Sorted worst
    (most persistent) first. Once you've marked the reminder done, an
    address only reappears if it's genuinely bounced again since -- if you
    actually pruned it, it stays cleared (see _chronic_watermark)."""
    watermark = _chronic_watermark(conn, domain_id)
    found = (_ses_chronic(conn, domain_id, min_occurrences, min_days, watermark)
             + _mailgun_chronic(conn, domain_id, min_days, watermark))
    seen = {f["email"].lower() for f in found}
    found += [f for f in _mailgun_repeat_soft(conn, domain_id, min_occurrences, watermark)
              if f["email"].lower() not in seen]
    found.sort(key=lambda x: x["first_seen"])
    return found


def run_chronic_bounce_checks(conn, verbose: bool = True) -> None:
    from app.analysis import ensure_default_settings
    settings = ensure_default_settings(conn)
    min_occurrences = int(settings["chronic_transient_min_occurrences"])
    min_days = int(settings["chronic_transient_min_days"])

    flagged = 0
    for d in all_domains(conn):
        found = chronic_transient_bounces(conn, d["id"], min_occurrences, min_days)
        if found:
            flagged += 1
            examples = "; ".join(f"{f['email']} ({f['category']}, first seen {f['first_seen'][:10]})"
                                  for f in found[:MAX_EXAMPLES])
            more = f", and {len(found) - MAX_EXAMPLES} more" if len(found) > MAX_EXAMPLES else ""
            upsert_system_action(
                conn, d["id"], "chronic_transient_bounce", None,
                f"{d['name']}: {len(found)} address(es) stuck 'temporarily' bouncing long-term",
                f"These have been failing with a temporary (not permanent) reason for {min_days}+ days, or across "
                f"{min_occurrences}+ separate sends, without ever succeeding or being formally suppressed as "
                f"permanent -- in practice they're dead, just never escalated by Mailgun/SES itself. "
                f"Examples: {examples}{more}. Download the suppressions CSV on this domain's page (now includes "
                f"these) and prune them from Listmonk/Ghost like a permanent bounce, then mark this done -- "
                f"addresses you've genuinely removed won't reappear (only ones still actively bouncing will).",
            )
        else:
            conn.execute(
                """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                   WHERE domain_id=? AND category='chronic_transient_bounce' AND status='open'""",
                (d["id"],),
            )
    conn.commit()
    if verbose:
        print(f"[chronic_bounces] {flagged} domain(s) with chronic transient bounces "
              f"(>= {min_occurrences} sends or {min_days}+ days)")


def full_inbox_summary(conn, domain_id: int, min_occurrences: int, days: int = 90) -> dict:
    """Where this domain's Mailgun full inboxes stand, for the "what to do"
    story under the Mailgun failure table: how many saved addresses were
    refused once, on a few sends, or on enough sends to count as abandoned
    (_mailgun_repeat_soft), and how many recent full-inbox failures have no
    name at all because Mailgun's ~5-day log expired before
    mailgun_failure_log existed. Counting is per send day, same as
    _mailgun_repeat_soft, so the story and the cleanup list always agree."""
    rows = conn.execute(
        """SELECT f.recipient, COUNT(DISTINCT substr(f.occurred_at, 1, 10)) AS sends
           FROM mailgun_failure_log f
           WHERE f.domain_id = ? AND f.bounce_kind = 'soft'
             AND f.recipient NOT IN (SELECT lower(email) FROM mailgun_suppressions WHERE domain_id = ?)
           GROUP BY f.recipient""",
        (domain_id, domain_id),
    ).fetchall()
    saved_days = {r["d"] for r in conn.execute(
        "SELECT DISTINCT substr(occurred_at, 1, 10) d FROM mailgun_failure_log WHERE domain_id = ? AND bounce_kind = 'soft'",
        (domain_id,))}
    unsaved = conn.execute(
        """SELECT COALESCE(SUM(soft_bounced), 0) n, COUNT(*) sends FROM mailgun_daily_stats
           WHERE domain_id = ? AND soft_bounced > 0 AND day >= date('now', ?)
             AND day NOT IN (SELECT DISTINCT substr(occurred_at, 1, 10) FROM mailgun_failure_log WHERE domain_id = ?)""",
        (domain_id, f"-{days} days", domain_id),
    ).fetchone()
    return {
        "once": sum(1 for r in rows if r["sends"] == 1),
        "repeat": sum(1 for r in rows if 1 < r["sends"] < min_occurrences),
        "abandoned": sum(1 for r in rows if r["sends"] >= min_occurrences),
        "saved_sends": len(saved_days),
        "unsaved": unsaved["n"],
        "unsaved_sends": unsaved["sends"],
        "min_occurrences": min_occurrences,
    }
