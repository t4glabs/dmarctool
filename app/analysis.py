"""
Analysis / recommendation engine.

Run with: python3 -m app.analysis

For each tracked domain this:
  1. Rebuilds policy_history from ingested reports (majority-vote per day, run-length
     encoded, so a single lagging reporter doesn't fake a policy change).
  2. Refreshes known_senders (per-IP totals + a best-effort classification) and flags
     genuinely new source IPs seen in the last `new_sender_window_days`.
  3. Flags known senders with high volume + high failure rate as worth investigating.
  4. Flags domains with no newly-ingested reports in a while (data staleness --
     distinct from DNS drift, which is a later module).
  5. Computes a rolling, volume-aware pass rate and produces a plain-language
     next-suggested-action + reasoning for ramping p/pct, anchored to configurable
     thresholds in the `settings` table.

All "system_suggested" findings are upserted into action_items, keyed on
(domain_id, category, ref_key) among currently-open items, so re-running this
doesn't pile up duplicates -- it just keeps the same item current.

Rolling pass-rate windows are anchored to the latest *ingested* report per domain,
not wall-clock time -- so recommendations reflect data quality, not how recently you
ran the ingester. Staleness (point 7: "have I even ingested recently?") is checked
separately against wall-clock time.
"""

import argparse
import datetime
import ipaddress
import socket
import subprocess
import threading
from collections import Counter
from pathlib import Path

from app.db import get_connection, init_db
from app.labels import classification_label

DEFAULT_SETTINGS = {
    "min_pass_rate": "0.99",           # rolling pass rate required to consider ramping
    "low_pass_rate": "0.95",           # below this, recommend investigating instead of ramping
    "min_days_stable": "14",           # days at current p/pct required before ramping
    "rolling_window_days": "21",       # analysis window, capped by days at current policy
    "min_volume_for_recommendation": "50",  # total msgs in window needed to trust the rate
    "health_score_min_volume": "50",   # below this many msgs/attempts in the 30d window, a component (pass/bounce/complaint rate) is "not enough data" rather than a real score -- otherwise a quiet domain with zero DMARC volume scores as if every message failed, or one stray bounce with no other traffic scores as a 100% bounce rate
    "ramp_steps": "10,25,50,100",      # pct ramp ladder
    "pct_watch_max_days": "120",       # app/pct_watch.py: furthest back to reach for a receiver's most recent failing msgs
    "pct_watch_min_failing": "30",     # app/pct_watch.py: DMARC-failing msgs a receiver must have seen under a partial pct before its behaviour is judged
    "new_sender_window_days": "14",    # a sender first seen within this window is "new"
    "high_volume_fail_threshold": "20",  # msgs in window to flag a failing sender
    "high_fail_rate_threshold": "0.5",   # pass rate below this + high volume => flag
    "stale_days_threshold": "3",        # days since last ingested report => flag staleness
    "blocklist_min_volume": "50",       # total msgs (all-time) needed before an IP is worth a DNSBL check
    "blocklist_recent_days": "30",      # skip IPs not seen sending in this many days
    "blocklist_recheck_hours": "4",     # don't re-query an IP against DNSBL zones more often than this
    "compliance_recheck_hours": "24",   # PTR/SPF/DKIM change far less often than blocklist status
    "spf_lookup_warn_threshold": "8",   # warn before hitting SPF's hard 10-DNS-lookup limit (RFC 7208)
    "dkim_min_bits": "1024",            # Gmail's hard minimum RSA DKIM key length (2048 recommended)
    "dkim_alignment_min_volume": "20",  # total msgs in the window needed to trust the DKIM-alignment rate -- lower than most volume floors since this is a pure DB query, not an external lookup, so there's no cost to checking even a modest-volume domain
    "dkim_alignment_window_days": "30", # lookback window for the DKIM-alignment rate
    "dkim_alignment_min_rate": "0.5",   # below this fraction of mail having DKIM actually align (not just SPF), flag it -- DMARC only needs one of the two, so a domain can look perfectly healthy while having zero DKIM redundancy
    "mailgun_recheck_hours": "6",        # don't re-poll the Mailgun API more often than this
    "mailgun_stats_window_days": "30",   # lookback window for Mailgun delivered/bounced/complained stats
    "mailgun_events_window_days": "7",   # lookback window for the per-sender-identity breakdown (event-log pull, kept shorter than the stats window since it's heavier per domain)
    "mailgun_bounce_rate_warn": "0.05",  # bounce rate (of accepted) that triggers a flag
    "mailgun_complaint_rate_warn": "0.001",  # complaint rate (of accepted) that triggers a flag
    "mailgun_min_volume_for_rate": "50",  # don't flag a bounce/complaint RATE until this many were accepted -- 1 bounce out of 11 is 9% but meaningless noise
    "mailgun_throttle_lookback_days": "14",  # how long a provider slowing a Mailgun domain down (e.g. Gmail 4.7.28) stays an open action item -- longer than Mailgun's ~5-day log so a monthly newsletter's item doesn't vanish unseen
    # SES drain: a single background run should fully EMPTY the queue, not clear
    # a fixed slice and leave a residue -- the laptop sleeps, so if each run only
    # drained 3000 the backlog grew faster than it cleared. The time budget is
    # the real limiter (the background sweep has no HTTP timeout); the message
    # cap is just a safety ceiling.
    "postmaster_recheck_hours": "24",     # Postmaster Tools data itself lags/aggregates daily
    "postmaster_stats_window_days": "30", # lookback window for the SPAM_RATE / delivery-error metrics
    "postmaster_missing_min_volume": "50",   # don't flag a domain as missing from Postmaster until Gmail's reported at least this much volume for it -- a domain barely touching Gmail isn't worth registering
    "postmaster_missing_recent_days": "30",  # how far back to look for that Gmail-reported volume
    "chronic_transient_min_occurrences": "3",  # SES + Mailgun full inboxes: flag an address once it's failed this many separate sends without ever succeeding
    "chronic_transient_min_days": "90",        # flag a "transient" bounce address once it's been failing this many days straight without ever succeeding
    "email_verifier_from_address": "",   # MAIL FROM used for the SMTP probe -- must be set to a real domain you control before the verifier will run at all
    "email_verifier_helo_name": "",       # HELO/EHLO hostname used for the SMTP probe -- a real-looking hostname, doesn't need to resolve
    "email_verifier_timeout_seconds": "10",   # per-command SMTP timeout
    "email_verifier_max_workers": "3",         # how many addresses to probe at once during a CSV batch -- kept modest since a burst of connections can trigger real ISP/receiver throttling (confirmed live 2026-09-18), not just look like abuse to one provider
    "email_verifier_cache_hours": "168",       # don't re-probe an address checked within this many hours (default 7 days)
    "email_verifier_max_batch_rows": "2000",   # refuse a CSV/list upload bigger than this outright -- a safety ceiling against an accidental huge upload (e.g. a teammate with dashboard access not realizing the implications), not a hard technical limit; raise it deliberately in Settings if a bigger real run is actually intended
    "ses_stats_window_days": "30",        # lookback window for SES bounce/complaint rate (from our own accumulated counts)
    "ses_bounce_rate_watch": "0.02",       # bounce rate (of delivered) that triggers an early "watch" flag
    "ses_bounce_rate_warn": "0.05",       # bounce rate (of delivered) that triggers a flag
    "ses_complaint_rate_watch": "0.0008", # complaint rate (of delivered) that triggers an early "watch" flag
    "ses_complaint_rate_warn": "0.001",   # complaint rate (of delivered) that triggers a flag
    "ses_max_messages_per_run": "200000",  # absolute safety ceiling on one drain; the time budget below is what normally stops it
    "ses_drain_seconds": "600",            # how long a background SES event drain may run (a pure message cap couldn't keep up with real campaign volume); the background sweep has no HTTP timeout, so a big backlog empties in one pass
    "ses_drain_seconds_interactive": "15", # much shorter budget for the "Refresh now" button, which a person is waiting on
    "ses_backlog_warn": "2000",            # queued events above this raise an action item, since it makes displayed numbers partial
    "ses_account_recheck_hours": "24",    # don't re-poll SES account health/identity verification more often than this
    "newsletter_inactive_campaigns": "9",  # campaigns received with zero opens across all of them => flagged inactive
    "mailgun_newsletter_window_days": "30",   # how far back to look for Mailgun/Ghost newsletter sends
    "mailgun_newsletter_min_recipients": "20",  # fallback newsletter test for untagged bulk sends (Ghost's own tags are the primary signal)
    "campaign_click_benchmark": "0.033",   # click rate a newsletter is graded against (nonprofit-sector median)
    "campaign_open_benchmark": "0.286",    # open rate a newsletter is graded against (nonprofit-sector median)
    "volume_spike_recent_days": "3",       # "recent" window averaged for the spike comparison
    "volume_spike_baseline_days": "7",     # "before" window averaged as the baseline
    "volume_spike_min_baseline_avg": "10", # baseline must average at least this many msgs/day to count
    "volume_spike_multiplier": "2.0",      # recent avg must be at least this many times the baseline to flag
    "safe_browsing_recheck_hours": "24",   # Safe Browsing status doesn't change fast; daily is plenty
    "domain_expiry_recheck_hours": "24",   # registration expiry dates change at most once a year; daily is plenty
    "lookalike_enabled": "1",              # watch for domains registered to look like yours
    "lookalike_recheck_hours": "168",      # weekly -- ~530 DNS lookups per pass, no need to run it often
    "domain_expiry_warn_days": "60",       # flag + include in the email report once expiry is this close -- 2 months, not 1: reports go out roughly monthly, so a 1-month warning risks the last warning before expiry landing on a missed/delayed cycle
    # Master switch for actually SENDING the plain-language owner reports.
    # Off by default and deliberately separate from each domain's own
    # `enabled` flag: those say "this org has opted in", this says "we're
    # ready for real mail to leave the building". Sending to a third party is
    # a different class of action from every other check here, so it needs an
    # explicit, deliberate yes rather than defaulting on the moment the
    # scheduler is fixed.
    "report_emails_enabled": "0",
    "access_log_retention_days": "90",     # how long to keep who-accessed-what history before pruning it
    "report_sender_name": "Domain Health",           # display name for the domain-health email's From header
    "report_subject_template": "Your {domain} domain health update from aikyam",  # {domain} substituted at send time
    "report_signoff_name": "The aikyam Team",         # sign-off name at the bottom of the domain-health email
    "report_reply_to": "jinso@aikyamfellows.org",     # where replies go, since the From address isn't a monitored inbox
    # A separate, temporary override from report_emails_enabled above --
    # that flag is the user's own standing "ready for real mail" intent,
    # this one is a short-lived guard against the scheduled job's own
    # restart behavior (next_run_time = 1 minute after every service
    # restart, see web.py) sending real reports purely because active
    # development happened to restart the service while a domain was due.
    # Toggle via `python -m app.actions pause-sends` / `resume-sends`.
    # Never flips report_emails_enabled itself, so the user's real setting
    # is untouched and this never needs remembering to turn back off by
    # anyone relying on normal scheduled behavior.
    "dev_pause_scheduled_sends": "0",
}


def ensure_default_settings(conn) -> dict:
    for key, value in DEFAULT_SETTINGS.items():
        conn.execute(
            "INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", (key, value)
        )
    conn.commit()
    rows = conn.execute("SELECT key, value FROM settings").fetchall()
    return {row["key"]: row["value"] for row in rows}


def epoch_day(ts: int) -> int:
    return ts // 86400


def day_to_date(day: int) -> datetime.date:
    return datetime.date(1970, 1, 1) + datetime.timedelta(days=day)


def all_domains(conn):
    # Pinned domains first (for the Overview grid), alphabetical within each
    # group -- harmless for every other caller here, which just iterates
    # every domain regardless of order (background checks, etc).
    return conn.execute("SELECT id, name, pinned FROM domains ORDER BY pinned DESC, name").fetchall()


# ---------------------------------------------------------------------------
# 1. Policy history
# ---------------------------------------------------------------------------

def derive_policy_history(conn, domain_id: int) -> None:
    rows = conn.execute(
        """SELECT date_begin, date_end, policy_p, policy_sp, policy_pct, policy_adkim, policy_aspf
           FROM reports WHERE domain_id = ? ORDER BY date_begin""",
        (domain_id,),
    ).fetchall()
    if not rows:
        return

    by_day = {}
    for r in rows:
        day = epoch_day(r["date_begin"])
        by_day.setdefault(day, []).append(r)

    daily_key = {}
    daily_row = {}
    for day, day_rows in by_day.items():
        counts = Counter((r["policy_p"], r["policy_pct"]) for r in day_rows)
        winning_key = counts.most_common(1)[0][0]
        daily_key[day] = winning_key
        # keep a representative full row (sp/adkim/aspf) matching the winning key
        daily_row[day] = next(r for r in day_rows if (r["policy_p"], r["policy_pct"]) == winning_key)

    days_sorted = sorted(daily_key)
    runs = []
    for day in days_sorted:
        key = daily_key[day]
        row = daily_row[day]
        if runs and runs[-1]["key"] == key:
            runs[-1]["last_day"] = day
            runs[-1]["observed_to"] = max(runs[-1]["observed_to"], row["date_end"])
        else:
            runs.append({
                "key": key, "first_day": day, "last_day": day,
                "p": row["policy_p"], "pct": row["policy_pct"],
                "sp": row["policy_sp"], "adkim": row["policy_adkim"], "aspf": row["policy_aspf"],
                "observed_from": row["date_begin"], "observed_to": row["date_end"],
            })

    conn.execute("DELETE FROM policy_history WHERE domain_id = ? AND source = 'report'", (domain_id,))
    for run in runs:
        conn.execute(
            """INSERT INTO policy_history (domain_id, p, sp, pct, adkim, aspf, observed_from, observed_to, source)
               VALUES (?,?,?,?,?,?,?,?, 'report')""",
            (domain_id, run["p"], run["sp"], run["pct"], run["adkim"], run["aspf"],
             run["observed_from"], run["observed_to"]),
        )
    conn.commit()


def current_policy_run(conn, domain_id: int):
    """Latest policy_history run for this domain (source='report'), or None."""
    return conn.execute(
        """SELECT * FROM policy_history WHERE domain_id = ? AND source = 'report'
           ORDER BY observed_to DESC LIMIT 1""",
        (domain_id,),
    ).fetchone()


# ---------------------------------------------------------------------------
# 2/3. Known senders + new/failing sender flags
# ---------------------------------------------------------------------------

def _valid_ip(ip: str) -> bool:
    """Whether `ip` is a real IPv4/IPv6 address. Gate for the lookup helpers
    below: `ip` reaches them from a URL path (/source/<ip>), and passing an
    unvalidated value straight to the `whois` command is argument injection
    (e.g. a leading '-' read as a flag). Not shell injection -- calls use list
    args, no shell -- but a real address is the only thing these should ever
    look up."""
    try:
        ipaddress.ip_address((ip or "").strip())
        return True
    except ValueError:
        return False


def _reverse_dns(ip: str, timeout: float = 1.5):
    """socket.gethostbyaddr() calls libc's gethostbyaddr(3) directly, which
    ignores socket.setdefaulttimeout() entirely on macOS -- there's no
    PySocketSockObject involved, so nothing enforces a deadline. Against an
    unresponsive/blackholed nameserver this can block for hours with no way
    to interrupt it, and it runs inline in the main sweep thread. Run it in a
    throwaway thread and give up (leaving the thread to die on its own) if it
    doesn't return in time, instead of trusting a timeout that doesn't apply."""
    if not _valid_ip(ip):
        return None
    result = {}

    def _lookup():
        try:
            result["host"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    t.join(timeout)
    return result.get("host")


def _suggest_classification(conn, domain_id: int, domain_name: str, source_ip: str) -> str:
    """The mails.<domain> bulk-sending convention is used by more ESPs than
    just Amazon SES -- Mailgun, Google Workspace, and others all show up
    under it in practice -- so this checks reverse DNS to tell them apart
    instead of assuming SES for every match (a real mislabeling bug found
    when a domain owner asked why there was no "Mailgun" option at all:
    Mailgun/Google/Outlook senders were all being auto-labeled "ses_newsletter").
    Falls back to unclassified rather than guessing wrong when PTR doesn't
    clearly confirm a known provider."""
    row = conn.execute(
        """SELECT DISTINCT ar.domain FROM record_auth_results ar
           JOIN report_records rr ON rr.id = ar.record_id
           JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND rr.source_ip = ? AND ar.domain IS NOT NULL""",
        (domain_id, source_ip),
    ).fetchall()
    auth_domains = {r["domain"] for r in row}
    if f"mails.{domain_name}" in auth_domains:
        provider = _guess_provider(_reverse_dns(source_ip))
        if provider == "Mailgun":
            return "mailgun"
        if provider == "Amazon SES":
            return "ses_newsletter"
        if provider == "Google Workspace / Gmail":
            return "workspace"
        return "unclassified"
    if domain_name in auth_domains:
        return "primary_domain"
    return "unclassified"


def _passing_auth_domains(conn, domain_id: int, source_ip: str) -> dict:
    """{domain: {mechanisms}} for every SPF/DKIM domain that actually PASSED
    for this sender's messages, per the DMARC report's own recorded auth
    results -- the shared core behind both guess_sender_identity (per-sender
    detail text) and detect_borrowed_sending_identity (cross-sender pattern)."""
    rows = conn.execute(
        """SELECT rar.mechanism, rar.domain, COUNT(*) as n
           FROM record_auth_results rar
           JOIN report_records rr ON rr.id = rar.record_id
           JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND rr.source_ip = ? AND rar.domain IS NOT NULL AND rar.result = 'pass'
           GROUP BY rar.mechanism, rar.domain
           ORDER BY n DESC""",
        (domain_id, source_ip),
    ).fetchall()
    by_domain = {}
    for r in rows:
        by_domain.setdefault(r["domain"], set()).add(r["mechanism"])
    return by_domain


def _is_own_domain(candidate: str, domain_name: str) -> bool:
    """Whether a signature domain counts as this domain's own -- the domain
    itself, or a subdomain of it. Same logic as source_classification.py's
    _is_own(), duplicated rather than cross-imported since that function is
    private to its own module and the two modules otherwise have no
    dependency on each other."""
    c = (candidate or "").strip().lower().rstrip(".")
    own = domain_name.strip().lower().rstrip(".")
    return bool(c) and (c == own or c.endswith("." + own) or own.endswith("." + c))


def _identity_message_share(conn, domain_id: int, source_ip: str, auth_domain: str) -> float:
    """What fraction of this source's mail for this domain actually carries a
    valid signature for `auth_domain`.

    detect_borrowed_sending_identity claims the mail "persistently"
    authenticates as another domain, but nothing measured that -- any single
    passing signature anywhere in the source's history was enough. The high
    volume and multi-day gates hid it; once low-volume evidence paths were
    added it surfaced immediately, flagging a Microsoft relay as borrowing
    adityabirla.com's identity on the strength of 1 message out of 5.

    EXISTS rather than a join: a record carries a separate auth-result row per
    mechanism, so joining counts a message twice when both SPF and DKIM pass
    for the same domain -- which reported every genuine case as 200%."""
    total = conn.execute(
        "SELECT total_msgs FROM known_senders WHERE domain_id=? AND source_ip=?",
        (domain_id, source_ip),
    ).fetchone()
    if not total or not total["total_msgs"]:
        return 0.0
    matched = conn.execute(
        """SELECT SUM(rr.count) AS n
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND rr.source_ip = ? AND EXISTS (
             SELECT 1 FROM record_auth_results ar
             WHERE ar.record_id = rr.id AND ar.result = 'pass'
               AND LOWER(TRIM(ar.domain)) = LOWER(?))""",
        (domain_id, source_ip, auth_domain),
    ).fetchone()
    return (matched["n"] or 0) / total["total_msgs"]


def _cross_domain_labels(conn, source_ip: str, exclude_domain_id: int):
    """Other tracked domains where this exact IP is already manually
    classified -- the strongest possible identification signal (you already
    told DMARCTool what this is, just for a different domain), and pure SQL
    with no network calls, so it's safe to run on every page load, not just
    in the background analysis job."""
    return conn.execute(
        """SELECT DISTINCT d.name, ks.classification FROM known_senders ks
           JOIN domains d ON d.id = ks.domain_id
           WHERE ks.source_ip = ? AND ks.domain_id != ? AND ks.classification != 'unclassified'""",
        (source_ip, exclude_domain_id),
    ).fetchall()


# Recognizable reverse-DNS patterns for common sending providers -- short and
# curated (same rationale as content_scoring.py's phrase list) rather than an
# exhaustive registry, just enough to turn a cryptic PTR hostname like
# "v512.v5f06b487.use4.send.mailgun.net" into a plain "Mailgun".
_ESP_PTR_PATTERNS = (
    ("mailgun.", "Mailgun"),
    ("sendgrid.", "SendGrid"),
    ("amazonses.com", "Amazon SES"),
    ("google.com", "Google Workspace / Gmail"),
    ("googlemail.com", "Google Workspace / Gmail"),
    ("outlook.com", "Microsoft 365 / Outlook"),
    ("zoho.", "Zoho Mail"),
    ("mandrillapp.com", "Mandrill (Mailchimp Transactional)"),
    ("mailchimp.com", "Mailchimp"),
    ("sparkpostmail.com", "SparkPost"),
    ("mtasv.net", "SparkPost"),
    ("postmarkapp.com", "Postmark"),
    ("sendinblue.com", "Brevo (Sendinblue)"),
    ("mailchannels.net", "MailChannels"),
    # Added 2026-10-03 (competitor-gap research): common among small-org/
    # nonprofit marketing stacks, same real gap dmarcian's own marketing
    # flags ("resolves raw IPs to real services like Salesforce or
    # Klaviyo"). Each hostname verified against a real, independent source
    # before adding -- not guessed -- since a wrong pattern here just
    # silently never matches, with no error to catch it.
    ("klaviyomail.com", "Klaviyo"),
    ("ccsend.com", "Constant Contact"),
    ("exacttarget.com", "Salesforce Marketing Cloud"),
    ("hubspotemail.net", "HubSpot"),
    ("cmail", "Campaign Monitor"),
    ("activehosted.com", "ActiveCampaign"),
)


def _guess_provider(ptr: str):
    if not ptr:
        return None
    lowered = ptr.lower()
    for pattern, name in _ESP_PTR_PATTERNS:
        if pattern in lowered:
            return name
    return None


# Deliberately separate from _ESP_PTR_PATTERNS above: an ESP match there is
# usually reassuring ("oh, that's just Mailgun"); a match here means mail is
# going out directly from raw cloud compute, not through any recognized mail
# service -- a real app/script sending mail itself, which is exactly the shape
# a forgotten SPF/DKIM entry (or, less often, a forger) takes. Built from a
# real case: catsofkochi.com's and captains.ngo's failing one-off senders both
# resolved to *.bc.googleusercontent.com (Google Cloud generic compute), which
# turned out to be a teammate's Better Auth integration never added to SPF.
_CLOUD_COMPUTE_PTR_PATTERNS = (
    ("bc.googleusercontent.com", "Google Cloud (generic compute)"),
    ("compute.amazonaws.com", "AWS EC2 (generic compute)"),
    ("compute-1.amazonaws.com", "AWS EC2 (generic compute)"),
    ("cloudapp.azure.com", "Azure (generic compute)"),
    ("digitalocean.com", "DigitalOcean (generic compute)"),
    ("linode.com", "Linode (generic compute)"),
    ("hetzner.com", "Hetzner (generic compute)"),
    ("ovh.net", "OVH (generic compute)"),
    ("vultr.com", "Vultr (generic compute)"),
)


def _guess_cloud_host(ptr: str):
    if not ptr:
        return None
    lowered = ptr.lower()
    for pattern, name in _CLOUD_COMPUTE_PTR_PATTERNS:
        if pattern in lowered:
            return name
    return None


# A third, distinct category from the two above: these are RECIPIENT-side
# email security gateways (Check Point Harmony/Avanan, Mimecast, Proofpoint,
# Cisco Secure Email, Barracuda). You don't have to use any of these yourself
# for one to show up failing in your own DMARC reports -- a recipient's own
# organization routes YOUR mail through their scanner before final delivery,
# which re-injects the message from a different IP and can break SPF/DKIM
# along the way, even though DMARC already passed at the real point of
# delivery. This is the single most common "scary-looking but actually
# benign" DMARC failure pattern and has nothing to do with your own sending
# setup -- never add these to your SPF record, they aren't your
# infrastructure. Every hostname below independently confirmed (not
# guessed): cloud-sec-av.com from a real user-found case (Check Point
# Harmony), the rest cross-checked against independent technical sources
# before shipping, same discipline as _ESP_PTR_PATTERNS.
_SECURITY_GATEWAY_PTR_PATTERNS = (
    ("cloud-sec-av.com", "Check Point Harmony Email Security (Avanan)"),
    ("mimecast.com", "Mimecast"),
    ("pphosted.com", "Proofpoint"),
    ("ppe-hosted.com", "Proofpoint"),
    ("iphmx.com", "Cisco Secure Email (IronPort)"),
    ("barracudanetworks.com", "Barracuda Email Security Gateway"),
    ("perception-point.io", "Perception Point"),  # seen live 2026-11-11: nat.perception-point.io (54.227.64.76)
    ("inkyphishfence.com", "INKY"),  # seen live 2026-11-11: ipw-outbound.inkyphishfence.com (6 AWS IPs)
)


def _guess_security_gateway(ptr: str):
    if not ptr:
        return None
    lowered = ptr.lower()
    for pattern, name in _SECURITY_GATEWAY_PTR_PATTERNS:
        if pattern in lowered:
            return name
    return None


_WHOIS_ORG_FIELDS = ("orgname:", "organization:", "org-name:", "descr:", "netname:")
_WHOIS_COUNTRY_FIELDS = ("country:", "country-code:")


def _whois_lookup(ip: str, timeout: float = 4.0):
    """(org, country) for an IP via the `whois` CLI (already present on macOS,
    same "shell out to a standard tool" pattern as dig elsewhere) -- a fallback
    identification signal for when reverse DNS doesn't match a known ESP
    pattern, e.g. a generic cloud-VM hostname that says nothing about the app
    running there, plus the registry country code shown next to caught-
    impersonation examples. WHOIS output format varies a lot by registry
    (ARIN/RIPE/APNIC/etc), so this only tries a handful of common field names
    rather than fully parsing it -- same "good enough, not exhaustive" tradeoff
    as the PTR pattern list above. Slow and sometimes rate-limited by upstream
    registries -- background-job use only, never from a live page render (see
    guess_sender_identity's skip_lookup). Returns (None, None) on failure."""
    if not _valid_ip(ip):
        return None, None
    try:
        out = subprocess.run(["whois", ip], capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return None, None
    if out.returncode != 0:
        return None, None
    lines = [line.strip() for line in out.stdout.splitlines()]

    def _first(fields):
        # Check by field *priority*, not document order -- a field like NetName
        # (a short internal registry code, e.g. "GOOGL-46") often appears
        # earlier in the raw text than the human-readable OrgName, so scanning
        # line-by-line and stopping at the first match of any field would pick
        # the less useful one.
        for field in fields:
            for line in lines:
                if line.lower().startswith(field):
                    value = line.split(":", 1)[1].strip()
                    if value and value.upper() not in ("NA", "N/A", ""):
                        return value
        return None

    org = _first(_WHOIS_ORG_FIELDS)
    country = _first(_WHOIS_COUNTRY_FIELDS)
    return org, (country.upper()[:2] if country else None)


def _whois_org(ip: str, timeout: float = 4.0):
    """Just the org owner -- back-compat wrapper over _whois_lookup for callers
    that don't need the country."""
    return _whois_lookup(ip, timeout)[0]


WHOIS_CACHE_RECHECK_HOURS = 24 * 30  # IP network ownership rarely changes; avoid re-hitting rate-limited registries


def cached_whois_org(conn, ip: str, allow_live: bool):
    """Read-through cache in front of _whois_org() so the slow/rate-limited
    network call only ever happens once per IP per recheck window, and a live
    page render (allow_live=False) can still show whatever a background job
    already discovered instead of nothing. A cached row with org=NULL means
    "checked, found nothing" -- distinct from "never checked" -- so a dead-end
    IP isn't re-queried every single background cycle either."""
    row = conn.execute("SELECT org, checked_at FROM ip_whois_cache WHERE source_ip=?", (ip,)).fetchone()
    if row:
        checked_at = datetime.datetime.strptime(row["checked_at"], "%Y-%m-%d %H:%M:%S")
        fresh = datetime.datetime.utcnow() - checked_at < datetime.timedelta(hours=WHOIS_CACHE_RECHECK_HOURS)
        if fresh or not allow_live:
            return row["org"]
    if not allow_live:
        return None
    org, country = _whois_lookup(ip)
    conn.execute(
        """INSERT INTO ip_whois_cache (source_ip, org, country, checked_at) VALUES (?, ?, ?, datetime('now'))
           ON CONFLICT(source_ip) DO UPDATE SET org=excluded.org, country=excluded.country, checked_at=excluded.checked_at""",
        (ip, org, country),
    )
    conn.commit()
    return org


def ip_label_map(conn) -> dict:
    """{source_ip: label} for every operator-assigned sender label -- read once
    and looked up per row when rendering the senders table, so one query covers
    the whole page."""
    return {row["source_ip"]: row["label"] for row in conn.execute("SELECT source_ip, label FROM ip_labels")}


def get_ip_label(conn, ip: str):
    row = conn.execute("SELECT label FROM ip_labels WHERE source_ip=?", (ip,)).fetchone()
    return row["label"] if row else None


def set_ip_label(conn, ip: str, label: str) -> None:
    """Set, or clear (empty/blank label), the friendly label for a sending IP.
    Display-only -- see the ip_labels table comment."""
    label = (label or "").strip()
    if label:
        conn.execute(
            """INSERT INTO ip_labels (source_ip, label) VALUES (?, ?)
               ON CONFLICT(source_ip) DO UPDATE SET label=excluded.label""",
            (ip, label),
        )
    else:
        conn.execute("DELETE FROM ip_labels WHERE source_ip=?", (ip,))
    conn.commit()


def cached_whois_country(conn, ip: str):
    """Registry country code for an IP from the WHOIS cache, or None. Read-only
    (never a live lookup) -- safe to call from a page render; a background pass
    populates the cache via cached_whois_org(allow_live=True)."""
    row = conn.execute("SELECT country FROM ip_whois_cache WHERE source_ip=?", (ip,)).fetchone()
    return row["country"] if row else None


# Consumer/residential/mobile ISPs never legitimately run bulk email
# infrastructure for a small nonprofit's newsletter -- an IP registered to one
# of these is a strong, plain signal that a low-volume sender using it is a
# spoofer, not "possibly your own setup". Deliberately not exhaustive (same
# "good enough, not exhaustive" tradeoff as _ESP_PTR_PATTERNS above) -- covers
# the major national telecoms most likely to show up in real spoofing
# attempts, plus generic residential-ISP naming patterns.
_CONSUMER_ISP_KEYWORDS = (
    "CHINANET", "CHINA MOBILE", "CHINA UNICOM", "CHINA TELECOM", "KOREA TELECOM", "PLDT",
    "COMCAST", "AT&T", "VERIZON", "CHARTER COMMUNICATIONS", "COX COMMUNICATIONS",
    "BSNL", "AIRTEL", "RELIANCE JIO", "VODAFONE", "DEUTSCHE TELEKOM", "TELEFONICA",
    "TELKOM", "TELSTRA", "BROADBAND", "RESIDENTIAL", "DSL", "CABLE", "BSKYB", "VIRGIN MEDIA",
)

# Major cloud/hosting providers CAN legitimately run a customer's real mail-
# sending app -- these get a softer "worth checking" verdict rather than the
# confident "not yours" one above, since a genuine service you use might run
# on one of these.
_CLOUD_HOSTING_KEYWORDS = (
    "AMAZON", "AWS", "GOOGLE", "MICROSOFT", "AZURE", "DIGITALOCEAN", "HETZNER", "OVH",
    "LINODE", "VULTR", "ALIBABA", "TENCENT", "ORACLE", "CLOUDFLARE", "FASTLY", "RACKSPACE",
)


def _classify_whois_org(org: str) -> str:
    """"consumer_isp" | "cloud_hosting" | "unknown" -- the distinction that
    decides whether an unrecognized IP gets a confident "not your
    infrastructure" verdict or a hedged "worth checking" one."""
    if not org:
        return "unknown"
    upper = org.upper()
    if any(kw in upper for kw in _CONSUMER_ISP_KEYWORDS):
        return "consumer_isp"
    if any(kw in upper for kw in _CLOUD_HOSTING_KEYWORDS):
        return "cloud_hosting"
    return "unknown"


def _altered_own_verdict(domain_name: str, ev: dict) -> dict:
    """guess_sender_identity()'s answer for altered_own_evidence() -- every
    sentence is one of the evidence facts, so nothing here is a guess the
    evidence doesn't back. Hedged ("Probably") when it isn't `certain`."""
    selector = ev["keys"][0][1]
    bounce = f" and your own bounce address ({', '.join(ev['bounce_domains'])})" if ev["bounce_domains"] else ""
    facts = [f"It carries your own signature (key {selector[:10]}..., the same key {ev['key_passes']:,} of your "
             f"normal messages pass with){bounce}, but the signature arrived broken."]
    if ev["recipients"]:
        names = ", ".join(d for d, _ in ev["recipients"][:3])
        more = f" and {len(ev['recipients']) - 3} more" if len(ev["recipients"]) > 3 else ""
        facts.append(f"The receiving server's reports say it was going to {names}{more}.")
    if ev["own_sends"]:
        people = len(ev["own_sends"])
        sends = sum(o["sends"] for o in ev["own_sends"])
        facts.append(f"Your own sending log has {sends} email{'s' if sends != 1 else ''} to "
                     f"{f'{people} people there' if people > 1 else ev['own_sends'][0]['email']}.")
    if ev["gateway"]:
        facts.append(f"Its reverse-DNS name ({ev['ptr']}) is {ev['gateway']}, an email-security service that "
                     f"checks the recipient's incoming mail, changes it, and passes it on from its own server.")
    hit = ev["blocked"] + ev["quarantined"]
    if hit:
        blocked = ev["blocked"] >= ev["quarantined"]
        facts.append(f"Your DMARC policy then made the receiver {'block' if blocked else 'spam-folder'} "
                     f"{hit} of {ev['broken']}, so {'those' if hit > 1 else 'it'} most likely "
                     + ("never reached the person it was for." if blocked else "landed in spam."))
    if ev["certain"]:
        action = ("Nothing to change in your own settings, and not a spoofer. "
                  + ("If that reader matters, tell them their email security is blocking your mail; "
                     "the fix is on their side." if hit else "Nothing was lost here."))
    else:
        action = ("Nothing to change in your own settings either way: if it is your mail, the fix is on the "
                  "recipient's side, and if it is an altered copy, DMARC already stops it.")
    who = f"{ev['gateway']}" if ev["gateway"] else "the recipient's mail system"
    head = (f"Your own mail, changed on the way by {who}" if ev["certain"]
            else "Probably your own mail, changed on the way")
    return {
        "verdict": "legitimate",
        "icon": "✅",
        "headline": head,
        "summary": " ".join(facts),
        "action": action,
        "facts": facts,
        "altered_own": True,
    }


_PROVIDER_NAMES = {"mailgun.org": "Mailgun", "eu.mailgun.org": "Mailgun", "amazonses.com": "Amazon SES",
                   "sendgrid.net": "SendGrid"}


def own_key_failing_verdict(ev: dict, ptr: str = None) -> dict:
    """guess_sender_identity()'s answer for source_classification's
    own_key_failing: our provider sent it, its signature passed, ours failed --
    so the fix is our DKIM record, and the DNS status from our own DKIM check
    says whether it's still broken."""
    provider = ("Resend" if ev["selector"] == "resend"
                else _PROVIDER_NAMES.get(ev["provider_domain"] or "", "your email provider"))
    day = lambda e: datetime.datetime.utcfromtimestamp(e).strftime("%-d %b")
    first, last = day(ev["first_seen"]), day(ev["last_seen"])
    when = f"on {first}" if first == last else f"between {first} and {last}"
    facts = [
        f"It's {provider}'s server{f' ({ptr})' if ptr else ''} sending your mail, and the provider's own signature "
        f"({ev['provider_domain']}) passed on the same messages, so nothing changed them on the way.",
        f"Your signature ({ev['record']}) failed on {ev['failed']} of them {when}"
        + (f"; receivers sent {ev['acted']} to spam or blocked them." if ev["acted"] else "."),
    ]
    if ev["dns_status"] == "missing":
        facts.append("That DKIM record is missing from your DNS right now, which explains it.")
        action = f"Add {ev['record']} back to your DNS, copied exactly from your {provider} dashboard."
    elif ev["dns_status"] == "ok":
        facts.append("That record is in your DNS now, so this may already be fixed.")
        action = (f"Nothing more if no new failures appear. If they do, the published {ev['record']} doesn't match "
                  f"the key {provider} signs with: copy it again from the {provider} dashboard.")
    else:
        action = f"Check that {ev['record']} is published in your DNS exactly as your {provider} dashboard shows."
    return {"verdict": "maybe", "icon": "🔑", "headline": "Your own mail, failing your own signature",
            "summary": " ".join(facts), "action": action, "facts": facts, "own_key_failing": True}


def guess_sender_identity(conn, domain_id: int, domain_name: str, source_ip: str,
                           ptr: str = None, skip_lookup: bool = False) -> dict:
    """Best-effort, plain-language guess at what an unrecognized sending IP
    actually is, combining every signal DMARCTool already has -- ranked by
    how trustworthy each one actually is, not just what's available:
      0. Whether a human already manually flagged this exact IP as
         "suspicious" while reviewing a different domain -- checked before
         everything else below, since a deliberate human judgment call
         outranks even cryptographic authentication.
      1. Whether it carries a valid signature for THIS domain itself on at
         least some of its messages -- the strongest possible reassurance:
         cryptographic proof this really is (or was) this domain's own mail,
         not a guess about intent. Previously missing entirely: the auth-
         domains check below explicitly excluded the domain's own name, so a
         source that authenticates as yourself sometimes but not always (a
         forwarder, mailing list, or recipient-side security scanner that
         altered the message in transit) fell all the way through to the
         much weaker cross-domain-pool hedge, producing a vague "possibly
         related" verdict for something source_classification.py's
         classify_sources() had already confidently identified as
         "forwarded" from the same evidence. Fixed by checking this first.
      2. Which OTHER domain(s) it authenticates as, from the DMARC report's
         own SPF/DKIM results -- cryptographic proof for this exact message,
         still a strong signal, just not about this domain specifically.
      3. Whether this exact IP is already labeled for a different domain in
         your own portfolio. Weaker than it sounds: ESPs like Mailgun/
         SendGrid commonly run *shared* sending IP pools reused across many
         unrelated customer accounts (no dedicated IP purchased), so the same
         physical IP can legitimately authenticate as completely different,
         unrelated domains for different customers at different times. If
         this disagrees with #2, that disagreement itself is the useful
         finding -- it means "shared pool", not "these domains are related".
      4. The sending provider name, parsed from reverse DNS -- a specific,
         named ESP (Mailgun, SES, etc.) or a recipient-side security gateway
         (Mimecast, Proofpoint, Check Point Harmony, etc. -- see
         _SECURITY_GATEWAY_PTR_PATTERNS, a well-known "scary-looking but
         benign" DMARC failure category that has nothing to do with your own
         sending setup) -- or failing that, the network's registered owner
         via WHOIS (a much vaguer signal: "Google LLC" or "Amazon
         Technologies Inc." just means *some* customer's app is running on
         that cloud, not which one -- worded accordingly below).
    Returns a dict {"verdict", "icon", "headline", "summary", "action"} --
    verdict-first and structured, rather than one dense hedging paragraph, so
    every caller (the Known Senders table's popover, and sender_ip_context()
    for action items) can render a clear "here's the bottom line" followed by
    the reasoning, instead of burying the verdict inside a wall of caveats.
    "verdict" is one of "flagged" | "legitimate" | "maybe" | "not_yours" |
    "unclear" -- callers use it to decide things like whether a generic
    "how to fix this" box still makes sense (it doesn't, for "not_yours"),
    or whether to show an urgent warning instead of a calm one ("flagged").
    Not a certainty --
    a starting point, same spirit as content_scoring.py's heuristics
    elsewhere in this tool. Pass `ptr` if it's already been looked up (e.g.
    cached in ptr_checks, or from a _reverse_dns() call the caller already
    made) to avoid a redundant lookup. If `ptr` is None and this is being
    called from a live web request (not the background analysis job), pass
    skip_lookup=True -- _reverse_dns() and a fresh WHOIS lookup are both
    blocking network calls (the latter can take several seconds and is
    sometimes rate-limited), which have no business running synchronously
    inside a page render. With skip_lookup=True, the WHOIS step still reads
    from ip_whois_cache if a background job already looked this IP up -- it
    just won't trigger a new live lookup."""
    if ptr is None and not skip_lookup:
        ptr = _reverse_dns(source_ip)
    provider = _guess_provider(ptr)
    gateway = _guess_security_gateway(ptr)
    passing = _passing_auth_domains(conn, domain_id, source_ip)
    self_signed = any(_is_own_domain(d, domain_name) for d in passing)
    auth_domains = {
        d for d in passing
        if d != domain_name and d not in _ESP_DEFAULT_AUTH_DOMAINS
    }
    cross_domain = _cross_domain_labels(conn, source_ip, domain_id)
    cross_domain_names = {row["name"] for row in cross_domain}

    # A human already reviewed this exact IP and flagged it as suspicious
    # while looking at a different domain -- that's a stronger signal than
    # cryptographic authentication, which only proves *who* technically sent
    # a message, not whether they're trustworthy. Checked first, ahead of
    # every other signal below, so it can never get softened into "probably
    # just a shared ESP pool."
    flagged_domains = [row["name"] for row in cross_domain if row["classification"] == "suspicious"]
    if flagged_domains:
        return {
            "verdict": "flagged",
            "icon": "🚨",
            "headline": "Flagged as suspicious elsewhere in your portfolio",
            "summary": (f"You've already marked this exact IP as suspicious (spam or spoofing) while reviewing "
                        f"{', '.join(flagged_domains)}. That's a stronger signal than authentication alone -- "
                        f"worth treating this with real caution here too, even if it also authenticates as "
                        f"something else."),
            "action": "Consider marking this sender suspicious here as well, and keep an eye on where else this IP shows up.",
        }

    # Our provider's signature passed but ours failed on the same messages:
    # nothing altered them, our DKIM record is what's broken. Checked ahead of
    # the "altered"/"self-signed" branches below, which would wrongly say there
    # is nothing to fix (news.aikyam.school, Oct 2026: key deleted from DNS).
    from app.source_classification import classify_sources, own_key_failing_evidence
    if classify_sources(conn, domain_id, domain_name).get(source_ip, {}).get("kind") == "own_key_failing":
        ev = own_key_failing_evidence(conn, domain_id, domain_name, source_ip)
        if ev:
            return own_key_failing_verdict(ev, ptr)

    # Failing copies that carry a BROKEN signature made with our real key
    # (and our own bounce address): the mail was ours and something changed it
    # after we sent it. The IP only says who handed it over last. Checked
    # ahead of the self-signed branch below because it can also say who the
    # copies were for and whether they arrived. See
    # source_classification.altered_own_evidence for the facts and why
    # `certain` needs our own send log or a known security service behind it.
    from app.source_classification import altered_own_evidence
    altered = altered_own_evidence(conn, domain_id, domain_name, source_ip, ptr=ptr)
    if altered:
        return _altered_own_verdict(domain_name, altered)

    # This exact source has a cryptographically valid signature for THIS
    # domain on at least some of its messages -- the signature of mail that
    # genuinely started out as yours and got altered enough in transit (by a
    # forwarder, mailing list, or a recipient's own security scanner) to fail
    # DMARC on the way, not someone forging you. Checked ahead of every
    # weaker signal below, matching classify_sources()'s "forwarded" verdict,
    # which is computed from the same evidence.
    if self_signed:
        if gateway:
            return {
                "verdict": "legitimate",
                "icon": "✅",
                "headline": f"Your own mail, rescanned by {gateway}",
                "summary": (f"Its reverse-DNS name identifies it as {gateway}, a recipient-side email security "
                            f"gateway -- some of your recipients route incoming mail through it for scanning "
                            f"before final delivery. It carries a valid signature for {domain_name} on some of "
                            f"its messages, confirming this really is your own mail, just reprocessed on the way "
                            f"in -- not an attack."),
                "action": "No action needed. Never add this to your SPF record -- it isn't your sending infrastructure.",
            }
        failing = conn.execute(
            """SELECT COALESCE(SUM(rr.count), 0) n FROM report_records rr JOIN reports r ON r.id = rr.report_id
               WHERE r.domain_id = ? AND rr.source_ip = ? AND rr.dkim_result != 'pass'
                 AND COALESCE(rr.spf_result, '') != 'pass'""", (domain_id, source_ip)).fetchone()["n"]
        if not failing:
            return {
                "verdict": "legitimate",
                "icon": "✅",
                "headline": "Your own mail, passing",
                "summary": (f"Every message from it carried a valid {domain_name} signature and passed. If it isn't "
                            f"one of your own servers, it's a recipient's mail system passing your mail on intact."),
                "action": "No action needed.",
            }
        return {
            "verdict": "legitimate",
            "icon": "✅",
            "headline": "Your own mail, altered somewhere in transit",
            "summary": (f"It carries a valid signature for {domain_name} on some of its messages but not all -- "
                        f"that is what a relay or forwarder looks like (a mailing list, an auto-forward rule, a "
                        f"spam filter or security scanner that rewrites mail), not someone pretending to be you."),
            "action": "No action needed -- there is nothing to fix at your end for mail that started out as genuinely yours.",
        }

    # No self-signature at all, but the infrastructure is still recognizable
    # as a well-known recipient-side security gateway -- weaker than the
    # self_signed case above (no cryptographic proof this specific mail was
    # ever yours), but still a much more confident, specific answer than the
    # generic cross-domain-pool hedge further down.
    if gateway and not auth_domains:
        return {
            "verdict": "maybe",
            "icon": "✅",
            "headline": f"Likely recipient-side scanning ({gateway})",
            "summary": (f"Its reverse-DNS name identifies it as {gateway}, a recipient-side email security "
                        f"gateway. These commonly show up failing in DMARC reports when a recipient's own "
                        f"organization routes your mail through it before delivery -- it has nothing to do with "
                        f"your own sending setup."),
            "action": "No action needed, and don't add this to your SPF record -- it isn't your infrastructure.",
        }

    if auth_domains and cross_domain_names and not (auth_domains & cross_domain_names):
        cross_labels = "; ".join(f"{row['name']}: {classification_label(row['classification'])}" for row in cross_domain)
        provider_note = f" ({provider})" if provider else ""
        return {
            "verdict": "legitimate",
            "icon": "✅",
            "headline": f"Shared sending IP{provider_note}, not dedicated infrastructure",
            "summary": (f"It authenticates as {', '.join(sorted(auth_domains))} for this domain's own mail, but "
                        f"this exact IP has separately been labeled elsewhere in your portfolio ({cross_labels}). "
                        f"That mismatch usually just means the provider recycles this IP across many unrelated "
                        f"customers, not that the two domains are actually related."),
            "action": "No action needed -- this is normal behavior for a shared-IP email provider like Mailgun or SendGrid.",
        }

    if auth_domains:
        return {
            "verdict": "legitimate",
            "icon": "✅",
            "headline": "Likely legitimate",
            "summary": (f"It authenticates as {', '.join(sorted(auth_domains))}"
                        + (f" ({provider})" if provider else "") + "."),
            "action": (f"No action needed if {', '.join(sorted(auth_domains))} is a domain or service you use -- "
                       f"this is just mail sent under a different identity."),
        }

    if cross_domain_names:
        labels = "; ".join(f"{row['name']}: {classification_label(row['classification'])}" for row in cross_domain)
        return {
            "verdict": "maybe",
            "icon": "❓",
            "headline": "Possibly related to another domain you track",
            "summary": (f"This exact IP is already labeled for another domain you track ({labels}). If that's a "
                        f"shared ESP IP pool (common with Mailgun/SendGrid), that alone doesn't guarantee a real "
                        f"relationship -- it's a weaker signal than an actual authenticating domain, which wasn't "
                        f"found here."),
            "action": "Worth a look if you don't recognize the connection; otherwise no action needed.",
        }

    if provider:
        return {
            "verdict": "maybe",
            "icon": "✅",
            "headline": f"Likely legitimate ({provider})",
            "summary": f"It's sent through {provider}, based on its reverse DNS, but doesn't authenticate as any domain you track.",
            "action": (f"Legitimate if you use {provider} for something; otherwise check {provider}'s own "
                       f"sending/activity logs for a message matching this IP's volume and date range."),
        }

    whois_org = cached_whois_org(conn, source_ip, allow_live=not skip_lookup)
    org_class = _classify_whois_org(whois_org)

    if org_class == "consumer_isp":
        return {
            "verdict": "not_yours",
            "icon": "✅",
            "headline": "Not your infrastructure -- likely a blocked spoofing attempt",
            "summary": (f"It's a home/business internet connection (\"{whois_org}\"), not Mailgun, SES, Google, "
                        f"or any platform you use -- consumer internet providers never run bulk email "
                        f"infrastructure like this."),
            "action": "No action needed. This is DMARC protection working as intended.",
        }

    if org_class == "cloud_hosting":
        return {
            "verdict": "maybe",
            "icon": "❓",
            "headline": "Possibly your infrastructure -- worth checking",
            "summary": (f"It's hosted on {whois_org}, a cloud/hosting provider -- this could be a real app or "
                        f"service you use, or it could be a spoofer renting cloud infrastructure."),
            "action": f"Check whether you (or a service you use) run anything on {whois_org} that could plausibly send mail as this domain.",
        }

    if whois_org:
        return {
            "verdict": "unclear",
            "icon": "❓",
            "headline": "Unclear -- worth a quick look",
            "summary": f"Its network is registered to \"{whois_org}\", which doesn't clearly look like either a residential ISP or a major cloud provider.",
            "action": f"Check whether you (or a service you use) run anything on {whois_org}'s infrastructure that could plausibly send mail as this domain.",
        }

    return {
        "verdict": "unclear",
        "icon": "❓",
        "headline": "Genuinely unfamiliar",
        "summary": "No provider, authenticating domain, or prior labeling was found for this IP.",
        "action": ("If this same IP starts showing up across multiple of your tracked domains without ever "
                   "authenticating as any of them, that's a stronger sign of spoofing than a misconfigured "
                   "integration -- a single one-off is usually low-risk noise."),
    }


def sender_ip_context(conn, domain_id: int, domain_name: str, source_ip: str, category_fact: dict = None) -> dict:
    """Shared by every check module that flags a raw IP in an action item
    (blocklist.py, compliance.py's PTR check) -- a bare IP on its own tells a
    reader nothing about whether it's real sending infrastructure or an
    unrelated one-off spoofing attempt, forcing manual WHOIS/PTR research
    every time. Returns {"verdict", "detail"}: `detail` is a verdict-first
    string -- headline, then each supporting fact (volume/first-seen, then
    guess_sender_identity()'s own analysis, then an optional category-
    specific fact -- e.g. "It's also on a public spam blocklist (...)") as
    its own bulleted line, then an action line -- rather than one dense
    paragraph mixing all of that together with no visual separation.
    `verdict` lets the caller (e.g. the domain page's "how to fix this" box)
    decide whether generic remediation advice still makes sense for THIS
    specific IP -- it doesn't, for "not_yours". `category_fact`, if given, is
    a {"not_yours": str, "otherwise": str} pair -- the wording needs to
    differ ("this fake attempt was already going nowhere" vs "this needs
    fixing"), and the verdict is only known after guess_sender_identity()
    runs, so the caller can't safely pick one string up front. Computed here
    where a slow WHOIS call is safe (background-job callers only -- never a
    live page render)."""
    sender = conn.execute(
        "SELECT total_msgs, first_seen FROM known_senders WHERE domain_id=? AND source_ip=?",
        (domain_id, source_ip),
    ).fetchone()
    volume_fact = f"Sent mail pretending to be {domain_name}"
    if sender:
        first_seen = datetime.datetime.utcfromtimestamp(sender["first_seen"]).date().isoformat()
        volume_fact = (f"Sent {sender['total_msgs']} message{'s' if sender['total_msgs'] != 1 else ''} "
                       f"pretending to be {domain_name} (first seen {first_seen})")

    guess = guess_sender_identity(conn, domain_id, domain_name, source_ip, skip_lookup=False)
    bullets = [volume_fact, guess["summary"]]
    if category_fact:
        bullets.append(category_fact["not_yours"] if guess["verdict"] == "not_yours" else category_fact["otherwise"])
    bullet_text = "\n".join(f"• {b}" for b in bullets)

    detail = f"{guess['icon']} {guess['headline']}\n\n{bullet_text}\n\n→ {guess['action']}"
    return {"verdict": guess["verdict"], "detail": detail}


# Minimum span (first_seen to last_seen) a failing sender needs before its
# borrowed-identity pattern counts as *structural* rather than a one-off
# blip/test -- deliberately short (this is a heuristic tuning constant, same
# spirit as click_quality.py's thresholds, not a per-user policy choice worth
# a Settings entry).
# How much mail a source needs on THIS domain when the same borrowed identity
# is already proven on another one. Matches source_classification's own
# minimum -- below a few messages there is no pattern to corroborate, just a
# coincidence.
# How much of a source's mail must carry an identity before it counts as that
# source's identity rather than a one-off passing signature.
MIN_IDENTITY_SHARE = 0.5

MIN_CORROBORATED_MSGS = 3

MIN_BORROWED_IDENTITY_DAYS = 5

# A pattern this old is clearly an ongoing setup, not a one-off blip, even at
# volume too low to trust on its own -- see path (d) below (Chapter 11,
# jev/DECISIONS_LOG.md). Deliberately much higher than MIN_BORROWED_IDENTITY_DAYS
# (which only matters paired with high volume): this is the bar for accepting
# low volume BECAUSE the span is long, so it needs to be unambiguous.
LONG_SPAN_DAYS = 90

# ESPs commonly dual-sign with their own generic default domain *in addition*
# to a customer's verified domain (e.g. every Mailgun message also carries a
# d=mailgun.org signature alongside the customer's own). That's not a
# meaningful "borrowed identity" to flag on its own -- it's just how the ESP
# always signs -- so it's excluded here to avoid reporting the same root
# cause as two separate findings (the real culprit domain still gets one).
# eu.mailgun.org added 2026-09-24 (Chapter 11): confirmed live on
# aikyamfellows.org's own real data -- the exact same messages that carry a
# real aikyam.space signature also always carry eu.mailgun.org's, the same
# dual-sign pattern as the base mailgun.org domain, just for the EU region.
_ESP_DEFAULT_AUTH_DOMAINS = {"mailgun.org", "eu.mailgun.org", "amazonses.com", "sendgrid.net"}


def detect_borrowed_sending_identity(conn, domain_id: int, domain_name: str, settings: dict) -> list:
    """Flags when this domain's failing mail *persistently* authenticates as
    a different domain -- e.g. several sites/newsletters sharing one ESP's
    verified sending domain while using a different display "From" address
    per site (a deliberate, common cost-saving setup -- not a mistake). This
    is a materially different situation from a one-off misconfigured sender
    (failure_investigation's job): DMARC alignment can never pass for this
    traffic no matter what, so it needs its own explicit warning, especially
    since it also means enforcement (ramping pct up) will quarantine/reject a
    growing share of this mail over time -- exactly the kind of thing that
    should give a ramp recommendation pause."""
    high_vol = int(settings["high_volume_fail_threshold"])
    high_fail_rate = float(settings["high_fail_rate_threshold"])
    tracked = {row["name"] for row in conn.execute("SELECT name FROM domains")}

    # Cross-domain corroboration and observed harm, both used below to let a
    # source qualify on evidence other than its own volume. See the two
    # alternative paths in the loop.
    from app.source_view import corroborated_identity_pairs
    corroborated = corroborated_identity_pairs(
        conn, high_vol, high_fail_rate, MIN_BORROWED_IDENTITY_DAYS
    )
    acted_by_ip = {
        r["source_ip"]: r["acted"] for r in conn.execute(
            """SELECT rr.source_ip, SUM(rr.count) AS acted
               FROM report_records rr JOIN reports r ON r.id = rr.report_id
               WHERE r.domain_id = ? AND rr.disposition IN ('quarantine','reject')
               GROUP BY rr.source_ip""",
            (domain_id,),
        )
    }

    senders = conn.execute("SELECT * FROM known_senders WHERE domain_id = ?", (domain_id,)).fetchall()
    by_auth_domain = {}
    for s in senders:
        total = s["total_msgs"]
        pass_rate = s["pass_msgs"] / total if total else 0
        # The core signal is never relaxed: this source's mail has to be mostly
        # FAILING alignment. Everything below only varies how much of it we
        # need to see before saying so.
        if pass_rate >= high_fail_rate:
            continue
        span_days = epoch_day(s["last_seen"]) - epoch_day(s["first_seen"])
        acted = acted_by_ip.get(s["source_ip"], 0)

        for auth_domain in _passing_auth_domains(conn, domain_id, s["source_ip"]):
            if auth_domain == domain_name or auth_domain in _ESP_DEFAULT_AUTH_DOMAINS:
                continue

            # "Persistently" has to mean something: this identity must account
            # for most of what the source sends, not just appear once in its
            # history. Every genuine case measures 100% here; the incidental
            # ones sit around 20%.
            if _identity_message_share(conn, domain_id, s["source_ip"], auth_domain) < MIN_IDENTITY_SHARE:
                continue

            # Three ways to qualify, in descending order of independence.
            elsewhere = [d for d in corroborated.get((s["source_ip"], auth_domain), [])
                         if d != domain_name]
            if total >= high_vol and span_days >= MIN_BORROWED_IDENTITY_DAYS:
                # (a) Proven here, on this domain's own evidence.
                basis = None
            elif elsewhere and total >= MIN_CORROBORATED_MSGS:
                # (b) Same source, same borrowed identity, already proven on
                # another of your domains. Requiring independent weeks of
                # evidence per domain meant the identical misconfiguration
                # went unreported on the quieter ones -- 69.72.42.14 raised an
                # item on aikyamhq.com (49 msgs) and nothing on tinybridge.in
                # (4 msgs), despite being one setup with one fix.
                basis = (f"This is the same pattern already confirmed on {', '.join(sorted(elsewhere))}, "
                         f"from the same sending computer, so it is one setup to fix rather than "
                         f"{len(elsewhere) + 1} separate problems.")
            elif acted and total >= MIN_CORROBORATED_MSGS:
                # (c) Providers have already quarantined or rejected some of
                # it. Waiting for a volume threshold to be crossed before
                # mentioning measurable harm is backwards -- but harm lowers
                # the volume bar rather than removing it. Without the floor
                # this fired on nine separate Google and Microsoft IPs
                # carrying 1-2 forwarded pattic.org messages each: at that
                # size a single quarantined message is indistinguishable from
                # a forward or a stray probe, so it identifies nothing.
                basis = (f"Flagged despite the low volume because {acted} message(s) from this source have "
                         f"already been sent to spam or blocked outright, so the damage is measurable "
                         f"rather than hypothetical.")
            elif span_days >= LONG_SPAN_DAYS and total >= MIN_CORROBORATED_MSGS:
                # (d) Added 2026-09-24 (Chapter 11, jev/DECISIONS_LOG.md): a
                # real case sat invisible for 144 real days on aikyamfellows.org
                # (13 msgs/IP, well under high_vol=20, no corroboration, nothing
                # ever acted on) because path (a) requires high volume AND a
                # long span together -- but a pattern this persistent is strong
                # evidence on its own, the same reasoning path (c) already
                # applies to measurable harm. Simulated against the whole
                # portfolio before shipping: only 3 real, clean findings
                # surfaced at 60/90/120-day span thresholds alike (stable, not
                # threshold-sensitive), no new noise.
                basis = (f"Flagged despite the low volume because this pattern has persisted for "
                         f"{span_days} days without stopping -- long enough that it's clearly an ongoing "
                         f"setup, not a one-off blip.")
            else:
                continue

            bucket = by_auth_domain.setdefault(
                auth_domain, {"total": 0, "ips": [], "span_days": 0, "basis": None})
            bucket["total"] += total
            bucket["ips"].append(s["source_ip"])
            bucket["span_days"] = max(bucket["span_days"], span_days)
            # A finding proven on this domain's own evidence never carries an
            # explanatory caveat, even if another source in the same bucket
            # needed one.
            if basis and bucket["basis"] is not False:
                bucket["basis"] = basis
            if basis is None:
                bucket["basis"] = False

    findings = []
    for auth_domain, info in by_auth_domain.items():
        whose = "your own domain " if auth_domain in tracked else ""
        findings.append({
            "category": "borrowed_sending_identity", "ref_key": auth_domain,
            "title": f"{domain_name}: mail persistently authenticates as {auth_domain}, not itself",
            "detail": (f"{info['total']} msgs across {len(info['ips'])} sending IP(s) "
                       f"({', '.join(info['ips'])}) over at least {info['span_days']} days consistently pass "
                       f"SPF/DKIM as {whose}{auth_domain} instead of {domain_name}. This isn't a one-off "
                       f"misconfiguration -- it looks like {domain_name} sends through {auth_domain}'s verified "
                       f"ESP identity with a different display From address (a common shared-ESP-account setup). "
                       f"DMARC alignment can never pass for this traffic unless {domain_name} is verified as its "
                       f"own sending domain with that provider. As long as this continues, raising {domain_name}'s "
                       f"DMARC enforcement (pct) will quarantine/reject a growing share of this mail -- if you "
                       f"don't plan to verify {domain_name} separately, keep its policy at p=none (or a low pct) "
                       f"rather than following a ramp-up recommendation."
                       + (f" {info['basis']}" if info.get("basis") else "")),
        })
    return findings


def update_known_senders(conn, domain_id: int, domain_name: str, settings: dict) -> None:
    rows = conn.execute(
        """SELECT rr.source_ip,
                  MIN(r.date_begin) as first_seen, MAX(r.date_end) as last_seen,
                  SUM(rr.count) as total_msgs,
                  SUM(CASE WHEN rr.dkim_result='pass' OR rr.spf_result='pass' THEN rr.count ELSE 0 END) as pass_msgs
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ?
           GROUP BY rr.source_ip""",
        (domain_id,),
    ).fetchall()

    existing = {
        row["source_ip"]
        for row in conn.execute("SELECT source_ip FROM known_senders WHERE domain_id = ?", (domain_id,))
    }

    for row in rows:
        ip = row["source_ip"]
        fail_msgs = row["total_msgs"] - row["pass_msgs"]
        if ip not in existing:
            classification = _suggest_classification(conn, domain_id, domain_name, ip)
            conn.execute(
                """INSERT INTO known_senders
                   (domain_id, source_ip, first_seen, last_seen, total_msgs, pass_msgs, fail_msgs, classification)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (domain_id, ip, row["first_seen"], row["last_seen"], row["total_msgs"], row["pass_msgs"],
                 fail_msgs, classification),
            )
        else:
            conn.execute(
                """UPDATE known_senders
                   SET first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?),
                       total_msgs = ?, pass_msgs = ?, fail_msgs = ?
                   WHERE domain_id = ? AND source_ip = ?""",
                (row["first_seen"], row["last_seen"], row["total_msgs"], row["pass_msgs"], fail_msgs,
                 domain_id, ip),
            )
    conn.commit()


def likely_causal_senders(conn, domain_id: int, domain_name: str, settings: dict, skip_lookup: bool = True) -> list:
    """Senders currently failing badly enough to trigger their own
    failure_investigation item (same thresholds), reused to connect a
    Postmaster DMARC-alignment/deliverability flag back to a concrete likely
    cause instead of leaving 'fix whichever's flagged' as the only guidance.
    Includes the same guess_sender_identity() verdict/headline shown on that
    failure_investigation item itself, so this note is self-contained --
    no need to go cross-reference the Known Senders table separately.
    Defaults to skip_lookup=True (safe for web.py's live-page-render caller);
    postmaster.py's background-job caller passes skip_lookup=False since a
    fresh WHOIS lookup is safe there."""
    high_vol = int(settings["high_volume_fail_threshold"])
    high_fail_rate = float(settings["high_fail_rate_threshold"])
    rows = conn.execute("SELECT * FROM known_senders WHERE domain_id = ?", (domain_id,)).fetchall()
    out = []
    for s in rows:
        total = s["total_msgs"]
        pass_rate = s["pass_msgs"] / total if total else 0
        if total >= high_vol and pass_rate < high_fail_rate:
            guess = guess_sender_identity(conn, domain_id, domain_name, s["source_ip"], skip_lookup=skip_lookup)
            out.append({
                "source_ip": s["source_ip"], "pass_rate": pass_rate, "total": total,
                "icon": guess["icon"], "headline": guess["headline"],
            })
    return out


# How many days back a sender still counts as "recent enough to be an active
# concern" rather than a settled historical blip -- a tuning constant, same
# spirit as MIN_CORROBORATED_MSGS above, not a per-user Settings choice. Built
# from a real incident: a user spent hours cross-referencing a flagged
# sender's real dates by hand (through a teammate, then by asking directly)
# only to learn the 3 messages behind it were from 3 different months over a
# year ago with zero recurrence since -- data this tool already had, just
# never surfaced. "20 msgs, 5% pass" reads identically whether that happened
# yesterday or 18 months ago; it shouldn't.
_RECENT_ENOUGH_DAYS = 14


def _recency_note(now_day: int, last_seen_epoch: int) -> str:
    """Jev-tested (operator-audience context, not the NGO-report harness):
    the two interpretive phrasings tried first ("Still happening", "...likely
    a settled, one-off pattern") both scored as overclaiming beyond what a
    single recency gap can actually support -- "Still happening" asserts
    ongoing/continuous activity from one recent data point, and "likely
    settled" asserts a conclusion a reader should draw themselves. The plain
    factual form shipped here scored highest on honesty_calibration (80%,
    the only one of the three with real Jev confidence behind it, not a
    near-coin-flip) by stating only the gap itself and leaving the
    interpretation to the reader."""
    days_since = now_day - epoch_day(last_seen_epoch)
    last_date = day_to_date(epoch_day(last_seen_epoch))
    if days_since <= 2:
        return f"Recently active -- most recently {last_date}."
    if days_since <= _RECENT_ENOUGH_DAYS:
        return f"Last seen {last_date} ({days_since} days ago) -- recent enough to still be worth watching."
    return f"Hasn't recurred in {days_since} days (last seen {last_date})."


_MAILBOX_FORWARDER_PTRS = ("unverified-forwarding.1e100.net", "mail-sor-", "outbound.protection.outlook.com")


def flag_new_and_failing_senders(conn, domain_id: int, domain_name: str, settings: dict, now_day: int) -> list:
    new_window = int(settings["new_sender_window_days"])
    high_vol = int(settings["high_volume_fail_threshold"])
    high_fail_rate = float(settings["high_fail_rate_threshold"])

    findings = []
    senders = conn.execute("SELECT * FROM known_senders WHERE domain_id = ?", (domain_id,)).fetchall()
    for s in senders:
        total = s["total_msgs"]
        pass_rate = s["pass_msgs"] / total if total else 0
        first_seen_day = epoch_day(s["first_seen"])
        is_new = (now_day - first_seen_day) <= new_window

        if is_new and s["classification"] == "unclassified" and total >= 3:
            ptr = _reverse_dns(s["source_ip"])
            # Every message passed and it's a mailbox provider's forwarding
            # service (Gmail's *.unverified-forwarding.1e100.net / mail-sor-*,
            # Outlook's outbound.protection.outlook.com): a recipient forwarding
            # our mail on, intact. Nothing to review. By name, not IP range:
            # Google's forwarding IPv6 block also hosts Google Cloud customers.
            if pass_rate == 1.0 and ptr and any(h in ptr.lower() for h in _MAILBOX_FORWARDER_PTRS):
                continue
            guess = guess_sender_identity(conn, domain_id, domain_name, s["source_ip"], ptr=ptr)
            # Our own mail that a recipient's filter changed: nothing to
            # investigate. The overview's "blocked at the recipient's end" line
            # and the source page carry it instead.
            if guess.get("altered_own"):
                continue
            bullets = [
                f"First seen {day_to_date(first_seen_day)}, {total} msgs, {pass_rate:.0%} pass",
                _recency_note(now_day, s["last_seen"]),
                f"PTR: {ptr}" if ptr else "No PTR record",
                guess["summary"],
            ]
            bullet_text = "\n".join(f"• {b}" for b in bullets)
            detail = f"{guess['icon']} {guess['headline']}\n\n{bullet_text}\n\n→ {guess['action']}"
            findings.append({
                "category": "new_sender", "ref_key": s["source_ip"],
                "title": f"New unrecognized sender {s['source_ip']} on this domain",
                "detail": detail,
            })

        if total >= high_vol and pass_rate < high_fail_rate:
            ptr = _reverse_dns(s["source_ip"]) if s["classification"] == "unclassified" else None
            label = classification_label(s["classification"])
            guess = guess_sender_identity(conn, domain_id, domain_name, s["source_ip"], ptr=ptr)
            if guess.get("altered_own"):
                continue
            bullets = [
                (f"{total} msgs between {day_to_date(first_seen_day)} and {day_to_date(epoch_day(s['last_seen']))}, "
                 f"{pass_rate:.0%} pass ({s['fail_msgs']} failing)"),
                _recency_note(now_day, s["last_seen"]),
                f"Labeled as: {label}" + (f", PTR: {ptr}" if ptr else ""),
                guess["summary"],
            ]
            bullet_text = "\n".join(f"• {b}" for b in bullets)
            detail = f"{guess['icon']} {guess['headline']}\n\n{bullet_text}\n\n→ {guess['action']}"
            findings.append({
                "category": "failure_investigation", "ref_key": s["source_ip"],
                "title": f"Investigate failing sender {s['source_ip']}",
                "detail": detail,
            })
    return findings


# ---------------------------------------------------------------------------
# 4. Staleness
# ---------------------------------------------------------------------------

def check_staleness(conn, domain_id: int, domain_name: str, settings: dict, wall_now: datetime.datetime) -> list:
    row = conn.execute(
        "SELECT MAX(date_end) as latest FROM reports WHERE domain_id = ?", (domain_id,)
    ).fetchone()
    if not row or row["latest"] is None:
        return []
    latest_dt = datetime.datetime.utcfromtimestamp(row["latest"])
    stale_days = (wall_now - latest_dt).days
    threshold = int(settings["stale_days_threshold"])
    if stale_days >= threshold:
        return [{
            "category": "data_stale", "ref_key": None,
            "title": f"No new DMARC reports ingested for {domain_name} in {stale_days} days",
            "detail": f"Latest ingested report ends {latest_dt.date()}. Re-run ingestion or check reporting inbox routing.",
        }]
    return []


# ---------------------------------------------------------------------------
# 5. Rolling stats + recommendation
# ---------------------------------------------------------------------------

def daily_pass_series(conn, domain_id: int, days: int = 60):
    """List of (date, total, passed, rate) for the last `days` days of ingested data,
    anchored to the latest ingested report for this domain (not wall-clock)."""
    latest_row = conn.execute(
        "SELECT MAX(date_end) as latest FROM reports WHERE domain_id = ?", (domain_id,)
    ).fetchone()
    if not latest_row or latest_row["latest"] is None:
        return []
    latest_day = epoch_day(latest_row["latest"])
    start_day = latest_day - days + 1

    rows = conn.execute(
        """SELECT r.date_begin, rr.count, rr.dkim_result, rr.spf_result
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND r.date_begin >= ?""",
        (domain_id, start_day * 86400),
    ).fetchall()

    per_day = {d: [0, 0] for d in range(start_day, latest_day + 1)}
    for r in rows:
        day = epoch_day(r["date_begin"])
        if day not in per_day:
            continue
        per_day[day][0] += r["count"]
        if r["dkim_result"] == "pass" or r["spf_result"] == "pass":
            per_day[day][1] += r["count"]

    series = []
    for day in sorted(per_day):
        total, passed = per_day[day]
        rate = passed / total if total else None
        series.append((day_to_date(day), total, passed, rate))
    return series


def portfolio_daily_pass_series(conn, days: int = 60):
    """Same shape as daily_pass_series, but summed across every tracked
    domain -- for the overview page's single portfolio-wide trend chart.
    Anchored to the latest ingested report across ALL domains, same
    "data quality, not wall-clock" rationale as the per-domain version."""
    latest_row = conn.execute("SELECT MAX(date_end) as latest FROM reports").fetchone()
    if not latest_row or latest_row["latest"] is None:
        return []
    latest_day = epoch_day(latest_row["latest"])
    start_day = latest_day - days + 1

    rows = conn.execute(
        """SELECT r.date_begin, rr.count, rr.dkim_result, rr.spf_result
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.date_begin >= ?""",
        (start_day * 86400,),
    ).fetchall()

    per_day = {d: [0, 0] for d in range(start_day, latest_day + 1)}
    for r in rows:
        day = epoch_day(r["date_begin"])
        if day not in per_day:
            continue
        per_day[day][0] += r["count"]
        if r["dkim_result"] == "pass" or r["spf_result"] == "pass":
            per_day[day][1] += r["count"]

    series = []
    for day in sorted(per_day):
        total, passed = per_day[day]
        rate = passed / total if total else None
        series.append((day_to_date(day), total, passed, rate))
    return series


def check_volume_spike(conn, domain_id: int, domain_name: str, settings: dict) -> list:
    """Gmail's guidance is explicit: increase sending volume gradually, since a
    sudden jump can trigger rate limiting or hurt reputation even if the mail
    itself is fine. This is distinct from the DMARC enforcement pct ramp (that's
    about how much of your *failing* mail gets penalized) -- this compares your
    recent total daily volume against your own trailing baseline, purely from
    report_records counts already ingested, no new data source needed.
    """
    recent_days = int(settings["volume_spike_recent_days"])
    baseline_days = int(settings["volume_spike_baseline_days"])
    min_baseline_avg = float(settings["volume_spike_min_baseline_avg"])
    multiplier = float(settings["volume_spike_multiplier"])

    series = daily_pass_series(conn, domain_id, days=recent_days + baseline_days)
    if len(series) < recent_days + baseline_days:
        return []

    baseline_window = series[:baseline_days]
    recent_window = series[baseline_days:]
    baseline_avg = sum(d[1] for d in baseline_window) / len(baseline_window)
    recent_avg = sum(d[1] for d in recent_window) / len(recent_window)

    if baseline_avg < min_baseline_avg or recent_avg < baseline_avg * multiplier:
        return []

    return [{
        "category": "volume_spike", "ref_key": None,
        "title": f"{domain_name}: sending volume jumped -- ~{recent_avg:.0f}/day recently vs ~{baseline_avg:.0f}/day before",
        "detail": (f"Average volume over the last {recent_days}d is {recent_avg / baseline_avg:.1f}x the prior "
                   f"{baseline_days}d average. Gmail's guidance: ramp sending volume up gradually rather than "
                   f"suddenly -- a sharp jump can trigger rate limiting or hurt reputation even when the mail "
                   f"itself is fine."),
    }]


def check_no_report_history(conn, domain_id: int, domain_name: str) -> list:
    """For a domain that has NEVER had a single DMARC report ingested,
    every other check in this pipeline is silent: check_staleness
    explicitly returns [] for it (staleness only makes sense once there's
    been at least one report), and everything else here requires report
    data to run at all. Left as-is, that domain's page just stays blank
    forever, with no way to tell "genuinely has no custom email" from
    "something's wrong with report delivery" from "correctly configured,
    just hasn't sent anything yet." Live DNS only (MX/SPF/DMARC) -- no
    report data needed, so this works even for a domain that will never
    generate one."""
    from app import dns_lookup
    from app.dns_check import dig_txt, parse_dmarc_tags
    from app.email_verifier import mx_lookup

    mx = mx_lookup(domain_name)
    if mx is None:
        return []  # DNS lookup itself failed -- try again next run, not a real answer

    apex_txt = dns_lookup.txt(domain_name)
    if apex_txt is None:
        return []  # same as the MX failure above: couldn't check, not "no SPF"
    spf_txt = next((t for t in apex_txt if t.lower().startswith("v=spf1")), None)

    dmarc_records = dig_txt(domain_name)
    if dmarc_records is None:
        return []
    dmarc_txt = next((r for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")), None)
    dmarc_tags = parse_dmarc_tags(dmarc_txt) if dmarc_txt else {}

    if not mx:
        return [{
            "category": "no_report_history", "ref_key": None,
            "title": f"{domain_name}: no custom email set up (no MX record) -- that's why there's no DMARC data",
            "detail": (f"This domain has no MX record at all, so it doesn't send or receive mail as itself -- "
                       f"likely just a website. This isn't a broken setup; there was never going to be any DMARC "
                       f"data here. Still worth a locked-down SPF (`v=spf1 -all`) and DMARC (`v=DMARC1; "
                       f"p=reject;`) record purely to block anyone spoofing your name in email, since nobody "
                       f"legitimate ever sends from this domain anyway -- costs nothing, there's no real mail to "
                       f"accidentally break."),
        }]

    if not spf_txt and not dmarc_tags:
        return [{
            "category": "no_report_history", "ref_key": None,
            "title": f"{domain_name}: sends/receives real mail but has NO SPF or DMARC protection at all",
            "detail": (f"This domain has an MX record (it does handle real mail) but no SPF and no DMARC record. "
                       f"Anyone can spoof mail claiming to be from this domain with no resistance, and you'd have "
                       f"zero visibility into it happening. Worth setting up SPF and a DMARC record (start at "
                       f"p=none to just monitor first) before anything else on this domain."),
        }]

    if spf_txt and not dmarc_tags:
        return [{
            "category": "no_report_history", "ref_key": None,
            "title": f"{domain_name}: has SPF but no DMARC record",
            "detail": (f"SPF alone only checks the invisible envelope-from address -- most inboxes judge the "
                       f"visible From: header instead, which SPF alone doesn't cover. A DMARC record ties the two "
                       f"together, and it's also the only way to get the reports this tool reads at all. Worth "
                       f"adding one (start at p=none to just monitor, no risk of blocking real mail)."),
        }]

    if dmarc_tags and not spf_txt:
        return [{
            "category": "no_report_history", "ref_key": None,
            "title": f"{domain_name}: has a DMARC record but no SPF -- it has nothing to enforce yet",
            "detail": (f"A DMARC record exists (p={dmarc_tags.get('p', '?')}), but with no SPF record there's no "
                       f"authentication mechanism for it to actually evaluate for most mail -- meaning it's "
                       f"unlikely to pass reliably even once real mail starts flowing, regardless of the DMARC "
                       f"record being present. Add an SPF record first."),
        }]

    if dmarc_tags.get("rua"):
        return [{
            "category": "no_report_history", "ref_key": None,
            "title": f"{domain_name}: MX/SPF/DMARC are all correctly set up -- no reports yet just means no mail volume",
            "detail": (f"MX, SPF, and a DMARC record (p={dmarc_tags.get('p', '?')}) with a real reports address "
                       f"are all in place. The lack of data here is almost certainly because this domain simply "
                       f"isn't sending any real mail for a receiver to report on, not a broken setup -- this "
                       f"starts populating on its own the moment real mail goes out."),
        }]

    return [{
        "category": "no_report_history", "ref_key": None,
        "title": f"{domain_name}: has a DMARC record, but no rua= reports address -- reports were never going to arrive",
        "detail": (f"A DMARC record exists (p={dmarc_tags.get('p', '?')}) but has no rua= tag, so no receiver has "
                   f"anywhere to send aggregate reports even if they wanted to. Add a rua= address matching "
                   f"whichever mailbox this tool ingests from."),
    }]


def check_dkim_alignment_gap(conn, domain_id: int, domain_name: str, settings: dict, window_end_epoch: int) -> list:
    """DMARC only requires ONE of SPF or DKIM to align-pass -- a domain can
    show a perfectly healthy overall pass rate while DKIM never aligns at
    all, quietly passing on SPF alone the entire time. That's a real
    redundancy gap: if SPF ever breaks (a mailing-list rewrite, a forwarder,
    an SPF record change, a dropped include), that domain's mail fails
    DMARC outright with nothing to fall back on. Nothing else in this tool
    measures DKIM ALIGNMENT itself -- dkim_weak_key (compliance.py) only
    checks key strength for a selector already known to align, and only for
    selectors that are exact/subdomain matches of the tracked domain, so it
    never even sees this. This reads report_records.dkim_result directly --
    the receiving mail server's OWN alignment verdict from the DMARC
    aggregate report, not an inference DMARCTool is making itself. Common
    real cause: outbound mail is signed by a provider's own default/shared
    key (e.g. Google Workspace's automatic per-tenant DKIM, which signs as
    *.gappssmtp.com and never aligns with your domain) instead of a custom
    key published under your own DNS."""
    min_volume = int(settings["dkim_alignment_min_volume"])
    window_days = int(settings["dkim_alignment_window_days"])
    min_rate = float(settings["dkim_alignment_min_rate"])
    window_start = window_end_epoch - window_days * 86400

    row = conn.execute(
        """SELECT SUM(rr.count) as total, SUM(CASE WHEN rr.dkim_result='pass' THEN rr.count ELSE 0 END) as dkim_pass
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND r.date_begin >= ? AND r.date_end <= ?""",
        (domain_id, window_start, window_end_epoch),
    ).fetchone()
    total = row["total"] or 0
    dkim_pass = row["dkim_pass"] or 0
    if total < min_volume:
        return []

    rate = dkim_pass / total
    if rate >= min_rate:
        return []

    return [{
        "category": "dkim_alignment_gap", "ref_key": None,
        "title": f"{domain_name}: DKIM aligns on only {rate:.0%} of mail -- relying almost entirely on SPF",
        "detail": (f"{dkim_pass} of {total} messages over the last {window_days}d had DKIM actually align, per "
                   f"the receiving mail server's own verdict. DMARC only needs one of SPF or DKIM to align, so "
                   f"this domain still passes overall -- but with DKIM barely working, there's no fallback if "
                   f"SPF ever breaks (a mailing-list rewrite, a forwarder, an SPF record change). Often caused by "
                   f"outbound mail being signed with a provider's own default key (e.g. Google Workspace's "
                   f"automatic per-tenant DKIM, which doesn't align with your domain) instead of a custom key "
                   f"published under your own DNS -- see the Authentication tab for which senders/selectors are "
                   f"actually in use."),
    }]


def domain_window_stats(conn, domain_id: int, window_start: int, window_end: int):
    row = conn.execute(
        """SELECT SUM(rr.count) as total, SUM(CASE WHEN rr.dkim_result='pass' OR rr.spf_result='pass' THEN rr.count ELSE 0 END) as passed
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND r.date_begin >= ? AND r.date_end <= ?""",
        (domain_id, window_start, window_end),
    ).fetchone()
    total = row["total"] or 0
    passed = row["passed"] or 0
    rate = passed / total if total else 0.0
    return total, passed, rate


def provider_breakdown(conn, domain_id: int, window_start: int, window_end: int):
    """Per-reporting-provider (org_name) volume, pass rate, and disposition mix.

    A per-domain proxy for "how does Gmail/Yahoo/Microsoft see this mail" --
    the closest thing to per-provider reputation that's derivable from DMARC
    aggregate reports alone (no Postmaster Tools / SNDS access needed).
    """
    rows = conn.execute(
        """SELECT r.org_name as org_name,
                  SUM(rr.count) as total,
                  SUM(CASE WHEN rr.dkim_result='pass' OR rr.spf_result='pass' THEN rr.count ELSE 0 END) as passed,
                  SUM(CASE WHEN rr.disposition='none' THEN rr.count ELSE 0 END) as disp_none,
                  SUM(CASE WHEN rr.disposition='quarantine' THEN rr.count ELSE 0 END) as disp_quarantine,
                  SUM(CASE WHEN rr.disposition='reject' THEN rr.count ELSE 0 END) as disp_reject
           FROM report_records rr JOIN reports r ON r.id = rr.report_id
           WHERE r.domain_id = ? AND r.date_begin >= ? AND r.date_end <= ?
           GROUP BY r.org_name
           ORDER BY total DESC""",
        (domain_id, window_start, window_end),
    ).fetchall()
    out = []
    for row in rows:
        total = row["total"] or 0
        out.append({
            "org_name": row["org_name"] or "Unknown reporter",
            "total": total,
            "rate": (row["passed"] or 0) / total if total else None,
            "disp_none": row["disp_none"] or 0,
            "disp_quarantine": row["disp_quarantine"] or 0,
            "disp_reject": row["disp_reject"] or 0,
        })
    return out


def sending_stream_breakdown(conn, domain_id: int, window_start: int, window_end: int):
    """Volume and pass rate per sending stream (the classification you set on
    known senders -- Workspace, SES bulk sender, primary domain, etc.).

    Complements provider_breakdown: that one groups by *receiving* provider,
    this one groups by *your* sending infrastructure, so a domain that mixes
    e.g. Google Workspace mail with an SES/Mailgun bulk stream can see each
    stream's health separately instead of one blended pass rate that hides
    a problem in the smaller stream.
    """
    rows = conn.execute(
        """SELECT ks.classification as classification,
                  SUM(rr.count) as total,
                  SUM(CASE WHEN rr.dkim_result='pass' OR rr.spf_result='pass' THEN rr.count ELSE 0 END) as passed
           FROM report_records rr
           JOIN reports r ON r.id = rr.report_id
           JOIN known_senders ks ON ks.domain_id = r.domain_id AND ks.source_ip = rr.source_ip
           WHERE r.domain_id = ? AND r.date_begin >= ? AND r.date_end <= ?
           GROUP BY ks.classification
           ORDER BY total DESC""",
        (domain_id, window_start, window_end),
    ).fetchall()
    out = []
    for row in rows:
        total = row["total"] or 0
        out.append({
            "classification": row["classification"],
            "total": total,
            "rate": (row["passed"] or 0) / total if total else None,
        })
    return out


def ses_daily_series(conn, domain_id: int, days: int = 60):
    """Per-day SES counts for charting, as dicts:
    {"day", "volume", "bounce_num", "bounce_den", "complaint_num", "complaint_den"}.

    Returns raw numerators/denominators rather than pre-divided daily rates on
    purpose. SES timestamps a bounce when the bounce *happens*, which is
    routinely a day or more after the send -- one real campaign here put 143
    of its 388 bounces on the send day and the other 245 on the next day,
    which had zero deliveries. Pre-dividing gives that day an undefined rate,
    so those 245 bounces vanished from the trend entirely and the chart
    understated the real bounce rate by ~2.7x. Handing counts to the chart
    lets a rolling window sum numerators and denominators separately, which
    is both the correct way to average a rate and immune to that lag.

    Bounce denominator is delivered+bounced ("attempted"), not delivered:
    delivered and bounced are disjoint SES outcomes, so dividing by delivered
    alone can exceed 100%. Complaints keep delivered as the denominator,
    since a complaint requires the message to have arrived."""
    since = (datetime.datetime.utcnow().date() - datetime.timedelta(days=days)).isoformat()
    rows = conn.execute(
        """SELECT day, SUM(delivered) as delivered, SUM(bounced) as all_bounced,
                  SUM(COALESCE(hard_bounced, bounced)) as bounced, SUM(complained) as complained
           FROM ses_event_counts WHERE domain_id=? AND day >= ?
           GROUP BY day ORDER BY day""",
        (domain_id, since),
    ).fetchall()
    series = []
    for r in rows:
        delivered, bounced = r["delivered"] or 0, r["bounced"] or 0
        series.append({
            "day": r["day"],
            "volume": delivered,
            "bounce_num": bounced,  # real hard bounces only (bounce_reasons.bounce_kind)
            "bounce_den": delivered + (r["all_bounced"] or 0),
            "complaint_num": r["complained"] or 0,
            "complaint_den": delivered,
        })
    return series


def recent_campaigns(conn, domain_id: int, limit: int = 10, settings: dict = None):
    """List of dicts, most recent newsletter first -- built entirely from SES's
    own Open/Click/Bounce/Complaint/Delivery events for messages that carry a
    Listmonk X-Listmonk-Campaign header. This is SES's own numbers, not
    Listmonk's -- the two can disagree since Listmonk tracks opens/clicks
    itself via pixel/link rewriting, while this reads what SES actually saw.

    `settings` only feeds the per-campaign scorecard's benchmarks (see
    app.campaign_score); callers that just want the raw per-campaign numbers
    can leave it out and the scorecard falls back to its own defaults."""
    from app.bounce_reasons import categorize_bounce
    from app.campaign_score import score_campaign
    from app.click_quality import classify_campaign_clicks
    from app.content_scoring import score_text
    from app.display_name_checks import check_display_name
    from app.header_compliance import check_header_hygiene, check_unsubscribe_compliance
    from app.listmonk import analyze_html
    from app.open_quality import classify_campaign_opens

    rows = conn.execute(
        """SELECT * FROM ses_campaigns WHERE domain_id=?
           ORDER BY send_day DESC, updated_at DESC LIMIT ?""",
        (domain_id, limit),
    ).fetchall()
    out = []
    for r in rows:
        delivered = r["delivered"] or 0
        # SES counts temporary bounces (full inboxes) and suppression-list
        # skips as Bounce events; only hard ones are bounces (pattic.org,
        # 6 Nov 2026: 229 "bounced" = 17 hard + 177 full inbox + skips).
        all_failed = r["bounced"] or 0
        hard = r["hard_bounced"] if r["hard_bounced"] is not None else all_failed
        bounce_breakdown = Counter()
        if r["bounced"]:
            for br in conn.execute(
                """SELECT bounce_reason FROM ses_campaign_recipients
                   WHERE configuration_set=? AND campaign_id=? AND bounced=1""",
                (r["configuration_set"], r["campaign_id"]),
            ):
                bounce_breakdown[categorize_bounce(br["bounce_reason"])] += 1
        click_quality = classify_campaign_clicks(conn, r["configuration_set"], r["campaign_id"])
        open_quality = classify_campaign_opens(conn, r["configuration_set"], r["campaign_id"])
        out.append({
            "campaign_id": r["campaign_id"],
            "subject": r["subject"] or "(no subject captured)",
            "from_display_name": r["from_display_name"],
            "send_day": r["send_day"],
            "delivered": delivered,
            "opened": r["opened"] or 0,
            "clicked": r["clicked"] or 0,
            "bounced": hard,
            "not_real_bounces": all_failed - hard,
            "complained": r["complained"] or 0,
            # NOTE the opened/clicked columns are raw EVENT counts, not people
            # -- one recipient clicking five links counts five times. Dividing
            # them by `delivered` (open_rate/click_rate below) therefore
            # overstates engagement badly (one real send here: 1473 click
            # events from 203 actual people) and can even exceed 100%. They're
            # kept because they're what SES literally reported, but anything
            # comparing against an industry benchmark must use the unique_*
            # rates instead -- unique people is how open/click rate is defined
            # everywhere else.
            "open_rate": (r["opened"] or 0) / delivered if delivered else None,
            "click_rate": (r["clicked"] or 0) / delivered if delivered else None,
            # delivered+bounced ("attempted"), not delivered -- a bounced
            # message was never delivered, so delivered alone can exceed 100%.
            "bounce_rate": (hard / (delivered + all_failed) if (delivered + all_failed) else None),
            "complaint_rate": (r["complained"] or 0) / delivered if delivered else None,
            "unique_openers": open_quality["total_openers"],
            "unique_clickers": click_quality["total_clickers"],
            "unique_open_rate": (open_quality["total_openers"] / delivered) if delivered else None,
            "unique_click_rate": (click_quality["total_clickers"] / delivered) if delivered else None,
            "click_quality": click_quality,
            "genuine_click_rate": (click_quality["genuine"] / delivered) if delivered else None,
            "open_quality": open_quality,
            "genuine_open_rate": (open_quality["genuine"] / delivered) if delivered else None,
            "bounce_breakdown": bounce_breakdown.most_common(),
            # from_address matters here: it's what makes the gmail.com-
            # impersonation check in check_display_name reachable at all.
            "display_name_issues": check_display_name(r["from_display_name"], r["from_address"]),
            "rejected": r["rejected"] or 0,
            "unsubscribe_issues": check_unsubscribe_compliance(r["list_unsubscribe"], r["list_unsubscribe_post"]),
            "header_issues": check_header_hygiene(r["message_id"], r["subject"]),
            "subject_score": score_text(r["subject"]),
            "body_score": score_text(r["body_text"]) if r["body_text"] else None,
            "has_plain_text": bool(r["body_text"]),
            # Delivery events genuinely never reached us for this send, but
            # opens/clicks did -- which happens for campaigns sent before this
            # domain's SES configuration set started publishing to the event
            # pipeline (opens keep arriving for days afterwards, so they got
            # captured while the send-time Delivery events did not). SES has no
            # backfill, so this is unrecoverable rather than a sync that will
            # catch up. Flagged so the UI can say that instead of showing a
            # bare "0 delivered" next to thousands of opens, which reads as a
            # bug. unique_openers is a sound floor for how many really got it.
            "delivery_data_missing": (
                not delivered and (open_quality["total_openers"] or click_quality["total_clickers"])
            ),
        })
        structure = analyze_html(r["body_html"]) if r["body_html"] else None
        out[-1]["structure"] = structure
        out[-1]["report_card"] = score_campaign(out[-1], structure, settings)
    return out


def sending_cadence(conn, domain_id: int):
    """Gaps between consecutive newsletter send days -- Gmail's guidance is
    explicit: "send email at a consistent rate. Avoid sending email in
    bursts" and "avoid introducing sudden volume spikes if you do not have a
    history". Needs at least 3 distinct send days to say anything meaningful
    about a pattern, not just report noise from a single gap."""
    rows = conn.execute(
        "SELECT DISTINCT send_day FROM ses_campaigns WHERE domain_id=? AND send_day IS NOT NULL ORDER BY send_day",
        (domain_id,),
    ).fetchall()
    days = [datetime.datetime.strptime(r["send_day"], "%Y-%m-%d").date() for r in rows]
    if len(days) < 3:
        return {"days": [d.isoformat() for d in days], "average_gap_days": None, "latest_gap_days": None, "irregular": False}

    gaps = [(days[i] - days[i - 1]).days for i in range(1, len(days))]
    avg_gap = sum(gaps[:-1]) / len(gaps[:-1]) if len(gaps) > 1 else gaps[0]
    latest_gap = gaps[-1]
    # Flag only a clear departure from the domain's own history -- e.g. a
    # newsletter that normally goes out every ~7 days suddenly going out
    # next-day, or after a 2+ month silence.
    irregular = avg_gap > 0 and (latest_gap < avg_gap * 0.3 or latest_gap > avg_gap * 3)
    return {
        "days": [d.isoformat() for d in days],
        "average_gap_days": round(avg_gap, 1),
        "latest_gap_days": latest_gap,
        "irregular": irregular,
    }


def display_name_summary(conn, domain_id: int):
    """Distinct sender display names seen across this domain's newsletters,
    plus a consistency flag -- Gmail's guidelines call for "a consistent,
    clear, and accurate statement of the sender's identity", which is only
    checkable in aggregate across campaigns, not from a single one."""
    from app.display_name_checks import display_name_consistency

    campaigns = recent_campaigns(conn, domain_id, limit=50)
    names = display_name_consistency(campaigns)
    return {"names": names, "consistent": len(names) <= 1}


def subscriber_review_watermark(conn, domain_id: int):
    row = conn.execute(
        "SELECT reviewed_at FROM subscriber_review_watermarks WHERE domain_id=?", (domain_id,)
    ).fetchone()
    return row["reviewed_at"] if row else None


def mark_subscribers_reviewed(conn, domain_id: int) -> None:
    conn.execute(
        """INSERT INTO subscriber_review_watermarks (domain_id, reviewed_at) VALUES (?, datetime('now'))
           ON CONFLICT(domain_id) DO UPDATE SET reviewed_at=excluded.reviewed_at""",
        (domain_id,),
    )
    conn.commit()


def subscriber_engagement_summary(conn, domain_id: int, threshold: int = None):
    """Replaces the manual monthly SQL query the team runs directly against
    Listmonk's DB ('received 9+ campaigns, opened zero') -- built from the
    same per-recipient SES event data as recent_campaigns, so it's the same
    trusted source, just aggregated differently.

    `inactive` (used for the on-page table + default CSV) is scoped to what's
    new since the last "mark reviewed" click -- same self-resolving watermark
    idea as app.chronic_bounces: someone only stays on the list if they've
    received ANOTHER newsletter since being reviewed (still qualifying,
    still not opening); if they were removed from Listmonk, no new delivery
    ever arrives for them and they quietly drop off. `inactive_all` is the
    complete, unfiltered list, for a full audit."""
    if threshold is None:
        settings = ensure_default_settings(conn)
        threshold = int(settings["newsletter_inactive_campaigns"])
    # An open or a click proves the newsletter arrived, even when SES's
    # delivery event for it never reached us -- e.g. the three 2026-08-09
    # pattic.org/aikyamjobs.org campaigns sent before per-recipient tracking
    # was live: 0 deliveries recorded, 5,162 opens. Counting only delivered
    # rows dropped those opens and listed 181 people who HAD opened as "never
    # opened". A click counts as engagement too: a reader with images off
    # clicks without the open pixel ever loading (73 such people were listed).
    reached = "(delivered=1 OR opened=1 OR clicked=1)"
    per_email = conn.execute(
        f"""SELECT email, COUNT(DISTINCT CASE WHEN {reached} THEN campaign_id END) as received,
                  MAX(opened=1 OR clicked=1) as ever_opened,
                  MIN(CASE WHEN {reached} THEN first_seen_at END) as first_received,
                  MAX(CASE WHEN {reached} THEN last_seen_at END) as last_received
           FROM ses_campaign_recipients WHERE domain_id=?
           GROUP BY email
           HAVING received > 0""",
        (domain_id,),
    ).fetchall()
    watermark = subscriber_review_watermark(conn, domain_id)
    inactive_all = sorted(
        (
            {
                "email": r["email"], "received": r["received"],
                "first_received": r["first_received"], "last_received": r["last_received"],
                "reason": f"{r['received']} newsletters received, 0 opened or clicked",
            }
            for r in per_email if r["received"] >= threshold and not r["ever_opened"]
        ),
        key=lambda x: -x["received"],
    )
    inactive = [x for x in inactive_all if not watermark or x["last_received"] > watermark]
    return {
        "total_subscribers": len(per_email), "inactive": inactive, "inactive_all": inactive_all,
        "threshold": threshold, "reviewed_at": watermark,
    }


def bounce_category_breakdown(conn, domain_id: int):
    """Bounce counts by plain-language category (see app/bounce_reasons.py),
    combined across Mailgun and SES -- turns a bare bounce count into an
    actual reason, using real diagnostic text already captured for
    suppression purposes."""
    from app.bounce_reasons import categorize_bounce

    counts = Counter()
    for r in conn.execute(
        "SELECT reason, bounce_type FROM ses_suppressions WHERE domain_id=? AND kind='bounce'",
        (domain_id,),
    ):
        counts[categorize_bounce(r["reason"], r["bounce_type"])] += 1
    for r in conn.execute(
        "SELECT reason FROM mailgun_suppressions WHERE domain_id=? AND kind='bounce'",
        (domain_id,),
    ):
        counts[categorize_bounce(r["reason"], None)] += 1
    return counts.most_common()


def mailgun_daily_series(conn, domain_id: int, days: int = 60):
    """Same dict shape as ses_daily_series (see its docstring for why counts
    rather than pre-divided rates) so both share one chart function.

    Mailgun's bounce denominator is `accepted` -- the messages Mailgun took
    responsibility for -- which is what Mailgun's own dashboard and this
    project's mailgun.py/verdicts.py/watchlist.py already use. The daily
    series was the odd one out, dividing by `delivered` and so overstating
    the rate (a permanently-failed message is never delivered)."""
    since = (datetime.datetime.utcnow().date() - datetime.timedelta(days=days)).isoformat()
    rows = conn.execute(
        """SELECT day, SUM(accepted) as accepted, SUM(delivered) as delivered,
                  SUM(COALESCE(bounced, failed_perm)) as failed_perm, SUM(complained) as complained
           FROM mailgun_daily_stats WHERE domain_id=? AND day >= ?
           GROUP BY day ORDER BY day""",
        (domain_id, since),
    ).fetchall()
    series = []
    for r in rows:
        delivered, accepted = r["delivered"] or 0, r["accepted"] or 0
        series.append({
            "day": r["day"],
            "volume": delivered,
            "bounce_num": r["failed_perm"] or 0,
            "bounce_den": accepted,
            "complaint_num": r["complained"] or 0,
            "complaint_den": delivered,
        })
    return series


_PROVIDER_TABLES = {
    "mailgun": ("mailgun_domain", ("mailgun_stats", "mailgun_daily_stats", "mailgun_suppressions",
                                   "mailgun_identity_stats", "mailgun_identity_failures", "mailgun_campaigns",
                                   "mailgun_deferrals", "mailgun_domain_settings", "mailgun_failure_log",
                                   "mailgun_signup_mail")),
    "postmaster": ("postmaster_domain", ("postmaster_stats", "postmaster_daily_stats", "postmaster_compliance")),
}
# Items whose ref_key is the provider domain (Mailgun) or "<postmaster domain>:<requirement>".
_PROVIDER_ITEM_CATEGORIES = {
    "mailgun": ("mailgun_new_suppressions", "mailgun_reputation", "mailgun_throttled", "mailgun_foreign_from",
                "signup_form_abuse"),
    "postmaster": ("postmaster_compliance",),
}


def match_provider_domains(conn, provider_domains) -> dict:
    """{provider_domain: (domain_id, tracked_name)} for Mailgun/Postmaster
    domains, shared by both matchers.

    A provider domain belongs to the tracked domain it is, or sits under. When
    it sits under more than one (ats.aikyamjobs.org under both itself and
    aikyamjobs.org), the most specific one that has its OWN report (enabled, or
    in a report group) wins; otherwise the outermost one does. So a tracked
    newsletter subdomain with no report of its own (mails.arpo.in) keeps rolling
    up into its parent's report, while ats.aikyamjobs.org's Google and Mailgun
    data stops being counted as aikyamjobs.org's. The old rule took the first
    tracked suffix in id order, which put ats under aikyamjobs.org and halved
    aikyamjobs.org's reported spam rate (found 2026-11-13)."""
    tracked = conn.execute("SELECT id, name FROM domains").fetchall()
    reported = {r["id"] for r in conn.execute(
        """SELECT d.id FROM domains d LEFT JOIN domain_report_settings s ON s.domain_id = d.id
           WHERE s.enabled = 1 OR d.report_group_id IS NOT NULL""")}
    matches = {}
    for name in provider_domains:
        candidates = sorted((r for r in tracked if name == r["name"] or name.endswith("." + r["name"])),
                            key=lambda r: len(r["name"]), reverse=True)
        if not candidates:
            continue
        owner = next((r for r in candidates[:-1] if r["id"] in reported), candidates[-1])
        matches[name] = (owner["id"], owner["name"])
    return matches


def reattribute_provider_rows(conn, matches: dict, provider: str) -> int:
    """Moves already-stored rows and action items for each matched provider
    domain to the tracked domain match_provider_domains() now gives it, so a
    change of owner (the rule above, or a subdomain getting its own report)
    carries the history with it. Idempotent; runs before each provider check
    writes anything. An open item that already has an open twin at the new
    owner is closed as a duplicate instead of moved. Returns rows changed."""
    col, tables = _PROVIDER_TABLES[provider]
    categories = _PROVIDER_ITEM_CATEGORIES[provider]
    changed = 0
    spam_history_changed = set()
    for name, (owner_id, _owner_name) in matches.items():
        if provider == "postmaster":
            losers = {r[0] for r in conn.execute(
                "SELECT DISTINCT domain_id FROM postmaster_stats WHERE postmaster_domain = ? AND domain_id != ?",
                (name, owner_id))}
            if losers:
                spam_history_changed |= losers | {owner_id}
        for table in tables:
            changed += conn.execute(f"UPDATE {table} SET domain_id = ? WHERE {col} = ? AND domain_id != ?",
                                    (owner_id, name, owner_id)).rowcount
        key_match = ("ref_key = ?" if provider == "mailgun"
                     else "substr(ref_key, 1, length(?) + 1) = ? || ':'")
        key_args = (name,) if provider == "mailgun" else (name, name)
        items = conn.execute(
            f"""SELECT id, category, ref_key, status FROM action_items
                WHERE domain_id != ? AND category IN ({",".join("?" * len(categories))}) AND {key_match}""",
            (owner_id, *categories, *key_args),
        ).fetchall()
        for item in items:
            twin = item["status"] == "open" and conn.execute(
                """SELECT 1 FROM action_items WHERE domain_id = ? AND category = ? AND ref_key = ?
                   AND status = 'open'""",
                (owner_id, item["category"], item["ref_key"]),
            ).fetchone()
            if twin:
                conn.execute("UPDATE action_items SET status = 'dismissed', resolved_at = datetime('now') "
                             "WHERE id = ?", (item["id"],))
            else:
                conn.execute("UPDATE action_items SET domain_id = ? WHERE id = ?", (owner_id, item["id"]))
            changed += 1
    for domain_id in spam_history_changed:
        recompute_health_spam_history(conn, domain_id)
    return changed


def recompute_health_spam_history(conn, domain_id: int) -> int:
    """Re-derives the Gmail spam rate and score in this domain's stored health
    snapshots from the Postmaster rows it owns now. A snapshot froze whichever
    row was newest for its domain_id, so rows filed under the wrong owner
    wrote the wrong spam rate into history: until 2026-11-13 aikyamjobs.org's
    snapshots read ats.aikyamjobs.org's 0% for seven weeks while its own rate
    was 0.27-4.4%, scoring ~97 instead of ~72. The day's first sweep takes the
    snapshot before its own Postmaster check, so a snapshot's reading is the
    newest one checked before its day began (true of every stored snapshot of
    every unaffected domain, 2026-11-25). Returns snapshots changed."""
    click_benchmark = float(ensure_default_settings(conn).get("campaign_click_benchmark", 0.033))
    changed = 0
    for snap in conn.execute("SELECT * FROM domain_health_snapshots WHERE domain_id = ?", (domain_id,)).fetchall():
        row = conn.execute(
            """SELECT spam_rate FROM postmaster_stats WHERE domain_id = ? AND checked_at < ?
               ORDER BY checked_at DESC, id DESC LIMIT 1""",
            (domain_id, snap["snapshot_date"]),
        ).fetchone()
        spam_rate = row["spam_rate"] if row else None
        if spam_rate == snap["postmaster_spam_rate"]:
            continue
        score = health_score_from(snap["pass_rate"], spam_rate, snap["bounce_rate"], snap["complaint_rate"],
                                  snap["click_rate"], click_benchmark)
        conn.execute("UPDATE domain_health_snapshots SET postmaster_spam_rate = ?, health_score = ? WHERE id = ?",
                     (spam_rate, score, snap["id"]))
        changed += 1
    return changed


def postmaster_domains_for(conn, domain_id: int) -> list:
    """The Postmaster Tools domains whose data belongs to this tracked domain,
    by match_provider_domains()'s rule -- read by name so the report is right
    even before reattribute_provider_rows() has moved the stored rows."""
    names = [r["postmaster_domain"] for r in conn.execute("SELECT DISTINCT postmaster_domain FROM postmaster_daily_stats")]
    return [pm for pm, (owner_id, _) in match_provider_domains(conn, names).items() if owner_id == domain_id]


def postmaster_daily_series(conn, domain_id: int, days: int = 60, end=None):
    """List of (date_str, spam_rate) from our own accumulated daily Postmaster
    pulls -- Postmaster Tools itself only exposes a rolling window per query,
    so history here only goes back to whenever this domain was first checked.
    One point per day (days covered by two Postmaster domains are averaged),
    ending at `end` (default today)."""
    end_date = end or datetime.datetime.utcnow().date()
    since = (end_date - datetime.timedelta(days=days)).isoformat()
    pm_domains = postmaster_domains_for(conn, domain_id)
    if not pm_domains:
        return []
    rows = conn.execute(
        f"""SELECT day, AVG(spam_rate) AS spam_rate FROM postmaster_daily_stats
            WHERE postmaster_domain IN ({",".join("?" * len(pm_domains))}) AND day >= ? AND day <= ?
            GROUP BY day ORDER BY day""",
        (*pm_domains, since, end_date.isoformat()),
    ).fetchall()
    return [(r["day"], r["spam_rate"]) for r in rows]


def recent_mailgun_campaigns(conn, domain_id: int, limit: int = 10, settings: dict = None):
    """Newsletters this domain sent through Mailgun (Ghost blogs, typically),
    scored with the same scorecard as the SES+Listmonk ones so the two read
    identically -- see app.mailgun_campaigns for how sends are detected and
    what Mailgun's API can and cannot tell us."""
    from app.campaign_score import score_campaign
    from app.content_scoring import score_text
    from app.display_name_checks import check_display_name
    from app.header_compliance import check_header_hygiene

    rows = conn.execute(
        """SELECT * FROM mailgun_campaigns WHERE domain_id=?
           ORDER BY send_day DESC, delivered DESC LIMIT ?""",
        (domain_id, limit),
    ).fetchall()

    out = []
    for r in rows:
        delivered, failed = r["delivered"] or 0, r["bounced"] or 0
        attempted = delivered + failed
        # Mailgun's "bounced" is every permanent failure; only hard ones are
        # bounces. Full inboxes and skipped (already suppressed) addresses are
        # shown separately -- parivartan's 111 "bounces" on 2026-10-16 were 1
        # real bounce + 106 full inboxes + 4 skips.
        soft = r["soft_bounced"] if r["soft_bounced"] is not None else None
        skipped = r["skipped"] or 0
        bounced = max(failed - (soft or 0) - skipped, 0)
        out.append({
            "campaign_id": r["message_id"] or f"{r['mailgun_domain']}:{r['subject']}",
            "mailgun_domain": r["mailgun_domain"],
            "subject": r["subject"] or "(no subject captured)",
            "from_display_name": r["from_display_name"],
            "send_day": r["send_day"],
            "delivered": delivered,
            "opened": r["open_events"] or 0,
            "clicked": r["click_events"] or 0,
            "bounced": bounced,
            "full_inbox": soft,
            "skipped": skipped,
            "complained": r["complained"] or 0,
            "unique_openers": r["unique_openers"] or 0,
            "unique_clickers": r["unique_clickers"] or 0,
            "unique_open_rate": ((r["unique_openers"] or 0) / delivered) if delivered else None,
            "unique_click_rate": ((r["unique_clickers"] or 0) / delivered) if delivered else None,
            "bounce_rate": (bounced / attempted) if attempted else None,
            "complaint_rate": ((r["complained"] or 0) / delivered) if delivered else None,
            "bounce_breakdown": [],
            "display_name_issues": check_display_name(r["from_display_name"], r["from_address"]),
            "header_issues": check_header_hygiene(r["message_id"], r["subject"]),
            # Mailgun's Events API never exposes List-Unsubscribe/-Post, so this
            # is unknowable here rather than failing -- declared so the
            # scorecard shrinks that pillar instead of penalising the campaign.
            "unsubscribe_issues": [],
            "technical_checks_unavailable": [
                "one-click unsubscribe headers (Mailgun's event data doesn't include them)"
            ],
            "subject_score": score_text(r["subject"]),
            # No message body is available from Mailgun, so content/layout
            # scoring genuinely can't run for these.
            "body_score": None,
            "has_plain_text": None,
            "open_quality": None,
            "click_quality": None,
            "open_tracking": bool(r["open_tracking"]),
            "click_tracking": bool(r["click_tracking"]),
            "tracking_open_setting": r["tracking_open_setting"],
            "tracking_click_setting": r["tracking_click_setting"],
            "tags": r["tags"],
            "source": "mailgun",
        })
        out[-1]["report_card"] = score_campaign(out[-1], None, settings)
    return out


def rate_trend_summary(series, window_days: int = 7) -> dict:
    """Current-vs-prior-window comparison and a plain "steady"/"volatile"
    read for a (date, numerator, denominator) series -- the numbers a chart
    alone still leaves you doing mental math for: is this actually getting
    better or worse, and is the latest daily number even meaningful or just
    noise from a small day's volume.

    Averages by summing numerators and denominators across the window (not
    by averaging daily rates), so a big send day isn't given the same weight
    as a 3-message day, and so events whose numerator and denominator land
    on different days -- bounce attribution lag -- still pair up correctly."""
    def window_rate(pts):
        num = sum(n for _, n, _ in pts)
        den = sum(d for _, _, d in pts)
        return (num / den) if den else None

    if not series:
        return {"latest": None, "latest_date": None, "avg_recent": None, "avg_prior": None,
                "delta": None, "stability": None, "recent_volume": 0}

    recent = series[-window_days:]
    prior = series[-2 * window_days:-window_days]
    avg_recent = window_rate(recent)
    avg_prior = window_rate(prior) if prior else None

    with_rate = [(d, n / den) for d, n, den in series if den]
    latest_date, latest_rate = with_rate[-1] if with_rate else (None, None)
    delta = (avg_recent - avg_prior) if (avg_recent is not None and avg_prior is not None) else None
    recent_volume = sum(d for _, _, d in recent)

    stability = None
    if avg_recent is not None and len([1 for _, _, d in recent if d]) >= 3:
        rates = [n / d for _, n, d in recent if d]
        mean = sum(rates) / len(rates)
        stdev = (sum((r - mean) ** 2 for r in rates) / len(rates)) ** 0.5
        # "Volatile" if day-to-day swings are large relative to the average
        # itself, OR in absolute terms for a near-zero average -- a rate
        # that's basically 0 most days with an occasional 1% spike is still
        # volatile even though "60% of a tiny number" reads as small.
        stability = "volatile" if (avg_recent > 0 and stdev > avg_recent * 0.6) or stdev > 0.01 else "steady"

    return {
        "latest": latest_rate, "latest_date": latest_date,
        "avg_recent": avg_recent, "avg_prior": avg_prior,
        "delta": delta, "stability": stability, "recent_volume": recent_volume,
    }


def health_score_series(conn, domain_id: int, days: int = 90):
    """List of (date_str, health_score_or_None) from domain_health_snapshots
    -- the one-number-combining-everything trend (pass rate + Gmail spam
    rate + bounce/complaint rate, see snapshot_domain_health's weights),
    for charting instead of four separate lines. Only as long as the
    snapshot history itself (snapshot_domain_health runs once per domain
    per run_analysis() call, so this lengthens naturally over time)."""
    since = (datetime.datetime.utcnow().date() - datetime.timedelta(days=days)).isoformat()
    rows = conn.execute(
        """SELECT snapshot_date, health_score FROM domain_health_snapshots
           WHERE domain_id=? AND snapshot_date >= ? ORDER BY snapshot_date""",
        (domain_id, since),
    ).fetchall()
    return [(r["snapshot_date"], r["health_score"]) for r in rows]


def recommend(conn, domain_id: int, domain_name: str, settings: dict, latest_report_end: int):
    run = current_policy_run(conn, domain_id)
    if run is None:
        return None

    p, pct = run["p"], run["pct"]
    days_stable = (epoch_day(latest_report_end) - epoch_day(run["observed_from"]))
    min_days_stable = int(settings["min_days_stable"])
    min_pass_rate = float(settings["min_pass_rate"])
    low_pass_rate = float(settings["low_pass_rate"])
    min_volume = int(settings["min_volume_for_recommendation"])
    rolling_window_days = int(settings["rolling_window_days"])
    ramp_steps = [int(x) for x in settings["ramp_steps"].split(",")]

    window_days = min(rolling_window_days, max(days_stable, 1))
    window_start = latest_report_end - window_days * 86400
    total, passed, rate = domain_window_stats(conn, domain_id, window_start, latest_report_end)

    if total < min_volume:
        return {
            "title": f"{domain_name}: insufficient recent volume for a recommendation",
            "detail": f"Only {total} msgs in the last {window_days}d at p={p}/pct={pct}. "
                      f"Need >= {min_volume} to trust the rate; will reassess as more reports arrive.",
        }

    if p == "none":
        if days_stable >= min_days_stable and rate >= min_pass_rate:
            return {
                "title": f"{domain_name}: ready to start enforcement (move p=none -> p=quarantine, pct=10)",
                "detail": f"{rate:.1%} pass over last {window_days}d ({total} msgs) at p=none for {days_stable}d "
                          f"(>= {min_days_stable}d threshold). Safe to begin the ramp.",
            }
        return {
            "title": f"{domain_name}: hold at p=none, monitoring",
            "detail": f"{rate:.1%} pass over last {window_days}d ({total} msgs); {days_stable}/{min_days_stable}d "
                      f"stability elapsed. Not yet ready to begin enforcement.",
        }

    if pct < 100:
        if rate < low_pass_rate:
            return {
                "title": f"{domain_name}: pass rate dropped at p={p}/pct={pct} -- investigate before ramping",
                "detail": f"{rate:.1%} pass over last {window_days}d ({total} msgs), below the {low_pass_rate:.0%} "
                          f"floor. See failure_investigation action items for likely culprits.",
            }
        if rate >= min_pass_rate and days_stable >= min_days_stable:
            next_steps = [s for s in ramp_steps if s > pct]
            next_pct = next_steps[0] if next_steps else 100
            return {
                "title": f"{domain_name}: safe to raise pct={pct} -> pct={next_pct}",
                "detail": f"Sustained {rate:.1%} pass over last {window_days}d ({total} msgs) at p={p}/pct={pct} "
                          f"for {days_stable}d (>= {min_days_stable}d threshold).",
            }
        return {
            "title": f"{domain_name}: hold at p={p}/pct={pct}",
            "detail": f"{rate:.1%} pass over last {window_days}d ({total} msgs); {days_stable}/{min_days_stable}d "
                      f"stability elapsed at this pct. Keep monitoring before ramping further.",
        }

    # pct == 100
    if p == "quarantine":
        if rate >= min_pass_rate and days_stable >= min_days_stable:
            return {
                "title": f"{domain_name}: ready to move p=quarantine -> p=reject",
                "detail": f"Sustained {rate:.1%} pass over last {window_days}d ({total} msgs) at "
                          f"p=quarantine/pct=100 for {days_stable}d.",
            }
        return {
            "title": f"{domain_name}: hold at p=quarantine/pct=100",
            "detail": f"{rate:.1%} pass over last {window_days}d ({total} msgs); {days_stable}/{min_days_stable}d "
                      f"stability elapsed. Not yet ready to move to p=reject.",
        }

    # p == 'reject', pct == 100 -- fully enforced
    return None


def eligible_known_senders(conn, settings: dict):
    """known_senders rows worth spending outbound-lookup budget on: excludes
    one-off/stray IPs and senders that stopped sending long ago. Shared by
    blocklist.py and compliance.py so both check the same real infrastructure.
    """
    min_volume = int(settings["blocklist_min_volume"])
    recent_cutoff = int(datetime.datetime.utcnow().timestamp()) - int(settings["blocklist_recent_days"]) * 86400
    return conn.execute(
        """SELECT DISTINCT ks.source_ip, ks.domain_id, d.name as domain_name
           FROM known_senders ks JOIN domains d ON d.id = ks.domain_id
           WHERE ks.classification != 'ignored'
             AND ks.total_msgs >= ?
             AND ks.last_seen >= ?""",
        (min_volume, recent_cutoff),
    ).fetchall()


def low_volume_failing_senders(conn, settings: dict):
    """known_senders rows BELOW eligible_known_senders' volume floor that have
    at least one failing message recently -- the exact shape (one-off IP,
    never reused) real spoofing/misconfiguration takes, which is precisely
    what that floor excludes from every lookup (PTR/WHOIS/DNSBL) today. Only
    used to widen PTR checks (cheap, local `dig`, no rate limit) -- NOT
    blocklist.py's DNSBL checks or WHOIS, both of which stay behind the
    stricter volume floor since upstream registries/DNSBL providers do
    rate-limit. See the catsofkochi.com case this was built for: 8 one-off
    IPs, each sent once, each invisible to every existing check."""
    min_volume = int(settings["blocklist_min_volume"])
    recent_cutoff = int(datetime.datetime.utcnow().timestamp()) - int(settings["blocklist_recent_days"]) * 86400
    return conn.execute(
        """SELECT DISTINCT ks.source_ip, ks.domain_id, d.name as domain_name
           FROM known_senders ks JOIN domains d ON d.id = ks.domain_id
           WHERE ks.classification != 'ignored'
             AND ks.total_msgs < ?
             AND ks.fail_msgs > 0
             AND ks.last_seen >= ?""",
        (min_volume, recent_cutoff),
    ).fetchall()


def upsert_system_action(conn, domain_id: int, category: str, ref_key, title: str, detail: str) -> None:
    row = conn.execute(
        """SELECT id FROM action_items
           WHERE domain_id = ? AND category = ? AND (ref_key IS ? OR ref_key = ?) AND status = 'open' AND kind = 'system_suggested'""",
        (domain_id, category, ref_key, ref_key),
    ).fetchone()
    if row:
        conn.execute(
            "UPDATE action_items SET title = ?, detail = ?, updated_at = datetime('now') WHERE id = ?",
            (title, detail, row["id"]),
        )
    else:
        conn.execute(
            """INSERT INTO action_items (domain_id, kind, category, ref_key, title, detail)
               VALUES (?, 'system_suggested', ?, ?, ?, ?)""",
            (domain_id, category, ref_key, title, detail),
        )


# (weight, threshold) per component, in health_score_from's argument order.
# threshold None = the value is already 0-1 good; negative = "higher is
# better", benchmarked against -threshold; positive = a rate where reaching
# the threshold scores 0.
HEALTH_WEIGHTS = (
    ("pass_rate", 20, None),
    ("postmaster_spam_rate", 25, 0.003),
    ("bounce_rate", 25, 0.05),
    ("complaint_rate", 10, 0.001),
    ("click_rate", 20, "click"),
)


def health_component_scores(values: dict, click_benchmark: float) -> dict:
    """{name: (component 0-1, weight)} for every component that has data --
    shared by the score itself and the verdict that names what's pulling it
    down, so the two can't disagree."""
    out = {}
    for name, weight, threshold in HEALTH_WEIGHTS:
        value = values.get(name)
        if value is None:
            continue
        if threshold is None:
            component = value
        elif threshold == "click":
            component = min(value / click_benchmark, 1.0)
        else:
            component = 1 - min(value / threshold, 1)
        out[name] = (component, weight)
    return out


def health_score_from(pass_rate, postmaster_spam_rate, bounce_rate, complaint_rate, click_rate,
                      click_benchmark: float):
    """The 0-100 composite (weights reordered 2026-09-24, jev Chapter 16:
    authentication ranks 4th behind complaints, bounces and engagement)."""
    parts = health_component_scores({
        "pass_rate": pass_rate, "postmaster_spam_rate": postmaster_spam_rate, "bounce_rate": bounce_rate,
        "complaint_rate": complaint_rate, "click_rate": click_rate,
    }, click_benchmark)
    total = sum(w for _, w in parts.values())
    return (sum(c * w for c, w in parts.values()) / total) * 100 if total else None


def snapshot_domain_health(conn, domain_id: int, domain_name: str, settings: dict) -> None:
    """Once-a-day composite health snapshot for this domain, stored in
    domain_health_snapshots. Reuses the same day-keyed history tables the
    dashboard's own trend charts already read (mailgun_daily_stats,
    ses_event_counts, postmaster_daily_stats/postmaster_stats) rather than
    adding a new collection path -- this is pure derived history, safe to
    recompute, and idempotent per domain per day via INSERT OR IGNORE.
    """
    today = datetime.datetime.utcnow().date().isoformat()
    already = conn.execute(
        "SELECT 1 FROM domain_health_snapshots WHERE domain_id=? AND snapshot_date=?",
        (domain_id, today),
    ).fetchone()
    if already:
        return

    min_volume = int(settings["health_score_min_volume"])

    now_epoch = int(datetime.datetime.utcnow().timestamp())
    window_start_epoch = now_epoch - 30 * 86400
    dmarc_total, _, pass_rate_raw = domain_window_stats(conn, domain_id, window_start_epoch, now_epoch)
    # domain_window_stats returns 0.0 (not None) when the window has ZERO
    # DMARC report volume -- indistinguishable, to a naive caller, from "every
    # message failed". A domain that's gone quiet (no DMARC reports arriving,
    # nothing being sent) would otherwise score as if it were failing 100% of
    # its mail, at this metric's heaviest weight below. Below the trust floor,
    # treat it as "not enough data" instead, same floor already used for
    # ramp recommendations (min_volume_for_recommendation).
    pass_rate = pass_rate_raw if dmarc_total >= min_volume else None

    pm_row = conn.execute(
        "SELECT spam_rate FROM postmaster_stats WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    postmaster_spam_rate = pm_row["spam_rate"] if pm_row and pm_row["spam_rate"] is not None else None

    since_day = (datetime.datetime.utcnow().date() - datetime.timedelta(days=30)).isoformat()
    mg_row = conn.execute(
        """SELECT SUM(accepted) as accepted, SUM(delivered) as delivered,
                  SUM(COALESCE(bounced, failed_perm)) as failed_perm, SUM(complained) as complained
           FROM mailgun_daily_stats WHERE domain_id=? AND day >= ?""",
        (domain_id, since_day),
    ).fetchone()
    ses_row = conn.execute(
        """SELECT SUM(delivered) as delivered, SUM(bounced) as all_bounced,
                  SUM(COALESCE(hard_bounced, bounced)) as bounced, SUM(complained) as complained
           FROM ses_event_counts WHERE domain_id=? AND day >= ?""",
        (domain_id, since_day),
    ).fetchone()
    combined_delivered = (mg_row["delivered"] or 0) + (ses_row["delivered"] or 0)
    combined_bounced = (mg_row["failed_perm"] or 0) + (ses_row["bounced"] or 0)
    combined_complained = (mg_row["complained"] or 0) + (ses_row["complained"] or 0)
    # Bounce denominator must be what was ATTEMPTED, not what was delivered --
    # a bounced message was never delivered, so dividing by delivered alone
    # can exceed 100% (a real row here recorded 6 bounces against 3 delivered
    # and stored bounce_rate=2.0, i.e. 200%, which then fed the health score
    # and the domain's Good/Bad/Ugly grade). Mailgun's own denominator is
    # `accepted`; SES's is delivered+bounced. Complaints stay over delivered,
    # since a complaint requires the message to have arrived.
    combined_attempted = (mg_row["accepted"] or 0) + (ses_row["delivered"] or 0) + (ses_row["all_bounced"] or 0)
    # Same low-volume trap as pass_rate above, one level worse: one stray
    # bounce with zero other traffic (a real case seen live -- 1 bounced,
    # 0 delivered) computes as a mathematically correct but meaningless
    # 100% bounce rate. Require real volume before trusting either ratio,
    # matching mailgun.py's own min_volume_for_rate guard on the same idea.
    bounce_rate = (min(combined_bounced / combined_attempted, 1.0)
                   if combined_attempted >= min_volume else None)
    complaint_rate = (combined_complained / combined_delivered
                       if combined_delivered >= min_volume else None)

    policy_p = policy_pct = None
    run = current_policy_run(conn, domain_id)
    if run:
        policy_p, policy_pct = run["p"], run["pct"]

    # Real newsletter engagement (unique-people click rate, not raw click
    # events -- same fix as _newsletter_reach's, jev/DECISIONS_LOG.md Chapter
    # 13), same 30-day window as the other components. Clicks over opens:
    # dmarctool_deliverability_model.md already established clicks are immune
    # to Apple Mail Privacy Protection's pixel pre-fetch, opens are not.
    # Benchmarked against the same nonprofit-sector click benchmark
    # campaign_score.py already grades individual newsletters against, so a
    # domain sending right at the sector median scores this component ~1.0,
    # not an arbitrary scale.
    click_benchmark = float(settings.get("campaign_click_benchmark", 0.033))
    recent_camps = [c for c in recent_campaigns(conn, domain_id, limit=200)
                     if c["send_day"] and c["send_day"] >= since_day and not c.get("delivery_data_missing")]
    eng_delivered = sum(c["delivered"] for c in recent_camps)
    eng_clicked = sum(c["unique_clickers"] for c in recent_camps)
    click_rate = eng_clicked / eng_delivered if eng_delivered >= min_volume else None

    # Reweighted 2026-09-24 (jev workflow Chapter 16, jev/DECISIONS_LOG.md):
    # the original weights put authentication (pass_rate) highest at 40,
    # despite the project's own deliverability research ranking it 4th --
    # "cheap, usually one-time ESP config" -- behind spam complaints, bounce
    # rate, and engagement, and had no engagement component at all. This
    # reorders the weights to match that already-established research
    # instead of contradicting it.
    health_score = health_score_from(pass_rate, postmaster_spam_rate, bounce_rate, complaint_rate, click_rate,
                                     click_benchmark)

    conn.execute(
        """INSERT OR IGNORE INTO domain_health_snapshots
           (domain_id, snapshot_date, pass_rate, postmaster_spam_rate, bounce_rate,
            complaint_rate, policy_p, policy_pct, health_score, click_rate)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (domain_id, today, pass_rate, postmaster_spam_rate, bounce_rate,
         complaint_rate, policy_p, policy_pct, health_score, click_rate),
    )


def run_analysis(conn, verbose: bool = True) -> None:
    settings = ensure_default_settings(conn)
    wall_now = datetime.datetime.utcnow()

    for domain in all_domains(conn):
        domain_id, domain_name = domain["id"], domain["name"]
        derive_policy_history(conn, domain_id)
        update_known_senders(conn, domain_id, domain_name, settings)
        snapshot_domain_health(conn, domain_id, domain_name, settings)

        latest_row = conn.execute(
            "SELECT MAX(date_end) as latest FROM reports WHERE domain_id = ?", (domain_id,)
        ).fetchone()
        latest_report_end = latest_row["latest"]

        findings = []
        if latest_report_end is not None:
            now_day = epoch_day(latest_report_end)
            findings += flag_new_and_failing_senders(conn, domain_id, domain_name, settings, now_day)
            findings += check_volume_spike(conn, domain_id, domain_name, settings)
            findings += detect_borrowed_sending_identity(conn, domain_id, domain_name, settings)
            findings += check_dkim_alignment_gap(conn, domain_id, domain_name, settings, latest_report_end)
        else:
            findings += check_no_report_history(conn, domain_id, domain_name)
        findings += check_staleness(conn, domain_id, domain_name, settings, wall_now)

        for f in findings:
            upsert_system_action(conn, domain_id, f["category"], f["ref_key"], f["title"], f["detail"])

        # Clear previously-open items whose underlying condition no longer holds --
        # every other check module in this codebase (compliance.py, blocklist.py,
        # dns_check.py, mailgun.py, postmaster.py, ses_account.py, etc.) dismisses
        # its own stale items the same way once a re-check comes back clean; these
        # four categories were missing that step, so e.g. a failing sender that
        # recovers, or a stale-data warning after ingestion resumes, stayed open forever.
        still_open = {(f["category"], f["ref_key"]) for f in findings}
        for category in ("new_sender", "failure_investigation", "borrowed_sending_identity"):
            open_items = conn.execute(
                "SELECT id, ref_key FROM action_items WHERE domain_id=? AND category=? AND status='open'",
                (domain_id, category),
            ).fetchall()
            for item in open_items:
                if (category, item["ref_key"]) not in still_open:
                    conn.execute(
                        "UPDATE action_items SET status='dismissed', resolved_at=datetime('now') WHERE id=?",
                        (item["id"],),
                    )
        for category in ("data_stale", "volume_spike", "dkim_alignment_gap", "no_report_history"):
            if not any(f["category"] == category for f in findings):
                conn.execute(
                    """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                       WHERE domain_id=? AND category=? AND status='open'""",
                    (domain_id, category),
                )

        rec = None
        if latest_report_end is not None:
            rec = recommend(conn, domain_id, domain_name, settings, latest_report_end)
        if rec:
            upsert_system_action(conn, domain_id, "ramp_recommendation", None, rec["title"], rec["detail"])
        else:
            conn.execute(
                """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                   WHERE domain_id=? AND category='ramp_recommendation' AND status='open'""",
                (domain_id,),
            )

        conn.commit()

        if verbose:
            print(f"\n=== {domain_name} ===")
            if latest_report_end is None:
                print("  no reports ingested yet")
                continue
            run = current_policy_run(conn, domain_id)
            print(f"  current policy (from reports): p={run['p']} pct={run['pct']} "
                  f"since {day_to_date(epoch_day(run['observed_from']))}")
            if rec:
                print(f"  -> {rec['title']}")
                print(f"     {rec['detail']}")
            else:
                print("  -> fully enforced (p=reject, pct=100) and no active recommendation")
            open_items = conn.execute(
                "SELECT category, title FROM action_items WHERE domain_id=? AND status='open' AND category != 'ramp_recommendation'",
                (domain_id,),
            ).fetchall()
            for item in open_items:
                print(f"  [{item['category']}] {item['title']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the DMARC analysis/recommendation engine")
    parser.parse_args()
    conn = get_connection()
    init_db(conn)
    run_analysis(conn)


if __name__ == "__main__":
    main()
