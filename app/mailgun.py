"""
Mailgun reputation + list-hygiene monitoring.

Pulls, for whichever domains DMARCTool already tracks (matched dynamically each
run against whatever domains actually exist on the Mailgun account -- root
domain or any subdomain, e.g. `mails.pattic.org` under tracked `pattic.org`):

  - delivered/bounced/complained/unsubscribed stats over a rolling window
    (Mailgun's own reputation numbers -- not a substitute for Postmaster Tools'
    Gmail-specific spam rate, since Gmail generally doesn't feed spam complaints
    back to third-party ESPs the way Yahoo does; treat this as a partial signal).
  - suppression lists (bounces/complaints/unsubscribes) -- literal addresses
    Mailgun has stopped sending to, which is the actual "clean your list" data:
    these are worth pruning from Listmonk too.
  - a delivered/failed breakdown by the real "From" identity in each message
    (via Mailgun's Events API), for domains where one Mailgun account is
    shared across several websites/campaigns (a common Aikyam setup) -- the
    stats/total endpoint above only gives one blended number for the whole
    Mailgun domain, which hides which specific sender identity is actually
    causing an elevated bounce/complaint rate. The same breakdown also shows
    mail whose From address is on another domain entirely (mailgun_foreign_from,
    see foreign_from_domains()).

Uses stdlib `urllib` (no new dependency) and the API key in secrets.env --
never hardcoded, never stored in the SQLite DB. If no key is configured, this
is a no-op (so the rest of the check pipeline isn't blocked on it).
"""

import argparse
import base64
import datetime
import email.utils
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from app.analysis import (ensure_default_settings, match_provider_domains, reattribute_provider_rows,
                          upsert_system_action)
from app.bounce_reasons import categorize_bounce
from app.config import get_secret
from app.dns_check import parse_dmarc_tags
from app.dns_lookup import txt as dns_txt
from app.public_suffix import registrable_domain
from app.db import get_connection, init_db

API_BASE = "https://api.mailgun.net/v3"
SUPPRESSION_KINDS = {"bounces": "bounce", "complaints": "complaint", "unsubscribes": "unsubscribe"}
MAX_WORKERS = 6


def _auth_header(api_key: str) -> str:
    return "Basic " + base64.b64encode(f"api:{api_key}".encode()).decode()


def _get(url: str, api_key: str, timeout: float = 15.0):
    req = urllib.request.Request(url, headers={"Authorization": _auth_header(api_key)})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read()), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except (urllib.error.URLError, TimeoutError) as e:
        return None, f"network error: {e}"


def _encode_multipart(fields: dict, attachments: list) -> tuple:
    """Hand-rolled multipart/form-data body (stdlib only, no `requests`
    dependency -- mechanical per RFC 7578, unlike AWS SigV4 which is the
    project's one justified non-stdlib exception). Returns (body_bytes,
    content_type_header). `attachments` is a list of (filename,
    content_bytes, content_type) tuples -- Mailgun's real field name for
    each is `attachment` (confirmed against Mailgun's own docs, not `file`
    or anything else), repeated once per file for multiple attachments
    (also confirmed against Mailgun's docs -- same form field name,
    multiple parts)."""
    boundary = "----DMARCToolBoundary" + base64.b16encode(email.utils.make_msgid().encode()).decode()[:16]
    parts = []
    for name, value in fields.items():
        parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n{value}\r\n'.encode()
        )
    for filename, content, content_type in attachments:
        parts.append(
            (f'--{boundary}\r\nContent-Disposition: form-data; name="attachment"; filename="{filename}"\r\n'
             f'Content-Type: {content_type}\r\n\r\n').encode() + content + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def send_message(mailgun_domain: str, api_key: str, from_addr: str, to_addr: str,
                  subject: str, text: str, html: str, cc_addr: str = None,
                  reply_to: str = None, timeout: float = 20.0, attachment=None):
    """Sends a single email via Mailgun's Messages API (POST {domain}/messages),
    same auth/base-URL conventions as every read-only call in this file --
    used by app.domain_report for the periodic plain-language owner reports.
    `to_addr`/`cc_addr` accept Mailgun's own comma-separated multi-address
    format directly. `reply_to`, when set, becomes the Reply-To header so
    replies reach a monitored inbox even though the From address isn't one.
    `attachment`, when given, is either a single (filename, content_bytes,
    content_type) tuple -- e.g. the generated PDF report -- or a list of
    such tuples (e.g. app.bounce_notify's separate hard-bounce/chronic
    CSVs), and switches the request to multipart/form-data; when None
    (every call site before multi-attachment support existed), behavior is
    byte-identical to before. Returns (message_id, error)."""
    url = f"{API_BASE}/{mailgun_domain}/messages"
    fields = {"from": from_addr, "to": to_addr, "subject": subject, "text": text, "html": html}
    if cc_addr:
        fields["cc"] = cc_addr
    if reply_to:
        # Mailgun sets arbitrary message headers via h:<Header-Name> fields.
        fields["h:Reply-To"] = reply_to
    if attachment:
        attachments = attachment if isinstance(attachment, list) else [attachment]
        data, content_type = _encode_multipart(fields, attachments)
    else:
        data = urllib.parse.urlencode(fields).encode()
        content_type = "application/x-www-form-urlencoded"
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={
            "Authorization": _auth_header(api_key),
            "Content-Type": content_type,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read()).get("id"), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode(errors='replace')}"
    except (urllib.error.URLError, TimeoutError) as e:
        return None, f"network error: {e}"


def list_mailgun_domains(api_key: str):
    """All domain names on the Mailgun account, or (None, error)."""
    names, url = [], f"{API_BASE}/domains?limit=300"
    while url:
        data, err = _get(url, api_key)
        if err:
            return None, err
        items = data.get("items", [])
        names.extend(d["name"] for d in items)
        nxt = data.get("paging", {}).get("next")
        url = nxt if nxt and items else None
    return names, None


def match_tracked_domains(conn, mailgun_domains):
    """{mailgun_domain_name: (domain_id, tracked_domain_name)} for whichever
    Mailgun domains correspond to a domain (or subdomain of one) already in
    DMARCTool -- recomputed fresh each run, so newly ingested domains are
    picked up automatically with no config change here. Which tracked domain
    owns a subdomain: see analysis.match_provider_domains.
    """
    return match_provider_domains(conn, mailgun_domains)


def _bucket_totals(bucket):
    return {
        "accepted": bucket.get("accepted", {}).get("total", 0),
        "delivered": bucket.get("delivered", {}).get("total", 0),
        "failed_perm": bucket.get("failed", {}).get("permanent", {}).get("total", 0),
        "failed_temp": bucket.get("failed", {}).get("temporary", {}).get("total", 0),
        "complained": bucket.get("complained", {}).get("total", 0),
        "unsubscribed": bucket.get("unsubscribed", {}).get("total", 0),
    }


def fetch_stats(mailgun_domain: str, api_key: str, window_days: int):
    """Returns (totals, daily, error). Mailgun's stats/total endpoint already
    buckets by day within the window -- `daily` is [(day_str, day_totals), ...]
    pulled from the same response instead of throwing that breakdown away."""
    url = f"{API_BASE}/{mailgun_domain}/stats/total?duration={window_days}d&" + "&".join(
        f"event={e}" for e in ("accepted", "delivered", "failed", "complained", "unsubscribed")
    )
    data, err = _get(url, api_key)
    if err:
        return None, None, err
    totals = {"accepted": 0, "delivered": 0, "failed_perm": 0, "failed_temp": 0, "complained": 0, "unsubscribed": 0}
    daily = []
    for bucket in data.get("stats", []):
        day_totals = _bucket_totals(bucket)
        for k, v in day_totals.items():
            totals[k] += v
        try:
            day_str = email.utils.parsedate_to_datetime(bucket["time"]).date().isoformat()
            daily.append((day_str, day_totals))
        except (KeyError, TypeError, ValueError):
            continue
    return totals, daily, None


METRICS_URL = "https://api.mailgun.net/v1/analytics/metrics"
BREAKDOWN_DAYS = 180  # re-read every run so older daily rows get their split too (metrics reach back further than 90 days)
_FAILURE_METRICS = ("permanent_failed_count", "hard_bounces_count", "soft_bounces_count",
                    "suppressed_bounces_count", "suppressed_unsubscribed_count", "suppressed_complaints_count")


def fetch_failure_breakdown(mailgun_domain: str, api_key: str, window_days: int):
    """{day: {"hard": n, "soft": n, "skipped": n}} from Mailgun's Metrics API --
    what each day's permanent failures actually were, which stats/total no
    longer says (its permanent sub-fields come back 0 while the total is 51).
    soft = Mailgun gave up on a temporary refusal, almost always a full
    mailbox (Gmail 452 4.2.2 "out of storage space"); Mailgun does NOT add these
    to its bounce list, so they're retried every send and never show up in a
    suppressions download. skipped = never sent at all, the address was already
    on a bounce/unsubscribe/complaint list. Neither reached a receiving server
    as a bad address, so neither belongs in a bounce rate. Found 2026-11-11 on
    theigniteindia.com: 136 "bounces" in two months, 0 hard, 136 soft, 2 skipped.
    Kept much longer than the ~5-day event log, so it backfills."""
    now = datetime.datetime.now(datetime.timezone.utc)
    body = {
        "start": email.utils.format_datetime(now - datetime.timedelta(days=window_days)),
        "end": email.utils.format_datetime(now),
        "resolution": "day", "dimensions": ["time"], "metrics": list(_FAILURE_METRICS),
        "filter": {"AND": [{"attribute": "domain", "comparator": "=",
                            "values": [{"label": mailgun_domain, "value": mailgun_domain}]}]},
    }
    req = urllib.request.Request(METRICS_URL, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": _auth_header(api_key), "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.reason}"
    except (urllib.error.URLError, TimeoutError) as e:
        return None, f"network error: {e}"
    out = {}
    for item in data.get("items") or []:
        m = item.get("metrics") or {}
        if not m.get("permanent_failed_count"):
            continue
        try:
            day = email.utils.parsedate_to_datetime(item["dimensions"][0]["value"]).date().isoformat()
        except (KeyError, IndexError, TypeError, ValueError):
            continue
        out[day] = {
            "hard": m.get("hard_bounces_count") or 0,
            "soft": m.get("soft_bounces_count") or 0,
            "skipped": sum(m.get(k) or 0 for k in ("suppressed_bounces_count", "suppressed_unsubscribed_count",
                                                   "suppressed_complaints_count")),
        }
    return out, None


def fetch_suppressions(mailgun_domain: str, kind: str, api_key: str):
    """All items for one suppression endpoint ('bounces'|'complaints'|'unsubscribes')."""
    items, url = [], f"{API_BASE}/{mailgun_domain}/{kind}?limit=300"
    while url:
        data, err = _get(url, api_key)
        if err:
            return None, err
        page = data.get("items", [])
        items.extend(page)
        nxt = data.get("paging", {}).get("next")
        url = nxt if nxt and page else None
    return items, None


def fetch_identity_breakdown(mailgun_domain: str, api_key: str, window_days: int):
    """Delivered/retried/failed counts per real "From" identity, via
    Mailgun's Events API -- fetch_stats() above only gives one blended
    number for the whole Mailgun domain, which hides the real picture when
    several different websites/campaigns share one Mailgun account (a
    common Aikyam setup: several beneficiary orgs' mail going out under one
    shared domain).

    Deduplicates by (recipient, message-id) before counting anything as a
    failure. Mailgun automatically retries a message that gets a temporary
    (4xx) response on a backoff schedule -- found via a real investigation
    that one recipient's 18 raw "failed" events were actually just 3 real
    messages, each retried 6 times after a temporary rejection, all 3 of
    which eventually delivered fine. Counting every retry attempt as its
    own failure would have overstated that identity's real failure rate by
    a wide margin. A message only counts as a genuine failure here if it
    never shows up as delivered at all; one that needed retries but got
    through is tracked separately as "retried_ok" -- worth knowing about
    (a slow/strict recipient server), but not a real problem.

    Groups by the actual From email address parsed out of each event's own
    message headers, not by whichever Mailgun domain the event happens to be
    filed under. Mailgun's own event-log retention is limited (usually
    ~30 days depending on plan), and events are heavier per-page than
    suppressions, so this is deliberately given its own, shorter window
    (mailgun_events_window_days) rather than reusing the full stats window.
    Returns ({email_address: {"display": name_or_None, "delivered": n,
    "retried_ok": n, "failed": n}}, [per-failure detail dicts], error) --
    the failure list carries one entry per message that never ultimately
    delivered (recipient, subject, plain-language category via
    bounce_reasons.categorize_bounce() using its LAST retry attempt, raw
    reason, bounce type, timestamp of that last attempt), so a reader can
    download exactly the addresses behind one identity+category combination
    instead of one combined CSV they'd have to filter by hand. The subject
    matters in its own right for an identity that sends the same templated
    report for many different underlying sites (e.g. Plausible Analytics'
    "Weekly report for <site>.org") -- it's the only place that site's name
    actually appears, since From/To never carry it."""
    begin = email.utils.format_datetime(
        datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=window_days)
    )
    delivered_keys = set()       # {(recipient, message_id)} -- eventually succeeded, however many attempts it took
    failed_attempts = {}         # (recipient, message_id) -> latest failure detail (ascending order => last write is the final attempt)
    identity_by_key = {}         # (recipient, message_id) -> (addr, display)

    for event in ("delivered", "failed"):
        url = (f"{API_BASE}/{mailgun_domain}/events?event={event}"
               f"&begin={urllib.parse.quote(begin)}&ascending=yes&limit=300")
        while url:
            data, err = _get(url, api_key)
            if err:
                return None, None, err
            items = data.get("items", [])
            for item in items:
                headers = (item.get("message") or {}).get("headers") or {}
                raw_from = headers.get("from")
                if not raw_from:
                    continue
                display, addr = email.utils.parseaddr(raw_from)
                addr = (addr or raw_from).lower()
                recipient = item.get("recipient", "")
                message_id = headers.get("message-id", "")
                key = (recipient, message_id)
                identity_by_key[key] = (addr, display)

                if event == "delivered":
                    delivered_keys.add(key)
                else:
                    ds = item.get("delivery-status") or {}
                    reason_text = ds.get("message") or ds.get("description") or item.get("reason") or ""
                    severity = item.get("severity")
                    bounce_type = {"permanent": "Permanent", "temporary": "Transient"}.get(severity)
                    occurred_at = None
                    ts = item.get("timestamp")
                    if ts:
                        occurred_at = datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")
                    failed_attempts[key] = {
                        "recipient": recipient,
                        "subject": headers.get("subject", ""),
                        "reason": reason_text,
                        "bounce_type": bounce_type,
                        "occurred_at": occurred_at,
                        "message_id": message_id,
                        "mailgun_reason": item.get("reason"),
                        "bounce_kind": ds.get("bounce-type"),
                    }
            nxt = data.get("paging", {}).get("next")
            url = nxt if nxt and items else None

    breakdown = {}
    failures = []
    for key in delivered_keys:
        addr, display = identity_by_key[key]
        entry = breakdown.setdefault(addr, {"display": None, "delivered": 0, "retried_ok": 0, "failed": 0})
        entry["delivered"] += 1
        if key in failed_attempts:
            entry["retried_ok"] += 1
        if display and not entry["display"]:
            entry["display"] = display

    for key, detail in failed_attempts.items():
        if key in delivered_keys:
            continue  # eventually succeeded -- already counted as retried_ok above, not a real failure
        addr, display = identity_by_key[key]
        entry = breakdown.setdefault(addr, {"display": None, "delivered": 0, "retried_ok": 0, "failed": 0})
        entry["failed"] += 1
        if display and not entry["display"]:
            entry["display"] = display
        failures.append({
            "from_address": addr,
            "recipient": detail["recipient"],
            "subject": detail["subject"],
            "category": categorize_bounce(detail["reason"], detail["bounce_type"]),
            "reason": detail["reason"],
            "bounce_type": detail["bounce_type"],
            "occurred_at": detail["occurred_at"],
            "message_id": detail["message_id"],
            "mailgun_reason": detail["mailgun_reason"],
            "bounce_kind": detail["bounce_kind"],
        })

    return breakdown, failures, None


def _identity_breakdown_note(breakdown: dict, window_days: int, top_n: int = 5) -> str:
    """Top-N failing identities as bullet lines, appended to the
    mailgun_reputation action item -- turns a single blended bounce rate
    into "who specifically is causing it" when a Mailgun domain is shared
    across several websites or campaigns. Only identities with at least one
    failure are considered; returns "" (no section added) when there's
    nothing to show, e.g. no matching event-log data for the window."""
    failing = {addr: c for addr, c in breakdown.items() if c["failed"] > 0}
    if not failing:
        return ""
    ranked = sorted(failing.items(), key=lambda kv: kv[1]["failed"], reverse=True)[:top_n]
    bullets = "\n".join(
        f"• {(c['display'] + ' <' + addr + '>') if c['display'] else addr}: "
        f"{c['failed']} of {c['delivered'] + c['failed']} failed "
        f"({c['failed'] / (c['delivered'] + c['failed']):.0%})"
        for addr, c in ranked
    )
    return f"\n\nBy sender identity (last {window_days}d):\n{bullets}"


# Messages from one other domain, within the event window, before it's
# raised: a single stray message is more likely a one-off test than a site
# set up to send that way.
MIN_FOREIGN_FROM_MESSAGES = 3


def foreign_from_domains(mailgun_domain: str, breakdown: dict) -> dict:
    """{registered From domain: {"addresses": [...], "sent": n}} for mail sent
    through `mailgun_domain` whose From address is on a different registered
    domain. Mailgun signs (DKIM) and bounces (SPF) that mail as the Mailgun
    domain, so it can never pass DMARC for the domain in its From line, and
    its bounces and complaints land on the Mailgun domain's reputation.
    Subdomains of the same organisation (blog.arpo.in via mails.arpo.in) align
    under relaxed alignment and aren't counted. Found 2026-11-26: Dil Se and
    Bharat Ingenuity's Ghost sites sending through aikyamsolve.org's SMTP
    login, and Parivartan's sign-up emails going out as noreply@mywebsite.com.
    Mailgun-routed (forwarded inbound) mail would show up here too; no domain
    on the account forwards today."""
    own = registrable_domain(mailgun_domain)
    found = {}
    for addr, c in breakdown.items():
        host = addr.rpartition("@")[2]
        if not host or registrable_domain(host) == own:
            continue
        entry = found.setdefault(registrable_domain(host), {"addresses": set(), "sent": 0})
        entry["addresses"].add(addr)
        entry["sent"] += c["delivered"] + c["failed"]
    return {d: {"addresses": sorted(e["addresses"]), "sent": e["sent"]}
            for d, e in found.items() if e["sent"] >= MIN_FOREIGN_FROM_MESSAGES}


def _dmarc_consequence(domain: str) -> str:
    """What the From domain's own DMARC record means for this mail, read live
    (the domain is often one Vigil doesn't track)."""
    records = dns_txt(f"_dmarc.{domain}")
    if records is None:
        return f"couldn't look up {domain}'s DMARC record just now"
    record = next((r for r in records if r.lower().startswith("v=dmarc1")), None)
    if record is None:
        return f"{domain} has no DMARC record, so receivers let it through without checking"
    p = parse_dmarc_tags(record).get("p", "").lower()
    if p == "reject":
        return f"{domain}'s DMARC policy is p=reject, so receivers that follow it refuse this mail"
    if p == "quarantine":
        return f"{domain}'s DMARC policy is p=quarantine, so receivers that follow it send this mail to spam"
    return f"{domain}'s DMARC policy is p=none, so it's delivered but counted as failing"


def update_foreign_from_item(conn, domain_id, domain_name, mailgun_domain, foreign, consequences, window_days):
    """Raises mailgun_foreign_from while this Mailgun domain's event window
    holds mail sent as another domain; clears it once it doesn't."""
    if not foreign:
        conn.execute(
            """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
               WHERE category='mailgun_foreign_from' AND ref_key=? AND status='open'""",
            (mailgun_domain,),
        )
        return
    tracked = {r["name"] for r in conn.execute("SELECT name FROM domains")}
    lines = []
    for dom, e in sorted(foreign.items(), key=lambda kv: -kv[1]["sent"]):
        lines.append(
            f"• {', '.join(e['addresses'])}: {e['sent']} message{'s' if e['sent'] != 1 else ''}. "
            f"{consequences.get(dom) or ''}"
            + (". " if consequences.get(dom) else "")
            + ("It's one of your tracked domains." if dom in tracked else "Vigil doesn't track this domain.")
        )
    upsert_system_action(
        conn, domain_id, "mailgun_foreign_from", mailgun_domain,
        f"{domain_name}: {mailgun_domain} is also sending as {', '.join(sorted(foreign))}",
        f"Mailgun's log for {mailgun_domain} over the last {window_days} days has mail whose From address is on "
        f"another domain:\n" + "\n".join(lines)
        + f"\nThis mail is signed and bounced as {mailgun_domain}, so it can't pass DMARC for the domain it says "
        f"it's from, and its bounces and complaints count against {mailgun_domain}.",
    )


def _stale(conn, mailgun_domain, recheck_hours):
    row = conn.execute(
        "SELECT MAX(checked_at) as last_checked FROM mailgun_stats WHERE mailgun_domain=?", (mailgun_domain,)
    ).fetchone()
    if row["last_checked"] is None:
        return True
    last_dt = datetime.datetime.strptime(row["last_checked"], "%Y-%m-%d %H:%M:%S")
    return last_dt < datetime.datetime.utcnow() - datetime.timedelta(hours=recheck_hours)


def _fetch_all(mailgun_domain, api_key, window_days, events_window_days):
    """All network I/O for one domain -- no DB access, safe to run concurrently."""
    stats, daily, stats_err = fetch_stats(mailgun_domain, api_key, window_days)
    suppressions = {}
    for endpoint, kind in SUPPRESSION_KINDS.items():
        items, err = fetch_suppressions(mailgun_domain, endpoint, api_key)
        suppressions[kind] = (items, err)
    identity, identity_failures, identity_err = fetch_identity_breakdown(mailgun_domain, api_key, events_window_days)
    breakdown, breakdown_err = fetch_failure_breakdown(mailgun_domain, api_key, max(window_days, BREAKDOWN_DAYS))
    return {"stats": (stats, stats_err), "daily": daily, "suppressions": suppressions,
            "identity": (identity, identity_failures, identity_err), "breakdown": (breakdown, breakdown_err)}


def _parse_mailgun_datetime(raw):
    """Mailgun stamps suppression created_at in RFC-2822 ('Wed, 04 Mar 2026
    16:21:19 UTC'), which sorts nonsensically as a string against our ISO
    timestamps. Normalise it to 'YYYY-MM-DD HH:MM:SS' (UTC) so suppressed_at is
    directly comparable to first_seen_at and the review watermark. Returns None
    if absent or unparseable, and callers COALESCE to first_seen_at."""
    if not raw:
        return None
    try:
        return email.utils.parsedate_to_datetime(raw).astimezone(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError):
        return None


def _suppression_watermark(conn, domain_id, mailgun_domain):
    """The cutoff for what counts as a NEW suppression: nothing older than this
    is 'new'. It's the later of (a) when we first started tracking this Mailgun
    domain's list -- so the whole pre-existing list imported on first connect
    isn't announced as 'new', which is exactly what confused people -- and (b)
    the last time the suppressions item was marked done/dismissed, i.e. the
    user's own 'I've reviewed and pruned up to here' line. After they mark
    done, only addresses suppressed AFTER that moment surface again."""
    base = conn.execute(
        "SELECT MIN(first_seen_at) m FROM mailgun_suppressions WHERE mailgun_domain=?",
        (mailgun_domain,),
    ).fetchone()["m"]
    ack = conn.execute(
        """SELECT MAX(resolved_at) m FROM action_items
           WHERE domain_id=? AND category='mailgun_new_suppressions' AND ref_key=? AND status IN ('done','dismissed')""",
        (domain_id, mailgun_domain),
    ).fetchone()["m"]
    candidates = [x for x in (base, ack) if x]
    return max(candidates) if candidates else None


def run_mailgun_checks(conn, verbose: bool = True) -> None:
    settings = ensure_default_settings(conn)
    api_key = get_secret("MAILGUN_API_KEY")
    if not api_key:
        if verbose:
            print("[mailgun] no MAILGUN_API_KEY in secrets.env -- skipping")
        return

    recheck_hours = int(settings["mailgun_recheck_hours"])
    window_days = int(settings["mailgun_stats_window_days"])
    events_window_days = int(settings["mailgun_events_window_days"])
    bounce_warn = float(settings["mailgun_bounce_rate_warn"])
    complaint_warn = float(settings["mailgun_complaint_rate_warn"])
    min_volume_for_rate = int(settings["mailgun_min_volume_for_rate"])

    mg_domains, err = list_mailgun_domains(api_key)
    if err:
        if verbose:
            print(f"[mailgun] could not list domains: {err}")
        return

    matches = match_tracked_domains(conn, mg_domains)
    if verbose:
        print(f"[mailgun] {len(matches)} Mailgun domain(s) match a tracked domain "
              f"(of {len(mg_domains)} on the account)")
    moved = reattribute_provider_rows(conn, matches, "mailgun")
    conn.commit()
    if moved and verbose:
        print(f"[mailgun] moved {moved} stored row(s)/item(s) to the tracked domain that owns them")

    to_check = [mg for mg in matches if _stale(conn, mg, recheck_hours)]
    if verbose:
        skipped = len(matches) - len(to_check)
        if skipped:
            print(f"[mailgun] {skipped} domain(s) checked recently, skipping")

    fetched = {}
    if to_check:
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(to_check))) as ex:
            fetched = dict(zip(
                to_check, ex.map(lambda mg: _fetch_all(mg, api_key, window_days, events_window_days), to_check)
            ))

    # Mail sent as other domains, with each one's DMARC record looked up here,
    # before the write loop below, so no transaction waits on DNS.
    foreign = {mg: foreign_from_domains(mg, fetched[mg]["identity"][0])
               for mg in to_check if not fetched[mg]["identity"][2]}
    consequences = {d: _dmarc_consequence(d) for doms in foreign.values() for d in doms}

    for mailgun_domain in to_check:
        domain_id, domain_name = matches[mailgun_domain]

        identity_breakdown, identity_failures, identity_err = fetched[mailgun_domain]["identity"]
        if identity_err:
            if verbose:
                print(f"[mailgun] {mailgun_domain}: identity breakdown fetch failed -- {identity_err}")
            identity_breakdown = {}
        else:
            conn.execute("DELETE FROM mailgun_identity_stats WHERE mailgun_domain=?", (mailgun_domain,))
            for addr, c in identity_breakdown.items():
                conn.execute(
                    """INSERT INTO mailgun_identity_stats
                       (domain_id, mailgun_domain, from_address, from_display, window_days, delivered, retried_ok, failed)
                       VALUES (?,?,?,?,?,?,?,?)""",
                    (domain_id, mailgun_domain, addr, c["display"], events_window_days,
                     c["delivered"], c["retried_ok"], c["failed"]),
                )
            conn.execute("DELETE FROM mailgun_identity_failures WHERE mailgun_domain=?", (mailgun_domain,))
            for f in identity_failures:
                conn.execute(
                    """INSERT INTO mailgun_identity_failures
                       (domain_id, mailgun_domain, from_address, recipient, subject, category, reason, bounce_type, occurred_at)
                       VALUES (?,?,?,?,?,?,?,?,?)""",
                    (domain_id, mailgun_domain, f["from_address"], f["recipient"], f["subject"], f["category"],
                     f["reason"], f["bounce_type"], f["occurred_at"]),
                )
            # The permanent history -- only final, permanent failures: a
            # temporary one may still deliver on retry (mailgun_deferrals
            # follows those).
            for f in identity_failures:
                if f["bounce_type"] != "Permanent" or not f["recipient"]:
                    continue
                conn.execute(
                    """INSERT OR IGNORE INTO mailgun_failure_log
                       (domain_id, mailgun_domain, recipient, message_id, from_address, subject, category,
                        reason, mailgun_reason, bounce_kind, occurred_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                    (domain_id, mailgun_domain, f["recipient"].lower(), f["message_id"] or "", f["from_address"],
                     f["subject"], f["category"], f["reason"], f["mailgun_reason"], f["bounce_kind"],
                     f["occurred_at"]),
                )
            update_foreign_from_item(conn, domain_id, domain_name, mailgun_domain, foreign[mailgun_domain],
                                     consequences, events_window_days)

        breakdown, breakdown_err = fetched[mailgun_domain]["breakdown"]
        if breakdown_err and verbose:
            print(f"[mailgun] {mailgun_domain}: failure breakdown fetch failed -- {breakdown_err}")

        def _split(day, failed_perm):
            """(soft, skipped, real bounces) for one day; all None if unknown,
            so readers fall back to failed_perm rather than guessing."""
            if breakdown is None:
                return None, None, None
            b = breakdown.get(day, {"soft": 0, "skipped": 0})
            return b["soft"], b["skipped"], max((failed_perm or 0) - b["soft"] - b["skipped"], 0)

        stats, err = fetched[mailgun_domain]["stats"]
        if err:
            if verbose:
                print(f"[mailgun] {mailgun_domain}: stats fetch failed -- {err}")
        else:
            soft_w = skipped_w = bounced_w = None
            if breakdown is not None:
                window_start = (datetime.datetime.utcnow().date() - datetime.timedelta(days=window_days)).isoformat()
                soft_w = sum(b["soft"] for d, b in breakdown.items() if d >= window_start)
                skipped_w = sum(b["skipped"] for d, b in breakdown.items() if d >= window_start)
                bounced_w = max(stats["failed_perm"] - soft_w - skipped_w, 0)
            conn.execute(
                """INSERT INTO mailgun_stats
                   (domain_id, mailgun_domain, window_days, accepted, delivered, failed_perm, failed_temp,
                    complained, unsubscribed, soft_bounced, skipped, bounced)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                (domain_id, mailgun_domain, window_days, stats["accepted"], stats["delivered"],
                 stats["failed_perm"], stats["failed_temp"], stats["complained"], stats["unsubscribed"],
                 soft_w, skipped_w, bounced_w),
            )
            accepted = stats["accepted"] or 0
            # Real bounces only: full inboxes and already-suppressed skips say
            # nothing about whether the addresses on the list exist.
            real_bounced = bounced_w if bounced_w is not None else stats["failed_perm"]
            bounce_rate = real_bounced / accepted if accepted else 0.0
            complaint_rate = stats["complained"] / accepted if accepted else 0.0
            if verbose:
                print(f"[mailgun] {mailgun_domain} ({domain_name}): {accepted} accepted, "
                      f"{bounce_rate:.2%} bounced, {complaint_rate:.2%} complained (last {window_days}d)")

            for day_str, day_totals in fetched[mailgun_domain]["daily"] or []:
                soft, skipped, bounced = _split(day_str, day_totals["failed_perm"])
                conn.execute(
                    """INSERT INTO mailgun_daily_stats
                       (domain_id, mailgun_domain, day, accepted, delivered, failed_perm, failed_temp,
                        complained, unsubscribed, soft_bounced, skipped, bounced)
                       VALUES (?,?,?,?,?,?,?,?,?,?,?,?)
                       ON CONFLICT(mailgun_domain, day) DO UPDATE SET
                         accepted=excluded.accepted, delivered=excluded.delivered,
                         failed_perm=excluded.failed_perm, failed_temp=excluded.failed_temp,
                         complained=excluded.complained, unsubscribed=excluded.unsubscribed,
                         soft_bounced=COALESCE(excluded.soft_bounced, soft_bounced),
                         skipped=COALESCE(excluded.skipped, skipped),
                         bounced=COALESCE(excluded.bounced, bounced)""",
                    (domain_id, mailgun_domain, day_str, day_totals["accepted"], day_totals["delivered"],
                     day_totals["failed_perm"], day_totals["failed_temp"], day_totals["complained"],
                     day_totals["unsubscribed"], soft, skipped, bounced),
                )
            # Older days already stored (outside the stats window) get their
            # split too -- the metrics API reaches back further than stats/total.
            for day_str, b in (breakdown or {}).items():
                conn.execute(
                    """UPDATE mailgun_daily_stats SET soft_bounced=?, skipped=?,
                         bounced=MAX(failed_perm - ? - ?, 0)
                       WHERE mailgun_domain=? AND day=?""",
                    (b["soft"], b["skipped"], b["soft"], b["skipped"], mailgun_domain, day_str),
                )

            # Only flag a RATE once enough mail was sent to make the percentage
            # mean something. Without this floor, 1 bounce out of 11 accepted
            # reads as an alarming "9% bounced" and re-appears every cycle until
            # that single bounce ages out of the window -- pure low-volume noise
            # that confused both the operator and the client. Same volume-bar
            # discipline the blocklist/DKIM/SPF checks already use.
            if accepted >= min_volume_for_rate and (bounce_rate >= bounce_warn or complaint_rate >= complaint_warn):
                upsert_system_action(
                    conn, domain_id, "mailgun_reputation", mailgun_domain,
                    f"{domain_name}: Mailgun bounce/complaint rate is elevated ({mailgun_domain})",
                    f"{bounce_rate:.2%} bounced, {complaint_rate:.2%} complained over the last {window_days}d "
                    f"({accepted} accepted). Check list quality before sending more."
                    + _identity_breakdown_note(identity_breakdown, events_window_days),
                )
            else:
                conn.execute(
                    """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                       WHERE category='mailgun_reputation' AND ref_key=? AND status='open'""",
                    (mailgun_domain,),
                )

        for endpoint, kind in SUPPRESSION_KINDS.items():
            items, err = fetched[mailgun_domain]["suppressions"][kind]
            if err:
                if verbose:
                    print(f"[mailgun] {mailgun_domain}/{endpoint}: fetch failed -- {err}")
                continue
            for item in items:
                address = item.get("address")
                if not address:
                    continue
                # Normalise Mailgun's RFC-2822 created_at to a sortable ISO
                # timestamp, and keep it fresh on conflict so rows imported
                # before this normalisation existed get backfilled on this run.
                conn.execute(
                    """INSERT INTO mailgun_suppressions
                       (domain_id, mailgun_domain, email, kind, reason, suppressed_at)
                       VALUES (?,?,?,?,?,?)
                       ON CONFLICT(mailgun_domain, email, kind) DO UPDATE SET
                         suppressed_at=excluded.suppressed_at, last_checked_at=datetime('now')""",
                    (domain_id, mailgun_domain, address, kind, item.get("error"),
                     _parse_mailgun_datetime(item.get("created_at"))),
                )
            if verbose and items:
                print(f"[mailgun] {mailgun_domain}/{endpoint}: {len(items)} total")

        # What's genuinely NEW is decided by suppression DATE against the review
        # watermark, not "have we stored this address before" -- which is what
        # made the whole pre-existing list get announced as new on first import.
        # Only addresses suppressed after the watermark (first-tracked time, or
        # the last time the item was marked done) count.
        watermark = _suppression_watermark(conn, domain_id, mailgun_domain)
        counts = {"bounce": 0, "complaint": 0}
        for row in conn.execute(
            """SELECT kind, COUNT(*) n FROM mailgun_suppressions
               WHERE mailgun_domain=? AND kind IN ('bounce','complaint')
                 AND (? IS NULL OR COALESCE(suppressed_at, first_seen_at) > ?)
               GROUP BY kind""",
            (mailgun_domain, watermark, watermark),
        ).fetchall():
            counts[row["kind"]] = row["n"]
        new_bounces, new_complaints = counts["bounce"], counts["complaint"]

        if new_complaints or new_bounces:
            since = f" since you last reviewed on {watermark[:10]}" if watermark else ""
            upsert_system_action(
                conn, domain_id, "mailgun_new_suppressions", mailgun_domain,
                f"{domain_name}: new Mailgun suppressions ({mailgun_domain})",
                f"{new_bounces} address(es) bounced and {new_complaints} complained{since} -- these won't "
                f"receive mail from Mailgun anymore. Download the \"new only\" suppressions CSV on this domain's "
                f"page to get exactly these (not the whole history again), prune them from Listmonk/Ghost, then "
                f"mark this done. (Leave them on Mailgun's own suppression list -- that list is what protects "
                f"your reputation.)",
            )
        else:
            # Nothing new since the watermark -> clear any lingering item so the
            # historical-list-imported-as-new case (and any handled batch) goes
            # away on its own instead of sitting open.
            conn.execute(
                """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                   WHERE category='mailgun_new_suppressions' AND ref_key=? AND status='open'""",
                (mailgun_domain,),
            )

    conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Pull Mailgun stats and suppression lists for tracked domains")
    parser.parse_args()
    conn = get_connection()
    init_db(conn)
    run_mailgun_checks(conn)


if __name__ == "__main__":
    main()
