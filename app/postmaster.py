"""
Google Postmaster Tools v2 integration.

Pulls, for whichever domains DMARCTool already tracks and that are VERIFIED in
your Postmaster Tools account (matched dynamically each run, same pattern as
mailgun.py -- no hardcoded domain list):

  - USER_REPORTED_SPAM_RATE (the SPAM_RATE metric) -- Gmail's own real
    spam-complaint rate. This is the number Gmail's sender guidelines say must
    stay under 0.30%, ideally under 0.10%. Nothing else in this tool can
    produce this number; DMARC reports and Mailgun's own complaint rate are
    both just proxies for it.
  - delivery error rate/count.
  - the full compliance verdict from `complianceStatus` -- Google's own
    COMPLIANT / NEEDS_WORK judgment on SPF+DKIM, DMARC alignment/policy, TLS
    encryption, DNS records (PTR), one-click/honor-unsubscribe, and an overall
    deliverability verdict.

Uses stdlib `urllib` only. Needs GOOGLE_POSTMASTER_CLIENT_ID/SECRET and a
GOOGLE_POSTMASTER_REFRESH_TOKEN in secrets.env (see app/postmaster_auth.py for
the one-time browser authorization that produces the refresh token). If any
of those are missing, this is a no-op.
"""

import argparse
import datetime
import json
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from app.analysis import (ensure_default_settings, likely_causal_senders, match_provider_domains,
                          reattribute_provider_rows, upsert_system_action)
from app.config import get_secret
from app.db import get_connection, init_db
from app.labels import POSTMASTER_REQUIREMENT_LABELS
from app.public_suffix import registrable_domain

API_BASE = "https://gmailpostmastertools.googleapis.com/v2"
TOKEN_URL = "https://oauth2.googleapis.com/token"
MAX_WORKERS = 6

# Metrics confirmed to work with no `filter` needed against the live API.
# AUTH_SUCCESS_RATE / TLS_ENCRYPTION_RATE / FEEDBACK_LOOP_SPAM_RATE all require
# a `filter` string whose exact syntax isn't documented and wasn't worth
# guessing further -- complianceStatus already covers auth alignment and TLS
# with a plain COMPLIANT/NEEDS_WORK verdict, which is the more actionable form
# of that data anyway.
STATS_METRICS = {"spam_rate": "SPAM_RATE", "delivery_error_rate": "DELIVERY_ERROR_RATE",
                  "delivery_error_count": "DELIVERY_ERROR_COUNT"}

# Google's published "keep under" spam-rate line (0.10%). When Postmaster marks
# USER_REPORTED_SPAM_RATE as NEEDS_WORK but the MEASURED rate is at/below this,
# the verdict is a low-volume/data-confidence artifact (Gmail hasn't seen enough
# mail to score it), not real complaints -- the same shape as DELIVERABILITY's
# MESSAGE_VOLUME_LOW. Raising an action item then produces the nonsensical
# "0.000% spam, needs work, prune your list" flag the user hit, so we don't.
RECOMMENDED_SPAM_RATE_CEILING = 0.001

AUTH_REQUIREMENTS = {"DMARC_ALIGNMENT", "SPF_AND_DKIM"}


def _overall_verdict_note(conn, postmaster_domain, failing, measured, window_days):
    """Names what Google's overall "not compliant" verdict is made of: the
    other requirements it marks NEEDS_WORK in the same check. A subdomain can
    fail the spam rate on its parent's complaints (ats.aikyamjobs.org: 0.000%
    of its own, flagged from the same check as aikyamjobs.org at 0.3%+), so
    that case names the parent's rate too."""
    if not failing:
        return ""
    names = ", ".join(POSTMASTER_REQUIREMENT_LABELS.get(r, r).lower() for r in failing)
    note = f" This is Google's overall verdict; what it marks as failing: {names}."
    if "USER_REPORTED_SPAM_RATE" in failing and measured is not None:
        parent = registrable_domain(postmaster_domain)
        row = conn.execute(
            "SELECT spam_rate FROM postmaster_stats WHERE postmaster_domain=? ORDER BY checked_at DESC LIMIT 1",
            (parent,),
        ).fetchone() if parent != postmaster_domain else None
        if (measured <= RECOMMENDED_SPAM_RATE_CEILING and row and row["spam_rate"] is not None
                and row["spam_rate"] > RECOMMENDED_SPAM_RATE_CEILING):
            note += (f" This domain's own spam rate is {measured:.3%} but {parent}'s is {row['spam_rate']:.3%}, "
                     f"so Google is likely judging {parent} as a whole.")
        else:
            note += f" Measured spam rate: {measured:.3%} over the last {window_days}d."
    return note


def _refresh_access_token():
    client_id = get_secret("GOOGLE_POSTMASTER_CLIENT_ID")
    client_secret = get_secret("GOOGLE_POSTMASTER_CLIENT_SECRET")
    refresh_token = get_secret("GOOGLE_POSTMASTER_REFRESH_TOKEN")
    if not (client_id and client_secret and refresh_token):
        return None, "missing GOOGLE_POSTMASTER_CLIENT_ID/SECRET/REFRESH_TOKEN in secrets.env"
    data = urllib.parse.urlencode({
        "client_id": client_id, "client_secret": client_secret,
        "refresh_token": refresh_token, "grant_type": "refresh_token",
    }).encode()
    req = urllib.request.Request(TOKEN_URL, data=data, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())["access_token"], None
    except (urllib.error.HTTPError, urllib.error.URLError) as e:
        return None, f"token refresh failed: {e}"


def _get(url, access_token, timeout=15.0):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {access_token}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read()), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode()[:200]}"
    except (urllib.error.URLError, TimeoutError) as e:
        return None, f"network error: {e}"


def _post(url, body, access_token, timeout=15.0):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read()), None
    except urllib.error.HTTPError as e:
        return None, f"HTTP {e.code}: {e.read().decode()[:200]}"
    except (urllib.error.URLError, TimeoutError) as e:
        return None, f"network error: {e}"


def list_verified_domains(access_token):
    """VERIFIED domain names on the Postmaster Tools account, or (None, error)."""
    names, url = [], f"{API_BASE}/domains?pageSize=100"
    while url:
        data, err = _get(url, access_token)
        if err:
            return None, err
        for d in data.get("domains", []):
            if d.get("verificationState") == "VERIFIED":
                names.append(d["name"].replace("domains/", "", 1))
        tok = data.get("nextPageToken")
        url = f"{API_BASE}/domains?pageSize=100&pageToken={tok}" if tok else None
    return names, None


# --- Registering a new domain, end to end -----------------------------------
# Proving DNS ownership of a domain (e.g. via the generic, cross-product
# Google Site Verification API) is NOT the same as Postmaster Tools tracking
# it -- confirmed the hard way 2026-09-17: a domain can have its ownership
# fully verified and STILL never appear in list_verified_domains() above,
# because Postmaster keeps its own separate domain registry. create() below
# is the missing step that actually registers a domain in THAT registry;
# verify() then checks Postmaster's own verification state, which (usefully)
# reuses whatever cross-product ownership proof the account already holds --
# in the confirmed case, verify() succeeded immediately with zero new DNS
# record, because ownership had already been proven earlier. get_verification_
# token() is the fallback for when it hasn't: the real, domain-specific TXT
# value to hand the user. All three are native Postmaster Tools v2 endpoints
# (Developer Preview per Google's own discovery doc), using the SAME
# postmaster.domain scope this file has always requested -- no extra OAuth
# scope needed for any of this.
def create_domain(access_token, domain_name: str):
    """Registers `domain_name` in this Postmaster Tools account's domain
    registry (unverified). Returns (ok: bool, error). Idempotent: Google
    returns 409 ALREADY_EXISTS if it's already registered, which is treated
    as success, not an error."""
    data, err = _post(f"{API_BASE}/domains", {"domainId": domain_name}, access_token)
    if err:
        if "409" in err or "ALREADY_EXISTS" in err:
            return True, None
        return False, err
    return True, None


def verify_domain(access_token, domain_name: str, method: str = "TXT"):
    """Attempt to move `domain_name` from UNVERIFIED to VERIFIED. Returns
    (verified: bool, error). Reuses whatever DNS-ownership proof the account
    already holds for this exact domain -- if that proof already exists (from
    an earlier Postmaster or Search-Console-style verification), this
    succeeds with no new DNS record required. A verification failure because
    no proof exists yet is the ordinary, expected case -- reported as
    (False, None), not an error; safe to call every cycle until it succeeds."""
    data, err = _post(f"{API_BASE}/domains/{domain_name}:verify", {"verificationMethod": method}, access_token)
    if err:
        return False, None
    return True, None


def get_domain_verification_token(access_token, domain_name: str, method: str = "TXT"):
    """(token, error) -- the exact DNS TXT record VALUE Postmaster Tools
    itself expects for `domain_name` (Postmaster's own token endpoint, not the
    generic Site Verification API -- same underlying convention, but this is
    the one actually tied to this domain's registration here). Stable per
    domain; safe to cache."""
    data, err = _get(f"{API_BASE}/domains/{domain_name}/verificationToken?verificationMethod={method}", access_token)
    if err:
        return None, err
    return data.get("token"), None


def match_tracked_domains(conn, pm_domains):
    """Same dynamic root-or-subdomain matching used for Mailgun."""
    return match_provider_domains(conn, pm_domains)


def fetch_stats(domain, access_token, window_days):
    today = datetime.date.today()
    start = today - datetime.timedelta(days=window_days)
    date_range = {
        "start": {"year": start.year, "month": start.month, "day": start.day},
        "end": {"year": today.year, "month": today.month, "day": today.day},
    }
    body = {
        "metricDefinitions": [
            {"name": key, "baseMetric": {"standardMetric": metric}}
            for key, metric in STATS_METRICS.items()
        ],
        "timeQuery": {"dateRanges": {"dateRanges": [date_range]}},
        "aggregationGranularity": "OVERALL",
    }
    data, err = _post(f"{API_BASE}/domains/{domain}/domainStats:query", body, access_token)
    if err:
        return None, err
    values = {}
    for stat in data.get("domainStats", []):
        value = stat.get("value", {})
        values[stat["metric"]] = value.get("floatValue", value.get("intValue"))
    return values, None


def fetch_daily_spam_rate(domain, access_token, window_days):
    """Day-by-day SPAM_RATE (not the OVERALL aggregate from fetch_stats) so we
    can build our own trend history -- Postmaster Tools has no separate
    "history" endpoint, just this same query with DAILY granularity.

    Note: Google's daily breakdown lags behind the OVERALL rolling number by a
    day or two (and skips days without enough volume to report), so the most
    recent 1-3 days here may look better than the current headline spam rate
    actually is -- the headline (fetch_stats) number stays authoritative.
    """
    today = datetime.date.today()
    start = today - datetime.timedelta(days=window_days)
    date_range = {
        "start": {"year": start.year, "month": start.month, "day": start.day},
        "end": {"year": today.year, "month": today.month, "day": today.day},
    }
    days, page_token = [], None
    while True:
        body = {
            "metricDefinitions": [{"name": "spam_rate", "baseMetric": {"standardMetric": "SPAM_RATE"}}],
            "timeQuery": {"dateRanges": {"dateRanges": [date_range]}},
            "aggregationGranularity": "DAILY",
            "pageSize": 200,
        }
        if page_token:
            body["pageToken"] = page_token
        data, err = _post(f"{API_BASE}/domains/{domain}/domainStats:query", body, access_token)
        if err:
            return None, err
        for stat in data.get("domainStats", []):
            date = stat.get("date")
            if date is None:
                continue
            value = stat.get("value", {})
            day_str = f"{date['year']:04d}-{date['month']:02d}-{date['day']:02d}"
            days.append((day_str, value.get("floatValue")))
        page_token = data.get("nextPageToken")
        if not page_token:
            break
    return days, None


def fetch_compliance(domain, access_token):
    data, err = _get(f"{API_BASE}/domains/{domain}/complianceStatus", access_token)
    if err:
        return None, err
    compliance = data.get("complianceData", {})
    rows = [(row["requirement"], row["status"]["status"], None) for row in compliance.get("rowData", [])]
    for key, field in (
        ("ONE_CLICK_UNSUBSCRIBE", "oneClickUnsubscribeVerdict"),
        ("HONOR_UNSUBSCRIBE", "honorUnsubscribeVerdict"),
    ):
        verdict = compliance.get(field, {}).get("status", {}).get("status")
        if verdict:
            rows.append((key, verdict, None))
    deliverability = compliance.get("deliverabilityStatusVerdict", {})
    d_status = deliverability.get("state", {}).get("status")
    if d_status:
        rows.append(("DELIVERABILITY", d_status, deliverability.get("reason")))
    return rows, None


def _stale(conn, postmaster_domain, recheck_hours):
    row = conn.execute(
        "SELECT MAX(checked_at) as last_checked FROM postmaster_stats WHERE postmaster_domain=?",
        (postmaster_domain,),
    ).fetchone()
    if row["last_checked"] is None:
        return True
    last_dt = datetime.datetime.strptime(row["last_checked"], "%Y-%m-%d %H:%M:%S")
    return last_dt < datetime.datetime.utcnow() - datetime.timedelta(hours=recheck_hours)


def _fetch_all(domain, access_token, window_days):
    stats, stats_err = fetch_stats(domain, access_token, window_days)
    compliance, compliance_err = fetch_compliance(domain, access_token)
    daily, daily_err = fetch_daily_spam_rate(domain, access_token, window_days)
    return {"stats": (stats, stats_err), "compliance": (compliance, compliance_err), "daily": (daily, daily_err)}


def _check_missing_domains(conn, access_token, verified_names: set, min_volume: int, recent_days: int,
                            verbose: bool) -> None:
    """Tracked domains with real, recent Gmail-reported volume (per DMARC
    aggregate reports already ingested -- no extra network call needed to
    find candidates) that are NOT verified on this Postmaster Tools account,
    meaning their spam-rate and compliance signals are completely invisible
    to every check in this file. Reminder only above a real volume bar -- a
    domain barely touching Gmail isn't worth registering.

    `verified_names` MUST be the raw set of verified domain-name strings
    (pm_domains from list_verified_domains), checked by EXACT name -- not
    match_tracked_domains()'s domain_id attribution, which can fold a
    verified subdomain into a tracked ANCESTOR domain (the right behaviour
    for attributing traffic stats when the subdomain has no report of its
    own, but wrong here: before 2026-11-13 it caused a real, confirmed
    bug where ats.aikyamjobs.org's own verification was invisible to this
    check because match_tracked_domains() had already attributed the name
    "ats.aikyamjobs.org" to the APEX domain's id instead of its own).

    Also attempts the fix automatically via create_domain()+verify_domain()
    (native Postmaster Tools endpoints -- see the comment above create_domain
    for why both steps are needed) -- so getting a domain into Postmaster
    Tools can happen with zero visits to postmaster.google.com. Falls back to
    handing over the exact DNS TXT record (get_domain_verification_token)
    when ownership isn't already established some other way."""
    recent_cutoff = int(datetime.datetime.utcnow().timestamp()) - recent_days * 86400
    rows = conn.execute(
        """SELECT d.id as domain_id, d.name as domain_name, SUM(rr.count) as vol
           FROM report_records rr
           JOIN reports r ON r.id = rr.report_id
           JOIN domains d ON d.id = r.domain_id
           WHERE r.org_name = 'google.com' AND r.date_end >= ?
           GROUP BY d.id
           HAVING vol >= ?""",
        (recent_cutoff, min_volume),
    ).fetchall()

    # Only domains genuinely still unresolved after this round belong in the
    # "don't touch" set below -- one that just got auto-verified must NOT be
    # protected from the dismiss step, or its old open reminder would linger
    # forever alongside the explicit 'done' update just below.
    still_missing_ids = set()
    for row in rows:
        domain_id, domain_name, vol = row["domain_id"], row["domain_name"], row["vol"]
        if domain_name in verified_names:
            continue  # already verified (by its own exact name) as of the list fetched earlier this run

        created, create_err = create_domain(access_token, domain_name)
        verified = verify_domain(access_token, domain_name)[0] if created else False

        if verified:
            conn.execute(
                "UPDATE postmaster_verification_tokens SET verified_at=datetime('now') WHERE domain_id=?",
                (domain_id,),
            )
            conn.execute(
                """UPDATE action_items SET status='done', resolved_at=datetime('now')
                   WHERE domain_id=? AND category='postmaster_domain_missing' AND status='open'""",
                (domain_id,),
            )
            if verbose:
                print(f"[postmaster] {domain_name}: registered and verified automatically -- will show as "
                      f"verified once Postmaster's own domain list next refreshes")
            continue  # don't raise a reminder for something that just got fixed

        still_missing_ids.add(domain_id)

        cached = conn.execute(
            "SELECT token FROM postmaster_verification_tokens WHERE domain_id=?", (domain_id,)
        ).fetchone()
        if cached:
            token, token_err = cached["token"], None
        else:
            token, token_err = get_domain_verification_token(access_token, domain_name)
            if token:
                conn.execute(
                    "INSERT INTO postmaster_verification_tokens (domain_id, token) VALUES (?,?)",
                    (domain_id, token),
                )

        record_note = (
            f"Add this exact DNS TXT record at the root of {domain_name}: `{token}`. Once it's live, this "
            f"tool checks automatically every cycle and completes verification for you -- no need to visit "
            f"postmaster.google.com at all."
        ) if token else (
            f"Couldn't register/fetch the verification record yet ({create_err or token_err or 'no reason given'}). "
            f"Add this domain manually at postmaster.google.com in the meantime."
        )

        upsert_system_action(
            conn, domain_id, "postmaster_domain_missing", None,
            f"{domain_name}: sending real Gmail volume but not added to Postmaster Tools",
            f"Gmail reported seeing {vol} message(s) using this domain's name over the last {recent_days} days, "
            f"but this domain isn't verified on this Postmaster Tools account -- so its Gmail spam rate and "
            f"compliance status (SPF/DKIM, DMARC, unsubscribe, deliverability) are completely invisible to "
            f"every check in this tool. {record_note}",
        )

    if still_missing_ids:
        placeholders = ",".join("?" * len(still_missing_ids))
        conn.execute(
            f"""UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                WHERE category='postmaster_domain_missing' AND status='open'
                  AND domain_id NOT IN ({placeholders})""",
            tuple(still_missing_ids),
        )
    else:
        conn.execute(
            """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
               WHERE category='postmaster_domain_missing' AND status='open'"""
        )
    if verbose:
        print(f"[postmaster] {len(still_missing_ids)} domain(s) still missing from Postmaster Tools "
              f"(>= {min_volume} Gmail msg(s) in last {recent_days}d)")


def run_postmaster_checks(conn, verbose: bool = True) -> None:
    settings = ensure_default_settings(conn)
    access_token, err = _refresh_access_token()
    if err:
        if verbose:
            print(f"[postmaster] {err} -- skipping")
        return

    recheck_hours = int(settings["postmaster_recheck_hours"])
    window_days = int(settings["postmaster_stats_window_days"])

    pm_domains, err = list_verified_domains(access_token)
    if err:
        if verbose:
            print(f"[postmaster] could not list domains: {err}")
        return

    matches = match_tracked_domains(conn, pm_domains)
    if verbose:
        print(f"[postmaster] {len(matches)} verified domain(s) match a tracked domain "
              f"(of {len(pm_domains)} verified on the account)")
    moved = reattribute_provider_rows(conn, matches, "postmaster")
    conn.commit()
    if moved and verbose:
        print(f"[postmaster] moved {moved} stored row(s)/item(s) to the tracked domain that owns them")

    # Reminder for tracked domains with real Gmail volume that aren't verified
    # here at all -- cheap (only reads already-ingested DMARC data + the
    # domain list just fetched above), so it runs every cycle regardless of
    # the per-domain staleness gate below.
    _check_missing_domains(
        conn, access_token, set(pm_domains),
        min_volume=int(settings["postmaster_missing_min_volume"]),
        recent_days=int(settings["postmaster_missing_recent_days"]),
        verbose=verbose,
    )
    conn.commit()

    to_check = [d for d in matches if _stale(conn, d, recheck_hours)]
    if verbose:
        skipped = len(matches) - len(to_check)
        if skipped:
            print(f"[postmaster] {skipped} domain(s) checked recently, skipping")

    fetched = {}
    if to_check:
        with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(to_check))) as ex:
            fetched = dict(zip(
                to_check, ex.map(lambda d: _fetch_all(d, access_token, window_days), to_check)
            ))

    for postmaster_domain in to_check:
        domain_id, domain_name = matches[postmaster_domain]

        stats, stats_err = fetched[postmaster_domain]["stats"]
        if stats_err:
            if verbose:
                print(f"[postmaster] {postmaster_domain}: stats fetch failed -- {stats_err}")
        else:
            spam_rate = stats.get("spam_rate")
            conn.execute(
                """INSERT INTO postmaster_stats
                   (domain_id, postmaster_domain, window_days, spam_rate, delivery_error_rate, delivery_error_count)
                   VALUES (?,?,?,?,?,?)""",
                (domain_id, postmaster_domain, window_days, spam_rate,
                 stats.get("delivery_error_rate"), stats.get("delivery_error_count")),
            )
            if verbose:
                pct = f"{spam_rate:.3%}" if spam_rate is not None else "?"
                print(f"[postmaster] {postmaster_domain} ({domain_name}): spam rate {pct} (last {window_days}d)")

        daily, daily_err = fetched[postmaster_domain]["daily"]
        if daily_err:
            if verbose:
                print(f"[postmaster] {postmaster_domain}: daily history fetch failed -- {daily_err}")
        else:
            for day_str, day_rate in daily:
                conn.execute(
                    """INSERT INTO postmaster_daily_stats (domain_id, postmaster_domain, day, spam_rate)
                       VALUES (?,?,?,?)
                       ON CONFLICT(postmaster_domain, day) DO UPDATE SET spam_rate=excluded.spam_rate""",
                    (domain_id, postmaster_domain, day_str, day_rate),
                )

        compliance, comp_err = fetched[postmaster_domain]["compliance"]
        if comp_err:
            if verbose:
                print(f"[postmaster] {postmaster_domain}: compliance fetch failed -- {comp_err}")
            continue

        for requirement, status, reason in compliance:
            conn.execute(
                """INSERT INTO postmaster_compliance (domain_id, postmaster_domain, requirement, status, reason)
                   VALUES (?,?,?,?,?)""",
                (domain_id, postmaster_domain, requirement, status, reason),
            )
            if verbose:
                print(f"[postmaster]   {requirement}: {status}" + (f" ({reason})" if reason else ""))

            ref_key = f"{postmaster_domain}:{requirement}"
            failing = [req for req, st, _ in compliance if st == "NEEDS_WORK" and req != "DELIVERABILITY"]
            # A spam-rate 'needs work' verdict is only a real, actionable
            # problem when the MEASURED rate is actually elevated. At/below
            # Google's recommended ceiling it's a data-confidence artifact on
            # low Gmail volume -- record the status for the dashboard, but don't
            # raise (or keep) an action item claiming people are marking you as
            # spam when the number is 0%.
            measured = stats.get("spam_rate") if stats else None
            flag = status == "NEEDS_WORK" and not (
                (requirement == "USER_REPORTED_SPAM_RATE"
                 and measured is not None and measured <= RECOMMENDED_SPAM_RATE_CEILING)
                # DELIVERABILITY's own MESSAGE_VOLUME_LOW reason IS the data-confidence
                # signal itself (Google saying outright "not enough mail to judge this"),
                # no measured-rate comparison needed -- the comment above already named
                # this as "the same shape" but never actually covered it, so a domain
                # with every other requirement COMPLIANT still got a permanent
                # "needs work" flag for having too little volume, which is exactly the
                # nonsensical case this whole check exists to avoid.
                or reason == "MESSAGE_VOLUME_LOW"
            )
            if flag:
                spam_note = ""
                if requirement == "USER_REPORTED_SPAM_RATE" and stats and stats.get("spam_rate") is not None:
                    spam_note = f" (measured spam rate: {stats['spam_rate']:.3%} over the last {window_days}d)"
                causal_note = ""
                # A currently-failing sender can only explain an authentication
                # verdict, so the overall-deliverability flag lists them only when
                # one of those is failing too. It used to list them whatever the
                # cause: aikyamjobs.org's (spam rate only) named recipients'
                # security filters as the "possible cause" (fixed 2026-11-25).
                if requirement in AUTH_REQUIREMENTS or (
                    requirement == "DELIVERABILITY" and reason == "SENDER_NOT_COMPLIANT"
                    and AUTH_REQUIREMENTS & set(failing)
                ):
                    causal = likely_causal_senders(conn, domain_id, domain_name, settings, skip_lookup=False)
                    if causal:
                        bullets = "\n".join(
                            f"• {c['source_ip']} ({c['pass_rate']:.0%} pass, {c['total']} msgs) -- {c['icon']} {c['headline']}"
                            for c in causal
                        )
                        causal_note = f"\n\nPossible cause -- currently-failing sending source(s):\n{bullets}"
                verdict_note = ""
                if requirement == "DELIVERABILITY" and reason == "SENDER_NOT_COMPLIANT":
                    verdict_note = _overall_verdict_note(conn, postmaster_domain, failing, measured, window_days)
                upsert_system_action(
                    conn, domain_id, "postmaster_compliance", ref_key,
                    f"{domain_name}: Gmail flags {requirement.replace('_', ' ').lower()} as needing work",
                    f"Google's Postmaster Tools reports this as NEEDS_WORK for {postmaster_domain}."
                    f"{spam_note}" + (f" Reason: {reason}." if reason else "") + verdict_note + causal_note,
                )
            else:
                conn.execute(
                    """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                       WHERE category='postmaster_compliance' AND ref_key=? AND status='open'""",
                    (ref_key,),
                )

    conn.commit()


def main() -> None:
    parser = argparse.ArgumentParser(description="Pull Postmaster Tools stats and compliance status")
    parser.parse_args()
    conn = get_connection()
    init_db(conn)
    run_postmaster_checks(conn)


if __name__ == "__main__":
    main()
