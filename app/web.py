"""
Dashboard. Run with: ./venv/bin/uvicorn app.web:app --host 127.0.0.1 --port 8787

One card per domain on the overview, a full detail page per domain (DNS vs. reports,
recommendation, pass-rate trend, known senders, open action items, manual log), and
a settings page for the recommendation thresholds.

A background scheduler re-runs analysis + DNS checks every few hours while this
process is up, in addition to the explicit "run now" button and automatic re-run
after each ingest.
"""

import csv
import email.utils
from html import escape as _html_escape
import io
import json as _json
import re
import secrets
import shutil
import tempfile
import threading
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date as _date, datetime as _datetime, timedelta as _timedelta, timezone as _timezone
from pathlib import Path

from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from app.analysis import (
    all_domains, bounce_category_breakdown, current_policy_run, daily_pass_series, display_name_summary,
    domain_window_stats, day_to_date, epoch_day, ensure_default_settings, guess_sender_identity,
    get_ip_label, ip_label_map, set_ip_label,
    health_score_series, likely_causal_senders, mailgun_daily_series, portfolio_daily_pass_series,
    postmaster_daily_series, provider_breakdown, rate_trend_summary, recent_campaigns,
    recent_mailgun_campaigns, run_analysis,
    sending_cadence, ses_daily_series, sending_stream_breakdown, subscriber_engagement_summary,
    mark_subscribers_reviewed,
)
from app.access_log import prune_old_access_log, record_access, recent_access_log
from app.bounce_reasons import categorize_bounce
from app.actions import log_action, resolve_action, set_scheduled_sends_paused
from app.blocklist import run_blocklist_checks, run_domain_blocklist_checks
from app.charts import (
    disposition_donut_chart, email_verdict_donut, health_score_sparkline, metric_trend_chart, pass_rate_sparkline,
    provider_stacked_bar_chart, spam_rate_sparkline, vibe_distribution_donut, volume_bar_chart,
)
from app.compliance import flatten_spf_tree, run_compliance_checks
from app.config import get_secret
from app.db import get_connection, get_or_create_domain, init_db
from app.dns_check import check_domain, discover_untracked_subdomains, run_dns_checks
from app.cert_check import run_cert_checks
from app.public_suffix import registrable_domain
from app.domain_expiry import days_until, expiry_phrase, run_domain_expiry_checks
from app.system_status import (
    email_status, humanize_hours, record_sweep_finish, record_sweep_start, sweep_status,
)
from app.domain_report import (
    all_report_groups, create_report_group, delete_report_group, get_report_settings, preview_domain_report,
    preview_group_report, report_period_for_domain, report_period_for_group, run_report_emails,
    save_group_settings, save_report_settings, send_group_report_now, send_report_now, set_domain_group,
)
from app.listmonk import run_listmonk_content_sync, run_listmonk_blocklist_sync
from app.lookalike import VERDICT_LABELS as LOOKALIKE_VERDICT_LABELS, findings_for_domain, run_lookalike_checks
from app.mailgun import run_mailgun_checks, send_message, _suppression_watermark as _mailgun_suppression_watermark
from app.mailgun_campaigns import run_mailgun_campaign_sync
from app.mailgun_deferrals import deferral_summary, deferral_verdict
from app.mx_check import run_mx_checks
from app.pct_watch import latest_pct_watch, reporter_label, run_pct_watch
from app.settings_roadmap import (ROADMAP_INTRO, UNUSED_INCLUDE_MIN_MSGS, incoming_mail_status, leftover_tags,
                                  settings_roadmap, shared_sending_domain, unused_spf_includes)
from app.postmaster import run_postmaster_checks
from app.chronic_bounces import run_chronic_bounce_checks, chronic_transient_bounces, full_inbox_summary
from app.bounce_notify import build_notification, last_notification, pending_notify_counts, record_notification_sent
from app.subscriber_notify import (build_notification as build_subscriber_notification,
                                    last_notification as last_subscriber_notification,
                                    pending_notify_count as pending_subscriber_notify_count,
                                    record_notification_sent as record_subscriber_notification_sent)
from app.domain_expiry_notify import (build_notification as build_expiry_notification,
                                       last_notification as last_expiry_notification,
                                       record_notification_sent as record_expiry_notification_sent)
from app.email_verifier import verify_email
from app.known_bad import known_bad_map, known_bad_counts
from app.ses_account import run_ses_account_checks
from app.ses_events import run_ses_event_ingest, _suppression_watermark as _ses_suppression_watermark
from app.safe_browsing import run_safe_browsing_checks
from app.source_classification import (
    blocked_at_recipient, classify_sources, caught_impersonation, enrich_impersonation_whois, low_volume_failing_rollup,
)
from app.source_view import (
    portfolio_senders_needing_attention, shared_cause_verdict, source_action_guide, source_overview,
)
from app.mta_sts import run_mta_sts_checks
from app.report_authorization import latest_report_auth, run_report_auth_checks
from app.watchlist import build_watchlist
from app.ingest import ingest_source
from app.imap_ingest import run_imap_ingest
from app.labels import (
    SETTINGS_GROUPS, SETTINGS_META, category_help, category_label, category_remediation, classification_help,
    classification_label, dns_status_help, dns_status_label, explain_policy,
    postmaster_remediation, postmaster_requirement_label, top_categories,
)
from app.verdicts import (
    dns_history_verdict, domain_vibe_verdict, full_inbox_story, mailgun_verdict, postmaster_verdict, provider_verdict,
    report_auth_verdict,
    senders_verdict, ses_account_verdict, ses_identity_verdict, ses_verdict, spf_dkim_verdict, stream_verdict,
)

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


def static_version(filename: str) -> int:
    """File mtime as a cache-busting query string value for /static/<filename>.
    Without this, a CSS/JS change here can render correctly on localhost
    (fresh from disk) while still showing stale/broken on the public
    vigil.aikyamfellows.org hostname behind the Cloudflare Tunnel -- both
    Cloudflare's own edge cache (which caches static file extensions like
    .css/.js by default) and the browser's own HTTP cache key on the exact
    URL, so a plain reload can keep reusing an old cached copy under the
    old URL forever. Changing the file changes its mtime, which changes the
    URL every template that references it renders, which busts both caches
    at once -- no manual Cloudflare cache purge needed after a deploy."""
    try:
        return int((BASE_DIR / "static" / filename).stat().st_mtime)
    except FileNotFoundError:
        return 0


templates.env.globals.update({
    "static_version": static_version,
    "explain_policy": explain_policy,
    "category_label": category_label,
    "category_help": category_help,
    "classification_label": classification_label,
    "classification_help": classification_help,
    "dns_status_label": dns_status_label,
    "expiry_phrase": expiry_phrase,
    "lookalike_verdict_label": lambda v: LOOKALIKE_VERDICT_LABELS.get(v, v),
    "dns_status_help": dns_status_help,
    "postmaster_requirement_label": postmaster_requirement_label,
    "category_remediation": category_remediation,
    "pct_reporter_label": reporter_label,
    "roadmap_intro": ROADMAP_INTRO,
    "postmaster_remediation": postmaster_remediation,
    "csrf_token": lambda request: request.state.csrf_token,
})

CLASSIFICATIONS = ["unclassified", "ses_newsletter", "ses_pool", "mailgun", "workspace", "primary_domain", "suspicious", "ignored"]

CSRF_COOKIE_NAME = "csrf_token"

async def csrf_protect(request: Request):
    """CSRF check (double-submit cookie): every state-changing request must
    carry a csrf_token form field matching this browser's csrf_token cookie.
    The cookie's value never leaves this app's own pages, so a third-party
    page can't know what value to forge into a hidden POST.

    Deliberately a DEPENDENCY, not middleware. Reading the body inside a
    BaseHTTPMiddleware consumes it, and Starlette does not replay it for the
    endpoint -- so every form POST silently arrived with zero fields. That
    broke /settings (saved nothing), /ingest and the manual log (422), and
    would have wiped recipient emails on the report-settings form, whose
    fields default to Form(""). As a dependency it shares the endpoint's own
    Request, whose parsed form Starlette caches, so reading it here is free
    and the endpoint still sees everything.
    """
    if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
        return
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    form = await request.form()
    submitted = form.get("csrf_token")
    if not cookie_token or not submitted or not secrets.compare_digest(cookie_token, str(submitted)):
        raise HTTPException(
            status_code=403,
            detail="This form's security check failed (missing or expired) -- reload the page and try again.",
        )


app = FastAPI(title="DMARCTool", dependencies=[Depends(csrf_protect)])
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")

_scheduler = BackgroundScheduler()

# Reference point for app/system_status.py's stale-checks banner before any
# sweep has finished in this process's lifetime. Naive UTC, like the DB's
# datetime('now') timestamps it's compared against.
_APP_STARTED_AT = _datetime.utcnow()

# Serialises the full check sweep so a manual "Refresh now" and the 6-hourly
# job never write the DB at the same time. Non-blocking acquire: if a sweep is
# already running, a second trigger just skips rather than piling up.
_checks_lock = threading.Lock()


def run_all_checks(conn, trigger: str = "manual") -> bool:
    """The full refresh sweep, shared by the background job and the "Refresh
    now" button. Deliberately excludes run_report_emails() -- sending mail to
    third parties is a scheduled action, never something a manual refresh
    should trigger. Returns False (and does nothing) if a sweep is already in
    progress. Each check swallows its own errors, so one flaky network call
    can't abort the rest."""
    if not _checks_lock.acquire(blocking=False):
        return False
    try:
        run_id = record_sweep_start(conn, trigger)
        for step in (
            run_imap_ingest,  # pull new DMARC reports from the mailbox FIRST, so this sweep analyses them
            run_analysis, run_dns_checks, run_pct_watch,  # pct watch reads this cycle's fresh DNS + reports
            discover_untracked_subdomains, run_blocklist_checks, run_domain_blocklist_checks,
            run_compliance_checks, run_mx_checks, run_mailgun_checks, run_mailgun_campaign_sync, run_postmaster_checks,
            run_ses_event_ingest, run_ses_account_checks, run_listmonk_content_sync, run_listmonk_blocklist_sync,
            run_chronic_bounce_checks,  # after mailgun/ses checks above, so it sees this cycle's fresh suppressions
            run_safe_browsing_checks, run_mta_sts_checks, run_report_auth_checks,
            run_lookalike_checks, run_domain_expiry_checks, run_cert_checks, enrich_impersonation_whois,
            warm_recipient_blocks,  # last: reads every report this sweep ingested
        ):
            try:
                step(conn, verbose=False)
            except Exception as e:  # one flaky check shouldn't sink the whole sweep
                print(f"[refresh] {getattr(step, '__name__', step)} failed: {e}")
        record_sweep_finish(conn, run_id)
        return True
    finally:
        _checks_lock.release()


@app.middleware("http")
async def audit_middleware(request: Request, call_next):
    """Issues the CSRF cookie and records every request (app.access_log).
    Deliberately does NOT touch the request body -- see csrf_protect()."""
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    request.state.csrf_token = cookie_token or secrets.token_urlsafe(32)

    response = await call_next(request)

    if not cookie_token:
        response.set_cookie(CSRF_COOKIE_NAME, request.state.csrf_token, httponly=True, samesite="lax",
                             max_age=60 * 60 * 24 * 365)
    if not request.url.path.startswith("/static/"):
        record_access(get_connection(), request, response.status_code)
    return response


@app.on_event("startup")
def _startup():
    conn = get_connection()
    init_db(conn)
    ensure_default_settings(conn)

    def _job():
        c = get_connection()
        run_all_checks(c, trigger="scheduled")  # the full sweep (shared with the Refresh button)
        # Scheduled-only, never part of a manual refresh: sending mail to third
        # parties, and log pruning.
        run_report_emails(c, verbose=False)
        prune_old_access_log(c, retention_days=int(ensure_default_settings(c)["access_log_retention_days"]))

    # next_run_time matters: APScheduler's interval trigger otherwise waits a
    # full interval before its FIRST run, so every service restart pushed the
    # periodic job 6 hours further out. On a laptop that restarts often (and
    # sleeps), it may have almost never fired -- which is why the SES event
    # queue was able to build a 25k backlog and why no scheduled report email
    # had ever gone out. Start it a minute after boot instead, then every 6h.
    _scheduler.add_job(
        _job, "interval", hours=6, id="periodic_refresh", replace_existing=True,
        next_run_time=_datetime.now() + _timedelta(minutes=1),
    )
    _scheduler.start()


@app.on_event("shutdown")
def _shutdown():
    _scheduler.shutdown(wait=False)


def _fmt_date(epoch_ts):
    return day_to_date(epoch_day(epoch_ts)) if epoch_ts is not None else None


def build_domain_summary(conn, domain_row, settings):
    domain_id, name = domain_row["id"], domain_row["name"]

    latest_dns = conn.execute(
        "SELECT * FROM dns_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    latest_expiry = conn.execute(
        "SELECT * FROM domain_expiry_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    expiry_days_left = days_until(latest_expiry["expires_at"]) if latest_expiry and latest_expiry["expires_at"] else None
    report_run = current_policy_run(conn, domain_id)
    latest_report = conn.execute(
        "SELECT MAX(date_end) as latest FROM reports WHERE domain_id=?", (domain_id,)
    ).fetchone()
    last_ingested = _fmt_date(latest_report["latest"])

    window_days = int(settings["rolling_window_days"])
    window_total, window_rate = None, None
    if latest_report["latest"]:
        window_start = latest_report["latest"] - window_days * 86400
        total, passed, rate = domain_window_stats(conn, domain_id, window_start, latest_report["latest"])
        window_total = total
        window_rate = rate if total else None

    rec_row = conn.execute(
        "SELECT title FROM action_items WHERE domain_id=? AND category='ramp_recommendation' AND status='open'",
        (domain_id,),
    ).fetchone()

    open_counts = {}
    for row in conn.execute(
        """SELECT category, COUNT(*) as n FROM action_items
           WHERE domain_id=? AND status='open' AND category != 'ramp_recommendation'
           GROUP BY category""",
        (domain_id,),
    ):
        open_counts[row["category"]] = row["n"]
    top_issues, extra_issues_count = top_categories(open_counts, limit=3)

    latest_health = conn.execute(
        "SELECT * FROM domain_health_snapshots WHERE domain_id=? ORDER BY snapshot_date DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    health_score = latest_health["health_score"] if latest_health else None
    vibe_status, vibe_text = domain_vibe_verdict(health_score, latest_health,
                                                 float(settings.get("campaign_click_benchmark", 0.033)))

    card_sparkline_svg = None
    health_series = health_score_series(conn, domain_id, days=30)
    if len(health_series) >= 2:
        card_sparkline_svg = health_score_sparkline(health_series, width=280, height=48)

    return {
        "name": name,
        "pinned": bool(domain_row["pinned"]),
        "health_score": health_score,
        "vibe_status": vibe_status,
        "vibe_text": vibe_text,
        "card_sparkline_svg": card_sparkline_svg,
        "dns_status": latest_dns["status"] if latest_dns else "unknown",
        "dns_match": bool(latest_dns["matches_expected"]) if latest_dns and latest_dns["matches_expected"] is not None else None,
        "dns_p": latest_dns["parsed_p"] if latest_dns else None,
        "dns_pct": latest_dns["parsed_pct"] if latest_dns else None,
        "report_p": report_run["p"] if report_run else None,
        "report_pct": report_run["pct"] if report_run else None,
        "report_since": _fmt_date(report_run["observed_from"]) if report_run else None,
        "window_days": window_days,
        "window_total": window_total,
        "window_rate": window_rate,
        "window_low_volume": window_total is not None and window_total < int(settings["health_score_min_volume"]),
        "last_ingested": last_ingested,
        "open_counts": open_counts,
        "top_issues": top_issues,
        "extra_issues_count": extra_issues_count,
        "rec_title": rec_row["title"] if rec_row else None,
        "expiry_date": latest_expiry["expires_at"] if latest_expiry else None,
        "expiry_days_left": expiry_days_left,
        "expiry_warn_days": int(settings["domain_expiry_warn_days"]),
    }


# Our own mail blocked after a recipient's security filter changed it
# (source_classification.blocked_at_recipient). ~4 s across the portfolio and
# only changes when new reports arrive, so it's cached against the newest
# report id and warmed at the end of every sweep instead of on page load.
_recipient_blocks_cache = {"key": None, "rows": []}


def recipient_blocks(conn) -> list:
    key = conn.execute("SELECT MAX(id) FROM reports").fetchone()[0]
    if _recipient_blocks_cache["key"] != key:
        _recipient_blocks_cache["rows"] = blocked_at_recipient(conn)
        _recipient_blocks_cache["key"] = key
    return _recipient_blocks_cache["rows"]


def warm_recipient_blocks(conn, verbose: bool = False) -> None:
    recipient_blocks(conn)


def build_portfolio_overview(conn, domains: list) -> dict:
    """Cross-domain security signals that don't show up on any single
    domain's own card -- meant to answer "what needs attention across
    everything" in one glance instead of clicking into each of 15+ domains
    one at a time (the exact ad-hoc SQL this replaces got run by hand
    several times over the course of building this tool). The no-DMARC/
    stale/weakened/MTA-STS-broken counts are derived from the same
    build_domain_summary() data already computed for the grid below --
    no extra queries needed, since open_counts already carries every
    category. Only the cross-domain "suspicious" sender list is genuinely
    new data: a manually-flagged IP is exactly the kind of thing worth
    seeing across the whole portfolio at once, not just when it happens to
    resurface on another domain's own page."""
    no_dmarc = [d["name"] for d in domains if d["dns_status"] == "missing"]
    stale = [d["name"] for d in domains if "data_stale" in d["open_counts"]]
    weakened = [d["name"] for d in domains if "dns_policy_weakened" in d["open_counts"]]
    mta_sts_broken = [d["name"] for d in domains if "mta_sts_broken" in d["open_counts"]]
    expiring_soon = sorted(
        (d for d in domains if d["expiry_days_left"] is not None and d["expiry_days_left"] <= d["expiry_warn_days"]),
        key=lambda d: d["expiry_days_left"],
    )

    suspicious = conn.execute(
        """SELECT DISTINCT d.name as domain_name, ks.source_ip FROM known_senders ks
           JOIN domains d ON d.id = ks.domain_id
           WHERE ks.classification = 'suspicious'
           ORDER BY d.name, ks.source_ip"""
    ).fetchall()
    suspicious_by_ip = {}
    for row in suspicious:
        suspicious_by_ip.setdefault(row["source_ip"], []).append(row["domain_name"])

    # Portfolio-wide reminders for the Settings roadmap's fix-it-yourself rows
    # (see app/settings_roadmap.py) -- one line each here rather than an action
    # item per domain, so e.g. 32 domains with leftover record tags don't all
    # turn "needs attention" over something harmless.
    google_dkim_off = [d["name"] for d in domains if "google_dkim_not_signing" in d["open_counts"]]
    http_tracking = [r["name"] for r in conn.execute(
        """SELECT DISTINCT d.name FROM mailgun_domain_settings m JOIN domains d ON d.id = m.domain_id
           WHERE m.web_scheme = 'http' AND m.click_tracking = 1 ORDER BY d.name"""
    ).fetchall()]
    leftover = []
    unused_spf = []
    mx_split, mx_bounces, mx_backup, shared_sending = [], [], [], []
    for d in conn.execute("SELECT id, name FROM domains ORDER BY name").fetchall():
        mx = incoming_mail_status(conn, d["id"], d["name"])
        kind = mx[4] if mx else None
        if kind == "split":
            mx_split.append(d["name"])
        elif kind == "no_route" and mx[0] == "change":
            mx_bounces.append(d["name"])
        elif kind == "backup":
            mx_backup.append(d["name"])
        if shared_sending_domain(conn, d["id"], d["name"]):
            shared_sending.append(d["name"])
        dns = conn.execute(
            "SELECT txt_value FROM dns_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (d["id"],)
        ).fetchone()
        if dns and leftover_tags(dns["txt_value"]):
            leftover.append(d["name"])
        apex = conn.execute(
            "SELECT spf_domain, lookup_tree FROM spf_checks WHERE domain_id=? AND spf_domain=? "
            "ORDER BY checked_at DESC LIMIT 1", (d["id"], d["name"]),
        ).fetchone()
        if apex:
            total, unused = unused_spf_includes(conn, d["id"], d["name"], [dict(apex)])
            if total >= UNUSED_INCLUDE_MIN_MSGS and unused:
                unused_spf.append(d["name"])

    return {
        "no_dmarc": no_dmarc,
        "stale": stale,
        "weakened": weakened,
        "mta_sts_broken": mta_sts_broken,
        "expiring_soon": [{"name": d["name"], "days_left": d["expiry_days_left"]} for d in expiring_soon],
        "suspicious_by_ip": suspicious_by_ip,
        "google_dkim_off": google_dkim_off,
        "http_tracking": http_tracking,
        "unused_spf": unused_spf,
        "leftover_tags": leftover,
        "mx_split": mx_split,
        "mx_bounces": mx_bounces,
        "mx_backup": mx_backup,
        "shared_sending": shared_sending,
        "recipient_blocks": _group_recipient_blocks(recipient_blocks(conn)),
    }


def _group_recipient_blocks(rows: list) -> list:
    """One badge per (domain, filter) for the overview -- INKY alone runs
    six IPs for the same three recipients, which would otherwise be six
    near-identical badges."""
    groups = {}
    for r in rows:
        g = groups.setdefault((r["domain"], r["gateway"] or ""), {
            "domain": r["domain"], "gateway": r["gateway"], "ip": r["ip"], "recipients": [], "hit": 0})
        g["hit"] += r["hit"]
        g["recipients"] += [x for x in r["recipients"] if x not in g["recipients"]]
    return sorted(groups.values(), key=lambda g: (g["domain"], -g["hit"]))


# Categories too noisy / internal to belong in the human-readable activity feed.
_FEED_EXCLUDE = {"data_stale", "ses_event_backlog", "volume_spike", "rua_unauthorized",
                 "ramp_recommendation", "untracked_sending_subdomain"}


def build_protection_summary(conn, days: int = 90):
    """Account-wide 'impersonation attempts caught & blocked' across every
    domain in the last `days` -- the satisfying headline for the command
    centre. Reuses source_classification.caught_impersonation per domain (same
    detection the per-domain 'Protection at work' card shows). None when there
    were no caught attempts, so the block simply doesn't render."""
    end = int(_datetime.utcnow().timestamp())
    start = end - days * 86400
    attempts = blocked = detected = 0
    per_domain = []
    for d in all_domains(conn):
        r = caught_impersonation(conn, d["id"], d["name"], start, end)
        if r:
            attempts += r["attempts"]; blocked += r["blocked"]; detected += r["detected"]
            per_domain.append({"name": d["name"], "attempts": r["attempts"]})
    if not attempts:
        return None
    return {"attempts": attempts, "blocked": blocked, "detected": detected, "days": days,
            "domains": sorted(per_domain, key=lambda x: -x["attempts"])}


def build_activity_feed(conn, limit: int = 25, days: int = 45):
    """A chronological 'story of your portfolio' -- reader-facing action items
    raised or resolved across all domains, most recent first. Pure existing
    data (action_items timestamps); the noisy/internal categories are dropped."""
    since = (_datetime.utcnow() - _timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    rows = conn.execute(
        """SELECT d.name AS domain, a.category, a.status,
                  CASE WHEN a.status='open' THEN a.created_at ELSE a.resolved_at END AS ts
           FROM action_items a JOIN domains d ON d.id = a.domain_id
           WHERE a.category IS NOT NULL
             AND ((a.status='open' AND a.created_at >= ?)
                  OR (a.status IN ('done','dismissed') AND a.resolved_at >= ?))
           ORDER BY ts DESC LIMIT ?""",
        (since, since, limit * 3),  # over-fetch, filter noise in Python, then trim
    ).fetchall()
    feed = []
    for r in rows:
        if r["category"] in _FEED_EXCLUDE or not r["ts"]:
            continue
        feed.append({
            "when": r["ts"][:10],
            "domain": r["domain"],
            "category": r["category"],
            "resolved": r["status"] in ("done", "dismissed"),
        })
        if len(feed) >= limit:
            break
    return feed


@app.get("/", response_class=HTMLResponse)
def index(request: Request, flash: str = None):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    domains = [build_domain_summary(conn, d, settings) for d in all_domains(conn)]
    overview = build_portfolio_overview(conn, domains)
    domains_with_issues = sum(1 for d in domains if d["open_counts"])
    portfolio_series = portfolio_daily_pass_series(conn, days=60)
    portfolio_sparkline_svg = pass_rate_sparkline(portfolio_series, threshold=float(settings["min_pass_rate"]))
    good_count = sum(1 for d in domains if d["vibe_status"] == "ok")
    bad_count = sum(1 for d in domains if d["vibe_status"] == "warn")
    ugly_count = sum(1 for d in domains if d["vibe_status"] == "bad")
    vibe_donut_svg = vibe_distribution_donut(good_count, bad_count, ugly_count, width=128, height=128)
    kpis = {
        "total_domains": len(domains),
        "domains_with_issues": domains_with_issues,
        "expiring_soon": len(overview["expiring_soon"]),
        "good_count": good_count,
        "bad_count": bad_count,
        "ugly_count": ugly_count,
        # A domain with no health snapshot yet is 'muted' -- in none of the three
        # tiers. Percentages have to divide by the scored count, not the total,
        # or they quietly sum to less than 100%; and the unscored ones need
        # saying out loud rather than vanishing between the two numbers.
        "scored_domains": good_count + bad_count + ugly_count,
        "unscored_domains": len(domains) - (good_count + bad_count + ugly_count),
    }
    return templates.TemplateResponse(request, "index.html", {
        "domains": domains, "overview": overview, "flash": flash,
        "kpis": kpis, "portfolio_sparkline_svg": portfolio_sparkline_svg, "vibe_donut_svg": vibe_donut_svg,
        "protection": build_protection_summary(conn),
        "activity": build_activity_feed(conn, limit=8),
        "senders_needing_attention": portfolio_senders_needing_attention(conn),
    })


# For these IP-bearing action-item categories, once guess_sender_identity()
# reaches one of these verdicts the underlying question the finding raised
# ("is this really you?" / "do you need to fix this yourself?") is already
# answered -- the card gets a calm green treatment instead of looking as
# alarming as an unresolved item, and the generic "how to fix" advice
# (request delisting, check your SPF/DKIM setup) gets replaced with a plain
# one-line reason it doesn't apply here. blocklist/ptr_issue only count
# "not_yours" this way, since being blocklisted or missing a PTR record is
# still a real problem for infrastructure that IS legitimately yours;
# new_sender/failure_investigation count "legitimate" too, since the whole
# point of those findings is resolved either way.
_NO_ACTION_VERDICTS = {
    "blocklist": {"not_yours"},
    "ptr_issue": {"not_yours"},
    "new_sender": {"legitimate", "not_yours"},
    "failure_investigation": {"legitimate", "not_yours"},
}
_REASSURANCE = {
    ("blocklist", "not_yours"): "this isn't your own sending infrastructure, so there's nothing to request delisting for.",
    ("ptr_issue", "not_yours"): "this isn't your own sending infrastructure, so its PTR/reverse-DNS setup isn't yours to fix.",
    ("new_sender", "legitimate"): "this authenticates properly under a different identity -- it's a real service, not something suspicious.",
    ("new_sender", "not_yours"): "this looks like a spoofing attempt using unrelated infrastructure, not a real integration of yours.",
    ("failure_investigation", "legitimate"): "this authenticates properly under a different identity, not a misconfigured integration.",
    ("failure_investigation", "not_yours"): "this is a spoofing attempt using unrelated infrastructure, not a misconfigured integration of yours.",
}


@app.get("/domain/{name}", response_class=HTMLResponse)
def domain_detail(request: Request, name: str, flash: str = None):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    domain = conn.execute("SELECT * FROM domains WHERE name = ?", (name,)).fetchone()
    if not domain:
        return HTMLResponse(f"Unknown domain: {name}", status_code=404)
    domain_id = domain["id"]

    latest_dns = conn.execute(
        "SELECT * FROM dns_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    dns_history = conn.execute(
        "SELECT * FROM dns_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 15", (domain_id,)
    ).fetchall()
    report_auth = latest_report_auth(conn, domain_id)
    lookalikes = findings_for_domain(conn, domain_id)
    lookalikes_ignored = [r for r in findings_for_domain(conn, domain_id, include_ignored=True) if r["ignored"]]

    safe_browsing = conn.execute(
        "SELECT * FROM safe_browsing_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    mta_sts = conn.execute(
        "SELECT * FROM mta_sts_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    domain_expiry = conn.execute(
        "SELECT * FROM domain_expiry_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (domain_id,)
    ).fetchone()
    domain_expiry_days_left = (
        days_until(domain_expiry["expires_at"]) if domain_expiry and domain_expiry["expires_at"] else None
    )
    expiry_notify_last = last_expiry_notification(conn, domain_id)
    # Website and domain-blocklist checks run once per registered domain, so a
    # tracked subdomain shows its registered domain's results.
    site_row = conn.execute("SELECT id FROM domains WHERE name=?", (registrable_domain(name),)).fetchone()
    site_id = site_row["id"] if site_row else domain_id
    cert_checks = conn.execute(
        """SELECT * FROM cert_checks WHERE id IN (
             SELECT MAX(id) FROM cert_checks WHERE domain_id=? GROUP BY host) ORDER BY host""",
        (site_id,),
    ).fetchall()
    domain_blocklist = conn.execute(
        "SELECT * FROM domain_blocklist_checks WHERE domain_id=? ORDER BY checked_at DESC LIMIT 1", (site_id,)
    ).fetchone()

    report_run = current_policy_run(conn, domain_id)
    manual_run = conn.execute(
        """SELECT * FROM policy_history WHERE domain_id=? AND source='manual_log' AND observed_to IS NULL
           ORDER BY observed_from DESC LIMIT 1""",
        (domain_id,),
    ).fetchone()

    latest_report = conn.execute(
        "SELECT MAX(date_end) as latest FROM reports WHERE domain_id=?", (domain_id,)
    ).fetchone()
    window_days = int(settings["rolling_window_days"])
    window_total, window_rate = None, None
    providers = []
    streams = []
    # What kind of thing each sending source is (forwarder / third party /
    # unverified), over the same window the sender table itself shows.
    source_classes = {}
    impersonation_caught = None
    failing_sender_rollup = []
    if latest_report["latest"]:
        source_classes = classify_sources(
            conn, domain_id, domain["name"],
            latest_report["latest"] - window_days * 86400, latest_report["latest"],
        )
        failing_sender_rollup = low_volume_failing_rollup(
            conn, domain_id, domain["name"],
            latest_report["latest"] - window_days * 86400, latest_report["latest"],
            int(settings["blocklist_min_volume"]),
        )
    if latest_report["latest"]:
        window_start = latest_report["latest"] - window_days * 86400
        total, passed, rate = domain_window_stats(conn, domain_id, window_start, latest_report["latest"])
        # Impersonation attempts DMARC caught -- good news, not a chore. Its own
        # 90-day window: the rolling analysis window is far shorter and these are
        # sparse events that would rarely fall inside it.
        impersonation_caught = caught_impersonation(
            conn, domain_id, domain["name"], latest_report["latest"] - 90 * 86400, latest_report["latest"],
        )
        window_total, window_rate = total, (rate if total else None)
        providers = provider_breakdown(conn, domain_id, window_start, latest_report["latest"])
        streams = sending_stream_breakdown(conn, domain_id, window_start, latest_report["latest"])
    google_volume = next((p["total"] for p in providers if p["org_name"] == "google.com"), None)
    disposition_donut_svg = disposition_donut_chart(
        sum(p["disp_none"] for p in providers),
        sum(p["disp_quarantine"] for p in providers),
        sum(p["disp_reject"] for p in providers),
    )
    provider_chart_svg = provider_stacked_bar_chart(providers)

    series = daily_pass_series(conn, domain_id, days=60)
    sparkline_svg = pass_rate_sparkline(series, threshold=float(settings["min_pass_rate"]))

    latest_health = conn.execute(
        "SELECT * FROM domain_health_snapshots WHERE domain_id=? ORDER BY snapshot_date DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    health_score = latest_health["health_score"] if latest_health else None
    vibe_status, vibe_text = domain_vibe_verdict(health_score, latest_health,
                                                 float(settings.get("campaign_click_benchmark", 0.033)))
    health_series = health_score_series(conn, domain_id, days=90)
    health_sparkline_svg = health_score_sparkline(health_series) if len(health_series) >= 2 else None

    rec_row = conn.execute(
        "SELECT title, detail FROM action_items WHERE domain_id=? AND category='ramp_recommendation' AND status='open'",
        (domain_id,),
    ).fetchone()

    open_items = conn.execute(
        """SELECT * FROM action_items WHERE domain_id=? AND status='open' AND category != 'ramp_recommendation'
           ORDER BY created_at DESC""",
        (domain_id,),
    ).fetchall()
    # For every IP-bearing category: compute the same guess_sender_identity()
    # verdict already baked into these items' own detail text, so the
    # template can style the whole card calmly and swap in a one-line
    # reassurance once the underlying question is answered, instead of every
    # item looking equally alarming regardless of severity. skip_lookup=True
    # since this is a live page render -- reads whatever guess_sender_identity()
    # already worked out in the background job (via ip_whois_cache), never a
    # fresh WHOIS call here.
    def _with_verdict(item):
        is_ip_item = item["category"] in _NO_ACTION_VERDICTS and bool(item["ref_key"])
        linked_title = None
        if is_ip_item and item["ref_key"] in item["title"]:
            # Built here, not via a Jinja replace|safe chain in the template --
            # MarkupSafe's Markup.replace() re-escapes the replacement argument,
            # so an `| e | replace(...) | safe` chain silently double-escapes
            # the <a> tag into literal text. Plain string ops on already-
            # html-escaped pieces avoid that gotcha entirely.
            escaped_ip = _html_escape(item["ref_key"])
            link = f'<a href="/source/{escaped_ip}">{escaped_ip}</a>'
            linked_title = _html_escape(item["title"]).replace(escaped_ip, link)
        guess = None
        if item["category"] in _NO_ACTION_VERDICTS and item["ref_key"]:
            # Cached PTR hostname only (no live DNS call -- this is a page
            # render) -- without it, guess_sender_identity() can't recognise
            # an ESP/cloud-host/security-gateway pattern at all and silently
            # falls back to a weaker (but not wrong) verdict branch, same bug
            # class just fixed in flag_new_and_failing_senders()'s own
            # PTR= argument and the Known Senders table's guess= below.
            ptr_row = conn.execute(
                "SELECT ptr_hostname FROM ptr_checks WHERE source_ip=? ORDER BY checked_at DESC LIMIT 1",
                (item["ref_key"],),
            ).fetchone()
            guess = guess_sender_identity(
                conn, domain_id, domain["name"], item["ref_key"],
                ptr=ptr_row["ptr_hostname"] if ptr_row else None, skip_lookup=True,
            )
        verdict = guess["verdict"] if guess else None
        no_action = verdict in _NO_ACTION_VERDICTS.get(item["category"], set())
        # new_sender/failure_investigation already have a per-item guess computed
        # above, so their reassurance is built straight from its real
        # headline/summary -- always in sync with whatever guess_sender_identity()
        # actually said, instead of a static sentence that can drift out of date
        # as new verdict branches get added (a canned "different identity" string
        # here was wrong for Ch.53's new self-signed-forwarding branches, which
        # also return "legitimate" but for the opposite reason). blocklist/
        # ptr_issue have no per-item guess text worth reusing (their summary is
        # about PTR/blocklist status, not "why this needs no action"), so they
        # keep the existing static _REASSURANCE sentence, which is still correct
        # for those two categories.
        reassurance_headline, reassurance_detail = None, None
        if no_action and guess and item["category"] in ("new_sender", "failure_investigation"):
            reassurance_headline, reassurance_detail = guess["headline"], guess["summary"]
        elif no_action:
            reassurance_headline = "Nothing to do here:"
            reassurance_detail = _REASSURANCE.get((item["category"], verdict))
        return dict(item, ip_verdict=verdict, no_action_needed=no_action,
                    reassurance_headline=reassurance_headline, reassurance_detail=reassurance_detail,
                    ip_flagged=(verdict == "flagged"), is_ip_item=is_ip_item, linked_title=linked_title)

    open_items = [_with_verdict(item) for item in open_items]

    senders = conn.execute(
        "SELECT * FROM known_senders WHERE domain_id=? ORDER BY total_msgs DESC LIMIT 50", (domain_id,)
    ).fetchall()
    senders = [
        dict(
            s, first_seen_date=_fmt_date(s["first_seen"]), last_seen_date=_fmt_date(s["last_seen"]),
            blocklist_status=conn.execute(
                "SELECT status, note FROM blocklist_checks WHERE source_ip=? ORDER BY checked_at DESC LIMIT 1",
                (s["source_ip"],),
            ).fetchone(),
            ptr_status=(ptr_status := conn.execute(
                "SELECT status, ptr_hostname, note FROM ptr_checks WHERE source_ip=? ORDER BY checked_at DESC LIMIT 1",
                (s["source_ip"],),
            ).fetchone()),
            # skip_lookup=True: this is a live page render, never do a fresh
            # (blocking, ~1.5s-per-miss) reverse-DNS call here -- only use
            # whatever's already cached in ptr_checks.
            guess=guess_sender_identity(
                conn, domain_id, domain["name"], s["source_ip"],
                ptr=ptr_status["ptr_hostname"] if ptr_status else None, skip_lookup=True,
            ) if s["classification"] == "unclassified" else None,
        )
        for s in senders
    ]

    spf_checks = conn.execute(
        "SELECT * FROM spf_checks WHERE domain_id=? AND checked_at = (SELECT MAX(checked_at) FROM spf_checks sc2 WHERE sc2.domain_id=spf_checks.domain_id AND sc2.spf_domain=spf_checks.spf_domain) ORDER BY spf_domain",
        (domain_id,),
    ).fetchall()
    # Attach the parsed include tree so the template can show *which* branch
    # spends the lookups, not just the total (the honest alternative to SPF
    # flattening -- see compliance.spf_lookup_tree).
    spf_checks = [dict(c) for c in spf_checks]
    for c in spf_checks:
        c["tree_rows"] = []
        if c.get("lookup_tree"):
            try:
                c["tree_rows"] = flatten_spf_tree(_json.loads(c["lookup_tree"]))
            except (ValueError, TypeError, KeyError):
                pass  # a malformed stored tree must not take the page down

    dkim_checks = conn.execute(
        "SELECT * FROM dkim_checks WHERE domain_id=? AND checked_at = (SELECT MAX(checked_at) FROM dkim_checks dc2 WHERE dc2.domain_id=dkim_checks.domain_id AND dc2.signing_domain=dkim_checks.signing_domain AND dc2.selector=dkim_checks.selector) ORDER BY signing_domain, selector",
        (domain_id,),
    ).fetchall()

    mailgun_stats = conn.execute(
        """SELECT * FROM mailgun_stats WHERE domain_id=?
           AND checked_at = (SELECT MAX(checked_at) FROM mailgun_stats ms2 WHERE ms2.mailgun_domain=mailgun_stats.mailgun_domain)
           ORDER BY mailgun_domain""",
        (domain_id,),
    ).fetchall()
    # What each send's "failed" count was made of (mailgun.fetch_failure_breakdown),
    # and whether we still have the names (mailgun_failure_log, kept from 2026-11-11).
    names_by_day = {r["d"]: r["n"] for r in conn.execute(
        """SELECT substr(occurred_at, 1, 10) d, COUNT(DISTINCT recipient) n FROM mailgun_failure_log
           WHERE domain_id=? GROUP BY d""", (domain_id,))}
    mailgun_failure_days = [dict(r, names=names_by_day.get(r["day"], 0)) for r in conn.execute(
        """SELECT day, SUM(accepted) accepted, SUM(failed_perm) failed_perm, SUM(bounced) bounced,
                  SUM(soft_bounced) soft_bounced, SUM(skipped) skipped
           FROM mailgun_daily_stats WHERE domain_id=? AND failed_perm > 0 AND day >= date('now', '-90 days')
           GROUP BY day ORDER BY day DESC""", (domain_id,))]
    full_inbox = full_inbox_story(full_inbox_summary(
        conn, domain_id, int(settings["chronic_transient_min_occurrences"]))) if mailgun_failure_days else None
    mailgun_suppression_counts = {}
    for row in conn.execute(
        """SELECT mailgun_domain, kind, COUNT(*) as n FROM mailgun_suppressions
           WHERE domain_id=? GROUP BY mailgun_domain, kind""",
        (domain_id,),
    ):
        mailgun_suppression_counts.setdefault(row["mailgun_domain"], {})[row["kind"]] = row["n"]
    mailgun_series = mailgun_daily_series(conn, domain_id, days=60)
    # (day, numerator, denominator) per metric -- see analysis.mailgun_daily_series
    # for why raw counts rather than pre-divided daily rates.
    mailgun_bounce_series = [(r["day"], r["bounce_num"], r["bounce_den"]) for r in mailgun_series]
    mailgun_complaint_series = [(r["day"], r["complaint_num"], r["complaint_den"]) for r in mailgun_series]
    mailgun_bounce_thresholds = [(float(settings["mailgun_bounce_rate_warn"]), "warn", "var(--bad)")]
    mailgun_complaint_thresholds = [(float(settings["mailgun_complaint_rate_warn"]), "warn", "var(--bad)")]
    mailgun_bounce_chart_svg = metric_trend_chart(mailgun_bounce_series, thresholds=mailgun_bounce_thresholds)
    mailgun_complaint_chart_svg = metric_trend_chart(mailgun_complaint_series, thresholds=mailgun_complaint_thresholds)
    mailgun_bounce_summary = rate_trend_summary(mailgun_bounce_series)
    mailgun_complaint_summary = rate_trend_summary(mailgun_complaint_series)
    mailgun_identity_stats = conn.execute(
        """SELECT * FROM mailgun_identity_stats WHERE domain_id=?
           ORDER BY mailgun_domain, failed DESC, delivered DESC""",
        (domain_id,),
    ).fetchall()
    # Keyed by "mailgun_domain|from_address" (Jinja can't easily do tuple-key
    # dict lookups) -- lets the template offer one download link per
    # identity+category combination that actually has failures, instead of a
    # single "download everything" link the reader has to filter by hand.
    # URLs are built here, not in the template, so the template just renders
    # <a> tags in a popover menu instead of a wall of inline links per row.
    mailgun_identity_downloads = {}
    for row in conn.execute(
        """SELECT mailgun_domain, from_address, category, COUNT(*) as n
           FROM mailgun_identity_failures WHERE domain_id=?
           GROUP BY mailgun_domain, from_address, category
           ORDER BY n DESC""",
        (domain_id,),
    ):
        key = f"{row['mailgun_domain']}|{row['from_address']}"
        base = f"/domain/{name}/mailgun_identity_failures.csv?" + urllib.parse.urlencode(
            {"mailgun_domain": row["mailgun_domain"], "from_address": row["from_address"]}
        )
        mailgun_identity_downloads.setdefault(key, []).append(
            {"label": f"{row['category']} ({row['n']})", "url": f"{base}&category={urllib.parse.quote(row['category'])}"}
        )
    for row in mailgun_identity_stats:
        if row["failed"] > 0:
            key = f"{row['mailgun_domain']}|{row['from_address']}"
            base = f"/domain/{name}/mailgun_identity_failures.csv?" + urllib.parse.urlencode(
                {"mailgun_domain": row["mailgun_domain"], "from_address": row["from_address"]}
            )
            mailgun_identity_downloads.setdefault(key, []).append({"label": f"All ({row['failed']})", "url": base})

    postmaster_stats = conn.execute(
        """SELECT * FROM postmaster_stats WHERE domain_id=?
           AND checked_at = (SELECT MAX(checked_at) FROM postmaster_stats ps2 WHERE ps2.postmaster_domain=postmaster_stats.postmaster_domain)
           ORDER BY postmaster_domain""",
        (domain_id,),
    ).fetchall()
    postmaster_compliance = conn.execute(
        """SELECT * FROM postmaster_compliance WHERE domain_id=?
           AND checked_at = (SELECT MAX(checked_at) FROM postmaster_compliance pc2
                             WHERE pc2.postmaster_domain=postmaster_compliance.postmaster_domain
                               AND pc2.requirement=postmaster_compliance.requirement)
           ORDER BY postmaster_domain, requirement""",
        (domain_id,),
    ).fetchall()
    postmaster_reason_by_ref_key = {
        f"{row['postmaster_domain']}:{row['requirement']}": row["reason"] for row in postmaster_compliance
    }
    # Failing senders can only explain Google's authentication verdicts (same
    # rule as postmaster.py's action item), so they're named only while one fails.
    postmaster_causal_senders = likely_causal_senders(conn, domain_id, domain["name"], settings) if any(
        row["status"] == "NEEDS_WORK" and row["requirement"] in ("DMARC_ALIGNMENT", "SPF_AND_DKIM")
        for row in postmaster_compliance
    ) else []
    postmaster_spam_sparkline = spam_rate_sparkline(postmaster_daily_series(conn, domain_id, days=60))

    ses_window_days = int(settings["ses_stats_window_days"])
    ses_cutoff = (_date.today() - _timedelta(days=ses_window_days)).isoformat()
    ses_stats = conn.execute(
        """SELECT configuration_set, SUM(delivered) as delivered, SUM(bounced) as all_bounced,
                  SUM(COALESCE(hard_bounced, bounced)) as bounced, SUM(complained) as complained
           FROM ses_event_counts WHERE domain_id=? AND day >= ?
           GROUP BY configuration_set ORDER BY configuration_set""",
        (domain_id, ses_cutoff),
    ).fetchall()
    ses_suppression_counts = {}
    for row in conn.execute(
        """SELECT configuration_set, kind, COUNT(*) as n FROM ses_suppressions
           WHERE domain_id=? GROUP BY configuration_set, kind""",
        (domain_id,),
    ):
        ses_suppression_counts.setdefault(row["configuration_set"], {})[row["kind"]] = row["n"]
    ses_bounce_type_counts = {}
    for row in conn.execute(
        """SELECT configuration_set, bounce_type, COUNT(*) as n FROM ses_suppressions
           WHERE domain_id=? AND kind='bounce' GROUP BY configuration_set, bounce_type""",
        (domain_id,),
    ):
        ses_bounce_type_counts.setdefault(row["configuration_set"], {})[row["bounce_type"] or "Undetermined"] = row["n"]

    # Actual complaint-flagged addresses, not just a count -- AWS's own
    # console used to show this directly under a sending identity's reputation
    # tab (SES VDM); that view no longer surfaces it per-identity, only under
    # a configuration set with no address-level detail, which is why this is
    # now the only place to see "who exactly complained and when" without
    # digging through raw SQS-drained events by hand. Mailgun's own complaints
    # included too, same union the full suppressions.csv export already does.
    spam_complaints = sorted(
        [{"source": "SES", "source_domain": r["configuration_set"], "email": _clean_email(r["email"]),
          "reason": r["reason"], "first_seen_at": r["first_seen_at"], "last_seen_at": r["last_seen_at"]}
         for r in conn.execute(
            """SELECT configuration_set, email, reason, first_seen_at, last_seen_at
               FROM ses_suppressions WHERE domain_id=? AND kind='complaint'""",
            (domain_id,),
        )] +
        [{"source": "Mailgun", "source_domain": r["mailgun_domain"], "email": _clean_email(r["email"]),
          "reason": r["reason"], "first_seen_at": r["first_seen_at"], "last_seen_at": r["last_checked_at"]}
         for r in conn.execute(
            """SELECT mailgun_domain, email, reason, first_seen_at, last_checked_at
               FROM mailgun_suppressions WHERE domain_id=? AND kind='complaint'""",
            (domain_id,),
        )],
        key=lambda r: r["last_seen_at"], reverse=True,
    )

    ses_series = ses_daily_series(conn, domain_id, days=60)
    ses_bounce_series = [(r["day"], r["bounce_num"], r["bounce_den"]) for r in ses_series]
    ses_complaint_series = [(r["day"], r["complaint_num"], r["complaint_den"]) for r in ses_series]
    ses_bounce_thresholds = [
        (float(settings["ses_bounce_rate_watch"]), "watch", "var(--warn)"),
        (float(settings["ses_bounce_rate_warn"]), "warn", "var(--bad)"),
    ]
    ses_complaint_thresholds = [
        (float(settings["ses_complaint_rate_watch"]), "watch", "var(--warn)"),
        (float(settings["ses_complaint_rate_warn"]), "warn", "var(--bad)"),
    ]
    ses_bounce_chart_svg = metric_trend_chart(ses_bounce_series, thresholds=ses_bounce_thresholds)
    ses_complaint_chart_svg = metric_trend_chart(ses_complaint_series, thresholds=ses_complaint_thresholds)
    ses_bounce_summary = rate_trend_summary(ses_bounce_series)
    ses_complaint_summary = rate_trend_summary(ses_complaint_series)
    ses_volume_chart = volume_bar_chart([(r["day"], r["volume"]) for r in ses_series])
    newsletter_campaigns = recent_campaigns(conn, domain_id, limit=10, settings=settings)
    mailgun_newsletter_campaigns = recent_mailgun_campaigns(conn, domain_id, limit=10, settings=settings)
    mailgun_deferrals = deferral_summary(conn, domain_id)
    engagement = subscriber_engagement_summary(conn, domain_id)
    # How long "N newsletters" is on THIS domain -- three weeks on one that
    # sends every couple of days, most of a year on a monthly one.
    gap = sending_cadence(conn, domain_id)["average_gap_days"]
    if gap:
        span = engagement["threshold"] * gap
        engagement["threshold_span"] = (f"about {round(span / 7)} weeks" if span < 60
                                        else f"about {round(span / 30)} months")
        engagement["average_gap_days"] = gap
    subscriber_notify_pending_count = pending_subscriber_notify_count(conn, domain_id)
    subscriber_notify_last = last_subscriber_notification(conn, domain_id)
    bounce_categories = [
        {"category": category, "count": n, "chronic": False,
         "download_url_new": f"/domain/{name}/bounce_category.csv?" + urllib.parse.urlencode({"category": category, "new": "true"}),
         "download_url_full": f"/domain/{name}/bounce_category.csv?" + urllib.parse.urlencode({"category": category})}
        for category, n in bounce_category_breakdown(conn, domain_id)
    ]
    chronic_transient = chronic_transient_bounces(
        conn, domain_id, int(settings["chronic_transient_min_occurrences"]), int(settings["chronic_transient_min_days"]))
    if chronic_transient:
        # No new/full split here (unlike the categories above) -- this is an
        # ongoing state list (everything currently past the threshold), not
        # an event stream with a meaningful "since last time" cutoff.
        bounce_categories.append({
            "category": "Chronic transient (temporary bounce that never resolved)",
            "count": len(chronic_transient), "chronic": True,
            "download_url_full": f"/domain/{name}/chronic_transient.csv",
        })
    bounce_notify_hard_count, bounce_notify_chronic_count, bounce_notify_spam_count = pending_notify_counts(
        conn, domain_id, int(settings["chronic_transient_min_occurrences"]), int(settings["chronic_transient_min_days"]))
    bounce_notify_last = last_notification(conn, domain_id)

    display_names = display_name_summary(conn, domain_id)
    cadence = sending_cadence(conn, domain_id)

    ses_account_status = conn.execute(
        "SELECT * FROM ses_account_status ORDER BY checked_at DESC LIMIT 1"
    ).fetchone()
    # Surfaced so a partial count never reads as a final one -- see
    # ses_queue_status in schema.sql.
    ses_queue = conn.execute(
        "SELECT * FROM ses_queue_status ORDER BY checked_at DESC LIMIT 1"
    ).fetchone()
    ses_identity = conn.execute(
        """SELECT * FROM ses_identity_checks WHERE domain_id=?
           ORDER BY checked_at DESC LIMIT 1""",
        (domain_id,),
    ).fetchone()

    manual_log_items = conn.execute(
        "SELECT * FROM action_items WHERE domain_id=? AND kind='manual_log' ORDER BY created_at DESC LIMIT 20",
        (domain_id,),
    ).fetchall()

    report_settings = get_report_settings(conn, domain_id)
    report_preview_subject, report_preview_text, _ = preview_domain_report(conn, domain_id, name)
    report_group = (
        conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (domain["report_group_id"],)).fetchone()
        if domain["report_group_id"] else None
    )

    verdicts = {
        "senders": senders_verdict(senders, source_classes),
        "providers": provider_verdict(providers),
        "streams": stream_verdict(streams),
        "spf_dkim": spf_dkim_verdict(spf_checks, dkim_checks),
        "dns_history": dns_history_verdict(dns_history),
        "report_auth": report_auth_verdict(report_auth),
        "mailgun": mailgun_verdict(mailgun_stats, float(settings["mailgun_bounce_rate_warn"]), float(settings["mailgun_complaint_rate_warn"])),
        "ses": ses_verdict(ses_stats, float(settings["ses_bounce_rate_warn"]), float(settings["ses_complaint_rate_warn"])),
        "postmaster": postmaster_verdict(postmaster_compliance),
        "mailgun_deferrals": deferral_verdict(mailgun_deferrals),
        "ses_account": ses_account_verdict(ses_account_status),
        "ses_identity": ses_identity_verdict(ses_identity),
        "vibe": (vibe_status, vibe_text),
    }

    return templates.TemplateResponse(request, "domain.html", {
        "flash": flash,
        "domain": domain,
        # Gates the "stop tracking" control -- see untrack_domain(), which
        # refuses on the same condition rather than trusting the template.
        "report_auth": report_auth,
        "source_classes": source_classes,
        "failing_sender_rollup": failing_sender_rollup,
        "ip_labels": ip_label_map(conn),
        "impersonation_caught": impersonation_caught,
        "lookalikes": lookalikes,
        "lookalikes_ignored": lookalikes_ignored,
        "ingested_report_count": conn.execute(
            "SELECT COUNT(*) as n FROM reports WHERE domain_id=?", (domain_id,)).fetchone()["n"],
        "health_score": health_score,
        "health_sparkline_svg": health_sparkline_svg,
        "dns_status": latest_dns["status"] if latest_dns else "unknown",
        "dns_match": bool(latest_dns["matches_expected"]) if latest_dns and latest_dns["matches_expected"] is not None else None,
        "dns_p": latest_dns["parsed_p"] if latest_dns else None,
        "dns_pct": latest_dns["parsed_pct"] if latest_dns else None,
        "dns_txt": latest_dns["txt_value"] if latest_dns else None,
        "dns_note": latest_dns["note"] if latest_dns else None,
        "report_run": {"p": report_run["p"], "pct": report_run["pct"], "observed_from": _fmt_date(report_run["observed_from"])} if report_run else None,
        "manual_run": {"p": manual_run["p"], "pct": manual_run["pct"], "observed_from": _fmt_date(manual_run["observed_from"])} if manual_run else None,
        "recommendation": {"title": rec_row["title"], "detail": rec_row["detail"]} if rec_row else None,
        "roadmap": settings_roadmap(conn, domain_id, name, latest_dns, rec_row, spf_checks, dkim_checks, report_auth,
                                    mta_sts, open_items),
        "pct_watch": latest_pct_watch(conn),
        "window_days": window_days, "window_total": window_total, "window_rate": window_rate,
        # Same min-volume floor already used for the health score (catches a
        # pass rate like "14%" from just ~11 messages, which swings wildly
        # with each one and isn't a real signal at that volume) -- flags the
        # badge as low-confidence instead of only quietly fixing the score.
        "window_low_volume": window_total is not None and window_total < int(settings["health_score_min_volume"]),
        "sparkline_svg": sparkline_svg,
        "disposition_donut_svg": disposition_donut_svg,
        "provider_chart_svg": provider_chart_svg,
        "providers": providers,
        "streams": streams,
        "google_volume": google_volume,
        "spf_checks": spf_checks,
        "dkim_checks": dkim_checks,
        "mailgun_stats": mailgun_stats,
        "mailgun_failure_days": mailgun_failure_days,
        "full_inbox": full_inbox,
        "mailgun_suppression_counts": mailgun_suppression_counts,
        "mailgun_bounce_chart_svg": mailgun_bounce_chart_svg,
        "mailgun_complaint_chart_svg": mailgun_complaint_chart_svg,
        "mailgun_bounce_summary": mailgun_bounce_summary,
        "mailgun_complaint_summary": mailgun_complaint_summary,
        "mailgun_identity_stats": mailgun_identity_stats,
        "mailgun_identity_downloads": mailgun_identity_downloads,
        "postmaster_stats": postmaster_stats,
        "postmaster_compliance": postmaster_compliance,
        "postmaster_reason_by_ref_key": postmaster_reason_by_ref_key,
        "postmaster_causal_senders": postmaster_causal_senders,
        "postmaster_spam_sparkline": postmaster_spam_sparkline,
        "ses_stats": ses_stats,
        "ses_window_days": ses_window_days,
        "ses_suppression_counts": ses_suppression_counts,
        "ses_bounce_type_counts": ses_bounce_type_counts,
        "spam_complaints": spam_complaints,
        "ses_bounce_chart_svg": ses_bounce_chart_svg,
        "ses_complaint_chart_svg": ses_complaint_chart_svg,
        "ses_bounce_summary": ses_bounce_summary,
        "ses_complaint_summary": ses_complaint_summary,
        "ses_volume_chart": ses_volume_chart,
        "newsletter_campaigns": newsletter_campaigns,
        "mailgun_newsletter_campaigns": mailgun_newsletter_campaigns,
        "mailgun_deferrals": mailgun_deferrals,
        "engagement": engagement,
        "subscriber_notify_pending_count": subscriber_notify_pending_count,
        "subscriber_notify_last": subscriber_notify_last,
        "bounce_categories": bounce_categories,
        "bounce_notify_hard_count": bounce_notify_hard_count,
        "bounce_notify_chronic_count": bounce_notify_chronic_count,
        "bounce_notify_spam_count": bounce_notify_spam_count,
        "bounce_notify_last": bounce_notify_last,
        "display_names": display_names,
        "cadence": cadence,
        "ses_account_status": ses_account_status,
        "ses_queue": ses_queue,
        "ses_queue_backlog_warn": int(settings["ses_backlog_warn"]),
        "ses_identity": ses_identity,
        "open_items": open_items,
        "senders": senders,
        "classifications": CLASSIFICATIONS,
        "manual_log_items": manual_log_items,
        "report_settings": report_settings,
        "report_group": report_group,
        "report_emails_enabled": settings.get("report_emails_enabled", "0") == "1",
        "report_preview_subject": report_preview_subject,
        "report_preview_text": report_preview_text,
        "dns_history": dns_history,
        "safe_browsing": safe_browsing,
        "mta_sts": mta_sts,
        "domain_expiry": domain_expiry,
        "domain_expiry_days_left": domain_expiry_days_left,
        "cert_checks": cert_checks,
        "domain_blocklist": domain_blocklist,
        "domain_expiry_warn_days": int(settings["domain_expiry_warn_days"]),
        "expiry_notify_last": expiry_notify_last,
        "verdicts": verdicts,
    })


def _clean_email(raw: str) -> str:
    """Bare address only -- some stored suppression rows carry a full
    'Display Name <email@x.com>' string (and sometimes a MIME-encoded display
    name on top of that), straight from whatever the original send's To:
    header contained. Left as-is, that's what shows up in a suppression
    export -- confusing to paste into Listmonk, and not actually the address
    that needs removing. email.utils.parseaddr handles both plain addresses
    and the decorated form uniformly."""
    return email.utils.parseaddr(raw or "")[1] or raw


@app.get("/domain/{name}/suppressions.csv")
def download_suppressions(name: str):
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "source_domain", "email", "kind", "bounce_type", "category", "reason", "first_seen", "last_seen"])

    for r in conn.execute(
        """SELECT mailgun_domain, email, kind, reason, first_seen_at, last_checked_at
           FROM mailgun_suppressions WHERE domain_id=? ORDER BY kind, email""",
        (domain_id,),
    ):
        category = categorize_bounce(r["reason"], None) if r["kind"] == "bounce" else ""
        writer.writerow(["mailgun", r["mailgun_domain"], _clean_email(r["email"]), r["kind"], "", category,
                          r["reason"] or "", r["first_seen_at"], r["last_checked_at"]])

    for r in conn.execute(
        """SELECT configuration_set, email, kind, bounce_type, reason, first_seen_at, last_seen_at
           FROM ses_suppressions WHERE domain_id=? ORDER BY kind, email""",
        (domain_id,),
    ):
        category = categorize_bounce(r["reason"], r["bounce_type"]) if r["kind"] == "bounce" else ""
        writer.writerow(["ses", r["configuration_set"], _clean_email(r["email"]), r["kind"], r["bounce_type"] or "", category,
                          r["reason"] or "", r["first_seen_at"], r["last_seen_at"]])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_suppressions.csv"'},
    )


@app.get("/domain/{name}/spam_complaints.csv")
def download_spam_complaints(name: str):
    """Complaint-only export -- the full suppressions.csv above mixes these
    in with bounces, which is fine for a Listmonk cleanup pass but not for
    "did anything else get reported as spam besides what I already found."
    AWS's own console used to show complained addresses directly under a
    sending identity's reputation tab (SES VDM); that view no longer exposes
    them per-identity, only an aggregate count under a configuration set --
    this is the replacement."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "source_domain", "email", "reason", "first_seen", "last_seen"])

    for r in conn.execute(
        """SELECT mailgun_domain, email, reason, first_seen_at, last_checked_at
           FROM mailgun_suppressions WHERE domain_id=? AND kind='complaint' ORDER BY last_checked_at DESC""",
        (domain_id,),
    ):
        writer.writerow(["mailgun", r["mailgun_domain"], _clean_email(r["email"]), r["reason"] or "",
                          r["first_seen_at"], r["last_checked_at"]])

    for r in conn.execute(
        """SELECT configuration_set, email, reason, first_seen_at, last_seen_at
           FROM ses_suppressions WHERE domain_id=? AND kind='complaint' ORDER BY last_seen_at DESC""",
        (domain_id,),
    ):
        writer.writerow(["ses", r["configuration_set"], _clean_email(r["email"]), r["reason"] or "",
                          r["first_seen_at"], r["last_seen_at"]])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_spam_complaints.csv"'},
    )


@app.get("/domain/{name}/suppressions_new.csv")
def download_new_suppressions(name: str):
    """Only what's genuinely new since the last time each source's "new
    suppressions" reminder was marked done/dismissed -- NOT the full
    historical list every time, which is what made repeated exports to
    whoever manages this domain's list look identical send after send
    ("this is already blocklisted, we know") even though most of it had
    already been handled weeks or months earlier. Also always includes the
    CURRENT chronic-transient-bounce list (an ongoing state, not a discrete
    event -- there's no "new since" for it; the point is it's still
    unresolved), clearly labelled as its own kind."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]
    settings = ensure_default_settings(conn)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "source_domain", "email", "kind", "bounce_type", "category", "reason", "first_seen", "last_seen"])

    mailgun_domains = [r["mailgun_domain"] for r in conn.execute(
        "SELECT DISTINCT mailgun_domain FROM mailgun_suppressions WHERE domain_id=?", (domain_id,))]
    mailgun_watermarks = {md: _mailgun_suppression_watermark(conn, domain_id, md) for md in mailgun_domains}
    for r in conn.execute(
        """SELECT mailgun_domain, email, kind, reason, first_seen_at, last_checked_at
           FROM mailgun_suppressions WHERE domain_id=? ORDER BY kind, email""",
        (domain_id,),
    ):
        watermark = mailgun_watermarks.get(r["mailgun_domain"])
        if watermark and r["first_seen_at"] <= watermark:
            continue
        category = categorize_bounce(r["reason"], None) if r["kind"] == "bounce" else ""
        writer.writerow(["mailgun", r["mailgun_domain"], _clean_email(r["email"]), r["kind"], "", category,
                          r["reason"] or "", r["first_seen_at"], r["last_checked_at"]])

    config_sets = [r["configuration_set"] for r in conn.execute(
        "SELECT DISTINCT configuration_set FROM ses_suppressions WHERE domain_id=?", (domain_id,))]
    ses_watermarks = {cs: _ses_suppression_watermark(conn, domain_id, cs) for cs in config_sets}
    for r in conn.execute(
        """SELECT configuration_set, email, kind, bounce_type, reason, first_seen_at, last_seen_at
           FROM ses_suppressions WHERE domain_id=? ORDER BY kind, email""",
        (domain_id,),
    ):
        watermark = ses_watermarks.get(r["configuration_set"])
        if watermark and r["first_seen_at"] <= watermark:
            continue
        category = categorize_bounce(r["reason"], r["bounce_type"]) if r["kind"] == "bounce" else ""
        writer.writerow(["ses", r["configuration_set"], _clean_email(r["email"]), r["kind"], r["bounce_type"] or "", category,
                          r["reason"] or "", r["first_seen_at"], r["last_seen_at"]])

    min_occ = int(settings["chronic_transient_min_occurrences"])
    min_days = int(settings["chronic_transient_min_days"])
    for f in chronic_transient_bounces(conn, domain_id, min_occ, min_days):
        writer.writerow([f["source"].lower(), "", _clean_email(f["email"]), "chronic_transient", "", f["category"],
                          f"failing {min_days}+ days or {min_occ}+ sends, never resolved",
                          f["first_seen"], f["last_seen"]])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_suppressions_new.csv"'},
    )


@app.get("/domain/{name}/bounce_category.csv")
def download_bounce_category(name: str, category: str, new: bool = False):
    """One plain-language bounce category (see the "Bounce reasons" table),
    combined across Mailgun and SES -- same underlying data and
    categorize_bounce() call as download_suppressions() above, just
    pre-filtered to one category instead of the full combined list.

    `new=true` additionally applies the same per-source date-watermark as
    suppressions_new.csv -- useful when you're confident about ONE specific
    category (e.g. only "No such user / invalid address", skipping anything
    fuzzier) and only want what's new in it, rather than either the full
    mixed "new" export or this category's entire history."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "source_domain", "email", "bounce_type", "reason", "first_seen", "last_seen"])

    mailgun_watermarks = {}
    ses_watermarks = {}
    if new:
        mailgun_watermarks = {r["mailgun_domain"]: _mailgun_suppression_watermark(conn, domain_id, r["mailgun_domain"])
                              for r in conn.execute("SELECT DISTINCT mailgun_domain FROM mailgun_suppressions WHERE domain_id=?", (domain_id,))}
        ses_watermarks = {r["configuration_set"]: _ses_suppression_watermark(conn, domain_id, r["configuration_set"])
                          for r in conn.execute("SELECT DISTINCT configuration_set FROM ses_suppressions WHERE domain_id=?", (domain_id,))}

    for r in conn.execute(
        """SELECT mailgun_domain, email, reason, first_seen_at, last_checked_at
           FROM mailgun_suppressions WHERE domain_id=? AND kind='bounce' ORDER BY email""",
        (domain_id,),
    ):
        if categorize_bounce(r["reason"], None) != category:
            continue
        watermark = mailgun_watermarks.get(r["mailgun_domain"])
        if watermark and r["first_seen_at"] <= watermark:
            continue
        writer.writerow(["mailgun", r["mailgun_domain"], _clean_email(r["email"]), "", r["reason"] or "",
                          r["first_seen_at"], r["last_checked_at"]])

    for r in conn.execute(
        """SELECT configuration_set, email, bounce_type, reason, first_seen_at, last_seen_at
           FROM ses_suppressions WHERE domain_id=? AND kind='bounce' ORDER BY email""",
        (domain_id,),
    ):
        if categorize_bounce(r["reason"], r["bounce_type"]) != category:
            continue
        watermark = ses_watermarks.get(r["configuration_set"])
        if watermark and r["first_seen_at"] <= watermark:
            continue
        writer.writerow(["ses", r["configuration_set"], _clean_email(r["email"]), r["bounce_type"] or "", r["reason"] or "",
                          r["first_seen_at"], r["last_seen_at"]])

    safe_category = re.sub(r"[^A-Za-z0-9]+", "_", category).strip("_")
    suffix = "_new" if new else ""
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_{safe_category}_bounces{suffix}.csv"'},
    )


@app.get("/domain/{name}/chronic_transient.csv")
def download_chronic_transient(name: str):
    """Just the chronic-transient-bounce list on its own (see
    chronic_transient_bounces()) -- no new/full split, since this is an
    ongoing state list (everything currently past the threshold), not an
    event stream with a meaningful "since last time" cutoff."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    settings = ensure_default_settings(conn)

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["source", "email", "category", "first_seen", "last_seen"])
    min_occ = int(settings["chronic_transient_min_occurrences"])
    min_days = int(settings["chronic_transient_min_days"])
    for f in chronic_transient_bounces(conn, domain["id"], min_occ, min_days):
        writer.writerow([f["source"].lower(), _clean_email(f["email"]), f["category"], f["first_seen"], f["last_seen"]])

    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_chronic_transient_bounces.csv"'},
    )


@app.get("/domain/{name}/mailgun_failures.csv")
def download_mailgun_failures(name: str, day: str = None):
    """Every address Mailgun gave up on for this domain (mailgun_failure_log,
    kept past Mailgun's ~5-day log), optionally one send day -- the names
    behind the "Inbox full" column, which never appear in a suppressions
    download because Mailgun doesn't block-list full inboxes."""
    from app.mailgun_deferrals import normalize_reason
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    query = """SELECT recipient, subject, bounce_kind, mailgun_reason, category, reason, occurred_at,
                      (SELECT COUNT(DISTINCT substr(l.occurred_at, 1, 10)) FROM mailgun_failure_log l
                        WHERE l.domain_id = f.domain_id AND l.recipient = f.recipient) AS sends_refused
               FROM mailgun_failure_log f WHERE domain_id=?"""
    params = [domain["id"]]
    if day:
        query += " AND substr(occurred_at, 1, 10) = ?"
        params.append(day)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["email", "newsletter", "kind", "what_happened", "receiving_server_said", "date",
                     "sends_refused_so_far"])
    kinds = {"hard": "address doesn't work", "soft": "inbox full / temporary refusal, retried next send"}
    for r in conn.execute(query + " ORDER BY occurred_at, recipient", params):
        writer.writerow([r["recipient"], r["subject"] or "",
                         kinds.get(r["bounce_kind"], "not sent: already on Mailgun's block list"),
                         r["category"] or "", normalize_reason(r["reason"] or ""), r["occurred_at"] or "",
                         r["sends_refused"]])
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{name}_mailgun_failures{"_" + day if day else ""}.csv"'})


@app.get("/domain/{name}/mailgun_identity_failures.csv")
def download_mailgun_identity_failures(name: str, mailgun_domain: str, from_address: str, category: str = None):
    """One sender identity's failed messages, optionally narrowed to one
    bounce-reason category -- so a domain owner can pull exactly "no such
    user" or "mailbox full" for one specific identity instead of the whole
    combined suppression list and filtering it by hand."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")

    query = """SELECT recipient, subject, category, bounce_type, reason, occurred_at FROM mailgun_identity_failures
               WHERE domain_id=? AND mailgun_domain=? AND from_address=?"""
    params = [domain["id"], mailgun_domain, from_address]
    if category:
        query += " AND category=?"
        params.append(category)
    query += " ORDER BY occurred_at"

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["recipient", "subject", "category", "bounce_type", "reason", "occurred_at"])
    for r in conn.execute(query, params):
        writer.writerow([r["recipient"], r["subject"] or "", r["category"], r["bounce_type"] or "",
                          r["reason"] or "", r["occurred_at"] or ""])

    safe_identity = from_address.replace("@", "_at_")
    safe_category = re.sub(r"[^A-Za-z0-9]+", "_", category).strip("_") if category else "all"
    filename = f"{name}_{safe_identity}_{safe_category}_failures.csv"
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/domain/{name}/inactive_subscribers.csv")
def download_inactive_subscribers(name: str, new: bool = False):
    """`new=true` scopes to what's new since the last "mark reviewed" click
    (same watermark subscriber_engagement_summary computes for the on-page
    table); the bare route (default) is the complete list, for an audit --
    same "bare route = full, param = new-only" convention as the suppression
    exports."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")

    engagement = subscriber_engagement_summary(conn, domain["id"])
    rows = engagement["inactive"] if new else engagement["inactive_all"]

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["email", "newsletters_received", "status", "reason", "first_received", "last_received"])
    for s in rows:
        writer.writerow([s["email"], s["received"], "Inactive", s["reason"], s["first_received"], s["last_received"]])

    suffix = "_new" if new else ""
    return Response(
        content=buf.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}_inactive_subscribers{suffix}.csv"'},
    )


@app.post("/domain/{name}/inactive_subscribers/mark_reviewed")
def mark_inactive_subscribers_reviewed(name: str, redirect_to: str = Form(None)):
    """Advances the review watermark -- after this, someone only reappears on
    the on-page list / "new" CSV if they've received ANOTHER newsletter since
    without opening it. If they were actually removed from Listmonk, no new
    delivery ever arrives for them and they quietly drop off, same as the
    chronic-transient-bounce mark-done logic."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    mark_subscribers_reviewed(conn, domain["id"])
    return RedirectResponse(redirect_to or f"/domain/{name}#deliverability", status_code=303)


@app.post("/domain/{name}/pin")
def toggle_domain_pin(name: str, redirect_to: str = Form("/")):
    conn = get_connection()
    domain = conn.execute("SELECT id, pinned FROM domains WHERE name=?", (name,)).fetchone()
    if domain:
        conn.execute("UPDATE domains SET pinned=? WHERE id=?", (0 if domain["pinned"] else 1, domain["id"]))
        conn.commit()
    return RedirectResponse(redirect_to, status_code=303)


_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")


def normalize_domain_input(raw: str):
    """Turn whatever someone typed or pasted into a bare, lowercase domain
    name, or None if it can't be one. Accepts a URL, an email address, a
    trailing dot, stray whitespace and mixed case, because those are what
    people actually paste when asked for "a domain"."""
    text = (raw or "").strip().lower()
    if not text:
        return None
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("@")[-1]          # an email address -> its domain
    text = text.split("/")[0].split("?")[0].split("#")[0]
    text = text.split(":")[0]           # a host:port
    text = text.strip().strip(".")
    # "www." is a website prefix, never the mail domain -- someone pasting
    # their site URL means the domain itself. Left in, it would sit on the
    # dashboard raising "no DMARC record at all" forever, since _dmarc.www.x
    # generally doesn't exist and isn't supposed to.
    if text.startswith("www.") and text.count(".") >= 2:
        text = text[4:]
    return text if _DOMAIN_RE.match(text) else None


@app.post("/domains/add")
def add_domain(name: str = Form(...)):
    """Track a domain by hand. Until now a domain could only enter DMARCTool
    by having one of its own DMARC aggregate reports ingested -- which means
    the domains most in need of attention, the ones with no DMARC record at
    all, could never appear here: no record, no reports, no card. (The
    watchlist page only catches the subset that Mailgun or Postmaster
    already knows about.)

    Runs that domain's DNS and expiry checks immediately rather than waiting
    for the 6-hourly job, so a newly added domain lands on a card with real
    findings on it -- usually the very "no DMARC record at all" verdict that
    prompted adding it."""
    conn = get_connection()
    cleaned = normalize_domain_input(name)
    if not cleaned:
        return RedirectResponse(
            "/?flash=" + urllib.parse.quote(f"\"{name.strip()[:60]}\" doesn't look like a domain name. "
                                             f"Try something like example.org."),
            status_code=303,
        )

    existing = conn.execute("SELECT id FROM domains WHERE name=?", (cleaned,)).fetchone()
    if existing:
        return RedirectResponse(
            f"/domain/{cleaned}?flash=" + urllib.parse.quote(f"{cleaned} is already being tracked."),
            status_code=303,
        )

    domain_id = get_or_create_domain(conn, cleaned)
    check_domain(conn, domain_id, cleaned)
    conn.commit()
    # No new code path needed: this is gated per-domain on its own staleness,
    # and the domain just created is the only one that can be stale.
    run_domain_expiry_checks(conn, verbose=False)
    return RedirectResponse(
        f"/domain/{cleaned}?flash=" + urllib.parse.quote(
            f"Now tracking {cleaned}. Its DNS and expiry have been checked already; "
            f"report data will appear here if and when reports for it get ingested."),
        status_code=303,
    )


@app.post("/domain/{name}/lookalike/ignore")
def ignore_lookalike(name: str, candidate: str = Form(...)):
    return _set_lookalike_ignored(name, candidate, True)


@app.post("/domain/{name}/lookalike/unignore")
def unignore_lookalike(name: str, candidate: str = Form(...)):
    return _set_lookalike_ignored(name, candidate, False)


def _set_lookalike_ignored(name: str, candidate: str, ignored: bool):
    """Mark a look-alike domain as recognised (or start counting it again).
    Most look-alikes are unrelated businesses that happen to own a similar
    name, and a false positive you can't silence becomes noise on its second
    sighting -- so this has to persist across scans, which is why the flag
    lives on the row rather than on the action item."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if domain:
        conn.execute(
            "UPDATE lookalike_domains SET ignored=? WHERE domain_id=? AND candidate=?",
            (1 if ignored else 0, domain["id"], candidate),
        )
        conn.commit()
        # Re-derive the action item immediately, so the count on the page the
        # user lands on already reflects what they just did.
        from app.lookalike import _apply_action_item
        _apply_action_item(conn, domain["id"], name)
        conn.commit()
    verb = "marked as known" if ignored else "being counted again"
    return RedirectResponse(
        f"/domain/{name}?flash=" + urllib.parse.quote(f"{candidate} is now {verb}."),
        status_code=303,
    )


def _delete_domain_cascade(conn, domain_id: int) -> None:
    """Deletes a domain and every row referencing it. Child rows are found by
    looking for a domain_id column on every table rather than from a
    hardcoded list, since this schema has ~30 of them and a list would
    silently go stale the next time one is added -- leaving a foreign-key
    error (or worse, an orphan) for someone else to find. Shared by
    untrack_domain() (refuses if there's report history) and delete_domain()
    (the deliberate, type-to-confirm path for a domain with real history)."""
    tables = [r["name"] for r in conn.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
    )]
    for table in tables:
        cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
        if "domain_id" in cols:
            conn.execute(f"DELETE FROM {table} WHERE domain_id=?", (domain_id,))
    conn.execute("DELETE FROM domains WHERE id=?", (domain_id,))
    conn.commit()


@app.post("/domain/{name}/untrack")
def untrack_domain(name: str):
    """Undo for add_domain -- deliberately refused once a domain has any
    ingested reports, so this can only ever remove a domain that was added
    by hand and never used (the mistyped-name case). Without it a typo would
    sit on the dashboard permanently, counting toward the portfolio KPIs and
    the "no DMARC record at all" alert. For a domain with real report
    history (e.g. a decommissioned site), see delete_domain() instead."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        return RedirectResponse("/", status_code=303)

    report_count = conn.execute(
        "SELECT COUNT(*) as n FROM reports WHERE domain_id=?", (domain["id"],)
    ).fetchone()["n"]
    if report_count:
        return RedirectResponse(
            f"/domain/{name}?flash=" + urllib.parse.quote(
                f"{name} has {report_count} ingested report(s), so it wasn't removed -- untracking is only for "
                f"a domain added by mistake that has no report data. Nothing was deleted."),
            status_code=303,
        )

    _delete_domain_cascade(conn, domain["id"])
    return RedirectResponse(
        "/?flash=" + urllib.parse.quote(f"Stopped tracking {name} and removed its check history."),
        status_code=303,
    )


@app.post("/domain/{name}/delete")
def delete_domain(name: str, confirm_name: str = Form(...)):
    """Permanent delete for a domain regardless of report history -- unlike
    untrack_domain(), this is for a real, once-tracked domain (e.g. a site
    that's been decommissioned) rather than an added-by-mistake typo.
    Requires the domain's own name typed back exactly, checked server-side
    (not just via the disabled-submit-button JS) since this deletes real
    history and can't be undone."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        return RedirectResponse("/", status_code=303)

    if confirm_name.strip() != name:
        return RedirectResponse(
            f"/domain/{name}?flash=" + urllib.parse.quote(
                f"Typed name didn't match {name} exactly, so nothing was deleted."),
            status_code=303,
        )

    report_count = conn.execute(
        "SELECT COUNT(*) as n FROM reports WHERE domain_id=?", (domain["id"],)
    ).fetchone()["n"]
    _delete_domain_cascade(conn, domain["id"])
    return RedirectResponse(
        "/?flash=" + urllib.parse.quote(
            f"Deleted {name} and its history ({report_count} ingested report(s) and everything derived from them)."),
        status_code=303,
    )


@app.post("/domain/{name}/senders/{ip}/classify")
def classify_sender(name: str, ip: str, classification: str = Form(...)):
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    conn.execute(
        "UPDATE known_senders SET classification=? WHERE domain_id=? AND source_ip=?",
        (classification, domain["id"], ip),
    )
    conn.commit()
    return RedirectResponse(f"/domain/{name}#senders", status_code=303)


@app.post("/senders/{ip}/label")
def label_sender(ip: str, label: str = Form(""), redirect_to: str = Form(None)):
    """Set or clear the operator's friendly name for a sending IP (e.g. "YAMM"
    for a Gmail mail-merge source). Global -- applies wherever the IP shows up.
    Display-only; never touches detection."""
    conn = get_connection()
    set_ip_label(conn, ip, label)
    return RedirectResponse(redirect_to or f"/source/{ip}", status_code=303)


@app.post("/domain/{name}/log")
def log_manual_action(name: str, message: str = Form(...), p: str = Form(""), pct: str = Form(""), date: str = Form("")):
    conn = get_connection()
    log_action(
        conn, name, message,
        p=p or None,
        pct=int(pct) if pct.strip() else None,
        when=date or None,
    )
    return RedirectResponse(f"/domain/{name}", status_code=303)


@app.post("/domain/{name}/report_settings")
def save_domain_report_settings(name: str, recipient_email: str = Form(""), recipient_label: str = Form(""),
                                 interval_days: int = Form(30), enabled: str = Form(""), cc_email: str = Form("")):
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    save_report_settings(conn, domain["id"], recipient_email or None, recipient_label or None,
                          interval_days, bool(enabled), cc_email or None)
    return RedirectResponse(f"/domain/{name}?flash=Email update settings saved.#email_updates", status_code=303)


@app.post("/domain/{name}/report_settings/test")
def test_domain_report(name: str):
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    settings_row = get_report_settings(conn, domain["id"])
    if not settings_row or not settings_row["recipient_email"]:
        return RedirectResponse(f"/domain/{name}?flash=Save a recipient email first.#email_updates", status_code=303)

    sender_email = get_secret("REPORT_SENDER_EMAIL")
    sender_domain = get_secret("REPORT_SENDER_MAILGUN_DOMAIN")
    api_key = get_secret("MAILGUN_SEND_API_KEY")
    if not (sender_email and sender_domain and api_key):
        return RedirectResponse(
            f"/domain/{name}?flash=Missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY in secrets.env.#email_updates",
            status_code=303,
        )

    period_end = _datetime.utcnow()
    period_start = period_end - _timedelta(days=settings_row["interval_days"] or 30)
    status, err = send_report_now(
        conn, domain["id"], name, settings_row["recipient_email"], settings_row["recipient_label"],
        period_start, period_end, sender_email, sender_domain, api_key, mark_sent=False,
        cc_email=settings_row["cc_email"],
    )
    if status == "sent":
        flash = f"Test email sent to {settings_row['recipient_email']}."
        if settings_row["cc_email"]:
            flash += f" (cc: {settings_row['cc_email']})"
    elif status == "skipped_no_data":
        flash = "No DMARC report data for this domain in that period yet -- nothing sent."
    else:
        flash = f"Test send failed: {err}"
    return RedirectResponse(f"/domain/{name}?flash={flash}#email_updates", status_code=303)


def _send_manual_notification(settings_row, settings, subject: str, text_body: str, attachment=None):
    """Shared send path for every manual, button-triggered client
    notification (bounce cleanup, inactive subscribers, domain expiry) --
    same recipient/cc as the domain's report settings, same global
    reply-to, same sender display name, per the user's own instruction to
    reuse all three across every notification type. Returns (status, err)
    where status is 'sent'/'failed'/'missing_secrets'/'no_recipient'."""
    if not settings_row or not settings_row["recipient_email"]:
        return "no_recipient", None
    sender_email = get_secret("REPORT_SENDER_EMAIL")
    sender_domain = get_secret("REPORT_SENDER_MAILGUN_DOMAIN")
    api_key = get_secret("MAILGUN_SEND_API_KEY")
    if not (sender_email and sender_domain and api_key):
        return "missing_secrets", None
    reply_to = settings.get("report_reply_to") or None
    sender_name = settings["report_sender_name"]
    from_header = f"{sender_name} <{sender_email}>" if sender_name else sender_email
    html_body = "<div style=\"font-family:sans-serif;font-size:15px;line-height:1.6;\">" + \
        "".join(f"<p style=\"margin:0 0 12px 0;\">{_html_escape(line)}</p>" if line else "<br>" for line in text_body.split("\n")) + \
        "</div>"
    _, err = send_message(
        sender_domain, api_key, from_header, settings_row["recipient_email"], subject, text_body, html_body,
        cc_addr=settings_row["cc_email"], reply_to=reply_to, attachment=attachment,
    )
    return ("failed" if err else "sent"), err


@app.post("/domain/{name}/notify_bounce_cleanup")
def notify_bounce_cleanup(name: str):
    """Manual, button-triggered send (see app.bounce_notify) -- distinct
    from the scheduled periodic report. Uses the SAME recipient/cc as the
    domain's report settings and the SAME global reply-to, per the user's
    own instruction ("use the same cc fields also here in these notis...
    reply-to should be jinso@aikyamfellows.org here also")."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    settings_row = get_report_settings(conn, domain_id)
    settings = ensure_default_settings(conn)
    if not settings_row or not settings_row["recipient_email"]:
        return RedirectResponse(f"/domain/{name}?flash=Save a recipient email first.#deliverability", status_code=303)

    min_occ = int(settings["chronic_transient_min_occurrences"])
    min_days = int(settings["chronic_transient_min_days"])
    built = build_notification(conn, domain_id, name, settings_row["recipient_label"], min_occ, min_days,
                                signoff_name=settings["report_signoff_name"])
    if built is None:
        return RedirectResponse(f"/domain/{name}?flash=Nothing new to notify about right now.#deliverability", status_code=303)
    subject, text_body, attachments, hard_count, chronic_count, spam_count = built

    status, err = _send_manual_notification(settings_row, settings, subject, text_body, attachment=attachments)
    if status == "missing_secrets":
        return RedirectResponse(
            f"/domain/{name}?flash=Missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY in secrets.env.#deliverability",
            status_code=303,
        )
    record_notification_sent(conn, domain_id, settings_row["recipient_email"], hard_count, chronic_count, status, err,
                              spam_count=spam_count)
    if err:
        flash = f"Notification failed: {err}"
    else:
        flash = f"Notified {settings_row['recipient_email']} ({spam_count} spam + {hard_count} confirmed + {chronic_count} likely)."
    return RedirectResponse(f"/domain/{name}?flash={flash}#deliverability", status_code=303)


@app.post("/domain/{name}/notify_inactive_subscribers")
def notify_inactive_subscribers(name: str):
    """Manual, button-triggered send (see app.subscriber_notify) -- same
    recipient/cc/reply-to convention as notify_bounce_cleanup."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    settings_row = get_report_settings(conn, domain_id)
    settings = ensure_default_settings(conn)
    if not settings_row or not settings_row["recipient_email"]:
        return RedirectResponse(f"/domain/{name}?flash=Save a recipient email first.#deliverability", status_code=303)

    built = build_subscriber_notification(conn, domain_id, name, settings_row["recipient_label"],
                                           signoff_name=settings["report_signoff_name"])
    if built is None:
        return RedirectResponse(f"/domain/{name}?flash=Nothing new to notify about right now.#deliverability", status_code=303)
    subject, text_body, attachments, count = built

    status, err = _send_manual_notification(settings_row, settings, subject, text_body, attachment=attachments)
    if status == "missing_secrets":
        return RedirectResponse(
            f"/domain/{name}?flash=Missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY in secrets.env.#deliverability",
            status_code=303,
        )
    record_subscriber_notification_sent(conn, domain_id, settings_row["recipient_email"], count, status, err)
    flash = f"Notification failed: {err}" if err else f"Notified {settings_row['recipient_email']} ({count} inactive subscribers)."
    return RedirectResponse(f"/domain/{name}?flash={flash}#deliverability", status_code=303)


@app.post("/domain/{name}/notify_domain_expiry")
def notify_domain_expiry(name: str):
    """Manual, button-triggered send (see app.domain_expiry_notify) -- same
    recipient/cc/reply-to convention as notify_bounce_cleanup."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        raise HTTPException(status_code=404, detail="domain not found")
    domain_id = domain["id"]

    settings_row = get_report_settings(conn, domain_id)
    settings = ensure_default_settings(conn)
    if not settings_row or not settings_row["recipient_email"]:
        return RedirectResponse(f"/domain/{name}?flash=Save a recipient email first.#auth", status_code=303)

    built = build_expiry_notification(conn, domain_id, name, settings_row["recipient_label"],
                                       signoff_name=settings["report_signoff_name"])
    if built is None:
        return RedirectResponse(f"/domain/{name}?flash=No expiry data on file for this domain yet.#auth", status_code=303)
    subject, text_body, days_left, expires_at = built

    status, err = _send_manual_notification(settings_row, settings, subject, text_body)
    if status == "missing_secrets":
        return RedirectResponse(
            f"/domain/{name}?flash=Missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY in secrets.env.#auth",
            status_code=303,
        )
    record_expiry_notification_sent(conn, domain_id, settings_row["recipient_email"], expires_at, status, err)
    flash = f"Notification failed: {err}" if err else f"Notified {settings_row['recipient_email']} ({expires_at}, {expiry_phrase(days_left)})."
    return RedirectResponse(f"/domain/{name}?flash={flash}#auth", status_code=303)


@app.get("/domain/{name}/report_preview", response_class=HTMLResponse)
def preview_domain_report_html(request: Request, name: str):
    """Read-only: renders the styled HTML the next email report would use,
    for the "View as the styled HTML email" link -- no Mailgun call, no
    sending, safe to open any time."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    _subject, _text, context = preview_domain_report(conn, domain["id"], name)
    return templates.TemplateResponse(request, "email_report.html", context)


@app.get("/domain/{name}/report_pdf")
def preview_domain_report_pdf(name: str):
    """Read-only: renders the real Typst-generated PDF report and streams it
    back as application/pdf -- no Mailgun call, no sending, no attachment
    actually built for delivery, safe to open any time. This is how the PDF
    design gets verified (by me, and by the user) without ever triggering a
    real or test send -- same access level and same read-only guarantee as
    /report_preview."""
    from app.pdf_report import render_domain_report_pdf

    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        return HTMLResponse(f"Unknown domain: {name}", status_code=404)
    domain_id = domain["id"]
    settings_row = get_report_settings(conn, domain_id)
    period_start, period_end = report_period_for_domain(conn, domain_id)
    recipient_label = settings_row["recipient_label"] if settings_row else None
    pdf_bytes = render_domain_report_pdf(conn, domain_id, name, recipient_label, period_start, period_end)
    return Response(content=pdf_bytes, media_type="application/pdf")


@app.get("/report_groups", response_class=HTMLResponse)
def report_groups_page(request: Request, flash: str = None):
    """List every report group + its members, and a create-group form.
    Domains not in any group never appear here -- same "optional, additive"
    contract as the rest of this feature."""
    conn = get_connection()
    groups = all_report_groups(conn)
    grouped_ids = {m["id"] for g in groups for m in g["members"]}
    ungrouped_domains = conn.execute(
        "SELECT id, name FROM domains WHERE report_group_id IS NULL ORDER BY name"
    ).fetchall()
    return templates.TemplateResponse(request, "report_groups.html", {
        "groups": groups,
        "ungrouped_domains": [d for d in ungrouped_domains if d["id"] not in grouped_ids],
        "flash": flash,
    })


@app.post("/report_groups")
def create_report_group_route(name: str = Form(...)):
    conn = get_connection()
    name = name.strip()
    if not name:
        return RedirectResponse("/report_groups?flash=Group name can't be empty.", status_code=303)
    create_report_group(conn, name)
    return RedirectResponse("/report_groups?flash=Group created -- add member domains and a recipient below.",
                             status_code=303)


@app.post("/report_groups/{group_id}/settings")
def save_report_group_settings(group_id: int, name: str = Form(...), recipient_email: str = Form(""),
                                recipient_label: str = Form(""), interval_days: int = Form(30),
                                enabled: str = Form(""), cc_email: str = Form("")):
    conn = get_connection()
    save_group_settings(conn, group_id, name.strip(), recipient_email or None, recipient_label or None,
                         interval_days, bool(enabled), cc_email or None)
    return RedirectResponse("/report_groups?flash=Group settings saved.", status_code=303)


@app.post("/report_groups/{group_id}/members")
def update_group_members(group_id: int, domain_id: int = Form(...), action: str = Form(...)):
    """action='add' puts this domain in this group (moving it out of any
    other group it was in, since a domain can only belong to one); 'remove'
    clears it back to standalone, leaving its own domain_report_settings row
    untouched and ready to use again."""
    conn = get_connection()
    set_domain_group(conn, domain_id, group_id if action == "add" else None)
    return RedirectResponse("/report_groups?flash=Group membership updated.", status_code=303)


@app.post("/report_groups/{group_id}/delete")
def delete_report_group_route(group_id: int):
    conn = get_connection()
    delete_report_group(conn, group_id)
    return RedirectResponse("/report_groups?flash=Group deleted -- its domains are back to standalone delivery.",
                             status_code=303)


def _group_member_domains(conn, group_id: int):
    rows = conn.execute("SELECT id, name FROM domains WHERE report_group_id=? ORDER BY name", (group_id,)).fetchall()
    return [(r["id"], r["name"]) for r in rows]


@app.post("/report_groups/{group_id}/test")
def test_report_group(group_id: int):
    conn = get_connection()
    group = conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (group_id,)).fetchone()
    if not group:
        raise HTTPException(status_code=404, detail="group not found")
    if not group["recipient_email"]:
        return RedirectResponse("/report_groups?flash=Save a recipient email first.", status_code=303)
    member_domains = _group_member_domains(conn, group_id)
    if not member_domains:
        return RedirectResponse("/report_groups?flash=Add at least one member domain first.", status_code=303)

    sender_email = get_secret("REPORT_SENDER_EMAIL")
    sender_domain = get_secret("REPORT_SENDER_MAILGUN_DOMAIN")
    api_key = get_secret("MAILGUN_SEND_API_KEY")
    if not (sender_email and sender_domain and api_key):
        return RedirectResponse(
            "/report_groups?flash=Missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY in secrets.env.",
            status_code=303,
        )

    period_start, period_end = report_period_for_group(conn, group_id)
    status, err = send_group_report_now(
        conn, group_id, group["name"], member_domains, group["recipient_email"], group["recipient_label"],
        period_start, period_end, sender_email, sender_domain, api_key, mark_sent=False,
        cc_email=group["cc_email"],
    )
    if status == "sent":
        flash = f"Test email sent to {group['recipient_email']}."
        if group["cc_email"]:
            flash += f" (cc: {group['cc_email']})"
    elif status == "skipped_no_data":
        flash = "No DMARC report data for any member domain in that period yet -- nothing sent."
    else:
        flash = f"Test send failed: {err}"
    return RedirectResponse(f"/report_groups?flash={flash}", status_code=303)


@app.get("/report_groups/{group_id}/preview", response_class=HTMLResponse)
def preview_report_group_html(request: Request, group_id: int):
    """Read-only, same contract as /domain/{name}/report_preview -- no
    Mailgun call, no sending, safe to open any time."""
    conn = get_connection()
    group = conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (group_id,)).fetchone()
    if not group:
        return HTMLResponse("Unknown report group", status_code=404)
    member_domains = _group_member_domains(conn, group_id)
    if not member_domains:
        return HTMLResponse("This group has no member domains yet.", status_code=404)
    _subject, _text, context = preview_group_report(conn, group_id, group["name"], member_domains)
    return templates.TemplateResponse(request, "email_report.html", context)


@app.get("/report_groups/{group_id}/pdf")
def preview_report_group_pdf(group_id: int):
    """Read-only, same contract as /domain/{name}/report_pdf -- this is how
    the combined group PDF gets verified without ever triggering a real or
    test send."""
    from app.pdf_report import render_group_report_pdf

    conn = get_connection()
    group = conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (group_id,)).fetchone()
    if not group:
        return HTMLResponse("Unknown report group", status_code=404)
    member_domains = _group_member_domains(conn, group_id)
    if not member_domains:
        return HTMLResponse("This group has no member domains yet.", status_code=404)
    period_start, period_end = report_period_for_group(conn, group_id)
    pdf_bytes = render_group_report_pdf(conn, [did for did, _ in member_domains], group["name"],
                                         group["recipient_label"], period_start, period_end)
    return Response(content=pdf_bytes, media_type="application/pdf")


@app.get("/domain/{name}/client_view", response_class=HTMLResponse)
def client_report_view(request: Request, name: str):
    """Read-only, interactive version of the same plain-language owner report
    (same content, computed the same way as a real/preview send -- see
    preview_domain_report()/report_period_for_domain()) but as a browsable
    page with real charts instead of only prose percentages. Not yet exposed
    beyond this locally-bound app -- same access level as /report_preview,
    no auth of any kind."""
    conn = get_connection()
    domain = conn.execute("SELECT id FROM domains WHERE name=?", (name,)).fetchone()
    if not domain:
        return HTMLResponse(f"Unknown domain: {name}", status_code=404)
    domain_id = domain["id"]

    _subject, _text, context = preview_domain_report(conn, domain_id, name)

    period_start, period_end = report_period_for_domain(conn, domain_id)
    start_epoch, end_epoch = int(period_start.timestamp()), int(period_end.timestamp())
    providers = provider_breakdown(conn, domain_id, start_epoch, end_epoch)
    disposition_donut_svg = disposition_donut_chart(
        sum(p["disp_none"] for p in providers),
        sum(p["disp_quarantine"] for p in providers),
        sum(p["disp_reject"] for p in providers),
    )
    period_days = max(1, (period_end - period_start).days)
    series = daily_pass_series(conn, domain_id, days=period_days)
    sparkline_svg = pass_rate_sparkline(series)

    return templates.TemplateResponse(request, "client_report.html", {
        **context,
        "disposition_donut_svg": disposition_donut_svg,
        "sparkline_svg": sparkline_svg,
    })


@app.post("/action_items/{item_id}/resolve")
def resolve_item(item_id: int, status: str = Form("done"), redirect_to: str = Form("/")):
    conn = get_connection()
    resolve_action(conn, item_id, status)
    return RedirectResponse(redirect_to, status_code=303)


@app.post("/ingest")
def ingest(file: UploadFile = File(...)):
    conn = get_connection()
    init_db(conn)
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / file.filename
        with dest.open("wb") as f:
            shutil.copyfileobj(file.file, f)
        stats = {"attachments_seen": 0, "reports_stored": 0, "records_stored": 0, "duplicates": 0, "errors": []}
        ingest_source(conn, dest, stats)

    run_analysis(conn, verbose=False)
    try:
        run_dns_checks(conn, verbose=False)
    except Exception:
        pass

    # Surface WHAT the errors were, not just a count -- almost always one
    # non-report or malformed file skipped, but the reader shouldn't have to
    # guess. Log them all; show the first in the flash.
    for e in stats["errors"]:
        print(f"[ingest] skipped: {e}")
    flash = (f"Ingested {file.filename}: {stats['reports_stored']} reports stored, "
             f"{stats['duplicates']} duplicates skipped, {len(stats['errors'])} errors.")
    if stats["errors"]:
        first = stats["errors"][0]
        flash += f" First skip: {first[:160]}" + (" …" if len(stats["errors"]) > 1 else "")
    return RedirectResponse(f"/?flash={urllib.parse.quote(flash)}", status_code=303)


@app.post("/fetch_reports")
def fetch_reports():
    """Pull new DMARC reports straight from the mailbox over IMAP -- the
    automated replacement for the manual Takeout upload. Runs in the background
    (the first pull backfills a window and could exceed the tunnel's timeout);
    reload to see newly-ingested reports. Re-analyses right after so the
    dashboard reflects them."""
    if not get_secret("DMARC_IMAP_HOST"):
        return RedirectResponse(
            "/?flash=" + urllib.parse.quote(
                "Mailbox fetch isn't configured yet -- add DMARC_IMAP_* to secrets.env (see the setup notes)."),
            status_code=303)

    def _bg():
        c = get_connection()
        try:
            run_imap_ingest(c, verbose=True)
            run_analysis(c, verbose=False)  # so the just-pulled reports show up
        except Exception as e:
            # A bounded failure (e.g. IMAP timeout) should be a logged no-op,
            # not an uncaught exception in a background thread -- and this
            # thread isn't behind run_all_checks' own per-step try/except, so
            # it needs its own.
            print(f"[fetch_reports] failed: {e}")
    threading.Thread(target=_bg, daemon=True).start()
    return RedirectResponse(
        "/?flash=" + urllib.parse.quote(
            "Fetching new reports from the mailbox in the background. Reload in a minute to see them."),
        status_code=303)


@app.post("/run_checks")
def run_checks():
    # Run the whole sweep in a BACKGROUND thread and return immediately. Doing
    # it inline used to block the response for 60s+ -- an unpleasant wait
    # locally, and over the Cloudflare tunnel it exceeded the ~100s edge timeout
    # and showed an error page even though the work was fine. Now the button
    # kicks off the work and the page comes back instantly; reload to see
    # results. The lock in run_all_checks() means repeat clicks don't stack.
    already_running = _checks_lock.locked()
    if not already_running:
        threading.Thread(target=lambda: run_all_checks(get_connection()), daemon=True).start()
    msg = ("A refresh is already running -- reload in a minute to see the latest."
           if already_running else
           "Refresh started in the background. It takes about a minute; reload this page to see updated results.")
    return RedirectResponse(f"/?flash={msg}", status_code=303)


def _system_status() -> dict:
    """Backs base.html's sidebar status panel and stale-checks banner, on every
    page. Cheap (a handful of indexed queries), so computed per render rather
    than cached -- a cached "all fine" is exactly what this must never show."""
    conn = get_connection()
    sweep = sweep_status(conn, _APP_STARTED_AT)
    emails = email_status(conn)
    job = _scheduler.get_job("periodic_refresh") if _scheduler.running else None
    next_run = job.next_run_time if job else None

    def _clock(dt):  # "4:30 pm" -- this machine's local time, which is what the team reads
        return dt.strftime("%-I:%M %p").lower()

    local_now = _datetime.now().astimezone()
    if next_run:
        next_run_label = _clock(next_run) if next_run.date() == local_now.date() else next_run.strftime("%a ") + _clock(next_run)
    else:
        next_run_label = None
    reference = (sweep["last_finished"] or _APP_STARTED_AT).replace(tzinfo=_timezone.utc).astimezone()
    return {
        "sweep": sweep,
        "sweep_ago": humanize_hours(sweep["hours_since"]) if sweep["last_finished"] else None,
        "sweep_hours": int(sweep["hours_since"]),
        "sweep_since_label": f"{_clock(reference)} on {reference.strftime('%b %-d')}",
        "emails": emails,
        "next_run_label": next_run_label,
    }


templates.env.globals["system_status"] = _system_status


@app.post("/scheduled_sends")
def toggle_scheduled_sends(action: str = Form(...), next_path: str = Form("/")):
    """The sidebar's pause/resume button -- the same dev_pause_scheduled_sends
    switch as `python -m app.actions pause-sends/resume-sends`, never the
    user's own report_emails_enabled setting."""
    if action not in ("pause", "resume"):
        raise HTTPException(status_code=400, detail="Unknown action.")
    set_scheduled_sends_paused(get_connection(), action == "pause")
    # Only ever redirect back within this app (no scheme/host, no "//evil").
    if not next_path.startswith("/") or next_path.startswith("//"):
        next_path = "/"
    msg = ("Scheduled report emails paused. Nothing goes out automatically until you resume."
           if action == "pause" else
           "Scheduled report emails resumed. Due reports go out at the next background check.")
    sep = "&" if "?" in next_path else "?"
    return RedirectResponse(f"{next_path}{sep}flash={urllib.parse.quote(msg)}", status_code=303)


@app.get("/other-domains", response_class=HTMLResponse)
def other_domains(request: Request):
    # Renders instantly -- the actual watchlist (live DNS + Mailgun/Postmaster
    # API calls across every untracked domain) is fetched separately by the
    # page's own JS, so the user sees a loading state immediately instead of
    # a blank tab for several seconds.
    return templates.TemplateResponse(request, "watchlist.html", {})


@app.get("/other-domains/content", response_class=HTMLResponse)
def other_domains_content(request: Request):
    conn = get_connection()
    watchlist = build_watchlist(conn)
    return templates.TemplateResponse(request, "watchlist_content.html", {"watchlist": watchlist})


@app.get("/access_log", response_class=HTMLResponse)
def access_log_page(request: Request):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    entries = recent_access_log(conn, limit=300)
    return templates.TemplateResponse(request, "access_log.html", {
        "entries": entries, "retention_days": settings["access_log_retention_days"],
    })


@app.get("/source/{ip}", response_class=HTMLResponse)
def source_page(request: Request, ip: str):
    """One sending source across every domain it touches. Everything else in
    this tool is per-domain, which hides the case where one misconfigured
    relay creates a separate-looking problem on several domains at once."""
    conn = get_connection()
    overview = source_overview(conn, ip)
    if not overview:
        return HTMLResponse(f"No mail on record from {ip}", status_code=404)
    return templates.TemplateResponse(request, "source.html", {
        "src": overview,
        "verdict": shared_cause_verdict(overview),
        "guide": source_action_guide(conn, overview),
        "ip_label": get_ip_label(conn, ip),
        "fmt_date": _fmt_date,
    })


@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, flash: str = None):
    conn = get_connection()
    settings = ensure_default_settings(conn)

    def field_for(key):
        return {"key": key, "value": settings[key], **SETTINGS_META.get(key, {"label": key, "help": "", "example": ""})}

    grouped = []
    seen_keys = set()
    for group_label, keys in SETTINGS_GROUPS:
        group_fields = [field_for(k) for k in keys if k in settings]
        seen_keys.update(keys)
        if group_fields:
            # Slug from the group's keys, not its label -- stable even if the
            # emoji/wording in SETTINGS_GROUPS changes later, so links to it
            # (e.g. the domain page's Email Updates tab) don't silently break.
            slug = re.sub(r"[^a-z0-9]+", "-", keys[0].replace("_", " ")).strip("-")
            grouped.append({"label": group_label, "fields": group_fields, "slug": slug})

    # Any setting not yet assigned to a group (e.g. a new one added without
    # updating SETTINGS_GROUPS) still shows up here rather than disappearing.
    leftover = [field_for(k) for k in settings if k not in seen_keys]
    if leftover:
        grouped.append({"label": "Other", "fields": leftover})

    return templates.TemplateResponse(request, "settings.html", {"groups": grouped, "flash": flash})


@app.post("/settings")
async def update_settings(request: Request):
    form = await request.form()
    conn = get_connection()
    for key, value in form.items():
        conn.execute("UPDATE settings SET value=? WHERE key=?", (value, key))
    conn.commit()
    return RedirectResponse("/settings?flash=Settings saved.", status_code=303)


# --- Self-hosted email verifier (app/email_verifier.py) ---------------------
# Only one batch runs at a time -- SMTP probing is real network work against
# other people's mail servers, and letting several batches hammer things
# concurrently is both wasteful and the kind of behavior that gets an IP
# rate-limited/blocked. A single email check is exempt (it's one probe,
# already bounded by its own timeout).
_verifier_batch_lock = threading.Lock()


def _filtered_email_verifications(conn, verdict: str = "all", known_bad: str = "all", q: str = ""):
    """Every checked address matching the given filters, most recent first,
    each row annotated with `known_bad` (list of sources from
    app.known_bad -- SES/Mailgun suppressions, Listmonk blocklist). The
    known_bad filter itself can't be pushed into SQL (it's a cross-table
    lookup, not a column on this table), so it's applied in Python after the
    verdict/text filters narrow things down."""
    query = "SELECT * FROM email_verifications WHERE 1=1"
    params = []
    if verdict != "all":
        query += " AND verdict=?"
        params.append(verdict)
    if q:
        query += " AND (email LIKE ? OR reason LIKE ?)"
        like = f"%{q}%"
        params += [like, like]
    query += " ORDER BY checked_at DESC"
    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    kb_map = known_bad_map(conn, [r["email"] for r in rows])
    for r in rows:
        r["known_bad"] = kb_map.get(r["email"], [])
    if known_bad == "yes":
        rows = [r for r in rows if r["known_bad"]]
    elif known_bad == "no":
        rows = [r for r in rows if not r["known_bad"]]
    return rows


def _write_verification_csv(rows) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["email", "verdict", "reason", "mx_host", "is_disposable", "is_catchall",
                      "smtp_code", "known_bad_sources", "checked_at"])
    for r in rows:
        writer.writerow([r["email"], r["verdict"], r["reason"], r["mx_host"] or "",
                          bool(r["is_disposable"]), bool(r["is_catchall"]), r["smtp_code"] or "",
                          "; ".join(r["known_bad"]), r["checked_at"]])
    return buf.getvalue()


def _csv_filter_suffix(verdict: str, known_bad: str) -> str:
    bits = []
    if verdict != "all":
        bits.append(verdict)
    if known_bad != "all":
        bits.append(f"knownbad-{known_bad}")
    return ("_" + "_".join(bits)) if bits else ""


def _batch_breakdown(conn, batch_id: int) -> dict:
    """Per-batch result mix in the same 5-way shape commercial verifiers show
    (ok / catch-all / disposable / unknown / invalid), rather than just this
    project's 4-tier verdict -- catch-all and disposable both collapse into
    'risky' at the verdict level, but they're genuinely different situations
    (a domain that can't be individually verified vs. a throwaway signup),
    and is_catchall/is_disposable were already separate columns, just never
    surfaced this way before. Anything 'risky' for neither reason (mailbox
    full, greylisted) falls into risky_other so the six numbers still sum to
    the batch total. Also reports how many of this batch's addresses are
    already known-bad from suppression/blocklist history, independent of
    what today's SMTP check said (see app.known_bad)."""
    # Mutually exclusive by design -- is_catchall/is_disposable are recorded
    # on a row regardless of its verdict (e.g. a no-MX domain that also
    # happens to be in the disposable list still verdicts 'invalid', not
    # 'risky'), so gating each of these on verdict='risky' first is what
    # keeps the six buckets summing to exactly the batch total instead of
    # double-counting a row into both its real verdict and 'disposable'.
    row = conn.execute(
        """SELECT
             SUM(CASE WHEN v.verdict='valid' THEN 1 ELSE 0 END) as ok,
             SUM(CASE WHEN v.verdict='risky' AND v.is_catchall THEN 1 ELSE 0 END) as catch_all,
             SUM(CASE WHEN v.verdict='risky' AND v.is_disposable AND NOT v.is_catchall THEN 1 ELSE 0 END) as disposable,
             SUM(CASE WHEN v.verdict='risky' AND NOT v.is_catchall AND NOT v.is_disposable THEN 1 ELSE 0 END) as risky_other,
             SUM(CASE WHEN v.verdict='invalid' THEN 1 ELSE 0 END) as invalid,
             SUM(CASE WHEN v.verdict='unknown' THEN 1 ELSE 0 END) as unknown,
             COUNT(*) as total
           FROM email_verification_batch_items b JOIN email_verifications v ON v.email = b.email
           WHERE b.batch_id=?""",
        (batch_id,),
    ).fetchone()
    out = {k: (row[k] or 0) for k in ("ok", "catch_all", "disposable", "risky_other", "invalid", "unknown", "total")}
    emails = [r["email"] for r in conn.execute(
        "SELECT email FROM email_verification_batch_items WHERE batch_id=?", (batch_id,))]
    out["known_bad"] = sum(1 for v in known_bad_map(conn, emails).values() if v)
    return out


@app.get("/email_checker", response_class=HTMLResponse)
def email_checker_page(request: Request, flash: str = None,
                        verdict: str = "all", known_bad: str = "all", q: str = ""):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    configured = bool(settings.get("email_verifier_from_address")) and bool(settings.get("email_verifier_helo_name"))

    filtered = _filtered_email_verifications(conn, verdict, known_bad, q)
    display_cap = 100
    recent = filtered[:display_cap]

    verdict_counts = {"valid": 0, "invalid": 0, "risky": 0, "unknown": 0}
    for r in conn.execute("SELECT verdict, COUNT(*) c FROM email_verifications GROUP BY verdict"):
        verdict_counts[r["verdict"]] = r["c"]
    total_checked = sum(verdict_counts.values())

    # How many addresses that PASS a live SMTP check today are nonetheless
    # already known-bad from suppression/blocklist history -- the exact
    # crossover the SES-vs-fresh-probe validation surfaced earlier: a "valid"
    # snapshot doesn't erase a real bounce/complaint history.
    valid_emails = [r["email"] for r in conn.execute("SELECT email FROM email_verifications WHERE verdict='valid'")]
    crossover_count = sum(1 for v in known_bad_map(conn, valid_emails).values() if v)

    batches = conn.execute("SELECT * FROM email_verification_batches ORDER BY id DESC LIMIT 50").fetchall()
    batches = [dict(b, breakdown=_batch_breakdown(conn, b["id"])) for b in batches]

    return templates.TemplateResponse(request, "email_checker.html", {
        "flash": flash,
        "configured": configured,
        "from_address": settings.get("email_verifier_from_address"),
        "helo_name": settings.get("email_verifier_helo_name"),
        "max_batch_rows": settings.get("email_verifier_max_batch_rows"),
        "max_workers": settings.get("email_verifier_max_workers"),
        "recent": recent,
        "recent_total": len(filtered),
        "display_cap": display_cap,
        "filter_verdict": verdict, "filter_known_bad": known_bad, "filter_q": q,
        "batches": batches,
        "batch_running": _verifier_batch_lock.locked(),
        "verdict_counts": verdict_counts,
        "total_checked": total_checked,
        "verdict_donut": email_verdict_donut(verdict_counts["valid"], verdict_counts["invalid"],
                                              verdict_counts["risky"], verdict_counts["unknown"]),
        "kb_counts": known_bad_counts(conn),
        "crossover_count": crossover_count,
    })


@app.get("/email_checker/export.csv")
def email_checker_export(verdict: str = "all", known_bad: str = "all", q: str = ""):
    conn = get_connection()
    rows = _filtered_email_verifications(conn, verdict, known_bad, q)
    suffix = _csv_filter_suffix(verdict, known_bad)
    return Response(
        content=_write_verification_csv(rows), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="email_checks{suffix}.csv"'},
    )


@app.post("/email_checker/check")
def email_checker_check_one(email: str = Form(...)):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    if not settings.get("email_verifier_from_address") or not settings.get("email_verifier_helo_name"):
        return RedirectResponse(
            "/email_checker?flash=" + urllib.parse.quote(
                "Set a from-address and HELO name in Settings (📧 Email Verifier) before checking anything."),
            status_code=303)
    result = verify_email(
        conn, email, settings["email_verifier_from_address"], settings["email_verifier_helo_name"],
        timeout=float(settings["email_verifier_timeout_seconds"]),
        use_cache=True, cache_hours=int(settings["email_verifier_cache_hours"]),
    )
    sources = known_bad_map(conn, [email]).get((email or "").strip().lower(), [])
    flash = f"{email}: {result['verdict'].upper()} -- {result['reason']}"
    if sources:
        flash += f" | Also already known-bad: {'; '.join(sources)}"
    return RedirectResponse("/email_checker?flash=" + urllib.parse.quote(flash), status_code=303)


def _run_verification_batch(batch_id: int) -> None:
    if not _verifier_batch_lock.acquire(blocking=False):
        return
    try:
        conn = get_connection()
        settings = ensure_default_settings(conn)
        from_addr = settings["email_verifier_from_address"]
        helo = settings["email_verifier_helo_name"]
        timeout = float(settings["email_verifier_timeout_seconds"])
        cache_hours = int(settings["email_verifier_cache_hours"])
        max_workers = max(1, int(settings["email_verifier_max_workers"]))

        emails = [r["email"] for r in conn.execute(
            "SELECT email FROM email_verification_batch_items WHERE batch_id=?", (batch_id,)
        ).fetchall()]

        counts = {"valid": 0, "invalid": 0, "risky": 0, "unknown": 0}
        done = 0
        progress_lock = threading.Lock()

        def _one(addr):
            # Each worker thread needs its OWN sqlite connection -- a
            # connection from db.py's get_connection() isn't safe to share
            # across threads (no check_same_thread=False).
            c = get_connection()
            return verify_email(c, addr, from_addr, helo, timeout=timeout, use_cache=True, cache_hours=cache_hours)

        with ThreadPoolExecutor(max_workers=max_workers) as ex:
            futures = {ex.submit(_one, e): e for e in emails}
            for fut in as_completed(futures):
                try:
                    verdict = fut.result().get("verdict", "unknown")
                except Exception:
                    verdict = "unknown"
                with progress_lock:
                    done += 1
                    counts[verdict] = counts.get(verdict, 0) + 1
                    conn.execute(
                        """UPDATE email_verification_batches
                           SET done=?, valid_count=?, invalid_count=?, risky_count=?, unknown_count=?
                           WHERE id=?""",
                        (done, counts["valid"], counts["invalid"], counts["risky"], counts["unknown"], batch_id),
                    )
                    conn.commit()

        conn.execute(
            "UPDATE email_verification_batches SET status='done', finished_at=datetime('now') WHERE id=?",
            (batch_id,),
        )
        conn.commit()
    except Exception as e:
        print(f"[email_checker] batch {batch_id} failed: {e}")
        try:
            c2 = get_connection()
            c2.execute("UPDATE email_verification_batches SET status='error' WHERE id=?", (batch_id,))
            c2.commit()
        except Exception:
            pass
    finally:
        _verifier_batch_lock.release()


@app.post("/email_checker/batch")
def email_checker_upload_batch(file: UploadFile = File(...)):
    conn = get_connection()
    settings = ensure_default_settings(conn)
    if not settings.get("email_verifier_from_address") or not settings.get("email_verifier_helo_name"):
        return RedirectResponse(
            "/email_checker?flash=" + urllib.parse.quote(
                "Set a from-address and HELO name in Settings (📧 Email Verifier) before checking anything."),
            status_code=303)
    if _verifier_batch_lock.locked():
        return RedirectResponse(
            "/email_checker?flash=" + urllib.parse.quote(
                "A batch is already running -- wait for it to finish before starting another."),
            status_code=303)

    raw = file.file.read().decode(errors="replace")
    # Accept either a plain list (one address per line) or a CSV with an
    # "email" column -- auto-detect rather than forcing one format on you.
    lines = [l.strip() for l in raw.splitlines() if l.strip()]
    emails = []
    if lines and "," in lines[0] and "email" in lines[0].lower():
        reader = csv.DictReader(lines)
        col = next((c for c in reader.fieldnames if c.strip().lower() == "email"), reader.fieldnames[0])
        for row in reader:
            v = (row.get(col) or "").strip()
            if v:
                emails.append(v)
    else:
        for l in lines:
            v = l.split(",")[0].strip().strip('"')
            if v and v.lower() != "email":
                emails.append(v)
    emails = list(dict.fromkeys(emails))  # de-dupe, preserve order

    if not emails:
        return RedirectResponse(
            "/email_checker?flash=" + urllib.parse.quote("No email addresses found in that file."), status_code=303)

    # Refuse outright rather than silently truncating -- a safety ceiling
    # against an accidental huge upload (wrong file, or a teammate with
    # dashboard access not realizing a big list ties up the checker and this
    # network's outbound mail-server connections for hours). Silently
    # checking only the first N would be more confusing, not less.
    max_rows = int(settings["email_verifier_max_batch_rows"])
    if len(emails) > max_rows:
        return RedirectResponse(
            "/email_checker?flash=" + urllib.parse.quote(
                f"That file has {len(emails)} addresses, which is over the current safety limit of {max_rows} "
                f"per upload. Raise 'Email checker -- max addresses per upload' in Settings if you deliberately "
                f"want to check a list this big."),
            status_code=303)

    cur = conn.execute("INSERT INTO email_verification_batches (filename, total) VALUES (?, ?)",
                       (file.filename, len(emails)))
    batch_id = cur.lastrowid
    conn.executemany(
        "INSERT OR IGNORE INTO email_verification_batch_items (batch_id, email) VALUES (?, ?)",
        [(batch_id, e) for e in emails],
    )
    conn.commit()

    threading.Thread(target=_run_verification_batch, args=(batch_id,), daemon=True).start()
    return RedirectResponse(
        "/email_checker?flash=" + urllib.parse.quote(
            f"Checking {len(emails)} address(es) in the background (a few seconds each) -- reload this page "
            f"to see progress."),
        status_code=303)


def _filtered_batch_verifications(conn, batch_id: int, verdict: str = "all", known_bad: str = "all", q: str = ""):
    query = """SELECT v.* FROM email_verification_batch_items b
               JOIN email_verifications v ON v.email = b.email
               WHERE b.batch_id=?"""
    params = [batch_id]
    if verdict != "all":
        query += " AND v.verdict=?"
        params.append(verdict)
    if q:
        query += " AND (v.email LIKE ? OR v.reason LIKE ?)"
        like = f"%{q}%"
        params += [like, like]
    query += " ORDER BY v.verdict, v.email"
    rows = [dict(r) for r in conn.execute(query, params).fetchall()]
    kb_map = known_bad_map(conn, [r["email"] for r in rows])
    for r in rows:
        r["known_bad"] = kb_map.get(r["email"], [])
    if known_bad == "yes":
        rows = [r for r in rows if r["known_bad"]]
    elif known_bad == "no":
        rows = [r for r in rows if not r["known_bad"]]
    return rows


@app.get("/email_checker/batch/{batch_id}", response_class=HTMLResponse)
def email_checker_batch_detail(request: Request, batch_id: int,
                                verdict: str = "all", known_bad: str = "all", q: str = ""):
    conn = get_connection()
    batch = conn.execute("SELECT * FROM email_verification_batches WHERE id=?", (batch_id,)).fetchone()
    if not batch:
        raise HTTPException(status_code=404, detail="batch not found")
    rows = _filtered_batch_verifications(conn, batch_id, verdict, known_bad, q)
    return templates.TemplateResponse(request, "email_checker_batch.html", {
        "batch": batch, "rows": rows, "breakdown": _batch_breakdown(conn, batch_id),
        "filter_verdict": verdict, "filter_known_bad": known_bad, "filter_q": q,
    })


@app.get("/email_checker/batch/{batch_id}/download.csv")
def email_checker_download_batch(batch_id: int, verdict: str = "all", known_bad: str = "all", q: str = ""):
    conn = get_connection()
    batch = conn.execute("SELECT * FROM email_verification_batches WHERE id=?", (batch_id,)).fetchone()
    if not batch:
        raise HTTPException(status_code=404, detail="batch not found")
    rows = _filtered_batch_verifications(conn, batch_id, verdict, known_bad, q)
    suffix = _csv_filter_suffix(verdict, known_bad)
    return Response(
        content=_write_verification_csv(rows), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="email_check_batch{batch_id}{suffix}.csv"'},
    )


@app.post("/email_checker/batch/{batch_id}/delete")
def email_checker_delete_batch(batch_id: int):
    # Only removes this batch's grouping/summary -- the underlying
    # email_verifications rows stay in the shared cache (reusable, and still
    # visible/exportable from the main "Checked addresses" list), matching
    # how batches were already treated as disposable groupings elsewhere in
    # this feature (see dmarctool_email_verifier.md's test-batch cleanup).
    conn = get_connection()
    if _verifier_batch_lock.locked():
        batch = conn.execute("SELECT status FROM email_verification_batches WHERE id=?", (batch_id,)).fetchone()
        if batch and batch["status"] == "running":
            return RedirectResponse(
                "/email_checker?flash=" + urllib.parse.quote("Can't remove a batch that's still running."),
                status_code=303)
    conn.execute("DELETE FROM email_verification_batch_items WHERE batch_id=?", (batch_id,))
    conn.execute("DELETE FROM email_verification_batches WHERE id=?", (batch_id,))
    conn.commit()
    return RedirectResponse("/email_checker?flash=" + urllib.parse.quote("Batch removed."), status_code=303)
