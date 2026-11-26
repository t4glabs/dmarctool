"""
Periodic, plain-language email reports for non-technical domain owners.

DMARCTool's entire value to the small, non-technical grassroots orgs Aikyam
supports is otherwise invisible to them -- they never see this dashboard.
This module builds a short, warm, jargon-free summary of what changed for
their domain since the last report (what got fixed, what's still being
watched, how their mail is doing) and sends it via Mailgun to a recipient
address they configure themselves, on their own schedule.

Deliberately NOT the same voice as the rest of this tool: app.labels already
avoids saying "quarantine"/"reject", but still uses words like "policy",
"authentication", and raw percentages. This module goes a level simpler --
no DMARC/SPF/DKIM/policy/percent at all, analogies instead -- because the
audience here isn't an operator who chose to run this tool, it's someone who
may never have heard of any of this and shouldn't need to.

Settings are per-domain (`domain_report_settings`, one row per domain) rather
than the tool-wide `settings` table, since recipient/cadence/greeting are
individual to each org, not a shared threshold. `enabled` defaults to 0 --
nothing is ever sent until a domain is explicitly opted in, and always after
a "send test now" review (see run_report_emails() and the domain page's
Manual Log tab).

Uses stdlib only plus app.mailgun.send_message() (already stdlib urllib) --
no new dependency.
"""

import argparse
import datetime
import re
from collections import Counter

from app.analysis import (cached_whois_org, current_policy_run, domain_window_stats, ensure_default_settings,
                           epoch_day, guess_sender_identity, recent_campaigns, sending_cadence)
from app.source_classification import caught_impersonation
from app.config import get_secret
from app.db import get_connection, init_db
from app.domain_expiry import days_until
from app.mailgun import send_message

DEFAULT_INTERVAL_DAYS = 30

# Deliberately curated, not exhaustive (same rationale as content_scoring.py's
# phrase list) -- only the categories realistic for a small Ghost+Mailgun
# beneficiary domain, in plain "what was actually going on" language. A
# category not listed here falls back to a generic phrase rather than ever
# leaking a raw internal code into the email. mailgun_new_suppressions/
# ses_new_suppressions are handled separately (they need a real per-report
# count baked into the sentence, not a static phrase).
_PROBLEM_STORY = {
    # Was: "the settings that protect your website's name in emails weren't set
    # up the way they should have been" -- flagged by a live Jev quality check
    # (2026-09-23) as the vaguest line in the report (concreteness 0.62/2,
    # confidence only 0.36): it never actually says what was wrong. Rewritten
    # to name that the setting's CURRENT value differs from the expected one,
    # without using the underlying jargon term.
    # Rewritten again 2026-09-24 (jev workflow, priority 2 -- report prose
    # style): the "-- either X, or it's Y" construction is a real AI-writing
    # tell, confirmed by the new natural_voice criterion (jev/CRITERIA.md):
    # 74% reads_like_generated_boilerplate on the em-dash version, down to
    # 52% split into two plain sentences with no em-dash.
    "dns_drift": ("right now, the protective setting that decides what happens to a fake email pretending "
                   "to be you doesn't match what we expect. Something may have changed it, or it just "
                   "drifted out of sync with what we're tracking"),
    # Rewritten 2026-09-30 (jev workflow Ch.38): 64%->75% reads_like_a_person.
    "dns_policy_weakened": ("your protection against fake emails using your name actually got weaker recently. "
                             "This is not our tracking falling behind: someone or something changed a real "
                             "setting on your website's domain"),
    "blocklist": "one of the computers sending your emails ended up on a public \"don't trust this sender\" list, which can send your mail straight to spam",
    "ptr_issue": "one of your sending computers wasn't labeled correctly on the internet, which makes some email services distrust it",
    "mailgun_reputation": "more of your emails than usual were bouncing back or being marked as spam",
    "ses_reputation": "more of your emails than usual were bouncing back or being marked as spam",
    "ses_reputation_watch": "your emails' bounce or spam-complaint rate started creeping up",
    "ses_rejected": "one or more of your emails were blocked before they even went out, usually a sign something needed a closer look",
    # Fallback wording only -- _resolved_items() special-cases these two with
    # a real per-report count instead of this generic phrase; this only shows
    # up if one is still open (these categories currently have no auto-dismiss).
    "mailgun_new_suppressions": "some people's addresses have stopped accepting your mail (often a typo or an address that no longer exists)",
    "ses_new_suppressions": "some people's addresses have stopped accepting your mail (often a typo or an address that no longer exists)",
    "new_sender": ("we noticed a computer sending email using your website's name that we hadn't seen before. "
                   "Most new senders turn out to be something ordinary, but it's also exactly what we'd see "
                   "first if someone else started using your name without asking"),
    "failure_investigation": ("a computer sending email using your website's name was having trouble passing "
                               "our safety checks. That's often just a misconfigured sender working itself out, "
                               "but it's the same pattern an unauthorized use of your name would leave behind"),
    "borrowed_sending_identity": ("some of your emails were accidentally being sent through a different website's "
                                   "account. That's ordinarily a mix-up at a service you share with others, though "
                                   "it looks the same as someone borrowing your organization's identity"),
    "spf_missing": "your website was missing a security setting that helps stop people from faking your emails",
    "dns_missing": "your website didn't have the basic protection that stops people from faking your emails",
    "dkim_missing": "your website was missing a kind of digital signature that proves your emails really came from you",
    "safe_browsing_flagged": "Google flagged your website as possibly unsafe, which can scare visitors away",
    # Deliberately generic ONLY as a last resort -- _postmaster_story() below
    # names the actual requirement Google flagged. The old generic wording
    # ("something ... needed attention") appeared in five of nine real reports
    # and told the reader nothing about what, where, or how, which is exactly
    # the anxious-and-useless combination this report exists to avoid.
    "postmaster_compliance": "Google flagged one of its sender requirements for your domain",
    "display_name_issue": "the name your newsletters show as being \"from\" could look confusing or untrustworthy to your readers",
    "content_spam_risk": "the wording in one of your newsletters looked similar to what spam filters watch out for",
    "subject_spam_risk": "the subject line of one of your newsletters looked similar to what spam filters watch out for",
    "sending_cadence_irregular": ("your newsletters haven't been going out on a very consistent schedule lately, "
                                   "and a steady rhythm helps mailbox providers trust your mail more"),
    "domain_expiring_soon": "your website's domain name registration is coming up for renewal soon",
    "spf_lookup_limit": ("the settings that prove your emails really come from you had grown too complicated for "
                          "some mail systems to finish checking, which can let a few of your genuine emails be doubted"),
    "dkim_weak_key": ("the digital signature that vouches for your emails was weaker than today's mail systems "
                       "expect (or was missing), which can make some of them trust your mail less"),
    # Added 2026-09-23 -- was silently dropped from every report until now
    # (see AWS_SES_ONBOARDING-adjacent Chapter 2 note): a new check existed on
    # the dashboard for weeks with no matching story here, which the project's
    # own stated rule says should never happen.
    # Rewritten again 2026-09-24 (jev workflow Chapter 18, priority 2): the
    # natural_voice criterion (added Chapter 17) found this scored 82%
    # reads_like_generated_boilerplate; this version tested at 31%.
    "dkim_alignment_gap": ("right now, your emails only really prove they're yours one way, not two. The "
                            "backup way almost never works, so if the first one ever breaks, nothing would "
                            "catch it"),
    "mta_sts_broken": ("the extra protection that keeps email sent *to* your organization from being quietly "
                        "intercepted had stopped working the way it should"),
    "campaign_compliance_issue": ("one of your newsletters was missing some of the formatting mailbox providers "
                                   "now expect from regular senders, such as a working one-click unsubscribe link"),
    "display_name_inconsistent": ("the name your newsletters showed as being \"from\" kept changing between sends, "
                                   "and a steady, recognisable name is part of how readers learn to trust your mail"),
    # lookalike_domain is reader-facing too, but only ever in the still-open
    # section: it's a heads-up we monitor, not something Aikyam can "fix" (you
    # can't un-register someone else's domain), so it's kept out of the "we've
    # taken care of it" resolved list -- see _RESOLVED_EXCLUDED_CATEGORIES.
    "lookalike_domain": ("we spotted a web address deliberately registered to look like yours, the kind that can "
                          "be used to trick your supporters, and we're keeping an eye on what it does"),
    # Added 2026-11-12 with the checks matched to aikyam's public check site
    # (jev/DECISIONS_LOG.md, same date): the public report and this one must
    # never disagree about the same DNS. Each tested at or above the shipped
    # spf_missing/dns_missing baseline (~50% clear_as_is) with better honesty.
    "dmarc_record_invalid": ("the setting that tells mail services to turn away fake emails using your name had a "
                             "mistake in it, so mail services couldn't use it and weren't turning those fakes away"),
    "dmarc_subdomains_open": ("your main web address is protected against fake emails, but one setting left "
                              "variations of it (like news.yourname.org) unprotected, so a fake email from one of "
                              "those would still get through"),
    "spf_invalid": ("one of your email settings had a mistake in it, so mail services couldn't use it to check that "
                    "your emails really come from you"),
    "spf_pass_all": ("your email settings were telling mail services that any computer in the world is allowed to "
                     "send email as you"),
    "domain_expiry_urgent": "your website's domain name is about to run out, or already has",
    "domain_status_alert": ("the company that runs your domain name put it on hold or marked it as lapsed, which "
                            "takes your website and email offline"),
    "transfer_lock_off": ("the lock that stops your domain name being moved to another company without your say-so "
                          "was switched off"),
    "cert_expiring_soon": ("the certificate behind the padlock on your website stopped renewing itself and is close "
                           "to running out, or already has"),
    "domain_blocklisted": ("your web address ended up on a public list of addresses that spam filters distrust, so "
                           "emails with your address in them could land in spam"),
}

# These are operator-facing/internal signals about Aikyam's own workflow or
# data pipeline (e.g. "haven't ingested reports lately", "here's Aikyam's own
# next suggested step", "found an untracked subdomain to add to DMARCTool") --
# never a "problem with your website" a beneficiary org should be told about.
# Excluded outright rather than falling back to a generic phrase, so the
# report doesn't manufacture a vague "something needed attention" out of
# something that was never actually about them.
#
# sending_cadence_irregular is deliberately NOT here (unlike the others) --
# it's real, actionable, consumer-facing guidance ("send on a consistent
# schedule"), not an internal Aikyam/DMARCTool workflow signal.
_OPERATOR_ONLY_CATEGORIES = {
    "ramp_recommendation", "data_stale", "untracked_sending_subdomain",
    "volume_spike", "no_report_history",
    # rua_unauthorized is Aikyam's own report-collection housekeeping (whether
    # the collecting domain consents to receive reports) -- reports still
    # arrive, the beneficiary can't act on it, and it's not about their mail's
    # safety. ses_event_backlog is an internal queue-drain signal. Neither is a
    # "problem with your website"; both used to fall through to the generic
    # phrase and, being distinct categories, stacked into identical repeated
    # lines in the email.
    # postmaster_domain_missing is Aikyam's own Postmaster Tools account admin
    # (registering a domain there) -- a beneficiary org has no access to that
    # account and can't act on it either way. chronic_transient_bounce stays
    # excluded HERE (the still-open/resolved pipeline -- it's not a "problem
    # with your website" in that framing) but IS surfaced separately, folded
    # into _list_hygiene's own count, same routine chore as mailgun/ses
    # suppressions (added 2026-09-23 after a live Jev audit found a real
    # 220-address cleanup was invisible in every report).
    "rua_unauthorized", "ses_event_backlog", "postmaster_domain_missing", "chronic_transient_bounce",
    # dmarc_no_rua: the record names nowhere to send reports, which only
    # matters to Aikyam's own monitoring (no data reaches Vigil); the org's
    # protection is unchanged by it.
    "dmarc_no_rua",
    # mailgun_foreign_from and signup_form_abuse (2026-11-26) are fixed on the
    # Ghost servers and Mailgun account Aikyam runs, not by the reader, and
    # signup_form_abuse's evidence names other clients' sites. A Jev probe of a
    # reader-facing line came back vague (54%) and overclaiming (44%).
    "mailgun_foreign_from", "signup_form_abuse",
}

# Categories that are real and worth telling a beneficiary about, but never
# under "what we sorted out for you": Aikyam can't actually resolve them, so
# "we've taken care of it" would overclaim. A look-alike domain is someone
# else's registration -- we can watch it and warn, not delete it -- so it only
# ever appears in the still-open section, framed as something we're monitoring.
_RESOLVED_EXCLUDED_CATEGORIES = {"lookalike_domain"}

# Still-open categories serious enough to explicitly invite the reader to
# contact Aikyam directly, rather than just listing the problem and moving on.
_URGENT_STILL_OPEN_CATEGORIES = {
    "mailgun_reputation", "ses_reputation", "ses_reputation_watch",
    "ses_rejected", "blocklist", "safe_browsing_flagged", "dns_policy_weakened",
    "domain_expiring_soon",
    # A look-alike domain is a live donor-scam vector; the auth ones (SPF too
    # complex to check, DKIM signature weak/missing) undermine the proof that
    # mail is genuinely theirs. A non-technical reader shouldn't sit alone on
    # any of these.
    "lookalike_domain", "spf_lookup_limit", "dkim_weak_key", "dkim_alignment_gap",
    # Added 2026-09-24 (Chapter 14, jev/DECISIONS_LOG.md), a real asymmetry
    # found auditing spf_missing's rollout against this same list: having NO
    # SPF record at all is a strictly WORSE state than spf_lookup_limit's
    # "SPF exists but is too complex", yet only the milder sibling was urgent.
    # borrowed_sending_identity was never added either despite the exact same
    # "undermines the proof mail is genuinely theirs" reasoning -- and
    # Chapter 11 confirmed real, sustained (144/156-day) cases exist. Both
    # added for consistency with the reasoning already applied above.
    "spf_missing", "borrowed_sending_identity",
    # 2026-11-12: protection that isn't working at all, a domain or website
    # about to go dark, or the address itself distrusted by spam filters.
    # transfer_lock_off and dmarc_subdomains_open are deliberately not here:
    # real, but not something a reader needs to call about.
    "dmarc_record_invalid", "spf_invalid", "spf_pass_all", "domain_expiry_urgent", "domain_status_alert",
    "cert_expiring_soon", "domain_blocklisted",
}

# Gmail/Postmaster's own calibration points, reused from the same thresholds
# this tool already uses elsewhere (settings.mailgun_complaint_rate_warn and
# the health-score formula in analysis.snapshot_domain_health) rather than
# invented numbers.
GOOD_SPAM_RATE = 0.001   # Google's own recommended ceiling
BAD_SPAM_RATE = 0.003    # existing "this is a real problem" threshold

# A small curated library, not exhaustive -- same rationale as _PROBLEM_STORY:
# only what's realistic for a small Ghost+Mailgun beneficiary domain, keyed
# to whatever's actually open/at-risk for THIS domain rather than a static
# list everyone gets regardless of their situation.
_TIP_LIBRARY = {
    # Was: "remove any addresses that keep bouncing from your own list" --
    # ambiguous about WHICH list and whether the reader even has access to
    # it. A live Jev clarity check (2026-09-23) put it at only 52%
    # actionable for a non-technical reader. Clarified that aikyam already
    # handles this on the sending side.
    "mailgun_reputation": "aikyam already stops sending to these addresses going forward, so this isn't something you need to act on. If you also keep your own separate list of supporters somewhere (a spreadsheet, another tool), it's worth removing them there too so your own numbers stay accurate.",
    "ses_reputation": "aikyam already stops sending to these addresses going forward, so this isn't something you need to act on. If you also keep your own separate list of supporters somewhere (a spreadsheet, another tool), it's worth removing them there too so your own numbers stay accurate.",
    "ses_reputation_watch": "aikyam already stops sending to these addresses going forward, so this isn't something you need to act on. If you also keep your own separate list of supporters somewhere (a spreadsheet, another tool), it's worth removing them there too so your own numbers stay accurate.",
    # Was: "ask whoever manages your sending platform (Ghost/Mailgun) to look
    # into why..." -- a live Jev tip-quality check (2026-09-23) scored this
    # the second-worst of a sample audit (clarity 0.65/2, only 35% actionable
    # for a non-technical reader): it never says WHO to ask or what exactly to
    # ask them. Aikyam already handles delisting directly (see the operator
    # remediation text for this category), so the reader-facing tip should say
    # that plainly, not assign them a vague research task.
    "blocklist": "This isn't something you need to sort out yourself. aikyam is already working on getting this cleared. If it happens again and again, let aikyam know so we can look into why.",
    "safe_browsing_flagged": "Check your website for anything that looks out of place, since this sometimes happens after a plugin or theme gets compromised.",
    "display_name_issue": "Keep your newsletter's \"from\" name consistent and clearly recognizable as your organization across every email you send.",
    "content_spam_risk": "Before your next newsletter, read the subject line and body out loud. If it sounds like a sales pitch or leans on urgency (\"Act now\", \"limited time\"), soften it.",
    "subject_spam_risk": "Before your next newsletter, read the subject line out loud. If it sounds like a sales pitch or leans on urgency (\"Act now\", \"limited time\"), soften it.",
    # This shared tip (spf_missing/dns_missing/dkim_missing/spf_lookup_limit/
    # dkim_weak_key/mta_sts_broken) was: "This one needs a small change to
    # your website's DNS settings..." -- a live Jev quality check (2026-09-23)
    # scored it the WORST of a sample audit (clarity 0.14/2, confidence 0.79):
    # "DNS settings" is itself jargon this report's own rules say to avoid,
    # and it didn't clearly say the reader doesn't need to act.
    # This shared tip used to be one identical sentence copy-pasted across all
    # 6 categories -- a real duplication risk (if 2 of these were ever open
    # for the same domain at once, the report would show the exact same
    # sentence twice) and a confirmed natural_voice regression on its own
    # (64% boilerplate) even in isolation. Rewrote each with genuinely
    # different sentence structure -- Jev-tested individually, not swapped
    # mechanically -- 2026-09-30 (jev workflow Ch.38).
    "spf_missing": "This lives entirely in your website's technical settings. aikyam handles it for you, so there's no action needed on your end.",
    "dns_missing": "aikyam takes care of this directly in your website's settings, so there is nothing for you to configure yourself.",
    "dkim_missing": "This is a behind-the-scenes signing setting. aikyam sets it up, so you do not have to touch anything.",
    "domain_expiring_soon": "Renew your domain name with whoever you registered it through, as soon as you can. If it lapses, your website and all your email stop working right away, and someone else could register it.",
    "spf_lookup_limit": "This is a budget aikyam watches on your behalf; when it gets close, aikyam trims it back, not something you need to manage.",
    "dkim_weak_key": "Upgrading this is a one-time technical step, and aikyam handles it quietly in the background.",
    "dkim_alignment_gap": "This is a one-time setting aikyam can turn on with whichever service actually sends your mail, like Google Workspace or Mailgun.",
    "mta_sts_broken": "aikyam fixes this at the technical level directly, so no changes are needed from you.",
    "campaign_compliance_issue": "When you send your next newsletter, make sure it includes a working one-click unsubscribe link. Most newsletter tools have a single setting for this.",
    "display_name_inconsistent": "Keep your newsletter's \"from\" name consistent and clearly recognisable as your organization across every email you send.",
    "dmarc_record_invalid": "aikyam corrects this in your website's settings, so there's nothing for you to change.",
    "dmarc_subdomains_open": "aikyam will change this one setting for you, so the other versions of your address get the same protection as the main one.",
    "spf_invalid": "aikyam fixes this in your website's settings, with nothing needed on your end.",
    "spf_pass_all": "aikyam changes the end of this list so that only the services you really use are approved.",
    "domain_expiry_urgent": "Please renew it today with whoever you registered it through. Most let you do it online in a few minutes.",
    "domain_status_alert": "Contact whoever you registered your domain through today and ask why it's on hold. If you're not sure who that is, aikyam can find out for you.",
    "transfer_lock_off": "Log in wherever you registered your domain and switch on the transfer lock (sometimes called domain lock or registrar lock). It takes a minute and costs nothing.",
    "cert_expiring_soon": "Let whoever looks after your website know. Renewing it is usually one button in their hosting dashboard.",
    "domain_blocklisted": "aikyam will find out why it was listed and ask for it to be removed. If your website was changed or hacked recently, please let us know.",
}
_CONSISTENCY_TIP = ("Try sending your newsletter on the same day of the week or month each time. A predictable "
                     "rhythm helps mailbox providers trust your mail more, and helps your readers know when to "
                     "expect you.")
# Categories where this domain's own overall pass rate (7 days before the fix
# vs. 7 days after) is a fair, honest measure of whether the fix actually
# helped -- reused across every authentication-adjacent category rather than
# inventing a bespoke metric each one would need its own explanation for.
_PASS_RATE_IMPACT_CATEGORIES = {
    "dns_drift", "ptr_issue", "spf_missing", "dns_missing", "dkim_missing",
    "failure_investigation", "new_sender", "borrowed_sending_identity",
    "spf_lookup_limit", "dkim_weak_key",
}
# A couple of categories have their own cleaner, more specific rate (the
# ESP's own bounce+complaint rate) instead of the generic pass-rate impact.
_MAILGUN_RATE_IMPACT_CATEGORIES = {"mailgun_reputation"}
_SES_RATE_IMPACT_CATEGORIES = {"ses_reputation", "ses_reputation_watch"}

MATERIAL_PASS_RATE_DELTA = 2   # percentage points -- below this, don't manufacture a "wow factor" from noise
MATERIAL_ESP_RATE_DELTA = 1    # percentage points -- ESP bounce/complaint rates are usually much smaller numbers


def _plain_problem(category: str):
    """Plain-language story for a category, or None if we have no curated
    wording for it. Returning None (rather than a generic "something needed
    attention" catch-all) is deliberate: an unclassified category is skipped
    entirely instead of emitting vague, anxious filler -- which is also what
    used to let several distinct unclassified categories each render the same
    generic sentence, stacking into duplicate lines. Any genuinely
    reader-facing category earns a real story in _PROBLEM_STORY; anything
    internal goes in _OPERATOR_ONLY_CATEGORIES. Silence beats vagueness."""
    return _PROBLEM_STORY.get(category)


_TIMES_WORD = {2: "twice", 3: "three times", 4: "four times", 5: "five times"}


def _times_phrase(n: int) -> str:
    return _TIMES_WORD.get(n, f"{n} times")


def _as_date(value) -> datetime.date:
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    return datetime.date.fromisoformat(str(value)[:10])


def day_label(value, with_year: bool = False) -> str:
    """'18 Oct' (or '18 Oct 2026') from a date, datetime or ISO string -- the
    one date style every reader-facing line uses. Never an ISO date in prose."""
    d = _as_date(value)
    return d.strftime("%-d %b %Y" if with_year else "%-d %b")


def period_label(start, end) -> str:
    """'13 Oct to 12 Nov 2026', or '20 Dec 2026 to 19 Jan 2027' across a year end."""
    s, e = _as_date(start), _as_date(end)
    return f"{day_label(s, with_year=s.year != e.year)} to {day_label(e, with_year=True)}"


def _part_of_month(value) -> str:
    """'late September' -- for naming a day without making the reader parse a date."""
    d = _as_date(value)
    part = "early" if d.day <= 10 else "mid" if d.day <= 20 else "late"
    return f"{part}-{d.strftime('%B')}" if part == "mid" else f"{part} {d.strftime('%B')}"


def _care_ledger(conn, domain_id: int, open_items: int = None):
    """One cumulative reassurance line: since the first scan of this domain,
    how many client-facing issues Aikyam has resolved and how many are still
    open. This is the 'ongoing care' story a single before/after can't tell --
    it's what makes trusting Aikyam with the domain feel justified over time.

    Counts distinct (category, ref_key) per state so a re-raised issue isn't
    double-counted, and excludes the same operator-only + list-hygiene
    categories the report already hides everywhere else -- the tally must only
    contain things the org would actually recognise as 'an issue with us'.
    Returns None until there's something real to report (nothing resolved and
    nothing open says nothing worth a line)."""
    excluded = _OPERATOR_ONLY_CATEGORIES | {"mailgun_new_suppressions", "ses_new_suppressions"}
    placeholders = ",".join("?" * len(excluded))
    row = conn.execute(
        f"""SELECT
              COUNT(DISTINCT CASE WHEN status IN ('done','dismissed')
                    THEN category || '|' || COALESCE(ref_key,'') END) resolved,
              COUNT(DISTINCT CASE WHEN status='open'
                    THEN category || '|' || COALESCE(ref_key,'') END) open,
              MIN(created_at) first_seen
            FROM action_items
            WHERE domain_id=? AND category IS NOT NULL AND category NOT IN ({placeholders})""",
        (domain_id, *excluded),
    ).fetchone()
    resolved, open_count = row["resolved"] or 0, row["open"] or 0
    # The report's own "still working on" list, when given, is the open count
    # the reader can see -- otherwise "we're on 3 more" sat above a 2-row
    # table (three Google items shown as one row, aikyamjobs 2026-11-11).
    if open_items is not None:
        open_count = open_items
    if not resolved and not open_count:
        return None
    since = ""
    if row["first_seen"]:
        since = " in " + datetime.datetime.strptime(row["first_seen"][:10], "%Y-%m-%d").strftime("%B")

    def _n(n, singular):
        return f"{n} {singular}" + ("" if n == 1 else "s")

    if resolved:
        line = (f"Since aikyam began looking after this domain{since}, we've resolved "
                f"{_n(resolved, 'issue')} that could have hurt your reputation or kept your emails from reaching people")
    else:
        line = f"Since aikyam began looking after this domain{since}, we've been keeping watch over its email safety"
    if open_count:
        # "more" never pluralises ("2 more", not "2 mores"); "thing" does.
        tail = f"{open_count} more" if resolved else _n(open_count, "thing")
        line += f", and we're on {tail} right now."
    else:
        line += ", and there's nothing outstanding right now."
    return line


def _incident_recurrence(conn, domain_id: int, category: str, resolved: bool, as_of_str: str = None,
                          fragment: bool = False):
    """A short 'this has happened before' clause for an incident's category,
    or None. Counts the distinct DAYS this category was raised for this domain
    -- so several IPs/selectors flagged in one scan count as one incident, not
    a fake streak -- and only speaks up at 2+. A 'first time' note on every
    line would be exactly the repetitive clutter this report just shed; the
    signal worth carrying is a problem that KEEPS coming back. History only
    reaches back to the first scan, so it never implies we watched longer than
    we did.

    A single continuously-open item (raised once, never re-raised) used to
    fall through to None here and repeat its identical `story` sentence every
    report cycle -- a Jev-informed fix (jev/DECISIONS_LOG.md Chapter 5): a
    real still-open story+why pairing scored repetition_risk as high as 89%
    "reads as boilerplate", the same trap Chapter 2 fixed for whats_working's
    POSITIVE streaks but never applied to still-open problems. `as_of_str`
    (the report's own period end, not wall-clock time -- see
    dmarctool_streak_framing on why "now" breaks historical reconstruction)
    lets a long-open item get a duration note instead of silent repetition,
    once it's been open at least one full report cycle (30 days).

    `fragment=True` (jev workflow Ch.46): returns a short lowercase clause
    fragment ("since August" / "3 times since August") instead of a full
    standalone sentence, for the PDF's fused still-open rendering --
    presenting history as its OWN separate sentence was itself part of the
    mechanical 4-sentence-every-time structure Ch.36 identified as the real
    driver of the remaining boilerplate read, not just word choice. The
    fragment gets woven into the end of the why-clause instead."""
    days = sorted({
        r["d"] for r in conn.execute(
            """SELECT substr(created_at, 1, 10) d FROM action_items
               WHERE domain_id=? AND category=? AND created_at IS NOT NULL""",
            (domain_id, category),
        ).fetchall()
    })
    if len(days) < 2:
        if not resolved and len(days) == 1 and as_of_str:
            first_dt = datetime.datetime.strptime(days[0], "%Y-%m-%d")
            as_of_dt = datetime.datetime.strptime(as_of_str, "%Y-%m-%d %H:%M:%S")
            if (as_of_dt - first_dt).days >= 30:
                first_month = first_dt.strftime("%B")
                if fragment:
                    return f"since {first_month}"
                # Reworded 2026-09-24 (jev workflow, priority 2): the em-dash
                # version tested fine in isolation but "not forgotten" is a
                # phrase you'd defend against an accusation nobody made --
                # natural_voice scored the plain restatement below higher
                # (90% reads_like_a_person vs. 80%).
                return f"We've known about this since {first_month}, and it hasn't slipped off our list."
        return None
    first_month = datetime.datetime.strptime(days[0], "%Y-%m-%d").strftime("%B")
    phrase = _times_phrase(len(days))
    if fragment:
        return f"{phrase} since {first_month}"
    if resolved:
        # Em-dash removed 2026-09-24 (Chapter 19): natural_voice 80%->87%
        # reads_like_a_person.
        return (f"We've now sorted this out {phrase} since {first_month}. It has a habit of coming back, "
                f"so we're keeping a close eye on it for you.")
    return (f"This has surfaced {phrase} since {first_month}, even after earlier fixes, so we're watching it "
            f"closely rather than assuming it'll stay away.")


def _pass_rate_impact(conn, domain_id: int, around: datetime.datetime):
    """This domain's overall pass rate in the 7 days before `around` vs. the
    7 days after -- returns None (no impact clause shown) unless the change
    is real/material; never invents a number from statistical noise."""
    week = datetime.timedelta(days=7)
    _, _, before = domain_window_stats(conn, domain_id, int((around - week).timestamp()), int(around.timestamp()))
    _, _, after = domain_window_stats(conn, domain_id, int(around.timestamp()), int((around + week).timestamp()))
    if not before or not after:
        return None
    before_pct, after_pct = round(before * 100), round(after * 100)
    if after_pct - before_pct < MATERIAL_PASS_RATE_DELTA:
        return None
    return (f"in the week after, the share of your mail passing safety checks went from "
            f"{before_pct} to {after_pct} out of every 100")


def _rate_drop_sentence(before, after):
    if before is None or after is None:
        return None
    before_pct, after_pct = before * 100, after * 100
    if before_pct - after_pct < MATERIAL_ESP_RATE_DELTA:
        return None
    return f"your bounce/spam-complaint rate dropped from about {before_pct:.1f}% to {after_pct:.1f}%"


def _mailgun_rate_impact(conn, mailgun_domain: str, around: datetime.datetime):
    week = datetime.timedelta(days=7)

    def _window(start_day, end_day):
        row = conn.execute(
            """SELECT SUM(accepted) as a, SUM(COALESCE(bounced, failed_perm)) as f, SUM(complained) as c
               FROM mailgun_daily_stats WHERE mailgun_domain=? AND day BETWEEN ? AND ?""",
            (mailgun_domain, start_day, end_day),
        ).fetchone()
        accepted = row["a"] or 0
        bad = (row["f"] or 0) + (row["c"] or 0)
        return (bad / accepted) if accepted else None

    before = _window((around - week).date().isoformat(), around.date().isoformat())
    after = _window(around.date().isoformat(), (around + week).date().isoformat())
    return _rate_drop_sentence(before, after)


def _ses_rate_impact(conn, config_set: str, around: datetime.datetime):
    week = datetime.timedelta(days=7)

    def _window(start_day, end_day):
        row = conn.execute(
            """SELECT SUM(delivered) as d, SUM(COALESCE(hard_bounced, bounced)) as b, SUM(complained) as c
               FROM ses_event_counts WHERE configuration_set=? AND day BETWEEN ? AND ?""",
            (config_set, start_day, end_day),
        ).fetchone()
        delivered = row["d"] or 0
        bad = (row["b"] or 0) + (row["c"] or 0)
        return (bad / delivered) if delivered else None

    before = _window((around - week).date().isoformat(), around.date().isoformat())
    after = _window(around.date().isoformat(), (around + week).date().isoformat())
    return _rate_drop_sentence(before, after)


MAX_SAMPLE_EMAILS = 3  # how many actual addresses to name before falling back to "and N more"


def _suppression_story(count: int, sample_emails=None) -> str:
    """Naming a few of the real addresses (this is the domain owner's own
    subscriber list, not a third party's) makes "some people" concrete --
    the reader can picture who actually stopped receiving mail, rather than
    an abstract count."""
    # No "full inbox" here any more: only permanently blocked addresses are
    # counted (see _list_hygiene), and a full inbox isn't one of those.
    base = (f"{count:,} email address{'es' if count != 1 else ''} stopped accepting your mail during this time "
            f"(usually a typo or an account that's closed)")
    if sample_emails:
        shown = sample_emails[:MAX_SAMPLE_EMAILS]
        names = ", ".join(shown)
        remaining = len(sample_emails) - len(shown)
        if remaining > 0:
            names += f", and {remaining} more"
        base += f", including {names}"
    # Reworded 2026-09-24 (whole-report Jev checkpoint, Chapter 29): the old
    # "...is exactly what helps..." tail claimed unwarranted causal certainty
    # (list hygiene is ONE factor among many in inbox placement, not
    # "exactly" the thing that does it) and its "so...so" double-clause
    # structure was part of the reassurance-tail pattern repeating across
    # several sections. honesty_calibration 47%->34% overstates, natural_voice
    # crossed from 72% boilerplate to reads_like_a_person.
    base += (". These are now automatically skipped so they don't drag down your other emails. "
             "Worth removing them from your own list too, for the same reason")
    return base


def _explain_policy_for_owner(p: str, pct, unchanged_since_before_period: bool = False) -> str:
    """The DMARC policy, in plain language with no DMARC/policy/percent words
    at all -- a locked-door analogy instead. Goes a level further than
    app.labels.explain_policy(), which is aimed at an operator, not a
    complete non-technical reader.

    `unchanged_since_before_period`: this exact percentage was already true
    before this reporting period even started (same observed_from-vs-period
    signal used for the streak lines in _whats_working) -- rather than
    silently repeat the identical explanation, say so directly. A live Jev
    check (2026-09-23, Jev findings Chapter 2) on this exact paragraph with
    an unchanged number scored 1.95/2 boredom risk at 93% confidence, split
    evenly between "needs variation" and "becomes filler"."""
    if not p:
        return ("We haven't yet turned on the protection that stops people from faking your website's "
                "name in emails. That's the next thing we're setting up for you.")
    pct = 100 if pct is None else pct
    if p == "none":
        return ("Right now we're quietly watching for anyone faking your website's name in emails, "
                "without blocking anything yet. This is the safe first step before turning on real "
                "protection, so we don't accidentally block any of your own real mail while we're still watching.")
    verb = "sent straight to spam instead of the inbox" if p == "quarantine" else "blocked completely, never even arriving"
    if pct >= 100:
        return f"Every email we catch pretending to be from you now gets {verb}."
    base = (f"Think of it like a lock we're gradually tightening: right now, about {pct} out of every 100 "
            f"suspicious emails pretending to be you get {verb}, and we're keeping a close eye on the rest "
            f"before turning the lock up further. That way we never accidentally block your own real mail.")
    if unchanged_since_before_period:
        # Reworded 2026-09-24 (jev workflow, priority 2): natural_voice
        # scored a same-level-as-last-time em-dash fragment worse than this
        # woven-together version (65% reads_like_a_person vs. 47%).
        base += " It has stayed at that level since last time, while we keep watching before turning it up further."
    return base


# Aikyam's own default CC on every domain's report -- so Aikyam always has
# visibility into what each org is being told, without needing to remember
# to add it per domain. Still a real per-domain column, editable/removable
# from the domain's own Email Updates tab, not a hardcoded send-time constant.
DEFAULT_CC_EMAIL = "jinso@aikyamfellows.org"


def _normalize_email_list(value):
    """Accepts one or more comma-separated addresses, trims stray whitespace
    around each, and drops empty entries -- so "a@x.org,  , b@x.org," saves
    cleanly as "a@x.org, b@x.org" instead of round-tripping the mess."""
    if not value:
        return None
    parts = [p.strip() for p in value.split(",") if p.strip()]
    return ", ".join(parts) if parts else None


def get_report_settings(conn, domain_id: int):
    return conn.execute("SELECT * FROM domain_report_settings WHERE domain_id=?", (domain_id,)).fetchone()


def save_report_settings(conn, domain_id: int, recipient_email: str, recipient_label: str,
                          interval_days: int, enabled: bool, cc_email: str = None) -> None:
    recipient_email = _normalize_email_list(recipient_email)
    cc_email = _normalize_email_list(cc_email) or DEFAULT_CC_EMAIL
    conn.execute(
        """INSERT INTO domain_report_settings (domain_id, recipient_email, recipient_label, interval_days, enabled, cc_email)
           VALUES (?,?,?,?,?,?)
           ON CONFLICT(domain_id) DO UPDATE SET
             recipient_email=excluded.recipient_email, recipient_label=excluded.recipient_label,
             interval_days=excluded.interval_days, enabled=excluded.enabled, cc_email=excluded.cc_email""",
        (domain_id, recipient_email, recipient_label, interval_days, int(enabled), cc_email),
    )
    conn.commit()


def _resolved_items(conn, domain_id: int, start_str: str, end_str: str, blocklist_real_ips: set = frozenset(),
                     exclude_categories: set = frozenset()):
    """Resolved action items in this window as {"story", "impact"} dicts,
    one per category (matching how they're deduplicated in the dashboard's
    own action-items list) -- excludes manual_log rows (status='logged', not
    a system-detected problem) and operator-only categories. `impact` is a
    real, computed before/after clause, or None when no material change was
    found -- never a fabricated number. `blocklist_real_ips` -- computed once
    by build_domain_report() via _blocklist_split() -- skips the generic
    "blocklist" line here when the representative IP for this window turns
    out to be a spoofing attempt rather than a real concern; that case gets
    its own good-news story elsewhere instead."""
    rows = conn.execute(
        """SELECT category, MIN(resolved_at) as resolved_at, MAX(ref_key) as ref_key
           FROM action_items
           WHERE domain_id=? AND status IN ('done','dismissed') AND resolved_at BETWEEN ? AND ?
             AND category IS NOT NULL
           GROUP BY category""",
        (domain_id, start_str, end_str),
    ).fetchall()
    items = []
    seen_stories = set()
    for r in rows:
        category = r["category"]
        if category in _OPERATOR_ONLY_CATEGORIES:
            continue
        if category in _RESOLVED_EXCLUDED_CATEGORIES:
            continue
        # Never claim we fixed something that is ALSO still open. Action items
        # are per-(category, ref_key), so one IP's failure can be resolved
        # while another's is live -- both then rendered the SAME sentence,
        # producing "we fixed X" immediately followed by "we're still working
        # on X" in three of nine real reports. Nothing erodes trust faster
        # than a report contradicting itself, so still-open wins: the honest
        # framing is that the problem isn't finished yet.
        if category in exclude_categories:
            continue
        if category == "blocklist" and r["ref_key"] not in blocklist_real_ips:
            continue
        resolved_at = datetime.datetime.strptime(r["resolved_at"], "%Y-%m-%d %H:%M:%S")

        # Bounced/unsubscribed addresses are neither "we fixed it" nor "still
        # pending" -- they're routine list hygiene, partly automatic and partly
        # the org's own to action. Reported in their own section instead, since
        # putting them under "what we fixed" produced the odd combination of
        # asking the reader to prune their list and telling them we'd already
        # handled it in the same sentence.
        if category in ("mailgun_new_suppressions", "ses_new_suppressions"):
            continue

        story = _plain_problem(category)
        # No curated wording -> skip it rather than emit generic filler. This
        # is what structurally prevents a newly-added detector category from
        # ever leaking "something needed attention" (and several of them from
        # stacking into identical duplicate lines) into a beneficiary's report.
        if not story or story in seen_stories:
            continue
        seen_stories.add(story)

        impact = None
        if category in _PASS_RATE_IMPACT_CATEGORIES:
            impact = _pass_rate_impact(conn, domain_id, resolved_at)
        elif category in _MAILGUN_RATE_IMPACT_CATEGORIES and r["ref_key"]:
            impact = _mailgun_rate_impact(conn, r["ref_key"], resolved_at)
        elif category in _SES_RATE_IMPACT_CATEGORIES and r["ref_key"]:
            impact = _ses_rate_impact(conn, r["ref_key"], resolved_at)
        items.append({"story": story, "impact": impact, "why": _why_it_matters(category),
                      "history": _incident_recurrence(conn, domain_id, category, resolved=True)})
    return items


def _still_open_categories(conn, domain_id: int, blocklist_real_ips: set = frozenset()) -> set:
    """Distinct open, reader-facing categories -- used to gate the contact-
    Aikyam CTA and the tips library. A currently-open "blocklist" item only
    counts here if at least one of its IPs is a real concern (not a spoofing
    attempt already handled elsewhere), otherwise there's nothing left to
    act on for that category."""
    rows = conn.execute(
        """SELECT DISTINCT category, ref_key FROM action_items
           WHERE domain_id=? AND status='open' AND category IS NOT NULL""",
        (domain_id,),
    ).fetchall()
    categories = set()
    for r in rows:
        category = r["category"]
        if category in _OPERATOR_ONLY_CATEGORIES:
            continue
        if category == "blocklist" and r["ref_key"] not in blocklist_real_ips:
            continue
        categories.add(category)
    return categories


def _reputation_rate_detail(conn, category: str, ref_key: str, start_str: str, end_str: str):
    """Real bounce/complaint numbers for THIS report's own window on a still-
    open reputation issue -- turns "more than usual" into an actual count
    and rate the reader can picture. Returns None rather than a fabricated
    figure when there's no volume to compute one from."""
    start_day, end_day = start_str[:10], end_str[:10]
    if category == "mailgun_reputation":
        row = conn.execute(
            """SELECT SUM(accepted) as total, SUM(COALESCE(bounced, failed_perm)) as bounced, SUM(complained) as complained
               FROM mailgun_daily_stats WHERE mailgun_domain=? AND day BETWEEN ? AND ?""",
            (ref_key, start_day, end_day),
        ).fetchone()
    else:
        row = conn.execute(
            """SELECT SUM(delivered) as total, SUM(COALESCE(hard_bounced, bounced)) as bounced, SUM(complained) as complained
               FROM ses_event_counts WHERE configuration_set=? AND day BETWEEN ? AND ?""",
            (ref_key, start_day, end_day),
        ).fetchone()
    total = row["total"] or 0
    bad = (row["bounced"] or 0) + (row["complained"] or 0)
    if not total or not bad:
        return None
    days = max(1, (datetime.datetime.strptime(end_day, "%Y-%m-%d") - datetime.datetime.strptime(start_day, "%Y-%m-%d")).days)
    rate = bad * 100 / total
    return (f"That's about {bad:,} out of the {total:,} emails you sent over the last {days} days, "
            f"roughly {rate:.1f}%")


def _domain_expiry_detail(conn, domain_id: int):
    """Real expiry date + days-left for the still-open domain_expiring_soon
    item -- same "make it concrete, not just a generic phrase" discipline as
    _reputation_rate_detail. Returns None if the latest check somehow has no
    expires_at (shouldn't happen if the item is open, but never guess)."""
    # Latest SUCCESSFUL check: a failed lookup no longer clears the item, so
    # the newest row can be an error while the warning is still true.
    row = conn.execute(
        "SELECT expires_at FROM domain_expiry_checks WHERE domain_id=? AND status='ok' ORDER BY checked_at DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not row or not row["expires_at"]:
        return None
    days_left = days_until(row["expires_at"])
    if days_left < 0:
        return f"It expired on {day_label(row['expires_at'], with_year=True)}, {-days_left} day{'s' if days_left != -1 else ''} ago"
    if days_left == 0:
        return f"It expires today, {day_label(row['expires_at'], with_year=True)}"
    return f"It's due to expire on {day_label(row['expires_at'], with_year=True)}, which is {days_left} day{'s' if days_left != 1 else ''} away"


# Google's own threat-type names -> plain English. Round 3 of the
# comprehensive report expansion (jev/DECISIONS_LOG.md Chapter 21). Confirmed
# these are the real, only 4 values app.safe_browsing.py's THREAT_TYPES
# checks for.
_SAFE_BROWSING_THREAT_STORY = {
    "MALWARE": "spreading something harmful to visitors",
    "SOCIAL_ENGINEERING": "tricking visitors into handing over personal information",
    "UNWANTED_SOFTWARE": "installing unwanted software on visitors' computers",
    "POTENTIALLY_HARMFUL_APPLICATION": "offering an app or download that isn't safe",
}


def _safe_browsing_detail(conn, domain_id: int):
    """Real threat-type detail for the still-open safe_browsing_flagged item.
    Dormant: checked live, zero real domains have ever been flagged (the
    check runs on the real scheduled pipeline, it's just never found
    anything) -- same "ship correct and ready" precedent as risk_warning and
    mta_sts_broken. Tested against 3 phrasings before landing here: a bare
    "flagged for X" scored worst on honesty_calibration (only 25-45%
    accurately_calibrated) -- stating Google's classification as if it were
    settled fact overstated it, since Safe Browsing itself is a probabilistic
    signal that can misfire after a compromised plugin/theme. Naming that
    possibility explicitly (matching what the existing tip already tells the
    reader to check for) moved it to 56%."""
    row = conn.execute(
        "SELECT threat_types FROM safe_browsing_checks WHERE domain_id=? AND status='flagged' "
        "ORDER BY checked_at DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not row or not row["threat_types"]:
        return None
    phrases = [_SAFE_BROWSING_THREAT_STORY[t] for t in row["threat_types"].split(",")
               if t.strip() in _SAFE_BROWSING_THREAT_STORY]
    if not phrases:
        return None
    if len(phrases) == 1:
        joined = phrases[0]
    elif len(phrases) == 2:
        joined = " and ".join(phrases)
    else:
        joined = ", ".join(phrases[:-1]) + ", and " + phrases[-1]
    # Rewritten 2026-09-30 (jev workflow Ch.38): the original phrasing scored
    # 88% reads_like_generated_boilerplate (a criterion that didn't exist yet
    # when this was last tuned for honesty_calibration alone). This version
    # improves both: 78% boilerplate (down from 88%) and 66% accurately
    # calibrated (up from 44%) -- leading with Google's own verdict as fact,
    # then reassuring, instead of hedging the verdict itself.
    return (f"Google's automated check flagged your site as possibly hosting {joined}. That often traces "
            f"back to a compromised plugin or theme rather than anything you did, but it is worth a look.")


def _content_risk_phrase(flag: str):
    """Translates one real app.content_scoring.score_text() flag into a
    plain clause, or None for a flag shape this doesn't recognise (never
    guess). Round 5 of the comprehensive report expansion (Chapter 22, the
    last of the 5 rounds, flagged from the start as needing the most care):
    naming a specific flagged phrase risks reading as an accusation rather
    than a helpful explanation. Every phrasing this feeds into explicitly
    frames it as a filter quirk, never a judgment on the newsletter's real
    intent -- tested and confirmed this hedge is what keeps
    honesty_calibration high (87-89%) here specifically, the same lesson
    Round 3's safe_browsing detail already taught."""
    if flag.endswith('-style phrasing'):
        m = re.match(r'Contains "(.+?)"-style phrasing$', flag)
        if m:
            return f'used wording that reads like "{m.group(1)}"'
        return None
    m = re.match(r'Contains "(.+?)"$', flag)
    if m:
        return f'used the phrase "{m.group(1)}"'
    m = re.match(r'Urgency wording: (.+)', flag)
    if m:
        return f"used urgency wording like {m.group(1)}"
    if flag.startswith("ALL-CAPS"):
        return "had a run of ALL-CAPS words"
    if flag == "Multiple exclamation marks in a row":
        return "had several exclamation marks in a row"
    if flag.startswith("Dollar signs"):
        return "mentioned a dollar amount"
    if "emoji" in flag:
        return "used several emoji close together"
    return None


def _content_risk_detail(conn, domain_id: int, subject_only: bool):
    """Real specific detail for content_spam_risk (body wording, subject_only
    =False) / subject_spam_risk (subject_only=True). Re-derives by calling
    score_text() directly against the domain's most recent real campaign
    subject/body -- same "re-derive, don't re-parse the already-joined
    stored detail text" pattern as Round 4's display-name fix. Only names
    ONE concrete example (the first real flag), not an exhaustive dump --
    one clear, real example beats a list for this audience. Dormant: zero
    real rows ever for either category (checked live), but both run on the
    real scheduled pipeline (app/ses_events.py, app/listmonk.py)."""
    row = conn.execute(
        "SELECT subject, body_text FROM ses_campaigns WHERE domain_id=? AND subject IS NOT NULL "
        "ORDER BY send_day DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not row:
        return None
    from app.content_scoring import score_text
    text = row["subject"] if subject_only else row["body_text"]
    if not text:
        return None
    flags = score_text(text)["flags"]
    for flag in flags:
        phrase = _content_risk_phrase(flag)
        if phrase:
            # Rewritten 2026-09-30 (jev workflow Ch.38): 85%->70%
            # reads_like_generated_boilerplate. Real, measured improvement,
            # not a full fix -- two further restructures tested worse or flat,
            # left as the best found rather than forced further.
            return (f"It {phrase}, which spam filters tend to notice. That's not a knock on the newsletter "
                     f"itself, just something to soften next time.")
    return None


# check_display_name()'s own real, stable issue-string prefixes -> plain
# English. Round 4 of the comprehensive report expansion (Chapter 21).
_DISPLAY_NAME_ISSUE_STORY = {
    "Reads like subject-line": "used wording that reads more like an email subject than a sender name",
    "ALL CAPS phrase": "was written in ALL CAPS, which can look like shouting",
    "Contains emoji": "included an emoji in the sender name, which can look like it's trying to fake a verified badge",
    "Ends in a": 'ended with something like "(3)", which can look like an unread-message count rather than your name',
    "Display name references gmail.com": "mentioned gmail.com in the sender name, even though the email wasn't actually sent from a gmail.com address",
}


def _display_name_detail(conn, domain_id: int):
    """Real specific display-name issue(s) for the domain's most recent real
    campaign. Re-derives the issue list by calling check_display_name()
    directly against the real stored from_display_name/from_address, rather
    than re-parsing the action item's own stored detail text -- that text
    joins multiple issues with a single space and no reliable delimiter
    (`" ".join(name_issues)` in app.ses_events), which would be fragile to
    split back apart; calling the real function again is exact by
    construction. Dormant: zero real rows ever (checked live), but the check
    runs on the real scheduled pipeline. Tested at 94% clear_as_is, 93%
    accurately_calibrated on a constructed real-shaped example -- no
    iteration needed."""
    row = conn.execute(
        "SELECT from_display_name, from_address FROM ses_campaigns WHERE domain_id=? "
        "AND from_display_name IS NOT NULL ORDER BY send_day DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not row:
        return None
    from app.display_name_checks import check_display_name
    issues = check_display_name(row["from_display_name"], row["from_address"])
    phrases = []
    for issue in issues:
        for prefix, plain in _DISPLAY_NAME_ISSUE_STORY.items():
            if issue.startswith(prefix):
                phrases.append(plain)
                break
    if not phrases:
        return None
    if len(phrases) == 1:
        joined = phrases[0]
    elif len(phrases) == 2:
        joined = " and ".join(phrases)
    else:
        joined = ", ".join(phrases[:-1]) + ", and " + phrases[-1]
    return f'Your most recent newsletter\'s sender name "{row["from_display_name"]}" {joined}.'


def _display_name_inconsistency_detail(conn, domain_id: int):
    """Real names for the still-open display_name_inconsistent item -- the
    raw stored detail ("Names seen: X, Y, Z.") already has the real names but
    reads like a log line, not a sentence. Tested old vs. new: usefulness
    1.95->2.12/4, audience_fit 64%->86% clear, natural_voice 71%->82%
    reads_like_a_person. Dormant: zero real rows ever, but real, wired-in
    detection."""
    row = conn.execute(
        "SELECT detail FROM action_items WHERE domain_id=? AND category='display_name_inconsistent' "
        "AND status='open' ORDER BY updated_at DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not row or not row["detail"] or not row["detail"].startswith("Names seen: "):
        return None
    names = row["detail"][len("Names seen: "):].rstrip(".").split(", ")
    if len(names) < 2:
        return None
    joined = " and ".join(names) if len(names) == 2 else ", ".join(names[:-1]) + ", and " + names[-1]
    return f"Recently it's gone out under a few different names: {joined}."


def _borrowed_identity_detail(conn, domain_id: int):
    """Real specifics (which account(s), how many emails, how long) for every
    currently-open borrowed_sending_identity culprit -- added 2026-09-24
    (Chapter 12, jev/DECISIONS_LOG.md) once the user confirmed length is not a
    constraint for the email report. Queries ALL open ref_keys directly rather
    than relying on _still_open_items' own GROUP BY (which only ever surfaces
    one ref_key per category via MAX()) -- a domain can genuinely be borrowing
    more than one identity at once (aikyamfellows.org currently borrows two),
    and naming only one would understate the real picture. Parses msg count
    and day span from detect_borrowed_sending_identity's own stored detail
    text (same regex-on-stored-text approach as _chronic_bounce_count_in_period)
    rather than recomputing, so this never drifts from what actually got
    raised. Returns None if nothing parses, rather than guessing."""
    rows = conn.execute(
        """SELECT ref_key, detail FROM action_items
           WHERE domain_id=? AND category='borrowed_sending_identity' AND status='open'
             AND ref_key IS NOT NULL ORDER BY ref_key""",
        (domain_id,),
    ).fetchall()
    def _day_phrase(days: int) -> str:
        if days <= 0:
            return "just today"
        if days == 1:
            return "the last day"
        return f"the last {days} days"

    parts = []
    for r in rows:
        m = re.search(r"^(\d+) msgs .*? over at least (\d+) days", r["detail"] or "")
        if not m:
            continue
        msgs, days = int(m.group(1)), int(m.group(2))
        parts.append((r["ref_key"], msgs, days))
    if not parts:
        return None
    if len(parts) == 1:
        acct, msgs, days = parts[0]
        return (f"Right now that's {acct}, which has carried {msgs:,} of your email{'s' if msgs != 1 else ''} "
                f"over {_day_phrase(days)}")
    clauses = [f"{acct}, which has carried {msgs:,} of your emails over {_day_phrase(days)}"
               for acct, msgs, days in parts]
    return f"Right now, {len(parts)} other accounts are involved: " + ", and ".join(
        [", ".join(clauses[:-1]), clauses[-1]] if len(clauses) > 2 else clauses
    )


def _still_open_items(conn, domain_id: int, start_str: str, end_str: str, blocklist_real_ips: set = frozenset()):
    """Still-open action items, one per category (same dedup as the
    dashboard's own list), each carrying as concrete a "detail" clause as we
    can honestly compute for THIS report's window -- real sample addresses
    for suppressions, a real count/rate for reputation issues. `detail` is
    None when we don't have enough to say something concrete without
    guessing (matches _resolved_items' "impact" discipline). `blocklist_real_ips`
    -- see _resolved_items() for why the "blocklist" category is filtered."""
    rows = conn.execute(
        """SELECT category, MAX(ref_key) as ref_key FROM action_items
           WHERE domain_id=? AND status='open' AND category IS NOT NULL
           GROUP BY category""",
        (domain_id,),
    ).fetchall()
    items = []
    seen_stories = set()
    seen_histories = set()
    for r in rows:
        category, ref_key = r["category"], r["ref_key"]
        if category in _OPERATOR_ONLY_CATEGORIES:
            continue
        if category == "blocklist" and ref_key not in blocklist_real_ips:
            continue

        if category in ("mailgun_new_suppressions", "ses_new_suppressions") and ref_key:
            table = "mailgun_suppressions" if category == "mailgun_new_suppressions" else "ses_suppressions"
            key_col = "mailgun_domain" if category == "mailgun_new_suppressions" else "configuration_set"
            emails = [x["email"] for x in conn.execute(
                f"""SELECT email FROM {table} WHERE domain_id=? AND {key_col}=? AND first_seen_at BETWEEN ? AND ?
                    ORDER BY first_seen_at""",
                (domain_id, ref_key, start_str, end_str),
            ).fetchall()]
            if emails:
                continue

        detail = None
        if category in (_MAILGUN_RATE_IMPACT_CATEGORIES | _SES_RATE_IMPACT_CATEGORIES) and ref_key:
            detail = _reputation_rate_detail(conn, category, ref_key, start_str, end_str)
        elif category in ("domain_expiring_soon", "domain_expiry_urgent"):
            detail = _domain_expiry_detail(conn, domain_id)
        elif category == "borrowed_sending_identity":
            detail = _borrowed_identity_detail(conn, domain_id)
        elif category == "safe_browsing_flagged":
            detail = _safe_browsing_detail(conn, domain_id)
        elif category == "display_name_issue":
            detail = _display_name_detail(conn, domain_id)
        elif category == "display_name_inconsistent":
            detail = _display_name_inconsistency_detail(conn, domain_id)
        elif category == "content_spam_risk":
            detail = _content_risk_detail(conn, domain_id, subject_only=False)
        elif category == "subject_spam_risk":
            detail = _content_risk_detail(conn, domain_id, subject_only=True)
        story = _plain_problem(category)
        if category == "postmaster_compliance":
            story = _postmaster_story(conn, domain_id) or story
        # Same discipline as _resolved_items: no curated wording -> skip, and
        # never render the same sentence twice (two categories can share one
        # story, e.g. the mailgun/ses reputation pair).
        if not story or story in seen_stories:
            continue
        seen_stories.add(story)
        # Several categories can share an identical first-known month (e.g. a
        # domain onboarded once, several checks all flagging that same week),
        # which made _incident_recurrence's fixed single-day/30+-days-old
        # sentence render as an exact word-for-word duplicate across sibling
        # items in the same document -- its own real repetition source,
        # separate from (and additive to) the shared _WHY_IT_MATTERS/
        # _PROBLEM_STORY phrasing fixed in the same pass. Same "never render
        # the same sentence twice" discipline as seen_stories above.
        history = _incident_recurrence(conn, domain_id, category, resolved=False, as_of_str=end_str, fragment=True)
        if history in seen_histories:
            history = None
        elif history:
            seen_histories.add(history)
        items.append({"story": story, "detail": detail, "why": _why_it_matters(category), "history": history,
                      "category": category, "first_seen": _first_seen_date(conn, domain_id, category),
                      "short_label": _still_open_short_label(category, story)})
    return items


def _first_seen_date(conn, domain_id: int, category: str):
    """Earliest date this category was ever raised for this domain, as a
    short 'D Mon' string, or None -- PDF-only content (jev workflow Ch.39):
    powers the compact still-open reference table's "SINCE" column. Same
    underlying data as _incident_recurrence's own duration prose, queried
    directly rather than parsed back out of that sentence."""
    row = conn.execute(
        "SELECT MIN(created_at) d FROM action_items WHERE domain_id=? AND category=? AND created_at IS NOT NULL",
        (domain_id, category),
    ).fetchone()
    if not row or not row["d"]:
        return None
    return day_label(row["d"])


# Short, plain-language labels for the still-open reference table -- NOT
# app.labels.category_label(), which is written for the dashboard's more
# technical operator audience (raw terms like "PTR", "SPF", "DKIM",
# "MTA-STS"). This report's whole voice is deliberately jargon-free (see
# this module's own docstring), so the table needs its own short phrasing at
# the same plain-language register as _PROBLEM_STORY. Falls back to
# _plain_problem()'s own long-form story, truncated, for any category this
# dict doesn't cover -- never a raw category key or the dashboard's jargon.
_STILL_OPEN_SHORT_LABEL = {
    "dns_drift": "Protection setting drifted",
    "dns_policy_weakened": "Protection got weaker",
    "dns_missing": "Missing protection setting",
    "spf_missing": "Missing sender authorization",
    "dkim_missing": "Missing email signature",
    "blocklist": "On a public blocklist",
    "ptr_issue": "Sending computer unlabeled",
    "mailgun_reputation": "Rising bounce/complaint rate",
    "ses_reputation": "Rising bounce/complaint rate",
    "ses_reputation_watch": "Bounce/complaint rate to watch",
    "ses_rejected": "Some mail blocked outright",
    "new_sender": "New sender to review",
    "failure_investigation": "Sender failing checks",
    "borrowed_sending_identity": "Mail sent via another account",
    "safe_browsing_flagged": "Website flagged unsafe",
    "postmaster_compliance": "Google compliance verdict",
    "display_name_issue": "\"From\" name needs attention",
    "content_spam_risk": "Newsletter wording risk",
    "subject_spam_risk": "Subject line wording risk",
    "sending_cadence_irregular": "Irregular sending rhythm",
    "domain_expiring_soon": "Domain renewal coming up",
    "spf_lookup_limit": "Sender authorization budget",
    "dkim_weak_key": "Weak email signature key",
    "dkim_alignment_gap": "Signature rarely matches",
    "mta_sts_broken": "Delivery encryption issue",
    "campaign_compliance_issue": "Missing unsubscribe link",
    "display_name_inconsistent": "Inconsistent \"from\" name",
    "lookalike_domain": "Look-alike address registered",
    "chronic_transient_bounce": "Addresses stuck bouncing",
    "dmarc_record_invalid": "Protection setting unreadable",
    "dmarc_subdomains_open": "Address variations unprotected",
    "spf_invalid": "Email setting has a mistake",
    "spf_pass_all": "Anyone allowed to send as you",
    "domain_expiry_urgent": "Domain renewal due now",
    "domain_status_alert": "Domain on hold or lapsed",
    "transfer_lock_off": "Domain lock switched off",
    "cert_expiring_soon": "Website padlock running out",
    "domain_blocklisted": "Web address on a spam list",
}


def _still_open_short_label(category: str, fallback_story: str) -> str:
    if category in _STILL_OPEN_SHORT_LABEL:
        return _STILL_OPEN_SHORT_LABEL[category]
    label = _capitalize_first_word(fallback_story)
    return label if len(label) <= 40 else label[:39].rstrip() + "…"


def _capitalize_first_word(s: str) -> str:
    return s[0].upper() + s[1:] if s else s


def _contact_aikyam_cta(still_open_categories: set):
    """An explicit, direct invitation to reach out -- shown only when
    something still open is serious enough (a reputation/blocklist/safety
    issue) that a non-technical reader shouldn't just sit with it."""
    if not (still_open_categories & _URGENT_STILL_OPEN_CATEGORIES):
        return None
    return ("If you're not sure how to fix what's above, reach out to aikyam directly. This is worth getting "
            "right, and we'll make sure it's solved properly.")


def _tips_for_domain(still_open_categories: set, consistency_irregular: bool) -> list:
    """0-4 concrete, plain-language tips keyed to whatever's actually open or
    at-risk for THIS domain -- never a static list every domain gets
    regardless of their real situation.

    Returns an empty list (and the templates then omit the whole section)
    when there's nothing specific to say. There used to be a _GENERIC_TIP
    fallback so the section always rendered, which contradicted the rule
    above: across the 9 live domains it produced a "tips for the next few
    weeks" heading over advice nobody had asked for and nothing had
    prompted. An empty section is more honest than filler, and it makes the
    times a tip DOES appear mean something."""
    tips = []
    for cat in still_open_categories:
        tip = _TIP_LIBRARY.get(cat)
        if tip and tip not in tips:
            tips.append(tip)
    if consistency_irregular and _CONSISTENCY_TIP not in tips:
        tips.append(_CONSISTENCY_TIP)
    return tips[:4]


_POLICY_STRENGTH = {"none": 0, "quarantine": 1, "reject": 2}


def _policy_as_of(conn, domain_id: int, as_of: datetime.datetime):
    return conn.execute(
        """SELECT * FROM policy_history WHERE domain_id=? AND source='report' AND observed_from <= ?
           ORDER BY observed_from DESC LIMIT 1""",
        (domain_id, int(as_of.timestamp())),
    ).fetchone()


def _protection_tightened(conn, domain_id: int, period_start: datetime.datetime):
    """Whether this domain's protection got measurably stronger since the
    last report -- either the lock level itself moved up (none -> quarantine
    -> reject) or the percentage enforced increased materially. Returns None
    rather than manufacturing a delta from noise, from a policy that simply
    hasn't changed, or -- critically -- from a missing "before" data point:
    policy_history often doesn't reach back to period_start (e.g. a domain
    whose current policy row has been in effect since before this report's
    window even started), and treating "no record that far back" as "the
    policy was `none`" would falsely claim a strengthening that never
    happened. Only ever compares against a real, known prior state."""
    after = current_policy_run(conn, domain_id)
    if not after:
        return None
    before = _policy_as_of(conn, domain_id, period_start)
    if not before:
        return None
    after_p = after["p"]
    after_pct = 100 if after["pct"] is None else after["pct"]
    before_p = before["p"]
    before_pct = 100 if before["pct"] is None else before["pct"]
    before_strength = _POLICY_STRENGTH.get(before_p, -1)
    after_strength = _POLICY_STRENGTH.get(after_p, -1)

    if after_strength > before_strength and after_strength >= 0:
        verb = "sent straight to spam instead of the inbox" if after_p == "quarantine" else "blocked completely, never even arriving"
        return (f"Since last time, we've strengthened your protection. Suspicious emails pretending to be from "
                f"you now get {verb}, instead of just being watched. That makes it much harder for someone to "
                f"send fake mail that looks like it's from you.")
    if after_strength == before_strength and after_strength >= 0 and after_pct > before_pct + MATERIAL_PASS_RATE_DELTA:
        return (f"Since last time, we've tightened your protection from catching about {before_pct} out of 100 "
                f"suspicious emails to about {after_pct} out of 100. That makes it much harder for someone to "
                f"send fake mail that looks like it's from you.")
    return None


def _spam_rate_trend(conn, domain_id: int, now: datetime.datetime):
    """Gmail's own reported spam-complaint trend over the last ~3 months vs.
    the 3 months before that, from postmaster_daily_stats. Returns None for
    any domain not verified in Google Postmaster Tools, rather than a
    misleading gap.

    Every real tracked domain currently renders the SAME base sentence
    ("...0.00%... well under 0.10%...") with no `prior` comparison at all
    (not enough Postmaster history yet), which will repeat verbatim forever
    once it does exist unless the rate ever moves outside a 0.01pp band. A
    Jev check on that real repeated sentence (jev/DECISIONS_LOG.md Chapter 6)
    scored 67% "reads_as_boilerplate" -- the same repetition trap Chapter 2
    fixed for whats_working and Chapter 5 fixed for still-open items, here on
    a third surface: a good-news STATUS line. The `else` branch below adds a
    one-line "steady" acknowledgment instead of silence once real history
    exists; moved the tested sentence to 44% borderline (down from 67%
    boilerplate).

    Days over the line (2026-11-13, the public sample report): the chart
    under this sentence draws every day, so when any charted day went over
    Google's 0.10% the text says so first. pattic.org's read "averaging about
    0.05%... well under the 0.10%" above a chart with a 0.45% day and two at
    0.13%. Leading with the days and then the average took Jev's
    accurately_calibrated from 50% to 68% (the average-first wordings, with
    the days added as a clause, stayed at 35-45%)."""
    from app.analysis import postmaster_daily_series, postmaster_domains_for

    pm_domains = postmaster_domains_for(conn, domain_id)
    if not pm_domains:
        return None

    def _avg(start_date, end_date):
        row = conn.execute(
            f"""SELECT AVG(spam_rate) as avg FROM postmaster_daily_stats
                WHERE postmaster_domain IN ({",".join("?" * len(pm_domains))}) AND day BETWEEN ? AND ?""",
            (*pm_domains, start_date.isoformat(), end_date.isoformat()),
        ).fetchone()
        return row["avg"]

    recent = _avg((now - datetime.timedelta(days=90)).date(), now.date())
    if recent is None:
        return None
    prior = _avg((now - datetime.timedelta(days=180)).date(), (now - datetime.timedelta(days=90)).date())
    recent_pct = recent * 100
    trend = None
    if prior is not None:
        prior_pct = prior * 100
        trend = ("better" if recent_pct < prior_pct - 0.01 else
                 "higher" if recent_pct > prior_pct + 0.01 else "same")

    # The same days the chart draws (chart_data's spam_series).
    charted = [(d, r) for d, r in postmaster_daily_series(conn, domain_id, days=60, end=now.date()) if r is not None]
    over = [(d, r) for d, r in charted if r > GOOD_SPAM_RATE]
    if over:
        peak_day, peak = max(over, key=lambda t: t[1])
        under = len(charted) - len(over)
        parts = []
        if under > len(charted) / 2:
            nobody = sum(1 for _, r in charted if r == 0) > len(charted) / 2
            parts.append("Most days, Google saw nobody marking your mail as spam." if nobody else
                         "Most days, Google saw very few people marking your mail as spam.")
        line = f"the {GOOD_SPAM_RATE * 100:.2f}% Google recommends staying under"
        peak_shown = f"{peak * 100:.2f}%" if peak < 0.01 else f"{peak * 100:.1f}%"
        if len(over) == 1:
            parts.append(f"On one day, in {_part_of_month(peak_day)}, it went above {line}, reaching about "
                         f"{peak_shown}")
        else:
            parts.append(f"On {len(over)} days it went above {line}, the highest in {_part_of_month(peak_day)} "
                         f"at about {peak_shown}")
        if peak >= BAD_SPAM_RATE:
            parts[-1] += f", above the {BAD_SPAM_RATE * 100:.2f}% Google says never to reach"
        parts[-1] += "."
        if recent <= GOOD_SPAM_RATE:
            band = ", still under that line"
        elif recent < BAD_SPAM_RATE:
            band = f", above that line but under the {BAD_SPAM_RATE * 100:.2f}% Google treats as a real problem"
        else:
            band = f", above the {BAD_SPAM_RATE * 100:.2f}% Google treats as a real problem"
        tail = {"better": ", a little better than the few months before",
                "higher": ", a little higher than the few months before",
                "same": ", about the same as the few months before"}.get(trend, "")
        parts.append(f"Over the last few months as a whole that averages out to about {recent_pct:.2f}%"
                     f"{band}{tail}.")
        return " ".join(parts)

    if recent <= GOOD_SPAM_RATE:
        story = (f"Google's own numbers show very few people are marking your mail as spam, averaging about "
                 f"{recent_pct:.2f}% over the last few months, well under the {GOOD_SPAM_RATE * 100:.2f}% Google "
                 f"recommends staying under.")
    elif recent >= BAD_SPAM_RATE:
        story = (f"Google's own numbers show about {recent_pct:.2f}% of people are marking your mail as spam "
                 f"over the last few months, which is above the {BAD_SPAM_RATE * 100:.2f}% Google treats as a "
                 f"real problem.")
    else:
        story = (f"Google's own numbers show about {recent_pct:.2f}% of people are marking your mail as spam "
                 f"over the last few months, within a normal range but worth keeping an eye on.")
    if trend == "better":
        story += " That's an improvement from a few months ago."
    elif trend == "higher":
        story += " That's a bit higher than it was a few months ago."
    elif trend == "same":
        story += " That's steady, same as a few months ago."
    return story


def _risk_warning(conn, domain_id: int, now: datetime.datetime):
    """A forward-looking "heads up" -- distinct from "still working on" --
    that fires only on a real trend in this domain's OWN history (never a
    one-off blip) or a hard threshold breach, reusing domain_health_snapshots
    so it's the same signal already behind the composite health score.

    Never fired for a real domain yet (dormant, same shape as other
    not-yet-real features in this file), but a Jev check on the real shipped
    wording (jev/DECISIONS_LOG.md Chapter 6) found it scored 91%
    "overstates_beyond_the_evidence" on honesty_calibration: a trend-based
    early-warning signal was phrased as a near-certain prediction ("You are
    in danger... soon"). It also broke the report's own established pattern
    of "aikyam already handles this" (see the mailgun_reputation/blocklist
    tips) by asking the reader to act instead -- which also measured as
    barely reassuring (emotional_resonance 0.41/4). Rewritten to match the
    trend's actual certainty and put aikyam back in the driver's seat; moved
    to 90% accurately_calibrated and 1.74/4 emotional_resonance on the same
    real reasons."""
    latest = conn.execute(
        "SELECT * FROM domain_health_snapshots WHERE domain_id=? ORDER BY snapshot_date DESC LIMIT 1",
        (domain_id,),
    ).fetchone()
    if not latest:
        return None
    earlier_cutoff = (now - datetime.timedelta(days=21)).date().isoformat()
    earlier = conn.execute(
        """SELECT * FROM domain_health_snapshots WHERE domain_id=? AND snapshot_date <= ?
           ORDER BY snapshot_date DESC LIMIT 1""",
        (domain_id, earlier_cutoff),
    ).fetchone()

    reasons = []
    if latest["postmaster_spam_rate"] is not None and latest["postmaster_spam_rate"] >= BAD_SPAM_RATE:
        reasons.append("Google's own numbers show more people than recommended are marking your mail as spam right now")
    if earlier:
        if (latest["bounce_rate"] is not None and earlier["bounce_rate"] is not None
                and latest["bounce_rate"] > earlier["bounce_rate"] + 0.02):
            reasons.append("your bounce rate has been climbing over the last few weeks")
        if (latest["complaint_rate"] is not None and earlier["complaint_rate"] is not None
                and latest["complaint_rate"] > earlier["complaint_rate"] + 0.001):
            reasons.append("more people have been marking your mail as spam over the last few weeks")
        if (latest["pass_rate"] is not None and earlier["pass_rate"] is not None
                and latest["pass_rate"] < earlier["pass_rate"] - 0.05):
            reasons.append("the share of your mail passing safety checks has been dropping over the last few weeks")
    if not reasons:
        return None
    # Trailing em-dash removed 2026-09-24 (Chapter 19, missed in the Chapter 6
    # rewrite): 69%->76% reads_like_a_person.
    return ("We're keeping a close watch on your email health because a few signs have started trending "
            "the wrong way: " + "; ".join(reasons) + ". Nothing urgent yet, but if this keeps going it "
            "could start affecting where your mail lands. aikyam is already looking into it. If anything "
            "changed on your end recently, like a new sending tool or a big one-off email blast, let us "
            "know so we can factor that in.")


_POSTMASTER_REQUIREMENT_STORY = {
    # Phrased as clauses that read naturally after "Google told us ..." --
    # so none of them may start with "Google" or the sentence doubles it up.
    "SPF_AND_DKIM": ("it couldn't always confirm your emails were really signed by you. That's the proof a "
                      "message actually came from your domain"),
    "DMARC_ALIGNMENT": ("the \"from\" address on some of your mail didn't line up with the domain that actually "
                         "sent it, which makes it look less trustworthy"),
    "ENCRYPTION": "some of your mail travelled without encryption, which it now expects for every message",
    "DNS_RECORDS": ("one of the computers sending your mail isn't properly labelled on the internet, so it can't "
                     "confirm the sender is legitimate"),
    "ONE_CLICK_UNSUBSCRIBE": ("your newsletters were missing the one-click unsubscribe button it now requires of "
                               "anyone sending in volume"),
    "HONOR_UNSUBSCRIBE": "it wasn't satisfied that unsubscribe requests were being acted on quickly enough",
    # Was keyed "SPAM_RATE" -- a real bug (jev/DECISIONS_LOG.md Chapter 7), not
    # a wording issue: Google's actual API value is "USER_REPORTED_SPAM_RATE"
    # (see postmaster.py's own docstring/logic, which uses that exact string),
    # so this entry could never match and silently fell back to the generic
    # "Google flagged one of its sender requirements" filler -- the same class
    # of bug the 2026-09-23 fix was meant to prevent. Confirmed live: 4 of 8
    # real domains with an open postmaster_compliance item (aikyam.space,
    # captains.ngo, climatekhoj.com, makestories.space) were hitting the
    # generic fallback because of this and the missing DMARC_POLICY key below.
    "USER_REPORTED_SPAM_RATE": ("more of your recipients marked your mail as spam than its guidance allows. "
                                 "That's the one number that most directly decides whether you reach the inbox"),
    # Only ever SENDER_NOT_COMPLIANT here (MESSAGE_VOLUME_LOW raises no item),
    # so the old "hasn't seen enough steady sending" was wrong whenever it
    # showed (Jev 2026-11-25: 14% -> 63% calibrated).
    "DELIVERABILITY": ("your domain doesn't yet meet every one of its rules for sending lots of email. That's its "
                        "overall verdict, and it clears once the one rule being missed is met"),
    # Added alongside the USER_REPORTED_SPAM_RATE fix above -- a real,
    # currently-live requirement value with no story at all before now.
    # Distinct from DMARC_ALIGNMENT (a specific message's "from" address not
    # matching who actually sent it): this is about the protective setting
    # itself not being strong/complete enough, not about any one message.
    "DMARC_POLICY": ("it wants a stronger version of the protective setting that decides what happens to a fake "
                      "email pretending to be you, not just any version of it"),
}


def _chronic_bounce_count_in_period(conn, domain_id: int, start_str: str, end_str: str) -> int:
    """Best available count of addresses flagged as chronically failing and
    reviewed during this period -- parsed from the action item's own title,
    since (unlike mailgun/ses suppressions) chronic-transient results aren't
    stored as individual timestamped rows, see app.chronic_bounces. Takes the
    most recently resolved item in the window rather than summing every one,
    so re-flagging the same still-unpruned addresses across multiple checks
    before they're actually removed doesn't get double-counted."""
    row = conn.execute(
        """SELECT title FROM action_items
           WHERE domain_id=? AND category='chronic_transient_bounce' AND status IN ('done','dismissed')
             AND resolved_at BETWEEN ? AND ?
           ORDER BY resolved_at DESC LIMIT 1""",
        (domain_id, start_str, end_str),
    ).fetchone()
    if not row:
        return 0
    m = re.search(r"(\d+) address", row["title"])
    return int(m.group(1)) if m else 0


# bounce_reasons' categories are the dashboard's (and PERMANENT_/SKIPPED_
# CATEGORIES') keys, so the report relabels instead of renaming them. The
# first three were on the public sample report as "Suppressed pre-emptively by
# SES (address-quality check)" etc.; Jev-picked 2026-11-13 (DECISIONS_LOG).
# Categories already in plain words ("No such user / invalid address") pass
# through unchanged.
_BOUNCE_REASON_LABELS = {
    "Suppressed pre-emptively by SES (not a real mailbox bounce)": "Skipped, because an earlier email to it had already failed",
    "Already suppressed by Mailgun (remove from your sending list, not a fresh bounce)": "Skipped, because an earlier email to it had already failed",
    "Already suppressed by Mailgun (recipient unsubscribed)": "Skipped, because the person had unsubscribed",
    "Suppressed pre-emptively by SES (address-quality check)": "Not sent: a check said the address probably doesn't exist",
    "Other permanent failure (see raw reason)": "Turned away for some other reason",
    "Other / unrecognized": "Turned away for some other reason",
    "Unknown (no diagnostic text captured)": "Turned away for some other reason",
    "Bad address syntax": "Address has a typo in it",
    "STARTTLS/TLS required by recipient server": "Their mail server wanted a more secure connection",
    "SMTP protocol error": "A technical hiccup between the two mail servers",
    "Message integrity/authentication failure": "Their mail server couldn't confirm the email was really from you",
    "Delivery time expired (retries exhausted)": "Gave up after hours of retrying",
    "Temporary delivery failure / timed out": "Gave up after hours of retrying",
    "No answer from recipient's mail server": "Their mail server didn't answer",
    "Network or routing problem": "Their mail server couldn't be reached",
    "Receiving mail system problem": "A fault at their mail server",
    "Message loop detected": "A fault at their mail server",
    "Mailing list expansion problem": "A fault at their mail server",
}


_SPAM_COMPLAINT_LABEL = "Marked one of your emails as spam"


def _bounce_reason_breakdown(conn, domain_id: int, start_str: str, end_str: str, limit: int = 5, min_volume: int = 5):
    """Real bounce reasons for this period, categorized via
    app.bounce_reasons.categorize_bounce and ranked most-common first, as
    [(category, count), ...] -- or None below `min_volume` total categorized
    bounces (same "don't manufacture signal from noise" floor as every other
    volume-gated number in this report; a chart built from 1-2 stray bounces
    would be noise dressed up as a finding). PDF-only content (jev workflow
    Ch.39): `_list_hygiene()` already tells the reader HOW MANY addresses
    stopped accepting mail, but never WHY -- this is real, already-computed
    categorization (used elsewhere for the chronic-bounce detector) that had
    no reader-facing surface until now. Both `ses_suppressions` and
    `mailgun_suppressions` are pooled since a domain can have either or both
    depending on which ESP config set matched (see AWS_SES_ONBOARDING.md).
    Same set of addresses as _list_hygiene's count (SES permanent only), so
    the chart explains exactly the number the sentence above it gives."""
    from app.bounce_reasons import categorize_bounce

    counts = Counter()
    for row in conn.execute(
        """SELECT reason, bounce_type FROM ses_suppressions
           WHERE domain_id=? AND kind='bounce' AND bounce_type='Permanent' AND first_seen_at BETWEEN ? AND ?""",
        (domain_id, start_str, end_str),
    ):
        counts[categorize_bounce(row["reason"], row["bounce_type"])] += 1
    for row in conn.execute(
        """SELECT reason FROM mailgun_suppressions
           WHERE domain_id=? AND kind='bounce' AND first_seen_at BETWEEN ? AND ?""",
        (domain_id, start_str, end_str),
    ):
        counts[categorize_bounce(row["reason"])] += 1
    # _list_hygiene's count includes spam complaints, so the bars must too or
    # they add up to one less than the sentence above them (pattic.org: 20
    # addresses, 19 in the bars, 2026-11-13).
    complaints = conn.execute(
        """SELECT (SELECT COUNT(*) FROM mailgun_suppressions
                   WHERE domain_id=? AND kind='complaint' AND first_seen_at BETWEEN ? AND ?)
                + (SELECT COUNT(*) FROM ses_suppressions
                   WHERE domain_id=? AND kind='complaint' AND first_seen_at BETWEEN ? AND ?) AS n""",
        (domain_id, start_str, end_str, domain_id, start_str, end_str),
    ).fetchone()["n"]
    if complaints:
        counts[_SPAM_COMPLAINT_LABEL] += complaints

    if sum(counts.values()) < min_volume:
        return None
    plain = Counter()
    for category, n in counts.items():
        plain[_BOUNCE_REASON_LABELS.get(category, category)] += n
    return plain.most_common(limit)


def _list_hygiene_addresses(conn, domain_id: int, start_str: str, end_str: str):
    """(blocked addresses, chronic count) behind _list_hygiene's sentence --
    shared with the headline's optional-jobs count so the two always agree."""
    emails = [x["email"] for x in conn.execute(
        """SELECT email FROM mailgun_suppressions
           WHERE domain_id=? AND kind IN ('bounce', 'complaint') AND first_seen_at BETWEEN ? AND ?
           UNION ALL
           SELECT email FROM ses_suppressions
           WHERE domain_id=? AND (kind = 'complaint' OR (kind = 'bounce' AND bounce_type = 'Permanent'))
             AND first_seen_at BETWEEN ? AND ?""",
        (domain_id, start_str, end_str, domain_id, start_str, end_str),
    ).fetchall()]
    return emails, _chronic_bounce_count_in_period(conn, domain_id, start_str, end_str)


def _list_hygiene(conn, domain_id: int, start_str: str, end_str: str):
    """Addresses that stopped accepting mail in this window, across both
    Mailgun and SES, as one plain story. Its own section (see _resolved_items
    for why) -- routine housekeeping, framed as such rather than as a
    problem or a fix.

    Chronic-transient cleanups (app.chronic_bounces -- addresses stuck
    "temporarily" failing for months without ever formally bouncing) are
    folded in as a second sentence, not the same _suppression_story() wording
    -- unlike a real Mailgun/SES suppression, DMARCTool doesn't automatically
    stop sending to these, it only flags them for the operator to prune, so
    claiming they're "automatically skipped" would overclaim. Was entirely
    absent from every report until a live Jev quality check (2026-09-23)
    scored a real 220-address cleanup on pattic.org as more report-worthy
    (significance 2.55/3) than the single-address suppression line that WAS
    already shown (1.3/3) -- the bigger, more significant real event was
    invisible while the smaller one was included."""
    # Only addresses that really are blocked from now on: Mailgun's bounce and
    # complaint lists, SES permanent bounces and complaints. SES records every
    # bounce, including temporary ones (a full inbox: 132 of pattic.org's 149
    # in late Oct 2026), which SES does NOT block -- telling a client those
    # were "automatically skipped" and should be removed was wrong on both
    # counts. Repeat temporary failures reach the client through the chronic
    # sentence below instead. Unsubscribes aren't "stopped accepting mail".
    emails, chronic_count = _list_hygiene_addresses(conn, domain_id, start_str, end_str)

    if not emails and not chronic_count:
        return None

    parts = []
    if emails:
        parts.append(_suppression_story(len(emails), emails))
    if chronic_count:
        # Em-dash removed 2026-09-24 (Chapter 19): 89%->54% reads_like_
        # generated_boilerplate, the biggest single natural_voice gain of
        # this round.
        parts.append(
            f"We also found {chronic_count:,} email address{'es' if chronic_count != 1 else ''} that had been "
            f"quietly failing to receive your mail for months without ever fully bouncing (a full inbox that "
            f"never clears, for example). Worth removing from your own list too, same as the ones above"
        )
    # The PDF adds the closing full stop; parts join as separate sentences.
    return ". ".join(parts)


def _postmaster_story(conn, domain_id: int):
    """Names the specific Google requirement rather than saying "something
    needed attention". The requirement is in the action item's ref_key as
    "<postmaster_domain>:<REQUIREMENT>". A specific requirement wins over
    DELIVERABILITY, Google's overall verdict made of the others: it used to
    win by being upserted last, so aikyamjobs.org's report described the
    overall verdict instead of its failing spam rate."""
    requirements = [
        r["ref_key"].split(":", 1)[1] for r in conn.execute(
            """SELECT ref_key FROM action_items WHERE domain_id=? AND category='postmaster_compliance'
               AND status='open' ORDER BY updated_at DESC, id DESC""",
            (domain_id,),
        ) if r["ref_key"] and ":" in r["ref_key"]
    ]
    if not requirements:
        return None
    requirement = next((r for r in requirements if r != "DELIVERABILITY"), requirements[0])
    story = _POSTMASTER_REQUIREMENT_STORY.get(requirement)
    return f"Google told us {story}" if story else None


def _blocklist_split(conn, domain_id: int, domain_name: str, start_str: str, end_str: str):
    """Every distinct IP flagged on a public blocklist for this domain that's
    either still open or was resolved during this window, split by
    guess_sender_identity()'s verdict. A one-off spoofing attempt that was
    already on a public blocklist is good news worth celebrating -- DMARC
    protection working exactly as intended, with nothing to do with this
    domain's own sending setup -- so it's treated completely differently
    from an IP that might genuinely be this domain's own infrastructure,
    which still needs the reader's attention as a real problem. Returns
    (good_news_story_or_None, {ref_keys that are real concerns, not spoofers}).
    skip_lookup=True throughout -- this only ever runs from a report render
    (background job or live preview/test-send), never triggering a fresh
    WHOIS call; it just reads whatever the background blocklist check has
    already cached."""
    rows = conn.execute(
        """SELECT DISTINCT ref_key FROM action_items
           WHERE domain_id=? AND category='blocklist' AND ref_key IS NOT NULL
             AND (status='open' OR (status IN ('done','dismissed') AND resolved_at BETWEEN ? AND ?))""",
        (domain_id, start_str, end_str),
    ).fetchall()
    good_ips, real_ips = [], []
    for r in rows:
        ip = r["ref_key"]
        verdict = guess_sender_identity(conn, domain_id, domain_name, ip, skip_lookup=True)["verdict"]
        (good_ips if verdict == "not_yours" else real_ips).append(ip)

    good_story = None
    if good_ips:
        n = len(good_ips)
        sample_orgs = [org for ip in good_ips[:2] if (org := cached_whois_org(conn, ip, allow_live=False))]
        example = f", for example one came from \"{sample_orgs[0]}\"" if sample_orgs else ""
        good_story = (
            f"We caught {n:,} attempt{'s' if n != 1 else ''} to send fake email pretending to be your "
            f"organization{example}. Each one was already on a public \"known troublemaker\" list and came from "
            f"an ordinary home/business internet connection, not any platform you actually use. It was never "
            f"a real risk to your reputation. This is exactly what your email protection is for."
        )
    return good_story, set(real_ips)


# A handful of the countries most likely to show up in real spoofing attempts
# against these domains -- turns a bare "CN" into plain prose for a reader who
# shouldn't have to know ISO codes. Falls back to the raw code for anything not
# listed, which is still better than nothing.
_COUNTRY_NAMES = {
    "CN": "China", "RU": "Russia", "IN": "India", "US": "the United States",
    "NG": "Nigeria", "BR": "Brazil", "VN": "Vietnam", "ID": "Indonesia",
    "KR": "South Korea", "TR": "Turkey", "UA": "Ukraine", "PK": "Pakistan",
    "DE": "Germany", "FR": "France", "GB": "the United Kingdom", "NL": "the Netherlands",
}


def _impersonation_good_news(conn, domain_id: int, domain_name: str, start_epoch: int, end_epoch: int):
    """The 'someone tried to impersonate you and it didn't work' story, as one
    plain-language good-news line for the report -- the wow-factor a reader
    actually feels, and the clearest possible demonstration of why this all
    matters. Reuses source_classification.caught_impersonation() (the same
    detection the dashboard shows) and is worded honestly by what DMARC
    actually did: never 'blocked' when the policy only detected. Names the
    most recent attempt's fake address and date -- a Jev-informed change
    (jev/DECISIONS_LOG.md, Chapter 4): a naming-the-example version tested
    higher on audience_fit and honesty_calibration than the countries-only
    version, on the same real caught attempts. 'blocked outright' also
    dropped everywhere in favor of plainer phrasing per the same audit.
    Returns None when there were no caught attempts this period, so the line
    just doesn't appear."""
    data = caught_impersonation(conn, domain_id, domain_name, start_epoch, end_epoch)
    if not data:
        return None
    n = data["attempts"]
    countries = list(dict.fromkeys(e["country"] for e in data["examples"] if e["country"]))
    where = ""
    if countries:
        names = [_COUNTRY_NAMES.get(c, c) for c in countries[:2]]
        where = f", one of them from {names[0]}" if len(names) == 1 else f", from places like {names[0]} and {names[1]}"
    base = (f"We caught {n:,} attempt{'s' if n != 1 else ''} to send email pretending to be your "
            f"organization{where}.")
    example = data["examples"][0] if data["examples"] else None
    detail = ""
    if example and example.get("identity") and example.get("date"):
        detail = (f' The most recent, on {day_label(example["date"])}, used the made-up address '
                   f'"{example["identity"]}" to try to pass as you.')
    if data["all_blocked"]:
        outcome = " Your protection blocked every one of them, so not one reached anyone. That's exactly what it's there for."
    elif data["blocked"]:
        outcome = (f" {data['blocked']:,} {'was' if data['blocked'] == 1 else 'were'} stopped cold before it "
                   f"reached anyone, and the rest were seen and logged. Finishing the upgrade to your "
                   f"protection is what stops the rest the same way.")
    else:
        outcome = (" We saw and logged every one, but your protection isn't turned up far enough yet to stop "
                   "them before they arrive. Turning it up further is what will.")
    return base + detail + outcome


def _standout_campaign_note(conn, period_campaigns: list, settings: dict):
    """Names a real, concretely-dated standout send this period, using
    campaign_score.py's own per-campaign scoring -- Round 1 of the
    comprehensive report expansion (jev/DECISIONS_LOG.md Chapter 20). The
    scorecard itself (A-F grade, 6 weighted pillars) has never reached the
    client report and never will as a raw grade -- CONTEXT.md's audience
    "fears technology" and needs to feel safe, not graded. What IS new and
    real: campaign_score.py runs PER campaign while _newsletter_reach blends
    the whole period into one number, so a single standout send is currently
    invisible. Only speaks up with a real, meaningful spread (checked live:
    aikyamjobs.org's 17 real campaigns ranged 83-95, a real 12-point spread)
    -- requires 2+ high-confidence scores and an 8+ point gap, so a normal,
    consistent period stays silent rather than manufacturing a "standout"
    out of noise. Never mentions the score/grade itself, only names the send
    and the real reason (currently always engagement, since that's the one
    pillar _newsletter_reach doesn't already report in aggregate)."""
    from app.campaign_score import score_campaign
    scored = []
    for c in period_campaigns:
        result = score_campaign(c, None, settings)
        if result["confidence"] == "high" and result["score"] is not None:
            scored.append((result["score"], c))
    if len(scored) < 2:
        return None
    scored.sort(key=lambda t: t[0])
    best_score, best_c = scored[-1]
    worst_score, _ = scored[0]
    if best_score - worst_score < 8:
        return None
    return (f" Your best-performing send this period was on {day_label(best_c['send_day'])}, which got noticeably "
            f"more people to click through than the rest.")


def _newsletter_rates(items: list):
    """Real open/click/bounce/complaint rates (of delivered) for a list of
    campaign rows -- pure computation, no I/O, so _newsletter_reach()'s prose
    and the email report's engagement bars share the exact same math and can
    never disagree. Returns (open, click, bounce, complaint), each None if
    nothing in `items` was delivered."""
    # A send whose delivery events never reached us has opens but "0
    # delivered" (recent_campaigns' delivery_data_missing): its opens would be
    # counted against nobody's deliveries and inflate the rate. Leave it out.
    items = [c for c in items if not c.get("delivery_data_missing")]
    delivered = sum(c["delivered"] for c in items)
    if not delivered:
        return None, None, None, None
    opened = sum(c["unique_openers"] for c in items)
    clicked = sum(c["unique_clickers"] for c in items)
    bounced = sum(c["bounced"] for c in items)
    complained = sum(c["complained"] for c in items)
    # Bounces over what was attempted (a bounced message was never
    # delivered), same denominator as every other bounce rate in the tool.
    return opened / delivered, clicked / delivered, bounced / (delivered + bounced), complained / delivered


_DANGLING_WORDS = {"a", "an", "and", "at", "for", "from", "in", "of", "on", "or", "the", "to", "with", "&", "+", "-"}


def _short_subject(subject: str, limit: int = 48) -> str:
    """Whole words only: the public sample showed "...a CSR boost for disa…"
    and "...NGO documents? Re…". Drops a dangling "for"/"and" before the "…"."""
    if len(subject) <= limit:
        return subject
    words = []
    for w in subject.split():
        if len(" ".join(words + [w])) > limit - 1:
            break
        words.append(w)
    while len(words) > 1 and words[-1].lower().strip(":,;") in _DANGLING_WORDS:
        words.pop()
    if not words:
        return subject[:limit - 1].rstrip() + "…"
    return " ".join(words).rstrip(":,;-") + "…"


def _campaign_table(conn, domain_id: int, start_date: str, end_date: str, limit: int = 8):
    """Per-newsletter real numbers for this period, most recent first --
    [{"subject", "send_day", "delivered", "open_pct", "click_pct"}, ...] or
    None if no newsletters went out this window (mirrors
    _newsletter_engagement_bars' gating so the PDF's table and email's
    aggregate bars stay consistent about when there's newsletter content at
    all). PDF-only content (jev workflow Ch.39) -- the email's aggregate-only
    bars were the email-space-budget compromise; the PDF's print space
    finally allows a real per-send breakdown so a reader can see which
    specific newsletter did well or badly, not just the period average.

    Uses unique_open_rate/unique_click_rate (real people who opened/clicked),
    never the raw opened/clicked event counts recent_campaigns() also
    returns -- those are known to overstate engagement, sometimes past 100%
    (see recent_campaigns' own docstring) -- same "correct rate
    denominators" discipline as every other engagement number in this
    report. Subject lines are truncated, never wrapped, to keep the table to
    one line per row -- a real subject is often much longer than a table
    column can hold."""
    campaigns = recent_campaigns(conn, domain_id, limit=200)
    this_period = [c for c in campaigns if c["send_day"] and start_date <= c["send_day"] <= end_date
                   and not c.get("delivery_data_missing")]  # "0 delivered" + real opens reads as a bug to a client
    if not this_period:
        return None
    rows = []
    for c in this_period[:limit]:
        subject = _short_subject(c["subject"])
        rows.append({
            "subject": subject,
            "send_day": c["send_day"],
            "delivered": c["delivered"],
            "open_pct": round(c["unique_open_rate"] * 100) if c["unique_open_rate"] is not None else None,
            "click_pct": round(c["unique_click_rate"] * 100) if c["unique_click_rate"] is not None else None,
        })
    return rows


def _newsletter_quality_summary(conn, domain_id: int, start_date: str, end_date: str, settings: dict = None):
    """PDF-only content (jev workflow Ch.44): a plain-language read of
    campaign_score.py's per-campaign report card, for domains that send
    newsletters. Never shows the raw letter grade or 0-100 score -- this
    report's audience "fears technology" and needs to feel reassured, not
    graded (see jev/CONTEXT.md) -- but the user's own real point after
    Ch.39 found the report-card data had zero reader-facing surface: "no
    point tracking this for them if they never know it." This is the
    middle path -- a real, honest verdict band (clean count out of total)
    plus the actual concrete tips, never a number to feel judged by.

    Returns {"status": "ok"|"warn"|"bad", "verdict_text": str,
    "graded_count": int, "clean_count": int, "tips": [str, ...]} or None
    if no campaign this period could be graded at all (matches
    campaign_score.py's own MIN_WEIGHT_TO_GRADE floor -- never fabricates
    a verdict from data too thin to trust).

    Tips are the real, already-Jev-tested `fix` text from each campaign's
    worst-first `improvements` list (Ch.43), deduplicated by pillar so the
    same real issue across several sends only appears once, most recent
    occurrence first, capped at 2 -- this is a short reassurance email's
    PDF appendix, not an exhaustive audit."""
    campaigns = recent_campaigns(conn, domain_id, limit=200, settings=settings)
    this_period = [c for c in campaigns if c["send_day"] and start_date <= c["send_day"] <= end_date]
    graded = [c for c in this_period if c["report_card"]["score"] is not None]
    if not graded:
        return None

    total = len(graded)
    clean_count = sum(1 for c in graded if not c["report_card"]["improvements"])
    avg_score = sum(c["report_card"]["score"] for c in graded) / total

    seen_keys = set()
    tips = []
    for c in graded:
        for p in c["report_card"]["improvements"]:
            if p["key"] not in seen_keys and p.get("fix"):
                seen_keys.add(p["key"])
                tips.append(p["fix"])
    tips = tips[:2]

    # Singular phrasing when there's only 1 graded campaign -- "All 1 of
    # your newsletters" reads as a real grammar wart, caught by actually
    # looking at the rendered PDF for a 1-campaign domain (pattic.org),
    # not assumed fine from the plural case alone.
    noun = "newsletter" if total == 1 else "newsletters"
    if avg_score >= 80:
        status = "ok"
        if clean_count == total:
            verdict_text = (
                f"Your {noun} this period came back clean. Nothing worth flagging right now." if total == 1
                else f"All {total} of your {noun} this period came back clean. Nothing worth flagging right now."
            )
        elif total == 1:  # "0 of your 1 newsletter... The rest" (aikyamjobs, 2026-11-11)
            verdict_text = "Your newsletter this period had nothing serious, just a small thing covered below."
        else:
            verdict_text = (
                f"{clean_count} of your {total} {noun} this period came back clean. The rest had "
                f"nothing serious, covered below."
            )
    elif avg_score >= 60:
        status = "warn"
        verdict_text = (
            "Your newsletter this period had a few things worth fixing, covered below." if total == 1
            else f"{clean_count} of your {total} {noun} this period came back clean. The other "
                 f"{total - clean_count} had a few things worth fixing, covered below."
        )
    else:
        status = "bad"
        verdict_text = (
            "Your newsletter this period has real things worth fixing, covered below." if total == 1
            else f"Just {clean_count} of your {total} {noun} this period came back clean. The other "
                 f"{total - clean_count} have real things worth fixing, covered below."
        )

    return {"status": status, "verdict_text": verdict_text, "graded_count": total,
            "clean_count": clean_count, "tips": tips}


def _newsletter_engagement_bars(conn, domain_id: int, start_date: str, end_date: str):
    """Opened/clicked rates for this period's newsletters as [(label, fraction),
    ...] for the email report's table-bar visual -- the same _newsletter_rates()
    math _newsletter_reach()'s prose already uses, so the bars and the
    sentence can never disagree. Returns None exactly when _newsletter_reach()
    would also return None (no newsletters this period, or nothing
    delivered), so the two stay gated together in the template."""
    campaigns = recent_campaigns(conn, domain_id, limit=200)
    this_period = [c for c in campaigns if c["send_day"] and start_date <= c["send_day"] <= end_date]
    if not this_period:
        return None
    this_open, this_click, _, _ = _newsletter_rates(this_period)
    if this_open is None:
        return None
    bars = [("Opened", this_open)]
    if this_click is not None:
        bars.append(("Clicked", this_click))
    return bars


def _newsletter_reach(conn, domain_id: int, domain_name: str, start_date: str, end_date: str, prev_start_date: str):
    """Opens/clicks/bounces/complaints for newsletters sent in this window vs.
    the equal-length window before it, phrased relatively and naming the
    specific factors that changed rather than a single vague "reach" number.
    Returns None if no newsletters were sent in this window (most
    beneficiary domains won't have Listmonk/SES campaign data at all, or
    won't send every period).

    Uses unique_openers/unique_clickers (real people), not the raw
    opened/clicked event counts -- a real bug (jev/DECISIONS_LOG.md Chapter
    13, once Listmonk sync turned out to already be working and this section
    got its first real test): confirmed live on aikyamjobs.org's real 17
    campaigns, raw counts overstated the open rate 46.2% vs the correct
    35.6% (one person re-opening counts multiple times), and clicks far worse
    -- 6.3% vs 1.55%, a 4x overstatement. dmarctool_deliverability_model.md
    already established unique rates as the right number (comparable to
    published benchmarks) months before this function existed -- the
    dashboard's own campaign_score.py already got this right; this
    client-facing narrative function just never matched it. Also now
    surfaces clicks for the first time: per that same research, clicks are
    immune to Apple Mail Privacy Protection's pixel pre-fetch, so they're the
    more trustworthy of the two signals, and previously went unmentioned
    entirely."""
    campaigns = recent_campaigns(conn, domain_id, limit=200)
    this_period = [c for c in campaigns if c["send_day"] and start_date <= c["send_day"] <= end_date]
    prev_period = [c for c in campaigns if c["send_day"] and prev_start_date <= c["send_day"] < start_date]
    if not this_period:
        return None

    this_open, this_click, this_bounce, this_complaint = _newsletter_rates(this_period)
    prev_open, prev_click, prev_bounce, prev_complaint = _newsletter_rates(prev_period)
    count = len(this_period)
    story = f"You sent {count:,} newsletter{'s' if count != 1 else ''} this time."

    if this_open is not None:
        story += f" Out of every 100 people who received one, about {round(this_open * 100)} opened it"
        # Never round a sub-1% click rate up to "about 1" -- that would overstate
        # it, the exact trap this whole fix exists to close. Omit the clause
        # instead of guessing when there's nothing honest to round to.
        if this_click is not None and round(this_click * 100) >= 1:
            story += f" and about {round(this_click * 100)} clicked through to read more"
        story += "."

    improvements, concerns = [], []
    if this_open is not None and prev_open is not None and prev_open > 0:
        change = (this_open - prev_open) / prev_open
        if change > 0.1:
            improvements.append("more people are opening your emails")
        elif change < -0.1:
            concerns.append("fewer people opened them than usual")
    if this_click is not None and prev_click is not None and prev_click > 0:
        change = (this_click - prev_click) / prev_click
        if change > 0.1:
            improvements.append("more people are clicking through to read more")
        elif change < -0.1:
            concerns.append("fewer people clicked through than usual")
    if this_bounce is not None and prev_bounce is not None and prev_bounce - this_bounce >= 0.01:
        improvements.append("fewer of them bounced back")
    elif this_bounce is not None and prev_bounce is not None and this_bounce - prev_bounce >= 0.01:
        concerns.append("more of them bounced back than usual")
    if this_complaint is not None and prev_complaint is not None and prev_complaint - this_complaint >= 0.001:
        improvements.append("fewer people marked them as spam")
    elif this_complaint is not None and prev_complaint is not None and this_complaint - prev_complaint >= 0.001:
        concerns.append("more people marked them as spam than usual")

    if improvements:
        story += " Your newsletters are improving: " + ", and ".join(improvements) + " compared to last time."
    elif concerns:
        story += " Worth a look: " + ", and ".join(concerns) + " compared to last time."

    if count >= 2:
        settings = ensure_default_settings(conn)
        standout = _standout_campaign_note(conn, this_period, settings)
        if standout:
            story += standout
    return story


def build_domain_report(conn, domain_id: int, domain_name: str,
                         period_start: datetime.datetime, period_end: datetime.datetime) -> dict:
    """Returns {"whats_working": [str, ...], "resolved": [{"story","impact"}, ...],
    "still_open": [{"story","detail"}, ...],
    "deliverability": str, "protection": str, "newsletter": str|None,
    "blocklist_good_news": str|None, "protection_tightened": str|None,
    "spam_trend": str|None, "risk_warning": str|None,
    "contact_cta": str|None, "tips": [str, ...],
    "delivery_rate_pct": int|None, "health_score_value": int|None,
    "health_timeline_delta": int|None, "health_timeline_since": str|None}
    -- plain-language sections ready to drop into the email templates, plus
    the raw numbers the email's KPI strip needs (re-derived from the same
    locals the prose above uses, never parsed back out of that prose).
    `resolved` items carry a real, computed "impact" clause when a material
    before/after change was found, else None."""
    start_str = period_start.strftime("%Y-%m-%d %H:%M:%S")
    end_str = period_end.strftime("%Y-%m-%d %H:%M:%S")
    start_epoch = int(period_start.timestamp())
    end_epoch = int(period_end.timestamp())
    prev_start_epoch = start_epoch - (end_epoch - start_epoch)

    blocklist_good_news, blocklist_real_ips = _blocklist_split(conn, domain_id, domain_name, start_str, end_str)
    impersonation_good_news = _impersonation_good_news(conn, domain_id, domain_name, start_epoch, end_epoch)
    # These two celebrate overlapping events -- a spoofing attempt that was ALSO
    # on a public blocklist appears in both, and their opening sentences are
    # near-identical ("We caught N attempts to send fake email pretending to be
    # your organization"). Showing both is the same "don't restate one fact
    # twice" trap the resolved/still-open sections already guard against. The
    # impersonation line is the broader, more accurate story, so it wins; the
    # blocklist real-IPs set (used for gating elsewhere) is untouched.
    if impersonation_good_news:
        blocklist_good_news = None
    still_open_categories = _still_open_categories(conn, domain_id, blocklist_real_ips)
    still_open = _still_open_items(conn, domain_id, start_str, end_str, blocklist_real_ips)
    resolved = _resolved_items(conn, domain_id, start_str, end_str, blocklist_real_ips,
                                exclude_categories=still_open_categories)

    total, passed, rate = domain_window_stats(conn, domain_id, start_epoch, end_epoch)
    prev_total, _, prev_rate = domain_window_stats(conn, domain_id, prev_start_epoch, start_epoch)
    if total:
        deliverability = f"Out of every 100 emails sent using your website's name, about {round(rate * 100)} arrived safely."
        if prev_rate:
            prev_pct, cur_pct = round(prev_rate * 100), round(rate * 100)
            if cur_pct > prev_pct + 2:
                deliverability += f" That's better than last time (about {prev_pct} out of 100)."
            elif cur_pct < prev_pct - 2:
                deliverability += f" That's a bit lower than last time (about {prev_pct} out of 100). We're looking into why."
            else:
                deliverability += " That's about the same as last time."
        # Actual reach, not just the rate -- a live Jev impact check
        # (2026-09-23, score 1.24/2, 72% "add it") found the report never
        # states real volume, only a percentage. A percentage alone can't
        # show growth (99/100 reads the same whether that's 50 emails or
        # 5,000), which for a nonprofit's real reach is itself a meaningful,
        # motivating fact. Gated on a real volume floor on BOTH sides so a
        # tiny prior period (e.g. 2 emails) doesn't produce a misleading "10x
        # growth" claim.
        #
        # The trailing "not a sign of anything good or bad on its own" line was
        # added in a Chapter 4 Jev audit (jev/DECISIONS_LOG.md): the bare
        # up-from/down-from sentence scored only 51-56% accurately_calibrated
        # on honesty_calibration -- Jev read stating a volume change without
        # saying whether it matters as implicitly overstating its own
        # significance (same trap as vague-and-alarming language, just from
        # the other direction: unexplained "signal" instead of unexplained
        # "problem"). Explicitly framing it as neutral context moved that to
        # ~58-62%.
        if prev_total and prev_total >= 20 and total >= 20:
            growth = (total - prev_total) / prev_total
            if growth > 0.15:
                deliverability += (f" You also sent more email this time, about {total:,}, up from about "
                                    f"{prev_total:,} last time. That's just extra context for the number above, "
                                    f"not something you need to do anything about.")
            elif growth < -0.15:
                deliverability += (f" You sent less email this time, about {total:,}, down from about "
                                    f"{prev_total:,} last time. That's just extra context for the number above, "
                                    f"not something you need to do anything about.")
    else:
        deliverability = "We didn't get enough information about your emails this time to say how they're doing. Nothing to worry about, we'll know more next time."

    policy_run = current_policy_run(conn, domain_id)
    policy_unchanged = bool(
        policy_run and policy_run["observed_from"]
        and datetime.datetime.utcfromtimestamp(policy_run["observed_from"]) < period_start
    )
    protection = _explain_policy_for_owner(policy_run["p"] if policy_run else None,
                                            policy_run["pct"] if policy_run else None, policy_unchanged)

    newsletter = _newsletter_reach(
        conn, domain_id, domain_name,
        period_start.date().isoformat(), period_end.date().isoformat(),
        (period_start - (period_end - period_start)).date().isoformat(),
    )
    newsletter_bars = _newsletter_engagement_bars(
        conn, domain_id, period_start.date().isoformat(), period_end.date().isoformat(),
    )
    campaign_table = _campaign_table(
        conn, domain_id, period_start.date().isoformat(), period_end.date().isoformat(),
    )
    newsletter_quality = _newsletter_quality_summary(
        conn, domain_id, period_start.date().isoformat(), period_end.date().isoformat(),
    )

    whats_working = _whats_working(conn, domain_id, still_open_categories, rate, total, period_end,
                                    start_str, end_str)
    health_trend = _health_trend(conn, domain_id, period_start, period_end)
    health_timeline = _health_timeline(conn, domain_id, as_of=period_end)
    list_hygiene = _list_hygiene(conn, domain_id, start_str, end_str)
    bounce_reasons = _bounce_reason_breakdown(conn, domain_id, start_str, end_str)
    protection_tightened = _protection_tightened(conn, domain_id, period_start)
    spam_trend = _spam_rate_trend(conn, domain_id, period_end)
    risk_warning = _risk_warning(conn, domain_id, period_end)
    contact_cta = _contact_aikyam_cta(still_open_categories)
    cadence = sending_cadence(conn, domain_id)
    tips = _tips_for_domain(still_open_categories, cadence["irregular"])
    care_ledger = _care_ledger(conn, domain_id, open_items=len(still_open))
    headline = _headline_verdict(conn, domain_id, still_open_categories, risk_warning, period_start,
                                  optional_jobs=_optional_jobs(conn, domain_id, start_str, end_str,
                                                               newsletter_quality, tips))

    # KPI-strip numbers for the email report's stat tiles. Deliberately
    # re-derived from the same locals the prose above already computed
    # (rate/total, _latest_health_score) rather than parsed back out of that
    # prose, so a tile and its matching sentence can never disagree -- same
    # discipline as every _xxx_detail() helper elsewhere in this file.
    delivery_rate_pct = round(rate * 100) if total else None
    # The tile shows the same precision as the day-by-day chart's labels: a
    # rounded "100%" tile above a chart ending "98.1%" read as two numbers
    # disagreeing (public sample report, 2026-11-13), when the tile is the
    # whole period and the chart point is one day. Never "100" unless it is.
    delivery_rate_display = None
    if total:
        shown = round(rate * 100, 1)
        if shown == 100 and passed < total:
            shown = 99.9
        delivery_rate_display = f"{shown:g}"
    # The "Since" tile measures from the same baseline as "Where you stand"
    # (the score at the last update), labelled with that date, never from the
    # first month of the trail (see _health_timeline).
    health_score_value = _latest_health_score(conn, domain_id, period_end)
    health_baseline = _health_baseline(conn, domain_id, period_start)
    if health_score_value is not None and health_baseline is not None:
        health_timeline_delta = health_score_value - health_baseline
        health_timeline_since = day_label(period_start)
    else:
        health_timeline_delta = None
        health_timeline_since = None

    return {
        "headline": headline,
        "care_ledger": care_ledger,
        "whats_working": whats_working,
        "health_trend": health_trend,
        "health_timeline": health_timeline,
        "list_hygiene": list_hygiene,
        "bounce_reasons": bounce_reasons,
        "resolved": resolved,
        "still_open": still_open,
        "deliverability": deliverability,
        "protection": protection,
        "newsletter": newsletter,
        "newsletter_bars": newsletter_bars,
        "campaign_table": campaign_table,
        "newsletter_quality": newsletter_quality,
        "blocklist_good_news": blocklist_good_news,
        "impersonation_good_news": impersonation_good_news,
        "protection_tightened": protection_tightened,
        "spam_trend": spam_trend,
        "risk_warning": risk_warning,
        "contact_cta": contact_cta,
        "tips": tips,
        "delivery_rate_pct": delivery_rate_pct,
        "delivery_rate": rate if total else None,
        "delivery_rate_display": delivery_rate_display,
        "health_score_value": health_score_value,
        "health_timeline_delta": health_timeline_delta,
        "health_timeline_since": health_timeline_since,
    }


def report_period_for_domain(conn, domain_id: int):
    """Public wrapper around _report_period for callers outside this module
    (e.g. the interactive client-view route in web.py) that need the exact
    same period a real/preview send would use, without reaching into a
    private helper."""
    row = get_report_settings(conn, domain_id)
    return _report_period(row, datetime.datetime.utcnow())


def report_period_for_group(conn, group_id: int):
    """Same as report_period_for_domain(), for a report group (jev workflow
    Ch.47) -- domain_report_groups has the identical interval_days/
    last_sent_at shape, so _report_period() works unchanged."""
    row = conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (group_id,)).fetchone()
    return _report_period(row, datetime.datetime.utcnow())


def create_report_group(conn, name: str) -> int:
    cur = conn.execute("INSERT INTO domain_report_groups (name) VALUES (?)", (name,))
    conn.commit()
    return cur.lastrowid


def save_group_settings(conn, group_id: int, name: str, recipient_email: str, recipient_label: str,
                         interval_days: int, enabled: bool, cc_email: str = None) -> None:
    """Same normalization as save_report_settings() -- group recipients are
    just as likely to be a comma-separated list as a single domain's."""
    recipient_email = _normalize_email_list(recipient_email)
    cc_email = _normalize_email_list(cc_email) or DEFAULT_CC_EMAIL
    conn.execute(
        """UPDATE domain_report_groups SET name=?, recipient_email=?, recipient_label=?,
           interval_days=?, enabled=?, cc_email=? WHERE id=?""",
        (name, recipient_email, recipient_label, interval_days, int(enabled), cc_email, group_id),
    )
    conn.commit()


def all_report_groups(conn):
    """Every report group with its member domains, for the /report_groups
    list page -- member_domains kept as full Row objects here (unlike the
    (id, name) tuples send_group_report_now()/preview_group_report() take)
    since the template needs to link to each member's own domain page."""
    groups = conn.execute("SELECT * FROM domain_report_groups ORDER BY name").fetchall()
    result = []
    for g in groups:
        members = conn.execute(
            "SELECT id, name FROM domains WHERE report_group_id=? ORDER BY name", (g["id"],)
        ).fetchall()
        result.append({"group": g, "members": members})
    return result


def set_domain_group(conn, domain_id: int, group_id) -> None:
    conn.execute("UPDATE domains SET report_group_id=? WHERE id=?", (group_id, domain_id))
    conn.commit()


def delete_report_group(conn, group_id: int) -> None:
    """Clears members' report_group_id first so they fall back to standalone
    delivery using their own, untouched domain_report_settings row."""
    conn.execute("UPDATE domains SET report_group_id=NULL WHERE report_group_id=?", (group_id,))
    conn.execute("DELETE FROM domain_report_groups WHERE id=?", (group_id,))
    conn.commit()


# What each kind of problem actually threatens, in the terms this audience
# cares about: their donors, their funders, and whether their impact stories
# get read. The whole reason a grassroots org needs to care about domain
# health is that a custom email address is what makes a funder trust them --
# and an unmaintained one is what lets someone scam a donor in their name, or
# quietly drops their newsletter into a funder's spam folder. Stating the
# stake in those words is what turns a technical finding into something worth
# reading. Kept short: one clause, appended to the story, never a lecture.
_WHY_IT_MATTERS = {
    "dns_drift": "Left alone, this is what lets someone send a donation appeal that looks exactly like it came from you.",
    "dns_policy_weakened": "This is the protection that stops a stranger emailing your donors in your name, so we don't let it slip.",
    "dns_missing": "Without it, anyone can put your organization's name on an email asking your supporters for money.",
    "spf_missing": "This is part of what proves an email really came from you and not from someone imitating you.",
    "dkim_missing": "This is the signature that lets a funder's mail system confirm your message is genuinely yours.",
    "blocklist": "While that lasts, your updates can go straight to a supporter's spam folder instead of their inbox.",
    "ptr_issue": "Some mail systems quietly distrust mail from an unlabelled computer, so messages can be filtered out.",
    "mailgun_reputation": "If it keeps climbing, mailbox providers start sending your newsletter to spam instead of the inbox.",
    "ses_reputation": "If it keeps climbing, mailbox providers start sending your newsletter to spam instead of the inbox.",
    "ses_reputation_watch": "Worth catching early, because once providers lose confidence it takes a while to earn back.",
    "ses_rejected": "A blocked message never reaches anyone at all, so it's worth understanding why.",
    "new_sender": "Catching these early is what keeps someone from quietly using your organization's name to email your supporters",
    "failure_investigation": "Catching these early is what keeps someone from quietly using your organization's name to email your supporters",
    # Rewritten 2026-10-01 (jev workflow Ch.46): the original ("your mail IS
    # unmistakably yours again") stated the POST-FIX state as present-tense
    # fact for an item that's still open -- a real, previously-uncaught
    # honesty_calibration bug (91% overstates_beyond_the_evidence tested in
    # isolation, not caught when this was last shipped in Ch.36). Reframed
    # as conditional/ongoing, which is what's actually true right now.
    "borrowed_sending_identity": "Until this gets sorted, some of your mail could still be mistaken for coming from somewhere else",
    "safe_browsing_flagged": "Visitors get a red warning screen before they reach your site, which costs you trust and donations.",
    "postmaster_compliance": "Google is the one telling us this, not a guess on our part, and the longer it sits, the more likely it starts affecting the inbox",
    "display_name_issue": "The \"from\" name is the first thing a reader sees, and it decides whether they trust the email.",
    "content_spam_risk": "Wording alone can be enough to land a newsletter in spam rather than the inbox.",
    "subject_spam_risk": "Wording alone can be enough to land a newsletter in spam rather than the inbox.",
    "sending_cadence_irregular": "A steady rhythm is part of how mailbox providers decide to trust your mail.",
    "domain_expiring_soon": "If a domain lapses, your website and every email address on it stop working the same day.",
    "dmarc_record_invalid": "Until it's fixed, a fake email using your name has a much easier time reaching your supporters.",
    "dmarc_subdomains_open": "A scammer only needs one unprotected version of your name to email your supporters convincingly.",
    "spf_invalid": "This list is part of how mail services tell your real emails from fakes, so while it's unreadable your genuine mail is easier to doubt.",
    "spf_pass_all": "As it stands, it vouches for anyone who sends email in your name, including someone pretending to be you.",
    "domain_expiry_urgent": "The day it lapses, your website and every email address on it stop working, and after a short grace period anyone can buy the name.",
    "domain_status_alert": "While it stays this way, emails sent to you bounce, and a lapsed name can be bought by someone else.",
    "transfer_lock_off": "It's free, and one of the simplest ways to make sure nobody can take your web address away from you.",
    "cert_expiring_soon": "Once it runs out, visitors see a full-page browser warning instead of your site, and most of them leave.",
    "domain_blocklisted": "While it's on that list, even your genuine newsletters can go to spam just for linking to your own website.",
    "spf_lookup_limit": "This is part of what proves an email really came from you, so it's worth keeping it working cleanly.",
    "dkim_weak_key": "This is the signature a funder's mail system uses to confirm your message is genuinely yours.",
    # Reworded 2026-09-24 (Chapter 18) to add real information instead of
    # restating the story's own mechanism (the story already explains "one
    # way, not two") -- this now names the actual stake instead.
    "dkim_alignment_gap": "If your usual way ever breaks, funders and donors could stop seeing your emails as trustworthy, with no warning to either of you.",
    "mta_sts_broken": "It's what stops someone quietly reading or tampering with email sent to your organization.",
    "campaign_compliance_issue": "Mailbox providers increasingly expect this from newsletter senders, and missing it can push your mail toward spam.",
    "display_name_inconsistent": "A consistent \"from\" name is part of how readers decide an email is really you and worth opening.",
    # Rewritten 2026-10-01 (jev workflow Ch.46): the original asserted the
    # scam as present-tense fact ("This IS the exact tactic used...") for a
    # domain that's merely registered and being watched, not confirmed in
    # active use -- another real, previously-uncaught overstatement (93%
    # tested in isolation). Reframed as conditional, matching this
    # category's own established honesty rule (CONTEXT.md: a look-alike is
    # "reviewed," not asserted as an active threat unless it actually is one).
    # "which is why we keep an eye on it" dropped from the first draft --
    # the story for this category already ends "...and we're keeping an eye
    # on what it does," so the original fused draft repeated that phrase
    # within the same item (caught re-reading the real combined block
    # before shipping, not after).
    "lookalike_domain": "Should it ever actually be used, this is exactly the kind of address scammers register to target donors in an organization's name",
}


def _why_it_matters(category):
    return _WHY_IT_MATTERS.get(category)


def _health_score_trail(conn, domain_id: int, min_points: int = 3, as_of=None):
    """The last health-score snapshot recorded in each calendar month up to
    `as_of` (the report's end), most recent last, as (month_date, rounded_score)
    pairs -- or None until there are at least `min_points` distinct months
    (with less history a 'trend' would be drawn from two dots). Caps at the
    last 6 months."""
    as_of_str = _as_date(as_of).isoformat() if as_of else "9999-12-31"
    rows = conn.execute(
        """SELECT substr(snapshot_date,1,7) month, health_score, snapshot_date
           FROM domain_health_snapshots
           WHERE domain_id=? AND health_score IS NOT NULL
             AND id IN (SELECT MAX(id) FROM domain_health_snapshots
                        WHERE domain_id=? AND health_score IS NOT NULL AND snapshot_date <= ?
                        GROUP BY substr(snapshot_date,1,7))
           ORDER BY snapshot_date""",
        (domain_id, domain_id, as_of_str),
    ).fetchall()
    if len(rows) < min_points:
        return None
    rows = rows[-6:]
    return [(datetime.date.fromisoformat(r["month"] + "-01"), round(r["health_score"])) for r in rows]


def _health_timeline(conn, domain_id: int, min_points: int = 3, as_of=None):
    """A multi-month view of this domain's OWN health score -- the last score
    recorded in each calendar month, most recent last -- so the trajectory is
    visible, not just a single now-vs-last number. Dormant until there are
    `min_points` distinct months.

    One baseline (2026-11-13, the public sample report): "Where you stand" and
    the "Since" tile both measure from the last update (the period start), so
    this line names no number of its own -- it used to add "up 6 points since
    Sep" next to "from 69 to 80" and a "+6 since Sep" tile, three baselines on
    one page. And it only says "steady improvement" when no month went down:
    pattic.org's Sep 74, Oct 87, Nov 80 was called steady improvement."""
    points = _health_score_trail(conn, domain_id, min_points, as_of)
    if not points:
        return None
    now_month = _as_date(as_of).replace(day=1) if as_of else None
    labels = [f"{m.strftime('%b')} {score}" for m, score in points]
    if now_month and points[-1][0] == now_month:
        labels[-1] = f"and {points[-1][1]} now"
    trail = ", ".join(labels)
    scores = [score for _, score in points]
    steps = [b - a for a, b in zip(scores, scores[1:])]
    first, prev, last = scores[0], scores[-2], scores[-1]
    first_name, prev_name = points[0][0].strftime("%B"), points[-2][0].strftime("%B")
    if all(abs(st) <= 2 for st in steps) and abs(last - first) <= 2:
        tail = "It's held steady over these months, which is exactly what you want to see."
    elif all(st >= 0 for st in steps) and last - first >= 3:
        tail = "That's steady improvement, and it's the payoff from the fixes we've made together."
    elif all(st <= 0 for st in steps) and first - last >= 3:
        tail = f"That's down from {first_name}."
    else:
        vs_first = (f"up from {first_name}" if last - first >= 3 else
                    f"below {first_name}" if first - last >= 3 else
                    f"about where it was in {first_name}")
        vs_prev = (f"back up from {prev_name}" if last - prev >= 3 else
                   f"a little down from {prev_name}" if 0 < prev - last <= 7 else
                   f"down from {prev_name}" if prev - last > 7 else
                   f"level with {prev_name}")
        tail = f"That's {vs_first}, and {vs_prev}."
    return f"Your email health at the end of each month: {trail}. {tail}"


def _latest_health_score(conn, domain_id: int, as_of=None):
    """The most recent real health-score snapshot up to `as_of` (the report's
    end; 0-100, rounded), or None if none exist yet. Shared by _health_trend()'s
    prose and the KPI tile so the two can never disagree."""
    row = conn.execute(
        """SELECT health_score FROM domain_health_snapshots
           WHERE domain_id=? AND health_score IS NOT NULL AND snapshot_date <= ?
           ORDER BY snapshot_date DESC LIMIT 1""",
        (domain_id, _as_date(as_of).isoformat() if as_of else "9999-12-31"),
    ).fetchone()
    return round(row["health_score"]) if row else None


def _health_baseline(conn, domain_id: int, period_start):
    """The score at the last update (the latest snapshot on or before the
    period start) -- the one baseline every health number in the report
    measures from. None without that much history."""
    row = conn.execute(
        """SELECT health_score FROM domain_health_snapshots
           WHERE domain_id=? AND health_score IS NOT NULL AND snapshot_date <= ?
           ORDER BY snapshot_date DESC LIMIT 1""",
        (domain_id, period_start.date().isoformat()),
    ).fetchone()
    return round(row["health_score"]) if row else None


def _health_trend(conn, domain_id: int, period_start, period_end=None):
    """This domain's OWN health score now vs. around the last report -- the
    single most reassuring number available, and the thing a "did it get
    better?" question actually needs, without ranking against other orgs
    (a Jev-informed removal, jev/DECISIONS_LOG.md Chapter 5: a peer-percentile
    "HOW YOU COMPARE" section used to exist alongside this one and scored
    emotional_resonance as low as 0.17/4 on a real struggling domain -- a
    peer ranking can't tell you whether YOUR month went well, and for a
    domain having a hard time it reads as discouraging rather than
    reassuring). Returns None rather than inventing a trend when there isn't
    enough history yet."""
    score = _latest_health_score(conn, domain_id, period_end)
    if score is None:
        return None
    before = _health_baseline(conn, domain_id, period_start)

    band = ("in good shape" if score >= 80 else
            "holding steady, with room to improve" if score >= 50 else
            "needs some work, and we're on it")
    # Em-dashes removed from all 4 branches 2026-09-24 (jev workflow,
    # priority 2: report prose style) -- natural_voice moved the "steady"
    # branch from 97% to 69% reads_like_generated_boilerplate. Usefulness
    # stayed low even after (~1/4) regardless of the dash -- a deeper
    # rewrite of this whole framing is flagged in jev/DECISIONS_LOG.md
    # Chapter 16 as a follow-up, not solved here.
    if before is None:
        return (f"Overall, your email health is {band}, scoring {score} out of 100 right now. "
                f"We'll show you how this moves each cycle, so you can see progress rather than take our word for it.")

    delta = score - before
    if delta >= 3:
        return (f"Your overall email health has improved since the last update, from {before} to {score} out of "
                f"100. That's real progress, and it's the direct result of the fixes below.")
    if delta <= -3:
        return (f"Your overall email health has slipped a little since the last update, from {before} to {score} "
                f"out of 100. Nothing here is alarming, and the items below are what we're working through.")
    return (f"Your overall email health is steady at {score} out of 100, about the same as last time. "
            f"That's exactly what you want between updates.")


def _coverage_expansion_note(conn, domain_id: int, start_str: str, end_str: str):
    """A reassuring 'we're being thorough' note when a subdomain quietly
    sending mail under this organization's name got noticed and brought
    under watch this period. untracked_sending_subdomain stays operator-only
    for the still-open/resolved pipeline (see _OPERATOR_ONLY_CATEGORIES --
    "found something to add to our own monitoring" isn't a problem with the
    reader's mail), but the discovery itself is real, positive, and was
    completely absent from every report until a live Jev audit (2026-09-23)
    scored it 80% worth-including (significance 2.07/3)."""
    rows = conn.execute(
        """SELECT DISTINCT ref_key FROM action_items
           WHERE domain_id=? AND category='untracked_sending_subdomain' AND ref_key IS NOT NULL
             AND created_at BETWEEN ? AND ?""",
        (domain_id, start_str, end_str),
    ).fetchall()
    subdomains = [r["ref_key"] for r in rows]
    if not subdomains:
        return None
    if len(subdomains) == 1:
        return (f"We noticed your organization was also sending mail from an additional address "
                f"({subdomains[0]}) that we weren't watching yet, and we've started keeping an eye on it too.")
    shown = subdomains[:3]
    names = ", ".join(shown)
    more = f", and {len(subdomains) - 3} more" if len(subdomains) > 3 else ""
    return (f"We noticed your organization was also sending mail from {len(subdomains)} additional addresses "
            f"({names}{more}) that we weren't watching yet, and we've started keeping an eye on them too.")


def _pass_rate_streak_days(conn, domain_id: int) -> int:
    """Consecutive most-recent days (from domain_health_snapshots, one row
    per day) with pass_rate >= 0.98 -- stops at the first day that breaks
    the streak (a lower rate, a missing/null rate, or a real gap in the
    snapshot history). Tolerates gaps of up to 3 days between snapshots
    (not just exactly 1) -- this runs on a laptop that sleeps, per
    dmarctool_imap_timeout_hang/dmarctool_ses_backlog, so a snapshot day
    getting skipped here and there is normal background-job behavior, not
    evidence anything was actually wrong on the missing day. Confirmed live:
    real domains had a genuine 30+ day run of >=98% snapshots broken into a
    3-day "streak" purely by single-day gaps every 2-3 days, well before
    this tolerance was added."""
    rows = conn.execute(
        "SELECT snapshot_date, pass_rate FROM domain_health_snapshots WHERE domain_id=? ORDER BY snapshot_date DESC",
        (domain_id,),
    ).fetchall()
    if not rows:
        return 0
    most_recent_date = datetime.date.fromisoformat(rows[0]["snapshot_date"])
    earliest_qualifying_date = None
    prev_date = None
    for r in rows:
        d = datetime.date.fromisoformat(r["snapshot_date"])
        if prev_date is not None and (prev_date - d).days > 3:
            break
        if r["pass_rate"] is None or r["pass_rate"] < 0.98:
            break
        earliest_qualifying_date = d
        prev_date = d
    if earliest_qualifying_date is None:
        return 0
    return (most_recent_date - earliest_qualifying_date).days + 1


def _whats_working(conn, domain_id: int, still_open_categories: set, rate, total, now: datetime.datetime,
                    start_str: str = None, end_str: str = None) -> list:
    """The report's opening section: the things that are demonstrably going
    RIGHT for this domain, each stated as a fact plus what it buys them.

    This replaces an opening paragraph that told the reader their domain was
    "being looked after" and "in good hands". That was reassurance asserted
    rather than shown -- and, as the user put it, the rest of the email
    already makes them feel it, so saying it outright read as padding. The
    stakes this audience actually has (see the module docstring: a funder
    trusting their address, a donor not being scammed in their name, an
    impact story not landing in spam) are far better served by "here is
    what's protecting you right now" than by "don't worry".

    Every item is gated on real stored data AND on the matching problem not
    being open, so this section can never congratulate the domain on
    something a later section is simultaneously reporting as broken -- the
    same self-contradiction trap that _resolved_items/exclude_categories
    exists to prevent. Returns [] when nothing qualifies (a brand-new domain
    with no data yet), and the templates then omit the heading entirely.
    """
    working = []
    period_start = datetime.datetime.strptime(start_str, "%Y-%m-%d %H:%M:%S") if start_str else None

    # 1. Impersonation protection. The single most valuable thing this tool
    #    does for them, and the one with the most concrete stake.
    #
    #    Streak framing (added 2026-09-23, Jev findings Chapter 2 -- see the
    #    "Jev findings & improvements" artifact): a live audit of real
    #    report-to-report content found EVERY whats_working line repeating
    #    verbatim in 100% of domains across both real send cycles, scored
    #    ~2/2 boredom risk at 93-99% confidence by Jev, the most decisive
    #    result across two audit rounds. The report's own rules still want
    #    ongoing reassurance ("What the report must make them feel: safe"),
    #    so deleting the fact isn't right either -- referencing how LONG it's
    #    held true does both: shorter than the full explanation, and reads as
    #    a genuine track record rather than a repeated assertion. Streak
    #    length comes from policy_history's own observed_from for the
    #    CURRENT run, not a guess -- if that run started before this
    #    reporting period began, it was already true coming in, i.e. a real
    #    repeat, not new news.
    policy_run = current_policy_run(conn, domain_id)
    protection_broken = still_open_categories & {
        "dns_policy_weakened", "dns_missing", "dns_drift", "spf_missing", "dkim_missing",
    }
    if policy_run and policy_run["p"] and policy_run["p"] != "none" and not protection_broken:
        streak_months = None
        if period_start and policy_run["observed_from"]:
            started = datetime.datetime.utcfromtimestamp(policy_run["observed_from"])
            if started < period_start:
                # Measured as of THIS report's own period_end (`now`), not
                # wall-clock utcnow() -- utcnow() would silently give the
                # wrong answer when reconstructing a past report (e.g. for
                # this exact audit), since it always reflects today regardless
                # of which period is being rendered.
                streak_months = (now - started).days // 30
        # >=1 month, not >=2 -- this tool has only ~2 months of real history
        # total (launched 2026-07-27), so requiring 2 would almost never fire
        # yet on real data. Revisit upward once more history accumulates.
        if streak_months and streak_months >= 1:
            unit = "month" if streak_months == 1 else "months"
            working.append(
                f"The protection that stops anyone sending email pretending to be your organization has now "
                f"been working steadily for {streak_months} {unit} in a row."
            )
        else:
            working.append(
                "The protection that stops anyone sending email pretending to be your organization is switched on "
                "and working. If someone tried to email your donors using your name, mailbox providers would "
                "catch it rather than deliver it."
            )

    # 2. Their own mail being recognised as genuinely theirs. Deliberately
    #    framed as recognition/trust, not arrival -- the deliverability
    #    section further down already gives the arrival number, and repeating
    #    it here would just read as the same fact twice.
    #
    #    Same streak treatment as #1, but from domain_health_snapshots
    #    continuity (there's no single "run started" field for this the way
    #    policy_history has one) -- consecutive most-recent daily snapshots
    #    at >=98% pass, stopping at the first gap or lower day.
    auth_broken = still_open_categories & {
        "failure_investigation", "borrowed_sending_identity", "ptr_issue",
        # Reputation problems belong here too. On a live domain this claim
        # rendered two sections above "9 of the 31 emails you sent bounced,
        # roughly 29%". Technically about different mechanisms; to the reader,
        # a flat contradiction.
        "mailgun_reputation", "ses_reputation", "ses_reputation_watch", "ses_rejected",
    }
    if total and total >= 50 and rate is not None and rate >= 0.98 and not auth_broken:
        streak_days = _pass_rate_streak_days(conn, domain_id)
        # >=30 days, not >=60 -- same reasoning as the policy streak above:
        # this tool has only ~2 months of real snapshot history total.
        if streak_days >= 30:
            streak_months = streak_days // 30
            unit = "month" if streak_months == 1 else "months"
            working.append(
                f"Your own emails have been recognised as genuinely yours for {streak_months} {unit} running "
                f"now, so the messages you send to funders and supporters keep arriving looking trustworthy."
            )
        else:
            working.append(
                "Your own emails are being recognised as genuinely yours, so the messages you send to funders and "
                "supporters arrive looking trustworthy rather than suspicious."
            )

    # 3. Registration paid up -- deliberately NOT mentioned here anymore
    # (removed 2026-09-24, user's own instruction: "you dont have to tell
    # domain expiry every time in every report"). This used to show a
    # reassurance line in every report while a domain was comfortably far
    # from expiry -- exactly the kind of repeated-every-cycle content
    # Jev findings Chapter 2 already flagged (62% "needs_variation"). Rather
    # than tune the wording further, the user wanted it silent until it's
    # actually relevant: domain_expiring_soon (see _URGENT_STILL_OPEN_CATEGORIES
    # and _PROBLEM_STORY) already covers that, now gated at
    # domain_expiry_warn_days=60 (2 months, not 1 -- the user's own reasoning:
    # reports go out roughly monthly, so a 1-month warning risks the very
    # last warning before expiry landing on a missed/delayed cycle).

    # 4. Coverage expansion -- see _coverage_expansion_note.
    if start_str and end_str:
        note = _coverage_expansion_note(conn, domain_id, start_str, end_str)
        if note:
            working.append(note)

    return working


# Jev findings Chapter 2 (2026-09-23): of every repeated line audited, this
# exact headline scored the single most decisive result -- 75% "becomes
# filler" at 63% confidence, the only pattern that leaned toward "just
# drop/vary it" rather than "keep the fact, vary the words". There's no
# clean "streak" for a boolean all-clear the way there is for #1/#2 in
# _whats_working (nothing to measure a duration of), so this rotates
# through equivalent, equally accurate phrasings instead -- deterministic
# per reporting period (not random), so re-rendering the same period's
# preview twice shows the same line both times.
_ALL_CLEAR_PHRASES = [
    "Nothing on your domain needs your attention this time.",
    "Everything checked out fine on your domain this time. Nothing for you to do.",
    "Your domain looked healthy throughout, with no action needed from you this time.",
]


_COUNT_WORD = {1: "one", 2: "two", 3: "three"}


def _optional_jobs(conn, domain_id: int, start_str: str, end_str: str, newsletter_quality, tips) -> list:
    """The things further down the report that ask the reader to do something
    even when nothing is wrong: removing addresses from their own list, and
    newsletter tips. The all-clear headline names them instead of saying
    "nothing for you to do" above them (public sample report, 2026-11-13)."""
    jobs = []
    emails, chronic_count = _list_hygiene_addresses(conn, domain_id, start_str, end_str)
    n = len(emails) + chronic_count
    if n:
        jobs.append(f"clearing {n:,} address{'es' if n != 1 else ''} that no longer accept your mail off your list")
    if (newsletter_quality and newsletter_quality.get("tips")) or tips:
        jobs.append("some tips for your newsletter")
    return jobs


def _headline_verdict(conn, domain_id: int, still_open_categories: set, risk_warning, period_start=None,
                      optional_jobs=None):
    """One short, factual line orienting the reader before the detail: is
    there something here they need to know about, or not.

    Deliberately terse. This used to be a three-clause paragraph asserting
    the domain was "being looked after" / "in good hands" -- reassurance
    stated outright, which the user found read as padding on top of an email
    whose whole tone already conveys it. Everything worth saying about how
    safe they are is now shown as evidence in _whats_working() instead.
    Returns None where a sentence would add nothing at all: with a real
    non-urgent item still open, "WHAT WE'RE STILL WORKING ON" already states
    it accurately a few lines down, so a headline here can only either
    repeat that or (the bug this fixed) contradict it.

    Fixed 2026-09-24 (whole-report Jev checkpoint, jev/DECISIONS_LOG.md
    Chapter 29): this used to return an ALL_CLEAR_PHRASES rotation whenever
    `still_open_categories` was non-empty -- exactly backwards. Confirmed
    live on aikyamjobs.org: the report said "Nothing on your domain needs
    your attention this time" directly above a "WHAT WE'RE STILL WORKING ON"
    section naming a real open item. Jev's contradiction_check flagged this
    at 0.84 (of 1) and honesty_calibration at 81% overstates_beyond_the_evidence
    -- both dropped to well under half (0.45 / 25%) once this branch returns
    None instead. ALL_CLEAR_PHRASES now only fires when still_open_categories
    is genuinely empty, which is when it's actually true; see
    build_domain_report()'s "not resolved and not still_open" fallback box
    for how the true-empty case avoids saying the same thing twice."""
    if still_open_categories & _URGENT_STILL_OPEN_CATEGORIES or risk_warning:
        return "There's one thing on this update we want to flag for you, and it's explained below."
    if not still_open_categories:
        # Jev 2026-11-13: 63% clear_as_is, 69% accurately_calibrated, 68%
        # reads_like_a_person (vs. 47-71% boilerplate for two other shapes).
        if optional_jobs:
            n = len(optional_jobs)
            listed = optional_jobs[0] if n == 1 else ", ".join(optional_jobs[:-1]) + ", and " + optional_jobs[-1]
            return (f"Nothing urgent this time, just {_COUNT_WORD.get(n, n)} optional "
                    f"job{'s' if n != 1 else ''} further down: {listed}.")
        if period_start is not None:
            return _ALL_CLEAR_PHRASES[period_start.month % len(_ALL_CLEAR_PHRASES)]
        return _ALL_CLEAR_PHRASES[0]
    return None


def _report_period(row, now: datetime.datetime):
    """The period a report for this domain_report_settings row would cover
    right now -- shared by the real scheduler, the test-send route, and the
    in-tool preview, so "what you preview" and "what would actually send"
    are always computed the same way."""
    interval = (row["interval_days"] if row and row["interval_days"] else None) or DEFAULT_INTERVAL_DAYS
    if row and row["last_sent_at"]:
        period_start = datetime.datetime.strptime(row["last_sent_at"], "%Y-%m-%d %H:%M:%S")
    else:
        period_start = now - datetime.timedelta(days=interval)
    return period_start, now


def _is_due(row, now: datetime.datetime) -> bool:
    if not row["recipient_email"]:
        return False
    if not row["last_sent_at"]:
        return True
    interval = row["interval_days"] or DEFAULT_INTERVAL_DAYS
    last_sent = datetime.datetime.strptime(row["last_sent_at"], "%Y-%m-%d %H:%M:%S")
    return now - last_sent >= datetime.timedelta(days=interval)


def due_report_targets(conn, now: datetime.datetime):
    """What run_report_emails() would send right now, ignoring the two on/off
    switches: (standalone domain rows, [(group row, member rows)]). Shared with
    the dashboard's email-status panel (app/system_status.py) so "N reports are
    due" there can never disagree with what the scheduler actually sends."""
    # d.report_group_id IS NULL -- a grouped domain's own domain_report_settings
    # row is left in place but unused while grouped (see send_group_report_now
    # below), so ungrouping it later loses nothing.
    rows = conn.execute(
        """SELECT drs.*, d.name as domain_name FROM domain_report_settings drs
           JOIN domains d ON d.id = drs.domain_id WHERE drs.enabled=1 AND d.report_group_id IS NULL"""
    ).fetchall()
    due_rows = [row for row in rows if _is_due(row, now)]

    # Report groups -- same due-check logic (last_sent_at, interval_days) as the
    # standalone domains above, reused as-is since domain_report_groups has the
    # identical field shape. A group with no member domains is never due.
    due_groups = []
    for group in conn.execute("SELECT * FROM domain_report_groups WHERE enabled=1").fetchall():
        if not _is_due(group, now):
            continue
        member_rows = conn.execute(
            "SELECT id, name FROM domains WHERE report_group_id=? ORDER BY name", (group["id"],)
        ).fetchall()
        if member_rows:
            due_groups.append((group, member_rows))
    return due_rows, due_groups


def run_report_emails(conn, verbose: bool = True) -> None:
    """Self-throttling, same shape as every other _stale()-gated check in
    this codebase: one function, called only from the existing 6-hourly job
    (deliberately not the manual "Refresh now" button -- see web.py's
    run_checks() -- since sending mail to a third party is a different class
    of action than every other check there, which only reads/updates
    internal state), that decides per-domain whether it's due rather than
    needing its own scheduler job."""
    settings = ensure_default_settings(conn)
    if settings.get("dev_pause_scheduled_sends", "0") == "1":
        if verbose:
            print("[domain_report] dev_pause_scheduled_sends is on -- not sending "
                  "(run `python -m app.actions resume-sends` when active development is done)")
        return
    if settings.get("report_emails_enabled", "0") != "1":
        if verbose:
            print("[domain_report] report_emails_enabled is off in Settings -- not sending "
                  "(the 'send test now' button still works)")
        return

    sender_email = get_secret("REPORT_SENDER_EMAIL")
    sender_domain = get_secret("REPORT_SENDER_MAILGUN_DOMAIN")
    api_key = get_secret("MAILGUN_SEND_API_KEY")
    if not (sender_email and sender_domain and api_key):
        if verbose:
            print("[domain_report] missing REPORT_SENDER_EMAIL/REPORT_SENDER_MAILGUN_DOMAIN/MAILGUN_SEND_API_KEY -- skipping")
        return

    now = datetime.datetime.utcnow()
    due_rows, due_groups = due_report_targets(conn, now)

    for row in due_rows:
        period_start, period_end = _report_period(row, now)

        send_report_now(conn, row["domain_id"], row["domain_name"], row["recipient_email"],
                         row["recipient_label"], period_start, period_end,
                         sender_email, sender_domain, api_key, mark_sent=True, verbose=verbose,
                         cc_email=row["cc_email"])

    for group, member_rows in due_groups:
        period_start, period_end = _report_period(group, now)

        send_group_report_now(conn, group["id"], group["name"],
                               [(r["id"], r["name"]) for r in member_rows],
                               group["recipient_email"], group["recipient_label"], period_start, period_end,
                               sender_email, sender_domain, api_key, mark_sent=True, verbose=verbose,
                               cc_email=group["cc_email"])


# Fixed hex palette for every chart embedded in the emailed HTML report --
# charts.py's default currentColor/var(--x) theming relies on the dashboard's
# live stylesheet, which isn't available in an emailed HTML file, so every
# email chart call passes this instead via charts.py's colors= param. Kept
# here (not in charts.py, which stays palette-agnostic) since it's a brand
# decision, not a chart-drawing one -- values match app/static/style.css's
# :root tokens exactly, so the emailed report reads as the same organization
# as the dashboard/client_report.html.
_EMAIL_CHART_COLORS = {
    "ink": "#1F2421", "ok": "#1A7F37", "warn": "#9A6400", "bad": "#C0392B",
    "accent": "#7358B3", "muted": "#7A746B",
}


def chart_data(conn, domain_id: int, period_start: datetime.datetime, period_end: datetime.datetime) -> dict:
    """The RAW numbers behind every chart in the client-facing reports --
    disposition totals, and the 3 real daily series (spam/bounce/pass-rate)
    -- with no rendering baked in. Shared by _email_charts() (renders SVG via
    charts.py) and app.pdf_report (renders Typst-native shapes) so both
    surfaces query the database exactly once and can never disagree about
    the same underlying number. Public (no leading underscore) since
    app.pdf_report is a different module that needs this directly.

    Returns {"disp_none": int, "disp_quarantine": int, "disp_reject": int,
    "spam_series": [(date, rate|None), ...], "bounce_points": [(date, num,
    den), ...], "bounce_warn_threshold": float, "pass_rate_series": [(date,
    total, passed, rate), ...], "newsletter_engagement_series": [(date,
    open_rate, click_rate), ...]}."""
    from app import analysis
    from app.campaign_score import MIN_VOLUME_FOR_RATES

    start_epoch = int(period_start.timestamp())
    end_epoch = int(period_end.timestamp())
    providers = analysis.provider_breakdown(conn, domain_id, start_epoch, end_epoch)
    mailgun_series = analysis.mailgun_daily_series(conn, domain_id, days=60)
    settings = ensure_default_settings(conn)

    # Per-send, not per-day (sends aren't daily) -- the last 20 real
    # campaigns with enough delivered volume to trust a rate (same floor
    # campaign_score.py's own pillars use), oldest first to match every
    # other trend series' left-to-right chronological convention.
    # recent_campaigns() itself returns most-recent-first.
    newsletter_campaigns = analysis.recent_campaigns(conn, domain_id, limit=20)
    newsletter_qualifying = [
        c for c in reversed(newsletter_campaigns)
        if c["send_day"] and c["delivered"] and c["delivered"] >= MIN_VOLUME_FOR_RATES
    ]

    return {
        "disp_none": sum(p["disp_none"] for p in providers),
        "disp_quarantine": sum(p["disp_quarantine"] for p in providers),
        "disp_reject": sum(p["disp_reject"] for p in providers),
        "spam_series": analysis.postmaster_daily_series(conn, domain_id, days=60, end=period_end.date()),
        # Daily points only on days with enough mail to mean something. A day
        # with 1-10 messages (a few spoof attempts, a forward) all failing
        # plotted as "0% delivered" between real send days, a 100/0/100/0
        # zigzag on theigniteindia.com's client PDF -- when those failures
        # were protection working, not mail lost. Same floor as the per-send
        # newsletter series above.
        "bounce_points": [(r["day"], r["bounce_num"], r["bounce_den"]) for r in mailgun_series
                          if r["bounce_den"] >= MIN_VOLUME_FOR_RATES],
        "bounce_warn_threshold": float(settings["mailgun_bounce_rate_warn"]),
        "pass_rate_series": [(d, total, passed, rate if total >= MIN_VOLUME_FOR_RATES else None)
                             for d, total, passed, rate in analysis.daily_pass_series(conn, domain_id, days=60)],
        "newsletter_engagement_series": [
            (c["send_day"], c["unique_open_rate"], c["unique_click_rate"]) for c in newsletter_qualifying
        ],
    }


def _email_charts(conn, domain_id: int, period_start: datetime.datetime, period_end: datetime.datetime) -> dict:
    """Every chart SVG the email report needs, built with the fixed
    _EMAIL_CHART_COLORS palette instead of charts.py's dashboard-only
    currentColor/var() theming. Each key is None when there isn't enough
    real data to show anything -- same None-means-omit convention every
    other _xxx() helper in this file already uses, so the template's
    existing {% if %} gating pattern just works. Called from _build_context()
    so send_report_now() and preview_domain_report() always agree."""
    from app import charts

    data = chart_data(conn, domain_id, period_start, period_end)
    disp_none, disp_quarantine, disp_reject = data["disp_none"], data["disp_quarantine"], data["disp_reject"]

    if disp_none + disp_quarantine + disp_reject > 0:
        pass_rate_donut_svg = charts.disposition_donut_chart(
            disp_none, disp_quarantine, disp_reject, width=110, height=110, colors=_EMAIL_CHART_COLORS)
        # 40x40 triggers disposition_donut_chart's compact mode (no center
        # text -- a fixed 64x64 version used to try to fit "100%" + "delivered"
        # inside the donut hole and visually collided with the ring stroke,
        # a real UI bug found after shipping). The KPI tile shows the
        # percentage as separate HTML text next to this ring instead, sized
        # to match KPI Tile 2's number exactly.
        pass_rate_donut_svg_small = charts.disposition_donut_chart(
            disp_none, disp_quarantine, disp_reject, width=40, height=40, colors=_EMAIL_CHART_COLORS)
    else:
        pass_rate_donut_svg = None
        pass_rate_donut_svg_small = None

    spam_series = data["spam_series"]
    if any(rate is not None for _, rate in spam_series):
        spam_rate_chart_svg = charts.spam_rate_sparkline(
            spam_series, width=520, height=120, colors=_EMAIL_CHART_COLORS)
    else:
        spam_rate_chart_svg = None

    # Bounce rate, not complaint rate -- complaint volume is thin enough
    # portfolio-wide that a real chart would mostly be an uninteresting flat
    # line; bounce rate is the one _list_hygiene() already narrates counts
    # for without ever showing the rate those counts sit inside, so this
    # chart is genuinely new information, not a restatement.
    bounce_points = data["bounce_points"]
    if any(den for _, _, den in bounce_points):
        bounce_rate_chart_svg = charts.metric_trend_chart(
            bounce_points, thresholds=[(data["bounce_warn_threshold"], "warn", _EMAIL_CHART_COLORS["bad"])],
            width=520, height=150, colors=_EMAIL_CHART_COLORS)
    else:
        bounce_rate_chart_svg = None

    pass_rate_series = data["pass_rate_series"]
    if len(pass_rate_series) >= 2 and any(p[3] is not None for p in pass_rate_series):
        pass_rate_trend_svg = charts.pass_rate_sparkline(
            pass_rate_series, width=520, height=120, colors=_EMAIL_CHART_COLORS)
    else:
        pass_rate_trend_svg = None

    return {
        "pass_rate_donut_svg": pass_rate_donut_svg,
        "pass_rate_donut_svg_small": pass_rate_donut_svg_small,
        "spam_rate_chart_svg": spam_rate_chart_svg,
        "bounce_rate_chart_svg": bounce_rate_chart_svg,
        "pass_rate_trend_svg": pass_rate_trend_svg,
    }


def _teaser_hook(domain_name: str, resolved: list, still_open: list, health_score_value) -> str:
    """A short, concrete, real-data-anchored opening sentence for the teaser
    email (Chapter 34, jev/DECISIONS_LOG.md) -- re-derived from the exact
    same real numbers already validated for the PDF/email report (this
    period's resolved/still-open counts, the health score), never invented.

    Jev-tested across 13 candidates (the log has the full progression):
    generic reassurance language with no concrete numbers scored
    natural_voice=reads_like_generated_boilerplate every time
    (emotional_resonance 0.7-1.8/4); anchoring on real counts plus one
    sentence naming *why* it matters (protecting the reader's relationship
    with their own donors/supporters, not just a technical checkbox) was
    what crossed to reads_like_a_person. The winning shape also needed an
    UNAMBIGUOUS, explicit mention that a PDF is actually attached -- an
    earlier draft that only said "explained in full inside" tested fine but
    left it genuinely unclear whether "inside" meant the email or an
    attachment, which the user's own requirement ruled out. Making that
    mention feel personal ("we made you a proper PDF") rather than
    transactional ("the report is attached") was what kept natural_voice
    high even with the explicit mention included -- usefulness 3.1/4, the
    best of every candidate tested."""
    parts = []
    if health_score_value is not None:
        parts.append(f"Your {domain_name} email health is at {health_score_value} out of 100 this period")
    else:
        parts.append(f"Here's how {domain_name}'s emails have been doing this period")
    resolved_n, still_open_n = len(resolved or []), len(still_open or [])
    if resolved_n and still_open_n:
        parts.append(f"with {resolved_n} issue{'s' if resolved_n != 1 else ''} resolved and "
                      f"{still_open_n} thing{'s' if still_open_n != 1 else ''} worth your attention")
    elif resolved_n:
        parts.append(f"with {resolved_n} issue{'s' if resolved_n != 1 else ''} resolved")
    elif still_open_n:
        parts.append(f"with {still_open_n} thing{'s' if still_open_n != 1 else ''} worth your attention")
    return ", ".join(parts) + "."


def _group_teaser_hook(member_summaries: list) -> str:
    """Same real-data-anchored idea as _teaser_hook(), for a report group
    (jev workflow Ch.47) -- real totals across every member domain, never
    a blended/averaged number (there's no meaningful single "health score"
    across genuinely different domains). `member_summaries`: [(domain_name,
    resolved_count, still_open_count), ...].

    Jev-tested the exact shipped string: `natural_voice` 30% reads_like_a_person
    / `honesty_calibration` 95% accurate on the real aikyamjobs.org+
    ats.aikyamjobs.org case (0 resolved, 2 still open combined) -- a real,
    modest ceiling for this genuinely new sentence shape (summarizing ACROSS
    domains is a harder sentence to write naturally than about one),
    documented honestly rather than chased further. A good candidate for
    its own future round."""
    n = len(member_summaries)
    resolved_total = sum(r for _, r, _ in member_summaries)
    still_open_total = sum(s for _, _, s in member_summaries)
    opener = f"We looked after your {n} domain{'s' if n != 1 else ''} this period"
    if resolved_total and still_open_total:
        body = (f"and resolved {resolved_total} issue{'s' if resolved_total != 1 else ''}, with "
                f"{still_open_total} thing{'s' if still_open_total != 1 else ''} worth your attention")
    elif resolved_total:
        body = f"and resolved {resolved_total} issue{'s' if resolved_total != 1 else ''}"
    elif still_open_total:
        body = f"and found {still_open_total} thing{'s' if still_open_total != 1 else ''} worth your attention"
    else:
        body = None
    if body:
        return f"{opener} {body}. The full breakdown for each one is inside."
    return f"{opener}. Nothing urgent came up, and the full details for each one are inside."


def _pdf_intro_line(pdf_intro_shown: bool) -> str:
    """The sentence introducing the PDF attachment, in the teaser email.
    Chapter 35 (jev/DECISIONS_LOG.md) found and fixed a real repetition-
    dishonesty bug: the original single version ("This time we made you a
    proper PDF instead of just an email...") would repeat that "this time"
    novelty claim every month forever, which stops being true after the
    first real send. Real Jev testing on the repeat case found something
    more fundamental than a wording fix could solve: even a well-worded
    single repeat sentence, and even a version EXPLICITLY framed as one of
    several deterministic monthly-rotating variants (matching this file's
    own _ALL_CLEAR_PHRASES technique), still scored repetition_risk as
    reads_as_boilerplate and natural_voice as reads_like_generated_
    boilerplate -- real evidence answering a previously-open question
    (jev/USE_CASES.md use case #35: does phrase rotation actually reduce
    repetition_risk, or do variants still read as interchangeable to Jev?).
    For a deliberately short, consistent teaser email, apparently not.
    Rather than force further rotation that testing shows doesn't work,
    this ships the one real, honest fix (no false novelty claim) and
    accepts the residual boilerplate read as an inherent property of a
    short recurring transactional email, not a wording defect -- the same
    "don't force a fix that doesn't work" discipline as Round 2 of the
    Chapter 20-22 rebuild.

    Both lines used "--" until 2026-11-13: a dash-to-colon swap had regressed
    natural_voice (Chapter 17's lesson), so they waited for a full-sentence
    rewrite. The rewrite below moved reads_like_a_person from 16% to 85%
    (first-time line) and 14% to 44% (repeat line)."""
    if not pdf_intro_shown:
        return ("This time we made you a proper PDF instead of just an email. It's attached to this message, "
                 "with real charts, plain language, and the full story of what happened and what we did about it.")
    return ("Your full report is attached as a PDF, same as always, with real charts, plain language, and "
            "everything that happened and what we did about it.")


def _build_context(conn, domain_id: int, domain_name: str, recipient_label: str,
                    period_start: datetime.datetime, period_end: datetime.datetime) -> dict:
    """The full template context for one report -- shared by send_report_now()
    and preview_domain_report(), so a preview is guaranteed to show exactly
    what a real send would render, including the current branding settings."""
    settings = ensure_default_settings(conn)
    sections = build_domain_report(conn, domain_id, domain_name, period_start, period_end)
    charts_ctx = _email_charts(conn, domain_id, period_start, period_end)
    teaser_hook = _teaser_hook(domain_name, sections.get("resolved"), sections.get("still_open"),
                                sections.get("health_score_value"))
    pdf_intro_row = conn.execute(
        "SELECT pdf_intro_shown FROM domain_report_settings WHERE domain_id=?", (domain_id,)
    ).fetchone()
    pdf_intro = _pdf_intro_line(bool(pdf_intro_row and pdf_intro_row["pdf_intro_shown"]))
    return {
        "domain_name": domain_name,
        "recipient_label": recipient_label or domain_name,
        "pdf_intro": pdf_intro,
        "period_start": period_start.date().isoformat(),
        "period_end": period_end.date().isoformat(),
        "period_label": period_label(period_start, period_end),
        "signoff_name": settings["report_signoff_name"],
        "teaser_hook": teaser_hook,
        **sections,
        **charts_ctx,
    }


def preview_domain_report(conn, domain_id: int, domain_name: str):
    """Read-only: renders the plain-text version of the report that would go
    out right now for this domain (same period logic a real/test send would
    use), without sending anything or touching last_sent_at. Returns
    (subject, text, context) -- context is reused by the "view as HTML" route."""
    from app.web import templates  # local import: avoids a circular import at module load time

    settings = ensure_default_settings(conn)
    row = get_report_settings(conn, domain_id)
    period_start, period_end = _report_period(row, datetime.datetime.utcnow())
    recipient_label = row["recipient_label"] if row else None
    context = _build_context(conn, domain_id, domain_name, recipient_label, period_start, period_end)
    subject = settings["report_subject_template"].replace("{domain}", domain_name)
    text = templates.env.get_template("email_report.txt").render(**context)
    return subject, text, context


def _build_group_context(conn, group_id: int, group_name: str, recipient_label: str, member_domains: list,
                          period_start: datetime.datetime, period_end: datetime.datetime) -> dict:
    """The full teaser-email context for a report group (jev workflow
    Ch.47) -- shared by preview_group_report() and send_group_report_now(),
    same reasoning as _build_context() being shared by the single-domain
    preview/send pair. member_domains: [(domain_id, domain_name), ...]."""
    settings = ensure_default_settings(conn)
    member_contexts = [
        _build_context(conn, did, dname, recipient_label, period_start, period_end)
        for did, dname in member_domains
    ]
    member_summaries = [
        (c["domain_name"], len(c.get("resolved") or []), len(c.get("still_open") or []))
        for c in member_contexts
    ]
    pdf_intro_row = conn.execute(
        "SELECT pdf_intro_shown FROM domain_report_groups WHERE id=?", (group_id,)
    ).fetchone()
    return {
        "domain_name": group_name,
        "recipient_label": recipient_label or group_name,
        "pdf_intro": _pdf_intro_line(bool(pdf_intro_row and pdf_intro_row["pdf_intro_shown"])),
        "period_start": period_start.date().isoformat(),
        "period_end": period_end.date().isoformat(),
        "period_label": period_label(period_start, period_end),
        "signoff_name": settings["report_signoff_name"],
        "teaser_hook": _group_teaser_hook(member_summaries),
    }


def preview_group_report(conn, group_id: int, group_name: str, member_domains: list):
    """Same as preview_domain_report(), for a report group -- read-only, no
    send, no last_sent_at touched. member_domains: [(domain_id,
    domain_name), ...]."""
    from app.web import templates  # local import: avoids a circular import at module load time

    settings = ensure_default_settings(conn)
    row = conn.execute("SELECT * FROM domain_report_groups WHERE id=?", (group_id,)).fetchone()
    period_start, period_end = _report_period(row, datetime.datetime.utcnow())
    recipient_label = row["recipient_label"] if row else None
    context = _build_group_context(conn, group_id, group_name, recipient_label, member_domains,
                                    period_start, period_end)
    subject = settings["report_subject_template"].replace("{domain}", group_name)
    text = templates.env.get_template("email_report.txt").render(**context)
    return subject, text, context


def send_report_now(conn, domain_id: int, domain_name: str, recipient_email: str, recipient_label: str,
                     period_start: datetime.datetime, period_end: datetime.datetime,
                     sender_email: str, sender_domain: str, api_key: str,
                     mark_sent: bool, verbose: bool = True, cc_email: str = None):
    """Builds, renders, and sends one report -- shared by the background
    scheduler (run_report_emails, mark_sent=True) and the "send test now"
    button (mark_sent=False, so a test never disturbs the real schedule).
    Returns (status, error) where status is 'sent' | 'failed' | 'skipped_no_data'
    -- callers must not treat "no error" as "an email actually went out",
    since a skip is also error-free."""
    from app.web import templates  # local import: avoids a circular import at module load time

    has_reports = conn.execute(
        "SELECT 1 FROM reports WHERE domain_id=? AND date_end BETWEEN ? AND ? LIMIT 1",
        (domain_id, int(period_start.timestamp()), int(period_end.timestamp())),
    ).fetchone()
    if not has_reports:
        _log_send(conn, domain_id, period_start, period_end, recipient_email, "skipped_no_data", None)
        if verbose:
            print(f"[domain_report] {domain_name}: no data in this period, skipping")
        return "skipped_no_data", None

    settings = ensure_default_settings(conn)
    sender_name = settings["report_sender_name"]
    from_header = f"{sender_name} <{sender_email}>" if sender_name else sender_email
    reply_to = settings.get("report_reply_to") or None
    subject = settings["report_subject_template"].replace("{domain}", domain_name)
    try:
        context = _build_context(conn, domain_id, domain_name, recipient_label, period_start, period_end)
        html = templates.env.get_template("email_report.html").render(**context)
        text = templates.env.get_template("email_report.txt").render(**context)

        from app.pdf_report import render_domain_report_pdf
        pdf_bytes = render_domain_report_pdf(conn, domain_id, domain_name, recipient_label, period_start, period_end)
    except Exception as e:
        return _build_failed(conn, lambda status, err: _log_send(conn, domain_id, period_start, period_end,
                                                                  recipient_email, status, err), domain_name, e, verbose)
    attachment = (f"{domain_name}-email-report.pdf", pdf_bytes, "application/pdf")

    message_id, err = send_message(sender_domain, api_key, from_header, recipient_email, subject, text, html,
                                    cc_addr=cc_email, reply_to=reply_to, attachment=attachment)
    status = "failed" if err else "sent"
    _log_send(conn, domain_id, period_start, period_end, recipient_email, status, err)
    if err:
        if verbose:
            print(f"[domain_report] {domain_name}: send failed -- {err}")
        return "failed", err

    if mark_sent:
        conn.execute(
            "UPDATE domain_report_settings SET last_sent_at=datetime('now'), pdf_intro_shown=1 "
            "WHERE domain_id=?", (domain_id,)
        )
        conn.commit()
    if verbose:
        print(f"[domain_report] {domain_name}: sent to {recipient_email}")
    return "sent", None


def _build_failed(conn, log, label, exc, verbose):
    """A report that can't even be BUILT (PDF/template error) is recorded as a
    failed send and returned, never raised. Raising used to abort the whole
    scheduled run with nothing recorded anywhere: a Typst bug in the
    aikyamjobs group report failed 36 runs in a row (2026-11-04 to 11-10)
    visible only as tracebacks in the error log, and any due target after it
    in the loop never got its turn either."""
    import traceback
    traceback.print_exc()
    first_line = (str(exc).strip().splitlines() or [type(exc).__name__])[0]
    err = f"Could not build the report: {type(exc).__name__}: {first_line}"[:500]
    log("failed", err)
    if verbose:
        print(f"[domain_report] {label}: {err}")
    return "failed", err


def _log_send(conn, domain_id, period_start, period_end, recipient_email, status, error_message):
    conn.execute(
        """INSERT INTO report_sends (domain_id, period_start, period_end, recipient_email, status, error_message)
           VALUES (?,?,?,?,?,?)""",
        (domain_id, period_start.isoformat(), period_end.isoformat(), recipient_email, status, error_message),
    )
    conn.commit()


def _log_group_send(conn, group_id, period_start, period_end, recipient_email, status, error_message):
    conn.execute(
        """INSERT INTO group_report_sends (group_id, period_start, period_end, recipient_email, status, error_message)
           VALUES (?,?,?,?,?,?)""",
        (group_id, period_start.isoformat(), period_end.isoformat(), recipient_email, status, error_message),
    )
    conn.commit()


def send_group_report_now(conn, group_id: int, group_name: str, member_domains: list, recipient_email: str,
                           recipient_label: str, period_start: datetime.datetime, period_end: datetime.datetime,
                           sender_email: str, sender_domain: str, api_key: str,
                           mark_sent: bool, verbose: bool = True, cc_email: str = None):
    """Same shape as send_report_now(), for a report group (jev workflow
    Ch.47) -- one combined PDF + one teaser email covering every member
    domain, instead of one per domain. `member_domains`: [(domain_id,
    domain_name), ...]. Returns (status, error) with the same meaning as
    send_report_now()."""
    from app.web import templates  # local import: avoids a circular import at module load time

    has_reports = any(
        conn.execute(
            "SELECT 1 FROM reports WHERE domain_id=? AND date_end BETWEEN ? AND ? LIMIT 1",
            (did, int(period_start.timestamp()), int(period_end.timestamp())),
        ).fetchone()
        for did, _ in member_domains
    )
    if not has_reports:
        _log_group_send(conn, group_id, period_start, period_end, recipient_email, "skipped_no_data", None)
        if verbose:
            print(f"[domain_report] {group_name} (group): no data in this period, skipping")
        return "skipped_no_data", None

    settings = ensure_default_settings(conn)
    sender_name = settings["report_sender_name"]
    from_header = f"{sender_name} <{sender_email}>" if sender_name else sender_email
    reply_to = settings.get("report_reply_to") or None
    subject = settings["report_subject_template"].replace("{domain}", group_name)

    try:
        group_context = _build_group_context(conn, group_id, group_name, recipient_label, member_domains,
                                              period_start, period_end)
        html = templates.env.get_template("email_report.html").render(**group_context)
        text = templates.env.get_template("email_report.txt").render(**group_context)

        from app.pdf_report import render_group_report_pdf
        pdf_bytes = render_group_report_pdf(conn, [did for did, _ in member_domains], group_name,
                                             recipient_label, period_start, period_end)
    except Exception as e:
        return _build_failed(conn, lambda status, err: _log_group_send(conn, group_id, period_start, period_end,
                                                                        recipient_email, status, err),
                             f"{group_name} (group)", e, verbose)
    attachment = (f"{group_name}-email-report.pdf", pdf_bytes, "application/pdf")

    message_id, err = send_message(sender_domain, api_key, from_header, recipient_email, subject, text, html,
                                    cc_addr=cc_email, reply_to=reply_to, attachment=attachment)
    status = "failed" if err else "sent"
    _log_group_send(conn, group_id, period_start, period_end, recipient_email, status, err)
    if err:
        if verbose:
            print(f"[domain_report] {group_name} (group): send failed -- {err}")
        return "failed", err

    if mark_sent:
        conn.execute(
            "UPDATE domain_report_groups SET last_sent_at=datetime('now'), pdf_intro_shown=1 WHERE id=?",
            (group_id,),
        )
        conn.commit()
    if verbose:
        print(f"[domain_report] {group_name} (group): sent to {recipient_email}")
    return "sent", None


def main() -> None:
    parser = argparse.ArgumentParser(description="Send due plain-language domain report emails")
    parser.parse_args()
    conn = get_connection()
    init_db(conn)
    run_report_emails(conn)


if __name__ == "__main__":
    main()
