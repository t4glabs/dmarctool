"""
Sign-up forms used to flood other people's inboxes ("subscription bombing":
someone enters a victim's address into as many sign-up forms as they can
find, so the victim drowns in confirmation emails).

Found 2026-11-26: the same 4 people (3 Gmail, 1 Yahoo) were sent "Confirm
your subscription" by 8 of the Ghost sites we send for within the same few
minutes, five times between 21 and 23 Nov (and on 13 Nov before that), and
Gmail and Yahoo refused most of it because those inboxes were "receiving
mail at a rate that prevents additional messages". Dil Se (dilse-india.org,
sending through aikyamsolve.org) also sent 131 "Complete your sign up"
emails to 102 addresses in those three days. Nothing in Vigil noticed: each
site's own numbers were small, and the refusals are per-recipient deferrals,
which mailgun_deferrals rightly never raises on their own.

Sign-up confirmations are captured from the event pass app.mailgun_campaigns
already makes (no extra API calls) into mailgun_signup_mail, the address
kept only as a hash. A person counts as flooded when either
  * sign-up emails from MIN_SITES_IN_BURST or more of our sites reached them
    within BURST_MINUTES of each other, or
  * their provider refused one of our sign-up emails because their inbox was
    receiving mail too fast.
A Mailgun domain whose sign-up mail reached MIN_FLOODED_PEOPLE such people
within LOOKBACK_DAYS raises signup_form_abuse; it clears on its own once
that many days pass without it.
"""

import collections
import datetime
import hashlib
import re

from app.analysis import upsert_system_action
from app.mailgun_deferrals import _fmt_day, classify_deferral
from app.public_suffix import registrable_domain

# Ghost's "🙌 Complete your sign up to X!" and "📫 Confirm your subscription
# to X", plus the usual double opt-in wording other site software uses.
# Sign-in links and codes are deliberately left out: those go to people who
# already have an account.
SIGNUP_SUBJECT_RE = re.compile(
    r"\b(complete your sign[ -]?up|confirm (your )?(subscription|sign[ -]?up|email address)|verify your email)\b",
    re.I,
)

BURST_MINUTES = 30
MIN_SITES_IN_BURST = 3
# One refused or clustered address could be a coincidence (a busy inbox, a
# person who really did join three sites in an evening); two is a pattern.
MIN_FLOODED_PEOPLE = 2
LOOKBACK_DAYS = 14
RETENTION_DAYS = 30


def is_signup_subject(subject):
    return bool(subject and SIGNUP_SUBJECT_RE.search(subject))


def recipient_hash(recipient):
    return hashlib.sha256((recipient or "").strip().lower().encode()).hexdigest()[:16]


def is_flood_refusal(reason, enhanced_code=None, mx_host=None):
    return classify_deferral(reason, enhanced_code, mx_host) == "recipient_busy"


def from_site(from_address):
    """The site a sign-up email speaks for: its From address's registered
    domain, not the Mailgun domain (Dil Se's mail goes out through
    aikyamsolve.org)."""
    return registrable_domain(from_address.rpartition("@")[2] or from_address)


def site_of(row):
    """from_site() as shown in a list of sites, with the Mailgun domain added
    when the two differ: the From domain alone can be a placeholder
    (Parivartan's noreply@mywebsite.com)."""
    site = from_site(row["from_address"])
    return site if site == registrable_domain(row["mailgun_domain"]) else f"{site} (via {row['mailgun_domain']})"


def _iso(ts):
    return datetime.datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def record_signups(conn, domain_id, mailgun_domain, records):
    """Upserts sign-up records built by mailgun_campaigns.fetch_campaigns.
    Like record_deferrals, a later scan may see fewer of a message's events
    than an earlier one, so flags only ever turn on and sent_at only moves
    earlier."""
    for r in records:
        conn.execute(
            """INSERT INTO mailgun_signup_mail
               (domain_id, mailgun_domain, message_id, recipient_hash, from_address, subject, sent_at,
                delivered, flood_refused)
               VALUES (?,?,?,?,?,?,?,?,?)
               ON CONFLICT(mailgun_domain, message_id, recipient_hash) DO UPDATE SET
                 domain_id=excluded.domain_id,
                 sent_at=MIN(sent_at, excluded.sent_at),
                 delivered=MAX(delivered, excluded.delivered),
                 flood_refused=MAX(flood_refused, excluded.flood_refused)""",
            (domain_id, mailgun_domain, r["message_id"] or "", recipient_hash(r["recipient"]), r["from_address"],
             r["subject"], _iso(r["sent_ts"]), int(r["delivered"]), int(r["flood_refused"])),
        )


def flooded_signups(conn, since):
    """[(row, burst_sites)] for every sign-up email since `since` that went to
    a flooded person: burst_sites is the set of sites whose sign-up mail
    reached the same person within BURST_MINUTES of this one (empty when only
    the provider's refusal flagged it)."""
    rows = conn.execute(
        "SELECT * FROM mailgun_signup_mail WHERE sent_at >= ? ORDER BY recipient_hash, sent_at", (since,)
    ).fetchall()
    by_person = collections.defaultdict(list)
    for r in rows:
        by_person[r["recipient_hash"]].append(r)
    window = datetime.timedelta(minutes=BURST_MINUTES)
    out = []
    for msgs in by_person.values():
        times = [datetime.datetime.strptime(m["sent_at"], "%Y-%m-%d %H:%M:%S") for m in msgs]
        for i, m in enumerate(msgs):
            near = {site_of(n) for j, n in enumerate(msgs) if abs(times[j] - times[i]) <= window}
            burst = near if len(near) >= MIN_SITES_IN_BURST else set()
            if burst or m["flood_refused"]:
                out.append((m, burst))
    return out


def _site_list(sites):
    sites = sorted(sites)
    if len(sites) <= 6:
        return ", ".join(sites)
    return ", ".join(sites[:5]) + f" and {len(sites) - 5} more"


def _days_phrase(days):
    """"21, 22 and 23 Nov" (one month), else "30 Nov and 1 Dec"."""
    dates = [datetime.date.fromisoformat(d) for d in sorted(days)]
    if len({(d.year, d.month) for d in dates}) == 1:
        nums = [str(d.day) for d in dates]
        joined = nums[0] if len(nums) == 1 else ", ".join(nums[:-1]) + " and " + nums[-1]
        return f"{joined} {dates[0].strftime('%b')}"
    labels = [_fmt_day(d.isoformat()) for d in dates]
    return ", ".join(labels[:-1]) + " and " + labels[-1]


def update_signup_abuse_items(conn, matches, lookback_days=LOOKBACK_DAYS):
    """Raises or clears signup_form_abuse for every matched Mailgun domain
    ({mailgun_domain: (domain_id, domain_name)}), from every domain's stored
    sign-up mail at once, since the cross-site pattern only shows up there."""
    now = datetime.datetime.utcnow()
    conn.execute("DELETE FROM mailgun_signup_mail WHERE sent_at < ?",
                 ((now - datetime.timedelta(days=RETENTION_DAYS)).strftime("%Y-%m-%d %H:%M:%S"),))
    since = (now - datetime.timedelta(days=lookback_days)).strftime("%Y-%m-%d %H:%M:%S")
    by_mailgun = collections.defaultdict(list)
    for m, burst in flooded_signups(conn, since):
        by_mailgun[m["mailgun_domain"]].append((m, burst))

    for mailgun_domain, (domain_id, domain_name) in matches.items():
        mine = by_mailgun.get(mailgun_domain, [])
        people = {m["recipient_hash"] for m, _ in mine}
        if len(people) < MIN_FLOODED_PEOPLE:
            conn.execute(
                """UPDATE action_items SET status='dismissed', resolved_at=datetime('now')
                   WHERE category='signup_form_abuse' AND ref_key=? AND status='open'""",
                (mailgun_domain,),
            )
            continue

        other_sites = set().union(*(b for _, b in mine)) - {site_of(m) for m, _ in mine}
        burst_people = {m["recipient_hash"] for m, b in mine if b}
        refused = sum(1 for m, _ in mine if m["flood_refused"])
        days = {m["sent_at"][:10] for m, _ in mine}
        own = registrable_domain(domain_name)
        sent_as = sorted({from_site(m["from_address"]) for m, _ in mine} - {own})
        whose = f"{_site_list(sent_as)}'s" if sent_as else "this site's"

        # Wording Jev-tested 2026-11-26: naming it as fact ("This is
        # subscription bombing ... wears down its sending reputation") read as
        # overstated (28% calibrated); "matches the pattern", plus saying who
        # did it can't be seen, 65%.
        if burst_people:
            text = (f"{len(burst_people)} people got {whose} sign-up email within {BURST_MINUTES} minutes of "
                    f"sign-up emails from {len(other_sites)} other sites we send for ({_site_list(other_sites)}).")
            refused_only = len(people) - len(burst_people)
            if refused and refused_only:
                text += (f" Their providers, and those of {refused_only} other people, refused {refused} of these "
                         f"as \"receiving mail too fast\".")
            elif refused:
                text += f" Their providers refused {refused} of these as \"receiving mail too fast\"."
        else:
            text = (f"The providers of {len(people)} people refused {refused} of {whose} sign-up emails as "
                    f"\"receiving mail too fast\".")
        detail = (
            f"On {_days_phrase(days)}, {text[0].lower()}{text[1:]} That matches the pattern of subscription "
            f"bombing: someone entering a person's address into many sign-up forms to flood their inbox. Who is "
            f"doing it can't be seen from here. If it was someone testing the forms, dismiss this."
        )
        upsert_system_action(
            conn, domain_id, "signup_form_abuse", mailgun_domain,
            f"{domain_name}: sign-up form likely used to flood other people's inboxes"
            + (f" (sent as {_site_list(sent_as)})" if sent_as else "")
            + f": {len(people)} people",
            detail,
        )
