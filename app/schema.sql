-- DMARCTool schema
-- Phase 1 (ingestion) populates: domains, reports, report_records, record_auth_results.
-- policy_history / known_senders / action_items / dns_checks / settings are used by later phases
-- but declared now so the full data model is reviewable up front and no migration is needed later.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS domains (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    notes       TEXT,
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    pinned      INTEGER NOT NULL DEFAULT 0  -- kept to the top of the Overview grid, ahead of scrolling
);

CREATE TABLE IF NOT EXISTS reports (
    id            INTEGER PRIMARY KEY,
    domain_id     INTEGER NOT NULL REFERENCES domains(id),
    org_name      TEXT,
    email         TEXT,
    report_id     TEXT,
    date_begin    INTEGER NOT NULL,
    date_end      INTEGER NOT NULL,
    policy_domain TEXT,
    policy_adkim  TEXT,
    policy_aspf   TEXT,
    policy_p      TEXT,
    policy_sp     TEXT,
    policy_pct    INTEGER,
    policy_fo     TEXT,
    source_file   TEXT,
    ingested_at   TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(domain_id, org_name, report_id)
);

CREATE INDEX IF NOT EXISTS idx_reports_domain ON reports(domain_id);
CREATE INDEX IF NOT EXISTS idx_reports_daterange ON reports(domain_id, date_begin, date_end);

CREATE TABLE IF NOT EXISTS report_records (
    id            INTEGER PRIMARY KEY,
    report_id     INTEGER NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    source_ip     TEXT NOT NULL,
    count         INTEGER NOT NULL,
    disposition   TEXT,
    dkim_result   TEXT,
    spf_result    TEXT,
    header_from   TEXT,
    envelope_from TEXT,
    -- recipient's domain, when the reporter includes it (Microsoft does,
    -- Google doesn't): who the mail was going TO, which ties a failing
    -- source back to a send in our own logs
    envelope_to   TEXT
);

CREATE INDEX IF NOT EXISTS idx_records_report ON report_records(report_id);
CREATE INDEX IF NOT EXISTS idx_records_ip ON report_records(source_ip);

CREATE TABLE IF NOT EXISTS record_auth_results (
    id         INTEGER PRIMARY KEY,
    record_id  INTEGER NOT NULL REFERENCES report_records(id) ON DELETE CASCADE,
    mechanism  TEXT NOT NULL,   -- 'dkim' | 'spf'
    domain     TEXT,
    selector   TEXT,
    scope      TEXT,            -- spf scope: mfrom/helo
    result     TEXT
);

CREATE INDEX IF NOT EXISTS idx_auth_record ON record_auth_results(record_id);

-- Phase 3 (analysis engine)
CREATE TABLE IF NOT EXISTS policy_history (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    p              TEXT,
    sp             TEXT,
    pct            INTEGER,
    adkim          TEXT,
    aspf           TEXT,
    observed_from  INTEGER NOT NULL,
    observed_to    INTEGER,
    source         TEXT NOT NULL,   -- 'report' | 'dns_check' | 'manual_log'
    notes          TEXT
);

CREATE INDEX IF NOT EXISTS idx_policy_history_domain ON policy_history(domain_id);

CREATE TABLE IF NOT EXISTS known_senders (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    source_ip       TEXT NOT NULL,
    first_seen      INTEGER NOT NULL,
    last_seen       INTEGER NOT NULL,
    total_msgs      INTEGER NOT NULL DEFAULT 0,
    pass_msgs       INTEGER NOT NULL DEFAULT 0,
    fail_msgs       INTEGER NOT NULL DEFAULT 0,
    classification  TEXT NOT NULL DEFAULT 'unclassified', -- 'ses_pool'|'workspace'|'unclassified'|'ignored'
    label           TEXT,
    UNIQUE(domain_id, source_ip)
);

CREATE INDEX IF NOT EXISTS idx_known_senders_domain ON known_senders(domain_id);

CREATE TABLE IF NOT EXISTS action_items (
    id           INTEGER PRIMARY KEY,
    domain_id    INTEGER NOT NULL REFERENCES domains(id),
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    updated_at   TEXT NOT NULL DEFAULT (datetime('now')),
    kind         TEXT NOT NULL,   -- 'system_suggested' | 'manual_log'
    category     TEXT,            -- 'ramp_recommendation'|'new_sender'|'failure_investigation'|'data_stale'|NULL for manual
    ref_key      TEXT,            -- e.g. source_ip; used with (domain_id, category) to dedup open system_suggested items
    title        TEXT NOT NULL,
    detail       TEXT,
    status       TEXT NOT NULL DEFAULT 'open',  -- 'open' | 'done' | 'dismissed' | 'withdrawn' (raised on a wrong measurement; never counted as sorted in client reports)
    resolved_at  TEXT
);

CREATE INDEX IF NOT EXISTS idx_action_items_domain ON action_items(domain_id, status);
CREATE INDEX IF NOT EXISTS idx_action_items_dedup ON action_items(domain_id, category, ref_key, status);

-- DNS drift check
CREATE TABLE IF NOT EXISTS dns_checks (
    id               INTEGER PRIMARY KEY,
    domain_id        INTEGER NOT NULL REFERENCES domains(id),
    checked_at       TEXT NOT NULL DEFAULT (datetime('now')),
    status           TEXT NOT NULL DEFAULT 'ok',  -- 'ok'|'missing'|'multiple'|'lookup_failed'
    txt_value        TEXT,
    parsed_p         TEXT,
    parsed_pct       INTEGER,
    matches_expected INTEGER,   -- 0/1/NULL
    note             TEXT
);

CREATE INDEX IF NOT EXISTS idx_dns_checks_domain ON dns_checks(domain_id, checked_at);

-- DNSBL blocklist checks (IP-scoped, not domain-scoped -- a sending IP can serve multiple domains)
CREATE TABLE IF NOT EXISTS blocklist_checks (
    id           INTEGER PRIMARY KEY,
    source_ip    TEXT NOT NULL,
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    status       TEXT NOT NULL DEFAULT 'clean',  -- 'clean'|'listed'|'lookup_failed'
    listed_on    TEXT,   -- comma-separated blocklist names, if status='listed'
    note         TEXT
);

CREATE INDEX IF NOT EXISTS idx_blocklist_checks_ip ON blocklist_checks(source_ip, checked_at);

-- Gmail sender-guidelines checks (PTR/FCrDNS, SPF DNS-lookup budget, DKIM key length) --
-- all derivable from DNS + already-ingested report data, no external credentials.
CREATE TABLE IF NOT EXISTS ptr_checks (
    id           INTEGER PRIMARY KEY,
    source_ip    TEXT NOT NULL,
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    status       TEXT NOT NULL,  -- 'confirmed'|'ptr_missing'|'mismatch'|'lookup_failed'
    ptr_hostname TEXT,
    note         TEXT
);

CREATE INDEX IF NOT EXISTS idx_ptr_checks_ip ON ptr_checks(source_ip, checked_at);

CREATE TABLE IF NOT EXISTS spf_checks (
    id            INTEGER PRIMARY KEY,
    domain_id     INTEGER NOT NULL REFERENCES domains(id),
    spf_domain    TEXT NOT NULL,
    checked_at    TEXT NOT NULL DEFAULT (datetime('now')),
    status        TEXT NOT NULL,  -- 'ok'|'warn'|'over_limit'|'missing'|'lookup_failed'
    lookup_count  INTEGER,
    note          TEXT
);

CREATE INDEX IF NOT EXISTS idx_spf_checks_domain ON spf_checks(domain_id, spf_domain, checked_at);

CREATE TABLE IF NOT EXISTS dkim_checks (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    signing_domain TEXT NOT NULL,
    selector       TEXT NOT NULL,
    checked_at     TEXT NOT NULL DEFAULT (datetime('now')),
    status         TEXT NOT NULL,  -- 'ok'|'weak'|'missing'|'lookup_failed'
    key_bits       INTEGER,
    note           TEXT
);

CREATE INDEX IF NOT EXISTS idx_dkim_checks_domain ON dkim_checks(domain_id, signing_domain, selector, checked_at);

-- Mailgun reputation + list hygiene (only for domains DMARCTool already tracks --
-- matched dynamically each run against whatever the Mailgun account has, so newly
-- ingested domains pick this up automatically with no extra config).
CREATE TABLE IF NOT EXISTS mailgun_stats (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain TEXT NOT NULL,
    checked_at     TEXT NOT NULL DEFAULT (datetime('now')),
    window_days    INTEGER NOT NULL,
    accepted       INTEGER,
    delivered      INTEGER,
    failed_perm    INTEGER,
    failed_temp    INTEGER,
    complained     INTEGER,
    unsubscribed   INTEGER,
    soft_bounced   INTEGER,  -- same split as mailgun_daily_stats, over window_days
    skipped        INTEGER,
    bounced        INTEGER
);

-- Delivered/failed counts per real From-header identity, from Mailgun's
-- Events API -- stats/total above only gives one blended number for the
-- whole Mailgun domain, which hides the real picture when several different
-- websites/campaigns share one Mailgun account (a common Aikyam setup: many
-- beneficiary orgs' mail going out under one shared domain). Replaced fresh
-- on each check (delete-then-insert per mailgun_domain) rather than kept as
-- history -- this is "who's failing right now", not a trend to chart.
CREATE TABLE IF NOT EXISTS mailgun_identity_stats (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain TEXT NOT NULL,
    from_address   TEXT NOT NULL,
    from_display   TEXT,
    window_days    INTEGER NOT NULL,
    delivered      INTEGER NOT NULL DEFAULT 0,
    retried_ok     INTEGER NOT NULL DEFAULT 0,  -- subset of `delivered` that needed at least one retry after a temporary rejection before succeeding
    failed         INTEGER NOT NULL DEFAULT 0,
    checked_at     TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_mailgun_identity_domain ON mailgun_identity_stats(domain_id, mailgun_domain);

-- Per-recipient detail behind mailgun_identity_stats' failed counts -- one
-- row per failed message, with its plain-language category (via
-- bounce_reasons.categorize_bounce()) so a specific identity+category
-- combination can be downloaded as its own CSV instead of one big list the
-- reader has to filter by hand. `subject` matters in its own right for a
-- shared identity that sends the same kind of report for many different
-- underlying sites (e.g. Plausible Analytics' "Weekly report for
-- <site>.org" -- the subject is the only place that site's name actually
-- appears, since the From/To don't carry it). Same replace-fresh-each-check
-- lifecycle as mailgun_identity_stats.
CREATE TABLE IF NOT EXISTS mailgun_identity_failures (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain TEXT NOT NULL,
    from_address   TEXT NOT NULL,
    recipient      TEXT NOT NULL,
    subject        TEXT,
    category       TEXT NOT NULL,
    reason         TEXT,
    bounce_type    TEXT,
    occurred_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_mailgun_identity_failures ON mailgun_identity_failures(domain_id, mailgun_domain, from_address, category);

CREATE INDEX IF NOT EXISTS idx_mailgun_stats_domain ON mailgun_stats(domain_id, checked_at);

CREATE TABLE IF NOT EXISTS mailgun_suppressions (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain  TEXT NOT NULL,
    email           TEXT NOT NULL,
    kind            TEXT NOT NULL,  -- 'bounce'|'complaint'|'unsubscribe'
    reason          TEXT,
    suppressed_at   TEXT,
    first_seen_at   TEXT NOT NULL DEFAULT (datetime('now')),
    last_checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(mailgun_domain, email, kind)
);

CREATE INDEX IF NOT EXISTS idx_mailgun_suppressions_domain ON mailgun_suppressions(domain_id, kind);
CREATE INDEX IF NOT EXISTS idx_mailgun_suppressions_email ON mailgun_suppressions(email);

-- Our own accumulated daily history, since Mailgun's stats/total endpoint only
-- ever returns a rolling window per query -- upserted so recent days can be
-- corrected as Mailgun finalizes them. The API actually already buckets by day
-- within that window; this just keeps the per-day breakdown instead of
-- discarding it into a single summed total the way mailgun_stats does.
-- Every permanent Mailgun failure, one row per (recipient, message), kept
-- after Mailgun's ~5-day event log forgets it. mailgun_identity_failures is a
-- rolling window rebuilt each check; this is the history. Exists because
-- Mailgun never adds a full inbox (reason 'overquota', bounce type 'soft') to
-- its bounce list: Ghost keeps sending, it fails again every time, and
-- without this nothing could say WHO -- theigniteindia.com, 2026-11-11.
CREATE TABLE IF NOT EXISTS mailgun_failure_log (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain TEXT NOT NULL,
    recipient      TEXT NOT NULL,
    message_id     TEXT NOT NULL,
    from_address   TEXT,
    subject        TEXT,
    category       TEXT,     -- bounce_reasons.categorize_bounce
    reason         TEXT,     -- the receiving server's own words
    mailgun_reason TEXT,     -- Mailgun's: bounce | overquota | suppress-bounce | suppress-unsubscribe | ...
    bounce_kind    TEXT,     -- Mailgun's delivery-status bounce-type: hard | soft | NULL (skipped, never sent)
    occurred_at    TEXT,
    UNIQUE(mailgun_domain, recipient, message_id)
);

CREATE INDEX IF NOT EXISTS idx_mailgun_failure_log_domain ON mailgun_failure_log(domain_id, recipient);

CREATE TABLE IF NOT EXISTS mailgun_daily_stats (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain TEXT NOT NULL,
    day            TEXT NOT NULL,  -- YYYY-MM-DD
    accepted       INTEGER NOT NULL DEFAULT 0,
    delivered      INTEGER NOT NULL DEFAULT 0,
    failed_perm    INTEGER NOT NULL DEFAULT 0,
    failed_temp    INTEGER NOT NULL DEFAULT 0,
    complained     INTEGER NOT NULL DEFAULT 0,
    unsubscribed   INTEGER NOT NULL DEFAULT 0,
    -- what failed_perm was made of (mailgun.fetch_failure_breakdown); NULL = unknown
    soft_bounced   INTEGER,        -- Mailgun gave up on a temporary refusal, usually a full inbox
    skipped        INTEGER,        -- never sent: already on a bounce/unsubscribe/complaint list
    bounced        INTEGER,        -- real bounces = failed_perm - soft_bounced - skipped
    UNIQUE(mailgun_domain, day)
);

CREATE INDEX IF NOT EXISTS idx_mailgun_daily_stats_domain ON mailgun_daily_stats(domain_id, day);

-- Google Postmaster Tools v2 (real Gmail-reported spam rate + compliance verdicts) --
-- only for domains DMARCTool tracks and that are VERIFIED in Postmaster Tools,
-- matched dynamically each run the same way as Mailgun.
CREATE TABLE IF NOT EXISTS postmaster_stats (
    id                    INTEGER PRIMARY KEY,
    domain_id             INTEGER NOT NULL REFERENCES domains(id),
    postmaster_domain     TEXT NOT NULL,
    checked_at            TEXT NOT NULL DEFAULT (datetime('now')),
    window_days           INTEGER NOT NULL,
    spam_rate             REAL,
    delivery_error_rate   REAL,
    delivery_error_count  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_postmaster_stats_domain ON postmaster_stats(domain_id, checked_at);

CREATE TABLE IF NOT EXISTS postmaster_compliance (
    id                 INTEGER PRIMARY KEY,
    domain_id          INTEGER NOT NULL REFERENCES domains(id),
    postmaster_domain  TEXT NOT NULL,
    checked_at         TEXT NOT NULL DEFAULT (datetime('now')),
    requirement        TEXT NOT NULL,  -- SPF_AND_DKIM|DMARC_ALIGNMENT|DMARC_POLICY|ENCRYPTION|
                                        -- USER_REPORTED_SPAM_RATE|DNS_RECORDS|ONE_CLICK_UNSUBSCRIBE|
                                        -- HONOR_UNSUBSCRIBE|DELIVERABILITY
    status             TEXT NOT NULL,  -- COMPLIANT|NEEDS_WORK|STATE_UNSPECIFIED
    reason             TEXT
);

CREATE INDEX IF NOT EXISTS idx_postmaster_compliance_domain ON postmaster_compliance(domain_id, requirement, checked_at);

-- Our own accumulated daily spam-rate history, built up one poll at a time
-- since Postmaster Tools' API itself only ever returns a rolling window --
-- upserted so recent days can be corrected as Google backfills/revises them.
CREATE TABLE IF NOT EXISTS postmaster_daily_stats (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    postmaster_domain TEXT NOT NULL,
    day               TEXT NOT NULL,  -- YYYY-MM-DD
    spam_rate         REAL,
    UNIQUE(postmaster_domain, day)
);

CREATE INDEX IF NOT EXISTS idx_postmaster_daily_stats_domain ON postmaster_daily_stats(domain_id, day);

-- Cached Postmaster Tools verification token per domain
-- (get_domain_verification_token in app/postmaster.py) -- the exact DNS TXT
-- value Google expects to add this domain to Postmaster Tools. Same value
-- every time for a given domain, so cached rather than re-fetched on every
-- check cycle. verified_at is set once our own verify_domain() call
-- succeeds (independent of Postmaster's own list_verified_domains, which
-- only reflects it on its next poll).
CREATE TABLE IF NOT EXISTS postmaster_verification_tokens (
    domain_id   INTEGER PRIMARY KEY REFERENCES domains(id),
    token       TEXT NOT NULL,
    fetched_at  TEXT NOT NULL DEFAULT (datetime('now')),
    verified_at TEXT
);

-- "I've reviewed the inactive-subscribers list" watermark (analysis.py's
-- subscriber_engagement_summary) -- same self-resolving-watermark idea as
-- app.chronic_bounces: after marking reviewed, someone only reappears if
-- they've received ANOTHER newsletter since (still qualifying) without
-- opening it; if they were removed from the list, no new delivery ever
-- arrives for them and they drop off on their own. Not action_items-backed
-- like the bounce reminders -- this is a periodic review checkbox, not a
-- "something's wrong" alert.
CREATE TABLE IF NOT EXISTS subscriber_review_watermarks (
    domain_id   INTEGER PRIMARY KEY REFERENCES domains(id),
    reviewed_at TEXT NOT NULL
);

-- Self-hosted email verifier (app/email_verifier.py) -- a read-through cache
-- keyed on the address, so re-checking something already verified recently
-- is instant and doesn't hit the network again. Not tied to any one domain
-- (an address can appear across many lists), so keyed on email alone.
CREATE TABLE IF NOT EXISTS email_verifications (
    email         TEXT PRIMARY KEY,
    verdict       TEXT NOT NULL,   -- 'valid'|'invalid'|'risky'|'unknown'
    reason        TEXT,
    mx_host       TEXT,
    is_disposable INTEGER NOT NULL DEFAULT 0,
    is_catchall   INTEGER NOT NULL DEFAULT 0,
    smtp_code     INTEGER,
    checked_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

-- One row per CSV batch upload -- progress + summary counts, so the page can
-- show "342/1200 checked" while a background thread works through it, and
-- offer separate downloads (valid/invalid/risky) scoped to just this batch.
CREATE TABLE IF NOT EXISTS email_verification_batches (
    id            INTEGER PRIMARY KEY,
    filename      TEXT,
    total         INTEGER NOT NULL DEFAULT 0,
    done          INTEGER NOT NULL DEFAULT 0,
    valid_count   INTEGER NOT NULL DEFAULT 0,
    invalid_count INTEGER NOT NULL DEFAULT 0,
    risky_count   INTEGER NOT NULL DEFAULT 0,
    unknown_count INTEGER NOT NULL DEFAULT 0,
    status        TEXT NOT NULL DEFAULT 'running',  -- 'running'|'done'|'error'
    started_at    TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at   TEXT
);

-- Which emails belong to which batch -- the verdict/reason data itself lives
-- in email_verifications (shared cache), this just links membership so a
-- batch's own results (and downloads) can be scoped to just its rows.
CREATE TABLE IF NOT EXISTS email_verification_batch_items (
    batch_id  INTEGER NOT NULL REFERENCES email_verification_batches(id),
    email     TEXT NOT NULL,
    PRIMARY KEY (batch_id, email)
);

-- Catch-all status is a property of the DOMAIN, not each address -- without
-- this, a batch of 50 addresses on one catch-all domain re-probes that same
-- fake-address test 50 times (wasteful, and looks like abuse to that one mail
-- server). Cached per-domain, reused by every address on it, single checks
-- and batches alike, until it goes stale (same cache_hours setting as
-- email_verifications).
CREATE TABLE IF NOT EXISTS email_domain_catchall (
    domain      TEXT PRIMARY KEY,
    is_catchall INTEGER NOT NULL,
    checked_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Read-only mirror of Listmonk's own blocklist (subscribers Listmonk itself
-- has already stopped mailing) -- never written back to Listmonk. Full
-- replace on each sync since Listmonk's blocklist is a small, complete
-- roster, not an event stream. One more "already known bad" source the
-- email checker cross-references, alongside SES/Mailgun suppressions.
CREATE TABLE IF NOT EXISTS listmonk_blocklist (
    email     TEXT PRIMARY KEY,
    name      TEXT,
    synced_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- Amazon SES bounce/complaint/delivery events, consumed from an SQS queue fed by
-- one SNS topic that every per-domain configuration set publishes to. SES has no
-- per-domain read API -- this is the only way to get separated stats/suppressions.
CREATE TABLE IF NOT EXISTS ses_suppressions (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    email             TEXT NOT NULL,
    kind              TEXT NOT NULL,  -- 'bounce'|'complaint'
    bounce_type       TEXT,           -- 'Permanent'|'Transient'|'Undetermined' (bounce only)
    reason            TEXT,
    first_seen_at     TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(configuration_set, email, kind)
);

CREATE INDEX IF NOT EXISTS idx_ses_suppressions_domain ON ses_suppressions(domain_id, kind);
CREATE INDEX IF NOT EXISTS idx_ses_suppressions_email ON ses_suppressions(email);

CREATE TABLE IF NOT EXISTS ses_event_counts (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    day               TEXT NOT NULL,  -- YYYY-MM-DD
    delivered         INTEGER NOT NULL DEFAULT 0,
    bounced           INTEGER NOT NULL DEFAULT 0,
    complained        INTEGER NOT NULL DEFAULT 0,
    rejected          INTEGER NOT NULL DEFAULT 0,  -- SES refused to even attempt sending (pre-send reputation filter)
    UNIQUE(configuration_set, day)
);

CREATE INDEX IF NOT EXISTS idx_ses_event_counts_domain ON ses_event_counts(domain_id, day);

-- Per-newsletter stats for campaigns sent through Listmonk via SES. Listmonk
-- stamps every campaign email with an X-Listmonk-Campaign header, which SES
-- echoes back on every event notification (Open/Click/Bounce/Complaint/
-- Delivery) for that message -- so campaign-level stats can be built entirely
-- from the same trusted SES event stream, without calling Listmonk's own API
-- or its own (per the user, unreliable/inconsistent) open/click analytics.
CREATE TABLE IF NOT EXISTS ses_campaigns (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    campaign_id       TEXT NOT NULL,  -- Listmonk campaign UUID
    subject           TEXT,
    from_display_name TEXT,           -- e.g. "PATTIC" from "PATTIC <hello@pattic.org>" -- not visible in DMARC reports at all
    from_address      TEXT,           -- e.g. "hello@pattic.org"
    message_id        TEXT,           -- raw Message-ID header, RFC 5322 requires one
    list_unsubscribe  TEXT,           -- raw List-Unsubscribe header value
    list_unsubscribe_post TEXT,       -- raw List-Unsubscribe-Post header value
    body_text         TEXT,           -- plain-text extracted from Listmonk's campaign HTML, via app.listmonk
    body_html         TEXT,           -- raw HTML, kept so image/link/shortener structure can be (re-)analyzed later
    send_day          TEXT,           -- earliest event day seen for this campaign
    delivered         INTEGER NOT NULL DEFAULT 0,
    opened            INTEGER NOT NULL DEFAULT 0,
    clicked           INTEGER NOT NULL DEFAULT 0,
    bounced           INTEGER NOT NULL DEFAULT 0,
    complained        INTEGER NOT NULL DEFAULT 0,
    rejected          INTEGER NOT NULL DEFAULT 0,
    updated_at        TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(configuration_set, campaign_id)
);

CREATE INDEX IF NOT EXISTS idx_ses_campaigns_domain ON ses_campaigns(domain_id, send_day);

-- Per-recipient-per-campaign record, needed to answer "who received N
-- newsletters but never opened a single one" -- a per-campaign total alone
-- can't distinguish "the same 5 people opened every campaign" from "5
-- different people opened one each". This does mean storing individual
-- subscriber email addresses (not stored anywhere else in DMARCTool, which
-- otherwise only keeps bounce/complaint addresses for suppression purposes) --
-- a deliberate scope expansion, decided after discussing the tradeoff.
CREATE TABLE IF NOT EXISTS ses_campaign_recipients (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    campaign_id       TEXT NOT NULL,
    email             TEXT NOT NULL,
    delivered         INTEGER NOT NULL DEFAULT 0,  -- 0/1
    opened            INTEGER NOT NULL DEFAULT 0,  -- 0/1 (opened at least once)
    clicked           INTEGER NOT NULL DEFAULT 0,  -- 0/1 (clicked at least once)
    bounced           INTEGER NOT NULL DEFAULT 0,  -- 0/1
    bounce_reason     TEXT,  -- raw diagnostic text; categorize with app.bounce_reasons on display
    first_seen_at     TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen_at      TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(configuration_set, campaign_id, email)
);

CREATE INDEX IF NOT EXISTS idx_ses_campaign_recipients_email ON ses_campaign_recipients(domain_id, email);

-- Raw per-click log (ip/user-agent/link, one row per Click event) -- used by
-- app.click_quality to tell a genuine subscriber click apart from a corporate
-- email-security gateway (Mimecast, Proofpoint, Microsoft Defender Safe
-- Links, etc.) auto-visiting every link in a message to scan it. Those show
-- up to SES as real "clicks" but aren't a person reading the newsletter.
-- ses_campaign_recipients only keeps a single clicked=0/1 flag per recipient,
-- which can't tell "clicked once" apart from "clicked nine times".
CREATE TABLE IF NOT EXISTS ses_campaign_clicks (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    campaign_id       TEXT NOT NULL,
    email             TEXT NOT NULL,
    clicked_at        TEXT NOT NULL,  -- event's own timestamp, ISO8601 UTC as SES reported it
    ip_address        TEXT,
    user_agent        TEXT,
    link              TEXT,
    created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_ses_campaign_clicks_campaign ON ses_campaign_clicks(configuration_set, campaign_id);

-- Raw per-open log (ip/user-agent, one row per Open event) -- used by
-- app.open_quality the same way ses_campaign_clicks is used for clicks:
-- telling apart a real open from an automated image pre-fetch (a corporate
-- security scanner; Gmail's own image proxy is a real open, see that module).
-- NOTE this can only catch fetches that identify themselves; Apple Mail
-- Privacy Protection deliberately mimics a real device/open and is not
-- reliably detectable this way -- see app.open_quality's docstring.
CREATE TABLE IF NOT EXISTS ses_campaign_opens (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    configuration_set TEXT NOT NULL,
    campaign_id       TEXT NOT NULL,
    email             TEXT NOT NULL,
    opened_at         TEXT NOT NULL,  -- event's own timestamp, ISO8601 UTC as SES reported it
    ip_address        TEXT,
    user_agent        TEXT,
    created_at        TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_ses_campaign_opens_campaign ON ses_campaign_opens(configuration_set, campaign_id);

-- Account-wide SES health (sesv2 GetAccount) -- not tied to any one tracked
-- domain, since it's one shared AWS account, but affects deliverability for
-- all of them equally. History kept (like postmaster_stats) so a status
-- change is visible, not just the latest snapshot.
CREATE TABLE IF NOT EXISTS ses_account_status (
    id                 INTEGER PRIMARY KEY,
    checked_at         TEXT NOT NULL DEFAULT (datetime('now')),
    enforcement_status TEXT,     -- 'HEALTHY'|'PROBATION'|'SHUTDOWN' etc
    sending_enabled    INTEGER,  -- 0/1
    sent_last_24h      REAL,
    max_24h_send       REAL,
    max_send_rate      REAL,
    suppress_bounce    INTEGER,  -- 0/1 -- account-level auto-suppression setting
    suppress_complaint INTEGER   -- 0/1
);

-- Per-domain SES identity verification (sesv2 ListEmailIdentities) -- a
-- domain sending mail through SES needs its identity verified, separate
-- from DNS/DMARC compliance.
CREATE TABLE IF NOT EXISTS ses_identity_checks (
    id                  INTEGER PRIMARY KEY,
    domain_id           INTEGER NOT NULL REFERENCES domains(id),
    identity_name       TEXT NOT NULL,
    verification_status TEXT,    -- 'SUCCESS'|'PENDING'|'FAILED'|'NOT_STARTED' etc
    sending_enabled     INTEGER, -- 0/1
    checked_at          TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_ses_identity_checks_domain ON ses_identity_checks(domain_id, identity_name, checked_at);

-- Google Safe Browsing check -- is this domain's own website flagged for
-- malware/phishing? Independent of DMARC/authentication, but a real
-- deliverability/trust signal per Gmail's own sender guidelines.
CREATE TABLE IF NOT EXISTS safe_browsing_checks (
    id           INTEGER PRIMARY KEY,
    domain_id    INTEGER NOT NULL REFERENCES domains(id),
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    status       TEXT NOT NULL,  -- 'clean'|'flagged'|'lookup_failed'
    threat_types TEXT,           -- comma-separated, e.g. 'MALWARE,SOCIAL_ENGINEERING'
    note         TEXT
);

CREATE INDEX IF NOT EXISTS idx_safe_browsing_checks_domain ON safe_browsing_checks(domain_id, checked_at);

-- MTA-STS (RFC 8461) protects inbound mail delivery to a domain against
-- SMTP TLS downgrade/interception; TLS-RPT (RFC 8460) gives visibility into
-- TLS delivery failures. Both are optional, newer protocols most small
-- domains haven't set up -- 'not_set_up' is the normal, unremarkable state,
-- not an action item; 'broken' means a domain started down this path (a DNS
-- record exists) but it's actually misconfigured, which is worse than never
-- setting it up at all.
CREATE TABLE IF NOT EXISTS mta_sts_checks (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    checked_at      TEXT NOT NULL DEFAULT (datetime('now')),
    mta_sts_status  TEXT NOT NULL,  -- 'not_set_up'|'broken'|'ok'
    mta_sts_mode    TEXT,           -- 'enforce'|'testing'|'none'
    mta_sts_mx      TEXT,           -- comma-separated mx patterns from the policy file
    mta_sts_max_age TEXT,
    mta_sts_note    TEXT,
    tlsrpt_status   TEXT NOT NULL,  -- 'not_set_up'|'broken'|'ok'
    tlsrpt_rua      TEXT,
    tlsrpt_note     TEXT
);
CREATE INDEX IF NOT EXISTS idx_mta_sts_checks_domain ON mta_sts_checks(domain_id, checked_at);

-- Domain registration expiry, via RDAP (no whois binary, no API key) --
-- warns before the underlying domain name itself lapses, which would take
-- the domain's mail (and website) down entirely, a failure mode DMARC/DKIM/
-- SPF checks can't see.
-- History kept (like mta_sts_checks/safe_browsing_checks) so "last checked"
-- and "did the date just get renewed further out" are both visible.
CREATE TABLE IF NOT EXISTS domain_expiry_checks (
    id           INTEGER PRIMARY KEY,
    domain_id    INTEGER NOT NULL REFERENCES domains(id),
    checked_at   TEXT NOT NULL DEFAULT (datetime('now')),
    status       TEXT NOT NULL,  -- 'ok'|'error'
    expires_at   TEXT,           -- ISO date (YYYY-MM-DD), NULL if the lookup failed
    registrar    TEXT,
    note         TEXT,
    statuses     TEXT,           -- comma-separated EPP status codes (clientTransferProhibited, clientHold...)
    registered_at TEXT           -- YYYY-MM-DD creation date, from RDAP/WHOIS
);
CREATE INDEX IF NOT EXISTS idx_domain_expiry_checks_domain ON domain_expiry_checks(domain_id, checked_at);

-- Tunable thresholds for the recommendation engine
CREATE TABLE IF NOT EXISTS settings (
    key    TEXT PRIMARY KEY,
    value  TEXT NOT NULL
);

-- Per-domain plain-language email report settings (app.domain_report). One
-- row per domain, unlike `settings` above which is global -- recipient,
-- cadence, and greeting are all things a non-technical domain owner cares
-- about individually, not a tool-wide threshold. `enabled` defaults to 0:
-- nothing is ever sent to anyone until a domain is explicitly opted in.
CREATE TABLE IF NOT EXISTS domain_report_settings (
    domain_id       INTEGER PRIMARY KEY REFERENCES domains(id),
    recipient_email TEXT,              -- one or more, comma-separated
    recipient_label TEXT,              -- how to greet them, e.g. "Bangalore Cat Squad team"
    interval_days   INTEGER NOT NULL DEFAULT 30,
    enabled         INTEGER NOT NULL DEFAULT 0,
    last_sent_at    TEXT,
    cc_email        TEXT DEFAULT 'jinso@aikyamfellows.org'  -- Aikyam's own copy of every report; editable/removable per domain
);

-- Audit log of every report email actually sent (or attempted) -- matters
-- for trust/debuggability since these go to real non-technical people, and
-- doubles as the anchor for the next period's comparison window
-- (period_end of the last successful send).
CREATE TABLE IF NOT EXISTS report_sends (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    period_start    TEXT NOT NULL,
    period_end      TEXT NOT NULL,
    sent_at         TEXT NOT NULL DEFAULT (datetime('now')),
    recipient_email TEXT,
    status          TEXT NOT NULL,      -- 'sent' | 'failed' | 'skipped_no_data'
    error_message   TEXT
);

CREATE INDEX IF NOT EXISTS idx_report_sends_domain ON report_sends(domain_id, sent_at);

-- A domain's reports can optionally be delivered as part of a group instead
-- of on its own (see domains.report_group_id) -- e.g. aikyamjobs.org and its
-- subdomain ats.aikyamjobs.org, where the same real person was getting two
-- near-identical monthly reports. Same field shape as domain_report_settings
-- deliberately, so the existing per-domain scheduling/period logic
-- (_report_period(), the due-check against last_sent_at/interval_days) works
-- on a group row exactly like it already does on a domain row. A grouped
-- domain's OWN domain_report_settings row is left untouched but unused while
-- grouped, so ungrouping it later loses nothing.
CREATE TABLE IF NOT EXISTS domain_report_groups (
    id              INTEGER PRIMARY KEY,
    name            TEXT NOT NULL,
    recipient_email TEXT,
    recipient_label TEXT,
    interval_days   INTEGER NOT NULL DEFAULT 30,
    enabled         INTEGER NOT NULL DEFAULT 0,
    last_sent_at    TEXT,
    cc_email        TEXT DEFAULT 'jinso@aikyamfellows.org',
    pdf_intro_shown INTEGER NOT NULL DEFAULT 0
);

-- Same shape as report_sends above, for a group send instead of a single
-- domain's.
CREATE TABLE IF NOT EXISTS group_report_sends (
    id              INTEGER PRIMARY KEY,
    group_id        INTEGER NOT NULL REFERENCES domain_report_groups(id),
    period_start    TEXT NOT NULL,
    period_end      TEXT NOT NULL,
    sent_at         TEXT NOT NULL DEFAULT (datetime('now')),
    recipient_email TEXT,
    status          TEXT NOT NULL,      -- 'sent' | 'failed' | 'skipped_no_data'
    error_message   TEXT
);

CREATE INDEX IF NOT EXISTS idx_group_report_sends_group ON group_report_sends(group_id, sent_at);

-- Audit log of every "notify client about bounce cleanup" email -- a manual,
-- button-triggered send (see app.bounce_notify), distinct from the scheduled
-- periodic report_sends above. The last successful row's sent_at is also the
-- watermark for "new since we last asked them to clean up" -- same
-- last-handled-cutoff idea as app.mailgun._suppression_watermark, but this
-- tool's own send is the handling event, not a dashboard mark-done click,
-- since the two need to stay independent (marking the dashboard reminder
-- done doesn't mean the client has actually removed anything yet).
CREATE TABLE IF NOT EXISTS bounce_notification_sends (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    sent_at           TEXT NOT NULL DEFAULT (datetime('now')),
    recipient_email   TEXT,
    hard_bounce_count INTEGER NOT NULL DEFAULT 0,
    chronic_count     INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL,      -- 'sent' | 'failed'
    error_message     TEXT
);

CREATE INDEX IF NOT EXISTS idx_bounce_notification_sends_domain ON bounce_notification_sends(domain_id, sent_at);

-- Same shape and reasoning as bounce_notification_sends above, for the
-- "notify client about inactive subscribers" manual send (see
-- app.subscriber_notify). Its own independent watermark/log -- NOT the
-- dashboard's separate subscriber_review_watermarks table, since "I
-- reviewed this on the dashboard" and "I told the client about it" are two
-- different real actions.
CREATE TABLE IF NOT EXISTS subscriber_notification_sends (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    sent_at           TEXT NOT NULL DEFAULT (datetime('now')),
    recipient_email   TEXT,
    inactive_count    INTEGER NOT NULL DEFAULT 0,
    status            TEXT NOT NULL,      -- 'sent' | 'failed'
    error_message     TEXT
);

CREATE INDEX IF NOT EXISTS idx_subscriber_notification_sends_domain ON subscriber_notification_sends(domain_id, sent_at);

-- Same shape again, for the "notify client their domain is expiring soon"
-- manual send (see app.domain_expiry's notify helper). A single
-- point-in-time fact (the expiry date), not a "new since" list -- this log
-- exists purely so the operator can see "already told them, on this date"
-- rather than to scope what content goes in the email.
CREATE TABLE IF NOT EXISTS domain_expiry_notification_sends (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    sent_at           TEXT NOT NULL DEFAULT (datetime('now')),
    recipient_email   TEXT,
    expires_at        TEXT,
    status            TEXT NOT NULL,      -- 'sent' | 'failed'
    error_message     TEXT
);

CREATE INDEX IF NOT EXISTS idx_domain_expiry_notification_sends_domain ON domain_expiry_notification_sends(domain_id, sent_at);

-- One row per domain per calendar day, a derived composite "how healthy is
-- this domain's email right now" snapshot (see app.analysis.snapshot_domain_health
-- for the 0-100 scoring formula). Powers two things a live query can't:
-- comparing this domain's own health over months (report_records/action_items
-- only answer "what happened in a window", not "was March better than
-- April"), and comparing across domains for the email report's "how you
-- compare to other organizations Aikyam supports" section. Purely derived/
-- recomputable from data already stored elsewhere, safe to backfill.
CREATE TABLE IF NOT EXISTS domain_health_snapshots (
    id                   INTEGER PRIMARY KEY,
    domain_id            INTEGER NOT NULL REFERENCES domains(id),
    snapshot_date        TEXT NOT NULL,
    pass_rate            REAL,
    postmaster_spam_rate REAL,
    bounce_rate          REAL,
    complaint_rate       REAL,
    policy_p             TEXT,
    policy_pct           INTEGER,
    health_score         REAL,
    UNIQUE(domain_id, snapshot_date)
);

-- Cache for guess_sender_identity()'s WHOIS fallback -- the whois CLI is slow
-- and sometimes rate-limited by upstream registries, so it's only ever called
-- live from a background job (never a page render). Caching it here means a
-- live page (Known Senders table's "What is this?" column, skip_lookup=True)
-- can still show whatever a background job already discovered for that IP,
-- instead of nothing. org is nullable: a row can exist to record "we checked
-- and found nothing" so a dead-end IP isn't re-queried every single cycle.
CREATE TABLE IF NOT EXISTS ip_whois_cache (
    source_ip  TEXT PRIMARY KEY,
    org        TEXT,
    country    TEXT,
    checked_at TEXT NOT NULL DEFAULT (datetime('now'))
);

-- High-water mark for the IMAP report puller (app/imap_ingest.py) so each run
-- only fetches messages newer than the last. uidvalidity guards against Gmail
-- renumbering the folder (rare) -- if it changes, we reseed from SINCE.
CREATE TABLE IF NOT EXISTS imap_ingest_state (
    folder       TEXT PRIMARY KEY,
    uidvalidity  INTEGER,
    last_uid     INTEGER NOT NULL DEFAULT 0,
    last_run     TEXT
);

-- Operator-assigned friendly labels for a sending IP (e.g. "YAMM" for the
-- Google/Gmail IPs a mail-merge tool sends from). Global, not per-domain: a
-- given IP means the same thing wherever it sends, and the cross-domain source
-- view shows it once. Display-only -- never affects bounce/spam/auth detection.
CREATE TABLE IF NOT EXISTS ip_labels (
    source_ip  TEXT PRIMARY KEY,
    label      TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_health_snapshots_domain ON domain_health_snapshots(domain_id, snapshot_date);

-- Newsletters sent through Mailgun rather than SES+Listmonk -- in practice
-- Ghost blogs with Mailgun integrated (see app/mailgun_campaigns.py). Kept in
-- its own table rather than shoehorned into ses_campaigns because the
-- available data is genuinely different: Mailgun's Events API exposes only
-- from/subject/to/message-id headers (no List-Unsubscribe, so one-click
-- unsubscribe compliance cannot be checked) and no message body, but it DOES
-- carry Ghost's own tags and joinable message-ids for open/click events.
--
-- There's no campaign ID to group by the way Listmonk's X-Listmonk-Campaign
-- header provides, so a "campaign" here is reconstructed by grouping delivery
-- events on (from_address, subject) -- Ghost gives each newsletter issue its
-- own subject, so within one fetch window that identifies a send.
CREATE TABLE IF NOT EXISTS mailgun_campaigns (
    id                INTEGER PRIMARY KEY,
    domain_id         INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain    TEXT NOT NULL,
    from_address      TEXT,
    from_display_name TEXT,
    subject           TEXT NOT NULL,
    message_id        TEXT,          -- one representative Message-ID from the send
    tags              TEXT,          -- comma-separated Mailgun tags seen (Ghost sets bulk-email,ghost-email)
    send_day          TEXT,          -- earliest delivery event day for this send
    delivered         INTEGER NOT NULL DEFAULT 0,  -- unique recipients delivered to
    bounced           INTEGER NOT NULL DEFAULT 0,  -- unique recipients that permanently failed
    complained        INTEGER NOT NULL DEFAULT 0,
    unique_openers    INTEGER NOT NULL DEFAULT 0,
    unique_clickers   INTEGER NOT NULL DEFAULT 0,
    open_events       INTEGER NOT NULL DEFAULT 0,
    click_events      INTEGER NOT NULL DEFAULT 0,
    open_tracking     INTEGER NOT NULL DEFAULT 1,  -- does this Mailgun domain have open tracking on at all?
    click_tracking    INTEGER NOT NULL DEFAULT 1,  -- ditto clicks; 0 means "can't tell", not "nobody clicked"
    tracking_open_setting  INTEGER,  -- Mailgun's CURRENT domain setting; explanatory only (tracking isn't retroactive)
    tracking_click_setting INTEGER,
    google_recipients INTEGER,       -- recipients whose receiving server is Google's (Gmail + Workspace), from mx-host
    send_span_seconds INTEGER,       -- first attempt to 95th-percentile first attempt: how much of a burst the send was
    soft_bounced      INTEGER,       -- of `bounced`: full inbox / temporary refusal Mailgun gave up on (not a real bounce)
    skipped           INTEGER,       -- of `bounced`: never sent, already suppressed (not a real bounce); NULL = unknown
    updated_at        TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(mailgun_domain, from_address, subject, send_day)
);
CREATE INDEX IF NOT EXISTS idx_mailgun_campaigns_domain ON mailgun_campaigns(domain_id, send_day);

-- One row per (message, recipient) that a receiving server temporarily
-- refused ("not now, try later" -- a 4xx deferral) at least once, see
-- app/mailgun_deferrals.py. Mailgun retries these on its own, so most end up
-- delivered and never show anywhere else in this tool: mailgun_daily_stats
-- keeps only a bare failed_temp COUNT, and Mailgun's own event log keeps the
-- reason text for just ~5 days on this account. That reason text is what says
-- WHY -- e.g. Gmail's 4.7.28 names exactly what it's throttling (your SPF
-- domain, DKIM domain or IP) -- so it's captured here before it expires.
CREATE TABLE IF NOT EXISTS mailgun_deferrals (
    id                 INTEGER PRIMARY KEY,
    domain_id          INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain     TEXT NOT NULL,
    message_id         TEXT NOT NULL,
    recipient          TEXT NOT NULL,
    from_address       TEXT,
    subject            TEXT,
    is_newsletter      INTEGER NOT NULL DEFAULT 0,  -- same newsletter test as mailgun_campaigns
    mx_host            TEXT,          -- receiving server that deferred it (e.g. gmail-smtp-in.l.google.com)
    kind               TEXT NOT NULL, -- see mailgun_deferrals.DEFERRAL_KINDS
    enhanced_code      TEXT,          -- e.g. 4.7.28
    reason             TEXT,          -- the receiving server's own words, latest attempt
    attempts           INTEGER NOT NULL DEFAULT 1,  -- deferrals seen for this message+recipient
    first_deferred_at  TEXT NOT NULL,
    last_deferred_at   TEXT NOT NULL,
    outcome            TEXT NOT NULL, -- 'delivered' | 'failed' | 'pending' (still retrying, or events expired first)
    delivered_at       TEXT,
    updated_at         TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE(mailgun_domain, message_id, recipient)
);
CREATE INDEX IF NOT EXISTS idx_mailgun_deferrals_domain ON mailgun_deferrals(domain_id, first_deferred_at);

-- Sign-up confirmation emails ("Complete your sign up", "Confirm your
-- subscription") sent through Mailgun, from the same event pass, so
-- app.signup_abuse can see one person being signed up to several of our sites
-- at once. The recipient is kept only as a hash: matching across sites needs
-- nothing more. Pruned after app.signup_abuse.RETENTION_DAYS.
CREATE TABLE IF NOT EXISTS mailgun_signup_mail (
    id                 INTEGER PRIMARY KEY,
    domain_id          INTEGER NOT NULL REFERENCES domains(id),
    mailgun_domain     TEXT NOT NULL,
    message_id         TEXT NOT NULL,
    recipient_hash     TEXT NOT NULL,
    from_address       TEXT NOT NULL,
    subject            TEXT,
    sent_at            TEXT NOT NULL,                -- first delivery attempt
    delivered          INTEGER NOT NULL DEFAULT 0,
    flood_refused      INTEGER NOT NULL DEFAULT 0,   -- provider said the inbox is receiving mail too fast
    UNIQUE(mailgun_domain, message_id, recipient_hash)
);
CREATE INDEX IF NOT EXISTS idx_mailgun_signup_mail_sent ON mailgun_signup_mail(sent_at);

-- Per-receiver measurement of whether DMARC's pct= is still honoured (see
-- app/pct_watch.py): RFC 9989 removed pct, so a receiver adopting it applies
-- the full policy regardless. Portfolio-wide (receiver behaviour, not a
-- per-domain property); history kept so a change shows WHEN it happened.
CREATE TABLE IF NOT EXISTS pct_watch_checks (
    id              INTEGER PRIMARY KEY,
    checked_at      TEXT NOT NULL DEFAULT (datetime('now')),
    reporter        TEXT NOT NULL,     -- aggregate-report org_name, e.g. google.com
    window_days     INTEGER NOT NULL,
    failing_msgs    INTEGER NOT NULL,  -- DMARC-failing msgs seen under a partial pct
    applied_msgs    INTEGER NOT NULL,  -- of those, how many got the published policy
    expected_share  REAL,              -- what pct asked for (volume-weighted)
    applied_share   REAL,
    verdict         TEXT NOT NULL      -- honours | ignores | not_enough_data
);
CREATE INDEX IF NOT EXISTS idx_pct_watch_reporter ON pct_watch_checks(reporter, checked_at);

-- Google Workspace signing a domain's mail with its default key
-- (<domain>.<date>.gappssmtp.com) instead of the domain's own -- see
-- compliance._run_google_dkim. Only written for domains where that's
-- happening; key_published says which fix applies (one click vs. set up).
CREATE TABLE IF NOT EXISTS google_dkim_checks (
    id                  INTEGER PRIMARY KEY,
    domain_id           INTEGER NOT NULL REFERENCES domains(id),
    checked_at          TEXT NOT NULL DEFAULT (datetime('now')),
    default_signed_msgs INTEGER NOT NULL,  -- own mail in the window signed only by Google's default key
    example_signer      TEXT,              -- e.g. ilabindia-org.20251104.gappssmtp.com
    key_published       INTEGER NOT NULL   -- 1 if google._domainkey.<domain> has a DKIM key
);
CREATE INDEX IF NOT EXISTS idx_google_dkim_domain ON google_dkim_checks(domain_id, checked_at);

-- Where each domain's INCOMING mail goes (app/mx_check.py). status: none |
-- single | split (two providers share the most-preferred priority, so mail is
-- divided at random -- captains.ngo, 2026-11-10) | backup (another provider
-- only as a fallback). probe: live RCPT results for a known-real mailbox,
-- only gathered when providers are mixed.
CREATE TABLE IF NOT EXISTS mx_checks (
    id             INTEGER PRIMARY KEY,
    domain_id      INTEGER NOT NULL REFERENCES domains(id),
    checked_at     TEXT NOT NULL DEFAULT (datetime('now')),
    records        TEXT NOT NULL,   -- JSON [[priority, host, provider_key], ...]
    status         TEXT NOT NULL,
    probe_address  TEXT,            -- the known-real mailbox tested, if any
    probe          TEXT,            -- JSON [{provider, host, code, message}, ...]
    mailgun_route  INTEGER          -- 1/0: does a Mailgun inbound route cover this domain (NULL = not applicable)
);
CREATE INDEX IF NOT EXISTS idx_mx_checks_domain ON mx_checks(domain_id, checked_at);

-- Each Mailgun domain's current tracking settings, from the same
-- /domains/<d>/tracking call app.mailgun_campaigns already makes. Mainly for
-- web_scheme: 'http' means every tracked newsletter link is a plain-HTTP
-- address, which Chrome warns about before opening (Chrome 154, Oct 2026).
CREATE TABLE IF NOT EXISTS mailgun_domain_settings (
    mailgun_domain  TEXT PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    web_scheme      TEXT,             -- 'http' | 'https'
    open_tracking   INTEGER,
    click_tracking  INTEGER,
    checked_at      TEXT NOT NULL DEFAULT (datetime('now'))
);

-- When each Mailgun domain was last scanned for newsletters. Needed because
-- most domains legitimately have NO newsletters, so "newest row in
-- mailgun_campaigns" can never serve as a last-checked marker for them --
-- they'd look stale forever and get re-paginated on every single run (~8s of
-- API waiting each, which made the interactive "Refresh now" button block for
-- almost two minutes).
CREATE TABLE IF NOT EXISTS mailgun_campaign_scans (
    mailgun_domain TEXT PRIMARY KEY,
    scanned_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

-- How far behind the SES event queue is, recorded after every drain (see
-- app/ses_events.py). Matters because a backlog makes every delivery/open/
-- click/bounce number in the dashboard a partial count -- one campaign sat
-- displaying "1 delivered" for three days (only the operator's own test send
-- had been drained) with nothing on screen indicating the number was
-- provisional. History rather than a single row so "is it draining or
-- growing?" is answerable.
CREATE TABLE IF NOT EXISTS ses_queue_status (
    id               INTEGER PRIMARY KEY,
    checked_at       TEXT NOT NULL DEFAULT (datetime('now')),
    pending_messages INTEGER NOT NULL,
    drained_last_run INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_ses_queue_status_ts ON ses_queue_status(checked_at);

-- Who hit this app and when -- see app/access_log.py. Matters because this
-- app now sits behind a Cloudflare Tunnel + Access (email-OTP) instead of
-- being purely local-only, and has no user concept of its own otherwise.
CREATE TABLE IF NOT EXISTS access_log (
    id          INTEGER PRIMARY KEY,
    ts          TEXT NOT NULL DEFAULT (datetime('now')),
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status_code INTEGER,
    actor_email TEXT,
    ip          TEXT
);
CREATE INDEX IF NOT EXISTS idx_access_log_ts ON access_log(ts);

-- External-destination authorization for DMARC report addresses (RFC 7489 s7.1).
-- One row per (domain, destination) per check, kept as history like dns_checks
-- so a destination that silently loses its authorization is visible as a change
-- rather than only as a current state.
CREATE TABLE IF NOT EXISTS report_auth_checks (
    id                 INTEGER PRIMARY KEY,
    domain_id          INTEGER NOT NULL REFERENCES domains(id),
    destination_domain TEXT NOT NULL,
    status             TEXT NOT NULL,   -- authorized | missing | lookup_failed
    authorized_via     TEXT,            -- exact | wildcard | NULL
    note               TEXT,
    checked_at         TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_report_auth_domain ON report_auth_checks(domain_id, destination_domain, checked_at);

-- Domains registered to look like a tracked one (see app/lookalike.py).
-- A row per (domain, candidate), updated in place rather than appended, so the
-- `ignored` flag an operator sets survives every later scan -- a dismissed
-- false positive that reappears weekly is worse than no feature.
CREATE TABLE IF NOT EXISTS lookalike_domains (
    id              INTEGER PRIMARY KEY,
    domain_id       INTEGER NOT NULL REFERENCES domains(id),
    root_domain     TEXT NOT NULL,
    candidate       TEXT NOT NULL,
    variant_kind    TEXT,
    registered      INTEGER,
    has_mx          INTEGER,
    mx_hosts        TEXT,
    status          TEXT,
    ignored         INTEGER NOT NULL DEFAULT 0,
    first_seen_at   TEXT NOT NULL DEFAULT (datetime('now')),
    last_checked_at TEXT NOT NULL DEFAULT (datetime('now')),
    ns_hosts        TEXT,
    registered_at   TEXT,
    redirects_to_own INTEGER,
    shares_ns       INTEGER,
    verdict         TEXT,
    UNIQUE (domain_id, candidate)
);
CREATE INDEX IF NOT EXISTS idx_lookalike_domain ON lookalike_domains(domain_id, registered, has_mx, ignored);

-- Website certificate expiry (app/cert_check.py): one row per host per check.
CREATE TABLE IF NOT EXISTS cert_checks (
    id          INTEGER PRIMARY KEY,
    domain_id   INTEGER NOT NULL REFERENCES domains(id),
    checked_at  TEXT NOT NULL DEFAULT (datetime('now')),
    host        TEXT NOT NULL,
    status      TEXT NOT NULL,  -- ok|expiring|expired|invalid|no_https|lookup_failed
    not_after   TEXT,           -- YYYY-MM-DD
    issuer      TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_cert_checks_domain ON cert_checks(domain_id, checked_at);

-- The domain itself on domain blocklists (Spamhaus DBL, SURBL, URIBL) --
-- blocklist_checks only covers sending IPs.
CREATE TABLE IF NOT EXISTS domain_blocklist_checks (
    id          INTEGER PRIMARY KEY,
    domain_id   INTEGER NOT NULL REFERENCES domains(id),
    checked_at  TEXT NOT NULL DEFAULT (datetime('now')),
    domain      TEXT NOT NULL,
    status      TEXT NOT NULL,  -- listed|minor|clean|lookup_failed
    listed_on   TEXT,
    note        TEXT
);
CREATE INDEX IF NOT EXISTS idx_domain_blocklist_checks ON domain_blocklist_checks(domain_id, checked_at);

-- One row per full check sweep (web.py::run_all_checks), scheduled or manual.
-- finished_at stays NULL while a sweep runs -- and forever if one hangs, which
-- is exactly what app/system_status.py's "checks have stopped" banner looks
-- for (a 31-hour silent hang went unnoticed once because nothing recorded this).
CREATE TABLE IF NOT EXISTS sweep_runs (
    id          INTEGER PRIMARY KEY,
    trigger     TEXT NOT NULL,          -- 'scheduled' | 'manual'
    started_at  TEXT NOT NULL DEFAULT (datetime('now')),
    finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_sweep_runs_started ON sweep_runs(started_at);
