"""
Plain-language labels, tooltips, and settings help text -- kept separate from the
route/analysis logic so the dashboard can stay understandable to someone with no
DMARC background without cluttering the code that actually does the work.
"""

CATEGORY_LABELS = {
    "ramp_recommendation": "Next suggested step",
    "new_sender": "New sender to review",
    "failure_investigation": "Sender failing checks",
    "borrowed_sending_identity": "Persistently sends as another domain",
    "dns_drift": "DNS mismatch",
    "dns_policy_weakened": "Protection weakened",
    "data_stale": "Reports not up to date",
    "blocklist": "Sending IP blocklisted",
    "ptr_issue": "PTR record issue",
    "spf_lookup_limit": "SPF record problem",
    "spf_missing": "No SPF record",
    "rua_unauthorized": "Report address not authorized",
    "lookalike_domain": "Look-alike domain registered",
    "dkim_weak_key": "Weak DKIM key",
    "dkim_alignment_gap": "DKIM rarely/never aligns",
    "no_report_history": "Mail/DMARC setup summary",
    "mailgun_reputation": "Mailgun bounce/complaint rate",
    "mailgun_new_suppressions": "New Mailgun suppressions",
    "mailgun_throttled": "Gmail or another provider delayed your mail",
    "mailgun_foreign_from": "Mailgun domain also sending as another domain",
    "signup_form_abuse": "Sign-up form likely used to flood inboxes",
    "pct_not_honoured": "A provider now ignores your pct setting",
    "google_dkim_not_signing": "Google Workspace DKIM not switched on",
    "mx_split": "Incoming mail split between two providers",
    "postmaster_compliance": "Gmail Postmaster compliance",
    "postmaster_domain_missing": "Not added to Postmaster Tools",
    "chronic_transient_bounce": "Chronic transient bounces",
    "ses_reputation_watch": "SES bounce/complaint rate trending up",
    "ses_reputation": "SES bounce/complaint rate",
    "ses_new_suppressions": "New SES suppressions",
    "ses_rejected": "SES refused to send",
    "ses_event_backlog": "Delivery data still catching up",
    "ses_account_health": "SES account-wide issue",
    "ses_identity_unverified": "SES domain identity not verified",
    "display_name_issue": "Sender display name issue",
    "display_name_inconsistent": "Inconsistent sender display name",
    "campaign_compliance_issue": "Newsletter formatting issue",
    "subject_spam_risk": "Spam-trigger-heavy subject line",
    "content_spam_risk": "Spam-trigger-heavy newsletter content",
    "sending_cadence_irregular": "Irregular newsletter sending cadence",
    "volume_spike": "Sudden volume increase",
    "safe_browsing_flagged": "Domain flagged unsafe",
    "mta_sts_broken": "MTA-STS misconfigured",
    "untracked_sending_subdomain": "Untracked sending subdomain found",
    "domain_expiring_soon": "Domain registration expiring soon",
    "domain_expiry_urgent": "Domain registration expires within 14 days (or has expired)",
    "domain_status_alert": "Domain on hold / lapsed at the registry",
    "transfer_lock_off": "Registrar transfer lock is off",
    "cert_expiring_soon": "Website certificate running out",
    "domain_blocklisted": "Domain itself on a domain blocklist",
    "dmarc_record_invalid": "DMARC record has an invalid policy",
    "dmarc_subdomains_open": "DMARC sp=none leaves subdomains open",
    "dmarc_no_rua": "DMARC record has no rua= address",
    "spf_invalid": "SPF record is broken (permerror)",
    "spf_pass_all": "SPF record ends in +all",
}

# Most-severe-first ordering for the Overview grid's "Needs attention" badges
# -- a domain with 5+ open categories used to show all of them on its card,
# crowding out the card's own trend chart. Now only the top few (by this
# order) are shown, with the rest folded into a "+N more" note -- see
# top_categories() below. Any category not listed here (e.g. a new one added
# without updating this) still shows, just after everything ranked.
CATEGORY_PRIORITY_ORDER = [
    "domain_status_alert",
    "domain_expiry_urgent",
    "dmarc_record_invalid",
    "spf_pass_all",
    "spf_invalid",
    "domain_blocklisted",
    "cert_expiring_soon",
    "mx_split",
    "domain_expiring_soon",
    "pct_not_honoured",
    "lookalike_domain",
    "dns_policy_weakened",
    "blocklist",
    "safe_browsing_flagged",
    "dns_drift",
    "ses_rejected",
    "mailgun_reputation",
    "signup_form_abuse",
    "ses_reputation",
    "ses_reputation_watch",
    "mailgun_new_suppressions",
    "mailgun_throttled",
    "google_dkim_not_signing",
    "ses_new_suppressions",
    "chronic_transient_bounce",
    "ses_account_health",
    "ses_identity_unverified",
    "postmaster_compliance",
    "postmaster_domain_missing",
    "borrowed_sending_identity",
    "mailgun_foreign_from",
    "failure_investigation",
    "new_sender",
    "ptr_issue",
    "spf_missing",
    "spf_lookup_limit",
    "rua_unauthorized",
    "dkim_alignment_gap",
    "dkim_weak_key",
    "mta_sts_broken",
    "volume_spike",
    "sending_cadence_irregular",
    "display_name_issue",
    "display_name_inconsistent",
    "campaign_compliance_issue",
    "subject_spam_risk",
    "content_spam_risk",
    "untracked_sending_subdomain",
    "data_stale",
    "no_report_history",
    "dmarc_subdomains_open",
    "dmarc_no_rua",
    "transfer_lock_off",
]
_CATEGORY_RANK = {cat: i for i, cat in enumerate(CATEGORY_PRIORITY_ORDER)}


def top_categories(open_counts: dict, limit: int = 3):
    """(top, extra_count) -- the `limit` most severe open categories (by
    CATEGORY_PRIORITY_ORDER) as [(category, count), ...], plus how many
    additional categories didn't make the cut."""
    ranked = sorted(open_counts.items(), key=lambda kv: _CATEGORY_RANK.get(kv[0], len(CATEGORY_PRIORITY_ORDER)))
    return ranked[:limit], max(0, len(ranked) - limit)

CATEGORY_HELP = {
    "ramp_recommendation": "Whether it looks safe to tighten enforcement further, and why.",
    "new_sender": "A source we haven't seen before started sending mail for this domain -- worth a quick look to confirm it's yours.",
    "failure_investigation": "A sending source with a lot of messages is failing authentication -- could be misconfigured, or could be someone spoofing your domain.",
    "borrowed_sending_identity": "Over a sustained period (not a one-off blip), this domain's failing mail actually authenticates as a different domain -- typically a shared ESP account (e.g. Mailgun) verified under one domain but used with a different display \"From\" address per site. This isn't a mistake to fix so much as a structural limit: DMARC alignment can never pass for this traffic as-is, and it will get worse as enforcement (pct) increases.",
    "mailgun_foreign_from": "Mail went out through this Mailgun domain with a From address on another domain. Mailgun signs it as this domain, so it can't pass DMARC for the domain it says it's from, and its bounces and complaints count against this domain. Usually another site has been given this domain's SMTP login, or a site's sender address was left at a setup placeholder. \"Persistently sends as another domain\" is the same thing seen from the other domain's own DMARC reports, when it has any.",
    "signup_form_abuse": "The same people were sent sign-up emails by several of the sites we send for within minutes of each other, or their mail provider refused one of our sign-up emails because their inbox was receiving mail too fast. That matches subscription bombing: someone entering a person's address into many sign-up forms at once to flood their inbox, with our sites' forms among them. Nothing of ours is lost, but these emails go to people who never asked for them. Vigil only sees sites whose Mailgun domain belongs to a tracked domain.",
    "dns_drift": "What your DNS record actually says right now doesn't match what we expect, based on your reports or your own change log.",
    "lookalike_domain": "Someone has registered a domain that closely resembles this one, and set it up to handle email. DMARC protects your own domain from being forged -- it can do nothing about a different domain that merely looks like yours, which can pass every authentication check under its own settings while still fooling your supporters. Most look-alikes are innocent (unrelated businesses often own a similar name), so this is a list to review rather than an emergency.",
    "rua_unauthorized": "This domain sends its DMARC reports to an address on a different domain, and that other domain hasn't published the record that says it agrees to receive them (RFC 9990 s4, formerly RFC 7489 s7.1 -- and as of the May 2026 DMARCbis update, a MUST rather than just a SHOULD). Reports are still arriving, so nothing is broken today -- but a receiver that enforces the rule just stops sending, with no error and no bounce, and \"no reports\" looks exactly like \"no problems\". One wildcard record on the collecting domain fixes it for every domain at once.",
    "dns_policy_weakened": "Your live DMARC record now enforces less than it used to (a lower percentage, or a step back toward none/quarantine) -- unlike routine drift, this specifically means protection dropped, not that reports just haven't caught up to an improvement yet.",
    "data_stale": "No new DMARC reports have been ingested in a while, so recommendations may be based on old data.",
    "blocklist": "One of this domain's known sending IPs showed up on a public spam blocklist -- mail from it may be getting silently rejected or spam-foldered by receivers that check that list.",
    "ptr_issue": "Gmail requires a sending IP's reverse DNS (PTR) to resolve to a hostname that in turn resolves back to that same IP. Missing or mismatched PTR records are one of Gmail's explicit sender requirements.",
    "spf_lookup_limit": "SPF allows at most 10 DNS lookups per check (RFC 7208). Going over silently breaks SPF for that domain -- receivers treat it as a hard failure with no warning.",
    "spf_missing": "No SPF (v=spf1) TXT record was found at this domain at all -- a different problem from spf_lookup_limit (which has a record, just an overcomplicated one). Until one's published, receivers have nothing to check the sending IP against.",
    "dkim_weak_key": "Gmail requires DKIM keys of at least 1024 bits (2048 recommended) for mail sent to personal Gmail accounts.",
    "dkim_alignment_gap": "DMARC only needs one of SPF or DKIM to align-pass, so a domain can look perfectly healthy while DKIM barely ever aligns -- meaning there's no fallback if SPF ever breaks. Usually caused by mail being signed with a mailbox provider's own default key (e.g. Google Workspace's automatic per-tenant DKIM) instead of a custom key published under your own domain.",
    "no_report_history": "This domain has never had a single DMARC report ingested, so every other check here has nothing to go on. This is a live DNS snapshot instead (MX/SPF/DMARC) -- it tells you whether that's because the domain has no custom email at all, is missing basic protection, or is actually configured fine and just hasn't had any real mail volume yet.",
    "mailgun_reputation": "Mailgun's reported bounce or complaint rate for this domain crossed the warning threshold -- worth checking your list quality before sending more. Note: this only reflects providers that feed complaints back to Mailgun (e.g. Yahoo) -- Gmail generally doesn't, so a low number here doesn't mean Gmail recipients are happy too.",
    "mailgun_new_suppressions": "Mailgun automatically suppressed new addresses (bounced or complained) since the last check -- these won't receive mail from you again unless removed from Mailgun's suppression list, and are worth pruning from your Listmonk list too.",
    "mx_split": "A domain's MX records say which servers receive its email. When two different providers share the top priority, every sender picks one at random -- so part of your incoming mail goes to a server that may not hold your mailboxes and bounces it back to the sender. Usually left over from an old setup (e.g. Mailgun's optional receiving records added to a domain that also uses Google Workspace).",
    "google_dkim_not_signing": "Google Workspace signs your team's mail with a generic Google key until someone switches on the domain's own key in Google Admin. That generic signature doesn't count for your domain, so DMARC relies on SPF alone for all that mail -- and SPF breaks whenever an email is forwarded.",
    "pct_not_honoured": "The new DMARC standard (RFC 9989, May 2026) removed pct. A mail provider that has adopted it ignores pct and applies your full policy to all mail that fails DMARC. This was measured from your own reports, not assumed: the provider applied your policy to far more failing mail than pct asked for.",
    "mailgun_throttled": "Gmail (or another big provider) told Mailgun \"not now, try again later\" for some of your mail, and said why: an unusual rate of mail from your sending domain. Mailgun retries on its own, so this normally means a delay, not lost mail -- but Mailgun's own log shows every refusal as a red \"failed\" line even when the retry worked. It happens most to domains that send rarely and then release a whole list within seconds: the provider hasn't seen enough of your mail to trust a sudden burst, even when authentication and spam rates are perfect.",
    "postmaster_compliance": "Google's own verdict (from Postmaster Tools) on one of its published sender requirements for this domain -- this is Gmail telling you directly what's wrong, not an inference from DMARC reports.",
    "postmaster_domain_missing": "Gmail reported seeing real, meaningful mail volume for this domain, but it isn't verified on this Postmaster Tools account -- so its actual Gmail spam rate and compliance verdicts are invisible to every check that depends on Postmaster (unlike DMARC reports, which every domain gets regardless).",
    "chronic_transient_bounce": "A 'temporary' bounce (mailbox full, greylisted, a brief server error) is supposed to be self-healing -- Mailgun/SES keep retrying and never add it to their own suppression list as permanent. Some addresses never actually recover: the same inbox stays full for months, or a filter rejects every send indefinitely. Neither ESP's own suppression handling ever notices this, because each bounce looks fine in isolation -- it's only wrong in aggregate, over time.",
    "ses_reputation_watch": "Amazon SES's own bounce or complaint rate for this domain has crossed the earlier \"watch\" threshold -- not yet at the danger line, but trending the wrong way.",
    "ses_reputation": "Amazon SES's own bounce or complaint rate for this domain crossed the warning threshold, based on real bounce/complaint events from its dedicated configuration set -- worth checking list quality before sending more.",
    "ses_new_suppressions": "SES recorded new bounces or complaints since the last check for this domain's configuration set -- these addresses are effectively dead ends; worth pruning from Listmonk too.",
    "ses_event_backlog": "Amazon SES reports every delivery, open, click and bounce as a separate event, which DMARCTool drains from a queue. When that queue is backed up, the numbers shown here are only a partial count -- a campaign can look like it reached far fewer people than it really did. This clears itself as the queue drains.",
    "ses_rejected": "SES refused to even attempt sending one or more messages -- a pre-send filter (usually reputation or content-based), not a normal bounce from the recipient's own server. More serious than a bounce since the message never left SES at all.",
    "ses_account_health": "A problem with the SES account itself (not one specific domain) -- e.g. its enforcement status isn't Healthy, sending is disabled account-wide, or automatic bounce/complaint suppression is turned off. Affects every domain sending through this SES account.",
    "ses_identity_unverified": "This domain's SES sending identity isn't fully verified. Mail sent through an unverified identity can be rejected outright or sent without proper authentication.",
    "display_name_issue": "A recent newsletter's \"From\" display name looks like it may not follow Gmail's sender guidelines (https://support.google.com/mail/answer/81126) -- e.g. it reads like subject-line/urgency content, is in all caps, contains emoji, or resembles a threaded-reply count.",
    "display_name_inconsistent": "This domain's newsletters have used more than one \"From\" display name. Gmail's guidelines call for \"a consistent, clear, and accurate statement of the sender's identity\" -- inconsistency can look less trustworthy to recipients and spam filters alike.",
    "campaign_compliance_issue": "A recent newsletter is missing something Gmail's sender guidelines require or recommend -- e.g. a working one-click unsubscribe (List-Unsubscribe/List-Unsubscribe-Post headers, mandatory for 5,000+/day senders), a Message-ID, or a subject line that misleadingly starts with \"Re:\"/\"Fwd:\".",
    "subject_spam_risk": "This newsletter's subject line scores high on a spam-trigger-word/formatting heuristic (financial or urgency bait phrases, excessive caps/punctuation/emoji). Best-effort signal, not a certainty -- worth a second look before your next send.",
    "content_spam_risk": "This newsletter's actual body content (fetched from Listmonk) scores high on the same spam-trigger-word/formatting heuristic used for subject lines. Best-effort signal, not a certainty -- worth a second look before your next send.",
    "sending_cadence_irregular": "Gmail's guidance is explicit: \"send email at a consistent rate, avoid sending in bursts.\" This domain's gap between the two most recent newsletters is a lot shorter or longer than its own historical average.",
    "volume_spike": "Your recent daily sending volume is well above your own trailing average. Gmail's guidance is to ramp volume up gradually -- a sudden jump (even of genuinely good mail) can trigger rate limiting or hurt reputation.",
    "safe_browsing_flagged": "Google Safe Browsing has flagged this domain (or a URL on it) as unsafe -- e.g. malware or phishing. This can independently hurt email deliverability and trust, separate from your DMARC/authentication setup.",
    "mta_sts_broken": "MTA-STS (which protects inbound mail to you against TLS downgrade/interception) has a DNS record advertising it, but the actual policy file is missing or invalid -- worse than never setting it up, since it invites mail servers that check for it to find a dangling policy.",
    "untracked_sending_subdomain": "A common sending subdomain (e.g. mail.<domain>) publishes its own DMARC record, separate from this domain's, but isn't tracked here as its own domain. A subdomain's DMARC record and reports are completely independent of its parent's -- if someone set this up for sending, DMARCTool has had zero visibility into it until now.",
    "domain_expiring_soon": "This domain's registration itself (not any DNS record on it) is close to its expiry date. Unlike every other check here, this isn't about DMARC/authentication -- once a domain lapses, its website and all mail (including DMARC reports) stop working immediately, and it can become available for anyone else to register.",
}

# Concrete "what to actually do about it" guidance per action-item category --
# separate from CATEGORY_HELP (which explains *what the problem is*) so alerts
# don't just tell you something's wrong without telling you how to fix it.
CATEGORY_HELP.update({
    "domain_expiry_urgent": "The registration expires within 14 days, or already has. Past expiry, registrars keep the domain in a grace period (usually 30-45 days) during which the website and mail are typically switched off; after that it is released for anyone to register.",
    "domain_status_alert": "The registry's own status for the domain says clientHold/serverHold (taken out of DNS: website and mail offline) or redemptionPeriod/pendingDelete (lapsed, heading for deletion). Urgent whatever the expiry date says.",
    "transfer_lock_off": "The domain's registry status has no clientTransferProhibited (transfer lock). The lock stops anyone moving the domain to another registrar without it first being unlocked in the owner's account -- free, and on by default at most registrars.",
    "cert_expiring_soon": "The website's TLS certificate (domain or www.) has 21 days or less left, or has expired. These certificates normally renew themselves ~30 days before expiry, so this means auto-renewal has been failing for over a week.",
    "domain_blocklisted": "The registered domain itself is on Spamhaus DBL, SURBL or URIBL (black/red) -- domain blocklists spam filters check sender domains and every link in a message against. Separate from the sending-IP blocklists. Each zone passed its own self-test before this was trusted.",
    "dmarc_record_invalid": "The DMARC record's p= is missing or isn't none/quarantine/reject, so receivers treat the record as p=none (RFC 9989): nothing is enforced.",
    "dmarc_subdomains_open": "p= is quarantine/reject but sp=none, so forged mail from any subdomain is let through even though the domain itself is protected.",
    "dmarc_no_rua": "The DMARC record has no rua= reporting address, so no aggregate reports are sent anywhere and Vigil can't see who sends as this domain. Operator-only: it changes nothing about the domain's protection.",
    "spf_invalid": "A permerror somewhere in the SPF tree (RFC 7208): more than one v=spf1 record, an unknown or malformed term, or an include/redirect to a name with no SPF record. Receivers then treat SPF as broken for every message.",
    "spf_pass_all": "The SPF record ends in +all (or a bare all), approving every IP address in the world -- SPF then passes for anyone.",
})


CATEGORY_REMEDIATION = {
    "ramp_recommendation": "Update your domain's DMARC TXT record (_dmarc.<domain>) with the new p=/pct= values yourself, then log the change under Log a manual action in the Manual Log tab so DMARCTool can track it against live DNS.",
    "new_sender": "Check the Known senders table in the Senders tab for this IP's reverse DNS (PTR) and volume. If it's a service you actually use, label it with the \"What is this?\" dropdown there so it stops getting flagged. If you don't recognize it, someone may be spoofing your domain -- consider tightening your DMARC policy (raise pct, or move toward p=reject).",
    "failure_investigation": "In the Known senders table (Senders tab), check whether this IP's hostname (PTR) matches a service you use, and whether it's covered by your SPF record's includes or signs with a DKIM selector your DNS actually publishes (Gmail sender requirements table, Authentication tab). Consistent, high-volume failures from one source are usually a misconfigured ESP integration, not spoofing.",
    "borrowed_sending_identity": "Two options: (1) verify this domain as its own sending domain with the ESP shown (e.g. add it in Mailgun alongside the shared one, publish the SPF/DKIM records it gives you under this domain's own DNS) so it authenticates as itself, or (2) if you don't plan to do that, keep this domain's DMARC policy at p=none (or a low pct) rather than following a ramp-up recommendation -- raising enforcement will only quarantine/reject more of this domain's own mail over time without fixing the underlying cause.",
    "mailgun_foreign_from": "If the other domain really is the site's (another organisation's Ghost or WordPress using this domain's login), give it its own sending domain in Mailgun, for example mails.<its domain>, add the DNS records Mailgun shows for it, and switch the site to that domain's SMTP login. If it isn't the site's own domain, change the site's sender address to one on its own domain: in Ghost, the mail \"from\" setting in config.production.json, or the support address under Settings, Portal.",
    "signup_form_abuse": "If the site doesn't need people to sign up on their own, switch it off: Ghost Admin, Settings, Membership, Access, Subscription access: \"Only people I invite\". If it does, whoever runs the server needs to put bot protection in front of the sign-up form. Then look over the site's newest members for addresses nobody recognises: a company's email filter can click the confirmation link by itself.",
    "dns_drift": "Update your DMARC TXT record to match what you intended. If you changed it on purpose, log it under Log a manual action in the Manual Log tab so this stops being flagged as unexpected drift.",
    "dns_policy_weakened": "Check who/what changed this domain's DMARC TXT record -- your registrar or DNS host's change history can usually show this. If it was intentional, log it under Log a manual action in the Manual Log tab; if you don't recognize the change, treat it as a possible compromise and restore the stronger policy immediately.",
    "data_stale": "Go to the Overview page (the domain list) and use the \"Add new reports\" upload form to bring this domain's data current.",
    "blocklist": "Request delisting directly: Spamhaus -> https://check.spamhaus.org/ (look up the IP, follow its removal link) -- Barracuda -> https://www.barracudacentral.org/rbl/removal-request . Before requesting removal, check for a real cause (compromised sender, sudden spam complaints, or a shared IP with a bad neighbor) or it may relist quickly. Once delisted, the Blocklist column under Known senders (Senders tab) will show Clean again within a few hours.",
    "ptr_issue": "If this is your own dedicated IP (not a shared ESP pool), add or fix its reverse DNS (PTR) record via your hosting/cloud provider's control panel -- for AWS EC2/SES dedicated IPs this means opening an AWS Support case to set a custom PTR. Shared ESP pool IPs (SES, Mailgun) already have this managed for you; this only needs action if it's your own infrastructure. See the PTR/rDNS column under Known senders (Senders tab) for which IP this is.",
    "spf_lookup_limit": "Reduce nested `include:` mechanisms in your SPF record -- remove ESP includes you no longer use, or replace static IP ranges with direct ip4:/ip6: entries instead of an include. See the Gmail sender requirements table in the Authentication tab for the current lookup count.",
    "dkim_weak_key": "Regenerate this DKIM key at 2048-bit: in Google Workspace, Admin Console -> Apps -> Google Workspace -> Gmail -> Authenticate email. For Mailgun/SES-hosted keys, use that provider's domain/DKIM settings to rotate the key. See the Gmail sender requirements table in the Authentication tab for exactly which selector and signing domain this is.",
    "dkim_alignment_gap": "Set up custom DKIM signing (aligned to your own domain) for whichever service is actually sending this mail: Google Workspace -> Admin Console -> Apps -> Google Workspace -> Gmail -> Authenticate email; Mailgun/SES -> that provider's domain/DKIM settings. Publish the CNAME/TXT record it gives you under your own DNS. This is usually a one-time setup per sending service.",
    "no_report_history": "See the message above for exactly what's missing (no email at all, no SPF/DMARC, or just no volume yet) and what to do about it -- the specific fix differs case by case, so it's spelled out there rather than repeated generically here.",
    "mailgun_reputation": "Use the \"Download suppressions\" button at the top of this Deliverability & Spam tab to get a CSV of exactly which addresses recently bounced or complained, prune them from your Listmonk subscriber list, and review your opt-in practices and sending frequency before your next campaign.",
    "mailgun_new_suppressions": "These addresses are now suppressed in Mailgun and won't receive mail -- use the \"Download suppressions\" button at the top of this Deliverability & Spam tab to get the exact list (with reasons and dates) and remove them from your Listmonk list too.",
    # Jev-tested 2026-11-10 (3 drafts): all were fully actionable; this
    # plain-language-first one was least "too technical" (68% vs 80%). The
    # config line can't go -- without it there's nothing concrete to do.
    "mx_split": "In this domain's DNS, delete the MX records of the provider that doesn't hold your mailboxes (the action item names the exact hosts), keeping only your real mail provider's. For Mailgun this only stops Mailgun RECEIVING mail -- sending through Mailgun is unaffected, since that uses the SPF, DKIM and tracking records. MX records usually update within minutes (their TTL); this item clears at the next check.",
    "google_dkim_not_signing": "In admin.google.com: Apps -> Google Workspace -> Gmail -> Authenticate email -> pick this domain. If a key is already set up, click Start authentication and you're done. If not: Generate new record (2048-bit), add the TXT record it shows to this domain's DNS, wait an hour or so, then click Start authentication. This item clears on its own once your reports show Google signing as your domain (usually within two days).",
    "pct_not_honoured": "Check this domain's pass rate on its Overview tab. If its own mail passes cleanly, nothing is lost: set pct=100 so the record says what's really happening. If some of its own mail still fails, add t=y to the record (for example v=DMARC1; p=quarantine; pct=10; t=y). Providers following the new standard then treat the policy as a test and hold back, while older ones keep reading pct. Remove t=y once the failing sender is fixed.",
    "mailgun_throttled": "Nothing to clean up: these people are fine and should stay on your list. The fix is to send each newsletter out a bit more slowly, in small batches over half an hour instead of all at once, because Gmail is wary of a sudden burst from a sender it rarely hears from. It is a one-time change on the Ghost server. For whoever manages that server: add \"bulkEmail\": {\"batchSize\": 50, \"targetDeliveryWindow\": 1800000} to config.production.json and restart Ghost. If any messages never got through, or the reason mentions authentication rather than rate, check this domain's Gmail Postmaster data before the next send.",
    "ses_reputation_watch": "No urgent action yet -- but check the \"Download suppressions\" CSV for this configuration set to see if a pattern is forming, and consider slowing send frequency until the rate settles back down.",
    "ses_reputation": "Use the \"Download suppressions\" button at the top of this Deliverability & Spam tab to get a CSV of this configuration set's bounce/complaint addresses, prune them from Listmonk, and review list quality and send frequency before your next campaign.",
    "ses_new_suppressions": "These addresses are now suppressed in SES and won't receive further mail -- use the \"Download suppressions\" button at the top of this Deliverability & Spam tab to get the exact list and remove them from Listmonk too.",
    "ses_event_backlog": "Usually nothing to do -- it drains on its own within a few hours. If the number keeps growing between refreshes, the drain budget is too small for your sending volume: raise \"How long to spend collecting SES events\" in Settings. Until it clears, treat delivery/open/click counts as incomplete rather than wrong.",
    "ses_rejected": "Check the AWS SES Console -> Reputation dashboard and CloudWatch logs around the time of the rejection for the specific reason. Common causes: account-level sending pause, suspected malware/phishing content, or a sudden reputation drop. If this keeps happening, contact AWS Support before sending more.",
    "ses_account_health": "Check the AWS SES Console -> Account dashboard / Reputation for the specifics. If enforcement status isn't Healthy, AWS Support can usually clarify why. If auto-suppression is off, turn it back on under Account dashboard -> Suppression list settings.",
    "ses_identity_unverified": "Check AWS SES Console -> Identities for this domain. If verification is pending, confirm the required DNS records (TXT/CNAME/MX depending on method) are actually published. If sending is disabled, check for a policy violation notice from AWS.",
    "display_name_issue": "In Listmonk, edit this campaign's (or the default) \"From\" name to be a plain, consistent statement of who you are -- e.g. your organization name -- rather than subject-line wording, all-caps, emoji, or a reply-count-style suffix.",
    "display_name_inconsistent": "In Listmonk, standardize the \"From\" name used across all campaigns for this domain (Settings -> Mailserver, or per-campaign if overridden) to one consistent name.",
    "campaign_compliance_issue": "In Listmonk, check Settings -> Mailserver for unsubscribe-header configuration, and confirm each campaign's subject doesn't accidentally start with \"Re:\"/\"Fwd:\". Most of this is a one-time Listmonk configuration fix, not a per-campaign task.",
    "subject_spam_risk": "Reword the subject to describe the actual newsletter content plainly, avoiding urgency/financial bait phrasing, ALL CAPS, and excessive punctuation or emoji -- see the flagged words/phrases in the detail above for exactly what to change.",
    "content_spam_risk": "In Listmonk, edit this campaign's body to remove or reword the flagged phrases/formatting -- see the detail above for exactly what to change.",
    "sending_cadence_irregular": "If this was intentional (a planned schedule change), no action needed -- it'll stop flagging once your baseline catches up. If not, try to keep future sends on a more consistent schedule going forward.",
    "volume_spike": "If this jump was intentional (a planned campaign), no action needed -- it should stop flagging once your baseline catches up. If it wasn't intentional, check for a misconfigured automation/loop in Listmonk or your ESP that's resending or duplicating messages. Either way, avoid stacking another big increase on top of this one until it settles.",
    "safe_browsing_flagged": "Check https://transparencyreport.google.com/safe-browsing/search for the specific flagged URL/reason. If it's your own website, scan for and remove malware/injected content, then request a review in Google Search Console. If it's a third-party link in a footer/widget you don't control, remove it.",
    "mta_sts_broken": "Either fix the policy file at https://mta-sts.<domain>/.well-known/mta-sts.txt so it's reachable and valid (mode: enforce/testing/none, at least one mx: line, a max_age), or remove the _mta-sts DNS TXT record entirely if you don't intend to use MTA-STS right now -- a record with no working policy is worse than neither.",
    "lookalike_domain": "Look at each one and decide: is it an unrelated business that happens to own a similar name, or is it imitating you? For the innocent ones, press \"Mark as known\" so they stop being counted. For a genuine imitation, the options are to report it to the registrar (look up who registered it, then use their abuse contact), warn your supporters that you only ever email from your real domain, and -- if the name matters to your organization -- register the closest variants yourself so nobody else can. There is nothing to change in your own DNS for this.",
    "rua_unauthorized": "Publish ONE wildcard TXT record on the domain that collects your reports and every tracked domain is covered at once: name `*._report._dmarc.<collecting domain>`, value `v=DMARC1`. For example, if all your domains report to dmarc-reports@aikyamfellows.org, add `*._report._dmarc.aikyamfellows.org` with the value `v=DMARC1` in aikyamfellows.org's DNS. Per-domain records (`<reporting domain>._report._dmarc.<collecting domain>`) also work but you'd need one for every domain. Nothing is broken until you do this -- reports are still arriving -- so it's housekeeping, not an emergency.",
    "dns_missing": "Publish a DMARC TXT record at _dmarc.<your domain> in your DNS host's control panel. A safe starting point: \"v=DMARC1; p=none; rua=mailto:you@yourdomain.com\" -- p=none only monitors, it doesn't block anything, so it's safe to publish immediately. Once it's live (can take a few minutes to an hour to propagate), log it under Log a manual action in the Manual Log tab.",
    "dns_multiple": "Your DNS host has more than one TXT record at _dmarc.<your domain> -- mail providers can't tell which one to trust and may ignore your policy entirely as a result. Open your DNS control panel, list all TXT records for that exact name, and delete all but one (merge their content first if they differ). Most registrars show every record for a name on one screen, so this is usually a one-time cleanup.",
    "spf_missing": "Publish an SPF TXT record at your domain's apex (not a subdomain) listing everything that sends mail as you -- e.g. \"v=spf1 include:_spf.google.com include:mailgun.org ~all\" adjusted for whichever of Google Workspace/SES/Mailgun/etc. you actually use. Each provider's own setup docs give you the exact include: value to add. See the Gmail sender requirements table above once it's published to confirm it's being read correctly.",
    "dkim_missing": "Turn on DKIM signing in whichever service sends as this domain (Google Workspace: Admin Console -> Apps -> Google Workspace -> Gmail -> Authenticate email; SES: Identities -> this domain -> DKIM; Mailgun: Domain settings -> DNS records), then publish the CNAME/TXT record it gives you. This is usually a one-time setup per sending service, not something that needs redoing per campaign.",
    "postmaster_domain_missing": "This tool registers and attempts to verify the domain in Postmaster Tools automatically each cycle -- if that already succeeded (reusing ownership proof the account already held), no DNS change is needed at all and this clears itself on the next refresh. If a DNS TXT record is shown in the detail above, add it exactly as shown at your DNS host; the tool then completes verification for you on the next check, with no need to open postmaster.google.com.",
    "chronic_transient_bounce": "Download the suppressions CSV on this domain's page -- these addresses are now included in it alongside the permanent bounces you already prune. Remove them from Listmonk/Ghost the same way. Leave them alone in Mailgun/SES's own suppression handling; this is only about your own subscriber list.",
    "untracked_sending_subdomain": "Check with whoever manages sending for this domain to confirm whether this subdomain is actually in use. If it is: make sure its DMARC record has a rua= reporting address (see the detail above for whether it's missing), then just let DMARCTool ingest reports for it -- adding a subdomain works exactly like any other domain, no special setup needed. If it's not in use / was a leftover from something abandoned, no action needed beyond knowing it's there.",
    "domain_expiring_soon": "Renew the domain now, at whichever registrar it's registered with (see the detail above for which one) -- most registrars let you renew any time before expiry, even years in advance. If auto-renew is available and the card on file is current, turning it on avoids this happening again.",
}

# postmaster_compliance items all share one category, but the fix depends on
# *which* Postmaster requirement failed -- that's embedded in the action
# item's ref_key ("<postmaster_domain>:<REQUIREMENT>"), not the category itself.
CATEGORY_REMEDIATION.update({
    "domain_expiry_urgent": "Renew at the registrar named in the detail today. If it has already expired, renew it now -- inside the grace period renewal is normal price; after it, a redemption fee applies and then the name is released. Turn on auto-renew with a current card while you're there.",
    "domain_status_alert": "Log in at the registrar (or ask the client to). clientHold is usually unpaid renewal, an unverified contact email (ICANN verification) or an abuse report -- the registrar's dashboard says which. serverHold is the registry itself; the registrar has to raise it. redemptionPeriod: restore it now (fee applies). pendingDelete: can no longer be restored; watch for it to drop and re-register.",
    "transfer_lock_off": "At the registrar, turn on Domain lock / Transfer lock / Registrar lock for this domain (free). It shows as clientTransferProhibited in the registry status on the next daily check.",
    "cert_expiring_soon": "Find who serves the website (Cloudflare, Netlify, Vercel, the web host) and renew or re-issue the certificate there; check why auto-renewal stopped (a changed DNS record, a failed HTTP challenge, a lapsed hosting plan). This item clears on the next daily check once the new certificate is live.",
    "domain_blocklisted": "Look the domain up on each list's own page (Spamhaus: check.spamhaus.org; SURBL: surbl.org/surbl-analysis; URIBL: admin.uribl.com) to see why, fix the cause first (compromised page, link in a newsletter, sending to a bad list), then request removal there.",
    "dmarc_record_invalid": "Fix the p= tag in _dmarc.<domain> to none, quarantine or reject (keep the current intended policy).",
    "dmarc_subdomains_open": "Remove sp=none from _dmarc.<domain> (subdomains then follow p=), or set sp=quarantine / sp=reject.",
    "dmarc_no_rua": "Add rua=mailto:dmarc-reports@aikyamfellows.org to _dmarc.<domain> so reports reach Vigil.",
    "spf_invalid": "Fix what the detail names: merge duplicate v=spf1 records into one, correct the malformed term, or remove the include of the name that has no SPF record.",
    "spf_pass_all": "Change the ending to ~all (the right ending for a domain that sends mail; see the Settings roadmap). Never leave +all.",
})


POSTMASTER_REQUIREMENT_REMEDIATION = {
    "SPF_AND_DKIM": "Check the Authentication tab -- make sure SPF and DKIM are both published and passing for your actual sending infrastructure, not just your primary domain.",
    "DMARC_ALIGNMENT": "Your DKIM or SPF signing domain doesn't align closely enough with your header From: domain. Check the Authentication tab's SPF/DKIM entries -- the signing/envelope domain should be your domain or a subdomain of it.",
    "ENCRYPTION": "Some of your mail isn't using TLS in transit. In Google Workspace: Admin Console -> Apps -> Google Workspace -> Gmail -> Compliance -> Require TLS. For SES/Mailgun, set the sending configuration set's TLS policy to Required.",
    "DNS_RECORDS": "Your sending IP's reverse DNS (PTR) isn't set up correctly -- see the PTR/rDNS column under Known Senders in the Senders tab for which IP and what's wrong.",
    "ONE_CLICK_UNSUBSCRIBE": "Make sure your bulk sender (Listmonk/Mailgun/SES) includes both List-Unsubscribe and List-Unsubscribe-Post: List-Unsubscribe=One-Click headers on every campaign message.",
    "HONOR_UNSUBSCRIBE": "Confirm unsubscribe requests from Listmonk/Mailgun/SES are actually being processed and suppressed promptly, not just recorded.",
    # DELIVERABILITY is handled entirely in postmaster_remediation() below -- its
    # advice depends on the specific reason code, not a single static message.
}


def category_remediation(category):
    return CATEGORY_REMEDIATION.get(category)


def _causal_sender_note(causal_senders):
    """Appended to DMARC-alignment-adjacent remediation text when a currently-
    failing sender (same one that would already have its own open
    failure_investigation item) could plausibly explain the flag -- names the
    specific IP AND its guess_sender_identity() verdict inline, so this note
    is self-contained rather than sending the reader to go cross-reference
    the matching action item and the Known Senders table separately."""
    if not causal_senders:
        return ""
    bullets = "\n".join(
        f"• {c['source_ip']} ({c['pass_rate']:.0%} pass, {c['total']} msgs) -- {c['icon']} {c['headline']}"
        for c in causal_senders
    )
    return f"\n\nDMARCTool also found a currently-failing sending source that may be causing this:\n{bullets}"


def postmaster_remediation(ref_key, current_p=None, current_pct=None, current_spam_rate=None,
                            reason=None, google_volume=None, window_days=None, causal_senders=None):
    """DMARC_POLICY, USER_REPORTED_SPAM_RATE, and DELIVERABILITY get a domain-specific
    answer built from what DMARCTool already knows (live DNS policy, current spam rate,
    actual Gmail-seen message volume, and -- for DELIVERABILITY -- the specific reason
    code) instead of generic boilerplate. Two real gaps this closes:
      - "publish a policy" is wrong advice for a domain that already has one (Google's
        bar is *enforcing at a meaningful percentage*, not merely "a record exists").
      - "fix whichever requirement is flagged" is circular/useless when DELIVERABILITY
        is the *only* thing flagged and every other requirement is already COMPLIANT --
        which is exactly what MESSAGE_VOLUME_LOW means: nothing is misconfigured, Gmail
        just hasn't seen enough mail from this domain to score it confidently yet.
    """
    if not ref_key or ":" not in ref_key:
        return None
    requirement = ref_key.rsplit(":", 1)[-1]

    if requirement == "DMARC_POLICY":
        if current_p:
            if current_p == "none" or (current_pct is not None and current_pct < 100):
                detail = f"p={current_p}" + (f", pct={current_pct}" if current_pct is not None else "")
                return (f"You already have a DMARC policy ({detail}) -- Google's bar for this requirement is "
                        f"actively enforcing at a meaningful percentage, not just having a record published. "
                        f"Check the Overview tab's recommendation for whether it's safe to raise enforcement "
                        f"(move off p=none, or ramp pct toward 100).")
            return (f"You already have an enforcing DMARC policy (p={current_p}, pct={current_pct}) -- if Google "
                    f"still flags this, it may be seeing a different record than expected (reporting lag, or a "
                    f"stale cached lookup). Check the Authentication tab's DNS vs. reports section for a mismatch.")
        return "No DMARC record found for this domain. Publish one in DNS -- p=none is a fine starting point (see the Authentication tab)."

    if requirement == "USER_REPORTED_SPAM_RATE":
        # At/below Google's recommended 0.10% ceiling, a "needs work" verdict is
        # about low Gmail volume/data confidence, not real complaints -- saying
        # "you're being marked as spam" at 0.000% is just wrong and alarming.
        if current_spam_rate is not None and current_spam_rate <= 0.001:
            return (f"Your measured spam rate ({current_spam_rate:.3%}) is within Google's recommended range -- this "
                    f"\"needs work\" verdict is about Gmail not having enough volume from this domain to score it "
                    f"confidently, not people marking your mail as spam. It typically clears on its own as consistent "
                    f"sending builds up; if everything else here is Compliant, there's nothing to actively fix.")
        rate_note = f" (currently {current_spam_rate:.3%})" if current_spam_rate is not None else ""
        return (f"Gmail users are marking your mail as spam more than recommended{rate_note}. Use the "
                f"\"Download suppressions\" button in this Deliverability & Spam tab (if you send via Mailgun/SES) "
                f"to see which addresses are bouncing or complaining, review consent/opt-in practices and sending "
                f"frequency, and prune non-engaged or complaining recipients from Listmonk.")

    if requirement == "DELIVERABILITY":
        if reason == "MESSAGE_VOLUME_LOW":
            volume_note = ""
            if google_volume is not None and window_days is not None:
                volume_note = f" Gmail has seen about {google_volume} message(s) from this domain in the last {window_days} days -- "
            return (f"This isn't a misconfiguration -- it means Gmail doesn't have enough sustained volume from "
                    f"this domain yet to confidently score its deliverability.{volume_note}Google doesn't publish "
                    f"an exact threshold, but consistent, regular sending (not just occasional bursts) is what "
                    f"builds that confidence over time. If every other requirement above is Compliant, there's "
                    f"nothing to actively fix here -- it typically clears on its own as real volume accumulates, "
                    f"or you can safely ignore it if this domain isn't meant to send much.")
        if reason == "SENDER_NOT_COMPLIANT":
            return ("This is Google's overall verdict combining every requirement above -- check which specific "
                    "one(s) in the table are marked Needs work and fix those; this clears on its own once they do."
                    + _causal_sender_note(causal_senders))
        return "This is Google's overall verdict combining every requirement above -- fix whichever specific one(s) are flagged NEEDS_WORK and this should clear on its own."

    if requirement in ("DMARC_ALIGNMENT", "SPF_AND_DKIM"):
        return (POSTMASTER_REQUIREMENT_REMEDIATION.get(requirement) or "") + _causal_sender_note(causal_senders)

    return POSTMASTER_REQUIREMENT_REMEDIATION.get(requirement)


POSTMASTER_REQUIREMENT_LABELS = {
    "SPF_AND_DKIM": "SPF and DKIM",
    "DMARC_ALIGNMENT": "DMARC alignment",
    "DMARC_POLICY": "DMARC policy",
    "ENCRYPTION": "TLS encryption",
    "USER_REPORTED_SPAM_RATE": "Spam rate",
    "DNS_RECORDS": "DNS records (PTR/FCrDNS)",
    "ONE_CLICK_UNSUBSCRIBE": "One-click unsubscribe",
    "HONOR_UNSUBSCRIBE": "Honors unsubscribe requests",
    "DELIVERABILITY": "Overall deliverability",
}


def postmaster_requirement_label(requirement):
    return POSTMASTER_REQUIREMENT_LABELS.get(requirement, requirement)

CLASSIFICATION_LABELS = {
    "unclassified": "Not yet identified",
    "ses_newsletter": "Bulk/newsletter sender (Amazon SES)",
    "ses_pool": "Amazon SES sending pool",
    "mailgun": "Bulk/newsletter sender (Mailgun)",
    "workspace": "Google Workspace mail",
    "primary_domain": "Regular company email",
    "suspicious": "Suspicious (spam or spoofing)",
    "ignored": "Ignored (marked as fine)",
}

CLASSIFICATION_HELP = {
    "unclassified": "We don't have a label for this sender yet -- if it's not something you recognize, it's worth checking.",
    "ses_newsletter": "This sender signs its mail as your mails.<domain> subdomain, matching your bulk/newsletter sending setup.",
    "ses_pool": "Manually labeled as part of your Amazon SES sending pool.",
    "mailgun": "This sender's reverse DNS (PTR) resolves to Mailgun's own mailgun.net infrastructure.",
    "workspace": "Manually labeled as Google Workspace mail.",
    "primary_domain": "This sender signs its mail using your main domain name directly (often regular company mailbox traffic).",
    "suspicious": "You've flagged this sender as suspicious, spam, or a spoofing attempt. If this exact IP ever shows up on another domain you track, that domain's \"What is this?\" guess will call out this label as a warning.",
    "ignored": "You've marked this sender as fine -- it won't be called out again.",
}

DNS_STATUS_LABELS = {
    "ok": "Checked",
    "missing": "No DMARC record found",
    "multiple": "Conflicting records found",
    "inherited": "Covered by the main domain's record",
    "invalid": "Record has an invalid policy",
    "lookup_failed": "Could not check (DNS lookup failed)",
    "unknown": "Not checked yet",
}

DNS_STATUS_HELP = {
    "ok": "We successfully read your domain's DMARC DNS record.",
    "missing": "Your domain has no DMARC record at all right now -- it is not protected against spoofing (unless a parent domain covers it).",
    "multiple": "More than one DMARC record exists for this domain. Mail providers won't know which one to trust and may ignore both -- worth cleaning up in DNS.",
    "inherited": "This subdomain has no DMARC record of its own, so receivers apply the main domain's record to it (its sp= setting if it has one, otherwise its p=). That is a normal, protected setup.",
    "invalid": "The record's p= policy isn't none, quarantine or reject, so receivers treat the whole record as asking for no protection.",
    "lookup_failed": "The DNS lookup didn't get an answer (a timeout, or the domain's DNS servers returned an error). That says nothing about whether the record exists; it is checked again on the next run.",
    "unknown": "We haven't run a DNS check for this domain yet.",
}

SETTINGS_META = {
    "min_pass_rate": {
        "label": "Pass rate needed to move forward",
        "help": "How good does your recent pass rate need to be before it's considered safe to tighten enforcement further?",
        "example": "0.99 means 99% of your mail must be passing authentication. Enter as a fraction, not a percentage (99% = 0.99).",
    },
    "low_pass_rate": {
        "label": "Pass rate that triggers a warning",
        "help": "If your recent pass rate drops below this, we recommend pausing and investigating instead of tightening further.",
        "example": "0.95 means below 95% pass, something is likely wrong and worth a look before continuing.",
    },
    "min_days_stable": {
        "label": "Days to hold steady before the next step",
        "help": "How many days your current setting needs to stay unchanged, with a good pass rate, before we suggest moving to the next step.",
        "example": "14 means two full weeks of good results at the current setting before recommending a change.",
    },
    "rolling_window_days": {
        "label": "Days of recent data to look at",
        "help": "How many days of your most recent reports we average together to calculate your current pass rate.",
        "example": "21 means we look at the last three weeks of mail, not your entire history.",
    },
    "min_volume_for_recommendation": {
        "label": "Minimum mail volume to trust the numbers",
        "help": "Small domains sometimes send very few emails in a given window -- a 100% (or 0%) pass rate on 2 emails doesn't mean much. Below this many messages, we say 'not enough data' instead of guessing.",
        "example": "50 means we want to see at least 50 emails in the window before making a recommendation.",
    },
    "health_score_min_volume": {
        "label": "Minimum volume to trust the health score",
        "help": "Below this many messages/attempts in the last 30 days, a signal (DMARC pass rate, or bounce/complaint rate) counts as 'not enough data' instead of a real score. Without this, a quiet domain with no recent DMARC reports would look like it's failing 100% of its mail, and a single stray bounce with nothing else sent would look like a 100% bounce rate.",
        "example": "50 means we want to see at least 50 messages/attempts before trusting that particular rate.",
    },
    "pct_watch_max_days": {
        "label": "pct watch -- furthest back to look",
        "help": "The new DMARC standard (RFC 9989, May 2026) dropped pct, so a mail provider that adopts it applies your full policy no matter what pct says. Each provider is judged on its most recent failing emails (see the next setting), reaching back at most this many days to find them. If one stops treating pct as a percentage, every domain using a partial pct gets flagged.",
        "example": "120 means a provider with too few recent failing emails is judged on up to the last 120 days of reports.",
    },
    "pct_watch_min_failing": {
        "label": "pct watch -- minimum failing emails before judging a provider",
        "help": "Each provider is judged on its most recent emails that failed DMARC under a partial pct, this many of them. Fewer than that and a handful of messages could swing the percentage either way; using only the most recent ones means a change shows up quickly.",
        "example": "30 means each provider is judged on its latest 30 such emails.",
    },
    "ramp_steps": {
        "label": "Enforcement ladder (percent steps)",
        "help": "The sequence of enforcement percentages you move through over time, from lightest to full enforcement.",
        "example": "10,25,50,100 means: start enforcing on 10% of mail, then 25%, then 50%, then all of it. Comma-separated, no spaces.",
    },
    "new_sender_window_days": {
        "label": "\"New sender\" window",
        "help": "A sending source counts as new (and gets flagged for review) if it was first seen within this many days.",
        "example": "14 means anything first seen in the last two weeks is treated as new.",
    },
    "high_volume_fail_threshold": {
        "label": "Message count that makes a failure worth flagging",
        "help": "A sending source needs at least this many messages before a high failure rate gets flagged as worth investigating (avoids flagging one-off blips).",
        "example": "20 means a sender needs 20+ messages before we'll flag it for failing too often.",
    },
    "high_fail_rate_threshold": {
        "label": "Failure rate that triggers a flag",
        "help": "Combined with the message count above: if a sender's pass rate falls below this, it gets flagged as worth investigating.",
        "example": "0.5 means fewer than half its messages are passing authentication.",
    },
    "stale_days_threshold": {
        "label": "Days without new reports before warning you",
        "help": "If no new DMARC reports have been ingested for a domain in this many days, we'll remind you to re-run ingestion.",
        "example": "3 means you'll get a reminder if it's been 3+ days since the last report came in.",
    },
    "blocklist_min_volume": {
        "label": "Minimum mail volume to bother checking a sender for blocklisting",
        "help": "One-off/stray IPs that sent you a handful of messages aren't worth checking against public spam blocklists. Only senders with at least this many total messages get checked.",
        "example": "50 means a sending IP needs 50+ total messages before we check it against blocklists.",
    },
    "blocklist_recent_days": {
        "label": "\"Still sending\" window for blocklist checks",
        "help": "Only senders seen sending within this many days get checked against blocklists -- no point repeatedly checking IPs that stopped sending long ago.",
        "example": "30 means a sender must have sent something in the last 30 days to be checked.",
    },
    "blocklist_recheck_hours": {
        "label": "Minimum gap between blocklist re-checks",
        "help": "An IP already checked within this many hours is skipped (and its last known status just carries forward) -- avoids re-querying the same IPs every time you click \"Run checks now\".",
        "example": "4 means clicking refresh twice within 4 hours only actually re-checks new/expired IPs, not everything.",
    },
    "compliance_recheck_hours": {
        "label": "Minimum gap between PTR/SPF/DKIM re-checks",
        "help": "PTR, SPF, and DKIM records change far less often than blocklist status, so these are cached longer between checks.",
        "example": "24 means these only get re-checked about once a day, even if you click refresh more often.",
    },
    "spf_lookup_warn_threshold": {
        "label": "SPF lookup count that triggers a warning",
        "help": "SPF hard-fails once a domain's record needs more than 10 DNS lookups to evaluate. We warn before you hit that wall so you can fix it before it silently breaks.",
        "example": "8 means you'll get a warning once your SPF setup needs 8+ of its 10 allowed lookups.",
    },
    "dkim_min_bits": {
        "label": "Minimum acceptable DKIM key size (bits)",
        "help": "Gmail's published minimum for RSA DKIM keys sent to personal Gmail accounts. Keys below this get flagged as weak.",
        "example": "1024 is Gmail's hard minimum; Google recommends 2048 if your provider supports it.",
    },
    "dkim_alignment_min_volume": {
        "label": "DKIM alignment check -- minimum mail volume",
        "help": "Below this many messages in the window, we don't have enough data to trust the DKIM-alignment rate.",
        "example": "20 means we want at least 20 messages before judging whether DKIM is aligning.",
    },
    "dkim_alignment_window_days": {
        "label": "DKIM alignment check -- lookback window (days)",
        "help": "How many days of recent reports to look at when measuring what fraction of mail has DKIM actually aligning.",
        "example": "30 means the last month of reports.",
    },
    "dkim_alignment_min_rate": {
        "label": "DKIM alignment check -- minimum acceptable rate",
        "help": "Below this fraction of mail having DKIM actually align (the receiver's own verdict, not just SPF), flag it -- DMARC only needs one of SPF or DKIM to pass, so a domain can look healthy overall while having no DKIM fallback at all.",
        "example": "0.5 means flag it if less than half your mail has DKIM aligning.",
    },
    "mailgun_recheck_hours": {
        "label": "Minimum gap between Mailgun API polls",
        "help": "How often we re-fetch stats and suppression lists from Mailgun's API. Kept longer than the local DNS checks since it's a real API call against your account.",
        "example": "6 means Mailgun data refreshes at most every 6 hours, even if you click refresh more often.",
    },
    "mailgun_stats_window_days": {
        "label": "Mailgun stats lookback window",
        "help": "How many days of delivered/bounced/complained/unsubscribed history to pull from Mailgun each time.",
        "example": "30 means the numbers shown reflect the last 30 days, not your all-time totals.",
    },
    "mailgun_events_window_days": {
        "label": "Mailgun sender-identity breakdown lookback window",
        "help": "How many days of Mailgun's own event log to pull to break bounces/deliveries down by the real \"From\" identity that sent them -- useful when one Mailgun account is shared across several websites or campaigns. Kept shorter than the stats window since it's a heavier per-domain pull.",
        "example": "7 means the breakdown reflects the last 7 days, not your full stats window.",
    },
    "mailgun_bounce_rate_warn": {
        "label": "Mailgun bounce rate that triggers a flag",
        "help": "If the share of accepted mail that permanently bounced goes above this, you'll get an action item -- high bounce rates are the clearest sign of a stale list.",
        "example": "0.05 means a flag once 5% or more of your mail bounces.",
    },
    "mailgun_complaint_rate_warn": {
        "label": "Mailgun complaint rate that triggers a flag",
        "help": "If the share of accepted mail marked as spam (via providers that report it back to Mailgun) goes above this, you'll get an action item.",
        "example": "0.001 means a flag once 0.1% or more of your mail gets marked as spam.",
    },
    "mailgun_min_volume_for_rate": {
        "label": "Minimum emails before a bounce/complaint rate is flagged",
        "help": "A percentage means nothing on tiny volume -- 1 bounce out of 11 emails is '9%' but not a real problem. The bounce/complaint flag stays quiet until at least this many emails were accepted in the window, so you only hear about rates that are actually meaningful. Doesn't affect the numbers shown, only whether they raise an action item.",
        "example": "50 means a bounce/complaint rate won't be flagged unless you sent at least 50 emails in the window.",
    },
    "mailgun_throttle_lookback_days": {
        "label": "How long a \"provider delayed your mail\" item stays open",
        "help": "When Gmail (or another provider) temporarily slows down mail from one of your Mailgun domains, you get an action item. It closes on its own once this many days pass without it happening again. Kept longer than Mailgun's own ~5-day log so a monthly newsletter's item doesn't disappear before anyone sees it.",
        "example": "14 means the item stays up for two weeks after the last time a provider slowed your mail down.",
    },
    "postmaster_recheck_hours": {
        "label": "Minimum gap between Postmaster Tools polls",
        "help": "How often we re-fetch spam rate and compliance status from Google. Postmaster Tools' own data is aggregated/lagged by about a day, so polling more often than this wouldn't show anything new.",
        "example": "24 means Postmaster data refreshes at most once a day.",
    },
    "postmaster_stats_window_days": {
        "label": "Postmaster spam-rate lookback window",
        "help": "How many days of Gmail-reported spam-rate history to pull each time.",
        "example": "30 means the number shown reflects the last 30 days, not all-time.",
    },
    "postmaster_missing_min_volume": {
        "label": "Minimum Gmail volume before flagging a domain as missing from Postmaster",
        "help": "A domain that barely touches Gmail isn't worth registering in Postmaster Tools. This is the minimum number of messages Gmail must have reported seeing (in the window below) before the reminder to add the domain appears.",
        "example": "50 means the reminder only appears once Gmail has reported at least 50 messages for that domain.",
    },
    "postmaster_missing_recent_days": {
        "label": "Lookback window for that Gmail volume check",
        "help": "How many days of Gmail-reported mail (from DMARC reports) to add up when deciding whether a domain sends enough to be worth registering in Postmaster Tools.",
        "example": "30 means it looks at the last 30 days of Gmail-reported volume.",
    },
    "chronic_transient_min_occurrences": {
        "label": "Sends before a 'temporary' bounce counts as chronic",
        "help": "An address that keeps bouncing 'temporarily' across this many separate newsletters, without ever succeeding, gets flagged as effectively dead. Covers SES, and Mailgun full inboxes (which Mailgun never adds to its own bounce list, so they're tried again every send) -- Mailgun ones are counted from the day this tool started keeping them, 11 Nov 2026.",
        "example": "3 means an address that has bounced temporarily on 3 or more different sends gets flagged.",
    },
    "chronic_transient_min_days": {
        "label": "Days before a 'temporary' bounce counts as chronic",
        "help": "A genuinely temporary problem (mailbox full, greylisting) should clear up quickly. An address still bouncing 'temporarily' after this many days, with no successful delivery in between, gets flagged as effectively dead.",
        "example": "90 means an address still failing after 90 days gets flagged, even with only one recorded bounce.",
    },
    "email_verifier_from_address": {
        "label": "Email checker -- MAIL FROM address",
        "help": "The Email checker (sidebar) probes a mail server with a real SMTP conversation before it can tell you whether an address exists. This is the sender address it presents while doing that -- use a real address on a domain you control. It doesn't need to be deliverable itself, but some mail servers reject an obviously fake one outright, so a real domain works better than a placeholder.",
        "example": "verify@yourdomain.org",
    },
    "email_verifier_helo_name": {
        "label": "Email checker -- HELO/EHLO hostname",
        "help": "The hostname the Email checker announces itself as at the start of that same conversation. Doesn't need to actually resolve to this machine -- just needs to look like a real hostname, not a placeholder.",
        "example": "mail.yourdomain.org",
    },
    "email_verifier_timeout_seconds": {
        "label": "Email checker -- SMTP timeout (seconds)",
        "help": "How long to wait for a mail server to respond before giving up on one address and calling it 'unknown'.",
        "example": "10 means give up after 10 seconds of no response.",
    },
    "email_verifier_max_workers": {
        "label": "Email checker -- addresses checked at once (CSV batches)",
        "help": "How many addresses to probe in parallel during a CSV batch upload. Higher is faster but hits more mail servers at once -- keep this modest. A burst of connections can trigger real throttling from your own network/ISP, not just look like abuse to the mail provider being checked (seen live: a heavy test session started timing out even a plain connection to Gmail).",
        "example": "3 means up to 3 addresses are being probed simultaneously. Lower this further if you notice a cluster of 'unknown' results appearing together -- that pattern points at throttling, not real bad addresses.",
    },
    "email_verifier_cache_hours": {
        "label": "Email checker -- don't re-check within (hours)",
        "help": "An address checked within this many hours reuses the cached result instead of probing the mail server again -- makes repeat CSV uploads (the same list, cleaned a little more each time) fast and doesn't hammer the same servers repeatedly.",
        "example": "168 means 7 days -- re-uploading the same list within a week reuses prior results.",
    },
    "email_verifier_max_batch_rows": {
        "label": "Email checker -- max addresses per upload",
        "help": "A CSV/list upload with more addresses than this is refused outright, with a message telling you the limit -- a safety ceiling so an accidental huge upload (e.g. a teammate with dashboard access, or the wrong file) can't tie up the checker or your network for hours without you deciding that's actually what you want. Raise it here first if you deliberately intend to check a bigger list.",
        "example": "2000 means anything over 2,000 addresses in one upload is rejected until you raise this.",
    },
    "ses_stats_window_days": {
        "label": "SES bounce/complaint rate lookback window",
        "help": "How many days of DMARCTool's own accumulated SES event counts to sum when computing the rate shown (SES itself has no on-demand stats API -- this is built entirely from events we've captured).",
        "example": "30 means the rate reflects the last 30 days of events DMARCTool has seen since you set up the SNS/SQS pipeline.",
    },
    "ses_bounce_rate_watch": {
        "label": "SES bounce rate that triggers an early watch flag",
        "help": "A softer, earlier warning than the main bounce flag below -- worth keeping an eye on, not yet urgent.",
        "example": "0.02 means a soft flag once 2% or more of your mail bounces.",
    },
    "ses_bounce_rate_warn": {
        "label": "SES bounce rate that triggers a flag",
        "help": "If the share of delivered mail that bounced (for a domain's dedicated configuration set) goes above this, you'll get an action item.",
        "example": "0.05 means a flag once 5% or more of your mail bounces.",
    },
    "ses_complaint_rate_watch": {
        "label": "SES complaint rate that triggers an early watch flag",
        "help": "A softer, earlier warning than the main complaint flag below -- worth keeping an eye on, not yet urgent.",
        "example": "0.0008 means a soft flag once 0.08% or more of your mail gets marked as spam.",
    },
    "ses_complaint_rate_warn": {
        "label": "SES complaint rate that triggers a flag",
        "help": "If the share of delivered mail marked as spam goes above this, you'll get an action item.",
        "example": "0.001 means a flag once 0.1% or more of your mail gets marked as spam.",
    },
    "ses_drain_seconds": {
        "label": "How long to spend collecting SES events (seconds)",
        "help": "SES reports every delivery, open, click and bounce as a separate event, and DMARCTool drains them from a queue in the background. This is how long one background drain may run. If the queue keeps growing between refreshes, raise this -- too low and campaign numbers lag behind reality for days.",
        "example": "300 means each background run spends up to 5 minutes collecting events (roughly 25,000 at typical speed).",
    },
    "ses_drain_seconds_interactive": {
        "label": "How long the \"Refresh now\" button spends collecting SES events (seconds)",
        "help": "Same as above, but for the manual \"Refresh now\" button, which you're waiting on. Kept short deliberately so the page comes back quickly -- any remaining backlog keeps draining in the background.",
        "example": "15 means clicking Refresh now spends at most 15 seconds on SES events before moving on.",
    },
    "ses_backlog_warn": {
        "label": "Queued SES events before warning you",
        "help": "If more than this many events are still waiting to be processed, you'll get an action item -- because until they're processed, the delivery/open/click numbers shown are only a partial count.",
        "example": "2000 means you'll be told when the backlog is big enough to make campaign numbers noticeably incomplete.",
    },
    "ses_account_recheck_hours": {
        "label": "SES account health recheck frequency (hours)",
        "help": "How often to re-poll SES for account-wide health (enforcement status, sending quota, suppression settings) and per-domain identity verification. This is a small, cheap API call, but no need to hit it constantly.",
        "example": "24 means account health refreshes at most once a day.",
    },
    "ses_max_messages_per_run": {
        "label": "Max SES events drained per check",
        "help": "SES publishes an event for every single delivered/bounced/complained message, so a busy sender can build a large backlog. This caps how many get processed in one check so it can't block a request for a long time -- the rest just get picked up on the next run.",
        "example": "3000 means at most 3000 queued events get processed each time; a bigger backlog drains over several runs.",
    },
    "mailgun_newsletter_window_days": {
        "label": "How far back to look for Ghost/Mailgun newsletters",
        "help": "Newsletters sent through Mailgun (a Ghost blog, typically) are reconstructed from Mailgun's event log, which only keeps recent history. This is how many days back to scan.",
        "example": "30 means the last month of sends get picked up and scored.",
    },
    "mailgun_newsletter_min_recipients": {
        "label": "Recipients before an untagged Mailgun send counts as a newsletter",
        "help": "Ghost tags its real newsletters, and that tag is what's normally used. This is the backup test for bulk mail that isn't tagged: it must reach at least this many people AND be one message sent to all of them (not many individual messages), which is what keeps signup confirmations, invites and test sends out.",
        "example": "20 means a one-off email to 19 people is never treated as a newsletter. Real transactional sends here topped out at 5 recipients.",
    },
    "campaign_click_benchmark": {
        "label": "Newsletter click rate to aim for",
        "help": "The click rate each newsletter is graded against on its report card, counted as unique people who clicked out of everyone who received it. Hitting this is full marks -- it's a healthy target, not a ceiling.",
        "example": "0.033 means 3.3% (the typical nonprofit-sector median). Enter as a fraction, not a percentage.",
    },
    "campaign_open_benchmark": {
        "label": "Newsletter open rate to aim for",
        "help": "Same idea for opens, counted as unique people. Weighted less than clicks on the report card, because Apple Mail's privacy features auto-load tracking pixels and inflate open counts on every list -- clicks are the more trustworthy signal.",
        "example": "0.286 means 28.6% (the typical nonprofit-sector median). Enter as a fraction, not a percentage.",
    },
    "newsletter_inactive_campaigns": {
        "label": "Newsletters received before someone counts as inactive",
        "help": "A subscriber who has received at least this many newsletters, but never opened or clicked a single one of them, gets flagged as inactive -- worth re-engaging or removing from the list. It's a count of newsletters, not days: on a domain that sends every few days it's reached in weeks, on a monthly one in most of a year.",
        "example": "9 means someone needs 9 delivered newsletters with zero opens or clicks before being flagged.",
    },
    "volume_spike_recent_days": {
        "label": "\"Recent\" window for volume-spike detection (days)",
        "help": "How many of the most recent days get averaged together as your current sending volume, for comparison against your own trailing baseline.",
        "example": "3 means the last 3 days' average volume is what gets compared.",
    },
    "volume_spike_baseline_days": {
        "label": "Baseline window for volume-spike detection (days)",
        "help": "How many days before the \"recent\" window get averaged together as your normal baseline volume.",
        "example": "7 means the 7 days before the recent window set your normal/expected volume.",
    },
    "volume_spike_min_baseline_avg": {
        "label": "Minimum baseline volume to bother checking for a spike",
        "help": "A domain with very little baseline volume can look like it \"doubled\" from just a couple of stray messages -- this avoids flagging that as a spike.",
        "example": "10 means your baseline needs to average at least 10 msgs/day before spikes are checked at all.",
    },
    "volume_spike_multiplier": {
        "label": "How much of a jump counts as a spike",
        "help": "Your recent average needs to be at least this many times your baseline average to get flagged.",
        "example": "2.0 means a flag once recent volume is 2x (a 100% increase over) your normal baseline.",
    },
    "safe_browsing_recheck_hours": {
        "label": "Minimum gap between Safe Browsing re-checks",
        "help": "How often we re-check each domain against Google Safe Browsing. This status doesn't change quickly, so daily is plenty.",
        "example": "24 means each domain gets checked at most once a day.",
    },
    "domain_expiry_recheck_hours": {
        "label": "Minimum gap between domain expiry re-checks",
        "help": "How often we re-check each domain's registration expiry date via RDAP. This changes at most once a year (at renewal), so daily is plenty.",
        "example": "24 means each domain's expiry date gets checked at most once a day.",
    },
    "domain_expiry_warn_days": {
        "label": "Days before expiry to start warning",
        "help": "Once a domain's registration is this many days (or fewer) from expiring, it gets flagged as an action item here and mentioned in that domain's email report. Kept at 2 months rather than 1, since reports go out roughly monthly -- a 1-month warning risks the very last warning before expiry landing on a missed or delayed report cycle.",
        "example": "60 means you (and the domain's report recipient) get warned once expiry is about 2 months away.",
    },
    "access_log_retention_days": {
        "label": "How long to keep the access log",
        "help": "Every request this app serves (who, when, what page/action) is recorded in the Access log. Entries older than this are deleted automatically.",
        "example": "90 means you can look back 3 months to see who accessed or changed something, then it's cleared out.",
    },
    "report_emails_enabled": {
        "label": "Actually send the domain health emails",
        "help": "Master switch. While this is off, no report email is ever sent automatically to anyone -- the \"Send a test now\" button on each domain still works, so you can review exactly what a recipient would get first. Turn it on only when you're happy with the wording and the recipient list, because these go to people outside your team.",
        "example": "0 = nothing sends automatically (safe default). 1 = each opted-in domain is emailed on its own schedule.",
    },
    "report_sender_name": {
        "label": "Domain health email -- sender display name",
        "help": "The name recipients see next to your sending address, e.g. in their inbox list. Applies to every domain's health update email -- one name for all of them, not set per domain.",
        "example": "\"Domain Health\" shows as \"Domain Health <your-address>\" in their inbox, instead of just the raw address.",
    },
    "report_subject_template": {
        "label": "Domain health email -- subject line",
        "help": "The subject line used for every domain's health update email. Use {domain} anywhere you want that domain's name inserted.",
        "example": "\"Your {domain} domain health update from aikyam\" becomes \"Your pattic.org domain health update from aikyam\".",
    },
    "report_signoff_name": {
        "label": "Domain health email -- sign-off name",
        "help": "The name shown at the very bottom of every domain health update email, under \"With care,\".",
        "example": "\"The aikyam Team\" -- shown exactly as typed, no substitution.",
    },
    "report_reply_to": {
        "label": "Domain health email -- reply-to address",
        "help": "Where a recipient's reply goes. The email is sent from an unmonitored address, so this points replies at an inbox someone actually reads. Leave blank to send with no reply-to (replies would then bounce back to the unmonitored sending address).",
        "example": "\"jinso@aikyamfellows.org\" -- when a recipient hits Reply, their message is addressed here instead of the sending address.",
    },
}

# Purely a display grouping for the Settings page (long flat list -> grouped
# sections) -- doesn't affect what's stored or how settings are used
# anywhere else. Any key not listed here still shows up, under "Other".
SETTINGS_GROUPS = [
    ("📈 DMARC ramp-up & recommendations", [
        "min_pass_rate", "low_pass_rate", "min_days_stable", "rolling_window_days",
        "min_volume_for_recommendation", "health_score_min_volume", "ramp_steps",
        "pct_watch_max_days", "pct_watch_min_failing",
    ]),
    ("📡 Sender monitoring & data freshness", [
        "new_sender_window_days", "high_volume_fail_threshold", "high_fail_rate_threshold",
        "stale_days_threshold",
    ]),
    ("🚫 Blocklist (DNSBL)", [
        "blocklist_min_volume", "blocklist_recent_days", "blocklist_recheck_hours",
    ]),
    ("🔐 Authentication compliance (SPF/DKIM)", [
        "compliance_recheck_hours", "spf_lookup_warn_threshold", "dkim_min_bits",
        "dkim_alignment_min_volume", "dkim_alignment_window_days", "dkim_alignment_min_rate",
    ]),
    ("📨 Mailgun", [
        "mailgun_recheck_hours", "mailgun_stats_window_days", "mailgun_events_window_days",
        "mailgun_bounce_rate_warn", "mailgun_complaint_rate_warn", "mailgun_min_volume_for_rate",
        "mailgun_throttle_lookback_days",
    ]),
    ("📮 Google Postmaster Tools", [
        "postmaster_recheck_hours", "postmaster_stats_window_days",
        "postmaster_missing_min_volume", "postmaster_missing_recent_days",
    ]),
    ("☁️ Amazon SES", [
        "ses_stats_window_days", "ses_bounce_rate_watch", "ses_bounce_rate_warn",
        "ses_complaint_rate_watch", "ses_complaint_rate_warn",
        "ses_max_messages_per_run", "ses_drain_seconds", "ses_drain_seconds_interactive",
        "ses_backlog_warn", "ses_account_recheck_hours",
    ]),
    ("📰 Newsletters & content", [
        "newsletter_inactive_campaigns", "campaign_click_benchmark", "campaign_open_benchmark",
        "mailgun_newsletter_window_days", "mailgun_newsletter_min_recipients",
    ]),
    ("📊 Volume-spike detection", [
        "volume_spike_recent_days", "volume_spike_baseline_days",
        "volume_spike_min_baseline_avg", "volume_spike_multiplier",
    ]),
    ("🧹 List cleanup", [
        "chronic_transient_min_occurrences", "chronic_transient_min_days",
    ]),
    ("📧 Email Verifier", [
        "email_verifier_from_address", "email_verifier_helo_name", "email_verifier_timeout_seconds",
        "email_verifier_max_workers", "email_verifier_cache_hours", "email_verifier_max_batch_rows",
    ]),
    ("🛡️ Google Safe Browsing", [
        "safe_browsing_recheck_hours",
    ]),
    ("📅 Domain registration expiry", [
        "domain_expiry_recheck_hours", "domain_expiry_warn_days",
    ]),
    ("🔒 Access log", [
        "access_log_retention_days",
    ]),
    ("📧 Domain health email reports", [
        "report_emails_enabled", "report_sender_name", "report_reply_to",
        "report_subject_template", "report_signoff_name",
    ]),
]


def explain_policy(p, pct):
    """Plain-language sentence for a given p= / pct= combination."""
    if not p:
        return ""
    pct = 100 if pct is None else pct
    if p == "none":
        return "Monitoring only -- nothing is blocked or sent to spam yet."
    verb = "sent to spam" if p == "quarantine" else "blocked outright"
    if pct >= 100:
        return f"Suspicious mail is {verb}, for all checked mail."
    return f"Suspicious mail is {verb}, for {pct}% of checked mail (the rest is only monitored)."


def category_label(category):
    return CATEGORY_LABELS.get(category, category)


def category_help(category):
    return CATEGORY_HELP.get(category, "")


def classification_label(classification):
    return CLASSIFICATION_LABELS.get(classification, classification)


def classification_help(classification):
    return CLASSIFICATION_HELP.get(classification, "")


def dns_status_label(status):
    return DNS_STATUS_LABELS.get(status, status)


def dns_status_help(status):
    return DNS_STATUS_HELP.get(status, "")
