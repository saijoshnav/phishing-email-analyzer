# Phishing Triage Report: credential_phish.eml

**Verdict: PHISHING** (risk score 100/100)

## Message

| Field | Value |
|---|---|
| Subject | Urgent: Unusual sign-in activity on your account |
| From | Northwind Bank Security <alerts@northwindbank-secure.example> |
| Reply-To | support-team@nwb-helpdesk.example |
| Return-Path | <bounce@mailer-7731.example> |
| To | jamie.rivera@contoso.example |
| Date | Mon, 14 Dec 2026 08:12:44 +0000 |
| Message-ID | <20261214081244.4471@mail.northwindbank-secure.example> |
| Originating IP | 203[.]0[.]113[.]45 |

## Authentication

| SPF | DKIM | DMARC |
|---|---|---|
| softfail | none | fail |

## Findings

| Severity | Rule | Points | Detail | ATT&CK |
|---|---|---|---|---|
| HIGH | SENDER_LOOKALIKE_DOMAIN | +30 | Sender domain imitates northwindbank.example<br>`northwindbank-secure.example` | T1656 Impersonation |
| HIGH | AUTH_DMARC_FAIL | +25 | DMARC check returned 'fail'<br>`dmarc=fail` | T1656 Impersonation |
| HIGH | LINK_TEXT_MISMATCH | +25 | Visible link text shows one domain but the link goes to another<br>`shows 'https://www.northwindbank.example/login' -> hxxp[://]203[.]0[.]113[.]45/nwb/secure/login.php?session=8812` | T1204.001 User Execution: Malicious Link |
| HIGH | DISPLAY_NAME_BRAND_SPOOF | +20 | Display name claims to be 'northwindbank' but mail comes from northwindbank-secure.example<br>`display='Northwind Bank Security'` | T1656 Impersonation |
| HIGH | URL_IP_LITERAL | +20 | Link points to a raw IP address instead of a domain<br>`hxxp[://]203[.]0[.]113[.]45/nwb/secure/login.php?session=8812` | T1566.002 Phishing: Spearphishing Link |
| MEDIUM | AUTH_SPF_FAIL | +15 | SPF check returned 'softfail'<br>`spf=softfail` | T1656 Impersonation |
| MEDIUM | REPLY_TO_MISMATCH | +15 | Replies go to a different domain than the sender<br>`from=northwindbank-secure.example reply-to=nwb-helpdesk.example` | T1656 Impersonation |
| MEDIUM | URGENCY_LANGUAGE | +10 | Pressure or urgency language<br>`account will be, suspended, unusual sign-in, urgent, verify your, within 24 hours` | - |
| MEDIUM | CREDENTIAL_REQUEST | +10 | Asks about credentials or sensitive personal data<br>`bank account, card number, login, password, username` | - |
| LOW | AUTH_DKIM_MISSING | +5 | No DKIM result recorded for this message<br>`dkim=none` | - |
| LOW | RETURN_PATH_MISMATCH | +5 | Envelope sender (Return-Path) differs from the From domain<br>`from=northwindbank-secure.example return-path=mailer-7731.example` | - |
| LOW | URL_CREDENTIAL_PAGE | +5 | Link path looks like a login or account-verification page<br>`hxxp[://]203[.]0[.]113[.]45/nwb/secure/login.php?session=8812` | T1598.003 Phishing for Information: Spearphishing Link |

## Indicators of compromise (defanged)

**Sender Addresses**
- `alerts@northwindbank-secure[.]example`
- `bounce@mailer-7731[.]example`
- `support-team@nwb-helpdesk[.]example`

**Domains**
- `mailer-7731[.]example`
- `northwindbank-secure[.]example`
- `nwb-helpdesk[.]example`

**Urls**
- `hxxp[://]203[.]0[.]113[.]45/nwb/secure/login.php?session=8812`

**Ips**
- `203[.]0[.]113[.]45`

## Links

| Visible text | Actual destination |
|---|---|
| https://www.northwindbank.example/login | `hxxp[://]203[.]0[.]113[.]45/nwb/secure/login.php?session=8812` |
| - | `hxxps[://]www[.]northwindbank[.]example/login` |

## Received chain (newest first)

1. `from mx-in.contoso.example (10.0.4.12) by mbx01.contoso.example with SMTP; Mon, 14 Dec 2026 08:12:47 +0000`
2. `from mail.northwindbank-secure.example (unknown [203.0.113.45]) by mx-in.contoso.example with ESMTP id 9F2C1; Mon, 14 Dec 2026 08:12:45 +0000`

## Recommended actions

- Search mail logs for other recipients of this sender, subject or URLs; purge matching messages.
- Block the sender address/domain and the listed URLs/domains at the mail gateway and web proxy.
- Check proxy/DNS logs for users who clicked the links; reset credentials and revoke sessions for anyone who entered them.
- Look up originating IP 203[.]0[.]113[.]45 in threat intel (AbuseIPDB, VirusTotal).
- Submit IOCs to your threat-intel platform and notify the reporter of the outcome.
