# Phishing Email Analyzer

A command-line tool for **SOC phishing triage**. Give it a reported email (`.eml`) and it:

- checks **SPF, DKIM and DMARC** results and header consistency (From vs Reply-To vs Return-Path)
- detects **lookalike and spoofed sender domains** (typos, homoglyphs like `rn`→`m`, punycode, brand names in display names)
- extracts and **defangs IOCs**: sender addresses, domains, URLs, IPs, attachment hashes (MD5/SHA-1/SHA-256)
- flags **malicious links**: link text that lies about its destination, raw-IP URLs, shorteners, high-risk TLDs
- flags **dangerous attachments**: executable/script types, double extensions, macro documents, password-protected archives
- spots **social engineering and BEC**: urgency, credential requests, gift-card/wire-transfer asks, executive impersonation
- maps findings to **MITRE ATT&CK**, scores the email 0–100, and writes a **triage report** with recommended response actions

It uses only the Python standard library and runs fully offline, so suspicious content never leaves the analyst's machine.

## Example

```
$ python phish_analyzer.py samples/*.eml --protect northwindbank.example -f summary
PHISHING        67/100  bec_gift_cards.eml  (6 findings)
PHISHING       100/100  credential_phish.eml  (12 findings)
LIKELY BENIGN    5/100  legit_statement.eml  (1 findings)
PHISHING       100/100  malicious_attachment.eml  (7 findings)
```

Full report for the credential-phishing sample: [`examples/credential_phish_report.md`](examples/credential_phish_report.md). An excerpt:

| Severity | Rule | Detail | ATT&CK |
|---|---|---|---|
| HIGH | SENDER_LOOKALIKE_DOMAIN | Sender domain imitates northwindbank.example | T1656 Impersonation |
| HIGH | AUTH_DMARC_FAIL | DMARC check returned 'fail' | T1656 Impersonation |
| HIGH | LINK_TEXT_MISMATCH | Link shows `https://www.northwindbank.example/login` but goes to `hxxp[://]203[.]0[.]113[.]45/...` | T1204.001 Malicious Link |
| HIGH | URL_IP_LITERAL | Link points to a raw IP address | T1566.002 Spearphishing Link |
| MEDIUM | REPLY_TO_MISMATCH | Replies go to `nwb-helpdesk.example` | T1656 Impersonation |

## Usage

Requires Python 3.9+ and nothing else.

```bash
git clone https://github.com/saijoshnav/phishing-email-analyzer.git
cd phishing-email-analyzer

# Markdown report to the screen
python phish_analyzer.py suspicious.eml

# Watch for lookalikes of your own organization's domain
python phish_analyzer.py suspicious.eml --protect contoso.com

# JSON for a SIEM/SOAR, or save the report for the ticket
python phish_analyzer.py suspicious.eml -f json
python phish_analyzer.py suspicious.eml -o report.md

# Triage a folder of user-reported emails at once
python phish_analyzer.py reported/*.eml -f summary
```

**Exit codes** let scripts and SOAR playbooks branch on the result: `0` likely benign, `1` suspicious, `2` phishing.

To get an `.eml` file: in Outlook, drag the message to a folder or use *File → Save As*; in Gmail, open the message and choose *⋮ → Download message*.

## How scoring works

Each rule adds points (high 20–30, medium 10–15, low ~5). The total is capped at 100:

| Score | Verdict |
|---|---|
| 60–100 | PHISHING |
| 30–59 | SUSPICIOUS |
| 0–29 | LIKELY BENIGN |

The score supports the analyst's judgment rather than replacing it. The report shows every finding with its evidence, so each one can be checked.

## Detection rules

| Area | Rules | ATT&CK |
|---|---|---|
| Authentication | `AUTH_SPF_FAIL`, `AUTH_DKIM_FAIL`, `AUTH_DMARC_FAIL`, `*_MISSING` | T1656 |
| Sender | `SENDER_LOOKALIKE_DOMAIN`, `SENDER_PUNYCODE`, `DISPLAY_NAME_BRAND_SPOOF`, `DISPLAY_NAME_DOMAIN_MISMATCH`, `REPLY_TO_MISMATCH`, `RETURN_PATH_MISMATCH`, `EXECUTIVE_IMPERSONATION` | T1656 |
| Links | `LINK_TEXT_MISMATCH`, `URL_IP_LITERAL`, `URL_LOOKALIKE_DOMAIN`, `URL_PUNYCODE`, `URL_SHORTENER`, `URL_SUSPICIOUS_TLD`, `URL_CREDENTIALS_TRICK`, `URL_CREDENTIAL_PAGE` | T1566.002, T1204.001, T1598.003 |
| Attachments | `ATTACHMENT_DANGEROUS_TYPE`, `ATTACHMENT_DOUBLE_EXTENSION`, `ATTACHMENT_MACRO_OFFICE`, `ATTACHMENT_ARCHIVE`, `PASSWORD_PROTECTED_ARCHIVE` | T1566.001, T1204.002, T1036.007 |
| Content | `URGENCY_LANGUAGE`, `CREDENTIAL_REQUEST`, `PAYMENT_REQUEST`, `SECRECY_PRETEXT` | – |

## Sample emails

`samples/` holds four test emails covering common SOC cases: credential harvesting, malware delivery by attachment, business email compromise (BEC), and a legitimate message as a control. All organizations, people, domains and IPs are **fictional**. They use reserved `.example` domains and documentation IP ranges, and the attachments are inert text.

## Tests

```bash
pip install pytest
pytest
```

## Ideas for extending it

- Enrich IOCs with VirusTotal, AbuseIPDB or URLhaus (API keys via environment variables)
- Read `.msg` files exported from Outlook
- Pull reported emails straight from a phishing mailbox over IMAP or Microsoft Graph
- Send JSON results to a SIEM (Splunk HEC, Elastic) or open a ticket automatically

## License

MIT
