"""Tests for phish_analyzer, run against the fictional sample emails."""
import json
import os
import sys
from email.message import EmailMessage
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import phish_analyzer as pa  # noqa: E402

SAMPLES = ROOT / "samples"
PROTECT = ["northwindbank.example"]


def rules(report):
    return {f.rule for f in report.findings}


# --- Sample emails ------------------------------------------------------------

def test_credential_phish_is_flagged():
    r = pa.analyze(SAMPLES / "credential_phish.eml", PROTECT)
    assert r.verdict == "PHISHING"
    assert {"SENDER_LOOKALIKE_DOMAIN", "AUTH_DMARC_FAIL", "LINK_TEXT_MISMATCH",
            "URL_IP_LITERAL", "REPLY_TO_MISMATCH"} <= rules(r)
    assert r.originating_ip == "203.0.113.45"
    assert r.auth == {"spf": "softfail", "dkim": "none", "dmarc": "fail"}


def test_malicious_attachment_is_flagged():
    r = pa.analyze(SAMPLES / "malicious_attachment.eml", PROTECT)
    assert r.verdict == "PHISHING"
    assert {"ATTACHMENT_DANGEROUS_TYPE", "ATTACHMENT_DOUBLE_EXTENSION",
            "PASSWORD_PROTECTED_ARCHIVE", "PAYMENT_REQUEST"} <= rules(r)
    assert len(r.attachments) == 2
    assert all(len(a.sha256) == 64 for a in r.attachments)


def test_bec_is_flagged_without_links_or_attachments():
    r = pa.analyze(SAMPLES / "bec_gift_cards.eml", PROTECT)
    assert r.verdict == "PHISHING"
    assert {"EXECUTIVE_IMPERSONATION", "REPLY_TO_MISMATCH", "PAYMENT_REQUEST"} <= rules(r)
    assert not r.links and not r.attachments


def test_legitimate_email_is_benign():
    r = pa.analyze(SAMPLES / "legit_statement.eml", PROTECT)
    assert r.verdict == "LIKELY BENIGN"
    assert r.auth == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert not any(f.severity == "high" for f in r.findings)


def test_legit_domain_is_not_reported_as_ioc():
    r = pa.analyze(SAMPLES / "credential_phish.eml", PROTECT)
    assert "northwindbank.example" not in r.iocs["domains"]
    assert "northwindbank-secure.example" in r.iocs["domains"]
    assert "203.0.113.45" in r.iocs["ips"]


# --- Helpers ------------------------------------------------------------------

@pytest.mark.parametrize("domain,expected", [
    ("paypa1.com", "paypal.com"),
    ("micros0ft.com", "microsoft.com"),
    ("rnicrosoft.com", "microsoft.com"),
    ("paypal-secure-login.net", "paypal.com"),
    ("paypal.co", "paypal.com"),
    ("paypal.com", None),
    ("mail.paypal.com", None),
    ("example.org", None),
])
def test_lookalike_detection(domain, expected):
    assert pa.lookalike_of(domain, pa.DEFAULT_PROTECTED_DOMAINS) == expected


@pytest.mark.parametrize("value,expected", [
    ("http://evil.example/login", "hxxp[://]evil[.]example/login"),
    ("https://a.b.example/x.php", "hxxps[://]a[.]b[.]example/x.php"),
    ("203.0.113.5", "203[.]0[.]113[.]5"),
    ("bad.guy@evil.example", "bad.guy@evil[.]example"),
])
def test_defang(value, expected):
    assert pa.defang(value) == expected


def test_registrable_domain_handles_multi_part_suffixes():
    assert pa.registrable_domain("login.evil.co.uk") == "evil.co.uk"
    assert pa.registrable_domain("a.b.example.com") == "example.com"


def test_internal_ips_are_not_external():
    assert not pa.is_external_ip("10.1.2.3")
    assert not pa.is_external_ip("192.168.0.1")
    assert pa.is_external_ip("198.51.100.7")


def test_shortener_and_suspicious_tld(tmp_path):
    msg = EmailMessage()
    msg["From"] = "Promo <promo@shop.example>"
    msg["To"] = "user@contoso.example"
    msg["Subject"] = "Your prize"
    msg.set_content("Claim here https://bit.ly/abc123 or https://prize-claim.xyz/win")
    path = tmp_path / "test.eml"
    path.write_bytes(bytes(msg))
    r = pa.analyze(path)
    assert {"URL_SHORTENER", "URL_SUSPICIOUS_TLD"} <= rules(r)


# --- CLI ----------------------------------------------------------------------

def test_cli_json_output_and_exit_code(capsys):
    code = pa.main([str(SAMPLES / "credential_phish.eml"), "--protect", PROTECT[0], "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert code == 2
    assert data["verdict"] == "PHISHING"
    assert data["recommended_actions"]


def test_cli_benign_exit_code(capsys):
    code = pa.main([str(SAMPLES / "legit_statement.eml"), "--protect", PROTECT[0], "-f", "summary"])
    assert code == 0
    assert "LIKELY BENIGN" in capsys.readouterr().out


def test_markdown_report_writes_file(tmp_path):
    out = tmp_path / "report.md"
    pa.main([str(SAMPLES / "malicious_attachment.eml"), "-o", str(out)])
    text = out.read_text()
    assert text.startswith("# Phishing Triage Report")
    assert "## Recommended actions" in text
