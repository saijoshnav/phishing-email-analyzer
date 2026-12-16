#!/usr/bin/env python3
"""Phishing email analyzer for SOC triage.

Parses a raw email (.eml), checks sender authentication and header consistency,
extracts indicators of compromise (IOCs), runs phishing heuristics, scores the
message, and writes a triage report in Markdown or JSON.

Uses only the Python standard library, so it runs offline on any analyst
workstation and never sends the suspicious content anywhere.

Usage:
    python phish_analyzer.py suspicious.eml
    python phish_analyzer.py suspicious.eml --format json
    python phish_analyzer.py suspicious.eml --protect northwindbank.com -o report.md
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import sys
from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urlparse

# --------------------------------------------------------------------------- #
# Reference data
# --------------------------------------------------------------------------- #

# Brands commonly impersonated in phishing. Extend with --protect for your org.
DEFAULT_PROTECTED_DOMAINS = [
    "microsoft.com", "office.com", "outlook.com", "apple.com", "icloud.com",
    "google.com", "gmail.com", "amazon.com", "paypal.com", "netflix.com",
    "dropbox.com", "docusign.com", "linkedin.com", "facebook.com", "adobe.com",
    "dhl.com", "fedex.com", "ups.com", "usps.com", "wellsfargo.com", "chase.com",
    "bankofamerica.com",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc",
}

# TLDs that appear disproportionately in phishing and malware campaigns.
SUSPICIOUS_TLDS = {
    "zip", "mov", "xyz", "top", "click", "country", "gq", "ml", "cf", "tk", "ga",
    "work", "support", "rest", "cam", "monster", "quest", "sbs", "cfd", "icu",
}

DANGEROUS_EXTENSIONS = {
    "exe", "scr", "com", "bat", "cmd", "pif", "js", "jse", "vbs", "vbe", "wsf",
    "hta", "ps1", "msi", "jar", "lnk", "iso", "img", "vhd", "vhdx", "html", "htm",
    "svg", "one", "chm", "reg", "dll", "cpl",
}
MACRO_EXTENSIONS = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppam", "xls", "doc"}
ARCHIVE_EXTENSIONS = {"zip", "rar", "7z", "gz", "tar", "ace", "cab"}

# Two-level public suffixes, so "evil.co.uk" is treated as one registrable domain.
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.in",
    "co.jp", "co.nz", "com.br", "com.mx", "co.za", "com.sg", "com.cn",
}

URGENCY_PHRASES = [
    "urgent", "immediately", "action required", "within 24 hours", "within 48 hours",
    "account will be", "suspended", "locked", "unusual activity", "unusual sign-in",
    "verify your", "confirm your", "update your", "final notice", "last warning",
    "expire", "deactivat", "unauthorized", "security alert",
]
CREDENTIAL_PHRASES = [
    "password", "login", "log in", "sign in", "username", "credentials",
    "social security", "ssn", "bank account", "credit card", "card number",
    "billing information", "payment details", "one-time code", "mfa code",
]
SECRECY_PHRASES = [
    "confidential", "keep this between us", "are you at your desk", "are you available",
    "stuck in meetings", "in a meeting", "don't call", "do not call", "sent from my phone",
]
EXEC_TITLES = re.compile(r"\b(ceo|cfo|coo|cto|president|chief|director|vp|chairman|founder)\b", re.I)
PAYMENT_PHRASES = [
    "wire transfer", "gift card", "bitcoin", "invoice attached", "payment overdue",
    "change of bank", "new bank details", "remittance",
]

# MITRE ATT&CK techniques referenced by findings.
ATTACK = {
    "T1566.001": "Phishing: Spearphishing Attachment",
    "T1566.002": "Phishing: Spearphishing Link",
    "T1656": "Impersonation",
    "T1204.001": "User Execution: Malicious Link",
    "T1204.002": "User Execution: Malicious File",
    "T1036.007": "Masquerading: Double File Extension",
    "T1598.003": "Phishing for Information: Spearphishing Link",
}

URL_RE = re.compile(r"""\b(?:https?://|www\.)[^\s<>"'\)\]]+""", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RECEIVED_IP_RE = re.compile(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]|\((?:[^()\[\]]*?)(\d{1,3}(?:\.\d{1,3}){3})\)")

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #

@dataclass
class Finding:
    rule: str
    severity: str  # high | medium | low | info
    points: int
    description: str
    evidence: str = ""
    attack: str = ""


@dataclass
class Link:
    url: str
    domain: str
    display_text: str = ""


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    md5: str
    sha1: str
    sha256: str


@dataclass
class Report:
    file: str
    subject: str
    date: str
    from_header: str
    from_address: str
    from_domain: str
    reply_to: str
    return_path: str
    to: list[str]
    message_id: str
    auth: dict[str, str]
    received_hops: list[str]
    originating_ip: str
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    iocs: dict[str, list[str]] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    score: int = 0
    verdict: str = ""


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #

def registrable_domain(host: str) -> str:
    """Best-effort registrable domain without a network-fetched suffix list."""
    host = (host or "").lower().strip(".").split(":")[0]
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
        return True
    except ValueError:
        return False


INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
    "169.254.0.0/16", "100.64.0.0/10", "0.0.0.0/8")]


def is_external_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.version == 4 and not any(ip in net for net in INTERNAL_NETS)


def domain_of(address: str) -> str:
    _, addr = parseaddr(address or "")
    return addr.rsplit("@", 1)[-1].lower() if "@" in addr else ""


def defang(value: str) -> str:
    """Make an IOC safe to paste into tickets and chat (no accidental clicks)."""
    if "@" in value and "://" not in value:
        local, _, dom = value.rpartition("@")
        return f"{local}@{dom.replace('.', '[.]')}"
    if "://" in value:
        scheme, rest = value.split("://", 1)
        host, sep, path = rest.partition("/")
        return scheme.lower().replace("http", "hxxp") + "[://]" + host.replace(".", "[.]") + sep + path
    return value.replace(".", "[.]")


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"),
              ("5", "s"), ("@", "a"), ("$", "s"), ("|", "l"), ("i", "l")]


def normalize_homoglyphs(label: str) -> str:
    for fake, real in HOMOGLYPHS:
        label = label.replace(fake, real)
    return label


def lookalike_of(domain: str, protected: list[str]) -> str | None:
    """Return the protected domain that `domain` imitates, or None."""
    domain = registrable_domain(domain)
    if not domain or _is_ip(domain):
        return None
    name = domain.split(".")[0]
    for target in protected:
        target = registrable_domain(target)
        if domain == target:
            return None  # the real thing
        t_name = target.split(".")[0]
        if len(t_name) < 4:
            continue
        # Same brand name on a different TLD (paypal.co vs paypal.com).
        if name == t_name:
            return target
        # Typos and character swaps (paypa1, micros0ft, amazom).
        if levenshtein(name, t_name) <= (1 if len(t_name) <= 5 else 2):
            return target
        if normalize_homoglyphs(name) == normalize_homoglyphs(t_name):
            return target
        # Brand embedded in a longer name (paypal-secure-login, microsoftonline-verify).
        if t_name in name and name != t_name:
            return target
    return None


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []
        self._href: str | None = None
        self._text: list[str] = []
        self.text_parts: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._text = []

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href, " ".join("".join(self._text).split())))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._text.append(data)


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

def load_message(path: Path) -> EmailMessage:
    with open(path, "rb") as fh:
        return BytesParser(policy=policy.default).parse(fh)


def parse_auth_results(msg: EmailMessage) -> dict[str, str]:
    """Read SPF, DKIM and DMARC verdicts recorded by the receiving mail server."""
    results = {"spf": "none", "dkim": "none", "dmarc": "none"}
    headers = msg.get_all("Authentication-Results", []) + msg.get_all("ARC-Authentication-Results", [])
    for header in headers:
        for mech in results:
            m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", str(header), re.IGNORECASE)
            if m and results[mech] == "none":
                results[mech] = m.group(1).lower()
    spf_header = msg.get("Received-SPF")
    if spf_header and results["spf"] == "none":
        results["spf"] = str(spf_header).split()[0].lower()
    return results


def parse_received(msg: EmailMessage) -> tuple[list[str], str]:
    """Return the Received chain (newest first) and the earliest external IP."""
    hops = [" ".join(str(h).split()) for h in msg.get_all("Received", [])]
    originating = ""
    for hop in reversed(hops):  # oldest hop is at the bottom
        for match in RECEIVED_IP_RE.finditer(hop):
            ip = match.group(1) or match.group(2)
            if is_external_ip(ip):
                originating = ip
                break
        if originating:
            break
    return hops, originating


def extract_bodies(msg: EmailMessage) -> tuple[str, str]:
    plain, html = [], []
    for part in msg.walk():
        if part.is_multipart() or part.get_content_disposition() == "attachment":
            continue
        ctype = part.get_content_type()
        if ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError):
                content = part.get_payload(decode=True).decode("utf-8", "replace")
            (plain if ctype == "text/plain" else html).append(content)
    return "\n".join(plain), "\n".join(html)


def extract_attachments(msg: EmailMessage) -> list[Attachment]:
    out = []
    for part in msg.walk():
        filename = part.get_filename()
        if part.is_multipart() or not (filename or part.get_content_disposition() == "attachment"):
            continue
        data = part.get_payload(decode=True) or b""
        out.append(Attachment(
            filename=filename or "(unnamed)",
            content_type=part.get_content_type(),
            size=len(data),
            md5=hashlib.md5(data).hexdigest(),
            sha1=hashlib.sha1(data).hexdigest(),
            sha256=hashlib.sha256(data).hexdigest(),
        ))
    return out


def extract_links(plain: str, html: str) -> tuple[list[Link], str]:
    """Collect links with their visible text, plus the readable body text."""
    links: dict[str, Link] = {}
    text = plain
    if html:
        parser = _LinkExtractor()
        parser.feed(html)
        for href, display in parser.links:
            if href and href.lower().startswith(("http://", "https://", "www.")):
                links.setdefault(href, Link(href, _host(href), display))
        text = plain + "\n" + " ".join(parser.text_parts)
    for url in URL_RE.findall(text):
        url = url.rstrip(".,;:!?")
        links.setdefault(url, Link(url, _host(url)))
    return list(links.values()), text


def _host(url: str) -> str:
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


# --------------------------------------------------------------------------- #
# Detection rules
# --------------------------------------------------------------------------- #

def check_authentication(r: Report) -> list[Finding]:
    out = []
    bad = {"fail", "softfail", "permerror", "temperror"}
    for mech, label in (("spf", "SPF"), ("dkim", "DKIM"), ("dmarc", "DMARC")):
        res = r.auth.get(mech, "none")
        if res in bad:
            points = 25 if mech == "dmarc" else 15
            out.append(Finding(f"AUTH_{label}_FAIL", "high" if mech == "dmarc" else "medium", points,
                               f"{label} check returned '{res}'", f"{mech}={res}", "T1656"))
        elif res == "none":
            out.append(Finding(f"AUTH_{label}_MISSING", "low", 5,
                               f"No {label} result recorded for this message", f"{mech}=none"))
    return out


def check_header_consistency(r: Report, protected: list[str]) -> list[Finding]:
    out = []
    from_reg = registrable_domain(r.from_domain)

    display, _ = parseaddr(r.from_header)
    for token in re.findall(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", display.lower()):
        if registrable_domain(token) != from_reg:
            out.append(Finding("DISPLAY_NAME_DOMAIN_MISMATCH", "high", 20,
                               "Display name shows a different domain than the actual sender",
                               f"display='{display}' sender={r.from_domain}", "T1656"))
            break
    else:
        for target in protected:
            brand = registrable_domain(target).split(".")[0]
            if len(brand) >= 4 and brand in display.lower().replace(" ", "") and from_reg != registrable_domain(target):
                out.append(Finding("DISPLAY_NAME_BRAND_SPOOF", "high", 20,
                                   f"Display name claims to be '{brand}' but mail comes from {r.from_domain}",
                                   f"display='{display}'", "T1656"))
                break

    if r.reply_to:
        rt = registrable_domain(domain_of(r.reply_to))
        if rt and rt != from_reg:
            out.append(Finding("REPLY_TO_MISMATCH", "medium", 15,
                               "Replies go to a different domain than the sender",
                               f"from={r.from_domain} reply-to={rt}", "T1656"))

    display_name = parseaddr(r.from_header)[0]
    if EXEC_TITLES.search(display_name):
        reply_reg = registrable_domain(domain_of(r.reply_to)) if r.reply_to else ""
        if reply_reg and reply_reg != from_reg:
            out.append(Finding("EXECUTIVE_IMPERSONATION", "high", 25,
                               "Executive title in display name with replies diverted to another domain (BEC pattern)",
                               f"display='{display_name}' reply-to={reply_reg}", "T1656"))

    if r.return_path:
        rp = registrable_domain(domain_of(r.return_path))
        if rp and rp != from_reg:
            out.append(Finding("RETURN_PATH_MISMATCH", "low", 5,
                               "Envelope sender (Return-Path) differs from the From domain",
                               f"from={r.from_domain} return-path={rp}"))

    target = lookalike_of(r.from_domain, protected)
    if target:
        out.append(Finding("SENDER_LOOKALIKE_DOMAIN", "high", 30,
                           f"Sender domain imitates {target}", r.from_domain, "T1656"))
    if "xn--" in r.from_domain:
        out.append(Finding("SENDER_PUNYCODE", "high", 20,
                           "Sender domain uses punycode (possible homograph attack)", r.from_domain, "T1656"))
    return out


def check_links(r: Report, protected: list[str]) -> list[Finding]:
    out = []
    seen_rules: set[tuple[str, str]] = set()

    def add(rule, sev, pts, desc, ev, attack="T1566.002"):
        if (rule, ev) not in seen_rules:
            seen_rules.add((rule, ev))
            out.append(Finding(rule, sev, pts, desc, ev, attack))

    for link in r.links:
        host, url = link.domain, link.url
        reg = registrable_domain(host)
        if not host:
            continue
        if _is_ip(host):
            add("URL_IP_LITERAL", "high", 20, "Link points to a raw IP address instead of a domain", defang(url))
        if reg in URL_SHORTENERS:
            add("URL_SHORTENER", "medium", 10, "Link uses a URL shortener that hides the destination", defang(url))
        tld = host.rsplit(".", 1)[-1]
        if tld in SUSPICIOUS_TLDS:
            add("URL_SUSPICIOUS_TLD", "medium", 10, f"Link uses the high-risk .{tld} top-level domain", defang(url))
        if "xn--" in host:
            add("URL_PUNYCODE", "high", 20, "Link domain uses punycode (possible homograph attack)", defang(url))
        if "@" in (urlparse(url).netloc or ""):
            add("URL_CREDENTIALS_TRICK", "high", 20, "Link hides its real host behind an '@' sign", defang(url))
        target = lookalike_of(host, protected)
        if target:
            add("URL_LOOKALIKE_DOMAIN", "high", 30, f"Link domain imitates {target}", defang(url), "T1598.003")
        legit = reg in {registrable_domain(d) for d in protected}
        if re.search(r"(login|signin|verify|account|secure|update|password|wp-admin|webscr)", unquote(url), re.I) \
                and reg != registrable_domain(r.from_domain) and not legit:
            add("URL_CREDENTIAL_PAGE", "low", 5, "Link path looks like a login or account-verification page", defang(url),
                "T1598.003")
        if link.display_text:
            shown = _host(m.group(0)) if (m := URL_RE.search(link.display_text)) else ""
            if not shown:
                m2 = re.search(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)+\.[a-z]{2,})\b", link.display_text.lower())
                shown = m2.group(1) if m2 else ""
            if shown and registrable_domain(shown) != reg:
                add("LINK_TEXT_MISMATCH", "high", 25,
                    "Visible link text shows one domain but the link goes to another",
                    f"shows '{link.display_text}' -> {defang(url)}", "T1204.001")
    return out


def check_attachments(r: Report) -> list[Finding]:
    out = []
    for att in r.attachments:
        name = att.filename.lower()
        parts = name.split(".")
        ext = parts[-1] if len(parts) > 1 else ""
        if ext in DANGEROUS_EXTENSIONS:
            out.append(Finding("ATTACHMENT_DANGEROUS_TYPE", "high", 30,
                               f"Attachment type .{ext} can run code or open a phishing page",
                               f"{att.filename} sha256={att.sha256}", "T1566.001"))
        if ext in MACRO_EXTENSIONS:
            out.append(Finding("ATTACHMENT_MACRO_OFFICE", "medium", 15,
                               "Office document format that can carry macros",
                               f"{att.filename} sha256={att.sha256}", "T1204.002"))
        if ext in ARCHIVE_EXTENSIONS:
            out.append(Finding("ATTACHMENT_ARCHIVE", "low", 5,
                               "Archive attachment can hide its contents from mail filters",
                               f"{att.filename} sha256={att.sha256}", "T1566.001"))
        if len(parts) >= 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"}:
            out.append(Finding("ATTACHMENT_DOUBLE_EXTENSION", "high", 25,
                               "Attachment name uses a double extension to disguise its real type",
                               att.filename, "T1036.007"))
    return out


def check_content(r: Report, body_text: str) -> list[Finding]:
    out = []
    text = (r.subject + "\n" + body_text).lower()
    groups = [
        ("URGENCY_LANGUAGE", URGENCY_PHRASES, "Pressure or urgency language", 10),
        ("CREDENTIAL_REQUEST", CREDENTIAL_PHRASES, "Asks about credentials or sensitive personal data", 10),
        ("PAYMENT_REQUEST", PAYMENT_PHRASES, "Payment, invoice or bank-detail request (possible BEC)", 15),
        ("SECRECY_PRETEXT", SECRECY_PHRASES, "Secrecy or unavailability pretext typical of BEC", 10),
    ]
    for rule, phrases, desc, pts in groups:
        hits = sorted({p for p in phrases if p in text})
        if hits:
            out.append(Finding(rule, "medium" if len(hits) >= 2 else "low", pts if len(hits) >= 2 else pts // 2,
                               desc, ", ".join(hits[:6])))
    if any(a.filename.lower().endswith(tuple(ARCHIVE_EXTENSIONS)) for a in r.attachments) \
            and re.search(r"password\s*(is|:)", text):
        out.append(Finding("PASSWORD_PROTECTED_ARCHIVE", "high", 20,
                           "Password for an attached archive is given in the body (common filter evasion)",
                           "archive attachment + password in body", "T1566.001"))
    return out


# --------------------------------------------------------------------------- #
# Analysis
# --------------------------------------------------------------------------- #

def verdict_for(score: int) -> str:
    if score >= 60:
        return "PHISHING"
    if score >= 30:
        return "SUSPICIOUS"
    return "LIKELY BENIGN"


def analyze(path: Path, protected: list[str] | None = None) -> Report:
    protected = list(DEFAULT_PROTECTED_DOMAINS) + list(protected or [])
    msg = load_message(path)

    from_header = str(msg.get("From", ""))
    hops, origin_ip = parse_received(msg)
    plain, html = extract_bodies(msg)
    links, body_text = extract_links(plain, html)

    r = Report(
        file=path.name,
        subject=str(msg.get("Subject", "")),
        date=str(msg.get("Date", "")),
        from_header=from_header,
        from_address=parseaddr(from_header)[1],
        from_domain=domain_of(from_header),
        reply_to=str(msg.get("Reply-To", "") or ""),
        return_path=str(msg.get("Return-Path", "") or ""),
        to=[addr for _, addr in getaddresses([str(v) for v in msg.get_all("To", [])])],
        message_id=str(msg.get("Message-ID", "")),
        auth=parse_auth_results(msg),
        received_hops=hops,
        originating_ip=origin_ip,
        links=links,
        attachments=extract_attachments(msg),
    )

    r.findings = (check_authentication(r) + check_header_consistency(r, protected)
                  + check_links(r, protected) + check_attachments(r) + check_content(r, body_text))
    r.findings.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.points))
    r.score = min(100, sum(f.points for f in r.findings))
    r.verdict = verdict_for(r.score)

    hop_ips = {ip for h in hops for ip in IPV4_RE.findall(h) if is_external_ip(ip)}
    body_ips = {ip for ip in IPV4_RE.findall(body_text) if is_external_ip(ip)}
    body_ips |= {l.domain for l in links if is_external_ip(l.domain)}
    legit_domains = {registrable_domain(d) for d in protected}
    r.iocs = {
        "sender_addresses": sorted({a for a in [r.from_address, parseaddr(r.reply_to)[1],
                                                parseaddr(r.return_path)[1]] if a}),
        "domains": sorted(({registrable_domain(l.domain) for l in links if l.domain}
                           | {registrable_domain(domain_of(h)) for h in (r.from_header, r.reply_to, r.return_path)})
                          - legit_domains - {""} - body_ips),
        "urls": sorted({l.url for l in links if registrable_domain(l.domain) not in legit_domains}),
        "ips": sorted(hop_ips | body_ips),
        "emails_in_body": sorted(set(EMAIL_RE.findall(body_text)) - {r.from_address}),
        "attachment_sha256": [a.sha256 for a in r.attachments],
    }
    return r


# --------------------------------------------------------------------------- #
# Reporting
# --------------------------------------------------------------------------- #

def recommended_actions(r: Report) -> list[str]:
    if r.verdict == "LIKELY BENIGN":
        return ["No strong phishing indicators. Close as benign unless the user reports other concerns.",
                "Reply to the reporter to thank them and confirm the email is safe."]
    actions = [
        "Search mail logs for other recipients of this sender, subject or URLs; purge matching messages.",
        "Block the sender address/domain and the listed URLs/domains at the mail gateway and web proxy.",
    ]
    if r.links:
        actions.append("Check proxy/DNS logs for users who clicked the links; reset credentials and "
                       "revoke sessions for anyone who entered them.")
    if r.attachments:
        actions.append("Search EDR for the attachment hashes; isolate any host where the file was opened.")
    if r.originating_ip:
        actions.append(f"Look up originating IP {defang(r.originating_ip)} in threat intel (AbuseIPDB, VirusTotal).")
    actions.append("Submit IOCs to your threat-intel platform and notify the reporter of the outcome.")
    return actions


def to_markdown(r: Report) -> str:
    lines = [
        f"# Phishing Triage Report: {r.file}",
        "",
        f"**Verdict: {r.verdict}** (risk score {r.score}/100)",
        "",
        "## Message",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Subject | {_md(r.subject)} |",
        f"| From | {_md(r.from_header)} |",
        f"| Reply-To | {_md(r.reply_to) or '-'} |",
        f"| Return-Path | {_md(r.return_path) or '-'} |",
        f"| To | {_md(', '.join(r.to)) or '-'} |",
        f"| Date | {_md(r.date)} |",
        f"| Message-ID | {_md(r.message_id)} |",
        f"| Originating IP | {defang(r.originating_ip) if r.originating_ip else '-'} |",
        "",
        "## Authentication",
        "",
        "| SPF | DKIM | DMARC |",
        "|---|---|---|",
        f"| {r.auth['spf']} | {r.auth['dkim']} | {r.auth['dmarc']} |",
        "",
        "## Findings",
        "",
    ]
    if r.findings:
        lines += ["| Severity | Rule | Points | Detail | ATT&CK |", "|---|---|---|---|---|"]
        for f in r.findings:
            detail = _md(f.description) + (f"<br>`{_md(f.evidence)}`" if f.evidence else "")
            attack = f"{f.attack} {ATTACK.get(f.attack, '')}".strip() if f.attack else "-"
            lines.append(f"| {f.severity.upper()} | {f.rule} | +{f.points} | {detail} | {attack} |")
    else:
        lines.append("No findings.")
    lines += ["", "## Indicators of compromise (defanged)", ""]
    for kind, values in r.iocs.items():
        if values:
            lines.append(f"**{kind.replace('_', ' ').title()}**")
            lines += [f"- `{defang(v) if kind != 'attachment_sha256' else v}`" for v in values]
            lines.append("")
    if r.attachments:
        lines += ["## Attachments", "", "| File | Type | Size | SHA-256 |", "|---|---|---|---|"]
        lines += [f"| {_md(a.filename)} | {a.content_type} | {a.size} B | `{a.sha256}` |" for a in r.attachments]
        lines.append("")
    if r.links:
        lines += ["## Links", "", "| Visible text | Actual destination |", "|---|---|"]
        lines += [f"| {_md(l.display_text) or '-'} | `{defang(l.url)}` |" for l in r.links]
        lines.append("")
    lines += ["## Received chain (newest first)", ""]
    lines += [f"{i}. `{_md(h)}`" for i, h in enumerate(r.received_hops, 1)] or ["-"]
    lines += ["", "## Recommended actions", ""]
    lines += [f"- {a}" for a in recommended_actions(r)]
    return "\n".join(lines) + "\n"


def _md(value: str) -> str:
    return (value or "").replace("|", "\\|").replace("\n", " ")


def to_json(r: Report) -> str:
    data = asdict(r)
    data["recommended_actions"] = recommended_actions(r)
    return json.dumps(data, indent=2)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze a suspicious email (.eml) for phishing indicators.")
    parser.add_argument("emails", nargs="+", type=Path, help="one or more .eml files")
    parser.add_argument("-f", "--format", choices=["markdown", "json", "summary"], default="markdown")
    parser.add_argument("-o", "--output", type=Path, help="write the report to this file (single email only)")
    parser.add_argument("--protect", action="append", default=[], metavar="DOMAIN",
                        help="your organization's domain(s) to watch for lookalikes; repeatable")
    args = parser.parse_args(argv)

    if args.output and len(args.emails) > 1:
        parser.error("--output works with a single email; omit it to print all reports")

    worst = 0
    for path in args.emails:
        report = analyze(path, args.protect)
        worst = max(worst, report.score)
        if args.format == "summary":
            out = f"{report.verdict:<14} {report.score:>3}/100  {path.name}  ({len(report.findings)} findings)"
        else:
            out = to_markdown(report) if args.format == "markdown" else to_json(report)
        if args.output:
            args.output.write_text(out, encoding="utf-8")
            print(f"{report.verdict} ({report.score}/100) -> {args.output}")
        else:
            print(out)
    # Non-zero exit code lets scripts and SOAR playbooks branch on the result.
    return 2 if worst >= 60 else 1 if worst >= 30 else 0


if __name__ == "__main__":
    sys.exit(main())
