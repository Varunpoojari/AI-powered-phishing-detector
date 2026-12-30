import ipaddress
import re
import sys
import unicodedata
from email import message_from_bytes, policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from typing import Dict, List, Tuple
from urllib.parse import urlsplit

URL_PATTERN = re.compile(r'\bhttps?://[^\s<>"\']+', re.IGNORECASE)
# Visible link text that itself reads as an address, e.g. "www.bank.com/login"
ADDRESS_TEXT = re.compile(r'^(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:[/?#:]\S*)?$', re.IGNORECASE)
LINK_SCORE = 0.3
# Browsers also accept an IPv4 address as one number, in hex or octal, or with
# fewer than four parts. No domain name is made only of numbers like these.
NUMERIC_HOST = re.compile(r'(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}', re.IGNORECASE)
# Punctuation of the surrounding sentence that a plain-text URL match picks up
TRAILING_PUNCTUATION = ".,;:!?)}*"
HEADER_SCORES = {
    "reply_to_domain_mismatch": 0.2,
    "spf_failed": 0.2,
    "dkim_failed": 0.2,
    "dmarc_failed": 0.4,
}
ATTACHMENT_SCORES = {
    "dangerous_attachment": 0.4,
    "disguised_attachment_name": 0.3,
}
INDICATOR_SCORES = {**HEADER_SCORES, **ATTACHMENT_SCORES}
# Attachment types that run code, open a credential page or mount a disk image
# when double-clicked. Mail filters often let them through inside a message
# that otherwise looks harmless. Archives are left out: they are common in
# ordinary mail and would make the check too noisy.
DANGEROUS_EXTENSIONS = frozenset(
    "exe scr com pif bat cmd js jse vbs vbe wsf wsh hta lnk msi ps1 jar cpl reg "
    "chm iso img vhd vhdx html htm shtml svg one".split()
)
# Extensions that make a second, real extension look like a harmless document
DECOY_EXTENSIONS = frozenset(
    "pdf doc docx xls xlsx ppt pptx txt rtf jpg jpeg png gif csv".split()
)
# Right-to-left override and isolate characters, which display "invoice_fdp.exe"
# with its letters reversed so that it appears to end in ".pdf"
BIDI_CONTROLS = re.compile("[\u202a-\u202e\u2066-\u2069]")
C0_CONTROL_OR_SPACE = "".join(map(chr, range(0x21)))


# Elements whose text runs on from the text around them. Every other tag ends a
# word, so "<td>verify</td><td>account</td>" is not read as "verifyaccount".
INLINE_TAGS = frozenset(
    "a abbr b bdi bdo big cite code del dfn em font i ins kbd label mark q s samp "
    "small span strike strong sub sup time tt u var wbr".split()
)


class _HTMLReader(HTMLParser):
    """Collect the displayed text and every (href, anchor text) of an HTML email."""

    def __init__(self):
        super().__init__()
        self.anchors: List[Tuple[str, str]] = []
        self.text: List[str] = []
        self._href = None
        self._anchor_start = 0
        self._hidden = None  # the <style> or <script> being read, if any

    def _end_anchor(self):
        if self._href is not None:
            self.anchors.append((self._href, "".join(self.text[self._anchor_start:]).strip()))
            self._href = None

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self._hidden = tag
        elif tag == "a":
            # Links cannot nest: like a browser, end the open one here
            self._end_anchor()
            # Browsers drop control characters and spaces around an href
            self._href = (dict(attrs).get("href") or "").strip(C0_CONTROL_OR_SPACE)
            self._anchor_start = len(self.text)
        if tag not in INLINE_TAGS:
            self.text.append(" ")

    def handle_data(self, data):
        if self._hidden is None:
            self.text.append(data)

    def handle_endtag(self, tag):
        if tag == self._hidden:
            self._hidden = None
        elif tag == "a":
            self._end_anchor()
        if tag not in INLINE_TAGS:
            self.text.append(" ")

    def close(self):
        super().close()
        self._end_anchor()  # a link that is never closed is still clickable


def _read_html(content: str) -> _HTMLReader:
    reader = _HTMLReader()
    reader.feed(content)
    reader.close()
    return reader


def _split(url: str):
    # Browsers read "\" as "/" in web addresses, so "https://evil.example\.bank.com"
    # opens evil.example; urlsplit would take the whole of it as the host
    url = url.replace("\\", "/")
    try:
        return urlsplit(url if "://" in url else "//" + url)
    except ValueError:  # e.g. an unclosed IPv6 bracket
        return None


def _host(url: str) -> str:
    parts = _split(url)
    host = (parts.hostname or "") if parts else ""
    return host[4:] if host.startswith("www.") else host


def _is_ip_address(host: str) -> bool:
    if NUMERIC_HOST.fullmatch(host):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _same_site(shown: str, actual: str) -> bool:
    return shown == actual or actual.endswith("." + shown) or shown.endswith("." + actual)


def find_link_indicators(content: str) -> List[str]:
    """Return the labels of deceptive-link tricks found in a plain or HTML email."""
    collector = _read_html(content)
    found = set()

    for href, text in collector.anchors:
        # Parsed rather than prefix-matched, so "https:\\evil.example" counts too
        parts = _split(href)
        if parts and parts.scheme.lower() in ("http", "https") and ADDRESS_TEXT.match(text):
            shown, actual = _host(text), _host(href)
            if shown and actual and not _same_site(shown, actual):
                found.add("link_text_mismatch")

    for url in URL_PATTERN.findall(content) + [href for href, _ in collector.anchors]:
        # Strip before parsing: "[::1]." is rejected as a whole
        parts = _split(url.rstrip(TRAILING_PUNCTUATION))
        if not parts or parts.scheme.lower() not in ("http", "https") or not parts.hostname:
            continue
        host = parts.hostname.rstrip(TRAILING_PUNCTUATION)
        if _is_ip_address(host):
            found.add("link_to_ip_address")
        elif not host.isascii() or any(label.startswith("xn--") for label in host.split(".")):
            # An internationalised host is the same trick whether the link is
            # written in punycode or, as mail clients accept, in Unicode:
            # "https://pаypal.com" with a Cyrillic "а" opens xn--pypal-4ve.com
            found.add("link_punycode_host")
        if "@" in parts.netloc:  # https://bank.com@evil.example goes to evil.example
            found.add("link_hidden_destination")

    return sorted(found)


def _address_domain(header_value) -> str:
    address = parseaddr(str(header_value or ""))[1]
    return address.rpartition("@")[2].lower() if "@" in address else ""


def _address_domains(header_value) -> List[str]:
    """Domains of every address in a header such as Reply-To, which may hold several."""
    return [
        address.rpartition("@")[2].lower()
        for _, address in getaddresses([str(header_value or "")])
        if "@" in address
    ]


def find_header_indicators(message) -> List[str]:
    """Return labels for suspicious headers of a parsed email message."""
    found = []

    # A reply goes to every Reply-To address, so the sender's own address listed
    # first must not hide a second one somewhere else
    sender = _address_domain(message["From"])
    if sender and any(not _same_site(sender, domain) for domain in _address_domains(message["Reply-To"])):
        found.append("reply_to_domain_mismatch")

    # Only the first Authentication-Results header is read: receiving servers add
    # theirs at the top, and any further down may have been written by the sender.
    results = str((message.get_all("Authentication-Results") or [""])[0]).lower()
    for method in ("spf", "dkim", "dmarc"):
        verdicts = re.findall(r"\b%s\s*=\s*(\w+)" % method, results)
        # A message can carry several DKIM signatures; one valid one is enough
        if "fail" in verdicts and "pass" not in verdicts:
            found.append(f"{method}_failed")

    return found


def find_attachment_indicators(message) -> List[str]:
    """Return labels for risky attachments of a parsed email message."""
    found = set()
    for part in message.walk():
        name = part.get_filename()
        if not name:
            continue
        name = str(name).strip().lower()
        if BIDI_CONTROLS.search(name):
            found.add("disguised_attachment_name")
            name = BIDI_CONTROLS.sub("", name)
        # Windows drops trailing dots and spaces, so "a.exe. " opens as "a.exe"
        parts = name.rstrip(". ").split(".")
        if len(parts) < 2:
            continue
        extension = parts[-1]
        if extension in DANGEROUS_EXTENSIONS:
            found.add("dangerous_attachment")
            if len(parts) > 2 and parts[-2].strip() in DECOY_EXTENSIONS:
                found.add("disguised_attachment_name")
    return sorted(found)


def _part_text(part) -> str:
    try:
        return part.get_content()
    except (LookupError, ValueError):  # unknown or broken charset declaration
        return (part.get_payload(decode=True) or b"").decode("utf-8", errors="replace")


def read_eml(raw: bytes) -> Tuple[str, Dict, List[str]]:
    """Parse a raw email into (body text, metadata, header and attachment indicators)."""
    message = message_from_bytes(raw, policy=policy.default)
    body = "\n".join(
        _part_text(part)
        for part in message.walk()
        if part.get_content_type() in ("text/plain", "text/html")
        and part.get_content_disposition() != "attachment"
    )
    subject = str(message["Subject"] or "")
    metadata = {
        "sender": str(message["From"] or ""),
        "subject": subject,
        "date": str(message["Date"] or ""),
    }
    indicators = find_header_indicators(message) + find_attachment_indicators(message)
    return f"{subject}\n{body}", metadata, indicators


def normalize_text(text: str) -> str:
    """Undo common tricks that hide keywords from pattern matching.

    NFKC folds compatibility forms such as fullwidth or "mathematical" letters,
    and dropping format characters removes zero-width spaces and soft hyphens
    placed inside words. Look-alike letters from other alphabets are not mapped.
    """
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded if unicodedata.category(ch) != "Cf").lower()

class PhishingDetector:
    def __init__(self):
        # Common phishing keywords and patterns. The keys are the labels reported
        # in results; the values are the regexes actually matched.
        # Phrases may span line breaks (emails are hard-wrapped) but only within a
        # short window, and terms are anchored on word boundaries so that e.g.
        # "insurgent" does not match "urgent".
        gap = r'[\s\S]{0,60}?'
        self._compiled_patterns = {
            r'urgent': re.compile(r'\burgent'),
            r'account.*suspend': re.compile(r'\baccount\b' + gap + r'\bsuspend'),
            r'verify.*account': re.compile(r'\bverify\b' + gap + r'\baccount'),
            r'banking.*detail': re.compile(r'\bbanking\b' + gap + r'\bdetail'),
            r'credit.*card': re.compile(r'\bcredit\b' + gap + r'\bcard'),
            r'click.*link': re.compile(r'\bclick\w*' + gap + r'\blink'),
            r'limited.*time': re.compile(r'\blimited\b' + gap + r'\btime'),
            r'password.*expired': re.compile(r'\bpassword\b' + gap + r'\bexpire'),
        }
        self.suspicious_patterns = list(self._compiled_patterns)

        # Initialize risk score thresholds
        self.LOW_RISK = 0.3
        self.MEDIUM_RISK = 0.6
        self.HIGH_RISK = 0.8

    def analyze_email(self, email_content: str, email_metadata: Dict) -> Dict:
        """Analyzes email content and metadata for potential phishing attempts."""
        # Keywords are looked for in the text as written and as a mail client would
        # display it, where entities, comments and empty tags no longer split words.
        # The written form stays because plain text may hold "<" that is not markup.
        contents = (
            normalize_text(email_content),
            normalize_text("".join(_read_html(email_content).text)),
        )
        matches = []
        risk_score = 0.0
        
        for pattern, regex in self._compiled_patterns.items():
            if any(regex.search(content) for content in contents):
                matches.append(pattern)
                risk_score += 0.2

        # Links are checked on the original text: normalising lower-cases the
        # markup and is only meant for keyword matching
        for label in find_link_indicators(email_content):
            matches.append(label)
            risk_score += LINK_SCORE
        
        for label in email_metadata.get("header_indicators", []):
            matches.append(label)
            risk_score += INDICATOR_SCORES[label]

        risk_score = min(risk_score, 1.0)
        
        if risk_score >= self.HIGH_RISK:
            risk_level = "High"
        elif risk_score >= self.MEDIUM_RISK:
            risk_level = "Medium"
        elif risk_score >= self.LOW_RISK:
            risk_level = "Low"
        else:
            risk_level = "Safe"
        
        return {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "suspicious_patterns_found": matches
        }

def print_results(results: Dict) -> None:
    print("\nPhishing Detection Results:")
    print(f"Risk Level: {results['risk_level']}")
    print(f"Risk Score: {results['risk_score']:.2f}")
    print("Suspicious Patterns Found:", ", ".join(results['suspicious_patterns_found']))


def main(argv=None) -> int:
    """Analyse the .eml files given as arguments, or a built-in sample.

    A file that cannot be read is reported and skipped, so one bad path does not
    lose the results for the rest. Returns 1 if any file was skipped, else 0.
    """
    paths = sys.argv[1:] if argv is None else argv
    detector = PhishingDetector()

    if paths:
        status = 0
        for path in paths:
            try:
                with open(path, "rb") as handle:
                    raw = handle.read()
            except OSError as error:
                print(f"Cannot read {path}: {error.strerror or error}", file=sys.stderr)
                status = 1
                continue
            content, metadata, indicators = read_eml(raw)
            metadata["header_indicators"] = indicators
            print(f"\n== {path}")
            print_results(detector.analyze_email(content, metadata))
        return status
    
    sample_email = """
    URGENT: Your account will be suspended!
    
    Dear valued customer,
    
    We detected suspicious activity on your account. Please verify your banking details
    immediately by clicking the link below. This is a limited time warning.
    
    Best regards,
    Security Team
    """
    
    sample_metadata = {
        "sender": "security@bank-example.com",
        "subject": "URGENT: Account Suspension Notice",
        "date": "2024-02-02"
    }
    
    print_results(detector.analyze_email(sample_email, sample_metadata))
    return 0

if __name__ == "__main__":
    sys.exit(main())